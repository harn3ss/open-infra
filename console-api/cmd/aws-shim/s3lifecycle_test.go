package main

import (
	"crypto/md5"
	"encoding/base64"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func lifecyclePut(h *s3Handler, bucket, body string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPut, "/"+bucket+"?lifecycle", strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.putBucketLifecycleConfiguration(w, req, s3op{kind: "put-bucket-lifecycle-configuration", bucket: bucket, write: true}, "r")
	return w
}

func lifecycleGet(h *s3Handler, bucket string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.getBucketLifecycleConfiguration(w, httptest.NewRequest(http.MethodGet, "/"+bucket+"?lifecycle", nil), s3op{kind: "get-bucket-lifecycle-configuration", bucket: bucket}, "r")
	return w
}

func lifecycleDelete(h *s3Handler, bucket string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.deleteBucketLifecycle(w, httptest.NewRequest(http.MethodDelete, "/"+bucket+"?lifecycle", nil), s3op{kind: "delete-bucket-lifecycle", bucket: bucket, write: true}, "r")
	return w
}

func TestS3Lifecycle_RoundTrips(t *testing.T) {
	f := newFakeS3()
	f.buckets["build-output"] = true
	h := &s3Handler{mc: fakeMinio(t, f), logger: discardLogger()}

	if w := lifecycleGet(h, "build-output"); w.Code != 404 || !strings.Contains(w.Body.String(), "<Code>NoSuchLifecycleConfiguration</Code>") {
		t.Fatalf("GetBucketLifecycleConfiguration (none) = %d %s, want 404 NoSuchLifecycleConfiguration", w.Code, w.Body)
	}

	// What the AWS CLI sends: the namespace on the document, a rule with an ID and one without.
	body := `<LifecycleConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` +
		`<Rule><ID>expire-jobs</ID><Filter><Prefix>jobs/</Prefix></Filter><Status>Enabled</Status>` +
		`<Expiration><Days>14</Days></Expiration><NoncurrentVersionExpiration><NoncurrentDays>3</NoncurrentDays><NewerNoncurrentVersions>2</NewerNoncurrentVersions></NoncurrentVersionExpiration></Rule>` +
		`<Rule><Filter><And><Prefix>tmp/</Prefix><Tag><Key>scratch</Key><Value>yes</Value></Tag></And></Filter><Status>Disabled</Status>` +
		`<Expiration><Date>2027-01-01T00:00:00.000Z</Date></Expiration></Rule>` +
		`<Rule><ID>markers</ID><Filter></Filter><Status>Enabled</Status><Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration></Rule>` +
		`<Rule><ID>big</ID><Filter><ObjectSizeGreaterThan>1048576</ObjectSizeGreaterThan></Filter><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule>` +
		`</LifecycleConfiguration>`
	sum := md5.Sum([]byte(body))
	if w := lifecyclePut(h, "build-output", body, map[string]string{"Content-MD5": base64.StdEncoding.EncodeToString(sum[:])}); w.Code != 200 {
		t.Fatalf("PutBucketLifecycleConfiguration = %d %s", w.Code, w.Body)
	}

	w := lifecycleGet(h, "build-output")
	if w.Code != 200 {
		t.Fatalf("GetBucketLifecycleConfiguration = %d %s", w.Code, w.Body)
	}
	got := w.Body.String()
	for _, want := range []string{
		`<LifecycleConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`,
		`<ID>expire-jobs</ID><Filter><Prefix>jobs/</Prefix></Filter><Status>Enabled</Status><Expiration><Days>14</Days></Expiration>`,
		`<NoncurrentVersionExpiration><NoncurrentDays>3</NoncurrentDays><NewerNoncurrentVersions>2</NewerNoncurrentVersions></NoncurrentVersionExpiration>`,
		`<Filter><And><Prefix>tmp/</Prefix><Tag><Key>scratch</Key><Value>yes</Value></Tag></And></Filter><Status>Disabled</Status><Expiration><Date>2027-01-01T00:00:00.000Z</Date></Expiration>`,
		`<ID>markers</ID><Filter><Prefix></Prefix></Filter><Status>Enabled</Status><Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration>`,
		`<ID>big</ID><Filter><ObjectSizeGreaterThan>1048576</ObjectSizeGreaterThan></Filter>`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("GetBucketLifecycleConfiguration lacks %s\n%s", want, got)
		}
	}
	// The rule sent without an ID was given one, as S3 gives one: a random identifier, base64-encoded.
	var doc struct {
		Rules []struct{ ID string } `xml:"Rule"`
	}
	if err := xml.Unmarshal(w.Body.Bytes(), &doc); err != nil || len(doc.Rules) != 4 {
		t.Fatalf("decoding the document: %v (%d rules)", err, len(doc.Rules))
	}
	id, err := base64.StdEncoding.DecodeString(doc.Rules[1].ID)
	if err != nil || !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).Match(id) {
		t.Errorf("generated rule ID %q (%q) is not a base64-encoded UUID", doc.Rules[1].ID, id)
	}

	if w := lifecycleDelete(h, "build-output"); w.Code != 204 {
		t.Fatalf("DeleteBucketLifecycle = %d %s", w.Code, w.Body)
	}
	if w := lifecycleGet(h, "build-output"); w.Code != 404 || !strings.Contains(w.Body.String(), "NoSuchLifecycleConfiguration") {
		t.Fatalf("GetBucketLifecycleConfiguration after delete = %d %s", w.Code, w.Body)
	}
	if w := lifecycleDelete(h, "build-output"); w.Code != 204 {
		t.Fatalf("DeleteBucketLifecycle with none = %d, want 204 as on S3", w.Code)
	}

	// The legacy rule-level Prefix comes back as it was sent.
	legacy := `<LifecycleConfiguration><Rule><ID>old</ID><Prefix>logs/</Prefix><Status>Enabled</Status><Expiration><Days>30</Days></Expiration></Rule></LifecycleConfiguration>`
	if w := lifecyclePut(h, "build-output", legacy, nil); w.Code != 200 {
		t.Fatalf("PutBucketLifecycleConfiguration (legacy Prefix) = %d %s", w.Code, w.Body)
	}
	if w := lifecycleGet(h, "build-output"); !strings.Contains(w.Body.String(), `<ID>old</ID><Prefix>logs/</Prefix><Status>Enabled</Status>`) {
		t.Errorf("legacy Prefix rule = %s", w.Body)
	}

	if w := lifecycleGet(h, "no-such-bucket"); w.Code != 404 || !strings.Contains(w.Body.String(), "NoSuchBucket") {
		t.Errorf("GetBucketLifecycleConfiguration on a missing bucket = %d %s", w.Code, w.Body)
	}
}

// Each document S3 refuses is refused with S3's code, and nothing reaches the store.
func TestS3Lifecycle_RefusesWhatS3Refuses(t *testing.T) {
	rule := func(inner string) string {
		return `<LifecycleConfiguration><Rule>` + inner + `</Rule></LifecycleConfiguration>`
	}
	const exp = `<Expiration><Days>1</Days></Expiration>`
	cases := []struct {
		name, body, code string
		status           int
	}{
		{"not XML", `<LifecycleConfiguration><Rule>`, "MalformedXML", 400},
		{"no rules", `<LifecycleConfiguration></LifecycleConfiguration>`, "MalformedXML", 400},
		{"no status", rule(`<Filter/>` + exp), "MalformedXML", 400},
		{"bad status", rule(`<Filter/><Status>On</Status>` + exp), "MalformedXML", 400},
		{"neither Filter nor Prefix", rule(`<Status>Enabled</Status>` + exp), "MalformedXML", 400},
		{"Filter and Prefix", rule(`<Prefix>a/</Prefix><Filter><Prefix>b/</Prefix></Filter><Status>Enabled</Status>` + exp), "MalformedXML", 400},
		{"two filter predicates", rule(`<Filter><Prefix>a/</Prefix><Tag><Key>k</Key><Value>v</Value></Tag></Filter><Status>Enabled</Status>` + exp), "MalformedXML", 400},
		{"And of one predicate", rule(`<Filter><And><Prefix>a/</Prefix></And></Filter><Status>Enabled</Status>` + exp), "MalformedXML", 400},
		{"And with a duplicate tag key", rule(`<Filter><And><Tag><Key>k</Key><Value>1</Value></Tag><Tag><Key>k</Key><Value>2</Value></Tag></And></Filter><Status>Enabled</Status>` + exp), "InvalidTag", 400},
		{"tag with no key", rule(`<Filter><Tag><Key></Key><Value>v</Value></Tag></Filter><Status>Enabled</Status>` + exp), "InvalidTag", 400},
		{"size bounds that cross", rule(`<Filter><And><ObjectSizeGreaterThan>10</ObjectSizeGreaterThan><ObjectSizeLessThan>5</ObjectSizeLessThan></And></Filter><Status>Enabled</Status>` + exp), "InvalidArgument", 400},
		{"ID too long", rule(`<ID>` + strings.Repeat("x", 256) + `</ID><Filter/><Status>Enabled</Status>` + exp), "InvalidArgument", 400},
		{"duplicate IDs", `<LifecycleConfiguration><Rule><ID>a</ID><Filter/><Status>Enabled</Status>` + exp + `</Rule><Rule><ID>a</ID><Filter/><Status>Enabled</Status>` + exp + `</Rule></LifecycleConfiguration>`, "InvalidArgument", 400},
		{"zero Days", rule(`<Filter/><Status>Enabled</Status><Expiration><Days>0</Days></Expiration>`), "InvalidArgument", 400},
		{"Days and Date", rule(`<Filter/><Status>Enabled</Status><Expiration><Days>1</Days><Date>2027-01-01T00:00:00Z</Date></Expiration>`), "InvalidArgument", 400},
		{"Date not at midnight", rule(`<Filter/><Status>Enabled</Status><Expiration><Date>2027-01-01T12:00:00Z</Date></Expiration>`), "InvalidArgument", 400},
		{"delete marker with Days", rule(`<Filter/><Status>Enabled</Status><Expiration><Days>1</Days><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration>`), "InvalidArgument", 400},
		{"empty Expiration", rule(`<Filter/><Status>Enabled</Status><Expiration></Expiration>`), "MalformedXML", 400},
		{"zero NoncurrentDays", rule(`<Filter/><Status>Enabled</Status><NoncurrentVersionExpiration><NoncurrentDays>0</NoncurrentDays></NoncurrentVersionExpiration>`), "InvalidArgument", 400},
		{"too many newer versions", rule(`<Filter/><Status>Enabled</Status><NoncurrentVersionExpiration><NoncurrentDays>1</NoncurrentDays><NewerNoncurrentVersions>101</NewerNoncurrentVersions></NoncurrentVersionExpiration>`), "InvalidArgument", 400},
		{"no action", rule(`<Filter/><Status>Enabled</Status>`), "InvalidRequest", 400},
		{"delete marker false and nothing else", rule(`<Filter/><Status>Enabled</Status><Expiration><ExpiredObjectDeleteMarker>false</ExpiredObjectDeleteMarker></Expiration>`), "InvalidRequest", 400},
		// Asked for, but not something this platform's store does: refused with the reason, never
		// accepted and left undone.
		{"a transition", rule(`<Filter/><Status>Enabled</Status><Transition><Days>30</Days><StorageClass>GLACIER</StorageClass></Transition>`), "NotImplemented", 501},
		{"a noncurrent transition", rule(`<Filter/><Status>Enabled</Status>` + exp + `<NoncurrentVersionTransition><NoncurrentDays>30</NoncurrentDays><StorageClass>STANDARD_IA</StorageClass></NoncurrentVersionTransition>`), "NotImplemented", 501},
		{"abort incomplete uploads", rule(`<Filter/><Status>Enabled</Status>` + exp + `<AbortIncompleteMultipartUpload><DaysAfterInitiation>7</DaysAfterInitiation></AbortIncompleteMultipartUpload>`), "NotImplemented", 501},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeS3()
			f.buckets["build-output"] = true
			h := &s3Handler{mc: fakeMinio(t, f), logger: discardLogger()}
			w := lifecyclePut(h, "build-output", tc.body, nil)
			if w.Code != tc.status || !strings.Contains(w.Body.String(), "<Code>"+tc.code+"</Code>") {
				t.Errorf("= %d %s, want %d %s", w.Code, w.Body, tc.status, tc.code)
			}
			if f.lifecycle["build-output"] != "" {
				t.Errorf("a refused document reached the store: %s", f.lifecycle["build-output"])
			}
		})
	}
}

func TestS3Lifecycle_ChecksTheDocumentsDigest(t *testing.T) {
	f := newFakeS3()
	f.buckets["build-output"] = true
	h := &s3Handler{mc: fakeMinio(t, f), logger: discardLogger()}
	body := `<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`
	other := md5.Sum([]byte("something else"))
	if w := lifecyclePut(h, "build-output", body, map[string]string{"Content-MD5": base64.StdEncoding.EncodeToString(other[:])}); w.Code != 400 || !strings.Contains(w.Body.String(), "BadDigest") {
		t.Errorf("a mismatched Content-MD5 = %d %s, want 400 BadDigest", w.Code, w.Body)
	}
	if w := lifecyclePut(h, "build-output", body, map[string]string{"x-amz-checksum-crc32": "AAAAAA=="}); w.Code != 400 || !strings.Contains(w.Body.String(), "BadDigest") {
		t.Errorf("a mismatched CRC32 = %d %s, want 400 BadDigest", w.Code, w.Body)
	}
	if f.lifecycle["build-output"] != "" {
		t.Errorf("a document that failed its digest reached the store")
	}
}

// A platform bucket's lifecycle is the platform's (the audit trail's retention, for one): the S3 API
// reads it but never replaces or removes it, whoever asks.
func TestS3Lifecycle_PlatformBucketIsThePlatforms(t *testing.T) {
	f := newFakeS3()
	f.buckets["openinfra-audit"] = true
	f.lifecycle["openinfra-audit"] = `<LifecycleConfiguration><Rule><ID>retain</ID><Filter><Prefix></Prefix></Filter><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`
	h := &s3Handler{mc: fakeMinio(t, f), logger: discardLogger()}
	body := `<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status><Expiration><Days>3650</Days></Expiration></Rule></LifecycleConfiguration>`
	if w := lifecyclePut(h, "openinfra-audit", body, nil); w.Code != 403 || !strings.Contains(w.Body.String(), "AccessDenied") {
		t.Errorf("PutBucketLifecycleConfiguration on a platform bucket = %d %s, want 403 AccessDenied", w.Code, w.Body)
	}
	if w := lifecycleDelete(h, "openinfra-audit"); w.Code != 403 || !strings.Contains(w.Body.String(), "AccessDenied") {
		t.Errorf("DeleteBucketLifecycle on a platform bucket = %d %s, want 403 AccessDenied", w.Code, w.Body)
	}
	if !strings.Contains(f.lifecycle["openinfra-audit"], "<Days>1</Days>") {
		t.Errorf("the platform bucket's lifecycle changed: %s", f.lifecycle["openinfra-audit"])
	}
	if w := lifecycleGet(h, "openinfra-audit"); w.Code != 200 || !strings.Contains(w.Body.String(), "<ID>retain</ID>") {
		t.Errorf("GetBucketLifecycleConfiguration on a platform bucket = %d %s", w.Code, w.Body)
	}
}
