package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/lifecycle"
)

// S3 bucket lifecycle configuration: PutBucketLifecycleConfiguration, GetBucketLifecycleConfiguration and
// DeleteBucketLifecycle (?lifecycle), authorized as AWS authorizes them: s3:PutLifecycleConfiguration (the
// put and the delete) and s3:GetLifecycleConfiguration.
//
// The rules are the object store's own, so they run there, unattended, as S3's do. The shim serves the
// actions and filters the store carries out: Expiration (Days, Date, ExpiredObjectDeleteMarker),
// NoncurrentVersionExpiration (NoncurrentDays, NewerNoncurrentVersions), and a Filter on a prefix, tags and
// object size. A rule that asks for something it cannot do is refused with the reason, never accepted and
// left undone: a Transition or NoncurrentVersionTransition (the platform has one storage class,
// STANDARD), and AbortIncompleteMultipartUpload (the store has no per-bucket rule for it).

// maxLifecycleBody bounds the request document: 1,000 rules, each well under a kilobyte.
const maxLifecycleBody = 1 << 20

// lifecycleIn is the PutBucketLifecycleConfiguration document. Elements are pointers where S3 tells an
// absent element from an empty one.
type lifecycleIn struct {
	Rules []lifecycleRuleIn `xml:"Rule"`
}

type lifecycleRuleIn struct {
	ID                             *string                `xml:"ID"`
	Prefix                         *string                `xml:"Prefix"` // the legacy, pre-Filter form
	Filter                         *lifecycleFilterIn     `xml:"Filter"`
	Status                         string                 `xml:"Status"`
	Expiration                     *lifecycleExpirationIn `xml:"Expiration"`
	NoncurrentVersionExpiration    *noncurrentExpiryIn    `xml:"NoncurrentVersionExpiration"`
	AbortIncompleteMultipartUpload *struct{}              `xml:"AbortIncompleteMultipartUpload"`
	Transitions                    []struct{}             `xml:"Transition"`
	NoncurrentVersionTransitions   []struct{}             `xml:"NoncurrentVersionTransition"`
}

type lifecycleFilterIn struct {
	Prefix                *string         `xml:"Prefix"`
	Tag                   *s3Tag          `xml:"Tag"`
	ObjectSizeGreaterThan *int64          `xml:"ObjectSizeGreaterThan"`
	ObjectSizeLessThan    *int64          `xml:"ObjectSizeLessThan"`
	And                   *lifecycleAndIn `xml:"And"`
}

type lifecycleAndIn struct {
	Prefix                *string `xml:"Prefix"`
	Tags                  []s3Tag `xml:"Tag"`
	ObjectSizeGreaterThan *int64  `xml:"ObjectSizeGreaterThan"`
	ObjectSizeLessThan    *int64  `xml:"ObjectSizeLessThan"`
}

type lifecycleExpirationIn struct {
	Date                      *string `xml:"Date"`
	Days                      *int    `xml:"Days"`
	ExpiredObjectDeleteMarker *bool   `xml:"ExpiredObjectDeleteMarker"`
}

type noncurrentExpiryIn struct {
	NoncurrentDays          *int `xml:"NoncurrentDays"`
	NewerNoncurrentVersions *int `xml:"NewerNoncurrentVersions"`
}

// lifecycleOut is GetBucketLifecycleConfiguration's document.
type lifecycleOut struct {
	XMLName xml.Name           `xml:"http://s3.amazonaws.com/doc/2006-03-01/ LifecycleConfiguration"`
	Rules   []lifecycleRuleOut `xml:"Rule"`
}

type lifecycleRuleOut struct {
	ID                          string                  `xml:"ID"`
	Prefix                      *string                 `xml:"Prefix,omitempty"`
	Filter                      *lifecycleFilterOut     `xml:"Filter,omitempty"`
	Status                      string                  `xml:"Status"`
	Expiration                  *lifecycleExpirationOut `xml:"Expiration,omitempty"`
	NoncurrentVersionExpiration *noncurrentExpiryOut    `xml:"NoncurrentVersionExpiration,omitempty"`
}

type lifecycleFilterOut struct {
	Prefix                *string          `xml:"Prefix,omitempty"`
	Tag                   *s3Tag           `xml:"Tag,omitempty"`
	ObjectSizeGreaterThan *int64           `xml:"ObjectSizeGreaterThan,omitempty"`
	ObjectSizeLessThan    *int64           `xml:"ObjectSizeLessThan,omitempty"`
	And                   *lifecycleAndOut `xml:"And,omitempty"`
}

type lifecycleAndOut struct {
	Prefix                *string `xml:"Prefix,omitempty"`
	Tags                  []s3Tag `xml:"Tag"`
	ObjectSizeGreaterThan *int64  `xml:"ObjectSizeGreaterThan,omitempty"`
	ObjectSizeLessThan    *int64  `xml:"ObjectSizeLessThan,omitempty"`
}

type lifecycleExpirationOut struct {
	Date                      string `xml:"Date,omitempty"`
	Days                      int    `xml:"Days,omitempty"`
	ExpiredObjectDeleteMarker bool   `xml:"ExpiredObjectDeleteMarker,omitempty"`
}

type noncurrentExpiryOut struct {
	NoncurrentDays          int `xml:"NoncurrentDays"`
	NewerNoncurrentVersions int `xml:"NewerNoncurrentVersions,omitempty"`
}

// lifecycleError is a refusal of the document: S3's error code, its HTTP status, and the message.
type lifecycleError struct {
	code    string
	status  int
	message string
}

func lcMalformed() *lifecycleError {
	return &lifecycleError{"MalformedXML", http.StatusBadRequest, s3Errors["MalformedXML"].Message}
}

func lcInvalid(code, message string) *lifecycleError {
	return &lifecycleError{code, http.StatusBadRequest, message}
}

func lcNotServed(message string) *lifecycleError {
	return &lifecycleError{"NotImplemented", http.StatusNotImplemented, message}
}

// putBucketLifecycleConfiguration is S3 PutBucketLifecycleConfiguration: it replaces the bucket's whole
// lifecycle configuration with the request's rules.
func (h *s3Handler) putBucketLifecycleConfiguration(w http.ResponseWriter, r *http.Request, op s3op, requestID string) {
	if isPlatformBucket(op.bucket) {
		writeS3ErrorFull(w, "AccessDenied", http.StatusForbidden, requestID,
			"Bucket "+op.bucket+" is a platform bucket: its lifecycle configuration is the platform's.", r.URL.Path)
		return
	}
	var body io.Reader = r.Body
	chunked := isAwsChunked(r)
	if chunked {
		body = newAwsChunkedReader(r.Body)
	}
	raw, err := io.ReadAll(io.LimitReader(body, maxLifecycleBody+1))
	if err != nil || len(raw) > maxLifecycleBody {
		writeS3Error(w, "MalformedXML", requestID, r.URL.Path)
		return
	}
	if code, msg := checkDeleteDigest(r.Header, raw, chunked); code != "" {
		writeS3ErrorFull(w, code, s3Errors[code].Status, requestID, msg, r.URL.Path)
		return
	}
	var in lifecycleIn
	if err := xml.Unmarshal(raw, &in); err != nil {
		writeS3Error(w, "MalformedXML", requestID, r.URL.Path)
		return
	}
	cfg, lerr := in.configuration(newLifecycleRuleID)
	if lerr != nil {
		writeS3ErrorFull(w, lerr.code, lerr.status, requestID, lerr.message, r.URL.Path)
		return
	}
	if err := h.mc.SetBucketLifecycle(r.Context(), op.bucket, cfg); err != nil {
		writeS3Error(w, minioErrToS3(err), requestID, r.URL.Path)
		return
	}
	w.Header().Set("x-amz-request-id", requestID)
	w.WriteHeader(http.StatusOK)
}

// getBucketLifecycleConfiguration is S3 GetBucketLifecycleConfiguration. A bucket with no rules answers
// NoSuchLifecycleConfiguration, as on S3.
func (h *s3Handler) getBucketLifecycleConfiguration(w http.ResponseWriter, r *http.Request, op s3op, requestID string) {
	cfg, err := h.mc.GetBucketLifecycle(r.Context(), op.bucket)
	if err != nil {
		writeS3Error(w, minioErrToS3(err), requestID, r.URL.Path)
		return
	}
	if cfg.Empty() {
		writeS3Error(w, "NoSuchLifecycleConfiguration", requestID, r.URL.Path)
		return
	}
	writeXML(w, http.StatusOK, requestID, lifecycleFromStore(cfg))
}

// deleteBucketLifecycle is S3 DeleteBucketLifecycle: it removes every rule. A bucket with none answers
// 204 too, as on S3.
func (h *s3Handler) deleteBucketLifecycle(w http.ResponseWriter, r *http.Request, op s3op, requestID string) {
	if isPlatformBucket(op.bucket) {
		writeS3ErrorFull(w, "AccessDenied", http.StatusForbidden, requestID,
			"Bucket "+op.bucket+" is a platform bucket: its lifecycle configuration is the platform's.", r.URL.Path)
		return
	}
	if err := h.mc.SetBucketLifecycle(r.Context(), op.bucket, lifecycle.NewConfiguration()); err != nil &&
		minio.ToErrorResponse(err).Code != "NoSuchLifecycleConfiguration" {
		writeS3Error(w, minioErrToS3(err), requestID, r.URL.Path)
		return
	}
	w.Header().Set("x-amz-request-id", requestID)
	w.WriteHeader(http.StatusNoContent)
}

// newLifecycleRuleID names a rule sent without an ID, as S3 does: a random identifier, base64-encoded.
func newLifecycleRuleID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40 // a version-4 UUID
	b[8] = b[8]&0x3f | 0x80
	u := fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
	return base64.StdEncoding.EncodeToString([]byte(u))
}

// configuration validates the document as S3 does and turns it into the store's configuration. newID
// names a rule sent without one.
func (in lifecycleIn) configuration(newID func() string) (*lifecycle.Configuration, *lifecycleError) {
	// The schema allows 1 to 1,000 rules.
	if len(in.Rules) == 0 || len(in.Rules) > 1000 {
		return nil, lcMalformed()
	}
	cfg := lifecycle.NewConfiguration()
	seen := map[string]bool{}
	for _, ri := range in.Rules {
		rule, lerr := ri.rule(newID)
		if lerr != nil {
			return nil, lerr
		}
		if seen[rule.ID] {
			return nil, lcInvalid("InvalidArgument", "Rule ID must be unique. Found same ID for more than one rule")
		}
		seen[rule.ID] = true
		cfg.Rules = append(cfg.Rules, rule)
	}
	return cfg, nil
}

func (ri lifecycleRuleIn) rule(newID func() string) (lifecycle.Rule, *lifecycleError) {
	var out lifecycle.Rule
	if ri.Status != "Enabled" && ri.Status != "Disabled" {
		return out, lcMalformed()
	}
	out.Status = ri.Status
	switch {
	case ri.ID == nil || *ri.ID == "":
		out.ID = newID()
	case len(*ri.ID) > 255:
		return out, lcInvalid("InvalidArgument", "ID length should not exceed allowed limit of 255")
	default:
		out.ID = *ri.ID
	}

	// What the rule applies to: Filter, or the legacy Prefix; one of them, never both.
	switch {
	case ri.Filter != nil && ri.Prefix != nil, ri.Filter == nil && ri.Prefix == nil:
		return out, lcMalformed()
	case ri.Prefix != nil:
		out.Prefix = *ri.Prefix
	default:
		f, lerr := ri.Filter.filter()
		if lerr != nil {
			return out, lerr
		}
		out.RuleFilter = f
	}

	// The actions: the ones the store carries out, and a refusal with the reason for the others.
	if len(ri.Transitions) > 0 || len(ri.NoncurrentVersionTransitions) > 0 {
		return out, lcNotServed("Lifecycle transitions are not supported: this platform has one storage class, STANDARD, so there is no other class to move objects to.")
	}
	if ri.AbortIncompleteMultipartUpload != nil {
		return out, lcNotServed("AbortIncompleteMultipartUpload is not supported in lifecycle rules on this platform.")
	}
	acts := false
	if e := ri.Expiration; e != nil {
		marker := e.ExpiredObjectDeleteMarker != nil && *e.ExpiredObjectDeleteMarker
		switch {
		case e.ExpiredObjectDeleteMarker != nil && (e.Days != nil || e.Date != nil):
			return out, lcInvalid("InvalidArgument", "ExpiredObjectDeleteMarker cannot be specified with Days or Date in a Lifecycle Expiration Policy")
		case e.Days != nil && e.Date != nil:
			return out, lcInvalid("InvalidArgument", "Only one of Days or Date may be specified in a Lifecycle Expiration Policy")
		case e.Days != nil:
			if *e.Days <= 0 {
				return out, lcInvalid("InvalidArgument", "'Days' for Expiration action must be a positive integer")
			}
			out.Expiration.Days = lifecycle.ExpirationDays(*e.Days)
		case e.Date != nil:
			t, err := time.Parse(time.RFC3339, *e.Date)
			if err != nil {
				return out, lcMalformed()
			}
			if t = t.UTC(); !t.Equal(t.Truncate(24 * time.Hour)) {
				return out, lcInvalid("InvalidArgument", "'Date' must be at midnight GMT")
			}
			out.Expiration.Date = lifecycle.ExpirationDate{Time: t}
		case e.ExpiredObjectDeleteMarker == nil:
			return out, lcMalformed()
		}
		// ExpiredObjectDeleteMarker false asks for nothing; true removes a delete marker left alone.
		out.Expiration.DeleteMarker = lifecycle.ExpireDeleteMarker(marker)
		acts = e.Days != nil || e.Date != nil || marker
	}
	if n := ri.NoncurrentVersionExpiration; n != nil {
		if n.NoncurrentDays == nil || *n.NoncurrentDays <= 0 {
			return out, lcInvalid("InvalidArgument", "'NoncurrentDays' for NoncurrentVersionExpiration action must be a positive integer")
		}
		out.NoncurrentVersionExpiration.NoncurrentDays = lifecycle.ExpirationDays(*n.NoncurrentDays)
		if v := n.NewerNoncurrentVersions; v != nil {
			if *v <= 0 || *v > 100 {
				return out, lcInvalid("InvalidArgument", "'NewerNoncurrentVersions' for NoncurrentVersionExpiration action must be a positive integer no greater than 100")
			}
			out.NoncurrentVersionExpiration.NewerNoncurrentVersions = *v
		}
		acts = true
	}
	if !acts {
		return out, lcInvalid("InvalidRequest", "At least one action needs to be specified in a rule")
	}
	return out, nil
}

// filter validates a rule's Filter: empty (every object), or exactly one of Prefix, Tag,
// ObjectSizeGreaterThan, ObjectSizeLessThan, or And of two or more of them.
func (f *lifecycleFilterIn) filter() (lifecycle.Filter, *lifecycleError) {
	var out lifecycle.Filter
	n := 0
	for _, set := range []bool{f.Prefix != nil, f.Tag != nil, f.ObjectSizeGreaterThan != nil, f.ObjectSizeLessThan != nil, f.And != nil} {
		if set {
			n++
		}
	}
	if n > 1 {
		return out, lcMalformed()
	}
	switch {
	case f.Prefix != nil:
		out.Prefix = *f.Prefix
	case f.Tag != nil:
		if lerr := lifecycleTag(*f.Tag); lerr != nil {
			return out, lerr
		}
		out.Tag = lifecycle.Tag{Key: f.Tag.Key, Value: f.Tag.Value}
	case f.ObjectSizeGreaterThan != nil:
		if *f.ObjectSizeGreaterThan < 0 {
			return out, lcInvalid("InvalidArgument", "ObjectSizeGreaterThan must be a non-negative integer")
		}
		out.ObjectSizeGreaterThan = *f.ObjectSizeGreaterThan
	case f.ObjectSizeLessThan != nil:
		if *f.ObjectSizeLessThan <= 0 {
			return out, lcInvalid("InvalidArgument", "ObjectSizeLessThan must be a positive integer")
		}
		out.ObjectSizeLessThan = *f.ObjectSizeLessThan
	case f.And != nil:
		a := f.And
		preds := len(a.Tags)
		for _, set := range []bool{a.Prefix != nil, a.ObjectSizeGreaterThan != nil, a.ObjectSizeLessThan != nil} {
			if set {
				preds++
			}
		}
		if preds < 2 { // And combines two or more predicates
			return out, lcMalformed()
		}
		keys := map[string]bool{}
		for _, t := range a.Tags {
			if lerr := lifecycleTag(t); lerr != nil {
				return out, lerr
			}
			if keys[t.Key] {
				return out, lcInvalid("InvalidTag", "Duplicate Tag Keys are not allowed.")
			}
			keys[t.Key] = true
			out.And.Tags = append(out.And.Tags, lifecycle.Tag{Key: t.Key, Value: t.Value})
		}
		if a.Prefix != nil {
			out.And.Prefix = *a.Prefix
		}
		if v := a.ObjectSizeGreaterThan; v != nil {
			if *v < 0 {
				return out, lcInvalid("InvalidArgument", "ObjectSizeGreaterThan must be a non-negative integer")
			}
			out.And.ObjectSizeGreaterThan = *v
		}
		if v := a.ObjectSizeLessThan; v != nil {
			if *v <= 0 {
				return out, lcInvalid("InvalidArgument", "ObjectSizeLessThan must be a positive integer")
			}
			out.And.ObjectSizeLessThan = *v
		}
		if a.ObjectSizeGreaterThan != nil && a.ObjectSizeLessThan != nil && *a.ObjectSizeGreaterThan >= *a.ObjectSizeLessThan {
			return out, lcInvalid("InvalidArgument", "ObjectSizeLessThan must be greater than ObjectSizeGreaterThan")
		}
	}
	return out, nil
}

// lifecycleTag checks a filter's tag as S3 checks an object tag: a key of 1 to 128 characters and a
// value of at most 256.
func lifecycleTag(t s3Tag) *lifecycleError {
	if k := len([]rune(t.Key)); k == 0 || k > 128 || len([]rune(t.Value)) > 256 {
		return lcInvalid("InvalidTag", s3Errors["InvalidTag"].Message)
	}
	return nil
}

// lifecycleFromStore renders the store's configuration as S3's document: the rules' actions and filters
// as S3 names them.
func lifecycleFromStore(cfg *lifecycle.Configuration) lifecycleOut {
	var out lifecycleOut
	for _, r := range cfg.Rules {
		ro := lifecycleRuleOut{ID: r.ID, Status: r.Status}
		f := r.RuleFilter
		switch {
		case !f.IsNull():
			ro.Filter = filterFromStore(f)
		case r.Prefix != "":
			p := r.Prefix
			ro.Prefix = &p
		default: // every object
			empty := ""
			ro.Filter = &lifecycleFilterOut{Prefix: &empty}
		}
		e := r.Expiration
		if !e.IsDaysNull() || !e.IsDateNull() || e.DeleteMarker.IsEnabled() {
			eo := &lifecycleExpirationOut{Days: int(e.Days), ExpiredObjectDeleteMarker: e.DeleteMarker.IsEnabled()}
			if !e.IsDateNull() {
				eo.Date = e.Date.UTC().Format(iso8601Millis)
			}
			ro.Expiration = eo
		}
		if n := r.NoncurrentVersionExpiration; n.NoncurrentDays != 0 {
			ro.NoncurrentVersionExpiration = &noncurrentExpiryOut{NoncurrentDays: int(n.NoncurrentDays), NewerNoncurrentVersions: n.NewerNoncurrentVersions}
		}
		out.Rules = append(out.Rules, ro)
	}
	return out
}

func filterFromStore(f lifecycle.Filter) *lifecycleFilterOut {
	size := func(v int64) *int64 {
		if v == 0 {
			return nil
		}
		return &v
	}
	switch {
	case !f.And.IsEmpty():
		a := &lifecycleAndOut{ObjectSizeGreaterThan: size(f.And.ObjectSizeGreaterThan), ObjectSizeLessThan: size(f.And.ObjectSizeLessThan)}
		if f.And.Prefix != "" {
			p := f.And.Prefix
			a.Prefix = &p
		}
		for _, t := range f.And.Tags {
			a.Tags = append(a.Tags, s3Tag{Key: t.Key, Value: t.Value})
		}
		return &lifecycleFilterOut{And: a}
	case !f.Tag.IsEmpty():
		return &lifecycleFilterOut{Tag: &s3Tag{Key: f.Tag.Key, Value: f.Tag.Value}}
	case f.ObjectSizeGreaterThan != 0:
		return &lifecycleFilterOut{ObjectSizeGreaterThan: size(f.ObjectSizeGreaterThan)}
	case f.ObjectSizeLessThan != 0:
		return &lifecycleFilterOut{ObjectSizeLessThan: size(f.ObjectSizeLessThan)}
	}
	p := f.Prefix
	return &lifecycleFilterOut{Prefix: &p}
}
