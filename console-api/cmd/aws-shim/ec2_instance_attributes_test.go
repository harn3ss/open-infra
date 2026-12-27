package main

import (
	"context"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/harn3ss/open-infra/console-api/internal/dataplaneauthz"
	"github.com/harn3ss/open-infra/console-api/internal/iam"
	"github.com/harn3ss/open-infra/policyengine"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	dynamicfake "k8s.io/client-go/dynamic/fake"
)

const winID = "i-0aaaaaaaaaaaaaaaa"

// ec2StoppedWindows is a stopped Windows instance with user data.
func ec2StoppedWindows() *unstructured.Unstructured {
	return ec2Obj("VirtualMachine", "s-win", map[string]any{"os": "windows-2022", "running": false, "userData": "<powershell>Write-Output old</powershell>"},
		map[string]any{"instanceId": winID, "powerState": "Stopped"}, nil)
}

func claimUserData(t *testing.T, dyn *dynamicfake.FakeDynamicClient, name string) (string, bool) {
	t.Helper()
	obj, err := dyn.Resource(vmClaimGVR).Namespace(ec2TestNS).Get(t.Context(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get %s: %v", name, err)
	}
	s, found, _ := unstructured.NestedString(obj.Object, "spec", "userData")
	return s, found
}

// roleCheckerFor is a policy store with one policy attached to role.
func roleCheckerFor(role string, stmts ...policyengine.Statement) *dataplaneauthz.Checker {
	return dataplaneauthz.New(func(context.Context) (dataplaneauthz.Snapshot, error) {
		return dataplaneauthz.Snapshot{Docs: []dataplaneauthz.PolicyDoc{{Name: "p", AppliesTo: []string{"Role::" + role}, Statements: stmts}}}, nil
	}, time.Minute)
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// DescribeInstanceAttribute answers EC2's shape: the instance and the attribute's value, user data
// base64-encoded (an instance without any answers an empty userData element).
func TestEC2_DescribeInstanceAttribute(t *testing.T) {
	h, _ := ec2Fixture(t, ec2Web(), ec2StoppedWindows())
	w := ec2Call(h, ec2Alice, url.Values{"Action": {"DescribeInstanceAttribute"}, "InstanceId": {winID}, "Attribute": {"userData"}})
	if w.Code != 200 || !strings.Contains(w.Body.String(), "<instanceId>"+winID+"</instanceId><userData><value>"+b64("<powershell>Write-Output old</powershell>")+"</value></userData>") {
		t.Errorf("userData: %d %s", w.Code, w.Body.String())
	}
	w = ec2Call(h, ec2Alice, url.Values{"Action": {"DescribeInstanceAttribute"}, "InstanceId": {webID}, "Attribute": {"userData"}})
	if w.Code != 200 || !strings.Contains(w.Body.String(), "<userData/>") {
		t.Errorf("no user data: %d %s", w.Code, w.Body.String())
	}
	w = ec2Call(h, ec2Alice, url.Values{"Action": {"DescribeInstanceAttribute"}, "InstanceId": {webID}, "Attribute": {"instanceType"}})
	if w.Code != 200 || !strings.Contains(w.Body.String(), "<instanceType><value>t3.small</value></instanceType>") {
		t.Errorf("instanceType: %d %s", w.Code, w.Body.String())
	}
	for attr, code := range map[string]string{"": "InvalidParameterValue", "colour": "InvalidParameterValue", "kernel": "UnsupportedOperation"} {
		w = ec2Call(h, ec2Alice, url.Values{"Action": {"DescribeInstanceAttribute"}, "InstanceId": {webID}, "Attribute": {attr}})
		if w.Code != 400 || !strings.Contains(w.Body.String(), code) {
			t.Errorf("attribute %q: want %s, got %d %s", attr, code, w.Code, w.Body.String())
		}
	}
	w = ec2Call(h, ec2Alice, url.Values{"Action": {"DescribeInstanceAttribute"}, "InstanceId": {"i-0fffffffffffffff0"}, "Attribute": {"userData"}})
	if w.Code != 400 || !strings.Contains(w.Body.String(), "InvalidInstanceID.NotFound") {
		t.Errorf("unknown instance: %d %s", w.Code, w.Body.String())
	}
}

// ModifyInstanceAttribute sets a stopped instance's user data, decoded, by either wire form: a Windows
// instance's as written, a Linux instance's text as a /bin/sh script; empty user data clears it.
func TestEC2_ModifyInstanceAttributeUserData(t *testing.T) {
	h, dyn := ec2Fixture(t, ec2Stopped(), ec2StoppedWindows())
	ps := "<powershell>Write-Output new</powershell>\n<persist>true</persist>"
	w := ec2Call(h, ec2Alice, url.Values{"Action": {"ModifyInstanceAttribute"}, "InstanceId": {winID}, "UserData.Value": {b64(ps)}})
	if w.Code != 200 || !strings.Contains(w.Body.String(), "<return>true</return>") {
		t.Fatalf("ModifyInstanceAttribute: %d %s", w.Code, w.Body.String())
	}
	if got, _ := claimUserData(t, dyn, "s-win"); got != ps {
		t.Errorf("Windows user data %q, want %q", got, ps)
	}
	w = ec2Call(h, ec2Alice, url.Values{"Action": {"ModifyInstanceAttribute"}, "InstanceId": {"i-0fedcba9876543210"}, "Attribute": {"userData"}, "Value": {b64("echo hi")}})
	if w.Code != 200 {
		t.Fatalf("Attribute=userData: %d %s", w.Code, w.Body.String())
	}
	if got, _ := claimUserData(t, dyn, "s-db"); got != "#!/bin/sh\necho hi" {
		t.Errorf("Linux user data %q", got)
	}
	w = ec2Call(h, ec2Alice, url.Values{"Action": {"ModifyInstanceAttribute"}, "InstanceId": {winID}, "UserData.Value": {""}})
	if w.Code != 200 {
		t.Fatalf("clearing: %d %s", w.Code, w.Body.String())
	}
	if got, found := claimUserData(t, dyn, "s-win"); found {
		t.Errorf("empty user data must clear it, got %q", got)
	}
}

// ModifyInstanceAttribute refuses, changing nothing: a running instance (EC2 changes user data only while
// it is stopped), bad base64, user data over 16 KB, a #cloud-config document on Linux, an attribute other
// than userData, two attributes at once, and DryRun once it would succeed.
func TestEC2_ModifyInstanceAttributeRefusals(t *testing.T) {
	h, dyn := ec2Fixture(t, ec2Web(), ec2Stopped(), ec2StoppedWindows())
	for name, c := range map[string]struct {
		form url.Values
		code string
	}{
		"running":       {url.Values{"InstanceId": {webID}, "UserData.Value": {b64("echo hi")}}, "IncorrectInstanceState"},
		"bad base64":    {url.Values{"InstanceId": {winID}, "UserData.Value": {"not base64!"}}, "InvalidParameterValue"},
		"too big":       {url.Values{"InstanceId": {winID}, "UserData.Value": {b64(strings.Repeat("x", ec2UserDataMax+1))}}, "InvalidParameterValue"},
		"cloud-config":  {url.Values{"InstanceId": {"i-0fedcba9876543210"}, "UserData.Value": {b64("#cloud-config\npackages: [git]")}}, "InvalidParameterValue"},
		"instance type": {url.Values{"InstanceId": {winID}, "InstanceType.Value": {"c5.large"}}, "UnsupportedOperation"},
		"attr type":     {url.Values{"InstanceId": {winID}, "Attribute": {"instanceType"}, "Value": {"c5.large"}}, "UnsupportedOperation"},
		"two at once":   {url.Values{"InstanceId": {winID}, "Attribute": {"userData"}, "UserData.Value": {b64("x")}}, "InvalidParameterValue"},
		"no attribute":  {url.Values{"InstanceId": {winID}}, "InvalidParameterValue"},
		"dry run":       {url.Values{"InstanceId": {winID}, "UserData.Value": {b64("<powershell></powershell>")}, "DryRun": {"true"}}, "DryRunOperation"},
	} {
		c.form.Set("Action", "ModifyInstanceAttribute")
		w := ec2Call(h, ec2Alice, c.form)
		if !strings.Contains(w.Body.String(), "<Code>"+c.code+"</Code>") {
			t.Errorf("%s: want %s, got %d %s", name, c.code, w.Code, w.Body.String())
		}
	}
	for _, a := range dyn.Actions() {
		if a.GetVerb() == "patch" {
			t.Errorf("a refused request must change nothing: %v", a)
		}
	}
}

// Authorization on the named instance: an assumed role's grant on another instance does not change this
// one's user data, nor read it; a grant on it does; a User's Deny refuses it.
func TestEC2_InstanceAttributeAuthorization(t *testing.T) {
	role := iam.Claims{Sub: "assumed-role/ops/s", AssumedRole: "ops"}
	grant := func(resource string) policyengine.Statement {
		return policyengine.Statement{Effect: policyengine.Allow, Actions: []string{"ec2:ModifyInstanceAttribute", "ec2:DescribeInstanceAttribute", "ec2:DescribeInstances"}, Resources: []string{resource}}
	}
	modify := url.Values{"Action": {"ModifyInstanceAttribute"}, "InstanceId": {winID}, "UserData.Value": {b64("<powershell></powershell>")}}
	read := url.Values{"Action": {"DescribeInstanceAttribute"}, "InstanceId": {winID}, "Attribute": {"userData"}}

	h, dyn := ec2Fixture(t, ec2StoppedWindows())
	h.door.authz = roleCheckerFor("ops", grant("Instance::i-0ffffffffffffffff"))
	for _, f := range []url.Values{modify, read} {
		if w := ec2Call(h, role, f); w.Code != 403 || !strings.Contains(w.Body.String(), "UnauthorizedOperation") {
			t.Errorf("%s with a grant on another instance: %d %s", f.Get("Action"), w.Code, w.Body.String())
		}
	}
	for _, a := range dyn.Actions() {
		if a.GetVerb() == "patch" {
			t.Errorf("a refused request must change nothing: %v", a)
		}
	}
	h.door.authz = roleCheckerFor("ops", grant("Instance::"+winID))
	if w := ec2Call(h, role, modify); w.Code != 200 {
		t.Errorf("a grant on the instance must change it: %d %s", w.Code, w.Body.String())
	}

	h, _ = ec2Fixture(t, ec2StoppedWindows())
	h.door.authz = checkerFor(policyengine.Statement{Effect: policyengine.Deny, Actions: []string{"ec2:ModifyInstanceAttribute"}, Resources: []string{"*"}})
	if w := ec2Call(h, iam.Claims{Sub: "tester"}, modify); w.Code != 403 {
		t.Errorf("a User's Deny must refuse ModifyInstanceAttribute: %d %s", w.Code, w.Body.String())
	}
}
