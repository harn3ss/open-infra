// The EC2 front door's instance attributes (ec2.go): DescribeInstanceAttribute and ModifyInstanceAttribute,
// as EC2 answers them.
//
// Each is authorized as ec2:<Action> on Instance::<id> before anything is read. DescribeInstanceAttribute
// answers userData, instanceType and disableApiTermination. ModifyInstanceAttribute changes userData only,
// and only while the instance is stopped (IncorrectInstanceState otherwise, as EC2 requires): it sets the
// claim's spec.userData with the CALLER's own Kubernetes authority (impersonation, as StopInstances does), so
// RBAC decides as well. The new user data is what the instance metadata serves from the next start; it runs
// then as user data runs on AWS: a Windows instance's launch agent runs it again only if it carries
// <persist>true</persist>, and a Linux instance's #! script ran at its first boot. On the wire user data is
// base64-encoded (UserData.Value, or Attribute=userData with Value), as on AWS, and at most 16 KB decoded.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/harn3ss/open-infra/cfn"
	"github.com/harn3ss/open-infra/console-api/internal/iam"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
)

// ec2UserDataMax is EC2's limit on an instance's user data, before base64 encoding.
const ec2UserDataMax = 16384

// ec2InstanceAttributes are the attribute names EC2's DescribeInstanceAttribute and ModifyInstanceAttribute
// know; ec2ServedAttributes are those answered here.
var (
	ec2InstanceAttributes = map[string]bool{"instanceType": true, "kernel": true, "ramdisk": true, "userData": true,
		"disableApiTermination": true, "instanceInitiatedShutdownBehavior": true, "rootDeviceName": true,
		"blockDeviceMapping": true, "productCodes": true, "sourceDestCheck": true, "groupSet": true,
		"ebsOptimized": true, "sriovNetSupport": true, "enaSupport": true, "enclaveOptions": true,
		"disableApiStop": true}
	ec2ServedAttributes = map[string]bool{"userData": true, "instanceType": true, "disableApiTermination": true}
)

func ec2InstanceAttrOp(op string) bool {
	return op == "DescribeInstanceAttribute" || op == "ModifyInstanceAttribute"
}

func (h *ec2Handler) instanceAttrOp(ctx context.Context, w http.ResponseWriter, r *http.Request, claims iam.Claims, op, requestID string) {
	id := r.Form.Get("InstanceId")
	if id == "" {
		writeEC2Error(w, http.StatusBadRequest, "MissingParameter", requestID, "The request must contain the parameter InstanceId")
		return
	}
	if !instanceIDRe.MatchString(id) {
		writeEC2Error(w, http.StatusBadRequest, "InvalidInstanceID.Malformed", requestID, "Invalid id: \""+id+"\"")
		return
	}
	attr, userData, msg := ec2AttrRequest(op, r)
	if msg != "" {
		code := "InvalidParameterValue"
		if strings.HasPrefix(msg, "!") {
			code, msg = "UnsupportedOperation", msg[1:]
		}
		writeEC2Error(w, http.StatusBadRequest, code, requestID, msg)
		return
	}
	// Decided on the instance before anything is read (in legacy the data-plane refinement too).
	if ok, reason := decide(ctx, r, h.door.authz, claims, "ec2:"+op, "Instance", id,
		dataPlaneOnly(ctx, r, h.door.authz, claims, "ec2:"+op, "Instance", id)); !ok {
		h.audit(ctx, op, id, reason)
		writeEC2Error(w, http.StatusForbidden, "UnauthorizedOperation", requestID, "You are not authorized to perform this operation. "+reason)
		return
	}
	all, denied, err := h.instancesForCaller(ctx, claims)
	if err != nil {
		h.readFailed(w, requestID, "instances", denied, err)
		return
	}
	var in *ec2Instance
	for i := range all {
		if all[i].id == id {
			in = &all[i]
		}
	}
	if in == nil {
		writeEC2Error(w, http.StatusBadRequest, "InvalidInstanceID.NotFound", requestID, "The instance ID '"+id+"' does not exist")
		return
	}
	if op == "DescribeInstanceAttribute" {
		if r.Form.Get("DryRun") == "true" {
			writeEC2Error(w, http.StatusPreconditionFailed, "DryRunOperation", requestID, "Request would have succeeded, but DryRun flag is set.")
			return
		}
		writeEC2(w, requestID, op, "<instanceId>"+xesc(id)+"</instanceId>"+ec2AttrXML(attr, in))
		return
	}
	if in.state != "stopped" {
		writeEC2Error(w, http.StatusBadRequest, "IncorrectInstanceState", requestID, "The instance '"+id+"' is not in the 'stopped' state.")
		return
	}
	text, msg := ec2UserDataFor(in, userData)
	if msg != "" {
		writeEC2Error(w, http.StatusBadRequest, "InvalidParameterValue", requestID, msg)
		return
	}
	if r.Form.Get("DryRun") == "true" {
		writeEC2Error(w, http.StatusPreconditionFailed, "DryRunOperation", requestID, "Request would have succeeded, but DryRun flag is set.")
		return
	}
	ap, err := h.door.applierFor(claims)
	if err != nil {
		h.readFailed(w, requestID, "instance", true, err)
		return
	}
	// spec.userData null removes it (a merge patch), as EC2's empty user data clears it.
	var v any = text
	if text == "" {
		v = nil
	}
	patch, _ := json.Marshal(map[string]any{"spec": map[string]any{"userData": v}})
	_, err = ap.caller.Resource(vmClaimGVR).Namespace(h.accountNS(ctx)).Patch(ctx, in.claim.GetName(), types.MergePatchType, patch, metav1.PatchOptions{})
	switch {
	case err == nil:
		writeEC2(w, requestID, op, "<return>true</return>")
	case apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err):
		h.audit(ctx, op, id, err.Error())
		writeEC2Error(w, http.StatusForbidden, "UnauthorizedOperation", requestID, "You are not authorized to perform this operation. "+err.Error())
	case apierrors.IsNotFound(err):
		writeEC2Error(w, http.StatusBadRequest, "InvalidInstanceID.NotFound", requestID, "The instance ID '"+id+"' does not exist")
	default:
		if h.logger != nil {
			h.logger.Warn("ec2: ModifyInstanceAttribute failed", "instance", id, "error", err.Error())
		}
		writeEC2Error(w, http.StatusServiceUnavailable, "Unavailable", requestID, "The instance "+id+" could not be changed; retry.")
	}
}

// ec2AttrRequest reads which attribute a request names and, for ModifyInstanceAttribute, the user data it
// sets (decoded). msg is the error to answer ("" for none); one starting with "!" is UnsupportedOperation.
func ec2AttrRequest(op string, r *http.Request) (attr string, userData []byte, msg string) {
	attr = r.Form.Get("Attribute")
	if op == "DescribeInstanceAttribute" {
		switch {
		case attr == "":
			return "", nil, "The request must contain the parameter Attribute"
		case !ec2InstanceAttributes[attr]:
			return "", nil, "Value (" + attr + ") for parameter attribute is invalid. Unknown attribute."
		case !ec2ServedAttributes[attr]:
			return "", nil, "!The attribute " + attr + " is not served here (served: disableApiTermination, instanceType, userData)."
		}
		return attr, nil, ""
	}
	value, named := r.Form.Get("Value"), attr != ""
	if ud, ok := r.Form["UserData.Value"]; ok {
		if named {
			return "", nil, "Only one attribute can be modified at a time."
		}
		attr, value = "userData", strings.Join(ud, "")
	}
	for k := range r.Form {
		if k != "UserData.Value" && strings.HasSuffix(k, ".Value") || strings.HasPrefix(k, "GroupId.") || strings.HasPrefix(k, "BlockDeviceMapping.") {
			return "", nil, "!Only the userData attribute can be modified here."
		}
	}
	switch {
	case attr == "":
		return "", nil, "The request must contain the parameter Attribute"
	case !ec2InstanceAttributes[attr]:
		return "", nil, "Value (" + attr + ") for parameter attribute is invalid. Unknown attribute."
	case attr != "userData":
		return "", nil, "!Only the userData attribute can be modified here."
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil {
		return "", nil, "Invalid BASE64 encoding of user data."
	}
	if len(dec) > ec2UserDataMax {
		return "", nil, "User data is limited to " + strconv.Itoa(ec2UserDataMax) + " bytes"
	}
	return attr, dec, ""
}

// ec2UserDataFor is the claim's spec.userData for new user data, as a stack's UserData becomes it
// (cfn/translate.go): a Windows instance's as written; a Linux instance's #! script as written and other text
// run by /bin/sh, while a #cloud-config document is refused (it cannot be merged with the base cloud-init).
func ec2UserDataFor(in *ec2Instance, ud []byte) (string, string) {
	if len(ud) == 0 {
		return "", ""
	}
	if in.windows {
		return string(ud), ""
	}
	s := strings.TrimSpace(string(ud))
	switch {
	case strings.HasPrefix(s, "#cloud-config"):
		return "", "A #cloud-config document is not applied on open-infra (it cannot be merged with the instance's base configuration); supply a #! script."
	case strings.HasPrefix(s, "#!"):
		return s, ""
	}
	return "#!/bin/sh\n" + s, ""
}

// ec2AttrXML is DescribeInstanceAttribute's element for attr.
func ec2AttrXML(attr string, in *ec2Instance) string {
	switch attr {
	case "userData":
		ud, _, _ := unstructured.NestedString(in.claim.Object, "spec", "userData")
		if ud == "" {
			return "<userData/>"
		}
		return "<userData><value>" + base64.StdEncoding.EncodeToString([]byte(ud)) + "</value></userData>"
	case "instanceType":
		return "<instanceType><value>" + xesc(in.instanceType) + "</value></instanceType>"
	case "disableApiTermination":
		return "<disableApiTermination><value>" + strconv.FormatBool(cfn.ParseAWSView(in.claim.GetAnnotations()).DisableApiTermination) + "</value></disableApiTermination>"
	}
	return ""
}
