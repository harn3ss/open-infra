// The Network Firewall front door (network-firewall, JSON 1.0, X-Amz-Target NetworkFirewall_20201112.<Op>):
// stateful rule groups (domain lists and standard stateful rules), firewall policies and firewalls, in
// AWS's shapes, with each document checked by the engine that runs it (internal/netfirewall).
//
// A firewall carries the traffic of its VPC's subnets whose route table sends it to the firewall's endpoint
// (EC2 CreateRoute with VpcEndpointId, network_firewall_routes.go). The data plane (nfwDataplane) runs an
// engine per firewall and points those routes at it; a firewall's status (PROVISIONING until its engine
// runs, READY after) and its configuration sync state (IN_SYNC once its engine runs the current policy)
// are what the data plane last saw.
//
// What is served: CreateRuleGroup, DescribeRuleGroup, UpdateRuleGroup, DeleteRuleGroup, ListRuleGroups;
// CreateFirewallPolicy, DescribeFirewallPolicy, UpdateFirewallPolicy, DeleteFirewallPolicy,
// ListFirewallPolicies; CreateFirewall, DescribeFirewall, DeleteFirewall, ListFirewalls,
// AssociateFirewallPolicy, UpdateFirewallDeleteProtection. Firewalls are in the account's default VPC.
// Authorization is network-firewall:<Action> on the resource's ARN (decide), Resource "*" for a list.
package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"k8s.io/client-go/kubernetes"

	"github.com/harn3ss/open-infra/console-api/internal/awserr"
	"github.com/harn3ss/open-infra/console-api/internal/dataplaneauthz"
	"github.com/harn3ss/open-infra/console-api/internal/iam"
	"github.com/harn3ss/open-infra/console-api/internal/netfirewall"
)

// A member account's rule groups, policies and firewalls are its own.
func init() { accountScopedServices["network-firewall"] = true }

const (
	nfwContentType  = "application/x-amz-json-1.0"
	nfwTargetPrefix = "NetworkFirewall_20201112."
	// nfwVPCCIDR is a default VPC's CIDR block, HOME_NET when a policy and its groups define none.
	nfwVPCCIDR = "172.31.0.0/16"
	// nfwFirewallsPerAccount is AWS's default quota of firewalls per account and Region.
	nfwFirewallsPerAccount = 5
)

type nfwHandler struct {
	cs      kubernetes.Interface
	authzNS string
	account string
	region  string
	store   *nfwStore
	authz   *dataplaneauthz.Checker
	ec2     *ec2Handler   // the account's default VPC
	dp      *nfwDataplane // nil: no data plane (firewalls stay PROVISIONING)
	logger  *slog.Logger
}

func newNFWHandler(cs kubernetes.Interface, authzNS, account, region string, store *nfwStore, logger *slog.Logger) *nfwHandler {
	if region == "" {
		region = "us-east-1"
	}
	return &nfwHandler{cs: cs, authzNS: authzNS, account: account, region: region, store: store, logger: logger}
}

func writeNFWError(w http.ResponseWriter, status int, code, requestID, message string) {
	w.Header().Set("Content-Type", nfwContentType)
	w.Header().Set("x-amzn-RequestId", requestID)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"__type": code, "Message": awserr.Clean(message)})
}

func writeNFWJSON(w http.ResponseWriter, requestID string, obj any) {
	w.Header().Set("Content-Type", nfwContentType)
	w.Header().Set("x-amzn-RequestId", requestID)
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(obj)
}

func (h *nfwHandler) authFailure(w http.ResponseWriter, r *http.Request, requestID string) {
	writeNFWError(w, authStatus(r, http.StatusForbidden), authCode(r, "InvalidSignatureException"), requestID,
		authMessage(r, "The request signature we calculated does not match the signature you provided."))
}

func (h *nfwHandler) fail(w http.ResponseWriter, requestID string, err error) {
	if e, ok := err.(*nfwErr); ok {
		writeNFWError(w, http.StatusBadRequest, e.Code, requestID, e.Message)
		return
	}
	if e, ok := err.(*netfirewall.InvalidRequest); ok {
		writeNFWError(w, http.StatusBadRequest, "InvalidRequestException", requestID, e.Msg)
		return
	}
	h.logger.Error("network-firewall backend error", "error", err.Error())
	writeNFWError(w, http.StatusInternalServerError, "InternalServerError", requestID, "We encountered an internal error. Try again in a few minutes.")
}

// nfwOps are the operations served and the coarse verb of each one's legacy check.
var nfwOps = map[string]string{
	"DescribeRuleGroup": "get", "ListRuleGroups": "get", "DescribeFirewallPolicy": "get", "ListFirewallPolicies": "get",
	"DescribeFirewall": "get", "ListFirewalls": "get",
	"CreateRuleGroup": "create", "UpdateRuleGroup": "create", "CreateFirewallPolicy": "create", "UpdateFirewallPolicy": "create",
	"CreateFirewall": "create", "AssociateFirewallPolicy": "create", "UpdateFirewallDeleteProtection": "create",
	"DeleteRuleGroup": "delete", "DeleteFirewallPolicy": "delete", "DeleteFirewall": "delete",
}

func (h *nfwHandler) serve(w http.ResponseWriter, r *http.Request, claims iam.Claims, requestID string) {
	op := opFromTarget(r.Header.Get("X-Amz-Target"))
	if op == "" {
		writeNFWError(w, http.StatusBadRequest, "InvalidRequestException", requestID, "no X-Amz-Target (expected "+nfwTargetPrefix+"<Op>).")
		return
	}
	verb, known := nfwOps[op]
	if !known {
		writeNFWError(w, http.StatusBadRequest, "UnsupportedOperationException", requestID,
			"Network Firewall "+op+" is not supported here (stateful rule groups, firewall policies and firewalls are).")
		return
	}
	if h.store == nil {
		writeNFWError(w, http.StatusServiceUnavailable, "InternalServerError", requestID, "the Network Firewall data layer is not configured on this endpoint")
		return
	}
	body := readJSONBody(r)
	ctx := withPrincipal(r.Context(), claims.PrincipalType()+"::"+claims.PrincipalID())
	resType, resID := nfwResourceOf(op, body)
	action := "network-firewall:" + op
	if ok, reason := decide(ctx, r, h.authz, claims, action, resType, resID,
		coarseThenDataPlane(ctx, r, h.cs, h.authz, claims, verb, "openinfra.dev", "applications", h.authzNS, resID, action, resType, resID)); !ok {
		h.logger.InfoContext(ctx, "network-firewall audit", "service", "network-firewall", "op", op, "decision", "deny",
			"principal", principalFromCtx(ctx), "resource", typedResource(resType, resID), "reason", reason)
		writeNFWError(w, http.StatusBadRequest, "AccessDeniedException", requestID, reason)
		return
	}
	// A firewall is decided on the policy it runs too.
	if op == "CreateFirewall" || op == "AssociateFirewallPolicy" {
		if _, policy, ok := nfwARNName(nfwStr(body, "FirewallPolicyArn")); ok {
			if ok, reason := decide(ctx, r, h.authz, claims, action, "FirewallPolicy", policy,
				dataPlaneOnly(ctx, r, h.authz, claims, action, "FirewallPolicy", policy)); !ok {
				writeNFWError(w, http.StatusBadRequest, "AccessDeniedException", requestID, reason)
				return
			}
		}
	}
	var out any
	var err error
	switch op {
	case "CreateRuleGroup":
		out, err = h.createRuleGroup(ctx, body)
	case "DescribeRuleGroup":
		out, err = h.describeRuleGroup(ctx, body)
	case "UpdateRuleGroup":
		out, err = h.updateRuleGroup(ctx, body)
	case "DeleteRuleGroup":
		out, err = h.deleteRuleGroup(ctx, body)
	case "ListRuleGroups":
		out, err = h.list(ctx, body, nfwKindRuleGroup, "RuleGroups")
	case "CreateFirewallPolicy":
		out, err = h.createPolicy(ctx, body)
	case "DescribeFirewallPolicy":
		out, err = h.describePolicy(ctx, body)
	case "UpdateFirewallPolicy":
		out, err = h.updatePolicy(ctx, body)
	case "DeleteFirewallPolicy":
		out, err = h.deletePolicy(ctx, body)
	case "ListFirewallPolicies":
		out, err = h.list(ctx, body, nfwKindPolicy, "FirewallPolicies")
	case "CreateFirewall":
		out, err = h.createFirewall(ctx, body)
	case "DescribeFirewall":
		out, err = h.describeFirewall(ctx, body)
	case "DeleteFirewall":
		out, err = h.deleteFirewall(ctx, body)
	case "ListFirewalls":
		out, err = h.list(ctx, body, nfwKindFirewall, "Firewalls")
	case "AssociateFirewallPolicy":
		out, err = h.associatePolicy(ctx, body)
	case "UpdateFirewallDeleteProtection":
		out, err = h.updateDeleteProtection(ctx, body)
	}
	if err != nil {
		h.fail(w, requestID, err)
		return
	}
	if verb != "get" && h.dp != nil {
		h.dp.kick()
	}
	writeNFWJSON(w, requestID, out)
}

// nfwResourceOf is the resource an operation is authorized on: its IAM resource type and name ("" for
// Resource "*").
func nfwResourceOf(op string, body map[string]any) (string, string) {
	named := func(nameKey, arnKey string) string {
		if n := nfwStr(body, nameKey); n != "" {
			return n
		}
		_, n, _ := nfwARNName(nfwStr(body, arnKey))
		return n
	}
	switch op {
	case "ListRuleGroups":
		return "StatefulRuleGroup", ""
	case "CreateRuleGroup", "DescribeRuleGroup", "UpdateRuleGroup", "DeleteRuleGroup":
		return "StatefulRuleGroup", named("RuleGroupName", "RuleGroupArn")
	case "ListFirewallPolicies":
		return "FirewallPolicy", ""
	case "CreateFirewallPolicy", "DescribeFirewallPolicy", "UpdateFirewallPolicy", "DeleteFirewallPolicy":
		return "FirewallPolicy", named("FirewallPolicyName", "FirewallPolicyArn")
	case "ListFirewalls":
		return "Firewall", ""
	}
	return "Firewall", named("FirewallName", "FirewallArn")
}

// nfwARNTypes are the ARN resource types served, and the IAM resource type of each.
var nfwARNTypes = map[string]string{"stateful-rulegroup": "StatefulRuleGroup", "firewall-policy": "FirewallPolicy", "firewall": "Firewall"}

// nfwARNName is the IAM resource type and name an ARN names.
func nfwARNName(arn string) (string, string, bool) {
	p := strings.SplitN(arn, ":", 6)
	if len(p) != 6 || p[0] != "arn" || p[2] != "network-firewall" {
		return "", "", false
	}
	typ, name, ok := strings.Cut(p[5], "/")
	if !ok || name == "" || strings.Contains(name, "/") || nfwARNTypes[typ] == "" {
		return "", "", false
	}
	return nfwARNTypes[typ], name, true
}

func nfwStr(body map[string]any, k string) string {
	s, _ := body[k].(string)
	return s
}

func nfwBool(body map[string]any, k string) bool {
	b, _ := body[k].(bool)
	return b
}

// nfwDecode reads body[k] into v (a document in the API's shape).
func nfwDecode(body map[string]any, k string, v any) error {
	raw, ok := body[k]
	if !ok || raw == nil {
		return nfwInvalid(k + " is required")
	}
	b, _ := json.Marshal(raw)
	if err := json.Unmarshal(b, v); err != nil {
		return nfwInvalid(k + " is not in the expected shape: " + err.Error())
	}
	return nil
}

func nfwTags(body map[string]any) []nfwTag {
	var tags []nfwTag
	if raw, ok := body["Tags"]; ok {
		b, _ := json.Marshal(raw)
		_ = json.Unmarshal(b, &tags)
	}
	return tags
}

var nfwNameRE = regexp.MustCompile(`^[a-zA-Z0-9-]{1,128}$`)

func (h *nfwHandler) owner(ctx context.Context) string {
	if isMemberRequest(ctx) {
		return callerAccount(ctx)
	}
	return h.account
}

func (h *nfwHandler) arn(ctx context.Context, typ, name string) string {
	return "arn:aws:network-firewall:" + h.region + ":" + h.owner(ctx) + ":" + typ + "/" + name
}

var nfwEncryption = map[string]string{"KeyId": "AWS_OWNED_KMS_KEY", "Type": "AWS_OWNED_KMS_KEY"}

// lookup finds a resource by the name or ARN the request gives (ResourceNotFoundException when neither
// names one of the account's).
func (h *nfwHandler) lookup(ctx context.Context, body map[string]any, kind, nameKey, arnKey string) (*nfwResource, error) {
	name, arn := nfwStr(body, nameKey), nfwStr(body, arnKey)
	if name == "" && arn == "" {
		return nil, nfwInvalid("either " + nameKey + " or " + arnKey + " is required")
	}
	res, err := h.store.get(ctx, h.owner(ctx), kind, name, arn)
	if err != nil {
		return nil, err
	}
	if res == nil {
		label := name
		if label == "" {
			label = arn
		}
		return nil, nfwNotFound(map[string]string{nfwKindRuleGroup: "Rule group", nfwKindPolicy: "Firewall policy", nfwKindFirewall: "Firewall"}[kind] + " " + label + " was not found.")
	}
	return res, nil
}

// ---- rule groups ----

func (h *nfwHandler) ruleGroupResponse(ctx context.Context, r *nfwResource, status string) map[string]any {
	n, _ := h.store.policiesUsing(ctx, r.Owner, r.ARN)
	return map[string]any{
		"RuleGroupArn": r.ARN, "RuleGroupName": r.Name, "RuleGroupId": r.ID, "Description": r.Description, "Type": r.Type,
		"Capacity": r.Capacity, "ConsumedCapacity": r.Consumed, "RuleGroupStatus": status, "Tags": nonNilTags(r.Tags),
		"NumberOfAssociations": n, "EncryptionConfiguration": nfwEncryption, "LastModifiedTime": epoch(r.Modified),
	}
}

func nonNilTags(t []nfwTag) []nfwTag {
	if t == nil {
		return []nfwTag{}
	}
	return t
}

func ruleGroupDoc(body map[string]any) (*netfirewall.RuleGroup, error) {
	if s := nfwStr(body, "Rules"); s != "" {
		return nil, nfwInvalid("Suricata rule strings (Rules) are not supported: give RuleGroup with RulesSourceList or StatefulRules")
	}
	var g netfirewall.RuleGroup
	if err := nfwDecode(body, "RuleGroup", &g); err != nil {
		return nil, err
	}
	return &g, nil
}

func nfwCapacity(body map[string]any) int {
	switch v := body["Capacity"].(type) {
	case float64:
		return int(v)
	case json.Number:
		n, _ := v.Int64()
		return int(n)
	}
	return 0
}

func (h *nfwHandler) createRuleGroup(ctx context.Context, body map[string]any) (any, error) {
	name := nfwStr(body, "RuleGroupName")
	if !nfwNameRE.MatchString(name) {
		return nil, nfwInvalid("RuleGroupName must be 1 to 128 letters, digits and hyphens")
	}
	g, err := ruleGroupDoc(body)
	if err != nil {
		return nil, err
	}
	typ, capacity := nfwStr(body, "Type"), nfwCapacity(body)
	consumed, err := netfirewall.ValidateRuleGroup(g, typ, capacity)
	if err != nil {
		return nil, err
	}
	doc, _ := json.Marshal(g)
	now := time.Now().UTC()
	res := &nfwResource{Owner: h.owner(ctx), Kind: nfwKindRuleGroup, Name: name, ID: uuid.NewString(), ARN: h.arn(ctx, "stateful-rulegroup", name),
		Description: nfwStr(body, "Description"), UpdateToken: uuid.NewString(), Doc: doc, Tags: nfwTags(body), Type: typ,
		Capacity: capacity, Consumed: consumed, Created: now, Modified: now}
	if !nfwBool(body, "DryRun") {
		if err := h.store.create(ctx, res); err != nil {
			return nil, err
		}
	}
	return map[string]any{"UpdateToken": res.UpdateToken, "RuleGroupResponse": h.ruleGroupResponse(ctx, res, "ACTIVE")}, nil
}

func (h *nfwHandler) describeRuleGroup(ctx context.Context, body map[string]any) (any, error) {
	res, err := h.lookup(ctx, body, nfwKindRuleGroup, "RuleGroupName", "RuleGroupArn")
	if err != nil {
		return nil, err
	}
	if t := nfwStr(body, "Type"); t != "" && t != res.Type {
		return nil, nfwNotFound("Rule group " + res.Name + " of type " + t + " was not found.")
	}
	return map[string]any{"UpdateToken": res.UpdateToken, "RuleGroup": json.RawMessage(res.Doc), "RuleGroupResponse": h.ruleGroupResponse(ctx, res, "ACTIVE")}, nil
}

func (h *nfwHandler) updateRuleGroup(ctx context.Context, body map[string]any) (any, error) {
	res, err := h.lookup(ctx, body, nfwKindRuleGroup, "RuleGroupName", "RuleGroupArn")
	if err != nil {
		return nil, err
	}
	token := nfwStr(body, "UpdateToken")
	if token == "" {
		return nil, nfwInvalid("UpdateToken is required")
	}
	g, err := ruleGroupDoc(body)
	if err != nil {
		return nil, err
	}
	consumed, err := netfirewall.ValidateRuleGroup(g, res.Type, res.Capacity)
	if err != nil {
		return nil, err
	}
	// The policies that run the group must still compile with it.
	if err := h.checkPoliciesWith(ctx, res.ARN, g); err != nil {
		return nil, err
	}
	doc, _ := json.Marshal(g)
	next := *res
	next.Doc, next.Consumed, next.UpdateToken, next.Modified = doc, consumed, uuid.NewString(), time.Now().UTC()
	if _, ok := body["Description"]; ok {
		next.Description = nfwStr(body, "Description")
	}
	if !nfwBool(body, "DryRun") {
		if err := h.store.update(ctx, &next, token); err != nil {
			return nil, err
		}
	}
	return map[string]any{"UpdateToken": next.UpdateToken, "RuleGroupResponse": h.ruleGroupResponse(ctx, &next, "ACTIVE")}, nil
}

func (h *nfwHandler) deleteRuleGroup(ctx context.Context, body map[string]any) (any, error) {
	res, err := h.lookup(ctx, body, nfwKindRuleGroup, "RuleGroupName", "RuleGroupArn")
	if err != nil {
		return nil, err
	}
	if n, err := h.store.policiesUsing(ctx, res.Owner, res.ARN); err != nil {
		return nil, err
	} else if n > 0 {
		return nil, nfwInvalidOp("Unable to delete the object because it is still in use: remove rule group " + res.Name + " from the firewall policies that reference it first.")
	}
	if err := h.store.remove(ctx, res.Owner, res.Kind, res.Name); err != nil {
		return nil, err
	}
	return map[string]any{"RuleGroupResponse": h.ruleGroupResponse(ctx, res, "DELETING")}, nil
}

// checkPoliciesWith compiles each of the account's policies that reference a rule group with the group's
// new document in place.
func (h *nfwHandler) checkPoliciesWith(ctx context.Context, groupARN string, g *netfirewall.RuleGroup) error {
	policies, err := h.store.list(ctx, h.owner(ctx), nfwKindPolicy)
	if err != nil {
		return err
	}
	for _, p := range policies {
		var doc netfirewall.FirewallPolicy
		if json.Unmarshal(p.Doc, &doc) != nil {
			continue
		}
		uses := false
		for _, ref := range doc.StatefulRuleGroupReferences {
			uses = uses || ref.ResourceArn == groupARN
		}
		if !uses {
			continue
		}
		groups, err := h.groupsOf(ctx, &doc)
		if err != nil {
			return err
		}
		groups[groupARN] = g
		if _, err := netfirewall.Compile("", &doc, groups, nfwVPCCIDR, nil); err != nil {
			return nfwInvalid("firewall policy " + p.Name + " uses this rule group and would no longer be valid: " + err.Error())
		}
	}
	return nil
}

// groupsOf reads the rule groups a policy references (InvalidRequestException for one the account does
// not have).
func (h *nfwHandler) groupsOf(ctx context.Context, p *netfirewall.FirewallPolicy) (map[string]*netfirewall.RuleGroup, error) {
	out := map[string]*netfirewall.RuleGroup{}
	for _, ref := range p.StatefulRuleGroupReferences {
		res, err := h.store.get(ctx, h.owner(ctx), nfwKindRuleGroup, "", ref.ResourceArn)
		if err != nil {
			return nil, err
		}
		if res == nil {
			return nil, nfwInvalid("rule group " + ref.ResourceArn + " was not found: a policy can reference only its account's stateful rule groups")
		}
		var g netfirewall.RuleGroup
		if err := json.Unmarshal(res.Doc, &g); err != nil {
			return nil, err
		}
		out[ref.ResourceArn] = &g
	}
	return out, nil
}

// ---- firewall policies ----

func (h *nfwHandler) policyResponse(ctx context.Context, r *nfwResource, status string) map[string]any {
	n, _ := h.store.firewallsUsing(ctx, r.Owner, r.ARN)
	consumed := 0
	var doc netfirewall.FirewallPolicy
	if json.Unmarshal(r.Doc, &doc) == nil {
		for _, ref := range doc.StatefulRuleGroupReferences {
			if g, _ := h.store.get(ctx, r.Owner, nfwKindRuleGroup, "", ref.ResourceArn); g != nil {
				consumed += g.Capacity
			}
		}
	}
	return map[string]any{
		"FirewallPolicyName": r.Name, "FirewallPolicyArn": r.ARN, "FirewallPolicyId": r.ID, "Description": r.Description,
		"FirewallPolicyStatus": status, "Tags": nonNilTags(r.Tags), "ConsumedStatelessRuleCapacity": 0, "ConsumedStatefulRuleCapacity": consumed,
		"NumberOfAssociations": n, "EncryptionConfiguration": nfwEncryption, "LastModifiedTime": epoch(r.Modified),
	}
}

func (h *nfwHandler) policyDoc(ctx context.Context, body map[string]any) (*netfirewall.FirewallPolicy, []byte, error) {
	var p netfirewall.FirewallPolicy
	if err := nfwDecode(body, "FirewallPolicy", &p); err != nil {
		return nil, nil, err
	}
	groups, err := h.groupsOf(ctx, &p)
	if err != nil {
		return nil, nil, err
	}
	if _, err := netfirewall.Compile("", &p, groups, nfwVPCCIDR, nil); err != nil {
		return nil, nil, err
	}
	doc, _ := json.Marshal(p)
	return &p, doc, nil
}

func (h *nfwHandler) createPolicy(ctx context.Context, body map[string]any) (any, error) {
	name := nfwStr(body, "FirewallPolicyName")
	if !nfwNameRE.MatchString(name) {
		return nil, nfwInvalid("FirewallPolicyName must be 1 to 128 letters, digits and hyphens")
	}
	_, doc, err := h.policyDoc(ctx, body)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	res := &nfwResource{Owner: h.owner(ctx), Kind: nfwKindPolicy, Name: name, ID: uuid.NewString(), ARN: h.arn(ctx, "firewall-policy", name),
		Description: nfwStr(body, "Description"), UpdateToken: uuid.NewString(), Doc: doc, Tags: nfwTags(body), Created: now, Modified: now}
	if !nfwBool(body, "DryRun") {
		if err := h.store.create(ctx, res); err != nil {
			return nil, err
		}
	}
	return map[string]any{"UpdateToken": res.UpdateToken, "FirewallPolicyResponse": h.policyResponse(ctx, res, "ACTIVE")}, nil
}

func (h *nfwHandler) describePolicy(ctx context.Context, body map[string]any) (any, error) {
	res, err := h.lookup(ctx, body, nfwKindPolicy, "FirewallPolicyName", "FirewallPolicyArn")
	if err != nil {
		return nil, err
	}
	return map[string]any{"UpdateToken": res.UpdateToken, "FirewallPolicy": json.RawMessage(res.Doc), "FirewallPolicyResponse": h.policyResponse(ctx, res, "ACTIVE")}, nil
}

func (h *nfwHandler) updatePolicy(ctx context.Context, body map[string]any) (any, error) {
	res, err := h.lookup(ctx, body, nfwKindPolicy, "FirewallPolicyName", "FirewallPolicyArn")
	if err != nil {
		return nil, err
	}
	token := nfwStr(body, "UpdateToken")
	if token == "" {
		return nil, nfwInvalid("UpdateToken is required")
	}
	_, doc, err := h.policyDoc(ctx, body)
	if err != nil {
		return nil, err
	}
	next := *res
	next.Doc, next.UpdateToken, next.Modified = doc, uuid.NewString(), time.Now().UTC()
	if _, ok := body["Description"]; ok {
		next.Description = nfwStr(body, "Description")
	}
	if !nfwBool(body, "DryRun") {
		if err := h.store.update(ctx, &next, token); err != nil {
			return nil, err
		}
	}
	return map[string]any{"UpdateToken": next.UpdateToken, "FirewallPolicyResponse": h.policyResponse(ctx, &next, "ACTIVE")}, nil
}

func (h *nfwHandler) deletePolicy(ctx context.Context, body map[string]any) (any, error) {
	res, err := h.lookup(ctx, body, nfwKindPolicy, "FirewallPolicyName", "FirewallPolicyArn")
	if err != nil {
		return nil, err
	}
	if n, err := h.store.firewallsUsing(ctx, res.Owner, res.ARN); err != nil {
		return nil, err
	} else if n > 0 {
		return nil, nfwInvalidOp("Unable to delete the object because it is still in use: firewall policy " + res.Name + " is associated with a firewall.")
	}
	if err := h.store.remove(ctx, res.Owner, res.Kind, res.Name); err != nil {
		return nil, err
	}
	return map[string]any{"FirewallPolicyResponse": h.policyResponse(ctx, res, "DELETING")}, nil
}

// ---- firewalls ----

func nfwEndpointID(owner, firewallID string) string {
	return shortHashID("vpce-", "network-firewall/"+owner+"/"+firewallID, 17)
}

func (h *nfwHandler) firewallBody(r *nfwResource, status string) (map[string]any, map[string]any) {
	var doc nfwFirewallDoc
	_ = json.Unmarshal(r.Doc, &doc)
	fw := map[string]any{
		"FirewallName": r.Name, "FirewallArn": r.ARN, "FirewallId": r.ID, "FirewallPolicyArn": doc.FirewallPolicyArn, "VpcId": doc.VpcId,
		"SubnetMappings": doc.SubnetMappings, "DeleteProtection": doc.DeleteProtection, "SubnetChangeProtection": doc.SubnetChangeProtection,
		"FirewallPolicyChangeProtection": doc.FirewallPolicyChangeProtection, "Description": r.Description, "Tags": nonNilTags(r.Tags),
		"EncryptionConfiguration": nfwEncryption,
	}
	if status == "" {
		status = "PROVISIONING"
		if r.Status == "READY" {
			status = "READY"
		}
	}
	attach, sync := "CREATING", "PENDING"
	if r.Status == "READY" {
		attach = "READY"
	}
	if r.SyncStatus == "IN_SYNC" {
		sync = "IN_SYNC"
	}
	if status == "DELETING" {
		attach = "DELETING"
	}
	subnet := ""
	if len(doc.SubnetMappings) > 0 {
		subnet = doc.SubnetMappings[0].SubnetId
	}
	st := map[string]any{
		"Status": status, "ConfigurationSyncStateSummary": sync,
		"SyncStates": map[string]any{doc.AvailabilityZone: map[string]any{
			"Attachment": map[string]any{"SubnetId": subnet, "EndpointId": doc.EndpointId, "Status": attach},
			"Config":     map[string]any{doc.FirewallPolicyArn: map[string]any{"SyncStatus": sync}},
		}},
	}
	return fw, st
}

func (h *nfwHandler) createFirewall(ctx context.Context, body map[string]any) (any, error) {
	name := nfwStr(body, "FirewallName")
	if !nfwNameRE.MatchString(name) {
		return nil, nfwInvalid("FirewallName must be 1 to 128 letters, digits and hyphens")
	}
	owner := h.owner(ctx)
	policyARN := nfwStr(body, "FirewallPolicyArn")
	if p, err := h.store.get(ctx, owner, nfwKindPolicy, "", policyARN); err != nil {
		return nil, err
	} else if p == nil {
		return nil, nfwInvalid("firewall policy " + policyARN + " was not found")
	}
	var d *defaultVPC
	if h.ec2 != nil {
		d = h.ec2.defaultVPCOf(ctx)
	}
	if d == nil {
		return nil, nfwInvalid("the account has no default VPC: a firewall is created in the account's default VPC")
	}
	if vpc := nfwStr(body, "VpcId"); vpc != d.vpcID() {
		return nil, nfwInvalid("VpcId " + vpc + " is not supported: a firewall is created in the account's default VPC (" + d.vpcID() + ")")
	}
	var mappings []nfwSubnetMapping
	if err := nfwDecode(body, "SubnetMappings", &mappings); err != nil {
		return nil, err
	}
	if len(mappings) != 1 {
		return nil, nfwInvalid("SubnetMappings must name exactly one subnet: the default VPC has one Availability Zone")
	}
	if s := mappings[0].SubnetId; s != d.subnetID() && (d.public == "" || s != d.publicSubnetID()) {
		return nil, nfwInvalid("subnet " + s + " is not a subnet of " + d.vpcID())
	}
	existing, err := h.store.list(ctx, owner, nfwKindFirewall)
	if err != nil {
		return nil, err
	}
	if len(existing) >= nfwFirewallsPerAccount {
		return nil, &nfwErr{"LimitExceededException", "The account already has the most firewalls it can have in this Region (5)."}
	}
	id := uuid.NewString()
	doc, _ := json.Marshal(nfwFirewallDoc{FirewallPolicyArn: policyARN, VpcId: d.vpcID(), SubnetMappings: mappings,
		DeleteProtection: nfwBool(body, "DeleteProtection"), SubnetChangeProtection: nfwBool(body, "SubnetChangeProtection"),
		FirewallPolicyChangeProtection: nfwBool(body, "FirewallPolicyChangeProtection"),
		EndpointId:                     nfwEndpointID(owner, id), AvailabilityZone: h.ec2.zone(), SubnetCidr: d.cidr})
	now := time.Now().UTC()
	res := &nfwResource{Owner: owner, Kind: nfwKindFirewall, Name: name, ID: id, ARN: h.arn(ctx, "firewall", name),
		Description: nfwStr(body, "Description"), UpdateToken: uuid.NewString(), Doc: doc, Tags: nfwTags(body),
		Status: "PROVISIONING", SyncStatus: "PENDING", Created: now, Modified: now}
	if err := h.store.create(ctx, res); err != nil {
		return nil, err
	}
	fw, st := h.firewallBody(res, "")
	return map[string]any{"Firewall": fw, "FirewallStatus": st}, nil
}

func (h *nfwHandler) describeFirewall(ctx context.Context, body map[string]any) (any, error) {
	res, err := h.lookup(ctx, body, nfwKindFirewall, "FirewallName", "FirewallArn")
	if err != nil {
		return nil, err
	}
	fw, st := h.firewallBody(res, "")
	return map[string]any{"UpdateToken": res.UpdateToken, "Firewall": fw, "FirewallStatus": st}, nil
}

func (h *nfwHandler) deleteFirewall(ctx context.Context, body map[string]any) (any, error) {
	res, err := h.lookup(ctx, body, nfwKindFirewall, "FirewallName", "FirewallArn")
	if err != nil {
		return nil, err
	}
	var doc nfwFirewallDoc
	_ = json.Unmarshal(res.Doc, &doc)
	if doc.DeleteProtection {
		return nil, nfwInvalidOp("Firewall " + res.Name + " has delete protection enabled: turn it off with UpdateFirewallDeleteProtection first.")
	}
	if err := h.store.remove(ctx, res.Owner, res.Kind, res.Name); err != nil {
		return nil, err
	}
	fw, st := h.firewallBody(res, "DELETING")
	return map[string]any{"Firewall": fw, "FirewallStatus": st}, nil
}

// updateFirewallDoc applies change to a firewall's doc under its update token.
func (h *nfwHandler) updateFirewallDoc(ctx context.Context, body map[string]any, change func(*nfwFirewallDoc) error) (*nfwResource, *nfwFirewallDoc, error) {
	res, err := h.lookup(ctx, body, nfwKindFirewall, "FirewallName", "FirewallArn")
	if err != nil {
		return nil, nil, err
	}
	var doc nfwFirewallDoc
	_ = json.Unmarshal(res.Doc, &doc)
	if err := change(&doc); err != nil {
		return nil, nil, err
	}
	token := nfwStr(body, "UpdateToken")
	if token == "" {
		token = res.UpdateToken // optional on these operations, as on AWS
	}
	next := *res
	next.Doc, _ = json.Marshal(doc)
	next.UpdateToken, next.Modified = uuid.NewString(), time.Now().UTC()
	if err := h.store.update(ctx, &next, token); err != nil {
		return nil, nil, err
	}
	return &next, &doc, nil
}

func (h *nfwHandler) associatePolicy(ctx context.Context, body map[string]any) (any, error) {
	policyARN := nfwStr(body, "FirewallPolicyArn")
	if p, err := h.store.get(ctx, h.owner(ctx), nfwKindPolicy, "", policyARN); err != nil {
		return nil, err
	} else if p == nil {
		return nil, nfwInvalid("firewall policy " + policyARN + " was not found")
	}
	res, doc, err := h.updateFirewallDoc(ctx, body, func(d *nfwFirewallDoc) error {
		if d.FirewallPolicyChangeProtection {
			return nfwInvalidOp("the firewall has firewall policy change protection enabled")
		}
		d.FirewallPolicyArn = policyARN
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"FirewallArn": res.ARN, "FirewallName": res.Name, "FirewallPolicyArn": doc.FirewallPolicyArn, "UpdateToken": res.UpdateToken}, nil
}

func (h *nfwHandler) updateDeleteProtection(ctx context.Context, body map[string]any) (any, error) {
	if _, ok := body["DeleteProtection"].(bool); !ok {
		return nil, nfwInvalid("DeleteProtection is required")
	}
	res, doc, err := h.updateFirewallDoc(ctx, body, func(d *nfwFirewallDoc) error {
		d.DeleteProtection = nfwBool(body, "DeleteProtection")
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"FirewallArn": res.ARN, "FirewallName": res.Name, "DeleteProtection": doc.DeleteProtection, "UpdateToken": res.UpdateToken}, nil
}

// ---- lists ----

func (h *nfwHandler) list(ctx context.Context, body map[string]any, kind, key string) (any, error) {
	max := 100
	if v, ok := body["MaxResults"].(float64); ok {
		if v < 1 || v > 100 {
			return nil, nfwInvalid("MaxResults must be between 1 and 100")
		}
		max = int(v)
	}
	if kind == nfwKindRuleGroup {
		if s := nfwStr(body, "Scope"); s == "MANAGED" {
			return map[string]any{key: []any{}}, nil // no AWS managed rule groups here
		}
		if t := nfwStr(body, "Type"); t == netfirewall.TypeStateless {
			return map[string]any{key: []any{}}, nil
		}
	}
	all, err := h.store.list(ctx, h.owner(ctx), kind)
	if err != nil {
		return nil, err
	}
	var vpcs map[string]bool
	if kind == nfwKindFirewall {
		if raw, ok := body["VpcIds"].([]any); ok && len(raw) > 0 {
			vpcs = map[string]bool{}
			for _, v := range raw {
				s, _ := v.(string)
				vpcs[s] = true
			}
		}
	}
	after := nfwStr(body, "NextToken")
	items := []map[string]string{}
	next := ""
	for _, r := range all {
		if after != "" && r.Name <= after {
			continue
		}
		if vpcs != nil {
			var doc nfwFirewallDoc
			_ = json.Unmarshal(r.Doc, &doc)
			if !vpcs[doc.VpcId] {
				continue
			}
		}
		if len(items) == max {
			next = items[len(items)-1]["_name"]
			break
		}
		switch kind {
		case nfwKindFirewall:
			items = append(items, map[string]string{"FirewallName": r.Name, "FirewallArn": r.ARN, "_name": r.Name})
		default:
			items = append(items, map[string]string{"Name": r.Name, "Arn": r.ARN, "_name": r.Name})
		}
	}
	for _, it := range items {
		delete(it, "_name")
	}
	out := map[string]any{key: items}
	if next != "" {
		out["NextToken"] = next
	}
	return out, nil
}
