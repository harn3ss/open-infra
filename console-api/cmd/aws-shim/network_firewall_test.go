package main

// AWS Network Firewall: its front door's resources in AWS's shapes, a default VPC's route to a firewall's
// endpoint (EC2 CreateRoute/DeleteRoute), and the data plane that runs each firewall's engine and points the
// routes at it — fail-closed: a destination the subnet's network ACL lets out is carried by a ready firewall
// or dropped, never passed straight out.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"

	"github.com/harn3ss/open-infra/console-api/internal/dataplaneauthz"
)

func nfwTestHandler(t *testing.T, a *dataplaneauthz.Checker) *nfwHandler {
	h := newNFWHandler(csWithSAR(true), "default", "open-infra", "us-east-1", &nfwStore{db: unreachableDB(t)}, discardLogger())
	h.authz = a
	return h
}

func TestNFWResourceOf(t *testing.T) {
	for _, c := range []struct {
		op, body, typ, id string
	}{
		{"ListRuleGroups", `{}`, "StatefulRuleGroup", ""},
		{"CreateRuleGroup", `{"RuleGroupName":"g"}`, "StatefulRuleGroup", "g"},
		{"DescribeRuleGroup", `{"RuleGroupArn":"arn:aws:network-firewall:us-east-1:111122223333:stateful-rulegroup/g"}`, "StatefulRuleGroup", "g"},
		{"UpdateFirewallPolicy", `{"FirewallPolicyArn":"arn:aws:network-firewall:us-east-1:111122223333:firewall-policy/p"}`, "FirewallPolicy", "p"},
		{"AssociateFirewallPolicy", `{"FirewallName":"f"}`, "Firewall", "f"},
		{"ListFirewalls", `{}`, "Firewall", ""},
	} {
		var body map[string]any
		_ = json.Unmarshal([]byte(c.body), &body)
		if typ, id := nfwResourceOf(c.op, body); typ != c.typ || id != c.id {
			t.Errorf("%s %s = %s::%s, want %s::%s", c.op, c.body, typ, id, c.typ, c.id)
		}
	}
	if _, _, ok := nfwARNName("arn:aws:network-firewall:us-east-1:111122223333:stateless-rulegroup/g"); ok {
		t.Error("a stateless rule group's ARN is not one served")
	}
}

func TestNFWOnlyPrivate(t *testing.T) {
	for cidr, want := range map[string]bool{
		"10.0.0.0/8": true, "10.20.0.0/16": true, "192.168.1.0/24": true, "172.20.0.0/16": true, "100.64.0.0/10": true,
		"0.0.0.0/0": false, "8.0.0.0/7": false, "203.0.113.10/32": false, "172.0.0.0/8": false,
	} {
		if got := onlyPrivate(netip.MustParsePrefix(cidr)); got != want {
			t.Errorf("onlyPrivate(%s) = %v, want %v", cidr, got, want)
		}
	}
}

// The router's routes for a subnet: a route to a ready firewall reroutes to its engine; a route to one not
// ready, and a destination the subnet's ACL still opens that no route names, drop.
func TestNFWPolicyRoutes_FailClosed(t *testing.T) {
	subnets := map[string]*nfwSubnet{"111122223333": {account: "111122223333", cidr: "172.31.16.0/20",
		routes: []nfwRoute{{Dest: "0.0.0.0/0", Endpoint: "vpce-a"}, {Dest: "198.51.100.0/24", Endpoint: "vpce-b"}},
		opened: []string{"0.0.0.0/0", "198.51.100.0/24", "192.0.2.0/24"}}}
	got := nfwPolicyRoutes(subnets, map[string]engineState{"vpce-a": {ip: "10.16.0.9"}})
	want := []kubeovnPolicyRoute{
		{Priority: 29824, Match: "ip4.src == 172.31.16.0/20 && ip4.dst == 192.0.2.0/24 && ip4.dst != " + nfwPrivate, Action: "drop"},
		{Priority: 29824, Match: "ip4.src == 172.31.16.0/20 && ip4.dst == 198.51.100.0/24 && ip4.dst != " + nfwPrivate, Action: "drop"},
		{Priority: 29800, Match: "ip4.src == 172.31.16.0/20 && ip4.dst != " + nfwPrivate, Action: "reroute", NextHopIP: "10.16.0.9"},
	}
	if !policyRoutesSame(got, want) {
		t.Fatalf("policy routes:\n got %+v\nwant %+v", got, want)
	}
	for _, p := range nfwPolicyRoutes(subnets, nil) {
		if p.Action != "drop" {
			t.Errorf("with no engine ready every route drops: %+v", p)
		}
	}
	for _, p := range got {
		if !ownPolicyRoute(p) {
			t.Errorf("%+v is outside the firewall's priority band", p)
		}
	}
}

// nfwTransport answers an engine's /status with the hash it is told to.
type nfwTransport struct{ hash *string }

func (f nfwTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	b, _ := json.Marshal(map[string]string{"configHash": *f.hash})
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(b)), Header: http.Header{}, Request: r}, nil
}

func nfwPGFixture(t *testing.T) (*nfwHandler, *ec2Handler, *dynamicfake.FakeDynamicClient, *k8sfake.Clientset, *string) {
	t.Helper()
	st := &nfwStore{db: freshPGDB(t)}
	ctx := context.Background()
	if err := st.ensureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	if err := st.ensureSchema(ctx); err != nil {
		t.Fatalf("the schema is created idempotently: %v", err)
	}
	sub := kubeovnSubnet("default-vpc-"+testMember, "172.31.16.0/20", 4090)
	sub.Object["spec"].(map[string]any)["natOutgoing"] = false
	sub.SetLabels(map[string]string{"openinfra.dev/default-vpc": "true"})
	sub.SetResourceVersion("1")
	acct := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "organizations.openinfra.dev/v1", "kind": "Account",
		"metadata": map[string]any{"name": testMember, "resourceVersion": "1"},
		"spec": map[string]any{"defaultVpc": map[string]any{"subnetCidr": "172.31.16.0/20", "internetGateway": false,
			"publicSubnet": map[string]any{"subnetCidr": "172.31.240.0/24"}}}}}
	router := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "kubeovn.io/v1", "kind": "Vpc",
		"metadata": map[string]any{"name": "ovn-cluster", "resourceVersion": "1"},
		"spec":     map[string]any{"policyRoutes": []any{map[string]any{"priority": int64(29500), "match": "ip4.dst == 192.0.2.10", "action": "allow"}}}}}
	lists := map[schema.GroupVersionResource]string{kubeovnSubnetGVR: "SubnetList", gvrAccounts: "AccountList", kubeovnVpcGVR: "VpcList",
		vmClaimGVR: "VirtualMachineList", securityGroupGVR: "SecurityGroupList"}
	for k, v := range structuralLists {
		lists[k] = v
	}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), lists, sub, acct, router)
	ec2H, _ := ec2Fixture(t)
	ec2H.door.shimDyn = dyn
	ec2H.door.authz = doorAccountsAuthz(t)
	cs := k8sfake.NewSimpleClientset()
	h := newNFWHandler(csWithSAR(true), "authz", testMgmt, "us-east-1", st, discardLogger())
	h.authz = doorAccountsAuthz(t)
	h.ec2, ec2H.nfw = ec2H, h
	h.dp = newNFWDataplane(cs, dyn, st, "nfw", "registry.example/aws-shim:test", "", discardLogger())
	hash := new(string)
	h.dp.http = &http.Client{Transport: nfwTransport{hash}}
	return h, ec2H, dyn, cs, hash
}

func nfwOK(t *testing.T, h *nfwHandler, c doorCaller, op string, body map[string]any) map[string]any {
	t.Helper()
	code, out := c.call(t, h.serve, nfwTargetPrefix+op, body)
	if code != 200 {
		t.Fatalf("%s = %d %v", op, code, out)
	}
	return out
}

func nfwErrCode(t *testing.T, h *nfwHandler, c doorCaller, op string, body map[string]any, want string) {
	t.Helper()
	if code, out := c.call(t, h.serve, nfwTargetPrefix+op, body); code != 400 || jsonErrType(out) != want {
		t.Errorf("%s = %d %v, want %s", op, code, out, want)
	}
}

func routerRoutes(t *testing.T, dyn *dynamicfake.FakeDynamicClient) []kubeovnPolicyRoute {
	t.Helper()
	v, err := dyn.Resource(kubeovnVpcGVR).Get(context.Background(), "ovn-cluster", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _, _ := unstructured.NestedSlice(v.Object, "spec", "policyRoutes")
	var out []kubeovnPolicyRoute
	b, _ := json.Marshal(raw)
	_ = json.Unmarshal(b, &out)
	return out
}

// ours is the router's firewall routes, and whether the operator's own entry is still there.
func ours(t *testing.T, dyn *dynamicfake.FakeDynamicClient) ([]kubeovnPolicyRoute, bool) {
	var mine []kubeovnPolicyRoute
	foreign := false
	for _, p := range routerRoutes(t, dyn) {
		if ownPolicyRoute(p) {
			mine = append(mine, p)
		} else if p.Priority == 29500 && p.Match == "ip4.dst == 192.0.2.10" {
			foreign = true
		}
	}
	return mine, foreign
}

func TestNFWPG_FirewallRouteAndDataPlane(t *testing.T) {
	h, ec2H, dyn, cs, hash := nfwPGFixture(t)
	ctx := context.Background()
	member, mgmt := memberDoorCaller(), mgmtDoorCaller()
	d := &defaultVPC{account: testMember}
	arnBase := "arn:aws:network-firewall:us-east-1:" + testMember + ":"

	// Rule groups: an allowlist of names (TLS SNI) and a 5-tuple rule for a game server's UDP ports.
	out := nfwOK(t, h, member, "CreateRuleGroup", map[string]any{"RuleGroupName": "stream-domains", "Type": "STATEFUL", "Capacity": 100,
		"RuleGroup": map[string]any{"RulesSource": map[string]any{"RulesSourceList": map[string]any{
			"Targets": []any{"stream.example.com", ".media.example.net"}, "TargetTypes": []any{"TLS_SNI"}, "GeneratedRulesType": "ALLOWLIST"}},
			"StatefulRuleOptions": map[string]any{"RuleOrder": "STRICT_ORDER"}}})
	resp := out["RuleGroupResponse"].(map[string]any)
	if resp["RuleGroupArn"] != arnBase+"stateful-rulegroup/stream-domains" || resp["ConsumedCapacity"] != float64(2) || resp["RuleGroupStatus"] != "ACTIVE" {
		t.Fatalf("CreateRuleGroup response: %v", resp)
	}
	nfwOK(t, h, member, "CreateRuleGroup", map[string]any{"RuleGroupName": "game-udp", "Type": "STATEFUL", "Capacity": 10,
		"RuleGroup": map[string]any{"RulesSource": map[string]any{"StatefulRules": []any{map[string]any{"Action": "PASS",
			"Header": map[string]any{"Protocol": "UDP", "Source": "$HOME_NET", "SourcePort": "ANY", "Direction": "FORWARD",
				"Destination": "203.0.113.10", "DestinationPort": "7777:7790"},
			"RuleOptions": []any{map[string]any{"Keyword": "sid", "Settings": []any{"1"}}}}}},
			"StatefulRuleOptions": map[string]any{"RuleOrder": "STRICT_ORDER"}}})
	nfwErrCode(t, h, member, "CreateRuleGroup", map[string]any{"RuleGroupName": "game-udp", "Type": "STATEFUL", "Capacity": 10,
		"RuleGroup": map[string]any{"RulesSource": map[string]any{"RulesSourceList": map[string]any{
			"Targets": []any{"a.example.com"}, "TargetTypes": []any{"TLS_SNI"}, "GeneratedRulesType": "ALLOWLIST"}}}}, "InvalidRequestException")

	// A policy in strict order whose default drops what no rule passes, once its application is known.
	nfwErrCode(t, h, member, "CreateFirewallPolicy", map[string]any{"FirewallPolicyName": "egress", "FirewallPolicy": map[string]any{
		"StatelessDefaultActions": []any{"aws:forward_to_sfe"}, "StatelessFragmentDefaultActions": []any{"aws:forward_to_sfe"},
		"StatefulRuleGroupReferences": []any{map[string]any{"ResourceArn": arnBase + "stateful-rulegroup/stream-domains", "Priority": 1}}}},
		"InvalidRequestException") // a priority in default action order
	nfwOK(t, h, member, "CreateFirewallPolicy", map[string]any{"FirewallPolicyName": "egress", "FirewallPolicy": map[string]any{
		"StatelessDefaultActions": []any{"aws:forward_to_sfe"}, "StatelessFragmentDefaultActions": []any{"aws:forward_to_sfe"},
		"StatefulEngineOptions":  map[string]any{"RuleOrder": "STRICT_ORDER"},
		"StatefulDefaultActions": []any{"aws:drop_established"},
		"StatefulRuleGroupReferences": []any{
			map[string]any{"ResourceArn": arnBase + "stateful-rulegroup/stream-domains", "Priority": 1},
			map[string]any{"ResourceArn": arnBase + "stateful-rulegroup/game-udp", "Priority": 2}}}})
	nfwErrCode(t, h, member, "DeleteRuleGroup", map[string]any{"RuleGroupName": "game-udp"}, "InvalidOperationException")

	// The firewall, in the default VPC's public subnet (which routes to the internet gateway).
	nfwErrCode(t, h, member, "CreateFirewall", map[string]any{"FirewallName": "egress", "FirewallPolicyArn": arnBase + "firewall-policy/egress",
		"VpcId": "vpc-0123456789abcdef0", "SubnetMappings": []any{map[string]any{"SubnetId": d.publicSubnetID()}}}, "InvalidRequestException")
	out = nfwOK(t, h, member, "CreateFirewall", map[string]any{"FirewallName": "egress", "FirewallPolicyArn": arnBase + "firewall-policy/egress",
		"VpcId": d.vpcID(), "SubnetMappings": []any{map[string]any{"SubnetId": d.publicSubnetID()}}})
	status := out["FirewallStatus"].(map[string]any)
	if status["Status"] != "PROVISIONING" {
		t.Fatalf("a new firewall is PROVISIONING: %v", status)
	}
	sync := status["SyncStates"].(map[string]any)["us-east-1a"].(map[string]any)
	vpce := sync["Attachment"].(map[string]any)["EndpointId"].(string)
	if !strings.HasPrefix(vpce, "vpce-") {
		t.Fatalf("the firewall's endpoint: %v", sync)
	}
	fwID := out["Firewall"].(map[string]any)["FirewallId"].(string)
	// Each account keeps its own.
	nfwErrCode(t, h, mgmt, "DescribeFirewall", map[string]any{"FirewallName": "egress"}, "ResourceNotFoundException")

	// The route: refused for what it cannot carry, then programmed on the router before the account names it.
	route := func(op string, kv ...string) (int, string) {
		form := url.Values{"Action": {op}, "RouteTableId": {d.rtbID()}}
		for i := 0; i+1 < len(kv); i += 2 {
			form.Set(kv[i], kv[i+1])
		}
		w := ec2CallIn(ec2H, memberCtx(), ec2Bob, form)
		return w.Code, w.Body.String()
	}
	for _, c := range []struct{ dest, vpce, code string }{
		{"0.0.0.0/0", "vpce-0123456789abcdef0", "InvalidVpcEndpointId.NotFound"},
		{"10.0.0.0/8", vpce, "InvalidParameterValue"},
		{"172.31.5.0/24", vpce, "InvalidParameterValue"},
		{"not-a-cidr", vpce, "InvalidParameterValue"},
	} {
		if code, body := route("CreateRoute", "DestinationCidrBlock", c.dest, "VpcEndpointId", c.vpce); code != 400 || !strings.Contains(body, c.code) {
			t.Errorf("CreateRoute %s -> %s = %d %s, want %s", c.dest, c.vpce, code, body, c.code)
		}
	}
	if code, body := route("CreateRoute", "DestinationCidrBlock", "0.0.0.0/0", "VpcEndpointId", vpce); code != 200 || !strings.Contains(body, "<return>true</return>") {
		t.Fatalf("CreateRoute = %d %s", code, body)
	}
	if code, body := route("CreateRoute", "DestinationCidrBlock", "0.0.0.0/0", "VpcEndpointId", vpce); code != 400 || !strings.Contains(body, "RouteAlreadyExists") {
		t.Errorf("a second route to 0.0.0.0/0 = %d %s", code, body)
	}
	a, _ := dyn.Resource(gvrAccounts).Get(ctx, testMember, metav1.GetOptions{})
	if rs := accountRoutes(a); len(rs) != 1 || rs[0] != (nfwRoute{Dest: "0.0.0.0/0", Endpoint: vpce}) {
		t.Fatalf("the account's routes: %+v", rs)
	}
	mine, foreign := ours(t, dyn)
	if !foreign || len(mine) != 1 || mine[0].Action != "drop" || mine[0].Priority != nfwPolicyBase {
		t.Fatalf("until the firewall's engine runs its route drops, beside the operator's own: %+v (foreign kept %v)", mine, foreign)
	}

	// The engine: its policy and its Deployment.
	cm, err := cs.CoreV1().ConfigMaps("nfw").Get(ctx, "nfw-"+fwID, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cfg := cm.Data["config.json"]
	for _, want := range []string{`"strict":true`, `"defaultDrop":"established"`, `"172.31.16.0/20"`, "stream.example.com", "7777"} {
		if !strings.Contains(cfg, want) {
			t.Errorf("the engine's policy has no %s: %s", want, cfg)
		}
	}
	dep, err := cs.AppsV1().Deployments("nfw").Get(ctx, "nfw-"+fwID, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if c := dep.Spec.Template.Spec.Containers[0]; c.Image != "registry.example/aws-shim:test" || c.Command[0] != "/network-firewall-engine" {
		t.Errorf("the engine container: %+v", c)
	}
	if dep.Spec.Template.Spec.AutomountServiceAccountToken == nil || *dep.Spec.Template.Spec.AutomountServiceAccountToken {
		t.Error("the engine has no Kubernetes credentials")
	}

	// Its pod ready and running the policy: READY, IN_SYNC, and the route reroutes to it.
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "nfw-" + fwID + "-x", Namespace: "nfw", Labels: map[string]string{nfwLabel: fwID}},
		Status: corev1.PodStatus{PodIP: "10.16.0.9", Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}}}
	if _, err := cs.CoreV1().Pods("nfw").Create(ctx, pod, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(cfg))
	*hash = hex.EncodeToString(sum[:])
	if err := h.dp.sync(ctx, nil); err != nil {
		t.Fatal(err)
	}
	out = nfwOK(t, h, member, "DescribeFirewall", map[string]any{"FirewallArn": arnBase + "firewall/egress"})
	if st := out["FirewallStatus"].(map[string]any); st["Status"] != "READY" || st["ConfigurationSyncStateSummary"] != "IN_SYNC" {
		t.Errorf("a firewall whose engine runs its policy: %v", st)
	}
	if mine, _ := ours(t, dyn); len(mine) != 1 || mine[0].Action != "reroute" || mine[0].NextHopIP != "10.16.0.9" {
		t.Errorf("the route reroutes to the ready engine: %+v", mine)
	}
	rt := ec2CallIn(ec2H, memberCtx(), ec2Bob, url.Values{"Action": {"DescribeRouteTables"}, "RouteTableId.1": {d.rtbID()}}).Body.String()
	if !strings.Contains(rt, "<destinationCidrBlock>0.0.0.0/0</destinationCidrBlock><gatewayId>"+vpce+"</gatewayId>") || !strings.Contains(rt, "<state>active</state>") {
		t.Errorf("the main route table lists the route to the firewall: %s", rt)
	}

	// A policy change: PENDING until the engine runs it.
	desc := nfwOK(t, h, member, "DescribeRuleGroup", map[string]any{"RuleGroupName": "stream-domains"})
	nfwOK(t, h, member, "UpdateRuleGroup", map[string]any{"RuleGroupName": "stream-domains", "UpdateToken": desc["UpdateToken"],
		"RuleGroup": map[string]any{"RulesSource": map[string]any{"RulesSourceList": map[string]any{
			"Targets": []any{"stream.example.com"}, "TargetTypes": []any{"TLS_SNI"}, "GeneratedRulesType": "ALLOWLIST"}},
			"StatefulRuleOptions": map[string]any{"RuleOrder": "STRICT_ORDER"}}})
	nfwErrCode(t, h, member, "UpdateRuleGroup", map[string]any{"RuleGroupName": "stream-domains", "UpdateToken": desc["UpdateToken"],
		"RuleGroup": map[string]any{"RulesSource": map[string]any{"RulesSourceList": map[string]any{
			"Targets": []any{"stream.example.com"}, "TargetTypes": []any{"TLS_SNI"}, "GeneratedRulesType": "ALLOWLIST"}},
			"StatefulRuleOptions": map[string]any{"RuleOrder": "STRICT_ORDER"}}}, "InvalidTokenException")
	if err := h.dp.sync(ctx, nil); err != nil {
		t.Fatal(err)
	}
	out = nfwOK(t, h, member, "DescribeFirewall", map[string]any{"FirewallName": "egress"})
	if st := out["FirewallStatus"].(map[string]any); st["ConfigurationSyncStateSummary"] != "PENDING" {
		t.Errorf("a policy the engine does not run yet: %v", st)
	}

	// The firewall deleted: its route a blackhole that drops, its engine removed.
	nfwOK(t, h, member, "DeleteFirewall", map[string]any{"FirewallName": "egress"})
	if err := h.dp.sync(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if mine, _ := ours(t, dyn); len(mine) != 1 || mine[0].Action != "drop" {
		t.Errorf("a route to a deleted firewall drops: %+v", mine)
	}
	rt = ec2CallIn(ec2H, memberCtx(), ec2Bob, url.Values{"Action": {"DescribeRouteTables"}, "RouteTableId.1": {d.rtbID()}}).Body.String()
	if !strings.Contains(rt, "<state>blackhole</state>") {
		t.Errorf("a route to a deleted firewall is a blackhole: %s", rt)
	}
	if _, err := cs.AppsV1().Deployments("nfw").Get(ctx, "nfw-"+fwID, metav1.GetOptions{}); err == nil {
		t.Error("a deleted firewall's engine is removed")
	}

	// The route deleted: dropped while the subnet's network ACL still lets the destination out, gone after.
	s, _ := dyn.Resource(kubeovnSubnetGVR).Get(ctx, "default-vpc-"+testMember, metav1.GetOptions{})
	s.SetAnnotations(map[string]string{nfwRoutesAnnot: "0.0.0.0/0"})
	if _, err := dyn.Resource(kubeovnSubnetGVR).Update(ctx, s, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if code, body := route("DeleteRoute", "DestinationCidrBlock", "0.0.0.0/0"); code != 200 {
		t.Fatalf("DeleteRoute = %d %s", code, body)
	}
	if code, body := route("DeleteRoute", "DestinationCidrBlock", "0.0.0.0/0"); code != 400 || !strings.Contains(body, "InvalidRoute.NotFound") {
		t.Errorf("deleting a route that is not there = %d %s", code, body)
	}
	if err := h.dp.sync(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if mine, _ := ours(t, dyn); len(mine) != 1 || mine[0].Action != "drop" {
		t.Errorf("a destination the ACL still opens drops: %+v", mine)
	}
	s, _ = dyn.Resource(kubeovnSubnetGVR).Get(ctx, "default-vpc-"+testMember, metav1.GetOptions{})
	s.SetAnnotations(nil)
	if _, err := dyn.Resource(kubeovnSubnetGVR).Update(ctx, s, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := h.dp.sync(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if mine, foreign := ours(t, dyn); len(mine) != 0 || !foreign {
		t.Errorf("no firewall routes are left, and the operator's own stays: %+v (foreign kept %v)", mine, foreign)
	}
}

// A firewall in a subnet with no route to an internet gateway has nowhere to send what it passes: the
// routes to it drop.
func TestNFWPG_FirewallInASubnetWithoutAGatewayDrops(t *testing.T) {
	h, ec2H, dyn, cs, hash := nfwPGFixture(t)
	ctx := context.Background()
	member := memberDoorCaller()
	d := &defaultVPC{account: testMember}
	arnBase := "arn:aws:network-firewall:us-east-1:" + testMember + ":"
	nfwOK(t, h, member, "CreateRuleGroup", map[string]any{"RuleGroupName": "names", "Type": "STATEFUL", "Capacity": 10,
		"RuleGroup": map[string]any{"RulesSource": map[string]any{"RulesSourceList": map[string]any{
			"Targets": []any{"stream.example.com"}, "TargetTypes": []any{"TLS_SNI"}, "GeneratedRulesType": "ALLOWLIST"}}}})
	nfwOK(t, h, member, "CreateFirewallPolicy", map[string]any{"FirewallPolicyName": "p", "FirewallPolicy": map[string]any{
		"StatelessDefaultActions": []any{"aws:forward_to_sfe"}, "StatelessFragmentDefaultActions": []any{"aws:forward_to_sfe"},
		"StatefulRuleGroupReferences": []any{map[string]any{"ResourceArn": arnBase + "stateful-rulegroup/names"}}}})
	out := nfwOK(t, h, member, "CreateFirewall", map[string]any{"FirewallName": "inside", "FirewallPolicyArn": arnBase + "firewall-policy/p",
		"VpcId": d.vpcID(), "SubnetMappings": []any{map[string]any{"SubnetId": d.subnetID()}}})
	vpce := out["FirewallStatus"].(map[string]any)["SyncStates"].(map[string]any)["us-east-1a"].(map[string]any)["Attachment"].(map[string]any)["EndpointId"].(string)
	fwID := out["Firewall"].(map[string]any)["FirewallId"].(string)
	w := ec2CallIn(ec2H, memberCtx(), ec2Bob, url.Values{"Action": {"CreateRoute"}, "RouteTableId": {d.rtbID()},
		"DestinationCidrBlock": {"198.51.100.0/24"}, "VpcEndpointId": {vpce}})
	if w.Code != 200 {
		t.Fatalf("CreateRoute = %d %s", w.Code, w.Body.String())
	}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "nfw", Labels: map[string]string{nfwLabel: fwID}},
		Status: corev1.PodStatus{PodIP: "10.16.0.10", Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}}}
	if _, err := cs.CoreV1().Pods("nfw").Create(ctx, pod, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	*hash = "anything"
	if err := h.dp.sync(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if mine, _ := ours(t, dyn); len(mine) != 1 || mine[0].Action != "drop" || mine[0].Priority != nfwPolicyBase+24 {
		t.Errorf("a firewall with no way out drops what is routed to it: %+v", mine)
	}
}
