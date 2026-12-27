package main

// EC2 CreateRoute and DeleteRoute on a default VPC's main route table, for a route to a Network Firewall
// endpoint (VpcEndpointId): the subnet's traffic to the route's destination goes through the firewall, as
// AWS's does once a subnet's route table sends it to the firewall's endpoint.
//
// A route is kept on the member account (its kind: Account, spec.defaultVpc.routes), which the account
// composition turns into the subnet's network ACL (a routed public destination may leave the subnet); the
// Network Firewall data plane points it at the firewall's engine on the router (network_firewall_dataplane.go).
// CreateRoute writes the router's policy route first and the Account after it, so a destination the ACL lets
// out is always carried by the firewall or dropped. Only public destinations are carried: the platform's own
// networks and other private ranges stay as the subnet's network ACL has them.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
)

// nfwRoutesPerTable is AWS's default quota of routes per route table (non-propagated).
const nfwRoutesPerTable = 50

// nfwPrivateRanges are the ranges a firewall route does not carry (nfwPrivate, as prefixes).
var nfwPrivateRanges = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range strings.Split(strings.Trim(nfwPrivate, "{}"), ",") {
		out = append(out, netip.MustParsePrefix(strings.TrimSpace(s)))
	}
	return out
}()

// onlyPrivate reports whether every address of p is in a range a firewall route does not carry.
func onlyPrivate(p netip.Prefix) bool {
	for _, r := range nfwPrivateRanges {
		if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

func (h *ec2Handler) routeOp(ctx context.Context, w http.ResponseWriter, r *http.Request, op, requestID string) {
	d := h.defaultVPCOf(ctx)
	rtb := r.Form.Get("RouteTableId")
	if d == nil || rtb != d.rtbID() {
		writeEC2Error(w, http.StatusBadRequest, "InvalidRouteTableID.NotFound", requestID, "The routeTable ID '"+rtb+"' does not exist")
		return
	}
	if !isMemberRequest(ctx) {
		writeEC2Error(w, http.StatusBadRequest, "InvalidParameterValue", requestID,
			"Routes to a firewall endpoint are set in a member account's default VPC; the management account's route table is not changed through EC2.")
		return
	}
	if h.nfw == nil || h.nfw.dp == nil || h.door.shimDyn == nil {
		writeEC2Error(w, http.StatusServiceUnavailable, "Unavailable", requestID, "Routes to a firewall endpoint need the Network Firewall data plane, which is not configured on this shim.")
		return
	}
	if r.Form.Get("DestinationIpv6CidrBlock") != "" || r.Form.Get("DestinationPrefixListId") != "" {
		writeEC2Error(w, http.StatusBadRequest, "InvalidParameterValue", requestID, "The default VPC has no IPv6 CIDR block or prefix lists: a route names an IPv4 destinationCidrBlock.")
		return
	}
	raw := r.Form.Get("DestinationCidrBlock")
	dest, err := netip.ParsePrefix(raw)
	if err != nil || !dest.Addr().Is4() {
		writeEC2Error(w, http.StatusBadRequest, "InvalidParameterValue", requestID, "Value ("+raw+") for parameter destinationCidrBlock is invalid. This is not a valid CIDR block.")
		return
	}
	dest = dest.Masked()
	if op == "CreateRoute" {
		h.createRoute(ctx, w, r, d, dest, requestID)
		return
	}
	h.deleteRoute(ctx, w, d, dest, requestID)
}

func (h *ec2Handler) createRoute(ctx context.Context, w http.ResponseWriter, r *http.Request, d *defaultVPC, dest netip.Prefix, requestID string) {
	for _, k := range []string{"GatewayId", "NatGatewayId", "TransitGatewayId", "NetworkInterfaceId", "InstanceId",
		"VpcPeeringConnectionId", "EgressOnlyInternetGatewayId", "LocalGatewayId", "CarrierGatewayId", "CoreNetworkArn"} {
		if r.Form.Get(k) != "" {
			writeEC2Error(w, http.StatusBadRequest, "InvalidParameterValue", requestID,
				"A route here targets a Network Firewall endpoint (VpcEndpointId); "+k+" is not a target this default VPC's route table takes.")
			return
		}
	}
	vpce := r.Form.Get("VpcEndpointId")
	if vpce == "" {
		writeEC2Error(w, http.StatusBadRequest, "MissingParameter", requestID, "The request must contain a route target: VpcEndpointId (a Network Firewall endpoint).")
		return
	}
	vpcPrefix := netip.MustParsePrefix(defaultVPCCidr)
	if vpcPrefix.Bits() <= dest.Bits() && vpcPrefix.Contains(dest.Addr()) {
		writeEC2Error(w, http.StatusBadRequest, "InvalidParameterValue", requestID,
			"The destination CIDR block "+dest.String()+" is equal to or more specific than one of this VPC's CIDR blocks. This route can target only an interface or an instance.")
		return
	}
	if onlyPrivate(dest) {
		writeEC2Error(w, http.StatusBadRequest, "InvalidParameterValue", requestID,
			"The destination CIDR block "+dest.String()+" is a private range: a route to a firewall endpoint carries the subnet's traffic to public destinations.")
		return
	}
	owner := callerAccount(ctx)
	fws, err := h.nfw.store.list(ctx, owner, nfwKindFirewall)
	if err != nil {
		writeEC2Error(w, http.StatusInternalServerError, "InternalError", requestID, err.Error())
		return
	}
	known := false
	for _, fw := range fws {
		var doc nfwFirewallDoc
		if json.Unmarshal(fw.Doc, &doc) == nil && doc.EndpointId == vpce {
			known = true
		}
	}
	if !known {
		writeEC2Error(w, http.StatusBadRequest, "InvalidVpcEndpointId.NotFound", requestID, "The vpcEndpoint ID '"+vpce+"' does not exist")
		return
	}
	if d.internet && dest.Bits() == 0 {
		writeEC2Error(w, http.StatusBadRequest, "RouteAlreadyExists", requestID, "The route identified by 0.0.0.0/0 already exists.")
		return
	}
	for _, rt := range d.routes {
		if rt.Dest == dest.String() {
			writeEC2Error(w, http.StatusBadRequest, "RouteAlreadyExists", requestID, "The route identified by "+dest.String()+" already exists.")
			return
		}
	}
	if len(d.routes)+2 > nfwRoutesPerTable { // the local route and this one
		writeEC2Error(w, http.StatusBadRequest, "RouteLimitExceeded", requestID, fmt.Sprintf("The maximum number of routes (%d) has been reached for this route table.", nfwRoutesPerTable))
		return
	}
	route := nfwRoute{Dest: dest.String(), Endpoint: vpce}
	// The router's policy route first (to the firewall's engine, or a drop until it runs), then the route.
	if err := h.nfw.dp.sync(ctx, &nfwSubnet{account: owner, cidr: d.cidr, routes: []nfwRoute{route}}); err != nil && !strings.Contains(err.Error(), "policy routes") {
		h.logger.WarnContext(ctx, "network firewall data plane", "error", err.Error())
	} else if err != nil {
		writeEC2Error(w, http.StatusServiceUnavailable, "Unavailable", requestID, "The route could not be programmed; try again. ("+err.Error()+")")
		return
	}
	if err := h.setRoutes(ctx, owner, func(rs []nfwRoute) ([]nfwRoute, error) {
		for _, rt := range rs {
			if rt.Dest == route.Dest {
				return nil, &ec2RouteErr{"RouteAlreadyExists", "The route identified by " + route.Dest + " already exists."}
			}
		}
		return append(rs, route), nil
	}); err != nil {
		h.routeFailed(w, requestID, err)
		return
	}
	h.nfw.dp.kick()
	writeEC2(w, requestID, "CreateRoute", "<return>true</return>")
}

func (h *ec2Handler) deleteRoute(ctx context.Context, w http.ResponseWriter, d *defaultVPC, dest netip.Prefix, requestID string) {
	if dest.String() == defaultVPCCidr {
		writeEC2Error(w, http.StatusBadRequest, "InvalidParameterValue", requestID, "cannot remove local route "+defaultVPCCidr+" in route table "+d.rtbID())
		return
	}
	if d.internet && dest.Bits() == 0 {
		writeEC2Error(w, http.StatusBadRequest, "InvalidParameterValue", requestID,
			"The route to the default VPC's internet gateway is removed with the account's internet gateway setting, not with DeleteRoute.")
		return
	}
	owner := callerAccount(ctx)
	if err := h.setRoutes(ctx, owner, func(rs []nfwRoute) ([]nfwRoute, error) {
		var out []nfwRoute
		for _, rt := range rs {
			if rt.Dest != dest.String() {
				out = append(out, rt)
			}
		}
		if len(out) == len(rs) {
			return nil, &ec2RouteErr{"InvalidRoute.NotFound", "There is no route defined for '" + dest.String() + "' in the route table. Use a valid destination CIDR block."}
		}
		return out, nil
	}); err != nil {
		h.routeFailed(w, requestID, err)
		return
	}
	// The router keeps a drop for the destination until the subnet's network ACL no longer lets it out.
	h.nfw.dp.kick()
	writeEC2(w, requestID, "DeleteRoute", "<return>true</return>")
}

type ec2RouteErr struct{ code, msg string }

func (e *ec2RouteErr) Error() string { return e.msg }

func (h *ec2Handler) routeFailed(w http.ResponseWriter, requestID string, err error) {
	if re, ok := err.(*ec2RouteErr); ok {
		writeEC2Error(w, http.StatusBadRequest, re.code, requestID, re.msg)
		return
	}
	writeEC2Error(w, http.StatusServiceUnavailable, "Unavailable", requestID, "The route table could not be changed; try again. ("+err.Error()+")")
}

// setRoutes changes the member account's routes (spec.defaultVpc.routes), conditional on the Account's
// resourceVersion so a concurrent change is not lost.
func (h *ec2Handler) setRoutes(ctx context.Context, account string, change func([]nfwRoute) ([]nfwRoute, error)) error {
	dyn := h.door.shimDyn
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		a, err := dyn.Resource(gvrAccounts).Get(ctx, account, metav1.GetOptions{})
		if err != nil {
			return err
		}
		if _, found, _ := unstructured.NestedMap(a.Object, "spec", "defaultVpc"); !found {
			return &ec2RouteErr{"InvalidRouteTableID.NotFound", "The account has no default VPC route table."}
		}
		next, err := change(accountRoutes(a))
		if err != nil {
			return err
		}
		if next == nil {
			next = []nfwRoute{}
		}
		patch, _ := json.Marshal([]map[string]any{
			{"op": "test", "path": "/metadata/resourceVersion", "value": a.GetResourceVersion()},
			{"op": "add", "path": "/spec/defaultVpc/routes", "value": next},
		})
		_, lastErr = dyn.Resource(gvrAccounts).Patch(ctx, account, types.JSONPatchType, patch, metav1.PatchOptions{FieldManager: "aws-shim-ec2"})
		if lastErr == nil {
			return nil
		}
		if !strings.Contains(lastErr.Error(), "test operation failed") && !strings.Contains(lastErr.Error(), "the object has been modified") {
			return lastErr
		}
	}
	return lastErr
}

// firewallRoutes are a default VPC's routes to firewall endpoints, as its main route table lists them: a
// route whose endpoint is not one of the account's firewalls' is a blackhole, as AWS's is once its target is
// deleted.
func (h *ec2Handler) firewallRoutes(ctx context.Context, d *defaultVPC) {
	if d == nil || len(d.routes) == 0 {
		return
	}
	live := map[string]bool{}
	if h.nfw != nil && h.nfw.store != nil {
		if fws, err := h.nfw.store.list(ctx, d.account, nfwKindFirewall); err == nil {
			for _, fw := range fws {
				var doc nfwFirewallDoc
				if json.Unmarshal(fw.Doc, &doc) == nil {
					live[doc.EndpointId] = true
				}
			}
		}
	}
	for i := range d.routes {
		d.routes[i].state = "blackhole"
		if live[d.routes[i].Endpoint] {
			d.routes[i].state = "active"
		}
	}
}
