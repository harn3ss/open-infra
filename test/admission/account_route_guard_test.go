package admission

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	routeGuardPath = "../../platform/aws-shim/account-route-guard.yaml"
	routeGuardName = "openinfra-account-route-guard"
	accountXRDPath = "../../platform/abstraction/account-xrd.yaml"
)

// crossplaneXRFields are the fields Crossplane adds to a composite resource's spec (v1 XRDs).
var crossplaneXRFields = []string{"claimRef", "compositionRef", "compositionRevisionRef", "compositionRevisionSelector",
	"compositionSelector", "compositionUpdatePolicy", "environmentConfigRefs", "publishConnectionDetailsTo", "resourceRefs",
	"writeConnectionSecretToRef"}

// account is a member account as the account composition reads it; mutate changes a copy.
func account(mutate func(spec, vpc, meta map[string]any)) map[string]any {
	vpc := map[string]any{"subnetCidr": "172.31.64.0/20", "internetGateway": false,
		"publicSubnet": map[string]any{"subnetCidr": "172.31.240.0/24"}}
	spec := map[string]any{"accountId": "111122223333", "email": "ops@example.com", "namespaces": []any{"team-a"},
		"defaultVpc": vpc, "compositionRef": map[string]any{"name": "account"},
		"serviceQuotas": map[string]any{"L-1216C47A": float64(64)}}
	meta := map[string]any{"name": "111122223333", "labels": map[string]any{"openinfra.dev/account-id": "111122223333"},
		"finalizers": []any{"composite.apiextensions.crossplane.io"}}
	if mutate != nil {
		mutate(spec, vpc, meta)
	}
	return map[string]any{"apiVersion": "organizations.openinfra.dev/v1", "kind": "Account", "metadata": meta, "spec": spec}
}

var routes = []any{map[string]any{"destinationCidrBlock": "0.0.0.0/0", "vpcEndpointId": "vpce-0123456789abcdef0"}}

func routeGuard(t *testing.T) *Policy {
	t.Helper()
	p, err := Load(routeGuardPath, routeGuardName)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func routeGuardCases() []guardCase {
	const crossplaneSA = "system:serviceaccount:crossplane-system:crossplane"
	withRoutes := account(func(_, vpc, _ map[string]any) { vpc["routes"] = routes })
	return []guardCase{
		{"CreateRoute adds the first route", update("", shimSA, account(nil), withRoutes), true, ""},
		{"DeleteRoute removes it", update("", shimSA, withRoutes, account(func(_, vpc, _ map[string]any) { vpc["routes"] = []any{} })), true, ""},
		{"a second route", update("", shimSA, withRoutes, account(func(_, vpc, _ map[string]any) {
			vpc["routes"] = append(append([]any{}, routes...), map[string]any{"destinationCidrBlock": "203.0.113.10/32", "vpcEndpointId": "vpce-0123456789abcdef0"})
		})), true, ""},

		{"the shim gives the VPC its gateway", update("", shimSA, account(nil), account(func(_, vpc, _ map[string]any) { vpc["internetGateway"] = true })), false, "other default VPC fields"},
		{"the shim removes the public subnet", update("", shimSA, account(nil), account(func(_, vpc, _ map[string]any) { delete(vpc, "publicSubnet") })), false, "other default VPC fields"},
		{"the shim moves the default subnet", update("", shimSA, account(nil), account(func(_, vpc, _ map[string]any) { vpc["subnetCidr"] = "172.31.96.0/20" })), false, "other default VPC fields"},
		{"the shim removes the default VPC", update("", shimSA, account(nil), account(func(spec, _, _ map[string]any) { delete(spec, "defaultVpc") })), false, "other default VPC fields"},
		{"the shim raises a quota", update("", shimSA, account(nil), account(func(spec, _, _ map[string]any) {
			spec["serviceQuotas"] = map[string]any{"L-1216C47A": float64(1024)}
		})), false, "not its other fields"},
		{"the shim adds a namespace", update("", shimSA, account(nil), account(func(spec, _, _ map[string]any) {
			spec["namespaces"] = []any{"team-a", "kube-system"}
		})), false, "not its other fields"},
		{"the shim points the account at another composition", update("", shimSA, account(nil), account(func(spec, _, _ map[string]any) {
			spec["compositionRef"] = map[string]any{"name": "other"}
		})), false, "not its other fields"},
		{"the shim suspends the account", update("", shimSA, account(nil), account(func(spec, _, _ map[string]any) { spec["suspended"] = true })), false, "not its other fields"},
		{"the shim labels the account", update("", shimSA, account(nil), account(func(_, _, meta map[string]any) {
			meta["labels"] = map[string]any{"openinfra.dev/account-id": "999999999999"}
		})), false, "labels, annotations or finalizers"},
		{"the shim annotates the account", update("", shimSA, account(nil), account(func(_, _, meta map[string]any) {
			meta["annotations"] = map[string]any{"crossplane.io/paused": "true"}
		})), false, "labels, annotations or finalizers"},

		{"Crossplane updates the account", update("", crossplaneSA, account(nil), account(func(_, vpc, _ map[string]any) { vpc["internetGateway"] = true })), true, ""},
	}
}

func TestAccountRouteGuard(t *testing.T) {
	p := routeGuard(t)
	for _, c := range routeGuardCases() {
		t.Run(c.name, func(t *testing.T) {
			v, err := p.Admit(c.req)
			if err != nil {
				t.Fatalf("policy failed to evaluate (failurePolicy: Fail would refuse every such write): %v", err)
			}
			if v.Allowed() != c.allow {
				t.Fatalf("allowed=%v, want %v (refusal: %q)", v.Allowed(), c.allow, v.Denied)
			}
			if !c.allow && !strings.Contains(v.Denied, c.why) {
				t.Fatalf("refused for %q, want a refusal mentioning %q", v.Denied, c.why)
			}
		})
	}
}

// Every rule is load-bearing: without any one of them, some write the cases refuse gets through.
func TestAccountRouteGuard_EveryRuleIsTested(t *testing.T) {
	full := routeGuard(t)
	for i, val := range full.Spec.Validations {
		cut := *full
		cut.Spec.Validations = append(append([]Validation{}, full.Spec.Validations[:i]...), full.Spec.Validations[i+1:]...)
		let := 0
		for _, c := range routeGuardCases() {
			v, err := cut.Admit(c.req)
			if err != nil {
				t.Fatal(err)
			}
			if !c.allow && v.Allowed() {
				let++
			}
		}
		if let == 0 {
			t.Errorf("validation %d (%s) refuses nothing the others would allow", i, val.Message)
		}
	}
}

// The guard names every field of an Account's spec, and of its default VPC but routes: a field it does not
// name is one the aws-shim could change.
func TestAccountRouteGuard_NamesEveryField(t *testing.T) {
	raw, err := os.ReadFile(accountXRDPath)
	if err != nil {
		t.Fatal(err)
	}
	var xrd struct {
		Spec struct {
			Versions []struct {
				Schema struct {
					OpenAPIV3Schema struct {
						Properties struct {
							Spec struct {
								Properties map[string]struct {
									Properties map[string]any `yaml:"properties"`
								} `yaml:"properties"`
							} `yaml:"spec"`
						} `yaml:"properties"`
					} `yaml:"openAPIV3Schema"`
				} `yaml:"schema"`
			} `yaml:"versions"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(raw, &xrd); err != nil {
		t.Fatal(err)
	}
	if len(xrd.Spec.Versions) == 0 {
		t.Fatal("the Account XRD has no version")
	}
	exprs := ""
	for _, v := range routeGuard(t).Spec.Validations {
		exprs += v.Expression + "\n"
	}
	props := xrd.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties.Spec.Properties
	fields := append([]string{}, crossplaneXRFields...)
	for f := range props {
		if f != "defaultVpc" {
			fields = append(fields, f)
		}
	}
	for _, f := range fields {
		if !strings.Contains(exprs, "object.spec."+f+")") {
			t.Errorf("the guard does not hold spec.%s", f)
		}
	}
	vpc := props["defaultVpc"].Properties
	if _, ok := vpc["routes"]; !ok {
		t.Fatal("the Account XRD has no spec.defaultVpc.routes")
	}
	for f := range vpc {
		if f != "routes" && !strings.Contains(exprs, "object.spec.defaultVpc."+f+")") {
			t.Errorf("the guard does not hold spec.defaultVpc.%s", f)
		}
	}
}
