package render

import (
	"fmt"
	"strings"
	"testing"
)

// The instance-host expression every VM placement requires: the disk-class labeler labels a control-plane
// node openinfra.dev/instance-host=false while another node can run VMs, so no instance runs there.
const offControlPlane = `{ key: openinfra.dev/instance-host, operator: NotIn, values: ["false"] }`

// hasOffControlPlane reports whether every nodeSelectorTerm of a required node affinity excludes the nodes
// labelled openinfra.dev/instance-host=false: terms are OR-ed, so one term without it would let a VM on.
func hasOffControlPlane(required any) bool {
	terms, _ := mget(required, "nodeSelectorTerms").([]any)
	if len(terms) == 0 {
		return false
	}
	for _, term := range terms {
		exprs, _ := mget(term, "matchExpressions").([]any)
		found := false
		for _, e := range exprs {
			em, _ := e.(map[string]any)
			vals, _ := em["values"].([]any)
			if em["key"] == "openinfra.dev/instance-host" && em["operator"] == "NotIn" && len(vals) == 1 && vals[0] == "false" {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// No instance runs on the cluster's control plane, as no EC2 instance shares AWS's: every instance, HA or
// not, GPU or not, direct-LAN or not, requires a node not labelled openinfra.dev/instance-host=false, and
// keeps its other required placement (fast local storage for a local root, the LAN NIC for a LAN VM).
func TestVM_InstancesNeverRunOnTheControlPlane(t *testing.T) {
	tmpl := extractInlineTemplate(t, vmCompositionPath)
	cases := []struct {
		name, os  string
		spec      map[string]any
		alsoNeeds []string
	}{
		{"linux", "ubuntu-24.04", nil, []string{"openinfra.dev/disk-class"}},
		{"highly available", "ubuntu-24.04", map[string]any{"highAvailability": true}, nil},
		{"GPU", "windows-server-2022", map[string]any{"cpu": int64(4), "memory": "16Gi", "gpus": int64(1)}, []string{"openinfra.dev/disk-class"}},
		{"direct LAN", "ubuntu-24.04", map[string]any{"network": "macvtap"}, []string{"openinfra.dev/vm-lan", "openinfra.dev/disk-class"}},
		{"highly available on the LAN", "ubuntu-24.04", map[string]any{"network": "bridge", "highAvailability": true}, []string{"openinfra.dev/vm-lan"}},
	}
	for _, c := range cases {
		docs, err := parseYAMLDocs(render(t, tmpl, vmCtxFW(c.os, c.spec)))
		if err != nil {
			t.Fatal(err)
		}
		var vm map[string]any
		for _, d := range docs {
			if m := digMap(d, "spec", "forProvider", "manifest"); m != nil && m["kind"] == "VirtualMachine" {
				vm = m
			}
		}
		if vm == nil {
			t.Fatalf("%s: no VirtualMachine rendered", c.name)
		}
		req := mget(vm, "spec", "template", "spec", "affinity", "nodeAffinity", "requiredDuringSchedulingIgnoredDuringExecution")
		if !hasOffControlPlane(req) {
			t.Errorf("%s: an instance must require a node not labelled instance-host=false: %v", c.name, req)
		}
		for _, key := range c.alsoNeeds {
			if !strings.Contains(fmt.Sprint(req), key) {
				t.Errorf("%s: its required placement keeps %s: %v", c.name, key, req)
			}
		}
		if c.spec["highAvailability"] == true && strings.Contains(fmt.Sprint(req), "openinfra.dev/disk-class") {
			t.Errorf("%s: an HA root is on Longhorn, so no disk-class is required: %v", c.name, req)
		}
	}

	// The pod that places a local root on the OS image cache requires the same, GPU or not: the instance
	// then runs where its root is.
	for _, spec := range []map[string]any{nil, {"cpu": int64(4), "memory": "16Gi", "gpus": int64(1)}} {
		pop := docNamed(render(t, tmpl, vmBaseCtx("ubuntu-24.04", spec)), "root-populate")
		if pop == "" || !strings.Contains(pop, offControlPlane) {
			t.Errorf("the root copy (gpus %v) must require a node not labelled instance-host=false:\n%s", spec["gpus"], grepCtx(pop, "affinity"))
		}
	}
}

// The installer VM that builds a golden image stays off the control plane too.
func TestVmImage_InstallerOffTheControlPlane(t *testing.T) {
	tmpl := extractInlineTemplate(t, "../../platform/abstraction/vmimage-composition.yaml")
	out := render(t, tmpl, map[string]any{"observed": map[string]any{"composite": map[string]any{"resource": map[string]any{
		"spec":     map[string]any{"os": "windows-server-2022"},
		"metadata": map[string]any{"labels": map[string]any{"crossplane.io/claim-name": "win2022", "crossplane.io/claim-namespace": "openinfra-images"}},
	}}}})
	docs, err := parseYAMLDocs(out)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range docs {
		if m := digMap(d, "spec", "forProvider", "manifest"); m != nil && m["kind"] == "VirtualMachine" {
			found = true
			if req := mget(m, "spec", "template", "spec", "affinity", "nodeAffinity", "requiredDuringSchedulingIgnoredDuringExecution"); !hasOffControlPlane(req) {
				t.Errorf("the installer VM must require a node not labelled instance-host=false: %v", req)
			}
		}
	}
	if !found {
		t.Fatalf("no installer VirtualMachine rendered:\n%s", out)
	}
}
