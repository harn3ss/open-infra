package main

// The Network Firewall data plane: an engine per firewall (cmd/network-firewall-engine, from the shim's own
// image), and the cluster router's policy routes that send a routed subnet's traffic to it.
//
// Each firewall is a one-replica Deployment and a ConfigMap (its compiled policy) in the firewall namespace.
// The engine pod's init container diverts the packets routed to it into the engine (iptables TPROXY); the
// engine decides each flow and relays the ones its policy passes from the pod's own address.
//
// A default VPC route to a firewall's endpoint (the account's spec.defaultVpc.routes, written by EC2
// CreateRoute) becomes a policy route on the default VPC router: traffic from the account's default subnet
// to the route's public destinations is rerouted to the engine pod. The routes are fail-closed. The account
// composition opens the subnet's network ACL to a routed destination and lists what it opened on the subnet
// (annotation openinfra.dev/firewall-routes). For every destination it opened, the router either reroutes to
// a READY firewall's engine or drops, never passes straight out: CreateRoute writes the policy route before
// the Account, and a policy route stays (as a drop) while the subnet still lists its destination.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	"github.com/harn3ss/open-infra/console-api/internal/netfirewall"
)

var kubeovnVpcGVR = schema.GroupVersionResource{Group: "kubeovn.io", Version: "v1", Resource: "vpcs"}

const (
	nfwManagedBy      = "aws-shim.openinfra.dev"
	nfwLabel          = "openinfra.dev/network-firewall"
	nfwRoutesAnnot    = "openinfra.dev/firewall-routes"
	nfwPolicyBase     = 29800 // + the destination's prefix length: above kube-ovn's subnet exits (29000), below its node (30000) and in-cluster (31000) routes
	nfwDefaultRouter  = "ovn-cluster"
	nfwEngineStatus   = 15090
	nfwDefaultNetfilt = "docker.io/kubeovn/kube-ovn:v1.14.41"
	// defaultNFWNamespace is where firewalls' engines run (NETWORK_FIREWALL_NAMESPACE).
	defaultNFWNamespace = "open-infra-network-firewall"
	// nfwPrivate are destinations a firewall route never carries: the subnet's network ACL keeps dropping them.
	nfwPrivate = "{0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3}"
)

type nfwDataplane struct {
	cs           kubernetes.Interface
	dyn          dynamic.Interface
	store        *nfwStore
	ns           string // the firewall namespace
	engineImage  string // the shim's image, which carries /network-firewall-engine
	netfilterImg string
	router       string
	logger       *slog.Logger
	kickCh       chan struct{}
	mu           sync.Mutex // one policy-route write at a time
	http         *http.Client
}

func newNFWDataplane(cs kubernetes.Interface, dyn dynamic.Interface, store *nfwStore, ns, engineImage, netfilterImage string, logger *slog.Logger) *nfwDataplane {
	if netfilterImage == "" {
		netfilterImage = nfwDefaultNetfilt
	}
	return &nfwDataplane{cs: cs, dyn: dyn, store: store, ns: ns, engineImage: engineImage, netfilterImg: netfilterImage,
		router: nfwDefaultRouter, logger: logger, kickCh: make(chan struct{}, 1), http: &http.Client{Timeout: 3 * time.Second}}
}

// kick asks for a pass soon (after a change through the API).
func (dp *nfwDataplane) kick() {
	if dp == nil {
		return
	}
	select {
	case dp.kickCh <- struct{}{}:
	default:
	}
}

func (dp *nfwDataplane) run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		dp.syncAll(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-dp.kickCh:
			time.Sleep(time.Second) // let a burst of changes land
		}
	}
}

// nfwRoute is a default VPC route to a firewall endpoint.
type nfwRoute struct {
	Dest     string `json:"destinationCidrBlock"`
	Endpoint string `json:"vpcEndpointId"`
	state    string // as the route table lists it: active, or blackhole once its firewall is gone
}

// nfwSubnet is an account's default subnet: its CIDR, its routes (the Account's) and what its network ACL
// has opened (the subnet's annotation).
type nfwSubnet struct {
	account, cidr string
	routes        []nfwRoute
	opened        []string
	internet      bool   // the default subnet routes to the VPC's internet gateway
	public        string // the VPC's public subnet ("" when none)
}

// subnets reads every member account's default subnet that has a firewall route or an opened destination.
func (dp *nfwDataplane) subnets(ctx context.Context) (map[string]*nfwSubnet, error) {
	out := map[string]*nfwSubnet{}
	subs, err := dp.dyn.Resource(kubeovnSubnetGVR).List(ctx, metav1.ListOptions{LabelSelector: "openinfra.dev/default-vpc=true"})
	if err != nil {
		return nil, err
	}
	for _, s := range subs.Items {
		acct := strings.TrimPrefix(s.GetName(), "default-vpc-")
		if acct == s.GetName() {
			continue // the management account's: no Account, no firewall routes
		}
		cidr, _, _ := unstructured.NestedString(s.Object, "spec", "cidrBlock")
		nat, _, _ := unstructured.NestedBool(s.Object, "spec", "natOutgoing")
		sn := &nfwSubnet{account: acct, cidr: cidr, internet: nat}
		// What the subnet's network ACL opens matters only while nothing NATs it out (no internet gateway).
		if v := s.GetAnnotations()[nfwRoutesAnnot]; v != "" && !nat {
			sn.opened = strings.Split(v, ",")
		}
		out[acct] = sn
	}
	accts, err := dp.dyn.Resource(gvrAccounts).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	for _, a := range accts.Items {
		sn := out[a.GetName()]
		if sn == nil {
			continue
		}
		sn.routes = accountRoutes(&a)
		pub, _, _ := unstructured.NestedString(a.Object, "spec", "defaultVpc", "publicSubnet", "subnetCidr")
		sn.public = publicSubnetCIDR(pub, sn.cidr)
	}
	for k, sn := range out {
		if len(sn.routes) == 0 && len(sn.opened) == 0 {
			delete(out, k)
		}
	}
	return out, nil
}

func accountRoutes(a *unstructured.Unstructured) []nfwRoute {
	raw, _, _ := unstructured.NestedSlice(a.Object, "spec", "defaultVpc", "routes")
	var out []nfwRoute
	for _, r := range raw {
		m, _ := r.(map[string]any)
		d, _ := m["destinationCidrBlock"].(string)
		e, _ := m["vpcEndpointId"].(string)
		if d != "" && e != "" {
			out = append(out, nfwRoute{Dest: d, Endpoint: e})
		}
	}
	return out
}

// engineState is a firewall's engine as last seen: its pod's address once ready.
type engineState struct{ ip, hash string }

func (dp *nfwDataplane) syncAll(ctx context.Context) {
	if err := dp.sync(ctx, nil); err != nil {
		dp.logger.Warn("network firewall data plane not yet in line", "error", err.Error())
	}
}

// sync brings every firewall's engine and the router's policy routes in line. extra is a route CreateRoute
// is about to add: its policy route is written now, before the Account names it.
func (dp *nfwDataplane) sync(ctx context.Context, extra *nfwSubnet) error {
	dp.mu.Lock()
	defer dp.mu.Unlock()
	firewalls, err := dp.store.list(ctx, "*", nfwKindFirewall)
	if err != nil {
		return err
	}
	subnets, err := dp.subnets(ctx)
	if err != nil {
		return err
	}
	if extra != nil {
		sn := subnets[extra.account]
		if sn == nil {
			sn = &nfwSubnet{account: extra.account, cidr: extra.cidr}
			subnets[extra.account] = sn
		}
		sn.routes = append(sn.routes, extra.routes...)
	}
	var errs []string
	engines := map[string]engineState{} // by endpoint id
	want := map[string]bool{}
	for _, fw := range firewalls {
		var doc nfwFirewallDoc
		if err := json.Unmarshal(fw.Doc, &doc); err != nil {
			continue
		}
		name := "nfw-" + fw.ID
		want[name] = true
		var sources []string
		if sn := subnets[fw.Owner]; sn != nil {
			for _, r := range sn.routes {
				if r.Endpoint == doc.EndpointId {
					sources = append(sources, sn.cidr)
					break
				}
			}
		}
		cfg, err := dp.compile(ctx, fw, &doc, sources)
		if err != nil {
			errs = append(errs, fw.ARN+": "+err.Error())
			continue
		}
		b, _ := json.Marshal(cfg)
		sum := sha256.Sum256(b)
		hash := hex.EncodeToString(sum[:])
		if err := dp.applyEngine(ctx, name, fw, b); err != nil {
			errs = append(errs, fw.ARN+": "+err.Error())
			continue
		}
		st := dp.engine(ctx, name)
		status, sync := "PROVISIONING", "PENDING"
		if st.ip != "" {
			status = "READY"
			if st.hash == hash {
				sync = "IN_SYNC"
			}
			// The firewall sends what it passes on by its own subnet's route table: from a subnet that
			// routes to the internet gateway it leaves; from one that does not it has nowhere to go, and
			// the routes to the firewall drop.
			if sn := subnets[fw.Owner]; sn != nil && len(doc.SubnetMappings) == 1 &&
				(&defaultVPC{account: fw.Owner, internet: sn.internet, public: sn.public}).isPublicSubnet(doc.SubnetMappings[0].SubnetId) {
				engines[doc.EndpointId] = st
			}
		}
		if err := dp.store.setFirewallState(ctx, fw.ARN, status, sync, st.ip, st.hash); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if err := dp.prune(ctx, want); err != nil {
		errs = append(errs, err.Error())
	}
	if err := dp.applyPolicyRoutes(ctx, subnets, engines); err != nil {
		errs = append(errs, "policy routes: "+err.Error())
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

func (dp *nfwDataplane) compile(ctx context.Context, fw *nfwResource, doc *nfwFirewallDoc, sources []string) (*netfirewall.Config, error) {
	pr, err := dp.store.get(ctx, fw.Owner, nfwKindPolicy, "", doc.FirewallPolicyArn)
	if err != nil || pr == nil {
		return nil, fmt.Errorf("its firewall policy %s cannot be read: %v", doc.FirewallPolicyArn, err)
	}
	var p netfirewall.FirewallPolicy
	if err := json.Unmarshal(pr.Doc, &p); err != nil {
		return nil, err
	}
	groups := map[string]*netfirewall.RuleGroup{}
	for _, ref := range p.StatefulRuleGroupReferences {
		gr, err := dp.store.get(ctx, fw.Owner, nfwKindRuleGroup, "", ref.ResourceArn)
		if err != nil || gr == nil {
			return nil, fmt.Errorf("rule group %s cannot be read: %v", ref.ResourceArn, err)
		}
		var g netfirewall.RuleGroup
		if err := json.Unmarshal(gr.Doc, &g); err != nil {
			return nil, err
		}
		groups[ref.ResourceArn] = &g
	}
	if sources == nil {
		sources = []string{}
	}
	return netfirewall.Compile(fw.ARN, &p, groups, nfwVPCCIDR, sources)
}

func nfwLabels(fw *nfwResource) map[string]string {
	return map[string]string{"app.kubernetes.io/managed-by": nfwManagedBy, nfwLabel: fw.ID, "openinfra.dev/account-id": fw.Owner}
}

// applyEngine writes a firewall's ConfigMap and Deployment.
func (dp *nfwDataplane) applyEngine(ctx context.Context, name string, fw *nfwResource, cfg []byte) error {
	labels := nfwLabels(fw)
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: dp.ns, Labels: labels},
		Data: map[string]string{"config.json": string(cfg)}}
	cur, err := dp.cs.CoreV1().ConfigMaps(dp.ns).Get(ctx, name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		if _, err := dp.cs.CoreV1().ConfigMaps(dp.ns).Create(ctx, cm, metav1.CreateOptions{}); err != nil {
			return err
		}
	case err != nil:
		return err
	case cur.Data["config.json"] != string(cfg):
		cur.Data = cm.Data
		if _, err := dp.cs.CoreV1().ConfigMaps(dp.ns).Update(ctx, cur, metav1.UpdateOptions{}); err != nil {
			return err
		}
	}
	d := dp.deployment(name, labels)
	curD, err := dp.cs.AppsV1().Deployments(dp.ns).Get(ctx, name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		_, err = dp.cs.AppsV1().Deployments(dp.ns).Create(ctx, d, metav1.CreateOptions{})
		return err
	case err != nil:
		return err
	}
	if curD.Annotations["openinfra.dev/engine-spec"] != d.Annotations["openinfra.dev/engine-spec"] {
		curD.Spec = d.Spec
		curD.Annotations = d.Annotations
		_, err = dp.cs.AppsV1().Deployments(dp.ns).Update(ctx, curD, metav1.UpdateOptions{})
	}
	return err
}

// nfwInitScript diverts the packets routed to the engine pod (any destination not the pod's own) into the
// engine's transparent listeners. It is safe to run again. It calls iptables-nft by name: the image's plain
// iptables is a wrapper that picks a backend by rewriting its own symlinks, which a read-only root refuses.
const nfwInitScript = `set -e
for p in tcp:15001 udp:15002; do
  rule="PREROUTING -i eth0 -m addrtype ! --dst-type LOCAL -p ${p%%:*} -j TPROXY --on-port ${p##*:} --on-ip 0.0.0.0 --tproxy-mark 0x1/0x1"
  iptables-nft -t mangle -C $rule 2>/dev/null || iptables-nft -t mangle -A $rule
done
ip rule show | grep -q 'fwmark 0x1/0x1 lookup 100' || ip rule add fwmark 0x1/0x1 lookup 100
ip route replace local 0.0.0.0/0 dev lo table 100
`

func (dp *nfwDataplane) deployment(name string, labels map[string]string) *appsv1.Deployment {
	one := int32(1)
	root := int64(0)
	no := false
	yes := true
	caps := func(add ...corev1.Capability) *corev1.SecurityContext {
		return &corev1.SecurityContext{RunAsUser: &root, RunAsNonRoot: &no, AllowPrivilegeEscalation: &no, ReadOnlyRootFilesystem: &yes,
			Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}, Add: add}}
	}
	spec := appsv1.DeploymentSpec{
		Replicas: &one,
		Strategy: appsv1.DeploymentStrategy{Type: appsv1.RecreateDeploymentStrategyType},
		Selector: &metav1.LabelSelector{MatchLabels: map[string]string{nfwLabel: labels[nfwLabel]}},
		Template: corev1.PodTemplateSpec{
			ObjectMeta: metav1.ObjectMeta{Labels: labels},
			Spec: corev1.PodSpec{
				AutomountServiceAccountToken: &no,
				EnableServiceLinks:           &no,
				SecurityContext:              &corev1.PodSecurityContext{SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}},
				Affinity: &corev1.Affinity{NodeAffinity: &corev1.NodeAffinity{PreferredDuringSchedulingIgnoredDuringExecution: []corev1.PreferredSchedulingTerm{{
					Weight: 100, Preference: corev1.NodeSelectorTerm{MatchExpressions: []corev1.NodeSelectorRequirement{
						{Key: "node-role.kubernetes.io/control-plane", Operator: corev1.NodeSelectorOpDoesNotExist}}}}}}},
				InitContainers: []corev1.Container{{
					Name: "divert", Image: dp.netfilterImg, Command: []string{"/bin/sh", "-c", nfwInitScript},
					SecurityContext: caps("NET_ADMIN", "NET_RAW"),
					Resources:       corev1.ResourceRequirements{Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("64Mi")}},
					// iptables takes its lock in /run (/run/xtables.lock): writable there alone.
					VolumeMounts: []corev1.VolumeMount{{Name: "run", MountPath: "/run"}},
				}},
				Containers: []corev1.Container{{
					Name: "engine", Image: dp.engineImage, Command: []string{"/network-firewall-engine"},
					Args:            []string{"-config", "/etc/network-firewall/config.json"},
					SecurityContext: caps("NET_ADMIN"),
					Ports:           []corev1.ContainerPort{{Name: "status", ContainerPort: nfwEngineStatus}},
					ReadinessProbe: &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/ready", Port: intstr.FromInt(nfwEngineStatus)}},
						PeriodSeconds: 5},
					Resources: corev1.ResourceRequirements{
						Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("50m"), corev1.ResourceMemory: resource.MustParse("32Mi")},
						Limits:   corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("256Mi")},
					},
					VolumeMounts: []corev1.VolumeMount{{Name: "config", MountPath: "/etc/network-firewall", ReadOnly: true}},
				}},
				Volumes: []corev1.Volume{
					{Name: "config", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
						LocalObjectReference: corev1.LocalObjectReference{Name: name}}}},
					{Name: "run", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{Medium: corev1.StorageMediumMemory}}},
				},
			},
		},
	}
	b, _ := json.Marshal(spec)
	sum := sha256.Sum256(b)
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: dp.ns, Labels: labels,
			Annotations: map[string]string{"openinfra.dev/engine-spec": hex.EncodeToString(sum[:8])}},
		Spec: spec,
	}
}

// engine is a firewall engine's state: its pod's address once the pod is ready, and the policy it runs.
func (dp *nfwDataplane) engine(ctx context.Context, name string) engineState {
	pods, err := dp.cs.CoreV1().Pods(dp.ns).List(ctx, metav1.ListOptions{LabelSelector: nfwLabel + "=" + strings.TrimPrefix(name, "nfw-")})
	if err != nil {
		return engineState{}
	}
	for _, p := range pods.Items {
		if p.DeletionTimestamp != nil || p.Status.PodIP == "" {
			continue
		}
		ready := false
		for _, c := range p.Status.Conditions {
			if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
				ready = true
			}
		}
		if !ready {
			continue
		}
		st := engineState{ip: p.Status.PodIP}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://%s:%d/status", p.Status.PodIP, nfwEngineStatus), nil)
		if resp, err := dp.http.Do(req); err == nil {
			var s struct {
				ConfigHash string `json:"configHash"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&s)
			resp.Body.Close()
			st.hash = s.ConfigHash
		}
		return st
	}
	return engineState{}
}

// prune removes the engines of firewalls that no longer exist.
func (dp *nfwDataplane) prune(ctx context.Context, want map[string]bool) error {
	sel := metav1.ListOptions{LabelSelector: "app.kubernetes.io/managed-by=" + nfwManagedBy + "," + nfwLabel}
	ds, err := dp.cs.AppsV1().Deployments(dp.ns).List(ctx, sel)
	if err != nil {
		return err
	}
	for _, d := range ds.Items {
		if !want[d.Name] {
			dp.logger.Info("network firewall engine removed", "deployment", d.Name)
			if err := dp.cs.AppsV1().Deployments(dp.ns).Delete(ctx, d.Name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
				return err
			}
		}
	}
	cms, err := dp.cs.CoreV1().ConfigMaps(dp.ns).List(ctx, sel)
	if err != nil {
		return err
	}
	for _, c := range cms.Items {
		if !want[c.Name] {
			if err := dp.cs.CoreV1().ConfigMaps(dp.ns).Delete(ctx, c.Name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
				return err
			}
		}
	}
	return nil
}

// kubeovnPolicyRoute is an entry of a kube-ovn Vpc's spec.policyRoutes.
type kubeovnPolicyRoute struct {
	Priority  int    `json:"priority"`
	Match     string `json:"match"`
	Action    string `json:"action"`
	NextHopIP string `json:"nextHopIP,omitempty"`
}

func ownPolicyRoute(p kubeovnPolicyRoute) bool {
	return p.Priority >= nfwPolicyBase && p.Priority <= nfwPolicyBase+32
}

// nfwPolicyRoutes are the router's policy routes for the routed subnets: for each destination a subnet routes
// to a firewall or has opened, a reroute to the firewall's ready engine, or a drop.
func nfwPolicyRoutes(subnets map[string]*nfwSubnet, engines map[string]engineState) []kubeovnPolicyRoute {
	var out []kubeovnPolicyRoute
	for _, sn := range subnets {
		if sn.cidr == "" {
			continue
		}
		dests := map[string]string{} // destination -> endpoint ("" for an opened one no route names any more)
		for _, d := range sn.opened {
			if d = strings.TrimSpace(d); d != "" {
				dests[d] = ""
			}
		}
		for _, r := range sn.routes {
			dests[r.Dest] = r.Endpoint
		}
		for d, ep := range dests {
			p, err := netip.ParsePrefix(d)
			if err != nil || !p.Addr().Is4() {
				continue
			}
			match := "ip4.src == " + sn.cidr + " && ip4.dst != " + nfwPrivate
			if p.Bits() > 0 {
				match = "ip4.src == " + sn.cidr + " && ip4.dst == " + p.Masked().String() + " && ip4.dst != " + nfwPrivate
			}
			pr := kubeovnPolicyRoute{Priority: nfwPolicyBase + p.Bits(), Match: match, Action: "drop"}
			if st, ok := engines[ep]; ok && ep != "" && st.ip != "" {
				pr.Action, pr.NextHopIP = "reroute", st.ip
			}
			out = append(out, pr)
		}
	}
	sortPolicyRoutes(out)
	return out
}

func sortPolicyRoutes(rs []kubeovnPolicyRoute) {
	sort.Slice(rs, func(i, j int) bool {
		if rs[i].Priority != rs[j].Priority {
			return rs[i].Priority > rs[j].Priority
		}
		return rs[i].Match < rs[j].Match
	})
}

// applyPolicyRoutes replaces the router's firewall policy routes (its own priority band), keeping every
// other entry (kube-ovn's users, the LAN exposure operator's) as it is. The write is conditional on the
// Vpc's resourceVersion, so an entry another writer adds meanwhile is not lost.
func (dp *nfwDataplane) applyPolicyRoutes(ctx context.Context, subnets map[string]*nfwSubnet, engines map[string]engineState) error {
	ours := nfwPolicyRoutes(subnets, engines)
	vpc, err := dp.dyn.Resource(kubeovnVpcGVR).Get(ctx, dp.router, metav1.GetOptions{})
	if err != nil {
		return err
	}
	raw, _, _ := unstructured.NestedSlice(vpc.Object, "spec", "policyRoutes")
	var cur []kubeovnPolicyRoute
	b, _ := json.Marshal(raw)
	_ = json.Unmarshal(b, &cur)
	var next, mine []kubeovnPolicyRoute
	for _, p := range cur {
		if ownPolicyRoute(p) {
			mine = append(mine, p)
		} else {
			next = append(next, p)
		}
	}
	sortPolicyRoutes(mine)
	if policyRoutesSame(mine, ours) {
		return nil
	}
	next = append(next, ours...)
	if next == nil {
		next = []kubeovnPolicyRoute{}
	}
	patch, _ := json.Marshal([]map[string]any{
		{"op": "test", "path": "/metadata/resourceVersion", "value": vpc.GetResourceVersion()},
		{"op": "add", "path": "/spec/policyRoutes", "value": next},
	})
	if _, err := dp.dyn.Resource(kubeovnVpcGVR).Patch(ctx, dp.router, types.JSONPatchType, patch, metav1.PatchOptions{}); err != nil {
		return err
	}
	dp.logger.Info("network firewall policy routes updated", "routes", len(ours))
	return nil
}

func policyRoutesSame(a, b []kubeovnPolicyRoute) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
