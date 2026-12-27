package netfirewall

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// InvalidRequest is a document the API refuses with InvalidRequestException.
type InvalidRequest struct{ Msg string }

func (e *InvalidRequest) Error() string { return e.Msg }

func invalid(format string, a ...any) error { return &InvalidRequest{Msg: fmt.Sprintf(format, a...)} }

// Config is one firewall's compiled policy: what the engine that carries the firewall's traffic runs.
type Config struct {
	Firewall string `json:"firewall"`
	// Stateless is the stateless default action: "forward" (to the stateful rules), "pass" or "drop".
	Stateless string `json:"stateless"`
	// Strict is STRICT_ORDER: rules are in evaluation order and the first match decides.
	Strict bool `json:"strict,omitempty"`
	// DefaultDrop is the strict-order stateful default drop: "strict", "established" or "".
	DefaultDrop string `json:"defaultDrop,omitempty"`
	// DefaultAlert is the strict-order stateful default alert: "strict", "established" or "".
	DefaultAlert string `json:"defaultAlert,omitempty"`
	// Sources are the subnets whose traffic routes through the firewall. Anything else is dropped.
	Sources []string `json:"sources"`
	Rules   []Rule   `json:"rules"`
	// TCPIdleSeconds is how long an idle TCP flow is kept (0: the engine's default).
	TCPIdleSeconds int `json:"tcpIdleSeconds,omitempty"`

	sources []netip.Prefix
}

// Rule is one compiled stateful rule.
type Rule struct {
	Group   string `json:"group"`
	SID     string `json:"sid,omitempty"`
	Msg     string `json:"msg,omitempty"`
	Action  string `json:"action"` // pass, drop, reject or alert
	Proto   string `json:"proto"`  // ip, tcp, udp, tls or http
	Src     Addrs  `json:"src"`
	SrcPort Ports  `json:"srcPort"`
	Dst     Addrs  `json:"dst"`
	DstPort Ports  `json:"dstPort"`
	// Both is Direction ANY: the rule matches either way round.
	Both bool `json:"both,omitempty"`
	// Domains are the names a TLS or HTTP rule matches; empty matches every TLS or HTTP flow.
	Domains []string `json:"domains,omitempty"`
}

// Addrs is a set of addresses: any address, the union of CIDRs, or everything outside them.
type Addrs struct {
	Any   bool     `json:"any,omitempty"`
	Not   bool     `json:"not,omitempty"`
	CIDRs []string `json:"cidrs,omitempty"`

	nets []netip.Prefix
}

// Ports is a set of ports: any port, the union of ranges, or everything outside them.
type Ports struct {
	Any    bool        `json:"any,omitempty"`
	Not    bool        `json:"not,omitempty"`
	Ranges [][2]uint16 `json:"ranges,omitempty"`
}

var allowedOptions = map[string]bool{"sid": true, "rev": true, "msg": true, "priority": true, "classtype": true, "metadata": true}

var allowedProtocols = map[string]string{"IP": "ip", "TCP": "tcp", "UDP": "udp", "TLS": "tls", "HTTP": "http"}

// ValidateRuleGroup checks a rule group document as CreateRuleGroup and UpdateRuleGroup take it, and
// returns the capacity its rules consume.
func ValidateRuleGroup(g *RuleGroup, typ string, capacity int) (int, error) {
	if typ != TypeStateful {
		if typ == TypeStateless {
			return 0, invalid("stateless rule groups are not supported: use a STATEFUL rule group")
		}
		return 0, invalid("Type must be STATEFUL or STATELESS")
	}
	if g == nil || g.RulesSource == nil {
		return 0, invalid("RuleGroup.RulesSource is required")
	}
	if len(g.ReferenceSets) > 0 {
		return 0, invalid("ReferenceSets are not supported")
	}
	if o := g.GroupOrder(); o != OrderDefault && o != OrderStrict {
		return 0, invalid("StatefulRuleOptions.RuleOrder must be DEFAULT_ACTION_ORDER or STRICT_ORDER")
	}
	src := g.RulesSource
	set := 0
	for _, b := range []bool{src.RulesString != nil, src.RulesSourceList != nil, len(src.StatefulRules) > 0, len(src.StatelessRulesAndCustomActions) > 0} {
		if b {
			set++
		}
	}
	if set != 1 {
		return 0, invalid("RulesSource must set exactly one of RulesString, RulesSourceList and StatefulRules")
	}
	if src.RulesString != nil {
		return 0, invalid("Suricata rule strings (RulesString) are not supported: use RulesSourceList or StatefulRules")
	}
	if len(src.StatelessRulesAndCustomActions) > 0 {
		return 0, invalid("StatelessRulesAndCustomActions is for STATELESS rule groups, which are not supported")
	}
	if err := checkVariables(g.RuleVariables); err != nil {
		return 0, err
	}
	consumed := 0
	if l := src.RulesSourceList; l != nil {
		if len(l.Targets) == 0 {
			return 0, invalid("RulesSourceList.Targets must name at least one domain")
		}
		for _, t := range l.Targets {
			if !validDomain(t) {
				return 0, invalid("RulesSourceList target %q is not a domain name (use example.com, or .example.com for the domain and all its subdomains)", t)
			}
		}
		if len(l.TargetTypes) == 0 {
			return 0, invalid("RulesSourceList.TargetTypes must name TLS_SNI, HTTP_HOST or both")
		}
		for _, t := range l.TargetTypes {
			if t != "TLS_SNI" && t != "HTTP_HOST" {
				return 0, invalid("RulesSourceList target type %q is not TLS_SNI or HTTP_HOST", t)
			}
		}
		if _, ok := listActions[l.GeneratedRulesType]; !ok {
			return 0, invalid("RulesSourceList.GeneratedRulesType must be ALLOWLIST, DENYLIST, REJECTLIST or ALERTLIST")
		}
		consumed = len(l.Targets) * len(l.TargetTypes)
	}
	for i, r := range src.StatefulRules {
		if _, err := compileRule(r, i, "", homeVars(g, []string{"10.0.0.0/8"})); err != nil {
			return 0, err
		}
		consumed++
	}
	if capacity < 1 || capacity > 30000 {
		return 0, invalid("Capacity must be between 1 and 30000")
	}
	if consumed > capacity {
		return 0, invalid("the rule group's rules consume a capacity of %d, more than its Capacity of %d", consumed, capacity)
	}
	return consumed, nil
}

var listActions = map[string]string{"ALLOWLIST": "pass", "DENYLIST": "drop", "REJECTLIST": "reject", "ALERTLIST": "alert"}

func validDomain(t string) bool {
	d := strings.TrimPrefix(strings.ToLower(t), ".")
	if d == "" || len(d) > 253 {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func checkVariables(v *RuleVariables) error {
	if v == nil {
		return nil
	}
	for name, s := range v.IPSets {
		if !validVarName(name) {
			return invalid("rule variable name %q must be letters, digits and underscores, starting with a letter", name)
		}
		if len(s.Definition) == 0 {
			return invalid("IP set %s has no Definition", name)
		}
		for _, c := range s.Definition {
			if _, err := parsePrefix(c); err != nil {
				return invalid("IP set %s: %q is not an address or CIDR block", name, c)
			}
		}
	}
	for name, s := range v.PortSets {
		if !validVarName(name) {
			return invalid("rule variable name %q must be letters, digits and underscores, starting with a letter", name)
		}
		if len(s.Definition) == 0 {
			return invalid("port set %s has no Definition", name)
		}
		for _, p := range s.Definition {
			if _, err := parsePortRange(p); err != nil {
				return invalid("port set %s: %q is not a port or a range like 1024:65535", name, p)
			}
		}
	}
	return nil
}

func validVarName(n string) bool {
	if n == "" || !(n[0] >= 'A' && n[0] <= 'Z' || n[0] >= 'a' && n[0] <= 'z') {
		return false
	}
	for _, c := range n {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// vars is a group's rule variables, with HOME_NET resolved.
type vars struct {
	ip    map[string][]string
	ports map[string][]string
	home  []string
}

func homeVars(g *RuleGroup, home []string) vars {
	v := vars{ip: map[string][]string{}, ports: map[string][]string{}, home: home}
	if g != nil && g.RuleVariables != nil {
		for k, s := range g.RuleVariables.IPSets {
			v.ip[k] = s.Definition
		}
		for k, s := range g.RuleVariables.PortSets {
			v.ports[k] = s.Definition
		}
	}
	if h, ok := v.ip["HOME_NET"]; ok {
		v.home = h
	}
	return v
}

// ValidatePolicy checks a firewall policy document on its own, before its rule groups are looked up.
func ValidatePolicy(p *FirewallPolicy) error {
	if p == nil {
		return invalid("FirewallPolicy is required")
	}
	for name, acts := range map[string][]string{"StatelessDefaultActions": p.StatelessDefaultActions, "StatelessFragmentDefaultActions": p.StatelessFragmentDefaultActions} {
		if len(acts) != 1 {
			return invalid("%s must be exactly one of aws:pass, aws:drop and aws:forward_to_sfe", name)
		}
		switch acts[0] {
		case "aws:pass", "aws:drop", "aws:forward_to_sfe":
		default:
			return invalid("%s %q is not supported: use aws:pass, aws:drop or aws:forward_to_sfe", name, acts[0])
		}
	}
	if len(p.StatelessCustomActions) > 0 || len(p.StatelessRuleGroupReferences) > 0 {
		return invalid("stateless rule groups and custom actions are not supported")
	}
	if p.TLSInspectionConfigurationArn != "" {
		return invalid("TLS inspection configurations are not supported")
	}
	order := p.PolicyOrder()
	if order != OrderDefault && order != OrderStrict {
		return invalid("StatefulEngineOptions.RuleOrder must be DEFAULT_ACTION_ORDER or STRICT_ORDER")
	}
	if e := p.StatefulEngineOptions; e != nil {
		switch e.StreamExceptionPolicy {
		case "", "DROP", "CONTINUE", "REJECT":
		default:
			return invalid("StatefulEngineOptions.StreamExceptionPolicy must be DROP, CONTINUE or REJECT")
		}
	}
	if len(p.StatefulDefaultActions) > 0 && order != OrderStrict {
		return invalid("StatefulDefaultActions can only be set when StatefulEngineOptions.RuleOrder is STRICT_ORDER")
	}
	drops, alerts := 0, 0
	for _, a := range p.StatefulDefaultActions {
		switch a {
		case "aws:drop_strict", "aws:drop_established":
			drops++
		case "aws:alert_strict", "aws:alert_established":
			alerts++
		default:
			return invalid("stateful default action %q is not supported: use aws:drop_strict, aws:drop_established, aws:alert_strict or aws:alert_established", a)
		}
	}
	if drops > 1 || alerts > 1 {
		return invalid("StatefulDefaultActions can hold at most one drop action and one alert action")
	}
	seen := map[int]bool{}
	arns := map[string]bool{}
	for _, ref := range p.StatefulRuleGroupReferences {
		if ref.ResourceArn == "" {
			return invalid("each StatefulRuleGroupReferences entry needs a ResourceArn")
		}
		if arns[ref.ResourceArn] {
			return invalid("rule group %s is referenced more than once", ref.ResourceArn)
		}
		arns[ref.ResourceArn] = true
		if order == OrderStrict {
			if ref.Priority == nil {
				return invalid("each stateful rule group reference needs a Priority when the policy's rule order is STRICT_ORDER")
			}
			if seen[*ref.Priority] {
				return invalid("two stateful rule group references have Priority %d", *ref.Priority)
			}
			seen[*ref.Priority] = true
		} else if ref.Priority != nil {
			return invalid("Priority can only be set on a stateful rule group reference when the policy's rule order is STRICT_ORDER")
		}
		if ref.Override != nil && ref.Override.Action != "" && ref.Override.Action != "DROP_TO_ALERT" {
			return invalid("Override.Action must be DROP_TO_ALERT")
		}
	}
	if p.PolicyVariables != nil {
		for k, s := range p.PolicyVariables.RuleVariables {
			if k != "HOME_NET" {
				return invalid("PolicyVariables.RuleVariables can only define HOME_NET")
			}
			for _, c := range s.Definition {
				if _, err := parsePrefix(c); err != nil {
					return invalid("HOME_NET: %q is not an address or CIDR block", c)
				}
			}
		}
	}
	return nil
}

// Compile builds a firewall's Config from its policy and the rule groups the policy references (by ARN).
// vpcCIDR is HOME_NET when neither the policy nor a group defines it; sources are the subnets that route
// through the firewall.
func Compile(firewallArn string, p *FirewallPolicy, groups map[string]*RuleGroup, vpcCIDR string, sources []string) (*Config, error) {
	if err := ValidatePolicy(p); err != nil {
		return nil, err
	}
	c := &Config{Firewall: firewallArn, Sources: sources, Strict: p.PolicyOrder() == OrderStrict}
	switch p.StatelessDefaultActions[0] {
	case "aws:pass":
		c.Stateless = "pass"
	case "aws:drop":
		c.Stateless = "drop"
	default:
		c.Stateless = "forward"
	}
	for _, a := range p.StatefulDefaultActions {
		switch a {
		case "aws:drop_strict":
			c.DefaultDrop = "strict"
		case "aws:drop_established":
			c.DefaultDrop = "established"
		case "aws:alert_strict":
			c.DefaultAlert = "strict"
		case "aws:alert_established":
			c.DefaultAlert = "established"
		}
	}
	if e := p.StatefulEngineOptions; e != nil && e.FlowTimeouts != nil {
		c.TCPIdleSeconds = e.FlowTimeouts.TcpIdleTimeoutSeconds
	}
	home := []string{vpcCIDR}
	if p.PolicyVariables != nil {
		if h, ok := p.PolicyVariables.RuleVariables["HOME_NET"]; ok && len(h.Definition) > 0 {
			home = h.Definition
		}
	}
	refs := append([]StatefulRuleGroupReference(nil), p.StatefulRuleGroupReferences...)
	if c.Strict {
		sort.SliceStable(refs, func(i, j int) bool { return *refs[i].Priority < *refs[j].Priority })
	}
	for _, ref := range refs {
		g, ok := groups[ref.ResourceArn]
		if !ok || g == nil {
			return nil, invalid("rule group %s does not exist", ref.ResourceArn)
		}
		if g.GroupOrder() != p.PolicyOrder() {
			return nil, invalid("rule group %s uses %s but the policy uses %s: a policy's stateful rule groups must use its rule order", ref.ResourceArn, g.GroupOrder(), p.PolicyOrder())
		}
		rules, err := compileGroup(ref.ResourceArn, g, home)
		if err != nil {
			return nil, err
		}
		if ref.Override != nil && ref.Override.Action == "DROP_TO_ALERT" {
			for i := range rules {
				if rules[i].Action == "drop" || rules[i].Action == "reject" {
					rules[i].Action = "alert"
				}
			}
		}
		c.Rules = append(c.Rules, rules...)
	}
	if err := c.Prepare(); err != nil {
		return nil, err
	}
	return c, nil
}

func compileGroup(arn string, g *RuleGroup, home []string) ([]Rule, error) {
	if g.RulesSource == nil {
		return nil, invalid("rule group %s has no RulesSource", arn)
	}
	v := homeVars(g, home)
	if l := g.RulesSource.RulesSourceList; l != nil {
		return domainListRules(arn, l, v)
	}
	var out []Rule
	for i, r := range g.RulesSource.StatefulRules {
		cr, err := compileRule(r, i, arn, v)
		if err != nil {
			return nil, err
		}
		out = append(out, cr)
	}
	return out, nil
}

// domainListRules are the rules AWS generates from a domain list: for each target type, a rule matching
// the listed names, and for an allowlist a closing rule dropping every other flow of that type.
func domainListRules(arn string, l *RulesSourceList, v vars) ([]Rule, error) {
	src, err := parseAddrs("$HOME_NET", v)
	if err != nil {
		return nil, err
	}
	dst, err := parseAddrs("$EXTERNAL_NET", v)
	if err != nil {
		return nil, err
	}
	action := listActions[l.GeneratedRulesType]
	var domains []string
	for _, t := range l.Targets {
		domains = append(domains, strings.ToLower(t))
	}
	var out []Rule
	for _, t := range l.TargetTypes {
		proto := "tls"
		if t == "HTTP_HOST" {
			proto = "http"
		}
		out = append(out, Rule{Group: arn, Action: action, Proto: proto, Src: src, SrcPort: Ports{Any: true}, Dst: dst, DstPort: Ports{Any: true},
			Domains: domains, Msg: "matching " + strings.ToUpper(proto) + " " + strings.ToLower(l.GeneratedRulesType) + "ed FQDNs"})
	}
	if l.GeneratedRulesType == "ALLOWLIST" {
		for _, t := range l.TargetTypes {
			proto := "tls"
			if t == "HTTP_HOST" {
				proto = "http"
			}
			out = append(out, Rule{Group: arn, Action: "drop", Proto: proto, Src: src, SrcPort: Ports{Any: true}, Dst: dst, DstPort: Ports{Any: true},
				Msg: "not matching any " + strings.ToUpper(proto) + " allowlisted FQDNs"})
		}
	}
	return out, nil
}

func compileRule(r StatefulRule, i int, arn string, v vars) (Rule, error) {
	action := map[string]string{ActionPass: "pass", ActionDrop: "drop", ActionReject: "reject", ActionAlert: "alert"}[r.Action]
	if action == "" {
		return Rule{}, invalid("stateful rule %d: Action must be PASS, DROP, REJECT or ALERT", i+1)
	}
	h := r.Header
	if h == nil {
		return Rule{}, invalid("stateful rule %d: Header is required", i+1)
	}
	proto, ok := allowedProtocols[strings.ToUpper(h.Protocol)]
	if !ok {
		return Rule{}, invalid("stateful rule %d: protocol %q is not supported: use IP, TCP, UDP, TLS or HTTP", i+1, h.Protocol)
	}
	out := Rule{Group: arn, Action: action, Proto: proto}
	var err error
	if out.Src, err = parseAddrs(h.Source, v); err != nil {
		return Rule{}, invalid("stateful rule %d: Source: %v", i+1, err)
	}
	if out.Dst, err = parseAddrs(h.Destination, v); err != nil {
		return Rule{}, invalid("stateful rule %d: Destination: %v", i+1, err)
	}
	if out.SrcPort, err = parsePorts(h.SourcePort, v); err != nil {
		return Rule{}, invalid("stateful rule %d: SourcePort: %v", i+1, err)
	}
	if out.DstPort, err = parsePorts(h.DestinationPort, v); err != nil {
		return Rule{}, invalid("stateful rule %d: DestinationPort: %v", i+1, err)
	}
	switch strings.ToUpper(h.Direction) {
	case "FORWARD":
	case "ANY":
		out.Both = true
	default:
		return Rule{}, invalid("stateful rule %d: Direction must be FORWARD or ANY", i+1)
	}
	for _, o := range r.RuleOptions {
		k := strings.ToLower(o.Keyword)
		if !allowedOptions[k] {
			return Rule{}, invalid("stateful rule %d: rule option %q is not supported (supported: sid, rev, msg, priority, classtype, metadata)", i+1, o.Keyword)
		}
		if k == "sid" && len(o.Settings) > 0 {
			out.SID = o.Settings[0]
		}
		if k == "msg" && len(o.Settings) > 0 {
			out.Msg = strings.Trim(o.Settings[0], `"`)
		}
	}
	return out, nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func parsePortRange(s string) ([2]uint16, error) {
	s = strings.TrimSpace(s)
	lo, hi, isRange := strings.Cut(s, ":")
	a, err := strconv.ParseUint(lo, 10, 16)
	if err != nil {
		return [2]uint16{}, err
	}
	b := a
	if isRange {
		if b, err = strconv.ParseUint(hi, 10, 16); err != nil {
			return [2]uint16{}, err
		}
	}
	if a > b {
		return [2]uint16{}, fmt.Errorf("range %s runs backwards", s)
	}
	return [2]uint16{uint16(a), uint16(b)}, nil
}

func splitList(s string) ([]string, bool) {
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		var out []string
		for _, it := range strings.Split(s[1:len(s)-1], ",") {
			if it = strings.TrimSpace(it); it != "" {
				out = append(out, it)
			}
		}
		return out, true
	}
	return []string{s}, false
}

func parseAddrs(spec string, v vars) (Addrs, error) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return Addrs{}, fmt.Errorf("an address is required (ANY, a CIDR block or a variable)")
	}
	not := strings.HasPrefix(s, "!")
	s = strings.TrimPrefix(s, "!")
	if strings.EqualFold(s, "ANY") {
		if not {
			return Addrs{}, fmt.Errorf("!ANY matches nothing")
		}
		return Addrs{Any: true}, nil
	}
	items, _ := splitList(s)
	var out Addrs
	for _, it := range items {
		if strings.HasPrefix(it, "!") {
			return Addrs{}, fmt.Errorf("negation inside a list is not supported")
		}
		if strings.HasPrefix(it, "$") {
			name := it[1:]
			switch {
			case name == "HOME_NET" && v.ip["HOME_NET"] == nil:
				out.CIDRs = append(out.CIDRs, v.home...)
			case name == "EXTERNAL_NET" && v.ip["EXTERNAL_NET"] == nil:
				if len(items) != 1 {
					return Addrs{}, fmt.Errorf("$EXTERNAL_NET cannot be combined with other addresses in a list")
				}
				return Addrs{Not: !not, CIDRs: append([]string(nil), v.home...)}, nil
			default:
				d, ok := v.ip[name]
				if !ok {
					return Addrs{}, fmt.Errorf("variable $%s is not defined in the rule group's IPSets", name)
				}
				out.CIDRs = append(out.CIDRs, d...)
			}
			continue
		}
		p, err := parsePrefix(it)
		if err != nil {
			return Addrs{}, fmt.Errorf("%q is not an address or CIDR block", it)
		}
		out.CIDRs = append(out.CIDRs, p.String())
	}
	out.Not = not
	return out, nil
}

func parsePorts(spec string, v vars) (Ports, error) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return Ports{}, fmt.Errorf("a port is required (ANY, a port, a range like 1024:65535 or a variable)")
	}
	not := strings.HasPrefix(s, "!")
	s = strings.TrimPrefix(s, "!")
	if strings.EqualFold(s, "ANY") {
		if not {
			return Ports{}, fmt.Errorf("!ANY matches nothing")
		}
		return Ports{Any: true}, nil
	}
	items, _ := splitList(s)
	var out Ports
	for _, it := range items {
		if strings.HasPrefix(it, "$") {
			d, ok := v.ports[it[1:]]
			if !ok {
				return Ports{}, fmt.Errorf("variable %s is not defined in the rule group's PortSets", it)
			}
			for _, pr := range d {
				r, err := parsePortRange(pr)
				if err != nil {
					return Ports{}, err
				}
				out.Ranges = append(out.Ranges, r)
			}
			continue
		}
		r, err := parsePortRange(it)
		if err != nil {
			return Ports{}, fmt.Errorf("%q is not a port or a range like 1024:65535", it)
		}
		out.Ranges = append(out.Ranges, r)
	}
	out.Not = not
	return out, nil
}

// Prepare parses a Config's addresses (after it is read back from JSON).
func (c *Config) Prepare() error {
	c.sources = nil
	for _, s := range c.Sources {
		p, err := parsePrefix(s)
		if err != nil {
			return fmt.Errorf("source %q: %w", s, err)
		}
		c.sources = append(c.sources, p)
	}
	for i := range c.Rules {
		for _, a := range []*Addrs{&c.Rules[i].Src, &c.Rules[i].Dst} {
			a.nets = nil
			for _, s := range a.CIDRs {
				p, err := parsePrefix(s)
				if err != nil {
					return fmt.Errorf("rule %d: %q: %w", i+1, s, err)
				}
				a.nets = append(a.nets, p)
			}
		}
	}
	return nil
}
