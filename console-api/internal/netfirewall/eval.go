package netfirewall

import (
	"net/netip"
	"strings"
)

// Verdict is what the firewall does with a flow.
type Verdict int

const (
	// Continue: nothing decided the flow when it started; decide again once the application layer is known.
	Continue Verdict = iota
	Pass
	Drop
	Reject
)

func (v Verdict) String() string {
	return [...]string{"continue", "pass", "drop", "reject"}[v]
}

// Flow is one connection or UDP flow, as the firewall sees it from the client's side.
type Flow struct {
	Proto   string // "tcp" or "udp"
	Src     netip.Addr
	SrcPort uint16
	Dst     netip.Addr
	DstPort uint16
	// App is the application protocol the client's first bytes showed: "tls", "http" or "" (neither, or
	// not known yet).
	App string
	// Host is the TLS server name or the HTTP Host, lower case, without a port or trailing dot.
	Host string
}

// Decision is a verdict and the alert rules that matched on the way to it.
type Decision struct {
	Verdict Verdict
	// Rule is the rule that decided, nil for a default action.
	Rule   *Rule
	Alerts []*Rule
	// DefaultAlert is set when a strict-order default alert action applies to the flow.
	DefaultAlert bool
}

// Start decides a flow when it starts, before any application data: only layer 3 and 4 rules can match.
// Continue means the flow may start and must be decided again with Established once the client's first
// bytes are known (a UDP flow has none to wait for: call Established straight away).
func (c *Config) Start(f Flow) Decision {
	if !c.fromSource(f.Src) {
		return Decision{Verdict: Drop}
	}
	switch c.Stateless {
	case "drop":
		return Decision{Verdict: Drop}
	case "pass":
		return Decision{Verdict: Pass}
	}
	d := c.decide(f, false)
	if d.Verdict == Continue && c.Strict && c.DefaultDrop == "strict" {
		d.Verdict = Drop
		d.DefaultAlert = d.DefaultAlert || c.DefaultAlert != ""
	} else if d.Verdict == Continue && c.Strict && c.DefaultAlert == "strict" {
		d.DefaultAlert = true
	}
	return d
}

// Established decides a flow that Start left undecided, now that its application layer is known (f.App
// and f.Host). It never returns Continue.
func (c *Config) Established(f Flow) Decision {
	d := c.decide(f, true)
	if d.Verdict != Continue {
		return d
	}
	if c.Strict {
		if c.DefaultAlert != "" {
			d.DefaultAlert = true
		}
		if c.DefaultDrop != "" {
			d.Verdict = Drop
			return d
		}
	}
	d.Verdict = Pass
	return d
}

func (c *Config) fromSource(a netip.Addr) bool {
	for _, p := range c.sources {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// decide runs the rules that can match at this moment of the flow: layer 3 and 4 rules when it starts,
// TLS and HTTP rules once the application layer is known.
func (c *Config) decide(f Flow, established bool) Decision {
	var d Decision
	var pass, drop, reject *Rule
	for i := range c.Rules {
		r := &c.Rules[i]
		if !r.eligible(f, established) || !r.matches(f) {
			continue
		}
		if r.Action == "alert" {
			d.Alerts = append(d.Alerts, r)
			continue
		}
		if c.Strict {
			d.Rule = r
			d.Verdict = map[string]Verdict{"pass": Pass, "drop": Drop, "reject": Reject}[r.Action]
			return d
		}
		switch r.Action {
		case "pass":
			if pass == nil {
				pass = r
			}
		case "drop":
			if drop == nil {
				drop = r
			}
		case "reject":
			if reject == nil {
				reject = r
			}
		}
	}
	switch {
	case pass != nil:
		d.Verdict, d.Rule = Pass, pass
	case drop != nil:
		d.Verdict, d.Rule = Drop, drop
	case reject != nil:
		d.Verdict, d.Rule = Reject, reject
	}
	return d
}

func (r *Rule) eligible(f Flow, established bool) bool {
	switch r.Proto {
	case "ip":
		return !established
	case "tcp", "udp":
		return !established && r.Proto == f.Proto
	case "tls", "http":
		return established && f.Proto == "tcp" && f.App == r.Proto
	}
	return false
}

func (r *Rule) matches(f Flow) bool {
	fwd := r.Src.contains(f.Src) && r.SrcPort.contains(f.SrcPort) && r.Dst.contains(f.Dst) && r.DstPort.contains(f.DstPort)
	if !fwd && r.Both {
		fwd = r.Src.contains(f.Dst) && r.SrcPort.contains(f.DstPort) && r.Dst.contains(f.Src) && r.DstPort.contains(f.SrcPort)
	}
	if !fwd {
		return false
	}
	if len(r.Domains) == 0 {
		return true
	}
	return MatchDomain(r.Domains, f.Host)
}

// MatchDomain reports whether host matches one of a domain list's targets: a target names that domain
// only, and a target starting with a dot names the domain and all its subdomains.
func MatchDomain(targets []string, host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" {
		return false
	}
	for _, t := range targets {
		t = strings.ToLower(t)
		if strings.HasPrefix(t, ".") {
			if host == t[1:] || strings.HasSuffix(host, t) {
				return true
			}
		} else if host == t {
			return true
		}
	}
	return false
}

func (a *Addrs) contains(ip netip.Addr) bool {
	if a.Any {
		return true
	}
	in := false
	for _, p := range a.nets {
		if p.Contains(ip) {
			in = true
			break
		}
	}
	return in != a.Not
}

func (p *Ports) contains(port uint16) bool {
	if p.Any {
		return true
	}
	in := false
	for _, r := range p.Ranges {
		if port >= r[0] && port <= r[1] {
			in = true
			break
		}
	}
	return in != p.Not
}
