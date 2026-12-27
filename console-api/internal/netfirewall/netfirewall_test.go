package netfirewall

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const (
	vpc       = "172.31.0.0/16"
	instance  = "172.31.16.10"
	server    = "203.0.113.10" // the game server (TEST-NET-3)
	ingest    = "198.51.100.20"
	elsewhere = "192.0.2.99"
)

func intp(i int) *int { return &i }

// streamGroups is a streaming instance's case: an allowlist of two ingest names for one instance, the game server by
// address, and everything else dropped.
func streamGroups(t *testing.T) (*FirewallPolicy, map[string]*RuleGroup) {
	t.Helper()
	ingests := &RuleGroup{
		RuleVariables: &RuleVariables{IPSets: map[string]IPSet{"HOME_NET": {Definition: []string{instance + "/32"}}}},
		RulesSource: &RulesSource{RulesSourceList: &RulesSourceList{
			Targets: []string{"stream.example.com", "ingest.media.example.net"}, TargetTypes: []string{"TLS_SNI"}, GeneratedRulesType: "ALLOWLIST"}},
		StatefulRuleOptions: &StatefulRuleOptions{RuleOrder: OrderStrict},
	}
	game := &RuleGroup{
		RulesSource: &RulesSource{StatefulRules: []StatefulRule{{Action: ActionPass,
			Header:      &Header{Protocol: "UDP", Source: instance, SourcePort: "ANY", Direction: "FORWARD", Destination: server, DestinationPort: "7777:7790"},
			RuleOptions: []RuleOption{{Keyword: "sid", Settings: []string{"1"}}}}}},
		StatefulRuleOptions: &StatefulRuleOptions{RuleOrder: OrderStrict},
	}
	for _, g := range []*RuleGroup{ingests, game} {
		if _, err := ValidateRuleGroup(g, TypeStateful, 100); err != nil {
			t.Fatalf("ValidateRuleGroup: %v", err)
		}
	}
	p := &FirewallPolicy{
		StatelessDefaultActions: []string{"aws:forward_to_sfe"}, StatelessFragmentDefaultActions: []string{"aws:forward_to_sfe"},
		StatefulEngineOptions:  &StatefulEngineOptions{RuleOrder: OrderStrict},
		StatefulDefaultActions: []string{"aws:drop_established"},
		StatefulRuleGroupReferences: []StatefulRuleGroupReference{
			{ResourceArn: "arn:aws:network-firewall:us-east-1:111122223333:stateful-rulegroup/ingests", Priority: intp(10)},
			{ResourceArn: "arn:aws:network-firewall:us-east-1:111122223333:stateful-rulegroup/game", Priority: intp(20)},
		},
	}
	return p, map[string]*RuleGroup{
		"arn:aws:network-firewall:us-east-1:111122223333:stateful-rulegroup/ingests": ingests,
		"arn:aws:network-firewall:us-east-1:111122223333:stateful-rulegroup/game":    game,
	}
}

func compileRoundTrip(t *testing.T, p *FirewallPolicy, g map[string]*RuleGroup) *Config {
	t.Helper()
	c, err := Compile("arn:aws:network-firewall:us-east-1:111122223333:firewall/stream", p, g, vpc, []string{"172.31.16.0/20"})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	// The engine reads the Config back from JSON.
	b, _ := json.Marshal(c)
	var back Config
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if err := back.Prepare(); err != nil {
		t.Fatal(err)
	}
	return &back
}

func flow(proto, src, dst string, dport uint16) Flow {
	return Flow{Proto: proto, Src: netip.MustParseAddr(src), SrcPort: 50000, Dst: netip.MustParseAddr(dst), DstPort: dport}
}

func decideAll(c *Config, f Flow) Verdict {
	d := c.Start(f)
	if d.Verdict != Continue {
		return d.Verdict
	}
	return c.Established(f).Verdict
}

func TestStreamPolicy(t *testing.T) {
	p, g := streamGroups(t)
	c := compileRoundTrip(t, p, g)
	tlsTo := func(src, host string) Flow {
		f := flow("tcp", src, ingest, 443)
		f.App, f.Host = "tls", host
		return f
	}
	cases := []struct {
		name string
		f    Flow
		want Verdict
	}{
		{"the first name", tlsTo(instance, "stream.example.com"), Pass},
		{"the second name", tlsTo(instance, "ingest.media.example.net"), Pass},
		{"a name not on the list", tlsTo(instance, "www.example.com"), Drop},
		{"a subdomain of a listed name", tlsTo(instance, "x.stream.example.com"), Drop},
		{"TLS with no server name", tlsTo(instance, ""), Drop},
		{"another instance asking for a listed name", tlsTo("172.31.16.11", "stream.example.com"), Drop},
		{"plain TCP to a raw address", flow("tcp", instance, elsewhere, 443), Drop},
		{"HTTP to a listed name (only TLS_SNI is listed)", func() Flow {
			f := flow("tcp", instance, ingest, 80)
			f.App, f.Host = "http", "stream.example.com"
			return f
		}(), Drop},
		{"the game server over UDP", flow("udp", instance, server, 7777), Pass},
		{"the game server's last port", flow("udp", instance, server, 7790), Pass},
		{"the game server outside the range", flow("udp", instance, server, 27029), Drop},
		{"UDP anywhere else", flow("udp", instance, elsewhere, 53), Drop},
		{"a source outside the routed subnets", tlsTo("172.31.32.5", "stream.example.com"), Drop},
	}
	for _, tc := range cases {
		if got := decideAll(c, tc.f); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestDropStrictStopsDomainRules(t *testing.T) {
	p, g := streamGroups(t)
	p.StatefulDefaultActions = []string{"aws:drop_strict"}
	c := compileRoundTrip(t, p, g)
	f := flow("tcp", instance, ingest, 443)
	f.App, f.Host = "tls", "stream.example.com"
	if got := c.Start(f).Verdict; got != Drop {
		t.Fatalf("aws:drop_strict: a TCP flow no layer 4 rule passes must be dropped as it starts, got %v", got)
	}
	if got := decideAll(c, flow("udp", instance, server, 7777)); got != Pass {
		t.Fatalf("aws:drop_strict still lets the layer 4 pass rule through, got %v", got)
	}
}

func TestDefaultActionOrder(t *testing.T) {
	allow := &RuleGroup{RulesSource: &RulesSource{RulesSourceList: &RulesSourceList{Targets: []string{".example.com"}, TargetTypes: []string{"TLS_SNI", "HTTP_HOST"}, GeneratedRulesType: "ALLOWLIST"}}}
	dropTCP := &RuleGroup{RulesSource: &RulesSource{StatefulRules: []StatefulRule{{Action: ActionDrop,
		Header: &Header{Protocol: "TCP", Source: "$HOME_NET", SourcePort: "ANY", Direction: "FORWARD", Destination: "ANY", DestinationPort: "25"}}}}}
	p := &FirewallPolicy{StatelessDefaultActions: []string{"aws:forward_to_sfe"}, StatelessFragmentDefaultActions: []string{"aws:forward_to_sfe"},
		StatefulRuleGroupReferences: []StatefulRuleGroupReference{{ResourceArn: "a"}, {ResourceArn: "d"}}}
	c := compileRoundTrip(t, p, map[string]*RuleGroup{"a": allow, "d": dropTCP})
	tls := func(host string) Flow { f := flow("tcp", instance, ingest, 443); f.App, f.Host = "tls", host; return f }
	for host, want := range map[string]Verdict{"example.com": Pass, "www.example.com": Pass, "example.org": Drop, "badexample.com": Drop} {
		if got := decideAll(c, tls(host)); got != want {
			t.Errorf("default order, TLS to %s: got %v, want %v", host, got, want)
		}
	}
	if got := decideAll(c, flow("tcp", instance, elsewhere, 25)); got != Drop {
		t.Errorf("the layer 4 drop rule: got %v", got)
	}
	if got := decideAll(c, flow("udp", instance, elsewhere, 123)); got != Pass {
		t.Errorf("default order passes what no rule decides: got %v", got)
	}
	if got := decideAll(c, flow("tcp", instance, elsewhere, 22)); got != Pass {
		t.Errorf("default order: a raw TCP flow no rule matches passes: got %v", got)
	}
}

func TestDropToAlertOverride(t *testing.T) {
	p, g := streamGroups(t)
	p.StatefulRuleGroupReferences[0].Override = &GroupOverride{Action: "DROP_TO_ALERT"}
	c := compileRoundTrip(t, p, g)
	f := flow("tcp", instance, ingest, 443)
	f.App, f.Host = "tls", "www.example.com"
	d := c.Start(f)
	if d.Verdict != Continue {
		t.Fatalf("start: %v", d.Verdict)
	}
	e := c.Established(f)
	if e.Verdict != Drop || len(e.Alerts) == 0 {
		t.Fatalf("the allowlist's drop becomes an alert and the default drop still applies: %+v", e)
	}
}

func TestStatelessDefaults(t *testing.T) {
	p, g := streamGroups(t)
	p.StatelessDefaultActions = []string{"aws:pass"}
	if got := decideAll(compileRoundTrip(t, p, g), flow("tcp", instance, elsewhere, 22)); got != Pass {
		t.Errorf("aws:pass: got %v", got)
	}
	p.StatelessDefaultActions = []string{"aws:drop"}
	if got := decideAll(compileRoundTrip(t, p, g), flow("udp", instance, server, 7777)); got != Drop {
		t.Errorf("aws:drop: got %v", got)
	}
}

func TestDirectionAnyAndVariables(t *testing.T) {
	g := &RuleGroup{
		RuleVariables: &RuleVariables{IPSets: map[string]IPSet{"SERVERS": {Definition: []string{"203.0.113.0/24"}}}, PortSets: map[string]PortSet{"GAME": {Definition: []string{"7800:7810", "7777"}}}},
		RulesSource: &RulesSource{StatefulRules: []StatefulRule{{Action: ActionPass,
			Header: &Header{Protocol: "UDP", Source: "$SERVERS", SourcePort: "$GAME", Direction: "ANY", Destination: "$HOME_NET", DestinationPort: "ANY"}}}},
		StatefulRuleOptions: &StatefulRuleOptions{RuleOrder: OrderStrict},
	}
	p := &FirewallPolicy{StatelessDefaultActions: []string{"aws:forward_to_sfe"}, StatelessFragmentDefaultActions: []string{"aws:forward_to_sfe"},
		StatefulEngineOptions: &StatefulEngineOptions{RuleOrder: OrderStrict}, StatefulDefaultActions: []string{"aws:drop_strict"},
		StatefulRuleGroupReferences: []StatefulRuleGroupReference{{ResourceArn: "g", Priority: intp(1)}}}
	c := compileRoundTrip(t, p, map[string]*RuleGroup{"g": g})
	f := flow("udp", instance, server, 7777) // the reverse of the rule, which Direction ANY matches
	if got := decideAll(c, f); got != Pass {
		t.Errorf("Direction ANY, reversed: got %v", got)
	}
	if got := decideAll(c, flow("udp", instance, server, 7778)); got != Drop {
		t.Errorf("a port outside the port set: got %v", got)
	}
}

func TestValidation(t *testing.T) {
	str := "pass tcp any any -> any any (sid:1;)"
	bad := []struct {
		name string
		g    *RuleGroup
		typ  string
		want string
	}{
		{"stateless", &RuleGroup{RulesSource: &RulesSource{}}, TypeStateless, "stateless rule groups are not supported"},
		{"rule strings", &RuleGroup{RulesSource: &RulesSource{RulesString: &str}}, TypeStateful, "RulesString"},
		{"bad domain", &RuleGroup{RulesSource: &RulesSource{RulesSourceList: &RulesSourceList{Targets: []string{"*.example.com"}, TargetTypes: []string{"TLS_SNI"}, GeneratedRulesType: "ALLOWLIST"}}}, TypeStateful, "not a domain name"},
		{"protocol", &RuleGroup{RulesSource: &RulesSource{StatefulRules: []StatefulRule{{Action: ActionPass, Header: &Header{Protocol: "SSH", Source: "ANY", SourcePort: "ANY", Direction: "FORWARD", Destination: "ANY", DestinationPort: "ANY"}}}}}, TypeStateful, "not supported"},
		{"option", &RuleGroup{RulesSource: &RulesSource{StatefulRules: []StatefulRule{{Action: ActionPass, Header: &Header{Protocol: "TCP", Source: "ANY", SourcePort: "ANY", Direction: "FORWARD", Destination: "ANY", DestinationPort: "ANY"}, RuleOptions: []RuleOption{{Keyword: "flow", Settings: []string{"established"}}}}}}}, TypeStateful, "rule option"},
		{"undefined variable", &RuleGroup{RulesSource: &RulesSource{StatefulRules: []StatefulRule{{Action: ActionPass, Header: &Header{Protocol: "TCP", Source: "$NOPE", SourcePort: "ANY", Direction: "FORWARD", Destination: "ANY", DestinationPort: "ANY"}}}}}, TypeStateful, "not defined"},
	}
	for _, tc := range bad {
		_, err := ValidateRuleGroup(tc.g, tc.typ, 100)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error containing %q", tc.name, err, tc.want)
		}
	}
	p, g := streamGroups(t)
	g["arn:aws:network-firewall:us-east-1:111122223333:stateful-rulegroup/game"].StatefulRuleOptions = nil
	if _, err := Compile("fw", p, g, vpc, nil); err == nil || !strings.Contains(err.Error(), "rule order") {
		t.Errorf("a default-order group in a strict policy: %v", err)
	}
	p, _ = streamGroups(t)
	p.StatefulDefaultActions = []string{"aws:drop_strict", "aws:drop_established"}
	if err := ValidatePolicy(p); err == nil {
		t.Error("two drop default actions must be refused")
	}
	p, _ = streamGroups(t)
	p.StatefulEngineOptions = nil
	if err := ValidatePolicy(p); err == nil {
		t.Error("default actions and priorities without STRICT_ORDER must be refused")
	}
}

func clientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	c, s := net.Pipe()
	defer s.Close()
	go func() {
		cl := tls.Client(c, &tls.Config{ServerName: serverName, InsecureSkipVerify: true}) //nolint:gosec // only the ClientHello is read
		_ = cl.SetDeadline(time.Now().Add(2 * time.Second))
		_ = cl.Handshake()
		c.Close()
	}()
	_ = s.SetReadDeadline(time.Now().Add(2 * time.Second))
	var buf []byte
	tmp := make([]byte, 4096)
	for {
		n, err := s.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if sn := Sniff(buf); !sn.More || err != nil {
			return buf
		}
		if err == io.EOF {
			return buf
		}
	}
}

func TestSniff(t *testing.T) {
	hello := clientHello(t, "Stream.EXAMPLE.com")
	if got := Sniff(hello); got.App != "tls" || got.Host != "stream.example.com" || got.More {
		t.Fatalf("ClientHello: %+v", got)
	}
	if got := Sniff(hello[:20]); !got.More || got.App != "tls" {
		t.Fatalf("a partial ClientHello needs more: %+v", got)
	}
	// The same hello split across two handshake records.
	body := hello[5:]
	split := append([]byte{0x16, 0x03, 0x01, 0, 40}, body[:40]...)
	rest := body[40:]
	split = append(split, 0x16, 0x03, 0x01, byte(len(rest)>>8), byte(len(rest)))
	split = append(split, rest...)
	if got := Sniff(split); got.Host != "stream.example.com" {
		t.Fatalf("a ClientHello across two records: %+v", got)
	}
	if got := Sniff(clientHello(t, "")); got.App != "tls" || got.Host != "" {
		t.Fatalf("no server name: %+v", got)
	}
	if got := Sniff([]byte("GET / HTTP/1.1\r\nHost: Example.COM:8080\r\nAccept: */*\r\n\r\n")); got.App != "http" || got.Host != "example.com" {
		t.Fatalf("HTTP: %+v", got)
	}
	if got := Sniff([]byte("GET / HTTP/1.1\r\nHost: exa")); !got.More {
		t.Fatalf("a partial HTTP request needs more: %+v", got)
	}
	if got := Sniff([]byte("GE")); !got.More {
		t.Fatalf("the start of a method needs more: %+v", got)
	}
	if got := Sniff([]byte("SSH-2.0-OpenSSH_9.6\r\n")); got.App != "" || got.More {
		t.Fatalf("neither TLS nor HTTP: %+v", got)
	}
}
