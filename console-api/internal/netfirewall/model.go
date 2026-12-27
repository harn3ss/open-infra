// Package netfirewall is AWS Network Firewall's stateful rule engine, as open-infra runs it: the rule group
// and firewall policy documents in the shapes the network-firewall API takes (RuleGroup, FirewallPolicy),
// their validation, their compilation into one ordered rule list per firewall (Config), and the decision
// that list makes for a flow (Config.Decide).
//
// The engine runs what a rule group can say without Suricata rule strings:
//   - domain lists (RulesSourceList): TLS_SNI and HTTP_HOST targets as ALLOWLIST, DENYLIST, REJECTLIST or
//     ALERTLIST, with the rules AWS generates from them (an allowlist passes the listed names and drops
//     every other TLS or HTTP flow from HOME_NET);
//   - standard stateful rules (StatefulRules): PASS, DROP, REJECT and ALERT on IP, TCP, UDP, TLS and HTTP
//     5-tuples, with FORWARD or ANY direction, addresses and ports as values, lists, ranges or rule
//     variables.
//
// Decisions follow the stateful engine's two moments in a flow. When it starts (a TCP connection opening,
// a UDP flow's first datagram) only the layer 3 and 4 rules can match. Once the client has sent its first
// bytes the application layer is known (a TLS ClientHello's server name, an HTTP request's Host), and the
// TLS and HTTP rules, the generated domain-list rules among them, can match too. Under the default action
// order a matching pass wins over drop, drop over reject, and a flow no rule decides passes. Under strict
// order the first matching rule decides, and the policy's stateful default actions decide the rest:
// aws:drop_strict drops a flow no rule passes when it starts (so no application-layer rule ever sees it),
// aws:drop_established lets it start and drops it if nothing passes it once the application layer is known.
package netfirewall

// RuleGroup is the network-firewall API's RuleGroup object.
type RuleGroup struct {
	RuleVariables       *RuleVariables       `json:"RuleVariables,omitempty"`
	ReferenceSets       map[string]any       `json:"ReferenceSets,omitempty"`
	RulesSource         *RulesSource         `json:"RulesSource,omitempty"`
	StatefulRuleOptions *StatefulRuleOptions `json:"StatefulRuleOptions,omitempty"`
}

// RuleVariables holds a rule group's IP set and port set variables.
type RuleVariables struct {
	IPSets   map[string]IPSet   `json:"IPSets,omitempty"`
	PortSets map[string]PortSet `json:"PortSets,omitempty"`
}

// IPSet is a list of addresses in CIDR notation.
type IPSet struct {
	Definition []string `json:"Definition"`
}

// PortSet is a list of ports and port ranges.
type PortSet struct {
	Definition []string `json:"Definition"`
}

// RulesSource is where a rule group's rules come from. Exactly one member is set.
type RulesSource struct {
	RulesString                    *string          `json:"RulesString,omitempty"`
	RulesSourceList                *RulesSourceList `json:"RulesSourceList,omitempty"`
	StatefulRules                  []StatefulRule   `json:"StatefulRules,omitempty"`
	StatelessRulesAndCustomActions map[string]any   `json:"StatelessRulesAndCustomActions,omitempty"`
}

// RulesSourceList is a domain list.
type RulesSourceList struct {
	Targets            []string `json:"Targets"`
	TargetTypes        []string `json:"TargetTypes"`
	GeneratedRulesType string   `json:"GeneratedRulesType"`
}

// StatefulRule is one standard stateful rule.
type StatefulRule struct {
	Action      string       `json:"Action"`
	Header      *Header      `json:"Header"`
	RuleOptions []RuleOption `json:"RuleOptions,omitempty"`
}

// Header is a standard stateful rule's 5-tuple and direction.
type Header struct {
	Protocol        string `json:"Protocol"`
	Source          string `json:"Source"`
	SourcePort      string `json:"SourcePort"`
	Direction       string `json:"Direction"`
	Destination     string `json:"Destination"`
	DestinationPort string `json:"DestinationPort"`
}

// RuleOption is a Suricata keyword and its settings.
type RuleOption struct {
	Keyword  string   `json:"Keyword"`
	Settings []string `json:"Settings,omitempty"`
}

// StatefulRuleOptions is a stateful rule group's evaluation order.
type StatefulRuleOptions struct {
	RuleOrder string `json:"RuleOrder,omitempty"`
}

// FirewallPolicy is the network-firewall API's FirewallPolicy object.
type FirewallPolicy struct {
	StatelessDefaultActions         []string                     `json:"StatelessDefaultActions"`
	StatelessFragmentDefaultActions []string                     `json:"StatelessFragmentDefaultActions"`
	StatelessCustomActions          []any                        `json:"StatelessCustomActions,omitempty"`
	StatelessRuleGroupReferences    []any                        `json:"StatelessRuleGroupReferences,omitempty"`
	StatefulRuleGroupReferences     []StatefulRuleGroupReference `json:"StatefulRuleGroupReferences,omitempty"`
	StatefulDefaultActions          []string                     `json:"StatefulDefaultActions,omitempty"`
	StatefulEngineOptions           *StatefulEngineOptions       `json:"StatefulEngineOptions,omitempty"`
	TLSInspectionConfigurationArn   string                       `json:"TLSInspectionConfigurationArn,omitempty"`
	PolicyVariables                 *PolicyVariables             `json:"PolicyVariables,omitempty"`
}

// StatefulRuleGroupReference names a stateful rule group a policy runs.
type StatefulRuleGroupReference struct {
	ResourceArn          string         `json:"ResourceArn"`
	Priority             *int           `json:"Priority,omitempty"`
	Override             *GroupOverride `json:"Override,omitempty"`
	DeepThreatInspection *bool          `json:"DeepThreatInspection,omitempty"`
}

// GroupOverride changes a referenced group's drop actions.
type GroupOverride struct {
	Action string `json:"Action,omitempty"`
}

// StatefulEngineOptions is a policy's stateful engine settings.
type StatefulEngineOptions struct {
	RuleOrder             string        `json:"RuleOrder,omitempty"`
	StreamExceptionPolicy string        `json:"StreamExceptionPolicy,omitempty"`
	FlowTimeouts          *FlowTimeouts `json:"FlowTimeouts,omitempty"`
}

// FlowTimeouts is how long an idle TCP flow is kept.
type FlowTimeouts struct {
	TcpIdleTimeoutSeconds int `json:"TcpIdleTimeoutSeconds,omitempty"`
}

// PolicyVariables holds a policy's HOME_NET.
type PolicyVariables struct {
	RuleVariables map[string]IPSet `json:"RuleVariables,omitempty"`
}

// Rule group types, rule orders and actions, as the API spells them.
const (
	TypeStateful  = "STATEFUL"
	TypeStateless = "STATELESS"

	OrderDefault = "DEFAULT_ACTION_ORDER"
	OrderStrict  = "STRICT_ORDER"

	ActionPass   = "PASS"
	ActionDrop   = "DROP"
	ActionReject = "REJECT"
	ActionAlert  = "ALERT"
)

// RuleOrder is a group's or policy's rule order, the default when unset.
func RuleOrder(o string) string {
	if o == "" {
		return OrderDefault
	}
	return o
}

// GroupOrder is a rule group's rule order.
func (g *RuleGroup) GroupOrder() string {
	if g == nil || g.StatefulRuleOptions == nil {
		return OrderDefault
	}
	return RuleOrder(g.StatefulRuleOptions.RuleOrder)
}

// PolicyOrder is a policy's stateful rule order.
func (p *FirewallPolicy) PolicyOrder() string {
	if p == nil || p.StatefulEngineOptions == nil {
		return OrderDefault
	}
	return RuleOrder(p.StatefulEngineOptions.RuleOrder)
}
