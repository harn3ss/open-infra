# AWS Network Firewall

open-infra serves the AWS Network Firewall API (`network-firewall`). It covers stateful rule groups,
firewall policies and firewalls. An EC2 route sends a default subnet's traffic through a firewall. The
firewall lets out only what its policy passes: names allowed by TLS server name or HTTP host, and
addresses and ports allowed by 5-tuple rules. Everything else is dropped.

The AWS CLI, the SDKs and Terraform's `aws_networkfirewall_*` resources call it as they call AWS. Point
them at the platform's AWS endpoint.

**Status:** served, with its live probe (`probe/aws-shim-network-firewall.sh`) not yet passed. Until it
passes, the service is not counted as proven.

## Letting an instance reach a few names and one server

A common use is an instance in a default VPC with no internet gateway. It must reach a few services by
name and one game server by address, and nothing else. In AWS you add a firewall and route the subnet's
traffic to its endpoint. You do the same here:

```sh
# 1. The names, by TLS server name (SNI). ".example.net" also matches every subdomain.
aws network-firewall create-rule-group --rule-group-name stream-names --type STATEFUL --capacity 100 \
  --rule-group '{"RulesSource":{"RulesSourceList":{"Targets":["stream.example.com",".media.example.net"],
    "TargetTypes":["TLS_SNI"],"GeneratedRulesType":"ALLOWLIST"}},
    "StatefulRuleOptions":{"RuleOrder":"STRICT_ORDER"}}'

# 2. The game server, by address and UDP ports.
aws network-firewall create-rule-group --rule-group-name game-udp --type STATEFUL --capacity 10 \
  --rule-group '{"RulesSource":{"StatefulRules":[{"Action":"PASS",
    "Header":{"Protocol":"UDP","Source":"$HOME_NET","SourcePort":"ANY","Direction":"FORWARD",
              "Destination":"203.0.113.10","DestinationPort":"7777:7790"},
    "RuleOptions":[{"Keyword":"sid","Settings":["1"]}]}]},
    "StatefulRuleOptions":{"RuleOrder":"STRICT_ORDER"}}'

# 3. A policy in strict order. It drops an established flow that no rule passes.
aws network-firewall create-firewall-policy --firewall-policy-name egress --firewall-policy '{
  "StatelessDefaultActions":["aws:forward_to_sfe"],"StatelessFragmentDefaultActions":["aws:forward_to_sfe"],
  "StatefulEngineOptions":{"RuleOrder":"STRICT_ORDER"},"StatefulDefaultActions":["aws:drop_established"],
  "StatefulRuleGroupReferences":[
    {"ResourceArn":"arn:aws:network-firewall:us-east-1:111122223333:stateful-rulegroup/stream-names","Priority":1},
    {"ResourceArn":"arn:aws:network-firewall:us-east-1:111122223333:stateful-rulegroup/game-udp","Priority":2}]}'

# 4. The firewall, in a subnet that routes to the internet gateway: the default VPC's public subnet.
aws network-firewall create-firewall --firewall-name egress \
  --firewall-policy-arn arn:aws:network-firewall:us-east-1:111122223333:firewall-policy/egress \
  --vpc-id vpc-0123456789abcdef0 --subnet-mappings SubnetId=subnet-0fedcba9876543210
aws network-firewall describe-firewall --firewall-name egress \
  --query 'FirewallStatus.[Status,ConfigurationSyncStateSummary,SyncStates.*.Attachment.EndpointId|[0]]'
# READY  IN_SYNC  vpce-0a1b2c3d4e5f60718

# 5. The default subnet's route table sends its traffic to the firewall's endpoint.
aws ec2 create-route --route-table-id rtb-0123456789abcdef0 \
  --destination-cidr-block 0.0.0.0/0 --vpc-endpoint-id vpce-0a1b2c3d4e5f60718
```

The instance then reaches `https://stream.example.com` and the game server's UDP ports. A connection to
any other name or address is dropped. DNS keeps going to the VPC resolver, where a Route 53 Resolver DNS
Firewall rule group also applies.

## How a flow is decided

The firewall evaluates rules the way AWS's stateful engine does:

- **Default action order** (the default): a PASS rule wins over DROP, and DROP over REJECT. A flow that
  no rule matches passes. A domain list ALLOWLIST adds rules that drop TLS or HTTP flows to any name it
  does not list.
- **Strict order** (`STRICT_ORDER`): rule groups are taken by their `Priority`, and rules in the order a
  group lists them. The first rule that matches decides. Then the policy's `StatefulDefaultActions`
  apply. `aws:drop_strict` drops an unmatched flow at its start, before its server name is known, so
  domain rules never see it. `aws:drop_established` waits for the server name, so use it with domain
  lists. `aws:alert_strict` and `aws:alert_established` record the flow without dropping it.
- A domain rule matches on the TLS server name a client sends (`TLS_SNI`) or the HTTP `Host` header
  (`HTTP_HOST`). A name that starts with a dot matches that domain and all its subdomains.
- `$HOME_NET` is the VPC's CIDR block (172.31.0.0/16) unless the policy defines it. `$EXTERNAL_NET` is
  everything outside it. A rule group can define its own IP sets and port sets.
- An `Override` of `DROP_TO_ALERT` on a group reference turns that group's drops into alerts.
- REJECT answers a TCP flow with a reset.

## Routes

`CreateRoute` with a `VpcEndpointId` sends the default subnet's traffic for a destination to a firewall.
`DeleteRoute` removes the route, and `DescribeRouteTables` lists it with the endpoint as its
`GatewayId`. A route whose firewall has been deleted is listed as a `blackhole`.

- Only public destinations are carried. The platform's own networks, and private and reserved ranges
  (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 and others), stay as the subnet's network
  ACL has them. A route to a range that is entirely private is refused.
- A route can be added to a member account's default VPC main route table only. Its target must be a
  firewall endpoint of the same account.
- In a default VPC without an internet gateway, a routed destination is allowed out of the subnet's
  network ACL only to reach the firewall. While the firewall is not READY, traffic to that destination is
  dropped. It is never let out unfiltered.
- A firewall sends what it passes out through its own subnet's route table, as on AWS. Put it in a
  subnet that routes to an internet gateway: the default VPC's public subnet, or the default subnet when
  the VPC has its own gateway. Traffic routed to a firewall in a subnet with no way out is dropped.

## Authorization

Each call is decided by IAM as `network-firewall:<Action>` on the resource's ARN:

- `arn:aws:network-firewall:<region>:<account>:stateful-rulegroup/<name>`
- `arn:aws:network-firewall:<region>:<account>:firewall-policy/<name>`
- `arn:aws:network-firewall:<region>:<account>:firewall/<name>`

A list call is decided on Resource `*`. `CreateFirewall` and `AssociateFirewallPolicy` are also decided
on the policy they name. Routes are `ec2:CreateRoute` and `ec2:DeleteRoute` on the route table's ARN.
A principal whose policies do not allow a call gets `AccessDeniedException`, or EC2's
`UnauthorizedOperation` for a route. Each account sees and changes only its own rule groups, policies and
firewalls.

## What is served, and what is not

Served: `CreateRuleGroup`, `DescribeRuleGroup`, `UpdateRuleGroup`, `DeleteRuleGroup`, `ListRuleGroups`,
`CreateFirewallPolicy`, `DescribeFirewallPolicy`, `UpdateFirewallPolicy`, `DeleteFirewallPolicy`,
`ListFirewallPolicies`, `CreateFirewall`, `DescribeFirewall`, `DeleteFirewall`, `ListFirewalls`,
`AssociateFirewallPolicy`, `UpdateFirewallDeleteProtection`. Updates take the `UpdateToken`, as on AWS.
A rule group or policy that is in use cannot be deleted. Tags are set when a resource is created and
returned by `Describe*`.

Refused with `UnsupportedOperationException`, or with `InvalidRequestException` and the reason:

- Suricata rule strings (`RulesString`), stateless rule groups and custom actions, IP set references,
  TLS inspection, AWS managed rule groups, and logging configuration.
- `TagResource`, `UntagResource` and `ListTagsForResource`, and changes to a firewall's subnets.
- A firewall outside the account's default VPC, or with more than one subnet mapping (the default VPC has
  one Availability Zone). An account has at most five firewalls.

Behaviour that differs from AWS:

- **UDP:** a flow is decided on its first datagram. With `aws:drop_established`, AWS lets the first
  datagram of an unmatched UDP flow through. Here it is dropped.
- **Dropped TCP:** as with `aws:drop_established` on AWS, the client's connection opens and its data is
  dropped. The connection is then reset after 30 seconds.
- **Logs:** the firewall writes alert and drop records to its engine's log, which the operator can read.
  They are not delivered to CloudWatch Logs.
- **Capacity:** each firewall is one engine that relays the traffic it passes. Throughput is the engine's,
  not AWS's elastic capacity.
