#!/usr/bin/env bash
# Live probe: AWS Network Firewall lets a default subnet's traffic out by name.
#
# For ACCOUNT_ID, a member account with a default VPC, as the management account's administrator acting in it
# (OrganizationAccountAccessRole), through the AWS CLI:
#   - a stateful rule group allowing one name (ALLOW_NAME, default example.com) by TLS server name (a domain
#     list ALLOWLIST), a firewall policy in strict order whose default drops an established flow no rule passes
#     (aws:drop_established), and a firewall in a subnet of the default VPC that routes to the internet gateway
#     (its public subnet, or the default subnet while the VPC has its own gateway);
#   - the firewall is READY and IN_SYNC;
#   - a route sends the name's address (a /32) from the default subnet to the firewall's endpoint (EC2
#     CreateRoute with VpcEndpointId), and the main route table lists it;
#   - from a task in the default subnet: https://ALLOW_NAME/ answers through the firewall; the same address
#     with another TLS server name, and plain HTTP to it, are dropped (the connection times out); with the VPC's
#     own gateway, both got an answer before the route (so it is the firewall that drops them);
#   - the route, the firewall, its policy and its rule group are deleted;
#   - a principal with no policy is refused ListFirewalls with AccessDeniedException.
#
# Exit 0 pass, 1 fail, 42 inconclusive. Needs the aws CLI, kubectl (KUBECONFIG), curl and getent; reaches the
# shim at SHIM_ENDPOINT (e.g. a port-forward of svc/aws-shim 4566).
set -uo pipefail

EXIT_INCONCLUSIVE=42
SHIM_NS="${SHIM_NS:-open-infra-aws-shim}"
USERS_NS="${USERS_NS:-open-infra-console}"
ENDPOINT="${SHIM_ENDPOINT:-http://aws-shim.${SHIM_NS}.svc.cluster.local:4566}"
IMAGE="${ECS_IMAGE:-curlimages/curl:8.11.1}" # a public image with curl and sleep
NAME="${ALLOW_NAME:-example.com}"
REGION="${AWS_REGION:-us-east-1}"
SFX="$(head -c 4 /dev/urandom | od -An -tx1 | tr -d ' \n')"
TMP="$(mktemp -d)"

log()  { printf '▸ %s\n' "$*"; }
fail() { printf '✗ FAIL: %s\n' "$*" >&2; exit 1; }
inconclusive() { printf '⚠ INCONCLUSIVE: %s\n' "$*" >&2; exit "$EXIT_INCONCLUSIVE"; }

for c in aws kubectl curl getent; do command -v "$c" >/dev/null || inconclusive "$c is required"; done
curl -fsS -m 5 "${ENDPOINT}/healthz" >/dev/null 2>&1 || inconclusive "shim not reachable at ${ENDPOINT}"
ACCT="${ACCOUNT_ID:?ACCOUNT_ID: a member account with a default VPC}"
ADDR="$(getent ahostsv4 "$NAME" | awk 'NR==1{print $1}')"
[ -n "$ADDR" ] || inconclusive "${NAME} does not resolve here"

ADMIN="nfw-admin-$SFX"; NOPOL="nfw-nopol-$SFX"; SERVICE="nfw-$SFX"; FAMILY="nfw-$SFX"
GROUP="nfw-names-$SFX"; POLICY="nfw-policy-$SFX"; FW="nfw-$SFX"
CREATED_KEYS=(); CREATED_USERS=(); MADE_SERVICE=""; MADE_GROUP=""; MADE_POLICY=""; MADE_FW=""; MADE_ROUTE=""
as() { local ak="$1" sk="$2"; shift 2
  AWS_ACCESS_KEY_ID="$ak" AWS_SECRET_ACCESS_KEY="$sk" AWS_REGION="$REGION" \
    aws --endpoint-url "$ENDPOINT" --no-cli-pager --output text "$@"; }
cleanup() {
  if [ -n "$MADE_ROUTE" ]; then
    mem ec2 delete-route --route-table-id "$RTB" --destination-cidr-block "${ADDR}/32" >/dev/null 2>&1
  fi
  if [ -n "$MADE_SERVICE" ]; then
    mem ecs delete-service --service "$SERVICE" --force >/dev/null 2>&1
    mem ecs deregister-task-definition --task-definition "$FAMILY:1" >/dev/null 2>&1
  fi
  [ -n "$MADE_FW" ] && mem network-firewall delete-firewall --firewall-name "$FW" >/dev/null 2>&1
  [ -n "$MADE_POLICY" ] && mem network-firewall delete-firewall-policy --firewall-policy-name "$POLICY" >/dev/null 2>&1
  [ -n "$MADE_GROUP" ] && mem network-firewall delete-rule-group --rule-group-name "$GROUP" --type STATEFUL >/dev/null 2>&1
  for u in "${CREATED_USERS[@]:-}"; do [ -n "$u" ] && kubectl -n "$USERS_NS" delete user.iam.openinfra.dev "$u" --ignore-not-found >/dev/null 2>&1; done
  for k in "${CREATED_KEYS[@]:-}"; do [ -n "$k" ] && kubectl -n "$SHIM_NS" delete secret "$k" --ignore-not-found >/dev/null 2>&1; done
  rm -rf "$TMP"
}
trap cleanup EXIT

# mint_key <owner> [group]: a kind: User (in group, or in none) and an access key the shim authenticates;
# sets MK_AK MK_SK.
mint_key() {
  local owner="$1" group="${2:-}" ak sk name groups="[]"
  [ -n "$group" ] && groups="[\"${group}\"]"
  ak="OIAK$(head -c 10 /dev/urandom | base32 | tr -d '=' | head -c 16 | tr 'a-z' 'A-Z')"
  sk="$(head -c 30 /dev/urandom | base64 | tr -d '\n')"
  cat <<YAML | kubectl apply -f - >/dev/null || inconclusive "could not create User $owner"
apiVersion: iam.openinfra.dev/v1
kind: User
metadata: { name: "${owner}", namespace: "${USERS_NS}" }
spec: { displayName: "${owner}", groups: ${groups}, source: local }
YAML
  CREATED_USERS+=("$owner")
  name="iam-ak-$(printf '%s' "$ak" | sha256sum | cut -c1-40)"
  kubectl -n "$SHIM_NS" create secret generic "$name" --from-literal=accessKeyId="$ak" --from-literal=secretKey="$sk" \
    --from-literal=owner="$owner" >/dev/null || inconclusive "could not create the access key"
  CREATED_KEYS+=("$name")
  MK_AK="$ak"; MK_SK="$sk"
}

log "seeding an administrator and a principal with no policy"
mint_key "$ADMIN" "admins"; AAK="$MK_AK"; ASK="$MK_SK"
mint_key "$NOPOL"; NAK="$MK_AK"; NSK="$MK_SK"
log "waiting 35s for the IAM policy world to load them"
sleep 35
MAK=""; MSK=""; MTOK=""
for _ in $(seq 1 12); do
  read -r MAK MSK MTOK <<<"$(as "$AAK" "$ASK" sts assume-role --role-arn "arn:aws:iam::${ACCT}:role/OrganizationAccountAccessRole" \
    --role-session-name network-firewall-probe --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' 2>"$TMP/ar")"
  [ -n "${MTOK:-}" ] && break
  sleep 5
done
[ -n "${MTOK:-}" ] || inconclusive "could not act in ${ACCT}: $(head -c 300 "$TMP/ar")"
mem() { AWS_ACCESS_KEY_ID="$MAK" AWS_SECRET_ACCESS_KEY="$MSK" AWS_SESSION_TOKEN="$MTOK" AWS_REGION="$REGION" \
  aws --endpoint-url "$ENDPOINT" --no-cli-pager --output text "$@"; }

# --- 1. the default VPC: its subnets and the one the firewall goes in ---------------------------------------
VPC="$(mem ec2 describe-vpcs --filters Name=is-default,Values=true --query 'Vpcs[0].VpcId' 2>/dev/null)"
SUBNET="$(mem ec2 describe-subnets --filters Name=default-for-az,Values=true --query 'Subnets[0].SubnetId' 2>/dev/null)"
RTB="$(mem ec2 describe-route-tables --filters "Name=vpc-id,Values=${VPC}" Name=association.main,Values=true --query 'RouteTables[0].RouteTableId' 2>/dev/null)"
case "$VPC/$SUBNET/$RTB" in vpc-*/subnet-*/rtb-*) ;; *) inconclusive "${ACCT} has no default VPC (got ${VPC} ${SUBNET} ${RTB})" ;; esac
IGW="$(mem ec2 describe-route-tables --route-table-ids "$RTB" --query "RouteTables[0].Routes[?DestinationCidrBlock=='0.0.0.0/0'].GatewayId | [0]" 2>/dev/null)"
FWSUB=""
case "$IGW" in igw-*) FWSUB="$SUBNET" ;; esac
for s in $(mem ec2 describe-subnets --filters "Name=vpc-id,Values=${VPC}" --query 'Subnets[].SubnetId' 2>/dev/null); do
  [ "$s" = "$SUBNET" ] && continue
  gw="$(mem ec2 describe-route-tables --filters "Name=association.subnet-id,Values=${s}" --query "RouteTables[0].Routes[?DestinationCidrBlock=='0.0.0.0/0'].GatewayId | [0]" 2>/dev/null)"
  case "$gw" in igw-*) FWSUB="$s" ;; esac
done
[ -n "$FWSUB" ] || inconclusive "${VPC} has no subnet that routes to an internet gateway for the firewall"
log "  ✓ ${VPC}: default subnet ${SUBNET}, main route table ${RTB}; the firewall goes in ${FWSUB}"

# --- 2. a task in the default subnet, and what it reaches before the route ----------------------------------
mem ecs register-task-definition --family "$FAMILY" --requires-compatibilities FARGATE --network-mode awsvpc \
  --cpu 256 --memory 512 --container-definitions '[{"name":"app","image":"'"$IMAGE"'","essential":true,"command":["sleep","3600"]}]' \
  >/dev/null 2>"$TMP/td" || fail "register-task-definition: $(head -c 300 "$TMP/td")"
mem ecs create-service --service-name "$SERVICE" --task-definition "$FAMILY" --desired-count 1 --launch-type FARGATE \
  --network-configuration "awsvpcConfiguration={subnets=[${SUBNET}]}" >/dev/null 2>"$TMP/cs" \
  || fail "create-service in the default subnet: $(head -c 400 "$TMP/cs")"
MADE_SERVICE=1
st=""
for _ in $(seq 1 60); do
  st="$(mem ecs describe-services --services "$SERVICE" --query 'services[0].[runningCount,pendingCount]' 2>/dev/null | tr '\t' ' ')"
  [ "$st" = "1 0" ] && break
  sleep 5
done
[ "$st" = "1 0" ] || fail "the task never ran (running pending = ${st})"
task="$(mem ecs list-tasks --service-name "$SERVICE" --query 'taskArns[0]' 2>/dev/null)"
TIP="$(mem ecs describe-tasks --tasks "$task" --query "tasks[0].attachments[0].details[?name=='privateIPv4Address'].value | [0]" 2>/dev/null)"
pod="$(kubectl get pods -A -o jsonpath="{range .items[?(@.status.podIP==\"${TIP}\")]}{.metadata.namespace}/{.metadata.name}{end}" 2>/dev/null)"
[ -n "$pod" ] || inconclusive "the task's pod (${TIP}) is not readable (KUBECONFIG?)"
inpod() { kubectl -n "${pod%%/*}" exec "${pod##*/}" -c app -- "$@"; }
# allowed: the name itself; other: the same address with another TLS server name; plain: HTTP to the address.
# Each prints curl's exit code: 0 an answer, 28 a timeout (dropped), anything else the server refusing.
allowed() { inpod curl -s -o /dev/null -m 10 "https://${NAME}/" >/dev/null 2>&1; echo $?; }
other()   { inpod curl -s -o /dev/null -m 10 -k --resolve "blocked.example.net:443:${ADDR}" https://blocked.example.net/ >/dev/null 2>&1; echo $?; }
plain()   { inpod curl -s -o /dev/null -m 10 "http://${ADDR}/" >/dev/null 2>&1; echo $?; }
if [ -n "$IGW" ] && [ "$FWSUB" = "$SUBNET" ]; then
  [ "$(other)" != 28 ] && [ "$(plain)" != 28 ] || inconclusive "before any route the task cannot reach ${ADDR} through the VPC's gateway"
  log "  ✓ before the route, ${ADDR} answers the task under any name (the VPC's own gateway)"
fi

# --- 3. the firewall: a domain allowlist, a strict-order policy, the firewall --------------------------------
mem network-firewall create-rule-group --rule-group-name "$GROUP" --type STATEFUL --capacity 10 --rule-group \
  '{"RulesSource":{"RulesSourceList":{"Targets":["'"$NAME"'"],"TargetTypes":["TLS_SNI"],"GeneratedRulesType":"ALLOWLIST"}},"StatefulRuleOptions":{"RuleOrder":"STRICT_ORDER"}}' \
  >/dev/null 2>"$TMP/rg" || fail "create-rule-group: $(head -c 300 "$TMP/rg")"
MADE_GROUP=1
GARN="$(mem network-firewall describe-rule-group --rule-group-name "$GROUP" --type STATEFUL --query 'RuleGroupResponse.RuleGroupArn')"
mem network-firewall create-firewall-policy --firewall-policy-name "$POLICY" --firewall-policy \
  '{"StatelessDefaultActions":["aws:forward_to_sfe"],"StatelessFragmentDefaultActions":["aws:forward_to_sfe"],"StatefulEngineOptions":{"RuleOrder":"STRICT_ORDER"},"StatefulDefaultActions":["aws:drop_established"],"StatefulRuleGroupReferences":[{"ResourceArn":"'"$GARN"'","Priority":1}]}' \
  >/dev/null 2>"$TMP/fp" || fail "create-firewall-policy: $(head -c 300 "$TMP/fp")"
MADE_POLICY=1
PARN="$(mem network-firewall describe-firewall-policy --firewall-policy-name "$POLICY" --query 'FirewallPolicyResponse.FirewallPolicyArn')"
mem network-firewall create-firewall --firewall-name "$FW" --firewall-policy-arn "$PARN" --vpc-id "$VPC" \
  --subnet-mappings "SubnetId=${FWSUB}" >/dev/null 2>"$TMP/fw" || fail "create-firewall: $(head -c 300 "$TMP/fw")"
MADE_FW=1
fst=""
for _ in $(seq 1 36); do
  fst="$(mem network-firewall describe-firewall --firewall-name "$FW" --query 'FirewallStatus.[Status,ConfigurationSyncStateSummary]' 2>/dev/null | tr '\t' ' ')"
  [ "$fst" = "READY IN_SYNC" ] && break
  sleep 5
done
[ "$fst" = "READY IN_SYNC" ] || fail "the firewall did not become READY and IN_SYNC (${fst})"
VPCE="$(mem network-firewall describe-firewall --firewall-name "$FW" --query 'FirewallStatus.SyncStates.*.Attachment.EndpointId | [0]')"
case "$VPCE" in vpce-*) ;; *) fail "the firewall has no endpoint (${VPCE})" ;; esac
log "  ✓ firewall ${FW} READY and IN_SYNC, endpoint ${VPCE}"

# --- 4. the route through it, and what the task reaches now ---------------------------------------------------
mem ec2 create-route --route-table-id "$RTB" --destination-cidr-block "${ADDR}/32" --vpc-endpoint-id "$VPCE" >/dev/null 2>"$TMP/cr" \
  || fail "create-route to the firewall endpoint: $(head -c 300 "$TMP/cr")"
MADE_ROUTE=1
listed="$(mem ec2 describe-route-tables --route-table-ids "$RTB" --query "RouteTables[0].Routes[?DestinationCidrBlock=='${ADDR}/32'].[GatewayId,State] | [0]" 2>/dev/null | tr '\t' ' ')"
[ "$listed" = "${VPCE} active" ] || fail "the main route table lists the route as '${listed}', not '${VPCE} active'"
ok=""
for _ in $(seq 1 18); do
  [ "$(allowed)" = 0 ] && { ok=1; break; }
  sleep 5
done
[ -n "$ok" ] || fail "https://${NAME}/ does not answer the task through the firewall"
log "  ✓ https://${NAME}/ answers the task through the firewall"
code="$(other)"; [ "$code" = 28 ] || fail "${ADDR} under another TLS server name was not dropped (curl exit ${code})"
code="$(plain)"; [ "$code" = 28 ] || fail "plain HTTP to ${ADDR} was not dropped (curl exit ${code})"
log "  ✓ the same address under another server name, and plain HTTP to it, are dropped"

# --- 5. the route, the firewall, its policy and group deleted -------------------------------------------------
mem ec2 delete-route --route-table-id "$RTB" --destination-cidr-block "${ADDR}/32" >/dev/null 2>"$TMP/dr" || fail "delete-route: $(head -c 300 "$TMP/dr")"
MADE_ROUTE=""
mem network-firewall delete-firewall --firewall-name "$FW" >/dev/null 2>"$TMP/df" || fail "delete-firewall: $(head -c 300 "$TMP/df")"
MADE_FW=""
mem network-firewall delete-firewall-policy --firewall-policy-name "$POLICY" >/dev/null 2>"$TMP/dp" || fail "delete-firewall-policy: $(head -c 300 "$TMP/dp")"
MADE_POLICY=""
mem network-firewall delete-rule-group --rule-group-name "$GROUP" --type STATEFUL >/dev/null 2>"$TMP/dg" || fail "delete-rule-group: $(head -c 300 "$TMP/dg")"
MADE_GROUP=""
log "  ✓ the route, the firewall, its policy and its rule group deleted"

# --- 6. a principal with no policy is refused ------------------------------------------------------------
if as "$NAK" "$NSK" network-firewall list-firewalls >/dev/null 2>"$TMP/deny"; then fail "list-firewalls was allowed for a principal with no policy"; fi
grep -q 'AccessDeniedException' "$TMP/deny" || fail "list-firewalls failed without Network Firewall's access-denied error: $(head -c 300 "$TMP/deny")"
log "  ✓ a principal with no policy is refused ListFirewalls (AccessDeniedException)"

printf '\n✓ PASS: a route to a Network Firewall endpoint lets the default subnet reach %s by name, and drops the same address under another name\n' "$NAME"
