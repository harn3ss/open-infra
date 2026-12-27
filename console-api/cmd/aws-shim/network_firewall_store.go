package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// nfwStore keeps Network Firewall's rule groups, firewall policies and firewalls in the shim's Postgres
// (the SQS/KMS database), one row each, keyed by account, kind and name. A firewall's row also holds what
// the data plane last reported for it (nfwDataplane): its status, whether its engine runs the current
// policy, and the address traffic routed to its endpoint is sent to.
type nfwStore struct{ db *sql.DB }

const (
	nfwKindRuleGroup = "rulegroup"
	nfwKindPolicy    = "policy"
	nfwKindFirewall  = "firewall"
)

type nfwTag struct {
	Key   string `json:"Key"`
	Value string `json:"Value"`
}

type nfwResource struct {
	Owner, Kind, Name, ID, ARN, Description, UpdateToken string
	Doc                                                  json.RawMessage
	Tags                                                 []nfwTag
	Type                                                 string // a rule group's STATEFUL
	Capacity, Consumed                                   int
	Created, Modified                                    time.Time
	// A firewall's data plane state.
	Status, SyncStatus, EndpointIP, ConfigHash string
}

// nfwFirewallDoc is what a firewall row's doc holds.
type nfwFirewallDoc struct {
	FirewallPolicyArn              string             `json:"FirewallPolicyArn"`
	VpcId                          string             `json:"VpcId"`
	SubnetMappings                 []nfwSubnetMapping `json:"SubnetMappings"`
	DeleteProtection               bool               `json:"DeleteProtection"`
	SubnetChangeProtection         bool               `json:"SubnetChangeProtection"`
	FirewallPolicyChangeProtection bool               `json:"FirewallPolicyChangeProtection"`
	EndpointId                     string             `json:"EndpointId"`
	AvailabilityZone               string             `json:"AvailabilityZone"`
	SubnetCidr                     string             `json:"SubnetCidr"` // the account's default subnet: the traffic a route can send here
}

type nfwSubnetMapping struct {
	SubnetId      string `json:"SubnetId"`
	IPAddressType string `json:"IPAddressType,omitempty"`
}

// nfwErr is a Network Firewall error, answered 400 with its code.
type nfwErr struct{ Code, Message string }

func (e *nfwErr) Error() string { return e.Code + ": " + e.Message }

func nfwInvalid(msg string) error   { return &nfwErr{"InvalidRequestException", msg} }
func nfwNotFound(msg string) error  { return &nfwErr{"ResourceNotFoundException", msg} }
func nfwInvalidOp(msg string) error { return &nfwErr{"InvalidOperationException", msg} }

func (s *nfwStore) ensureSchema(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `
CREATE TABLE IF NOT EXISTS nfw_resources (
    owner        text NOT NULL,
    kind         text NOT NULL,
    name         text NOT NULL,
    id           text NOT NULL,
    arn          text NOT NULL UNIQUE,
    description  text NOT NULL DEFAULT '',
    update_token text NOT NULL,
    doc          jsonb NOT NULL,
    tags         jsonb NOT NULL DEFAULT '[]',
    rg_type      text NOT NULL DEFAULT '',
    capacity     int  NOT NULL DEFAULT 0,
    consumed     int  NOT NULL DEFAULT 0,
    status       text NOT NULL DEFAULT '',
    sync_status  text NOT NULL DEFAULT '',
    endpoint_ip  text NOT NULL DEFAULT '',
    config_hash  text NOT NULL DEFAULT '',
    created      timestamptz NOT NULL DEFAULT now(),
    modified     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (owner, kind, name)
);`)
	return err
}

const nfwCols = `owner, kind, name, id, arn, description, update_token, doc, tags, rg_type, capacity, consumed,
    status, sync_status, endpoint_ip, config_hash, created, modified`

func scanNFW(row interface{ Scan(...any) error }) (*nfwResource, error) {
	var r nfwResource
	var doc, tags []byte
	if err := row.Scan(&r.Owner, &r.Kind, &r.Name, &r.ID, &r.ARN, &r.Description, &r.UpdateToken, &doc, &tags, &r.Type,
		&r.Capacity, &r.Consumed, &r.Status, &r.SyncStatus, &r.EndpointIP, &r.ConfigHash, &r.Created, &r.Modified); err != nil {
		return nil, err
	}
	r.Doc = doc
	_ = json.Unmarshal(tags, &r.Tags)
	return &r, nil
}

func (s *nfwStore) create(ctx context.Context, r *nfwResource) error {
	tags, _ := json.Marshal(r.Tags)
	if r.Tags == nil {
		tags = []byte("[]")
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO nfw_resources (owner, kind, name, id, arn, description, update_token, doc, tags,
        rg_type, capacity, consumed, status, sync_status) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		r.Owner, r.Kind, r.Name, r.ID, r.ARN, r.Description, r.UpdateToken, []byte(r.Doc), tags, r.Type, r.Capacity, r.Consumed,
		r.Status, r.SyncStatus)
	if err != nil && (strings.Contains(err.Error(), "duplicate key") || strings.Contains(err.Error(), "unique")) {
		return nfwInvalid("A resource with the specified name already exists.")
	}
	return err
}

// get reads one of an account's resources by name, or by ARN when arn is set.
func (s *nfwStore) get(ctx context.Context, owner, kind, name, arn string) (*nfwResource, error) {
	var row *sql.Row
	if arn != "" {
		row = s.db.QueryRowContext(ctx, `SELECT `+nfwCols+` FROM nfw_resources WHERE owner=$1 AND kind=$2 AND arn=$3`, owner, kind, arn)
	} else {
		row = s.db.QueryRowContext(ctx, `SELECT `+nfwCols+` FROM nfw_resources WHERE owner=$1 AND kind=$2 AND name=$3`, owner, kind, name)
	}
	r, err := scanNFW(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

// list is an account's resources of a kind (every account's when owner is "*"), by name.
func (s *nfwStore) list(ctx context.Context, owner, kind string) ([]*nfwResource, error) {
	q := `SELECT ` + nfwCols + ` FROM nfw_resources WHERE kind=$1 AND owner=$2 ORDER BY name`
	args := []any{kind, owner}
	if owner == "*" {
		q, args = `SELECT `+nfwCols+` FROM nfw_resources WHERE kind=$1 ORDER BY owner, name`, []any{kind}
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*nfwResource
	for rows.Next() {
		r, err := scanNFW(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// update replaces a resource's description, doc, capacity figures and update token, if its update token is
// still the one the caller read (InvalidTokenException otherwise, as AWS answers a stale update).
func (s *nfwStore) update(ctx context.Context, r *nfwResource, oldToken string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE nfw_resources SET description=$1, doc=$2, capacity=$3, consumed=$4, update_token=$5,
        sync_status=CASE WHEN kind='firewall' THEN 'PENDING' ELSE sync_status END, modified=now()
        WHERE owner=$6 AND kind=$7 AND name=$8 AND update_token=$9`,
		r.Description, []byte(r.Doc), r.Capacity, r.Consumed, r.UpdateToken, r.Owner, r.Kind, r.Name, oldToken)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return &nfwErr{"InvalidTokenException", "The token you provided is stale or isn't valid: describe the resource again for its current update token."}
	}
	return nil
}

func (s *nfwStore) remove(ctx context.Context, owner, kind, name string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM nfw_resources WHERE owner=$1 AND kind=$2 AND name=$3`, owner, kind, name)
	return err
}

// policiesUsing counts an account's firewall policies that reference a rule group.
func (s *nfwStore) policiesUsing(ctx context.Context, owner, groupARN string) (int, error) {
	ref, _ := json.Marshal(map[string]any{"StatefulRuleGroupReferences": []map[string]string{{"ResourceArn": groupARN}}})
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM nfw_resources WHERE owner=$1 AND kind='policy' AND doc @> $2::jsonb`, owner, string(ref)).Scan(&n)
	return n, err
}

// firewallsUsing counts an account's firewalls that run a firewall policy.
func (s *nfwStore) firewallsUsing(ctx context.Context, owner, policyARN string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM nfw_resources WHERE owner=$1 AND kind='firewall' AND doc->>'FirewallPolicyArn'=$2`, owner, policyARN).Scan(&n)
	return n, err
}

// setFirewallState records what the data plane reports for a firewall.
func (s *nfwStore) setFirewallState(ctx context.Context, arn, status, sync, endpointIP, hash string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE nfw_resources SET status=$2, sync_status=$3, endpoint_ip=$4, config_hash=$5
        WHERE kind='firewall' AND arn=$1 AND (status, sync_status, endpoint_ip, config_hash) IS DISTINCT FROM ($2, $3, $4, $5)`,
		arn, status, sync, endpointIP, hash)
	return err
}
