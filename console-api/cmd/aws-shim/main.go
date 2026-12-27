// Command aws-shim is an AWS-SDK interception front door onto open-infra's real backends. An
// unmodified AWS SDK client, pointed at this endpoint (AWS_ENDPOINT_URL), thinks it is talking to
// AWS; the shim verifies the request's SigV4 signature against an open-infra access key, resolves
// the caller to their open-infra principal, enforces the SAME RBAC + permission boundary the
// console and Terraform provider use, calls the real backend (v1: S3 over MinIO), and re-dresses
// the response in AWS's exact byte-shape.
//
// It is NOT an emulator: it fronts durable backends, not fakes. It is opt-in and OFF by default —
// one optional AWS-shaped surface over the platform, never a core dependency. It shares the
// console-api module precisely so it reuses the one authorization core (internal/iam) rather than
// a weaker parallel auth. See docs/aws-shim.md and the design handoff.
package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/harn3ss/open-infra/cfn/awsidentity"
	"github.com/harn3ss/open-infra/console-api/internal/accounts"
	"github.com/harn3ss/open-infra/console-api/internal/awskeys"
	"github.com/harn3ss/open-infra/console-api/internal/awssts"
	"github.com/harn3ss/open-infra/console-api/internal/clientip"
	"github.com/harn3ss/open-infra/console-api/internal/dataplaneauthz"
	"github.com/harn3ss/open-infra/console-api/internal/iam"
	"github.com/harn3ss/open-infra/console-api/internal/k8s"
	"github.com/harn3ss/open-infra/console-api/internal/mfa"
	"github.com/harn3ss/open-infra/console-api/internal/tracing"
	_ "github.com/lib/pq" // database/sql driver for the documentdb Postgres (DynamoDB transactions)
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
)

// version is stamped at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: logLevelFromEnv()}))
	slog.SetDefault(logger)
	if err := run(logger); err != nil {
		logger.Error("aws-shim exited with error", slog.String("error", err.Error()))
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	// Subcommand dispatch: `aws-shim restore-pitr ...` runs the one-shot DynamoDB point-in-time restore
	// orchestrator (launched as a Job by the RestoreTableToPointInTime front door) and exits — the HTTP
	// server never starts for it. See dynamo_restore.go.
	if len(os.Args) > 1 && os.Args[1] == "restore-pitr" {
		return runRestorePITR(os.Args[2:])
	}

	// Kubernetes client: the shim's ServiceAccount RBAC — never this process — is the authority.
	// It is used for the impersonated SubjectAccessReview, reading access-key Secrets, and
	// resolving an access key's owning kind: User.
	kc, err := k8s.New("")
	if err != nil {
		return err
	}
	cs := *kc.Clientset
	// aws:SourceIp: X-Forwarded-For is believed only from the nodes, where the host-network ingress runs
	// (and any proxy CIDR the operator adds); every other caller is its peer address (internal/clientip).
	clientip.WatchNodes(context.Background(), cs, clientip.ParseCIDRs(os.Getenv("TRUSTED_PROXY_CIDRS"), logger), time.Minute, logger)

	// Fine-grained data-plane authorization: a Cedar-backed checker over kind: Policy dataPlane
	// blocks, cached and refreshed from the cluster. Additive to the coarse SAR (it can only tighten),
	// fails closed. Disabled (nil-safe no-op) if the dynamic client can't be built.
	var authzChecker *dataplaneauthz.Checker
	dyn, derr := dynamic.NewForConfig(kc.Config)
	if derr != nil {
		logger.Warn("data-plane policy engine + assume-role disabled: cannot build dynamic client", "err", derr)
	} else {
		// IAM objects outside the home namespace (where Users, Groups, managed Policies and STS roles
		// live) are separate principals: "<namespace>/<name>" (dataplaneauthz.QualifiedName).
		iamHome := getenv("ROLES_NAMESPACE", getenv("USERS_NAMESPACE", dataplaneauthz.DefaultHomeNamespace))
		authzChecker = dataplaneauthz.New(dataplaneauthz.K8sLoaderIn(dyn, iamHome), 30*time.Second)
		logger.Info("data-plane policy engine enabled (kind: Policy dataPlane, refresh 30s)")
	}

	// Two DIFFERENT namespaces, deliberately split for least privilege:
	// - keysNS holds the iam-ak-<id> access-key Secrets. Default is the shim's OWN namespace, so
	// the shim's `get secrets` RBAC never reaches the console namespace (where bcrypt password
	// hashes and the session-signing key live).
	// - usersNS is where kind: User objects live (the console namespace). The shim reads USERS
	// there — never Secrets — to resolve an access key's owner to its current groups.
	keysNS := getenv("KEYS_NAMESPACE", "open-infra-aws-shim")
	usersNS := getenv("USERS_NAMESPACE", "open-infra-console")
	authzNS := getenv("AUTHZ_NAMESPACE", "default")  // namespace the coarse S3 RBAC gate checks
	fnNS := getenv("FUNCTIONS_NAMESPACE", "default") // namespace kind: Function lives in
	svcSuffix := getenv("SVC_SUFFIX", "svc.cluster.local")
	// The one AWS identity this install presents (ACCOUNT_ID, AWS_REGION): every ARN, queue URL and
	// StackId the shim reports, and the CloudFormation pseudo-parameters, are built from it.
	ident, identWarns := awsidentity.FromEnv(os.Getenv)
	for _, w := range identWarns {
		logger.Warn(w)
	}
	awsidentity.Set(ident)
	account := ident.AccountID
	// open-appsync engine endpoint (opt-in component `openAppsync`). Our own engine — no admin
	// secret; the shim conveys the verified principal and open-appsync enforces authz internally.
	graphqlEndpoint := getenv("GRAPHQL_ENDPOINT", "http://open-appsync.open-infra-open-appsync.svc.cluster.local:80")

	mc, err := newMinioClient()
	if err != nil {
		return err
	}

	// FerretDB (Mongo wire) backs the DynamoDB front door. Optional: if MONGO_URI is unset the
	// dynamodb handler still registers but answers an honest 501 (data layer not configured), so
	// nothing else about the shim is affected.
	var mongoDB *mongo.Database
	if uri := getenv("MONGO_URI", ""); uri != "" {
		mctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		client, cerr := mongo.Connect(mctx, options.Client().ApplyURI(uri))
		cancel()
		if cerr != nil {
			// A backing-store outage must NOT take the whole shim down: leave the DynamoDB front door
			// unconfigured (it answers an honest 501) while every other service + Cedar keep serving.
			logger.Warn("DynamoDB front door unavailable: FerretDB connect failed — it answers 501 until recovery; the shim stays up", slog.String("err", cerr.Error()))
		} else {
			mongoDB = client.Database(getenv("MONGO_DB", "open_infra_dynamodb"))
			logger.Info("connected to FerretDB for the DynamoDB front door", slog.String("db", mongoDB.Name()))
		}
	}

	// The Postgres (documentdb extension) behind the SAME FerretDB, used only for atomic
	// multi-item transactions (TransactWriteItems/TransactGetItems). FerretDB has no Mongo
	// transactions, but the documentdb_api functions the mongo path also uses ARE transactional
	// under a Postgres BEGIN/COMMIT, and writes through them are read-consistent over the mongo
	// wire. Optional: unset -> Transact* answers an honest 501.
	var pg *sql.DB
	// degradedPG are the backing Postgres the shim started without; once each answers, the shim restarts so
	// the services it holds come up (pg_recover.go).
	degradedPG := map[string]string{}
	if pgURI := getenv("MONGO_PG_URI", ""); pgURI != "" {
		if db, perr := sql.Open("postgres", pgURI); perr != nil {
			logger.Warn("DynamoDB transactions unavailable: documentdb Postgres open failed — Transact* answers 501 until recovery; the shim stays up", slog.String("err", perr.Error()))
		} else {
			pctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			perr = db.PingContext(pctx)
			cancel()
			if perr != nil {
				// Non-fatal: a documentdb outage degrades only DynamoDB Transact*, not the whole shim.
				logger.Warn("DynamoDB transactions unavailable: documentdb Postgres unreachable — Transact* answers 501 until it is reachable, then the shim restarts; the shim stays up", slog.String("err", perr.Error()))
				degradedPG["documentdb"] = pgURI
			} else {
				pg = db
				logger.Info("connected to the documentdb Postgres for DynamoDB transactions")
			}
		}
	}

	// SQS front door state (queues + messages), Postgres-backed for faithful visibility-timeout and
	// receipt-handle (stale-rejection) semantics — see sqs_store.go and. Optional:
	// unset (defaults to MONGO_PG_URI when that is set) -> the SQS handler answers an honest 501.
	var sqsSt *sqsStore
	var snsSt *snsStore
	var kmsSt *kmsStore
	var secretsSt *secretsStore
	var ebSt *ebStore
	var cwlSt *cwlStore
	var ssmSt *ssmStore
	var apigwSt *apigwStore
	var apigwV1St *apigwV1Store
	var cwSt *cwStore
	var kinesisSt *kinesisStore
	var ddbStreamSt *ddbStreamStore
	var cognitoSt *cognitoStore
	var cfnSvcOwners *cfnServiceOwners
	var ec2KeySt *ec2KeyStore
	var iamProfileSt *iamProfileStore
	var ec2FlowSt *ec2FlowLogStore
	var sharedPG *sql.DB // the shared store's pool (the flow-log delivery worker's advisory lock)
	var r53rSt *r53rStore
	var nfwSt *nfwStore
	if sqsURI := getenv("SQS_PG_URI", getenv("MONGO_PG_URI", "")); sqsURI != "" {
		// A backing-store outage must NOT take the whole shim down. Build these shared-Postgres stores in
		// a closure; on ANY failure, log and leave them nil — each service is nil-guarded at registration,
		// so it simply isn't served (an honest 501) while the shim, Cedar enforcement, and every other
		// backend keep running. Once the Postgres answers, the shim restarts and connects (pg_recover.go).
		initErr := func() error {
			db, serr := sql.Open("postgres", sqsURI)
			if serr != nil {
				return serr
			}
			sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			serr = db.PingContext(sctx)
			cancel()
			if serr != nil {
				return fmt.Errorf("SQS_PG_URI set but the SQS Postgres is unreachable: %w (%w)", serr, errPGUnreachable)
			}
			sqsSt = &sqsStore{db: db}
			if serr := sqsSt.ensureSchema(context.Background()); serr != nil {
				return fmt.Errorf("SQS schema init failed: %w", serr)
			}
			// SNS shares the same Postgres (topics + subscriptions); delivery fans out into SQS queues.
			snsSt = &snsStore{db: db}
			if serr := snsSt.ensureSchema(context.Background()); serr != nil {
				return fmt.Errorf("SNS schema init failed: %w", serr)
			}
			// KMS shares the same Postgres for its CMK METADATA only (lifecycle state, aliases); the
			// cryptographic material lives in Vault Transit (see kms.go / vault_transit.go).
			kmsSt = &kmsStore{db: db}
			if serr := kmsSt.ensureSchema(context.Background()); serr != nil {
				return fmt.Errorf("KMS schema init failed: %w", serr)
			}
			// Secrets Manager shares the same Postgres for secret METADATA + the version/staging-label map;
			// the values themselves are stored as KMS ciphertext (never plaintext), see secrets.go.
			secretsSt = &secretsStore{db: db}
			if serr := secretsSt.ensureSchema(context.Background()); serr != nil {
				return fmt.Errorf("Secrets Manager schema init failed: %w", serr)
			}
			// EventBridge shares the same Postgres for buses, rules, and targets; the in-process scheduler
			// reloads rules from here after a restart. Delivery rides the durable Lambda(async)/SQS paths.
			ebSt = &ebStore{db: db}
			if serr := ebSt.ensureSchema(context.Background()); serr != nil {
				return fmt.Errorf("EventBridge schema init failed: %w", serr)
			}
			// CloudWatch Logs shares the same Postgres for log groups/streams/events; a reaper enforces
			// genuine per-group retention (see cloudwatchlogs.go).
			cwlSt = &cwlStore{db: db}
			if serr := cwlSt.ensureSchema(context.Background()); serr != nil {
				return fmt.Errorf("CloudWatch Logs schema init failed: %w", serr)
			}
			// SSM Parameter Store shares the same Postgres for the parameter tree + versions + labels; a
			// SecureString value is stored as KMS ciphertext (never plaintext), see ssm.go.
			ssmSt = &ssmStore{db: db}
			if serr := ssmSt.ensureSchema(context.Background()); serr != nil {
				return fmt.Errorf("SSM schema init failed: %w", serr)
			}
			// API Gateway (HTTP API v2) shares the same Postgres for apis/routes/integrations/stages/
			// authorizers; the data plane (the runtime HTTP→Lambda proxy) reads it on every invoke.
			apigwSt = &apigwStore{db: db}
			if serr := apigwSt.ensureSchema(context.Background()); serr != nil {
				return fmt.Errorf("API Gateway schema init failed: %w", serr)
			}
			// REST API (v1) shares the same Postgres; own rest_* tables (resource tree, methods,
			// integrations, deployment snapshots, stages).
			apigwV1St = &apigwV1Store{db: db}
			if serr := apigwV1St.ensureSchema(context.Background()); serr != nil {
				return fmt.Errorf("API Gateway REST v1 schema init failed: %w", serr)
			}
			// CloudWatch metrics + alarms share the same Postgres; the in-process evaluator (started below)
			// reads datapoints from here and fires SNS alarm actions.
			cwSt = &cwStore{db: db}
			if serr := cwSt.ensureSchema(context.Background()); serr != nil {
				return fmt.Errorf("CloudWatch schema init failed: %w", serr)
			}
			// Kinesis Data Streams share the same Postgres for streams/shards/records; a reaper enforces each
			// stream's retention window (see kinesis.go).
			kinesisSt = &kinesisStore{db: db}
			if serr := kinesisSt.ensureSchema(context.Background()); serr != nil {
				return fmt.Errorf("Kinesis schema init failed: %w", serr)
			}
			// DynamoDB Streams share the same Postgres for per-table change-record logs (its own tables, so
			// it never pollutes Kinesis ListStreams); a reaper enforces the 24h retention (see dynamo_streams.go).
			ddbStreamSt = &ddbStreamStore{db: db}
			if serr := ddbStreamSt.ensureSchema(context.Background()); serr != nil {
				return fmt.Errorf("DynamoDB Streams schema init failed: %w", serr)
			}
			// Cognito user pools share the same Postgres for pools/clients/users (bcrypt password hashes).
			cognitoSt = &cognitoStore{db: db}
			if serr := cognitoSt.ensureSchema(context.Background()); serr != nil {
				return fmt.Errorf("Cognito schema init failed: %w", serr)
			}
			// The CloudFormation front door's record of which stack made each queue/topic/parameter/key it
			// provisioned into these stores (cfn_services.go).
			cfnSvcOwners = &cfnServiceOwners{db: db}
			if serr := cfnSvcOwners.ensureSchema(context.Background()); serr != nil {
				return fmt.Errorf("CloudFormation service-resource schema init failed: %w", serr)
			}
			// EC2 key pairs (ec2_keypairs.go): an instance's KeyName carries one into its VM's spec.sshKey.
			ec2KeySt = &ec2KeyStore{db: db}
			if serr := ec2KeySt.ensureSchema(context.Background()); serr != nil {
				return fmt.Errorf("EC2 key-pair schema init failed: %w", serr)
			}
			// IAM instance profiles made with the IAM API (iam_instanceprofile_store.go): an instance's
			// IamInstanceProfile carries one's role into its VM's spec.instanceRole.
			iamProfileSt = &iamProfileStore{db: db}
			if serr := iamProfileSt.ensureSchema(context.Background()); serr != nil {
				return fmt.Errorf("IAM instance-profile schema init failed: %w", serr)
			}
			// EC2 VPC Flow Logs (ec2_flowlogs.go), delivered into the CloudWatch Logs store above.
			ec2FlowSt = &ec2FlowLogStore{db: db}
			if serr := ec2FlowSt.ensureSchema(context.Background()); serr != nil {
				return fmt.Errorf("EC2 flow-log schema init failed: %w", serr)
			}
			sharedPG = db
			// Route 53 Resolver (route53resolver.go): DNS Firewall and query logging, which the VPC resolver
			// applies to Lambda functions in a VPC (vpcresolver.go).
			r53rSt = &r53rStore{db: db}
			if serr := r53rSt.ensureSchema(context.Background()); serr != nil {
				return fmt.Errorf("Route 53 Resolver schema init failed: %w", serr)
			}
			// AWS Network Firewall (network_firewall.go): rule groups, policies and firewalls.
			nfwSt = &nfwStore{db: db}
			if serr := nfwSt.ensureSchema(context.Background()); serr != nil {
				return fmt.Errorf("Network Firewall schema init failed: %w", serr)
			}
			logger.Info("connected to the SQS/SNS/KMS/SecretsManager/EventBridge/CloudWatchLogs/SSM/APIGateway/CloudWatch/Kinesis/Cognito Postgres")
			return nil
		}()
		if initErr != nil {
			logger.Warn("shared SQS/SNS/KMS/SecretsManager/EventBridge/CloudWatchLogs/SSM/APIGateway/CloudWatch/Kinesis/DynamoDBStreams/Cognito/Route53Resolver Postgres unavailable — those services answer 501 until it is reachable, then the shim restarts; the shim + Cedar enforcement stay up", slog.String("err", initErr.Error()))
			if pgUnreachable(initErr) {
				degradedPG["shared"] = sqsURI // a schema error stays degraded: a restart would only repeat it
			}
			sqsSt, snsSt, kmsSt, secretsSt, ebSt, cwlSt, ssmSt, apigwSt, apigwV1St, cwSt, kinesisSt, ddbStreamSt, cognitoSt = nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil
			cfnSvcOwners, ec2KeySt, ec2FlowSt, sharedPG, r53rSt, iamProfileSt = nil, nil, nil, nil, nil, nil
			nfwSt = nil
		}
	}

	// KMS crypto backend: Vault Transit, reached with the shim's OWN SA token (k8s-auth role
	// aws-shim-kms, policy scoped to kms-* keys). nil when VAULT_ADDR is unset -> KMS answers an honest 501.
	kmsTransit := newVaultTransit()
	if kmsTransit != nil {
		logger.Info("KMS crypto backend enabled (Vault Transit)", slog.String("role", kmsTransit.role))
	}

	auth := &authenticator{
		keys:    awskeys.NewStore(cs, keysNS),
		resolve: newOwnerResolver(cs, usersNS),
		resolveIn: func(ctx context.Context, ns, owner string) ([]string, bool) {
			return newOwnerResolver(cs, ns)(ctx, owner)
		},
	}
	// Accounts (kind: Account labels namespaces with the account they belong to): a caller acts in its
	// key's or session's account. The directory follows the labels; until its first listing every
	// principal is the management account's, exactly as before accounts.
	acctDir := accounts.NewDirectory(awsidentity.Current().AccountID)
	if err := accounts.Watch(context.Background(), cs, acctDir, 15*time.Second); err != nil {
		logger.Warn("account directory unavailable — a member account's principals cannot authenticate until it lists", slog.String("err", err.Error()))
		go func() {
			for {
				time.Sleep(30 * time.Second)
				if accounts.Watch(context.Background(), cs, acctDir, 15*time.Second) == nil {
					logger.Info("account directory listing")
					return
				}
			}
		}()
	}
	auth.dir = acctDir
	// Lambda functions in a VPC: their execution environments' network interfaces on the Lambda VPC subnet
	// (vpcnet.go), for the VPC resolver's DNS Firewall and query logging and for EC2's flow logs and network
	// interfaces. LAMBDA_VPC_SUBNET=off turns it off (no function can then be in a VPC).
	var vpcIfaces *vpcInterfaces
	if sub := getenv("LAMBDA_VPC_SUBNET", defaultLambdaVPCSubnet); sub != "off" && dyn != nil {
		if md, merr := metadata.NewForConfig(kc.Config); merr == nil {
			vpcIfaces = newVPCInterfaces(dyn, podMetadataGetter(md), acctDir.AccountOf, sub, logger)
		} else {
			logger.Warn("lambda vpc: no metadata client; no function can be in a VPC", slog.String("error", merr.Error()))
		}
	}

	// sts:AssumeRole (faithful STS temporary credentials). The AES-256 key that seals/opens the
	// stateless session tokens is Vault-custodied: the shim logs into Vault with its OWN SA token
	// (k8s-auth role aws-shim-sts) and reads sts/data/signing-key — no raw key in a cluster Secret that
	// anything with `get secrets` could read (#111 §1). The same key across replicas means a token
	// minted by one shim verifies on another. STS_SIGNING_KEY (base64 AES-256) stays an explicit
	// dev/override fallback. Unset/unavailable -> AssumeRole answers InvalidAction and no session tokens
	// are accepted, so the identity surface stays exactly as before (fail closed). Requires the dynamic
	// client (to read a role's trust).
	var stsMinter *awssts.Minter
	var roleRes roleResolver
	var stsVaultManaged bool
	rolesNS := getenv("ROLES_NAMESPACE", usersNS)
	if dyn != nil {
		key, keySource, kerr := loadSTSSigningKey(context.Background(), logger)
		if kerr != nil {
			return kerr
		}
		if key != nil {
			m, merr := awssts.NewMinter(key)
			if merr != nil {
				return merr
			}
			stsMinter = m
			roleRes = &dynRoleResolver{dyn: dyn, ns: rolesNS}
			auth.sts = stsMinter
			auth.home = rolesNS
			// Per-role session revoke: the verify path consults each role's
			// revokeSessionsBefore cutoff, read off the Role claim and cached on a short TTL so a
			// revoke bites already-issued sessions within ~one TTL without a GET per request.
			auth.revoke = newRoleCutoffCache(dyn, rolesNS, roleCutoffTTL)
			stsVaultManaged = keySource == "vault"
			logger.Info("sts:AssumeRole enabled (temporary session credentials)",
				slog.String("keySource", keySource), slog.String("rolesNamespace", rolesNS))
		} else {
			logger.Info("sts:AssumeRole disabled: no sealing key in Vault (sts/signing-key) and STS_SIGNING_KEY unset")
		}
	}

	// Workload identity (sts:AssumeRoleWithWebIdentity, IRSA-shaped): a pod's projected SA token,
	// verified via a k8s TokenReview against the shim's audience. Enabled alongside AssumeRole.
	var webIDReviewer tokenReviewer
	// Lambda execution roles (lambda_role.go): a kind: Function's own identity token assumes the role its
	// spec.role names, in its account. Enabled with workload identity (it reads the Function claim too).
	var fnIdentities functionIdentities
	// ECS task roles (app_role.go): a kind: Application's own identity token assumes the role its
	// spec.assumeRole names, in its account. Enabled with execution roles (the same reads).
	var appIdentities applicationIdentities
	if stsMinter != nil {
		aud := getenv("STS_WEB_IDENTITY_AUDIENCE", "sts.openinfra")
		webIDReviewer = &k8sTokenReviewer{cs: cs, audience: aud}
		logger.Info("sts:AssumeRoleWithWebIdentity enabled (workload identity)", slog.String("audience", aud))
		// The pod and its controllers are read as metadata only: their specs carry the workload's env.
		if md, merr := metadata.NewForConfig(kc.Config); dyn != nil && merr == nil {
			fnIdentities = &k8sFunctionIdentities{cs: cs, dyn: dyn, meta: md, audience: aud, accounts: acctDir}
			appIdentities = &k8sApplicationIdentities{cs: cs, dyn: dyn, meta: md, audience: aud, accounts: acctDir}
		} else if merr != nil {
			logger.Warn("Lambda execution roles and ECS task roles disabled: cannot build the metadata client", "err", merr)
		}
	}

	// External OIDC identity providers (kind: IdentityProvider — #136 §2): a token from a registered
	// issuer may assume a role whose trust names "OIDC::<provider>". The registry is the spec-mirror
	// ConfigMaps the IdentityProvider composition renders into the shim namespace (label-selected,
	// short TTL); verification reuses the same go-oidc path as the AppSync JWT auth. Enabled whenever
	// AssumeRole is — it does nothing until an operator registers a provider.
	var oidcWebID oidcVerifier
	if stsMinter != nil {
		idpNS := getenv("IDENTITY_PROVIDER_NAMESPACE", "open-infra-aws-shim")
		oidcWebID = newOIDCWebIdentity(cs, idpNS, time.Minute)
		logger.Info("sts:AssumeRoleWithWebIdentity: external OIDC providers enabled", slog.String("namespace", idpNS))
	}

	// Optional OIDC/Cognito JWT auth for the AppSync data plane (the one non-SigV4 path). Enabled when
	// OIDC_ISSUER is set. Audience is REQUIRED (no unaudienced tokens). The mode is EXPLICIT
	// (OIDC_MODE, default aws_oidc); the issuer only picks the default groups-claim name.
	var jwtAuth *jwtAuthenticator
	if issuer := getenv("OIDC_ISSUER", ""); issuer != "" {
		audience := getenv("OIDC_AUDIENCE", "")
		if audience == "" {
			logger.Error("OIDC_ISSUER is set but OIDC_AUDIENCE is empty — refusing to enable JWT auth without audience enforcement")
			os.Exit(1)
		}
		mode := getenv("OIDC_MODE", "aws_oidc")
		if mode != "aws_oidc" && mode != "aws_cognito_user_pools" {
			logger.Error("OIDC_MODE must be aws_oidc or aws_cognito_user_pools", "got", mode)
			os.Exit(1)
		}
		groupsClaim := resolveGroupsClaim(getenv("OIDC_GROUPS_CLAIM", ""), issuer)
		discCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		ja, err := newJWTAuthenticator(discCtx, issuer, audience, groupsClaim, mode)
		cancel()
		if err != nil {
			logger.Error("OIDC init failed", "issuer", issuer, "error", err.Error())
			os.Exit(1)
		}
		jwtAuth = ja
		logger.Info("appsync OIDC/JWT auth enabled", "issuer", issuer, "mode", mode, "groupsClaim", groupsClaim)
	}

	// Optional @aws_lambda authorizer for the AppSync data plane (the fifth AWS auth mode). Enabled when
	// LAMBDA_AUTHORIZER_FUNCTION names a kind: Function the shim invokes to authorize each request. It is
	// MUTUALLY EXCLUSIVE with OIDC/JWT: both own the single non-SigV4 token path, so enabling both is a
	// misconfiguration the shim refuses to start with (the token would be ambiguous). The authorizer's
	// returned identity (resolverContext) maps into the one policy world; its deniedFields/ttlOverride are
	// deliberately NOT honored — see lambda_authorizer.go.
	var lambdaAuth *lambdaAuthorizer
	if fn := getenv("LAMBDA_AUTHORIZER_FUNCTION", ""); fn != "" {
		if jwtAuth != nil {
			logger.Error("LAMBDA_AUTHORIZER_FUNCTION and OIDC_ISSUER are both set — the shim's non-SigV4 token path is single-mode; enable only one")
			os.Exit(1)
		}
		laNS := getenv("LAMBDA_AUTHORIZER_NAMESPACE", fnNS)
		userClaim := getenv("LAMBDA_AUTHORIZER_USER_CLAIM", "sub")
		groupsClaim := getenv("LAMBDA_AUTHORIZER_GROUPS_CLAIM", "groups")
		lambdaAuth = newLambdaAuthorizer(fn, laNS, svcSuffix, userClaim, groupsClaim)
		logger.Info("appsync Lambda authorizer enabled", "function", fn, "namespace", laNS,
			"userClaim", userClaim, "groupsClaim", groupsClaim)
	}

	// Optional durable async (Event) Lambda invocation. When the shim has NATS, Event invokes are queued
	// to JetStream and a background worker delivers them (retries + dead-letter); without NATS, Event
	// invocations are refused honestly (no durable queue) while synchronous invoke still works.
	var asyncInv *asyncInvoker
	if natsURL := getenv("NATS_URL", ""); natsURL != "" {
		if ai, err := newAsyncInvoker(natsURL, fnNS, svcSuffix, 3, logger); err != nil {
			logger.Error("async Lambda (Event) invocation disabled — NATS connect failed", "error", err.Error())
		} else {
			asyncInv = ai
			logger.Info("async Lambda (Event) invocation enabled", "nats", natsURL)
		}
	}

	// Distributed tracing (#67): opt-in via OTEL_EXPORTER_OTLP_ENDPOINT (Tempo). W3C
	// traceparent propagation lets a shim request stitch through to open-appsync/etc.
	shutdownTracing, err := tracing.Init(context.Background(), "aws-shim")
	if err != nil {
		logger.Warn("tracing init failed; continuing without traces", slog.String("error", err.Error()))
	} else {
		defer func() { _ = shutdownTracing(context.Background()) }()
	}

	// The service registry: one front door, many domain experts (keyed by the AWS service name the
	// client signs for). Adding a service is one more entry. Each carries its own decoder,
	// authorization mapping, and error dialect; SigV4 authentication is shared, done once.
	dynamoH := newDynamoHandler(cs, authzNS, mongoDB, pg, getenv("MONGO_DB", "open_infra_dynamodb"), logger)
	dynamoH.authz = authzChecker
	dynamoH.stream = ddbStreamSt // DynamoDB Streams change-record log (nil unless the shim Postgres is set)
	dynamoH.account = account    // for DescribeTable LatestStreamArn
	dynamoH.region = ident.Region
	// Where RestoreTableToPointInTime launches its recovery Job + temp FerretDB (the DynamoDB backend's
	// own namespace — where the dynamo-docdb CNPG cluster + dynamo-mongo-app Secret live).
	dynamoH.restoreNS = getenv("DYNAMO_BACKEND_NAMESPACE", keysNS)
	dynamoH.restoreImage = getenv("AWS_SHIM_IMAGE", defaultAWSShimImage)
	dynamoH.startTTLReaper(context.Background(), 60*time.Second) // no-op when the data layer is unset
	// Register declared kind: Table resources (spec-mirror ConfigMaps) into the table registry, so a
	// cfn-deployed / GitOps-applied table is usable without a runtime CreateTable. No-op when the
	// data layer is unset. TABLE_CONFIG_NAMESPACE is where the Table composition writes its mirrors.
	dynamoH.startTableSync(context.Background(), getenv("TABLE_CONFIG_NAMESPACE", "open-infra-aws-shim"), 30*time.Second)
	// A function is found by name in the Lambda API's namespace or the one CloudFormation stacks deploy
	// into (fn_locate.go), so the FunctionName/Arn a stack reports is invocable by every path that invokes
	// by name. Reading needs the shim's `get functions` in both (platform/aws-shim); until granted, every
	// path looks in fnNS only, as before.
	var fns *fnLocator
	if dyn != nil {
		fns = newFnLocator(dyn, logger, fnNS, ident.StackNamespace)
		fns.accounts = acctDir // a member account's functions are in its own namespaces
	}
	lambdaH := newLambdaHandler(cs, fnNS, svcSuffix, asyncInv, logger)
	lambdaH.authz = authzChecker
	lambdaH.fns = fns
	// An invoke, sync or async, waits for the function's own timeout (lambda_timeout.go, #372).
	if dyn != nil {
		timeouts := newFnTimeouts(dyn)
		lambdaH.timeouts = timeouts
		// A published version's revision is read as metadata only (lambda_versions.go).
		if md, merr := metadata.NewForConfig(kc.Config); merr == nil {
			lambdaH.meta = md
		} else {
			logger.Warn("Lambda versions: cannot build the metadata client; a version is published from the latest ready revision unchecked", "err", merr)
		}
		if asyncInv != nil {
			asyncInv.timeoutFor = func(ns, name string) time.Duration {
				if ns == "" {
					ns = fnNS
				}
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				return timeouts.of(ctx, ns, name)
			}
		}
	}
	lambdaH.account, lambdaH.region = account, ident.Region                                                       // a function's ARN in GetFunction/ListFunctions
	lambdaH.roles = roleRes                                                                                       // CreateFunction / UpdateFunctionConfiguration check the execution role's trust (lambda_manage.go)
	lambdaH.rolesHome = getenv("ROLES_NAMESPACE", getenv("USERS_NAMESPACE", dataplaneauthz.DefaultHomeNamespace)) // a VPC function's role (lambda_vpc.go)
	region := ident.Region
	// DynamoDB Streams front door (reads the change-record logs the dynamodb write path emits).
	ddbStreamsH := newDDBStreamsHandler(cs, authzNS, account, region, ddbStreamSt, dynamoH, logger)
	ddbStreamsH.authz = authzChecker
	sqsH := newSQSHandler(cs, authzNS, account, region, sqsSt, logger)
	sqsH.authz = authzChecker
	sqsH.urlBase = getenv("SQS_QUEUE_URL_BASE", defaultQueueURLBase)
	snsH := newSNSHandler(cs, authzNS, account, region, snsSt, sqsSt, logger)
	snsH.authz = authzChecker
	sqsH.accounts, snsH.accounts = acctDir, acctDir // a member account's id from any other account id a queue URL or ARN carries
	// lambda subscriptions: SNS invokes the Function at its cluster-local address (sns_lambda.go). A
	// generous timeout covers a scale-from-zero cold start.
	snsH.lambdaNS, snsH.svcSuffix, snsH.invoker = fnNS, svcSuffix, &http.Client{Timeout: 5 * time.Minute}
	snsH.fns = fns
	// usersNS is where kind: Policy CRs live (the IAM doorway materializes there; the data plane loads
	// policies cluster-wide), so imported KMS key policies reuse it + the shim SA's existing policy RBAC.
	kmsH := newKMSHandler(cs, dyn, usersNS, authzNS, account, region, kmsTransit, kmsSt, logger)
	kmsH.authz = authzChecker
	// Secrets Manager reuses the SAME Vault Transit client as KMS (role aws-shim-kms): every secret value
	// is encrypted under the transit key kms-aws-secretsmanager, so no separate Vault policy is needed.
	secretsH := newSecretsHandler(cs, authzNS, account, region, kmsTransit, secretsSt, logger)
	secretsH.authz = authzChecker
	// EventBridge reuses the async invoker (durable Lambda target delivery) and the SQS store (SQS target
	// delivery). Its in-process scheduler is started below once the run context exists.
	ebH := newEBHandler(cs, authzNS, fnNS, account, region, ebSt, asyncInv, sqsSt, logger)
	ebH.authz = authzChecker
	ebH.fns = fns
	ebH.homeOf = acctDir.HomeOf // the scheduler fires a member account's rule in its account
	// RDS provisions real PostgreSQL via CloudNativePG (the data path is Postgres by construction). The
	// shim's SA holds the CNPG-management RBAC in RDS_NAMESPACE; requires the dynamic client.
	var rdsCnpg *rdsCNPG
	if dyn != nil {
		rdsCnpg = &rdsCNPG{dyn: dyn, cs: cs, ns: getenv("RDS_NAMESPACE", "open-infra-rds")}
		logger.Info("RDS front door enabled (CloudNativePG Postgres)", slog.String("namespace", rdsCnpg.ns))
	}
	rdsH := newRDSHandler(cs, rdsCnpg, authzNS, account, region, logger)
	rdsH.authz = authzChecker
	cwlH := newCWLHandler(cs, authzNS, account, region, cwlSt, logger)
	cwlH.authz = authzChecker
	// The groups AWS keeps a service's own logs in (/aws/lambda/<fn>, /aws/sagemaker/…, /ecs/<app>), read
	// from the platform's log store (cloudwatchlogs_loki.go). LOKI_URL=off turns them off; its retention is
	// the groups' retentionInDays (LOKI_RETENTION_DAYS, the store's retention_period).
	if lokiURL := getenv("LOKI_URL", "http://loki.monitoring.svc.cluster.local:3100"); lokiURL != "off" {
		retention, _ := strconv.Atoi(getenv("LOKI_RETENTION_DAYS", "7"))
		cwlH.derived = newCWLDerived(lokiURL, dyn, cs, fns, account, retention)
	}
	// SSM Parameter Store reuses the SAME Vault Transit client as KMS (role aws-shim-kms): SecureString
	// values are encrypted under the transit key kms-aws-ssm, so no separate Vault policy is needed.
	ssmH := newSSMHandler(cs, authzNS, account, region, kmsTransit, ssmSt, logger)
	ssmH.authz = authzChecker
	// API Gateway (HTTP API v2): control plane (apigatewayv2 mgmt) + the runtime HTTP→Lambda proxy. The
	// proxy reaches Functions the same cluster-local way lambdaH does (fnNS/svcSuffix). APIGW_INVOKE_BASE
	// is the public base for the invoke URL returned as apiEndpoint.
	apigwInvokeBase := getenv("APIGW_INVOKE_BASE", "http://aws-shim.open-infra-aws-shim.svc.cluster.local:4566")
	apigwH := newAPIGWHandler(cs, authzNS, account, region, fnNS, svcSuffix, apigwInvokeBase, apigwSt, logger)
	apigwH.authz = authzChecker
	apigwH.fns = fns
	// REST API (v1) shares the "apigateway" SigV4 signing name with HTTP API (v2); one mux path-routes
	// /restapis/... to v1 and /v2/apis/... to v2 (and picks the right data plane by api id on invoke).
	apigwV1H := newAPIGWV1Handler(cs, authzNS, fnNS, svcSuffix, getenv("COGNITO_ISSUER_BASE", apigwInvokeBase), apigwV1St, authzChecker, logger)
	apigwV1H.fns = fns
	apigwH.homeOf, apigwV1H.homeOf, apigwV1H.pools = acctDir.HomeOf, acctDir.HomeOf, cognitoSt // an invoke acts in its API's account; an authorizer admits its own account's pools
	apigwMuxH := &apigwMux{v1: apigwV1H, v2: apigwH}
	// CloudWatch metrics + alarms (SigV4 service name "monitoring"). The alarm evaluator (started below)
	// fires SNS AlarmActions through the SNS handler.
	cwmH := newCWHandler(cs, authzNS, account, region, cwSt, snsH, logger)
	cwmH.authz = authzChecker
	cwmH.homeOf = acctDir.HomeOf // the evaluator acts in a member account's alarm's account
	// Kinesis Data Streams (ordered, sharded, replayable) — Postgres-backed; SigV4 service name "kinesis".
	kinesisH := newKinesisHandler(cs, authzNS, account, region, kinesisSt, logger)
	kinesisH.authz = authzChecker
	// Route 53 Resolver (route53resolver.*): DNS Firewall and query logging for the account's VPCs — Postgres-
	// backed; an association names a VPC of the caller's account, read through the EC2 front door (below).
	r53rH := newR53RHandler(cs, authzNS, account, region, r53rSt, logger)
	r53rH.authz = authzChecker
	// AWS Network Firewall (network-firewall, NetworkFirewall_20201112.*): stateful rule groups, firewall
	// policies and firewalls in the account's default VPC — Postgres-backed; its engines run in
	// NETWORK_FIREWALL_NAMESPACE (network_firewall_dataplane.go), wired with the EC2 front door below.
	nfwH := newNFWHandler(cs, authzNS, account, region, nfwSt, logger)
	nfwH.authz = authzChecker
	// IAM management (roles/policies/users/access-keys) — creates the kind: Role/Policy/User CRDs via the
	// dynamic client and translates AWS policy JSON → Cedar. nil dyn → honest 5xx.
	var iamH *iamHandler
	if dyn != nil {
		iamH = newIAMHandler(cs, dyn, awskeys.NewStore(cs, keysNS), authzChecker, usersNS, account, region, logger)
		iamH.profiles = iamProfileSt // instance profiles made with the IAM API; nil = none kept
	}
	// Cognito user pools: real RS256 JWT-issuing pools. The signing key is persisted in a Secret (so tokens
	// survive a restart); the pool issuer/JWKS is served by this shim so the API Gateway JWT authorizer (#169)
	// and apps can verify. nil signer/store → honest 5xx.
	var cognitoH *cognitoHandler
	if cognitoSt != nil {
		// COGNITO_TRANSIT_KEY: the key is OpenBao Transit's (cognito_jwt.go); misconfigured, Cognito answers 5xx
		// rather than fall back to a key in a Secret.
		var signer *cognitoSigner
		tr, serr := transitSigningFromEnv("COGNITO_TRANSIT_KEY", 0, cs, keysNS, logger)
		switch {
		case serr == nil && tr != nil:
			signer = newTransitCognitoSigner(tr)
			logger.Info("cognito: tokens are signed by OpenBao Transit", slog.String("key", tr.key.String()))
		case serr == nil:
			signer, serr = loadOrCreateSigner(context.Background(), cs, keysNS)
		}
		if serr != nil {
			logger.Warn("cognito signing key unavailable; Cognito will answer 5xx", "error", serr.Error())
		} else {
			cognitoIssuerBase := getenv("COGNITO_ISSUER_BASE", apigwInvokeBase)
			cognitoH = newCognitoHandler(cs, authzNS, account, region, cognitoIssuerBase, cognitoSt, signer, logger)
			if signer.transit != nil {
				go refreshSigningKey(logger, signer.transit.key.String(), func() error { _, err := signer.keys(); return err })
			}
			cognitoH.authz = authzChecker
		}
	}
	appsyncH := newAppsyncHandler(cs, graphqlEndpoint, authzNS, logger)
	appsyncH.authz = authzChecker
	appsyncH.account, appsyncH.region = account, ident.Region // an API's ARN in the management reads
	appsyncH.accounts = acctDir                               // the management plane reaches the caller's account's APIs alone
	services := map[string]awsService{
		"s3": newS3Handler(cs, mc, dyn, authzNS, authzChecker, logger,
			splitSuffixes(getenv("S3_INTERNAL_VHOST_SUFFIXES", ""), getenv("S3_VHOST_SUFFIXES", ""))),
		"sts": &stsHandler{account: account, minter: stsMinter, roles: roleRes, webID: webIDReviewer, oidcWebID: oidcWebID,
			functions: fnIdentities, applications: appIdentities, accounts: acctDir, authz: authzChecker, logger: logger,
			mfa: &shimMFA{store: mfa.Store{CS: cs, NS: keysNS}, dyn: dyn, usersNS: usersNS, account: account, homes: acctDir, logger: logger}},
		"lambda":           lambdaH,
		"appsync":          appsyncH,
		"dynamodb":         dynamoH,
		"dynamodbstreams":  ddbStreamsH,
		"sqs":              sqsH,
		"sns":              snsH,
		"kms":              kmsH,
		"secretsmanager":   secretsH,
		"events":           ebH,
		"rds":              rdsH,
		"logs":             cwlH,
		"ssm":              ssmH,
		"apigateway":       apigwMuxH,
		"monitoring":       cwmH,
		"kinesis":          kinesisH,
		"route53resolver":  r53rH,
		"network-firewall": nfwH,
	}
	if s3H, ok := services["s3"].(*s3Handler); ok {
		s3H.accounts = acctDir // a bucket belongs to the account of the claim that made it (s3_accounts.go)
	}
	if iamH != nil {
		services["iam"] = iamH
	}
	services["organizations"] = newOrganizationsHandler(cs, kc.Config, authzNS, authzChecker, account, logger)                 // organizations.go
	services["servicequotas"] = newServiceQuotasHandler(cs, dyn, keysNS, authzNS, authzChecker, account, ident.Region, logger) // servicequotas.go
	// SES (ses.* / email.*) over the in-cluster SMTP relay — the kind: EmailSender substrate
	// (platform/mail/relay.yaml). SES_SMTP_RELAY (host:port) names the relay; the shim's manifest sets the
	// platform relay's address, and the doorway answers as not fronted while that name does not resolve
	// (the mail component is off). Internet deliverability is the operator's smarthost + the sending
	// domain's DNS (SPF/DKIM/DMARC), exactly as AWS gates SES behind domain verification; we do not accept
	// mail that cannot be delivered.
	var sesFront *sesHandler // the SES front door the SES SMTP interface sends through (ses_smtp.go)
	if relay := getenv("SES_SMTP_RELAY", ""); relay != "" {
		sesH := newSESHandler(cs, authzNS, relay, authzChecker, logger)
		sesH.dyn = dyn // a member account's verified identities are its kind: Account's (ses.go)
		sesFront = sesH
		services["ses"] = sesH
		services["email"] = sesH
		logger.Info("SES front door configured (served while its relay resolves)", slog.String("relay", relay))
	}
	if cognitoH != nil {
		services["cognito-idp"] = cognitoH
	}
	// Step Functions (states.*) — CreateStateMachine/StartExecution/… over kind: StateMachine/Execution,
	// driven by the singleton statemachine controller. A state machine's roleArn grants its Tasks the
	// role's authority via a per-execution STS session (the #168 pattern). Requires the
	// dynamic client; the STS minter/roleResolver enable execution-role authority (nil ⇒ roleless only).
	if dyn != nil {
		sfnNS := getenv("STEPFUNCTIONS_NAMESPACE", keysNS)
		sfnH := newSFNHandler(cs, dyn, stsMinter, roleRes, authzChecker, sfnNS, account, region, logger)
		sfnH.rolesNS = rolesNS // iam:PassRole on an execution role is checked in the role's namespace
		services["states"] = sfnH
		logger.Info("Step Functions front door enabled", slog.String("namespace", sfnNS),
			slog.Bool("executionRoleAuthority", stsMinter != nil))
	}
	// CloudFormation (cloudformation.*) — CreateStack/…/DetectStackDrift over the owned cfn engine
	// (github.com/harn3ss/open-infra/cfn). AUTHORITY the way AWS does it: a stack op provisions under the
	// CALLER's own authority via k8s impersonation (the impersonatingApplier), never the shim's — the
	// stack's blast radius is exactly the caller's RBAC + Cedar. Requires the dynamic
	// client (shim SA client for stack-record bookkeeping) + the in-cluster rest.Config (to impersonate).
	var cfnDoor *cfnDoorway // its recovery pass + shutdown drain are wired below, once the signal context exists
	accountNS := ""         // the account's namespace (the stack namespace): Run Command's managed instances
	cmdBus := &commandBus{}
	ssmH.bus = cmdBus
	// EC2 flow logs' delivery (ec2_flowlogs_delivery.go), started below once the signal context exists.
	var flowLogWorker *flowLogDelivery
	var elbWorker *elbHandler   // keeps network load balancers' endpoints current (elbv2_dataplane.go)
	var imageWorker *ec2Handler // finishes what each account image waits for (ec2_images.go)
	var nfwWorker *nfwDataplane // Network Firewall engines and the router's routes to them
	if dyn != nil {
		cfnNS := ident.StackNamespace // CFN_NAMESPACE: the StackId and AWS::StackId are both derived from it
		if cfnH, cerr := newCFNDoorway(kc.Config, dyn, account, region, cfnNS, svcSuffix, logger); cerr != nil {
			logger.Warn("CloudFormation front door disabled", slog.String("error", cerr.Error()))
		} else {
			cfnH.restV1 = apigwV1H                           // AWS::ApiGateway::* stacks provision via the REST v1 store (#295)
			cfnH.authz = authzChecker                        // an assumed role's stack operations are default-deny under its policy
			cfnH.cs, cfnH.authzNS = cs, authzNS              // a User's coarse RBAC gate, as every front door
			cfnH.noecho = &noEchoSecrets{cs: cs, ns: keysNS} // NoEcho values: Secrets in the shim's namespace
			cfnH.recNS = keysNS                              // stack/change-set/drift records: Secrets there too (cfn_records.go)
			cfnH.buckets = mc                                // a stack delete refuses a non-empty bucket and removes an empty one
			cfnH.tables = dynamoH                            // a stack's table is never an existing one, and is deleted with its data
			// A stack's queues/topics/parameters/keys go into the stores those front doors serve; its
			// secrets, log groups, rules, buses, repositories and alarms through those front doors
			// (cfn_services.go, cfn_services_doors.go).
			if cfnSvcOwners != nil {
				cfnH.services = &cfnServices{sqs: sqsH, sns: snsH, ssm: ssmH, kms: kmsH, owners: cfnSvcOwners, doors: services}
			}
			cfnH.sqsURLBase = getenv("SQS_QUEUE_URL_BASE", defaultQueueURLBase)
			if s3H, ok := services["s3"].(*s3Handler); ok {
				cfnH.s3 = s3H // TemplateURL objects are read from this shim's S3, as the caller (cloudformation_templateurl.go)
			}
			cfnH.fns = fns          // a stack's function may not take a name a Lambda-API function has
			cfnH.accounts = acctDir // a member account's stack is recovered and signalled in its own home
			// A stack's service role (RoleARN) is a kind: Role of the caller's account (cfn_service_role.go).
			cfnH.roles, cfnH.rolesNS = &dynRoleResolver{dyn: dyn, ns: rolesNS}, rolesNS
			services["cloudformation"] = cfnH
			// CloudFront (cloudfront.*): the invalidations of a stack's distributions (cloudfront.go).
			services["cloudfront"] = newCloudFrontHandler(cfnH, logger)
			// EC2 (ec2.*): the stack namespace's instances, volumes, groups, VPCs and subnets, the catalog,
			// and the key pairs an instance's KeyName names (ec2.go).
			ec2H := newEC2Handler(cfnH, ec2KeySt, logger)
			// Lambda's network interfaces and VPC Flow Logs (ec2_network_interfaces.go, ec2_flowlogs.go).
			ec2H.flowLogs, ec2H.vpc, ec2H.fns, ec2H.rolesNS = ec2FlowSt, vpcIfaces, fns, rolesNS
			ec2H.settingsNS = keysNS // EC2 Serial Console access, per account (ec2_serial_access.go)
			// An account's images: disks in the platform's image namespace, each with its EC2 record
			// (ec2_images.go); an instance's ImageId may name one the stack's account may launch.
			ec2H.imagesNS = getenv("EC2_IMAGES_NAMESPACE", defaultImagesNS)
			ec2H.gpus = instanceGPUsFromEnv() // the cards GPU instances are given, by family, where the installation offers them
			if ec2H.imagesNS == "off" {
				ec2H.imagesNS = ""
			}
			if ec2H.imagesOn() {
				cfnH.images = ec2H.launchableImages
				imageWorker = ec2H
			}
			services["ec2"] = ec2H
			// Elastic Load Balancing (elasticloadbalancing.*): network load balancers in front of these
			// instances (elbv2.go), kept in the shim's namespace beside the stack records, their addresses from
			// the installation's load-balancer pool (ELB_ADDRESS_POOL, the openinfra-load-balancers ConfigMap).
			elbH := newELBHandler(ec2H, cs, keysNS, getenv("ELB_ADDRESS_POOL", ""), logger)
			services["elasticloadbalancing"] = elbH
			elbWorker = elbH
			// EC2 Serial Console: EC2 Instance Connect's SendSerialConsoleSSHPublicKey pushes a key for 60
			// seconds (ec2_instance_connect.go), and the SSH gateway lets it in to the instance's serial
			// console (serial_console_gateway.go), on SERIAL_CONSOLE_LISTEN_ADDR.
			serialKeySt := newSerialKeys()
			services["ec2-instance-connect"] = newEICHandler(ec2H, serialKeySt, logger)
			if addr := getenv("SERIAL_CONSOLE_LISTEN_ADDR", ""); addr != "" {
				go func() {
					gw, gerr := newSerialGateway(context.Background(), cs, kc.Config, keysNS, serialKeySt, logger)
					if gerr != nil {
						logger.Error("EC2 Serial Console gateway not started", "error", gerr.Error())
						return
					}
					l, lerr := net.Listen("tcp", addr)
					if lerr != nil {
						logger.Error("EC2 Serial Console gateway not started", "addr", addr, "error", lerr.Error())
						return
					}
					logger.Info("EC2 Serial Console gateway listening", "addr", addr)
					if serr := gw.serve(l); serr != nil {
						logger.Error("EC2 Serial Console gateway stopped", "error", serr.Error())
					}
				}()
			}
			flowLogWorker = newFlowLogWorker(ec2H, sharedPG, cwlSt, vpcIfaces, dyn, cs, authzChecker, acctDir, rolesNS, logger)
			if ec2KeySt != nil {
				cfnH.keyPairs = ec2KeySt.publicKeys
			}
			if iamProfileSt != nil { // an instance's IamInstanceProfile naming a profile made with the IAM API
				cfnH.instanceProfiles = iamProfileSt.forStacks
			}
			// SSM Run Command targets these instances (ssm_runcommand.go); their agents poll below.
			ssmH.ec2 = ec2H
			// Route 53 Resolver's associations and firewall configurations name these VPCs.
			r53rH.vpcs = ec2VPCLister(ec2H)
			// Network Firewall's firewalls are in these default VPCs, and a default VPC's route to a firewall
			// endpoint is carried by the firewall's engine (network_firewall_routes.go).
			nfwH.ec2, ec2H.nfw = ec2H, nfwH
			if nfwSt != nil {
				if ns := getenv("NETWORK_FIREWALL_NAMESPACE", defaultNFWNamespace); ns != "off" {
					nfwH.dp = newNFWDataplane(cs, dyn, nfwSt, ns, getenv("AWS_SHIM_IMAGE", defaultAWSShimImage),
						getenv("NETWORK_FIREWALL_NETFILTER_IMAGE", ""), logger)
					nfwWorker = nfwH.dp
				}
			}
			accountNS = cfnNS
			// ACM (acm.*): the reads of a stack's certificates — its distribution's site TLS, issued by
			// cert-manager (acm.go).
			services["acm"] = newACMHandler(cfnH, logger)
			// IAM's instance profiles include a stack's, read from its template (iam_instanceprofile.go).
			if iamH != nil {
				iamH.cfn = cfnH
			}
			cfnDoor = cfnH
			lambdaH.pkgDoor = cfnH // the Lambda API stores a .zip function's package as a stack's is (lambda_manage.go)
			// Zip Lambdas' deployment packages (lambda_packages.go): stored where only a function's own pods
			// fetch them, which needs the S3 bridge (the store) and function identities (the fetch).
			if mc != nil && fnIdentities != nil {
				cfnH.packages = &packageStore{mc: mc, logger: logger}
			}
			logger.Info("CloudFormation front door enabled", slog.String("namespace", cfnNS), slog.Bool("lambdaPackages", cfnH.packages != nil))
		}
	}
	// ECS (ecs.*) — RegisterTaskDefinition/CreateService/… over the owned cfn engine: an ECS service +
	// its task definition collate into one kind: Application. AUTHORITY the way AWS does it: a service op
	// provisions under the CALLER's own authority via k8s impersonation (the impersonatingApplier), never
	// the shim's (the #175 seam). Requires the dynamic client (shim SA, for the doorway's
	// task-def/cluster/service bookkeeping) + the in-cluster rest.Config (to impersonate).
	if dyn != nil {
		ecsNS := getenv("ECS_NAMESPACE", "default")
		if ecsH, eerr := newECSDoorway(kc.Config, dyn, cs, authzChecker, authzNS, account, region, ecsNS, logger); eerr != nil {
			logger.Warn("ECS doorway disabled", slog.String("error", eerr.Error()))
		} else {
			if cfnDoor != nil { // a service or cluster a stack made is the account's too (ecs_stack.go)
				ecsH.stacks = (&cloudFrontHandler{cfn: cfnDoor}).stackRecords
				ecsH.defaultSubnets = cfnDoor.defaultSubnets // its default VPC's subnet (ec2_default_vpc.go)
				ecsH.capsOf = cfnDoor.caps                   // planned and deployed as a stack is (its registry, ecr_image.go)
			}
			services["ecs"] = ecsH
			logger.Info("ECS front door enabled", slog.String("namespace", ecsNS))
		}
	}
	// ECR (ecr.*) — GetAuthorizationToken / Create·Describe·DeleteRepository / ListImages / DescribeImages /
	// BatchDeleteImage fronting the in-cluster MinIO-backed distribution registry
	// (platform/aws-shim/ecr-registry.yaml). The control plane (who may obtain a token, create/delete repos)
	// is Cedar/RBAC-gated here; the data plane (docker login/push/pull) is the standard OCI protocol spoken
	// DIRECTLY to the registry at the proxyEndpoint. Only the typed clientset is needed (credential +
	// bookkeeping reads), so it enables whenever the shim has cluster access.
	{
		ecrNS := getenv("ECR_NAMESPACE", "open-infra-ecr")
		ecrURL := getenv("ECR_REGISTRY_URL", "http://ecr-registry.open-infra-ecr.svc.cluster.local:5000")
		// The proxyEndpoint (and every repositoryUri) is what clients push/pull with. ECR_PUBLIC_ENDPOINT,
		// a site value from the optional aws-shim-site ConfigMap, names the registry's TLS LAN address so
		// LAN workstations and VM guests can use it; it wins over the in-cluster ECR_PROXY_ENDPOINT.
		proxyEndpoint := getenv("ECR_PUBLIC_ENDPOINT", getenv("ECR_PROXY_ENDPOINT", ecrURL))
		ecrH := newECRHandler(cs, authzNS, account, region, ecrNS, ecrURL,
			proxyEndpoint, getenv("ECR_AUTH_SECRET", "ecr-registry-auth"), logger)
		ecrH.authz = authzChecker
		// The per-role session-revoke cutoff also bites an assumed role's ECR credential at /ecr/token.
		ecrH.revoke = auth.revoke
		// The node pull credential (ecr_node_pull.go): the node agents named by ECR_NODE_PULL_AGENTS trade their
		// own ServiceAccount token for the node puller's pull-only credential, as a node's instance role gets
		// its ECR credential on AWS.
		ecrH.nodePull = &ecrNodePull{review: (&k8sTokenReviewer{cs: cs, audience: ecrNodePullAudience}).Review,
			agents: parseNodePullAgents(os.Getenv("ECR_NODE_PULL_AGENTS"))}
		// An application's image is pulled with its task execution role (ecr_pod_credential.go): the nodes' ECR
		// credential provider trades the pod's token (the kubelet's, audience openinfra-ecr-pull) for the role's
		// pull credential, as ECS pulls a task's image with its ExecutionRoleArn.
		if stsH, ok := services["sts"].(*stsHandler); ok && dyn != nil && stsH.roles != nil {
			if md, merr := metadata.NewForConfig(kc.Config); merr == nil {
				ecrH.podPull = &ecrPodPull{
					apps:    &k8sApplicationIdentities{cs: cs, dyn: dyn, meta: md, audience: ecrPodPullAudience, accounts: acctDir},
					roleOf:  stsH.workloadRoleOf,
					iamHome: getenv("ROLES_NAMESPACE", getenv("USERS_NAMESPACE", dataplaneauthz.DefaultHomeNamespace)),
					account: account,
				}
			} else {
				logger.Warn("execution-role image pulls disabled: cannot build the metadata client", "err", merr)
			}
		}
		// Per-repo data-plane auth (the Docker bearer-token protocol). The PRIVATE signing key lives in
		// the shim's own namespace (keysNS — where it may create Secrets); the PUBLIC cert is published
		// as a ConfigMap in the registry's namespace for the registry to mount as the token
		// rootcertbundle (a cert is not secret, and the shim already writes ConfigMaps there). tokenAuth
		// is gated by ECR_TOKEN_AUTH so GetAuthorizationToken keeps returning the htpasswd cred until the
		// registry is cut over to token auth (set together).
		// ECR_TRANSIT_KEY: the key is OpenBao Transit's (ecr_token.go); misconfigured, token auth is off rather
		// than fall back to a key in a Secret.
		sgn, serr := (*ecrTokenSigner)(nil), error(nil)
		if tr, terr := transitSigningFromEnv("ECR_TRANSIT_KEY", 0, cs, keysNS, logger); terr != nil {
			serr = terr
		} else if tr != nil {
			sgn = newTransitECRSigner(tr)
			sgn.publish = func(certPEM []byte) error {
				if err := publishCertConfigMap(context.Background(), cs, ecrNS, certPEM); err != nil {
					return err
				}
				// The registries read the bundle only at start: roll those that have not read this one. Not
				// fatal: the bundle is published either way, and a registry not rolled says why here.
				if err := rollTokenCertConsumers(context.Background(), cs, ecrNS, ecrTokenCertConsumers, certPEM); err != nil {
					logger.Warn("ECR: could not roll the registries onto the new token certificates; restart them (kubectl -n "+ecrNS+" rollout restart deployment)", "err", err)
				}
				return nil
			}
			logger.Info("ECR: tokens are signed by OpenBao Transit", slog.String("key", tr.key.String()))
		} else {
			sgn, serr = loadOrCreateECRTokenSigner(context.Background(), cs, keysNS)
		}
		if serr != nil {
			logger.Warn("ECR token signer unavailable; per-repo token auth disabled", "error", serr.Error())
		} else {
			ecrH.signer = sgn
			if sgn.transit != nil {
				go refreshSigningKey(logger, sgn.transit.key.String(), func() error { _, err := sgn.keys(); return err })
			}
			ecrH.issuer = getenv("ECR_TOKEN_ISSUER", "openinfra-ecr")
			ecrH.service = getenv("ECR_TOKEN_SERVICE", "ecr-registry")
			ecrH.tokenAuth = getenv("ECR_TOKEN_AUTH", "") == "true"
			if sgn.transit != nil {
				// Published on the first use and whenever the certificates change (keys); read it now.
				if _, kerr := sgn.keys(); kerr != nil {
					logger.Warn("ECR: the Transit key is not readable yet; token auth fails until it is", "error", kerr.Error())
				}
			} else if perr := publishCertConfigMap(context.Background(), cs, ecrNS, sgn.certPEM); perr != nil {
				logger.Warn("could not publish the ECR token cert to the registry namespace", "error", perr.Error())
			}
		}
		services["ecr"] = ecrH
		logger.Info("ECR front door enabled", slog.String("namespace", ecrNS), slog.Bool("perRepoTokenAuth", ecrH.tokenAuth))
	}
	// Glue (glue.*) — the Data Catalog fronting the platform's EXISTING Iceberg REST catalog (lakehouse ns):
	// a Glue database IS an Iceberg namespace, a Glue table IS an Iceberg table (marked table_type=ICEBERG +
	// metadata_location, the way AWS Glue itself represents Iceberg). Read + database-lifecycle; crawlers, ETL
	// (Spark), and table creation are refused honestly (tables are created via Athena DDL). A pure pass-through
	// to the in-cluster catalog — only the typed clientset is needed (for the SAR gate).
	{
		glueH := newGlueHandler(cs, authzNS, account, region,
			getenv("GLUE_CATALOG_URL", "http://iceberg-rest.lakehouse.svc.cluster.local:8181"), logger)
		glueH.authz = authzChecker
		services["glue"] = glueH
		logger.Info("Glue front door enabled", slog.String("catalog", "iceberg-rest"))
	}
	// Athena (athena.*) — executes SQL against the platform's Trino engine (lakehouse ns) over /v1/statement,
	// async: StartQueryExecution scales Trino up (it runs scale-to-zero; the doorway stamps an activity
	// annotation the console trino-autostop honors) and launches a background run; Get/Stop poll/cancel it;
	// GetQueryResults reads it back. SQL is passed to Trino verbatim (no dialect rewrite). Query metadata is
	// the glue.* doorway's job. Needs the typed clientset (SAR gate + scaling the trino Deployment) (#179).
	{
		trinoURL := getenv("ATHENA_TRINO_URL", "http://trino.lakehouse.svc.cluster.local:8080")
		athenaH := newAthenaHandler(cs, authzNS, account, region, trinoURL,
			getenv("ATHENA_TRINO_NAMESPACE", "lakehouse"), getenv("ATHENA_TRINO_DEPLOYMENT", "trino"),
			getenv("ATHENA_CATALOG", "iceberg"), getenv("ATHENA_DEFAULT_OUTPUT", "s3://lakehouse/athena-results/"), logger)
		athenaH.authz = authzChecker
		services["athena"] = athenaH
		logger.Info("Athena front door enabled", slog.String("trino", trinoURL))
	}
	// EKS (eks.*) — the least-additive container doorway: open-infra IS Kubernetes, so there is no cluster to
	// create or destroy. The value is API-shape compatibility — DescribeCluster returns the real API-server
	// endpoint + CA + version so `aws eks update-kubeconfig` yields a working kubeconfig; cluster CRUD / node
	// groups / Fargate / addons are refused honestly. Endpoint defaults to the shim's in-cluster API host
	// (override EKS_CLUSTER_ENDPOINT out-of-band for external reachability); CA = the SA cert the shim already
	// trusts; version from discovery.
	{
		eksName := getenv("EKS_CLUSTER_NAME", "open-infra")
		eksEndpoint := getenv("EKS_CLUSTER_ENDPOINT", kc.Config.Host)
		var eksCA string
		if len(kc.Config.CAData) > 0 {
			eksCA = base64.StdEncoding.EncodeToString(kc.Config.CAData)
		} else if kc.Config.CAFile != "" {
			if b, rerr := os.ReadFile(kc.Config.CAFile); rerr == nil {
				eksCA = base64.StdEncoding.EncodeToString(b)
			}
		}
		eksVersion := ""
		if sv, verr := cs.Discovery().ServerVersion(); verr == nil {
			eksVersion = strings.TrimSuffix(sv.Major, "+") + "." + strings.TrimSuffix(sv.Minor, "+")
		}
		eksH := newEKSHandler(cs, authzNS, account, region, eksName, eksEndpoint, eksCA, eksVersion, logger)
		eksH.authz = authzChecker
		services["eks"] = eksH
		logger.Info("EKS front door enabled", slog.String("cluster", eksName), slog.String("endpoint", eksEndpoint))
	}
	// VM workload credentials: serves rotating role credentials to a kind: VirtualMachine with
	// spec.instanceRole, identified by a per-VM ServiceAccount token — never by source IP, which VMs on
	// a node share. The VM's in-guest metadata agent fetches them here and serves them as EC2 IMDS.
	// Opt-in (IMDS_ENABLED) and reuses the STS Minter + TokenReview + dynamic client; inert until a VM
	// presents a token.
	var vmCredsH *vmCredsHandler
	if getenv("IMDS_ENABLED", "") == "true" && stsMinter != nil && dyn != nil {
		vmCredsH = &vmCredsHandler{
			resolver: &k8sSARoleResolver{cs: cs, dyn: dyn, audience: getenv("VM_CREDS_AUDIENCE", "")},
			trust:    &k8sRoleTrustChecker{dyn: dyn},
			minter:   stsMinter,
			ttl:      awssts.DefaultDuration,
			logger:   logger,
			// An instance role made with the IAM API (an instance profile's) is in the IAM home.
			rolesHome: rolesNS,
		}
		logger.Info("VM workload credentials enabled: VMs with spec.instanceRole get rotating credentials (in-guest instance metadata)")
		// SSM Run Command's agent channel (vmcommands.go): the account namespace's VMs whose role allows
		// the SSM agent's actions fetch and report their commands here.
		if ssmSt != nil && accountNS != "" {
			vmCredsH.commands = &vmCommandsHandler{resolver: vmCredsH.resolver, trust: vmCredsH.trust, store: ssmSt, dyn: dyn,
				authz: authzChecker, home: rolesNS, namespaces: map[string]bool{accountNS: true}, bus: cmdBus,
				maxWait: 20 * time.Second, recheck: 2 * time.Second, cacheTTL: time.Minute, logger: logger}
			logger.Info("SSM Run Command agent channel enabled", slog.String("namespace", accountNS))
		}
		// Instance identity documents (instance_identity.go): every VM guest's metadata agent fetches its
		// platform-signed document here with its token, and the CloudFormation front door accepts calls signed
		// with one (CFN_V1: cfn-init / cfn-signal with no credentials) for the instance's own stack. The key
		// is OpenBao Transit's when INSTANCE_IDENTITY_TRANSIT_KEY names one (instance_identity_transit.go;
		// misconfigured, nothing is signed), else a Secret in this namespace, made on first use.
		ttl := defaultIdentityTTL
		if v := getenv("INSTANCE_IDENTITY_TTL", ""); v != "" {
			if d, derr := time.ParseDuration(v); derr == nil && d >= 5*time.Minute && d <= 24*time.Hour {
				ttl = d
			} else {
				logger.Warn("INSTANCE_IDENTITY_TTL must be a duration from 5m to 24h; using the default", slog.String("value", v))
			}
		}
		signer := newIdentitySigner(cs, keysNS, ttl, logger)
		identityKey := keysNS + "/" + identityKeySecretName
		if tr, terr := transitSigningFromEnv("INSTANCE_IDENTITY_TRANSIT_KEY", ttl, cs, keysNS, logger); terr != nil {
			signer.transitErr = terr
			logger.Error("instance identity: the Transit key is misconfigured; no document is signed", slog.String("error", terr.Error()))
		} else if tr != nil {
			signer.useTransit(tr)
			go refreshSigningKey(logger, tr.key.String(), func() error {
				ctx, cancel := context.WithTimeout(context.Background(), signingTimeout)
				defer cancel()
				_, err := signer.current(ctx)
				return err
			})
			identityKey = "OpenBao Transit " + tr.key.String()
		}
		vmCredsH.identity = &vmIdentityHandler{resolver: vmCredsH.resolver, dyn: dyn, signer: signer,
			account: account, region: region, logger: logger}
		if cfnDoor != nil {
			cfnDoor.identity = signer
		}
		logger.Info("instance identity documents enabled", slog.String("key", identityKey), slog.Duration("ttl", ttl))
		vmCredsH.useAccounts(acctDir) // a member account's VM acts, is managed and is documented in its own account
	}
	// The platform root CA certificate (public), for VM guests' trust stores: read from a Secret in the
	// shim's OWN namespace that cert-manager fills with openinfra-ca's certificate (Certificate
	// openinfra-ca-bundle, aws-shim.yaml) — never the root CA's own Secret, which holds its private key.
	// CA_BUNDLE_SECRET="" turns the endpoint off.
	var caBundleH *caBundleHandler
	if caSecret := getenv("CA_BUNDLE_SECRET", "openinfra-ca-bundle"); caSecret != "" {
		caNS := getenv("CA_BUNDLE_NAMESPACE", keysNS)
		caBundleH = newCABundleHandler(cs, caNS, caSecret, getenv("CA_BUNDLE_KEY", "ca.crt"), logger)
		logger.Info("platform CA bundle endpoint enabled", slog.String("path", caBundlePath),
			slog.String("secret", caNS+"/"+caSecret))
	}
	var fnCodeH *functionCodeHandler
	if cfnDoor != nil && cfnDoor.packages != nil && dyn != nil {
		fnCodeH = &functionCodeHandler{identities: fnIdentities, dyn: dyn, store: cfnDoor.packages, logger: logger}
		if cfnDoor.s3 != nil {
			fnCodeH.layers = cfnDoor.s3 // layers: objects the function's account may read (lambda_packages.go)
		}
		logger.Info("function deployment packages served", slog.String("path", functionCodePath))
	}
	router := newRouter(logger, auth, jwtAuth, lambdaAuth, services, vmCredsH, caBundleH, fnCodeH)
	// WaitConditionHandle URLs: a guest PUTs its signal there; the signed URL is the credential, ahead of
	// SigV4, as AWS's pre-signed handle URL is (cloudformation_api.go).
	if cfnDoor != nil {
		router = cfnDoor.waitConditionHandler(router)
		// Custom resources' ResponseURLs: the one-time URL is the credential (cfn_response.go).
		router = cfnDoor.responseHandler(router)
	}
	// VM credentials are served over TLS only (the internal TLS listener below); see internaltls.go.
	router = plaintextVMCredsGuard(router, getenv("VM_CREDS_ALLOW_PLAINTEXT", "") == "true")

	addr := getenv("LISTEN_ADDR", ":4566")
	srv := &http.Server{
		Addr:              addr,
		Handler:           otelhttp.NewHandler(router, "aws-shim"),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	serverErr := make(chan error, 1)
	go func() {
		logger.Info("aws-shim listening", "addr", addr, "version", version,
			"minioEndpoint", getenv("MINIO_ENDPOINT", defaultMinioEndpoint),
			"keysNamespace", keysNS, "usersNamespace", usersNS)
		// Plain HTTP on the primary address: the in-cluster endpoint-injection path (v3 SDKs set
		// AWS_ENDPOINT_URL_<svc> to this http:// service address) and the API-Gateway invoke base.
		if lerr := srv.ListenAndServe(); lerr != nil && !errors.Is(lerr, http.ErrServerClosed) {
			serverErr <- lerr
		}
	}()

	// TLS listener for AWS's own hostnames (newAWSNamesTLSServer): a VM guest's resolver answers the
	// amazonaws.com names of the services served here with this shim's address, so a URL or SDK that
	// ignores AWS_ENDPOINT_URL (a QueueUrl from AWS-side config, a bucket's virtual-hosted URL, aws-sdk v2)
	// reaches the shim, not AWS. The plain :4566 listener and the endpoint-injection path are unaffected.
	tlsSrv := newAWSNamesTLSServer(otelhttp.NewHandler(router, "aws-shim"), logger)
	if tlsSrv != nil {
		go func() {
			logger.Info("aws-shim TLS (AWS hostnames) listening", "addr", tlsSrv.Addr)
			if lerr := tlsSrv.ListenAndServeTLS("", ""); lerr != nil && !errors.Is(lerr, http.ErrServerClosed) {
				serverErr <- lerr
			}
		}()
	}

	// In-cluster TLS listener (VM metadata agents; any in-cluster caller may use it).
	internalTLS := newInternalTLSServer(otelhttp.NewHandler(router, "aws-shim"), logger)
	if internalTLS != nil {
		go func() {
			logger.Info("aws-shim internal TLS listening", "addr", internalTLS.Addr)
			if lerr := internalTLS.ListenAndServeTLS("", ""); lerr != nil && !errors.Is(lerr, http.ErrServerClosed) {
				serverErr <- lerr
			}
		}()
	}

	// The Lambda service port (lambda_service.go): a function's package and its role's credentials, and
	// nothing else, so a function in a VPC gets both whatever its security groups allow.
	var lambdaSvcSrv *http.Server
	if lsAddr := getenv("LAMBDA_SERVICE_LISTEN", ":4568"); lsAddr != "off" {
		lambdaSvcSrv = &http.Server{Addr: lsAddr, Handler: otelhttp.NewHandler(lambdaServiceOnly(router), "aws-shim-lambda-service"),
			ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
		go func() {
			logger.Info("aws-shim Lambda service port listening", "addr", lsAddr)
			if lerr := lambdaSvcSrv.ListenAndServe(); lerr != nil && !errors.Is(lerr, http.ErrServerClosed) {
				serverErr <- lerr
			}
		}()
	}

	// The SES SMTP interface (ses_smtp.go), served while SES is: SES SMTP credentials (an IAM user's access
	// key id + its derived SMTP password) over STARTTLS or TLS Wrapper; each message is SendRawEmail as that
	// user. The platform relay accepts mail from this shim alone (mail/relay.yaml's NetworkPolicy).
	var sesSMTPSrv interface{ Shutdown(context.Context) error }
	if sesFront != nil {
		if s := startSESSMTP(sesFront, auth, logger, serverErr); s != nil {
			sesSMTPSrv = s
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	for what, dsn := range degradedPG {
		go restartWhenReachable(ctx, what, pgPing(dsn), pgRecoverEvery, logger, restartSelf)
	}
	if vpcIfaces != nil {
		go vpcIfaces.Run(ctx) // follows the Lambda VPC subnet's addresses; exits when ctx is cancelled
	}
	if elbWorker != nil {
		go elbWorker.run(ctx, 20*time.Second) // network load balancers follow their targets; exits with ctx
	}
	if nfwWorker != nil {
		go nfwWorker.run(ctx, 20*time.Second) // firewalls' engines and the routes to them; exits with ctx
	}
	if flowLogWorker != nil {
		go flowLogWorker.Run(ctx) // VPC Flow Logs' delivery, on the replica holding its lock; exits with ctx
	}
	if imageWorker != nil {
		// An image's state once its disk is copied, and the instance CreateImage stopped started again — read
		// from the images' own records, so a restart resumes them; exits with ctx.
		go imageWorker.runImageReconciler(ctx, 15*time.Second)
	}
	// The VPC resolver (vpcresolver.go): the DNS server of Lambda functions in a VPC — Route 53 Resolver's DNS
	// Firewall and query logging, forwarding what it lets through to the platform's resolver. Served while
	// functions can be in a VPC; VPC_RESOLVER_LISTEN=off turns it off. Without the shim's Postgres no VPC's
	// firewall can be read, so every VPC function's query fails closed (SERVFAIL).
	resolverDone := make(chan struct{})
	close(resolverDone)
	if addr := getenv("VPC_RESOLVER_LISTEN", defaultVPCResolverListen); vpcIfaces != nil && addr != "off" {
		upstream := getenv("VPC_RESOLVER_UPSTREAM", "")
		if upstream == "" {
			if ns, nerr := systemNameserver("/etc/resolv.conf"); nerr == nil {
				upstream = ns
			} else {
				logger.Warn("vpc resolver: no upstream resolver (set VPC_RESOLVER_UPSTREAM); queries it lets through answer SERVFAIL",
					slog.String("error", nerr.Error()))
			}
		}
		var sink queryLogSink
		if cwlSt != nil {
			sink = cwlSt
		}
		if r53rSt == nil {
			logger.Warn("vpc resolver: the Route 53 Resolver store is not configured; VPC functions' queries fail closed")
		}
		// Its senders: Lambda functions in a VPC, and tasks in an account's default VPC (vpcresolver_default.go).
		res := newVPCResolver(r53rSt, eitherClients{vpcIfaces, newDefaultVPCSenders(dyn)}, upstream, sink, region, logger)
		// AWS's own hostnames answered as the platform serves them, for functions in a VPC (#335): on with the
		// function resolver for functions outside one.
		res.awsNames = getenv("VPC_RESOLVER_AWS_NAMES", "off") == "on"
		if lerr := res.Listen(addr); lerr != nil {
			logger.Error("vpc resolver: cannot listen; VPC functions have no DNS", slog.String("addr", addr), slog.String("error", lerr.Error()))
		} else {
			logger.Info("vpc resolver listening (UDP and TCP)", slog.String("addr", res.Addr()), slog.String("upstream", upstream))
			resolverDone = make(chan struct{})
			go func() {
				defer close(resolverDone)
				res.Serve(ctx) // stops when ctx is cancelled, after delivering the query logs it holds
			}()
		}
	}
	if cfnDoor != nil {
		// Resolve stack operations a previous front door was running when it stopped (interrupted creates
		// and updates roll back, deletes resume), on startup and periodically. Exits when ctx is cancelled.
		go cfnDoor.runRecovery(ctx)
	}
	if asyncInv != nil {
		go asyncInv.run(ctx) // durable async-invoke delivery worker; exits when ctx is cancelled
		defer asyncInv.Close()
	}
	if sqsSt != nil {
		// Message retention reaper: delete messages past their queue's MessageRetentionPeriod. Exits
		// when ctx is cancelled.
		go func() {
			t := time.NewTicker(5 * time.Minute)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if err := sqsSt.reapExpired(context.Background()); err != nil {
						logger.Warn("sqs retention reaper error", "error", err.Error())
					}
				}
			}
		}()
	}
	if cwlSt != nil {
		// CloudWatch Logs retention reaper: genuinely enforce each log group's retentionInDays so the
		// value DescribeLogGroups reports is the truth, not a claim (AU-11). Exits when ctx is cancelled.
		go func() {
			t := time.NewTicker(15 * time.Minute)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if err := cwlSt.reapExpired(context.Background(), time.Now()); err != nil {
						logger.Warn("cloudwatchlogs retention reaper error", "error", err.Error())
					}
				}
			}
		}()
	}
	if ebSt != nil {
		// EventBridge scheduler: fires enabled rate()/cron() rules and delivers to their targets on the
		// durable path. Rules are persisted, so it resumes after a restart. Exits when ctx is cancelled.
		go ebH.runScheduler(ctx)
	}
	if cwSt != nil {
		// CloudWatch alarm evaluator: periodically evaluates every alarm against its metric datapoints,
		// transitions OK/ALARM/INSUFFICIENT_DATA, and fires SNS AlarmActions on entry to ALARM. Alarms are
		// persisted, so it resumes after a restart. Exits when ctx is cancelled.
		cwmH.startEvaluator(ctx, time.Duration(atoiDefault(getenv("CW_ALARM_EVAL_INTERVAL_SECONDS", "20"), 20))*time.Second)
	}
	if kinesisSt != nil {
		// Kinesis retention reaper: genuinely enforce each stream's retention window so the reported
		// RetentionPeriodHours is truthful (records past the window are trimmed). Exits when ctx is cancelled.
		go func() {
			t := time.NewTicker(5 * time.Minute)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if _, err := kinesisSt.reap(context.Background()); err != nil {
						logger.Warn("kinesis retention reaper error", "error", err.Error())
					}
				}
			}
		}()
	}
	if ddbStreamSt != nil {
		// DynamoDB Streams retention reaper: trim change records past the fixed 24h window.
		go func() {
			t := time.NewTicker(10 * time.Minute)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if _, err := ddbStreamSt.reap(context.Background()); err != nil {
						logger.Warn("dynamodb streams retention reaper error", "error", err.Error())
					}
				}
			}
		}()
	}
	if kmsSt != nil && kmsTransit != nil {
		// KMS crypto-erase reaper: destroy the Vault key material of CMKs whose deletion window has
		// elapsed, then drop their metadata (the real, irreversible key-deletion guarantee). Exits when
		// ctx is cancelled.
		go func() {
			t := time.NewTicker(10 * time.Minute)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if err := kmsH.reapDeleted(context.Background()); err != nil {
						logger.Warn("kms crypto-erase reaper error", "error", err.Error())
					}
				}
			}
		}()
	}
	// When the sealing key is Vault-custodied, re-fetch it periodically and rotate the Minter so an
	// operator's key rotation is picked up without a restart; the previous key is retained for one
	// overlap window so live sessions are not cut mid-rotation. Exits when ctx is cancelled.
	if stsMinter != nil && stsVaultManaged {
		go rotateSTSSigningKey(ctx, stsMinter, stsKeyRefreshInterval(), logger)
	}
	select {
	case err := <-serverErr:
		return err
	case <-ctx.Done():
		logger.Info("shutdown signal received, draining connections")
	}
	if cfnDoor != nil {
		cfnDoor.ops.shutdown() // from here on, new stack operations are refused (503, retried by SDKs)
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if internalTLS != nil {
		_ = internalTLS.Shutdown(shutdownCtx)
	}
	if lambdaSvcSrv != nil {
		_ = lambdaSvcSrv.Shutdown(shutdownCtx)
	}
	if sesSMTPSrv != nil {
		_ = sesSMTPSrv.Shutdown(shutdownCtx)
	}
	if tlsSrv != nil {
		_ = tlsSrv.Shutdown(shutdownCtx)
	}
	shutdownErr := srv.Shutdown(shutdownCtx)
	select { // the VPC resolver's last query logs
	case <-resolverDone:
	case <-shutdownCtx.Done():
	}
	if cfnDoor != nil {
		// Give in-flight stack operations a bounded chance to finish; any still running is recovered by the
		// next front door once its lease lapses.
		cfnDoor.drainOps()
	}
	return shutdownErr
}

func newRouter(logger *slog.Logger, auth *authenticator, jwt *jwtAuthenticator, lambdaAuth *lambdaAuthorizer, services map[string]awsService, vmCreds *vmCredsHandler, caBundle *caBundleHandler, functionCode *functionCodeHandler) http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.Recoverer)

	// Health is unauthenticated (kubelet probes it); it is NOT an AWS request path.
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	// The admission webhook that serves a Windows instance's metadata from its pod (not an AWS request path;
	// the API server calls it, over TLS only: plaintextVMCredsGuard).
	r.Post(instanceMetadataWebhookPath, newInstanceMetadataWebhook().serve)

	// The ECR Docker-registry token endpoint (not an AWS-SDK path): the registry redirects docker
	// here, which authenticates the caller credential (Basic auth) and mints a per-repo-scoped
	// registry token. Authentication is the credential itself, so it's not behind the SigV4 layer.
	if ecr, ok := services["ecr"].(*ecrHandler); ok {
		r.Get("/ecr/token", ecr.serveToken)                    // classic token flow (Basic auth + ?scope=)
		r.Post("/ecr/token", ecr.servePostToken)               // OAuth2 token flow (form creds), used by containerd's puller
		r.Get("/ecr/node-credential", ecr.serveNodeCredential) // a node agent's identity → the node pull credential
		r.Post("/ecr/pod-credential", ecr.servePodCredential)  // a pod's token → its app's execution-role pull credential
	}

	// Every other request is an AWS-SDK call; the serviceRouter authenticates once and dispatches
	// to the handler for the service the client signed for.
	names := make([]string, 0, len(services))
	for n := range services {
		names = append(names, n)
	}
	logger.Info("aws services registered", "services", names)
	r.Handle("/*", &serviceRouter{auth: auth, jwt: jwt, lambdaAuth: lambdaAuth, services: services, vmCreds: vmCreds, caBundle: caBundle, functionCode: functionCode, logger: logger})
	return r
}

const defaultMinioEndpoint = "minio.minio.svc.cluster.local:9000"

// newMinioClient builds the MinIO bridge client from a scoped, NON-root service account. v1 uses a
// single scoped identity to MinIO (per-principal MinIO users are the flagged graduation step); its
// bucket scope is the MinIO policy attached to MINIO_ACCESS_KEY.
func newMinioClient() (*minio.Client, error) {
	endpoint := getenv("MINIO_ENDPOINT", defaultMinioEndpoint)
	ak, sk := os.Getenv("MINIO_ACCESS_KEY"), os.Getenv("MINIO_SECRET_KEY")
	if ak == "" || sk == "" {
		return nil, errors.New("MINIO_ACCESS_KEY / MINIO_SECRET_KEY must be set (the shim's scoped MinIO service account)")
	}
	secure := os.Getenv("MINIO_SECURE") == "true"
	return minio.New(endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(ak, sk, ""),
		Secure: secure,
	})
}

// newOwnerResolver resolves an access key's owner (a kind: User name) to its CURRENT impersonation
// groups, fresh on every request, via the same iam.openinfra.dev User read the console uses and the
// single-source-of-truth iam.GroupsFromSpec transform. A missing or disabled User → ok=false.
func newOwnerResolver(cs kubernetes.Interface, ns string) ownerResolver {
	return func(ctx context.Context, owner string) ([]string, bool) {
		if owner == "" {
			return nil, false
		}
		rc := cs.CoreV1().RESTClient()
		if rc == nil {
			return nil, false
		}
		path := "/apis/iam.openinfra.dev/v1/namespaces/" + ns + "/users/" + owner
		raw, err := rc.Get().AbsPath(path).DoRaw(ctx)
		if err != nil {
			if !apierrors.IsNotFound(err) {
				noteLookupTrouble(ctx) // not read just now: the request is answered ServiceUnavailable (auth.go)
			}
			return nil, false
		}
		var u struct {
			Spec struct {
				Groups   []string `json:"groups"`
				Disabled bool     `json:"disabled"`
			} `json:"spec"`
		}
		if err := json.Unmarshal(raw, &u); err != nil || u.Spec.Disabled {
			return nil, false
		}
		return iam.GroupsFromSpec(u.Spec.Groups), true
	}
}

// requestIDFrom returns chi's per-request ID (echoed as x-amz-request-id), or a fresh random id.
func requestIDFrom(r *http.Request) string {
	if id := middleware.GetReqID(r.Context()); id != "" {
		return id
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "unknown"
	}
	return hex.EncodeToString(b[:])
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// splitCommaTrim parses a comma-separated env value into a slice, trimming whitespace and dropping
// empties — "" yields nil.
func splitCommaTrim(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func logLevelFromEnv() slog.Level {
	switch os.Getenv("LOG_LEVEL") {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
