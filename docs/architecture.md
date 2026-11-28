# Architecture

open-infra is **glue + developer experience** on top of proven CNCF projects.
The value is the *workflow and the manifest*, not reimplementing storage/db/queues.

## The flow

```
git push infra.yaml ──► GitHub repo (app code + Dockerfile + infra.yaml)
                              │ GitHub Action: build image → push → bump tag
                              ▼
                        GitOps state repo (desired cluster state)
                              │ Argo CD watches & reconciles
                              ▼
   ┌──────────────────── k3s cluster (your boxes) ─────────────────────┐
   │  Application CR ──► Crossplane Composition compiles into:          │
   │     Deployment + Service + Ingress + HPA                           │
   │     + CloudNativePG database  + MinIO bucket  + NATS stream        │
   │  cert-manager (TLS) · Traefik + MetalLB (LB) · ExternalDNS (DNS)   │
   │  kube-prometheus-stack + Loki (observability)                     │
   │  Sealed Secrets · Velero (backups)                                │
   └────────────────────────────────────────────────────────────────────┘
```

## AWS → open-infra component map

| AWS | open-infra | Tool | Notes |
|---|---|---|---|
| EC2/ECS/Fargate | orchestration | **k3s** | HA = 3 servers w/ embedded etcd |
| Auto Scaling Groups | autoscaling | **HPA** | pod CPU/mem autoscaling; KEDA (event-driven) + node autoscaling are planned |
| ELB/ALB/NLB | ingress + LB | **Traefik** + **MetalLB** | MetalLB needs reserved LAN IPs |
| API Gateway | HTTP API front door | **Traefik Ingress** → Functions/Applications | `kind: HttpApi`; domain + path routes, cert-manager TLS |
| Route 53 | DNS | sslip.io / **Cloudflare** | sslip.io = zero-config dev default; ExternalDNS planned |
| ACM | TLS | **cert-manager** | LE public, or self-signed LAN CA |
| S3 | object storage | **MinIO** | can reuse an existing NAS data dir |
| EBS | block volumes | **Longhorn** | `kind: Volume`; RWO, snapshot/restore, hotplug to VMs |
| EFS/FSx | shared file storage | **Samba (SMB)** on Longhorn | `kind: FileShare`; RWX, Connect helper (net use / mount) |
| RDS/Aurora | managed Postgres | **CloudNativePG** | **local SSD/NVMe PVs (enforced by measured disk-class), never CIFS/NFS** |
| RDS (SQL Server–compatible) | drop-in for SQL Server apps | **Babelfish for PostgreSQL** | `engine: babelfish` (TDS 1433 + T-SQL); experimental |
| OpenSearch (vector) | vector search | **pgvector** | `database.vector: true` |
| Athena + Glue | serverless SQL over the lake | **DuckDB** (files) or **Trino** + Iceberg REST (tables) | `kind: Query` — see [query.md](query.md) |
| AppSync | managed GraphQL | **open-appsync** (resolver-first, VTL-faithful) | via the AWS-SDK shim's `appsync` service; opt-in `components.openAppsync`. Runtime behavior-faithful vs live AWS AppSync (captured goldens, CI-green); broader parity still experimental — see [aws-shim.md](aws-shim.md) |
| DMS | DB migration + CDC | **Debezium + apply-sink** + Crossplane | `kind: Migration`; full-load / ongoing CDC into a target SQL database — see [migrations.md](migrations.md) |
| DMS (multi-master) | bidirectional / multi-master replication | **Debezium + apply-sink** (HLC LWW) | `kind: Replication`; sync two+ DBs both ways, across engines — see [replication.md](replication.md) |
| Glue / Step Functions (data) | visual data-movement pipelines | **drag-and-drop canvas** → Debezium + NATS + apply-sink | `kind: DataFlow`; chain databases / topics / transform functions / buckets; replication, migration, CDC-to-topic & ETL are edge types — see [dataflow.md](dataflow.md) |
| DynamoDB | document store | **FerretDB** on DocumentDB-Postgres | `engine: mongo` (MongoDB-wire-compatible) via `kind: Application` `spec.database` |
| ElastiCache | cache | **Valkey** (Redis-compatible) | |
| SQS/SNS | queues + pub/sub | **NATS JetStream** | one component, both patterns |
| Kinesis | streaming CDC | **Debezium** → **NATS JetStream** | `kind: Stream`; row changes → events on `cdc.<name>.*` — see [streaming.md](streaming.md) |
| Lambda | serverless | **Knative** (net-kourier) | `kind: Function`; scale-to-zero 0..N..0, optional GPU |
| Bedrock | managed inference | **Ollama** on GPU + **NVIDIA device plugin** | `kind: Model`; OpenAI-compatible, key-gated |
| EC2 (full VMs) | virtual machines | **KubeVirt + CDI** | `kind: VirtualMachine`; Linux + Windows, system log + screenshot, serial console, Fleet Manager Remote Desktop (guacd), hotplug disks |
| ECR | registry | **GHCR** | Harbor (offline/self-host) planned |
| CloudFormation/CDK | a stack template | **infra.yaml → Crossplane**, or the **`cfn` engine** | write kinds directly (the heart of the product), or ingest a CloudFormation/CDK template with `cfn` (plan/deploy/update/destroy/drift) — to the extent of its committed mapping table, not full parity; see [cloudformation.md](cloudformation.md) |
| AWS Terraform provider | infra as HCL | **`harn3ss/openinfra`** on the Terraform Registry | every kind as a typed resource + a data source, so open-infra can sit in a plan alongside DNS/TLS/cloud accounts — see [terraform.md](terraform.md) |
| CloudTrail | audit trail | **API-server audit log** → **Loki** → console **Audit** view | every mutation + authorization recorded with `impersonatedUser`, so console, `kubectl`, Terraform and Argo are all attributed; promtail ships it (mutations only) and the console Audit page renders it, merged with the BFF’s own IAM logs. Policy in `platform/security/apiserver/` |
| CloudWatch | metrics/logs/alerts | **kube-prometheus-stack** + **Loki** | Grafana = the console |
| IAM | users/authz/isolation | k8s **RBAC** + **impersonation** + namespaces + **NetworkPolicy** | `kind: User` / `kind: Group` (`iam.openinfra.dev`); the console signs you in then proxies your calls as *you*, so RBAC enforces and the audit log names a person — see [iam.md](iam.md) and [auth.md](auth.md). One namespace per app |
| Directory Service | Active Directory | **Samba AD DC** | `kind: Directory`; Windows domain join |
| Secrets Manager | secrets | **Sealed Secrets** (+ opt-in **OpenBao**) | encrypted secrets safe in Git; OpenBao, the MPL-2.0 fork of HashiCorp Vault, ships as an opt-in component (Transit KMS for `kind: EncryptionKey`, PKI for `kind: CertificateAuthority`); see [openbao.md](openbao.md) |
| VPC | network isolation | namespaces + **NetworkPolicy** | every composition that runs pods gives them an ingress NetworkPolicy admitting only their own namespace and named platform callers; **kube-ovn** enforces them |
| VPC Security Groups | host firewall | **NetworkPolicy** (kube-ovn) | `kind: SecurityGroup`; reusable rule sets (CIDR / SG / namespace, ingress + egress) attached to apps/functions/VMs — see [security-groups.md](security-groups.md) |
| AWS Backup | backup/DR | **Velero** → MinIO/NAS; **final snapshots before deprovision** for DBs & VMs (Postgres `pg_dump`; babelfish/mysql/mongo/VM disks via durable Longhorn backup) — see [snapshots.md](snapshots.md) |
| Fault Injection Simulator | chaos engineering | **Chaos Mesh** | `kind: FaultInjection`; blast-radius-scoped pod/network/stress/clock faults — see [chaos.md](chaos.md). Driven unattended nightly against the multi-master mesh by the [chaos suite](chaos-suite.md) |
| Cost Explorer | usage/billing | **console Cost Explorer** | a "what AWS would've charged" panel — prices live cluster capacity (nodes/PVCs/LBs/GPUs) against AWS list rates; see [cost.md](cost.md) |

## The `Application` abstraction (the product)

The user authors ONE high-level resource; Crossplane compiles it into all the
pieces. The schema lives in [`platform/abstraction/xrd.yaml`](../platform/abstraction/xrd.yaml)
and the compiler in [`platform/abstraction/composition.yaml`](../platform/abstraction/composition.yaml).

**The `infra.yaml` schema is the public API — keep it stable** even if the engine
behind it changes. Crossplane (Compositions) was chosen over a bespoke operator
or KubeVela for v1: declarative, CNCF, and "one claim → many resources" fits
exactly.

## The `Model` abstraction (managed inference)

A second composite, `kind: Model`, is open-infra's "Bedrock": one resource →
a GPU-backed [Ollama](https://ollama.com) server + an nginx auth sidecar that
gates an OpenAI-compatible endpoint behind a generated API key, plus a PVC for
cached weights, a Service, optional Ingress, and a `<name>-model` connection
secret apps consume like the database secret. GPUs are exposed to the scheduler by
the NVIDIA device plugin and observed via DCGM (`platform/gpu/`). Host setup and
usage: [`docs/gpu.md`](gpu.md).

## The `Function` abstraction (serverless)

A third composite, `kind: Function`, is open-infra's "Lambda": a container that
serves HTTP, compiled to a Knative Service that autoscales **0→N→0** (the activator
buffers the first request and cold-starts a pod). Unlike `Application` (HPA, min 1),
Functions scale to zero. They're **stateless by design** — they connect to
resources via `secrets`/`queues` rather than provisioning a DB/bucket (coupling
durable state to ephemeral, bursty compute invites data-loss and connection-storm
problems). `spec.gpu` makes a function GPU-backed and frees the GPU when idle.
Details: [`docs/serverless.md`](serverless.md).

## Storage tiering

- **Fast local SSD/NVMe (RWO)** via k3s `local-path` for **databases** and, by default, **VM root
  disks** — fastest, but node-pinned (HA for DBs comes from replication, not the storage layer).
  Disk class is **measured, not assumed**: a probe DaemonSet labels each node
  `openinfra.dev/disk-class` (`nvme`/`sata-ssd`/`hdd`) from real hardware, and DB + non-HA-VM-root
  placement **fails closed** onto `nvme`/`sata-ssd` — an unlabeled or HDD node is ineligible. Longhorn
  replicas for normal volumes avoid HDD-class nodes and any Longhorn disk tagged `hdd` as well;
  bulk/sequential data (MinIO staging, backups) can opt into the `longhorn-bulk` StorageClass, which
  places its replica on an `hdd`-tagged disk deliberately. A spinning disk added to a node becomes
  its own Longhorn disk with that tag, so the node's SSD keeps serving normal volumes.
- **Replicated Longhorn** for `kind: Volume`, VM **golden images**, and **HA VM root disks**
  (`spec.highAvailability` → `longhorn-migratable`, RWX block, for node-loss recovery + live
  migration). Longhorn survives a node loss; local-path does not.
- **NAS-backed RWX** (SMB/NFS subdir provisioner) for shared/bulk volumes only.
- **Never put a database on CIFS/NFS** — it invites data corruption and unacceptable latency.

## Where instances run

*Operator detail: customers never see nodes.*

No EC2 instance runs on the cluster's control plane, just as no EC2 instance shares AWS's control plane.
The disk-class labeler labels a control-plane node `openinfra.dev/instance-host=false` while another node
can run VMs. Every instance requires a node without that label, whether it's highly available or not, has
a GPU or not, or is on the LAN. So do the pod that places an instance's local root and the installer VM
that builds a golden image. A cluster where every VM node is a control plane (a single node, or three
servers) keeps its control plane's label `true`, so its instances still run.

Other nodes are the operator's to label: a node labelled `openinfra.dev/instance-host=false` by hand takes
no new instances. An instance with a local root stays on the node where it first landed, so it has to be
launched again to move off a node that loses the label. Instances without a GPU also prefer the nodes
that aren't GPU instance hosts, as [GPU instances](gpu-instances.md#where-other-instances-run) explains.

```bash
kubectl get nodes -L openinfra.dev/instance-host,openinfra.dev/gpu-instance-host
```

## LAN load balancing

MetalLB gives a `LoadBalancer` Service an address LAN clients can reach, in one of two ways:

- **Layer 2:** an address from the node subnet (`networking.metallbPool`). One node answers ARP for
  it. With `externalTrafficPolicy: Local`, only a node running a backend pod announces it, so every
  node must be allowed to announce (the default L2Advertisement has no node selector).
- **Routed (BGP):** an address from a separate subnet that MetalLB advertises to the LAN router, so
  clients reach it through the router, like an NLB behind the VPC edge.

A routed address needs one more piece when clients share the nodes' subnet. The node would answer
such a client directly over layer 2, so the router (and its stateful firewall) would see only one
direction of the connection and drop it. `platform/networking/node-net-guard.yaml`, a small DaemonSet,
makes every node send replies for connections addressed to a routed VIP back through its default
gateway. It reads the routed pools from MetalLB (pools referenced by a BGPAdvertisement) and leaves
all other traffic alone.

The same DaemonSet refuses Service traffic that has no backend. kube-ovn load-balances ClusterIPs in
OVN and drops the VIP of a Service with no ready endpoints, so a call to such a Service (a function
scaled to zero, say) reaches the node still addressed to the service CIDR. The node rejects it at once
(a TCP reset) instead of routing it toward the default gateway, so the caller fails fast and
cluster-internal traffic never reaches the LAN router. Stopping the DaemonSet removes its rules.

Check from a real LAN client, not a node: `probe/lan-ingress-reachability.sh` (Linux/macOS) or
`probe/lan-ingress-reachability.ps1` (Windows).

## Public edge & connectivity

Where the cluster runs behind NAT with no stable public IP — as the reference cluster
does — it can still serve the internet without port-forwarding:

```
   public user ──► Cloudflare edge (DNS + TLS + WAF)
                        │  Cloudflare Tunnel (outbound-initiated)
                        ▼
        ┌── cloudflared (in-cluster) ──► Traefik ingress ──► app pods
        │
   Lightsail (public IP, always-on): docs/landing · public demo · WireGuard hub
        │  (WireGuard — only for non-HTTP / raw TCP/UDP)
        ▼
   home k3s nodes (private)
```

- **Primary path — Cloudflare Tunnel (`cloudflared`)**: runs in-cluster, connects
  outbound to Cloudflare. No port-forwarding, no exposed home IP. Cloudflare
  provides DNS, edge TLS, and DDoS protection. Recommended default for going public.
- **cert-manager DNS-01** via the Cloudflare API can mint wildcard
  `*.apps.yourdomain` certs for end-to-end TLS.
- **Lightsail + WireGuard** is the advanced tier for raw TCP/UDP that a tunnel
  won't carry, plus an always-on anchor for the public docs/demo. Keep it thin —
  it is the sole always-on public node and the only paid component.

Two documented paths: **(a)** zero-config local/LAN with wildcard DNS (sslip.io) for
evaluation, and **(b)** the Cloudflare-Tunnel public path for real internet exposure
without a static IP.
