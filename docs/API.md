# Management API

`vnetd` exposes the versioned `/v1` API on loopback. It stores desired state; the separate `vnet-agent` process reconciles it into the local Linux dataplane and records observed revisions. A successful HTTP write means the desired change was stored, not necessarily applied yet. Check the network status route to see reconciliation state.

Declarative TOML configurations use the top-level `schema_version = 1` field. Existing files without it are read as version 1 for compatibility; unknown versions are rejected before validation or apply.

## Start the daemon

Create a token file readable only by the account running `vnetd`:

```sh
install -d -m 700 "$HOME/.config/vnet"
openssl rand -hex 32 > "$HOME/.config/vnet/api.token"
chmod 600 "$HOME/.config/vnet/api.token"
cargo run -p vnet-cli --bin vnetd -- \
  --db "$HOME/.local/share/vnet/vnet.db" \
  --identity-db "$HOME/.local/share/vnet/vnet.identity.db" \
  --api-token-file "$HOME/.config/vnet/api.token"
```

`vnetd` rejects a non-loopback listen address unless mutual TLS is configured. The token is never printed. On Unix, the API token must be a regular, non-symlink file owned by the `vnetd` user with no group or other permissions (normally mode `0600`). On Windows, apply an ACL that grants access only to the daemon and its API clients.

The existing `--api-token-file` credential remains a full administrator. To give other API clients limited access, pass `--admin-credentials-file /etc/vnet/admin-credentials.toml` (or set `VNET_ADMIN_CREDENTIALS_FILE`). On Unix, this optional file must be a regular, non-symlink file owned by the `vnetd` user with mode `0600` or stricter. The daemon refuses it on non-Unix hosts because it cannot verify those ownership and mode rules there. The file is limited to 64 KiB and 64 credentials.

Credentials are loaded when `vnetd` starts. Changes to the file take effect after restarting the daemon; live reload is not supported.

Use one `[[credentials]]` table per token. Tokens must be unique, printable ASCII, and at least 32 bytes. Scopes are `read`, `network_write`, and `identity_admin`; a credential may have more than one scope. `network_write` grants access across all networks for compatibility. To restrict writes, omit that global scope and set `network_write` to a list of allowed network names. Example (replace the sample values with independently generated secrets):

```toml
[[credentials]]
token = "replace-with-a-unique-read-token-at-least-32-bytes"
scopes = ["read"]

[[credentials]]
token = "replace-with-a-unique-network-token-at-least-32-bytes"
scopes = ["read"]
network_write = ["production", "analytics"]

[[credentials]]
token = "replace-with-a-unique-identity-token-at-least-32-bytes"
scopes = ["identity_admin"]
```

Install it for a root-run daemon with `sudo install -o root -g root -m 600 admin-credentials.toml /etc/vnet/admin-credentials.toml`. `read` permits non-identity `GET` and `HEAD` routes. Global `network_write` permits mutations across all networks. The `network_write = [...]` field permits network, endpoint, and peering mutations only for the listed network names; peering approvals and revocations require permission for both networks. `identity_admin` permits the `/v1/identity/*` routes, including reads. Combine scopes when a client needs both ordinary reads and identity administration. A recognized token missing the route's scope gets `403 insufficient_scope`; a missing or unknown token remains `401`. The original API token continues to bypass scope checks as full admin. mTLS agent routes remain certificate-fingerprint scoped and do not use these administrator credentials.

### Local privileged helper

VM attachments use the local `vnet vm attach` and `vnet vm detach` commands. The helper checks the persistent domain UUID on `qemu:///system`; attach returns the verified TAP name, guest settings and interface XML. Endpoint reads include `attachment: "vm_tap"`, `domain_uuid` and `mac` for these endpoints. HTTP endpoint creation allocates namespace endpoints. [Libvirt VM setup and removal](libvirt-vm-endpoints.md)

For local Linux `vnet apply`, `vnet network delete`, endpoint create/delete, exposure add/remove, configured local overlay reconciliation, and `vnet run`, run the root-owned `vnet-helper` service. The helper and cross-process DNS-owner control require the kernel `SO_PEERPIDFD` socket option (upstream Linux 6.5 or a compatible backport); check `[ok] SO_PEERPIDFD` with `vnet doctor` before using the helper. On kernels without it, non-root helper operations are unsupported and fail closed. Allowlisted local operators can use the CLI; the helper authenticates the Unix peer UID and network namespace, snapshots the caller's UID/GID/groups, and revalidates them before launch. Local `vnet run` sends argv directly (without a shell), the caller's environment and working directory, then streams stdin/stdout/stderr or an interactive PTY. It preserves exit and signal status, forwards termination signals, restores the terminal on errors, and removes only the endpoint incarnation created by that invocation. Active workloads have no fixed session timeout. Helper-mediated local runs require a writable delegated cgroup v2 subtree and Linux 5.14 or newer for `cgroup.kill`; launch fails before user code executes when either prerequisite is missing. Each workload enters a private cgroup before exec, and the helper kills and waits for every descendant—including processes that call `setsid()`—before removing the endpoint. Helper service restart also kills its complete cgroup tree before run-intent recovery. Local runs require an allowlisted non-root UID; the root helper does not launch through the workload trampoline as UID 0. Remote-authority runs continue through the existing controller/agent path.

Use a dedicated operator account and group (example UID `1001`, GID `2001`). Membership in this group is trusted network-administrator authority: members can change local desired networks and request their dataplane reconciliation. Provision the database directory and file before starting the helper. The directory must be root-owned, setgid, and mode `02770`; the database must already exist, be a regular file owned by an allowlisted operator UID, and mode `0600`. SQLite WAL/SHM sidecars need group write access within that directory. The helper opens the existing database and does not change the main database mode. The same optional GID must be used by CLI and `vnetd` so all processes lock the same publication sidecar.

Example with Linux systemd (replace the example IDs, executable path, and database path for your host):

```sh
sudo groupadd --gid 2001 vnet-operators
sudo useradd --uid 1001 --gid 2001 --create-home vnet-operator
sudo install -o root -g root -m 755 target/release/vnet-helper /usr/local/sbin/vnet-helper
sudo install -o root -g root -m 755 target/release/vnet /usr/local/bin/vnet
sudo install -d -o root -g vnet-operators -m 2770 /var/lib/vnet
sudo install -o vnet-operator -g vnet-operators -m 600 /dev/null /var/lib/vnet/vnet.db
sudo install -d -o root -g vnet-operators -m 2770 /etc/vnet
sudo install -o root -g root -m 644 deploy/systemd/vnet-helper.env.example /etc/default/vnet-helper
sudo install -o root -g root -m 644 deploy/systemd/vnet-helper.service /etc/systemd/system/vnet-helper.service
sudo systemctl daemon-reload
sudo systemctl enable --now vnet-helper.service
```

Edit `/etc/default/vnet-helper` before starting the service if your operator account or group uses different numeric IDs, or if you use different database or socket paths. The environment file is optional; without it, the unit uses the example values above. Keep it root-owned and writable only by root because it selects the helper's database and authorization IDs.

Configure `VNET_PUBLICATION_LOCK_GID=2001` in the CLI and `vnetd` environment, using the configured operator GID. Start and enable the helper before using non-root CLI mutations: at startup it creates the shared group publication-lock sidecar so the first non-root CLI mutation can acquire it. Start the CLI as `vnet-operator` with `--db /var/lib/vnet/vnet.db`; `vnetd` must use the same database and GID. Only allow UIDs that own and can access the configured database. Initial request and reconciliation exchanges have a bounded I/O deadline. Once a workload has started, the stream remains open until exit, transport failure, or disconnect so long-running services are not terminated by an arbitrary timer.

Run a local workload as the configured operator:

```sh
sudo -u vnet-operator env VNET_PUBLICATION_LOCK_GID=2001 \
  vnet --db /var/lib/vnet/vnet.db run \
  --network production --subnet apps --name api -- \
  node server.js
```

Install `vnet-helper.service` before using non-root `vnet run`. If the helper is missing or unavailable, only a root CLI may use the existing direct-launch fallback; non-root runs fail. The helper gives workloads the operator's UID, primary and supplementary groups, and clears Linux capabilities. Workloads still share the host filesystem and process view: use a separate account or stronger isolation for untrusted code.

For a remote listener, provide all three TLS options. The server certificate chain must match its private key; `--client-ca` is the operator-managed CA that signs client certificates. Partial TLS configuration is rejected. On Unix, the server private key must be a regular, non-symlink file owned by the `vnetd` user with no group or other permissions (normally mode `0600`).

```sh
cargo run -p vnet-cli --bin vnetd -- \
  --listen 0.0.0.0:8787 \
  --tls-cert /etc/vnet/server-chain.pem \
  --tls-key /etc/vnet/server-key.pem \
  --client-ca /etc/vnet/client-ca.pem \
  --api-token-file /etc/vnet/api.token
```

Remote administrator clients must validate the server certificate, present a client certificate signed by `client-ca.pem`, and send the bearer token. Agent requests use separate mTLS-only `/v1/agent` routes and do not use the administrator bearer token.

## Request authentication

All `/v1` administrator routes require:

```http
Authorization: Bearer <token>
```

The unauthenticated `GET /healthz` endpoint returns `{"status":"ok","api":"v1"}`. Management request bodies are limited to 64 KiB.
Every administrator and liveness response carries an `X-Request-ID`. Clients may supply a 1–128 character safe ASCII ID; invalid IDs receive `400`. Agent routes are outside that middleware and do not return this header. Mutations use `If-Match` revisions where specified, and revisioned responses expose numeric revisions as quoted ETags.

`POST /v1/agent/pull` and `POST /v1/agent/status` are available only on the separately configured agent listener. They require a provisioned mutual-TLS client certificate and do not use administrator bearer credentials. Identity administration routes are registered only when identity storage is configured.

The machine-readable [OpenAPI 3.1 contract](openapi-v1.json) lists every route and method in the administrator and agent routers, including liveness and metrics, and records each operation's authentication and required administrator scope.

## Reconciliation operations

Successful network apply, endpoint create/delete, network delete, and peering approval/revocation responses include `X-VNET-Operation-ID`. The value is an opaque durable identifier; keyed successful replay returns the same identifier. Peering changes advance both affected networks and return the request network revision in `ETag` and the peer revision in `X-VNET-Peer-ETag`; use each response value for subsequent conditional writes. Read an operation with `GET /v1/operations/{operation_id}`, or list newest-first with `GET /v1/operations?network=production&limit=50&before_id=123`. Pagination uses `nextCursor` as the next `before_id`.

Operations record the accepted network revision and local/remote deployment targets. `pending` means targets have not all started or reported; `running` means some targets succeeded while others remain active. Terminal states distinguish complete success, partial success, failure, or supersession. A persisted desired-state revision is not deployment success. Remote targets are bound to the assigned node generation and authority snapshot revision; the report must be authenticated and grant-backed. Operations are retained in a bounded 10,000-entry history and may expire after retention.

Authenticated mutations may include an `Idempotency-Key` containing 1–128 ASCII letters, digits, or `-`, `_`, `.`, and `~`. The key is scoped to the bearer credential and request method, target, query, `If-Match`, content type, and exact body bytes. A matching successful request replays its original status, headers, and body for five minutes; the replay receives a fresh `X-Request-ID` and does not consume another rate-limit slot. Reusing a key for a different request returns `409 idempotency_key_reused`. Validation and other non-success responses are not cached, so a corrected request may reuse that key. Keys on reads are rejected with `400`.

The Rust SDK exposes keyed variants for network and endpoint create/delete, peering approval/revocation, and identity enrollment, key rotation, credential, revocation, and endpoint-assignment writes. These methods send the supplied key and do not retry automatically; retry with the same key, request body, and `If-Match` value.

The current replay cache is process-local, holds up to 1,024 entries, and is cleared when `vnetd` restarts. Separate daemon processes do not share it. When full, new keyed mutations receive `503 idempotency_capacity_exceeded` until entries expire. Use one authoritative daemon process when relying on replay behavior; `If-Match` remains the concurrency safeguard across processes.

### `/v1` compatibility policy

The `/v1` path is the stable API major version. Additive routes and optional response properties are backward compatible. Removing or renaming a route, changing an existing field's type or meaning, changing authentication or required scopes, or changing established status, ETag, precondition, or idempotency semantics requires a new major path such as `/v2`. The OpenAPI document and its CI route-parity check are part of this contract.

Authenticated, authorized management mutation attempts are recorded durably before their handler runs. Each event contains the request ID, a SHA-256 fingerprint of the bearer credential, HTTP method, path, start time and final status. Identity writes also include a typed operation and validated network/identity subject when known. Request bodies, raw bearer tokens, enrollment tokens, keys, agent certificate fingerprints, endpoint addresses and endpoint ID lists are never stored. Idempotent replays are recorded as separate attempts with their fresh request IDs. The `/v1/audit` route requires `read` scope and accepts `limit` (1–200, default 50) and `before_id` pagination parameters; `nextCursor` is the ID to pass as `before_id` for the preceding page. The database retains the newest 10,000 events. An event without a completion time means handling did not record a final response, for example because the daemon stopped during the request. Invalid credentials and scope denials are not included. CLI changes and per-packet policy decisions are not recorded here.

For scoped credentials, the API requires `read` for non-identity reads, either global `network_write` or a matching network-scoped write permission for network, endpoint, and peering writes, and `identity_admin` for every `/v1/identity/*` route. Network creation takes its scope from `network.name` in the bounded JSON request body. Peering writes require permission for both named networks.

Authenticated mutations use process-local fixed-window limits per bearer credential. Ordinary `POST`, `PUT`, `PATCH`, and `DELETE` requests are limited to 120 requests per 60 seconds for each credential. Enrollment-token issuance and consumption (`POST /v1/identity/enrollments` and `POST /v1/identity/enroll`) share a stricter bucket of 10 requests per 60 seconds for each credential and do not consume the ordinary bucket. The limiter stores only SHA-256 credential fingerprints and retains at most 4,096 active `(credential, request class)` buckets; expired buckets are removed as requests arrive. If all bucket slots are occupied by active windows, a new bucket is rejected with `503 rate_limit_capacity_exceeded` while existing credentials retain their quotas. Limits reset when `vnetd` restarts and are not coordinated across processes. `GET` and health requests are not limited. A quota-rejected request returns `429`, the stable error code `rate_limit_exceeded`, and a `Retry-After` header containing whole seconds.

## Policy selectors

## DNS forwarding

DNS is enabled per network with a private authoritative `domain`. Forwarding is opt-in through suffix rules; each rule lists one or more literal upstream IP addresses and ports. For example:

```toml
[dns]
enabled = true
domain = "production.vnet.internal"

[[dns.forwarding]]
zone = "example.net"
upstreams = ["192.0.2.53:53", "[2001:db8::53]:53"]
```

Queries inside the private domain are answered locally and never sent upstream. Queries outside it are forwarded only when they match a configured suffix; other external names are refused. If rules overlap, the most specific suffix applies. Upstreams are tried in listed order, with a one second timeout per upstream. The router namespace must have a route and firewall policy permitting DNS traffic to each upstream. Forwarded UDP replies are limited to the client's advertised EDNS size and 1,232 bytes (512 bytes without EDNS); oversized replies are truncated. TCP and upstream DNS frames are limited to 4,096 bytes. Eligible answers use a bounded volatile cache; DO and CD requests bypass it. No resolver is selected implicitly.

DNSSEC validation is opt-in per forwarding rule:

```toml
[[dns.forwarding]]
zone = "example.net"
upstreams = ["192.0.2.53:53"]
validate_dnssec = true
```

With validation enabled, vNET uses Hickory 0.26.4 and its bundled root trust anchor. It uses only that rule's configured upstreams for DNSKEY/DS chain lookups, clears upstream AD claims, and sets AD only when the local validator reports a secure proof. Authenticated insecure data is returned with AD clear; bogus or indeterminate validation, timeout, or missing chain data fails with SERVFAIL. The validation transaction is limited to five seconds, request depth 8, 256 cached validation entries, and NSEC3 iteration limits of 50 soft / 100 hard. DO queries receive DNSSEC records; when the client did not request DO, DNSSEC-only records are stripped after validation except for an explicitly queried DNSSEC record type. CD requests bypass local validation and retain CD with AD clear. The private authoritative zone remains unsigned and is not forwarded. Offline Hickory fixtures use a fixed test-only Ed25519 key and cover signed positive, NXDOMAIN, NODATA, insecure-delegation, tampered-RRset, expired-signature, and NSEC3 iteration-boundary results. Local mock-upstream tests exercise chain fetches through vNET's forwarding adapter over IPv4/IPv6 UDP/TCP, upstream AD spoofing, DO record visibility, CD raw forwarding, missing-chain failure, validated cache hits with AD preservation, and generation-based cache misses. Pending-future and delayed-chain tests verify that the deadline wrapper cancels stalled validation work. The manual privileged WSL acceptance script tests actual vNET router and workload namespaces over IPv4 and IPv6, UDP and TCP, using the bundled root anchor and the explicitly configured public DNS relay; it also verifies DNSKEY chain lookups and CD clears AD. Run it as root with `bash tests/integration/private_dns_dnssec_public.sh target/debug/vnet`; it defaults to `1.1.1.1` and can be overridden with `VNET_DNSSEC_TEST_RESOLVER`. It passed locally but depends on public DNS and is excluded from normal CI. The production five-second deadline is exercised through four configured UDP upstreams: the signed A answer arrives through a fourth responder after three blackholes, then DNSKEY fallback stalls and validation fails closed in 5.03 seconds. A four-thread regression also runs 256 no-cache validations of signed child-zone NSEC3 negative proofs at the 50-iteration soft limit within a 10-second test budget.

## Policy selectors

Network `[[policies]]` entries keep their required `source` and `destination` subnet names. They can optionally narrow either side to a specific persistent endpoint ID with `source_endpoint_id` and `destination_endpoint_id`. Read IDs with `vnet endpoint list --network production` or `GET /v1/networks/production/endpoints`; use the exact `id` value, not the endpoint's display name or IP address. Remote-authority routers receive the network's active endpoint IDs and addresses for policy evaluation while still configuring links only for endpoints assigned to that node.

```toml
[[policies]]
name = "web-to-database"
source = "frontend"
source_endpoint_id = "0123456789abcdef0123456789abcdef"
destination = "backend"
destination_endpoint_id = "fedcba9876543210fedcba9876543210"
protocol = "tcp"
ports = [5432]
action = "allow"
```

The IDs narrow their corresponding subnet selectors independently. If a selected endpoint is removed, its rule matches no endpoint; recreating the same display name gets a new ID and does not inherit the old permission. Reapply the desired network document with the new ID to authorize the replacement. An ID that resolves to an endpoint outside its configured subnet causes reconciliation to fail closed. Cross-network peering policies can select whole subnets or narrow either side to a persistent endpoint ID. Endpoint inventory shared with direct peers is limited to endpoint ID, subnet, and IP address, and traffic still requires matching policy on both sides.

## Routes

| Method | Path | Result |
|---|---|---|
| `GET` | `/metrics` | Authenticated Prometheus text snapshot of desired networks/endpoints, network revisions, and reconciliation states; requires `read` scope |
| `GET` | `/v1/audit` | Read the newest-first durable management mutation audit events; requires `read` scope |
| `GET` | `/v1/networks` | Desired network definitions and revisions |
| `POST` | `/v1/networks` | Create or update a JSON network document; updates require `If-Match`; accepts optional `Idempotency-Key`; returns `202` and an ETag |
| `GET` | `/v1/networks/{name}` | One desired network and its revision, with an ETag |
| `DELETE` | `/v1/networks/{name}` | Mark a network for deletion; requires `If-Match`; returns `202` |
| `GET` | `/v1/networks/{name}/status` | Desired, observed, and applied revision information |
| `GET` | `/v1/networks/{name}/policies` | Desired policy list at the current network revision |
| `GET` | `/v1/networks/{name}/routes` | Desired local subnet routes and, when identity storage is configured, active authorized overlay prefixes; this does not report whether routes are installed in the kernel |
| `GET` | `/v1/networks/{name}/nodes` | When identity storage is configured, active identities authorized for this network, including tunnel keys, optional underlay endpoints, and approved prefixes |
| `GET` | `/v1/networks/{name}/endpoints` | Stored endpoints for a network |
| `POST` | `/v1/networks/{name}/endpoints` | Allocate an endpoint address from a named subnet; requires `If-Match`; JSON body: `{"subnet":"frontend","name":"web"}` |
| `DELETE` | `/v1/networks/{name}/endpoints/{endpoint}` | Mark an endpoint for removal; requires `If-Match`; returns `202` |
| `POST` | `/v1/identity/enrollments` | Issue a one-time enrollment token bound to a network, identity, and approved prefixes; body: `{"network":"production","identity":"node-a","prefixes":["10.20.0.0/24"],"expiresInSeconds":300}`; the response repeats `network` with the token and expiry |
| `POST` | `/v1/identity/enroll` | Consume an enrollment token and register or extend an identity's membership; body: `{"token":"...","tunnelPublicKey":"..."}`; the response includes the token-bound `network` |
| `PUT` | `/v1/identity/nodes/{identity}/key` | Rotate a membership key with `network`, `expectedCurrentKey` and `newKey`; returns `204` |
| `PUT` | `/v1/identity/nodes/{identity}/endpoint` | Set a membership endpoint with `{"network":"blue","endpoint":"203.0.113.10:51820"}`; returns `204` |
| `DELETE` | `/v1/identity/nodes/{identity}` | Revoke a node; returns `204` |
| `GET` | `/v1/identity/networks/{network}/peers` | Active authorized identities, tunnel public keys, optional underlay endpoints, and allowed prefixes for only the requested network |
| `POST` / `PUT` | `/v1/identity/agent-credentials` | Provision or replace a node's mTLS client-certificate SHA-256 fingerprint; JSON fields use `network`, `identity`, and `fingerprint` (replacement also requires `expectedFingerprint` and `newFingerprint`) |
| `DELETE` | `/v1/identity/networks/{network}/nodes/{identity}/agent-credential` | Revoke that node's remote-agent certificate |
| `GET` / `PUT` | `/v1/identity/networks/{network}/nodes/{identity}/endpoints` | Read or assign the endpoint IDs included in that node's authority snapshot; PUT body: `{"endpointIds":["endpoint-id"]}` |
| `GET` | `/v1/identity/networks/{network}/nodes/{identity}/status` | Read the assignment's desired revision, publication state and last report using administrator authentication. |
| `POST` | `/v1/agent/pull` | mTLS-only challenge-bound authority pull; configured only when the daemon's agent listener is enabled |
| `POST` | `/v1/agent/status` | mTLS-only status report scoped to the certificate identity and issued grant |

Key and endpoint updates require the network when a node has multiple memberships. Each membership has a distinct tunnel credential. Revocation applies to every membership of the node.

The per-node status read returns `freshness` as `neverReported`, `recent` or `stale`. Before the first report, `lastReport` is null. Subsequently it contains the reported status, observed and applied revisions, controller receipt time, contact age in seconds, and the reporting grant's expiry time. Timestamps use Unix seconds. The last report survives grant expiry and controller restart. Its freshness is recent only between controller receipt and the original grant deadline. The report describes the agent's observation at that time. An unknown node/network assignment returns 404. A dirty assignment has `publicationPending: true` and its desired revision is the last published revision, if any.

Endpoint unassignment records cleanup in the same transaction as the assignment change. Later authority snapshots carry the retired endpoint to its former owner across missed updates and controller restarts. Reassignment to that owner cancels its pending cleanup. A later assignment change can discard cleanup acknowledged by the agent.

Errors use a JSON object with a stable error code and message. A missing required revision returns `428`; a stale revision returns `412` with the current revision and ETag. Writes use transactional SQLite state and are validated before persistence.

Each network supports at most 1,024 endpoint records across native endpoints, `vnet run`, Docker attachments and VM attachments. Active endpoints and endpoints awaiting dataplane cleanup both count toward this ceiling. Unbound Docker IPAM address leases do not count until Docker binds them to an endpoint. An allocation above the ceiling fails with `409 endpoint_limit_exceeded`; delete cleanup frees capacity only after its tombstone is acknowledged.

## Explicit gateway ingress and egress

An enabled `[gateway]` requires `enabled = true`, `uplink_interface`, and at least one explicit ingress or egress rule. IPv4 egress rules require `nat = true` and match an IPv4 source subnet to an IPv4 destination CIDR. IPv6 egress rules match an IPv6 source subnet to an IPv6 destination CIDR and do not use NAT; their source prefix must be routable back through the uplink. Both families require explicit protocol and (for TCP/UDP) destination ports. NAT does not itself authorize traffic. An endpoint receives a default route only for an address family covered by an egress rule or an active ingress exposure, and the router firewall enforces the configured tuples.

The operator must pre-provision a supported `veth`, `macvlan`, or `ipvlan` uplink inside the network's private router namespace. Give it the configured interface name, alias `vnet-gateway:<network-name>`, and a unicast default route for each address family used by gateway rules. IPv4 egress rules additionally require a usable IPv4 uplink address for masquerading; ingress requires each explicitly selected external address to be assigned to the uplink. IPv6 requires a usable non-link-local IPv6 uplink address. vNET checks the required state before enabling forwarding and never creates, renames, or changes the uplink. For example, the network in `examples/egress-nat.toml` expects an `uplink0` with alias `vnet-gateway:production-egress`. Applying a revision with the gateway disabled removes gateway rules and endpoint default routes before forwarding resumes.

### Ingress exposure

`GatewaySpec.node_identity` names the node that owns the gateway uplink. It is required when ingress rules are present. Remote agents other than that node apply shared network policy without reconciling gateway state. Each exposed endpoint must be assigned to the gateway node; cross-node gateway-to-endpoint routing is not supported yet.

An ingress rule names an endpoint, an external unicast address assigned to the uplink, `tcp` or `udp`, an external port, and a target port. The bind address and endpoint must use the network's IP family. Each external `(address, protocol, port)` tuple is unique. vNET installs DNAT plus tuple-scoped conntrack forwarding and a family-specific endpoint reply route. It preserves the client source address, adds no source NAT, and does not terminate TLS. Unpublished ports remain denied.

Use the revisioned CLI to publish or remove a rule:

```sh
vnet expose add production web --external-address 198.51.100.10 --port 8443 --target-port 8080 --protocol tcp
vnet expose list production
vnet expose remove production --external-address 198.51.100.10 --port 8443 --protocol tcp
```

Removing the last ingress rule from an ingress-only gateway removes that gateway configuration. If egress rules remain, the gateway stays enabled with those rules.

The `vnet-sdk` Rust crate provides an authenticated async API client for Prometheus metrics, audit event pagination, listing and reading networks, reading reconciliation status, desired policy and route intent, listing authorized nodes and peerings, applying and deleting networks, listing/creating/deleting endpoints, approving/revoking peering, and the documented administrator identity and agent-credential routes. Mutations use revision preconditions where the API requires them; the client preserves returned revisions and exposes HTTP status, stable error code, request ID and retry delay. It does not retry requests automatically. One-time enrollment tokens are redacted from the SDK type's debug output.

## Example

```sh
TOKEN="$(cat "$HOME/.config/vnet/api.token")"
curl --fail --silent --show-error \
  -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8787/v1/networks
```

For the TLS listener, replace the HTTP URL with its HTTPS address and include `--cacert <server-ca.pem> --cert <client.pem> --key <client-key.pem>` in the `curl` command.

Keep the token out of shell history, logs, and shared files. Protect all private keys. A non-loopback listener should be reachable only through the operator's intended network controls.

Identity state is stored separately from desired network state (by default, `vnet.identity.db` beside `vnet.db`). Enrollment tokens are returned only at creation, expire after at most 24 hours, and are consumed once. All administrator identity routes require the same bearer token as other `/v1` admin routes. Agent credentials are separate certificate fingerprints scoped to a node and network; the server checks them on every mTLS request. Agent pull/status has its own per-certificate rate limit. Controller mutations from the daemon and vnet CLI use a protected cross-process lock derived from the canonical database path. Raw SQLite writers that bypass both are not coordinated.

Node identity and its tunnel public key are global, while prefix membership is scoped by network. The same identity may join more than one network only by presenting its already-enrolled public key. Prefixes must not overlap within one network, but isolated networks may safely reuse the same CIDRs. Revoking an identity removes it from every network's active peer view. Databases created before network scoping are migrated transactionally and their memberships are retained under the explicit `__legacy__` network scope for an administrator to review. The schema v2 migration adds the optional node endpoint column transactionally; existing nodes remain without an endpoint until one is configured.

Underlay endpoints are optional administrator-managed socket addresses stored with each node. They are included in active peer snapshots and in the identity-to-overlay configuration bridge. The endpoint must have a unicast address and nonzero UDP port. Remote agents receive active authorized peers only after endpoint assignments and authority publication are clean.

## Remote Linux agent

`vnet status` shows local reconciliation state. Add `--remote` to include controller-side assignment publication state and the last report for each authorized agent:

```sh
vnet --db /var/lib/vnet/vnet.db --identity-db /var/lib/vnet/vnet.identity.db status --remote
```

Remote status is read from the controller's local databases, so it does not require an API token or contact agents directly. `freshness=recent` means the last report is still within its controller grant; `stale` means the grant expired, and `never_reported` means the node has no accepted status report. A node with no authority assignment is labeled `not_assigned`.

Enable the agent routes on `vnetd` by pairing `--agent-controller-id` with `--agent-lease-seconds`; the listener must use the mutual-TLS options above. Use a stable controller ID and choose a lease duration from 1 to 86400 seconds. Enroll the node, issue its client certificate, then provision the SHA-256 fingerprint of the client certificate's DER leaf. For example:

Agent routes allow 120 requests per certificate fingerprint per minute and retain at most 4,096 active rate-limit buckets. A fingerprint over its request limit receives `429 agent_rate_limited`; if the bucket table is full, another authenticated fingerprint receives `503 agent_rate_limiter_capacity` until an expired bucket is pruned.

```sh
openssl x509 -in agent-client.pem -outform DER | sha256sum
curl --fail --silent --show-error --cacert server-ca.pem \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"network":"production","identity":"node-a","fingerprint":"<lowercase-sha256>"}' \
  https://controller.example:8787/v1/identity/agent-credentials
```

Run `vnet-agent` on Linux with all remote settings configured: `VNET_REMOTE_CONTROLLER_URL`, `VNET_REMOTE_CONTROLLER_ID`, `VNET_REMOTE_NODE`, `VNET_REMOTE_NETWORK`, `VNET_REMOTE_CA_CERT`, `VNET_REMOTE_CLIENT_CERT`, `VNET_REMOTE_CLIENT_KEY`, `VNET_REMOTE_WIREGUARD_PRIVATE_KEY`, `VNET_REMOTE_TUNNEL_ADDRESSES`, `VNET_REMOTE_LISTEN_PORT`, `VNET_REMOTE_ACCEPTED_STATE`, and `VNET_REMOTE_MAX_LEASE_SECONDS`. The local WireGuard MTU defaults to 1420 bytes and can be set with `VNET_REMOTE_TUNNEL_MTU` (1280–65535). At each reconciliation, Linux checks the route MTU to each peer endpoint from the UDP socket namespace and lowers the tunnel MTU to account for encapsulation when the route reports a smaller value. The kernel learns path MTUs through ICMP Packet Too Big messages; reconcile after an underlay path change. The tunnel private key must be in a protected owner-only file and must match the enrolled node key. Tunnel addresses are explicit host-local WireGuard interface addresses, separate from workload prefixes. The accepted-state file belongs in an agent-owned directory that is not group/world writable. Store all secrets in protected files or a service manager's secret mechanism; do not place private key contents in command arguments.

The agent stages policy and overlay changes with forwarding closed, persists the accepted revision/digest before arming, and grants only the remaining time from the matching pull request. It measures grant age with Linux `CLOCK_BOOTTIME`, which includes time spent in system suspend, and rejects renewal once that clock says the grant has expired. A restart requires a fresh authenticated controller grant to open forwarding.

The Linux nftables gate uses a relative kernel timeout that can pause during deep sleep. On hosts with `vnet-suspend-guard.service` enabled, systemd requires the active agent to stop cleanly and verifies all live vNET remote router lease gates are closed before reaching `sleep.target`. The guard blocks starts of `vnet-agent.service` until wake, when it restarts the agent only if previously active. Direct writes to `/sys/power/state`, `rtcwake -m mem`, and other sleep paths that bypass systemd's `sleep.target` are unsupported. See [deployment instructions](../deploy/README.md) and [implementation status](IMPLEMENTATION_STATUS.md).
