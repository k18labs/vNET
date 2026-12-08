# Management API

`vnetd` exposes the versioned `/v1` API on loopback. It stores desired state; the separate `vnet-agent` process reconciles it into the local Linux dataplane and records observed revisions. A successful HTTP write means the desired change was stored, not necessarily applied yet. Check the network status route to see reconciliation state.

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

`vnetd` rejects a non-loopback listen address unless mutual TLS is configured. The token is never printed. Unix token files accessible by group or other users are rejected. On Windows, apply an ACL that grants access only to the daemon and its API clients.

For a remote listener, provide all three TLS options. The server certificate chain must match its private key; `--client-ca` is the operator-managed CA that signs client certificates. Partial TLS configuration is rejected, and Unix server-key files must be regular files with no group or world permissions.

```sh
cargo run -p vnet-cli --bin vnetd -- \
  --listen 0.0.0.0:8787 \
  --tls-cert /etc/vnet/server-chain.pem \
  --tls-key /etc/vnet/server-key.pem \
  --client-ca /etc/vnet/client-ca.pem \
  --api-token-file /etc/vnet/api.token
```

Remote clients must validate the server certificate, present a client certificate signed by `client-ca.pem`, and send the bearer token. For example, `curl` can use `--cacert`, `--cert`, and `--key` with the `Authorization: Bearer ...` header. This secures remote API transport; it does not yet provide remote agent enrollment, configuration delivery, or WireGuard peer propagation.

## Request authentication

All `/v1` routes require:

```http
Authorization: Bearer <token>
```

The unauthenticated `GET /healthz` endpoint returns `{"status":"ok","api":"v1"}`. Management request bodies are limited to 64 KiB.
Every response carries an `X-Request-ID`. Clients may supply a 1–128 character safe ASCII ID; invalid IDs receive `400`. Mutations use `If-Match` revisions and responses expose numeric revisions as quoted ETags.

Authenticated mutations use process-local fixed-window limits shared by all clients of this loopback daemon. Ordinary `POST`, `PUT`, `PATCH`, and `DELETE` requests are limited to 120 requests per 60 seconds. Enrollment-token issuance and consumption (`POST /v1/identity/enrollments` and `POST /v1/identity/enroll`) share a stricter bucket of 10 requests per 60 seconds and do not consume the ordinary bucket. Limits reset when `vnetd` restarts and are not coordinated across processes. `GET` and health requests are not limited. A rejected request returns `429`, the stable error code `rate_limit_exceeded`, and a `Retry-After` header containing whole seconds.

## Routes

| Method | Path | Result |
|---|---|---|
| `GET` | `/v1/networks` | Desired network definitions and revisions |
| `POST` | `/v1/networks` | Create or update a JSON network document; updates require `If-Match`; returns `202` and an ETag |
| `GET` | `/v1/networks/{name}` | One desired network and its revision, with an ETag |
| `DELETE` | `/v1/networks/{name}` | Mark a network for deletion; requires `If-Match`; returns `202` |
| `GET` | `/v1/networks/{name}/status` | Desired, observed, and applied revision information |
| `GET` | `/v1/networks/{name}/endpoints` | Stored endpoints for a network |
| `POST` | `/v1/networks/{name}/endpoints` | Allocate an endpoint address from a named subnet; requires `If-Match`; JSON body: `{"subnet":"frontend","name":"web"}` |
| `DELETE` | `/v1/networks/{name}/endpoints/{endpoint}` | Mark an endpoint for removal; requires `If-Match`; returns `202` |
| `POST` | `/v1/identity/enrollments` | Issue a one-time enrollment token bound to a network, identity, and approved prefixes; body: `{"network":"production","identity":"node-a","prefixes":["10.20.0.0/24"],"expiresInSeconds":300}`; the response repeats `network` with the token and expiry |
| `POST` | `/v1/identity/enroll` | Consume an enrollment token and register or extend an identity's membership; body: `{"token":"...","tunnelPublicKey":"..."}`; the response includes the token-bound `network` |
| `PUT` | `/v1/identity/nodes/{identity}/key` | Rotate a membership key with `network`, `expectedCurrentKey` and `newKey`; returns `204` |
| `PUT` | `/v1/identity/nodes/{identity}/endpoint` | Set a membership endpoint with `{"network":"blue","endpoint":"203.0.113.10:51820"}`; returns `204` |
| `DELETE` | `/v1/identity/nodes/{identity}` | Revoke a node; returns `204` |
| `GET` | `/v1/identity/networks/{network}/peers` | Active authorized identities, tunnel public keys, optional underlay endpoints, and allowed prefixes for only the requested network |

Key and endpoint updates require the network when a node has multiple memberships. Each membership has a distinct tunnel credential. Revocation applies to every membership of the node.

Errors use a JSON object with a stable error code and message. A missing required revision returns `428`; a stale revision returns `412` with the current revision and ETag. Writes use transactional SQLite state and are validated before persistence. A remote SDK/client is not implemented yet.

## Example

```sh
TOKEN="$(cat "$HOME/.config/vnet/api.token")"
curl --fail --silent --show-error \
  -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8787/v1/networks
```

For the TLS listener, replace the HTTP URL with its HTTPS address and include `--cacert <server-ca.pem> --cert <client.pem> --key <client-key.pem>` in the `curl` command.

Keep the token out of shell history, logs, and shared files. Protect all private keys. A non-loopback listener should be reachable only through the operator's intended network controls.

Identity state is stored separately from desired network state (by default, `vnet.identity.db` beside `vnet.db`). Enrollment tokens are returned only at creation, expire after at most 24 hours, and are consumed once. All identity routes currently require the same administrator bearer token as other `/v1` routes. There is no remote agent control channel, finer-grained credential system, or distributed rate limiting yet.

Node identity and its tunnel public key are global, while prefix membership is scoped by network. The same identity may join more than one network only by presenting its already-enrolled public key. Prefixes must not overlap within one network, but isolated networks may safely reuse the same CIDRs. Revoking an identity removes it from every network's active peer view. Databases created before network scoping are migrated transactionally and their memberships are retained under the explicit `__legacy__` network scope for an administrator to review. The schema v2 migration adds the optional node endpoint column transactionally; existing nodes remain without an endpoint until one is configured.

Underlay endpoints are optional administrator-managed socket addresses stored with each node. They are included in active peer snapshots and in the identity-to-overlay configuration bridge. The endpoint must have a unicast address and nonzero UDP port. Endpoint metadata does not establish membership or connect a remote agent; active propagation and node-authenticated control access are still pending.
