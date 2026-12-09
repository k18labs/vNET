# Linux service deployment

These systemd units are starting points for a single Linux host. Build release
binaries with `cargo build --locked --workspace --release`, then install
`vnet`, `vnetd`, `vnet-agent`, and (when using local privileged reconciliation)
`vnet-helper` in `/usr/local/sbin`.

Create a dedicated `vnet` account, a `vnet-operator` group, and a persistent
data directory. The account running `vnetd` must also own the pre-created
controller database when using `vnet-helper`; the helper validates that the
database is a regular file owned by an allowlisted operator and has mode
`0600`. Keep the database directory writable by the vnet account and group
`vnet-operator` so the root agent can create SQLite sidecar files accessible to
the daemon. Keep the database itself owner-only. Run administrative local CLI
commands as the same `vnet` account, or use the authenticated API.

Provision `/etc/vnet/api.token` as a regular file readable by the `vnet`
service account and no other untrusted account. For example, root-owned mode
`0640` with group `vnet-operator` works. The API remains on loopback by default.
For remote agent authority, install the controller TLS certificate and key and
the client CA, then configure the stable controller ID and bounded lease in
`/etc/default/vnetd`. Keep the bearer token even when mTLS is enabled; it
authorizes administrator routes.

Copy `vnetd.env.example` to `/etc/default/vnetd` and adjust the operator GID.
Install `vnetd.service`, reload systemd, and enable it. If local reconciliations
should run continuously, also install `vnet-agent.service`; it needs root
networking capabilities and must share the controller database. The agent unit
does not create a private mount namespace because network namespace mounts
must propagate to host tools and the other vNET processes. `vnetd` remains
unprivileged and does not receive networking capabilities.

For the local helper, provision an empty SQLite database owned by the vnet
account with mode `0600`, and configure the helper's allowlisted UID to that
account. The helper unit also needs the operator group ID and socket settings
from `vnet-helper.env.example`. Run the helper only after provisioning its
database; it refuses to initialize or adopt an unowned database.

For a remote host, copy `vnet-agent.env.example` to `/etc/default/vnet-agent`,
configure all remote options, and provision the referenced CA, client
certificate, client key, and WireGuard private key as root-owned files with
restrictive permissions. Use a unique tunnel address and listen port per
network membership. Ensure the controller can reach the node's WireGuard UDP
endpoint and that the node can reach the controller's mTLS API.

```sh
sudo install -d -o vnet -g vnet-operator -m 2770 /var/lib/vnet
sudo install -d -o root -g vnet-operator -m 0750 /etc/vnet
sudo install -o root -g vnet-operator -m 0640 /dev/null /etc/vnet/api.token
sudo -u vnet sqlite3 /var/lib/vnet/vnet.db 'PRAGMA user_version;'
sudo chmod 0600 /var/lib/vnet/vnet.db
sudo install -o root -g root -m 0644 deploy/systemd/vnetd.service /etc/systemd/system/
sudo install -o root -g root -m 0644 deploy/systemd/vnet-agent.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now vnetd.service vnet-agent.service
```

Replace the example token file with a generated secret before starting the
daemon. Review `vnet doctor`, `docs/API.md`, `SECURITY.md`, and
`docs/IMPLEMENTATION_STATUS.md` before exposing the control plane or attaching
workloads. These units do not imply production readiness or resolve the
multi-host, supported-distribution, lease-timing, or independent security
review requirements in `DESIGN.md`.

When using the privileged helper, also install its unit and environment file,
set `VNET_OPERATOR_UID` to the `vnet` account UID and `VNET_OPERATOR_GID` to the
group GID, then enable `vnet-helper.service`. The helper checks that the
database stays owned by the allowlisted account and mode `0600`; do not let
another service replace or loosen its permissions.
