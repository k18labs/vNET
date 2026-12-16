# Linux service deployment

These systemd units are starting points for a single Linux host. Build release
binaries with `cargo build --locked --workspace --release`, then install
`vnet` in `/usr/bin` and `vnetd`, `vnet-agent`, and (when using local
privileged reconciliation) `vnet-helper` in `/usr/sbin`. An experimental Debian
package can be built with `bash packaging/deb/build.sh`; see
[`packaging/deb/README.md`](../packaging/deb/README.md).

Create the `vnet-operator` account (UID 1001 in the example) and
`vnet-operators` group (GID 2001 in the example). This is the unprivileged
control-plane and local CLI identity. Use a root-owned, group-writable setgid
data directory at mode `02770`, as required by the group publication lock.
The `vnet.db` file must be owned by `vnet-operator` and mode `0600`; the helper
also checks this. The root agent uses the `vnet-operators` group and umask
`0007` so SQLite sidecar files remain available to the daemon.

Provision `/etc/vnet/api.token` as a regular file owned by `vnet-operator` and
mode `0600`; `vnetd` rejects group or world access. TLS private keys must also
be readable by `vnet-operator` and mode `0600`. The API remains on loopback by default.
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
The helper and cross-process DNS owner control require `SO_PEERPIDFD` (upstream
Linux 6.5 or a compatible backport). Verify `[ok] SO_PEERPIDFD` with `vnet
doctor` before enabling the helper; without it, non-root helper operations are
unsupported and fail closed.

The helper also serves local `vnet run` for the allowlisted operator. Enable it
before starting non-root workloads. Its systemd unit uses `Delegate=yes` so the
helper can create one cgroup-v2 child per workload. Local helper runs require a
writable delegated cgroup v2 subtree and Linux 5.14 or newer for `cgroup.kill`;
they fail before user code executes if those prerequisites are unavailable. The
trampoline enters its cgroup before exec, and the helper kills and waits for all
descendants before removing the endpoint, including children that call
`setsid()`. The CLI streams stdin/stdout/stderr, or uses a PTY when stdin and
stdout are terminals; it forwards signals, returns the workload status, and
restores terminal settings. Active workload sessions do not have an absolute
timeout. On helper restart, systemd kills the helper's complete cgroup tree
before saved launch intents are reconciled. A missing helper permits direct run
fallback only for root.

The helper systemd unit also exposes the Docker Engine remote network and IPAM
drivers at the root-only `/run/docker/plugins/vnet.sock`. Keep Docker Engine
enabled on Linux and start `vnet-helper.service` before `docker.service` so the
daemon discovers the plugin socket. Build and install the current helper before
creating Docker networks. Docker networks bind exactly one existing vNET
network and subnet, with matching driver and IPAM options:

```sh
docker network create --driver vnet --ipam-driver vnet \
  --opt vnet.network=blue --opt vnet.subnet=apps \
  --ipam-opt vnet.network=blue --ipam-opt vnet.subnet=apps \
  --subnet 10.100.1.0/24 blue-apps
```

The CIDR must match the selected vNET subnet. Docker Swarm, rootless Docker,
dual-stack networks, Docker gateway/auxiliary reservations, and published-port
programming are not supported. Docker's remote network protocol has no DNS
field in `Join`. When vNET DNS is enabled, configure each IPv4 container with
`--dns 192.0.2.53` or each IPv6 container with `--dns 2001:db8::53`; these
stable private listener addresses are reported in endpoint operational info
and reserved from vNET subnets. Endpoint operational info also reports the
fully qualified vNET DNS record name as `DNSName`. Docker Engine versions that
surface driver operational data include it in verbose network inspection. The
listener serves private vNET records and refuses out-of-zone queries. The WSL
acceptance shares one kernel and does not establish physical multi-host behavior.

Run the local Docker acceptance as root after building the CLI and helper:

```sh
sudo bash tests/integration/docker_plugin.sh target/debug/vnet target/debug/vnet-helper
```

It creates a temporary vNET network, starts the helper with a uniquely named
Docker plugin socket, attaches BusyBox containers, and checks private DNS,
allowed TCP/8080, and denied TCP/8081. It requires Docker Engine, `curl`,
`python3`, and the `busybox:1.37` image (downloaded by Docker if needed).

For local WireGuard overlays, configure `VNET_HELPER_IDENTITY_DATABASE` to the
operator-owned identity database in the same trusted data directory and
`VNET_HELPER_OVERLAY_CONFIG` to a root-owned TOML file based on
[`overlays.toml.example`](overlays.toml.example). Keep the overlay config
non-group/world-writable and install each private key as a root-owned regular
file with mode `0600`. The helper initializes SQLite WAL sidecars while
preserving operator ownership so identity administration can continue as the
unprivileged operator. The `vnet overlay reconcile --network NAME` CLI command
then requests reconciliation through the helper; it does not accept privileged
key or interface parameters from the caller.

Automatic local overlay repair is opt-in per profile with
`automatic_reconcile = true`. The helper reconciles such profiles on startup
and every 30 seconds, retrying failures with per-profile backoff from 1 to 60
seconds. Profiles without this setting remain manual. Reconciliation uses the
same identity authorization and network/publication locks as the CLI command.

For a remote host, copy `vnet-agent.env.example` to `/etc/default/vnet-agent`,
configure all remote options, and create `/var/lib/vnet-agent` as a root-owned
mode `0700` directory for the accepted-state file. Provision the referenced CA, client
certificate, client key, and WireGuard private key as root-owned files with
restrictive permissions. Use a unique tunnel address and listen port per
network membership. Ensure the controller can reach the node's WireGuard UDP
endpoint and that the node can reach the controller's mTLS API.

Remote router ownership records are stored in the root-only
`/var/lib/vnet-agent/remote-routers` directory. The Debian installer migrates
records from a protected legacy `/var/lib/vnet/remote-routers` before setting
the shared local database directory's operator-group permissions. Multiple
copies for the same router must match byte-for-byte. Resolve conflicting or
untrusted legacy records before installing the package.

Install and enable `vnet-suspend-guard.service` on remote agent hosts. The
Debian package enables it during installation. Before systemd sleep, the guard
blocks starts of `vnet-agent.service`, stops it if active, and checks the kernel
lease gates in all live vNET router namespaces. If an agent stop or gate check
fails, systemd rejects sleep. Recover by starting the agent and retrying sleep
so the guard can verify a clean stop. After wake, the guard starts the agent
only if it was active before sleep, and forwarding stays closed until the agent
applies a fresh authenticated controller grant. Run the remote agent through
the supplied systemd unit so the guard can inhibit starts during sleep.
Direct writes to `/sys/power/state`, `rtcwake -m mem`, and other sleep paths that bypass systemd's `sleep.target` are unsupported.

```sh
sudo groupadd --gid 2001 vnet-operators
sudo useradd --uid 1001 --gid 2001 --create-home vnet-operator
sudo install -d -o root -g vnet-operators -m 2770 /var/lib/vnet
sudo install -d -o vnet-operator -g vnet-operators -m 0700 /etc/vnet
sudo install -d -o root -g root -m 0700 /var/lib/vnet-agent
sudo install -d -o root -g root -m 0700 /var/lib/vnet-agent/remote-routers
sudo -u vnet-operator sqlite3 /var/lib/vnet/vnet.db 'PRAGMA user_version;'
sudo chmod 0600 /var/lib/vnet/vnet.db
sudo -u vnet-operator sh -c 'umask 077; openssl rand -hex 32 > /etc/vnet/api.token'
sudo install -o root -g root -m 0644 deploy/systemd/vnetd.env.example /etc/default/vnetd
sudo install -o root -g root -m 0644 deploy/systemd/vnet-agent.env.example /etc/default/vnet-agent
sudo install -o root -g root -m 0644 deploy/systemd/vnetd.service /etc/systemd/system/
sudo install -o root -g root -m 0644 deploy/systemd/vnet-agent.service /etc/systemd/system/
sudo install -D -o root -g root -m 0755 deploy/systemd/vnet-suspend-guard /usr/lib/vnet/vnet-suspend-guard
sudo install -o root -g root -m 0644 deploy/systemd/vnet-suspend-guard.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now vnetd.service vnet-agent.service
sudo systemctl enable vnet-suspend-guard.service
```

The commands above generate the API token as `vnet-operator` with mode `0600`.
Review `vnet doctor`, `docs/API.md`, `SECURITY.md`, and
`docs/IMPLEMENTATION_STATUS.md` before exposing the control plane or attaching
workloads. These units do not imply production readiness or resolve the
multi-host, supported-distribution, lease-timing, or independent security
review requirements in `DESIGN.md`.

When using the privileged helper, also install its unit and environment file,
set `VNET_OPERATOR_UID` to the `vnet-operator` account UID and
`VNET_OPERATOR_GID` to the `vnet-operators` group GID, then enable
`vnet-helper.service`. The helper checks that the
database stays owned by the allowlisted account and mode `0600`; do not let
another service replace or loosen its permissions.
