# Experimental Debian package

Build a local package from the locked Rust workspace. Install the pinned
third-party license report generator first:

```sh
cargo install --locked --features cli cargo-about --version 0.9.3
bash packaging/deb/build.sh
```

The package includes vNET's Apache-2.0 license at
`/usr/share/doc/vnet/copyright` and the generated dependency license report at
`/usr/share/doc/vnet/third-party-licenses.html`. The report covers the resolved
Linux amd64 and arm64 dependency graph and includes the selected license text
and crate versions.

Verify archive contents and maintainer-script syntax with
`bash packaging/deb/verify.sh target/packages/vnet_*.deb`. Exercise first
install, upgrade preservation, systemd helper calls, removal, and purge inside
a disposable Debian container with
`sudo bash packaging/deb/lifecycle.sh target/packages/vnet_*.deb`. The lifecycle
check requires Docker and pulls `debian:bookworm-slim` if it is not present.

The builder supports native Debian `amd64` and `arm64` hosts; CI currently emits
`amd64` artifacts from Ubuntu 24.04 and Debian 12 Bookworm. The Bookworm build
checks that packaged binaries do not require glibc newer than Debian 12's 2.36,
so the package's compatibility floor is verified by the build environment. It
installs the CLI, controller,
local agent, optional privileged helper, systemd units, and default configuration.
First install creates the `vnet-operator` account and `vnet-operators` group,
provisions `/var/lib/vnet` with the required setgid permissions, and creates an
owner-only API token at `/etc/vnet/api.token`. The API binds to loopback by
default. The `vnetd` and local agent units are enabled and started by package
installation when systemd is available. The privileged helper is installed but
is not enabled automatically; provision and verify its database before enabling
`vnet-helper.service`. Enable it to use non-root local `vnet run`; root can use
the direct path when the helper is unavailable. Local workload streams use pipes
or a PTY, preserve process status, and remain open until the workload exits or
the connection fails. Startup recovery cleans saved endpoint incarnations and
refuses to start if a recorded process thread group is still alive.

Configuration under `/etc/default` is preserved by dpkg upgrades. Inspect it
before enabling a non-loopback API listener or remote agent authority. Runtime
dependencies include `iproute2`, `nftables`, `conntrack`, and `wireguard-tools`.
The package does not configure a firewall, create public listeners, or enable
gateway access implicitly.

This is an initial packaging path. It does not provide signed repositories,
package reproducibility attestation, RPM packages, or a supported-distribution
matrix. See [the deployment guide](../../deploy/README.md) and
[`docs/IMPLEMENTATION_STATUS.md`](../../docs/IMPLEMENTATION_STATUS.md).
