#!/usr/bin/env python3
"""Exercise the production NFLOG queue under a real SQLite writer lock.

The CLI uses a 4096-record queue and a shared 100/s host budget (burst 200).
A 60-second flood therefore supplies enough admitted records to fill the queue
despite the writer's two-second busy timeout. No production limits are changed.
"""

import contextlib
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time


QUEUE_CAPACITY = 4096
LOCK_SECONDS = 60

SERVER = """
import pathlib,select,socket,sys
listeners=[]
for port in (18080,18081,18083):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    s.bind(('0.0.0.0',port)); s.listen(128); listeners.append(s)
pathlib.Path(sys.argv[1]).touch()
while True:
    ready,_,_=select.select(listeners,[],[],1)
    for s in ready:
        c,_=s.accept()
        with c:
            try: c.sendall(b'ok')
            except OSError: pass
"""

PROBE = """
import socket,sys
for port in map(int,sys.argv[2:]):
    with socket.socket() as s:
        s.settimeout(.5)
        try: s.connect((sys.argv[1],port))
        except TimeoutError:
            assert port==18081, f'allowed TCP/{port} timed out'
        else:
            assert port!=18081, 'explicitly denied TCP flow passed'
            data=bytearray()
            while len(data)<2:
                chunk=s.recv(2-len(data))
                assert chunk, 'allowed TCP flow closed without its response'
                data.extend(chunk)
            assert data==b'ok', data
"""

FLOOD = """
import json,pathlib,socket,sys,time
address,ready,stop,result=sys.argv[1:]
sent=0; deadline=time.monotonic()+80
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
    pathlib.Path(ready).touch()
    while not pathlib.Path(stop).exists() and time.monotonic()<deadline:
        # Denied UDP remains conntrack NEW; every attempt hits real NFLOG.
        for _ in range(100): s.sendto(b'pressure',(address,18082)); sent+=1
        time.sleep(.08)
pathlib.Path(result).write_text(json.dumps({'sent':sent}))
"""


def run(args, **kwargs):
    return subprocess.run(args, check=True, text=True, capture_output=True, timeout=15, **kwargs)


def wait_for(predicate, seconds, description):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            value = predicate()
            if value:
                return value
        except sqlite3.OperationalError:
            pass  # A short SQLite commit may briefly hold a pending lock.
        time.sleep(.1)
    raise AssertionError(f"timed out waiting for {description}")


def main():
    if os.geteuid() != 0:
        raise SystemExit("run as root: this test creates network namespaces")
    vnet = str(Path(sys.argv[1]).resolve())
    agent = str(Path(sys.argv[2]).resolve())
    group = int(sys.argv[3]) if len(sys.argv) > 3 else 18
    network = f"pressure{os.getpid()}"
    children = []
    writer = None
    with tempfile.TemporaryDirectory(prefix="vnet-audit-pressure-") as directory:
        tmp = Path(directory)
        db, audit = tmp / "state.db", tmp / "decisions.db"
        cli = [vnet, "--db", str(db), "--helper-socket", str(tmp / "absent.sock")]
        config = tmp / "network.toml"
        log = (tmp / "agent.log").open("w+")

        def write_config(progress=False):
            config.write_text(f'''[network]
name = "{network}"
cidr = "10.246.0.0/16"
default_policy = "deny"
encryption = "wireguard"
[[subnets]]
name = "client"
cidr = "10.246.1.0/24"
[[subnets]]
name = "server"
cidr = "10.246.2.0/24"
[[policies]]
name = "allowed"
source = "client"
destination = "server"
protocol = "tcp"
ports = {"[18080,18083]" if progress else "[18080]"}
action = "allow"
[[policies]]
name = "denied"
source = "client"
destination = "server"
protocol = "tcp"
ports = [18081]
action = "deny"
[[policies]]
name = "pressure"
source = "client"
destination = "server"
protocol = "udp"
ports = [18082]
action = "deny"
''')

        def spawn(args, **kwargs):
            process = subprocess.Popen(args, **kwargs)
            children.append(process)
            return process

        def snapshot():
            with contextlib.closing(sqlite3.connect(f"file:{audit}?mode=ro", uri=True, timeout=.2)) as conn:
                received, suppressed, dropped = conn.execute("SELECT received,suppressed,dropped FROM collector_health WHERE singleton=1").fetchone()
                retained, last_id = conn.execute("SELECT COUNT(*),COALESCE(MAX(id),0) FROM decision_events").fetchone()
                return dict(received=received, suppressed=suppressed, dropped=dropped, retained=retained, last_id=last_id)

        try:
            before = set(run(["ip", "netns", "list"]).stdout.splitlines())
            write_config()
            run(cli + ["apply", str(config)])
            router = set(run(["ip", "netns", "list"]).stdout.splitlines()) - before
            assert len(router) == 1, router
            router = router.pop().split()[0]
            for subnet in ("client", "server"):
                run(cli + ["endpoint", "create", network, subnet, subnet])
            client_ns = run(cli + ["endpoint", "namespace", network, "client"]).stdout.strip()
            server_ns = run(cli + ["endpoint", "namespace", network, "server"]).stdout.strip()
            addresses = json.loads(run(["ip", "-j", "-n", server_ns, "address", "show", "dev", "eth0"]).stdout)
            server_ip = next(a["local"] for a in addresses[0]["addr_info"] if a["family"] == "inet" and a["local"].startswith("10.246."))
            ready = tmp / "server-ready"
            server = spawn(["ip", "netns", "exec", server_ns, "python3", "-u", "-c", SERVER, str(ready)], stdout=log, stderr=log)
            running_agent = spawn([agent, "--db", str(db), "--decision-audit-db", str(audit), "--decision-audit-group", str(group), "--interval-ms", "100"], stdout=log, stderr=log)

            def capture_ready(revision=None):
                assert running_agent.poll() is None, "agent exited"
                rules = run(["ip", "netns", "exec", router, "nft", "list", "table", "inet", "vnet"]).stdout
                if revision is None:
                    tags_ready = re.search(rf"\blog\b.*\bgroup {group}\b", rules)
                else:
                    tags_ready = any(f"v{version}:{revision}:" in rules for version in (1, 2, 3))
                return ready.exists() and tags_ready

            wait_for(capture_ready, 20, "real NFLOG capture")
            def probe(progress=False):
                assert server.poll() is None, "listener exited"
                run(["ip", "netns", "exec", client_ns, "python3", "-c", PROBE, server_ip, "18080", "18081"] + (["18083"] if progress else []))

            probe()
            wait_for(lambda: snapshot()["received"] > 0, 5, "baseline persisted events")
            writer = sqlite3.connect(audit, timeout=5)
            assert writer.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
            writer.execute("BEGIN IMMEDIATE")  # Real production writer lock; readers still work.
            baseline = snapshot()
            flood_ready, flood_stop, flood_result = (tmp / name for name in ("flood-ready", "flood-stop", "flood-result"))
            flood = spawn(["ip", "netns", "exec", client_ns, "python3", "-c", FLOOD, server_ip, str(flood_ready), str(flood_stop), str(flood_result)], stdout=log, stderr=log)
            wait_for(flood_ready.exists, 5, "flood startup")
            started = time.monotonic()
            progressed = False
            while time.monotonic() - started < LOCK_SECONDS:
                assert flood.poll() is None, "flood sender exited early"
                assert running_agent.poll() is None, "agent exited under audit backpressure"
                if not progressed and time.monotonic() - started > 15:
                    write_config(progress=True)
                    result = json.loads(run(cli + ["apply", str(config)]).stdout)
                    revision = result["revision"]
                    wait_for(lambda: capture_ready(revision), 10, "capture at the new revision during storage lock")
                    with contextlib.closing(sqlite3.connect(db)) as conn:
                        assert conn.execute("SELECT applied_revision,status FROM reconciliation_status WHERE network=?", (network,)).fetchone() == (revision, "applied")
                    progressed = True
                probe(progressed)
                assert snapshot()["received"] == baseline["received"], "audit writer lock did not block persistence"
                time.sleep(2)
            flood_stop.touch()
            assert flood.wait(timeout=5) == 0
            assert json.loads(flood_result.read_text())["sent"] >= LOCK_SECONDS * 300
            def netlink_drained():
                table = run(["ip", "netns", "exec", router, "cat", "/proc/net/netlink"]).stdout
                sockets = [line.split() for line in table.splitlines()[1:]]
                readers = [row for row in sockets if int(row[1]) == 12 and int(row[2]) != 0]
                return readers and all(int(row[4]) == 0 for row in readers)
            wait_for(netlink_drained, 5, "kernel NFLOG receive buffer to drain")
            time.sleep(.2)  # At most the receiver's current record can remain in flight.
            locked_seconds = time.monotonic() - started
            writer.rollback()
            writer.close()
            writer = None

            def recovered():
                health = snapshot()
                # Storage timeouts alone can account for at most one drop/2s.
                # More drops plus a full-capacity persisted backlog prove overflow.
                return health if health["dropped"] - baseline["dropped"] > locked_seconds / 2 + 64 and health["suppressed"] > baseline["suppressed"] else None

            health = wait_for(recovered, 45, "queue drain and persisted drop/suppression health")
            retained_delta = health["retained"] - baseline["retained"]
            assert QUEUE_CAPACITY <= retained_delta <= QUEUE_CAPACITY + 1, (baseline, health)
            assert audit.stat().st_size <= 16 * 1024 * 1024, "unexpected audit growth from bounded backlog"
            probe(True)
            def fresh_event():
                with contextlib.closing(sqlite3.connect(audit, timeout=.2)) as conn:
                    return conn.execute("SELECT 1 FROM decision_events WHERE id>? AND applied_revision=? AND verdict='allow' LIMIT 1", (health["last_id"], revision)).fetchone()
            wait_for(fresh_event, 10, "fresh post-release allow decision at the applied revision")
            print(f"privileged audit pressure passed: locked={locked_seconds:.1f}s backlog={retained_delta} health={health}")
        except BaseException:
            log.flush()
            print((tmp / "agent.log").read_text()[-12000:], file=sys.stderr)
            with contextlib.suppress(Exception):
                print(run(["ip", "netns", "exec", router, "nft", "list", "table", "inet", "vnet"]).stdout, file=sys.stderr)
            raise
        finally:
            if writer is not None:
                writer.rollback()
                writer.close()
            for child in reversed(children):
                if child.poll() is None:
                    child.send_signal(signal.SIGTERM)
                    try:
                        child.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(timeout=5)
            subprocess.run(cli + ["network", "delete", network], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
            log.close()


if __name__ == "__main__":
    main()
