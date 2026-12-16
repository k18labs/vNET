"""Wire-level helper acceptance, run as the authenticated operator."""

import fcntl
import json
import os
import signal
import select
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import time
import tempfile

path, db, network, cli, case = sys.argv[1:]
endpoint = "supervised-worker"


def request(argv, interactive=False, net=network):
    conn = socket.socket(socket.AF_UNIX)
    conn.settimeout(20)
    conn.connect(path)
    operation = dict(kind="RunWorkload", network=net, subnet="workloads",
                     endpoint=endpoint, argv=argv, cwd="/tmp",
                     env=[["TEST_VALUE", "space = value"]], interactive=interactive)
    body = json.dumps(dict(version=1, request_id="supervision", operation=operation)).encode()
    conn.sendall(struct.pack("!I", len(body)) + body)
    return conn


def exact(conn, count):
    data = bytearray()
    while len(data) < count:
        chunk = conn.recv(count - len(data))
        assert chunk, "unexpected EOF"
        data.extend(chunk)
    return bytes(data)


def receive(conn):
    kind, size = struct.unpack("!BI", exact(conn, 5))
    assert kind in (1, 2, 7, 8, 9, 10, 11), f"expected typed workload response, got {kind}"
    assert size <= 65536
    return kind, exact(conn, size)


def send(conn, kind, data=b""):
    conn.sendall(struct.pack("!BI", kind, len(data)) + data)


def started(argv, interactive=False):
    conn = request(argv, interactive)
    frame = receive(conn)
    assert frame == (1, b""), frame
    return conn


def finish(conn):
    out, err, failures = bytearray(), bytearray(), []
    while True:
        kind, data = receive(conn)
        if kind == 9:
            conn.close()
            return bytes(out), bytes(err), failures, data[0]
        if kind == 11:
            assert 0 < struct.unpack("!I", data)[0] <= 65536
        elif kind == 10:
            failures.append(data[0])
        else:
            assert kind in (7, 8), kind
            (out if kind == 7 else err).extend(data)


def rows(query):
    with sqlite3.connect(db) as store:
        return store.execute(query).fetchall()


def wait_until(predicate):
    deadline = time.monotonic() + 15
    while not predicate():
        assert time.monotonic() < deadline, "timed out waiting for helper cleanup"
        time.sleep(0.05)


def assert_process_stopped(pid):
    for _ in range(150):
        try:
            state = open(f"/proc/{pid}/stat", "rb").read().rsplit(b")", 1)[1].split()[0]
        except FileNotFoundError:
            return
        if state in (b"Z", b"X"):
            return
        time.sleep(0.02)
    raise AssertionError(f"process {pid} remained live")


def run_cli(*args):
    return subprocess.check_output([cli, "--db", db, *args], timeout=20)


if case == "atomic-intent":
    before = rows("select revision from networks")
    with sqlite3.connect(db) as store:
        store.execute("CREATE TRIGGER reject_intent BEFORE INSERT ON run_sessions BEGIN SELECT RAISE(ABORT, 'intent unavailable'); END")
    try:
        assert receive(request(["/bin/true"]))[0] == 2
        assert rows("select revision from networks") == before, "endpoint allocation committed before intent"
        assert not rows("select 1 from endpoints")
    finally:
        with sqlite3.connect(db) as store:
            store.execute("DROP TRIGGER reject_intent")
elif case == "blocked-control":
    for interactive in (False, True):
        conn = started(["/usr/bin/python3", "-c", """
import fcntl,os,signal,sys,time,tty
if os.isatty(0):
    tty.setraw(0)
    signal.signal(signal.SIGWINCH, lambda *_: print(*os.get_terminal_size(), flush=True))
else:
    fcntl.fcntl(0, fcntl.F_SETPIPE_SZ, 4096)
print("ready",flush=True)
time.sleep(6)
"""], interactive)
        assert receive(conn) == (7, b"ready\n")
        send(conn, 3, bytes(65536))
        if interactive:
            send(conn, 6, struct.pack("!HH", 55, 101))
            while True:
                kind, data = receive(conn)
                if kind != 11:
                    assert (kind, data) == (7, b"101 55\n"), (kind, data)
                    break
        send(conn, 5, bytes([signal.SIGTERM]))
        assert finish(conn)[-1] == 143, "signal stranded behind blocked stdin"
    conn = started(["/usr/bin/python3", "-c",
                    "import fcntl,time; fcntl.fcntl(0,fcntl.F_SETPIPE_SZ,4096); print('ready',flush=True); time.sleep(60)"])
    assert receive(conn) == (7, b"ready\n")
    send(conn, 3, bytes(65536))
    # A second full window cannot have been granted on this unread 4 KiB pipe.
    conn.sendall(struct.pack("!BI", 3, 65536))
    assert finish(conn)[-2:] == ([2], 143)
elif case == "relay":
    script = """
import os, sys
assert sys.argv[1:] == ['with spaces', '', '$HOME']
assert os.getcwd() == '/tmp' and os.environ['TEST_VALUE'] == 'space = value'
assert os.getuid() != 0
sys.stdout.buffer.write(sys.stdin.buffer.read())
sys.stderr.write('distinct stderr')
sys.exit(37)
"""
    conn = started(["/usr/bin/python3", "-c", script, "with spaces", "", "$HOME"])
    credit = 65536
    chunk = b"pipe\x00data" * 1000
    for _ in range(32):
        while credit < len(chunk):
            kind, amount = receive(conn)
            assert kind == 11
            credit += struct.unpack("!I", amount)[0]
            assert credit <= 65536
        send(conn, 3, chunk)
        credit -= len(chunk)
    send(conn, 4)
    assert finish(conn) == (chunk * 32, b"distinct stderr", [], 37)
    assert receive(request(["/no/such/executable"])) == (2, b"\x09")
    conn = started(["/bin/sleep", "60"])
    send(conn, 5, bytes([signal.SIGTERM]))
    assert finish(conn) == (b"", b"", [], 143)

    # Ordinary leader exit must still remove a child that escaped the
    # supervised process group with setsid(). The helper's invocation cgroup
    # remains the containment boundary and must be empty before endpoint cleanup.
    with tempfile.TemporaryDirectory() as directory:
        pid_file = os.path.join(directory, "escaped-pid")
        conn = started(["/usr/bin/python3", "-c", """
import os, sys, time
from pathlib import Path
pid = os.fork()
if pid == 0:
    os.setsid()
    Path(sys.argv[1]).write_text(str(os.getpid()))
    time.sleep(120)
else:
    deadline = time.monotonic() + 5
    while not Path(sys.argv[1]).exists() and time.monotonic() < deadline:
        time.sleep(.01)
    assert Path(sys.argv[1]).exists()
    print('leader exits while detached child remains', flush=True)
""", pid_file])
        out, err, failures, status = finish(conn)
        assert (out, err, failures, status) == (
            b"leader exits while detached child remains\n", b"", [], 0)
        escaped_pid = int(open(pid_file).read())
        assert_process_stopped(escaped_pid)
        assert not rows("select 1 from run_sessions")
        assert not rows("select 1 from endpoints where name='supervised-worker'")

    # Client loss follows the same cgroup cleanup path after process-group
    # signaling, including a descendant that escaped with setsid().
    with tempfile.TemporaryDirectory() as directory:
        pid_file = os.path.join(directory, "disconnected-pid")
        conn = started(["/usr/bin/python3", "-c", """
import os, sys, time
from pathlib import Path
pid = os.fork()
if pid == 0:
    os.setsid()
    Path(sys.argv[1]).write_text(str(os.getpid()))
    time.sleep(120)
else:
    deadline = time.monotonic() + 5
    while not Path(sys.argv[1]).exists() and time.monotonic() < deadline:
        time.sleep(.01)
    assert Path(sys.argv[1]).exists()
    print('leader waits for disconnect', flush=True)
    time.sleep(120)
""", pid_file])
        assert receive(conn) == (7, b"leader waits for disconnect\n")
        escaped_pid = int(open(pid_file).read())
        conn.close()
        wait_until(lambda: not rows("select 1 from run_sessions"))
        assert_process_stopped(escaped_pid)
        assert not rows("select 1 from endpoints where name='supervised-worker'")

    conn = started(["/usr/bin/python3", "-c",
                    "import os; print(input(), *os.get_terminal_size(), flush=True)"], True)
    send(conn, 6, struct.pack("!HH", 47, 103))
    send(conn, 3, b"tty input\n")
    out, err, failures, status = finish(conn)
    assert (err, failures, status) == (b"", [], 0) and b"tty input 103 47\r\n" in out

    conn = started(["/bin/cat"])
    original = rows("select endpoint_id from run_sessions")[0][0]
    run_cli("endpoint", "delete", network, endpoint)
    run_cli("endpoint", "create", network, "workloads", endpoint)
    replacement = rows("select id from endpoints where name='supervised-worker'")[0][0]
    assert original != replacement
    send(conn, 4)
    assert finish(conn)[-2:] == ([], 0)
    assert rows("select id from endpoints where name='supervised-worker'") == [(replacement,)]
    ns = run_cli("endpoint", "namespace", network, endpoint).decode().strip()
    # The operator may not be able to traverse /run/netns on every host. Root
    # acceptance checks kernel namespace lifecycle separately; this client-side
    # assertion verifies the CLI returned a namespace for the live endpoint.
    assert ns
    run_cli("endpoint", "delete", network, endpoint)

    # The leader handles TERM and exits. Its child ignores TERM, so the
    # supervisor must retain the group ID through grace and KILL the group.
    with tempfile.TemporaryDirectory() as directory:
        marker = os.path.join(directory, "term")
        conn = started(["/usr/bin/python3", "-c", """
import os, signal, sys, time
from pathlib import Path
def terminate(signum, frame):
    Path(sys.argv[1]).touch()
    os._exit(0)
signal.signal(signal.SIGTERM, terminate)
r, w = os.pipe()
child = os.fork()
if child == 0:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    os.write(w, b'R')
else:
    os.read(r, 1)
    print(os.getpid(), child, flush=True)
time.sleep(60)
""", marker])
        kind, data = receive(conn)
        assert kind == 7
        pid, descendant = map(int, data.split())
        conn.close()
        wait_until(lambda: not rows("select 1 from run_sessions"))
        assert os.path.exists(marker)
        assert not os.path.exists(f"/proc/{pid}")
        try:
            with open(f"/proc/{descendant}/stat", "rb") as stat:
                assert stat.read().rsplit(b")", 1)[1].split()[0] in (b"Z", b"X")
        except FileNotFoundError:
            pass
        assert not rows("select 1 from endpoints where name='supervised-worker'")

    # A write lease on an executable blocks Linux open_exec after the
    # trampoline ACK, before exec completion closes its CLOEXEC status pipe.
    with tempfile.TemporaryDirectory() as directory:
        program = shutil.copy("/bin/true", directory)
        oldmask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGIO})
        with open(program, "rb") as image:
            fcntl.fcntl(image, fcntl.F_SETLEASE, fcntl.F_WRLCK)
            conn = request([program])
            assert signal.sigtimedwait({signal.SIGIO}, 20), "exec did not reach the leased image"
            assert not select.select([conn], [], [], 0)[0], "Started before exec completion"
            assert len(rows("select 1 from run_sessions")) == 1
            with open(os.environ["VNET_TEST_LOCK_IDENTITIES"]) as identities:
                expected_locks = {line.strip() for line in identities if line.strip()}
            with open("/proc/locks") as locks:
                ids = {line.split()[5] for line in locks if "FLOCK" in line and "WRITE" in line}
            assert expected_locks <= ids, (expected_locks, ids)
            fcntl.fcntl(image, fcntl.F_SETLEASE, fcntl.F_UNLCK)
        signal.pthread_sigmask(signal.SIG_SETMASK, oldmask)
        assert receive(conn) == (1, b"")
        assert finish(conn) == (b"", b"", [], 0)

elif case == "prelaunch-crash":
    assert request(["/bin/true"]).recv(1) == b""
elif case == "crash":
    conn = started(["/bin/sleep", "60"])
    print(rows("select child_pid from run_sessions")[0][0], flush=True)
    assert conn.recv(1) == b"", "expected helper process death"

elif case == "cleanup-failure":
    conn = started(["/bin/sh", "-c", "read line; exit 41"])
    with sqlite3.connect(db) as store:
        store.execute("CREATE TRIGGER fail_endpoint_ack BEFORE DELETE ON removed_endpoints "
                      "BEGIN SELECT RAISE(ABORT, 'injected cleanup failure'); END")
    send(conn, 4)
    assert finish(conn) == (b"", b"", [11], 41)
    assert rows("select 1 from run_sessions") == [(1,)]
    assert rows("select 1 from removed_endpoints") == [(1,)]
    with sqlite3.connect(db) as store:
        store.execute("DROP TRIGGER fail_endpoint_ack")

elif case == "remote-marker":
    assert receive(request(["/bin/true"])) == (2, b"\x06")
elif case == "unauthorized":
    assert receive(request(["/bin/true"])) == (2, b"\x03")
elif case == "invalid-state":
    with sqlite3.connect(db) as store:
        store.execute("INSERT INTO endpoints(id,network,subnet,name,address) VALUES(?,?,?,?,?)",
                      ("fixture", network, "missing-subnet", "invalid-worker", "10.249.1.4"))
    before = rows("select revision from networks")
    try:
        assert receive(request(["/bin/true"])) == (2, b"\x05")
        assert rows("select revision from networks") == before
    finally:
        with sqlite3.connect(db) as store:
            store.execute("DELETE FROM endpoints WHERE id='fixture'")
elif case == "remote-authority":
    with sqlite3.connect(db) as store:
        store.execute("INSERT INTO authority_meta(singleton,controller) VALUES(1,'fixture')")
    try:
        assert receive(request(["/bin/true"])) == (2, b"\x06")
        assert not rows("select 1 from endpoints where name='supervised-worker'")
    finally:
        with sqlite3.connect(db) as store:
            store.execute("DELETE FROM authority_meta WHERE controller='fixture'")
