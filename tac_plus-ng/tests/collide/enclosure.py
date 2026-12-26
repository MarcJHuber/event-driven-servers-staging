"""Enclosure of a collision scenario (test_portspace.py): it runs as root of a new user and network namespace.

usage: unshare --user --net --map-root-user --pid --fork --kill-child --mount-proc python3 -I enclosure.py <request.json>

The enclosure sets up its network as portspace._setup() does, serves the squatter (it takes port numbers on request
and counts what comes to them), and runs the scenario: pytest with collide_plugin.py on real test nodes. Modes:
"private" (the scenario enters a port space of its own), "negative" (host mode in the namespace of the enclosure,
with a counter and the candidates), "base" (a tree without port space). The squatter stays in this namespace.
The enclosure is PID 1 of its PID namespace: after the scenario, it ends each process that the scenario left.
"""

import importlib.util
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location("portspace", os.path.join(HERE, "..", "tactest", "portspace.py"))
portspace = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(portspace)


class Squatter:
    """Takes port numbers on request: TCP (bind, listen, accept and close) or UDP (bind, receive); counts per port."""

    def __init__(self, path):
        self.lock = threading.Lock()
        self.accepted, self.received, self.held = {}, {}, []
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(path)
        self.server.listen(16)
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            conn, _ = self.server.accept()
            threading.Thread(target=self.answer, args=(conn,), daemon=True).start()

    def answer(self, conn):
        with conn, conn.makefile("rw") as f:
            for line in f:
                f.write(self.take(**json.loads(line)) + "\n")
                f.flush()

    def take(self, proto, address, port, reuse=False, listen=True):
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        s = socket.socket(family, socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
        if reuse:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((address, port))
            if proto == "tcp" and listen:
                s.listen(64)
        except OSError as e:
            s.close()
            return "errno-%d" % e.errno
        self.held.append(s)
        if proto == "udp" or listen:
            threading.Thread(target=self.accept if proto == "tcp" else self.receive, args=(s, port), daemon=True).start()
        return "ok"

    def count(self, table, port):
        with self.lock:
            table[port] = table.get(port, 0) + 1

    def accept(self, s, port):
        while True:
            conn, _ = s.accept()
            self.count(self.accepted, port)
            conn.close()

    def receive(self, s, port):
        while True:
            s.recv(65536)
            self.count(self.received, port)


def echo(port):
    """A stand-in for the Samba DC: it sends back each line."""
    server = socket.create_server(("127.0.0.1", port))

    def serve(conn):
        with conn, conn.makefile("rb") as f:
            for line in f:
                conn.sendall(line)

    def accept():
        while True:
            conn, _ = server.accept()
            threading.Thread(target=serve, args=(conn,), daemon=True).start()
    threading.Thread(target=accept, daemon=True).start()


def reap(pid):
    """The exit code of child pid; as PID 1, the enclosure also reaps each orphan that comes to it."""
    while True:
        child, status = os.wait()
        if child == pid:
            return os.waitstatus_to_exitcode(status)


def scenario(argv, cwd, env, out, timeout):
    """Run the scenario; then end and reap all other processes of the PID namespace. Returns its exit code."""
    p = subprocess.Popen(argv, cwd=cwd, env=env, stdout=out, stderr=subprocess.STDOUT)

    def kill():     # not p.kill(): its poll() can reap the scenario before reap() does
        try:
            os.kill(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    timer = threading.Timer(timeout, kill)
    timer.start()
    p.returncode = reap(p.pid)
    timer.cancel()
    try:
        os.kill(-1, signal.SIGKILL)     # PID 1: all processes of this PID namespace, but not the enclosure itself
    except ProcessLookupError:          # no other process
        pass
    while True:
        try:
            os.wait()
        except ChildProcessError:
            return p.returncode


def main():
    if os.getpid() != 1:
        raise SystemExit("enclosure.py: not PID 1 of a PID namespace (unshare --pid --fork)")
    with open(sys.argv[1]) as f:
        request = json.load(f)
    portspace._lo_up()
    for address in portspace._ipv6_aliases():
        portspace._add6(address)
    portspace._write(portspace.QLEN, request["qlen"])
    work = tempfile.mkdtemp(prefix="enclosure-", dir=request["work"])
    sock = os.path.join(request["short"], "sock")   # the caller removes request["short"], also after a kill of the enclosure
    enclose(request, work, Squatter(sock), sock)


def enclose(request, work, squatter, squatter_path):
    first = portspace.candidate_ranges()[0][0]
    env = {k: v for k, v in os.environ.items() if not k.startswith(("TACTEST_PORT_", "PYTEST_XDIST", "PYTEST_ADDOPTS"))
           and k not in ("TACTEST_SAMBA_DC", "PYTEST_PLUGINS")}
    env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"     # only the plugins of argv: a relay row names xdist
    env.update(request.get("env", {}))
    if request.get("hold"):     # the independence check: a listener of the enclosure on the first candidate
        with open(request["status"], "a") as f:
            f.write("holder %s %d\n" % (squatter.take("tcp", "127.0.0.1", first), first))
    if request.get("echo"):     # a stand-in for the Samba DC on a candidate of the scenario
        echo(first + 100)
        env.update(TACTEST_SAMBA_DC="ldaps://127.0.0.1:%d" % (first + 100), TACTEST_COLLIDE_DC="1")
    if request.get("no_user_namespaces"):
        portspace._write("/proc/sys/user/max_user_namespaces", "0")
    if request["mode"] == "negative":
        fd, counter = tempfile.mkstemp(prefix="ports-", dir=work)
        os.close(fd)
        env.update({portspace.SPACE: "host: negative control", portspace.COUNTER: counter,
                    portspace.RANGES: ",".join("%d-%d" % r for r in portspace.candidate_ranges())})
    # TMPDIR: the caller removes it, also with the stderr file that a dead relay leaves
    env.update(TACTEST_WORKDIR=work, TMPDIR=request["tmp"], TACTEST_COLLIDE_ROW=json.dumps(request["row"]), TACTEST_COLLIDE_STATUS=request["status"],
               TACTEST_COLLIDE_SQUATTER=squatter_path,
               PYTHONPATH=os.pathsep.join(filter(None, (HERE, request["tree"], env.get("PYTHONPATH")))))   # also with PYTHONSAFEPATH
    argv = [sys.executable, "-m", "pytest", "-p", "collide_plugin", "-p", "no:cacheprovider", "-rA",
            *request["args"], *request["nodes"]]
    with open(request["status"] + ".out", "wb") as out:
        code = scenario(argv, request["tree"], env, out, request["timeout"])
    with open(request["status"], "a") as f, squatter.lock:
        for name, table in (("accepted", squatter.accepted), ("received", squatter.received)):
            for port, n in sorted(table.items()):
                f.write("%s %d %d\n" % (name, port, n))
        f.write("exit %d\n" % code)


if __name__ == "__main__":
    main()
