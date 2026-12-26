"""Relay of the test run's network namespace: copies each connection of a listener inside to the same address outside.

usage: relay.py <fd>. fd is a Unix stream socket. Each message on it carries "address port" and one listening
socket; the relay answers "ok". The relay exits when the other end of fd closes (the end of the run).
"""

import os
import signal
import socket
import sys
import threading
import traceback


def shut(*ends):
    for s, how in ends:
        try:
            s.shutdown(how)
        except OSError:
            pass


def pump(src, dst, done):
    try:
        while data := src.recv(65536):
            try:
                dst.sendall(data)
            except OSError:     # the other direction can still have data from dst: it drains it
                shut((src, socket.SHUT_RD), (dst, socket.SHUT_WR))
                break
        else:
            shut((dst, socket.SHUT_WR))
    except OSError:     # the read from src failed: nothing can reach src, so the other direction ends too
        shut((src, socket.SHUT_RDWR), (dst, socket.SHUT_RDWR))
    with done[0]:
        done[1] -= 1
        if done[1] == 0:
            src.close()
            dst.close()


def serve(listener, address, port):
    try:
        accept(listener, address, port)
    except BaseException:   # for example no thread for a connection: a relay without its accept loop hangs the clients
        try:
            sys.stderr.write("relay: the accept loop of %s:%d ended:\n%s" % (address, port, traceback.format_exc()))
        finally:
            os._exit(1)


def accept(listener, address, port):
    while True:
        try:
            conn, _ = listener.accept()
        except OSError as e:
            sys.stderr.write("relay: accept() on %s:%d: %s\n" % (address, port, e))
            os._exit(1)
        try:    # in the accept loop: a slow connect to the DC delays the next client (a stated limit)
            out = socket.create_connection((address, port), timeout=10)
        except OSError as e:
            sys.stderr.write("relay: connect() to %s:%d: %s\n" % (address, port, e))
            conn.close()
            continue
        out.settimeout(None)
        done = [threading.Lock(), 2]
        for a, b in ((conn, out), (out, conn)):
            threading.Thread(target=pump, args=(a, b, done), daemon=True).start()


def main():
    signal.signal(signal.SIGINT, signal.SIG_IGN)    # a ^C of the run: the run ends the relay
    control = socket.socket(fileno=int(sys.argv[1]))
    while True:
        msg, fds, _, _ = socket.recv_fds(control, 1024, 1)
        if not msg and not fds:
            os._exit(0)
        address, port = msg.decode().split()
        if len(fds) != 1:
            sys.stderr.write("relay: %d descriptors for %s:%s\n" % (len(fds), address, port))
            os._exit(1)
        listener = socket.socket(fileno=fds[0])
        threading.Thread(target=serve, args=(listener, address, int(port)), daemon=True).start()
        control.sendall(b"ok\n")


if __name__ == "__main__":
    main()
