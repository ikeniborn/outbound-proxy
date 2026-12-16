"""Read-only, in-memory measurements for the management panel."""

import base64
import re
import socket
import ssl
import subprocess
import sys
import threading
from time import monotonic

from .store import OperationError, parse_uri

INTERVAL = 3600
TIMEOUT = 5


def ping(host):
    binary = "/bin/ping"
    if sys.platform == "darwin":
        binary = "/sbin/ping6" if ":" in host else "/sbin/ping"
    try:
        result = subprocess.run([binary, "-n", "-c", "1", host], env={"LC_ALL": "C"},
                                capture_output=True, timeout=3)
    except subprocess.TimeoutExpired:
        return "timeout"
    except OSError:
        return None
    match = re.search(rb"time=([0-9]+(?:\.[0-9]+)?) ms", result.stdout)
    return float(match[1]) if match and result.returncode == 0 else None


def elapsed(start):
    return round((monotonic() - start) * 1000, 3)


def connect(tls, user, password):
    # Use the same destination as the existing forwarding check.
    token = base64.b64encode(f"{user}:{password}".encode())
    request = (b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n"
               b"Proxy-Authorization: Basic " + token + b"\r\n\r\n")
    start = monotonic()
    tls.sendall(request)
    response = bytearray()
    while len(response) < 16384:
        remaining = TIMEOUT - (monotonic() - start)
        if remaining <= 0:
            raise TimeoutError
        tls.settimeout(remaining)
        chunk = tls.recv(4096)
        if not chunk:
            break
        response.extend(chunk)
        if b"\r\n\r\n" in response:
            if re.match(rb"HTTP/1\.[01] 2[0-9]{2}[ \r]", response):
                return elapsed(start)
            break
    return "failed"


def dial(host, port):
    # Resolve before timing. A failed address must not inflate a successful TCP handshake.
    addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    last_error = OSError("No TCP address")
    for *_, address in addresses:
        start = monotonic()
        try:
            sock = socket.create_connection(address[:2], timeout=TIMEOUT)
        except OSError as error:
            last_error = error
        else:
            return sock, elapsed(start)
    raise last_error


def measure(uri, ca):
    host, port, user, password = parse_uri(uri)
    tcp = tunnel = "failed"
    peer = host
    try:
        sock, tcp = dial(host, port)
        with sock:
            peer = sock.getpeername()[0]
            context = ssl.create_default_context(cafile=ca)
            with context.wrap_socket(sock, server_hostname=host) as tls:
                tunnel = connect(tls, user, password)
    except (socket.timeout, TimeoutError):
        if tcp == "failed":
            tcp = "timeout"
        else:
            tunnel = "timeout"
    except (OSError, ValueError):
        pass
    return {"tcp": tcp, "connect": tunnel, "icmp": ping(peer)}


class Monitor:
    def __init__(self, ops):
        self.ops = ops
        self.stop = threading.Event()
        self.wake = threading.Event()
        self.requested = set()
        self.lock = threading.Lock()
        self.results = {}

    def catalog(self):
        with self.ops.exclusive():
            return self.ops.get_state()["upstreams"]

    def request(self, name):
        names = {item["name"] for item in self.catalog()}
        if name is not None:
            if name not in names:
                raise OperationError("Unknown upstream name")
            names = {name}
        with self.lock:
            self.requested.update(names)
            self.wake.set()

    def snapshot(self):
        rows = []
        for item in self.catalog():
            host, port, _, _ = parse_uri(item["uri"])
            with self.lock:
                result = self.results.get((item["name"], item["uri"]))
                checking = item["name"] in self.requested
            rows.append({"name": item["name"], "host": host, "port": port,
                         "checking": checking, "health": result[1] if result else None})
        return rows

    def check_due(self, requested=None):
        entries = [(item["name"], item["uri"]) for item in self.catalog()]
        with self.lock:
            self.results = {key: self.results[key] for key in entries if key in self.results}
        for key in entries:
            if self.stop.is_set():
                return
            now = monotonic()
            due = self.results[key][0] if key in self.results else now
            if requested:
                if key[0] not in requested:
                    continue
            elif now < due:
                continue
            result = measure(key[1], self.ops.native.host.ca)
            with self.lock:
                self.results[key] = (due if now < due else now + INTERVAL, result)

    def run(self):
        while not self.stop.is_set():
            with self.lock:
                self.wake.clear()
                requested = self.requested.copy()
            try:
                self.check_due(requested)
            except (OperationError, OSError, ValueError):
                # The catalog can be unavailable during recovery.
                pass
            finally:
                with self.lock:
                    self.requested.difference_update(requested)
            self.wake.wait(10)
