"""Small DNS proxy for per-client rewrites."""

import ipaddress
import logging
import socket
import socketserver
import struct
import threading

log = logging.getLogger(__name__)
PORT = 5353
UPSTREAM_PORT = 53


def parse_query(packet):
    """Return (domain, qtype, question_bytes), or None for an invalid query."""
    if len(packet) < 12:
        return None
    _, _, qdcount = struct.unpack("!HHH", packet[:6])
    if qdcount != 1:
        return None
    labels = []
    offset = 12
    while offset < len(packet):
        length = packet[offset]
        offset += 1
        if length == 0:
            break
        if length > 63 or offset + length > len(packet):
            return None
        labels.append(packet[offset:offset + length].decode("ascii", errors="ignore"))
        offset += length
    if offset + 4 > len(packet) or not labels:
        return None
    qtype, _ = struct.unpack("!HH", packet[offset:offset + 4])
    return ".".join(labels).lower(), qtype, packet[12:offset + 4]


def rewrite_response(packet, rules):
    """Return a DNS A response for a matching query, or None."""
    query = parse_query(packet)
    if query is None:
        return None
    domain, qtype, question = query
    if qtype != 1:
        return None
    target = next((rule["ip"] for rule in rules
                   if domain == rule["domain"] or domain.endswith("." + rule["domain"])), None)
    if target is None:
        return None
    request_flags = struct.unpack("!H", packet[2:4])[0]
    flags = 0x8400 | (request_flags & 0x0100)
    header = packet[:2] + struct.pack("!HHHHH", flags, 1, 1, 0, 0)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4)
    return header + question + answer + ipaddress.IPv4Address(target).packed


class _UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        response = rewrite_response(packet, self.server.rules(self.client_address[0]))
        if response is None:
            response = self.server.forward(packet)
        if response:
            sock.sendto(response, self.client_address)


class _TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        length = self.request.recv(2)
        if len(length) != 2:
            return
        size = struct.unpack("!H", length)[0]
        packet = self.request.recv(size)
        if len(packet) != size:
            return
        response = rewrite_response(packet, self.server.rules(self.client_address[0]))
        if response is None:
            response = self.server.forward_tcp(packet)
        if response:
            self.request.sendall(struct.pack("!H", len(response)) + response)


class _Server(socketserver.ThreadingMixIn):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler, rules, upstream):
        super().__init__(address, handler)
        self._rules = rules
        self._upstream = upstream

    def rules(self, address):
        return self._rules(address)

    def forward(self, packet):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3)
            try:
                sock.sendto(packet, self._upstream)
                return sock.recv(65535)
            except OSError as err:
                log.warning(f"DNS upstream failed: {err}")
                return None

    def forward_tcp(self, packet):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(3)
            try:
                sock.connect(self._upstream)
                sock.sendall(struct.pack("!H", len(packet)) + packet)
                length = sock.recv(2)
                if len(length) != 2:
                    return None
                size = struct.unpack("!H", length)[0]
                data = b""
                while len(data) < size:
                    chunk = sock.recv(size - len(data))
                    if not chunk:
                        return None
                    data += chunk
                return data
            except OSError as err:
                log.warning(f"DNS upstream failed: {err}")
                return None


class _UDPServer(_Server, socketserver.UDPServer):
    pass


class _TCPServer(_Server, socketserver.TCPServer):
    pass


class DnsProxy:
    """Proxy DNS on gateway:5353 and forward unmatched requests to dnsmasq."""

    def __init__(self, address, rules):
        self.address = address
        self.rules = rules
        self._servers = []
        self._threads = []

    def start(self):
        upstream = ("127.0.0.1", UPSTREAM_PORT)
        for server_class, handler in ((_UDPServer, _UDPHandler), (_TCPServer, _TCPHandler)):
            server = server_class((self.address, PORT), handler, self.rules, upstream)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            server.server_activate()
            thread.start()
            self._servers.append(server)
            self._threads.append(thread)

    def running(self):
        return bool(self._threads) and all(thread.is_alive() for thread in self._threads)

    def stop(self):
        for server, thread in zip(self._servers, self._threads):
            if thread.is_alive():
                server.shutdown()
            server.server_close()
        self._servers.clear()
        self._threads.clear()
