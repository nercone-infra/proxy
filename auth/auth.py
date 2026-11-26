"""Authentication server for the nginx mail proxy (ngx_mail_auth_http_module).

nginx asks this server, listening on the loopback interface of the proxy,
whether a client may log in and which backend it is proxied to. Passwords
are checked by the Dovecot authentication service of the mail server,
reached over Conet (conet-agent client tunnel, TLS with Conet certificates).

nginx selects the backend with the request header X-Conet-Service
(auth_http_header in the nginx configuration):

    mx          inbound SMTP, no authentication
    submission  SMTP submission
    imap        IMAP
    pop3        POP3
"""

import base64
import ipaddress
import os
import socket
import sys
import threading
import time
from dataclasses import dataclass, field
from email.message import Message
from enum import Enum
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import BinaryIO, ClassVar, Dict, List, Optional, Tuple, Union
from urllib.parse import unquote

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


class Service(Enum):
    MX = "mx"
    SUBMISSION = "submission"
    IMAP = "imap"
    POP3 = "pop3"

    @property
    def dovecot(self) -> str:
        """The service name reported to Dovecot."""
        return "smtp" if self in (Service.MX, Service.SUBMISSION) else self.value

    @property
    def smtp(self) -> bool:
        return self in (Service.MX, Service.SUBMISSION)


class Status(Enum):
    OK = "OK"
    INVALID = "Invalid login or password"
    LIMITED = "Too many failed attempts, try again later"
    UNAVAILABLE = "Temporary server problem, try again later"


@dataclass(frozen=True)
class Backend:
    host: str
    port: int

    @classmethod
    def from_env(cls, service: Service, port: int) -> "Backend":
        prefix = service.value.upper()
        return cls(os.environ.get(f"{prefix}_HOST", "127.0.0.1"), int(os.environ.get(f"{prefix}_PORT", str(port))))


@dataclass(frozen=True)
class Request:
    service: Service
    method: str
    user: str
    password: str
    attempt: int
    client: IPAddress

    @classmethod
    def from_headers(cls, headers: Message) -> "Request":
        """Parses the request of nginx. Auth-User and Auth-Pass are URL-encoded."""
        return cls(
            Service(headers.get("X-Conet-Service", "")),
            headers.get("Auth-Method", ""),
            unquote(headers.get("Auth-User", "")),
            unquote(headers.get("Auth-Pass", "")),
            int(headers.get("Auth-Login-Attempt", "1")),
            ipaddress.ip_address(headers.get("Client-IP", "")),
        )


@dataclass(frozen=True)
class Verifier:
    """Client of the Dovecot authentication protocol (version 1)."""

    host: str
    port: int
    timeout: float

    VERSION: ClassVar[Tuple[int, int]] = (1, 2)
    LIMIT: ClassVar[int] = 16384

    @classmethod
    def from_env(cls) -> "Verifier":
        return cls(
            os.environ.get("DOVECOT_AUTH_HOST", "127.0.0.1"),
            int(os.environ.get("DOVECOT_AUTH_PORT", "12345")),
            float(os.environ.get("DOVECOT_AUTH_TIMEOUT", "30")),
        )

    def verify(self, request: Request) -> Status:
        if not request.user or not request.password:
            return Status.INVALID
        for value in (request.user, request.password):
            if any(character in value for character in "\0\t\n\r"):
                return Status.INVALID
        response = base64.b64encode(b"\0" + request.user.encode() + b"\0" + request.password.encode()).decode()
        try:
            with socket.create_connection((self.host, self.port), timeout=self.timeout) as connection, connection.makefile("rwb") as stream:
                stream.write(f"VERSION\t{self.VERSION[0]}\t{self.VERSION[1]}\nCPID\t{os.getpid()}\n".encode())
                stream.flush()
                if not self.handshake(stream):
                    return Status.UNAVAILABLE
                stream.write(f"AUTH\t1\tPLAIN\tservice={request.service.dovecot}\tsecured\trip={request.client}\tresp={response}\n".encode())
                stream.flush()
                return self.result(self.read(stream))
        except OSError:
            return Status.UNAVAILABLE

    def read(self, stream: BinaryIO) -> Optional[List[str]]:
        line = stream.readline(self.LIMIT + 1)
        if not line.endswith(b"\n"):
            return None
        return line[:-1].decode(errors="replace").split("\t")

    def handshake(self, stream: BinaryIO) -> bool:
        version = False
        plain = False
        while True:
            fields = self.read(stream)
            if fields is None:
                return False
            if fields[0] == "VERSION":
                # Only the major version must match; minor versions are compatible.
                version = len(fields) >= 2 and fields[1] == str(self.VERSION[0])
            elif fields[0] == "MECH":
                plain = plain or (len(fields) >= 2 and fields[1] == "PLAIN")
            elif fields[0] == "DONE":
                return version and plain

    def result(self, fields: Optional[List[str]]) -> Status:
        if fields is None or len(fields) < 2 or fields[1] != "1":
            return Status.UNAVAILABLE
        if fields[0] == "OK":
            return Status.OK
        if fields[0] == "FAIL":
            return Status.UNAVAILABLE if "code=temp_fail" in fields[2:] else Status.INVALID
        return Status.UNAVAILABLE


@dataclass
class Client:
    start: float
    failures: int = 0
    active: int = 0


@dataclass
class Limiter:
    """Limits failed logins and concurrent checks per client network."""

    failures: int
    window: float
    concurrency: int
    ipv4_prefix: int
    ipv6_prefix: int
    clients: Dict[IPNetwork, Client] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)

    @classmethod
    def from_env(cls) -> "Limiter":
        return cls(
            int(os.environ.get("LIMIT_FAILURES", "10")),
            float(os.environ.get("LIMIT_WINDOW", "600")),
            int(os.environ.get("LIMIT_CONCURRENCY", "4")),
            int(os.environ.get("LIMIT_IPV4_PREFIX", "32")),
            int(os.environ.get("LIMIT_IPV6_PREFIX", "64")),
        )

    # Tor (HiddenServiceExportCircuitID haproxy) gives every circuit an
    # address in this /64, so onion clients are limited per circuit.
    TOR: ClassVar[ipaddress.IPv6Network] = ipaddress.IPv6Network("fc00:dead:beef:4dad::/64")

    def network(self, address: IPAddress) -> IPNetwork:
        if address.version == 6 and address in self.TOR:
            return ipaddress.ip_network((address, 128))
        return ipaddress.ip_network((address, self.ipv4_prefix if address.version == 4 else self.ipv6_prefix), strict=False)

    def acquire(self, address: IPAddress) -> bool:
        network = self.network(address)
        now = time.monotonic()
        with self.lock:
            self.expire(now)
            client = self.clients.get(network)
            if client is None or now - client.start >= self.window:
                client = Client(now, active=client.active if client is not None else 0)
                self.clients.pop(network, None)
                self.clients[network] = client
            if client.failures >= self.failures or client.active >= self.concurrency:
                return False
            client.active += 1
            return True

    def release(self, address: IPAddress, status: Status) -> None:
        with self.lock:
            client = self.clients[self.network(address)]
            client.active -= 1
            if status is Status.INVALID:
                client.failures += 1

    def expire(self, now: float) -> None:
        # Clients are kept in insertion order of their window start.
        while self.clients:
            network, client = next(iter(self.clients.items()))
            if client.active or now - client.start < self.window:
                return
            del self.clients[network]


@dataclass(frozen=True)
class Response:
    status: Status
    backend: Optional[Backend] = None
    wait: Optional[int] = None
    error_code: Optional[str] = None

    def headers(self) -> List[Tuple[str, str]]:
        headers = [("Auth-Status", self.status.value)]
        if self.backend is not None:
            headers.append(("Auth-Server", self.backend.host))
            headers.append(("Auth-Port", str(self.backend.port)))
        if self.wait is not None:
            headers.append(("Auth-Wait", str(self.wait)))
        if self.error_code is not None:
            headers.append(("Auth-Error-Code", self.error_code))
        return headers


@dataclass(frozen=True)
class Authenticator:
    verifier: Verifier
    limiter: Limiter
    backends: Dict[Service, Backend]
    max_attempts: int
    wait: int

    @classmethod
    def from_env(cls) -> "Authenticator":
        return cls(
            Verifier.from_env(),
            Limiter.from_env(),
            {
                Service.MX: Backend.from_env(Service.MX, 10025),
                Service.SUBMISSION: Backend.from_env(Service.SUBMISSION, 10587),
                Service.IMAP: Backend.from_env(Service.IMAP, 10143),
                Service.POP3: Backend.from_env(Service.POP3, 10110),
            },
            int(os.environ.get("MAX_ATTEMPTS", "5")),
            int(os.environ.get("AUTH_WAIT", "3")),
        )

    def authenticate(self, request: Request) -> Response:
        backend = self.backends[request.service]
        if request.service is Service.MX:
            # Inbound mail needs no login; the mail server decides what it accepts.
            return Response(Status.OK, backend=backend) if request.method == "none" else Response(Status.INVALID)
        if request.method == "none":
            return Response(Status.INVALID)
        if not self.limiter.acquire(request.client):
            return Response(Status.LIMITED, error_code=self.error_code(request.service, Status.LIMITED))
        status = Status.UNAVAILABLE
        try:
            status = self.verifier.verify(request)
        finally:
            self.limiter.release(request.client, status)
        if status is Status.OK:
            return Response(status, backend=backend)
        error_code = self.error_code(request.service, status)
        if request.attempt >= self.max_attempts:
            return Response(status, error_code=error_code)
        return Response(status, wait=self.wait, error_code=error_code)

    @staticmethod
    def error_code(service: Service, status: Status) -> Optional[str]:
        """SMTP reply codes (RFC 5321, RFC 3463); other protocols use the defaults of nginx."""
        if not service.smtp:
            return None
        if status is Status.UNAVAILABLE:
            return "451 4.3.0"
        if status is Status.LIMITED:
            return "454 4.7.0"
        if status is Status.INVALID:
            return "535 5.7.8"
        return None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "conet-mail-auth"
    sys_version = ""
    authenticator: ClassVar[Authenticator]

    def do_GET(self) -> None:
        if self.path != "/auth":
            self.send_error(404)
            return
        try:
            response = self.authenticator.authenticate(Request.from_headers(self.headers))
        except (KeyError, ValueError):
            response = Response(Status.INVALID)
        self.send_response(200)
        for name, value in response.headers():
            self.send_header(name, value)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        pass


class Server(ThreadingHTTPServer):
    daemon_threads = True

    @classmethod
    def from_env(cls) -> "Server":
        return cls((os.environ.get("LISTEN_HOST", "127.0.0.1"), int(os.environ.get("LISTEN_PORT", "9000"))), Handler)

    @staticmethod
    def main() -> None:
        Handler.authenticator = Authenticator.from_env()
        server = Server.from_env()
        print(f"auth: listening on {server.server_address[0]}:{server.server_address[1]}", file=sys.stderr, flush=True)
        server.serve_forever()


if __name__ == "__main__":
    Server.main()
