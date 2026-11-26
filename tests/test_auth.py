"""The mail authentication server against the nginx auth_http protocol
(https://nginx.org/en/docs/mail/ngx_mail_auth_http_module.html) and the
Dovecot authentication protocol (version 1)."""

import base64
import http.client
import importlib.util
import ipaddress
import socketserver
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

import pytest

SPEC = importlib.util.spec_from_file_location("auth", Path(__file__).resolve().parent.parent / "auth" / "auth.py")
auth = importlib.util.module_from_spec(SPEC)
sys.modules["auth"] = auth
SPEC.loader.exec_module(auth)

HANDSHAKE = ["VERSION\t1\t3", "MECH\tPLAIN\tplaintext", "MECH\tLOGIN\tplaintext", "SPID\t1", "CUID\t1", "COOKIE\t" + "0" * 32, "DONE"]


@dataclass
class Dovecot:
    handshake: List[str] = field(default_factory=lambda: list(HANDSHAKE))
    reply: str = "OK\t{id}\tuser=user@example.org"
    received: List[List[str]] = field(default_factory=list)


class DovecotHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        dovecot: Dovecot = self.server.dovecot  # type: ignore[attr-defined]
        self.wfile.write("".join(f"{line}\n" for line in dovecot.handshake).encode())
        for raw in self.rfile:
            fields = raw.decode().rstrip("\n").split("\t")
            dovecot.received.append(fields)
            if fields[0] == "AUTH":
                self.wfile.write(f"{dovecot.reply.format(id=fields[1])}\n".encode())
                return


class DovecotServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


@pytest.fixture
def dovecot():
    state = Dovecot()
    server = DovecotServer(("127.0.0.1", 0), DovecotHandler)
    server.dovecot = state  # type: ignore[attr-defined]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield state, server.server_address[1]
    server.shutdown()
    server.server_close()


@pytest.fixture
def authenticator(dovecot):
    _, port = dovecot
    return auth.Authenticator(
        auth.Verifier("127.0.0.1", port, 5),
        auth.Limiter(3, 600, 4, 32, 64),
        {
            auth.Service.MX: auth.Backend("127.0.0.1", 10025),
            auth.Service.SUBMISSION: auth.Backend("127.0.0.1", 10587),
            auth.Service.IMAP: auth.Backend("127.0.0.1", 10143),
            auth.Service.POP3: auth.Backend("127.0.0.1", 10110),
        },
        5,
        3,
    )


@pytest.fixture
def server(authenticator):
    auth.Handler.authenticator = authenticator
    instance = auth.Server(("127.0.0.1", 0), auth.Handler)
    threading.Thread(target=instance.serve_forever, daemon=True).start()
    yield instance.server_address[1]
    instance.shutdown()
    instance.server_close()


def ask(port: int, headers: Dict[str, str], path: str = "/auth"):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    connection.request("GET", path, headers=headers)
    response = connection.getresponse()
    response.read()
    connection.close()
    return response


def nginx(service: str, user: str = "user%40example.org", password: str = "secret", method: str = "plain", attempt: int = 1, client: str = "192.0.2.10") -> Dict[str, str]:
    # Headers as sent by nginx; Auth-User and Auth-Pass are URL-encoded.
    return {
        "Host": "localhost",
        "Auth-Method": method,
        "Auth-User": user,
        "Auth-Pass": password,
        "Auth-Protocol": "smtp" if service in ("mx", "submission") else service,
        "Auth-Login-Attempt": str(attempt),
        "Client-IP": client,
        "X-Conet-Service": service,
    }


@pytest.mark.parametrize("service,port", [("submission", 10587), ("imap", 10143), ("pop3", 10110)])
def test_valid_login_selects_backend(server, service, port):
    response = ask(server, nginx(service))
    assert response.status == 200
    assert response.getheader("Auth-Status") == "OK"
    assert response.getheader("Auth-Server") == "127.0.0.1"
    assert response.getheader("Auth-Port") == str(port)


def test_credentials_reach_dovecot_decoded(server, dovecot):
    state, _ = dovecot
    ask(server, nginx("imap", user="user%40example.org", password="p%25ss%20word"))
    request = next(fields for fields in state.received if fields[0] == "AUTH")
    assert request[2] == "PLAIN"
    assert "service=imap" in request
    assert "secured" in request
    assert "rip=192.0.2.10" in request
    response = next(value for value in request if value.startswith("resp="))[5:]
    assert base64.b64decode(response) == b"\0user@example.org\0p%ss word"


def test_client_sends_version_first(server, dovecot):
    state, _ = dovecot
    ask(server, nginx("imap"))
    assert state.received[0][:2] == ["VERSION", "1"]
    assert state.received[1][0] == "CPID"


def test_submission_is_reported_as_smtp(server, dovecot):
    state, _ = dovecot
    ask(server, nginx("submission"))
    assert "service=smtp" in next(fields for fields in state.received if fields[0] == "AUTH")


def test_mx_needs_no_login(server, dovecot):
    state, _ = dovecot
    response = ask(server, nginx("mx", user="", password="", method="none"))
    assert response.getheader("Auth-Status") == "OK"
    assert response.getheader("Auth-Port") == "10025"
    assert not state.received


def test_mx_rejects_login_methods(server):
    assert ask(server, nginx("mx", method="plain")).getheader("Auth-Status") != "OK"


@pytest.mark.parametrize("service", ["submission", "imap", "pop3"])
def test_other_services_require_login(server, service):
    assert ask(server, nginx(service, user="", password="", method="none")).getheader("Auth-Status") != "OK"


def test_invalid_password(server, dovecot):
    state, _ = dovecot
    state.reply = "FAIL\t{id}\tuser=user@example.org"
    response = ask(server, nginx("imap"))
    assert response.getheader("Auth-Status") == auth.Status.INVALID.value
    assert response.getheader("Auth-Wait") == "3"
    assert response.getheader("Auth-Server") is None


def test_smtp_failure_has_reply_code(server, dovecot):
    state, _ = dovecot
    state.reply = "FAIL\t{id}"
    assert ask(server, nginx("submission")).getheader("Auth-Error-Code") == "535 5.7.8"


def test_temporary_failure(server, dovecot):
    state, _ = dovecot
    state.reply = "FAIL\t{id}\tcode=temp_fail"
    response = ask(server, nginx("submission"))
    assert response.getheader("Auth-Status") == auth.Status.UNAVAILABLE.value
    assert response.getheader("Auth-Error-Code") == "451 4.3.0"


def test_last_attempt_has_no_wait(server, dovecot):
    state, _ = dovecot
    state.reply = "FAIL\t{id}"
    # Without Auth-Wait nginx closes the connection.
    assert ask(server, nginx("imap", attempt=5)).getheader("Auth-Wait") is None


def test_rate_limit_after_failures(server, dovecot):
    state, _ = dovecot
    state.reply = "FAIL\t{id}"
    for _ in range(3):
        ask(server, nginx("imap"))
    state.reply = "OK\t{id}"
    response = ask(server, nginx("imap"))
    assert response.getheader("Auth-Status") == auth.Status.LIMITED.value
    assert ask(server, nginx("imap", client="192.0.2.11")).getheader("Auth-Status") == "OK"


def test_dovecot_without_plain(server, dovecot):
    state, _ = dovecot
    state.handshake = [line for line in HANDSHAKE if not line.startswith("MECH\tPLAIN")]
    assert ask(server, nginx("imap")).getheader("Auth-Status") == auth.Status.UNAVAILABLE.value


def test_dovecot_other_major_version(server, dovecot):
    state, _ = dovecot
    state.handshake = ["VERSION\t2\t0"] + HANDSHAKE[1:]
    assert ask(server, nginx("imap")).getheader("Auth-Status") == auth.Status.UNAVAILABLE.value


def test_dovecot_unreachable(authenticator):
    unreachable = auth.Authenticator(auth.Verifier("127.0.0.1", 1, 1), authenticator.limiter, authenticator.backends, 5, 3)
    request = auth.Request(auth.Service.IMAP, "plain", "user@example.org", "secret", 1, ipaddress.ip_address("192.0.2.10"))
    assert unreachable.authenticate(request).status is auth.Status.UNAVAILABLE


@pytest.mark.parametrize("user,password", [("user%00x", "secret"), ("user", "se%09cret"), ("user%0A", "secret")])
def test_control_characters_are_rejected(server, dovecot, user, password):
    state, _ = dovecot
    assert ask(server, nginx("imap", user=user, password=password)).getheader("Auth-Status") == auth.Status.INVALID.value
    assert not state.received


@pytest.mark.parametrize("headers", [
    {"Host": "localhost"},
    {**nginx("imap"), "X-Conet-Service": "smtp"},
    {**nginx("imap"), "Client-IP": "not-an-address"},
    {**nginx("imap"), "Auth-Login-Attempt": "x"},
])
def test_malformed_requests_are_rejected(server, headers):
    response = ask(server, headers)
    assert response.status == 200
    assert response.getheader("Auth-Status") == auth.Status.INVALID.value


def test_other_paths(server):
    assert ask(server, nginx("imap"), path="/").status == 404


def test_tor_circuits_are_limited_separately(server, dovecot):
    # Tor sends every circuit as a different address in fc00:dead:beef:4dad::/64.
    state, _ = dovecot
    state.reply = "FAIL\t{id}"
    for _ in range(3):
        ask(server, nginx("imap", client="fc00:dead:beef:4dad::1"))
    state.reply = "OK\t{id}"
    assert ask(server, nginx("imap", client="fc00:dead:beef:4dad::1")).getheader("Auth-Status") == auth.Status.LIMITED.value
    assert ask(server, nginx("imap", client="fc00:dead:beef:4dad::2")).getheader("Auth-Status") == "OK"


def test_other_ipv6_clients_are_limited_per_64(server, dovecot):
    state, _ = dovecot
    state.reply = "FAIL\t{id}"
    for _ in range(3):
        ask(server, nginx("imap", client="2001:db8:1:2::1"))
    state.reply = "OK\t{id}"
    assert ask(server, nginx("imap", client="2001:db8:1:2::2")).getheader("Auth-Status") == auth.Status.LIMITED.value
