"""The real ACME name checks, against small local servers. No database."""
from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import socket
import ssl
import threading
from contextlib import contextmanager

import dns.message
import dns.rrset
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from mjolnir.pki.jose import b64encode
from mjolnir.services import validation
from mjolnir.services.validation import Failed

PROOF = "token.thumbprint"


def check(kind: str, name: str = "localhost") -> None:
    asyncio.run(validation.check(kind, name, "token", PROOF))


@contextmanager
def server(answer, context: ssl.SSLContext | None = None):
    """Calls `answer(connection)` for each connection; yields the port."""
    listener = socket.create_server(("127.0.0.1", 0))

    def loop() -> None:
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            try:
                with context.wrap_socket(connection, True) if context else connection as c:
                    answer(c)
            except OSError:
                pass

    threading.Thread(target=loop, daemon=True).start()
    try:
        yield listener.getsockname()[1]
    finally:
        listener.close()


@pytest.fixture
def local(monkeypatch):
    monkeypatch.setattr(validation, "is_blocked", lambda address: address == "::1")


def reply(*responses: bytes):
    seen: list[bytes] = []

    def answer(connection) -> None:
        seen.append(connection.recv(4096))
        connection.sendall(responses[min(len(seen), len(responses)) - 1])

    return answer, seen


OK = b"HTTP/1.1 200 OK\r\n\r\n"


@pytest.mark.parametrize(
    "address",
    ["127.0.0.1", "::1", "169.254.169.254", "fe80::1%eth0", "0.0.0.0", "224.0.0.1",
     "::ffff:127.0.0.1", "::ffff:169.254.169.254"],
)
def test_blocked_addresses(address):
    assert validation.is_blocked(address)


@pytest.mark.parametrize("address", ["10.0.0.1", "192.168.1.5", "fd00::1", "8.8.8.8"])
def test_allowed_addresses(address):
    assert not validation.is_blocked(address)


def test_this_machine_is_off_limits():
    with pytest.raises(Failed, match="not allowed"):
        check("http-01")


def test_http(local, monkeypatch):
    answer, seen = reply(OK + PROOF.encode() + b"\n")
    with server(answer) as port:
        monkeypatch.setattr(validation, "HTTP_PORT", port)
        check("http-01")
    request = seen[0].decode()
    assert request.startswith("GET /.well-known/acme-challenge/token HTTP/1.1\r\n")
    assert "Host: localhost\r\n" in request


@pytest.mark.parametrize(
    ("response", "message"),
    [
        (OK + b"secret internal page", "wrong content"),
        (b"HTTP/1.1 404 Not Found\r\n\r\n", "HTTP 404"),
        (b"garbage\r\n\r\n", "Could not fetch"),
        (b"HTTP/1.1 302 Found\r\nLocation: http://localhost:6379/\r\n\r\n", "not allowed"),
        (b"HTTP/1.1 302 Found\r\nLocation: file:///etc/passwd\r\n\r\n", "not allowed"),
        (b"HTTP/1.1 302 Found\r\nLocation: /again\r\n\r\n", "Too many redirects"),
    ],
)
def test_http_failures(local, monkeypatch, response, message):
    answer, _ = reply(response)
    with server(answer) as port:
        monkeypatch.setattr(validation, "HTTP_PORT", port)
        with pytest.raises(Failed, match=message) as failure:
            check("http-01")
    assert "secret" not in failure.value.detail


def test_http_redirect_is_followed_but_checked_again(monkeypatch):
    # localhost is allowed here, but the address it redirects to is not.
    monkeypatch.setattr(validation, "is_blocked", lambda a: a in ("::1", "169.254.169.254"))
    answer, _ = reply(
        b"HTTP/1.1 301 Moved\r\nLocation: /moved\r\n\r\n", OK + PROOF.encode()
    )
    with server(answer) as port:
        monkeypatch.setattr(validation, "HTTP_PORT", port)
        check("http-01")
    answer, _ = reply(b"HTTP/1.1 301 Moved\r\nLocation: http://169.254.169.254/\r\n\r\n")
    with server(answer) as port:
        monkeypatch.setattr(validation, "HTTP_PORT", port)
        with pytest.raises(Failed, match="not allowed"):
            check("http-01")


def test_slow_servers_are_cut_off(local, monkeypatch):
    stop = threading.Event()

    def drip(connection) -> None:
        connection.recv(4096)
        while not stop.wait(0.05):
            connection.sendall(b"x")

    monkeypatch.setattr(validation, "DEADLINE", 0.5)
    with server(drip) as port:
        monkeypatch.setattr(validation, "HTTP_PORT", port)
        with pytest.raises(Failed, match="Could not fetch"):
            check("http-01")
    stop.set()


def tls_context(tmp_path, *, name="localhost", proof=PROOF, critical=True, alpn="acme-tls/1"):
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.UTC)
    digest = b"\x04\x20" + hashlib.sha256(proof.encode()).digest()
    certificate = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([]))
        .issuer_name(x509.Name([]))
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), True)
        .add_extension(x509.UnrecognizedExtension(validation.ACME_IDENTIFIER, digest), critical)
        .sign(key, hashes.SHA256())
    )
    path = tmp_path / "server"
    path.write_bytes(
        key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        + certificate.public_bytes(Encoding.PEM)
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(path)
    context.set_alpn_protocols([alpn])
    return context


@pytest.mark.parametrize(
    ("bent", "message"),
    [
        ({}, None),
        ({"name": "other"}, "wrong challenge"),
        ({"proof": "other"}, "wrong challenge"),
        ({"critical": False}, "wrong challenge"),
        ({"alpn": "http/1.1"}, "acme-tls/1|handshake"),
    ],
)
def test_tls_alpn(local, monkeypatch, tmp_path, bent, message):
    with server(lambda c: None, tls_context(tmp_path, **bent)) as port:
        monkeypatch.setattr(validation, "HTTPS_PORT", port)
        if message is None:
            check("tls-alpn-01")
        else:
            with pytest.raises(Failed, match=message):
                check("tls-alpn-01")


@pytest.mark.parametrize(
    ("record", "message"),
    [
        (b64encode(hashlib.sha256(PROOF.encode()).digest()), None),
        ("something-else", "wrong value"),
        (None, "no TXT record"),
    ],
)
def test_dns(monkeypatch, record, message):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))

    def loop() -> None:
        data, peer = sock.recvfrom(4096)
        query = dns.message.from_wire(data)
        response = dns.message.make_response(query)
        name = query.question[0].name
        assert name.to_text() == "_acme-challenge.www.example.com."
        if record:
            # Alongside an unrelated value, as happens with example.com + *.example.com.
            response.answer.append(dns.rrset.from_text(name, 1, "IN", "TXT", '"old"', record))
        sock.sendto(response.to_wire(), peer)

    threading.Thread(target=loop, daemon=True).start()
    real = validation._resolver

    def resolver():
        r = real()
        r.nameservers, r.port = ["127.0.0.1"], sock.getsockname()[1]
        return r

    monkeypatch.setattr(validation, "_resolver", resolver)
    if message is None:
        check("dns-01", "www.example.com")
    else:
        with pytest.raises(Failed, match=message):
            check("dns-01", "www.example.com")
    sock.close()
