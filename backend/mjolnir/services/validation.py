"""ACME challenge checks: does the client control this name?

These connect to hosts the client picks, so they only ever use ports 80, 443 and 53, never
this machine or link-local addresses (cloud metadata), and never report what a server said.
Private addresses are allowed: that is where a private CA's clients live.
"""
from __future__ import annotations

import asyncio
import hashlib
import http.client
import ipaddress
import socket
import ssl
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from urllib.parse import SplitResult, urljoin, urlsplit

import dns.asyncresolver
import dns.exception
import dns.resolver
from cryptography import x509

from mjolnir.config import settings
from mjolnir.pki.jose import b64encode

HTTP_PORT, HTTPS_PORT = 80, 443
TIMEOUT = 5.0
MAX_REDIRECTS = 10
# Whole time one connection may take, however slowly the other side answers.
DEADLINE = 15.0
ACME_IDENTIFIER = x509.ObjectIdentifier("1.3.6.1.5.5.7.1.31")

# Separate from the threads that load and use CA keys, so slow hosts can't hold those up.
_pool = ThreadPoolExecutor(16, thread_name_prefix="acme-check")


class Failed(Exception):
    """The check did not pass. `kind` is the ACME error type."""

    def __init__(self, kind: str, detail: str) -> None:
        super().__init__(detail)
        self.kind, self.detail = kind, detail


def is_blocked(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%")[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified


def _connect(host: str, port: int) -> socket.socket:
    try:
        found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:
        raise Failed("dns", f"Could not resolve {host}") from exc
    # Connecting to the checked address, not the name, leaves no room for DNS rebinding.
    addresses = [a[4][0] for a in found if not is_blocked(a[4][0])]
    if not addresses:
        raise Failed("dns", f"{host} only has addresses that are not allowed")
    for address in addresses[:4]:
        try:
            return socket.create_connection((address, port), timeout=TIMEOUT)
        except OSError:
            continue
    raise Failed("connection", f"Could not connect to {host} on port {port}")


@contextmanager
def _deadline(sock: socket.socket) -> Iterator[None]:
    def stop() -> None:
        try:
            socket.socket.shutdown(sock, socket.SHUT_RDWR)
        except OSError:
            pass  # already closed

    timer = threading.Timer(DEADLINE, stop)
    timer.daemon = True
    timer.start()
    try:
        yield
    finally:
        timer.cancel()


def _tls(sock: socket.socket, name: str, alpn: list[str] | None = None) -> ssl.SSLSocket:
    # The certificate is not checked: the client is only now asking for a trusted one.
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    if alpn:
        context.set_alpn_protocols(alpn)
    wrapped = context.wrap_socket(sock, server_hostname=name, do_handshake_on_connect=False)
    try:
        with _deadline(wrapped):
            wrapped.do_handshake()
    except BaseException:
        wrapped.close()
        raise
    return wrapped


def _get(sock: socket.socket, parts: SplitResult) -> tuple[int, str, bytes]:
    connection = http.client.HTTPConnection(parts.hostname, timeout=TIMEOUT)
    connection.sock = sock
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    connection.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)
    connection.putheader("Host", parts.netloc.rpartition("@")[2])
    connection.putheader("User-Agent", "mjolnir-acme")
    connection.putheader("Connection", "close")
    connection.endheaders()
    response = connection.getresponse()
    return response.status, response.getheader("Location", ""), response.read(1024)


def _http_01(name: str, token: str, key_authorization: str) -> None:
    host = f"[{name}]" if ":" in name else name
    url = f"http://{host}/.well-known/acme-challenge/{token}"
    for _ in range(MAX_REDIRECTS + 1):
        parts = urlsplit(url)
        try:
            port_ok = parts.port in (None, {"http": 80, "https": 443}.get(parts.scheme))
        except ValueError:
            port_ok = False
        if parts.scheme not in ("http", "https") or not parts.hostname or not port_ok:
            raise Failed("connection", "Redirected somewhere that is not allowed")
        secure = parts.scheme == "https"
        port = HTTPS_PORT if secure else HTTP_PORT
        sock = _connect(parts.hostname, port)
        try:
            if secure:
                sock = _tls(sock, parts.hostname)
            with _deadline(sock):
                status, location, body = _get(sock, parts)
            if status in (301, 302, 303, 307, 308):
                url = urljoin(url, location)
                continue
            if status != 200:
                raise Failed("unauthorized", f"{name} answered with HTTP {status}")
        except (OSError, http.client.HTTPException, ValueError) as exc:
            raise Failed("connection", f"Could not fetch the challenge from {name}") from exc
        finally:
            sock.close()
        if body.rstrip() != key_authorization.encode():
            raise Failed("unauthorized", f"{name} answered with the wrong content")
        return
    raise Failed("connection", "Too many redirects")


def _tls_alpn_01(name: str, key_authorization: str) -> None:
    try:
        ip = ipaddress.ip_address(name)
        server_name, expected = ip.reverse_pointer, x509.IPAddress(ip)
    except ValueError:
        server_name, expected = name, x509.DNSName(name)
    sock = _connect(name, HTTPS_PORT)
    try:
        sock = _tls(sock, server_name, ["acme-tls/1"])
        protocol, der = sock.selected_alpn_protocol(), sock.getpeercert(binary_form=True)
    except (OSError, ValueError) as exc:
        raise Failed("tls", f"The TLS handshake with {name} failed") from exc
    finally:
        sock.close()
    if protocol != "acme-tls/1" or not der:
        raise Failed("unauthorized", f"{name} does not answer acme-tls/1")
    try:
        extensions = x509.load_der_x509_certificate(der).extensions
        names = list(extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
        proof = extensions.get_extension_for_oid(ACME_IDENTIFIER)
    except (ValueError, x509.ExtensionNotFound, x509.DuplicateExtension) as exc:
        raise Failed("unauthorized", f"{name} sent an unusable challenge certificate") from exc
    digest = b"\x04\x20" + hashlib.sha256(key_authorization.encode()).digest()
    if names != [expected] or not proof.critical or proof.value.public_bytes() != digest:
        raise Failed("unauthorized", f"{name} sent the wrong challenge certificate")


def _resolver() -> dns.asyncresolver.Resolver:
    servers = [s.strip() for s in settings.dns_resolvers.split(",") if s.strip()]
    resolver = dns.asyncresolver.Resolver(configure=not servers)
    if servers:
        resolver.nameservers = servers
    resolver.lifetime = TIMEOUT * 2
    return resolver


async def _dns_01(name: str, key_authorization: str) -> None:
    expected = b64encode(hashlib.sha256(key_authorization.encode()).digest()).encode()
    record = f"_acme-challenge.{name}"
    try:
        answer = await _resolver().resolve(f"{record}.", "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer) as exc:
        raise Failed("unauthorized", f"There is no TXT record at {record}") from exc
    except (dns.exception.DNSException, OSError) as exc:
        raise Failed("dns", f"Could not look up {record}") from exc
    if not any(b"".join(r.strings) == expected for r in answer):
        raise Failed("unauthorized", f"The TXT record at {record} has the wrong value")


async def check(challenge: str, name: str, token: str, key_authorization: str) -> None:
    """Run one check; raises `Failed`. `name` never carries a wildcard prefix."""
    loop = asyncio.get_running_loop()
    if challenge == "http-01":
        await loop.run_in_executor(_pool, _http_01, name, token, key_authorization)
    elif challenge == "tls-alpn-01":
        await loop.run_in_executor(_pool, _tls_alpn_01, name, key_authorization)
    elif challenge == "dns-01":
        await _dns_01(name, key_authorization)
    else:
        raise Failed("malformed", "Unknown challenge type")
