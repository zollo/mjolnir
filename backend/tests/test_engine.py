"""The engine on its own: templates, signing, key files. No database."""
from __future__ import annotations

import stat

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding
from pydantic import ValidationError

from mjolnir.pki import issue as pki
from mjolnir.pki.algorithms import ALGORITHMS, UnsupportedKey, identify
from mjolnir.pki.keys import FileKeyProvider, KeyUnavailable
from mjolnir.pki.templates import Refused, TemplateSpec
from tests.helpers import make_csr


def spec(**rules) -> TemplateSpec:
    return TemplateSpec(**{"extended_key_usage": ["server_auth"], **rules})


def names(rules: dict, *requested: str, cn: str | None = None) -> list[str]:
    return pki.check_request(make_csr(*requested, cn=cn), spec(**rules), None).names.display()


@pytest.mark.parametrize("name", ALGORITHMS)
def test_identify_every_algorithm(name):
    assert identify(ALGORITHMS[name].generate().public_key()).name == name


def test_weak_rsa_is_not_supported():
    with pytest.raises(UnsupportedKey):
        identify(rsa.generate_private_key(65537, 1024).public_key())


@pytest.mark.parametrize(
    ("rules", "requested"),
    [
        ({"dns_domains": ["example.com"]}, "example.com"),
        ({"dns_domains": ["example.com"]}, "a.b.example.com"),
        ({"dns_domains": ["Example.com"]}, "WWW.EXAMPLE.COM"),
        ({"dns_domains": ["example.com"], "allow_wildcards": True}, "*.example.com"),
        ({"dns_domains": ["*"]}, "anything.internal"),
        ({"ip_ranges": ["10.0.0.0/8"]}, "10.1.2.3"),
        ({"ip_ranges": ["fd00::/8"]}, "fd00::1"),
        ({"email_domains": ["example.com"]}, "joe@example.com"),
        ({"uri_prefixes": ["spiffe://prod/"]}, "spiffe://prod/web"),
    ],
)
def test_allowed_names(rules, requested):
    assert [n.lower() for n in names(rules, requested)] == [requested.lower()]


@pytest.mark.parametrize(
    ("rules", "requested"),
    [
        ({}, "example.com"),
        ({"dns_domains": ["example.com"]}, "evilexample.com"),
        ({"dns_domains": ["example.com"]}, "example.com.evil.net"),
        ({"dns_domains": ["example.com"]}, "*.example.com"),
        ({"dns_domains": ["example.com"], "allow_subdomains": False}, "www.example.com"),
        (
            {"dns_domains": ["example.com"], "allow_subdomains": False, "allow_wildcards": True},
            "*.example.com",
        ),
        ({"dns_domains": ["*"], "allow_wildcards": True}, "www.*.example.com"),
        ({"dns_domains": ["*"]}, "bad name.example.com"),
        ({"dns_domains": ["*"]}, "10.0.0.1"),
        ({"ip_ranges": ["10.0.0.0/8"]}, "11.0.0.1"),
        ({"email_domains": ["example.com"]}, "joe@sub.example.com"),
        ({"uri_prefixes": ["spiffe://prod/"]}, "spiffe://prod-evil/web"),
        ({"uri_prefixes": ["spiffe://prod/"]}, "spiffe://prod/../dev"),
    ],
)
def test_refused_names(rules, requested):
    with pytest.raises(Refused):
        names(rules, requested)


def test_one_bad_name_refuses_the_whole_request():
    with pytest.raises(Refused):
        names({"dns_domains": ["example.com"]}, "www.example.com", "evil.net")


def test_common_name_must_be_an_alternative_name():
    rules = {"dns_domains": ["example.com"]}
    assert names(rules, "www.example.com", cn="www.example.com") == ["www.example.com"]
    with pytest.raises(Refused, match="common name"):
        names(rules, "www.example.com", cn="evil.net")


def test_common_name_modes():
    csr = make_csr(cn="Joe Example")
    request = pki.check_request(csr, spec(common_name="any", organization="Acme"), None)
    assert request.names.subject.rfc4514_string() == "CN=Joe Example,O=Acme"
    with pytest.raises(Refused):  # nothing left to certify
        pki.check_request(csr, spec(common_name="drop"), None)


def test_request_must_be_signed_by_its_key():
    csr = x509.load_pem_x509_csr(make_csr("a.example.com").encode())
    der = csr.public_bytes(Encoding.DER).replace(b"a.example.com", b"b.example.com")
    tampered = x509.load_der_x509_csr(der).public_bytes(Encoding.PEM)
    with pytest.raises(Refused, match="signature"):
        pki.check_request(tampered.decode(), spec(dns_domains=["example.com"]), None)


@pytest.mark.parametrize("garbage", ["", "hello", "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n"])
def test_garbage_is_refused(garbage):
    with pytest.raises(Refused):
        pki.check_request(garbage, spec(), None)


def test_key_algorithm_and_lifetime_limits():
    rules = spec(dns_domains=["example.com"], key_algorithms=["ecdsa-p384"], max_days=100)
    with pytest.raises(Refused, match="ecdsa-p256"):
        pki.check_request(make_csr("a.example.com"), rules, None)
    csr = make_csr("a.example.com", algorithm="ecdsa-p384")
    assert pki.check_request(csr, rules, None).days == 90
    for days in (0, 101):
        with pytest.raises(Refused, match="100 days"):
            pki.check_request(csr, rules, days)


@pytest.mark.parametrize(
    "rules",
    [
        {"key_algorithms": ["rsa-1024"]},
        {"default_days": 90, "max_days": 30},
        {"dns_domains": ["*.example.com"]},
        {"ip_ranges": ["10.0.0.1/8"]},
        {"uri_prefixes": ["spiffe://prod"]},
        {"extended_key_usage": []},
        {"surprise": True},
    ],
)
def test_bad_templates(rules):
    with pytest.raises(ValidationError):
        spec(**rules)


def test_key_files(tmp_path):
    provider = FileKeyProvider(tmp_path / "keys", "secret")
    ref, key = provider.generate(ALGORITHMS["ml-dsa-65"])
    path = tmp_path / "keys" / f"{ref}.key"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert b"ENCRYPTED" in path.read_bytes()
    assert provider.load(ref).public_key() == key.public_key()
    with pytest.raises(KeyUnavailable):
        FileKeyProvider(tmp_path / "keys", "wrong").load(ref)
    with pytest.raises(KeyUnavailable):
        provider.load("../../etc/passwd")
    provider.delete(ref)
    with pytest.raises(KeyUnavailable):
        provider.load(ref)
