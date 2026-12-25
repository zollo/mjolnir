"""Name constraints on their own. No database."""
from __future__ import annotations

import pytest
from cryptography import x509
from cryptography.x509.oid import NameOID
from pydantic import ValidationError

from mjolnir.pki import constraints
from mjolnir.pki import issue as pki
from mjolnir.pki.algorithms import ALGORITHMS
from mjolnir.pki.constraints import PermittedNames
from mjolnir.pki.templates import Refused
from tests.helpers import san


def name(cn: str | None = None) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)] if cn else [])


def ca(**permitted) -> x509.Certificate:
    algorithm = ALGORITHMS["ecdsa-p256"]
    return pki.create_ca(
        subject=name("ca"), key=algorithm.generate(), algorithm=algorithm, days=10,
        path_length=1, permitted=PermittedNames(**permitted) if permitted else None,
    )


DNS = {"dns_domains": ["example.com"]}
ALL = {**DNS, "ip_ranges": ["10.0.0.0/8"], "email_domains": ["example.com"]}


@pytest.mark.parametrize(
    ("permitted", "requested"),
    [
        ({}, "anything.net"),
        (DNS, "example.com"),
        (DNS, "a.b.EXAMPLE.com"),
        (DNS, "*.example.com"),
        (ALL, "10.2.3.4"),
        (ALL, "joe@example.com"),
    ],
)
def test_permitted(permitted, requested):
    constraints.check([ca(**permitted)], name(), [san(requested)])


@pytest.mark.parametrize(
    ("permitted", "requested"),
    [
        (DNS, "example.net"),
        (DNS, "evilexample.com"),
        (DNS, "*.com"),
        # Kinds of names that aren't mentioned are refused too.
        (DNS, "10.0.0.1"),
        (DNS, "fd00::1"),
        (DNS, "joe@example.com"),
        (DNS, "spiffe://example.com/x"),
        ({"ip_ranges": ["10.0.0.0/8"]}, "example.com"),
        (ALL, "11.0.0.1"),
        (ALL, "fd00::1"),
        (ALL, "joe@sub.example.com"),
    ],
)
def test_refused(permitted, requested):
    with pytest.raises(Refused, match="constraints"):
        constraints.check([ca(**permitted)], name(), [san(requested)])


def test_every_ca_in_the_chain_counts():
    chain = [ca(dns_domains=["example.com", "example.net"]), ca(), ca(**DNS)]
    constraints.check(chain, name(), [san("www.example.com")])
    with pytest.raises(Refused):
        constraints.check(chain, name(), [san("www.example.net")])


def test_host_name_in_the_common_name():
    with pytest.raises(Refused):
        constraints.check([ca(**DNS)], name("evil.net"), [])
    constraints.check([ca(**DNS)], name("Joe Example"), [])


def test_shown_and_empty():
    assert constraints.permitted_names(ca(**DNS)) == {
        "dns_domains": ["example.com"], "ip_ranges": [], "email_domains": [],
    }
    assert constraints.permitted_names(ca()) is None
    for bad in ({}, {"dns_domains": ["*.example.com"]}, {"ip_ranges": ["10.0.0.1/8"]}):
        with pytest.raises(ValidationError):
            PermittedNames(**bad)
