"""Public smoke tests for service-mesh peer handling."""

from __future__ import annotations

import hashlib
import hmac

from meshtls import (
    negotiate_mode,
    normalize_sans,
    parse_peer,
    verify_peer,
)

_SECRET = "root-secret"
_TRUST = {"roots": {"root": _SECRET}}
_URI = "spiffe://prod.example.com/ns/a/sa/b"


def _raw(uri=_URI, dns=("api.example.com",), serial="01ab", issuer="root", not_before=100, not_after=2000):
    material = "|".join([uri, serial, str(not_before), str(not_after)])
    signature = hmac.new(_SECRET.encode("utf-8"), material.encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        "uri_sans": [uri] if uri else [],
        "dns_sans": list(dns),
        "serial": serial,
        "issuer": issuer,
        "not_before": not_before,
        "not_after": not_after,
        "signature": signature,
    }


def test_public_dns_sans_are_lowercased() -> None:
    assert normalize_sans(["API.Example.COM"])["dns"] == ["api.example.com"]


def test_public_dns_sans_drop_the_trailing_dot() -> None:
    assert normalize_sans(["api.example.com."])["dns"] == ["api.example.com"]


def test_public_non_spiffe_uri_san_is_rejected() -> None:
    assert parse_peer(_raw(uri="https://evil.example/ns/a/sa/b")) is None


def test_public_tampered_signature_is_rejected() -> None:
    raw = _raw()
    peer = parse_peer(raw)
    assert verify_peer(peer, _TRUST, 150) is True
    raw["signature"] = "00" * 32
    assert verify_peer(parse_peer(raw), _TRUST, 150) is False


def test_public_strict_mode_rejects_plaintext_peers() -> None:
    mode = negotiate_mode("STRICT", "plaintext", 8443)
    assert mode["accepted"] is False