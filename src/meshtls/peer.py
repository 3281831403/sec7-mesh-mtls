"""Service-mesh peer authentication: SANs, trust, mode negotiation and policy."""

from __future__ import annotations

import copy
import hashlib
import hmac

STAGES = ("connected", "handshake", "peer-verified", "mode-agreed", "policy-allowed", "session-up")
_MODES = ("STRICT", "PERMISSIVE", "DISABLE")
_SESSION_FIELDS = ("peer", "mode", "decision", "session")


def normalize_sans(sans):
    """Normalize DNS and URI SANs, preserving first-seen order."""
    if not isinstance(sans, list):
        return None
    dns = []
    uris = []
    for item in sans:
        if not isinstance(item, str):
            return None
        if "://" in item:
            # URI SANs are carried verbatim, including casing and whitespace.
            uris.append(item)
            continue
        text = item.strip().rstrip(".").lower()
        if not text:
            return None
        if text not in dns:
            dns.append(text)
    return {"dns": dns, "uris": uris}


def _identity_parts(uri):
    if not isinstance(uri, str):
        return None
    prefix = "spiffe://"
    if not uri.startswith(prefix):
        return None
    rest = uri[len(prefix):]
    if not rest or any(mark in rest for mark in ("?", "#", "@")):
        return None
    domain, sep, path = rest.partition("/")
    if not sep or not domain:
        return None
    segments = path.split("/")
    if len(segments) != 4 or segments[0] != "ns" or segments[2] != "sa":
        return None
    namespace, service_account = segments[1], segments[3]
    if not namespace or not service_account:
        return None
    return {
        "trust_domain": domain.lower(),
        "namespace": namespace,
        "service_account": service_account,
    }


def parse_peer(raw):
    """Parse a peer certificate into identity, SANs and validity fields."""
    if not isinstance(raw, dict):
        return None
    uri_sans = raw.get("uri_sans")
    dns_sans = raw.get("dns_sans")
    if uri_sans is None:
        uri_sans = []
    if dns_sans is None:
        dns_sans = []
    if not isinstance(uri_sans, list) or not isinstance(dns_sans, list):
        return None
    # Every URI SAN must use the spiffe:// scheme.
    if any(not isinstance(item, str) or not item.startswith("spiffe://") for item in uri_sans):
        return None
    sans = normalize_sans(list(uri_sans) + list(dns_sans))
    if sans is None:
        return None
    identity = None
    identity_uri = None
    for item in uri_sans:
        parts = _identity_parts(item)
        if parts is not None:
            identity = parts
            identity_uri = item
            break
    if identity is None:
        return None
    serial = raw.get("serial")
    if not isinstance(serial, str) or not serial or len(serial) > 64:
        return None
    issuer = raw.get("issuer")
    if not isinstance(issuer, str) or not issuer:
        return None
    not_before = raw.get("not_before")
    not_after = raw.get("not_after")
    if not isinstance(not_before, int) or not isinstance(not_after, int):
        return None
    if not_before >= not_after:
        return None
    signature = raw.get("signature")
    if not isinstance(signature, str) or not signature:
        return None
    return {
        "identity_uri": identity_uri,
        "identity": identity,
        "sans": sans,
        "serial": serial,
        "issuer": issuer,
        "not_before": not_before,
        "not_after": not_after,
        "signature": signature,
    }


def _signature_material(peer):
    return "|".join(
        [
            str(peer.get("identity_uri")),
            str(peer.get("serial")),
            str(peer.get("not_before")),
            str(peer.get("not_after")),
        ]
    )


def verify_peer(peer, trust, now):
    """Verify the peer certificate signature and validity window."""
    if not isinstance(peer, dict) or not isinstance(trust, dict):
        return False
    roots = trust.get("roots")
    if not isinstance(roots, dict):
        return False
    secret = roots.get(peer.get("issuer"))
    if not isinstance(secret, str) or not secret:
        return False
    expected = hmac.new(
        secret.encode("utf-8"),
        _signature_material(peer).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    signature = peer.get("signature")
    if not isinstance(signature, str) or not signature:
        return False
    if not hmac.compare_digest(expected, signature):
        return False
    if not isinstance(now, int) or isinstance(now, bool):
        return False
    not_before = peer.get("not_before")
    not_after = peer.get("not_after")
    if not isinstance(not_before, int) or isinstance(not_before, bool):
        return False
    if not isinstance(not_after, int) or isinstance(not_after, bool):
        return False
    if now < not_before or now >= not_after:
        return False
    return True


def negotiate_mode(local_mode, peer_mode, port, exempt_ports=None):
    """Combine local and peer TLS modes into an accepted mutual/plaintext state."""
    if local_mode not in _MODES or peer_mode not in ("mtls", "plaintext"):
        return None
    if not isinstance(port, int) or isinstance(port, bool):
        return None
    exempt = exempt_ports if isinstance(exempt_ports, list) else []
    mutual = peer_mode == "mtls"
    if local_mode == "STRICT":
        accepted = mutual
        plaintext = not mutual
    elif local_mode == "PERMISSIVE":
        accepted = mutual or port in exempt
        plaintext = not mutual
    else:
        accepted = True
        mutual = False
        plaintext = True
    return {"mutual": mutual, "plaintext": plaintext, "accepted": accepted}


def _principal_match(principals, peer):
    if not isinstance(principals, dict):
        return True
    identity = peer.get("identity") or {}
    domains = principals.get("trust_domains") or []
    namespaces = principals.get("namespaces") or []
    accounts = principals.get("service_accounts") or []
    if not isinstance(domains, list) or not isinstance(namespaces, list) or not isinstance(accounts, list):
        return False
    if domains and identity.get("trust_domain") not in [str(item).lower() for item in domains]:
        return False
    if namespaces and identity.get("namespace") not in namespaces:
        return False
    if accounts and identity.get("service_account") not in accounts:
        return False
    return True


def authorize(policy, peer, method, port):
    """Evaluate authorization rules; unmatched traffic is denied."""
    invalid = {"allowed": False, "reason": "invalid-policy", "rule": None}
    if not isinstance(policy, dict) or not isinstance(peer, dict):
        return invalid
    rules = policy.get("rules")
    if rules is None:
        rules = []
    if not isinstance(rules, list):
        return invalid
    # sorted() is stable, so equal priorities keep declaration order.
    ordered = sorted(
        (rule for rule in rules if isinstance(rule, dict)),
        key=lambda rule: rule.get("priority", 0),
    )
    for rule in ordered:
        if not _principal_match(rule.get("principals"), peer):
            continue
        methods = rule.get("methods") or []
        if not isinstance(methods, list):
            continue
        if methods and method not in methods:
            continue
        ports = rule.get("ports") or []
        if not isinstance(ports, list):
            continue
        if ports and port not in ports:
            continue
        action = rule.get("action")
        if action not in ("allow", "deny"):
            return {"allowed": False, "reason": "invalid-action", "rule": rule.get("name")}
        reason = rule.get("reason") or rule.get("name") or action
        return {"allowed": action == "allow", "reason": reason, "rule": rule.get("name")}
    return {"allowed": False, "reason": "no-matching-rule", "rule": None}


def new_session():
    """Create a fresh peer session parked at the connected stage."""
    return {
        "stage": "connected",
        "peer": None,
        "mode": None,
        "decision": None,
        "session": None,
        "audit": [],
        "checkpoint": {},
    }


def _snapshot(session):
    return {
        "stage": session["stage"],
        "peer": copy.deepcopy(session["peer"]),
        "mode": copy.deepcopy(session["mode"]),
        "decision": copy.deepcopy(session["decision"]),
        "session": copy.deepcopy(session["session"]),
    }


def advance(session, stage, payload=None):
    """Move exactly one stage forward along the handshake path."""
    if not isinstance(session, dict) or stage not in STAGES:
        return False
    current_stage = session.get("stage")
    if current_stage not in STAGES:
        return False
    current = STAGES.index(current_stage)
    target = STAGES.index(stage)
    # Repeating a stage or skipping stages is rejected without an audit entry.
    if target != current + 1:
        return False
    if stage == "handshake":
        if not isinstance(payload, dict):
            return False
    elif stage == "peer-verified":
        if not isinstance(payload, dict) or "identity" not in payload:
            return False
    elif stage == "mode-agreed":
        if not isinstance(payload, dict) or "accepted" not in payload:
            return False
    elif stage == "policy-allowed":
        if not isinstance(payload, dict) or "allowed" not in payload:
            return False
    elif stage == "session-up":
        if not isinstance(payload, str) or not payload:
            return False
    session["checkpoint"] = _snapshot(session)
    if stage == "handshake":
        session["peer"] = copy.deepcopy(payload)
    elif stage == "peer-verified":
        session["peer"] = copy.deepcopy(payload)
    elif stage == "mode-agreed":
        session["mode"] = copy.deepcopy(payload)
    elif stage == "policy-allowed":
        session["decision"] = copy.deepcopy(payload)
    elif stage == "session-up":
        session["session"] = payload
    session["stage"] = stage
    session["audit"].append("stage:" + stage)
    return True


def abort(session, reason="abort"):
    """Restore the checkpoint recorded before the last accepted stage."""
    if not isinstance(session, dict):
        return None
    checkpoint = session.get("checkpoint")
    if not isinstance(checkpoint, dict) or checkpoint.get("stage") not in STAGES:
        checkpoint = _snapshot(new_session())
    # Roll every stage artifact back to the checkpoint, discarding later work.
    session["stage"] = checkpoint["stage"]
    session["peer"] = copy.deepcopy(checkpoint["peer"])
    session["mode"] = copy.deepcopy(checkpoint["mode"])
    session["decision"] = copy.deepcopy(checkpoint["decision"])
    session["session"] = copy.deepcopy(checkpoint["session"])
    session["audit"].append("abort:" + str(reason))
    return session


def handshake(config, peer_raw, now):
    """Run parse, verify, mode negotiation, authorization and session setup."""
    session = new_session()
    if not isinstance(config, dict):
        config = {}

    def result(reason, allowed=False):
        return {
            "allowed": allowed,
            "reason": reason,
            "rule": (session.get("decision") or {}).get("rule"),
            "stage": session["stage"],
            "peer": copy.deepcopy(session["peer"]),
            "mode": copy.deepcopy(session["mode"]),
            "session": session["session"],
            "audit": list(session["audit"]),
        }

    peer = parse_peer(peer_raw)
    if peer is None:
        session["audit"].append("parse-failed")
        return result("invalid-peer")
    advance(session, "handshake", peer)
    if not verify_peer(peer, config.get("trust") or {}, now):
        session["audit"].append("trust-failed")
        return result("untrusted-peer")
    advance(session, "peer-verified", peer)
    port = config.get("port")
    mode = negotiate_mode(config.get("mode", "STRICT"), config.get("peer_mode", "mtls"), port, config.get("exempt_ports"))
    if mode is None:
        session["audit"].append("mode-failed")
        return result("mode-rejected")
    advance(session, "mode-agreed", mode)
    if not mode["accepted"]:
        return result("plaintext-rejected")
    decision = authorize(config.get("policy") or {}, peer, config.get("method", "GET"), port)
    advance(session, "policy-allowed", decision)
    if not decision["allowed"]:
        return result(decision["reason"])
    material = "|".join(
        [
            str((peer.get("identity") or {}).get("trust_domain")),
            str((peer.get("identity") or {}).get("namespace")),
            str((peer.get("identity") or {}).get("service_account")),
            str(port),
        ]
    )
    session_id = "sess-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]
    advance(session, "session-up", session_id)
    return result(decision["reason"], True)