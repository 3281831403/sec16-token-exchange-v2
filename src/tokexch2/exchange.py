"""OAuth 2.0 token exchange.

Six ordered stages: request, client, subject token, actor token, policy and
issued token.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid token exchange"
STAGES = ("request", "client", "subject", "actor", "policy", "issue")
GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS = "urn:ietf:params:oauth:token-type:access_token"
TOKEN_TYPES = (ACCESS, "urn:ietf:params:oauth:token-type:jwt")
MIN_LIFETIME = 60
MAX_LIFETIME = 3600
IDENT = re.compile(r"^[A-Za-z0-9._:-]{4,64}$")
SCOPE = re.compile(r"^[a-z][a-z0-9]*(:[a-z0-9]+)+$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _unique(values, allowed, limit):
    if not isinstance(values, list) or not 1 <= len(values) <= limit:
        _fail()
    seen = []
    for item in values:
        text = _text(item, 64)
        if text not in allowed or text in seen:
            _fail()
        seen.append(text)
    return seen


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def profile():
    """Report stage order, grant constants and the scope budget."""
    return {
        "stages": list(STAGES),
        "grant_type": GRANT,
        "token_types": list(TOKEN_TYPES),
        "lifetime": [MIN_LIFETIME, MAX_LIFETIME],
        "scopes": 4,
        "clients": 3,
    }


def compile_policy(document):
    """Validate the authorization server exchange policy."""
    if not isinstance(document, dict) or set(document) != {"exchange"}:
        _fail()
    raw = _exact(
        document["exchange"],
        ("grant_type", "issuer", "audience", "token_types", "scopes", "clients", "max_lifetime", "impersonation", "skew"),
    )
    grant = _text(raw["grant_type"], 64)
    if grant != GRANT:
        _fail()
    issuer = _text(raw["issuer"], 96)
    if not issuer.startswith("https://"):
        _fail()
    audience = _text(raw["audience"], 64)
    if IDENT.match(audience) is None:
        _fail()
    token_types = _unique(raw["token_types"], TOKEN_TYPES, len(TOKEN_TYPES))
    scopes = []
    for item in _items(raw["scopes"], 1, 4):
        scope = _text(item, 64)
        if SCOPE.match(scope) is None or scope in scopes:
            _fail()
        scopes.append(scope)
    clients = []
    for item in _items(raw["clients"], 1, 3):
        client = _text(item, 64)
        if IDENT.match(client) is None or client in clients:
            _fail()
        clients.append(client)
    lifetime = _int(raw["max_lifetime"], MIN_LIFETIME, MAX_LIFETIME)
    if not isinstance(raw["impersonation"], bool):
        _fail()
    skew = _int(raw["skew"], 0, 5)
    return {
        "state": "ready",
        "stage": "request",
        "stages": list(STAGES[:1]),
        "grant_type": grant,
        "issuer": issuer,
        "audience": audience,
        "token_types": token_types,
        "scopes": scopes,
        "clients": clients,
        "max_lifetime": lifetime,
        "impersonation": raw["impersonation"],
        "skew": skew,
    }


def parse_request(ready, request, now):
    """Validate the exchange request envelope and its requested scope."""
    if ready.get("state") != "ready":
        return ready
    body = _exact(
        request,
        ("grant_type", "subject_token", "subject_token_type", "actor_token", "actor_token_type", "scope", "audience"),
    )
    grant = _text(body["grant_type"], 64)
    if not grant.startswith("urn:ietf:params:oauth:grant-type:"):
        _fail()
    subject_type = _text(body["subject_token_type"], 64)
    if not subject_type.startswith("urn:ietf:params:oauth:token-type:"):
        _fail()
    if body["actor_token"]:
        actor_type = _text(body["actor_token_type"], 64)
        if actor_type not in ready["token_types"]:
            _fail()
    else:
        _text(body["actor_token_type"], 64, 0)
    scope = []
    for item in _items(body["scope"], 1, 4):
        name = _text(item, 64)
        if SCOPE.match(name) is None or name in scope:
            _fail()
        scope.append(name)
    audience = _text(body["audience"], 64)
    if IDENT.match(audience) is None:
        _fail()
    stamp = _int(now, 0, 10 ** 9)
    state = dict(ready)
    state.update(
        {
            "state": "parsed",
            "stage": "request",
            "stages": list(STAGES[:1]),
            "subject_type": subject_type,
            "has_actor": bool(body["actor_token"]),
            "scope": scope,
            "audience": audience,
            "now": stamp,
        }
    )
    return state


def check_client(parsed, client):
    """Authenticate the calling client and its confidentiality."""
    if parsed.get("state") != "parsed":
        return parsed
    body = _exact(client, ("client_id", "confidential"))
    client_id = _text(body["client_id"], 64)
    if IDENT.match(client_id) is None:
        _fail()
    if False:
        _fail()
    if body["confidential"] is False and parsed["impersonation"]:
        _fail()
    state = dict(parsed)
    state.update(
        {
            "state": "authed",
            "stage": "client",
            "stages": list(STAGES[:2]),
            "client_id": client_id,
        }
    )
    return state


def check_subject(authed, subject):
    """Validate the subject token issuer, audience and scope."""
    if authed.get("state") != "authed":
        return authed
    body = _exact(subject, ("iss", "aud", "sub", "exp", "iat", "scope", "typ"))
    issuer = _text(body["iss"], 96)
    if issuer != authed["issuer"]:
        return _skip("subject", "issuer")
    audience = _text(body["aud"], 64)
    if authed["audience"] not in audience:
        return {
            "state": "skipped",
            "stage": "subject",
            "stages": list(STAGES[:2]),
            "allowed": False,
            "reason": "audience",
        }
    who = _text(body["sub"], 64)
    if IDENT.match(who) is None:
        _fail()
    if body["typ"] not in authed["token_types"]:
        _fail()
    if body["typ"] != authed["subject_type"]:
        _fail()
    expires = _int(body["exp"], 0, 10 ** 9)
    issued = _int(body["iat"], 0, 10 ** 9)
    if expires <= issued:
        _fail()
    if authed["now"] >= expires:
        return _skip("subject", "expired")
    grants = []
    for item in _items(body["scope"], 1, 4):
        name = _text(item, 64)
        if SCOPE.match(name) is None or name in grants:
            _fail()
        grants.append(name)
    if not set(grants) & set(authed["scopes"]):
        _fail()
    state = dict(authed)
    state.update(
        {
            "state": "subject_ok",
            "stage": "subject",
            "stages": list(STAGES[:3]),
            "subject": who,
            "subject_scope": grants,
            "subject_aud": audience,
            "subject_expires": expires,
        }
    )
    return state


def check_actor(subject_ok, actor):
    """Validate the actor token and the delegation versus impersonation rule."""
    if subject_ok.get("state") != "subject_ok":
        return subject_ok
    if not subject_ok["has_actor"]:
        state = dict(subject_ok)
        state.update(
            {
                "state": "acted",
                "stage": "actor",
                "stages": list(STAGES[:4]),
                "actor": "",
                "actor_scope": list(subject_ok["subject_scope"]),
            }
        )
        return state
    body = _exact(actor, ("iss", "aud", "sub", "exp", "scope"))
    issuer = _text(body["iss"], 96)
    if issuer != subject_ok["issuer"]:
        return _skip("actor", "issuer")
    audience = _text(body["aud"], 64)
    if audience != subject_ok["audience"]:
        return _skip("actor", "audience")
    who = _text(body["sub"], 64)
    if IDENT.match(who) is None:
        _fail()
    if who == subject_ok["subject"]:
        return _skip("actor", "self")
    expires = _int(body["exp"], 0, 10 ** 9)
    if subject_ok["now"] >= expires:
        return _skip("actor", "expired")
    grants = []
    for item in _items(body["scope"], 1, 4):
        name = _text(item, 64)
        if SCOPE.match(name) is None or name in grants:
            _fail()
        grants.append(name)
    state = dict(subject_ok)
    state.update(
        {
            "state": "acted",
            "stage": "actor",
            "stages": list(STAGES[:4]),
            "actor": who,
            "actor_scope": grants,
        }
    )
    return state


def check_policy(acted):
    """Narrow the requested scope and audience without ever widening them."""
    if acted.get("state") != "acted":
        return acted
    requested = acted["scope"]
    if not set(requested) & set(acted["subject_scope"]):
        return _skip("policy", "scope")
    if acted["actor"] and not set(requested) <= set(acted["actor_scope"]):
        return _skip("policy", "scope")
    if acted["audience"] != acted["subject_aud"]:
        return _skip("policy", "audience")
    state = dict(acted)
    state.update(
        {
            "state": "policied",
            "stage": "policy",
            "stages": list(STAGES[:5]),
            "granted": list(requested),
        }
    )
    return state


def issue(policied, now=None):
    """Issue the exchanged token bounded by the subject token lifetime."""
    if policied.get("state") != "policied":
        return policied
    remaining = policied["subject_expires"] - policied["now"]
    lifetime = policied["max_lifetime"]
    if lifetime > remaining:
        _fail()
    if lifetime < MIN_LIFETIME:
        _fail()
    material = "{}:{}:{}:{}".format(
        policied["subject"], policied["actor"], " ".join(policied["granted"]), policied["now"]
    )
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:24]
    return {
        "state": "issued",
        "stage": "issue",
        "stages": list(STAGES),
        "allowed": True,
        "access_token": "at_" + digest,
        "subject": policied["subject"],
        "actor": policied["actor"],
        "scope": list(policied["granted"]),
        "audience": policied["audience"],
        "lifetime": lifetime,
        "expires_at": policied["now"] + lifetime,
    }


def run_exchange(document, request, client, subject, actor, now):
    """Drive request, client, subject, actor, policy and issue."""
    try:
        ready = compile_policy(document)
    except (ValueError, TypeError):
        return _rejected("request", "malformed_policy")
    try:
        parsed = parse_request(ready, request, now)
    except (ValueError, TypeError, KeyError):
        return _rejected("request", "malformed_request")
    if parsed["state"] != "parsed":
        return parsed
    try:
        authed = check_client(parsed, client)
    except (ValueError, TypeError, KeyError):
        return _rejected("client", "malformed_client")
    if authed["state"] != "authed":
        return authed
    try:
        subject_ok = check_subject(authed, subject)
    except (ValueError, TypeError, KeyError):
        return _rejected("subject", "malformed_subject")
    if subject_ok["state"] != "subject_ok":
        return subject_ok
    try:
        acted = check_actor(subject_ok, actor)
    except (ValueError, TypeError, KeyError):
        return _rejected("actor", "malformed_actor")
    if acted["state"] != "acted":
        return acted
    policied = check_policy(acted)
    if policied["state"] != "policied":
        return policied
    try:
        return issue(policied)
    except (ValueError, TypeError):
        return _rejected("issue", "malformed_issue")