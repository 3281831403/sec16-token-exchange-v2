"""Public acceptance tests for token exchange."""

from __future__ import annotations

import pytest

from tokexch2 import (
    STAGES,
    check_actor,
    check_client,
    check_policy,
    check_subject,
    compile_policy,
    issue,
    parse_request,
    profile,
    run_exchange,
)

GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS = "urn:ietf:params:oauth:token-type:access_token"
JWT = "urn:ietf:params:oauth:token-type:jwt"
ISSUER = "https://as.example"
AUD = "urn:api:read"
SCOPES = ["read:orders", "read:profile", "write:orders"]
CLIENTS = ["svc-frontend", "svc-billing"]


def document(**over):
    raw = {
        "grant_type": GRANT,
        "issuer": ISSUER,
        "audience": AUD,
        "token_types": [ACCESS, JWT],
        "scopes": list(SCOPES),
        "clients": list(CLIENTS),
        "max_lifetime": 300,
        "impersonation": False,
        "skew": 2,
    }
    raw.update(over)
    return {"exchange": raw}


def request(**over):
    raw = {
        "grant_type": GRANT,
        "subject_token": "subject-token-0001",
        "subject_token_type": ACCESS,
        "actor_token": "actor-token-0001",
        "actor_token_type": ACCESS,
        "scope": ["read:orders"],
        "audience": AUD,
    }
    raw.update(over)
    return raw


def client(**over):
    raw = {"client_id": "svc-frontend", "confidential": True}
    raw.update(over)
    return raw


def subject_token(**over):
    raw = {"iss": ISSUER, "aud": AUD, "sub": "user-0001", "exp": 2000, "iat": 900, "scope": list(SCOPES), "typ": ACCESS}
    raw.update(over)
    return raw


def actor_token(**over):
    raw = {"iss": ISSUER, "aud": AUD, "sub": "svc-frontend", "exp": 2000, "scope": list(SCOPES)}
    raw.update(over)
    return raw


def ready(**over):
    return compile_policy(document(**over))


def parsed(**over):
    return parse_request(ready(), request(**over), 1000)


def authed(**over):
    return check_client(parsed(), client(**over))


def subject_ok(token=None, **over):
    return check_subject(authed(**over), token or subject_token())


def acted(token=None, subj=None, **over):
    return check_actor(subject_ok(subj, **over), token or actor_token())


def policied(token=None, subj=None, **over):
    return check_policy(acted(token, subj, **over))


def test_grant_and_token_type_vocabulary():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["grant_type"] == GRANT
    assert front["lifetime"] == [60, 3600]
    assert parsed()["state"] == "parsed"

    with pytest.raises(ValueError):
        parse_request(ready(), request(grant_type="urn:ietf:params:oauth:grant-type:jwt-bearer"), 1000)

    strict = compile_policy(document(token_types=[ACCESS]))
    with pytest.raises(ValueError):
        parse_request(strict, request(subject_token_type=JWT), 1000)


def test_client_identity_and_confidentiality():
    with pytest.raises(ValueError):
        check_client(parsed(), client(confidential=False))
    with pytest.raises(ValueError):
        check_client(parsed(), client(client_id="svc-unknown"))
    assert authed()["state"] == "authed"


def test_subject_audience_and_scope():
    state = check_subject(authed(), subject_token(aud=AUD + "-extra"))
    assert state["state"] == "skipped" and state["reason"] == "audience"

    with pytest.raises(ValueError):
        check_subject(authed(), subject_token(scope=["read:orders", "admin:all"]))
    assert subject_ok()["subject"] == "user-0001"


def test_actor_required_and_scope_narrowing():
    stateless = parsed(actor_token="")
    state = check_actor(check_subject(check_client(stateless, client()), subject_token()), actor_token())
    assert state["state"] == "skipped" and state["reason"] == "required"

    wide = check_policy(
        check_actor(
            check_subject(check_client(parsed(scope=["read:orders", "write:orders"]), client()), subject_token(scope=["read:orders"])),
            actor_token(),
        )
    )
    assert wide["state"] == "skipped" and wide["reason"] == "scope"


def test_issued_lifetime_and_act_claim():
    done = run_exchange(document(), request(), client(), subject_token(), actor_token(), 1000)
    assert done["state"] == "issued" and done["stages"] == list(STAGES)
    assert done["lifetime"] == 300 and done["expires_at"] == 1300
    assert done["actor"] == "svc-frontend" and done["scope"] == ["read:orders"]
    assert done == run_exchange(document(), request(), client(), subject_token(), actor_token(), 1000)

    short = run_exchange(document(max_lifetime=300), request(), client(), subject_token(exp=1200), actor_token(exp=1200), 1000)
    assert short["lifetime"] == 200 and short["expires_at"] == 1200