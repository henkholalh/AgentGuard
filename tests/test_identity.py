"""Approver identity: OIDC verification, Slack signatures, approval policy."""

import time

import jwt
import pytest

from agentguard import ToolCall
from agentguard.config import ApproverConfig, OIDCConfig, SlackConfig
from agentguard.control_plane.approvals import ApprovalError
from agentguard.identity.models import UNVERIFIED_CLI, IdentityError, VerifiedApprover
from agentguard.identity.oidc import OIDCVerifier, _https_only
from agentguard.identity.slack import SlackIdentityResolver, slack_signature, verify_slack_request
from agentguard.identity.testing import LocalIdP

from conftest import approver, make_config

APPROVERS = {
    "alice": ApproverConfig(emails=["alice@example.com"]),
    "bob": ApproverConfig(oidc_subjects=["sub-bob"], slack_user_ids=["U0BOB"]),
    "carol": ApproverConfig(emails=["carol@example.com"], max_tier=2),
}


@pytest.fixture
def idp():
    return LocalIdP()


@pytest.fixture
def verifier(idp):
    cfg = OIDCConfig(issuer=idp.issuer, audience=idp.audience, required_group="approvers")
    return OIDCVerifier(cfg, APPROVERS, jwks=idp.jwks)


def tok(idp, sub="sub-alice", email="alice@example.com", groups=("approvers",), **kw):
    return idp.token(sub, email=email, groups=list(groups), **kw)


# -- OIDC ----------------------------------------------------------------------

def test_valid_token_with_mfa(idp, verifier):
    who = verifier.verify(tok(idp))
    assert (who.identity, who.method, who.mfa) == ("alice", "oidc", True)
    assert who.subject == f"{idp.issuer}|sub-alice"


def test_subject_binding_and_no_mfa(idp, verifier):
    who = verifier.verify(tok(idp, sub="sub-bob", email=None, mfa=False))
    assert who.identity == "bob" and who.mfa is False


@pytest.mark.parametrize("label, kwargs, expect", [
    ("wrong audience", {"audience": "other-app"}, "InvalidAudience"),
    ("wrong issuer", {"issuer": "https://evil.test"}, "InvalidIssuer"),
    ("expired", {"issued_at": time.time() - 4000, "lifetime": 60}, "Expired"),
    ("no group", {"groups": ("staff",)}, "missing group"),
    ("unknown person", {"sub": "sub-x", "email": "x@example.com"}, "matches no approver"),
    ("unverified email", {"email_verified": False}, "matches no approver"),
    ("too old", {"issued_at": time.time() - 7200, "lifetime": 86400}, "too old"),
])
def test_rejections(idp, verifier, label, kwargs, expect):
    with pytest.raises(IdentityError) as exc:
        verifier.verify(tok(idp, **kwargs))
    assert expect in exc.value.detail, label


def test_forged_signature_same_kid(idp, verifier):
    forger = LocalIdP(idp.issuer, idp.audience)
    forger.kid = idp.kid  # attacker copies the key id
    with pytest.raises(IdentityError, match="token rejected") as exc:
        verifier.verify(tok(forger))
    assert "Signature" in exc.value.detail


def test_alg_none_and_hs256_confusion_rejected(idp, verifier):
    claims = {"iss": idp.issuer, "aud": idp.audience, "sub": "sub-alice", "iat": int(time.time()),
              "exp": int(time.time()) + 600, "email": "alice@example.com", "groups": ["approvers"]}
    unsigned = jwt.encode(claims, None, algorithm="none")
    with pytest.raises(IdentityError, match="token rejected"):
        verifier.verify(unsigned)
    # HMAC signed with the public key: the classic algorithm-confusion attack
    hs = jwt.api_jws.PyJWS().encode(
        jwt.utils.force_bytes(__import__("json").dumps(claims)), key=b"public-key-bytes-public-key-bytes", algorithm="HS256",
        headers={"kid": idp.kid})
    with pytest.raises(IdentityError, match="token rejected"):
        verifier.verify(hs)


def test_symmetric_algorithms_refused_in_config(idp):
    with pytest.raises(ValueError):
        OIDCConfig(issuer=idp.issuer, audience="a", algorithms=["HS256"])


def test_ambiguous_identity_refused(idp):
    approvers = {"a": ApproverConfig(oidc_subjects=["s"]), "b": ApproverConfig(emails=["s@example.com"])}
    v = OIDCVerifier(OIDCConfig(issuer=idp.issuer, audience=idp.audience), approvers, jwks=idp.jwks)
    with pytest.raises(IdentityError) as exc:
        v.verify(idp.token("s", email="s@example.com"))
    assert "matches" in exc.value.detail


def test_duplicate_identity_binding_rejected_in_config():
    with pytest.raises(ValueError, match="bound to two approvers"):
        make_config(approvals={"approvers": {"a": {"emails": ["x@y.z"]}, "b": {"emails": ["X@y.z"]}}})


def test_discovery_and_key_rotation(idp):
    calls = []
    current = {"jwks": idp.jwks}

    def fetch(url):
        calls.append(url)
        if url.endswith("/.well-known/openid-configuration"):
            return {"issuer": idp.issuer, "jwks_uri": "https://idp.local.test/keys"}
        return current["jwks"]
    v = OIDCVerifier(OIDCConfig(issuer=idp.issuer, audience=idp.audience), APPROVERS, fetch=fetch)
    assert v.verify(tok(idp)).identity == "alice"
    # IdP rotates to a new key: the verifier refetches once on an unknown kid
    new = LocalIdP(idp.issuer, idp.audience)
    current["jwks"] = new.jwks
    assert v.verify(tok(new)).identity == "alice"
    assert sum(u.endswith("/keys") for u in calls) == 2


def test_discovery_issuer_mismatch(idp):
    v = OIDCVerifier(OIDCConfig(issuer=idp.issuer, audience=idp.audience), APPROVERS,
                     fetch=lambda url: {"issuer": "https://evil.test", "jwks_uri": "https://evil.test/k"})
    with pytest.raises(IdentityError):
        v.verify(tok(idp))


def test_plain_http_refused():
    with pytest.raises(IdentityError):
        _https_only("http://idp.example.com/.well-known/openid-configuration")
    _https_only("http://localhost:8080/realms/x")  # local development is allowed


# -- Slack ---------------------------------------------------------------------

def test_slack_signature():
    secret, body, now = b"s3cret", b"payload=%7B%7D", 1_700_000_000
    sig = slack_signature(secret, str(now), body)
    verify_slack_request(secret, str(now), sig, body, now=now + 10, max_age=300)
    with pytest.raises(IdentityError, match="rejected"):
        verify_slack_request(secret, str(now), sig, body + b"x", now=now, max_age=300)
    with pytest.raises(IdentityError) as exc:
        verify_slack_request(secret, str(now), sig, body, now=now + 301, max_age=300)
    assert "replay" in exc.value.detail
    with pytest.raises(IdentityError):
        verify_slack_request(secret, None, None, body, now=now, max_age=300)


def test_slack_identity_mapping():
    r = SlackIdentityResolver(SlackConfig(team_id="T1"), APPROVERS)
    who = r.resolve("U0BOB", "T1")
    assert who.identity == "bob" and who.method == "slack" and who.mfa is False
    with pytest.raises(IdentityError):
        r.resolve("U0BOB", "T-other")
    with pytest.raises(IdentityError):
        r.resolve("U0NOBODY", "T1")
    assert SlackIdentityResolver(SlackConfig(assume_mfa=True), APPROVERS).resolve("U0BOB", None).mfa


# -- approval policy -----------------------------------------------------------

def restart(g, env="prod"):
    return ToolCall(g.config.principal("ops-agent"), "restart", {"host": "h", "env": env}, "r")


def test_tier3_requires_mfa(g):
    req = g.approvals.request(restart(g), 3)
    with pytest.raises(ApprovalError, match="MFA"):
        g.approvals.approve(req.id, approver("alice", mfa=False))
    g.approvals.approve(req.id, approver("alice"))


def test_max_tier_per_approver():
    from agentguard import Guardrails
    from conftest import SECRET
    g = Guardrails.from_config(make_config(approvals={"approvers": {"alice": {}, "carol": {"max_tier": 2}}}),
                               credential_secret=SECRET)
    req3 = g.approvals.request(restart(g), 3)
    with pytest.raises(ApprovalError, match="up to tier 2"):
        g.approvals.approve(req3.id, approver("carol"))
    req2 = g.approvals.request(restart(g, env="dev"), 2)
    assert g.approvals.approve(req2.id, approver("carol")).status == "approved"


def test_unverified_cli_identity_disabled_by_default(g):
    req = g.approvals.request(restart(g, env="dev"), 2)
    with pytest.raises(ApprovalError, match="unverified"):
        g.approvals.approve(req.id, approver("alice", mfa=False, method=UNVERIFIED_CLI))
    with pytest.raises(ApprovalError, match="unverified"):
        g.approvals.reject(req.id, approver("alice", mfa=False, method=UNVERIFIED_CLI))


def test_plain_string_approver_refused(g):
    req = g.approvals.request(restart(g, env="dev"), 2)
    with pytest.raises(ApprovalError, match="not verified"):
        g.approvals.approve(req.id, "alice")


def test_reject_does_not_need_mfa(g):
    req = g.approvals.request(restart(g), 3)
    assert g.approvals.reject(req.id, approver("alice", mfa=False), "no").status == "rejected"


def test_approvals_and_refusals_are_audited(g):
    req = g.approvals.request(restart(g), 3)
    with pytest.raises(ApprovalError):
        g.approvals.approve(req.id, approver("alice", mfa=False))
    g.approvals.approve(req.id, approver("alice"))
    events = [(e["event"], e["data"].get("approver", {}).get("mfa")) for e in g.ledger.entries()
              if e["event"].startswith("approval.")]
    assert ("approval.refused", False) in events and ("approval.approved", True) in events
    stored = g.approvals.get(req.id).approvals[0]
    assert stored["method"] == "test" and stored["mfa"] is True and stored["subject"] == "test|alice"


def test_verified_approver_record():
    v = VerifiedApprover("a", "oidc", "iss|sub", True, {"email": "x"})
    assert v.record() == {"identity": "a", "method": "oidc", "subject": "iss|sub", "mfa": True}
