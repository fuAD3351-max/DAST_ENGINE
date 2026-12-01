"""Regression tests for verified audit findings (see docs / audit report).

Each test encodes a specific, adversarially-verified defect and asserts the
fixed behaviour so the vulnerability cannot silently return.
"""

from __future__ import annotations

import hashlib

import pytest

from vantage.domain import (
    Confidence,
    Location,
    Observation,
    Severity,
    UnifiedFinding,
)
from vantage.domain.target import ScopeRule, ScopeRuleKind
from vantage.findings.proof import ProofEngine, _canonical
from vantage.governance.policy import LicensePolicy
from vantage.scan.validation import Prober, ProbeResponse, ValidationEngine
from vantage.scope.engine import ScopeEngine

POLICY = "third_party/policy/license-policy.yaml"


# --------------------------------------------------------------------------- #
# proof.py — tamper-evidence (critical)                                        #
# --------------------------------------------------------------------------- #
def _finding() -> UnifiedFinding:
    return UnifiedFinding(
        id="a",
        tenant_id="t",
        scan_id="s",
        target_id="tg",
        fingerprint="a",
        title="X",
        category="xss",
        severity=Severity.HIGH,
        confidence=Confidence.FALSE_POSITIVE,
        engines=["zap"],
        host="h",
        port=443,
        endpoint="/q",
        method="GET",
        evidence=[],
    )


def test_signature_strip_downgrade_is_defeated() -> None:
    signed = ProofEngine(signing_key="real").build(_finding())
    # Attacker mutates verdict-relevant fields, strips the signature and the
    # `signed` flag, and recomputes the (keyless) integrity digest.
    signed.severity = "critical"
    signed.signed = False
    signed.signature_hmac_sha256 = None
    signed.integrity_sha256 = hashlib.sha256(_canonical(signed)).hexdigest()
    # A key-holding verifier must still reject it.
    assert ProofEngine(signing_key="real").verify(signed) is False


def test_blank_signing_key_rejected() -> None:
    for bad in ("", "   "):
        with pytest.raises(ValueError):
            ProofEngine(signing_key=bad)


# --------------------------------------------------------------------------- #
# scope/engine.py — SSRF guard + path normalization (high)                     #
# --------------------------------------------------------------------------- #
def _inc(host: str, prefix: str = "/", schemes=("http", "https")) -> ScopeRule:
    return ScopeRule(
        kind=ScopeRuleKind.INCLUDE, host=host, schemes=list(schemes), path_prefix=prefix
    )


def test_broad_cidr_does_not_disable_private_guard() -> None:
    eng = ScopeEngine.from_rules([_inc("0.0.0.0/0")], authorized=True)
    assert eng.allows("http://169.254.169.254/latest/meta-data/") is False
    assert eng.allows("http://127.0.0.1/") is False


def test_explicit_private_cidr_opts_in() -> None:
    eng = ScopeEngine.from_rules([_inc("169.254.0.0/16", schemes=("http",))], authorized=True)
    assert eng.allows("http://169.254.169.254/latest/") is True


def test_path_traversal_and_encoding_cannot_dodge_exclude() -> None:
    rules = [
        ScopeRule(
            kind=ScopeRuleKind.EXCLUDE,
            host="app.example.com",
            schemes=["https"],
            path_prefix="/admin/",
        ),
        _inc("app.example.com", schemes=("https",)),
    ]
    eng = ScopeEngine.from_rules(rules, authorized=True)
    assert eng.allows("https://app.example.com/x/../admin/panel") is False
    assert eng.allows("https://app.example.com/x/%2e%2e/admin/panel") is False
    assert eng.allows("https://app.example.com/public") is True


def test_prefix_match_is_segment_aware() -> None:
    eng = ScopeEngine.from_rules(
        [_inc("h.test", prefix="/api", schemes=("https",))], authorized=True
    )
    assert eng.allows("https://h.test/api-secret") is False
    assert eng.allows("https://h.test/api/users") is True


# --------------------------------------------------------------------------- #
# governance/policy.py — SPDX precedence (high)                                #
# --------------------------------------------------------------------------- #
def test_parenthesised_or_in_and_keeps_red() -> None:
    p = LicensePolicy.load(POLICY)
    for expr in ("(MIT OR Apache-2.0) AND GPL-3.0-only", "GPL-3.0-only AND (MIT OR Apache-2.0)"):
        d = p.classify(expr)
        assert d.action == "block", expr
    assert p.classify("GPL-3.0-only OR MIT").action == "allow"


# --------------------------------------------------------------------------- #
# scan/validation.py — CORS + cookie re-verification (high/medium)             #
# (async tests run under pytest-asyncio's auto mode; no marker needed)         #
# --------------------------------------------------------------------------- #
class _OriginProber(Prober):
    def __init__(self, mode: str) -> None:
        self._mode = mode

    async def get(self, url: str, headers: dict[str, str] | None = None) -> ProbeResponse:
        origin = (headers or {}).get("Origin")
        h: dict[str, str] = {}
        if self._mode == "reflect" and origin:
            h["Access-Control-Allow-Origin"] = origin
        elif self._mode == "static":
            h["Access-Control-Allow-Origin"] = "https://trusted.example.com"
        elif self._mode == "wildcard_creds":
            h["Access-Control-Allow-Origin"] = "*"
            h["Access-Control-Allow-Credentials"] = "true"
        return ProbeResponse(200, h, "", url)

    async def request(self, method, url, headers=None, body=None):
        return await self.get(url, headers)


class _CookieProber(Prober):
    def __init__(self, set_cookie: str | None) -> None:
        self._sc = set_cookie

    async def get(self, url: str, headers: dict[str, str] | None = None) -> ProbeResponse:
        h = {"Set-Cookie": self._sc} if self._sc is not None else {}
        return ProbeResponse(200, h, "", url)

    async def request(self, method, url, headers=None, body=None):
        return await self.get(url, headers)


def _obs(vuln_class: str, path: str = "/api") -> Observation:
    return Observation(
        scan_id="s",
        run_id="r",
        engine_id="zap",
        engine_version="1",
        detector_id=vuln_class,
        title=vuln_class,
        vuln_class=vuln_class,
        severity=Severity.MEDIUM,
        confidence=Confidence.TENTATIVE,
        location=Location(scheme="https", host="h.example.com", port=443, path=path, method="GET"),
        evidence=[],
    )


async def test_cors_confirmed_only_on_real_reflection() -> None:
    engine = ValidationEngine()
    reflect = await engine.validate(_obs("cors_misconfiguration"), _OriginProber("reflect"))
    assert reflect.confidence is Confidence.CONFIRMED
    wild = await engine.validate(_obs("cors_misconfiguration"), _OriginProber("wildcard_creds"))
    assert wild.confidence is Confidence.CONFIRMED


async def test_cors_static_safe_policy_not_confirmed() -> None:
    out = await ValidationEngine().validate(_obs("cors_misconfiguration"), _OriginProber("static"))
    assert out.confidence is not Confidence.CONFIRMED


async def test_insecure_cookie_absent_cookie_not_confirmed() -> None:
    out = await ValidationEngine().validate(_obs("insecure_cookie"), _CookieProber(None))
    assert out.confidence is not Confidence.CONFIRMED


async def test_insecure_cookie_missing_only_samesite_still_confirmed() -> None:
    out = await ValidationEngine().validate(
        _obs("insecure_cookie"), _CookieProber("sid=x; Secure; HttpOnly")
    )
    assert out.confidence is Confidence.CONFIRMED
