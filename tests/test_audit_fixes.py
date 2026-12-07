"""Regression tests for verified audit findings (see docs / audit report).

Each test encodes a specific, adversarially-verified defect and asserts the
fixed behaviour so the vulnerability cannot silently return.
"""

from __future__ import annotations

import hashlib

import pytest

from vantage.adapters.http import FetchResult
from vantage.adapters.native.headers import HeadersAdapter, _cookie_attributes, _safe_headers
from vantage.domain import (
    Confidence,
    Evidence,
    EvidenceKind,
    HttpMessage,
    Location,
    NetworkMode,
    Observation,
    ResourceLimits,
    Severity,
    UnifiedFinding,
)
from vantage.domain.target import ScopeRule, ScopeRuleKind
from vantage.engines.adapter import ContainerSpec
from vantage.engines.sandbox import LocalSubprocessRunner
from vantage.findings.correlation import CorrelationEngine
from vantage.findings.proof import ProofEngine, _canonical
from vantage.findings.risk import RiskEngine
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


# --------------------------------------------------------------------------- #
# finding.py — evidence de-duplication (medium)                                #
# --------------------------------------------------------------------------- #
def test_evidence_digest_distinguishes_body_and_data() -> None:
    def ev(body: str, data: dict) -> Evidence:
        return Evidence(
            kind=EvidenceKind.HTTP_EXCHANGE,
            engine_id="e",
            summary="same summary",
            response=HttpMessage(status=200, url="https://h/x", body=body),
            data=data,
        )

    a = ev("alpha", {"k": 1})
    b = ev("beta", {"k": 1})
    c = ev("alpha", {"k": 2})
    assert a.digest() != b.digest()  # differ only by body
    assert a.digest() != c.digest()  # differ only by data
    assert a.digest() == ev("alpha", {"k": 1}).digest()  # identical -> dedup


# --------------------------------------------------------------------------- #
# correlation.py — validator FALSE_POSITIVE is authoritative (medium)          #
# --------------------------------------------------------------------------- #
def _cobs(engine: str, confidence: Confidence) -> Observation:
    return Observation(
        scan_id="s",
        run_id="r",
        engine_id=engine,
        engine_version="1",
        detector_id=f"{engine}-d",
        title="XSS",
        vuln_class="xss",
        severity=Severity.HIGH,
        confidence=confidence,
        location=Location(scheme="https", host="h.example.com", port=443, path="/x", method="GET"),
        evidence=[],
    )


def test_validator_false_positive_overrides_multi_engine_agreement() -> None:
    merged = CorrelationEngine("t", "s", "tg").correlate(
        [_cobs("zap", Confidence.FALSE_POSITIVE), _cobs("nuclei", Confidence.TENTATIVE)]
    )
    assert len(merged) == 1
    assert merged[0].confidence is Confidence.FALSE_POSITIVE


# --------------------------------------------------------------------------- #
# native/headers.py — redaction + per-cookie analysis (medium)                 #
# --------------------------------------------------------------------------- #
def test_safe_headers_redacts_credentials() -> None:
    safe = _safe_headers({"Set-Cookie": "sid=secret", "Authorization": "Bearer x", "Server": "n"})
    assert safe["Set-Cookie"] == "<redacted>"
    assert safe["Authorization"] == "<redacted>"
    assert safe["Server"] == "n"


def test_cookie_findings_flag_each_cookie_independently() -> None:
    loc = Location(scheme="https", host="h.example.com", port=443, path="/", method="GET")
    res = FetchResult(
        url="https://h.example.com/",
        status=200,
        headers={},
        body="",
        elapsed_ms=1.0,
        set_cookies=["good=1; Secure; HttpOnly; SameSite=Lax", "bad=2; Path=/"],
    )
    findings = HeadersAdapter()._cookie_findings(_dummy_request(), loc, res)
    titles = " ".join(f.title for f in findings)
    assert "bad" in titles  # the insecure cookie is flagged
    assert "good" not in titles  # a hardened sibling does not mask it, nor is it flagged


def test_cookie_attributes_ignores_value() -> None:
    # "secure" appearing in the VALUE must not count as the Secure attribute.
    assert "secure" not in _cookie_attributes("token=make-it-secure; HttpOnly")


# --------------------------------------------------------------------------- #
# sandbox.py — scoped egress fail-closed + path-only rewrite (high/medium)     #
# --------------------------------------------------------------------------- #
async def test_scoped_egress_without_proxy_fails_closed() -> None:
    spec = ContainerSpec(
        image="",
        args=[],
        network=NetworkMode.SCOPED_EGRESS,
        limits=ResourceLimits(timeout_seconds=10),
        binary="echo",
    )
    result = await LocalSubprocessRunner().run(spec)  # no proxy configured
    assert result.exit_code == 126
    assert b"scoped_egress" in result.stderr


def test_rewrite_only_touches_path_tokens() -> None:
    spec = ContainerSpec(image="", args=[], network=NetworkMode.NONE, limits=ResourceLimits())
    rw = LocalSubprocessRunner._rewrite
    assert rw("/out", spec, "/W", "/O") == "/O"
    assert rw("/out/report.json", spec, "/W", "/O") == "/O/report.json"
    # A URL that merely contains the token must be left untouched.
    assert rw("https://host/output/x", spec, "/W", "/O") == "https://host/output/x"
    assert rw("https://host/out/x", spec, "/W", "/O") == "https://host/out/x"


# --------------------------------------------------------------------------- #
# risk.py — explainable breakdown is exposed (low)                             #
# --------------------------------------------------------------------------- #
def test_risk_breakdown_is_exposed_on_finding() -> None:
    f = UnifiedFinding(
        tenant_id="t",
        scan_id="s",
        target_id="tg",
        fingerprint="fp",
        title="x",
        category="xss",
        severity=Severity.HIGH,
        confidence=Confidence.CONFIRMED,
        host="h",
        port=443,
        endpoint="/x",
    )
    out = RiskEngine().apply(f)
    assert out.risk_score > 0
    assert out.risk_factors  # factor breakdown surfaced, not discarded
    assert "severity_base" in out.risk_factors


def _dummy_request():
    from vantage.domain import Capability, EngineRunRequest

    return EngineRunRequest(
        scan_id="s",
        tenant_id="t",
        engine_id="vantage-headers",
        capabilities=[Capability.ANALYSIS_HEADERS],
        seed_urls=["https://h.example.com/"],
    )
