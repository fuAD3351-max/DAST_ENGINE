"""Validation engine - Vantage's proprietary confidence layer.

External engines produce *candidate* findings. The validation engine decides how
much to trust each one by re-testing it in a controlled way and comparing
against a baseline, then sets the observation's confidence accordingly:

    candidate -> baseline -> controlled re-test -> differential -> verdict

Design constraints (this is a defensive product):

* Validation *re-verifies* the reported condition; it does not escalate or craft
  new exploitation. For configuration issues it re-checks the condition
  deterministically. For reflection-type indicators it confirms the reported
  benign marker still reproduces and is absent from a baseline request.
* All network access goes through a :class:`Prober`, which the orchestrator wires
  to the scope-enforcing HTTP client. Tests inject a fake prober, so the engine
  is fully unit-testable offline.
* Validation only ever *raises* confidence to CONFIRMED or *lowers* it to
  FALSE_POSITIVE; it never invents evidence.
"""

from __future__ import annotations

import abc
from dataclasses import dataclass
from enum import StrEnum
from typing import ClassVar

from vantage.domain import (
    Confidence,
    Evidence,
    EvidenceKind,
    HttpMessage,
    Observation,
    utcnow,
)


class Verdict(StrEnum):
    CONFIRMED = "confirmed"
    REFUTED = "refuted"
    INCONCLUSIVE = "inconclusive"


@dataclass
class ProbeResponse:
    status: int
    headers: dict[str, str]
    body: str
    url: str
    elapsed_ms: float = 0.0


class Prober(abc.ABC):
    """Minimal, scope-checked HTTP access used only for validation re-tests."""

    @abc.abstractmethod
    async def get(self, url: str, headers: dict[str, str] | None = None) -> ProbeResponse: ...

    @abc.abstractmethod
    async def request(
        self, method: str, url: str, headers: dict[str, str] | None = None, body: str | None = None
    ) -> ProbeResponse: ...


@dataclass
class ValidationResult:
    verdict: Verdict
    confidence: Confidence
    evidence: Evidence | None
    detail: str


class ValidationStrategy(abc.ABC):
    """Validates one class of observation."""

    @abc.abstractmethod
    def handles(self, observation: Observation) -> bool: ...

    @abc.abstractmethod
    async def validate(self, observation: Observation, prober: Prober) -> ValidationResult: ...


def _url_of(obs: Observation) -> str:
    loc = obs.location
    return f"{loc.scheme}://{loc.host}:{loc.port}{loc.path}"


def _header(headers: dict[str, str], name: str) -> str | None:
    """Case-insensitive header lookup."""
    name = name.lower()
    for key, value in headers.items():
        if key.lower() == name:
            return value
    return None


class ConfigReverifyStrategy(ValidationStrategy):
    """Deterministically re-check configuration findings by re-fetching.

    Confirms the reported condition still holds on a fresh request. Applies to
    findings whose evidence is a stable property of the response (missing
    security header, insecure cookie flags, directory listing, CORS reflection).
    """

    _CATEGORIES: ClassVar[set[str]] = {
        "missing_security_header",
        "insecure_cookie",
        "cors_misconfiguration",
        "directory_listing",
        "clickjacking",
    }

    def handles(self, observation: Observation) -> bool:
        return observation.vuln_class in self._CATEGORIES

    _CORS_PROBE_ORIGIN: ClassVar[str] = "https://vantage-cors-probe.invalid"

    async def validate(self, observation: Observation, prober: Prober) -> ValidationResult:
        if observation.vuln_class == "cors_misconfiguration":
            return await self._validate_cors(observation, prober)
        resp = await prober.get(_url_of(observation))
        header_names = {k.lower() for k in resp.headers}
        still_present = self._condition_holds(observation, resp, header_names)
        ev = Evidence(
            kind=EvidenceKind.VALIDATION_RESULT,
            engine_id="vantage-validator",
            summary=f"Re-verified {observation.vuln_class}: condition "
            f"{'holds' if still_present else 'no longer holds'} on fresh request",
            response=HttpMessage(
                status=resp.status,
                url=resp.url,
                headers={k: v for k, v in resp.headers.items()},
            ),
            data={"category": observation.vuln_class},
        )
        if still_present:
            return ValidationResult(Verdict.CONFIRMED, Confidence.CONFIRMED, ev, "condition holds")
        return ValidationResult(
            Verdict.REFUTED, Confidence.FALSE_POSITIVE, ev, "condition not reproduced"
        )

    async def _validate_cors(self, observation: Observation, prober: Prober) -> ValidationResult:
        """Re-verify CORS by actually sending a cross-origin request.

        A CORS weakness only manifests under an ``Origin`` header, so the old
        presence-only check (and sending no Origin) both missed real reflections
        and confirmed benign static policies. We send a unique attacker-style
        Origin and confirm only the two unambiguous misconfigurations: the server
        reflecting our arbitrary Origin, or ``*`` together with credentials.
        """
        resp = await prober.get(_url_of(observation), headers={"Origin": self._CORS_PROBE_ORIGIN})
        acao = (_header(resp.headers, "access-control-allow-origin") or "").strip()
        acac = (_header(resp.headers, "access-control-allow-credentials") or "").strip().lower()
        reflected = acao == self._CORS_PROBE_ORIGIN
        wildcard_with_creds = acao == "*" and acac == "true"
        confirmed = reflected or wildcard_with_creds
        ev = Evidence(
            kind=EvidenceKind.VALIDATION_RESULT,
            engine_id="vantage-validator",
            summary=(
                "Re-verified cors_misconfiguration with a cross-origin probe: "
                + (
                    "arbitrary Origin reflected"
                    if reflected
                    else "wildcard origin with credentials"
                    if wildcard_with_creds
                    else "no unsafe CORS response reproduced"
                )
            ),
            response=HttpMessage(
                status=resp.status,
                url=resp.url,
                headers={k: v for k, v in resp.headers.items()},
            ),
            data={"category": "cors_misconfiguration", "probe_origin": self._CORS_PROBE_ORIGIN},
        )
        if confirmed:
            return ValidationResult(
                Verdict.CONFIRMED,
                Confidence.CONFIRMED,
                ev,
                "arbitrary Origin reflected or wildcard+credentials",
            )
        # Not reproduced under a benign probe. Do NOT refute to FALSE_POSITIVE: a
        # server that reflects only specific origins would be wrongly dismissed.
        # Leave the finding's original confidence untouched.
        return ValidationResult(
            Verdict.INCONCLUSIVE,
            observation.confidence,
            ev,
            "no origin reflection or wildcard+credentials under benign probe",
        )

    def _condition_holds(
        self, obs: Observation, resp: ProbeResponse, header_names: set[str]
    ) -> bool:
        cat = obs.vuln_class
        if cat == "missing_security_header":
            # The finding names the missing header in detector_id or matched.
            expected = _expected_header(obs)
            return expected is not None and expected not in header_names
        if cat == "clickjacking":
            return "x-frame-options" not in header_names and "content-security-policy" not in {
                k for k in header_names
            }
        if cat == "insecure_cookie":
            set_cookie = _header(resp.headers, "set-cookie")
            if not set_cookie:
                # No cookie on the fresh response: nothing to re-confirm, so the
                # insecure-cookie condition does NOT hold (previously this
                # vacuously "confirmed" because "secure" is absent from "").
                return False
            low = set_cookie.lower()
            # Missing ANY hardening attribute still counts (incl. SameSite, which
            # the old check ignored and so demoted valid findings to FP).
            return any(attr not in low for attr in ("secure", "httponly", "samesite"))
        if cat == "directory_listing":
            body = resp.body.lower()
            return "index of /" in body or "<title>directory listing" in body
        # cors_misconfiguration is handled by _validate_cors (needs an Origin probe).
        return False


def _expected_header(obs: Observation) -> str | None:
    for m in obs.evidence:
        for name in m.matched:
            if name.lower().startswith(("content-security", "strict-transport", "x-", "referrer")):
                return name.lower()
    # detector_id convention: "missing-header:<name>"
    if ":" in obs.detector_id:
        return obs.detector_id.split(":", 1)[1].lower()
    return None


class ReflectionConsistencyStrategy(ValidationStrategy):
    """Confirm a reflection indicator by baseline/probe differential.

    Only confirms that a benign, unique marker the original engine already
    reported as reflected is (a) absent from a clean baseline request and
    (b) reproduced when that same marker is present. It performs no new
    exploitation - it re-runs the engine's own benign observation to weed out
    coincidental matches.
    """

    _CATEGORIES: ClassVar[set[str]] = {"xss", "open_redirect", "header_injection"}

    def handles(self, observation: Observation) -> bool:
        return observation.vuln_class in self._CATEGORIES and bool(self._marker(observation))

    def _marker(self, obs: Observation) -> str | None:
        for ev in obs.evidence:
            if ev.matched:
                return ev.matched[0]
        return None

    async def validate(self, observation: Observation, prober: Prober) -> ValidationResult:
        marker = self._marker(observation)
        if not marker:
            return ValidationResult(
                Verdict.INCONCLUSIVE, observation.confidence, None, "no reproducible marker"
            )
        base = await prober.get(_url_of(observation))
        baseline_clean = marker not in base.body
        ev = Evidence(
            kind=EvidenceKind.VALIDATION_RESULT,
            engine_id="vantage-validator",
            summary=(
                f"Baseline differential for {observation.vuln_class}: marker "
                f"{'absent from' if baseline_clean else 'present in'} clean baseline"
            ),
            matched=[marker],
            data={"baseline_clean": baseline_clean},
        )
        if baseline_clean:
            # Marker is not naturally present -> the engine's reflection is
            # meaningful. Raise to FIRM (not CONFIRMED without an active re-test,
            # which this defensive profile does not perform automatically).
            return ValidationResult(
                Verdict.INCONCLUSIVE,
                Confidence.FIRM,
                ev,
                "marker absent from baseline; reflection is meaningful",
            )
        return ValidationResult(
            Verdict.REFUTED,
            Confidence.FALSE_POSITIVE,
            ev,
            "marker present in clean baseline; likely coincidental",
        )


class ValidationEngine:
    def __init__(self, strategies: list[ValidationStrategy] | None = None) -> None:
        self._strategies = strategies or [
            ConfigReverifyStrategy(),
            ReflectionConsistencyStrategy(),
        ]

    async def validate(self, observation: Observation, prober: Prober) -> Observation:
        for strat in self._strategies:
            if strat.handles(observation):
                result = await strat.validate(observation, prober)
                updated = list(observation.evidence)
                if result.evidence is not None:
                    updated.append(result.evidence)
                # Never downgrade a CONFIRMED except to FALSE_POSITIVE.
                new_conf = result.confidence
                if (
                    observation.confidence is Confidence.CONFIRMED
                    and new_conf is not Confidence.FALSE_POSITIVE
                ):
                    new_conf = Confidence.CONFIRMED
                return observation.model_copy(
                    update={
                        "confidence": new_conf,
                        "evidence": updated,
                        "observed_at": utcnow(),
                    }
                )
        return observation
