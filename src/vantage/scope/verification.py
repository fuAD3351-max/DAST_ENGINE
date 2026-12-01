"""Target ownership verification — real authorization, not a self-asserted checkbox.

Before Vantage will test a target, the requester must prove they control it, the
same way Google Search Console / Let's Encrypt prove domain control:

* **HTTP file** — serve a Vantage-issued token at
  ``/.well-known/vantage-verification.txt`` on the target host, or
* **DNS TXT** — publish the token as a TXT record on the target host.

Only after the token is observed does the target receive an
:class:`AuthorizationRecord`. A checkbox proves nothing and is never sufficient.

Enterprise/on-prem installs may instead authorize an internal asset through an
*authenticated admin* attestation (recorded in the audit log with the actor) —
that is a different, accountable path gated by an admin credential, not a public
self-assertion.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from urllib.parse import urlsplit

from vantage.domain.target import AuthorizationMethod

WELL_KNOWN_PATH = "/.well-known/vantage-verification.txt"
TOKEN_PREFIX = "vantage-site-verification"  # noqa: S105 - a public label, not a secret


def new_token() -> str:
    """A unique, unguessable verification token for a target."""
    return f"{TOKEN_PREFIX}={secrets.token_urlsafe(32)}"


@dataclass
class VerificationChallenge:
    token: str
    http_url: str
    http_path: str
    dns_record: str
    instructions: str


def challenge_for(base_url: str, token: str) -> VerificationChallenge:
    parts = urlsplit(base_url)
    scheme = (parts.scheme or "https").lower()
    host = (parts.hostname or "").lower()
    port = f":{parts.port}" if parts.port else ""
    http_url = f"{scheme}://{host}{port}{WELL_KNOWN_PATH}"
    return VerificationChallenge(
        token=token,
        http_url=http_url,
        http_path=WELL_KNOWN_PATH,
        dns_record=f'{host}.  IN  TXT  "{token}"',
        instructions=(
            f"Prove you control {host} by ONE of:\n"
            f"  (A) serve the token at {http_url}\n"
            f'      e.g. printf "{token}" > .well-known/vantage-verification.txt\n'
            f'  (B) add a DNS TXT record on {host} with value "{token}"\n'
            "then verify the target."
        ),
    )


@dataclass
class VerificationResult:
    verified: bool
    method: AuthorizationMethod | None
    detail: str


class HttpFetcher:
    """One-shot fetch of the well-known token file (pre-authorization).

    Intentionally separate from the scope-enforcing scan client: it only ever
    GETs the exact well-known path on the host the requester claims, so it cannot
    be used to reach arbitrary URLs.
    """

    def __init__(self, timeout: float = 10.0, max_bytes: int = 4096) -> None:
        self._timeout = timeout
        self._max_bytes = max_bytes

    async def get_text(self, url: str) -> tuple[int, str]:
        import httpx

        try:
            async with httpx.AsyncClient(timeout=self._timeout, follow_redirects=False) as client:
                resp = await client.get(url)
                body = resp.content[: self._max_bytes].decode("utf-8", "replace")
                return resp.status_code, body
        except Exception as exc:
            return 0, f"error: {exc}"


class DnsResolver:
    """TXT record lookup. Uses dnspython when available (optional 'dns' extra)."""

    async def txt_records(self, host: str) -> list[str]:
        import asyncio
        import importlib.util

        if importlib.util.find_spec("dns") is None:
            return []

        def _lookup() -> list[str]:
            import dns.resolver  # type: ignore[import-not-found]

            out: list[str] = []
            try:
                for rdata in dns.resolver.resolve(host, "TXT"):
                    out.append(b"".join(rdata.strings).decode("utf-8", "replace"))
            except Exception:
                return []
            return out

        return await asyncio.to_thread(_lookup)


class TargetVerifier:
    def __init__(
        self, fetcher: HttpFetcher | None = None, resolver: DnsResolver | None = None
    ) -> None:
        self._fetcher = fetcher or HttpFetcher()
        self._resolver = resolver or DnsResolver()

    async def verify(
        self, base_url: str, token: str, method: str = "http_file"
    ) -> VerificationResult:
        challenge = challenge_for(base_url, token)
        if method == "http_file":
            status, body = await self._fetcher.get_text(challenge.http_url)
            if status == 200 and token in body:
                return VerificationResult(
                    True, AuthorizationMethod.HTTP_FILE, f"token found at {challenge.http_path}"
                )
            return VerificationResult(
                False, None, f"token not found at {challenge.http_url} (status {status})"
            )
        if method == "dns_txt":
            host = (urlsplit(base_url).hostname or "").lower()
            records = await self._resolver.txt_records(host)
            if any(token in r for r in records):
                return VerificationResult(
                    True, AuthorizationMethod.DNS_TXT, "token found in DNS TXT"
                )
            if not records:
                return VerificationResult(
                    False, None, "no TXT records found (DNS verification needs the 'dns' extra)"
                )
            return VerificationResult(False, None, "token not present in DNS TXT records")
        return VerificationResult(False, None, f"unknown verification method: {method}")
