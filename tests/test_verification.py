"""Target ownership-verification tests — real authorization, not a checkbox."""

from __future__ import annotations

from vantage.domain.target import AuthorizationMethod
from vantage.scope.verification import (
    HttpFetcher,
    TargetVerifier,
    challenge_for,
    new_token,
)


class FakeFetcher(HttpFetcher):
    def __init__(self, status: int, body: str) -> None:
        super().__init__()
        self._status = status
        self._body = body
        self.urls: list[str] = []

    async def get_text(self, url: str) -> tuple[int, str]:
        self.urls.append(url)
        return self._status, self._body


def test_tokens_are_unique_and_prefixed() -> None:
    a, b = new_token(), new_token()
    assert a != b
    assert a.startswith("vantage-site-verification=")


def test_challenge_points_at_well_known_on_target_host() -> None:
    token = new_token()
    ch = challenge_for("https://app.example.com/portal/", token)
    assert ch.http_url == "https://app.example.com/.well-known/vantage-verification.txt"
    assert token in ch.dns_record
    assert token in ch.instructions


async def test_http_verification_succeeds_when_token_served() -> None:
    token = new_token()
    verifier = TargetVerifier(fetcher=FakeFetcher(200, f"{token}\n"))
    result = await verifier.verify("https://app.example.com/", token, "http_file")
    assert result.verified is True
    assert result.method is AuthorizationMethod.HTTP_FILE


async def test_http_verification_fails_when_token_absent() -> None:
    token = new_token()
    verifier = TargetVerifier(fetcher=FakeFetcher(200, "nothing here"))
    result = await verifier.verify("https://app.example.com/", token, "http_file")
    assert result.verified is False
    assert result.method is None


async def test_http_verification_fetches_only_the_well_known_path() -> None:
    token = new_token()
    fetcher = FakeFetcher(404, "")
    await TargetVerifier(fetcher=fetcher).verify("https://evil.example.com/", token, "http_file")
    # The verifier must only ever hit the well-known path on the claimed host.
    assert fetcher.urls == ["https://evil.example.com/.well-known/vantage-verification.txt"]


async def test_wrong_token_does_not_verify() -> None:
    served = new_token()
    requested = new_token()
    verifier = TargetVerifier(fetcher=FakeFetcher(200, served))
    result = await verifier.verify("https://app.example.com/", requested, "http_file")
    assert result.verified is False


async def test_dns_verification_without_extra_reports_clearly() -> None:
    # No dnspython installed in the test env → clear, non-crashing failure.
    result = await TargetVerifier().verify("https://app.example.com/", new_token(), "dns_txt")
    assert result.verified is False
    assert "dns" in result.detail.lower()
