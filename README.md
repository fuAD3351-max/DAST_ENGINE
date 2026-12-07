# Vantage DAST

**Vantage** is a unified, license-governed **Dynamic Application Security
Testing** platform for *authorized* security testing. It orchestrates,
normalizes, validates, correlates and reports across a carefully selected set of
open-source security engines and a proprietary intelligence layer — so users see
**one product and one finding per issue**, not a pile of scanner outputs.

> ⚖️ **Authorized use only.** Vantage is a defensive product. Only test systems
> you own or are explicitly authorized to assess. A target is authorized by
> **proving control of the host** (an HTTP well-known file or DNS TXT token —
> like Google Search Console / ACME), or by an **audited admin attestation**
> for internal assets. There is no self-asserted "I am authorized" checkbox.
> See **[docs/authorization.md](docs/authorization.md)**.

> 🏷️ Open-source during development; intended to move to a closed, commercial
> license later. The architecture and license-governance layer assume a
> commercial distribution model from day one.

## What makes it one product

The proprietary layer owns the intelligence; open-source engines are pluggable
detection behind a uniform adapter boundary:

- **Scan Orchestrator** — a strict scan state machine with per-engine failure isolation.
- **Scope Engine** — the authorized-target gate (includes/excludes, private-IP guard).
- **Scan Planner** — picks *which tool to use per target* by capability + app kind (no "run every scanner").
- **Validation Engine** — baseline/differential re-verification; confidence, not noise.
- **Correlation Engine** — merges multi-engine observations into one unified finding.
- **Risk Engine** — deterministic, explainable 0–100 scoring.
- **License Governance** — a build gate over the tracked third-party inventory that blocks embedding RED-licensed (GPL/AGPL/custom) components recorded there, and fails on any unclassified license.
- **On-prem AI layer** — a local LLM (Qwen2.5/Qwen3 Apache-2.0 via llama.cpp or Ollama) *above* the engines that prioritizes, explains and triages findings; annotates only, never invents evidence; installed with the product (`vantage ai install`).
- **Proof-of-Vulnerability** — every finding carries a reproducible evidence bundle with a verdict (confirmed/corroborated/reported/disputed). The bundle always carries an integrity checksum (detects accidental change); it becomes **tamper-evident** when an evidence signing key is configured (HMAC). `--confirmed-only` gives the low-false-positive view. **This is the authentic result raw scanners don't provide** — see `docs/differentiators.md`.

Engines are selected by **capability**, so any engine can be swapped without
touching planning, correlation, risk or reporting.

## Engines

| Tier | Engines |
|---|---|
| Native (first-party) | crawler+JS, security headers/cookies/CORS, secret scan, TLS (cryptography), tech fingerprint, validation, correlation, risk |
| Isolated GREEN (arms-length) | **Nuclei, ffuf, katana, httpx, feroxbuster, ZAP, gitleaks, subfinder, dnsx, tlsx** (shipped adapters); schemathesis, prism, interactsh (declared) |
| Review-gated (YELLOW) | Semgrep (LGPL) — disabled until reviewed |
| External (bring-your-own-license) | **Burp Suite** via the customer's own licensed instance (API client only) |
| Blocked (RED) → replaced | trufflehog→gitleaks, sslyze/testssl→native TLS, wfuzz/dirsearch→ffuf/feroxbuster, whatweb→native+wappalyzergo, wapiti/w3af→ZAP+Nuclei |

See `docs/assessment/` for the full ecosystem assessment and license matrix.

## Try it against a vulnerable app

```bash
python examples/run_demo.py                  # scans a bundled vulnerable target, offline
python examples/run_demo.py --confirmed-only # only validated/corroborated findings
```
Or point it at your own local target: `vantage scan http://127.0.0.1:3000/ --authorize`.
See `docs/demo.md` (covers OWASP Juice Shop / DVWA too).

## Install

Full step-by-step Linux install: **[INSTALL.md](INSTALL.md)**. TL;DR:

```bash
git clone https://github.com/fuAD3351-max/DAST_ENGINE.git && cd DAST_ENGINE
python3 -m venv .venv && source .venv/bin/activate
pip install .
vantage version && vantage license check
```

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

vantage version
vantage license check           # license governance build gate
vantage engine list             # all engines, license class, usability
vantage engine detect           # which engine binaries are installed (Kali/host)

# Prove you control a remote host, then scan it (real authorization):
vantage target challenge https://target.you.own/     # issues a token + instructions
#   ...publish the token at /.well-known/vantage-verification.txt (or DNS TXT)...
vantage target verify https://target.you.own/ --token 'vantage-site-verification=...'
vantage scan https://target.you.own/ --ownership-token 'vantage-site-verification=...' \
    --profile standard --sandbox local --format markdown

# For a host you own/administer locally, operator attestation is enough:
vantage scan http://127.0.0.1:3000/ --authorize --sandbox local
```

`--sandbox`: `auto` (docker if present, else local) · `docker` (hardened
containers) · `local` (native Kali/host binaries) · `fake` (offline).

## Run on Kali / Linux (native tools)

Kali ships the engines as apt packages; Vantage runs them natively and
auto-detects what's installed:

```bash
sudo ./deploy/install-kali.sh --with-green-engines
vantage scan https://target.you.own/ --authorize --sandbox local
```

Or all-in-one container: `docker build -f deploy/Dockerfile.kali -t vantage:kali . && docker run -p 8080:8080 vantage:kali`.

## Web console (UI)

Vantage ships a self-contained web console served by the control plane — no
build step, no CDN, works air-gapped. Start the API and open it:

```bash
uvicorn vantage.api.app:app --host 0.0.0.0 --port 8080
# then browse to http://127.0.0.1:8080/  (also at /ui)
```
It shows the license-governed engine registry, registers a target then walks
you through **proving ownership** of it (publish the issued token, click
Verify) before any scan can start, and renders findings with severity, risk,
and the Proof-of-Vulnerability verdict per finding (with a "Confirmed only"
toggle).

## Control plane (API)

```bash
uvicorn vantage.api.app:app --host 0.0.0.0 --port 8080
# POST /targets {name, base_urls}          → id + ownership-verification challenge (token)
#   (publish the token at /.well-known/vantage-verification.txt or as a DNS TXT record)
# POST /targets/{id}/verify {method}       → authorizes IFF the token is observed on the host
# POST /targets/{id}/attest {admin_token, actor, reference}
#                                          → audited admin authorization for an internal asset
# POST /scans   {target_id, profile}       → scan_id + summary (403 unless target is authorized)
# GET  /scans/{id}/report?fmt=json|sarif|markdown
# GET  /engines                            → license-governed catalog
```

Environment: `VANTAGE_SANDBOX`, `VANTAGE_AUTODETECT`, `VANTAGE_DATABASE_URL`,
`VANTAGE_ADMIN_TOKEN` (required to use the admin-attestation path).

## Deployment

- **On-prem / private cloud:** `deploy/docker-compose.yml` (control plane +
  Postgres + Redis, docker sandbox).
- **Kali / Linux host:** `deploy/Dockerfile.kali`, `deploy/install-kali.sh`,
  `deploy/vantage.service` (systemd) — native engines.
- **Air-gapped:** local engine registry + self-hosted interactsh (design in
  `docs/architecture/product-roadmap.md`).

## Development

```bash
ruff check src tests && ruff format --check src tests
mypy                 # strict
pytest -q            # offline; fakes all network/sandbox
```

CI (`.github/workflows/ci.yml`) runs lint, format, strict types, tests, the
**license gate**, engine verification, and SBOM generation.

## Layout

Vantage is **polyglot** (see `docs/architecture/language-strategy.md`): a Python
control plane, a Go egress proxy, and engines in Go/Java/Rust/Python — all
speaking the language-agnostic JSON-Schema contracts in `contracts/`.

```
contracts/      language-agnostic JSON-Schema (generated from the models)
ai/             model-lock.yaml (pinned on-prem LLM installed with the product)
components/
  egress-proxy/ Go scope-enforcing forward proxy (stdlib only) + tests
src/vantage/
  domain/       shared contracts (targets, scans, engines, findings)
  scope/        authorized-target scope engine
  governance/   license policy + inventory + build gate
  engines/      registry, adapter interface, sandbox runners, detection
  adapters/     native/ (first-party) · oss/ (isolated) · external/ (BYOL)
  planner/      capability-based scan planner
  scan/         orchestrator (state machine) + validation engine
  findings/     taxonomy, correlation, risk, reporting, proof (evidence bundles)
  knowledge/    request knowledge base (dedup)
  persistence/  SQLAlchemy models + repositories
  api/          FastAPI control plane + web console (api/static/console.html)
  cli/          Typer CLI
  ai/           on-prem LLM providers + analyst (above the engines)
  config.py     persisted AI model/provider selection
engines/manifests/  one YAML per engine   engines/engine-lock.yaml  pinned versions/digests
third_party/        policy, inventory, licenses, notices, SBOM
deploy/             Dockerfiles, compose, Kali installer, systemd
docs/               assessment + architecture + roadmap
```

## License & attribution

Vantage's own code is proprietary (`LicenseRef-Vantage-Proprietary`).
Third-party components and their licenses are tracked in
`third_party/inventory/third_party_inventory.yaml` and attributed in
`third_party/notices/NOTICE.md`. Respect every third-party license; the build
gate enforces the policy.
