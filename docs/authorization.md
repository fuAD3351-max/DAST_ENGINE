# Authorization — proving you may test a target

A scanner that lets anyone tick **"I am authorized"** and point it at
`victim.example.com` is not a security product; it is an attack tool with a
disclaimer. Vantage refuses to scan a target until it holds a real
**authorization record**, and a self-assertion never produces one.

There are two ways to obtain that record.

## 1. Proven host control (default, for any reachable host)

This is the same proof model as Google Search Console, ACME/Let's Encrypt and
cloud-provider domain validation: you demonstrate control of the host by
publishing a server-issued secret where only someone with control could put it.

1. **Get a challenge.** Vantage issues a unique, unguessable token
   (`vantage-site-verification=<random>`).
   - API: `POST /targets {name, base_urls}` → returns the token and challenge.
   - CLI: `vantage target challenge https://app.example.com/`
2. **Publish the token** on the target host by **one** of:
   - **HTTP file** — serve it at
     `https://app.example.com/.well-known/vantage-verification.txt`
   - **DNS TXT** — add a TXT record on the host with the token as its value.
3. **Verify.** Vantage fetches *only* the well-known path (or resolves the TXT
   record) and authorizes the target **only if it observes the exact token**.
   - API: `POST /targets/{id}/verify {"method": "http_file"}` (or `"dns_txt"`)
   - CLI: `vantage target verify https://app.example.com/ --token '...'`

Only after the token is observed does the target receive an
`AuthorizationRecord` (`method = http_file` or `dns_txt`). The verifier is
deliberately separate from the scan client and can reach nothing but the
well-known path on the claimed host, so it cannot be turned into a request
proxy. It does not follow redirects, and it reads at most a few KB.

DNS verification needs the optional `dns` extra (dnspython); without it,
DNS checks fail cleanly and tell you so — they never silently "pass".

## 2. Audited admin attestation (for internal assets)

Some targets can't publish a public token — an internal app behind a VPN, a
pre-production host, an appliance. For these, an **authenticated operator**
records a written authorization. This is accountable, not anonymous:

- It requires the `VANTAGE_ADMIN_TOKEN` secret (set on the control plane).
  Without the correct token the request is **refused (403)** — it is not a
  public self-service path.
- The attestation is recorded with the **actor** and an optional
  ticket/contract **reference**, so every authorization is traceable to a
  person and a paper trail (`method = signed_attestation`).

API: `POST /targets/{id}/attest {"admin_token": "...", "actor": "jdoe",
"reference": "CHG-1234"}`.

## CLI: local operator attestation

`vantage scan <url> --authorize` attests, as the operator running the command
on that machine, that you own or administer the host and accept responsibility
— the normal path for scanning your own lab or `localhost`. For a **remote**
host, prefer proven control: run `vantage target verify` and pass
`vantage scan <url> --ownership-token '<token>'`, which re-verifies ownership
live before the scan starts and records authorization as proven control, not
assertion.

## What is explicitly *not* accepted

- A request body field like `authorized: true` — **ignored.** Creating a target
  always yields an unverified target and an ownership challenge.
- A UI checkbox — **removed.** The console walks you through publishing and
  verifying the token instead.
- Any scan against a target with no valid `AuthorizationRecord` — **refused with
  HTTP 403** at scan creation.

## Threat model note

Host-control proof stops the headline abuse: scanning a domain you don't
control. It does not, by itself, prove you have *legal* permission to test
(ownership of a host ≠ a signed engagement). Keep your rules-of-engagement and
contracts outside the tool; Vantage enforces the technical precondition
(control of the target) and records who attested the rest.
