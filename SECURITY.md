# Security

This covers the **local version** of AI Phish Checker. It runs on one PC, on `127.0.0.1`, and
is not deployed. Several controls a public site needs are designed but **not built yet**; they
are listed under "Not yet in place". The full threat model and plan are in
[docs/PLAN.md](docs/PLAN.md).

## Threat model summary

Attackers considered: anonymous visitors and bots, and phishers who control both the pasted text
and the websites being checked. The threats are mapped to the OWASP Top 10 for LLM Applications
(2025), the OWASP Top 10 for Agentic Applications (2026) and the OWASP Top 10 (2025).

| # | Threat | Main controls | Status |
|---|---|---|---|
| T1 | Pasted text tells the model to report "no threats" | Text passed as JSON data; system prompt rules; Web Risk floor and evidence checks in Python; injection test suite | In place |
| T2 | Instructions hidden in lookup results | Tools return only allow-listed fields (no page text, registrant details or free text) | In place |
| T3 | Model is steered into looking up attacker-chosen URLs, or into calling tools in a loop | Tools accept only a link ID from Python's own list; at most 5 tool calls; private and non-web addresses dropped; the app never opens submitted links | In place |
| T4 | A live scan "clicks" a tracking or one-click link | Default lookups never visit links; live scans (urlscan.io) are off and would need the visitor's opt-in | In place |
| T5 | Bots run up API costs (denial of wallet) | Per-check limits (10 KB, 5 links, 5 tool calls, token cap, 60 s); spend limits at the providers | **Partly**: bot protection, per-visitor limits and daily caps are not built |
| T6 | Spoofed `X-Forwarded-For` to dodge limits | Only the trusted proxy hop is used (0 hops locally) | Built; relevant once limits exist |
| T7 | Script injection through the model's output or echoed links | Escaped templates; strict Content-Security-Policy with no inline scripts; links shown unclickable | In place |
| T8 | Overreliance on "no known threats", or invented evidence | Never says "safe"; evidence grounding; disclaimer; Google advisory notice; failures shown as failures | In place |
| T9 | Personal data leaks through logs or storage | Nothing stored; logs are allow-listed event fields only; access log off; usernames and passwords in links removed before any lookup | In place |
| T10 | Phishers pre-test links against the tool | Accepted risk; would be reduced by rate limits | Accepted |
| T11 | Errors fail open | Every failure (API, refusal, timeout, bad output) becomes "we couldn't complete this check"; Web Risk hits still reported | In place |
| T12 | Secrets leak or settings are unsafe | Keys only in `.env` (git-ignored); production settings refuse output checks off and missing keys; API docs routes disabled | In place for local use |
| T13 | Compromised or changed dependency | All dependencies pinned with hashes and installed with `--require-hashes`; `pip-audit` | In place (no container yet) |
| T14 | System prompt extracted | The prompt contains no secrets | Accepted |

## Controls in place

- **Link handling.** Links are extracted and normalized in Python. Only `http`/`https` links to
  public addresses are kept, with at most 5 per check. Usernames and passwords inside links are
  removed before anything is sent to Google, a registry or Claude, and are never logged.
- **Read-only lookups.** Google Web Risk uses the Lookup API only; a test checks that no other
  Web Risk endpoint exists in the code. RDAP queries go only to registry servers in IANA's
  official list, and redirects are not followed. Responses are size-capped and reduced to
  allow-listed fields.
- **Agent limits.** Strict tool schemas, link IDs only, at most 5 tool calls, a 60-second
  deadline and a fixed output schema. Refusals, cut-off answers and API errors are handled
  explicitly.
- **Python output checks.** The Web Risk floor; "no known threats found" only when every link
  was checked; grounded evidence; banned "safe" wording; links made unclickable; the model's
  text discarded when its verdict is overruled. The setting that switches these checks off is
  for tests only, and production settings refuse it.
- **Web page.** Escaped templates, a strict Content-Security-Policy, `frame-ancestors 'none'`,
  `nosniff`, `no-referrer`, `no-store`, request-size limits, no server header, and API docs
  routes turned off. HSTS is sent only in production.
- **Privacy.** Nothing pasted is stored. Logs record events and counts only, never text, links,
  domains or IP addresses. Tests check this with canary values.
- **Supply chain.** Hashed lock files, an exact pin for ioc-finder, and the public suffix list
  bundled in a pinned package, never downloaded at runtime.

## Cost controls

- **Google Cloud:** a $5 budget alert on the project. A budget alert sends a notification; it
  does not stop spending. Web Risk is used only through the Lookup API, which is free up to
  100,000 lookups a month. The API key is restricted to the Web Risk API.
- **Anthropic:** a $10 monthly spend limit in the Anthropic Console. In the local version this
  is the only cap on Claude spending.
- **Key expiry:** the Anthropic API key was created to expire after 30 days, so a leaked key
  stops working on its own.
- **Per check:** at most 5 tool calls, a capped response length and a 60-second deadline.
  Measured cost is about $0.0007 per check (74 real checks during testing cost $0.051 in total).

## Not yet in place

These are planned in [docs/PLAN.md](docs/PLAN.md) and needed before any public launch:

- Bot protection (Cloudflare Turnstile).
- Per-visitor rate limits, using a daily-rotating keyed hash of the IP address instead of
  the IP itself.
- App-level daily check and spending caps.
- Deployment hardening: container image, least-privilege service account, Google Secret
  Manager, HTTPS, and a logging exclusion so the cloud request logs don't keep visitor IPs.
- An accuracy evaluation on labelled real phishing and legitimate samples.
- An independent security review.

The Content-Security-Policy allows no third-party origins. Stage 5 will add Cloudflare's
Turnstile origin when bot protection is built.

## Future idea: keyless cloud authentication

On Google Cloud, the app could call Web Risk with its Cloud Run service account instead of an
API key, so there's no Google key to store or leak. The Anthropic Console also offers keyless
connection options for code running on Google Cloud, which may remove the need for a Claude API
key. Both are ideas to evaluate during deployment and are not implemented.

## Reporting a security issue

Please don't report security issues in a public issue. Use GitHub's private vulnerability
reporting for this repository (the **Security** tab, then **Report a vulnerability**), and
include steps to reproduce.

This is a local, non-deployed project, so please don't test against any system you don't own.
