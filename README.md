# 🛡️ Email Threat Analyzer: Phishing Email Header Analyzer & Visualizer

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/pegomatongo-rgb/email-header-analyzer?quickstart=1)

Paste raw email headers and get an instant phishing triage report: the real
origin of the message vs. what the `From:` line claims, hand-evaluated
**SPF / DKIM / DMARC** against live DNS, IP geolocation + ASN ownership for
every hop, and an **email journey map**.

Built as a SOC Level 1 / Incident Response practice tool, similar in spirit to
MxToolbox or Microsoft Message Header Analyzer.

![Screenshot](docs/screenshot.png)

## Features

| Area | What it does |
|---|---|
| **Header parsing** | Uses Python's `email` package (handles folded headers), extracts From / Return-Path / Reply-To / Subject / Message-ID and every `Received:` hop in chronological order, with per-hop delay. |
| **Origin detection** | Finds the first *public* IP in the Received chain (private/loopback hops are skipped), which is the best evidence of where the mail really came from. |
| **SPF** | Hand-written evaluator (RFC 7208 subset: `ip4`, `ip6`, `a`, `mx`, `include`, `redirect`, `all`, 10-lookup limit) checks whether the origin IP is allowed to send for the envelope domain, and shows which mechanism matched. |
| **DKIM** | Parses `DKIM-Signature` tags, looks up `selector._domainkey.domain` to confirm the public key is published (or revoked), and checks alignment with the From domain. |
| **DMARC** | Fetches the policy (falls back to the organisational domain), then computes the result from SPF/DKIM alignment (relaxed or strict per `aspf`/`adkim`). |
| **Receiver verdict** | Reads the top-most `Authentication-Results` header (the only one you can trust) and compares it with our own checks. |
| **OSINT** | Batch geolocation + ASN/ISP + hosting/proxy flags via [ip-api.com](https://ip-api.com). |
| **Journey map** | Leaflet map with numbered hops; the red marker is the real origin. |
| **Risk score** | 0–100 score with an itemised list of reasons (auth failures, Reply-To/Return-Path mismatch, display-name spoofing, hosting/proxy origin…). |

## Try it online (no install)

Click **Open in GitHub Codespaces** above (you need a free GitHub account). GitHub starts a copy of the project in the cloud, installs everything and opens the analyzer in a new tab. Click **Load sample → Spoofed sender**, then **Analyze Threat**. The first start takes a minute or two. If the tab doesn't open by itself, open the **Ports** tab and click the globe icon next to port 8000.

The codespace runs on your own free monthly Codespaces hours, stops by itself after 30 minutes without use, and can be deleted at [github.com/codespaces](https://github.com/codespaces).

## Run it on your own computer

```bash
git clone https://github.com/pegomatongo-rgb/email-header-analyzer.git
cd email-header-analyzer
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

cd backend
uvicorn main:app --reload
```

Open **http://127.0.0.1:8000** and click **Load sample → Spoofed sender** to see it in action.

### Getting headers from your mail client
- **Gmail:** open the email → ⋮ → *Show original* → copy everything above the body.
- **Outlook (desktop):** File → Properties → *Internet headers*.
- **Outlook (web):** ⋯ → View → *View message source*.

## API

`POST /analyze`

```json
{ "headers": "Received: from ...\nFrom: ...\n..." }
```

Returns the parsed headers, `spf`, `dkim`, `dmarc`, `reported_auth`, `received_hops` (each with `geo`),
`origin`, and `risk` (`score`, `verdict`, `reasons`). Interactive docs at `/docs`.

## Project structure

```
backend/
  main.py         FastAPI app: /analyze endpoint, also serves the frontend
  parser.py       Header + Received-hop parsing
  dns_checker.py  SPF evaluator, DKIM key lookup, DMARC alignment
  geo.py          ip-api.com batch geolocation/ASN (cached)
  risk.py         Risk scoring rules
frontend/
  index.html, style.css, script.js, samples.js
tests/
  test_parser.py
```

## Tests

```bash
python -m pytest tests
```

## How the checks work (the short version)

- **SPF** asks: *"Is this IP allowed to send mail for the envelope sender's domain?"*
  The domain publishes a TXT record such as `v=spf1 ip4:1.2.3.0/24 include:_spf.google.com -all`.
  We walk it mechanism by mechanism against the origin IP.
- **DKIM** asks: *"Did the domain cryptographically sign this message?"* The `d=` and `s=` tags
  point to a public key in DNS at `s._domainkey.d`.
- **DMARC** ties both to the visible `From:` domain: at least one of SPF or DKIM must pass
  **and** align with it. The `p=` policy tells receivers what to do when it fails.

## Limitations

- DKIM signatures can't be cryptographically verified from headers alone (the body hash needs
  the message body), so the tool checks key publication + alignment and shows the receiver's verdict.
- SPF `ptr`, `exists` and macros are not evaluated.
- Organisational-domain detection uses a small built-in suffix list rather than the full Public Suffix List.
- DNS results reflect *today's* records, which may differ from when an old email was sent (e.g. rotated DKIM keys).
- ip-api.com free tier is HTTP-only and rate limited (45 req/min); IPs are batched and cached.

## Tech stack
Python · FastAPI · dnspython · requests · Leaflet.js · ip-api.com
