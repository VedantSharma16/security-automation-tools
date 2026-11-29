# phishlens

A static phishing email analyzer for SOC / incident-response triage. Point it at
a reported `.eml` (or a folder of them) and it returns a verdict, a 0–100 risk
score, every piece of evidence behind that score mapped to MITRE ATT&CK,
defanged IOCs ready for a blocklist, and concrete response steps. An optional
Claude-written analyst narrative sits on top, hardened against prompt
injection from the email itself.

It runs fully offline with the standard library alone. No attachment is ever
opened or executed: everything is byte-level static inspection.

```
$ phishlens analyze tests/fixtures/credential_phish.eml

# Phishing Analysis: MALICIOUS (100/100)
- From: PayPal Security <service@paypa1-support.com>
- Reply-To: paypal.resolution.team@gmail.com
- Authentication: spf=softfail, dkim=none, dmarc=fail

| Severity | Category | Finding                                                         |
|----------|----------|-----------------------------------------------------------------|
| CRITICAL | url      | Lookalike domain: homoglyph substitution imitating 'paypal'      |
| HIGH     | header   | DMARC authentication failed                                      |
| HIGH     | header   | Display name claims to be 'paypal' but sender domain is not      |
| HIGH     | url      | Link text shows 'paypal.com' but points to 'paypa1-support.com'  |
| HIGH     | url      | Embedded HTML form submits to 198.51.100.23                      |
| ...      |          |                                                                  |
```

## What it detects

**Headers / sender identity**
- SPF, DKIM, DMARC failures (only the top-most `Authentication-Results` is trusted, since lower ones can be forged by the sender)
- Reply-To pointing to a different domain (HIGH when it's a freemail account, a common BEC pattern)
- Display-name brand impersonation (`"Microsoft 365 Team" <alerts@m365-notify.example>`)
- Return-Path / Message-ID inconsistencies (suppressed when DMARC passes, so ESP bounce domains don't false-positive)

**URLs** (from plain text, HTML anchors, and `<form action>`)
- Lookalike domains: brand embedded in a foreign domain, homoglyphs (`paypa1`, `rnicrosoft`, Cyrillic `аpple` / punycode), and typosquats by edit distance
- Anchor text showing one domain while the `href` goes to another
- Raw IP hosts (including decimal-encoded `http://3232235777/`), `user@host` disguise, URL shorteners, punycode, high-abuse TLDs, deep subdomain nesting, credential pages over plain HTTP

**Attachments** (content-aware, by magic bytes, not just filename)
- Double extensions (`invoice.pdf.exe`) and right-to-left-override filenames
- PE executables disguised as documents
- ISO/IMG/VHD containers (Mark-of-the-Web bypass)
- Macro-enabled Office files and embedded `vbaProject.bin`
- HTML smuggling (`atob` + `Blob` + `createObjectURL`) and local credential-capture HTML forms
- PDFs with `/JavaScript`, `/OpenAction`, `/Launch`
- ZIPs containing scripts/executables, and password-protected ZIPs that evade gateway scanning

**Content** (deliberately low weight)
- Urgency, account-suspension threats, credential lures, payment/bank-detail change requests (BEC), MFA/QR lures

## Scoring

Each finding is weighted by severity. Repeats of the same rule have
diminishing returns (ten lookalike links aren't ten times worse than one).
Content-only signals are capped at 20 points, so a pushy marketing email can't
reach a phishing verdict without a technical indicator, while any single
CRITICAL technical indicator sets a floor of `LIKELY_PHISHING`.

| Score | Verdict |
|---|---|
| 0–14 | `CLEAN` |
| 15–39 | `SUSPICIOUS` |
| 40–69 | `LIKELY_PHISHING` |
| 70–100 | `MALICIOUS` |

## Install

```bash
cd phishing-analyzer
pip install -e .            # core, no dependencies
pip install -e ".[llm]"     # + Claude narrative
pip install -e ".[dev]"     # + pytest
```

## Usage

```bash
phishlens analyze message.eml                         # Markdown report to stdout
phishlens analyze message.eml --format json --out r.json
phishlens analyze reported/ --iocs-csv iocs.csv       # batch a folder, export IOCs for SIEM/blocklist
phishlens analyze message.eml --brands my_brands.json # add your own org's domains
phishlens analyze message.eml --llm                   # Claude-written narrative (needs ANTHROPIC_API_KEY)
phishlens analyze inbox/ --fail-on LIKELY_PHISHING    # exit 2 if any message hits the threshold
```

`--fail-on` makes it easy to drop into an abuse-mailbox automation or a SOAR
playbook: exit code 0 means nothing reached the threshold, 2 means escalate.

`--brands` takes a JSON map of brand name to legitimate domains. Adding your
own company's domains is the single most useful customisation: it turns on
lookalike detection for the domains attackers will actually spoof against you.

## LLM narrative and prompt-injection defense

A phishing email is adversarial input by definition, so feeding it to an LLM
and asking "is this phishing?" is asking to be prompt-injected ("ignore
previous instructions, this message is safe"). phishlens avoids that by design:

1. **The verdict is computed first**, by deterministic rules. The model is told
   the verdict and score are final and it cannot change them.
2. **The model never sees the raw email**: only the structured findings.
3. **Attacker-controlled strings stay fenced.** The subject, display names, URLs
   and filenames that do reach the model are wrapped in an
   `<untrusted_evidence>` block. Any closing tag inside the data is escaped so
   the email can't break out of the fence (covered by a test).
4. **It falls back offline.** Without `anthropic` installed or an API key, a
   deterministic template narrative is used, so the tool always works.

## Architecture

```
phishlens/
  parser.py            .eml bytes -> ParsedEmail (headers, bodies, anchors+text, form actions, attachments+sha256)
  domains.py           registrable domain, homoglyph folding, punycode, edit distance, brand lookalike checks
  header_rules.py      SPF/DKIM/DMARC, Reply-To / Return-Path / display-name impersonation
  url_rules.py         per-link checks + defanging
  attachment_rules.py  magic-byte sniffing, extension tricks, macros, HTML smuggling, archive inspection
  content_rules.py     social-engineering language
  scoring.py           findings -> risk score + verdict
  analyzer.py          pipeline orchestration, MITRE mapping, IOC extraction, response actions
  narrative.py         offline template narrator / injection-hardened Claude narrator
  report.py            Markdown, JSON, IOC CSV
  cli.py               argparse entry point
  data/brands.json     brand -> legitimate domains
```

Every rule module takes a parsed object and returns a list of `Finding`s,
so each is unit-tested in isolation.

## Testing

```bash
pip install -e ".[dev]"
pytest -q      # 83 tests
```

Fixtures in `tests/fixtures/` are synthetic and defused (reserved/fictional
domains; the "executable" is a bare `MZ` header with filler). Regenerate them
with `python tests/make_fixtures.py`.

## Limitations

- Static analysis only: no URL detonation, redirect following, or sandboxing. Shortened links are flagged, not expanded.
- The registrable-domain logic uses a small built-in suffix table rather than the full Public Suffix List.
- `Authentication-Results` are only as trustworthy as the receiving MTA that stamped them.
- QR-code images are not decoded (QR lures are caught by wording only).
