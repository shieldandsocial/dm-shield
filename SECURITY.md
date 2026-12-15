# Security Policy

DM Shield is built to be safe to run on untrusted messages:

- **Zero dependencies** — nothing to supply-chain attack.
- **Zero network calls** — links in messages are inspected as text only and
  are never fetched, opened, or resolved.
- **No storage, no telemetry, no API keys** — messages are screened in memory.
- **Input hardening** — 10,000-character cap, type checks, and
  zero-width/bidi/control characters are stripped before matching so hidden
  text cannot smuggle keywords past the rules.
- **Deterministic rules with quoted evidence** — every verdict shows exactly
  which words triggered it. No model decides for you.

## Limits (read this)

DM Shield is a heuristic screen, not a guarantee. It can miss new scam
wording and can flag innocent messages. Never share OTPs, passwords, or
payment details in chat regardless of the verdict, and verify account or
payment claims inside the official app only.

## Reporting a bypass or vulnerability

Found a message that should block but passes, or a security issue in the
code? Please report it privately via https://shieldandsocial.com instead of
posting a working bypass publicly. Include the exact message text.
