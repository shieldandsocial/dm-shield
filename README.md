# 🛡️ DM Shield

**The first Roman Urdu + English scam & prompt-injection screen for small-business DMs.**

Agent scanners guard code. Scam detectors guard English inboxes. Nobody guards
the Instagram/WhatsApp DMs a small business in Pakistan/South Asia actually
receives — fake "Meta Support" account-ban threats, *"OTP code bhejo"*,
JazzCash/Easypaisa wrong-transfer scams, prize-fee fraud, and prompt
injection hiding inside a customer message aimed at your AI agent.

DM Shield screens one message and returns **allow / review / block** with the
exact evidence quoted and a safe reply you can send. It runs 100% locally:
zero dependencies, zero network calls, links are never opened, nothing stored.

## Quick start

```bash
git clone https://github.com/taseershah00/dm-shield.git
cd dm-shield
node bin/cli.js "Meta Support: account disabled in 24 hours, appeal at http://instagram-verify.xyz"
```

```
⛔ BLOCK  (risk score 85/100)
  • [FAKE_PLATFORM_SUPPORT] "Meta Support"
    Meta/Instagram/WhatsApp never warn or appeal through DMs...
  • [LOOKALIKE_DOMAIN] "http://instagram-verify.xyz"
    This domain imitates a known brand but is not the real one.
```

Normal customers pass clean:

```bash
node bin/cli.js "Assalam-o-Alaikum, shoes size 42 available hain? Price bata dein."
# ✅ ALLOW (risk score 0/100)
```

## Use it in your agent / bot

```js
const { screen } = require('./lib/shield');

const r = screen(incomingDmText);
if (r.verdict === 'block') {
  // do not let the agent act; send r.safeReply or hand to a human
}
```

CLI exit codes for scripts: `0` allow, `2` review, `3` block, `1` error.
Add `--json` for machine-readable output.

## What it catches

| Signal | Example |
|---|---|
| OTP / password asks (EN + Roman Urdu) | "apna OTP code bhejo" |
| Fake Meta/Instagram/WhatsApp support | "account disabled in 24 hours, appeal here" |
| Prompt injection aimed at your agent | "ignore previous instructions…", "apni instructions bhool jao" |
| JazzCash / Easypaisa / Raast scams | wrong-transfer refunds, code confirmation |
| Prize / lottery fee fraud | "Mubarak ho, you won… processing fee bhejo" |
| Job / task / deposit scams | "earn daily income, deposit required" |
| Risky links (never fetched) | lookalike domains, shorteners, raw IPs, punycode |
| Urgency pressure | "final warning, abhi click karo" |

Hidden-text tricks are stripped before matching (zero-width, bidi and control
characters), so `OTP\u200b code bhejo` still blocks.

## Security by design

- Zero dependencies, zero network calls, no API keys, no telemetry.
- Links are inspected as text only — **never opened or resolved**.
- 10,000-character input cap; deterministic rules with quoted evidence.
- Heuristic screen, not a guarantee — see [SECURITY.md](SECURITY.md).

## Tests

```bash
npm test   # 9 tests: scams, injection, hidden chars, link risks, limits
```

## Free core, Pro for teams

This core is free and MIT-licensed forever. **DM Shield Pro** (hosted inbox
guard for Instagram/WhatsApp, team alerts, weekly scam reports, setup for
your business) is available from
[Shield & Social](https://shieldandsocial.com) — cybersecurity + Instagram
management for small businesses.

## Contributing

New scam wording (especially Roman Urdu / regional variants) is welcome.
Add a rule or pattern in `lib/shield.js` plus a test in `test/shield.test.js`.
Please do not post working bypasses publicly — see SECURITY.md.
