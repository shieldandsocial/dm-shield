#!/usr/bin/env node
'use strict';
/** DM Shield CLI — screen a DM before your agent (or you) act on it. */
const fs = require('node:fs');
const { screen } = require('../lib/shield');

const HELP = `DM Shield — Roman Urdu + English scam & prompt-injection screen for business DMs

Usage:
  dm-shield "message text here"     Screen one message
  dm-shield --file message.txt      Screen a message from a file (max 10 KB read)
  echo "message" | dm-shield        Screen from stdin
  dm-shield --json "message"        Machine-readable output (for agents/bots)

Exit codes: 0 = allow, 2 = review, 3 = block, 1 = error
100% local. No network calls, links are never opened, nothing is stored.
Pro (hosted inbox guard, team alerts, reports): https://shieldandsocial.com`;

function report(r, asJson) {
  if (asJson) { console.log(JSON.stringify(r, null, 2)); return; }
  const icon = r.verdict === 'block' ? '⛔ BLOCK' : r.verdict === 'review' ? '⚠️  REVIEW' : '✅ ALLOW';
  console.log(`${icon}  (risk score ${r.score}/100)`);
  for (const f of r.findings) console.log(`  • [${f.id}] "${f.evidence}"\n    ${f.advice}`);
  if (!r.findings.length) console.log('  No scam or injection signals found. Still stay alert.');
  if (r.safeReply) console.log(`\nSafe reply you can send:\n  ${r.safeReply}`);
}

async function main() {
  const args = process.argv.slice(2);
  const asJson = args.includes('--json');
  const rest = args.filter(a => a !== '--json');
  let text = '';
  if (rest[0] === '--help' || rest[0] === '-h') { console.log(HELP); return 0; }
  if (rest[0] === '--file') {
    if (!rest[1]) throw new Error('--file needs a path');
    const fd = fs.openSync(rest[1], 'r');
    const buf = Buffer.alloc(10240);
    const n = fs.readSync(fd, buf, 0, buf.length, 0);
    fs.closeSync(fd);
    text = buf.toString('utf8', 0, n);
  } else if (rest.length) {
    text = rest.join(' ');
  } else if (!process.stdin.isTTY) {
    text = fs.readFileSync(0, 'utf8').slice(0, 10240);
  } else { console.log(HELP); return 0; }
  const r = screen(text);
  report(r, asJson);
  return r.verdict === 'block' ? 3 : r.verdict === 'review' ? 2 : 0;
}
if (require.main === module) {
  main().then(code => process.exit(code)).catch(e => { console.error('Error:', e.message); process.exit(1); });
}
module.exports = { main };
