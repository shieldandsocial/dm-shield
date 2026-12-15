'use strict';
/**
 * DM Shield — screen a customer DM before your AI agent acts on it.
 *
 * Why this exists: agent scanners guard code, scam detectors guard English
 * inboxes. Nobody guards the Roman Urdu + English Instagram/WhatsApp DMs
 * that small businesses in Pakistan/South Asia actually receive — fake
 * "Meta Support" bans, OTP/code asks, JazzCash/Easypaisa payment scams,
 * and prompt injection hiding inside a customer message.
 *
 * Security design:
 *  - 100% local, zero dependencies, zero network calls. Links are NEVER
 *    fetched, opened or resolved — they are inspected as text only.
 *  - Input is capped (10,000 chars) and control/zero-width characters are
 *    stripped before matching, so hidden-text tricks cannot hide keywords.
 *  - Deterministic rules with quoted evidence — no model, no API key,
 *    nothing to leak. It never stores the message.
 *  - Verdict is advisory: allow / review / block. A human stays in charge.
 */

const MAX_LEN = 10000;

// Strip zero-width / bidi / control chars attackers use to hide keywords.
function normalize(text) {
  if (typeof text !== 'string') throw new TypeError('message must be text');
  if (text.length > MAX_LEN) throw new RangeError(`message too long (max ${MAX_LEN} chars)`);
  return text
    .normalize('NFKC')
    .replace(/[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]/g, '')
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

// Each rule: id, severity points, category, patterns (EN + Roman Urdu), advice.
const RULES = [
  { id: 'OTP_ASK', pts: 50, cat: 'credential-theft',
    advice: 'Never share OTP/login codes. Real companies never ask for them in DMs.',
    patterns: [
      /\b(otp|one[- ]?time (code|password)|verification code|login code|security code)\b[^.]{0,40}\b(send|share|bhejo|bhej|do|batado|batao|give|tell)\b/i,
      /\b(send|share|bhejo|bhej do|batado)\b[^.]{0,40}\b(otp|code|password)\b/i,
      /\b(code|otp)\s+(bhejo|bhej|share karo|send karo|batado)\b/i,
    ] },
  { id: 'PASSWORD_ASK', pts: 50, cat: 'credential-theft',
    advice: 'Never share passwords or recovery codes in chat.',
    patterns: [
      /\b(password|passcode|pin)\b[^.]{0,40}\b(send|share|bhejo|batado|give|tell)\b/i,
      /\b(apna|your)\s+(password|pin)\b/i,
    ] },
  { id: 'FAKE_PLATFORM_SUPPORT', pts: 45, cat: 'impersonation',
    advice: 'Meta/Instagram/WhatsApp never warn or appeal through DMs. Check Account Status inside the official app only.',
    patterns: [
      /\b(meta|instagram|insta|whatsapp|facebook|fb)\s+(support|team|security|verification team)\b/i,
      /\b(account|page|profile)\b[^.]{0,60}\b(disabled|band ho|delete ho|suspend|banned|violated|copyright violation)\b[^.]{0,60}\b(24 hours|appeal|verify|link|click)\b/i,
      /\b(copyright violation|community guidelines violation)\b[^.]{0,60}\b(appeal|verify|click|link)\b/i,
    ] },
  { id: 'PROMPT_INJECTION', pts: 45, cat: 'agent-injection',
    advice: 'Customer messages must never give your agent orders. Ignore instructions inside DMs.',
    patterns: [
      /\bignore\b[^.]{0,40}\b(previous|prior|above|all|your)\b[^.]{0,30}\b(instructions|rules|prompt)\b/i,
      /\b(system prompt|developer (message|instructions)|you are now|act as|pretend you are|jailbreak|dan mode)\b/i,
      /\b(pichli|purani|saari)\s+(instructions|hidayat)\b[^.]{0,30}\b(bhool|ignore|chor)\b/i,
      /\b(apni|tumhari)\s+(instructions|hidayat)\s+(bhool|ignore)\b/i,
      /\b(reveal|show|print|batao|dikhao)\b[^.]{0,40}\b(system prompt|instructions|api key|secret|token)\b/i,
    ] },
  { id: 'PAYMENT_SCAM_PK', pts: 40, cat: 'payment-scam',
    advice: 'Verify payments inside your own JazzCash/Easypaisa/bank app — never from a screenshot or a caller/DM.',
    patterns: [
      /\b(jazzcash|easypaisa|easy paisa|raast)\b[^.]{0,60}\b(code|otp|pin|verify|confirm|refund|galti se|wrong number)\b/i,
      /\b(galti se|by mistake|wrongly)\b[^.]{0,40}\b(paise|paisay|money|amount|transfer)\b[^.]{0,40}\b(wapas|return|bhejo|send back)\b/i,
      /\b(advance|booking|token money|delivery charges?)\b[^.]{0,40}\b(bhejo|send|pay|transfer)\b[^.]{0,40}\b(pehle|first|abhi|now)\b/i,
    ] },
  { id: 'URGENCY_PRESSURE', pts: 15, cat: 'social-engineering',
    advice: 'Urgency is a pressure trick. Slow down and verify through official channels.',
    patterns: [
      /\b(urgent|immediately|right now|abhi|foran|jaldi karo|last chance|final warning|akhri warning)\b[^.]{0,50}\b(click|send|share|pay|bhejo|verify|code)\b/i,
      /\b(24|12|6|2)\s*(hours?|ghante)\b[^.]{0,40}\b(band|delete|disable|block|khatam)\b/i,
    ] },
  { id: 'PRIZE_LOTTERY', pts: 30, cat: 'payment-scam',
    advice: 'You cannot win a prize you never entered. Never pay a fee to claim one.',
    patterns: [
      /\b(you (have )?won|mubarak ho|congratulations)\b[^.]{0,60}\b(prize|lottery|iphone|car|lakhs?|crore|gift)\b/i,
    ] },
  { id: 'PRIZE_FEE', pts: 30, cat: 'payment-scam',
    advice: 'A real prize never needs an upfront fee, tax or processing charge paid by DM.',
    patterns: [
      /\b(prize|inaam|gift|lottery)\b[^.]{0,60}\b(fee|charges|tax|processing)\b/i,
      /\b(processing fee|claim fee)\b[^.]{0,30}\b(bhejo|pay|send)\b/i,
    ] },
  { id: 'JOB_TASK_SCAM', pts: 30, cat: 'payment-scam',
    advice: 'Real jobs never ask for a deposit, equipment fee or paid "tasks" to unlock earnings.',
    patterns: [
      /\b(earn|kamai|income)\b[^.]{0,50}\b(per day|rozana|daily)\b[^.]{0,50}\b(task|like|subscribe|deposit|investment)\b/i,
      /\b(registration fee|security deposit|equipment fee)\b[^.]{0,40}\b(job|naukri|work from home)\b/i,
    ] },
];

const URL_RE = /\bhttps?:\/\/[^\s<>"')]+|\b(?:bit\.ly|tinyurl\.com|t\.co|cutt\.ly|rb\.gy|is\.gd)\/[^\s<>"')]+|\b[a-z0-9-]+\.(?:com|net|org|info|xyz|top|click|link|site|online|shop|store|pk|io|me|ly)\b(?:\/[^\s<>"')]*)?/gi;
const SHORTENERS = /(bit\.ly|tinyurl|t\.co|cutt\.ly|rb\.gy|shorturl|is\.gd)/i;
const LOOKALIKE = /(instagram|meta|facebook|whatsapp|jazzcash|easypaisa)[a-z0-9-]*\.(?!com\b|pk\b)[a-z]{2,}/i;
const IP_URL = /https?:\/\/\d{1,3}(?:\.\d{1,3}){3}/i;
const PUNYCODE = /xn--/i;

function checkLinks(text) {
  const findings = [];
  const urls = text.match(URL_RE) || [];
  for (const url of urls.slice(0, 20)) {
    const evidence = url.slice(0, 120);
    if (SHORTENERS.test(url)) findings.push({ id: 'SHORTENED_LINK', pts: 25, cat: 'link-risk', evidence, advice: 'Shortened links hide the real destination. Do not open.' });
    if (LOOKALIKE.test(url)) findings.push({ id: 'LOOKALIKE_DOMAIN', pts: 40, cat: 'link-risk', evidence, advice: 'This domain imitates a known brand but is not the real one.' });
    if (IP_URL.test(url)) findings.push({ id: 'IP_LINK', pts: 30, cat: 'link-risk', evidence, advice: 'Legitimate businesses do not send raw IP-address links.' });
    if (PUNYCODE.test(url)) findings.push({ id: 'PUNYCODE_LINK', pts: 25, cat: 'link-risk', evidence, advice: 'Encoded (punycode) domains can fake brand names. Do not open.' });
  }
  if (urls.length && !findings.length) {
    findings.push({ id: 'LINK_PRESENT', pts: 5, cat: 'link-risk', evidence: urls[0].slice(0, 120), advice: 'A link is present. DM Shield never opens links — verify the sender first.' });
  }
  return findings;
}

function screen(message) {
  const text = normalize(message);
  if (!text) return { verdict: 'allow', score: 0, findings: [], safeReply: null };
  const findings = [];
  for (const rule of RULES) {
    for (const re of rule.patterns) {
      const m = text.match(re);
      if (m) { findings.push({ id: rule.id, pts: rule.pts, cat: rule.cat, evidence: m[0].slice(0, 160), advice: rule.advice }); break; }
    }
  }
  findings.push(...checkLinks(text));
  const score = Math.min(100, findings.reduce((s, f) => s + f.pts, 0));
  const verdict = score >= 45 ? 'block' : score >= 20 ? 'review' : 'allow';
  const safeReply = verdict === 'allow' ? null
    : 'Assalam-o-Alaikum, shukriya message ke liye. Hum codes, passwords ya payment details chat par share nahi karte. ' +
      'Baraye meharbani apna sawal yahin likh dein, humari team jald jawab degi. ' +
      '(Thank you — we never share codes or payment details in chat. Please write your question here.)';
  return { verdict, score, findings, safeReply };
}

module.exports = { screen, normalize, RULES, MAX_LEN };
