// Password health: weak, reused, old and (optionally) breached passwords.
import { sha1Hex } from './crypto.js';

const COMMON = new Set(('password 123456 12345678 123456789 1234567890 qwerty qwertz abc123 111111 123123 letmein welcome monkey dragon ' +
  'iloveyou admin passw0rd football baseball sunshine princess master login starwars hello freedom whatever trustno1 ' +
  'qwertyuiop 000000 superman michael shadow hallo passwort geheim schatz secret summer winter computer internet').split(' '));

export function strength(pw) {
  if (!pw) return { score: 0, bits: 0, label: 'Empty' };
  const lower = pw.toLowerCase();
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/\d/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
  let bits = pw.length * Math.log2(pool || 1);
  const unique = new Set(pw).size;
  if (unique < pw.length / 2) bits *= 0.6;
  if (/(.)\1{2,}/.test(pw)) bits -= 10;
  if (/(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef|qwer|wert|asdf|sdfg|yxcv|zxcv)/i.test(pw)) bits -= 15;
  const core = lower.replace(/[\d!@#$%.?_-]+$/, '');
  if (COMMON.has(lower) || COMMON.has(core)) bits = Math.min(bits, 12);
  if (/^[a-z]+\d{1,4}[!@#$.?]?$/i.test(pw)) bits = Math.min(bits, 35);
  if (pw.length < 8) bits = Math.min(bits, 27);
  bits = Math.max(0, Math.round(bits));
  const score = bits < 28 ? 0 : bits < 45 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
  return { score, bits, label: ['Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'][score] };
}

const YEAR = 365 * 24 * 3600 * 1000;

export function healthReport(items) {
  const logins = items.filter((i) => i.type === 'login' && !i.deletedAt && i.fields.password);
  const byPw = new Map();
  for (const i of logins) byPw.set(i.fields.password, [...(byPw.get(i.fields.password) || []), i]);
  const weak = logins.filter((i) => strength(i.fields.password).score <= 1);
  const reused = logins.filter((i) => byPw.get(i.fields.password).length > 1);
  const old = logins.filter((i) => Date.now() - (i.passwordChangedAt || i.updatedAt || 0) > YEAR);
  const breached = logins.filter((i) => i.breach?.count > 0);
  const bad = new Set([...weak, ...reused, ...breached].map((i) => i.id));
  const score = logins.length ? Math.round(100 * (1 - bad.size / logins.length) - (old.length / logins.length) * 10) : 100;
  const lastCheck = logins.reduce((m, i) => Math.max(m, i.breach?.checkedAt || 0), 0);
  return { total: logins.length, weak, reused, old, breached, score: Math.max(0, score), lastCheck };
}

// Have I Been Pwned "range" lookup: only the first 5 characters of the password's SHA-1 hash leave the device.
export async function pwnedCount(password) {
  const h = await sha1Hex(password);
  const res = await fetch('https://api.pwnedpasswords.com/range/' + h.slice(0, 5), { headers: { 'Add-Padding': 'true' } });
  if (!res.ok) throw new Error('The breach check service did not answer (' + res.status + ')');
  const suffix = h.slice(5);
  for (const line of (await res.text()).split('\n')) {
    const [s, c] = line.trim().split(':');
    if (s === suffix) return parseInt(c, 10) || 0;
  }
  return 0;
}
