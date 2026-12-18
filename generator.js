// Password and passphrase generator using the browser's secure random numbers.
import { WORDS } from './words.js';

const SETS = {
  lower: 'abcdefghijklmnopqrstuvwxyz',
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  digits: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{};:,.?/~',
};
const AMBIGUOUS = /[Il1O0o|]/g;

export function randInt(n) {
  const limit = Math.floor(2 ** 32 / n) * n;
  const a = new Uint32Array(1);
  do crypto.getRandomValues(a); while (a[0] >= limit);
  return a[0] % n;
}

export function generatePassword({ length = 20, lower = true, upper = true, digits = true, symbols = true, avoidAmbiguous = false } = {}) {
  let sets = Object.entries({ lower, upper, digits, symbols }).filter(([, on]) => on).map(([k]) => SETS[k]);
  if (avoidAmbiguous) sets = sets.map((s) => s.replace(AMBIGUOUS, ''));
  if (!sets.length) sets = [SETS.lower];
  const all = sets.join('');
  const out = sets.map((s) => s[randInt(s.length)]); // at least one of each chosen kind
  while (out.length < length) out.push(all[randInt(all.length)]);
  for (let i = out.length - 1; i > 0; i--) {
    const j = randInt(i + 1);
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out.slice(0, Math.max(length, sets.length)).join('');
}

export function generatePassphrase({ words = 5, separator = '-', capitalize = true, number = true } = {}) {
  const list = [];
  for (let i = 0; i < words; i++) {
    let w = WORDS[randInt(WORDS.length)];
    if (capitalize) w = w[0].toUpperCase() + w.slice(1);
    list.push(w);
  }
  if (number) list[randInt(list.length)] += randInt(10);
  return list.join(separator);
}

export const DEFAULT_GEN = {
  mode: 'password',
  password: { length: 20, lower: true, upper: true, digits: true, symbols: true, avoidAmbiguous: false },
  passphrase: { words: 5, separator: '-', capitalize: true, number: true },
};

export function generate(opts = DEFAULT_GEN) {
  return opts.mode === 'passphrase' ? generatePassphrase(opts.passphrase) : generatePassword(opts.password);
}
