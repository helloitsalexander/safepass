// Time-based one-time codes (RFC 6238), the same codes Google Authenticator shows.
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Decode(s) {
  s = s.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0, val = 0;
  const out = [];
  for (const c of s) {
    val = (val << 5) | B32.indexOf(c);
    bits += 5;
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; }
  }
  return new Uint8Array(out);
}

export function parseTotp(input) {
  input = (input || '').trim();
  if (!input) return null;
  const m = input.match(/^otpauth:\/\/totp\/([^?]*)\??(.*)$/i);
  if (m) {
    const p = new URLSearchParams(m[2]);
    return {
      secret: p.get('secret') || '',
      algorithm: (p.get('algorithm') || 'SHA1').toUpperCase(),
      digits: parseInt(p.get('digits'), 10) || 6,
      period: parseInt(p.get('period'), 10) || 30,
      issuer: p.get('issuer') || '',
      label: decodeURIComponent(m[1] || ''),
    };
  }
  return { secret: input, algorithm: 'SHA1', digits: 6, period: 30, issuer: '', label: '' };
}

export async function totpCode(cfg, t = Date.now()) {
  const key = base32Decode(cfg.secret);
  if (!key.length) throw new Error('Invalid authenticator key');
  const counter = Math.floor(t / 1000 / cfg.period);
  const msg = new ArrayBuffer(8);
  const view = new DataView(msg);
  view.setUint32(0, Math.floor(counter / 2 ** 32));
  view.setUint32(4, counter >>> 0);
  const hash = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' }[cfg.algorithm] || 'SHA-1';
  const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash }, false, ['sign']);
  const h = new Uint8Array(await crypto.subtle.sign('HMAC', k, msg));
  const o = h[h.length - 1] & 15;
  const bin = ((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(bin % 10 ** cfg.digits).padStart(cfg.digits, '0');
}

export const totpRemaining = (cfg, t = Date.now()) => cfg.period - (Math.floor(t / 1000) % cfg.period);

export async function codeFor(secretOrUri) {
  const cfg = parseTotp(secretOrUri);
  if (!cfg) return null;
  try { return { code: await totpCode(cfg), remaining: totpRemaining(cfg), period: cfg.period }; } catch { return null; }
}
