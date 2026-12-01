import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { sha256 } from "../crypto.js";

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** Codifica bytes en Base32 RFC 4648 sin relleno. */
export function base32Encode(buf: Buffer): string {
  let bits = 0, value = 0, out = "";
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

/** Decodifica Base32 RFC 4648 (ignora espacios/guiones y mayúsculas/minúsculas). */
export function base32Decode(str: string): Buffer {
  const clean = str.toUpperCase().replace(/[\s=-]/g, "");
  let bits = 0, value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = B32.indexOf(ch);
    if (idx === -1) throw new Error("Secreto Base32 inválido.");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** Genera un secreto TOTP de 160 bits en Base32. */
export function generateTotpSecret(): string {
  return base32Encode(randomBytes(20));
}

/** URI estándar otpauth:// compatible con Google Authenticator, Authy, 1Password, etc. */
export function buildOtpauthUri(secret: string, username: string, issuer = "Ethical Security Copilot"): string {
  const label = encodeURIComponent(`${issuer}:${username}`);
  const q = new URLSearchParams({ secret, issuer, algorithm: "SHA1", digits: "6", period: "30" });
  return `otpauth://totp/${label}?${q.toString()}`;
}

/** Calcula el código TOTP de 6 dígitos para un contador de pasos dado (RFC 6238 / RFC 4226). */
export function hotp(secret: string, counter: number): string {
  const key = base32Decode(secret);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const hmac = createHmac("sha1", key).update(msg).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const bin = ((hmac[offset] & 0x7f) << 24)
    | ((hmac[offset + 1] & 0xff) << 16)
    | ((hmac[offset + 2] & 0xff) << 8)
    | (hmac[offset + 3] & 0xff);
  return String(bin % 1_000_000).padStart(6, "0");
}

/** Verifica un código TOTP de 6 dígitos con tolerancia ±window pasos de 30s. */
export function verifyTotpCode(secret: string, code: string, window = 1, now = Date.now()): boolean {
  const clean = code.replace(/\s+/g, "");
  if (!/^\d{6}$/.test(clean)) return false;
  const step = Math.floor(now / 1000 / 30);
  const got = Buffer.from(clean, "utf8");
  for (let w = -window; w <= window; w++) {
    const exp = Buffer.from(hotp(secret, step + w), "utf8");
    if (exp.length === got.length && timingSafeEqual(exp, got)) return true;
  }
  return false;
}

/** Genera códigos de respaldo legibles (XXXX-XXXX) y sus hashes SHA-256. */
export function generateRecoveryCodes(count = 8): { codes: string[]; hashes: string[] } {
  const codes: string[] = [];
  const hashes: string[] = [];
  for (let i = 0; i < count; i++) {
    const raw = randomBytes(4).toString("hex").toUpperCase();
    const code = `${raw.slice(0, 4)}-${raw.slice(4, 8)}`;
    codes.push(code);
    hashes.push(sha256(raw));
  }
  return { codes, hashes };
}

/** Verifica y consume un código de respaldo de un solo uso. */
export function verifyRecoveryCode(code: string, hashes: string[]): { ok: boolean; remaining: string[] } {
  const norm = code.toUpperCase().replace(/[\s-]/g, "");
  if (!/^[0-9A-F]{8}$/.test(norm)) return { ok: false, remaining: hashes };
  const h = sha256(norm);
  const idx = hashes.indexOf(h);
  if (idx === -1) return { ok: false, remaining: hashes };
  return { ok: true, remaining: hashes.filter((_, i) => i !== idx) };
}
