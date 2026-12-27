/**
 * Zero-dependency Web Standard Crypto primitives for Cloudflare Workers,
 * Deno Deploy, Vercel Edge, Netlify Edge, Supabase Edge, and Node 20+.
 */

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function utf8ToBytes(text: string): Uint8Array {
  return encoder.encode(text);
}

export function bytesToUtf8(bytes: Uint8Array): string {
  return decoder.decode(bytes);
}

export function bytesToLatin1(bytes: Uint8Array): string {
  let out = "";
  const chunk = 0x4000;
  for (let i = 0; i < bytes.byteLength; i += chunk) {
    out += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return out;
}

export function latin1ToBytes(str: string): Uint8Array {
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) {
    out[i] = str.charCodeAt(i) & 0xff;
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.length % 2 === 0 ? hex : `0${hex}`;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.byteLength; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16) || 0;
  }
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  return btoa(bytesToLatin1(bytes));
}

export function base64ToBytes(b64: string): Uint8Array {
  const normalized = b64.trim().replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (normalized.length % 4)) % 4;
  return latin1ToBytes(atob(normalized + "=".repeat(padLen)));
}

export function base64UrlDecodeUtf8(b64url: string): string {
  return bytesToUtf8(base64ToBytes(b64url));
}

/**
 * Pure RFC 1321 MD5 (Web Crypto intentionally omits MD5 on Edge runtimes).
 */
const MD5_S = new Uint8Array([
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
]);

const MD5_K = (() => {
  const k = new Uint32Array(64);
  for (let i = 0; i < 64; i++) {
    k[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0;
  }
  return k;
})();

export function md5Bytes(input: Uint8Array | string): Uint8Array {
  const msg = typeof input === "string" ? utf8ToBytes(input) : input;
  const bitLenLo = (msg.byteLength << 3) >>> 0;
  const bitLenHi = (msg.byteLength >>> 29) >>> 0;
  const totalLen = (((msg.byteLength + 8) >>> 6) + 1) << 6;
  const buf = new Uint8Array(totalLen);
  buf.set(msg);
  buf[msg.byteLength] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(totalLen - 8, bitLenLo, true);
  view.setUint32(totalLen - 4, bitLenHi, true);

  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;

  for (let offset = 0; offset < totalLen; offset += 64) {
    let a = a0;
    let b = b0;
    let c = c0;
    let d = d0;

    for (let i = 0; i < 64; i++) {
      let f: number;
      let g: number;
      if (i < 16) {
        f = (b & c) | (~b & d);
        g = i;
      } else if (i < 32) {
        f = (d & b) | (~d & c);
        g = (5 * i + 1) % 16;
      } else if (i < 48) {
        f = b ^ c ^ d;
        g = (3 * i + 5) % 16;
      } else {
        f = c ^ (b | ~d);
        g = (7 * i) % 16;
      }
      const m = view.getUint32(offset + g * 4, true);
      const sum = (a + f + MD5_K[i] + m) >>> 0;
      const s = MD5_S[i];
      const rot = ((sum << s) | (sum >>> (32 - s))) >>> 0;
      a = d;
      d = c;
      c = b;
      b = (b + rot) >>> 0;
    }

    a0 = (a0 + a) >>> 0;
    b0 = (b0 + b) >>> 0;
    c0 = (c0 + c) >>> 0;
    d0 = (d0 + d) >>> 0;
  }

  const out = new Uint8Array(16);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, a0, true);
  outView.setUint32(4, b0, true);
  outView.setUint32(8, c0, true);
  outView.setUint32(12, d0, true);
  return out;
}

export function md5Hex(input: Uint8Array | string): string {
  return bytesToHex(md5Bytes(input));
}

export async function sha256Hex(input: Uint8Array | string): Promise<string> {
  const bytes = typeof input === "string" ? utf8ToBytes(input) : input;
  const digest = await crypto.subtle.digest("SHA-256", bytes as BufferSource);
  return bytesToHex(new Uint8Array(digest));
}

export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    utf8ToBytes(secret) as BufferSource,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, utf8ToBytes(message) as BufferSource);
  return bytesToHex(new Uint8Array(sig));
}

export function timingSafeEqualHex(a: string, b: string): boolean {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export async function verifyHmacSha256Hex(secret: string, message: string, sig: string): Promise<boolean> {
  if (!secret || !message || !sig) return false;
  const expected = await hmacSha256Hex(secret, message);
  return timingSafeEqualHex(expected, sig);
}

export async function aes128CbcEncrypt(
  keyBytes: Uint8Array,
  ivBytes: Uint8Array,
  plainBytes: Uint8Array,
): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", keyBytes as BufferSource, { name: "AES-CBC" }, false, ["encrypt"]);
  const out = await crypto.subtle.encrypt(
    { name: "AES-CBC", iv: ivBytes as BufferSource },
    key,
    plainBytes as BufferSource,
  );
  return new Uint8Array(out);
}

export async function aes128CbcDecrypt(
  keyBytes: Uint8Array,
  ivBytes: Uint8Array,
  cipherBytes: Uint8Array,
): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", keyBytes as BufferSource, { name: "AES-CBC" }, false, ["decrypt"]);
  const out = await crypto.subtle.decrypt(
    { name: "AES-CBC", iv: ivBytes as BufferSource },
    key,
    cipherBytes as BufferSource,
  );
  return new Uint8Array(out);
}

export async function aesCtrTransform(
  keyBytes: Uint8Array,
  counterBytes: Uint8Array,
  inputBytes: Uint8Array,
): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", keyBytes as BufferSource, { name: "AES-CTR" }, false, ["encrypt"]);
  const out = await crypto.subtle.encrypt(
    { name: "AES-CTR", counter: counterBytes as BufferSource, length: 128 },
    key,
    inputBytes as BufferSource,
  );
  return new Uint8Array(out);
}

export function advanceCounterBlock(iv16: Uint8Array, blocks: number): Uint8Array {
  if (blocks <= 0) return iv16.slice(0, 16);
  const base = BigInt(`0x${bytesToHex(iv16.subarray(0, 16))}`);
  const max = (1n << 128n) - 1n;
  const next = (base + BigInt(blocks)) & max;
  return hexToBytes(next.toString(16).padStart(32, "0"));
}
