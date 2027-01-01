import {
  advanceCounterBlock,
  aes128CbcDecrypt,
  aes128CbcEncrypt,
  aesCtrTransform,
  base64ToBytes,
  base64UrlDecodeUtf8,
  bytesToBase64,
  bytesToLatin1,
  bytesToUtf8,
  hmacSha256Hex,
  latin1ToBytes,
  md5Hex,
  sha256Hex,
  utf8ToBytes,
  verifyHmacSha256Hex,
} from "./crypto.ts";
import type { EdgeCacheLike, ExecutionContextLike, ProxyEnv } from "./env.ts";

const UA =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36";

const IMAGE_CACHE_CONTROL = "public, max-age=2592000, s-maxage=2592000, immutable";
const SEGMENT_CACHE_CONTROL = "public, max-age=21600, s-maxage=21600, immutable";
const STREAM_RANGE_CACHE_CONTROL = "public, max-age=21600, s-maxage=21600";
const RESOLVE_CACHE_CONTROL = "public, max-age=300, s-maxage=300";
const MAX_CACHED_SEGMENT_BYTES = 16 * 1024 * 1024;
const MAX_ABYSS_COALESCED_FRAGMENTS = 4; // 4 x 2 MiB = 8 MiB per stream chunk
const ABYSS_FRAGMENT_SIZE = 2097152;
const ABYSS_CHUNK_PREFIX = "abyss-chunk://";
const ENCRYPTED_PREFIX_BYTES = 0x10000;

const DPLAYER_HOSTS = new Set(["op.orwebn.cn"]);
const CG91_IMAGE_KEY = utf8ToBytes("f5d965df75336270");
const CG91_IMAGE_IV = utf8ToBytes("97b60394abc2fbe1");
const HJW01_DEFAULT_API_URL = "https://apiv1.rdbhhlwma.cc/api.php";
const HJW01_AES_KEY = utf8ToBytes("2acf7e91e9864673");
const HJW01_AES_IV = utf8ToBytes("1c29882d3ddfcfd6");
const HJW01_SIGN_KEY = "5589d41f92a597d016b037ac37db243d";

const IMAGE_HOST_SUFFIXES = [
  "biacea.cn",
  "hiqmu9.top",
  "ljsjlr.cn",
  "utukdp.cn",
  "hjw01.com",
  "haijiaoluv.top",
  "freeimagecdn.net",
  "91cg1.com",
  "gifyu.com",
  "im.ge",
  "haijiao.com",
  "paidaa.com",
  "postimg.cc",
  "turboimg.net",
];
const EXACT_IMAGE_HOSTS = new Set(["s.w.org"]);

export interface AbyssChunkMeta {
  domain: string;
  md5Id: string;
  resId: number;
  size: number;
  chunkSize: number;
}

export class AbyssChunkError extends Error {
  code: string;
  status: number;
  constructor(code: string, status = 502) {
    super(code);
    this.code = code;
    this.status = status;
  }
}

export interface ResolvedVideoSource {
  label: string;
  codec: string;
  res_id: number;
  size: number;
  url: string;
  stream_url?: string;
}

export interface MediaHandlerOptions {
  edgeCache?: EdgeCacheLike;
  fetchImpl?: typeof fetch;
}

/**
 * Bounded in-isolate fallback cache for Deno Deploy, Vercel Edge, and Netlify Edge
 * when `globalThis.caches?.default` is not exposed by the runtime.
 */
interface MemoryCacheEntry {
  status: number;
  headers: [string, string][];
  body: Uint8Array;
  expiresAt: number;
}

const MAX_MEMORY_CACHE_BYTES = 24 * 1024 * 1024;
const memoryEntries = new Map<string, MemoryCacheEntry>();
let memoryTotalBytes = 0;

function parseMaxAgeSeconds(cacheControl: string | null): number {
  if (!cacheControl) return 300;
  const sMax = /s-maxage=(\d+)/i.exec(cacheControl);
  if (sMax) return Number.parseInt(sMax[1], 10) || 300;
  const max = /max-age=(\d+)/i.exec(cacheControl);
  if (max) return Number.parseInt(max[1], 10) || 300;
  return 300;
}

const memoryFallbackCache: EdgeCacheLike = {
  async match(request: Request): Promise<Response | undefined> {
    const entry = memoryEntries.get(request.url);
    if (!entry) return undefined;
    if (Date.now() >= entry.expiresAt) {
      memoryEntries.delete(request.url);
      memoryTotalBytes = Math.max(0, memoryTotalBytes - entry.body.byteLength);
      return undefined;
    }
    // Refresh LRU order
    memoryEntries.delete(request.url);
    memoryEntries.set(request.url, entry);
    return new Response(entry.body.slice() as BodyInit, { status: entry.status, headers: entry.headers });
  },
  async put(request: Request, response: Response): Promise<void> {
    const ttlSeconds = parseMaxAgeSeconds(response.headers.get("cache-control"));
    if (ttlSeconds <= 0) return;
    const body = new Uint8Array(await response.arrayBuffer());
    if (body.byteLength > 8 * 1024 * 1024) return;
    const prev = memoryEntries.get(request.url);
    if (prev) {
      memoryEntries.delete(request.url);
      memoryTotalBytes = Math.max(0, memoryTotalBytes - prev.body.byteLength);
    }
    while (memoryTotalBytes + body.byteLength > MAX_MEMORY_CACHE_BYTES && memoryEntries.size > 0) {
      const oldestKey = memoryEntries.keys().next().value;
      if (!oldestKey) break;
      const oldest = memoryEntries.get(oldestKey)!;
      memoryEntries.delete(oldestKey);
      memoryTotalBytes = Math.max(0, memoryTotalBytes - oldest.body.byteLength);
    }
    const headers: [string, string][] = [];
    response.headers.forEach((v, k) => headers.push([k, v]));
    memoryEntries.set(request.url, {
      status: response.status,
      headers,
      body,
      expiresAt: Date.now() + ttlSeconds * 1000,
    });
    memoryTotalBytes += body.byteLength;
  },
};

function resolveEdgeCache(override?: EdgeCacheLike): EdgeCacheLike {
  if (override) return override;
  const runtimeCache = (globalThis as Record<string, any>).caches?.default as EdgeCacheLike | undefined;
  return runtimeCache || memoryFallbackCache;
}

function scheduleCachePut(
  ctx: ExecutionContextLike | undefined,
  edgeCache: EdgeCacheLike,
  key: Request,
  response: Response,
): void {
  const promise = edgeCache.put(key, response).catch(() => {});
  if (ctx && typeof ctx.waitUntil === "function") {
    try {
      ctx.waitUntil(promise);
    } catch {
      // ignore if ExecutionContext is inactive
    }
  }
}

function setCdnCacheHeaders(headers: Headers, cacheControl: string): void {
  headers.set("cache-control", cacheControl);
  if (cacheControl.startsWith("public")) {
    headers.set("cdn-cache-control", cacheControl);
    headers.set("vercel-cdn-cache-control", cacheControl);
    headers.set("netlify-cdn-cache-control", cacheControl);
  }
}

function buildCorsHeaders(request: Request, env: ProxyEnv): Record<string, string> {
  const origin = request.headers.get("origin");
  let allowOrigin = "*";
  if (origin) {
    const allowed = String(env.CORS_ALLOWED_ORIGINS || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (allowed.length === 0 || allowed.includes("*") || allowed.includes(origin)) {
      allowOrigin = origin;
    } else {
      allowOrigin = "null";
    }
  }
  const out: Record<string, string> = {
    "access-control-allow-origin": allowOrigin,
    "access-control-allow-methods": "GET, HEAD, OPTIONS",
    "access-control-allow-headers": "Accept, Authorization, Content-Type, If-None-Match, Range",
    "access-control-expose-headers":
      "Accept-Ranges, Content-Length, Content-Range, Content-Type, ETag, X-Media-Cache",
    "access-control-max-age": "86400",
  };
  if (allowOrigin !== "*" && allowOrigin !== "null") {
    out["access-control-allow-credentials"] = "true";
    out["vary"] = "Origin";
  }
  return out;
}

function withCors(request: Request, env: ProxyEnv, response: Response): Response {
  const corsHeaders = buildCorsHeaders(request, env);
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(corsHeaders)) {
    if (k === "vary" && headers.has("vary")) {
      const existing = headers.get("vary")!;
      if (!existing.toLowerCase().includes("origin")) {
        headers.set("vary", `${existing}, Origin`);
      }
    } else {
      headers.set(k, v);
    }
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function jsonResponse(
  request: Request,
  env: ProxyEnv,
  payload: unknown,
  status = 200,
  extraHeaders?: Record<string, string>,
): Response {
  const headers = new Headers({
    "content-type": "application/json; charset=utf-8",
    ...extraHeaders,
  });
  return withCors(request, env, new Response(JSON.stringify(payload), { status, headers }));
}

export function getSigningSecret(env: ProxyEnv): string {
  return (env.MEDIA_PROXY_SECRET || env.VBOOK_TOKEN || "").trim();
}

export function quantizedMediaExpiry(
  minTtlSeconds: number,
  bucketSeconds = 7200,
  nowSeconds = Math.floor(Date.now() / 1000),
): number {
  const step = Math.max(60, Math.trunc(bucketSeconds));
  const target = nowSeconds + Math.max(60, Math.trunc(minTtlSeconds));
  return Math.ceil(target / step) * step;
}

async function verifyMediaAccess(
  env: ProxyEnv,
  target: string,
  sig: string,
  expRaw?: string,
): Promise<boolean> {
  const secret = getSigningSecret(env);
  if (!secret || !target || !sig) return false;
  const altToken = env.VBOOK_TOKEN?.trim();

  if (expRaw) {
    const exp = Number.parseInt(expRaw, 10);
    if (!Number.isFinite(exp) || exp < Math.floor(Date.now() / 1000)) {
      return false;
    }
    const payload = `${exp}:${target}`;
    if (await verifyHmacSha256Hex(secret, payload, sig)) return true;
    if (altToken && altToken !== secret && (await verifyHmacSha256Hex(altToken, payload, sig))) {
      return true;
    }
  }

  if (await verifyHmacSha256Hex(secret, target, sig)) return true;
  if (altToken && altToken !== secret && (await verifyHmacSha256Hex(altToken, target, sig))) {
    return true;
  }
  return false;
}

async function signChildMediaUrl(
  env: ProxyEnv,
  target: string,
  expSeconds?: number,
): Promise<{ sig: string; exp?: number }> {
  const secret = getSigningSecret(env);
  if (expSeconds && Number.isFinite(expSeconds)) {
    return { sig: await hmacSha256Hex(secret, `${expSeconds}:${target}`), exp: expSeconds };
  }
  return { sig: await hmacSha256Hex(secret, target) };
}

function isPrivateHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  if (h === "localhost" || h.endsWith(".local") || h === "::1") return true;
  if (/^(127\.|10\.|192\.168\.|169\.254\.|0\.)/.test(h)) return true;
  const m172 = /^172\.(\d+)\./.exec(h);
  if (m172) {
    const oct = Number(m172[1]);
    if (oct >= 16 && oct <= 31) return true;
  }
  return false;
}

const allowedHlsOrigins = new Set<string>();

export function registerHlsOrigin(raw: string): void {
  try {
    const u = new URL(raw);
    if (u.protocol === "https:" && u.hostname && !isPrivateHost(u.hostname)) {
      allowedHlsOrigins.add(u.origin);
    }
  } catch {
    // ignore invalid URL
  }
}

export function isAllowedHlsUrl(raw: string): boolean {
  try {
    const u = new URL(raw);
    return u.protocol === "https:" && !isPrivateHost(u.hostname) && allowedHlsOrigins.has(u.origin);
  } catch {
    return false;
  }
}

export function isAllowedMediaUrl(raw: string): boolean {
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:") return false;
    return u.hostname === "sssrr.org" || u.hostname.endsWith(".sssrr.org");
  } catch {
    return false;
  }
}

function isAllowedEmbedUrl(raw: string): boolean {
  try {
    const u = new URL(raw);
    return (
      u.protocol === "https:" &&
      (u.hostname === "player.abyssplayer.com" || u.hostname === "play.abyssplayer.com")
    );
  } catch {
    return false;
  }
}

function isAllowedDPlayerUrl(raw: string): boolean {
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:" || isPrivateHost(u.hostname)) return false;
    if (!DPLAYER_HOSTS.has(u.hostname.toLowerCase())) return false;
    return u.pathname.toLowerCase().endsWith(".m3u8");
  } catch {
    return false;
  }
}

export function isCG91PlayerConfigUrl(raw: string): boolean {
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:") return false;
    const host = u.hostname.toLowerCase();
    if (host !== "www.91cg1.com" && host !== "91cg1.com") return false;
    return u.pathname === "/action/player-config" && /^\d+$/.test(u.searchParams.get("cid") || "");
  } catch {
    return false;
  }
}

export function parseHjw01VideoUrl(raw: string): { origin: string; cid: string; index: number } | null {
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:") return null;
    const host = u.hostname.toLowerCase();
    if (host !== "www.hjw01.com" && host !== "hjw01.com") return null;
    const m = /^\/archives\/(\d+)\/?$/.exec(u.pathname);
    if (!m) return null;
    const rawIdx = u.searchParams.get("index");
    const index = rawIdx ? Number.parseInt(rawIdx, 10) : 1;
    if (!Number.isInteger(index) || index < 1 || index > 50) return null;
    return { origin: u.origin, cid: m[1], index };
  } catch {
    return null;
  }
}

export function isHjw01VideoUrl(raw: string): boolean {
  return parseHjw01VideoUrl(raw) !== null;
}

function imageHostname(raw: string): string | null {
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:" || isPrivateHost(u.hostname)) return null;
    return u.hostname.toLowerCase();
  } catch {
    return null;
  }
}

function isEncryptedAssetImageHost(host: string): boolean {
  return (
    host === "biacea.cn" ||
    host.endsWith(".biacea.cn") ||
    host === "hiqmu9.top" ||
    host.endsWith(".hiqmu9.top") ||
    host === "ljsjlr.cn" ||
    host.endsWith(".ljsjlr.cn") ||
    host === "utukdp.cn" ||
    host.endsWith(".utukdp.cn")
  );
}

function isHjw01ImageHost(host: string): boolean {
  return (
    host === "hiqmu9.top" ||
    host.endsWith(".hiqmu9.top") ||
    host === "ljsjlr.cn" ||
    host.endsWith(".ljsjlr.cn") ||
    host === "utukdp.cn" ||
    host.endsWith(".utukdp.cn") ||
    host === "hjw01.com" ||
    host.endsWith(".hjw01.com")
  );
}

export function isAllowedImageUrl(raw: string): boolean {
  const host = imageHostname(raw);
  if (!host) return false;
  if (EXACT_IMAGE_HOSTS.has(host)) return true;
  return IMAGE_HOST_SUFFIXES.some((suffix) => host === suffix || host.endsWith(`.${suffix}`));
}

function imageUpstreamHeaders(host: string): Record<string, string> {
  if (isHjw01ImageHost(host)) {
    return { Referer: "https://www.hjw01.com/", Origin: "https://www.hjw01.com" };
  }
  if (
    host === "biacea.cn" ||
    host.endsWith(".biacea.cn") ||
    host === "91cg1.com" ||
    host.endsWith(".91cg1.com")
  ) {
    return { Referer: "https://www.91cg1.com/", Origin: "https://www.91cg1.com" };
  }
  if (host === "freeimagecdn.net" || host.endsWith(".freeimagecdn.net")) {
    return { Referer: "https://player.abyssplayer.com/" };
  }
  if (host === "haijiaoluv.top" || host.endsWith(".haijiaoluv.top")) {
    return { Referer: "https://www.haijiaolove.xyz/" };
  }
  return {};
}

export function detectImageMime(buf: Uint8Array): string | null {
  if (buf.byteLength >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return "image/jpeg";
  if (buf.byteLength >= 4 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) {
    return "image/png";
  }
  if (buf.byteLength >= 4 && buf[0] === 0x47 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x38) {
    return "image/gif";
  }
  if (
    buf.byteLength >= 12 &&
    bytesToLatin1(buf.subarray(0, 4)) === "RIFF" &&
    bytesToLatin1(buf.subarray(8, 12)) === "WEBP"
  ) {
    return "image/webp";
  }
  return null;
}

export async function decryptCG91Image(buf: Uint8Array): Promise<{ data: Uint8Array; mime: string }> {
  const plainMime = detectImageMime(buf);
  if (plainMime) return { data: buf, mime: plainMime };
  const out = await aes128CbcDecrypt(CG91_IMAGE_KEY, CG91_IMAGE_IV, buf);
  return { data: out, mime: detectImageMime(out) || "image/jpeg" };
}

export async function fetchAllowedImage(
  target: string,
  doFetch: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<{ data: Uint8Array; mime: string }> {
  if (!isAllowedImageUrl(target)) throw new Error("invalid_media_url");
  const host = imageHostname(target)!;
  const upstream = await doFetch(target, {
    signal: signal || AbortSignal.timeout(20000),
    headers: {
      "User-Agent": UA,
      Accept: "image/avif,image/webp,image/apng,image/*,*/*;q=0.8",
      ...imageUpstreamHeaders(host),
    },
    redirect: "follow",
  });
  if (!upstream.ok) throw new Error(`upstream_error_${upstream.status}`);
  if (upstream.url && !isAllowedImageUrl(upstream.url)) throw new Error("invalid_redirect_url");
  const raw = new Uint8Array(await upstream.arrayBuffer());
  if (isEncryptedAssetImageHost(host)) return decryptCG91Image(raw);
  const detected = detectImageMime(raw);
  if (detected) return { data: raw, mime: detected };
  const contentType = (upstream.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
  if (contentType.startsWith("image/")) return { data: raw, mime: contentType };
  const head = bytesToUtf8(raw.subarray(0, 512)).trimStart();
  if (head.startsWith("<svg") || (head.startsWith("<?xml") && bytesToUtf8(raw).includes("<svg"))) {
    return { data: raw, mime: "image/svg+xml" };
  }
  throw new Error("invalid_image");
}

export function hlsFetchHeaders(target: string): Record<string, string> {
  try {
    const host = new URL(target).hostname.toLowerCase();
    if (host === "op.orwebn.cn" || host.endsWith(".op.orwebn.cn")) {
      return { Referer: "https://op.orwebn.cn/", Origin: "https://op.orwebn.cn" };
    }
    if (
      host === "wobiuy.cn" ||
      host.endsWith(".wobiuy.cn") ||
      host === "ljsjlr.cn" ||
      host.endsWith(".ljsjlr.cn") ||
      host === "hhjd.mobi" ||
      host.endsWith(".hhjd.mobi") ||
      host === "jlbwio.cn" ||
      host.endsWith(".jlbwio.cn") ||
      host === "doudou520.online" ||
      host.endsWith(".doudou520.online")
    ) {
      return { Referer: "https://www.hjw01.com/", Origin: "https://www.hjw01.com" };
    }
  } catch {
    // fall through
  }
  return { Referer: "https://www.91cg1.com/", Origin: "https://www.91cg1.com" };
}

export async function rewriteHlsManifestAsync(
  manifest: string,
  baseUrl: string,
  proxyPrefix: string,
  signUrl?: (resolvedUrl: string) => Promise<string>,
): Promise<string> {
  const toProxy = async (rawRef: string): Promise<string> => {
    try {
      const resolved = new URL(rawRef.trim(), baseUrl).toString();
      registerHlsOrigin(resolved);
      const base = `${proxyPrefix}${encodeURIComponent(resolved)}`;
      return signUrl ? `${base}&sig=${encodeURIComponent(await signUrl(resolved))}` : base;
    } catch {
      return rawRef;
    }
  };
  const lines = manifest.split(/\r?\n/);
  const out: string[] = [];
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) {
      out.push(line);
      continue;
    }
    if (trimmed.startsWith("#")) {
      const matches = [...line.matchAll(/URI="([^"]+)"/g)];
      if (matches.length === 0) {
        out.push(line);
        continue;
      }
      let updated = line;
      for (const m of matches) {
        const proxied = await toProxy(m[1]);
        updated = updated.replace(m[0], `URI="${proxied}"`);
      }
      out.push(updated);
      continue;
    }
    out.push(await toProxy(trimmed));
  }
  return out.join("\n");
}

const AUTH_KEY_TTL_SECONDS = 30 * 60;

export function isAuthKeyFresh(rawUrl: string, minRemainingSeconds = 180, nowSeconds = Math.floor(Date.now() / 1000)): boolean {
  try {
    const u = new URL(rawUrl);
    const authKey = u.searchParams.get("auth_key");
    if (!authKey) return true;
    const m = /^(\d{10})-/.exec(authKey.trim());
    if (!m) return true;
    const signedAt = Number.parseInt(m[1], 10);
    if (!Number.isFinite(signedAt)) return true;
    const expiresAt = signedAt + AUTH_KEY_TTL_SECONDS;
    return expiresAt - nowSeconds > minRemainingSeconds;
  } catch {
    return true;
  }
}

export function decodeAbyssChunkTarget(target: string): AbyssChunkMeta {
  if (!target.startsWith(ABYSS_CHUNK_PREFIX)) throw new AbyssChunkError("invalid_media_url", 400);
  let meta: AbyssChunkMeta;
  try {
    meta = JSON.parse(base64UrlDecodeUtf8(target.slice(ABYSS_CHUNK_PREFIX.length))) as AbyssChunkMeta;
  } catch {
    throw new AbyssChunkError("invalid_media_url", 400);
  }
  meta.domain = String(meta.domain || "").trim();
  meta.md5Id = String(meta.md5Id || "").trim();
  meta.resId = Number(meta.resId);
  meta.size = Number(meta.size);
  meta.chunkSize = Number(meta.chunkSize) || ABYSS_FRAGMENT_SIZE;
  if (
    !meta.domain ||
    !isAllowedMediaUrl(`https://${meta.domain}`) ||
    !meta.md5Id ||
    !(meta.resId > 0) ||
    !(meta.size > 0) ||
    !(meta.chunkSize > 0)
  ) {
    throw new AbyssChunkError("invalid_media_url", 400);
  }
  return meta;
}

export function mediaRangeStart(rangeHeader?: string | null): number {
  if (!rangeHeader) return 0;
  const match = /^bytes=(\d+)-(\d*)$/i.exec(rangeHeader.trim());
  if (!match) return 0;
  return Number.parseInt(match[1], 10) || 0;
}

function parseExplicitRangeEnd(rangeHeader?: string | null): number | null {
  if (!rangeHeader) return null;
  const match = /^bytes=(\d+)-(\d*)$/i.exec(rangeHeader.trim());
  if (!match || !match[2]) return null;
  const end = Number.parseInt(match[2], 10);
  return Number.isFinite(end) ? end : null;
}

export async function buildAbyssSoraUrl(
  domain: string,
  md5Id: string,
  resId: number,
  size: number,
  chunkSize: number,
  idx: number,
): Promise<string> {
  const keyInput =
    typeof size === "number" && Number.isFinite(size)
      ? Uint8Array.from(
          String(size)
            .split("")
            .map((ch) => {
              const digit = Number(ch);
              return Number.isInteger(digit) ? digit : ch.charCodeAt(0);
            }),
        )
      : String(size);
  const md5 = md5Hex(keyInput);
  const keyBytes = utf8ToBytes(md5);
  const counter = keyBytes.slice(0, 16);
  const plain = `/mp4/${md5Id}/${resId}/${size}/${chunkSize}/${idx}`;
  const enc = await aesCtrTransform(keyBytes, counter, utf8ToBytes(plain));
  const str = bytesToLatin1(enc);
  const hash = btoa(btoa(str).replace(/=/g, "")).replace(/=/g, "");
  return `https://${domain}/sora/${size}/${hash}`;
}

export async function createMediaDecryptStream(
  targetUrl: string,
  rangeHeader?: string | null,
): Promise<TransformStream<Uint8Array, Uint8Array>> {
  const u = new URL(targetUrl);
  const filename = u.pathname.split("/").filter(Boolean).pop() || "";
  const keyBytes = utf8ToBytes(md5Hex(filename));
  const startOffset = mediaRangeStart(rangeHeader);

  if (startOffset >= ENCRYPTED_PREFIX_BYTES) {
    return new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        controller.enqueue(chunk);
      },
    });
  }

  // Generate the exact AES-256-CTR keystream for the remaining <= 64 KiB encrypted prefix upfront
  // using Web Crypto so arbitrary incoming network packet boundaries stream with zero buffering!
  const blockIdx = Math.floor(startOffset / 16);
  const skipInFirstBlock = startOffset % 16;
  const remainingEncrypted = ENCRYPTED_PREFIX_BYTES - startOffset;
  const counter = advanceCounterBlock(keyBytes.subarray(0, 16), blockIdx);
  const fullKeystream = await aesCtrTransform(
    keyBytes,
    counter,
    new Uint8Array(skipInFirstBlock + remainingEncrypted),
  );
  const keystream = fullKeystream.subarray(skipInFirstBlock);
  let ksOffset = 0;

  return new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      if (ksOffset >= keystream.byteLength) {
        controller.enqueue(chunk);
        return;
      }
      const out = new Uint8Array(chunk.byteLength);
      const xorLen = Math.min(chunk.byteLength, keystream.byteLength - ksOffset);
      for (let i = 0; i < xorLen; i++) {
        out[i] = chunk[i] ^ keystream[ksOffset + i];
      }
      ksOffset += xorLen;
      if (xorLen < chunk.byteLength) {
        out.set(chunk.subarray(xorLen), xorLen);
      }
      controller.enqueue(out);
    },
  });
}

export async function encryptHjw01ApiRequest(
  payload: Record<string, unknown>,
  timestamp = Math.floor(Date.now() / 1000),
): Promise<string> {
  const cipherBytes = await aes128CbcEncrypt(
    HJW01_AES_KEY,
    HJW01_AES_IV,
    utf8ToBytes(JSON.stringify(payload)),
  );
  const enc = bytesToBase64(cipherBytes);
  const client = "ios";
  const signText = `client=${client}&data=${enc}&timestamp=${timestamp}${HJW01_SIGN_KEY}`;
  const sha = await sha256Hex(signText);
  const sign = md5Hex(sha);
  return `client=${client}&timestamp=${timestamp}&data=${encodeURIComponent(enc)}&sign=${sign}`;
}

export async function decryptHjw01ApiPayload(b64: string): Promise<unknown> {
  const plainBytes = await aes128CbcDecrypt(HJW01_AES_KEY, HJW01_AES_IV, base64ToBytes(b64));
  return JSON.parse(bytesToUtf8(plainBytes));
}

async function decryptAbyssPayload(html: string): Promise<{ md5Id: string; media: Record<string, any> }> {
  const match = html.match(/const datas = "([^"]+)"/);
  if (!match) {
    if (
      /<title>\s*(?:Video not found|Notification|404[^<]*)\s*<\/title>/i.test(html) ||
      /Video not found|file has been deleted|video has been removed/i.test(html)
    ) {
      throw new Error("video_deleted_upstream");
    }
    if (/<title>\s*The video is being converted\s*<\/title>/i.test(html)) {
      throw new Error("video_converting_upstream");
    }
    throw new Error("datas_not_found");
  }
  const raw = bytesToLatin1(base64ToBytes(match[1]));
  const payload = JSON.parse(raw) as Record<string, any>;
  if (typeof payload.media !== "string") throw new Error("media_not_encrypted");

  const keyBytes = utf8ToBytes(md5Hex(`${payload.user_id}:${payload.slug}:${payload.md5_id}`));
  const encrypted = latin1ToBytes(payload.media);
  const plain = await aesCtrTransform(keyBytes, keyBytes.subarray(0, 16), encrypted);
  return {
    md5Id: String(payload.md5_id || ""),
    media: JSON.parse(bytesToUtf8(plain)) as Record<string, any>,
  };
}

async function probeSoraChunk(url: string, doFetch: typeof fetch, signal?: AbortSignal): Promise<boolean> {
  try {
    const res = await doFetch(url, {
      signal: signal || AbortSignal.timeout(10000),
      headers: {
        "User-Agent": UA,
        Referer: "https://player.abyssplayer.com/",
        Origin: "https://player.abyssplayer.com",
        Range: "bytes=0-127",
      },
    });
    await res.body?.cancel();
    return res.ok || res.status === 206;
  } catch {
    return false;
  }
}

async function probeDirectMedia(url: string, doFetch: typeof fetch, signal?: AbortSignal): Promise<boolean> {
  try {
    const res = await doFetch(url, {
      signal: signal || AbortSignal.timeout(30000),
      headers: {
        "User-Agent": UA,
        Referer: "https://player.abyssplayer.com/",
        Origin: "https://player.abyssplayer.com",
        Range: "bytes=0-127",
      },
    });
    if (!res.ok && res.status !== 206) return false;
    const encrypted = new Uint8Array(await res.arrayBuffer());
    const filename = new URL(url).pathname.split("/").filter(Boolean).pop() || "";
    const keyBytes = utf8ToBytes(md5Hex(filename));
    const head = await aesCtrTransform(keyBytes, keyBytes.subarray(0, 16), encrypted);
    return bytesToLatin1(head).includes("ftyp");
  } catch {
    return false;
  }
}

async function resolveAbyssVideo(
  embedUrl: string,
  doFetch: typeof fetch,
  signal?: AbortSignal,
): Promise<{ sources: ResolvedVideoSource[] }> {
  if (!isAllowedEmbedUrl(embedUrl)) throw new Error("invalid_embed_url");
  const res = await doFetch(embedUrl, {
    signal: signal || AbortSignal.timeout(30000),
    headers: { "User-Agent": UA, Accept: "text/html" },
  });
  if (res.status === 404 || res.status === 410) throw new Error("video_deleted_upstream");
  if (!res.ok) throw new Error(`player_http_${res.status}`);
  const html = await res.text();
  const { md5Id, media } = await decryptAbyssPayload(html);

  const rawSources: Array<Record<string, any>> = media?.mp4?.sources || [];
  const sortUnique = (list: ResolvedVideoSource[]): ResolvedVideoSource[] => {
    list.sort((a, b) => (Number.parseInt(b.label, 10) || 0) - (Number.parseInt(a.label, 10) || 0));
    const unique: ResolvedVideoSource[] = [];
    const seenLabels = new Set<string>();
    for (const source of list) {
      if (seenLabels.has(source.label)) continue;
      seenLabels.add(source.label);
      unique.push(source);
    }
    return unique;
  };

  const seen = new Set<string>();
  const sources: ResolvedVideoSource[] = [];
  for (const src of rawSources) {
    if (!src || src.status === false) continue;
    if (typeof src.url !== "string" || typeof src.path !== "string") continue;
    const direct = `${src.url.replace(/\/+$/, "")}/${src.path.replace(/^\/+/, "")}`;
    if (!isAllowedMediaUrl(direct) || seen.has(direct)) continue;
    const label = String(src.label || "auto");
    const codec = String(src.codec || "h264");
    if (codec !== "h264" && codec !== "av1") continue;
    seen.add(direct);
    sources.push({
      label,
      codec,
      res_id: Number(src.res_id || 0),
      size: Number(src.size || 0),
      url: direct,
    });
  }
  if (sources.length > 0) {
    const probes = await Promise.all(sources.map((src) => probeDirectMedia(src.url, doFetch, signal)));
    const playable = sources.filter((_, i) => probes[i]);
    if (playable.length > 0) return { sources: sortUnique(playable) };
  }

  const domains: string[] = Array.isArray(media?.mp4?.domains)
    ? media.mp4.domains.filter((d: unknown): d is string => typeof d === "string" && d.length > 0)
    : [];
  const baseSuffix = domains[0]?.split(".").slice(1).join(".") || "";
  const candidates = rawSources.filter(
    (src) =>
      src &&
      src.status !== false &&
      (src.codec === "h264" || src.codec === "av1") &&
      src.sub &&
      Number(src.size) > 0 &&
      Number(src.res_id) > 0,
  );
  const probes = await Promise.all(
    candidates.map(async (src) => {
      const domain =
        domains.find((d) => d.includes(String(src.sub))) ||
        (baseSuffix ? `${String(src.sub)}.${baseSuffix}` : "") ||
        domains[Number(src.size) % Math.max(1, domains.length)];
      if (!domain || !isAllowedMediaUrl(`https://${domain}`)) return null;
      const size = Number(src.size);
      const resId = Number(src.res_id);
      const url = await buildAbyssSoraUrl(domain, md5Id, resId, size, ABYSS_FRAGMENT_SIZE, 0);
      if (!(await probeSoraChunk(url, doFetch, signal))) return null;
      const metaJson = JSON.stringify({
        domain,
        md5Id,
        resId,
        size,
        chunkSize: ABYSS_FRAGMENT_SIZE,
      } satisfies AbyssChunkMeta);
      const metaB64Url = bytesToBase64(utf8ToBytes(metaJson))
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/g, "");
      return {
        label: String(src.label || "auto"),
        codec: String(src.codec),
        res_id: resId,
        size,
        url: `${ABYSS_CHUNK_PREFIX}${metaB64Url}`,
      } satisfies ResolvedVideoSource;
    }),
  );
  const chunkCandidates = probes.filter((c): c is ResolvedVideoSource => c !== null);
  if (chunkCandidates.length === 0) throw new Error("no_playable_source");
  return { sources: sortUnique(chunkCandidates) };
}

async function resolveCG91Video(
  embedUrl: string,
  doFetch: typeof fetch,
  signal?: AbortSignal,
): Promise<{ sources: ResolvedVideoSource[] }> {
  if (!isCG91PlayerConfigUrl(embedUrl)) throw new Error("invalid_embed_url");
  const res = await doFetch(embedUrl, {
    signal: signal || AbortSignal.timeout(30000),
    headers: {
      "User-Agent": UA,
      Accept: "application/json",
      "X-Requested-With": "XMLHttpRequest",
      Referer: "https://www.91cg1.com/",
    },
  });
  if (res.status === 404 || res.status === 410) throw new Error("video_deleted_upstream");
  if (!res.ok) throw new Error(`player_http_${res.status}`);
  const payload = (await res.json()) as {
    data?: {
      players?: Array<{
        video?: { urls?: Array<{ id?: string; name?: string; url?: string }> };
      }>;
    };
  };
  const urls = payload?.data?.players?.[0]?.video?.urls || [];
  const sources: ResolvedVideoSource[] = [];
  for (let i = 0; i < urls.length; i++) {
    const u = urls[i];
    const target = String(u?.url || "").trim();
    if (!target.startsWith("https://")) continue;
    registerHlsOrigin(target);
    sources.push({
      label: String(u?.name || u?.id || `线路${i + 1}`),
      codec: "hls",
      res_id: i + 1,
      size: 0,
      url: target,
    });
  }
  if (sources.length === 0) throw new Error("no_playable_source");
  return { sources };
}

interface Hjw01ViewVideo {
  index?: number;
  id?: number;
  url?: string;
  cover?: string;
  h265?: string;
}

function addHjw01CandidateSources(
  sources: ResolvedVideoSource[],
  seen: Set<string>,
  h264Url?: string,
  h265Url?: string,
): void {
  const add = (rawUrl: string | undefined, label: string) => {
    const target = String(rawUrl || "").trim();
    if (!target.startsWith("https://") || seen.has(target)) return;
    try {
      const u = new URL(target);
      if (isPrivateHost(u.hostname)) return;
    } catch {
      return;
    }
    seen.add(target);
    registerHlsOrigin(target);
    sources.push({ label, codec: "hls", res_id: sources.length + 1, size: 0, url: target });
  };
  add(h264Url, "H.264");
  add(h265Url, "H.265");
}

async function fetchHjw01ViewApi(
  apiBase: string,
  cid: string,
  referer: string,
  doFetch: typeof fetch,
  signal?: AbortSignal,
): Promise<Hjw01ViewVideo[]> {
  const body = await encryptHjw01ApiRequest({ cid });
  const res = await doFetch(`${apiBase.replace(/\/+$/, "")}/api/tcontent/view`, {
    method: "POST",
    signal: signal || AbortSignal.timeout(20000),
    headers: {
      "User-Agent": UA,
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json, text/plain, */*",
      Referer: referer,
    },
    body,
  });
  if (!res.ok) throw new Error(`hjw01_api_http_${res.status}`);
  const rawText = await res.text();
  let decoded: any = null;
  try {
    const parsed = JSON.parse(rawText);
    decoded =
      typeof parsed?.data === "string" && parsed.data
        ? await decryptHjw01ApiPayload(parsed.data)
        : parsed;
  } catch {
    decoded = await decryptHjw01ApiPayload(rawText);
  }
  const data = decoded?.data ?? decoded;
  if (Number(data?.unlock_price) > 0 && Number(data?.is_unlocked) === 0) {
    throw new Error("paid_video_locked");
  }
  return Array.isArray(data?.videos) ? (data.videos as Hjw01ViewVideo[]) : [];
}

async function resolveHjw01Video(
  embedUrl: string,
  doFetch: typeof fetch,
  signal?: AbortSignal,
): Promise<{ sources: ResolvedVideoSource[] }> {
  const parsed = parseHjw01VideoUrl(embedUrl);
  if (!parsed) throw new Error("invalid_embed_url");
  const pageUrl = `${parsed.origin}/archives/${parsed.cid}/`;
  const sources: ResolvedVideoSource[] = [];
  const seen = new Set<string>();
  let apiDomainUrl = HJW01_DEFAULT_API_URL;

  try {
    const videos = await fetchHjw01ViewApi(apiDomainUrl, parsed.cid, pageUrl, doFetch, signal);
    const chosen =
      videos.find((v, idx) => (Number(v?.index) || idx + 1) === parsed.index) ||
      videos[parsed.index - 1];
    if (chosen) addHjw01CandidateSources(sources, seen, chosen.url, chosen.h265);
  } catch (err) {
    if (err instanceof Error && err.message === "paid_video_locked") throw err;
  }

  if (sources.length === 0) {
    sources.length = 0;
    seen.clear();
    const fetchSsr = async (bustCache: boolean) => {
      const targetUrl = bustCache ? `${pageUrl}?_t=${Date.now()}` : pageUrl;
      const htmlRes = await doFetch(targetUrl, {
        signal: signal || AbortSignal.timeout(25000),
        headers: { "User-Agent": UA, Accept: "text/html", "Cache-Control": "no-cache" },
      });
      if (!htmlRes.ok) throw new Error(`player_http_${htmlRes.status}`);
      return htmlRes.text();
    };
    let pageHtml = await fetchSsr(false);
    const domainMatch = /localStorage\.setItem\(\s*['"]apiDomain['"]\s*,\s*['"]([a-zA-Z0-9.-]+)['"]\s*\)/.exec(
      pageHtml,
    );
    if (domainMatch?.[1]) {
      const discovered = /-api|-test/.test(domainMatch[1])
        ? `https://${domainMatch[1]}/api.php`
        : `https://apiv1.${domainMatch[1]}/api.php`;
      if (discovered !== apiDomainUrl) {
        apiDomainUrl = discovered;
        try {
          const videos = await fetchHjw01ViewApi(apiDomainUrl, parsed.cid, pageUrl, doFetch, signal);
          const chosen =
            videos.find((v, idx) => (Number(v?.index) || idx + 1) === parsed.index) ||
            videos[parsed.index - 1];
          if (chosen) addHjw01CandidateSources(sources, seen, chosen.url, chosen.h265);
        } catch (err) {
          if (err instanceof Error && err.message === "paid_video_locked") throw err;
        }
      }
    }

    const extractFromHtml = (html: string) => {
      const dplayerConfigs = [
        ...html.matchAll(/<div[^>]*class=["'][^"']*dplayer[^"']*["'][^>]*data-config=['"]([^'"]+)['"]/g),
      ];
      const targetMatch = dplayerConfigs[parsed.index - 1];
      if (!targetMatch?.[1]) return;
      try {
        const rawJson = targetMatch[1]
          .replace(/&quot;/g, '"')
          .replace(/&#39;/g, "'")
          .replace(/&amp;/g, "&");
        const cfg = JSON.parse(rawJson) as {
          video?: { url?: string };
          video_h265?: { url?: string } | unknown[];
        };
        const h265 = cfg.video_h265 && !Array.isArray(cfg.video_h265) ? cfg.video_h265.url : undefined;
        addHjw01CandidateSources(sources, seen, cfg.video?.url, h265);
      } catch {
        // ignore malformed config
      }
    };

    if (sources.length === 0) {
      extractFromHtml(pageHtml);
    }
  }

  if (sources.length === 0) throw new Error("no_playable_source");
  return { sources };
}

export async function resolvePostVideo(
  embedUrl: string,
  doFetch: typeof fetch = fetch,
  signal?: AbortSignal,
  provider?: string,
): Promise<{ sources: ResolvedVideoSource[] }> {
  if (provider === "hjw01" || isHjw01VideoUrl(embedUrl)) {
    return resolveHjw01Video(embedUrl, doFetch, signal);
  }
  if (provider === "dplayer" || isAllowedDPlayerUrl(embedUrl)) {
    if (!isAllowedDPlayerUrl(embedUrl)) throw new Error("invalid_embed_url");
    registerHlsOrigin(embedUrl);
    return { sources: [{ label: "auto", codec: "hls", res_id: 1, size: 0, url: embedUrl }] };
  }
  if (isAllowedEmbedUrl(embedUrl)) return resolveAbyssVideo(embedUrl, doFetch, signal);
  if (isCG91PlayerConfigUrl(embedUrl)) return resolveCG91Video(embedUrl, doFetch, signal);
  throw new Error("invalid_embed_url");
}

export function isMediaRoutePath(pathname: string): boolean {
  return (
    pathname === "/health" ||
    pathname.startsWith("/api/v1/media/") ||
    pathname.startsWith("/api/v1/vbook/media/")
  );
}

export async function handleMediaRequest(
  request: Request,
  env: ProxyEnv,
  ctx?: ExecutionContextLike,
  options: MediaHandlerOptions = {},
): Promise<Response> {
  if (request.method === "OPTIONS") {
    return withCors(request, env, new Response(null, { status: 204 }));
  }

  const url = new URL(request.url);
  const pathname = url.pathname;
  const doFetch = options.fetchImpl || fetch;
  const edgeCache = resolveEdgeCache(options.edgeCache);

  if (pathname === "/health") {
    return jsonResponse(request, env, {
      status: "ok",
      service: "universal-proxy-fetch",
      media_enabled: Boolean(getSigningSecret(env)),
    });
  }

  if (request.method !== "GET" && request.method !== "HEAD") {
    return jsonResponse(request, env, { error: "method_not_allowed" }, 405);
  }

  // ---- Image Proxy (with AES-128-CBC decrypt + ETag + Edge Cache) ----
  if (pathname === "/api/v1/media/image" || pathname === "/api/v1/vbook/media/image") {
    const target = (url.searchParams.get("url") || "").trim();
    const sig = (url.searchParams.get("sig") || "").trim();
    const exp = (url.searchParams.get("exp") || "").trim() || undefined;
    if (!(await verifyMediaAccess(env, target, sig, exp))) {
      return jsonResponse(request, env, { error: "unauthorized" }, 401);
    }
    if (!isAllowedImageUrl(target)) {
      return jsonResponse(request, env, { error: "invalid_media_url" }, 400);
    }

    const etag = `"img-${(await hmacSha256Hex("novel-img-etag", target)).slice(0, 24)}"`;
    const ifNoneMatch = (request.headers.get("if-none-match") || "").trim();
    if (ifNoneMatch && (ifNoneMatch === etag || ifNoneMatch === `W/${etag}`)) {
      const headers = new Headers({ etag, "x-media-cache": "HIT" });
      setCdnCacheHeaders(headers, IMAGE_CACHE_CONTROL);
      return withCors(request, env, new Response(null, { status: 304, headers }));
    }

    const cacheKey = new Request(
      `https://novel-media-cache.local/v2/image?url=${encodeURIComponent(target)}`,
      { method: "GET" },
    );
    const hit = await edgeCache.match(cacheKey);
    if (hit) {
      const headers = new Headers(hit.headers);
      setCdnCacheHeaders(headers, IMAGE_CACHE_CONTROL);
      headers.set("etag", etag);
      headers.set("x-media-cache", "HIT");
      return withCors(
        request,
        env,
        new Response(request.method === "HEAD" ? null : hit.body, { status: hit.status, headers }),
      );
    }

    try {
      const { data, mime } = await fetchAllowedImage(target, doFetch, request.signal);
      const headers = new Headers({
        "content-type": mime,
        "content-length": String(data.byteLength),
        etag,
      });
      setCdnCacheHeaders(headers, IMAGE_CACHE_CONTROL);
      scheduleCachePut(ctx, edgeCache, cacheKey, new Response(data.slice() as BodyInit, { status: 200, headers }));
      const outHeaders = new Headers(headers);
      outHeaders.set("x-media-cache", "MISS");
      return withCors(
        request,
        env,
        new Response(request.method === "HEAD" ? null : (data as BodyInit), { status: 200, headers: outHeaders }),
      );
    } catch {
      return jsonResponse(request, env, { error: "image_fetch_failed" }, 502);
    }
  }

  // ---- HLS Manifest & Segment Proxy ----
  if (pathname === "/api/v1/media/hls" || pathname === "/api/v1/vbook/media/hls") {
    const target = (url.searchParams.get("url") || "").trim();
    const sig = (url.searchParams.get("sig") || "").trim();
    const expRaw = (url.searchParams.get("exp") || "").trim() || undefined;
    if (!(await verifyMediaAccess(env, target, sig, expRaw))) {
      return jsonResponse(request, env, { error: "unauthorized" }, 401);
    }
    registerHlsOrigin(target);
    if (!isAllowedHlsUrl(target)) {
      return jsonResponse(request, env, { error: "invalid_media_url" }, 400);
    }

    const origin = url.origin;
    const range = request.headers.get("range");
    const lowerTarget = target.toLowerCase().split("?")[0];
    const looksLikeManifest = lowerTarget.endsWith(".m3u8");
    const segCacheKey =
      !looksLikeManifest && !range
        ? new Request(`https://novel-media-cache.local/v2/hls-seg?url=${encodeURIComponent(target)}`, {
            method: "GET",
          })
        : null;

    if (segCacheKey) {
      const hit = await edgeCache.match(segCacheKey);
      if (hit) {
        const headers = new Headers(hit.headers);
        setCdnCacheHeaders(headers, SEGMENT_CACHE_CONTROL);
        headers.set("vary", "Range");
        headers.set("x-media-cache", "HIT");
        return withCors(
          request,
          env,
          new Response(request.method === "HEAD" ? null : hit.body, { status: hit.status, headers }),
        );
      }
    }

    try {
      const upstream = await doFetch(target, {
        signal: request.signal,
        headers: {
          "User-Agent": UA,
          ...hlsFetchHeaders(target),
          Accept: "*/*",
          ...(range ? { Range: range } : {}),
        },
        redirect: "follow",
        cf: looksLikeManifest
          ? { cacheEverything: true, cacheTtl: 60 }
          : { cacheEverything: true, cacheTtl: 21600 },
      } as RequestInit);
      if (!upstream.ok && upstream.status !== 206) {
        return jsonResponse(request, env, { error: "upstream_error" }, upstream.status || 502);
      }
      const ct = (upstream.headers.get("content-type") || "").toLowerCase();
      const isManifest = looksLikeManifest || ct.includes("mpegurl") || ct.includes("x-mpegurl");

      if (isManifest) {
        const text = await upstream.text();
        const prefix = `${origin}${pathname}?url=`;
        const rewritten = await rewriteHlsManifestAsync(text, target, prefix, async (resolved) => {
          return (await signChildMediaUrl(env, resolved)).sig;
        });
        const canCacheManifest = isAuthKeyFresh(target, 120);
        const cc = canCacheManifest ? "public, max-age=60, s-maxage=60" : "private, no-store";
        const headers = new Headers({
          "content-type": "application/vnd.apple.mpegurl",
          "x-media-cache": upstream.headers.get("cf-cache-status") === "HIT" ? "HIT" : "MISS",
        });
        setCdnCacheHeaders(headers, cc);
        return withCors(
          request,
          env,
          new Response(request.method === "HEAD" ? null : rewritten, { status: 200, headers }),
        );
      }

      if (!upstream.body) return jsonResponse(request, env, { error: "empty_stream" }, 502);
      const contentLen = Number.parseInt(upstream.headers.get("content-length") || "", 10);
      const headers = new Headers();
      for (const k of ["content-length", "content-range", "accept-ranges"]) {
        const v = upstream.headers.get(k);
        if (v) headers.set(k, v);
      }
      headers.set("content-type", ct || "application/octet-stream");
      setCdnCacheHeaders(headers, SEGMENT_CACHE_CONTROL);
      headers.set("vary", "Range");
      const cfHit = upstream.headers.get("cf-cache-status") === "HIT";

      if (
        segCacheKey &&
        upstream.status === 200 &&
        (!Number.isFinite(contentLen) || (contentLen > 0 && contentLen <= MAX_CACHED_SEGMENT_BYTES))
      ) {
        const buf = new Uint8Array(await upstream.arrayBuffer());
        if (buf.byteLength > 0 && buf.byteLength <= MAX_CACHED_SEGMENT_BYTES) {
          headers.set("content-length", String(buf.byteLength));
          scheduleCachePut(ctx, edgeCache, segCacheKey, new Response(buf.slice() as BodyInit, { status: 200, headers }));
        }
        const outHeaders = new Headers(headers);
        outHeaders.set("x-media-cache", cfHit ? "HIT" : "MISS");
        return withCors(
          request,
          env,
          new Response(request.method === "HEAD" ? null : (buf as BodyInit), { status: 200, headers: outHeaders }),
        );
      }

      headers.set("x-media-cache", cfHit ? "HIT" : "MISS");
      return withCors(
        request,
        env,
        new Response(request.method === "HEAD" ? null : upstream.body, {
          status: upstream.status,
          headers,
        }),
      );
    } catch {
      return jsonResponse(request, env, { error: "stream_failed" }, 502);
    }
  }

  // ---- MP4 Stream Proxy (Abyss 8 MiB chunk coalescing + AES-256-CTR decrypt) ----
  if (pathname === "/api/v1/media/stream") {
    const target = (url.searchParams.get("url") || "").trim();
    const sig = (url.searchParams.get("sig") || "").trim();
    const expRaw = (url.searchParams.get("exp") || "").trim() || undefined;
    if (!(await verifyMediaAccess(env, target, sig, expRaw))) {
      return jsonResponse(request, env, { error: "unauthorized" }, 401);
    }
    const range = request.headers.get("range");

    const fetchAbyssFragment = async (
      meta: AbyssChunkMeta,
      chunkIdx: number,
      signal?: AbortSignal,
    ): Promise<{ bytes: Uint8Array; hit: boolean }> => {
      const fragKey = new Request(
        `https://novel-media-cache.local/v2/abyss-frag?d=${encodeURIComponent(meta.domain)}&m=${encodeURIComponent(meta.md5Id)}&r=${meta.resId}&s=${meta.size}&c=${meta.chunkSize}&i=${chunkIdx}`,
        { method: "GET" },
      );
      const hit = await edgeCache.match(fragKey);
      if (hit) {
        const bytes = new Uint8Array(await hit.arrayBuffer());
        if (bytes.byteLength > 0) return { bytes, hit: true };
      }
      const upstreamUrl = await buildAbyssSoraUrl(
        meta.domain,
        meta.md5Id,
        meta.resId,
        meta.size,
        meta.chunkSize,
        chunkIdx,
      );
      const upstream = await doFetch(upstreamUrl, {
        signal,
        headers: {
          "User-Agent": UA,
          Referer: "https://player.abyssplayer.com/",
          Origin: "https://player.abyssplayer.com",
          Accept: "*/*",
        },
        cf: { cacheEverything: true, cacheTtl: 21600 },
      } as RequestInit);
      if (!upstream.ok && upstream.status !== 206) {
        throw new AbyssChunkError("upstream_error", upstream.status || 502);
      }
      const bytes = new Uint8Array(await upstream.arrayBuffer());
      if (!bytes.byteLength) throw new AbyssChunkError("stream_failed", 502);
      scheduleCachePut(
        ctx,
        edgeCache,
        fragKey,
        new Response(bytes.slice() as BodyInit, {
          status: 200,
          headers: {
            "content-type": "application/octet-stream",
            "content-length": String(bytes.byteLength),
            "cache-control": "public, max-age=21600",
          },
        }),
      );
      return { bytes, hit: upstream.headers.get("cf-cache-status") === "HIT" };
    };

    if (target.startsWith(ABYSS_CHUNK_PREFIX)) {
      try {
        const meta = decodeAbyssChunkTarget(target);
        const start = Math.max(0, mediaRangeStart(range));
        if (start >= meta.size) throw new AbyssChunkError("range_not_satisfiable", 416);

        const explicitEnd = parseExplicitRangeEnd(range);
        if (explicitEnd !== null && explicitEnd < start) {
          throw new AbyssChunkError("range_not_satisfiable", 416);
        }

        const firstChunkIdx = Math.floor(start / meta.chunkSize);
        const maxChunkIdx = Math.floor((meta.size - 1) / meta.chunkSize);
        const requestedLastChunkIdx =
          explicitEnd !== null
            ? Math.min(maxChunkIdx, Math.floor(Math.min(meta.size - 1, explicitEnd) / meta.chunkSize))
            : maxChunkIdx;
        const lastChunkIdx = Math.min(
          requestedLastChunkIdx,
          firstChunkIdx + MAX_ABYSS_COALESCED_FRAGMENTS - 1,
        );
        const maxCoalescedEnd = Math.min(meta.size - 1, (lastChunkIdx + 1) * meta.chunkSize - 1);
        const plannedEnd = explicitEnd !== null ? Math.min(explicitEnd, maxCoalescedEnd) : maxCoalescedEnd;

        const firstFrag = await fetchAbyssFragment(meta, firstChunkIdx, request.signal);
        const firstChunkStart = firstChunkIdx * meta.chunkSize;
        const expectedFirstLen = Math.min(meta.chunkSize, meta.size - firstChunkStart);
        const firstSliceStart = start - firstChunkStart;
        const firstSliceEnd = Math.min(firstFrag.bytes.byteLength, plannedEnd - firstChunkStart + 1);
        const firstSlice = firstFrag.bytes.subarray(firstSliceStart, Math.max(firstSliceStart, firstSliceEnd));
        if (!firstSlice.byteLength) throw new AbyssChunkError("stream_failed", 502);

        if (firstChunkIdx === lastChunkIdx || firstFrag.bytes.byteLength !== expectedFirstLen) {
          const actualEnd = start + firstSlice.byteLength - 1;
          const headers = new Headers({
            "content-type": "video/mp4",
            "accept-ranges": "bytes",
            "content-range": `bytes ${start}-${actualEnd}/${meta.size}`,
            "content-length": String(firstSlice.byteLength),
            vary: "Range",
            "x-media-cache": firstFrag.hit ? "HIT" : "MISS",
          });
          setCdnCacheHeaders(headers, STREAM_RANGE_CACHE_CONTROL);
          return withCors(
            request,
            env,
            new Response(request.method === "HEAD" ? null : new Uint8Array(firstSlice), {
              status: 206,
              headers,
            }),
          );
        }

        let nextIdx = firstChunkIdx;
        const abortCtrl = new AbortController();
        const stream = new ReadableStream<Uint8Array>({
          async pull(controller) {
            if (nextIdx === firstChunkIdx) {
              nextIdx++;
              controller.enqueue(new Uint8Array(firstSlice));
              if (nextIdx > lastChunkIdx) controller.close();
              return;
            }
            if (nextIdx > lastChunkIdx) {
              controller.close();
              return;
            }
            const idx = nextIdx++;
            const frag = await fetchAbyssFragment(meta, idx, abortCtrl.signal);
            const fragStart = idx * meta.chunkSize;
            const takeEnd = Math.min(frag.bytes.byteLength, plannedEnd - fragStart + 1);
            const slice = frag.bytes.subarray(0, Math.max(0, takeEnd));
            if (!slice.byteLength) {
              controller.error(new Error("empty_fragment"));
              return;
            }
            controller.enqueue(new Uint8Array(slice));
            if (nextIdx > lastChunkIdx) controller.close();
          },
          cancel() {
            abortCtrl.abort();
          },
        });

        const headers = new Headers({
          "content-type": "video/mp4",
          "accept-ranges": "bytes",
          "content-range": `bytes ${start}-${plannedEnd}/${meta.size}`,
          "content-length": String(plannedEnd - start + 1),
          vary: "Range",
          "x-media-cache": firstFrag.hit ? "HIT" : "MISS",
        });
        setCdnCacheHeaders(headers, STREAM_RANGE_CACHE_CONTROL);
        return withCors(
          request,
          env,
          new Response(request.method === "HEAD" ? null : stream, { status: 206, headers }),
        );
      } catch (error) {
        if (error instanceof AbyssChunkError) {
          return jsonResponse(request, env, { error: error.code }, error.status);
        }
        return jsonResponse(request, env, { error: "stream_failed" }, 502);
      }
    }

    if (!isAllowedMediaUrl(target)) {
      return jsonResponse(request, env, { error: "invalid_media_url" }, 400);
    }

    try {
      const upstream = await doFetch(target, {
        signal: request.signal,
        headers: {
          "User-Agent": UA,
          Referer: "https://player.abyssplayer.com/",
          Origin: "https://player.abyssplayer.com",
          Accept: "*/*",
          ...(range ? { Range: range } : {}),
        },
        redirect: "follow",
        cf: { cacheEverything: true, cacheTtl: 21600 },
      } as RequestInit);
      if (!upstream.ok && upstream.status !== 206) {
        return jsonResponse(request, env, { error: "upstream_error" }, upstream.status || 502);
      }
      if (!upstream.body) return jsonResponse(request, env, { error: "empty_stream" }, 502);

      const headers = new Headers();
      for (const key of ["content-length", "content-range"]) {
        const value = upstream.headers.get(key);
        if (value) headers.set(key, value);
      }
      headers.set("content-type", "video/mp4");
      headers.set("accept-ranges", "bytes");
      setCdnCacheHeaders(headers, STREAM_RANGE_CACHE_CONTROL);
      headers.set("vary", "Range");
      headers.set("x-media-cache", upstream.headers.get("cf-cache-status") === "HIT" ? "HIT" : "MISS");
      if (request.method === "HEAD") {
        await upstream.body.cancel();
        return withCors(request, env, new Response(null, { status: upstream.status, headers }));
      }
      const decryptTransform = await createMediaDecryptStream(target, range);
      const decrypted = upstream.body.pipeThrough(decryptTransform);
      return withCors(request, env, new Response(decrypted, { status: upstream.status, headers }));
    } catch {
      return jsonResponse(request, env, { error: "stream_failed" }, 502);
    }
  }

  // ---- VBook Embedded HTML Player ----
  if (pathname === "/api/v1/vbook/media/player") {
    const embedUrl = (url.searchParams.get("embed_url") || "").trim();
    const sig = (url.searchParams.get("sig") || "").trim();
    const expRaw = (url.searchParams.get("exp") || "").trim() || undefined;
    if (!(await verifyMediaAccess(env, embedUrl, sig, expRaw))) {
      return jsonResponse(request, env, { error: "unauthorized" }, 401);
    }
    try {
      const { sources } = await resolvePostVideo(embedUrl, doFetch, request.signal);
      const firstUrl = sources[0]?.url || "";
      const childExp = quantizedMediaExpiry(6 * 3600, 2 * 3600);
      const signed = await signChildMediaUrl(env, firstUrl, childExp);
      const streamPath = `${url.origin}/api/v1/vbook/media/hls?url=${encodeURIComponent(firstUrl)}&sig=${encodeURIComponent(signed.sig)}&exp=${signed.exp}`;
      const html = `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><style>html,body{margin:0;padding:0;background:#000;height:100%;display:flex;align-items:center;justify-content:center}video{width:100%;height:100%;max-height:100vh;object-fit:contain}</style><script src="https://cdn.jsdelivr.net/npm/hls.js@1/dist/hls.min.js"></script></head><body><video id="v" controls playsinline preload="metadata"></video><script>var v=document.getElementById("v"),u=${JSON.stringify(streamPath)};if(window.Hls&&Hls.isSupported()){var h=new Hls();h.loadSource(u);h.attachMedia(v)}else if(v.canPlayType("application/vnd.apple.mpegurl")){v.src=u}</script></body></html>`;
      return withCors(
        request,
        env,
        new Response(html, {
          status: 200,
          headers: {
            "content-type": "text/html; charset=utf-8",
            "cache-control": "private, max-age=300",
          },
        }),
      );
    } catch {
      return jsonResponse(request, env, { error: "video_resolve_failed" }, 502);
    }
  }

  // ---- Video Resolve Endpoint ----
  if (pathname === "/api/v1/media/resolve") {
    const embedUrl = (url.searchParams.get("embed_url") || "").trim();
    const provider = (url.searchParams.get("provider") || "").trim() || undefined;
    const sig = (url.searchParams.get("sig") || "").trim();
    const expRaw = (url.searchParams.get("exp") || "").trim() || undefined;
    if (!embedUrl) return jsonResponse(request, env, { error: "invalid_request" }, 400);
    if (!(await verifyMediaAccess(env, embedUrl, sig, expRaw))) {
      return jsonResponse(request, env, { error: "unauthorized" }, 401);
    }

    const formatSignedSources = async (rawSources: ResolvedVideoSource[]) => {
      const childExp = quantizedMediaExpiry(6 * 3600, 2 * 3600);
      return Promise.all(
        rawSources.map(async (src) => {
          const isHls = src.codec === "hls" || src.url.includes(".m3u8");
          const routePath = isHls ? "/api/v1/media/hls" : "/api/v1/media/stream";
          const signed = await signChildMediaUrl(env, src.url, childExp);
          const streamUrl = `${url.origin}${routePath}?url=${encodeURIComponent(src.url)}&sig=${encodeURIComponent(signed.sig)}&exp=${signed.exp}`;
          return { ...src, stream_url: streamUrl };
        }),
      );
    };

    const resolveKey = new Request(
      `https://novel-media-cache.local/v2/resolve?p=${encodeURIComponent(provider || "")}&u=${encodeURIComponent(embedUrl)}`,
      { method: "GET" },
    );
    const hit = await edgeCache.match(resolveKey);
    if (hit) {
      try {
        const cached = (await hit.json()) as { sources?: ResolvedVideoSource[] };
        if (
          Array.isArray(cached?.sources) &&
          cached.sources.length > 0 &&
          cached.sources.every((s) => isAuthKeyFresh(s.url, 360))
        ) {
          return jsonResponse(
            request,
            env,
            { sources: await formatSignedSources(cached.sources) },
            200,
            {
              "cache-control": RESOLVE_CACHE_CONTROL,
              "cdn-cache-control": RESOLVE_CACHE_CONTROL,
              "x-media-cache": "HIT",
            },
          );
        }
      } catch {
        // ignore malformed cache payload
      }
    }

    try {
      const result = await resolvePostVideo(embedUrl, doFetch, request.signal, provider);
      const allFreshForEdge =
        result.sources.length > 0 && result.sources.every((s) => isAuthKeyFresh(s.url, 660));
      if (allFreshForEdge) {
        scheduleCachePut(
          ctx,
          edgeCache,
          resolveKey,
          new Response(JSON.stringify({ sources: result.sources }), {
            status: 200,
            headers: {
              "content-type": "application/json; charset=utf-8",
              "cache-control": "public, max-age=600",
            },
          }),
        );
      }
      const cc = allFreshForEdge ? RESOLVE_CACHE_CONTROL : "private, max-age=60";
      return jsonResponse(
        request,
        env,
        { sources: await formatSignedSources(result.sources) },
        200,
        {
          "cache-control": cc,
          ...(allFreshForEdge ? { "cdn-cache-control": cc } : {}),
          "x-media-cache": "MISS",
        },
      );
    } catch {
      return jsonResponse(
        request,
        env,
        { error: "video_resolve_failed" },
        502,
        { "cache-control": "no-store" },
      );
    }
  }

  return jsonResponse(request, env, { error: "not_found" }, 404);
}
