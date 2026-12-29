import test from "node:test";
import assert from "node:assert/strict";
import { createCipheriv, createHash, createHmac } from "node:crypto";
import { handleProxyRequest } from "../src/core/handler.ts";
import { createNodeProxyServer } from "../src/node/server.ts";
import { md5Hex, hmacSha256Hex } from "../src/core/crypto.ts";
import {
  buildAbyssSoraUrl,
  encryptHjw01ApiRequest,
  decryptHjw01ApiPayload,
  isAuthKeyFresh,
  type AbyssChunkMeta,
} from "../src/core/media.ts";
import type { EdgeCacheLike, ProxyEnv } from "../src/core/env.ts";

function createTestCache(): EdgeCacheLike {
  const store = new Map<string, { status: number; headers: [string, string][]; body: Uint8Array }>();
  return {
    async match(request: Request): Promise<Response | undefined> {
      const hit = store.get(request.url);
      if (!hit) return undefined;
      return new Response(hit.body.slice(), { status: hit.status, headers: hit.headers });
    },
    async put(request: Request, response: Response): Promise<void> {
      const body = new Uint8Array(await response.arrayBuffer());
      const headers: [string, string][] = [];
      response.headers.forEach((v, k) => headers.push([k, v]));
      store.set(request.url, { status: response.status, headers, body });
    },
  };
}

const TEST_SECRET = "super-secret-media-key";
const ENV: ProxyEnv = {
  MEDIA_PROXY_SECRET: TEST_SECRET,
  CORS_ALLOWED_ORIGINS: "https://novel.shizzi.online,http://localhost:6001",
};

test("Web Standard crypto matches Node crypto (MD5, HMAC-SHA256, HJW01 AES-128-CBC, Abyss Sora URL)", async () => {
  for (const sample of ["", "abc", "video_1080p.mp4", "user:slug:0123456789abcdef".repeat(5)]) {
    assert.equal(md5Hex(sample), createHash("md5").update(sample).digest("hex"));
  }

  const sig = await hmacSha256Hex(TEST_SECRET, "1800000000:https://img.biacea.cn/a.jpg");
  assert.equal(
    sig,
    createHmac("sha256", TEST_SECRET).update("1800000000:https://img.biacea.cn/a.jpg").digest("hex"),
  );

  const form = await encryptHjw01ApiRequest({ cid: "98765" }, 1700000000);
  const params = new URLSearchParams(form);
  const decoded = await decryptHjw01ApiPayload(params.get("data")!);
  assert.deepEqual(decoded, { cid: "98765" });

  const soraUrl = await buildAbyssSoraUrl("l5lvcqb3k24.sssrr.org", "22284309", 4, 114680527, 2097152, 10);
  assert.equal(
    soraUrl,
    "https://l5lvcqb3k24.sssrr.org/sora/114680527/S0p4MS92YXk5Q3Z2SWN5SktwTmovb1MzN29HRlBqWDRNaTRlWjRJejA1L3h3RHhP",
  );
});

test("Treats hjw01 auth_key timestamp as signing time, not expiry", () => {
  assert.equal(
    isAuthKeyFresh("https://hls.wobiuy.cn/a.m3u8?auth_key=1799999990-abc-0-def", 180, 1800000000),
    true,
  );
  assert.equal(
    isAuthKeyFresh("https://hls.wobiuy.cn/a.m3u8?auth_key=1799990000-abc-0-def", 180, 1800000000),
    false,
  );
});

test("Preserves crawler proxy behavior for /?url=... and /https://... with x-proxy-* headers", async () => {
  let capturedHeaders: Headers | null = null;
  let capturedUrl = "";
  const mockFetch: typeof fetch = async (input, init) => {
    capturedUrl = String(input);
    capturedHeaders = new Headers(init?.headers);
    return new Response("<html>ok</html>", { status: 200, headers: { "content-type": "text/html" } });
  };

  const res = await handleProxyRequest(
    new Request("https://edge-1.deno.dev/?url=https%3A%2F%2Fexample.com%2Fbook%2F1", {
      headers: {
        "x-proxy-referer": "https://custom.ref/",
        "x-proxy-cookie": "sid=123",
      },
    }),
    ENV,
    undefined,
    { fetchImpl: mockFetch },
  );
  assert.equal(res.status, 200);
  assert.equal(await res.text(), "<html>ok</html>");
  assert.equal(capturedUrl, "https://example.com/book/1");
  assert.equal(capturedHeaders!.get("referer"), "https://custom.ref/");
  assert.equal(capturedHeaders!.get("cookie"), "sid=123");
  assert.equal(res.headers.get("access-control-allow-origin"), "*");

  const missing = await handleProxyRequest(new Request("https://edge-1.deno.dev/"), ENV);
  assert.equal(missing.status, 400);
});

test("Serves /health and decrypts AES-128-CBC image with Edge Cache HIT and ETag 304", async () => {
  const health = await handleProxyRequest(new Request("https://edge-1.vercel.app/health"), ENV);
  assert.equal(health.status, 200);
  assert.deepEqual(await health.json(), {
    status: "ok",
    service: "universal-proxy-fetch",
    media_enabled: true,
  });

  // Encrypt a fake JPEG buffer using CG91 image AES-128-CBC key
  const plainJpeg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 1, 2, 3, 4, 5, 6, 7, 8]);
  const cipher = createCipheriv(
    "aes-128-cbc",
    Buffer.from("f5d965df75336270", "utf8"),
    Buffer.from("97b60394abc2fbe1", "utf8"),
  );
  const encryptedJpeg = Buffer.concat([cipher.update(plainJpeg), cipher.final()]);

  let upstreamCalls = 0;
  const mockFetch: typeof fetch = async () => {
    upstreamCalls++;
    return new Response(encryptedJpeg, { status: 200, headers: { "content-type": "application/octet-stream" } });
  };

  const target = "https://img.biacea.cn/uploads/cover.bin";
  const sig = await hmacSha256Hex(TEST_SECRET, target);
  const cache = createTestCache();
  const imgReqUrl = `https://edge-1.vercel.app/api/v1/media/image?url=${encodeURIComponent(target)}&sig=${sig}`;

  const first = await handleProxyRequest(
    new Request(imgReqUrl, { headers: { Origin: "https://novel.shizzi.online" } }),
    ENV,
    undefined,
    { edgeCache: cache, fetchImpl: mockFetch },
  );
  assert.equal(first.status, 200);
  assert.equal(first.headers.get("content-type"), "image/jpeg");
  assert.equal(first.headers.get("x-media-cache"), "MISS");
  assert.equal(first.headers.get("access-control-allow-origin"), "https://novel.shizzi.online");
  assert.deepEqual(Buffer.from(await first.arrayBuffer()), plainJpeg);
  assert.equal(upstreamCalls, 1);

  const etag = first.headers.get("etag")!;
  assert.ok(etag);

  // Second request hits Edge Cache without calling upstream
  const second = await handleProxyRequest(new Request(imgReqUrl), ENV, undefined, {
    edgeCache: cache,
    fetchImpl: mockFetch,
  });
  assert.equal(second.status, 200);
  assert.equal(second.headers.get("x-media-cache"), "HIT");
  assert.equal(upstreamCalls, 1);

  // Conditional If-None-Match returns 304 immediately
  const notMod = await handleProxyRequest(
    new Request(imgReqUrl, { headers: { "If-None-Match": etag } }),
    ENV,
    undefined,
    { edgeCache: cache, fetchImpl: mockFetch },
  );
  assert.equal(notMod.status, 304);
  assert.equal(upstreamCalls, 1);
});

test("Coalesces 4 Abyss 2 MiB fragments (8 MiB) and decrypts direct sssrr.org AES-256-CTR prefix across arbitrary Ranges", async () => {
  const chunkSize = 1024;
  const totalSize = chunkSize * 5; // 5 fragments
  const meta: AbyssChunkMeta = {
    domain: "cdn2.sssrr.org",
    md5Id: "deadbeef1234",
    resId: 2,
    size: totalSize,
    chunkSize,
  };
  const target = `abyss-chunk://${Buffer.from(JSON.stringify(meta), "utf8").toString("base64url")}`;
  const exp = Math.floor(Date.now() / 1000) + 3600;
  const sig = await hmacSha256Hex(TEST_SECRET, `${exp}:${target}`);
  const cache = createTestCache();

  let fragmentFetches = 0;
  const mockAbyssFetch: typeof fetch = async (input) => {
    fragmentFetches++;
    const u = String(input);
    const fill = u.length % 251;
    const frag = new Uint8Array(chunkSize).fill(fill);
    return new Response(frag, { status: 200 });
  };

  const streamUrl = `https://edge-1.netlify.app/api/v1/media/stream?url=${encodeURIComponent(target)}&sig=${sig}&exp=${exp}`;
  const openRangeRes = await handleProxyRequest(
    new Request(streamUrl, { headers: { Range: "bytes=100-" } }),
    ENV,
    undefined,
    { edgeCache: cache, fetchImpl: mockAbyssFetch },
  );
  assert.equal(openRangeRes.status, 206);
  // Coalesces fragments 0..3 (4 fragments = 4096 bytes -> bytes 100-4095/5120)
  assert.equal(openRangeRes.headers.get("content-range"), "bytes 100-4095/5120");
  const body = new Uint8Array(await openRangeRes.arrayBuffer());
  assert.equal(body.byteLength, 3996);
  assert.equal(fragmentFetches, 4);

  // Repeat request serves from fragment cache
  const cachedRangeRes = await handleProxyRequest(
    new Request(streamUrl, { headers: { Range: "bytes=100-500" } }),
    ENV,
    undefined,
    { edgeCache: cache, fetchImpl: mockAbyssFetch },
  );
  assert.equal(cachedRangeRes.status, 206);
  assert.equal(cachedRangeRes.headers.get("x-media-cache"), "HIT");
  assert.equal(fragmentFetches, 4);

  // Test direct sssrr.org AES-256-CTR 64 KiB prefix decryption at unaligned Range start (offset 23..70000)
  const directUrl = "https://cdn3.sssrr.org/videos/sample_clip.mp4";
  const plainFile = new Uint8Array(70000);
  for (let i = 0; i < plainFile.byteLength; i++) plainFile[i] = (i * 31 + 7) & 0xff;
  const key = Buffer.from(createHash("md5").update("sample_clip.mp4").digest("hex"), "utf8");
  const ctr = createCipheriv("aes-256-ctr", key, key.subarray(0, 16));
  const encryptedFile = new Uint8Array(plainFile);
  encryptedFile.set(Buffer.concat([ctr.update(plainFile.subarray(0, 0x10000)), ctr.final()]), 0);

  const directSig = await hmacSha256Hex(TEST_SECRET, `${exp}:${directUrl}`);
  const rangeStart = 23;
  const rangeEnd = 68000;
  const mockDirectFetch: typeof fetch = async () => {
    const slice = encryptedFile.subarray(rangeStart, rangeEnd + 1);
    // Stream in tiny odd-sized network packets (19 bytes) to verify packet boundary resilience
    let pos = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (pos >= slice.byteLength) {
          controller.close();
          return;
        }
        const end = Math.min(slice.byteLength, pos + 19);
        controller.enqueue(slice.subarray(pos, end));
        pos = end;
      },
    });
    return new Response(stream, {
      status: 206,
      headers: {
        "content-range": `bytes ${rangeStart}-${rangeEnd}/${plainFile.byteLength}`,
        "content-length": String(slice.byteLength),
      },
    });
  };

  const directRes = await handleProxyRequest(
    new Request(
      `https://edge-1.deno.dev/api/v1/media/stream?url=${encodeURIComponent(directUrl)}&sig=${directSig}&exp=${exp}`,
      { headers: { Range: `bytes=${rangeStart}-${rangeEnd}` } },
    ),
    ENV,
    undefined,
    { edgeCache: cache, fetchImpl: mockDirectFetch },
  );
  assert.equal(directRes.status, 206);
  const decryptedSlice = new Uint8Array(await directRes.arrayBuffer());
  assert.deepEqual(decryptedSlice, plainFile.subarray(rangeStart, rangeEnd + 1));
});

test("Rewrites HLS manifests with signed child segment URLs on the active worker origin", async () => {
  const manifestUrl = "https://cdn.wobiuy.cn/live/playlist.m3u8?auth_key=1999999999-0-0-abc";
  const sig = await hmacSha256Hex(TEST_SECRET, manifestUrl);
  const mockFetch: typeof fetch = async (input) => {
    const u = String(input);
    if (u.includes(".m3u8")) {
      return new Response('#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI="enc.key"\nseg001.ts\n', {
        status: 200,
        headers: { "content-type": "application/vnd.apple.mpegurl" },
      });
    }
    return new Response(new Uint8Array([1, 2, 3, 4]), {
      status: 200,
      headers: { "content-type": "video/mp2t" },
    });
  };

  const res = await handleProxyRequest(
    new Request(`https://media-2.netlify.app/api/v1/media/hls?url=${encodeURIComponent(manifestUrl)}&sig=${sig}`),
    ENV,
    undefined,
    { edgeCache: createTestCache(), fetchImpl: mockFetch },
  );
  assert.equal(res.status, 200);
  const rewritten = await res.text();
  assert.match(rewritten, /https:\/\/media-2\.netlify\.app\/api\/v1\/media\/hls\?url=https%3A%2F%2Fcdn\.wobiuy\.cn%2Flive%2Fenc\.key&sig=[0-9a-f]{64}/);
  assert.match(rewritten, /https:\/\/media-2\.netlify\.app\/api\/v1\/media\/hls\?url=https%3A%2F%2Fcdn\.wobiuy\.cn%2Flive%2Fseg001\.ts&sig=[0-9a-f]{64}/);
});

test("Node HTTP server streams /health and respects X-Forwarded-Proto/Host behind Cloudflare Tunnel", async () => {
  const server = createNodeProxyServer(ENV, {
    fetchImpl: async () => new Response("#EXTM3U\nseg.ts\n", { status: 200, headers: { "content-type": "application/vnd.apple.mpegurl" } }),
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address() as { port: number };
  try {
    const healthRes = await fetch(`http://127.0.0.1:${addr.port}/health`);
    assert.equal(healthRes.status, 200);
    assert.deepEqual(await healthRes.json(), {
      status: "ok",
      service: "universal-proxy-fetch",
      media_enabled: true,
    });

    const manifestUrl = "https://cdn.wobiuy.cn/live/playlist.m3u8";
    const sig = await hmacSha256Hex(TEST_SECRET, manifestUrl);
    const hlsRes = await fetch(
      `http://127.0.0.1:${addr.port}/api/v1/media/hls?url=${encodeURIComponent(manifestUrl)}&sig=${sig}`,
      {
        headers: {
          "X-Forwarded-Proto": "https",
          "X-Forwarded-Host": "media-linux.shizzi.online",
        },
      },
    );
    assert.equal(hlsRes.status, 200);
    const text = await hlsRes.text();
    assert.match(text, /https:\/\/media-linux\.shizzi\.online\/api\/v1\/media\/hls\?url=/);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
