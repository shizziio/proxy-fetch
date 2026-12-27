import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { fileURLToPath } from "node:url";
import type { ProxyEnv } from "../core/env.ts";
import { handleProxyRequest, type HandleRequestOptions } from "../core/handler.ts";

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);

export function loadDotEnvFile(envPath = path.resolve(process.cwd(), ".env")): void {
  if (!fs.existsSync(envPath)) return;
  let content = "";
  try {
    content = fs.readFileSync(envPath, "utf8");
  } catch {
    return;
  }
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key) || key in process.env) continue;
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    process.env[key] = val;
  }
}

export function createNodeProxyServer(
  explicitEnv?: Partial<ProxyEnv>,
  options?: HandleRequestOptions,
): http.Server {
  return http.createServer(async (req, res) => {
    const abortCtrl = new AbortController();
    const onClose = () => {
      if (!res.writableEnded) abortCtrl.abort();
    };
    res.on("close", onClose);

    try {
      const proto = String(req.headers["x-forwarded-proto"] || "http")
        .split(",")[0]
        .trim();
      const host = String(req.headers["x-forwarded-host"] || req.headers.host || "127.0.0.1")
        .split(",")[0]
        .trim();
      const fullUrl = `${proto}://${host}${req.url || "/"}`;

      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (!v || HOP_BY_HOP_HEADERS.has(k.toLowerCase())) continue;
        if (Array.isArray(v)) {
          for (const item of v) headers.append(k, item);
        } else {
          headers.set(k, v);
        }
      }

      const method = (req.method || "GET").toUpperCase();
      const hasBody = method !== "GET" && method !== "HEAD" && method !== "OPTIONS";
      const init: RequestInit & { duplex?: "half" } = {
        method,
        headers,
        signal: abortCtrl.signal,
      };
      if (hasBody) {
        init.body = Readable.toWeb(req) as unknown as ReadableStream;
        init.duplex = "half";
      }

      const webReq = new Request(fullUrl, init);
      const webRes = await handleProxyRequest(webReq, explicitEnv, undefined, options);

      const outHeaders: Record<string, string | string[]> = {};
      webRes.headers.forEach((value, key) => {
        if (!HOP_BY_HOP_HEADERS.has(key.toLowerCase())) {
          outHeaders[key] = value;
        }
      });
      res.writeHead(webRes.status, outHeaders);

      if (!webRes.body || method === "HEAD") {
        res.end();
        return;
      }

      const nodeStream = Readable.fromWeb(webRes.body as any);
      await pipeline(nodeStream, res);
    } catch (err: any) {
      if (abortCtrl.signal.aborted) return;
      if (!res.headersSent) {
        res.writeHead(502, { "content-type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ error: "node_proxy_error", message: err?.message || String(err) }));
      } else if (!res.writableEnded) {
        res.destroy();
      }
    } finally {
      res.off("close", onClose);
    }
  });
}

const isMain =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  loadDotEnvFile();
  const host = process.env.HOST || "127.0.0.1";
  const port = Number.parseInt(process.env.PORT || "8788", 10) || 8788;
  const server = createNodeProxyServer();
  server.keepAliveTimeout = 65_000;
  server.headersTimeout = 70_000;
  server.listen(port, host, () => {
    console.log(`[proxy-fetch] listening on http://${host}:${port}`);
  });
}
