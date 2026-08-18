/**
 * Core proxy fetch logic compatible with standard Web Request/Response APIs
 * (Cloudflare Workers, Deno Deploy, Vercel Edge, Netlify Edge, Supabase Functions)
 */

const USER_AGENTS = [
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:125.0) Gecko/20100101 Firefox/125.0",
];

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, PATCH, OPTIONS",
  "Access-Control-Allow-Headers": "*",
};

export async function handleProxyRequest(request: Request): Promise<Response> {
  // Handle CORS preflight
  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: CORS_HEADERS,
    });
  }

  const url = new URL(request.url);
  let targetUrl = url.searchParams.get("url");

  // Also support pathname syntax: /https://example.com or /http://example.com
  if (!targetUrl && url.pathname.length > 1) {
    const rawPath = url.pathname.slice(1);
    if (rawPath.startsWith("http://") || rawPath.startsWith("https://")) {
      targetUrl = rawPath + url.search;
    }
  }

  if (!targetUrl) {
    return new Response(
      JSON.stringify({
        error: "Missing target URL",
        usage: {
          query_param: "?url=https://example.com",
          path_format: "/https://example.com",
        },
      }),
      {
        status: 400,
        headers: {
          "Content-Type": "application/json",
          ...CORS_HEADERS,
        },
      }
    );
  }

  try {
    // Validate target URL
    const parsedTarget = new URL(targetUrl);
    if (!["http:", "https:"].includes(parsedTarget.protocol)) {
      return new Response(
        JSON.stringify({ error: "Invalid protocol. Only http: and https: are supported." }),
        {
          status: 400,
          headers: {
            "Content-Type": "application/json",
            ...CORS_HEADERS,
          },
        }
      );
    }

    const randomUA = USER_AGENTS[Math.floor(Math.random() * USER_AGENTS.length)];

    // Prepare forward headers
    const forwardHeaders: Record<string, string> = {
      "User-Agent": randomUA,
      "Accept": "text/html,application/xhtml+xml,application/xml,application/json;q=0.9,*/*;q=0.8",
      "Referer": `${parsedTarget.origin}/`,
    };

    // Forward request method and body if needed
    const fetchOptions: RequestInit = {
      method: request.method,
      headers: forwardHeaders,
    };

    if (["POST", "PUT", "PATCH"].includes(request.method) && request.body) {
      fetchOptions.body = await request.arrayBuffer();
    }

    const targetResponse = await fetch(targetUrl, fetchOptions);

    // Extract and clone response headers
    const responseHeaders = new Headers(targetResponse.headers);

    // Ensure CORS headers are injected
    for (const [key, value] of Object.entries(CORS_HEADERS)) {
      responseHeaders.set(key, value);
    }

    // Stream the body directly for full binary/html/json streaming support
    return new Response(targetResponse.body, {
      status: targetResponse.status,
      statusText: targetResponse.statusText,
      headers: responseHeaders,
    });
  } catch (err: any) {
    return new Response(
      JSON.stringify({
        error: "Proxy fetch failed",
        message: err?.message || String(err),
      }),
      {
        status: 502,
        headers: {
          "Content-Type": "application/json",
          ...CORS_HEADERS,
        },
      }
    );
  }
}
