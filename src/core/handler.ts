/**
 * Universal Proxy Fetch - Advanced Browser Fingerprint & Header Rotation
 * Compatible with Cloudflare Workers, Deno Deploy, Vercel Edge, Netlify Edge, Supabase Functions.
 */

interface BrowserProfile {
  userAgent: string;
  secChUa?: string;
  secChUaPlatform?: string;
  secChUaMobile?: string;
}

const BROWSER_PROFILES: BrowserProfile[] = [
  // Chrome Windows
  {
    userAgent:
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
    secChUa: '"Chromium";v="128", "Not;A=Brand";v="24", "Google Chrome";v="128"',
    secChUaPlatform: '"Windows"',
    secChUaMobile: "?0",
  },
  {
    userAgent:
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/127.0.0.0 Safari/537.36",
    secChUa: '"Chromium";v="127", "Not;A=Brand";v="24", "Google Chrome";v="127"',
    secChUaPlatform: '"Windows"',
    secChUaMobile: "?0",
  },
  // Chrome Mac
  {
    userAgent:
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
    secChUa: '"Chromium";v="128", "Not;A=Brand";v="24", "Google Chrome";v="128"',
    secChUaPlatform: '"macOS"',
    secChUaMobile: "?0",
  },
  // Chrome Linux
  {
    userAgent:
      "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
    secChUa: '"Chromium";v="128", "Not;A=Brand";v="24", "Google Chrome";v="128"',
    secChUaPlatform: '"Linux"',
    secChUaMobile: "?0",
  },
  // Edge Windows
  {
    userAgent:
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36 Edg/128.0.0.0",
    secChUa: '"Chromium";v="128", "Microsoft Edge";v="128", "Not;A=Brand";v="24"',
    secChUaPlatform: '"Windows"',
    secChUaMobile: "?0",
  },
  // Firefox Windows
  {
    userAgent:
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:129.0) Gecko/20100101 Firefox/129.0",
  },
  // Firefox Mac
  {
    userAgent:
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:129.0) Gecko/20100101 Firefox/129.0",
  },
  // Safari Mac
  {
    userAgent:
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
  },
  // Chrome Android Mobile
  {
    userAgent:
      "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.6613.88 Mobile Safari/537.36",
    secChUa: '"Chromium";v="128", "Not;A=Brand";v="24", "Google Chrome";v="128"',
    secChUaPlatform: '"Android"',
    secChUaMobile: "?1",
  },
  // Safari iPhone
  {
    userAgent:
      "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1",
  },
];

const ACCEPT_LANGUAGES = [
  "en-US,en;q=0.9",
  "vi-VN,vi;q=0.9,en-US;q=0.8,en;q=0.7",
  "en-GB,en;q=0.9,en-US;q=0.8",
  "zh-CN,zh;q=0.9,en;q=0.8",
  "ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7",
];

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, PATCH, OPTIONS",
  "Access-Control-Allow-Headers": "*",
};

export async function handleProxyRequest(request: Request): Promise<Response> {
  // 1. Handle CORS Preflight
  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: CORS_HEADERS,
    });
  }

  // 2. Resolve Target URL
  const url = new URL(request.url);
  let targetUrl = url.searchParams.get("url");

  // Support path-based URLs (/https://example.com/...)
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

    // 3. Select Random Browser Fingerprint Profile
    const profile = BROWSER_PROFILES[Math.floor(Math.random() * BROWSER_PROFILES.length)];
    const acceptLang = ACCEPT_LANGUAGES[Math.floor(Math.random() * ACCEPT_LANGUAGES.length)];

    // 4. Construct Natural Headers
    const headers: Record<string, string> = {
      "User-Agent": profile.userAgent,
      "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "Accept-Language": acceptLang,
      "Accept-Encoding": "gzip, deflate, br, zstd",
      "Cache-Control": "max-age=0",
      "Sec-Fetch-Dest": "document",
      "Sec-Fetch-Mode": "navigate",
      "Sec-Fetch-Site": "none",
      "Sec-Fetch-User": "?1",
      "Upgrade-Insecure-Requests": "1",
      "Referer": `${parsedTarget.origin}/`,
    };

    // Add Client Hints if Chromium-based
    if (profile.secChUa) {
      headers["Sec-Ch-Ua"] = profile.secChUa;
      if (profile.secChUaPlatform) headers["Sec-Ch-Ua-Platform"] = profile.secChUaPlatform;
      if (profile.secChUaMobile) headers["Sec-Ch-Ua-Mobile"] = profile.secChUaMobile;
    }

    // Allow incoming custom headers overrides (prefixed with x-proxy- or standard)
    const customReferer = request.headers.get("x-proxy-referer");
    if (customReferer) headers["Referer"] = customReferer;

    const customUA = request.headers.get("x-proxy-ua");
    if (customUA) headers["User-Agent"] = customUA;

    // Forward credentials to the target via dedicated headers (the proxy's own
    // Authorization header, if any, is never forwarded).
    const customAuth = request.headers.get("x-proxy-authorization");
    if (customAuth) headers["Authorization"] = customAuth;

    const customCookie = request.headers.get("x-proxy-cookie");
    if (customCookie) headers["Cookie"] = customCookie;

    const customContentType = request.headers.get("x-proxy-content-type");
    if (customContentType) headers["Content-Type"] = customContentType;

    const customAccept = request.headers.get("x-proxy-accept");
    if (customAccept) headers["Accept"] = customAccept;

    // 5. Setup Fetch Options
    const fetchOptions: RequestInit = {
      method: request.method,
      headers,
    };

    if (["POST", "PUT", "PATCH"].includes(request.method) && request.body) {
      fetchOptions.body = await request.arrayBuffer();
    }

    const targetResponse = await fetch(targetUrl, fetchOptions);

    // 6. Build and inject CORS into Response
    const responseHeaders = new Headers(targetResponse.headers);
    for (const [key, value] of Object.entries(CORS_HEADERS)) {
      responseHeaders.set(key, value);
    }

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
