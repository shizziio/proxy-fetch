# Universal Proxy Fetch

Multi-platform web fetch proxy supporting 5 serverless / edge hosting providers in a single repository:

1. **Cloudflare Workers**
2. **Deno Deploy**
3. **Vercel Functions (Edge)**
4. **Netlify Functions (Edge)**
5. **Supabase Edge Functions**

---

## 🚀 Features

- **Standardized Web APIs**: Single shared handler (`src/core/handler.ts`) using standard `Request` / `Response`.
- **Flexible URL formats**:
  - Query param: `https://your-proxy.domain/?url=https://example.com/api`
  - Path prefix: `https://your-proxy.domain/https://example.com/api`
- **CORS Enabled**: Auto-handles preflight `OPTIONS` and full CORS headers.
- **Randomized User-Agents**: Built-in rotating desktop/modern browser User-Agent headers.
- **Full Streaming**: Direct response body streaming for HTML, JSON, images, and binary files.

---

## 📁 Repository Structure

```
├── api/
│   └── index.ts                  # Vercel Edge Function entrypoint
├── netlify/
│   └── edge-functions/
│       └── proxy.ts              # Netlify Edge Function entrypoint
├── src/
│   ├── cloudflare/
│   │   └── index.ts              # Cloudflare Workers entrypoint
│   ├── deno/
│   │   └── main.ts               # Deno Deploy entrypoint
│   └── core/
│       └── handler.ts            # Shared proxy logic across all platforms
├── supabase/
│   └── functions/
│       └── proxy/
│           └── index.ts          # Supabase Edge Function entrypoint
├── deno.json                     # Deno config
├── netlify.toml                  # Netlify config
├── vercel.json                   # Vercel config
├── wrangler.toml                 # Cloudflare config
└── package.json
```

---

## 🛠️ Deployment Instructions

### 1. Cloudflare Workers
- **Git Connect**: Link repo to Cloudflare Pages / Workers via Cloudflare Dashboard -> **Workers & Pages** -> **Create Application**.
- **CLI**:
  ```bash
  npx wrangler deploy
  ```

### 2. Deno Deploy
- **Git Connect**: Go to [Deno Deploy Dashboard](https://dash.deno.com) -> **New Project** -> Select your GitHub repository.
- **Entrypoint file**: `src/deno/main.ts`

### 3. Vercel
- **Git Connect**: Go to [Vercel Dashboard](https://vercel.com/dashboard) -> **Add New Project** -> Import repository. Everything is pre-configured via `api/index.ts` and `vercel.json`.
- **CLI**:
  ```bash
  npx vercel --prod
  ```

### 4. Netlify
- **Git Connect**: Go to [Netlify Dashboard](https://app.netlify.com) -> **Add new site** -> **Import an existing project**. Netlify automatically picks up `netlify.toml` and `netlify/edge-functions/proxy.ts`.
- **CLI**:
  ```bash
  npx netlify deploy --prod
  ```

### 5. Supabase Edge Functions
- **CLI**:
  ```bash
  npx supabase functions deploy proxy --no-verify-jwt
  ```
  *(Note: `--no-verify-jwt` allows public fetch calls without requiring an anon API key header).*

---

## 📡 Usage Examples

Once deployed to any of the providers, call the endpoint:

```bash
# Via query parameter
curl "https://<your-deployed-domain>/?url=https://httpbin.org/ip"

# Via URL path
curl "https://<your-deployed-domain>/https://httpbin.org/ip"
```
