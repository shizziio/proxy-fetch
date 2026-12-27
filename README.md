# Universal Proxy Fetch & Multi-Platform Media Worker

Zero-dependency Web Standard Edge Worker supporting **5 serverless / edge platforms** from a single codebase (`src/core/`):

1. **Deno Deploy** (`src/deno/main.ts` + `deno.json`)
2. **Vercel Edge Functions** (`api/index.ts` + `vercel.json`)
3. **Netlify Edge Functions** (`netlify/edge-functions/proxy.ts` + `netlify.toml`)
4. **Cloudflare Workers** (`src/cloudflare/index.ts` + `wrangler.toml`)
5. **Supabase Edge Functions** (`supabase/functions/proxy/index.ts`)

Inside `novel-translate`, this repository lives at `apps/proxy-fetch` as an **independent Git repository** (`git@github.com:shizziio/proxy-fetch.git`) ignored by the parent monorepo `.gitignore` and excluded from `pnpm-workspace.yaml` so platform Git integrations and GitHub Actions CI/CD deploy independently.

---

## 🚀 Capabilities

### 1. Crawler Web Fetch Proxy (`novelctl` / `settings.proxy_urls`)
- Query param: `https://<worker-domain>/?url=https://example.com/book/1`
- Path prefix: `https://<worker-domain>/https://example.com/book/1`
- Rotating desktop/mobile browser fingerprints (`User-Agent`, `Sec-Ch-Ua*`, `Accept-Language`).
- Custom forwarded target headers via `x-proxy-referer`, `x-proxy-ua`, `x-proxy-cookie`, `x-proxy-authorization`, `x-proxy-content-type`, `x-proxy-accept`.

### 2. Signed Media Stream Worker (`NOVEL_MEDIA_PROXY_URLS`)
Shares `MEDIA_PROXY_SECRET` (and optional `VBOOK_TOKEN`) with `novel-translate` so all media endpoints work identically across Cloudflare, Deno Deploy, Netlify Edge, Vercel Edge, and Supabase:
- `GET /health` — Health & `media_enabled` check.
- `GET /api/v1/media/resolve` — Video source resolution (`abyss`, `91cg1`, `hjw01`, `dplayer`) with quantized signed stream URLs and Edge/Isolate caching.
- `GET /api/v1/media/image` & `/api/v1/vbook/media/image` — Image proxy + Web Crypto `AES-128-CBC` decryption (`biacea.cn`, `ljsjlr.cn`, `utukdp.cn`), ETag `304`, 30-day CDN/Edge cache.
- `GET /api/v1/media/hls` & `/api/v1/vbook/media/hls` — HLS `.m3u8` manifest URL rewriting (rewritten to the active worker origin) and 6-hour segment caching.
- `GET /api/v1/media/stream` — Byte-range MP4 streaming with 4-fragment (`8 MiB`) `abyss-chunk://` coalescing and Web Crypto `AES-256-CTR` streaming prefix decryption.
- `GET /api/v1/vbook/media/player` — Embedded HLS HTML5 player for vBook extensions.

---

## 🔐 Environment Variables

Configure these on each deployed platform (Deno Deploy, Vercel, Netlify, Cloudflare, Supabase):

| Variable | Required | Description |
| --- | --- | --- |
| `MEDIA_PROXY_SECRET` | Yes (for media routes) | Must match `NOVEL_MEDIA_PROXY_SECRET` in `novel-translate`. |
| `VBOOK_TOKEN` | Optional | Fallback signing secret matching `NOVEL_VBOOK_TOKEN`. |
| `CORS_ALLOWED_ORIGINS` | Optional | Comma-separated origins (e.g. `https://novel.shizzi.online,http://localhost:6001`). |

To activate multi-platform media sharding & automatic failover in `novel-translate`, set `NOVEL_MEDIA_PROXY_URLS` (supports optional `*weight` per origin):

```bash
NOVEL_MEDIA_PROXY_URLS=https://novel-media.shizzi.online*3,https://your-project.deno.dev*2,https://your-site.netlify.app,https://your-app.vercel.app
```

---

## 🧪 Local Verification

```bash
npm install
npm run typecheck
npm test
```

---

## ⚙️ CI/CD (`.github/workflows/ci-cd.yml`)

Every push / PR runs Node 22 unit tests, TypeScript check, and `deno check src/deno/main.ts`.
On pushes to `main` (or manual `workflow_dispatch`), GitHub Actions automatically deploys to any platform whose repository secrets/variables are configured (or skips CLI deploy cleanly if you use native Git integration in Deno/Vercel/Netlify dashboards):

- **Deno Deploy**: Repository variable `DENO_PROJECT_NAME` (+ optional `DENO_DEPLOY_TOKEN` secret or GitHub OIDC).
- **Vercel Edge**: Secrets `VERCEL_TOKEN`, `VERCEL_ORG_ID`, `VERCEL_PROJECT_ID`.
- **Netlify Edge**: Secrets `NETLIFY_AUTH_TOKEN`, `NETLIFY_SITE_ID`.
- **Cloudflare Workers**: Secrets `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`.
