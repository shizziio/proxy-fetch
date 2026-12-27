# proxy-fetch — Integration Context

Repo độc lập (`git@github.com:shizziio/proxy-fetch.git`) nằm tại `apps/proxy-fetch` bên trong `novel-translate` (quản lý qua `.gitignore` của repo cha để giữ tích hợp Git/CI-CD độc lập với Deno Deploy, Vercel, Netlify, Cloudflare, Supabase).

## Contract HTTP

### 1. Crawler Web Fetch Proxy (`novelctl` / `settings.proxy_urls`)
- `GET|POST /?url=<encoded_target_url>` hoặc `/<https://target...>`
- Xoay vòng browser fingerprint (`User-Agent`, `Sec-Ch-Ua*`, `Accept-Language`) và nhận override header qua prefix `x-proxy-*` (`x-proxy-referer`, `x-proxy-ua`, `x-proxy-cookie`, `x-proxy-authorization`, `x-proxy-content-type`, `x-proxy-accept`).

### 2. Signed Media Stream Worker (`NOVEL_MEDIA_PROXY_URLS`)
Chia sẻ cùng secret `MEDIA_PROXY_SECRET` (hoặc fallback `VBOOK_TOKEN`) với `novel-translate`:
- `GET /health` -> `200 {"status":"ok","service":"proxy-fetch-media"}`
- `GET /api/v1/media/resolve?embed_url=...&sig=...&exp=...[&provider=...]`
- `GET /api/v1/media/image?url=...&sig=...[&exp=...]` (và `/api/v1/vbook/media/image`)
- `GET /api/v1/media/hls?url=...&sig=...[&exp=...]` (và `/api/v1/vbook/media/hls`)
- `GET /api/v1/media/stream?url=...&sig=...[&exp=...]` (hỗ trợ `Range`, giải mã AES-256-CTR và gộp 4 fragment `8 MiB` cho `abyss-chunk://`)
- `GET /api/v1/vbook/media/player?embed_url=...&sig=...[&exp=...]`
