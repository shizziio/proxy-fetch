export interface ProxyEnv {
  MEDIA_PROXY_SECRET?: string;
  VBOOK_TOKEN?: string;
  CORS_ALLOWED_ORIGINS?: string;
  PROXY_AUTH_TOKEN?: string;
}

export interface ExecutionContextLike {
  waitUntil?(promise: Promise<unknown>): void;
}

export interface EdgeCacheLike {
  match(request: Request): Promise<Response | undefined>;
  put(request: Request, response: Response): Promise<void>;
}

function readGlobalEnv(key: string): string | undefined {
  const g = globalThis as Record<string, any>;
  try {
    const netlifyVal = g.Netlify?.env?.get?.(key);
    if (typeof netlifyVal === "string" && netlifyVal !== "") return netlifyVal;
  } catch {
    // ignore restricted env access
  }
  try {
    const denoVal = g.Deno?.env?.get?.(key);
    if (typeof denoVal === "string" && denoVal !== "") return denoVal;
  } catch {
    // ignore Deno permission errors if --allow-env is omitted
  }
  try {
    const nodeVal = g.process?.env?.[key];
    if (typeof nodeVal === "string" && nodeVal !== "") return nodeVal;
  } catch {
    // ignore
  }
  return undefined;
}

export function resolveRuntimeEnv(explicit?: Partial<ProxyEnv>): ProxyEnv {
  return {
    MEDIA_PROXY_SECRET:
      explicit?.MEDIA_PROXY_SECRET ||
      readGlobalEnv("MEDIA_PROXY_SECRET") ||
      readGlobalEnv("NOVEL_MEDIA_PROXY_SECRET"),
    VBOOK_TOKEN:
      explicit?.VBOOK_TOKEN ||
      readGlobalEnv("VBOOK_TOKEN") ||
      readGlobalEnv("NOVEL_VBOOK_TOKEN"),
    CORS_ALLOWED_ORIGINS:
      explicit?.CORS_ALLOWED_ORIGINS ||
      readGlobalEnv("CORS_ALLOWED_ORIGINS") ||
      readGlobalEnv("NOVEL_CORS_ALLOWED_ORIGINS"),
    PROXY_AUTH_TOKEN:
      explicit?.PROXY_AUTH_TOKEN ||
      readGlobalEnv("PROXY_AUTH_TOKEN"),
  };
}
