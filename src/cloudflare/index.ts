import type { ExecutionContextLike, ProxyEnv } from "../core/env.ts";
import { handleProxyRequest } from "../core/handler.ts";

export default {
  async fetch(request: Request, env?: ProxyEnv, ctx?: ExecutionContextLike): Promise<Response> {
    return handleProxyRequest(request, env, ctx);
  },
};
