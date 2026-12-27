import type { ExecutionContextLike } from "../src/core/env.ts";
import { handleProxyRequest } from "../src/core/handler.ts";

export const config = {
  runtime: "edge",
};

export default async function handler(request: Request, ctx?: ExecutionContextLike): Promise<Response> {
  return handleProxyRequest(request, undefined, ctx);
}
