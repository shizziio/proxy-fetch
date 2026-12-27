import type { ExecutionContextLike } from "../../src/core/env.ts";
import { handleProxyRequest } from "../../src/core/handler.ts";

export default async (request: Request, context?: ExecutionContextLike) => {
  return handleProxyRequest(request, undefined, context);
};

export const config = {
  path: "/*",
};
