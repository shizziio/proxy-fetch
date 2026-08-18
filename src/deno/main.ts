import { handleProxyRequest } from "../core/handler.ts";

Deno.serve((req: Request) => {
  return handleProxyRequest(req);
});
