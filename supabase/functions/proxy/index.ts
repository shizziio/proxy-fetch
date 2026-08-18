import { handleProxyRequest } from "../_shared/handler.ts";

Deno.serve((req: Request) => {
  return handleProxyRequest(req);
});
