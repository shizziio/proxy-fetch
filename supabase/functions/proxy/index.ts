import { handleProxyRequest } from "../../../src/core/handler.ts";

Deno.serve(async (req: Request) => {
  return handleProxyRequest(req);
});
