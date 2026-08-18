import { handleProxyRequest } from "../../src/core/handler.ts";

export default async (request: Request) => {
  return handleProxyRequest(request);
};

export const config = {
  path: "/*",
};
