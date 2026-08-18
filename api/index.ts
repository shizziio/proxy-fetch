import { handleProxyRequest } from "../src/core/handler";

export const config = {
  runtime: "edge",
};

export default async function handler(request: Request): Promise<Response> {
  return handleProxyRequest(request);
}
