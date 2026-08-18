import { handleProxyRequest } from "../core/handler";

export default {
  async fetch(request: Request): Promise<Response> {
    return handleProxyRequest(request);
  },
};
