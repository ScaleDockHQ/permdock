import type { IncomingMessage, ServerResponse } from "node:http";
import type { Plugin } from "vite";

import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

function healthHandle(
  req: IncomingMessage,
  res: ServerResponse,
  next: () => void,
): void {
  if (req.url === "/health") {
    res.statusCode = 200;
    res.end("ok");
    return;
  }
  next();
}

const health: Plugin = {
  name: "health",
  configureServer(server) {
    server.middlewares.use(healthHandle);
  },
  configurePreviewServer(server) {
    server.middlewares.use(healthHandle);
  },
};

export default defineConfig({
  plugins: [react(), health],
  server: { host: "127.0.0.1", port: 3491, strictPort: true },
  preview: { host: "127.0.0.1", port: 3491, strictPort: true },
});
