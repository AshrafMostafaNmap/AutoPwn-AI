import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// The refresh token is an HttpOnly cookie scoped to /api/auth, so the dev server must be
// same-origin with the API: proxy /api (HTTP and WebSocket) to the local backend.
const API = process.env.AUTOPWN_API ?? "http://127.0.0.1:8000";

export default defineConfig({
  root: ".",
  plugins: [react()],
  server: {
    proxy: {
      "/api": { target: API, changeOrigin: true, ws: true },
    },
  },
  build: {
    target: "es2022",
    sourcemap: false,
    manifest: true,
  },
  test: {
    // Unit/component tests only; the Playwright e2e in e2e/ runs under `npm run e2e`, not vitest.
    include: ["src/**/*.{test,spec}.{ts,tsx}"],
    environment: "jsdom",
    setupFiles: ["./vitest.setup.ts"],
    globals: true,
    css: false,
  },
});
