import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// The build lands where internal/uiserver embeds it; `npm run dev` proxies the API to a running `addition ui --port 8787`.
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "../internal/uiserver/dist/app",
    emptyOutDir: true,
    assetsInlineLimit: 0,
  },
  server: {
    proxy: { "/api": "http://127.0.0.1:8787", "/login": "http://127.0.0.1:8787" },
    // A test renders every page of the embedded guide.
    fs: { allow: [".", "../shared/guide"] },
  },
  test: {
    environment: "jsdom",
  },
});
