import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// Dev: vite on 5173, proxying the API and MCP to the running buglight serve.
// Build: straight into src/buglight/web/, so the wheel ships the UI and
// `pip install buglight` needs no Node.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": "http://127.0.0.1:8733",
      "/mcp": "http://127.0.0.1:8733",
    },
  },
  build: { outDir: "../src/buglight/web", emptyOutDir: true },
});
