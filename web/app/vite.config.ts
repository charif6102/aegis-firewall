import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// In development the BFF runs on :3000; Vite proxies the API and session routes to it.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": "http://localhost:3000",
      "/bff": "http://localhost:3000",
    },
  },
  build: {
    outDir: "dist",
    sourcemap: true,
    target: "es2022",
  },
});
