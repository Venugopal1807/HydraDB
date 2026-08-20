import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The API runs separately (uvicorn on 8000). Proxying /api keeps the browser
// on one origin, so there is no CORS story to explain during a demo.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      "/api": {
        target: process.env.BLASTRADIUS_API ?? "http://127.0.0.1:8000",
        changeOrigin: true,
      },
    },
  },
  build: { outDir: "dist", sourcemap: true },
});
