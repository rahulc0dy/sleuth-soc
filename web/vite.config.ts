import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// In development the API runs separately (`make api`); /api is proxied to it.
// In production the API serves the built files from web/dist itself.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: { "/api": "http://127.0.0.1:8000" },
  },
});
