import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// The Rust server reads dist/index.html and dist/assets/ from this folder.
export default defineConfig({
  plugins: [react()],
  base: "/",
  build: {
    outDir: "dist",
    emptyOutDir: true,
  },
  test: {
    include: ["src/**/*.test.{ts,tsx}"],
  },
});
