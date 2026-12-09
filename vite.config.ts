import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import path from 'path';
import { defineConfig } from 'vite';

export default defineConfig({
  // Relative asset paths + hash routing = the build runs from any static host or sub-folder.
  base: './',
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: { '@': path.resolve(__dirname, 'src') },
  },
  server: {
    port: 3000,
    proxy: {
      // FastAPI backend. Start it with: cd backend && uvicorn app.main:app --port 8000
      '/api': { target: 'http://localhost:8000', changeOrigin: true, secure: false },
    },
  },
  preview: {
    proxy: {
      '/api': { target: 'http://localhost:8000', changeOrigin: true, secure: false },
    },
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks: {
          react: ['react', 'react-dom'],
          motion: ['motion'],
          markdown: ['react-markdown', 'remark-gfm'],
        },
      },
    },
  },
});
