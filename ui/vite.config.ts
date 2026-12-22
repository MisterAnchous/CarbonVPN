import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import path from 'node:path';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  base: './',
  build: {
    outDir: path.resolve(__dirname, '../src/CarbonVPN.App/wwwroot'),
    emptyOutDir: true,
    rollupOptions: {
      output: {
        manualChunks: {
          motion: ['motion/react'],
          translations: ['./src/i18n/locales/ru.ts', './src/i18n/locales/en.ts', './src/i18n/locales/zh-CN.ts'],
          renderer: ['react-dom/client', 'lucide-react'],
        },
      },
    },
  },
});
