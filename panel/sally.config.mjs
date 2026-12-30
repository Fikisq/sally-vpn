import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import path from 'node:path';
import fs from 'node:fs';
const root = import.meta.dirname;
export default defineConfig({
  plugins: [
    react(),
    {
      name: 'sally-local-preview',
      closeBundle() {
        const folder = path.join(root, 'dist');
        const js = fs
          .readFileSync(path.join(folder, 'ui.js'), 'utf8')
          .replace(/<\/script/gi, '<\\/script');
        const css = fs.readFileSync(path.join(folder, 'style.css'), 'utf8');
        fs.writeFileSync(
          path.join(folder, '3x-ui-sally.html'),
          `<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline' blob:; style-src 'unsafe-inline'; font-src data:; img-src data: blob:; worker-src blob:; connect-src 'none';"><title>3x-ui · Sally</title><style>${css}</style></head><body><div id="message"></div><div id="app"></div><script type="module">${js}</script></body></html>`,
        );
      },
    },
  ],
  publicDir: false,
  resolve: { alias: { '@': path.join(root, 'src') } },
  build: {
    outDir: 'dist',
    modulePreload: false,
    cssCodeSplit: false,
    assetsInlineLimit: 10000000,
    reportCompressedSize: false,
    chunkSizeWarningLimit: 50000,
    rolldownOptions: {
      input: 'src/main.tsx',
      output: { codeSplitting: false, entryFileNames: 'ui.js', assetFileNames: '[name][extname]' },
    },
  },
});
