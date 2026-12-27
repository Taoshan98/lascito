import { defineConfig } from 'vite';

export default defineConfig({
  build: {
    outDir: 'dist-kit-tmp',
    emptyOutDir: true,
    target: 'es2022',
    minify: true,
    lib: {
      entry: 'src/decrypt-kit/main.ts',
      name: 'LascitoDecryptKit',
      formats: ['iife'],
      fileName: () => 'decrypt-kit.iife.js',
    },
  },
});
