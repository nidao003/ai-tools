import { defineConfig } from 'vite';
import vue from '@vitejs/plugin-vue';
import tailwindcss from '@tailwindcss/vite';
import electron from 'vite-plugin-electron';

export default defineConfig(({ command }) => {
  const isServe = command === 'serve';
  return {
    plugins: [
      vue(),
      tailwindcss(),
      ...(isServe
        ? [
            electron([
              {
                entry: 'electron/main.ts',
                vite: {
                  build: {
                    outDir: 'dist-electron',
                  },
                },
              },
              {
                entry: 'electron/preload.ts',
                onstart(options) {
                  options.reload();
                },
                vite: {
                  build: {
                    outDir: 'dist-electron',
                  },
                },
              },
            ]),
          ]
        : []),
    ],
    base: './',
    build: {
      outDir: 'dist',
      emptyOutDir: true,
    },
  };
});
