import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { handleFetchCertHttp } from './api/fetch-cert';

function badhopFetchCertPlugin(): Plugin {
  const middleware = (req: import('node:http').IncomingMessage, res: import('node:http').ServerResponse, next: () => void) => {
    const urlPath = (req.url || '').split('?')[0];
    if (urlPath === '/api/fetch-cert') {
      void handleFetchCertHttp(req, res);
      return;
    }
    next();
  };

  return {
    name: 'badhop-fetch-cert-api',
    configureServer(server) {
      server.middlewares.use(middleware);
    },
    configurePreviewServer(server) {
      server.middlewares.use(middleware);
    },
  };
}

export default defineConfig({
  base: './',
  plugins: [react(), tailwindcss(), badhopFetchCertPlugin()],
  worker: {
    format: 'es',
  },
  optimizeDeps: {
    exclude: ['@relate/relate-wasm'],
  },
  build: {
    target: 'es2022',
  },
});
