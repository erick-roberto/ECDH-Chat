import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';

// CSP só no build de produção: o servidor de desenvolvimento do Vite injeta
// scripts inline (React Refresh) que a política bloquearia.
function contentSecurityPolicy(socketUrl) {
  const origin = new URL(socketUrl);
  const ws = `${origin.protocol === 'https:' ? 'wss:' : 'ws:'}//${origin.host}`;
  const policy = [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    `connect-src 'self' ${origin.origin} ${ws}`,
    "worker-src 'self' blob:",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
  ].join('; ');
  return {
    name: 'chat-ecc-csp',
    apply: 'build',
    transformIndexHtml: () => [
      { tag: 'meta', attrs: { 'http-equiv': 'Content-Security-Policy', content: policy }, injectTo: 'head-prepend' },
    ],
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '');
  return { plugins: [react(), contentSecurityPolicy(env.VITE_SOCKET_URL || 'http://localhost:3000')] };
});
