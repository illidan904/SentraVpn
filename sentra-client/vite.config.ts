import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { VitePWA } from 'vite-plugin-pwa';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgJson = JSON.parse(
  fs.readFileSync(path.resolve(__dirname, 'package.json'), 'utf8')
) as { version?: string };
const resolvedAppVersion = (
  process.env.VITE_APP_VERSION ||
  pkgJson.version ||
  '1.0.38'
)
  .trim()
  .replace(/^v+/i, '')
  .trim();

const rawBasePath = process.env.VITE_BASE_PATH?.trim();
const base = rawBasePath
  ? rawBasePath === '.' || rawBasePath === './'
    ? './'
    : `/${rawBasePath.replace(/^\/+|\/+$/g, '')}/`
  : './';
const pwaScope = base === './' ? '/' : base;

export default defineConfig({
  base,
  define: {
    'import.meta.env.VITE_APP_VERSION': JSON.stringify(resolvedAppVersion),
  },
  plugins: [
    react(),
    tailwindcss(),
    VitePWA({
      registerType: 'autoUpdate',
      includeAssets: [
        'favicon.png',
        'apple-touch-icon.png',
        'icon.svg',
        'pwa-192x192.png',
        'pwa-512x512.png',
        'pwa-maskable-512x512.png',
      ],
      manifest: {
        id: pwaScope,
        name: 'Sentra Connect',
        short_name: 'Sentra',
        description: 'Sentra Connect — Resilient anti-censorship network client with offline caching.',
        theme_color: '#0B0F17',
        background_color: '#0B0F17',
        display: 'standalone',
        start_url: pwaScope,
        scope: pwaScope,
        icons: [
          {
            src: `${pwaScope}pwa-192x192.png`,
            sizes: '192x192',
            type: 'image/png',
            purpose: 'any',
          },
          {
            src: `${pwaScope}pwa-512x512.png`,
            sizes: '512x512',
            type: 'image/png',
            purpose: 'any',
          },
          {
            src: `${pwaScope}pwa-maskable-512x512.png`,
            sizes: '512x512',
            type: 'image/png',
            purpose: 'maskable',
          },
        ],
      },
      workbox: {
        globPatterns: ['**/*.{js,css,html,ico,png,svg,woff,woff2}'],
        navigateFallback: `${pwaScope}index.html`,
        navigateFallbackDenylist: [/^\/api\//, /^\/v1\//, /^\/sub\//],
        runtimeCaching: [
          {
            urlPattern: /\/(?:api\/v1|v1|api)\/.*/i,
            handler: 'NetworkOnly',
          },
          {
            urlPattern: /^https:\/\/fonts\.googleapis\.com\/.*/i,
            handler: 'CacheFirst',
            options: {
              cacheName: 'google-fonts-cache',
              expiration: {
                maxEntries: 10,
                maxAgeSeconds: 60 * 60 * 24 * 365,
              },
              cacheableResponse: {
                statuses: [0, 200],
              },
            },
          },
          {
            urlPattern: /^https:\/\/fonts\.gstatic\.com\/.*/i,
            handler: 'CacheFirst',
            options: {
              cacheName: 'gstatic-fonts-cache',
              expiration: {
                maxEntries: 10,
                maxAgeSeconds: 60 * 60 * 24 * 365,
              },
              cacheableResponse: {
                statuses: [0, 200],
              },
            },
          },
        ],
      },
      devOptions: {
        enabled: true,
        type: 'module',
      },
    }),
  ],
  clearScreen: false,
  build: {
    target: 'es2020',
    sourcemap: false,
    cssMinify: true,
    reportCompressedSize: false,
  },
  server: {
    host: '0.0.0.0',
    port: 3000,
    strictPort: true,
    allowedHosts: true,
  },
  envPrefix: ['VITE_', 'TAURI_', 'SENTRY_DSN_CLIENT'],
});
