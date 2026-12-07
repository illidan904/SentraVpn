import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { VitePWA } from 'vite-plugin-pwa';

const rawBasePath = process.env.VITE_BASE_PATH?.trim();
const base = rawBasePath
  ? rawBasePath === '.' || rawBasePath === './'
    ? './'
    : `/${rawBasePath.replace(/^\/+|\/+$/g, '')}/`
  : './';
const pwaScope = base === './' ? '/' : base;

export default defineConfig({
  base,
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
        navigateFallbackDenylist: [/^\/api\//, /^\/sub\//],
        runtimeCaching: [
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
          {
            urlPattern: /\/api\/v1\/client\/(bootstrap|sync-state|modes|locations|outbounds\/my-donations)(\?.*)?$/i,
            handler: 'NetworkFirst',
            options: {
              cacheName: 'sentra-config-cache',
              networkTimeoutSeconds: 3,
              expiration: {
                maxEntries: 30,
                maxAgeSeconds: 60 * 60 * 24 * 7,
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
