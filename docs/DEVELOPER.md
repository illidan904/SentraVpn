# SentraVPN Developer Guide

This document contains technical architecture, local development setup, environment variables, testing, CI/CD workflows, and release instructions for SentraVPN maintainers.

---

## 1. Monorepo Architecture

| Path | Responsibility |
| :--- | :--- |
| `cloudflare-worker/` | Edge API, Telegram Bot Webhook & Admin Panel, D1 SQLite schema/migrations, Cloudflare KV cache, Turso cloud mirror (`turso.ts`), Upstash Redis edge caching (`upstash.ts`), and Multi-Panel Core Provisioning (`corePanel.ts` supporting PasarGuard, Marzban, 3x-ui, and Hiddify). |
| `sentra-client/` | Cross-platform desktop & mobile client built with React, TypeScript, Vite, and Tauri v2 (`src-tauri/` in Rust + Android Kotlin `VpnService` + `sing-box` / `tun2socks`). |
| `sentra-core/` | Shared Rust core library (cryptography, routing intelligence, native helpers). |
| `node-harvester-go/` | Single Go harvester & stress-testing pipeline (`sources.json` is the single source of truth), pushing top-scoring nodes to `/api/admin/sync-harvested-nodes` and syncing panel usage. |
| `miniapp/` | Telegram Mini App & web assets deployed to Cloudflare Pages. |
| `qa-monitor/` | Synthetic Playwright E2E QA suite reporting runtime failures to Sentry. |
| `shared/` | Shared intelligence snapshots and cross-component data files. |

---

## 2. Package Management & Local Development

This repository standardizes strictly on **npm** (`package-lock.json`). Do not commit `bun.lock` / `bun.lockb`, APK build artifacts, or `.log` files.

### Install Dependencies

```bash
# Root workspace + sentra-client
npm ci --legacy-peer-deps

# Cloudflare Worker
npm --prefix cloudflare-worker ci
```

### Build, Typecheck & Test Commands

```bash
# Client typecheck, unit tests & production web build
npm --prefix sentra-client run typecheck
npm --prefix sentra-client test
npm --prefix sentra-client run build

# Cloudflare Worker typecheck & unit tests
npm --prefix cloudflare-worker run typecheck
npm --prefix cloudflare-worker test

# Local preview server store tests
node --experimental-strip-types --test server/store.test.ts

# Rust workspace tests (sentra-core & sentra-client/src-tauri)
cargo test --workspace

# Go harvester vet, race tests & build
cd node-harvester-go && go vet ./... && go test -v -race ./... && go build ./...
```

### Cloudflare D1 Migrations

```bash
npm --prefix cloudflare-worker run db:migrate:local
npm --prefix cloudflare-worker run db:migrate:remote
```

---

## 3. Environment Variables

Root [`.env.example`](../.env.example) is the single source of truth for all environment variables and GitHub Actions / Cloudflare Worker secrets (placeholder values only—never commit real secrets).

Key variable groups:
- **Cloudflare Worker & Telegram Bot:** `TELEGRAM_BOT_TOKEN`, `TELEGRAM_WEBHOOK_SECRET`, `BOT_USERNAME`, `ADMIN_TELEGRAM_ID`, `ADMIN_TELEGRAM_IDS`, `ADMIN_CHAT_ID`, `PUBLIC_BASE_URL`, `ALLOWED_ORIGINS`
- **Persistence & Caching:** `CF_D1_DATABASE_ID`, `CF_KV_NAMESPACE_ID`, `TURSO_DATABASE_URL`, `TURSO_AUTH_TOKEN`, `UPSTASH_REDIS_REST_URL`, `UPSTASH_REDIS_REST_TOKEN`
- **Harvester, Signing & Freshness:** `HARVESTER_SECRET`, `NODE_STALE_MINUTES`, `BRIDGE_SIGNING_PRIVATE_KEY`, `BRIDGE_SIGNING_PUBLIC_KEY`, `BRIDGE_FALLBACK_DNS_HOST`, `PANEL_VAULT_KEY`, `QUALITY_SECRET`, `QUALITY_ENGINE_SECRET`
- **Client Release Signing (GitHub Secrets):** `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`, `TAURI_SIGNING_PRIVATE_KEY`, `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`, `TAURI_UPDATER_PUBKEY`
- **Observability & QA:** `SENTRY_DSN_WORKER`, `SENTRY_DSN_CLIENT`, `SENTRY_WEBHOOK_SECRET`, `QA_BYPASS_SECRET`, `SENTRA_TEST_CODE`

---

## 4. Android & Cross-Platform Rust Notes

- Android-specific TUN FD inheritance (`sentra-client/src-tauri/src/android_tun_spawn.rs`) and its `jni` / `libc` dependencies in `sentra-client/src-tauri/Cargo.toml` are strictly guarded behind `#[cfg(target_os = "android")]` so desktop builds (`windows-msvc`, `linux-gnu`, `macos`) compile cleanly without Unix/JNI dependencies.
- `sentra-client/src-tauri/gen/android/app/proguard-rules.pro` preserves `SentraVpnService` (including JNI native methods), `SentraVpnPlugin`, `@InvokeArg` classes, `MainActivity`, and optional `io.nekohasekai.libbox.**` reflection classes in release APK builds.

---

## 5. CI/CD Workflows & Releases

Each component deploys independently via path filters on `push` to `main`, without triggering client releases:

- **Cloudflare Worker & Telegram Bot:** `cloudflare-worker/**` -> `.github/workflows/deploy-cloudflare.yml`
- **Mini App & Web Pages:** `miniapp/**`, `sentra-client/public/**` -> `.github/workflows/deploy-pages.yml`
- **Go Harvester & Panel Usage Sync:** `node-harvester-go/**` -> `.github/workflows/node-harvester.yml`, `.github/workflows/sync-panel-usage.yml`, `.github/workflows/update-intelligence.yml`
- **Client Typecheck & Unit Tests (no release):** `sentra-client/**` -> `.github/workflows/client-ci.yml`
- **Rust & Go Workspace CI:** `Cargo.toml`, `sentra-core/**`, `sentra-client/src-tauri/**`, `node-harvester-go/**` -> `.github/workflows/core-ci.yml`
- **Synthetic E2E QA:** `.github/workflows/synthetic-qa.yml`

### Publishing a Client Release (Windows & Android)

Full Windows (`.exe` installer + portable `.zip`) and Android (`.apk`) builds, `SHA256SUMS.txt`, and `latest.json` are published **only** by `.github/workflows/release-clients.yml` when pushing a semantic version tag (`v*.*.*`) or triggering `workflow_dispatch`:

```bash
git tag v1.2.3
git push origin v1.2.3
```
