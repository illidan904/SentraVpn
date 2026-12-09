import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import {
  safeTruncate,
  sanitizeTelegramPayload,
  sanitizeTelegramReplyMarkup,
  sanitizeTelegramText,
  sanitizeUtf8,
  truncateTelegramText,
} from '../telegramUtf8.ts';
import { buildSupportTopicTitle } from '../supportSessions.ts';
import { handleTelegramWebhook, tgApi } from '../telegramWebhook.ts';
import type { Env } from '../types.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const WORKER_ROOT = path.resolve(__dirname, '../..');
const SCHEMA_SQL = fs.readFileSync(path.join(WORKER_ROOT, 'schema.sql'), 'utf8');

const LONE_SURROGATE_RE =
  /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

function assertValidUtf8ScalarString(value: string, label: string): void {
  assert.equal(
    LONE_SURROGATE_RE.test(value),
    false,
    `${label} must not contain any unpaired UTF-16 surrogates`
  );
  // encodeURIComponent throws URIError on any lone UTF-16 surrogate
  assert.doesNotThrow(
    () => encodeURIComponent(value),
    `${label} must encode cleanly to UTF-8 without URIError`
  );
  // Strict UTF-8 encode + fatal decode round-trip guarantee
  assert.doesNotThrow(() => {
    const encoded = new TextEncoder().encode(value);
    const decoded = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(encoded);
    assert.equal(decoded.includes('\uFFFD'), false, `${label} must not contain U+FFFD`);
  }, `${label} must round-trip as strict valid UTF-8`);
}

function createSqliteD1Adapter(): { db: D1Database; sqlite: DatabaseSync } {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(SCHEMA_SQL);

  const db = {
    prepare(query: string) {
      let bound: unknown[] = [];
      const stmtObj = {
        bind(...values: unknown[]) {
          bound = values;
          return stmtObj;
        },
        async first<T = Record<string, unknown>>() {
          const row = sqlite.prepare(query).get(...(bound as never[])) as T | undefined;
          return row ?? null;
        },
        async all<T = Record<string, unknown>>() {
          const rows = sqlite.prepare(query).all(...(bound as never[])) as T[];
          return { results: rows, success: true, meta: {} };
        },
        async run() {
          const res = sqlite.prepare(query).run(...(bound as never[]));
          return {
            results: [],
            success: true,
            meta: {
              last_row_id: Number(res.lastInsertRowid || 0),
              changes: Number(res.changes || 0),
            },
          };
        },
        _isReadQuery: /^\s*(SELECT|PRAGMA|WITH)\b/i.test(query),
      };
      return stmtObj;
    },
    async batch(
      statements: Array<{
        _isReadQuery?: boolean;
        all?: () => Promise<unknown>;
        run?: () => Promise<unknown>;
      }>
    ) {
      const results = [];
      for (const s of statements) {
        if (s._isReadQuery && typeof s.all === 'function') {
          results.push(await s.all());
        } else if (typeof s.run === 'function') {
          results.push(await s.run());
        } else if (typeof s.all === 'function') {
          results.push(await s.all());
        }
      }
      return results;
    },
  } as unknown as D1Database;

  return { db, sqlite };
}

test('sanitizeUtf8 and safeTruncate repair broken surrogates and preserve valid UTF-8 across truncation bounds', () => {
  // '🇩🇪' is 4 UTF-16 code units (\uD83C\uDDE9\uD83C\uDDEA) — slicing with .slice(0, 17) splits a surrogate pair
  const nodeWithTrailingFlag = 'Node-Server-1234🇩🇪-Germany';
  const rawBrokenSlice = nodeWithTrailingFlag.slice(0, 17); // Ends in lone high surrogate \uD83C
  assert.equal(LONE_SURROGATE_RE.test(rawBrokenSlice), true);

  const repaired = sanitizeTelegramText(rawBrokenSlice, undefined, 'Node');
  assertValidUtf8ScalarString(repaired, 'repaired broken slice');
  assert.equal(repaired, 'Node-Server-1234');
  assert.equal(sanitizeUtf8('🇩🇪 Test'.slice(0, 1)), '');
  assert.equal(sanitizeUtf8('\uD83DValid'), 'Valid');

  // Truncate across multiple code points cleanly
  for (let len = 1; len <= 22; len += 1) {
    const safeSlice = safeTruncate('🇩🇪🇺🇸🇳🇱 Germany VLESS Reality', len);
    assertValidUtf8ScalarString(safeSlice, `safeTruncate len=${len}`);
    assert.ok(Array.from(safeSlice).length <= len);

    const safeTruncated = truncateTelegramText(nodeWithTrailingFlag, len, 'Node');
    assertValidUtf8ScalarString(safeTruncated, `truncateTelegramText len=${len}`);
  }
});

test('sanitizeTelegramText strips U+FFFD and control chars and uses fallback when button text becomes empty', () => {
  // \uDDEA (low) followed by \uD83C (high) are both unpaired surrogates (unlike high+low)
  const brokenOnly = '\uDDEA\uD83C\uFFFD\u0000\u0007';
  const sanitizedMsg = sanitizeUtf8(brokenOnly);
  assert.equal(sanitizedMsg, '');
  assertValidUtf8ScalarString(sanitizedMsg, 'sanitized empty');

  const buttonFallback = sanitizeTelegramText(brokenOnly, 32, 'Node');
  assert.equal(buttonFallback, 'Node');
  assertValidUtf8ScalarString(buttonFallback, 'button fallback');

  // Preserve normal HTML formatting + newlines for message texts
  const multiline = '<b>Status:</b>\n\t✅ Online \uD83C\uFFFD 🇩🇪';
  const cleanMultiline = sanitizeUtf8(multiline);
  assert.equal(cleanMultiline, '<b>Status:</b>\n\t✅ Online  🇩🇪');
  assertValidUtf8ScalarString(cleanMultiline, 'multiline html');
});

test('central transport sanitizer and tgApi repair unpaired surrogates in inline_keyboard and clamp button length <= 64', async () => {
  const brokenButtonLabel = '🇩🇪 Test'.slice(0, 1); // lone \uD83C
  const brokenCaption = `Server 🇺🇸${'X'.repeat(10)}${'Node-🇩🇪'.slice(0, 6)}`;
  const overlongEmojiLabel = '🇩🇪'.repeat(45) + 'پاسارگارد-سرور-سریع';

  const payload = sanitizeTelegramPayload(
    {
      chat_id: 123456,
      text: 'Hello \uD83D World \uFFFD',
      caption: brokenCaption,
      reply_markup: {
        inline_keyboard: [
          [
            { text: brokenButtonLabel, callback_data: 'ok_1' },
            { text: '\uD83D', callback_data: 'lone_high' },
            { text: overlongEmojiLabel, callback_data: 'clamped_64' },
          ],
        ],
      },
    },
    'editMessageText'
  );

  assertValidUtf8ScalarString(String(payload.text), 'payload.text');
  assertValidUtf8ScalarString(String(payload.caption), 'payload.caption');

  const rows = (payload.reply_markup as { inline_keyboard: Array<Array<{ text: string }>> })
    .inline_keyboard;
  assert.equal(rows[0][0].text, 'Button');
  assert.equal(rows[0][1].text, 'Button');
  assertValidUtf8ScalarString(rows[0][2].text, 'clamped button text');
  assert.ok(Array.from(rows[0][2].text).length <= 64);

  // Also test raw tgApi (without pre-sanitizing reply_markup!) on editMessageText & sendMessage
  const sentBodies: string[] = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
    if (typeof init?.body === 'string') {
      sentBodies.push(init.body);
    }
    return new Response(JSON.stringify({ ok: true, result: { message_id: 42 } }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  try {
    const env = { TELEGRAM_BOT_TOKEN: 'test-token' } as unknown as Env;

    const editOk = await tgApi(env, 'editMessageText', {
      chat_id: 999,
      message_id: 10,
      text: 'Status \uD83D 🇩🇪 Germany VLESS',
      reply_markup: {
        inline_keyboard: [
          [
            { text: '🇩🇪 Test'.slice(0, 1), callback_data: 'broken_slice' },
            { text: '\uD83D', callback_data: 'lone_surrogate' },
            { text: 'Node-123456789012🇩🇪'.slice(0, 18), callback_data: 'split_flag' },
            { text: `${'🛡'.repeat(40)} پنل بسیار طولانی تست`, callback_data: 'long_btn' },
          ],
        ],
      },
    });
    assert.equal(editOk, true);

    const sendOk = await tgApi(env, 'sendMessage', {
      chat_id: 999,
      text: 'Welcome \uDC00 \uD83C',
      reply_markup: sanitizeTelegramReplyMarkup({
        keyboard: [[{ text: '\uD83D' }, '🇩🇪'.repeat(70)]],
        resize_keyboard: true,
      }),
    });
    assert.equal(sendOk, true);
    assert.equal(sentBodies.length, 2);

    for (const rawJsonBody of sentBodies) {
      assertValidUtf8ScalarString(rawJsonBody, 'outgoing JSON.stringify body');
    }

    const editParsed = JSON.parse(sentBodies[0]) as {
      text: string;
      reply_markup: { inline_keyboard: Array<Array<{ text: string }>> };
    };
    assertValidUtf8ScalarString(editParsed.text, 'sentBody.text');
    assert.equal(editParsed.reply_markup.inline_keyboard[0][0].text, 'Button');
    assert.equal(editParsed.reply_markup.inline_keyboard[0][1].text, 'Button');
    assert.equal(editParsed.reply_markup.inline_keyboard[0][2].text, 'Node-123456789012');
    assert.ok(Array.from(editParsed.reply_markup.inline_keyboard[0][3].text).length <= 64);

    const sendParsed = JSON.parse(sentBodies[1]) as {
      text: string;
      reply_markup: { keyboard: Array<Array<{ text: string } | string>> };
    };
    assertValidUtf8ScalarString(sendParsed.text, 'sendParsed.text');
    assert.equal((sendParsed.reply_markup.keyboard[0][0] as { text: string }).text, 'Button');
    assert.ok(Array.from(String(sendParsed.reply_markup.keyboard[0][1])).length <= 64);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('adm_list_nodes and admin_panels_menu webhooks render flag emojis and lone surrogates cleanly', async () => {
  const { db, sqlite } = createSqliteD1Adapter();

  const weirdEmojiName = 'Germany-VLESS-01🇩🇪🇺🇸🇳🇱';
  const namesToSeed = [
    weirdEmojiName,
    'Fast-CDN-Server-🇩🇪',
    'Lone-Surrogate-\uD83C-Node',
  ];

  namesToSeed.forEach((name, idx) => {
    sqlite
      .prepare(
        `INSERT INTO donated_outbounds (
           tag, display_name, protocol, server_address, server_port, config_json,
           status, fingerprint_sha256, is_official, is_harvested, country_code,
           latency_ms, avg_latency_ms, assigned_tier
         ) VALUES (?, ?, 'vless', ?, 443, ?, 'active', ?, 1, 0, 'DE', 85, 85, 'web_browsing')`
      )
      .run(
        name,
        name,
        `198.51.100.${10 + idx}`,
        JSON.stringify({ type: 'vless', server: `198.51.100.${10 + idx}`, server_port: 443 }),
        `fp-utf8-${idx}`
      );
  });

  // Also seed a core_panel with unpaired surrogate + emojis + >64-char name
  sqlite
    .prepare(
      `INSERT INTO core_panels (name, panel_type, base_url, username, secret, inbound_id, is_active, last_health_ms)
       VALUES (?, 'pasarguard', 'https://panel.example.com:8443', 'admin', 'secret', 1, 1, 42)`
    )
    .run(`🇩🇪 ${'پاسارگارد '.repeat(6)}\uD83D`);

  const sentPayloads: Array<{ method: string; body: Record<string, unknown> }> = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
    const urlStr = String(url);
    if (urlStr.includes('api.telegram.org')) {
      const method = urlStr.split('/').pop() || 'unknown';
      const body =
        typeof init?.body === 'string'
          ? (JSON.parse(init.body) as Record<string, unknown>)
          : {};
      sentPayloads.push({ method, body });
      return new Response(JSON.stringify({ ok: true, result: { message_id: 100 } }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return new Response('Not found', { status: 404 });
  }) as typeof fetch;

  try {
    const env = {
      DB: db,
      TELEGRAM_BOT_TOKEN: 'bot-secret-token',
      ADMIN_TELEGRAM_ID: '777777',
    } as unknown as Env;

    const resNodes = await handleTelegramWebhook(
      new Request('https://api.sentra.test/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 9001,
          callback_query: {
            id: 'cb-utf8-1',
            from: { id: 777777, is_bot: false, first_name: 'Admin' },
            message: {
              message_id: 55,
              chat: { id: 777777, type: 'private' },
            },
            data: 'adm_list_nodes:0',
          },
        }),
      }),
      env
    );

    assert.equal(resNodes.status, 200);
    const editNodesCall = sentPayloads.find((p) => p.method === 'editMessageText');
    assert.ok(editNodesCall, 'Expected editMessageText call for adm_list_nodes');

    const msgText = String(editNodesCall.body.text || '');
    assertValidUtf8ScalarString(msgText, 'adm_list_nodes text');

    const markup = editNodesCall.body.reply_markup as {
      inline_keyboard: Array<Array<{ text: string; callback_data: string }>>;
    };
    assert.ok(Array.isArray(markup.inline_keyboard) && markup.inline_keyboard.length > 0);
    for (const row of markup.inline_keyboard) {
      for (const btn of row) {
        assert.ok(btn.text.trim().length > 0, 'Inline keyboard button text must be non-empty');
        assert.ok(Array.from(btn.text).length <= 64);
        assertValidUtf8ScalarString(btn.text, `button(${btn.callback_data})`);
      }
    }

    sentPayloads.length = 0;

    const resPanels = await handleTelegramWebhook(
      new Request('https://api.sentra.test/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 9002,
          callback_query: {
            id: 'cb-utf8-2',
            from: { id: 777777, is_bot: false, first_name: 'Admin' },
            message: {
              message_id: 55,
              chat: { id: 777777, type: 'private' },
            },
            data: 'admin_panels_menu',
          },
        }),
      }),
      env
    );

    assert.equal(resPanels.status, 200);
    const editPanelsCall = sentPayloads.find((p) => p.method === 'editMessageText');
    assert.ok(editPanelsCall, 'Expected editMessageText call for admin_panels_menu');
    assertValidUtf8ScalarString(String(editPanelsCall.body.text || ''), 'admin_panels_menu text');

    const panelMarkup = editPanelsCall.body.reply_markup as {
      inline_keyboard: Array<Array<{ text: string; callback_data: string }>>;
    };
    for (const row of panelMarkup.inline_keyboard) {
      for (const btn of row) {
        assert.ok(btn.text.trim().length > 0);
        assert.ok(Array.from(btn.text).length <= 64);
        assertValidUtf8ScalarString(btn.text, `panelButton(${btn.callback_data})`);
      }
    }
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('buildSupportTopicTitle truncates emoji-heavy display names safely without lone surrogates', () => {
  const longEmojiName = 'A'.repeat(90) + '🇩🇪🇺🇸🇫🇷🇯🇵';
  const title = buildSupportTopicTitle({
    fullName: longEmojiName,
    userId: 12345,
  });
  assert.ok(Array.from(title).length <= 128);
  assertValidUtf8ScalarString(title, 'support topic title');
});
