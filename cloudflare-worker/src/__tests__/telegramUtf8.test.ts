import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import {
  sanitizeTelegramPayload,
  sanitizeTelegramReplyMarkup,
  sanitizeTelegramText,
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

test('sanitizeTelegramText repairs broken flag emoji surrogates and preserves valid UTF-8 across truncation bounds', () => {
  // '🇩🇪' is 4 UTF-16 code units (\uD83C\uDDE9\uD83C\uDDEA) — slicing with .slice(0, 17) splits a surrogate pair
  const nodeWithTrailingFlag = 'Node-Server-1234🇩🇪-Germany';
  const rawBrokenSlice = nodeWithTrailingFlag.slice(0, 17); // Ends in lone high surrogate \uD83C
  assert.equal(LONE_SURROGATE_RE.test(rawBrokenSlice), true);

  const repaired = sanitizeTelegramText(rawBrokenSlice, undefined, 'Node');
  assertValidUtf8ScalarString(repaired, 'repaired broken slice');
  assert.equal(repaired, 'Node-Server-1234');

  // Truncate across multiple code points cleanly
  for (let len = 1; len <= 22; len += 1) {
    const safeSlice = sanitizeTelegramText('🇩🇪🇺🇲🇳🇱 Germany VLESS Reality', len, 'Node');
    assertValidUtf8ScalarString(safeSlice, `sanitizeTelegramText len=${len}`);

    const safeTruncated = truncateTelegramText(nodeWithTrailingFlag, len, 'Node');
    assertValidUtf8ScalarString(safeTruncated, `truncateTelegramText len=${len}`);
  }
});

test('sanitizeTelegramText strips U+FFFD and control chars and uses fallback when button text becomes empty', () => {
  // \uDDEA (low) followed by \uD83C (high) are both unpaired surrogates (unlike high+low)
  const brokenOnly = '\uDDEA\uD83C\uFFFD\u0000\u0007';
  const sanitizedMsg = sanitizeTelegramText(brokenOnly);
  assert.equal(sanitizedMsg, '');
  assertValidUtf8ScalarString(sanitizedMsg, 'sanitized empty');

  const buttonFallback = sanitizeTelegramText(brokenOnly, 32, 'Node');
  assert.equal(buttonFallback, 'Node');
  assertValidUtf8ScalarString(buttonFallback, 'button fallback');

  // Preserve normal HTML formatting + newlines for message texts
  const multiline = '<b>Status:</b>\n\t✅ Online \uD83C\uFFFD 🇩🇪';
  const cleanMultiline = sanitizeTelegramText(multiline);
  assert.equal(cleanMultiline, '<b>Status:</b>\n\t✅ Online  🇩🇪');
  assertValidUtf8ScalarString(cleanMultiline, 'multiline html');
});

test('sanitizeTelegramPayload and tgApi automatically sanitize message text and every inline_keyboard button text', async () => {
  const brokenButtonLabel = '🇩🇪 Germany-SuperFast-Node'.slice(0, 1); // lone \uD83C
  const brokenCaption = `Server 🇺🇸${'X'.repeat(10)}${'Node-🇩🇪'.slice(0, 6)}`;

  const payload = sanitizeTelegramPayload(
    {
      chat_id: 123456,
      text: `Hello \uD83D World \uFFFD`,
      caption: brokenCaption,
      reply_markup: {
        inline_keyboard: [
          [
            { text: brokenButtonLabel, callback_data: 'ok_1' },
            { text: '\uDC00\uD800', callback_data: 'empty_fallback' },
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
  assert.equal(rows[0][0].text, 'Node');
  assert.equal(rows[0][1].text, 'Node');

  // Verify tgApi sends valid UTF-8 JSON body over fetch even when given raw unpaired surrogates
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
    const ok = await tgApi(env, 'editMessageText', {
      chat_id: 999,
      message_id: 10,
      text: 'Status \uD83C 🇩🇪 Germany VLESS',
      reply_markup: sanitizeTelegramReplyMarkup({
        inline_keyboard: [[{ text: 'Node-123456789012🇩🇪'.slice(0, 18), callback_data: 'cb' }]],
      }),
    });
    assert.equal(ok, true);
    assert.equal(sentBodies.length, 1);

    const parsedBody = JSON.parse(sentBodies[0]) as {
      text: string;
      reply_markup: { inline_keyboard: Array<Array<{ text: string }>> };
    };
    assertValidUtf8ScalarString(parsedBody.text, 'sentBody.text');
    assertValidUtf8ScalarString(
      parsedBody.reply_markup.inline_keyboard[0][0].text,
      'sentBody inline button'
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('adm_list_nodes webhook renders flag emojis and truncates long node labels safely without lone surrogates', async () => {
  const { db, sqlite } = createSqliteD1Adapter();

  const weirdEmojiName = 'Germany-VLESS-01🇩🇪🇺🇸🇳🇱';
  // Insert both multi-emoji node names (triggering 17-char UTF-16 cut right inside flag emojis!)
  // and a node name that already contains a stray surrogate in D1
  const namesToSeed = [
    weirdEmojiName, // index 16 is inside 🇩🇪 high surrogate!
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

    const res = await handleTelegramWebhook(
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

    assert.equal(res.status, 200);
    const editCall = sentPayloads.find((p) => p.method === 'editMessageText');
    assert.ok(editCall, 'Expected editMessageText call for adm_list_nodes');

    const msgText = String(editCall.body.text || '');
    assertValidUtf8ScalarString(msgText, 'adm_list_nodes text');

    const markup = editCall.body.reply_markup as {
      inline_keyboard: Array<Array<{ text: string; callback_data: string }>>;
    };
    assert.ok(Array.isArray(markup.inline_keyboard) && markup.inline_keyboard.length > 0);
    for (const row of markup.inline_keyboard) {
      for (const btn of row) {
        assert.ok(btn.text.trim().length > 0, 'Inline keyboard button text must be non-empty');
        assertValidUtf8ScalarString(btn.text, `button(${btn.callback_data})`);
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
