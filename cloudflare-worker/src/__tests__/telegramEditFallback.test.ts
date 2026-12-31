import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { handleTelegramWebhook, tgApi } from '../telegramWebhook.ts';
import type { Env } from '../types.ts';

function createSqliteD1Adapter(): D1Database {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../schema.sql');
  const sql = fs.readFileSync(schemaPath, 'utf8');
  for (const stmt of sql.split(';').map((s) => s.trim()).filter(Boolean)) {
    sqlite.exec(stmt);
  }

  return {
    prepare(query: string) {
      let params: unknown[] = [];
      const stmtObj = {
        bind(...args: unknown[]) {
          params = args;
          return stmtObj;
        },
        async first<T = Record<string, unknown>>() {
          const row = sqlite.prepare(query).get(...(params as never[])) as T | undefined;
          return row ?? null;
        },
        async all<T = Record<string, unknown>>() {
          const rows = sqlite.prepare(query).all(...(params as never[])) as T[];
          return { results: rows };
        },
        async run() {
          const info = sqlite.prepare(query).run(...(params as never[]));
          return {
            success: true,
            meta: { last_row_id: Number(info.lastInsertRowid) },
          };
        },
      };
      return stmtObj;
    },
  } as unknown as D1Database;
}

function createTestEnv(db?: D1Database): Env {
  return {
    DB: db ?? createSqliteD1Adapter(),
    TELEGRAM_BOT_TOKEN: '123456:test-token',
    ADMIN_CHAT_ID: '999999',
  } as unknown as Env;
}

function extractMethod(url: string): string {
  const idx = url.lastIndexOf('/');
  return idx >= 0 ? url.slice(idx + 1) : url;
}

for (const errorDescription of [
  'Bad Request: there is no text in the message to edit',
  'Bad Request: message to edit not found',
  "Bad Request: message can't be edited",
]) {
  test(`tgApi editMessageText falls back to sendMessage on HTTP 400 "${errorDescription}" without error logs or alerts`, async () => {
    const env = createTestEnv();
    const originalFetch = globalThis.fetch;
    const originalConsoleError = console.error;
    const originalConsoleWarn = console.warn;

    const calls: Array<{ method: string; body: Record<string, unknown> }> = [];
    const errorLogs: unknown[][] = [];
    const warnLogs: unknown[][] = [];

    console.error = (...args: unknown[]) => {
      errorLogs.push(args);
    };
    console.warn = (...args: unknown[]) => {
      warnLogs.push(args);
    };

    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const method = extractMethod(String(input));
      const body = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>;
      calls.push({ method, body });

      if (method === 'editMessageText') {
        return new Response(
          JSON.stringify({ ok: false, error_code: 400, description: errorDescription }),
          { status: 400, headers: { 'Content-Type': 'application/json' } }
        );
      }

      return new Response(JSON.stringify({ ok: true, result: { message_id: 777 } }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as typeof fetch;

    try {
      const replyMarkup = {
        inline_keyboard: [[{ text: 'Back', callback_data: 'user_menu_home' }]],
      };

      const ok = await tgApi(env, 'editMessageText', {
        chat_id: 42001,
        message_id: 55,
        inline_message_id: 'inline-should-be-omitted',
        text: '<b>Updated View</b>',
        parse_mode: 'HTML',
        disable_web_page_preview: true,
        reply_markup: replyMarkup,
      });

      assert.equal(ok, true);
      assert.deepEqual(
        calls.map((c) => c.method),
        ['editMessageText', 'sendMessage']
      );

      const fallbackBody = calls[1].body;
      assert.equal(fallbackBody.chat_id, 42001);
      assert.equal(fallbackBody.text, '<b>Updated View</b>');
      assert.equal(fallbackBody.parse_mode, 'HTML');
      assert.equal(fallbackBody.disable_web_page_preview, true);
      assert.deepEqual(fallbackBody.reply_markup, replyMarkup);
      assert.equal('message_id' in fallbackBody, false);
      assert.equal('inline_message_id' in fallbackBody, false);

      assert.equal(errorLogs.length, 0);
      assert.equal(warnLogs.length, 1);
    } finally {
      globalThis.fetch = originalFetch;
      console.error = originalConsoleError;
      console.warn = originalConsoleWarn;
    }
  });
}

test('tgApi editMessageText treats HTTP 400 "message is not modified" as no-op without fallback or error alerts', async () => {
  const env = createTestEnv();
  const originalFetch = globalThis.fetch;
  const originalConsoleError = console.error;
  const originalConsoleWarn = console.warn;

  const calls: Array<{ method: string; body: Record<string, unknown> }> = [];
  const errorLogs: unknown[][] = [];
  const warnLogs: unknown[][] = [];

  console.error = (...args: unknown[]) => {
    errorLogs.push(args);
  };
  console.warn = (...args: unknown[]) => {
    warnLogs.push(args);
  };

  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const method = extractMethod(String(input));
    const body = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>;
    calls.push({ method, body });

    return new Response(
      JSON.stringify({
        ok: false,
        error_code: 400,
        description:
          'Bad Request: message is not modified: specified new message content and reply markup are exactly the same',
      }),
      { status: 400, headers: { 'Content-Type': 'application/json' } }
    );
  }) as typeof fetch;

  try {
    const ok = await tgApi(env, 'editMessageText', {
      chat_id: 42002,
      message_id: 88,
      text: 'Same text',
      parse_mode: 'HTML',
    });

    assert.equal(ok, true);
    assert.deepEqual(
      calls.map((c) => c.method),
      ['editMessageText']
    );
    assert.equal(errorLogs.length, 0);
    assert.equal(warnLogs.length, 0);
  } finally {
    globalThis.fetch = originalFetch;
    console.error = originalConsoleError;
    console.warn = originalConsoleWarn;
  }
});

test('callback_query from photo or document message skips editMessageText and calls sendMessage directly', async () => {
  const mediaMessages = [
    {
      label: 'photo message without text',
      message: {
        message_id: 301,
        chat: { id: 55001, type: 'private' },
        photo: [{ file_id: 'photo_123' }],
      },
    },
    {
      label: 'document message with caption only',
      message: {
        message_id: 302,
        chat: { id: 55001, type: 'private' },
        document: { file_id: 'doc_456', file_name: 'SentraVPN.apk' },
        caption: 'Latest APK build',
      },
    },
  ];

  for (const scenario of mediaMessages) {
    const env = createTestEnv();
    const originalFetch = globalThis.fetch;
    const methods: string[] = [];

    globalThis.fetch = (async (input: string | URL | Request) => {
      methods.push(extractMethod(String(input)));
      return new Response(JSON.stringify({ ok: true, result: { message_id: 999 } }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as typeof fetch;

    try {
      const req = new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 9001,
          callback_query: {
            id: 'cbq-media-1',
            from: { id: 55001, first_name: 'Sara', username: 'sara_test' },
            data: 'user_menu_home',
            message: scenario.message,
          },
        }),
      });

      const resp = await handleTelegramWebhook(req, env);
      assert.equal(resp.status, 200, scenario.label);
      assert.equal(methods.includes('answerCallbackQuery'), true, scenario.label);
      assert.equal(methods.includes('editMessageText'), false, scenario.label);
      assert.equal(methods.includes('sendMessage'), true, scenario.label);
    } finally {
      globalThis.fetch = originalFetch;
    }
  }
});
