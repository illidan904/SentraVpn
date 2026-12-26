import assert from 'node:assert/strict';
import test from 'node:test';
import {
  ApiRequestError,
  isTauriRuntime,
  loginWithCredentials,
  logoutSession,
  removeUserDevice,
  resolveClientDeviceMetadata,
  resolveWebSubscriptionLinks,
} from '../services/api';

const UUID_V4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function installMockLocalStorage() {
  const prevStorage = (globalThis as Record<string, unknown>).localStorage;
  const store = new Map<string, string>();
  const mockStorage = {
    getItem(key: string) {
      return store.has(key) ? store.get(key)! : null;
    },
    setItem(key: string, value: string) {
      store.set(key, String(value));
    },
    removeItem(key: string) {
      store.delete(key);
    },
    clear() {
      store.clear();
    },
  };
  (globalThis as unknown as { localStorage: typeof mockStorage }).localStorage = mockStorage;
  return {
    store,
    restore() {
      if (prevStorage === undefined) {
        delete (globalThis as Record<string, unknown>).localStorage;
      } else {
        (globalThis as Record<string, unknown>).localStorage = prevStorage;
      }
    },
  };
}

test('web device identity persists UUID v4 under sentra_device_id across logouts', async () => {
  const { store, restore } = installMockLocalStorage();
  try {
    assert.equal(isTauriRuntime(), false);

    const meta1 = await resolveClientDeviceMetadata();
    assert.match(meta1.device_id, UUID_V4_RE);
    assert.equal(meta1.device_name, 'Web Browser');
    assert.equal(meta1.platform, 'web');
    assert.equal(meta1.os, 'web');
    assert.equal(store.get('sentra_device_id'), meta1.device_id);

    // Calling again reuses exact same persisted UUID v4
    const meta2 = await resolveClientDeviceMetadata();
    assert.equal(meta2.device_id, meta1.device_id);

    // Signing out clears session data while preserving sentra_device_id for trusted-device recognition
    store.set('sentra_session_v2', JSON.stringify({ subscription_token: 'tok-123' }));
    await logoutSession();
    assert.equal(store.has('sentra_session_v2'), false);
    assert.equal(store.get('sentra_device_id'), meta1.device_id);

    const metaAfterLogout = await resolveClientDeviceMetadata();
    assert.equal(metaAfterLogout.device_id, meta1.device_id);
  } finally {
    restore();
  }
});

test('loginWithCredentials sends device_id + platform="web" to /api/v1/auth/login and preserves 403 SUBSCRIPTION_REQUIRED', async () => {
  const { store, restore } = installMockLocalStorage();
  const originalFetch = globalThis.fetch;
  const requests: Array<{ url: string; method: string; body: Record<string, unknown> | null }> = [];
  let callCount = 0;

  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const method = (init?.method || 'GET').toUpperCase();
    const body =
      typeof init?.body === 'string' && init.body.trim()
        ? (JSON.parse(init.body) as Record<string, unknown>)
        : null;
    requests.push({ url, method, body });
    callCount += 1;

    if (url.endsWith('/api/v1/auth/login') && callCount === 1) {
      return new Response(
        JSON.stringify({
          success: false,
          code: 'SUBSCRIPTION_REQUIRED',
          error: 'استفاده از اپلیکیشن SentraVPN نیازمند اشتراک فعال است.',
        }),
        { status: 403, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.endsWith('/api/v1/auth/login')) {
      return new Response(
        JSON.stringify({
          success: true,
          access_token: 'jwt_sentra_paid_tok',
          subscription: {
            token: 'sentra_paid_tok',
            tier: 'اشتراک جامع SentraVPN',
            plan_tier: 'pro',
            expires_at: '2029-01-01T00:00:00.000Z',
          },
          user: {
            username: 'paid_subscriber',
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    return new Response(JSON.stringify({ success: false }), { status: 404 });
  }) as typeof fetch;

  try {
    await assert.rejects(
      () => loginWithCredentials('free_user', 'StrongPass1'),
      (err: unknown) => {
        assert.ok(err instanceof ApiRequestError);
        assert.equal(err.status, 403);
        assert.equal(err.code, 'SUBSCRIPTION_REQUIRED');
        assert.ok(!err.message.startsWith('AUTH_EXPIRED:'));
        return true;
      }
    );

    const session = await loginWithCredentials('paid_subscriber', 'StrongPass1');
    assert.equal(session.subscription_token, 'sentra_paid_tok');
    assert.equal(session.plan_tier, 'pro');

    const persistedDeviceId = store.get('sentra_device_id');
    assert.ok(persistedDeviceId && UUID_V4_RE.test(persistedDeviceId));
    assert.equal(requests[1]?.body?.device_id, persistedDeviceId);
    assert.equal(requests[1]?.body?.platform, 'web');
    assert.equal(requests[1]?.body?.username, 'paid_subscriber');
  } finally {
    globalThis.fetch = originalFetch;
    restore();
  }
});

test('removeUserDevice attaches Authorization Bearer, X-Subscription-Token, X-Connect-Code, and subscription_code payload', async () => {
  const { restore } = installMockLocalStorage();
  const originalFetch = globalThis.fetch;
  const captured: Array<{ url: string; headers: Record<string, string>; body: Record<string, unknown> }> = [];

  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const hdrs = new Headers(init?.headers);
    const headerObj: Record<string, string> = {};
    hdrs.forEach((v, k) => {
      headerObj[k.toLowerCase()] = v;
    });
    captured.push({
      url: String(input),
      headers: headerObj,
      body: JSON.parse(String(init?.body || '{}')) as Record<string, unknown>,
    });
    return new Response(JSON.stringify({ success: true, removed_device_id: 'win-abc123' }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  try {
    // 1. Standard authenticated session with both token & 8-digit subscription_code
    const res1 = await removeUserDevice('sentra_tok_123', 'win-abc123', {
      authToken: 'jwt_or_sub_tok_456',
      subscriptionCode: '۴۸۲۹-۱۰۳۴',
    });
    assert.equal(res1.success, true);
    assert.equal(captured.length, 1);
    assert.match(captured[0].url, /\/api\/v1\/client\/devices\/remove$/);
    assert.equal(captured[0].headers['authorization'], 'Bearer jwt_or_sub_tok_456');
    assert.equal(captured[0].headers['x-subscription-token'], 'sentra_tok_123');
    assert.equal(captured[0].headers['x-connect-code'], '48291034');
    assert.equal(captured[0].body.device_id, 'win-abc123');
    assert.equal(captured[0].body.target_device_id, 'win-abc123');
    assert.equal(captured[0].body.subscription_code, '48291034');
    assert.equal(captured[0].body.connect_code, '48291034');

    // 2. Sentra Lite session with empty auth/subscription token and only 8-digit subscription_code
    captured.length = 0;
    const res2 = await removeUserDevice('', 'and-lite-999', {
      subscriptionCode: '11223344',
    });
    assert.equal(res2.success, true);
    assert.equal(captured[0].headers['authorization'], undefined);
    assert.equal(captured[0].headers['x-connect-code'], '11223344');
    assert.equal(captured[0].body.subscription_code, '11223344');
    assert.equal(captured[0].body.device_id, 'and-lite-999');
  } finally {
    globalThis.fetch = originalFetch;
    restore();
  }
});

test('resolveWebSubscriptionLinks constructs live Hiddify, iOS profile, and app download URLs', () => {
  const links = resolveWebSubscriptionLinks({
    connectCode: '۴۸۲۹-۱۰۳۴',
    planTier: 'flow_plus',
    apiBaseUrl: 'https://pol.cyberservice.sbs/',
  });

  assert.equal(links.connectCode, '48291034');
  assert.equal(links.exportTier, 'flow_plus');
  assert.equal(
    links.iosExportUrl,
    'https://pol.cyberservice.sbs/api/v1/ios/export?code=48291034&tier=flow_plus'
  );
  assert.equal(
    links.hiddifyImportUrl,
    'hiddify://import/https://pol.cyberservice.sbs/api/v1/ios/export?code=48291034&tier=flow_plus#SentraVPN'
  );
  assert.equal(
    links.iosProfileUrl,
    'https://pol.cyberservice.sbs/api/v1/ios/profile?code=48291034'
  );
  assert.equal(
    links.iosConnectPageUrl,
    'https://pol.cyberservice.sbs/ios/connect?code=48291034&tier=flow_plus'
  );
  assert.equal(
    links.iosV2BoxSubUrl,
    'https://pol.cyberservice.sbs/sub/48291034?platform=ios&client=v2box'
  );
  assert.equal(
    links.v2boxImportUrl,
    `v2box://install-sub?url=${encodeURIComponent('https://pol.cyberservice.sbs/sub/48291034?platform=ios&client=v2box')}&name=SentraVPN`
  );
  assert.equal(links.windowsDownloadUrl, 'https://pol.cyberservice.sbs/api/v1/download/windows');
  assert.equal(links.androidDownloadUrl, 'https://pol.cyberservice.sbs/api/v1/download/android');
});

test('logoutSession clears all Service Worker CacheStorage entries via caches.keys()', async () => {
  const { restore } = installMockLocalStorage();
  const prevCaches = (globalThis as Record<string, unknown>).caches;
  const cacheNames = new Set(['workbox-precache-v2', 'sentra-last-config-v1', 'sentra-config-cache', 'custom-sw-cache']);
  const deletedNames: string[] = [];

  (globalThis as unknown as { caches: unknown }).caches = {
    async keys() {
      return Array.from(cacheNames);
    },
    async delete(name: string) {
      deletedNames.push(name);
      return cacheNames.delete(name);
    },
  };

  try {
    await logoutSession();
    assert.equal(cacheNames.size, 0);
    assert.ok(deletedNames.includes('workbox-precache-v2'));
    assert.ok(deletedNames.includes('custom-sw-cache'));
    assert.ok(deletedNames.includes('sentra-last-config-v1'));
  } finally {
    if (prevCaches === undefined) {
      delete (globalThis as Record<string, unknown>).caches;
    } else {
      (globalThis as Record<string, unknown>).caches = prevCaches;
    }
    restore();
  }
});
