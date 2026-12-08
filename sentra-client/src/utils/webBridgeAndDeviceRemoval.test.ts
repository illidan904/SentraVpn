import assert from 'node:assert/strict';
import test from 'node:test';
import {
  isTauriRuntime,
  removeUserDevice,
  resolveClientDeviceMetadata,
  resolveWebSubscriptionLinks,
} from '../services/api';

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

test('web fallback detects non-Tauri browser runtime and produces deterministic web-<sha256> & Web Browser metadata', async () => {
  const { store, restore } = installMockLocalStorage();
  try {
    assert.equal(isTauriRuntime(), false);

    const meta1 = await resolveClientDeviceMetadata();
    assert.match(meta1.device_id, /^web-[0-9a-f]{64}$/);
    assert.equal(meta1.device_name, 'Web Browser');
    assert.equal(store.get('sentra_device_id_v2'), meta1.device_id);

    // Calling again stays 100% deterministic
    const meta2 = await resolveClientDeviceMetadata();
    assert.equal(meta2.device_id, meta1.device_id);
  } finally {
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
  assert.equal(links.windowsDownloadUrl, 'https://pol.cyberservice.sbs/api/v1/download/windows');
  assert.equal(links.androidDownloadUrl, 'https://pol.cyberservice.sbs/api/v1/download/android');
});
