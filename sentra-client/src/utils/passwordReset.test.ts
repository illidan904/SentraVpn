import assert from 'node:assert/strict';
import test from 'node:test';
import {
  formatPasswordResetCountdown,
  normalizeConnectCodeInput,
  normalizeOtpCodeInput,
  validateConnectCodeForReset,
  validateResetConfirmForm,
  validateResetPasswordStrength,
} from './passwordReset';
import { ApiRequestError, confirmPasswordReset, requestPasswordReset } from '../services/api';

test('passwordReset normalization converts Persian/Arabic digits and strips formatting', () => {
  assert.equal(normalizeConnectCodeInput('۱۲۳۴-۵۶۷۸'), '12345678');
  assert.equal(normalizeConnectCodeInput('8844 2211 999'), '88442211');
  assert.equal(normalizeOtpCodeInput('۴۳۲۱'), '4321');
  assert.equal(normalizeOtpCodeInput('12-345'), '1234');
});

test('passwordReset validation enforces 8-digit connect code, 4-digit OTP, password strength, and confirmation match', () => {
  assert.ok(validateConnectCodeForReset('1234', 'fa'));
  assert.equal(validateConnectCodeForReset('12345678', 'fa'), null);

  assert.ok(validateResetPasswordStrength('short1', 'fa'));
  assert.ok(validateResetPasswordStrength('12345678', 'fa'));
  assert.ok(validateResetPasswordStrength('password', 'fa'));
  assert.equal(validateResetPasswordStrength('SentraPass99', 'fa'), null);

  assert.ok(
    validateResetConfirmForm(
      { otpCode: '12', newPassword: 'SentraPass99', confirmPassword: 'SentraPass99' },
      'fa'
    )
  );
  assert.ok(
    validateResetConfirmForm(
      { otpCode: '4567', newPassword: 'SentraPass99', confirmPassword: 'Mismatch99' },
      'fa'
    )
  );
  assert.equal(
    validateResetConfirmForm(
      { otpCode: '4567', newPassword: 'SentraPass99', confirmPassword: 'SentraPass99' },
      'fa'
    ),
    null
  );

  assert.equal(formatPasswordResetCountdown(45, 'fa'), 'ارسال مجدد کد (45 ثانیه)');
  assert.equal(formatPasswordResetCountdown(0, 'fa'), 'ارسال مجدد کد');
  assert.equal(formatPasswordResetCountdown(12, 'en'), 'Resend code (12s)');
});

test('requestPasswordReset and confirmPasswordReset call Worker endpoints and preserve 429 cooldown without failing over', async () => {
  const originalFetch = globalThis.fetch;
  const calls: Array<{ url: string; body: Record<string, unknown> }> = [];

  try {
    let mode: 'ok' | 'cooldown' | 'confirm' = 'ok';
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      calls.push({ url, body: JSON.parse(String(init?.body || '{}')) as Record<string, unknown> });

      if (mode === 'cooldown') {
        return new Response(
          JSON.stringify({
            success: false,
            error: 'لطفاً ۴۲ ثانیه دیگر تلاش کنید.',
            code: 'COOLDOWN_ACTIVE',
            retry_after_seconds: 42,
          }),
          { status: 429, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (mode === 'confirm') {
        return new Response(
          JSON.stringify({ success: true, username: 'alice_pro' }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      return new Response(
        JSON.stringify({ success: true, expires_in_sec: 300, cooldown_sec: 60 }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }) as typeof fetch;

    const reqRes = await requestPasswordReset('8844-2211');
    assert.equal(reqRes.success, true);
    assert.equal(reqRes.cooldown_sec, 60);
    assert.ok(calls[0]!.url.endsWith('/api/v1/auth/password-reset/request'));
    assert.equal(calls[0]!.body.connect_code, '88442211');

    // Cooldown 429 must immediately throw ApiRequestError with retryAfterSec (only 1 fetch attempt, no failover loop)
    mode = 'cooldown';
    const beforeCooldownCount = calls.length;
    await assert.rejects(
      () => requestPasswordReset('88442211'),
      (err: unknown) => {
        assert.ok(err instanceof ApiRequestError);
        assert.equal(err.status, 429);
        assert.equal(err.code, 'COOLDOWN_ACTIVE');
        assert.equal(err.retryAfterSec, 42);
        return true;
      }
    );
    assert.equal(calls.length - beforeCooldownCount, 1, '429 COOLDOWN_ACTIVE must not trigger multi-endpoint failover');

    mode = 'confirm';
    const confRes = await confirmPasswordReset({
      connectCode: '88442211',
      otpCode: '5678',
      newPassword: 'NewStrongPass9',
      confirmPassword: 'NewStrongPass9',
    });
    assert.equal(confRes.success, true);
    assert.equal(confRes.username, 'alice_pro');
    const lastCall = calls[calls.length - 1]!;
    assert.ok(lastCall.url.endsWith('/api/v1/auth/password-reset/confirm'));
    assert.deepEqual(lastCall.body, {
      connect_code: '88442211',
      otp_code: '5678',
      new_password: 'NewStrongPass9',
      confirm_password: 'NewStrongPass9',
    });
  } finally {
    globalThis.fetch = originalFetch;
  }
});
