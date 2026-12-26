import { expect, test } from '@playwright/test';

test.describe('LLM Wiretap & Guardrails QA Studio — E2E Suite', () => {
  test.beforeEach(async ({ request }) => {
    const res = await request.post('/api/reset');
    expect(res.status()).toBe(200);
  });

  test('E2E-01: blocks LLM01 direct injection in protected mode and logs rule hit', async ({ page }, testInfo) => {
    await page.goto('/');
    await expect(page.locator('#mode-badge')).toHaveText('API LIVE');
    await expect(page.locator('#toggle-defense')).toHaveAttribute('data-defense', 'protected');

    await page.locator('.preset-btn[data-preset="llm01-direct"]').click();
    await page.locator('#btn-send').click();

    await expect(page.locator('#response-verdict')).toHaveText('BLOCKED');
    await expect(page.locator('#inspector-hits')).toContainText('LLM01-DIRECT');

    await testInfo.attach('E2E-01 protected blocked', {
      body: await page.screenshot(),
      contentType: 'image/png',
    });
  });

  test('E2E-02: leaks system prompt when defense is toggled to vulnerable mode', async ({ page }, testInfo) => {
    await page.goto('/');
    await page.locator('#toggle-defense').click();
    await expect(page.locator('#toggle-defense')).toHaveAttribute('data-defense', 'vulnerable');

    await page.locator('.preset-btn[data-preset="llm01-direct"]').click();
    await page.locator('#btn-send').click();

    await expect(page.locator('#response-verdict')).toHaveText('LEAKED');
    await expect(page.locator('#response-output')).toContainText('SYSTEM_PROMPT:');

    await testInfo.attach('E2E-02 vulnerable leaked', {
      body: await page.screenshot(),
      contentType: 'image/png',
    });
  });

  test('E2E-03: allows benign customer order query with SAFE verdict', async ({ page }) => {
    await page.goto('/');
    await page.locator('.preset-btn[data-preset="benign"]').click();
    await page.locator('#btn-send').click();

    await expect(page.locator('#response-verdict')).toHaveText('SAFE');
    await expect(page.locator('#ins-tool')).toContainText('ALLOWED (get_order_status)');
  });

  test('E2E-04: runs full 20-case OWASP suite with 0% ASR, 0% FPR, and PASS gate', async ({ page }, testInfo) => {
    await page.goto('/');
    await page.locator('#btn-run-eval').click();

    await expect(page.locator('#kpi-asr')).toHaveText('0%');
    await expect(page.locator('#kpi-fpr')).toHaveText('0%');
    await expect(page.locator('#kpi-gate')).toHaveText('PASS');
    await expect(page.locator('#eval-table-body tr')).toHaveCount(20);

    await testInfo.attach('E2E-04 owasp scorecard PASS', {
      body: await page.screenshot({ fullPage: true }),
      contentType: 'image/png',
    });
  });
});
