import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('an ordinary Key Mirror run verifies both tags and Reset retires evidence', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 910 });
  await page.goto('./');
  const scope = page.locator('section[aria-labelledby="scope-h"]');
  await expect(scope).toContainText('samples 96-bit nonces');
  await expect(scope).toContainText('earlier disclosure in place');

  const message = 'Library notice';
  const pane = page.locator('section[aria-labelledby="attack-h"]');
  await expect(page.locator('#evil-toggle')).not.toBeChecked();
  await expect(page.locator('#tamper-toggle')).not.toBeChecked();
  await page.locator('#attack-msg').fill(message);
  await page.locator('#attack-run').click();
  await expect(pane).toContainText('All 2 AES-GCM tags verified');
  await expect(pane).toContainText('received: “Library notice”');
  await page.locator('#attack-reset').click();
  await expect(pane).not.toContainText('All 2 AES-GCM tags verified');

  const report = await new AxeBuilder({ page })
    .include('section[aria-labelledby="scope-h"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(report.violations.map(issue => issue.id)).toEqual([]);
});
