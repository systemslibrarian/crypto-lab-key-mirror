import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('only a lookup with an authenticated tree head creates an anchor', async ({ page }) => {
  await page.goto('./');
  const anchors = page.locator('.note').filter({ hasText: 'Anchored tree heads' });
  for (const layer of [0, 1, 2]) {
    await page.locator('#layer-' + layer).check();
    await page.locator('#ladder-run').click();
    await expect(anchors).toContainText(layer < 2 ? 'Alice: nothing yet' : 'Alice: size');
  }
  await page.locator('#layer-4').check();
  await page.locator('#ladder-run').click();
  await expect(page.getByText(/Permanently separated groups/)).toBeVisible();
});

test('first contact excludes both skipped history checks from the pass count', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 910 });
  await page.goto('.');
  await page.locator('#layer-3').check();
  await page.locator('#ladder-run').click();
  await expect(page.getByText('6/6 crypto checks passed', { exact: false })).toContainText('2 consistency checks skipped on first contact');
  await expect(page.getByText('Skipped: Merkle consistency proof', { exact: true })).toHaveCount(2);
  const report = await new AxeBuilder({ page }).include('section[aria-labelledby=ladder-h]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(report.violations).toEqual([]);
  await page.locator('#ladder-run').click();
  await expect(page.getByText('8/8 crypto checks passed', { exact: false })).toBeVisible();
  await expect(page.getByText('Skipped: Merkle consistency proof', { exact: true })).toHaveCount(0);
});
