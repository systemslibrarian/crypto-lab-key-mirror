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
