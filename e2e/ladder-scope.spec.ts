import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('honest lookups distinguish agreement, skipped checks and retained anchors', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 910 });
  await page.goto('./');
  const panel = page.locator('section[aria-labelledby="ladder-h"]');
  const run = panel.getByRole('button', { name: 'Run the lookups at this layer' });
  const verdict = panel.locator('.verdict-slot', { hasText: 'Security verdict' });

  await expect(page.locator('#evil-toggle')).not.toBeChecked();
  await run.click();
  await expect(verdict).toContainText('No crypto checks performed');
  await expect(verdict.locator('.chip-ok')).toHaveCount(0);
  await expect(verdict).toContainText('Both replies contain the same key in this run');

  await panel.locator('#layer-1').check();
  await expect(verdict).toHaveCount(0);
  await run.click();
  await expect(verdict).toContainText('2/2 crypto checks passed');
  await expect(verdict).toContainText('no independent evidence that the key is authorized');

  await panel.locator('#layer-3').check();
  await run.click();
  await expect(verdict).toContainText('6/6 crypto checks passed');
  await expect(verdict).toContainText('2 consistency checks skipped on first contact');
  await run.click();
  await expect(verdict).toContainText('8/8 crypto checks passed');

  await panel.locator('#layer-4').check();
  await expect(verdict).toHaveCount(0);
  await run.click();
  await expect(verdict).toContainText('Roots match for this pair of authenticated heads');
  await expect(verdict).toContainText('these two views at the displayed epoch and size');
  await expect(verdict).toContainText('unprotected backups');
  const scan = await new AxeBuilder({ page }).include('section[aria-labelledby="ladder-h"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await panel.evaluate((element) => {
    element.querySelector<HTMLButtonElement>('#ladder-run')!.click();
    element.querySelector<HTMLButtonElement>('#ladder-forget')!.click();
  });
  await expect(panel).toContainText('Alice: nothing yet');
  await expect(verdict).toHaveCount(0);
});
