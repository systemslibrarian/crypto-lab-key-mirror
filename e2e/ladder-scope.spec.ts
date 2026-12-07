import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('honest lookups distinguish agreement, skipped checks and retained anchors', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 910 });
  await page.goto('./');
  const panel = page.locator('section[aria-labelledby="ladder-h"]');
  const run = panel.getByRole('button', { name: 'Run the lookups at this layer' });
  const verdict = panel.locator('.verdict-slot', { hasText: 'Security verdict' });

  await expect(page.locator('.cl-hero-sub')).toContainText('append-only Merkle log');
  await expect(page.locator('.cl-hero-why-text')).toContainText('depends on which signed history clients can compare');
  await expect(page.locator('#evil-toggle')).not.toBeChecked();
  await run.click();
  await expect(verdict).toContainText('No crypto checks performed');
  await expect(verdict.locator('.chip-ok')).toHaveCount(0);
  await expect(verdict).toContainText('Both replies contain the same key in this run');

  await panel.locator('#layer-1').check();
  await expect(verdict).toHaveCount(0);
  await run.click();
  await expect(verdict).toContainText('2/2 crypto checks passed');
  await expect(panel.getByText(/signature verifies under the configured directory key/)).toHaveCount(2);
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
  await expect(panel.locator('.chip-warn')).toHaveCount(0);
  const scope = page.locator('section[aria-labelledby="scope-h"]');
  await expect(scope).toContainText('retain their anchors across sessions');
  await expect(scope).toContainText('Inclusion establishes publication under the selected head');
  await expect(scope).toContainText('omits checks for head freshness and for higher versions of a binding');
  await expect(scope).toContainText('An absent head or proof leaves the corresponding check unverified');
  const scan = await new AxeBuilder({ page }).include('section[aria-labelledby="ladder-h"]').include('section[aria-labelledby="scope-h"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await panel.evaluate((element) => {
    element.querySelector<HTMLButtonElement>('#ladder-run')!.click();
    element.querySelector<HTMLButtonElement>('#ladder-forget')!.click();
  });
  await expect(panel).toContainText('Alice: nothing yet');
  await expect(verdict).toHaveCount(0);
});
