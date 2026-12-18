import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('honest lookups distinguish agreement, skipped checks and retained anchors', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 910 });
  await page.goto('./');
  const panel = page.locator('section[aria-labelledby="ladder-h"]');
  const run = panel.getByRole('button', { name: 'Run the lookups at this layer' });
  const verdict = panel.locator('.verdict-slot', { hasText: 'Security verdict' });

  await expect(panel.locator('.panel-lede')).toContainText('This exhibit checks the directory replies.');
  await expect(panel.locator('.panel-lede')).toContainText('The separate message exercise shows what happens');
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
  await panel.getByText('Expert view: what each artifact actually is').press('Enter');
  const explanation = panel.locator('details[open]');
  await expect(explanation).toContainText('The directory signs the binding with Ed25519');
  await expect(explanation).toContainText('each client verifies that signature using the configured directory public key');
  await expect(explanation).toContainText('The classroom directory scans the log backward');
  await expect(explanation).toContainText('A search can inspect every binding.');
  await expect(explanation).toContainText('the inclusion proof confirms publication of the returned binding');


  await panel.locator('#layer-3').check();
  await run.click();
  await expect(verdict).toContainText('6/6 crypto checks passed');
  await expect(verdict).toContainText('2 consistency checks skipped on first contact');
  await run.click();
  await expect(verdict).toContainText('8/8 crypto checks passed');
  await expect(panel.getByText(/the roots match at the same tree size and the proof is empty/)).toHaveCount(2);
  await expect(verdict).toContainText('Freshness needs separate evidence.');

  await panel.locator('#layer-4').check();
  await expect(verdict).toHaveCount(0);
  await run.click();
  await expect(verdict).toContainText('Roots match for this pair of authenticated heads');
  const gossip = panel.locator('.verdict-slot').filter({ hasText: 'Gossip: Alice and Carol swap signed tree heads' });
  await expect(gossip).toContainText('Detection here requires a comparison across the two views.');
  await expect(verdict).toContainText('these two views at the displayed epoch and size');
  await expect(verdict).toContainText('Parakeet certifies the returned directory state with witnesses.');
  await expect(verdict).toContainText('optional signed-timestamp check');
  await expect(verdict).toContainText('unprotected backups');
  await expect(panel.locator('.chip-warn')).toHaveCount(0);
  const scope = page.locator('section[aria-labelledby="scope-h"]');
  await expect(scope).toContainText('retain their anchors across sessions');
  await expect(scope).toContainText('Inclusion establishes publication under the selected head');
  await expect(scope).toContainText('omits checks for head freshness and for higher versions of a binding');
  await expect(scope).toContainText('An absent head or proof leaves the corresponding check unverified');
  await expect(scope).toContainText('a witness certificate for the update it serves');
  await expect(scope).toContainText('a median of signed witness timestamps and assumes bounded clock drift');
  await expect(scope).toContainText('The classroom log has no witness or independent auditing service');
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

test('an incomplete honest lookup clears the old verdict and keeps the trusted anchor', async ({ page }) => {
  const errors: string[] = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.goto('./');
  const panel = page.locator('section[aria-labelledby="ladder-h"]');
  const run = panel.getByRole('button', { name: 'Run the lookups at this layer' });
  const anchors = panel.getByRole('status').filter({ hasText: 'Anchored tree heads' });
  await panel.locator('#layer-3').check();
  await run.press('Enter');
  await expect(panel).toContainText('2 consistency checks skipped on first contact');
  await expect(anchors).toContainText('Alice: size');
  const before = await anchors.textContent();
  await page.evaluate(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    crypto.subtle.digest = async () => {
      crypto.subtle.digest = digest;
      throw new DOMException('Classroom check unavailable', 'OperationError');
    };
  });
  await run.press('Enter');
  const failure = panel.getByRole('status').filter({ hasText: 'LOOKUPS INCONCLUSIVE' });
  await expect(failure).toContainText('This run did not complete verification of both replies');
  await expect(panel.getByText('Both replies contain the same key in this run')).toHaveCount(0);
  await expect(anchors).toHaveText(before!);
  await expect(run).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('section[aria-labelledby="ladder-h"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
  await run.press('Enter');
  await expect(failure).toHaveCount(0);
  await expect(panel).toContainText('8/8 crypto checks passed');
  expect(errors).toEqual([]);
});
