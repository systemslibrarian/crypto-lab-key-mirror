import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import { createHash } from 'node:crypto';

const merkleRoot = (leaves: readonly string[]): Buffer => {
  if (leaves.length === 1) return createHash('sha256').update(Buffer.from([0])).update(leaves[0]).digest();
  const boundary = 2 ** Math.floor(Math.log2(leaves.length - 1));
  return createHash('sha256').update(Buffer.from([1])).update(merkleRoot(leaves.slice(0, boundary)))
    .update(merkleRoot(leaves.slice(boundary))).digest();
};
const oldEntries = ['alice:key1', 'bob:key1', 'carol:key1', 'dave:key1', 'erin:key1', 'frank:key1'];

test('consistency scenario changes retire the old table and verdict immediately', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 910 });
  await page.goto('./');
  const panel = page.locator('section[aria-labelledby="stepper-h"]');
  const all = panel.getByRole('button', { name: 'Run all steps' });
  await all.click();
  await expect(panel.getByText(/APPEND PROVEN/)).toBeVisible();
  await expect(panel.locator('.verdict-slot').nth(0)).toContainText(merkleRoot(oldEntries).toString('hex'));
  await expect(panel.locator('.verdict-slot').nth(1)).toContainText(merkleRoot([...oldEntries, 'grace:key1']).toString('hex'));
  const during = await panel.evaluate(section => {
    const fork = section.querySelector<HTMLInputElement>('#scn-fork')!;
    const append = section.querySelector<HTMLInputElement>('#scn-append')!;
    fork.click();
    append.click();
    return {
      buttonsDisabled: [...section.querySelectorAll<HTMLButtonElement>('.controls button')].every(button => button.disabled || button.getAttribute('aria-disabled') === 'true'),
      hasOldRows: section.querySelectorAll('.trace-table tbody tr').length > 0,
      hasOldVerdict: section.textContent?.includes('APPEND PROVEN'),
    };
  });
  expect(during).toEqual({ buttonsDisabled: true, hasOldRows: false, hasOldVerdict: false });
  await expect(panel).toContainText('does root(6) extend into root(7)?');
  await all.click();
  await expect(panel.getByText(/APPEND PROVEN/)).toBeVisible();
  await panel.locator('#scn-fork').check();
  await all.click();
  await expect(panel.getByText('CONSISTENCY PROOF REJECTED — extension not established')).toBeVisible();
  await expect(panel).toContainText('one failed proof does not by itself identify the reason');
  const scan = await new AxeBuilder({ page }).include('section[aria-labelledby="stepper-h"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('the honest consistency stepper preserves focus and scopes its verdict', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 910 });
  await page.goto('./');
  const panel = page.locator('section[aria-labelledby="stepper-h"]');
  await expect(panel).toContainText('form the beginning of the leaf sequence committed to by the returned root');
  const run = panel.getByRole('button', { name: 'Run all steps' });
  const next = panel.getByRole('button', { name: 'Next verification step' });
  const rows = panel.locator('.trace-table tbody tr:visible');
  await expect(next).toBeEnabled();
  await expect(panel.getByRole('status')).toContainText('Ready to reveal');
  await expect(rows).toHaveCount(0);
  await expect(panel.locator('#consistency-result')).toBeEmpty();
  await panel.getByText('Expert view: the algorithm being stepped', { exact: true }).press('Enter');
  const inputs = panel.locator('#consistency-inputs');
  await expect(inputs.locator('dt')).toHaveText(['Old root (6 leaves)', 'New root (7 leaves)', 'Proof node 1', 'Proof node 2', 'Proof node 3']);
  await expect(inputs.locator('code')).toHaveText([
    merkleRoot(oldEntries), merkleRoot([...oldEntries, 'grace:key1']),
    merkleRoot(oldEntries.slice(4)), merkleRoot(['grace:key1']), merkleRoot(oldEntries.slice(0, 4)),
  ].map(node => node.toString('hex')));
  await expect(panel.getByRole('columnheader', { name: 'proof node prefix' })).toBeVisible();
  await expect(panel.locator('#consistency-result')).toBeEmpty();
  await next.press('Enter');
  await expect(next).toBeFocused();
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText('Copy proof node 1 into both accumulators without hashing.');
  await expect(rows.first().locator('code').first()).toContainText(merkleRoot(oldEntries.slice(4)).toString('hex').slice(0, 16));
  await expect(panel.getByText(/Step 1 of \d+ revealed/)).toBeVisible();
  await expect(panel.locator('#consistency-result')).toBeEmpty();
  await run.press('Enter');
  await expect(rows.nth(1)).toContainText('Proof node 2');
  await expect(rows.nth(2)).toContainText('Proof node 3');
  const result = panel.locator('#consistency-result');
  await expect(result.locator('#consistency-verdict')).toBeFocused();
  await expect(result).not.toHaveAttribute('aria-live');
  await expect(result).toContainText('APPEND PROVEN — the old leaves are an unchanged prefix');
  await expect(result).toContainText('the first 6 leaves under the new fixture root');
  await expect(result).toContainText(merkleRoot(oldEntries).toString('hex'));
  await expect(result).toContainText(merkleRoot([...oldEntries, 'grace:key1']).toString('hex'));
  await expect(panel).toContainText('start both running hashes with the old root when the old tree size is a power of two');
  await expect(panel).toContainText('Otherwise use the first proof node');
  await expect(panel).toContainText('an instrumented implementation');
  await expect(panel).toContainText('Separate tests check the ordinary verifier');
  const scan = await new AxeBuilder({ page }).include('section[aria-labelledby="stepper-h"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('the completed honest proof can restart and recover from unavailable hashing', async ({ page }) => {
  await page.goto('./');
  const panel = page.locator('section[aria-labelledby="stepper-h"]');
  const run = panel.getByRole('button', { name: 'Run all steps' });
  const next = panel.getByRole('button', { name: 'Next verification step' });
  const restart = panel.getByRole('button', { name: 'Restart honest example' });
  const result = panel.locator('#consistency-result');
  await expect(run).toBeEnabled();
  await run.press('Enter');
  await expect(result).toContainText('APPEND PROVEN');
  await page.evaluate(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    crypto.subtle.digest = () => {
      crypto.subtle.digest = digest;
      return Promise.reject(new Error('Classroom hashing temporarily unavailable'));
    };
  });
  await restart.press('Enter');
  await expect(panel).toContainText('Could not prepare this proof.');
  await expect(panel.locator('#consistency-inputs')).toBeEmpty();
  await expect(restart).toBeFocused();
  await expect(restart).toBeEnabled();
  await expect(next).toBeDisabled();
  await expect(result).toBeEmpty();
  await restart.press('Enter');
  await expect(next).toBeEnabled();
  await expect(restart).toBeFocused();
  const rows = panel.locator('.trace-table tbody tr:visible');
  await expect(rows).toHaveCount(0);
  await next.press('Enter');
  await expect(rows).toHaveCount(1);
  await expect(result).toBeEmpty();
  const scan = await new AxeBuilder({ page }).include('section[aria-labelledby="stepper-h"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('ordinary directory consistency describes the same-size root check', async ({ page }) => {
  await page.goto('./');
  await expect(page.locator('#evil-toggle')).not.toBeChecked();
  const panel = page.locator('section[aria-labelledby="ladder-h"]');
  await panel.locator('#layer-3').check();
  const run = panel.getByRole('button', { name: 'Run the lookups at this layer' });
  await run.click();
  await expect(panel.getByText('Skipped: Merkle consistency proof', { exact: true })).toHaveCount(2);
  await run.click();
  // The honest directory does not grow between these two lookups, so each
  // client's retained head and returned head have the same size. The verifier
  // then requires equal roots and an empty proof (RFC 9162 §2.1.4.2); the
  // detail must say that rather than claim an extension to a larger tree.
  await expect(panel.getByText(/the roots match at the same tree size and the proof is empty/)).toHaveCount(2);
  await expect(panel.getByText(/match the ordered leaves committed to by my previous root/)).toHaveCount(0);
  await expect(panel.getByText('Skipped: Merkle consistency proof', { exact: true })).toHaveCount(0);
});

test('an ordinary Key Mirror run verifies both tags and Reset retires evidence', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 910 });
  await page.goto('./');
  const scope = page.locator('section[aria-labelledby="scope-h"]');
  await expect(scope).toContainText('samples 96-bit nonces');
  await expect(scope).toContainText('earlier disclosure in place');
  await expect(scope).toContainText('auditors authenticate log updates and sign attestations');
  await expect(scope).toContainText('checks how recent the attestation must be');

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

test('an unavailable honest opening does not claim that the ciphertext changed', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 910 });
  await page.addInitScript(() => {
    const decrypt = crypto.subtle.decrypt.bind(crypto.subtle);
    let unavailable = true;
    crypto.subtle.decrypt = (...args) => {
      if (unavailable) {
        unavailable = false;
        return Promise.reject(new DOMException('Test browser could not open the message', 'InvalidStateError'));
      }
      return decrypt(...args);
    };
  });
  await page.goto('./');
  const panel = page.locator('section[aria-labelledby="attack-h"]');
  const run = panel.getByRole('button', { name: 'Run all steps' });
  const message = panel.getByRole('textbox', { name: 'Message Alice sends' });
  await expect(panel.locator('#evil-toggle')).not.toBeChecked();
  await expect(panel.locator('#tamper-toggle')).not.toBeChecked();
  await message.fill('Library notice');
  await run.press('Enter');
  const verdict = panel.locator('.verdict-row');
  await expect(verdict).toContainText('1 of 2 message openings were refused');
  await expect(verdict).toContainText('OPENING REFUSED');
  await expect(verdict).toContainText('The browser’s refusal alone does not diagnose the cause.');
  await expect(panel).not.toContainText('flipped bit');
  await expect(panel).not.toContainText('received: “Library notice”');
  const scan = await new AxeBuilder({ page }).include('section[aria-labelledby="attack-h"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await panel.getByRole('button', { name: 'Reset' }).click();
  await expect(verdict).toBeEmpty();
  await run.press('Enter');
  await expect(verdict).toContainText('All 2 AES-GCM tags verified');
  await expect(panel).toContainText('received: “Library notice”');
});

test('the honest sequence ignores overlapping run commands and clears evidence on edit', async ({ page }) => {
  await page.goto('./');
  const panel = page.getByRole('region', { name: /The lie/ });
  const step = panel.getByRole('button', { name: 'Next step' });
  const all = panel.getByRole('button', { name: 'Run all steps' });
  const reset = panel.getByRole('button', { name: 'Reset' });
  const message = panel.getByRole('textbox', { name: 'Message Alice sends' });
  const result = panel.locator('.verdict-row');
  await message.fill('Library notice');
  await step.press('Enter');
  await expect(panel.locator('.steps li').first()).toContainText('genuine key');

  await page.evaluate(() => {
    const encrypt = crypto.subtle.encrypt.bind(crypto.subtle);
    const gate = new Promise<void>(resolve => {
      document.addEventListener('release-classroom-encryption', () => resolve(), { once: true });
    });
    crypto.subtle.encrypt = async (...args) => {
      document.documentElement.dataset.encryptWaiting = 'yes';
      await gate;
      return encrypt(...args);
    };
  });
  await step.press('Enter');
  await expect(page.locator('html')).toHaveAttribute('data-encrypt-waiting', 'yes');
  await expect(step).toBeFocused();
  await expect(all).toBeDisabled();
  await expect(reset).toBeDisabled();
  await all.evaluate(button => (button as HTMLButtonElement).click());
  await expect(result).toBeEmpty();
  await page.evaluate(() => document.dispatchEvent(new Event('release-classroom-encryption')));
  await expect(step).toBeEnabled();
  await all.press('Enter');
  await expect(result).toContainText('All 2 AES-GCM tags verified');
  await expect(result).toContainText('CONSISTENT');
  await expect(panel.getByText('received: “Library notice”')).toBeVisible();

  await message.fill('');
  await expect(result).toBeEmpty();
  await expect(panel.getByText('received: “Library notice”')).toHaveCount(0);
  await all.press('Enter');
  await expect(result).toContainText('All 2 AES-GCM tags verified');
  await expect(panel.getByRole('list', { name: 'Bob’s view' }).getByRole('listitem').first())
    .toContainText('received: “”');
  const scan = await new AxeBuilder({ page }).include('section[aria-labelledby="attack-h"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('the honest transcript preserves a leading literal U+FEFF in the message', async ({ page }) => {
  await page.goto('./');
  const panel = page.locator('section[aria-labelledby="attack-h"]');
  const message = '\uFEFFLibrary notice 漢';
  await expect(panel.locator('#evil-toggle')).not.toBeChecked();
  await expect(panel.locator('#tamper-toggle')).not.toBeChecked();
  await panel.locator('#attack-msg').fill(message);
  await panel.locator('#attack-run').press('Enter');
  await expect(panel).toContainText('All 2 AES-GCM tags verified');
  const received = panel.getByRole('list', { name: 'Bob’s view' }).getByRole('listitem').first();
  expect(await received.textContent()).toContain(`received: “${message}”`);
});
