import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('authorized rotation recognizes both keys in a separate verified history', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('.');
  const panel = page.getByRole('region', { name: /Monitoring/ });
  const audit = panel.getByRole('button', { name: 'Bob: audit my own key history' });
  const rotation = panel.getByRole('button', { name: 'Audit an authorized rotation' });

  await expect(panel).toContainText('Each button runs one classroom audit.');
  await expect(panel).toContainText('the lesson supplies the log view served to Alice directly');
  await expect(panel).toContainText('Clients with different views need a separate way to compare evidence');
  await expect(panel).toContainText('checks regularly in the background for unexpected changes');
  await expect(panel).toContainText('checks back later to confirm that the version stayed visible long enough for its owner to check');
  await expect(panel.getByRole('link', { name: 'KEYTRANS contact monitoring' })).toHaveAttribute('href', /#section-4\.1$/);
  await expect(panel).toContainText('A complete monitor also needs evidence that it received every update it was required to check.');
  await expect(panel.getByRole('link', { name: 'Certificate Transparency monitoring' })).toHaveAttribute('href', /rfc9162.html#section-8\.2$/);
  await expect(panel).toContainText('The rotation example starts with a local record of which keys Bob authorized.');
  await expect(panel).toContainText('Its strict policy requires that key to sign the change');
  await expect(panel.getByRole('link', { name: 'Parakeet’s secure compaction' }))
    .toHaveAttribute('href', /#page=8$/);
  await expect(panel).toContainText('time to review obsolete entries before those entries are removed');

  await expect(panel.getByRole('link', { name: 'CONIKS §4.3.2' })).toHaveAttribute('href', /#page=9$/);

  await audit.click();
  await expect(panel.getByRole('listitem')).toHaveCount(1);
  await rotation.press('Enter');
  await expect(rotation).toBeFocused();
  const notice = panel.getByRole('heading', { name: 'Example key-change notice: Bob’s key changed' });
  await expect(notice).toBeVisible();
  await expect(panel).toContainText('check the new binding against his device and rotation records');
  await expect(panel).toContainText('investigate before relying on the new key');
  await expect(panel).toContainText('The independent authorization record lists the retired and current key');
  await expect(panel).toContainText('The inclusion proofs show what was published. Authorization comes from the separate record.');
  await expect(panel.getByRole('listitem')).toHaveCount(2);
  await expect(panel.getByRole('listitem').nth(0)).toContainText('recognized retired key');
  await expect(panel.getByRole('listitem').nth(1)).toContainText('recognized current key');
  await expect(panel.getByRole('listitem').nth(0)).toContainText('Example local note: Around 09:10, Bob retired his old phone.');
  await expect(panel.getByRole('listitem').nth(1)).toContainText('Example local note: Around 09:15, Bob enrolled his replacement phone.');
  await expect(panel.getByText('Authenticated head: 2 tree entries. Verified inclusion: 2 of 2 Bob bindings.')).toBeVisible();
  await expect(panel.getByRole('link', { name: 'SEEMless, pp. 1642–1643' }))
    .toHaveAttribute('href', 'https://doi.org/10.1145/3319535.3363202');
  for (const row of await panel.getByRole('listitem').all()) {
    await expect(row).toContainText('publication established');
  }
  await expect(panel).toContainText('All checked bindings in this view have recognized keys');
  const status = panel.getByRole('status');
  await expect(status).toHaveAttribute('aria-atomic', 'true');
  await expect(status).toContainText('All checked bindings in this view have recognized keys');
  await expect(status).toContainText('Verified inclusion: 2 of 2 Bob bindings.');
  await expect(status.getByRole('listitem')).toHaveCount(0);
  await expect(status.getByRole('heading')).toHaveCount(0);
  const scan = await new AxeBuilder({ page }).include('[aria-labelledby="monitor-h"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await audit.click();
  await expect(panel.getByRole('listitem')).toHaveCount(1);
  await expect(panel.getByText('Authenticated head: 3 tree entries. Verified inclusion: 1 of 1 Bob binding.')).toBeVisible();
  await expect(panel).not.toContainText('recognized retired key');
  await expect(panel).not.toContainText('Example local note:');
  await expect(notice).toHaveCount(0);
});


test('two authorized active device keys are recognized in the published history', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('./');
  const panel = page.getByRole('region', { name: /Monitoring/ });
  const devices = panel.getByRole('button', { name: 'Audit two authorized devices' });
  await devices.press('Enter');
  await expect(devices).toBeFocused();
  const rows = panel.getByRole('listitem');
  await expect(rows).toHaveCount(2);
  await expect(rows.nth(0)).toContainText('recognized active key · primary device');
  await expect(rows.nth(1)).toContainText('recognized active key · secondary device');
  for (const row of await rows.all()) {
    await expect(row).toContainText('publication established');
  }
  await expect(panel).toContainText('All checked bindings in this view have recognized keys');
  await expect(panel).toContainText('The independent authorization record marks both devices active.');
  await expect(panel).not.toContainText('INVESTIGATE');
  const audit = await new AxeBuilder({ page }).include('[aria-labelledby="monitor-h"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(audit.violations).toEqual([]);
});

test('the device audit requires verified inclusion before claiming publication', async ({ page }) => {
  await page.goto('./');
  const panel = page.getByRole('region', { name: /Monitoring/ });
  const devices = panel.getByRole('button', { name: 'Audit two authorized devices' });

  await page.evaluate(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    const parentHashes = new Map<string, number>();
    crypto.subtle.digest = (algorithm, data) => {
      const input = ArrayBuffer.isView(data)
        ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
        : new Uint8Array(data);
      if (input.length === 65 && input[0] === 1) {
        // The signed head and both verifiers hash the same parent input in this fixture.
        const parent = input.join(',');
        const count = (parentHashes.get(parent) ?? 0) + 1;
        parentHashes.set(parent, count);
        if (count === 3) {
          crypto.subtle.digest = digest;
          return Promise.resolve(new Uint8Array(32).buffer);
        }
      }
      return digest(algorithm, data);
    };
  });
  await devices.press('Enter');
  const status = panel.getByRole('status');
  await expect(status).toContainText('AUDIT INCONCLUSIVE');
  await expect(status).toContainText('Verified inclusion: 1 of 2 Bob bindings.');
  const rows = panel.getByRole('listitem');
  await expect(rows.nth(0)).toContainText('publication established');
  await expect(rows.nth(1)).toContainText('unverified binding');
  await expect(rows.nth(1)).not.toContainText('publication established');
  await expect(panel).toContainText('A verified inclusion proof establishes publication for that binding under the authenticated head.');
});

test('an unavailable inclusion proof retires the previous successful audit', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('.');
  const panel = page.getByRole('region', { name: /Monitoring/ });
  const rotation = panel.getByRole('button', { name: 'Audit an authorized rotation' });
  const unavailable = panel.getByRole('button', { name: 'Audit with one proof unavailable' });
  const recognized = panel.getByText('All checked bindings in this view have recognized keys');
  const rows = panel.getByRole('listitem');

  await rotation.click();
  await expect(recognized).toBeVisible();
  await unavailable.press('Enter');
  await expect(unavailable).toBeFocused();
  await expect(panel.getByRole('status')).toContainText('AUDIT INCONCLUSIVE');
  await expect(panel.getByRole('status')).toContainText('Verified inclusion: 1 of 2 Bob bindings.');
  await expect(panel).toContainText('Only a binding with a verified inclusion proof has an established position in the tree.');
  await expect(panel.getByText('Authenticated head: 2 tree entries. Verified inclusion: 1 of 2 Bob bindings.')).toBeVisible();
  await expect(panel.getByRole('status').getByRole('listitem')).toHaveCount(0);
  await expect(panel.getByRole('heading', { name: /Example key-change notice/ })).toHaveCount(0);
  await expect(rows).toHaveCount(2);
  await expect(rows.nth(0)).toContainText('publication established');
  await expect(rows.nth(1)).toContainText('publication unverified');
  await expect(rows.nth(1)).toContainText('inclusion proof unavailable');
  await expect(rows.nth(1)).not.toContainText('Example local note:');
  await expect(panel).not.toContainText('INVESTIGATE');
  await expect(recognized).toHaveCount(0);

  const scan = await new AxeBuilder({ page }).include('[aria-labelledby="monitor-h"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
  await rotation.click();
  await expect(recognized).toBeVisible();
  await expect(panel).not.toContainText('AUDIT INCONCLUSIVE');
  await expect(panel.getByText('Authenticated head: 2 tree entries. Verified inclusion: 2 of 2 Bob bindings.')).toBeVisible();
  await expect(panel.getByText('Authenticated head: 2 tree entries. Verified inclusion: 1 of 2 Bob bindings.')).toHaveCount(0);
});
