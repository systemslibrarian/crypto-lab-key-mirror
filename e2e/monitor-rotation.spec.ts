import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { createHash, createPublicKey, verify } from 'node:crypto';

test('monitor exports independently verifiable publication evidence from the current audit', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('./');
  const panel = page.getByRole('region', { name: /Monitoring/ });
  const evidence = panel.getByRole('link', { name: 'Download verified publication evidence' });
  const devices = panel.getByRole('button', { name: 'Audit two authorized devices' });
  await expect(evidence).toHaveCount(0);
  await devices.press('Enter');
  await expect(evidence).toHaveAttribute('download', 'key-mirror-publication.json');
  await expect(evidence).toHaveAccessibleDescription(/JSON file.*username and public-key bindings.*Private keys stay in page memory/);
  await expect(devices).toBeFocused();

  const download = page.waitForEvent('download');
  await evidence.press('Enter');
  const stream = await (await download).createReadStream();
  const chunks: Buffer[] = [];
  for await (const chunk of stream) chunks.push(Buffer.from(chunk));
  const data = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  expect(data.format).toBe('key-mirror/classroom-publication/v1');
  expect(data.suppliedBindingCount).toBe(2);
  expect(data.treeHead.size).toBe(2);
  const publicKey = createPublicKey({
    key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(data.directoryPublicKeyHex, 'hex')]),
    format: 'der',
    type: 'spki',
  });
  const fields = Buffer.alloc(16);
  fields.writeBigUInt64LE(BigInt(data.treeHead.epoch));
  fields.writeBigUInt64LE(BigInt(data.treeHead.size), 8);
  const root = Buffer.from(data.treeHead.rootHex, 'hex');
  const message = Buffer.concat([Buffer.from('key-mirror/sth/v1'), fields, root]);
  expect(message.toString('hex')).toBe(data.treeHead.signedMessageHex);
  expect(verify(null, message, publicKey, Buffer.from(data.treeHead.signatureHex, 'hex'))).toBe(true);

  expect(data.verifiedProofs.map((proof: { leafIndex: number }) => proof.leafIndex)).toEqual([0, 1]);
  const leafHashes = data.verifiedProofs.map((row: { leafHex: string }) => {
    const leaf = Buffer.from(row.leafHex, 'hex');
    expect(leaf.length).toBe(44);
    expect(leaf.subarray(0, 4)).toEqual(Buffer.from([98, 111, 98, 0]));
    return createHash('sha256').update(Buffer.from([0])).update(leaf).digest();
  });
  expect(createHash('sha256').update(Buffer.from([1])).update(leafHashes[0]).update(leafHashes[1]).digest()).toEqual(root);
  expect(data.verifiedProofs[0].proofHex).toEqual([leafHashes[1].toString('hex')]);
  expect(data.verifiedProofs[1].proofHex).toEqual([leafHashes[0].toString('hex')]);
  expect(Object.keys(data)).toEqual(['format', 'directoryPublicKeyHex', 'treeHead', 'suppliedBindingCount', 'verifiedProofs']);

  await panel.getByRole('button', { name: 'Audit with one proof unavailable' }).press('Enter');
  await expect(panel.getByRole('status')).toContainText('AUDIT INCONCLUSIVE');
  await expect(evidence).toHaveCount(0);
  const partialEvidence = panel.getByRole('link', { name: 'Download verified evidence for 1 of 2 bindings' });
  await expect(partialEvidence).toHaveAccessibleDescription(/trusted directory key.*authorization, freshness, and completeness require separate evidence/);
  const href = await partialEvidence.getAttribute('href');
  const partial = JSON.parse(decodeURIComponent(href!.split(',')[1]));
  expect(partial.suppliedBindingCount).toBe(2);
  expect(partial.verifiedProofs.map((proof: { leafIndex: number }) => proof.leafIndex)).toEqual([0]);
  expect(partial.directoryPublicKeyHex).not.toBe(data.directoryPublicKeyHex);
  const scan = await new AxeBuilder({ page }).include('[aria-labelledby="monitor-h"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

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
