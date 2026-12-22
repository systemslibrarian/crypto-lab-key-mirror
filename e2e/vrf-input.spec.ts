import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { bytesToHex, hexToBytes } from '../src/core/bytes';
import { vrfVerify } from '../src/vrf/ecvrf';

test('the label proof uses the entered username and leaves empty input unproved', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('.');
  const panel = page.locator('section[aria-labelledby="vrf-h"]');
  const name = panel.getByLabel('Username');
  const derive = panel.getByRole('button', { name: 'Derive private label' });
  const values = panel.locator('.kv dd code');
  const resultKey = panel.locator('#vrf-result-public-key');
  const inputBytes = panel.locator('#vrf-result-input-bytes');
  await expect(panel).toContainText('an authorized lookup may reveal how many versions a label has had and roughly when it last changed');
  await expect(panel).toContainText('A disclosed proof and its public verification key can expose a guessable username');
  await expect(panel.getByRole('link', { name: 'RFC 9381 §7.6' })).toHaveAttribute('href', 'https://www.rfc-editor.org/rfc/rfc9381.html#section-7.6');

  await derive.click();
  const defaultLabel = await values.nth(2).textContent();
  const publicKey = await resultKey.textContent();
  expect(publicKey).toMatch(/^[0-9a-f]{64}$/);
  expect(defaultLabel).toMatch(/^[0-9a-f]{128}$/);
  await expect(values.nth(3)).toHaveText(/^[0-9a-f]{160}$/);
  await expect(values.nth(1)).toHaveText(String(parseInt(defaultLabel!.slice(0, 6), 16)));
  await expect(inputBytes).toHaveText('626f62');
  await expect(panel.locator('.label-mine')).toHaveCount(1);

  await name.fill(' bob ');
  await expect(values).toHaveCount(0);
  await derive.click();
  expect(await values.nth(0).textContent()).toBe(' bob ');
  expect(await values.nth(2).textContent()).not.toBe(defaultLabel);
  await expect(resultKey).toHaveText(publicKey!);
  await expect(inputBytes).toHaveText('20626f6220');
  await expect(panel.locator('.label-list li')).toHaveCount(22);
  await expect(panel.locator('.label-mine')).toHaveCount(0);

  await name.fill(' démo ');
  await derive.press('Enter');
  await expect(inputBytes).toHaveText('2064c3a96d6f20');
  await expect(resultKey).toHaveText(publicKey!);
  const verified = vrfVerify(
    hexToBytes(publicKey!),
    hexToBytes((await inputBytes.textContent())!),
    hexToBytes((await values.nth(3).textContent())!),
  );
  expect(verified.valid).toBe(true);
  await expect(values.nth(2)).toHaveText(bytesToHex(verified.beta!));

  await name.fill('');
  await derive.press('Enter');
  await expect(panel.getByText('Enter a username before deriving a label.')).toBeVisible();
  await expect(name).toBeFocused();
  await expect(name).toHaveAttribute('aria-invalid', 'true');
  await expect(name).toHaveAccessibleDescription('Enter a username before deriving a label.');
  await expect(values).toHaveCount(0);
  await expect(panel.getByRole('button', { name: 'Flip a byte in the proof' })).toBeDisabled();

  await name.fill('bob');
  await expect(name).not.toHaveAttribute('aria-invalid');
  await expect(name).not.toHaveAttribute('aria-describedby');
  await expect(values).toHaveCount(0);
  await derive.press('Enter');
  await expect(values.nth(2)).toHaveText(defaultLabel!);
  await expect(panel.getByText('Enter a username before deriving a label.')).toHaveCount(0);

  const { violations } = await new AxeBuilder({ page })
    .include('section[aria-labelledby="vrf-h"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(violations).toEqual([]);
});

test('the rejected proof result leaves keyboard focus in the exhibit', async ({ page }) => {
  await page.goto('.');
  const panel = page.locator('section[aria-labelledby="vrf-h"]');
  const derive = panel.getByRole('button', { name: 'Derive private label' });
  const tamper = panel.getByRole('button', { name: 'Flip a byte in the proof' });
  await derive.press('Enter');
  await tamper.press('Enter');
  await expect(panel.getByText('REJECTED — the modified proof failed verification')).toBeVisible();
  await expect(tamper).toBeDisabled();
  await expect(derive).toBeFocused();
  await derive.press('Enter');
  await expect(tamper).toBeEnabled();
  await expect(panel.getByText('REJECTED — the modified proof failed verification')).toHaveCount(0);
  const { violations } = await new AxeBuilder({ page }).include('section[aria-labelledby="vrf-h"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});
