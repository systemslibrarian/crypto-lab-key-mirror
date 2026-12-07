import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('the label proof uses the entered username and leaves empty input unproved', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('.');
  const panel = page.locator('section[aria-labelledby="vrf-h"]');
  const name = panel.getByLabel('Username');
  const derive = panel.getByRole('button', { name: 'Derive private label' });
  const values = panel.locator('.kv dd code');
  await expect(panel).toContainText('an authorized lookup may reveal how many versions a label has had and roughly when it last changed');

  await derive.click();
  const defaultLabel = await values.nth(2).textContent();
  await expect(panel.locator('.label-mine')).toHaveCount(1);

  await name.fill(' bob ');
  await expect(values).toHaveCount(0);
  await derive.click();
  expect(await values.nth(0).textContent()).toBe(' bob ');
  expect(await values.nth(2).textContent()).not.toBe(defaultLabel);
  await expect(panel.locator('.label-list li')).toHaveCount(22);
  await expect(panel.locator('.label-mine')).toHaveCount(0);

  await name.fill('');
  await derive.click();
  await expect(panel.getByText('Enter a username before deriving a label.')).toBeVisible();
  await expect(values).toHaveCount(0);
  await expect(panel.getByRole('button', { name: 'Flip a byte in the proof' })).toBeDisabled();

  const { violations } = await new AxeBuilder({ page })
    .include('section[aria-labelledby="vrf-h"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(violations).toEqual([]);
});
