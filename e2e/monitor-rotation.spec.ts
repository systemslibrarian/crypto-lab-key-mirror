import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('authorized rotation recognizes both keys in a separate verified history', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('.');
  const panel = page.getByRole('region', { name: /Monitoring/ });
  const audit = panel.getByRole('button', { name: 'Bob: audit my own key history' });
  const rotation = panel.getByRole('button', { name: 'Audit an authorized rotation' });

  await audit.click();
  await expect(panel.getByRole('listitem')).toHaveCount(1);
  await rotation.press('Enter');
  await expect(rotation).toBeFocused();
  await expect(panel).toContainText('The independent authorization record lists the retired and current key');
  await expect(panel.getByRole('listitem')).toHaveCount(2);
  await expect(panel.getByRole('listitem').nth(0)).toContainText('recognized retired key');
  await expect(panel.getByRole('listitem').nth(1)).toContainText('recognized current key');
  for (const row of await panel.getByRole('listitem').all()) {
    await expect(row).toContainText('publication established');
  }
  await expect(panel).toContainText('All checked bindings in this view have recognized keys');
  const scan = await new AxeBuilder({ page }).include('[aria-labelledby="monitor-h"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await audit.click();
  await expect(panel.getByRole('listitem')).toHaveCount(1);
  await expect(panel).not.toContainText('recognized retired key');
});
