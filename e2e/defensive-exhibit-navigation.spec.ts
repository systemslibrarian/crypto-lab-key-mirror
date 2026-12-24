import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

for (const rootSize of [16, 32]) {
  test(`defensive exhibit shortcuts focus the heading at ${rootSize}px text`, async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('./');
    await expect(page.locator('#monitor-h')).toBeVisible();
    await page.evaluate(size => document.documentElement.style.fontSize = `${size}px`, rootSize);
    const navigation = page.getByRole('navigation', { name: 'Exhibits' });
    for (const id of ['ladder-h', 'stepper-h', 'vrf-h', 'monitor-h']) {
      const jump = navigation.locator(`a[href="#${id}"]`);
      await jump.focus();
      await jump.press('Enter');
      await expect(page).toHaveURL(new RegExp(`#${id}$`));
      await expect(page.locator(`#${id}`)).toBeFocused({ timeout: 1500 });
      await expect(jump).toHaveAttribute('aria-current', 'true');
      await page.goBack();
      await expect(page).toHaveURL(/\/$/);
    }
    const monitor = navigation.locator('a[href="#monitor-h"]');
    await monitor.press('Enter');
    await page.keyboard.press('Tab');
    await expect(page.getByRole('region', { name: /Monitoring/ }).getByRole('link').first()).toBeFocused();
    const scan = await new AxeBuilder({ page }).include('.exhibit-strip').include('[aria-labelledby="monitor-h"]')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    expect(scan.violations).toEqual([]);
  });
}

test('the current exhibit follows the styled landing position at 32px text', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('./');
  await expect(page.locator('#monitor-h')).toBeVisible();
  await page.evaluate(() => document.documentElement.style.fontSize = '32px');
  const jump = page.getByRole('navigation', { name: 'Exhibits' }).locator('a[href="#stepper-h"]');
  await jump.press('Enter');
  await expect(page).toHaveURL(/#stepper-h$/);
  await expect(jump).toHaveAttribute('aria-current', 'true', { timeout: 1800 });
});
