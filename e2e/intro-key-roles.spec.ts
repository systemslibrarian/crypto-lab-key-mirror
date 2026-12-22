import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the introduction separates the recipient key roles from identity verification', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('.');
  await expect(page.locator('meta[name="description"]')).toHaveAttribute(
    'content', /helps detect conflicting public-key directory views/,
  );
  await expect(page.locator('.cl-hero-desc')).toContainText('A simulated directory');
  await expect(page.locator('.cl-hero-desc')).toContainText('compare signed evidence');
  const intro = page.getByRole('region', { name: 'What is key transparency?' });
  await expect(intro.getByText(/uses that public key to prepare an encrypted message/i)).toBeVisible();
  await expect(intro.getByText(/holder of the matching private key/i)).toBeVisible();
  await expect(intro.getByText(/separate evidence that the public key belongs to your friend/i)).toBeVisible();
  await expect(intro).toContainText('Your phone already encrypts messages in this example.');
  await expect(intro).toContainText('Key transparency adds verifiable evidence about the contact’s public key in the directory.');
  await expect(intro).toContainText('The log uses SHA-256 for its Merkle proofs and Ed25519 for signatures.');
  await expect(intro).toContainText('a separate proof for a verifiable random function');
  const scan = await new AxeBuilder({ page }).include('[aria-labelledby="intro-h"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
