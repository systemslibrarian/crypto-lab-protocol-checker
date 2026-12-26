import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the preset library scopes completed secrecy findings to the finite model', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  const library = page.locator('#library-grid');
  const signed = library.locator('.lib-card').filter({ has: page.getByRole('heading', { name: 'Signed Diffie-Hellman', exact: true }) });
  await expect(signed.getByText('No secrecy witness in this finite model', { exact: false })).toBeVisible();
  await expect(page.getByText('Not run yet', { exact: true })).toBeVisible();
  const scan = await new AxeBuilder({ page }).include('#library-grid')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
