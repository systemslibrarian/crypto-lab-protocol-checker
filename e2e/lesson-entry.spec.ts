import { expect, test } from '@playwright/test';

// The static entry link works before the protocol workbench loads.
test.use({ javaScriptEnabled: false });

for (const width of [390, 1280]) {
  test(`skip link focuses the lesson entry at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 844 });
    await page.goto('.');

    const skipLink = page.getByRole('link', { name: 'Skip to content', exact: true });
    await expect(skipLink).toHaveCount(1);
    await page.keyboard.press('Tab');
    await expect(skipLink).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(/#app$/);
    await expect(page.locator('#app')).toBeFocused();
  });
}
