import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('idle and capped evidence stay distinct from a completed verdict', async ({ page }) => {
  // Use the production UI modules with a result-only fixture. There is no
  // search engine in this browser case and no protocol trace is generated.
  await page.route('**/src/symbolic/search.ts*', route => route.fulfill({
    contentType: 'text/javascript',
    body: `export const runSearch = proto => ({
      found: false, boundHit: true, statesExplored: 1, bound: 1,
      injectionsTried: 0, searchDepth: 0, trace: [], goal: proto.goal,
    });`,
  }));
  await page.route('**/crypto-lab-protocol-checker/', route => route.fulfill({
    contentType: 'text/html',
    body: `<!doctype html><html lang="en"><meta charset="utf-8"><title>Presentation test</title>
      <div id="app"></div><script type="module">
      import './src/style.css';
      import { mountApp } from './src/ui.ts';
      mountApp(document.querySelector('#app'));
      </script></html>`,
  }));
  await page.goto('.');
  const verdict = page.locator('#lab-body .indicator--idle');
  await expect(verdict).toContainText('Not run yet');
  await expect(page.locator('.indicator--crypto')).toContainText('Perfect cryptography assumed');
  await expect(page.locator('.lib-card .verdict-chip.secure')).toHaveCount(0);
  await expect(page.getByText('Inconclusive — state cap reached', { exact: true })).toHaveCount(4);
  const toggle = page.locator('#fix-toggle');
  await toggle.press('Space');
  await expect(toggle).toBeChecked();
  await expect(toggle).toBeFocused();
  await page.locator('#run-btn').click();
  await expect(verdict).toContainText('Inconclusive — state cap reached');
  await expect(verdict).toContainText('Unexplored states remain');
  await expect(page.locator('#lab-body .indicator--ok, .repair-card')).toHaveCount(0);
  const { violations } = await new AxeBuilder({ page })
    .include('#lab-body .verdicts')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(violations).toEqual([]);
});
