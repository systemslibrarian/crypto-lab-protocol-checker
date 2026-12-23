import { test, expect, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

async function openWithSyntheticResult(page: Page, boundHit = true) {
  // Use the production UI modules with a result-only fixture. There is no
  // search engine in this browser case and no protocol trace is generated.
  await page.route('**/src/symbolic/search.ts*', route => route.fulfill({
    contentType: 'text/javascript',
    body: `export const runSearch = proto => ({
      found: false, boundHit: ${boundHit}, statesExplored: 1, bound: 1,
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
}

test('repair conclusion limits an exhausted result to the selected model and goal', async ({ page }) => {
  await page.route('**/src/symbolic/explain.ts*', route => route.fulfill({
    contentType: 'text/javascript',
    body: `export const explainRepair = () => ({
      pivotActor: 'Reader', pivotPattern: 'sample', honestReply: 'sample',
      goalUnobtainable: true, goalText: 'classroom token',
    });`,
  }));
  await openWithSyntheticResult(page, false);
  const toggle = page.locator('#fix-toggle');
  await toggle.press('Space');
  await expect(page.locator('.repair-card')).toHaveCount(0);
  await page.locator('#run-btn').press('Enter');
  await expect(page.locator('.repair-conclusion')).toHaveText(
    'The search exhausted this finite model without a witness for the selected secrecy goal.',
  );
  const { violations } = await new AxeBuilder({ page }).include('.repair-card')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
  await toggle.press('Space');
  await expect(page.locator('.repair-card')).toHaveCount(0);
  await expect(toggle).toBeFocused();
});

test('idle and capped evidence stay distinct from a completed verdict', async ({ page }) => {
  await openWithSyntheticResult(page);
  await expect(page.locator('.cl-hero-desc')).toContainText('stop at the state cap with cases still unexplored');
  await expect(page.locator('.cl-hero-why-text')).toContainText('published the flaw in Needham–Schroeder in 1995');
  await expect(page.locator('.cl-hero-why-text')).toContainText('1996 follow-up used FDR');
  const verdict = page.locator('#lab-body .indicator--idle');
  await expect(verdict).toContainText('Not run yet');
  await expect(verdict).toContainText('Secrecy result');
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
  const status = page.locator('#search-announcement');
  await expect(status).toHaveAttribute('role', 'status');
  await expect(status).toContainText('Inconclusive. Unexplored states remain after reaching the cap.');

  await expect(page.locator('#lab-body .indicator--ok, .repair-card')).toHaveCount(0);
  const { violations } = await new AxeBuilder({ page })
    .include('#lab-body .verdicts')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(violations).toEqual([]);
});

test('changing a preset or repair cancels an abandoned animation before it redraws idle evidence', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'no-preference' });
  await page.clock.install();
  await openWithSyntheticResult(page);

  const status = page.locator('#search-status');
  const toggle = page.locator('#fix-toggle');
  const select = page.locator('#proto-select');
  for (const retire of [() => toggle.press('Space'), () => select.selectOption('dh')]) {
    await page.locator('#run-btn').press('Enter');
    await retire();
    await expect(status).toContainText('Idle.');
    const element = await status.elementHandle();
    await page.clock.fastForward(1000);
    expect(await element!.evaluate(node => node.isConnected)).toBe(true);
    await expect(page.locator('#lab-body .indicator--idle')).toContainText('Not run yet');
  }
});

test('the scope statement and open explanation survive an ordinary verdict reveal', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'no-preference' });
  await page.clock.install();
  await openWithSyntheticResult(page);

  const explanation = page.locator('#lab-body .expert');
  const summary = explanation.locator('summary');
  await summary.press('Enter');
  await expect(explanation).toHaveAttribute('open', '');

  await page.locator('#run-btn').press('Enter');
  await summary.focus();
  await page.clock.fastForward(1000);
  await expect(explanation).toHaveAttribute('open', '');
  await expect(summary).toBeFocused();

  await expect(page.locator('.honesty')).toContainText('Diffie–Hellman equality');
  await expect(page.getByText('Peer authentication is a separate property', { exact: false })).toBeVisible();

  const { violations } = await new AxeBuilder({ page }).include('.honesty').include('.expert')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});

test('a result without a trace still lists the selected model’s starting facts', async ({ page }) => {
  await openWithSyntheticResult(page);
  const select = page.locator('#proto-select');
  const run = page.locator('#run-btn');
  const knowledge = page.locator('.knowledge');
  await run.press('Enter');
  await expect(knowledge.locator('li')).toHaveCount(7);
  await expect(knowledge.locator('.term').getByText('skM', { exact: true })).toBeVisible();
  await expect(knowledge.locator('.goal-hit')).toHaveCount(0);

  await select.selectOption('dh');
  await expect(knowledge).toHaveCount(0);
  await page.locator('#fix-toggle').press('Space');
  await run.press('Enter');
  await expect(knowledge.locator('li')).toHaveCount(9);
  await expect(knowledge.locator('.term').getByText('m', { exact: true })).toBeVisible();
  await expect(knowledge.locator('.term').getByText('g^m', { exact: true })).toBeVisible();
  await expect(knowledge.locator('.goal-hit')).toHaveCount(0);
  await expect(page.locator('#search-announcement')).toContainText('Inconclusive');
  const { violations } = await new AxeBuilder({ page }).include('.workbench')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});
