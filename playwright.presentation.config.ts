import { defineConfig } from '@playwright/test';

const baseURL = 'http://localhost:4318/crypto-lab-protocol-checker/';
export default defineConfig({
  testDir: './checks',
  use: { baseURL, colorScheme: 'dark', reducedMotion: 'reduce' },
  webServer: {
    command: 'npm run dev -- --port 4318 --strictPort',
    url: baseURL,
    timeout: 30_000,
  },
});
