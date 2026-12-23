/// <reference types="vitest" />
import { defineConfig } from 'vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'protocol-checker-python-kit.zip', prefix: 'protocol-checker-python-kit' }),
  ],
  // Vite must transform the workbook package's Python ?raw imports in dev.
  optimizeDeps: { exclude: ['crypto-lab-hidden-bit'] },
  base: '/crypto-lab-protocol-checker/',
  build: { target: 'es2022' },
  test: {
    include: ['src/**/*.test.ts'],
    environment: 'node',
  },
});
