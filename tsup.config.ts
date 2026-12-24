import { defineConfig } from 'tsup';

export default defineConfig({
  entry: ['src/cli.tsx', 'src/index.ts'],
  format: ['esm'],
  target: 'node22',
  platform: 'node',
  clean: true,
});
