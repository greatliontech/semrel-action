import * as esbuild from 'esbuild';

await esbuild.build({
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node22',
  sourcemap: false,
  logLevel: 'info',
  entryPoints: ['src/main.ts'],
  outfile: 'dist/index.js',
});
