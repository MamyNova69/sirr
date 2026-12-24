import { build } from 'esbuild';
import { cp, mkdir, rm } from 'node:fs/promises';

await rm('dist', { recursive: true, force: true });
await mkdir('dist');
await build({
  entryPoints: ['src/ui/app.js'],
  bundle: true,
  platform: 'browser',
  format: 'iife',
  target: 'chrome120',
  // Solutions de repli de kdbxweb pour Node, inutiles dans un navigateur.
  alias: { crypto: './src/core/empty.cjs', '@xmldom/xmldom': './src/core/empty.cjs' },
  outfile: 'dist/app.js',
});
// Lecture des pièces jointes et traductions, pour le processus principal d'Electron.
await build({
  entryPoints: ['src/core/desktop.js'],
  bundle: true,
  platform: 'node',
  format: 'esm',
  outfile: 'dist/core.mjs',
});
await cp('src/ui/index.html', 'dist/index.html');
await cp('src/ui/style.css', 'dist/style.css');
