// Assemble l'application Linux sans electron-builder ni Internet (paquet Ubuntu).
// node scripts/assemble-linux.mjs <dossier d'Electron> <destination>
import { chmod, cp, mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import asar from '@electron/asar';
import fuses from '@electron/fuses';

const [electron, out] = process.argv.slice(2);
if (!electron || !out) throw new Error('usage : assemble-linux.mjs <electron> <destination>');
const pkg = JSON.parse(await readFile('package.json', 'utf8'));
const stage = `${out}.asar-src`;

await rm(out, { recursive: true, force: true });
await rm(stage, { recursive: true, force: true });
await cp(electron, out, { recursive: true });
await rm(path.join(out, 'resources/default_app.asar'), { force: true });
await rename(path.join(out, 'electron'), path.join(out, 'sirr'));
await chmod(path.join(out, 'chrome-sandbox'), 0o755);

await mkdir(stage, { recursive: true });
for (const item of ['electron', 'dist', 'LICENSE']) await cp(item, path.join(stage, item), { recursive: true });
const { name, productName, version, description, license, type, main, desktopName } = pkg;
await writeFile(
  path.join(stage, 'package.json'),
  JSON.stringify({ name, productName, version, description, license, type, main, desktopName }, null, 2),
);
await asar.createPackage(stage, path.join(out, 'resources/app.asar'));
await rm(stage, { recursive: true });

// Mêmes verrous que build.electronFuses, utilisé pour les autres paquets.
const { FuseV1Options: F, FuseVersion, flipFuses } = fuses;
const f = pkg.build.electronFuses;
await flipFuses(path.join(out, 'sirr'), {
  version: FuseVersion.V1,
  [F.RunAsNode]: f.runAsNode,
  [F.EnableNodeOptionsEnvironmentVariable]: f.enableNodeOptionsEnvironmentVariable,
  [F.EnableNodeCliInspectArguments]: f.enableNodeCliInspectArguments,
  [F.OnlyLoadAppFromAsar]: f.onlyLoadAppFromAsar,
});
