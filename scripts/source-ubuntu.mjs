// Prépare le paquet source pour Launchpad, dans release/ubuntu.
// Launchpad compile sans Internet : Electron et les bibliothèques sont joints dans
// une seconde archive (dossier vendor/). Le code est pris dans le dernier commit.
// DEBSIGN_KEYID=<empreinte> DEBEMAIL=<adresse du compte Launchpad> npm run dist:ubuntu
// DEBEMAIL remplace, dans le paquet seulement, l'adresse anonyme gardée dans git.
import { execFileSync } from 'node:child_process';
import { cp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';

const run = (cmd, args, cwd = '.') =>
  execFileSync(cmd, args, { cwd, stdio: 'inherit', env: { ...process.env, XZ_OPT: '-6 -T4' } });
const { version } = JSON.parse(await readFile('package.json', 'utf8'));
const { packages } = JSON.parse(await readFile('package-lock.json', 'utf8'));
const out = path.resolve('release/ubuntu');
const src = path.join(out, `sirr-${version}`);
const vendor = path.join(out, 'vendor');

if (execFileSync('git', ['status', '--porcelain'], { encoding: 'utf8' })) {
  throw new Error('Des modifications ne sont pas enregistrées dans git.');
}
await rm(out, { recursive: true, force: true });
await mkdir(vendor, { recursive: true });

// Bibliothèques nécessaires à la compilation, avec leurs dépendances.
const wanted = new Set();
const add = (name, from = '') => {
  for (let base = from; ; base = base.slice(0, Math.max(0, base.lastIndexOf('/node_modules/')))) {
    const key = `${base ? `${base}/` : ''}node_modules/${name}`;
    if (packages[key]) {
      if (wanted.has(key)) return;
      wanted.add(key);
      for (const dep of Object.keys(packages[key].dependencies ?? {})) add(dep, key);
      return;
    }
    if (!base) throw new Error(`Dépendance introuvable : ${name}`);
  }
};
['esbuild', '@esbuild/linux-x64', 'kdbxweb', 'hash-wasm', '@electron/asar', '@electron/fuses'].forEach((n) => add(n));
for (const key of wanted) {
  await cp(key, path.join(vendor, key), {
    recursive: true,
    // Les dépendances imbriquées sont copiées séparément, seulement si elles servent.
    filter: (file) => !path.relative(key, file).split(path.sep).includes('node_modules'),
  });
}
await cp('node_modules/electron/dist', path.join(vendor, 'electron'), { recursive: true });

const owner = ['--sort=name', '--owner=0', '--group=0', '--numeric-owner'];
run('git', ['archive', `--prefix=sirr-${version}/`, '-o', path.join(out, 'code.tar'), 'HEAD']);
run('tar', ['xf', 'code.tar'], out);
run('tar', [...owner, `--exclude=sirr-${version}/debian`, '-cJf', `sirr_${version}.orig.tar.xz`, `sirr-${version}`], out);
run('tar', [...owner, '-cJf', `sirr_${version}.orig-vendor.tar.xz`, 'vendor'], out);
run('mv', [vendor, src]);
const email = process.env.DEBEMAIL;
if (email) {
  for (const name of ['control', 'changelog']) {
    const file = path.join(src, 'debian', name);
    const text = await readFile(file, 'utf8');
    await writeFile(file, text.replace(/<[^<>\s]+@users\.noreply\.github\.com>/g, () => `<${email}>`));
  }
}
const key = process.env.DEBSIGN_KEYID;
run('dpkg-buildpackage', ['-S', '-sa', '-d', '-nc', ...(key ? [`-k${key}`] : ['-us', '-uc'])], src);
await rm(path.join(out, 'code.tar'));
await rm(src, { recursive: true });
