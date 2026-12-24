// Fichiers des pièces jointes. L'interface ne manipule que des numéros : les chemins
// viennent soit d'une boîte de dialogue, soit du dossier voisin du coffre.
import fs from 'node:fs';
import path from 'node:path';
import { t } from '../dist/core.mjs';
import { replaceFile } from './windows.js';

const STORED = /^[0-9a-f]{32}\.sirr$/;
const MAX_READ = 1024 * 1024 + 16;

const sources = new Map();
const sinks = new Map();
let next = 1;

export const folderOf = (vaultPath) => `${vaultPath.replace(/\.kdbx$/i, '')}-fichiers`;

export function storedPath(vaultPath, name) {
  if (!STORED.test(name)) throw new Error(t('Nom de fichier invalide.'));
  return path.join(folderOf(vaultPath), name);
}

export async function readAt(handle, position, length) {
  const buffer = new Uint8Array(length);
  let done = 0;
  while (done < length) {
    const { bytesRead } = await handle.read(buffer, done, length - done, position + done);
    if (!bytesRead) break;
    done += bytesRead;
  }
  return done === length ? buffer : buffer.slice(0, done);
}

export async function openStored(file) {
  try {
    return await fs.promises.open(file, 'r');
  } catch (e) {
    if (e.code === 'ENOENT') throw new Error(t('Fichier introuvable : {0}', file));
    throw e;
  }
}

export async function openSource(file) {
  const handle = await openStored(file);
  const stat = await handle.stat();
  if (!stat.isFile()) {
    await handle.close();
    throw new Error(t('Ce n’est pas un fichier ordinaire.'));
  }
  const id = next++;
  sources.set(id, handle);
  return { id, name: path.basename(file), size: stat.size };
}

export async function readSource(id, position, length) {
  if (!sources.has(id) || !(length > 0 && length <= MAX_READ)) throw new Error(t('Lecture invalide.'));
  return readAt(sources.get(id), position, length);
}

export async function closeSource(id) {
  const handle = sources.get(id);
  sources.delete(id);
  await handle?.close();
}

/** Écrit dans un fichier temporaire, qui ne prend son vrai nom qu'à la fin. */
export async function openSink(target, mode) {
  await fs.promises.mkdir(path.dirname(target), { recursive: true, mode: 0o700 });
  const id = next++;
  const tmp = path.join(path.dirname(target), `.${process.pid}-${id}.sirr-tmp`);
  sinks.set(id, { handle: await fs.promises.open(tmp, 'wx', mode), tmp, target });
  return id;
}

export async function writeSink(id, bytes) {
  if (!sinks.has(id)) throw new Error(t('Écriture invalide.'));
  await sinks.get(id).handle.writeFile(bytes);
}

export async function closeSink(id, keep) {
  const sink = sinks.get(id);
  if (!sink) return;
  sinks.delete(id);
  try {
    if (keep) await sink.handle.sync();
    await sink.handle.close();
    if (keep) await replaceFile(sink.tmp, sink.target);
  } finally {
    fs.rmSync(sink.tmp, { force: true });
  }
}

/** Fermeture ou verrouillage : ne laisser aucun fichier partiel. */
export function releaseAll() {
  for (const { handle, tmp } of sinks.values()) {
    fs.rmSync(tmp, { force: true });
    handle.close().catch(() => {});
  }
  for (const handle of sources.values()) handle.close().catch(() => {});
  sinks.clear();
  sources.clear();
}
