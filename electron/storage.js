// Lecture et écriture du fichier coffre.
import fs from 'node:fs/promises';
import path from 'node:path';
import { replaceFile } from './windows.js';

const signature = async (file) => {
  try {
    const { mtimeMs, size, ino } = await fs.stat(file);
    return `${mtimeMs}:${size}:${ino}`;
  } catch (e) {
    if (e.code === 'ENOENT') return null;
    throw e;
  }
};

export class VaultFile {
  #known = null;

  constructor(file) {
    this.path = file;
  }

  async read() {
    this.#known = await signature(this.path);
    return fs.readFile(this.path);
  }

  /**
   * Écriture atomique : le coffre est toujours soit l'ancien, soit le nouveau.
   * Si un autre programme a modifié le fichier, renvoie 'conflict' ; avec
   * force, sa version est conservée dans <fichier>.bak avant d'être remplacée.
   */
  async write(bytes, force = false) {
    const current = await signature(this.path);
    if (current !== null && current !== this.#known) {
      if (!force) return 'conflict';
      await fs.copyFile(this.path, `${this.path}.bak`);
    }
    // Suivre un éventuel lien symbolique plutôt que de le remplacer.
    const target = current === null ? this.path : await fs.realpath(this.path);
    const tmp = path.join(path.dirname(target), `.${path.basename(target)}.${process.pid}.tmp`);
    try {
      const handle = await fs.open(tmp, 'w', 0o600);
      try {
        await handle.writeFile(bytes);
        await handle.sync();
      } finally {
        await handle.close();
      }
      await replaceFile(tmp, target);
    } catch (e) {
      await fs.rm(tmp, { force: true });
      throw e;
    }
    this.#known = await signature(this.path);
    return 'ok';
  }
}
