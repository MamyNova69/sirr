// Particularités de Windows.
import fs from 'node:fs/promises';

const BUSY = new Set(['EPERM', 'EACCES', 'EBUSY']);
const DELAYS = [20, 50, 100, 200, 400, 800];

/**
 * Remplace target par tmp. Un antivirus, l'indexation ou OneDrive peuvent bloquer
 * un fichier un court instant après son écriture : on réessaie pendant 1,5 s.
 */
export async function replaceFile(tmp, target, rename = fs.rename) {
  for (let attempt = 0; ; attempt++) {
    try {
      return await rename(tmp, target);
    } catch (e) {
      if (!BUSY.has(e.code) || attempt === DELAYS.length) throw e;
      await new Promise((resolve) => setTimeout(resolve, DELAYS[attempt]));
    }
  }
}

/** Noms réservés (CON, NUL, COM1...) : Windows les prend pour des périphériques. */
export const windowsName = (name) =>
  /^(con|prn|aux|nul|conin\$|conout\$|(com|lpt)[0-9¹²³])\s*(\.|$)/i.test(name) ? `_${name}` : name;
