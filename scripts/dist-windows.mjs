// Fabrique l'installateur et la version portable pour Windows, depuis Windows ou Linux.
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);

if (process.platform !== 'win32') {
  // electron-builder lance normalement une ébauche d'installateur dans Wine, juste pour
  // qu'elle écrive le programme de désinstallation. Son propre lecteur (utilisé sous
  // macOS) sait l'extraire directement : on l'appelle à la place.
  const builder = path.dirname(require.resolve('app-builder-lib/package.json'));
  const { WineVmManager } = require(path.join(builder, 'out/vm/WineVm.js'));
  const { UninstallerReader } = require(path.join(builder, 'out/targets/nsis/nsisUtil.js'));
  WineVmManager.prototype.exec = async (installer) => {
    const file = path.join(path.dirname(installer), `${path.basename(installer, 'exe')}__uninstaller.exe`);
    await UninstallerReader.exec(installer, file);
    return '';
  };
}

const { build, Platform, Arch } = require('electron-builder');
const files = await build({ targets: Platform.WINDOWS.createTarget(null, Arch.x64) });
console.log(files.join('\n'));
