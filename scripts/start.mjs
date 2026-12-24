// Lance la version de développement.
import { spawn } from 'node:child_process';
import electron from 'electron';

// Ubuntu bloque le bac à sable de Chromium pour les programmes non installés.
// Ailleurs, il reste actif.
const args = process.platform === 'linux' ? ['--no-sandbox', '.'] : ['.'];
spawn(electron, args, { stdio: 'inherit' }).on('exit', (code) => process.exit(code ?? 1));
