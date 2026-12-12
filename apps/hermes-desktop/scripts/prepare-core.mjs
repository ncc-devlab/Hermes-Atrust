import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const host = execFileSync('rustc', ['-vV'], { encoding: 'utf8' }).match(/^host: (.+)$/m)[1];
execFileSync('cargo', ['build', '--release', '--locked', '-p', 'hermes-core'], { cwd: root, stdio: 'inherit' });
const suffix = process.platform === 'win32' ? '.exe' : '';
const destination = fileURLToPath(new URL('../src-tauri/binaries/', import.meta.url));
mkdirSync(destination, { recursive: true });
copyFileSync(path.join(root, 'target/release', `hermes-core${suffix}`), path.join(destination, `hermes-core-${host}${suffix}`));
