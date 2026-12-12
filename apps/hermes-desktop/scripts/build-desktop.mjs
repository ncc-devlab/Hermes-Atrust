import './prepare-core.mjs';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const cli = fileURLToPath(new URL('../node_modules/@tauri-apps/cli/tauri.js', import.meta.url));
const cwd = fileURLToPath(new URL('../', import.meta.url));
const bundles = process.platform === 'linux' ? 'deb,rpm' : process.platform === 'win32' ? 'nsis' : 'dmg';
execFileSync(process.execPath, [cli, 'build', '--config', 'src-tauri/tauri.bundle.conf.json', '--bundles', bundles], { cwd, stdio: 'inherit' });
