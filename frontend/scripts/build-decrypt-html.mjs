import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');

execFileSync(
  process.execPath,
  [path.join(root, 'node_modules/vite/bin/vite.js'), 'build', '--config', 'vite.decrypt.config.ts'],
  { cwd: root, stdio: 'inherit' },
);

const jsPath = path.join(root, 'dist-kit-tmp/decrypt-kit.iife.js');
const templatePath = path.join(root, 'src/decrypt-kit/template.html');
const outDir = path.join(root, 'dist/_kit');
const outPath = path.join(outDir, 'decrypt.html');

const jsBundle = fs.readFileSync(jsPath, 'utf8').replaceAll('</script', '<\\/script');
const template = fs.readFileSync(templatePath, 'utf8');
if (!template.includes('/*__LASCITO_DECRYPT_BUNDLE__*/')) {
  throw new Error('Missing bundle placeholder in decrypt-kit template.html');
}

const finalHtml = template.replace('/*__LASCITO_DECRYPT_BUNDLE__*/', () => jsBundle);
fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(outPath, finalHtml, 'utf8');
fs.rmSync(path.join(root, 'dist-kit-tmp'), { recursive: true, force: true });

console.log(`Built standalone offline ${path.relative(root, outPath)} (${(Buffer.byteLength(finalHtml) / 1024).toFixed(1)} KiB)`);
