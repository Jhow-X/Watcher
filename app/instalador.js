'use strict';
// Gera o instalador de um clique (dist/Vigia-Setup-x.y.z.exe) com o Inno Setup 6, a partir do app
// já empacotado por "npm run build". Uso: npm run instalador
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const RAIZ = path.resolve(__dirname, '..');
const versao = require('./package.json').version;

const candidatos = [
  process.env.ISCC,
  path.join(process.env.LOCALAPPDATA || '', 'Programs', 'Inno Setup 6', 'ISCC.exe'),
  path.join(process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)', 'Inno Setup 6', 'ISCC.exe'),
  path.join(process.env.ProgramFiles || 'C:\\Program Files', 'Inno Setup 6', 'ISCC.exe'),
].filter(Boolean);
const iscc = candidatos.find((c) => fs.existsSync(c));
if (!iscc) {
  console.error('Não achei o Inno Setup 6. Instale com: winget install --id JRSoftware.InnoSetup -e');
  process.exit(1);
}
if (!fs.existsSync(path.join(RAIZ, 'dist', 'Vigia-win32-x64', 'Vigia.exe'))) {
  console.error('Gere o app antes: npm run build');
  process.exit(1);
}

execFileSync(iscc, [`/DVersao=${versao}`, '/Qp', path.join(RAIZ, 'scripts', 'vigia.iss')], { stdio: 'inherit' });
const saida = path.join(RAIZ, 'dist', `Vigia-Setup-${versao}.exe`);
console.log(`Pronto: ${saida} (${(fs.statSync(saida).size / 1048576).toFixed(1)} MB)`);
