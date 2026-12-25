'use strict';
// Empacota o Vigia em dist/Vigia-win32-x64/Vigia.exe
// Uso: npm run build   (dentro da pasta app)
//
// O app leva junto o Python oficial "embeddable" (python.org), com versão e SHA-256 fixos.
// O motor roda como administrador; usar o Python instalado pelo usuário (numa pasta que
// qualquer programa dele consegue alterar) daria administrador a quem mexesse nessa pasta.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const { packager } = require('@electron/packager');

const RAIZ = path.resolve(__dirname, '..');
const STAGE = path.join(__dirname, 'build');
const BACKEND = path.join(STAGE, 'backend');
const CACHE = path.join(__dirname, '.cache');

const PYTHON = {
  versao: '3.14.11',
  // Conferido na página de download do python.org (coluna "SHA-256 checksum").
  sha256: '52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964',
};
PYTHON.arquivo = `python-${PYTHON.versao}-embed-amd64.zip`;
PYTHON.url = `https://www.python.org/ftp/python/${PYTHON.versao}/${PYTHON.arquivo}`;

const sha256 = (arq) => crypto.createHash('sha256').update(fs.readFileSync(arq)).digest('hex');

async function pythonEmbutido(destino) {
  fs.mkdirSync(CACHE, { recursive: true });
  const zip = path.join(CACHE, PYTHON.arquivo);
  if (!fs.existsSync(zip) || sha256(zip) !== PYTHON.sha256) {
    console.log('Baixando', PYTHON.url);
    const r = await fetch(PYTHON.url);
    if (!r.ok) throw new Error(`Download do Python falhou: HTTP ${r.status}`);
    fs.writeFileSync(zip + '.parcial', Buffer.from(await r.arrayBuffer()));
    fs.renameSync(zip + '.parcial', zip);
  }
  const h = sha256(zip);
  if (h !== PYTHON.sha256) {
    fs.rmSync(zip, { force: true });
    throw new Error(`O Python baixado não confere (SHA-256 ${h}). Nada foi gerado.`);
  }
  fs.mkdirSync(destino, { recursive: true });
  const ps = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const q = (s) => "'" + s.replace(/'/g, "''") + "'";
  execFileSync(ps, ['-NoProfile', '-NonInteractive', '-Command',
    `Expand-Archive -LiteralPath ${q(zip)} -DestinationPath ${q(destino)} -Force`], { stdio: 'inherit' });
  // pythonw.exe roda o motor; python.exe (console) roda o servidor MCP, que conversa pelo stdin/stdout.
  for (const exe of ['pythonw.exe', 'python.exe']) {
    if (!fs.existsSync(path.join(destino, exe))) throw new Error(exe + ' não veio no zip do Python.');
  }
  console.log(`Python ${PYTHON.versao} embutido (SHA-256 conferido).`);
}

function copiar(origem, destino) {
  const st = fs.statSync(origem);
  if (st.isDirectory()) {
    if (['__pycache__', 'dados'].includes(path.basename(origem))) return; // cache do Python e dados de teste locais
    fs.mkdirSync(destino, { recursive: true });
    for (const f of fs.readdirSync(origem)) copiar(path.join(origem, f), path.join(destino, f));
  } else {
    fs.copyFileSync(origem, destino);
  }
}

(async () => {
  fs.rmSync(STAGE, { recursive: true, force: true });
  fs.mkdirSync(BACKEND, { recursive: true });
  for (const item of ['motor', 'web']) copiar(path.join(RAIZ, item), path.join(BACKEND, item));
  await pythonEmbutido(path.join(BACKEND, 'python'));
  fs.copyFileSync(path.join(__dirname, 'assets', 'icon.ico'), path.join(STAGE, 'icon.ico'));

  const pkg = require('./package.json');
  const saida = await packager({
    dir: __dirname,
    name: 'Vigia',
    executableName: 'Vigia',
    appVersion: pkg.version,
    platform: 'win32',
    arch: 'x64',
    out: path.join(RAIZ, 'dist'),
    overwrite: true,
    asar: true,
    icon: path.join(__dirname, 'assets', 'icon.ico'),
    extraResource: [BACKEND, path.join(STAGE, 'icon.ico')],
    // O app não usa nenhum pacote do npm em tempo de execução.
    ignore: [/^\/build($|\/)/, /^\/\.cache($|\/)/, /^\/tools($|\/)/, /^\/build\.js$/, /^\/node_modules($|\/)/,
      /^\/package-lock\.json$/],
    win32metadata: {
      CompanyName: 'Vigia',
      FileDescription: 'Vigia - firewall de apps',
      ProductName: 'Vigia',
      InternalName: 'Vigia',
      OriginalFilename: 'Vigia.exe',
    },
  });
  // Só português e inglês nos idiomas do Chromium (economiza ~45 MB).
  for (const pasta of saida) {
    const loc = path.join(pasta, 'locales');
    for (const f of fs.readdirSync(loc)) {
      if (!['pt-BR.pak', 'en-US.pak'].includes(f)) fs.rmSync(path.join(loc, f));
    }
  }
  console.log('Pronto:', saida.map((p) => path.join(p, 'Vigia.exe')).join('\n'));
})().catch((e) => { console.error(e); process.exit(1); });
