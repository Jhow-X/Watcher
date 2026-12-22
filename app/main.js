'use strict';
// Vigia — app de Windows (Electron).
//
// A janela (Electron/Chromium) roda SEM admin. Só o motor (Python, que mexe no
// firewall) é elevado, com o pedido normal do Windows (UAC). O motor fica
// escutando em 127.0.0.1 numa porta aleatória e se encerra sozinho quando este
// app fecha. Por padrão, fechar a janela só esconde o app na bandeja (o monitor
// continua); dá pra mudar isso em Configurações.
//
// Instalado, o motor roda com o Python que vem DENTRO do app (resources/backend/python),
// em C:\Program Files: o usuário comum não consegue alterar nenhum arquivo que roda
// como administrador. Usar o Python instalado pelo usuário (pasta dele) deixaria qualquer
// programa trocar um arquivo do Python e virar administrador na próxima vez que o Vigia abrir.

const { app, BrowserWindow, Tray, Menu, clipboard, dialog, ipcMain, nativeImage, nativeTheme, Notification, session, shell } = require('electron');
const path = require('path');
const fs = require('fs');
const net = require('net');
const crypto = require('crypto');
const { spawn, spawnSync } = require('child_process');

const AUMID = 'Vigia.FirewallDeApps';
const BACKEND = app.isPackaged ? path.join(process.resourcesPath, 'backend') : path.resolve(__dirname, '..');
// Fora do .asar quando empacotado: o Windows precisa de um arquivo de verdade (notificações).
const ICON = app.isPackaged ? path.join(process.resourcesPath, 'icon.ico') : path.join(__dirname, 'assets', 'icon.ico');
const SEM_ADMIN = process.argv.includes('--sem-admin') || process.env.VIGIA_SEM_ADMIN === '1';
const CAPTURA = process.env.VIGIA_CAPTURA || ''; // teste automático: salva um print e sai
const WINDOWS = process.env.SystemRoot || 'C:\\Windows';
const POWERSHELL = path.join(WINDOWS, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const PYTHON_EMBUTIDO = path.join(BACKEND, 'python', 'pythonw.exe');
const LOCAL = /^[a-zA-Z]:\\/; // caminho num disco deste PC (nada de \\servidor\pasta)
// No teste automático, dados separados: não mexe nas preferências nem trava com o Vigia instalado.
if (CAPTURA) app.setPath('userData', path.join(app.getPath('temp'), 'vigia-captura'));

let win = null;
let tray = null;
let origin = '';
let motor = null; // processo do motor quando roda sem admin
let saindo = false;
let avisouBandeja = false;
let motorAdminAtivo = false;

// ------------------------------------------------------------------ preferências (Configurações)

const PREFS_PADRAO = { fecharParaBandeja: true, notificacoes: true, notificarMedios: true, tema: 'sistema', menuFechado: '' };
const TEMAS = { sistema: 'system', escuro: 'dark', claro: 'light' };
const arquivoPrefs = () => path.join(app.getPath('userData'), 'preferencias.json');

function lerPrefs() {
  try {
    const p = JSON.parse(fs.readFileSync(arquivoPrefs(), 'utf8'));
    return { ...PREFS_PADRAO, ...p };
  } catch {
    return { ...PREFS_PADRAO };
  }
}

function salvarPrefs(novas) {
  const p = { ...prefs };
  for (const [k, padrao] of Object.entries(PREFS_PADRAO)) {
    if (novas && typeof novas[k] === typeof padrao) p[k] = novas[k];
  }
  if (!TEMAS[p.tema]) p.tema = PREFS_PADRAO.tema;
  p.menuFechado = p.menuFechado.split(',').filter((g) => /^[a-z]{1,20}$/.test(g)).slice(0, 10).join(',');
  prefs = p;
  const tmp = arquivoPrefs() + '.tmp';
  fs.mkdirSync(path.dirname(tmp), { recursive: true });
  fs.writeFileSync(tmp, JSON.stringify(prefs, null, 2));
  fs.renameSync(tmp, arquivoPrefs());
  aplicarTema();
  return prefs;
}

function aplicarTema() {
  nativeTheme.themeSource = TEMAS[prefs.tema] || 'system';
}

let prefs = lerPrefs();

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on('second-instance', () => mostrar());
}
app.setAppUserModelId(AUMID);

// ------------------------------------------------------------------ motor (Python)

function acharPython() {
  // Instalado: só o Python embutido (numa pasta que só administradores alteram).
  if (app.isPackaged) return fs.existsSync(PYTHON_EMBUTIDO) ? PYTHON_EMBUTIDO : null;
  // Desenvolvimento (npm start): o Python do PATH. Aqui o código já está numa pasta do usuário.
  const tentativas = [
    ['py', ['-3', '-c', 'import sys;print(sys.executable)']],
    ['python', ['-c', 'import sys;print(sys.executable)']],
  ];
  for (const [cmd, args] of tentativas) {
    try {
      const r = spawnSync(cmd, args, { encoding: 'utf8', windowsHide: true, timeout: 20000 });
      const exe = (r.stdout || '').trim().split(/\r?\n/).pop();
      if (r.status === 0 && exe && fs.existsSync(exe)) {
        const w = path.join(path.dirname(exe), 'pythonw.exe');
        return fs.existsSync(w) ? w : exe;
      }
    } catch { /* tenta o próximo */ }
  }
  return null;
}

function portaLivre() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

function esperarPorta(porta, ms) {
  const fim = Date.now() + ms;
  return new Promise((resolve) => {
    const tentar = () => {
      const c = net.connect(porta, '127.0.0.1');
      c.once('connect', () => { c.destroy(); resolve(true); });
      c.once('error', () => {
        c.destroy();
        if (Date.now() > fim) resolve(false); else setTimeout(tentar, 300);
      });
    };
    tentar();
  });
}

function powershell(script) {
  const enc = Buffer.from(script, 'utf16le').toString('base64');
  return new Promise((resolve) => {
    const p = spawn(POWERSHELL, ['-NoProfile', '-NonInteractive', '-EncodedCommand', enc], { windowsHide: true });
    p.on('exit', (code) => resolve(code));
    p.on('error', () => resolve(-1));
  });
}

const psq = (s) => "'" + String(s).replace(/'/g, "''") + "'";

// Inicia o motor elevado (UAC). Devolve true se o Windows deixou.
async function motorAdmin(pythonw, args) {
  const argStr = args.map((a) => `"${a}"`).join(' ');
  const script = `try { Start-Process -FilePath ${psq(pythonw)} -ArgumentList ${psq(argStr)} `
    + `-WorkingDirectory ${psq(path.join(BACKEND, 'motor'))} -Verb RunAs -WindowStyle Hidden -ErrorAction Stop; exit 0 } catch { exit 1 }`;
  return (await powershell(script)) === 0;
}

function motorComum(pythonw, args) {
  motor = spawn(pythonw, args, { cwd: path.join(BACKEND, 'motor'), windowsHide: true, stdio: 'ignore' });
}

// pedirAdmin: pede o UAC. perguntar: se negar, oferece modo leitura / tentar de novo / sair.
async function iniciarMotor({ pedirAdmin = !SEM_ADMIN, perguntar = true } = {}) {
  const pythonw = acharPython();
  if (!pythonw) {
    await dialog.showMessageBox({
      type: 'error', title: 'Vigia', message: 'Python não encontrado',
      detail: app.isPackaged
        ? 'O Python que vem com o Vigia sumiu da pasta de instalação. Instale o Vigia de novo.'
        : 'Pra rodar a partir do código, instale o Python 3 pelo python.org (marque "Add python.exe to PATH").',
    });
    return null;
  }
  const porta = await portaLivre();
  const codigo = crypto.randomBytes(24).toString('base64url');
  // Na linha de comando vai só o hash do código: qualquer programa consegue ler a linha de
  // comando de outro (e o registro de auditoria do Windows a guarda), e com o hash não dá pra parear.
  const hash = crypto.createHash('sha256').update(codigo).digest('hex');
  // -I: modo isolado (ignora PYTHONPATH e afins e a pasta de pacotes do usuário).
  const args = ['-I', path.join(BACKEND, 'motor', 'main.py'), '--app', '--porta', String(porta),
    '--codigo-hash', hash, '--pai', String(process.pid), '--dados', app.getPath('userData')];

  let admin = false;
  if (pedirAdmin) {
    while (true) {
      carregando('Aceite o pedido do Windows pra o Vigia poder mexer no firewall…');
      admin = await motorAdmin(pythonw, args);
      if (admin || !perguntar) break;
      const r = await dialog.showMessageBox(win, {
        type: 'warning', title: 'Vigia', buttons: ['Abrir em modo leitura', 'Pedir de novo', 'Sair'], defaultId: 1, cancelId: 2,
        message: 'Sem permissão de administrador',
        detail: 'Sem ela o Vigia abre em modo leitura: dá pra ver e vigiar tudo, mas não dá pra bloquear.',
      });
      if (r.response === 0) break;
      if (r.response === 2) return null;
    }
  }
  if (!admin) motorComum(pythonw, args);
  motorAdminAtivo = admin;
  carregando('Iniciando o motor…');
  if (!(await esperarPorta(porta, 45000))) {
    const log = admin ? path.join(process.env.ProgramData || 'C:\\ProgramData', 'Vigia', 'motor.log')
      : path.join(app.getPath('userData'), 'motor.log');
    await dialog.showMessageBox(win, {
      type: 'error', title: 'Vigia', message: 'O motor do Vigia não respondeu.',
      detail: `Veja o log em:\n${log}`,
    });
    return null;
  }
  origin = `http://127.0.0.1:${porta}`;
  return `${origin}/#p=${codigo}`;
}

// ------------------------------------------------------------------ janela e bandeja

function carregando(msg) {
  if (win) win.webContents.send('vigia:carregando', msg);
}

function criarJanela() {
  win = new BrowserWindow({
    width: 1360, height: 900, minWidth: 960, minHeight: 620,
    title: 'Vigia', icon: ICON, show: false, autoHideMenuBar: true,
    backgroundColor: nativeTheme.shouldUseDarkColors ? '#0f1115' : '#f6f7f9',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true, nodeIntegration: false, sandbox: true,
      backgroundThrottling: false, // o monitor segue avisando com a janela escondida
    },
  });
  win.removeMenu();
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.webContents.on('will-navigate', (e, url) => {
    if (!(origin && url.startsWith(origin + '/'))) e.preventDefault();
  });
  win.once('ready-to-show', () => { if (!CAPTURA) win.show(); });
  win.on('close', (e) => {
    if (saindo) return;
    e.preventDefault();
    if (!prefs.fecharParaBandeja) { sair(); return; }
    win.hide();
    if (!avisouBandeja) {
      avisouBandeja = true;
      notificar('O Vigia continua vigiando', 'Ele fica no ícone perto do relógio. Pra fechar de vez: botão direito → Sair.');
    }
  });
}

function mostrar() {
  if (!win) return;
  if (win.isMinimized()) win.restore();
  win.show();
  win.focus();
}

function sair() {
  saindo = true;
  pararMotorComum();
  app.quit(); // o motor elevado percebe que o app fechou e sai sozinho
}

function pararMotorComum() {
  if (motor && !motor.killed) motor.kill();
  motor = null;
}

// Modo leitura -> pede admin e troca o motor sem fechar o app.
async function reiniciarComoAdmin() {
  if (motorAdminAtivo || SEM_ADMIN) return { ok: motorAdminAtivo };
  pararMotorComum();
  await win.loadFile(path.join(__dirname, 'carregando.html'));
  let url = await iniciarMotor({ pedirAdmin: true, perguntar: false });
  if (!motorAdminAtivo) { // negou o pedido: volta pro modo leitura
    url = url || await iniciarMotor({ pedirAdmin: false });
  }
  if (!url) { sair(); return { ok: false }; }
  await win.loadURL(url);
  return { ok: motorAdminAtivo };
}

function criarBandeja() {
  tray = new Tray(nativeImage.createFromPath(ICON));
  tray.setToolTip('Vigia — firewall de apps');
  tray.setContextMenu(Menu.buildFromTemplate([
    { label: 'Abrir o Vigia', click: mostrar },
    { type: 'separator' },
    { label: 'Sair (para o monitor; os bloqueios continuam)', click: sair },
  ]));
  tray.on('click', mostrar);
}

function notificar(titulo, corpo) {
  if (!Notification.isSupported()) return;
  const n = new Notification({ title: titulo, body: corpo, icon: ICON });
  n.on('click', mostrar);
  n.show();
}

// Atalho no Menu Iniciar (com AppUserModelID, pras notificações do Windows funcionarem)
function atalhoMenuIniciar() {
  // Só quando instalado (instalar.ps1 copia pra C:\Program Files\Vigia).
  const instalado = path.join(process.env.ProgramW6432 || process.env.ProgramFiles || 'C:\\Program Files', 'Vigia').toLowerCase();
  if (!app.isPackaged || CAPTURA || !process.execPath.toLowerCase().startsWith(instalado + path.sep)) return;
  try {
    const lnk = path.join(app.getPath('appData'), 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Vigia.lnk');
    shell.writeShortcutLink(lnk, fs.existsSync(lnk) ? 'replace' : 'create', {
      target: process.execPath, appUserModelId: AUMID, description: 'Vigia — firewall de apps', icon: process.execPath, iconIndex: 0,
    });
  } catch { /* não é essencial */ }
}

// ------------------------------------------------------------------ IPC (só da nossa página)

// Só a página do motor (nem a tela de carregamento, que não precisa, nem nada de fora).
const daPagina = (e) => {
  const url = e.senderFrame ? e.senderFrame.url : '';
  return !!origin && url.startsWith(origin + '/');
};

ipcMain.handle('vigia:escolher', async (e, modo) => {
  if (!daPagina(e)) return null;
  const pasta = modo === 'pasta';
  const r = await dialog.showOpenDialog(win, {
    title: pasta ? 'Escolha a pasta do app' : 'Escolha o executável do app',
    properties: [pasta ? 'openDirectory' : 'openFile'],
    filters: pasta ? [] : [{ name: 'Programas', extensions: ['exe'] }],
  });
  return r.canceled ? null : r.filePaths[0];
});
ipcMain.handle('vigia:visivel', (e) => daPagina(e) && !!win && win.isVisible() && win.isFocused());
ipcMain.on('vigia:notificar', (e, d) => {
  if (daPagina(e) && d) notificar(String(d.titulo || 'Vigia').slice(0, 120), String(d.corpo || '').slice(0, 300));
});
ipcMain.on('vigia:mostrar', (e) => { if (daPagina(e)) mostrar(); });
ipcMain.on('vigia:sair', (e) => { if (daPagina(e)) sair(); });
ipcMain.handle('vigia:prefs', (e) => (daPagina(e) ? prefs : null));
ipcMain.handle('vigia:prefs-salvar', (e, novas) => (daPagina(e) ? salvarPrefs(novas) : null));
ipcMain.handle('vigia:admin', (e) => (daPagina(e) ? reiniciarComoAdmin() : null));
ipcMain.handle('vigia:info', (e) => (daPagina(e) ? {
  versao: app.getVersion(), dados: app.getPath('userData'), electron: process.versions.electron,
} : null));

// Ícone de um .exe (ou .ico) pra lista de apps, como imagem data:.
const icones = new Map();
ipcMain.handle('vigia:icone', async (e, arquivo) => {
  if (!daPagina(e) || typeof arquivo !== 'string' || !LOCAL.test(arquivo) || !/\.(exe|ico)$/i.test(arquivo)) return null;
  if (icones.has(arquivo)) return icones.get(arquivo);
  let url = null;
  try {
    // .ico: lê a imagem do arquivo. getFileIcon daria o ícone do TIPO .ico (uma folha em branco).
    let img = /\.ico$/i.test(arquivo) ? nativeImage.createFromPath(arquivo) : null;
    if (img && !img.isEmpty()) img = img.resize({ width: 32, height: 32, quality: 'best' });
    else img = await app.getFileIcon(arquivo, { size: 'normal' });
    if (!img.isEmpty()) url = img.toDataURL();
  } catch { /* sem ícone */ }
  icones.set(arquivo, url);
  return url;
});
// Relatório de travamentos: copiar pra área de transferência ou salvar onde a pessoa escolher.
const MAX_TEXTO = 5 * 1024 * 1024;
ipcMain.handle('vigia:copiar', (e, texto) => {
  if (!daPagina(e) || typeof texto !== 'string' || texto.length > MAX_TEXTO) return false;
  clipboard.writeText(texto);
  return true;
});
ipcMain.handle('vigia:salvar-texto', async (e, nome, texto) => {
  if (!daPagina(e) || typeof texto !== 'string' || texto.length > MAX_TEXTO) return null;
  const limpo = (typeof nome === 'string' ? nome : '').replace(/[^\w.-]/g, '').slice(0, 80) || 'relatorio.md';
  const r = await dialog.showSaveDialog(win, {
    title: 'Salvar relatório',
    defaultPath: path.join(app.getPath('documents'), limpo),
    filters: [{ name: 'Texto (Markdown)', extensions: ['md'] }, { name: 'Texto', extensions: ['txt'] }],
  });
  if (r.canceled || !r.filePath) return null;
  fs.writeFileSync(r.filePath, texto, 'utf8');
  return r.filePath;
});
ipcMain.on('vigia:mostrar-arquivo', (e, arquivo) => {
  if (daPagina(e) && typeof arquivo === 'string' && LOCAL.test(arquivo) && fs.existsSync(arquivo)) {
    shell.showItemInFolder(arquivo);
  }
});

// ------------------------------------------------------------------ início

async function capturarESair() {
  await new Promise((r) => setTimeout(r, Number(process.env.VIGIA_CAPTURA_MS || 15000)));
  if (process.env.VIGIA_CAPTURA_JS) {
    await win.webContents.executeJavaScript(process.env.VIGIA_CAPTURA_JS).catch(() => {});
    await new Promise((r) => setTimeout(r, 1500));
  }
  const img = await win.webContents.capturePage();
  fs.writeFileSync(CAPTURA, img.toPNG());
  sair();
}

// A página não precisa de câmera, microfone, localização, downloads nem janelas novas: nega tudo.
function travarSessao() {
  const s = session.defaultSession;
  s.setPermissionRequestHandler((_wc, _perm, cb) => cb(false));
  s.setPermissionCheckHandler(() => false);
  s.on('will-download', (e) => e.preventDefault());
}
app.on('web-contents-created', (_e, wc) => {
  wc.setWindowOpenHandler(() => ({ action: 'deny' }));
  wc.on('will-attach-webview', (e) => e.preventDefault());
});

app.whenReady().then(async () => {
  travarSessao();
  aplicarTema();
  criarJanela();
  criarBandeja();
  atalhoMenuIniciar();
  await win.loadFile(path.join(__dirname, 'carregando.html'));
  const url = await iniciarMotor();
  if (!url) { sair(); return; }
  await win.loadURL(url);
  if (CAPTURA) capturarESair();
});

app.on('window-all-closed', (e) => e.preventDefault());
