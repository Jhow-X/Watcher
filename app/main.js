'use strict';
// Vigia — app de Windows (Electron).
//
// A janela (Electron/Chromium) roda SEM admin. Só o motor (Python, que mexe no
// firewall) é elevado, com o pedido normal do Windows (UAC). O motor fica
// escutando em 127.0.0.1 numa porta aleatória e se encerra sozinho quando este
// app fecha. Por padrão, fechar a janela deixa o app na bandeja (o monitor continua);
// dá pra mudar isso em Configurações. Na bandeja a janela é fechada de verdade (a parte
// do Chromium que desenha a tela ocupa ~200 MB): quem mostra as notificações é este
// processo, perguntando ao motor o que tem de novo a cada 3 s.
//
// Instalado, o motor roda com o Python que vem DENTRO do app (resources/backend/python),
// em C:\Program Files: o usuário comum não consegue alterar nenhum arquivo que roda
// como administrador. Usar o Python instalado pelo usuário (pasta dele) deixaria qualquer
// programa trocar um arquivo do Python e virar administrador na próxima vez que o Vigia abrir.

const { app, BrowserWindow, Tray, Menu, clipboard, dialog, ipcMain, nativeImage, nativeTheme, Notification, session, shell } = require('electron');
const path = require('path');
const fs = require('fs');
const net = require('net');
const http = require('http');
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
let token = null;        // sessão com o motor (este processo pareia e entrega pra página)
let paginaAtual = '';
let paginaPendente = null; // página pra abrir quando a janela carregar (clique numa notificação)
let novidades = { i: '', a: null, n: 0 };
let timerNovidades = null;

// ------------------------------------------------------------------ preferências (Configurações)

const PREFS_PADRAO = {
  fecharParaBandeja: true, notificacoes: true, notificarMedios: true, tema: 'sistema', menuFechado: '',
  // Avisos do PC (notificação do Windows)
  avisoDisco: true, avisoSsd: true, avisoDispositivo: true, avisoInternet: true, avisoDesligamento: true, avisoTarefa: true,
  avisoVirus: true,
  mcp: false, // deixar assistentes de IA (MCP) consultarem o Vigia
  verificarAtualizacao: true, versaoAvisada: '', // avisar quando sair uma versão nova (e de qual já avisou)
};
const AVISO_PREF = { disco: 'avisoDisco', ssd: 'avisoSsd', dispositivo: 'avisoDispositivo', internet: 'avisoInternet',
  desligamento: 'avisoDesligamento', tarefa: 'avisoTarefa', virus: 'avisoVirus' };
// Páginas que uma notificação pode abrir
const PAGINAS = new Set(['inicio', 'apps', 'atividade', 'regras', 'investigar', 'portas', 'conexao', 'logs', 'manut',
  'drivers', 'armaz', 'pc', 'privacidade', 'config']);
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
  if (!/^\d{1,4}\.\d{1,4}\.\d{1,4}$/.test(p.versaoAvisada)) p.versaoAvisada = '';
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
  // Um mcp.json que sobrou (o app fechou à força) aponta pra uma porta que outro programa pode
  // ocupar: some antes de o motor abrir, e volta com a porta e o token novos depois do pareamento.
  apagarMcp();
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
  try {
    token = (await pedirMotor('/api/pair', { codigo })).token;
  } catch {
    token = null;
  }
  if (!token) return `${origin}/#p=${codigo}`; // a página tenta parear sozinha
  iniciarNovidades();
  atualizarMcp();
  return `${origin}/`;
}

// Chamada à API do motor a partir deste processo (sem passar pela página).
function pedirMotor(caminho, corpo) {
  return new Promise((resolve, reject) => {
    const dados = corpo === undefined ? null : Buffer.from(JSON.stringify(corpo));
    const headers = {};
    if (token) headers['X-Vigia-Token'] = token;
    if (dados) { headers['Content-Type'] = 'application/json'; headers['Content-Length'] = dados.length; }
    const req = http.request(origin + caminho, { method: dados ? 'POST' : 'GET', headers, timeout: 10000 }, (res) => {
      const partes = [];
      let n = 0;
      res.on('data', (c) => { n += c.length; if (n <= 2 * 1024 * 1024) partes.push(c); });
      res.on('end', () => {
        try {
          const j = JSON.parse(Buffer.concat(partes).toString('utf8'));
          if (res.statusCode === 200) resolve(j); else reject(new Error(j.erro || String(res.statusCode)));
        } catch (e) { reject(e); }
      });
    });
    req.on('timeout', () => req.destroy(new Error('tempo esgotado')));
    req.on('error', reject);
    if (dados) req.write(dados);
    req.end();
  });
}

// ------------------------------------------------------------------ assistente de IA (MCP)
// Com a opção ligada, o motor dá um token próprio pro assistente: só consulta e poucas ações, e
// bloquear ou liberar sempre pede um "Sim" na janela protegida do motor. Este processo grava a
// porta e esse token em %APPDATA%\Vigia\mcp.json (pasta do seu usuário), de onde o servidor MCP
// (resources\backend\motor\vigia_mcp.py) lê. Desligada, o token é revogado e o arquivo apagado.
// O token muda toda vez que o motor liga.
const arquivoMcp = () => path.join(app.getPath('userData'), 'mcp.json');
const PYTHON_CONSOLE = path.join(BACKEND, 'python', 'python.exe');
const SCRIPT_MCP = path.join(BACKEND, 'motor', 'vigia_mcp.py');

function apagarMcp() {
  try { fs.unlinkSync(arquivoMcp()); } catch { /* já não existia */ }
}

let mcpVez = 0; // só a chamada mais recente vale (ligar e desligar rápido não deixa arquivo pra trás)
async function atualizarMcp() {
  const vez = ++mcpVez;
  if (!token) { apagarMcp(); return; }
  try {
    if (prefs.mcp) {
      const r = await pedirMotor('/api/mcp/token', {});
      if (vez !== mcpVez) return;
      const tmp = arquivoMcp() + '.tmp';
      fs.writeFileSync(tmp, JSON.stringify({ porta: Number(new URL(origin).port), token: r.token, versao: app.getVersion() }));
      fs.renameSync(tmp, arquivoMcp());
    } else {
      apagarMcp();
      await pedirMotor('/api/mcp/revogar', {}).catch(() => {});
    }
  } catch { /* motor reiniciando: na próxima vez que ele ligar, grava de novo */ }
}

// O comando do servidor MCP (stdio), pra cadastrar no assistente (mostrado em Configurações).
function infoMcp() {
  const py = app.isPackaged ? PYTHON_CONSOLE : 'python';
  return { ligado: !!prefs.mcp, arquivo: arquivoMcp(), comando: `"${py}" -I "${SCRIPT_MCP}"` };
}

// ------------------------------------------------------------------ notificações (sem depender da janela)

function iniciarNovidades() {
  novidades = { i: '', a: null, n: 0 };
  clearInterval(timerNovidades);
  timerNovidades = setInterval(verNovidades, 3000);
  verNovidades();
}

let verificando = false;
async function verNovidades() {
  if (verificando || !token || saindo) return;
  verificando = true;
  try {
    const q = `?i=${encodeURIComponent(novidades.i)}&a=${novidades.a ?? ''}&n=${novidades.n}`;
    const r = await pedirMotor('/api/novidades' + q);
    const primeira = r.instancia !== novidades.i; // primeira vez (ou o motor reiniciou): só marca onde está
    novidades = { i: r.instancia, a: r.a, n: r.n };
    if (primeira || !prefs.notificacoes) return;
    const olhando = !!win && win.isVisible() && win.isFocused();
    const al = (r.alertas || []).filter((a) => a.sev === 'alta' || (a.sev === 'media' && prefs.notificarMedios));
    if (al.length && !(olhando && paginaAtual === 'atividade')) {
      const a = al[al.length - 1];
      const tipo = String(a.cat || (a.sev === 'alta' ? 'alerta grave' : 'atenção')).slice(0, 60);
      notificar(al.length > 1 ? `Vigia: ${al.length} alertas novos` : `Vigia: ${tipo}`,
        String(a.msg || ''), { page: 'atividade' });
    }
    for (const v of (r.avisos || []).slice(-3)) {
      if (prefs[AVISO_PREF[v.tipo]] === false) continue;
      if (olhando) {
        win.webContents.send('vigia:aviso', { titulo: String(v.titulo || '').slice(0, 120), corpo: String(v.corpo || '').slice(0, 300), ir: alvoDe(v.ir) });
        continue;
      }
      notificar(String(v.titulo || 'Vigia').slice(0, 120), String(v.corpo || '').slice(0, 300), v.ir);
    }
  } catch { /* motor ocupado ou reiniciando: tenta de novo em 3 s */ } finally {
    verificando = false;
  }
}

// ------------------------------------------------------------------ versão nova (só avisa)

// O Vigia NÃO baixa nem instala nada sozinho. Uma vez por dia pergunta ao GitHub qual é a última
// versão publicada e, se for mais nova, avisa e abre a página de download. O link aberto é sempre
// este endereço fixo, nunca um que veio na resposta. A consulta usa uma sessão só dela, na memória
// (sem cookies nem cache), e não manda nada do PC além do pedido em si.
const PAGINA_DOWNLOAD = 'https://github.com/Jhow-X/Watcher/releases/latest';
const API_VERSAO = 'https://api.github.com/repos/Jhow-X/Watcher/releases/latest';
const VERSAO_RE = /^v?(\d{1,4})\.(\d{1,4})\.(\d{1,4})$/;
let atualizacao = { atual: app.getVersion(), nova: null, verificado: 0, erro: null, verificando: false };
let timerAtualizacao = null;

function maisNova(a, b) {
  const x = VERSAO_RE.exec(a);
  const y = VERSAO_RE.exec(b);
  if (!x || !y) return false;
  for (let i = 1; i <= 3; i++) {
    if (Number(x[i]) !== Number(y[i])) return Number(x[i]) > Number(y[i]);
  }
  return false;
}

function enviarAtualizacao() {
  if (win && !win.webContents.isLoading()) win.webContents.send('vigia:atualizacao', { ...atualizacao });
}

async function verificarAtualizacao(manual = false) {
  if (atualizacao.verificando || (!manual && !prefs.verificarAtualizacao)) return { ...atualizacao };
  atualizacao.verificando = true;
  enviarAtualizacao();
  try {
    const ses = session.fromPartition('vigia-versao', { cache: false });
    const r = await ses.fetch(API_VERSAO, {
      headers: { Accept: 'application/vnd.github+json', 'User-Agent': `Vigia/${app.getVersion()}` },
      signal: AbortSignal.timeout(20000),
    });
    if (r.status === 404) throw new Error('ainda não tem versão publicada');
    if (!r.ok) throw new Error(`o GitHub respondeu ${r.status}`);
    const txt = await r.text();
    if (txt.length > 3000000) throw new Error('resposta inesperada do GitHub');
    const tag = String((JSON.parse(txt) || {}).tag_name || '');
    if (!VERSAO_RE.test(tag)) throw new Error('a versão publicada não tem um número reconhecível');
    const ultima = tag.replace(/^v/, '');
    atualizacao = { ...atualizacao, nova: maisNova(ultima, app.getVersion()) ? ultima : null, erro: null, verificado: Date.now() };
    if (atualizacao.nova && prefs.versaoAvisada !== atualizacao.nova && prefs.verificarAtualizacao && !CAPTURA) {
      salvarPrefs({ versaoAvisada: atualizacao.nova });
      notificar(`Saiu a versão ${atualizacao.nova} do Vigia`,
        'Clique pra abrir a página de download no GitHub. O Vigia não se atualiza sozinho.',
        () => shell.openExternal(PAGINA_DOWNLOAD));
    }
  } catch (e) {
    const msg = String((e && e.message) || e);
    const erro = e && (e.name === 'TimeoutError' || e.name === 'AbortError') ? 'o GitHub não respondeu'
      : /net::ERR/.test(msg) ? 'sem internet ou o GitHub não respondeu'
        : e instanceof SyntaxError ? 'resposta inesperada do GitHub' : msg.slice(0, 120);
    atualizacao = { ...atualizacao, erro };
  } finally {
    atualizacao.verificando = false;
    enviarAtualizacao();
  }
  return { ...atualizacao };
}

function agendarAtualizacao() {
  if (timerAtualizacao || CAPTURA) return;
  setTimeout(() => verificarAtualizacao(), 60 * 1000);
  timerAtualizacao = setInterval(() => verificarAtualizacao(), 24 * 3600 * 1000);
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
      // Minimizada, a página dorme (document.hidden): quem avisa é este processo, não a janela.
      backgroundThrottling: true,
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
    if (!prefs.fecharParaBandeja) { e.preventDefault(); sair(); return; }
    // Fecha a janela de verdade (libera a memória da tela); o app segue na bandeja.
    if (!avisouBandeja) {
      avisouBandeja = true;
      notificar('O Vigia continua vigiando', 'Ele fica no ícone perto do relógio. Pra fechar de vez: botão direito → Sair.');
    }
  });
  win.on('closed', () => { win = null; paginaAtual = ''; });
}

// Só páginas que existem (o pedido vem de uma notificação ou do motor).
function alvoDe(ir) {
  if (!ir || typeof ir !== 'object' || !PAGINAS.has(ir.page)) return null;
  return { page: ir.page, aba: typeof ir.aba === 'string' && /^[a-z]{1,20}$/.test(ir.aba) ? ir.aba : '' };
}

function abrirPaginaNaJanela(ir) {
  const alvo = alvoDe(ir);
  if (!alvo) return;
  if (win && !win.webContents.isLoading() && paginaAtual) win.webContents.send('vigia:abrir', alvo);
  else paginaPendente = alvo;
}

function mostrar(ir) {
  if (!win) {
    if (!origin) return;
    criarJanela();
    paginaPendente = alvoDe(ir);
    win.loadURL(token ? `${origin}/` : `${origin}/#sem-sessao`);
    return;
  }
  if (win.isMinimized()) win.restore();
  win.show();
  win.focus();
  if (ir) abrirPaginaNaJanela(ir);
}

async function sair() {
  if (saindo) return;
  saindo = true;
  clearInterval(timerNovidades);
  apagarMcp();
  await pararMotorComum();
  app.quit(); // o motor elevado percebe que o app fechou e sai sozinho (gravando o que falta)
}

// Pede pro motor sem admin sair direito (grava o histórico da conexão e o da câmera); se não
// responder em 2 s, encerra o processo.
async function pararMotorComum() {
  const m = motor;
  motor = null;
  if (!m || m.exitCode !== null || m.killed) return;
  const saiu = new Promise((r) => m.once('exit', r));
  if (token) await pedirMotor('/api/encerrar', {}).catch(() => {});
  await Promise.race([saiu, new Promise((r) => setTimeout(r, 2000))]);
  if (m.exitCode === null && !m.killed) m.kill();
}

// Modo leitura -> pede admin e troca o motor sem fechar o app.
async function reiniciarComoAdmin() {
  if (motorAdminAtivo || SEM_ADMIN) return { ok: motorAdminAtivo };
  clearInterval(timerNovidades);
  apagarMcp();
  await pararMotorComum();
  token = null;
  await win.loadFile(path.join(__dirname, 'carregando.html'));
  let url = await iniciarMotor({ pedirAdmin: true, perguntar: false });
  if (!motorAdminAtivo) { // negou o pedido: volta pro modo leitura
    url = url || await iniciarMotor({ pedirAdmin: false });
  }
  if (!url) { sair(); return { ok: false }; }
  if (win) await win.loadURL(url);
  return { ok: motorAdminAtivo };
}

function criarBandeja() {
  tray = new Tray(nativeImage.createFromPath(ICON));
  tray.setToolTip('Vigia — firewall de apps');
  tray.setContextMenu(Menu.buildFromTemplate([
    { label: 'Abrir o Vigia', click: () => mostrar() },
    { type: 'separator' },
    { label: 'Sair (para o monitor; os bloqueios continuam)', click: sair },
  ]));
  tray.on('click', () => mostrar());
}

function notificar(titulo, corpo, ir) {
  if (!Notification.isSupported()) return;
  const n = new Notification({ title: titulo, body: corpo, icon: ICON });
  n.on('click', () => (typeof ir === 'function' ? ir() : mostrar(ir)));
  n.show();
}

// Atalho no Menu Iniciar (com AppUserModelID, pras notificações do Windows funcionarem)
function atalhoMenuIniciar() {
  // Só quando instalado (instalar.ps1 copia pra C:\Program Files\Vigia).
  const instalado = path.join(process.env.ProgramW6432 || process.env.ProgramFiles || 'C:\\Program Files', 'Vigia').toLowerCase();
  if (!app.isPackaged || CAPTURA || !process.execPath.toLowerCase().startsWith(instalado + path.sep)) return;
  // Instalado pelo Vigia-Setup: o atalho de todos os usuários já tem o AppUserModelID.
  const comum = path.join(process.env.ProgramData || 'C:\\ProgramData', 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Vigia.lnk');
  if (fs.existsSync(comum)) return;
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

const ESCOLHER = {
  arquivo: ['Escolha o executável do app', 'openFile', [{ name: 'Programas', extensions: ['exe'] }]],
  pasta: ['Escolha a pasta do app', 'openDirectory', []],
  'virus-arquivo': ['Escolha o arquivo pra verificar', 'openFile', []],
  'virus-pasta': ['Escolha a pasta pra verificar', 'openDirectory', []],
};
ipcMain.handle('vigia:escolher', async (e, modo) => {
  if (!daPagina(e)) return null;
  const [title, prop, filters] = Object.hasOwn(ESCOLHER, modo) ? ESCOLHER[modo] : ESCOLHER.arquivo;
  const r = await dialog.showOpenDialog(win, { title, properties: [prop], filters });
  return r.canceled ? null : r.filePaths[0];
});
ipcMain.handle('vigia:visivel', (e) => daPagina(e) && !!win && win.isVisible() && win.isFocused());
ipcMain.on('vigia:notificar', (e, d) => {
  if (daPagina(e) && d) notificar(String(d.titulo || 'Vigia').slice(0, 120), String(d.corpo || '').slice(0, 300));
});
ipcMain.on('vigia:mostrar', (e) => { if (daPagina(e)) mostrar(); });
// A sessão com o motor: quem pareou foi este processo (a janela pode fechar e abrir de novo).
ipcMain.handle('vigia:sessao', (e) => (daPagina(e) ? token : null));
ipcMain.on('vigia:pagina', (e, p) => { if (daPagina(e)) paginaAtual = String(p || '').slice(0, 20); });
ipcMain.handle('vigia:pagina-inicial', (e) => {
  if (!daPagina(e)) return null;
  const p = paginaPendente;
  paginaPendente = null;
  return p;
});
ipcMain.on('vigia:sair', (e) => { if (daPagina(e)) sair(); });
ipcMain.handle('vigia:prefs', (e) => (daPagina(e) ? prefs : null));
ipcMain.handle('vigia:prefs-salvar', (e, novas) => {
  if (!daPagina(e)) return null;
  const mcpAntes = prefs.mcp;
  const atuAntes = prefs.verificarAtualizacao;
  const p = salvarPrefs(novas);
  if (p.mcp !== mcpAntes) atualizarMcp();
  if (p.verificarAtualizacao && !atuAntes) verificarAtualizacao();
  return p;
});
// Versão nova: 'ver', 'verificar' ou 'abrir' (a página de download, sempre o mesmo endereço).
ipcMain.handle('vigia:atualizacao', async (e, acao) => {
  if (!daPagina(e)) return null;
  if (acao === 'verificar') return verificarAtualizacao(true);
  if (acao === 'abrir') shell.openExternal(PAGINA_DOWNLOAD);
  return { ...atualizacao };
});
// Segurança do Windows: só estas duas telas.
const TELAS_SEGURANCA = { protecao: 'windowsdefender://threat/', historico: 'windowsdefender://history/' };
ipcMain.on('vigia:seguranca', (e, qual) => {
  if (daPagina(e) && Object.hasOwn(TELAS_SEGURANCA, qual)) shell.openExternal(TELAS_SEGURANCA[qual]);
});
ipcMain.handle('vigia:mcp', (e) => (daPagina(e) ? infoMcp() : null));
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
// Relatórios (travamentos, atividade de rede): copiar pra área de transferência ou salvar onde a pessoa escolher.
const MAX_TEXTO = 5 * 1024 * 1024;
ipcMain.handle('vigia:copiar', (e, texto) => {
  if (!daPagina(e) || typeof texto !== 'string' || texto.length > MAX_TEXTO) return false;
  clipboard.writeText(texto);
  return true;
});
ipcMain.handle('vigia:salvar-texto', async (e, nome, texto) => {
  if (!daPagina(e) || typeof texto !== 'string' || texto.length > MAX_TEXTO) return null;
  const limpo = (typeof nome === 'string' ? nome : '').replace(/[^\w.-]/g, '').slice(0, 80) || 'relatorio.md';
  const csv = limpo.toLowerCase().endsWith('.csv');
  const r = await dialog.showSaveDialog(win, {
    title: 'Salvar relatório',
    defaultPath: path.join(app.getPath('documents'), limpo),
    filters: csv
      ? [{ name: 'Planilha (CSV)', extensions: ['csv'] }, { name: 'Texto', extensions: ['txt'] }]
      : [{ name: 'Texto (Markdown)', extensions: ['md'] }, { name: 'Texto', extensions: ['txt'] }],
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
  if (win) await win.loadURL(url); // fechou a janela enquanto o motor abria: fica só na bandeja
  agendarAtualizacao();
  if (CAPTURA) capturarESair();
});

app.on('window-all-closed', (e) => e.preventDefault());
