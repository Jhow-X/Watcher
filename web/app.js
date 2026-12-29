'use strict';
// Vigia — interface. Fala com o motor local (Python) por uma API em 127.0.0.1.
// Quando roda dentro do app de Windows, window.vigiaNative dá acesso a ícones,
// notificações, escolha de arquivo e configurações (ver app/preload.js).

// ------------------------------------------------------------------ utilidades
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const base = (p) => String(p || '').split(/[\\/]/).pop();
const hora = (t) => (t ? new Date(t * 1000).toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '');
const fmtEnd = (ip, porta) => (String(ip).includes(':') ? `[${ip}]:${porta}` : `${ip}:${porta}`);
const plural = (n, um, muitos) => `${n} ${n === 1 ? um : muitos}`;
const ESTADOS = {
  ESTABLISHED: 'conectado', LISTEN: 'esperando conexões', SYN_SENT: 'conectando', SYN_RCVD: 'conectando',
  TIME_WAIT: 'encerrando', CLOSE_WAIT: 'encerrando', FIN_WAIT1: 'encerrando', FIN_WAIT2: 'encerrando',
  LAST_ACK: 'encerrando', CLOSING: 'encerrando', CLOSED: 'fechado', '': '',
};
const PERFIS = { Domain: 'Domínio', Private: 'Privada', Public: 'Pública' };
const ORIGEM = { registro: 'Programas instalados do Windows', atalho: 'Atalho do Menu Iniciar ou da Área de Trabalho', manual: 'Adicionado por você' };
const SEV = { alta: ['Grave', 'bad'], media: ['Atenção', 'warn'], info: ['Informativo', 'info'] };
const NATIVO = window.vigiaNative || null; // presente quando roda dentro do app de Windows

const IC = {
  olho: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z"/><circle cx="12" cy="12" r="3"/></svg>',
  seta: '<svg viewBox="0 0 24 24" class="seta" aria-hidden="true"><path d="m9 6 6 6-6 6"/></svg>',
  pasta: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3.5 7.5a2 2 0 0 1 2-2h4l2 2h7a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2v-9Z"/></svg>',
  escudo: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 5 6v5c0 4.4 3 8.3 7 9.5 4-1.2 7-5.1 7-9.5V6l-7-3Z"/></svg>',
};

const S = {
  token: sessionStorage.getItem('vigia-token'),
  status: null,
  admin: false,
  pagina: 'inicio',
  expFormato: 'md',
  apps: [],
  carregandoApps: false,
  filtro: 'todos',
  busca: '',
  painel: null,
  mon: null,
  pausado: false,
  conFiltro: 'marcadas',
  vistos: Number(sessionStorage.getItem('vigia-vistos') || 0),
  dispensados: new Set(JSON.parse(localStorage.getItem('vigia-dispensados') || '[]')),
  assinaturas: {},
  prefs: null,
  icones: new Map(),
  logs: null,
  logsCarregando: false,
  logsAba: 'resumo',
  logsCat: 'importantes', // 'importantes' | 'tudo' | uma categoria
  logsNivel: '',
  logsDia: null,
  logsBusca: '',
  logsLimite: 100,
  logsAberto: new Set(),
  histFiltro: 'todos',
  histAberto: new Set(),
};

// ------------------------------------------------------------------ API
// Ações que o motor pode pedir pra confirmar numa janela própria (protegida pelo Windows:
// outros programas não conseguem clicar nela). Se a resposta demorar, avisa pra olhar a janela.
const PODE_CONFIRMAR = ['/api/desbloquear', '/api/bloquear', '/api/portas/bloquear', '/api/armazenamento/limpar',
  '/api/drivers/remover', '/api/manutencao/agendar-chkdsk', '/api/endurecimento', '/api/regras/remover-todas', '/api/auditoria/ligar', '/api/auditoria/desligar'];

async function api(path, body) {
  if (!S.token) throw new Error('sessão');
  const opt = { method: body === undefined ? 'GET' : 'POST', headers: { 'X-Vigia-Token': S.token } };
  if (body !== undefined) {
    opt.headers['Content-Type'] = 'application/json';
    opt.body = JSON.stringify(body);
  }
  const dica = PODE_CONFIRMAR.includes(path)
    ? setTimeout(() => toast('Se abriu uma janela do Vigia pedindo confirmação, responda nela.', { fixo: true }), 900) : 0;
  let r;
  try { r = await fetch(path, opt); } catch { throw new Error('O motor do Vigia não está respondendo. Ele foi encerrado?'); } finally {
    if (dica) { clearTimeout(dica); fecharToastFixo(); }
  }
  let data = null;
  try { data = await r.json(); } catch { /* sem corpo */ }
  if (r.status === 401) { semSessao(); throw new Error('sessão'); }
  if (!r.ok) {
    const e = new Error((data && data.erro) || `Erro ${r.status}`);
    e.cancelado = !!(data && data.cancelado);
    throw e;
  }
  return data;
}

// Aviso rápido no rodapé, opcionalmente com um botão (ex.: Desfazer).
let toastTimer;
function toast(msg, { erro = false, acao = null, fixo = false } = {}) {
  if (msg === 'sessão') return;
  const t = $('#toast');
  t.className = 'toast' + (erro ? ' erro' : '');
  t.dataset.fixo = fixo ? '1' : '';
  t.innerHTML = `<span>${esc(msg)}</span>${acao ? `<button class="btn">${esc(acao.texto)}</button>` : ''}`;
  if (acao) $('button', t).onclick = () => { t.hidden = true; acao.fn(); };
  t.hidden = false;
  clearTimeout(toastTimer);
  if (!fixo) toastTimer = setTimeout(() => { t.hidden = true; }, erro ? 8000 : acao ? 7000 : 3500);
}
function fecharToastFixo() {
  const t = $('#toast');
  if (t.dataset.fixo) { t.hidden = true; t.dataset.fixo = ''; }
}
// "Cancelado" (você clicou Não na janela de confirmação) não é erro: aviso neutro.
const erroToast = (e) => toast(e.message, { erro: !e.cancelado });

// Mostra "carregando" num botão enquanto a ação roda.
async function ocupado(el, fn) {
  if (!el) return fn();
  const sw = el.getAttribute('role') === 'switch';
  const antes = el.innerHTML;
  el.disabled = true;
  if (sw) el.classList.add('ocupado'); else el.innerHTML = '<span class="spin"></span>';
  try {
    return await fn();
  } finally {
    if (el.isConnected) {
      el.disabled = false;
      if (sw) el.classList.remove('ocupado'); else el.innerHTML = antes;
    }
  }
}

function semSessao() {
  sessionStorage.removeItem('vigia-token');
  S.token = null;
  document.body.innerHTML = `<div class="vazio centro"><b>Sessão encerrada</b>${NATIVO
    ? 'Feche e abra o Vigia de novo.'
    : 'Aperte <b>Enter</b> na janela do servidor do Vigia pra abrir de novo.'}</div>`;
}

async function parear() {
  // No app, quem pareia com o motor é o processo principal (a janela pode fechar e abrir de novo).
  if (NATIVO && NATIVO.sessao) {
    try {
      const t = await NATIVO.sessao();
      if (t) { S.token = t; return true; }
    } catch { /* tenta pelo código */ }
  }
  const m = location.hash.match(/p=([\w-]+)/);
  if (m) {
    history.replaceState(null, '', '/');
    try {
      const r = await fetch('/api/pair', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ codigo: m[1] }),
      });
      if (r.ok) {
        S.token = (await r.json()).token;
        sessionStorage.setItem('vigia-token', S.token);
      }
    } catch { /* ignora */ }
  }
  return !!S.token;
}

function mudou(chave, valor) {
  const sig = JSON.stringify(valor);
  if (S.assinaturas[chave] === sig) return false;
  S.assinaturas[chave] = sig;
  return true;
}

// ------------------------------------------------------------------ ícones dos apps
function letra(nome) {
  const l = (String(nome).match(/[A-Za-zÀ-ÿ0-9]/) || ['?'])[0].toUpperCase();
  let h = 0;
  for (const c of String(nome)) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return { l, cls: `h${h % 8}` };
}

function iconeHTML(nome, arquivo, grande = false) {
  const url = arquivo ? S.icones.get(arquivo) : null;
  const g = grande ? ' grande' : '';
  if (url) return `<span class="ico${g}"><img src="${esc(url)}" alt=""></span>`;
  const { l, cls } = letra(nome);
  return `<span class="ico letra ${cls}${g}" ${arquivo && NATIVO ? `data-ico="${esc(arquivo)}"` : ''} aria-hidden="true">${esc(l)}</span>`;
}

// Troca as letras pelos ícones de verdade (pedidos ao Windows, em segundo plano).
const pedindoIcone = new Set();
function hidratarIcones(raiz) {
  if (!NATIVO) return;
  for (const el of $$('[data-ico]', raiz)) {
    const arq = el.dataset.ico;
    if (S.icones.has(arq)) { aplicarIcone(arq); continue; }
    if (pedindoIcone.has(arq)) continue;
    pedindoIcone.add(arq);
    NATIVO.icone(arq).then((url) => {
      S.icones.set(arq, url || null);
      pedindoIcone.delete(arq);
      aplicarIcone(arq);
    }).catch(() => pedindoIcone.delete(arq));
  }
}
function aplicarIcone(arq) {
  const url = S.icones.get(arq);
  if (!url) return;
  for (const el of $$('[data-ico]')) {
    if (el.dataset.ico !== arq) continue;
    el.classList.remove('letra', ...[...el.classList].filter((c) => /^h\d$/.test(c)));
    el.removeAttribute('data-ico');
    el.innerHTML = `<img src="${esc(url)}" alt="">`;
  }
}

// ------------------------------------------------------------------ status (barra lateral)
async function carregarStatus() {
  const s = await api('/api/status');
  S.status = s;
  S.admin = s.admin;
  renderEstado();
  aoStatus(s);
}

function renderEstado() {
  const s = S.status;
  if (!s) return;
  const emUso = (s.perfis || []).filter((p) => p.em_uso);
  const desligado = emUso.filter((p) => p.ativo !== 'True');
  const rt = s.monitor.modo === 'tempo_real';
  const monitorTxt = s.monitor.erro ? 'Monitor com erro' : rt ? 'Monitor em tempo real' : 'Monitor a cada 1 segundo';
  let dot = 'ok';
  let titulo = 'Protegido';
  const itens = [];
  if (desligado.length) {
    dot = 'bad'; titulo = 'Firewall desligado';
    itens.push('Nenhum bloqueio vale agora');
  } else if (!s.admin) {
    dot = 'warn'; titulo = 'Modo leitura';
    itens.push('Vigia, mas não bloqueia');
  } else if (emUso.length) {
    itens.push(`Firewall ativo · rede ${emUso.map((p) => PERFIS[p.nome] || p.nome).join(', ')}`);
  }
  itens.push(monitorTxt);
  itens.push(plural(s.vigiados, 'app vigiado', 'apps vigiados'));
  $('#estado').innerHTML = `<div class="estado-t"><i class="dot ${dot}"></i><b>${esc(titulo)}</b></div>
    <ul>${itens.map((i) => `<li>${esc(i)}</li>`).join('')}</ul>
    ${!s.admin && !desligado.length && NATIVO ? '<button class="btn sm primary" data-ativar>Ativar bloqueio</button>' : ''}`;

  const av = $('#aviso');
  if (desligado.length) {
    av.className = 'aviso bad';
    av.innerHTML = `<p><b>O Firewall do Windows está desligado</b> na rede em uso (${esc(desligado.map((p) => PERFIS[p.nome] || p.nome).join(', '))}). Sem ele, nenhum bloqueio vale. Ligue em Segurança do Windows → Firewall e proteção de rede.</p>`;
    av.hidden = false;
  } else if (!s.admin && (S.pagina === 'apps' || S.pagina === 'regras')) {
    av.className = 'aviso';
    av.innerHTML = `<p><b>Modo leitura.</b> Dá pra ver e vigiar tudo, mas bloquear precisa da permissão de administrador do Windows.</p>
      ${NATIVO ? '<button class="btn sm primary" data-ativar>Ativar bloqueio</button>' : ''}`;
    av.hidden = false;
  } else if (s.monitor.erro) {
    av.className = 'aviso bad';
    av.innerHTML = `<p><b>Erro no monitor:</b> ${esc(s.monitor.erro)}</p>`;
    av.hidden = false;
  } else {
    av.hidden = true;
  }
  const modo = $('#modo');
  modo.innerHTML = `<i class="dot ${rt ? 'ok' : 'warn'}"></i>${rt ? 'Tempo real' : 'Verificando a cada 1 s'}`;
  modo.title = rt ? 'O Windows avisa na hora cada programa que abre e cada conexão.'
    : `Sem eventos em tempo real${s.monitor.motivo ? ` (${s.monitor.motivo})` : ''}. Programas muito rápidos podem passar batido.`;
}

function pedirBloqueio() {
  if (NATIVO) toast('Bloquear precisa da permissão de administrador do Windows.', { acao: { texto: 'Ativar bloqueio', fn: ativarBloqueio } });
  else toast('Bloquear precisa de administrador: feche e abra pelo vigia-navegador.bat aceitando o pedido do Windows.', { erro: true });
}

async function ativarBloqueio() {
  if (!NATIVO) return;
  toast('Aceite o pedido do Windows…');
  try { await NATIVO.pedirAdmin(); } catch (e) { erroToast(e); }
}

// ------------------------------------------------------------------ navegação
// Grupos do menu (Rede, Logs...): abrem e fecham; o app lembra quais ficaram fechados.
function aplicarGrupos(fechados) {
  $$('.nav .grupo').forEach((g) => {
    const fechado = fechados.includes(g.dataset.grupo);
    g.classList.toggle('fechado', fechado);
    g.querySelector('.grupo-t').setAttribute('aria-expanded', String(!fechado));
  });
}
function alternarGrupo(g) {
  g.classList.toggle('fechado');
  g.querySelector('.grupo-t').setAttribute('aria-expanded', String(!g.classList.contains('fechado')));
  const fechados = $$('.nav .grupo.fechado').map((x) => x.dataset.grupo).join(',');
  if (NATIVO) salvarPrefs({ menuFechado: fechados });
  else sessionStorage.setItem('vigia-menu', fechados);
}
function abrirPagina(p) {
  S.pagina = p;
  if (NATIVO && NATIVO.pagina) NATIVO.pagina(p);
  $$('.nav [data-page]').forEach((b) => {
    b.classList.toggle('on', b.dataset.page === p && (!b.dataset.aba || b.dataset.aba === abaDe(p)));
  });
  if (p === 'logs') aplicarSecaoLogs();
  $$('.page').forEach((s) => s.classList.toggle('on', s.id === 'page-' + p));
  aoAbrirPagina(p);
  $('.main').scrollTop = 0;
  renderEstado();
  if (p === 'atividade') { S.assinaturas = {}; atualizarMonitor(); }
  if (p === 'regras') carregarRegras();
  if (p === 'investigar') { carregarAuditoria(); carregarBits(); }
  if (p === 'logs' && !S.logs) carregarLogs();
  if (p === 'config') carregarConfig();
}

// ------------------------------------------------------------------ apps
async function carregarApps(refresh = false) {
  S.carregandoApps = true;
  if (!S.apps.length || refresh) renderApps();
  try {
    S.apps = await api('/api/apps' + (refresh ? '?refresh=1' : ''));
  } catch (e) {
    erroToast(e);
  }
  S.carregandoApps = false;
  renderApps();
  if (S.painel) renderPainel();
}

const appPorId = (id) => S.apps.find((a) => a.id === id);

function appsFiltrados() {
  const q = S.busca.trim().toLowerCase();
  return S.apps.filter((a) => {
    if (S.filtro === 'bloqueado' && a.status === 'liberado') return false;
    if (S.filtro === 'vigiado' && !a.vigiado) return false;
    if (!q) return true;
    return `${a.nome} ${a.editora} ${a.pasta}`.toLowerCase().includes(q);
  });
}

function renderApps() {
  const lista = $('#apps-lista');
  const nb = S.apps.filter((a) => a.status !== 'liberado').length;
  const nv = S.apps.filter((a) => a.vigiado).length;
  $('#f-n-todos').textContent = S.apps.length || '';
  $('#f-n-vigiado').textContent = nv || '';
  $('#f-n-bloqueado').textContent = nb || '';
  $('#nav-n-apps').textContent = S.apps.length || '';
  const btn = $('#btn-scan');
  btn.disabled = S.carregandoApps;
  if (!S.apps.length) {
    lista.innerHTML = S.carregandoApps
      ? '<p class="dica">Procurando os apps instalados (registro do Windows, Menu Iniciar e pastas)…</p>' + '<div class="skel"></div>'.repeat(7)
      : '<div class="vazio"><b>Nenhum app encontrado</b>Use “Adicionar app” pra escolher um .exe.</div>';
    return;
  }
  const arr = appsFiltrados();
  if (!arr.length) {
    lista.innerHTML = S.busca
      ? `<div class="vazio"><b>Nada encontrado pra “${esc(S.busca)}”</b>Se o app não está na lista, adicione pelo caminho do .exe.<br><button class="btn ghost" data-add>Adicionar app</button></div>`
      : S.filtro === 'vigiado'
        ? '<div class="vazio"><b>Nenhum app vigiado</b>Clique em “Vigiar” num app pra ver o que ele abre e com quem conversa.</div>'
        : '<div class="vazio"><b>Nenhum app bloqueado</b>Use o interruptor de internet de um app pra bloquear.</div>';
    return;
  }
  let html = '';
  if (S.filtro === 'todos' && !S.busca) {
    const dest = arr.filter((a) => a.vigiado || a.status !== 'liberado');
    const resto = arr.filter((a) => !(a.vigiado || a.status !== 'liberado'));
    if (dest.length) html += `<div class="secao">Vigiados e bloqueados</div>${dest.map(appHTML).join('')}<div class="secao">Todos os apps</div>`;
    html += resto.map(appHTML).join('');
  } else {
    html = arr.map(appHTML).join('');
  }
  lista.innerHTML = html;
  hidratarIcones(lista);
}

function netInfo(a) {
  if (a.status === 'bloqueado') return { cls: 'bloq', txt: 'Bloqueada', aria: 'false' };
  if (a.status === 'parcial') return { cls: 'parc', txt: `Parcial · ${a.n_bloq}/${a.exes.length}`, aria: 'mixed' };
  return { cls: '', txt: 'Liberada', aria: 'true' };
}

function appHTML(a) {
  const sub = [a.editora, a.versao].filter(Boolean).join(' · ') || a.pasta;
  const n = netInfo(a);
  return `<div class="app ${a.status}" role="listitem" data-id="${esc(a.id)}" tabindex="0" aria-label="${esc(a.nome)}">
    ${iconeHTML(a.nome, a.icone)}
    <div class="info">
      <div class="nome">${esc(a.nome)}</div>
      <div class="sub" title="${esc(a.pasta)}">${esc(sub)}</div>
    </div>
    <div class="tags">${a.origem === 'manual' ? '<span class="pill">adicionado por você</span>' : ''}</div>
    <button class="btn sm vig ${a.vigiado ? 'on' : 'ghost'}" data-act="vigiar" aria-pressed="${a.vigiado}"
      title="${a.vigiado ? 'Parar de vigiar' : 'Ver o que esse app abre e com quem ele conversa'}">${IC.olho}${a.vigiado ? 'Vigiando' : 'Vigiar'}</button>
    <div class="net">
      <span class="net-t ${n.cls}"><small>Internet</small>${esc(n.txt)}</span>
      <button class="switch" role="switch" data-act="net" aria-checked="${n.aria}" ${S.admin ? '' : 'aria-disabled="true"'}
        aria-label="Internet de ${esc(a.nome)}" title="${a.status === 'parcial' ? 'Alguns executáveis estão bloqueados: abra pra ver' : a.status === 'bloqueado' ? 'Clique pra liberar a internet' : 'Clique pra bloquear a internet'}"></button>
    </div>
    ${IC.seta}
  </div>`;
}

async function onListaClick(ev) {
  if (ev.target.closest('[data-add]')) { abrirAdd(); return; }
  const row = ev.target.closest('.app');
  if (!row) return;
  const a = appPorId(row.dataset.id);
  if (!a) return;
  const el = ev.target.closest('[data-act]');
  if (!el) { abrirPainel(a.id); return; }
  if (el.dataset.act === 'net') alternarInternet(a, el);
  if (el.dataset.act === 'vigiar') alternarVigia(a, el);
}

async function alternarInternet(a, el) {
  if (!S.admin) { pedirBloqueio(); return; }
  if (a.status === 'parcial' && el && el.closest('.app')) { abrirPainel(a.id); return; }
  const bloquear = a.status === 'liberado';
  try {
    await ocupado(el, async () => {
      if (el) el.setAttribute('aria-checked', String(!bloquear));
      await api(bloquear ? '/api/bloquear' : '/api/desbloquear', { id: a.id });
      await carregarApps();
    });
    toast(`${a.nome}: internet ${bloquear ? 'bloqueada' : 'liberada'}.`, {
      acao: { texto: 'Desfazer', fn: () => { const x = appPorId(a.id); if (x) alternarInternet(x, null); } },
    });
  } catch (e) {
    erroToast(e);
    renderApps();
  }
}

async function alternarVigia(a, el) {
  const vigiar = !a.vigiado;
  try {
    await ocupado(el, () => api(vigiar ? '/api/vigiar' : '/api/desvigiar', { id: a.id }));
    a.vigiado = vigiar;
    renderApps();
    if (S.painel === a.id) renderPainel();
    carregarStatus().catch(() => {});
    toast(vigiar ? `Vigiando ${a.nome}.` : `${a.nome} não está mais sendo vigiado.`, vigiar
      ? { acao: { texto: 'Ver atividade', fn: () => abrirPagina('atividade') } }
      : {});
  } catch (e) { erroToast(e); }
}

// ------------------------------------------------------------------ painel de detalhes
function abrirPainel(id) {
  S.painel = id;
  renderPainel();
  $('#painel').hidden = false;
  $('#painel-fundo').hidden = false;
  setTimeout(() => { const x = $('#painel .x'); if (x) x.focus(); }, 30);
}

function fecharPainel() {
  S.painel = null;
  $('#painel').hidden = true;
  $('#painel-fundo').hidden = true;
}

function renderPainel() {
  const a = appPorId(S.painel);
  if (!a) { fecharPainel(); return; }
  const n = netInfo(a);
  const sub = [a.editora, a.versao && `versão ${a.versao}`].filter(Boolean).join(' · ');
  const descNet = a.status === 'bloqueado' ? 'Bloqueada pra todos os executáveis do app.'
    : a.status === 'parcial' ? `Bloqueada só pra ${plural(a.n_bloq, 'executável', 'executáveis')}. Use o interruptor pra bloquear todos.`
      : 'Liberada. Desligue pra impedir o app de usar a rede.';
  const exes = a.exes.map((e) => {
    const bloq = e.saida;
    const st = bloq ? 'bloqueado' : e.outras ? 'bloqueado por regra do Windows' : 'liberado';
    return `<div class="exe">
      <span class="n" title="${esc(e.caminho)}">${esc(e.rel)}</span>
      <span class="s ${bloq || e.outras ? 'bloq' : ''}">${st}</span>
      <button class="switch" role="switch" data-exe="${esc(e.caminho)}" aria-checked="${!bloq}" ${S.admin ? '' : 'aria-disabled="true"'}
        aria-label="Internet de ${esc(e.rel)}"></button>
    </div>`;
  }).join('');
  $('#painel').innerHTML = `
    <div class="painel-h">
      ${iconeHTML(a.nome, a.icone, true)}
      <div><h2 id="painel-nome">${esc(a.nome)}</h2>${sub ? `<p>${esc(sub)}</p>` : ''}</div>
      <button class="x" data-fechar aria-label="Fechar">×</button>
    </div>
    <div class="painel-c">
      <div class="controle">
        <span><b>Internet <span class="net-t ${n.cls}">· ${esc(n.txt.toLowerCase())}</span></b><small>${esc(descNet)}</small></span>
        <button class="switch" role="switch" data-act="net-tudo" aria-checked="${a.status === 'liberado'}" ${S.admin ? '' : 'aria-disabled="true"'} aria-label="Internet do app"></button>
      </div>
      <div class="controle">
        <span><b>Vigiar este app</b><small>Mostra o que ele abrir e com quem conversar, e avisa quando algo parecer disfarçado.</small></span>
        <button class="switch" role="switch" data-act="vigiar" aria-checked="${a.vigiado}" aria-label="Vigiar"></button>
      </div>
      ${a.vigiado ? '<button class="btn link" data-act="atividade">Ver a atividade deste app →</button>' : ''}
      <section>
        <h3>Detalhes</h3>
        <dl class="dl">
          <dt>Pasta</dt><dd class="mono">${esc(a.pasta)}</dd>
          <dt>Encontrado em</dt><dd>${esc(ORIGEM[a.origem] || a.origem)}</dd>
          ${a.outras ? `<dt>Outras regras</dt><dd>${plural(a.outras, 'regra de bloqueio', 'regras de bloqueio')} criada(s) fora do Vigia</dd>` : ''}
        </dl>
        ${NATIVO ? `<div class="linha-btn"><button class="btn ghost sm" data-act="explorer">${IC.pasta}Mostrar no Explorer</button></div>` : ''}
      </section>
      <section>
        <h3>Executáveis (${a.exes.length}${a.truncado ? '+' : ''})</h3>
        ${a.exes.length ? `<p class="dica">O firewall bloqueia por executável. Dá pra bloquear só alguns.</p><div class="exes">${exes}</div>`
          : '<p class="dica">Nenhum .exe encontrado nessa pasta.</p>'}
        ${a.truncado ? '<p class="dica">Pasta grande: mostrando só os primeiros executáveis.</p>' : ''}
      </section>
      ${a.origem === 'manual' ? '<div><button class="btn danger-o sm" data-act="remover">Remover da lista</button></div>' : ''}
    </div>`;
  hidratarIcones($('#painel'));
}

async function onPainelClick(ev) {
  if (ev.target.closest('[data-fechar]')) { fecharPainel(); return; }
  const a = appPorId(S.painel);
  if (!a) return;
  const sw = ev.target.closest('[data-exe]');
  if (sw) {
    if (!S.admin) { pedirBloqueio(); return; }
    const caminho = sw.dataset.exe;
    const bloquear = sw.getAttribute('aria-checked') === 'true';
    try {
      await ocupado(sw, async () => {
        await api(bloquear ? '/api/bloquear' : '/api/desbloquear', { caminhos: [caminho], rotulo: a.nome });
        await carregarApps();
      });
      toast(`${base(caminho)}: internet ${bloquear ? 'bloqueada' : 'liberada'}.`);
    } catch (e) { erroToast(e); }
    return;
  }
  const el = ev.target.closest('[data-act]');
  if (!el) return;
  const act = el.dataset.act;
  if (act === 'net-tudo') {
    if (!S.admin) { pedirBloqueio(); return; }
    if (a.status === 'parcial') { // parcial: o interruptor bloqueia o resto
      try {
        await ocupado(el, async () => { await api('/api/bloquear', { id: a.id }); await carregarApps(); });
        toast(`${a.nome}: internet bloqueada.`);
      } catch (e) { erroToast(e); }
      return;
    }
    alternarInternet(a, el);
  } else if (act === 'vigiar') {
    alternarVigia(a, el);
  } else if (act === 'atividade') {
    fecharPainel();
    abrirPagina('atividade');
  } else if (act === 'explorer') {
    NATIVO.mostrarArquivo(a.icone && a.icone.toLowerCase().startsWith(a.pasta.toLowerCase()) ? a.icone : a.pasta);
  } else if (act === 'remover') {
    try {
      await ocupado(el, () => api('/api/apps/remover', { id: a.id }));
      fecharPainel();
      toast(`${a.nome} saiu da lista.`);
      carregarApps();
    } catch (e) { erroToast(e); }
  }
}

// ------------------------------------------------------------------ adicionar app
function abrirAdd(caminho = '') {
  $('#add').hidden = false;
  $('#add-fundo').hidden = false;
  if (caminho) $('#add-path').value = caminho;
  setTimeout(() => $('#add-path').focus(), 30);
}
function fecharAdd() {
  $('#add').hidden = true;
  $('#add-fundo').hidden = true;
  $('#add-soltar').classList.remove('sobre');
}

async function escolher(btn, modo) {
  try {
    const caminho = NATIVO
      ? await ocupado(btn, () => NATIVO.escolher(modo))
      : ((await ocupado(btn, () => api('/api/escolher', { modo }))) || {}).caminho;
    if (caminho) $('#add-path').value = caminho;
  } catch (e) { erroToast(e); }
}

async function adicionar(btn, caminho, vigiar) {
  caminho = String(caminho || '').trim().replace(/^"|"$/g, '');
  if (!caminho) { toast('Escolha ou cole o caminho do .exe ou da pasta.', { erro: true }); $('#add-path').focus(); return; }
  try {
    const r = await ocupado(btn, () => api('/api/apps/adicionar', { caminho, vigiar }));
    $('#add-path').value = '';
    fecharAdd();
    S.busca = '';
    $('#busca').value = '';
    abrirPagina('apps');
    await carregarApps();
    carregarStatus().catch(() => {});
    const a = appPorId(r.id);
    toast(vigiar && r.vigiado ? `Vigiando ${r.vigiado.nome}.` : `${a ? a.nome : 'App'} adicionado à lista.`,
      vigiar ? { acao: { texto: 'Ver atividade', fn: () => abrirPagina('atividade') } } : {});
    const el = document.querySelector(`.app[data-id="${CSS.escape(r.id)}"]`);
    if (el) el.scrollIntoView({ block: 'center' });
  } catch (e) { erroToast(e); }
}

// Arrastar um .exe (ou pasta) do Explorer pra janela = adicionar e vigiar.
function ligarArrastar() {
  if (!NATIVO) return;
  const soltar = $('#soltar');
  const area = $('#add-soltar');
  let dentro = 0;
  const temArquivo = (e) => [...(e.dataTransfer?.types || [])].includes('Files');
  window.addEventListener('dragenter', (e) => {
    if (!temArquivo(e)) return;
    dentro++;
    if ($('#add').hidden) soltar.hidden = false; else area.classList.add('sobre');
  });
  window.addEventListener('dragleave', () => {
    dentro = Math.max(0, dentro - 1);
    if (!dentro) { soltar.hidden = true; area.classList.remove('sobre'); }
  });
  window.addEventListener('dragover', (e) => { if (temArquivo(e)) e.preventDefault(); });
  window.addEventListener('drop', (e) => {
    e.preventDefault();
    dentro = 0;
    soltar.hidden = true;
    area.classList.remove('sobre');
    const f = e.dataTransfer && e.dataTransfer.files[0];
    const caminho = f ? NATIVO.caminhoDe(f) : '';
    if (!caminho) { toast('Não deu pra ler o caminho desse arquivo.', { erro: true }); return; }
    if (!$('#add').hidden) { $('#add-path').value = caminho; $('#add-ok').focus(); return; }
    adicionar(null, caminho, true);
  });
}

// ------------------------------------------------------------------ atividade (monitor)
async function atualizarMonitor() {
  try { S.mon = await api('/api/monitor'); } catch { return; }
  atualizarBadge();
  if (S.pagina === 'atividade') renderAtividade();
}

const chaveAlerta = (a) => `${Math.round(a.t)}-${a.id}`;
const alertasVisiveis = () => ((S.mon && S.mon.alertas) || []).filter((a) => !S.dispensados.has(chaveAlerta(a)));

function atualizarBadge() {
  const al = alertasVisiveis().filter((a) => a.sev !== 'info');
  if (S.pagina === 'atividade') {
    S.vistos = Math.max(S.vistos, ...al.map((a) => a.id), 0);
    sessionStorage.setItem('vigia-vistos', S.vistos);
  }
  const novos = al.filter((a) => a.id > S.vistos);
  const b = $('#badge');
  b.textContent = novos.length;
  b.className = 'badge' + (novos.some((a) => a.sev === 'alta') ? '' : ' media');
  b.hidden = !novos.length;
}

function cadeiaHTML(cad) {
  if (!cad || !cad.length) return '';
  return '<div class="cadeia">' + cad.map((c, i) => {
    const eu = i === cad.length - 1 && cad.length > 1;
    return `<span class="p ${eu ? 'eu' : ''}" title="${esc(c.caminho || '')}${c.pid ? ` (PID ${c.pid})` : ''}">${esc(c.nome || base(c.caminho) || '?')}</span>`
      + (c.disfarce ? `<span class="pill warn" title="O processo disse ser filho de ${esc(c.disfarce)}">fingiu ser filho de ${esc(c.disfarce)}</span>` : '');
  }).join('<span class="sep">›</span>') + '</div>';
}

function renderAtividade() {
  const m = S.mon;
  if (!m) return;
  const verInfo = $('#ver-info').checked;
  const al = alertasVisiveis().filter((a) => verInfo || a.sev !== 'info');
  if (mudou('alertas', [al.map((a) => a.id), S.admin])) renderAlertas(al);
  if (mudou('arvores', [m.arvores, S.apps.length])) renderArvores(m.arvores);
  if (!S.pausado) renderConexoes(m.conexoes);
}

function renderAlertas(lista) {
  const al = [...lista].reverse();
  const nVig = S.mon.arvores.length;
  $('#alertas').innerHTML = al.length ? al.map((a) => {
    const [rot, cls] = SEV[a.sev] || SEV.info;
    const cat = (S.mon.categorias || {})[a.tipo];
    return `<div class="alerta ${esc(a.sev)}">
      <div class="corpo">
        <div class="topo"><span class="pill ${cls}">${rot}</span>${cat ? `<b class="alerta-cat">${esc(cat[0])}</b>` : ''}<span>${hora(a.t)}</span>${a.vigia ? `<span>· ${esc(a.vigia)}</span>` : ''}</div>
        <div class="msg">${esc(a.msg)}</div>
        ${cat && cat[1] ? `<p class="dica alerta-porque">${esc(cat[1])}</p>` : ''}
        ${cadeiaHTML(a.cadeia)}
        ${a.cmd ? `<details class="cmdbox"><summary>Ver comando usado</summary><div class="cmd">${esc(a.cmd)}</div></details>` : ''}
        <div class="acoes">
          ${a.caminho && a.sev !== 'info' ? `<button class="btn sm danger-o" data-bloq="${esc(a.caminho)}" data-nome="${esc(a.nome)}">Bloquear internet de ${esc(a.nome)}</button>` : ''}
          <button class="btn sm ghost" data-dispensar="${esc(chaveAlerta(a))}">Dispensar</button>
        </div>
      </div>
    </div>`;
  }).join('')
    : `<div class="vazio"><b>Tudo tranquilo</b>${nVig
      ? 'Nenhum comportamento suspeito dos apps vigiados até agora.'
      : 'Vigie um app pra ver aqui quando ele abrir outro programa ou se conectar de um jeito suspeito.<br><button class="btn ghost" data-ir="apps">Escolher apps pra vigiar</button>'}</div>`;
}

function noHTML(n, raiz, bloqueado) {
  const rem = n.remotos.slice(0, 3).map((r) => `${r.host || r.ip}:${r.porta}`).join(', ');
  const remTitle = n.remotos.map((r) => `${r.host ? r.host + '  ' : ''}${fmtEnd(r.ip, r.porta)}`).join('\n');
  return `<div class="no ${raiz ? 'raiz' : ''}">
    <div class="n">
      <span class="nm ${n.vivo ? '' : 'morto'}" title="${esc(n.caminho || '')}">${esc(n.nome)}</span>
      <span class="dica">PID ${n.pid}${n.vivo ? '' : ' · encerrado'}</span>
      ${n.derivado ? (bloqueado && n.n_remotos ? '<span class="pill bad">furou o bloqueio</span>' : '<span class="pill">aberto pelo app</span>') : ''}
      ${n.disfarce ? `<span class="pill warn">fingiu ser filho de ${esc(n.disfarce)}</span>` : ''}
      ${n.n_remotos ? `<span class="rem" title="${esc(remTitle)}">→ ${esc(rem)}${n.n_remotos > 3 ? ` +${n.n_remotos - 3}` : ''}</span>` : ''}
    </div>
    ${n.cmd && n.derivado ? `<details class="cmdbox"><summary>comando</summary><div class="cmd">${esc(n.cmd)}</div></details>` : ''}
    ${n.filhos.map((f) => noHTML(f, false, bloqueado)).join('')}
  </div>`;
}

function renderArvores(arv) {
  const el = $('#arvores');
  el.innerHTML = arv.length ? arv.map((t) => {
    const a = appPorId(t.id);
    return `<div class="arv">
      <div class="arv-h">
        ${iconeHTML(t.nome, a && a.icone)}
        <div><b>${esc(t.nome)}${t.bloqueado ? ' <span class="pill bad">bloqueado</span>' : ''}</b><small>${t.vivos ? plural(t.vivos, 'processo rodando', 'processos rodando') : 'não está rodando'}${t.derivados_vivos ? ` · ${t.derivados_vivos} ${t.derivados_vivos === 1 ? 'dele' : 'deles'} de fora da pasta` : ''}</small></div>
        <button class="btn ghost sm" data-exportar="${esc(t.id)}">Exportar</button>
        <button class="btn ghost sm" data-desvigiar="${esc(t.id)}">Parar de vigiar</button>
      </div>
      ${t.raizes.length ? t.raizes.map((r) => noHTML(r, true, t.bloqueado)).join('') : '<p class="dica">Abra o app pra ver o que ele faz.</p>'}
    </div>`;
  }).join('')
    : '<div class="vazio"><b>Nenhum app vigiado</b>Clique em “Vigiar” num app da lista, ou numa conexão abaixo.<br><button class="btn ghost" data-ir="apps">Ir pra Apps</button></div>';
  hidratarIcones(el);
}

function pesoConexao(c) {
  if (c.flags.includes('derivado')) return 0;
  if (c.flags.includes('ferramenta')) return 1;
  if (c.flags.includes('vigiado')) return 2;
  if (c.tipo === 'internet') return 3;
  if (c.tipo === 'lan') return 4;
  return 5;
}

function renderConexoes(todas) {
  const q = $('#busca-con').value.trim().toLowerCase();
  const f = S.conFiltro;
  const cs = todas.filter((c) => {
    if (c.pid === 0) return false;
    if (f === 'marcadas' && !c.flags.length) return false;
    if (f === 'internet' && !c.flags.length && !(c.proto === 'TCP' && c.tipo === 'internet')) return false;
    if (f === 'todas' && c.proto === 'TCP' && c.tipo === 'local') return false;
    if (q && !`${c.nome} ${c.caminho || ''} ${c.remoto || ''} ${c.host || ''} ${c.servicos.join(' ')} ${c.cadeia.join(' ')}`.toLowerCase().includes(q)) return false;
    return true;
  }).sort((a, b) => pesoConexao(a) - pesoConexao(b) || a.nome.localeCompare(b.nome));
  $('#con-count').textContent = `${cs.length} de ${todas.length}`;
  const bloqueados = new Set(((S.mon && S.mon.arvores) || []).filter((t) => t.bloqueado).map((t) => t.nome));
  $('#tbl-con tbody').innerHTML = cs.slice(0, 400).map((c) => {
    const furou = c.flags.includes('derivado') && bloqueados.has(c.vigia);
    const cls = furou ? 'derivado' : c.flags.includes('ferramenta') ? 'ferramenta' : c.flags.length ? 'vigiado' : '';
    const pills = [
      c.flags.includes('derivado') ? (furou ? `<span class="pill bad">furou o bloqueio de ${esc(c.vigia)}</span>`
        : `<span class="pill">aberto por ${esc(c.vigia)}</span>`) : '',
      c.flags.includes('vigiado') ? '<span class="pill info">vigiado</span>' : '',
      c.flags.includes('ferramenta') ? '<span class="pill warn">ferramenta do Windows</span>' : '',
    ].join(' ');
    const remoto = c.remoto
      ? `${c.host ? `<div>${esc(c.host)}</div>` : ''}<div class="${c.host ? 'sub' : ''} mono">${esc(fmtEnd(c.remoto, c.rporta))}</div>${c.tipo === 'lan' ? '<div class="sub">rede local</div>' : ''}`
      : `<span class="dica">porta ${c.lporta} aberta</span>`;
    return `<tr class="${cls}">
      <td><b>${esc(c.nome)}</b>
        <div class="sub" title="${esc(c.caminho || '')}">PID ${c.pid}${c.caminho ? ' · ' + esc(c.caminho) : ''}</div>
        ${c.servicos.length ? `<div class="sub" title="${esc(c.servicos.join(', '))}">serviços: ${esc(c.servicos.join(', '))}</div>` : ''}</td>
      <td>${c.cadeia.length > 1 ? `<span title="${esc(c.cmd || '')}">${esc(c.cadeia.join(' › '))}</span>` : '<span class="dica">—</span>'} ${pills}</td>
      <td>${remoto}</td>
      <td><span class="dica">${c.proto}</span> ${esc(ESTADOS[c.estado] ?? c.estado)}</td>
      <td class="act">
        ${c.caminho && !c.vigia ? `<button class="btn ghost sm" data-vigiar="${esc(c.caminho)}">Vigiar</button>` : ''}
        ${c.caminho ? `<button class="btn ghost sm" data-bloq="${esc(c.caminho)}" data-nome="${esc(c.nome)}">Bloquear</button>` : ''}
      </td>
    </tr>`;
  }).join('') || `<tr><td colspan="5" class="vazio-td">${f === 'marcadas'
    ? 'Nenhuma conexão dos apps vigiados agora.' : 'Nenhuma conexão com esse filtro.'}</td></tr>`;
}

async function bloquearCaminho(btn, caminho, nome) {
  if (!S.admin) { pedirBloqueio(); return; }
  // Programa do Windows: o motor pede confirmação numa janela própria, avisando que vale pra todos.
  try {
    await ocupado(btn, () => api('/api/bloquear', { caminhos: [caminho], rotulo: nome }));
    toast(`${nome}: internet bloqueada.`, {
      acao: { texto: 'Desfazer', fn: () => api('/api/desbloquear', { caminhos: [caminho] }).then(() => toast(`${nome}: internet liberada.`)).catch(erroToast) },
    });
    if (S.apps.length) carregarApps();
  } catch (e) { erroToast(e); }
}

async function onAtividadeClick(ev) {
  const b = ev.target.closest('button');
  if (!b) return;
  try {
    if (b.dataset.bloq) {
      await bloquearCaminho(b, b.dataset.bloq, b.dataset.nome || base(b.dataset.bloq));
    } else if (b.dataset.dispensar) {
      S.dispensados.add(b.dataset.dispensar);
      localStorage.setItem('vigia-dispensados', JSON.stringify([...S.dispensados].slice(-500)));
      atualizarBadge();
      renderAtividade();
    } else if (b.dataset.ir) {
      abrirPagina(b.dataset.ir);
    } else if (b.dataset.vigiar) {
      const w = await ocupado(b, () => api('/api/vigiar', { caminho: b.dataset.vigiar }));
      toast(`Vigiando ${w.nome}.`);
      S.apps.forEach((a) => { if (a.id === w.id) a.vigiado = true; });
      atualizarMonitor();
      carregarStatus().catch(() => {});
    } else if (b.dataset.exportar) {
      abrirExportar(b.dataset.exportar);
    } else if (b.dataset.desvigiar) {
      await ocupado(b, () => api('/api/desvigiar', { id: b.dataset.desvigiar }));
      S.apps.forEach((a) => { if (a.id === b.dataset.desvigiar) a.vigiado = false; });
      atualizarMonitor();
      carregarStatus().catch(() => {});
    }
  } catch (e) { erroToast(e); }
}

// ------------------------------------------------------------------ regras
let REGRAS = null;
async function carregarRegras() {
  if (!REGRAS) $('#regras-vigia').innerHTML = '<p class="dica"><span class="spin"></span> Lendo o firewall…</p>';
  let r;
  try { r = await api('/api/regras'); } catch (e) { erroToast(e); return; }
  REGRAS = r;
  $('#regras-n').textContent = r.vigia.length ? plural(r.vigia.length, 'programa', 'programas') : '';
  $('#regras-vigia').innerHTML = r.vigia.length
    ? `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>Programa</th><th>Bloqueia</th><th><span class="sr">Ações</span></th></tr></thead><tbody>${r.vigia.map((x) => `<tr>
        <td><b>${esc(base(x.caminho))}</b><div class="sub" title="${esc(x.caminho)}">${esc(x.caminho)}</div></td>
        <td>${[x.saida && 'saída', x.entrada && 'entrada'].filter(Boolean).join(' e ')}${x.ativa ? '' : ' <span class="pill">desativada</span>'}</td>
        <td class="act"><button class="btn ghost sm" data-desbloq="${esc(x.caminho)}">Liberar</button></td></tr>`).join('')}</tbody></table></div>`
    : '<div class="vazio"><b>Nenhum bloqueio ainda</b>Bloqueie um app pelo interruptor de internet na lista de Apps.</div>';
  $('#endurecimento').innerHTML = r.endurecimento.map((h) => {
    const rc = { baixo: 'ok', medio: 'warn', 'médio': 'warn', alto: 'bad' }[h.risco] || '';
    return `<div class="item" role="listitem">
      <div><b>${esc(h.nome)}</b> <span class="pill ${rc}">risco ${esc(h.risco)}</span>${h.parcial ? ' <span class="pill warn">parcial</span>' : ''}
        <div class="d">${esc(h.desc)}</div></div>
      <span class="st ${h.bloqueado ? 'bloq' : ''}">${h.bloqueado ? 'Bloqueada' : 'Liberada'}</span>
      <button class="switch perigo" role="switch" data-hard="${esc(h.nome)}" data-risco="${esc(h.risco)}" aria-checked="${h.bloqueado}"
        ${S.admin ? '' : 'aria-disabled="true"'} aria-label="Bloquear internet de ${esc(h.nome)}"></button>
    </div>`;
  }).join('');
  $('#outras-count').textContent = `(${r.outras.length})`;
  $('#regras-outras').innerHTML = r.outras.length
    ? `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>Nome</th><th>Programa</th><th>Direção</th></tr></thead><tbody>${r.outras.slice(0, 600).map((x) => `<tr>
        <td>${esc(x.nome)}${x.ativa ? '' : ' <span class="pill">desativada</span>'}</td><td class="mono">${esc(x.caminho)}</td><td>${esc(x.direcao)}</td></tr>`).join('')}</tbody></table></div>`
    : '<p class="dica">Nenhuma.</p>';
}

async function onRegrasClick(ev) {
  const b = ev.target.closest('button');
  if (!b) return;
  try {
    if (b.dataset.desbloq) {
      if (!S.admin) { pedirBloqueio(); return; }
      await ocupado(b, () => api('/api/desbloquear', { caminhos: [b.dataset.desbloq] }));
      toast(`${base(b.dataset.desbloq)}: internet liberada.`);
      carregarRegras();
    } else if (b.dataset.hard) {
      if (!S.admin) { pedirBloqueio(); return; }
      const ligar = b.getAttribute('aria-checked') !== 'true';
      // A confirmação (com o aviso de risco) é feita pelo motor, numa janela protegida.
      await ocupado(b, () => api('/api/endurecimento', { nome: b.dataset.hard, ligar }));
      toast(`${b.dataset.hard}: internet ${ligar ? 'bloqueada' : 'liberada'}.`);
      carregarRegras();
    } else if (b.id === 'btn-hard-baixo') {
      if (!S.admin) { pedirBloqueio(); return; }
      const alvo = (REGRAS ? REGRAS.endurecimento : []).filter((h) => h.risco === 'baixo' && !h.bloqueado);
      if (!alvo.length) { toast('As ferramentas de risco baixo já estão bloqueadas.'); return; }
      await ocupado(b, () => api('/api/endurecimento', { nomes: alvo.map((h) => h.nome), ligar: true }));
      toast(`${plural(alvo.length, 'ferramenta bloqueada', 'ferramentas bloqueadas')}.`);
      carregarRegras();
    } else if (b.id === 'btn-rm-todas') {
      if (!S.admin) { pedirBloqueio(); return; }
      const r = await ocupado(b, () => api('/api/regras/remover-todas', {}));
      toast(`${plural(r.feitos, 'regra removida', 'regras removidas')}.`);
      carregarRegras();
      carregarApps();
    }
  } catch (e) { erroToast(e); }
}

// ------------------------------------------------------------------ investigar (registro do Windows)
async function carregarAuditoria() {
  const el = $('#aud-status');
  let s;
  try { s = await api('/api/auditoria'); } catch { el.innerHTML = ''; return; }
  if (s.conexoes == null) {
    el.innerHTML = `<span class="pill">${esc(s.erro || 'status desconhecido')}</span>`;
  } else {
    const c = s.conexoes.sucesso;
    const p = s.processos.sucesso;
    el.innerHTML = `<span class="pill ${c ? 'ok' : ''}">conexões: ${c ? 'anotando' : 'desligado'}</span>
      <span class="pill ${p ? 'ok' : ''}">programas: ${p ? 'anotando' : 'desligado'}</span>
      <span class="pill ${s.linha_comando ? 'ok' : ''}">comandos: ${s.linha_comando ? 'sim' : 'não'}</span>
      ${s.log_mb ? `<span class="dica">registro: ${s.log_mb} MB</span>` : ''}`;
    $('#aud-ligar').hidden = !!(c && p);
  }
  $('#aud-ligar').disabled = !s.admin;
  $('#aud-desligar').disabled = !s.admin;
  $('#aud-analisar').disabled = !s.admin;
  if (!s.admin) $('#aud-res').innerHTML = '<p class="txt">Ler o registro de Segurança do Windows precisa da permissão de administrador.</p>';
}

function secao(titulo, sev, itens, fn) {
  const cls = { alta: 'bad', media: 'warn', info: 'info' }[sev];
  return `<h3>${esc(titulo)}<span class="pill ${itens.length ? cls : ''}">${itens.length}</span></h3>`
    + (itens.length ? itens.slice(0, 100).map(fn).join('') : '<p class="dica">Nada encontrado.</p>');
}

const cadeiaAud = (ch) => cadeiaHTML((ch || []).map((c) => ({ nome: base(c.caminho) || '?', caminho: c.caminho, pid: c.pid })));

function linhaConexao(x, derivada) {
  const ult = (x.cadeia || [])[x.cadeia.length - 1] || {};
  return `<div class="linha">
    <div><b>${esc(base(x.caminho))}</b> → <span class="mono">${esc(fmtEnd(x.remoto, x.porta))}</span>
      <span class="dica">${esc(x.proto)} · ${x.saida ? 'saída' : 'entrada'} · ${x.n}× · última ${hora(x.ult)}${x.tipo === 'lan' ? ' · rede local' : ''}</span>
      ${derivada ? `<span class="pill bad">via ${esc(x.vigia)}</span>` : ''}</div>
    ${cadeiaAud(x.cadeia)}
    ${ult.cmd ? `<div class="cmd">${esc(ult.cmd)}</div>` : ''}
  </div>`;
}

function linhaFilho(x) {
  return `<div class="linha">
    <div><span class="dica mono">${hora(x.t)}</span> <b>${esc(base(x.caminho))}</b>
      ${x.lolbin ? '<span class="pill warn">ferramenta do Windows</span>' : ''} <span class="pill info">${esc(x.vigia)}</span></div>
    ${cadeiaAud(x.cadeia)}
    ${x.cmd ? `<div class="cmd">${esc(x.cmd)}</div>` : ''}
  </div>`;
}

function linhaResumo(x) {
  return `<div class="linha"><div><b>${esc(base(x.caminho))}</b> <span class="dica">${x.n}× · última ${hora(x.ult)}</span></div>
    <div class="mono dica">${esc(x.caminho)}</div>
    <div class="dica">${x.destinos.map(esc).join(', ')}</div></div>`;
}

async function analisar(btn) {
  const out = $('#aud-res');
  out.innerHTML = '<p class="dica"><span class="spin"></span> Lendo o registro de Segurança… pode levar alguns segundos.</p>';
  let r;
  try {
    r = await ocupado(btn, () => api('/api/auditoria/analisar?minutos=' + encodeURIComponent($('#aud-min').value)));
  } catch (e) {
    out.innerHTML = `<p class="txt">${esc(e.message)}</p>`;
    return;
  }
  out.innerHTML = `<div class="res">
    <p class="dica">${r.eventos} eventos lidos dos últimos ${r.minutos} min${r.truncado ? ' (limite atingido: só os mais recentes)' : ''}.
      ${r.tem_4688 ? '' : '<b>Nenhum registro de programa aberto</b>: ligue o registro pra ter as cadeias completas.'}</p>
    ${secao('Conexões de programas que um app vigiado iniciou', 'alta', r.derivadas, (x) => linhaConexao(x, true))}
    ${secao('Programas iniciados por apps vigiados', 'media', r.filhos, linhaFilho)}
    ${secao('Ferramentas do Windows que acessaram a rede', 'media', r.ferramentas, (x) => linhaConexao(x, false))}
    ${secao('Tentativas barradas pelo firewall', 'info', r.bloqueadas, linhaResumo)}
    ${secao('Conexões diretas dos apps vigiados', 'info', r.diretas, linhaResumo)}
  </div>`;
}

async function carregarBits(btn) {
  const el = $('#bits');
  let r;
  try { r = await ocupado(btn, () => api('/api/bits')); } catch { el.innerHTML = ''; return; }
  el.innerHTML = r.length
    ? `<div class="res">${r.map((j) => `<div class="linha"><div><b>${esc(j.nome || '(sem nome)')}</b>
        <span class="dica">${esc(j.estado)} · dono: ${esc(j.dono)} · criado ${esc(j.criado)}</span></div>
        ${(j.arquivos || []).map((f) => `<div class="mono dica">${esc(f)}</div>`).join('')}</div>`).join('')}</div>`
    : '<p class="dica">Nenhum download na fila.</p>';
}

// ------------------------------------------------------------------ logs do sistema
const dataHora = (t) => (t ? new Date(t * 1000).toLocaleString('pt-BR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }) : '');
const dataCurta = (t) => (t ? new Date(t * 1000).toLocaleDateString('pt-BR') : '');
const horaMin = (t) => new Date(t * 1000).toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });
const diaLongo = (t) => new Date(t * 1000).toLocaleDateString('pt-BR', { weekday: 'long', day: '2-digit', month: '2-digit' });
const gb = (b) => (b ? `${Math.round(b / 1024 ** 3)} GB` : '?');
const tamanho = (b) => (b >= 1024 ** 3 ? `${(b / 1024 ** 3).toFixed(1).replace('.', ',')} GB`
  : b >= 1024 ** 2 ? `${(b / 1024 ** 2).toFixed(1).replace('.', ',')} MB` : `${Math.max(1, Math.round(b / 1024))} KB`);
const dois = (n) => String(n).padStart(2, '0');
const diaChave = (t) => { const d = new Date(t * 1000); return `${d.getFullYear()}-${dois(d.getMonth() + 1)}-${dois(d.getDate())}`; };
function duracao(seg) {
  const h = Math.floor(seg / 3600);
  return h >= 48 ? `há ${Math.floor(h / 24)} dias` : h >= 1 ? `há ${h} h` : `há ${Math.max(1, Math.floor(seg / 60))} min`;
}
const CHEV = '<svg class="chev" viewBox="0 0 24 24" aria-hidden="true"><path d="m7 10 5 5 5-5"/></svg>';
const GRAVES = ['desligamento', 'telaazul', 'hardware'];
const KPIS = [['desligamento', 'Desligou de repente'], ['telaazul', 'Telas azuis'], ['hardware', 'Erros de hardware'],
  ['video', 'Vídeo travou'], ['disco', 'Problemas de disco'], ['app', 'Apps que fecharam']];
const SAUDE = { Healthy: ['saudável', 'ok'], Warning: ['atenção', 'warn'], Unhealthy: ['com defeito', 'bad'] };
const TIPO_DESPEJO = { 0: 'nenhum (não salva nada)', 1: 'completo', 2: 'kernel', 3: 'pequeno (minidump)', 7: 'automático' };
const SECOES_LOGS = {
  resumo: ['Resumo', 'O que o Windows anotou sobre travamentos e erros, resumido.'],
  eventos: ['Eventos', 'Tudo que o Windows registrou no período. Use os filtros pra achar o que importa.'],
  historico: ['Histórico de travamentos', 'Cada vez que trava, o Windows guarda um arquivo. Aqui eles aparecem agrupados por problema.'],
};
// O que fazer, por tipo de evento (aparece quando abre um evento).
const DICAS = {
  desligamento: 'Desconfie primeiro da fonte de energia (e da tomada, filtro de linha ou nobreak) e da temperatura. Se acontece em jogos, teste com a placa de vídeo sem overclock.',
  telaazul: 'O código da tela azul diz o tipo de problema. Veja o Histórico de travamentos ou mande o relatório pra alguém analisar.',
  hardware: 'Tire overclock/undervolt e o XMP/EXPO da memória, confira a temperatura e rode o Diagnóstico de Memória do Windows.',
  video: 'Instale de novo o driver de vídeo (instalação limpa; ou a versão anterior, se começou depois de atualizar), tire overclock da placa e confira a temperatura dela.',
  disco: 'Confira a saúde do disco em Armazenamento > Saúde dos discos, os cabos e o firmware do SSD. Se o erro se repete, faça backup.',
  app: 'Se é sempre o mesmo app, reinstale ou atualize ele. Se vários apps diferentes fecham, pode ser memória instável ou driver.',
  driver: 'Veja qual driver aparece na mensagem e procure uma versão mais nova (ou a anterior) no site do fabricante.',
  servico: 'Um serviço do Windows parou com erro. Se acontece só de vez em quando, costuma ser inofensivo.',
  atualizacao: 'Se os problemas começaram depois de uma instalação, desfazer ela é um bom teste.',
  liga: 'Registro normal de liga/desliga. Serve pra ver se o PC reiniciou logo depois de um erro.',
  outros: 'O Windows registra muitos erros inofensivos. Só preocupa se acontece perto dos horários dos travamentos.',
};
const ICONES_VEREDITO = {
  bad: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3.5 2.8 19.5h18.4L12 3.5Z"/><path d="M12 10v4.5M12 17.2v.1"/></svg>',
  warn: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8.5"/><path d="M12 7.8v5M12 15.8v.1"/></svg>',
  ok: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8.5"/><path d="m8.3 12.2 2.6 2.6 5-5.3"/></svg>',
};
const nivelDe = (n) => (n === 1 || n === 2 ? 'erro' : n === 3 ? 'aviso' : 'info');
// Arquivos gravados com poucos minutos de diferença são o mesmo travamento (o driver da AMD grava junto com o Windows).
function incidentes(ts) {
  const out = [];
  [...ts].sort((a, b) => a - b).forEach((t) => { if (!out.length || t - out[out.length - 1] > 180) out.push(t); });
  return out;
}

async function carregarLogs(forcar = false, btn = null) {
  if (S.logsCarregando) return;
  const dias = Number($('#logs-dias').value);
  S.logsCarregando = true;
  if (!S.logs || forcar || S.logs.dias !== dias) {
    $('#logs-estado').innerHTML = `<div class="vazio"><span class="spin"></span><b>Lendo os logs do Windows…</b>
      Pode levar alguns segundos.</div>`;
    $('#logs-corpo').hidden = true;
  }
  try {
    const L = await ocupado(btn, () => api(`/api/sistema?dias=${dias}${forcar ? '&atualizar=1' : ''}`));
    L.eventos.forEach((e, i) => { e.i = i; e.ts = e.ts && e.ts.length ? e.ts : [e.t]; });
    S.logs = L;
    S.logsLimite = 100;
    S.logsAberto = new Set();
    renderLogs();
  } catch (e) {
    if (e.message === 'sessão') return;
    $('#logs-estado').innerHTML = `<div class="vazio"><b>Não deu pra ler os logs</b>${esc(e.message)}</div>`;
  } finally {
    S.logsCarregando = false;
  }
}

// A política de segurança da página não aceita style="" no HTML: as barras ganham altura por aqui.
function alturas(raiz) {
  raiz.querySelectorAll('[data-h]').forEach((s) => { s.style.height = `${Number(s.dataset.h) || 0}%`; });
}

function periodoTxt(dias) {
  return dias === 1 ? 'nas últimas 24 horas' : `nos últimos ${dias} dias`;
}

// Mostra a seção escolhida no menu (Resumo, Eventos, Histórico).
function abrirLogs(aba) {
  if (SECOES_LOGS[aba]) S.logsAba = aba;
  abrirPagina('logs');
}
function aplicarSecaoLogs() {
  const [titulo, sub] = SECOES_LOGS[S.logsAba];
  $('#t-logs').textContent = titulo;
  $('#logs-sub').textContent = sub;
  $$('#page-logs .aba-painel').forEach((p) => { p.hidden = p.dataset.painel !== S.logsAba; });
}

function renderLogs() {
  const L = S.logs;
  if (!L) return;
  const avisos = [];
  if (L.erros && L.erros.eventos) avisos.push(`Não deu pra ler o Visualizador de Eventos: ${L.erros.eventos}`);
  if (L.erros && L.erros.pc) avisos.push(`Não deu pra ler os dados do computador: ${L.erros.pc}`);
  if (L.limite) avisos.push('Tem muitos eventos no período: aparecem só os mais recentes.');
  if (L.mais_antigo && L.mais_antigo > L.gerado - (L.dias - 1) * 86400) {
    avisos.push(`O Windows só tem eventos desde ${dataHora(L.mais_antigo)}: o log tem tamanho limitado e os mais antigos já foram apagados.`);
  }
  $('#logs-estado').innerHTML = avisos.map((a) => `<p class="logs-aviso">${esc(a)}</p>`).join('');
  $('#logs-corpo').hidden = false;
  $('#logs-relatorio').disabled = false;

  const graves = GRAVES.reduce((s, k) => s + ((L.resumo[k] || {}).n || 0), 0);
  const bdg = $('#nav-n-logs');
  bdg.hidden = !graves;
  bdg.textContent = graves;
  bdg.title = `${graves} travamentos graves ${periodoTxt(L.dias)}`;
  const imp = new Set(L.importantes);
  $('#nav-n-eventos').textContent = L.eventos.filter((e) => imp.has(e.cat)).reduce((s, e) => s + e.n, 0) || '';

  aplicarSecaoLogs();
  renderResumo();
  renderEventos();
  renderHistorico();
}

// --------------------------- Resumo
function renderResumo() {
  const L = S.logs;
  const soma = (ks) => ks.reduce((s, k) => s + ((L.resumo[k] || {}).n || 0), 0);
  const graves = soma(GRAVES);
  const atencao = soma(['video', 'disco', 'app', 'driver']);
  const per = periodoTxt(L.dias);
  const principal = L.pistas.find((p) => p.sev === 'alta') || L.pistas.find((p) => p.sev === 'media');
  let cor, titulo, sub;
  if (graves) {
    cor = 'bad';
    titulo = `${graves} ${graves === 1 ? 'travamento grave' : 'travamentos graves'} ${per}`;
    sub = principal ? `O principal: ${principal.titulo}.` : '';
  } else if (atencao) {
    cor = 'warn';
    titulo = `Nenhum travamento grave ${per}, mas ${plural(atencao, 'problema', 'problemas')} pra olhar`;
    sub = principal ? `${principal.titulo}.` : '';
  } else {
    cor = 'ok';
    titulo = `Nenhum travamento ${per}`;
    sub = principal ? `${principal.titulo}.` : 'O Windows não registrou telas azuis, desligamentos inesperados nem erros de hardware.';
  }
  $('#logs-veredito').className = `veredito ${cor}`;
  $('#logs-veredito').innerHTML = `<div class="ic">${ICONES_VEREDITO[cor]}</div>
    <div class="tx"><b>${esc(titulo)}</b>${sub ? `<p>${esc(sub)}</p>` : ''}</div>
    ${graves || atencao ? '<button class="btn ghost sm" data-ir-eventos>Ver os eventos</button>' : ''}`;

  $('#logs-kpis').innerHTML = KPIS.map(([k, rotulo]) => {
    const r = L.resumo[k];
    const n = r ? r.n : 0;
    return `<button class="kpi ${n ? L.categorias[k].cor : 'zero'}" data-cat="${k}" title="Ver esses eventos">
      <span class="v">${n}</span><span class="r">${esc(rotulo)}</span>
      <span class="u">${n ? 'último: ' + esc(dataHora(r.ultimo)) : 'nenhum no período'}</span></button>`;
  }).join('');

  // Problemas por dia
  const dias = L.por_dia || [];
  const totais = dias.map((d) => {
    const g = GRAVES.reduce((s, k) => s + (d.cats[k] || 0), 0);
    const a = Object.entries(d.cats).reduce((s, [k, v]) => s + (GRAVES.includes(k) ? 0 : v), 0);
    return { d, g, a };
  });
  const max = Math.max(1, ...totais.map((x) => x.g + x.a));
  const hoje = diaChave(L.gerado);
  let mes = '';
  $('#logs-grafico').innerHTML = totais.map(({ d, g, a }) => {
    const [, m, dd] = d.dia.split('-');
    const rot = m !== mes ? `${dd}/${m}` : dd;
    mes = m;
    const desc = `${diaLongo(d.t)}: ${g || a ? [g && plural(g, 'grave', 'graves'), a && `${a} de atenção`].filter(Boolean).join(', ') : 'nada'}`;
    return `<button class="gr-col ${d.dia === hoje ? 'hoje' : ''}" data-dia="${esc(d.dia)}" title="${esc(desc)}" aria-label="${esc(desc)}"
      ${g || a ? '' : 'disabled'}><div class="gr-barra">
        <span class="s-bad" data-h="${(g / max) * 100}"></span><span class="s-warn" data-h="${(a / max) * 100}"></span>
        ${g + a ? `<b>${g + a}</b>` : ''}</div><span class="gr-rot">${esc(rot)}</span></button>`;
  }).join('');
  alturas($('#logs-grafico'));

  $('#logs-pistas').innerHTML = L.pistas.map((p, i) => {
    const v = p.ver || {};
    const rot = v.aba === 'historico' ? 'Ver o histórico' : v.aba === 'pc' ? 'Ver a saúde dos discos' : v.cat ? 'Ver os eventos' : '';
    return `<div class="pista ${esc(p.sev)}"><div class="tx"><b>${esc(p.titulo)}</b><p>${esc(p.texto)}</p></div>
      ${rot ? `<button class="btn ghost sm" data-pista="${i}">${rot}</button>` : ''}</div>`;
  }).join('');
}

// --------------------------- Eventos
// Os filtros, menos o de tipo (as contagens dos tipos respeitam os outros filtros).
function eventosBase() {
  const L = S.logs;
  const q = S.logsBusca.trim().toLowerCase();
  const out = [];
  for (const e of L.eventos) {
    if (S.logsNivel && nivelDe(e.nivel) !== S.logsNivel) continue;
    if (q && !`${e.titulo} ${e.detalhe || ''} ${e.fonte} ${e.id} ${e.app || ''} ${e.msg || ''}`.toLowerCase().includes(q)) continue;
    let vezes = e.ts;
    if (S.logsDia) {
      vezes = e.ts.filter((t) => diaChave(t) === S.logsDia);
      if (!vezes.length) continue;
    }
    out.push({ e, vezes, n: S.logsDia ? vezes.length : e.n, t: Math.max(...vezes) });
  }
  return out;
}

function renderEventos() {
  const L = S.logs;
  const imp = new Set(L.importantes);
  const base = eventosBase();
  const conta = {};
  base.forEach((x) => { conta[x.e.cat] = (conta[x.e.cat] || 0) + x.n; });
  const nImp = L.importantes.reduce((s, k) => s + (conta[k] || 0), 0);
  const nTudo = base.reduce((s, x) => s + x.n, 0);
  const chip = (k, rotulo, n, cor, extra = '') => `<button class="chip ${S.logsCat === k ? 'on' : ''} ${extra}" data-chip="${k}"
    aria-pressed="${S.logsCat === k}">${cor !== null ? `<span class="pt ${cor}"></span>` : ''}${esc(rotulo)} <em>${n}</em></button>`;
  const cats = Object.keys(L.categorias).filter((k) => conta[k] || S.logsCat === k);
  $('#logs-chips').innerHTML = chip('importantes', 'Problemas importantes', nImp, null) + chip('tudo', 'Tudo', nTudo, null)
    + '<span class="chips-sep" aria-hidden="true"></span>'
    + cats.map((k) => chip(k, L.categorias[k].rotulo, conta[k] || 0, L.categorias[k].cor)).join('');

  $('#logs-dia-chip').innerHTML = S.logsDia
    ? `<button class="chip on" data-limpar-dia title="Mostrar todos os dias">Só ${esc(diaLongo(new Date(S.logsDia + 'T12:00').getTime() / 1000))} ✕</button>` : '';
  $('#logs-limpar').hidden = S.logsCat === 'importantes' && !S.logsNivel && !S.logsDia && !S.logsBusca;

  const lista = base.filter(({ e }) => (S.logsCat === 'tudo' ? true : S.logsCat === 'importantes' ? imp.has(e.cat) : e.cat === S.logsCat))
    .sort((a, b) => b.t - a.t);
  const total = lista.reduce((s, x) => s + x.n, 0);
  $('#logs-n').textContent = plural(total, 'evento', 'eventos');

  let dia = '';
  $('#logs-lista').innerHTML = lista.slice(0, S.logsLimite).map((x) => {
    const d = diaChave(x.t);
    const sep = d !== dia ? `<div class="ev-dia">${esc(diaLongo(x.t))}</div>` : '';
    dia = d;
    return sep + eventoHTML(x);
  }).join('') || vazioEventos(base.length);
  $('#logs-mais').hidden = lista.length <= S.logsLimite;
}

function vazioEventos(temOutros) {
  if (S.logsCat === 'importantes' && !S.logsBusca && !S.logsNivel) {
    return `<div class="vazio"><b>Nenhum problema importante ${S.logsDia ? 'nesse dia' : periodoTxt(S.logs.dias)}</b>
      ${temOutros ? 'Escolha <b>Tudo</b> pra ver também os avisos comuns do Windows.' : ''}</div>`;
  }
  return '<div class="vazio"><b>Nada com esses filtros</b><button class="btn ghost sm" data-limpar-filtros>Limpar filtros</button></div>';
}

function eventoHTML({ e, vezes, n, t }) {
  const c = S.logs.categorias[e.cat] || { rotulo: e.cat, cor: '' };
  const aberto = S.logsAberto.has(e.i);
  // Repetidos viram uma linha só, no dia da última vez.
  const quantas = n <= 1 ? '' : S.logsDia ? `${n}× nesse dia` : `${n}× desde ${dataCurta(Math.min(...vezes)).slice(0, 5)}`;
  return `<div class="ev ${e.cat === 'liga' ? 'liga' : ''} ${aberto ? 'aberto' : ''}" data-i="${e.i}">
    <button class="ev-l" aria-expanded="${aberto}">
      <span class="q">${esc(horaMin(t))}</span><span class="pill ${esc(c.cor)}">${esc(c.rotulo)}</span>
      <span class="t" title="${esc(e.titulo)}">${esc(e.titulo)}</span><span class="n">${quantas}</span>${CHEV}
    </button>
    ${aberto ? detalheEvento(e, vezes) : ''}
  </div>`;
}

function detalheEvento(e, vezes) {
  const dados = Object.entries(e.d || {}).filter(([, v]) => v !== '' && v != null).map(([k, v]) => `${k}: ${v}`).join('\n');
  const texto = [(e.msg || '').trim(), dados].filter(Boolean).join('\n\n');
  const lista = [...vezes].sort((a, b) => b - a);
  return `<div class="ev-det">
    ${e.detalhe ? `<p>${esc(e.detalhe)}</p>` : ''}
    ${DICAS[e.cat] ? `<div class="fazer"><b>O que fazer:</b> ${esc(DICAS[e.cat])}</div>` : ''}
    ${lista.length > 1 ? `<div class="vezes">Aconteceu em: ${lista.slice(0, 40).map((x) => esc(dataHora(x))).join(' · ')}${lista.length > 40 ? ` · e mais ${lista.length - 40}` : ''}</div>` : ''}
    <div class="meta">${esc(e.fonte)} · evento ${esc(e.id)} · ${esc(({ erro: 'erro', aviso: 'aviso', info: 'informação' })[nivelDe(e.nivel)])}${e.log ? ` · log ${esc(e.log)}` : ''}</div>
    ${texto ? `<div class="cmd">${esc(texto)}</div>` : ''}
  </div>`;
}

// --------------------------- Histórico de travamentos
function renderHistorico() {
  const L = S.logs;
  const el = $('#logs-hist');
  if (!L.admin) {
    el.innerHTML = `<div class="vazio"><b>Precisa da permissão de administrador</b>Os arquivos de travamento ficam numa pasta protegida do Windows.
      ${NATIVO ? '<br><button class="btn primary sm" data-ativar>Ativar permissão de administrador</button>'
        : ' Abra o Vigia pelo atalho do menu Iniciar pra ver.'}</div>`;
    return;
  }
  const hist = L.historico || [];
  if (!hist.length) {
    el.innerHTML = `<div class="vazio"><b>Nenhum arquivo de travamento guardado</b>${(L.pc.despejo || {}).tipo === 0
      ? 'O Windows está configurado pra não salvar nada quando trava.' : 'O Windows não guardou nenhum travamento.'}</div>`;
    return;
  }
  const cats = { telaazul: ['Telas azuis', 'bad', 's-bad'], video: ['Driver de vídeo', 'warn', 's-warn'], outros: ['Outros erros', '', 's-neutro'] };
  const inc = {};
  Object.keys(cats).forEach((k) => { inc[k] = incidentes(hist.filter((g) => g.cat === k).flatMap((g) => g.arquivos.map((a) => a.t))); });
  const f = S.histFiltro;
  const chip = (k, rot, n, cor) => `<button class="chip ${f === k ? 'on' : ''}" data-hist="${k}" aria-pressed="${f === k}">
    ${cor !== null ? `<span class="pt ${cor}"></span>` : ''}${esc(rot)} <em>${n}</em></button>`;
  const todos = Object.values(inc).reduce((s, l) => s + l.length, 0);

  // Por mês: do primeiro arquivo até hoje (no máximo 18 meses)
  const agora = new Date(L.gerado * 1000);
  const primeiro = new Date(Math.min(...Object.values(inc).flat()) * 1000);
  let meses = (agora.getFullYear() - primeiro.getFullYear()) * 12 + agora.getMonth() - primeiro.getMonth() + 1;
  meses = Math.min(18, Math.max(6, meses));
  const cols = [];
  for (let i = meses - 1; i >= 0; i--) {
    const d = new Date(agora.getFullYear(), agora.getMonth() - i, 1);
    cols.push({ chave: `${d.getFullYear()}-${dois(d.getMonth() + 1)}`, d, n: {} });
  }
  const idx = Object.fromEntries(cols.map((c) => [c.chave, c]));
  Object.entries(inc).forEach(([k, ts]) => ts.forEach((t) => {
    const d = new Date(t * 1000);
    const c = idx[`${d.getFullYear()}-${dois(d.getMonth() + 1)}`];
    if (c) c.n[k] = (c.n[k] || 0) + 1;
  }));
  const visiveis = f === 'todos' ? Object.keys(cats) : [f];
  const max = Math.max(1, ...cols.map((c) => visiveis.reduce((s, k) => s + (c.n[k] || 0), 0)));
  const nomeMes = (d) => d.toLocaleDateString('pt-BR', { month: 'short' }).replace('.', '');
  const grafico = cols.map((c) => {
    const tot = visiveis.reduce((s, k) => s + (c.n[k] || 0), 0);
    const desc = `${c.d.toLocaleDateString('pt-BR', { month: 'long', year: 'numeric' })}: ${tot ? visiveis.filter((k) => c.n[k]).map((k) => `${c.n[k]} ${cats[k][0].toLowerCase()}`).join(', ') : 'nada'}`;
    return `<div class="gr-col" title="${esc(desc)}" aria-label="${esc(desc)}"><div class="gr-barra">
      ${visiveis.map((k) => `<span class="${cats[k][2]}" data-h="${((c.n[k] || 0) / max) * 100}"></span>`).join('')}
      ${tot ? `<b>${tot}</b>` : ''}</div><span class="gr-rot">${esc(c.d.getMonth() === 0 || c === cols[0] ? `${nomeMes(c.d)}/${String(c.d.getFullYear()).slice(2)}` : nomeMes(c.d))}</span></div>`;
  }).join('');

  const grupos = hist.map((g, i) => ({ g, i })).filter(({ g }) => f === 'todos' || g.cat === f);
  el.innerHTML = `<div class="filtros sem-fixo"><div class="chips">${chip('todos', 'Todos', todos, null)}
      ${Object.entries(cats).filter(([k]) => inc[k].length).map(([k, [rot, cor]]) => chip(k, rot, inc[k].length, cor)).join('')}</div></div>
    <div class="bloco">
      <div class="bloco-h"><h2>Travamentos por mês</h2><span class="grow"></span>
        <span class="legenda">${visiveis.filter((k) => inc[k].length).map((k) => `<i class="q-${cats[k][1] || 'neutro'}"></i>${esc(cats[k][0].toLowerCase())}`).join(' ')}</span></div>
      <div class="grafico">${grafico}</div>
    </div>
    <div class="hist-lista">${grupos.map(({ g, i }) => histHTML(g, i)).join('')}</div>
    <p class="dica">Ficam em C:\\Windows\\Minidump (telas azuis) e C:\\Windows\\LiveKernelReports (erros em que o Windows se recuperou).
      Quem for analisar a fundo pode pedir esses arquivos: eles mostram qual driver estava rodando na hora.</p>`;
  alturas(el);
}

function histHTML(g, i) {
  const aberto = S.histAberto.has(i);
  const [rot, cor] = g.tipo === 'telaazul' ? ['Tela azul', 'bad'] : g.cat === 'video' ? ['Vídeo', 'warn'] : ['Erro interno', ''];
  const codigo = g.nome ? `${g.codigo_txt} ${g.nome}` : g.codigo_txt;
  const periodo = g.n > 1 ? `${dataCurta(g.primeiro)} a ${dataCurta(g.ultimo)}` : dataHora(g.ultimo);
  return `<div class="hist ${aberto ? 'aberto' : ''}" data-g="${i}">
    <button class="hist-l" aria-expanded="${aberto}">
      <span class="pill ${cor}">${rot}</span>
      <span class="hist-t"><b>${esc(g.titulo)}</b><span class="mono" title="${esc(codigo)}">${esc(codigo)}</span></span>
      <span class="hist-n"><b>${g.n}×</b><span>${esc(periodo)}</span></span>${CHEV}
    </button>
    ${aberto ? `<div class="hist-det">
      ${g.explicacao ? `<p>${esc(g.explicacao)}</p>` : ''}
      <p>Última vez: ${esc(dataHora(g.ultimo))} (${esc(duracao(S.logs.gerado - g.ultimo))}).</p>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>Data</th><th>Arquivo</th><th>Tamanho</th></tr></thead><tbody>
        ${g.arquivos.map((a) => `<tr><td class="nw">${esc(dataHora(a.t))}</td>
          <td class="mono"><div class="sub" title="${esc(a.caminho)}">${esc(base(a.caminho))}</div></td>
          <td class="nw">${esc(tamanho(a.tamanho))}</td></tr>`).join('')}
      </tbody></table></div>
      ${NATIVO ? `<div><button class="btn ghost sm" data-mostrar="${esc(g.arquivos[0].caminho)}">Mostrar na pasta</button></div>` : ''}
    </div>` : ''}
  </div>`;
}

function onLogsClick(ev) {
  const L = S.logs;
  const alvo = (sel) => ev.target.closest(sel);
  let x;
  if ((x = alvo('.kpi'))) { filtrarEventos({ cat: x.dataset.cat }); return; }
  if (alvo('[data-ir-eventos]')) { filtrarEventos({}); return; }
  if ((x = alvo('.gr-col[data-dia]'))) { filtrarEventos({ dia: x.dataset.dia }); return; }
  if ((x = alvo('[data-pista]'))) {
    const v = (L.pistas[Number(x.dataset.pista)] || {}).ver || {};
    if (v.aba === 'historico') { S.histFiltro = v.filtro || 'todos'; renderHistorico(); abrirLogs('historico'); return; }
    if (v.aba === 'pc') { abrirSecao('armaz', 'saude'); return; }
    filtrarEventos({ cat: v.cat, busca: v.busca });
    return;
  }
  if ((x = alvo('[data-chip]'))) { S.logsCat = x.dataset.chip; S.logsLimite = 100; renderEventos(); return; }
  if (alvo('[data-limpar-dia]')) { S.logsDia = null; renderEventos(); return; }
  if (alvo('#logs-limpar') || alvo('[data-limpar-filtros]')) { filtrarEventos({}, false); return; }
  if (alvo('#logs-mais')) { S.logsLimite += 100; renderEventos(); return; }
  if ((x = alvo('.ev-l'))) {
    const i = Number(x.closest('.ev').dataset.i);
    if (S.logsAberto.has(i)) S.logsAberto.delete(i); else S.logsAberto.add(i);
    renderEventos();
    return;
  }
  if ((x = alvo('[data-hist]'))) { S.histFiltro = x.dataset.hist; renderHistorico(); return; }
  if ((x = alvo('.hist-l'))) {
    const i = Number(x.closest('.hist').dataset.g);
    if (S.histAberto.has(i)) S.histAberto.delete(i); else S.histAberto.add(i);
    renderHistorico();
    return;
  }
  if ((x = alvo('[data-mostrar]')) && NATIVO) NATIVO.mostrarArquivo(x.dataset.mostrar);
}

// Leva pra Eventos com os filtros pedidos (os outros voltam ao padrão).
function filtrarEventos({ cat, dia, busca } = {}, abrir = true) {
  S.logsCat = cat || 'importantes';
  S.logsDia = dia || null;
  S.logsNivel = '';
  S.logsBusca = busca || '';
  S.logsLimite = 100;
  $('#logs-nivel').value = '';
  $('#logs-busca').value = S.logsBusca;
  renderEventos();
  if (abrir) { abrirLogs('eventos'); $('.main').scrollTop = 0; }
}

// Relatório pra copiar
function abrirRelatorio() {
  $('#rel-info').textContent = `Período: ${$('#logs-dias').selectedOptions[0].textContent}. `
    + 'Confira o texto antes de mandar: ele traz nomes de programas e caminhos de pastas do seu PC.';
  $('#rel-fundo').hidden = false;
  $('#rel').hidden = false;
  $('#rel-desc').focus();
}
function fecharRelatorio() {
  $('#rel-fundo').hidden = true;
  $('#rel').hidden = true;
}
async function textoRelatorio(btn) {
  const r = await ocupado(btn, () => api('/api/sistema/relatorio', {
    dias: Number($('#logs-dias').value), anonimo: $('#rel-anon').checked, descricao: $('#rel-desc').value,
  }));
  return r.texto;
}
async function copiarTexto(t) {
  if (NATIVO && NATIVO.copiar && (await NATIVO.copiar(t))) return;
  try { await navigator.clipboard.writeText(t); return; } catch { /* tenta o jeito antigo */ }
  const ta = document.createElement('textarea');
  ta.value = t;
  ta.style.cssText = 'position:fixed;opacity:0';
  document.body.appendChild(ta);
  ta.select();
  const ok = document.execCommand('copy');
  ta.remove();
  if (!ok) throw new Error('Não deu pra copiar. Use "Salvar arquivo…".');
}
async function relatorioCopiar(btn) {
  try {
    const t = await textoRelatorio(btn);
    await copiarTexto(t);
    fecharRelatorio();
    toast(`Relatório copiado (${Math.ceil(t.length / 1024)} KB de texto). É só colar onde quiser.`);
  } catch (e) { erroToast(e); }
}
// Salva pelo diálogo do Windows (no app) ou baixa o arquivo (no navegador).
// Devolve onde salvou, '' no navegador, ou null se a pessoa cancelou.
async function salvarArquivo(nome, texto, tipo) {
  if (NATIVO && NATIVO.salvarTexto) return (await NATIVO.salvarTexto(nome, texto)) || null;
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([texto], { type: `${tipo};charset=utf-8` }));
  a.download = nome;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  return '';
}
function avisarSalvo(onde, oque) {
  if (onde) toast(`${oque} salvo em ${onde}`, { acao: { texto: 'Mostrar', fn: () => NATIVO.mostrarArquivo(onde) } });
}
async function relatorioSalvar(btn) {
  try {
    const t = await textoRelatorio(btn);
    const onde = await salvarArquivo(`relatorio-travamentos-${new Date().toISOString().slice(0, 10)}.md`, t, 'text/markdown');
    if (onde === null) return;
    fecharRelatorio();
    avisarSalvo(onde, 'Relatório');
  } catch (e) { erroToast(e); }
}

// ------------------------------------------------------------------ exportar a atividade de rede
function abrirExportar(app) {
  const sel = $('#exp-app');
  const arv = (S.mon && S.mon.arvores) || [];
  const atual = typeof app === 'string' ? app : ''; // do cabeçalho: todos; do cartão do app: aquele app
  sel.innerHTML = '<option value="">Todos os apps vigiados</option>'
    + arv.map((a) => `<option value="${esc(a.id)}">${esc(a.nome)}</option>`).join('');
  sel.value = arv.some((a) => a.id === atual) ? atual : '';
  const desde = S.mon && S.mon.inicio ? dataHora(S.mon.inicio) : '';
  $('#exp-info').textContent = (desde ? `O Vigia guarda a atividade na memória desde ${desde}, quando ligou; ` : '')
    + 'programas que fecharam ficam 6 horas. O arquivo traz nomes de programas, caminhos e endereços de IP.';
  $('#exp-fundo').hidden = false;
  $('#exp').hidden = false;
  sel.focus();
}
function fecharExportar() {
  $('#exp-fundo').hidden = true;
  $('#exp').hidden = true;
}
async function textoExportar(btn) {
  const pedido = {
    app: $('#exp-app').value, alertas: $('#exp-alertas').checked, apps: $('#exp-apps').checked,
    conexoes: $('#exp-con').value, formato: S.expFormato, anonimo: $('#exp-anon').checked,
  };
  if (!pedido.alertas && !pedido.apps && pedido.conexoes === 'nenhuma') throw new Error('Marque pelo menos uma coisa pra exportar.');
  return ocupado(btn, () => api('/api/monitor/exportar', pedido));
}
const resumoExportado = (n) => [plural(n.alertas, 'alerta', 'alertas'), plural(n.apps, 'app', 'apps'),
  plural(n.conexoes, 'conexão', 'conexões')].join(', ');
async function exportarCopiar(btn) {
  try {
    const r = await textoExportar(btn);
    await copiarTexto(r.texto.replace(/^\ufeff/, ''));
    fecharExportar();
    toast(`Atividade copiada (${resumoExportado(r.n)}). É só colar onde quiser.`);
  } catch (e) { erroToast(e); }
}
async function exportarSalvar(btn) {
  try {
    const r = await textoExportar(btn);
    const onde = await salvarArquivo(r.nome, r.texto, r.nome.endsWith('.csv') ? 'text/csv' : 'text/markdown');
    if (onde === null) return;
    fecharExportar();
    avisarSalvo(onde, 'Atividade');
  } catch (e) { erroToast(e); }
}

// ------------------------------------------------------------------ configurações
async function carregarConfig() {
  if (NATIVO) {
    try { S.prefs = await NATIVO.prefs(); } catch { /* ignora */ }
    const p = S.prefs || {};
    $$('input[name="fechar"]').forEach((r) => { r.checked = (r.value === 'bandeja') === !!p.fecharParaBandeja; });
    $('#cfg-notif').setAttribute('aria-checked', String(!!p.notificacoes));
    $('#cfg-medios').setAttribute('aria-checked', String(!!p.notificarMedios));
    $('#cfg-medios').setAttribute('aria-disabled', String(!p.notificacoes));
    document.querySelectorAll('[data-aviso]').forEach((b) => b.setAttribute('aria-checked', String(p[b.dataset.aviso] !== false)));
    $('#cfg-mcp').setAttribute('aria-checked', String(!!p.mcp));
    $('#cfg-atualizar').setAttribute('aria-checked', String(p.verificarAtualizacao !== false));
    if (NATIVO.atualizacao) NATIVO.atualizacao('ver').then(mostrarAtualizacao).catch(() => {});
    const mcp = NATIVO.mcp ? await NATIVO.mcp().catch(() => null) : null;
    $('#cfg-mcp-como').hidden = !(mcp && p.mcp);
    $('#cfg-mcp-cmd').textContent = mcp ? mcp.comando : '';
    $$('#cfg-tema button').forEach((b) => {
      b.classList.toggle('on', b.dataset.t === p.tema);
      b.setAttribute('aria-checked', String(b.dataset.t === p.tema));
    });
  }
  try { await carregarStatus(); } catch { /* ignora */ }
  const m = S.status ? S.status.monitor : {};
  const rt = m.modo === 'tempo_real';
  $('#cfg-monitor').innerHTML = `
    <dt>Modo</dt><dd>${rt ? '<b>Tempo real</b>: o Windows avisa na hora cada programa que abre e cada conexão (ETW).'
      : '<b>A cada 1 segundo</b>: o Vigia confere a lista de programas e conexões.'}</dd>
    ${!rt && m.motivo ? `<dt>Por quê</dt><dd>${esc(m.motivo)}</dd>` : ''}
    ${rt ? `<dt>Eventos recebidos</dt><dd>${(m.eventos || 0).toLocaleString('pt-BR')}</dd>` : ''}
    ${rt && m.perdidos ? `<dt>Eventos perdidos</dt><dd>${m.perdidos.toLocaleString('pt-BR')}</dd>` : ''}
    ${rt && !m.rede_eventos ? '<dt>Conexões</dt><dd>lidas da tabela do Windows a cada 2 s</dd>' : ''}`;
  const info = NATIVO ? await NATIVO.info().catch(() => null) : null;
  $('#cfg-sobre').innerHTML = `
    <dt>Versão</dt><dd>${esc(info ? info.versao : (S.status && S.status.versao) || '')}</dd>
    <dt>Permissão</dt><dd>${S.admin ? 'administrador (pode bloquear)' : 'modo leitura (não bloqueia)'}</dd>
    ${S.status && S.status.dados ? `<dt>Apps vigiados e log</dt><dd class="mono">${esc(S.status.dados)}</dd>` : ''}
    ${S.status && S.status.dados_erro ? `<dt>Atenção</dt><dd>${esc(S.status.dados_erro)}</dd>` : ''}
    ${info ? `<dt>Preferências do app</dt><dd class="mono">${esc(info.dados)}</dd>` : ''}`;
}

// Versão nova do Vigia (quem pergunta ao GitHub é o processo principal do app).
function mostrarAtualizacao(a) {
  if (!a) return;
  S.atualizacao = a;
  const b = $('#nova-versao');
  b.hidden = !a.nova;
  if (a.nova) b.innerHTML = `<b>Versão ${esc(a.nova)} disponível</b><small>Clique pra baixar no GitHub</small>`;
  $('#cfg-versao-txt').textContent = a.verificando ? 'Verificando…'
    : a.nova ? `Você está na ${a.atual}; a ${a.nova} já saiu.`
      : a.erro ? `Versão instalada: ${a.atual}. Não deu pra verificar agora (${a.erro}).`
        : a.verificado ? `Você está na versão mais nova (${a.atual}). Verificado em ${dataHora(a.verificado / 1000)}.`
          : `Versão instalada: ${a.atual}.`;
  $('#cfg-versao-baixar').hidden = !a.nova;
}

async function salvarPrefs(mudanca) {
  if (!NATIVO) return;
  try {
    S.prefs = await NATIVO.salvarPrefs({ ...(S.prefs || {}), ...mudanca });
    carregarConfig();
    toast('Configuração salva.');
  } catch (e) { erroToast(e); }
}

// ------------------------------------------------------------------ ligações
function ligar() {
  document.body.classList.toggle('web', !NATIVO);
  $$('.nav [data-page]').forEach((b) => { b.onclick = () => (b.dataset.aba ? abrirSecao(b.dataset.page, b.dataset.aba) : abrirPagina(b.dataset.page)); });
  $$('.nav .grupo-t').forEach((b) => { b.onclick = () => alternarGrupo(b.closest('.grupo')); });
  document.addEventListener('click', (e) => { if (e.target.closest('[data-ativar]')) ativarBloqueio(); });

  // Apps
  $('#busca').addEventListener('input', (e) => { S.busca = e.target.value; renderApps(); });
  $$('#filtro button').forEach((b) => {
    b.onclick = () => {
      S.filtro = b.dataset.f;
      $$('#filtro button').forEach((x) => x.classList.toggle('on', x === b));
      renderApps();
    };
  });
  $('#btn-scan').onclick = () => carregarApps(true);
  $('#apps-lista').addEventListener('click', onListaClick);
  $('#apps-lista').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && e.target.classList.contains('app')) abrirPainel(e.target.dataset.id);
  });

  // Painel e adicionar
  $('#painel').addEventListener('click', onPainelClick);
  $('#painel-fundo').onclick = fecharPainel;
  $('#btn-add').onclick = () => abrirAdd();
  $('#add-fundo').onclick = fecharAdd;
  $$('#add [data-fechar]').forEach((b) => { b.onclick = fecharAdd; });
  $('#add-file').onclick = (e) => escolher(e.currentTarget, 'arquivo');
  $('#add-folder').onclick = (e) => escolher(e.currentTarget, 'pasta');
  $('#add-ok').onclick = (e) => adicionar(e.currentTarget, $('#add-path').value, $('#add-vigiar').checked);
  $('#add-path').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('#add-ok').click(); });
  ligarArrastar();

  // Atividade
  $('#page-atividade').addEventListener('click', onAtividadeClick);
  $('#ver-info').addEventListener('change', () => { S.assinaturas = {}; renderAtividade(); });
  $('#busca-con').addEventListener('input', () => S.mon && renderConexoes(S.mon.conexoes));
  $$('#con-filtro button').forEach((b) => {
    b.onclick = () => {
      S.conFiltro = b.dataset.c;
      $$('#con-filtro button').forEach((x) => x.classList.toggle('on', x === b));
      if (S.mon) renderConexoes(S.mon.conexoes);
    };
  });
  $('#btn-pausar').onclick = (e) => {
    S.pausado = !S.pausado;
    e.currentTarget.textContent = S.pausado ? 'Continuar' : 'Pausar';
    e.currentTarget.setAttribute('aria-pressed', String(S.pausado));
    if (!S.pausado && S.mon) renderConexoes(S.mon.conexoes);
  };
  $('#btn-limpar').onclick = async (e) => {
    try { await ocupado(e.currentTarget, () => api('/api/alertas/limpar', {})); S.assinaturas = {}; atualizarMonitor(); } catch (err) { erroToast(err); }
  };

  // Regras e investigar
  $('#page-regras').addEventListener('click', onRegrasClick);
  $('#aud-ligar').onclick = async (e) => {
    try { await ocupado(e.currentTarget, () => api('/api/auditoria/ligar', {})); toast('Registro ligado.'); carregarAuditoria(); } catch (err) { erroToast(err); }
  };
  $('#aud-desligar').onclick = async (e) => {
    try { await ocupado(e.currentTarget, () => api('/api/auditoria/desligar', {})); toast('Registro desligado.'); carregarAuditoria(); } catch (err) { erroToast(err); }
  };
  $('#aud-analisar').onclick = (e) => analisar(e.currentTarget);
  $('#bits-ver').onclick = (e) => carregarBits(e.currentTarget);

  // Logs do sistema
  $('#page-logs').addEventListener('click', onLogsClick);
  $('#logs-dias').onchange = () => { S.logsDia = null; carregarLogs(); };
  $('#logs-atualizar').onclick = (e) => carregarLogs(true, e.currentTarget);
  $('#logs-busca').addEventListener('input', (e) => { S.logsBusca = e.target.value; S.logsLimite = 100; if (S.logs) renderEventos(); });
  $('#logs-nivel').onchange = (e) => { S.logsNivel = e.target.value; S.logsLimite = 100; if (S.logs) renderEventos(); };
  $('#logs-relatorio').onclick = abrirRelatorio;
  $('#rel-fundo').onclick = fecharRelatorio;
  $$('#rel [data-fechar]').forEach((b) => { b.onclick = fecharRelatorio; });
  $('#rel-copiar').onclick = (e) => relatorioCopiar(e.currentTarget);
  $('#rel-salvar').onclick = (e) => relatorioSalvar(e.currentTarget);
  $('#btn-exportar').onclick = () => abrirExportar();
  $('#exp-fundo').onclick = fecharExportar;
  $$('#exp [data-fechar]').forEach((b) => { b.onclick = fecharExportar; });
  $('#exp-copiar').onclick = (e) => exportarCopiar(e.currentTarget);
  $('#exp-salvar').onclick = (e) => exportarSalvar(e.currentTarget);
  $$('#exp-formato button').forEach((b) => {
    b.onclick = () => {
      S.expFormato = b.dataset.f;
      $$('#exp-formato button').forEach((x) => { x.classList.toggle('on', x === b); x.setAttribute('aria-pressed', String(x === b)); });
    };
  });

  // Rede (portas e conexão), Manutenção, Drivers e Armazenamento: ferramentas.js
  ligarFerramentas();

  // Configurações
  $$('input[name="fechar"]').forEach((r) => { r.onchange = () => salvarPrefs({ fecharParaBandeja: r.value === 'bandeja' }); });
  $('#cfg-notif').onclick = (e) => salvarPrefs({ notificacoes: e.currentTarget.getAttribute('aria-checked') !== 'true' });
  $('#cfg-medios').onclick = (e) => {
    if (e.currentTarget.getAttribute('aria-disabled') === 'true') return;
    salvarPrefs({ notificarMedios: e.currentTarget.getAttribute('aria-checked') !== 'true' });
  };
  $$('#cfg-tema button').forEach((b) => { b.onclick = () => salvarPrefs({ tema: b.dataset.t }); });
  document.querySelectorAll('[data-aviso]').forEach((b) => {
    b.onclick = () => salvarPrefs({ [b.dataset.aviso]: b.getAttribute('aria-checked') !== 'true' });
  });
  $('#cfg-mcp').onclick = (e) => salvarPrefs({ mcp: e.currentTarget.getAttribute('aria-checked') !== 'true' });
  $('#cfg-atualizar').onclick = (e) => salvarPrefs({ verificarAtualizacao: e.currentTarget.getAttribute('aria-checked') !== 'true' });
  $('#cfg-versao-verificar').onclick = async (e) => {
    if (!NATIVO || !NATIVO.atualizacao) return;
    try { mostrarAtualizacao(await ocupado(e.currentTarget, () => NATIVO.atualizacao('verificar'))); } catch (err) { erroToast(err); }
  };
  $('#cfg-versao-baixar').onclick = () => NATIVO && NATIVO.atualizacao && NATIVO.atualizacao('abrir');
  $('#nova-versao').onclick = () => NATIVO && NATIVO.atualizacao && NATIVO.atualizacao('abrir');
  $('#cfg-mcp-copiar').onclick = async () => {
    try { await copiarTexto($('#cfg-mcp-cmd').textContent); toast('Comando copiado.'); } catch (e) { erroToast(e); }
  };
  $('#btn-dados').onclick = async () => {
    const pasta = (S.status && S.status.dados) || (await NATIVO.info()).dados;
    NATIVO.mostrarArquivo(pasta);
  };
  $('#btn-sair').onclick = async () => {
    if (!confirm('Sair do Vigia?\n\nOs bloqueios continuam valendo no Firewall do Windows; só o monitor para.')) return;
    try { await api('/api/encerrar', {}); } catch { /* já caiu */ }
    sessionStorage.removeItem('vigia-token');
    if (NATIVO) { NATIVO.sair(); return; }
    document.body.innerHTML = '<div class="vazio centro"><b>Vigia encerrado</b>Pode fechar esta janela.</div>';
  };

  // Teclado: / busca, Ctrl+1..8 páginas, Ctrl+, configurações, Esc fecha painéis.
  document.addEventListener('keydown', (e) => {
    const digitando = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName);
    if (e.key === 'Escape') {
      if (!$('#conf').hidden) fecharConf(false);
      else if (!$('#rel').hidden) fecharRelatorio();
      else if (!$('#exp').hidden) fecharExportar();
      else if (!$('#add').hidden) fecharAdd();
      else if (!$('#painel').hidden) fecharPainel();
      return;
    }
    if (e.key === '/' && !digitando) {
      e.preventDefault();
      abrirPagina('apps');
      $('#busca').focus();
      return;
    }
    if (e.ctrlKey && !e.altKey) {
      const pag = { 0: 'inicio', 1: 'apps', 2: 'atividade', 3: 'regras', 4: 'investigar', ',': 'config' }[e.key];
      const logs = { 5: 'resumo', 6: 'eventos', 7: 'historico' }[e.key];
      if (pag) { e.preventDefault(); abrirPagina(pag); }
      if (logs) { e.preventDefault(); abrirLogs(logs); }
      if (e.key === '8') { e.preventDefault(); abrirSecao('pc', 'ficha'); }
    }
  });
}

// Um link novo de abertura (#p=...) na mesma janela: recarrega pra parear de novo.
window.addEventListener('hashchange', () => { if (/p=/.test(location.hash)) location.reload(); });

(async function iniciar() {
  ligar();
  if (!(await parear())) { semSessao(); return; }
  if (NATIVO) NATIVO.prefs().then((p) => { S.prefs = p; aplicarGrupos(String(p.menuFechado || '').split(',')); }).catch(() => {});
  else aplicarGrupos(String(sessionStorage.getItem('vigia-menu') || '').split(','));
  try { await carregarStatus(); } catch (e) { if (e.message !== 'sessão') erroToast(e); return; }
  carregarApps();
  atualizarMonitor();
  if (NATIVO && NATIVO.atualizacao) {
    NATIVO.atualizacao('ver').then(mostrarAtualizacao).catch(() => {});
    NATIVO.aoAtualizacao(mostrarAtualizacao);
  }
  if (NATIVO && NATIVO.aoAbrir) {
    NATIVO.aoAbrir((ir) => { if (ir && ir.page) abrirSecao(ir.page, ir.aba); });
    NATIVO.aoAviso((a) => toast([a.titulo, a.corpo].filter(Boolean).join(': '), a.ir && a.ir.page
      ? { acao: { texto: 'Ver', fn: () => abrirSecao(a.ir.page, a.ir.aba) } } : {}));
  }
  const ini = NATIVO && NATIVO.paginaInicial ? await NATIVO.paginaInicial().catch(() => null) : null;
  if (ini && ini.page) abrirSecao(ini.page, ini.aba); else abrirPagina('inicio');
  // Só com a janela à vista: escondida (minimizada), quem avisa das novidades é o processo
  // principal do app, então a página não precisa perguntar nada ao motor.
  setInterval(() => { if (S.pagina === 'atividade' && !document.hidden) atualizarMonitor(); }, 2000);
  setInterval(() => { if (S.pagina !== 'atividade' && !document.hidden) atualizarMonitor(); }, 8000);
  setInterval(() => { if (!document.hidden) carregarStatus().catch(() => {}); }, 15000);
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) { carregarStatus().catch(() => {}); atualizarMonitor(); }
  });
}());
