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
const SEV = { alta: ['Grave', 'bad'], media: ['Atenção', 'warn'], info: ['Info', 'info'] };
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
  pagina: 'apps',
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
};

// ------------------------------------------------------------------ API
// Ações que o motor pode pedir pra confirmar numa janela própria (protegida pelo Windows:
// outros programas não conseguem clicar nela). Se a resposta demorar, avisa pra olhar a janela.
const PODE_CONFIRMAR = ['/api/desbloquear', '/api/bloquear', '/api/endurecimento', '/api/regras/remover-todas', '/api/auditoria/ligar', '/api/auditoria/desligar'];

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
function abrirPagina(p) {
  S.pagina = p;
  $$('.nav button').forEach((b) => b.classList.toggle('on', b.dataset.page === p));
  $$('.page').forEach((s) => s.classList.toggle('on', s.id === 'page-' + p));
  $('.main').scrollTop = 0;
  renderEstado();
  if (p === 'atividade') { S.assinaturas = {}; atualizarMonitor(); }
  if (p === 'regras') carregarRegras();
  if (p === 'investigar') { carregarAuditoria(); carregarBits(); }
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
  notificarAlertas();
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
    return `<div class="alerta ${esc(a.sev)}">
      <div class="corpo">
        <div class="topo"><span class="pill ${cls}">${rot}</span><span>${hora(a.t)}</span>${a.vigia ? `<span>· ${esc(a.vigia)}</span>` : ''}</div>
        <div class="msg">${esc(a.msg)}</div>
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

function noHTML(n, raiz) {
  const rem = n.remotos.slice(0, 3).map((r) => `${r.host || r.ip}:${r.porta}`).join(', ');
  const remTitle = n.remotos.map((r) => `${r.host ? r.host + '  ' : ''}${fmtEnd(r.ip, r.porta)}`).join('\n');
  return `<div class="no ${raiz ? 'raiz' : ''}">
    <div class="n">
      <span class="nm ${n.vivo ? '' : 'morto'}" title="${esc(n.caminho || '')}">${esc(n.nome)}</span>
      <span class="dica">PID ${n.pid}${n.vivo ? '' : ' · encerrado'}</span>
      ${n.derivado ? '<span class="pill bad">iniciado pelo app</span>' : ''}
      ${n.disfarce ? `<span class="pill warn">fingiu ser filho de ${esc(n.disfarce)}</span>` : ''}
      ${n.n_remotos ? `<span class="rem" title="${esc(remTitle)}">→ ${esc(rem)}${n.n_remotos > 3 ? ` +${n.n_remotos - 3}` : ''}</span>` : ''}
    </div>
    ${n.cmd && n.derivado ? `<details class="cmdbox"><summary>comando</summary><div class="cmd">${esc(n.cmd)}</div></details>` : ''}
    ${n.filhos.map((f) => noHTML(f, false)).join('')}
  </div>`;
}

function renderArvores(arv) {
  const el = $('#arvores');
  el.innerHTML = arv.length ? arv.map((t) => {
    const a = appPorId(t.id);
    return `<div class="arv">
      <div class="arv-h">
        ${iconeHTML(t.nome, a && a.icone)}
        <div><b>${esc(t.nome)}</b><small>${t.vivos ? plural(t.vivos, 'processo rodando', 'processos rodando') : 'não está rodando'}${t.derivados ? ` · ${plural(t.derivados, 'iniciado por ele', 'iniciados por ele')}` : ''}</small></div>
        <button class="btn ghost sm" data-desvigiar="${esc(t.id)}">Parar de vigiar</button>
      </div>
      ${t.raizes.length ? t.raizes.map((r) => noHTML(r, true)).join('') : '<p class="dica">Abra o app pra ver o que ele faz.</p>'}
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
  $('#tbl-con tbody').innerHTML = cs.slice(0, 400).map((c) => {
    const cls = c.flags.includes('derivado') ? 'derivado' : c.flags.includes('ferramenta') ? 'ferramenta' : c.flags.includes('vigiado') ? 'vigiado' : '';
    const pills = [
      c.flags.includes('derivado') ? `<span class="pill bad">iniciado por ${esc(c.vigia)}</span>` : '',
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

// ------------------------------------------------------------------ configurações
async function carregarConfig() {
  if (NATIVO) {
    try { S.prefs = await NATIVO.prefs(); } catch { /* ignora */ }
    const p = S.prefs || {};
    $$('input[name="fechar"]').forEach((r) => { r.checked = (r.value === 'bandeja') === !!p.fecharParaBandeja; });
    $('#cfg-notif').setAttribute('aria-checked', String(!!p.notificacoes));
    $('#cfg-medios').setAttribute('aria-checked', String(!!p.notificarMedios));
    $('#cfg-medios').setAttribute('aria-disabled', String(!p.notificacoes));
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

async function salvarPrefs(mudanca) {
  if (!NATIVO) return;
  try {
    S.prefs = await NATIVO.salvarPrefs({ ...(S.prefs || {}), ...mudanca });
    carregarConfig();
    toast('Configuração salva.');
  } catch (e) { erroToast(e); }
}

// ------------------------------------------------------------------ notificações do Windows
let notificadoAte = null;
async function notificarAlertas() {
  if (!NATIVO || !S.mon) return;
  const al = S.mon.alertas || [];
  const maxId = Math.max(0, ...al.map((a) => a.id));
  if (notificadoAte === null) { notificadoAte = maxId; return; } // não avisa o que já existia ao abrir
  const p = S.prefs || { notificacoes: true, notificarMedios: true };
  const novos = al.filter((a) => a.id > notificadoAte && (a.sev === 'alta' || (a.sev === 'media' && p.notificarMedios)));
  notificadoAte = Math.max(notificadoAte, maxId);
  if (!novos.length || !p.notificacoes) return;
  const olhando = S.pagina === 'atividade' && (await NATIVO.janelaVisivel());
  if (olhando) return;
  const a = novos[novos.length - 1];
  NATIVO.notificar(novos.length > 1 ? `Vigia: ${novos.length} alertas novos` : `Vigia: ${a.sev === 'alta' ? 'alerta grave' : 'atenção'}`, a.msg);
}

// ------------------------------------------------------------------ ligações
function ligar() {
  document.body.classList.toggle('web', !NATIVO);
  $$('.nav button').forEach((b) => { b.onclick = () => abrirPagina(b.dataset.page); });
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

  // Configurações
  $$('input[name="fechar"]').forEach((r) => { r.onchange = () => salvarPrefs({ fecharParaBandeja: r.value === 'bandeja' }); });
  $('#cfg-notif').onclick = (e) => salvarPrefs({ notificacoes: e.currentTarget.getAttribute('aria-checked') !== 'true' });
  $('#cfg-medios').onclick = (e) => {
    if (e.currentTarget.getAttribute('aria-disabled') === 'true') return;
    salvarPrefs({ notificarMedios: e.currentTarget.getAttribute('aria-checked') !== 'true' });
  };
  $$('#cfg-tema button').forEach((b) => { b.onclick = () => salvarPrefs({ tema: b.dataset.t }); });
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

  // Teclado: / busca, Ctrl+1..4 páginas, Ctrl+, configurações, Esc fecha painéis.
  document.addEventListener('keydown', (e) => {
    const digitando = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName);
    if (e.key === 'Escape') {
      if (!$('#add').hidden) fecharAdd();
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
      const pag = { 1: 'apps', 2: 'atividade', 3: 'regras', 4: 'investigar', ',': 'config' }[e.key];
      if (pag) { e.preventDefault(); abrirPagina(pag); }
    }
  });
}

// Um link novo de abertura (#p=...) na mesma janela: recarrega pra parear de novo.
window.addEventListener('hashchange', () => { if (/p=/.test(location.hash)) location.reload(); });

(async function iniciar() {
  ligar();
  if (!(await parear())) { semSessao(); return; }
  if (NATIVO) NATIVO.prefs().then((p) => { S.prefs = p; }).catch(() => {});
  try { await carregarStatus(); } catch (e) { if (e.message !== 'sessão') erroToast(e); return; }
  carregarApps();
  atualizarMonitor();
  // Na Atividade, ou com a janela escondida na bandeja (pra notificar rápido): a cada 2 s.
  setInterval(() => { if (S.pagina === 'atividade' || document.hidden) atualizarMonitor(); }, 2000);
  setInterval(() => { if (S.pagina !== 'atividade' && !document.hidden) atualizarMonitor(); }, 8000);
  setInterval(() => carregarStatus().catch(() => {}), 15000);
}());
