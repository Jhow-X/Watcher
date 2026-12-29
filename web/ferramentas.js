'use strict';
// Ferramentas do PC: Portas abertas, Conexão, Testes do Windows, Limpeza, Drivers e Armazenamento.
// Este arquivo carrega ANTES do app.js e só declara funções e constantes simples: elas usam
// S, api, $, esc, toast... do app.js na hora em que são chamadas.

const F = {
  aba: { manut: 'testes', drivers: 'problemas', armaz: 'espaco' },
  manut: null, tarefa: null, tarefaTimer: 0, tarefaAntes: null, histAberto: new Set(), unidade: '',
  espaco: null, espacoTimer: 0, limpar: null, analise: null, analiseTimer: 0, unidadeAnalise: '',
  drv: null, drvCarregando: false, drvCat: 'todas', drvMs: false, drvBusca: '', pacSel: new Set(),
  saude: null, portas: null, conexao: null, conHoras: 24, conTimer: 0,
};

const SECOES = {
  manut: {
    kicker: 'Manutenção',
    testes: ['Testes do Windows', 'As ferramentas de reparo do próprio Windows, com o resultado explicado.'],
    limpeza: ['Limpeza', 'O que o Windows acumula sozinho e dá pra apagar sem medo.'],
  },
  drivers: {
    kicker: 'Drivers',
    problemas: ['Dispositivos com problema', 'O que aparece com o triângulo amarelo no Gerenciador de Dispositivos.'],
    instalados: ['Drivers instalados', 'O driver de cada peça, com versão, data e quem fez.'],
    pacotes: ['Versões antigas de drivers', 'O Windows guarda cada versão de driver que já foi instalada, até as que ninguém usa mais.'],
  },
  armaz: {
    kicker: 'Armazenamento',
    espaco: ['Espaço', 'Quanto cada disco tem livre e o que está ocupando.'],
    saude: ['Saúde dos discos', 'O que os próprios discos informam: desgaste, temperatura e erros.'],
    virus: ['Verificar vírus', 'Pastas e programas verificados pelo Microsoft Defender, o antivírus que já vem no Windows.'],
  },
};

const ESTADO_TESTE = {
  ok: ['Tudo certo', 'ok'], reparado: ['Reparado', 'ok'], problema: ['Problema', 'bad'],
  reiniciar: ['Reinicie o PC', 'warn'], erro: ['Não terminou', 'warn'], rodando: ['Rodando', 'info'],
};

const CAUSAS = {
  rede_local: ['A rede de casa caiu', 'O roteador também não respondia: Wi-Fi, cabo ou o próprio roteador.'],
  internet: ['A internet caiu', 'O roteador respondia, mas nada depois dele: problema no provedor ou no modem.'],
  sem_rede: ['O PC ficou sem rede', 'Cabo desconectado, Wi-Fi desligado ou a placa de rede parou.'],
  dns: ['Os sites não abriam (DNS)', 'A conexão funcionava, mas o DNS não respondia os nomes dos sites.'],
};

// ------------------------------------------------------------------ navegação
const abaDe = (p) => (p === 'logs' ? S.logsAba : F.aba[p]);

function abrirSecao(p, aba) {
  if (p === 'logs') { abrirLogs(aba); return; }
  if (SECOES[p] && SECOES[p][aba]) F.aba[p] = aba;
  abrirPagina(p);
}

// Chamado pelo abrirPagina depois de trocar de página.
function aoAbrirPagina(p) {
  clearInterval(F.conTimer);
  F.conTimer = 0;
  if (SECOES[p]) {
    const aba = F.aba[p];
    const [titulo, sub] = SECOES[p][aba];
    $(`#t-${p}`).textContent = titulo;
    $(`#${p}-sub`).textContent = sub;
    $$(`#page-${p} .aba-painel`).forEach((x) => { x.hidden = x.dataset.painel !== aba; });
  }
  if (p === 'portas') carregarPortas();
  if (p === 'conexao') {
    carregarConexao();
    F.conTimer = setInterval(() => { if (!document.hidden) carregarConexao(); }, 5000);
  }
  if (p === 'manut') {
    if (F.aba.manut === 'testes') carregarManut();
    else carregarEspaco();
  }
  if (p === 'drivers' && !F.drv) carregarDrivers();
  if (p === 'armaz') {
    if (F.aba.armaz === 'espaco') { carregarEspaco(); carregarAnalise(); } else if (F.aba.armaz === 'virus') carregarVirus(); else carregarSaude();
  }
  aoAbrirPC(p); // Início, Ficha do PC, Inicialização e Câmera e microfone: pc.js
}

// ------------------------------------------------------------------ pedaços de tela
const carregandoHTML = (t, sub = 'Pode levar alguns segundos.') => `<div class="vazio"><span class="spin"></span><b>${esc(t)}</b>${esc(sub)}</div>`;
const erroHTML = (t, e) => `<div class="vazio"><b>${esc(t)}</b>${esc(e.message || e)}</div>`;
const pillHTML = (txt, cls) => `<span class="pill ${cls}">${esc(txt)}</span>`;

function semAdminHTML(o_que) {
  return `<div class="logs-aviso aviso-admin"><span><b>Modo leitura.</b> ${esc(o_que)} precisa da permissão de administrador do Windows.</span>
    ${NATIVO ? '<button class="btn sm primary" data-ativar>Abrir como administrador</button>' : ''}</div>`;
}

function vereditoHTML(cls, titulo, sub, botao = '') {
  return `<div class="veredito ${cls}"><div class="ic">${ICONES_VEREDITO[cls] || ICONES_VEREDITO.ok}</div>
    <div class="tx"><b>${esc(titulo)}</b>${sub ? `<p>${esc(sub)}</p>` : ''}</div>${botao}</div>`;
}

function idade(t) {
  if (!t) return '';
  const dias = (Date.now() / 1000 - t) / 86400;
  if (dias < 1) return 'hoje';
  if (dias < 60) return `há ${Math.round(dias)} dias`;
  if (dias < 730) return `há ${Math.round(dias / 30)} meses`;
  return `há ${Math.round(dias / 365)} anos`;
}

const gbTxt = (b) => (b == null ? '—' : tamanho(b));

// Diálogo de confirmação dentro do app (Promise<boolean>).
let confResolver = null;
function confirmarNoApp({ titulo, html, ok = 'Confirmar', perigo = false }) {
  $('#conf-t').textContent = titulo;
  $('#conf-corpo').innerHTML = html;
  const b = $('#conf-ok');
  b.textContent = ok;
  b.className = `btn ${perigo ? 'danger' : 'primary'}`;
  $('#conf').hidden = false;
  $('#conf-fundo').hidden = false;
  b.focus();
  return new Promise((r) => { confResolver = r; });
}
function fecharConf(sim) {
  $('#conf').hidden = true;
  $('#conf-fundo').hidden = true;
  if (confResolver) { const r = confResolver; confResolver = null; r(!!sim); }
}

// ================================================================== TESTES DO WINDOWS
async function carregarManut(btn = null) {
  const el = $('#manut-testes');
  if (!F.manut) el.innerHTML = carregandoHTML('Lendo os testes já feitos…');
  try {
    F.manut = await ocupado(btn, () => api('/api/manutencao'));
    F.tarefa = F.manut.tarefa;
    renderTestes();
    acompanharTarefa();
  } catch (e) {
    if (e.message !== 'sessão') el.innerHTML = erroHTML('Não deu pra ler os testes', e);
  }
}

function ultimoTeste(prefixo) {
  return (F.manut.historico || []).find((h) => h.tipo.startsWith(prefixo) && h.estado !== 'rodando');
}

function ultimoHTML(h) {
  if (!h) return '<p class="dica">Ainda não rodou por aqui.</p>';
  const [rot, cls] = ESTADO_TESTE[h.estado] || ['?', 'info'];
  return `<div class="ultimo">${pillHTML(rot, cls)}<span>${esc(h.resumo || '')}</span>
    <em>${esc(dataHora(h.fim || h.inicio))}${h.unidade ? ` · ${esc(h.unidade)}` : ''}</em></div>`;
}

function tarefaHTML(t) {
  const pct = t.progresso != null ? Math.min(100, t.progresso) : null;
  const passou = duracao(Math.max(0, (t.agora || Date.now() / 1000) - t.inicio));
  return `<div class="bloco tarefa">
    <div class="bloco-h"><span class="spin"></span><h2>${esc(t.titulo)}: ${esc(t.modo)}${t.unidade ? ` (${esc(t.unidade)})` : ''}</h2>
      <span class="grow"></span><span class="dica">${pct != null ? `${String(pct).replace('.', ',')}% · ` : ''}rodando há ${esc(passou)}</span></div>
    <div class="prog"><span data-w="${pct != null ? pct : 3}"></span></div>
    <p class="dica">Pode continuar usando o PC. O Vigia avisa quando terminar${NATIVO ? ', mesmo com a janela fechada na bandeja' : ''}.</p>
    ${t.saida && t.saida.length ? `<pre class="cmd saida">${esc(t.saida.join('\n'))}</pre>` : ''}
  </div>`;
}

function renderTestes() {
  const M = F.manut;
  const t = F.tarefa;
  const rodando = !!t;
  const des = !M.admin || rodando ? 'disabled' : '';
  const vols = M.volumes || [];
  if (!F.unidade || !vols.some((v) => v.letra === F.unidade)) F.unidade = (vols.find((v) => v.letra === 'C:') || vols[0] || {}).letra || 'C:';
  const vol = vols.find((v) => v.letra === F.unidade) || {};
  const card = (id, titulo, ferramenta, desc, botoes, ultimo, extra = '') => `
    <div class="bloco teste" data-teste="${id}">
      <div class="teste-h"><h2>${esc(titulo)}</h2><span class="tag">${esc(ferramenta)}</span></div>
      <p class="txt">${desc}</p>${extra}
      <div class="linha-btn">${botoes}</div>
      ${ultimo}
    </div>`;
  const selUnidade = `<label class="sr" for="chk-unidade">Disco</label><select id="chk-unidade">${vols.map((v) => `<option value="${esc(v.letra)}" ${v.letra === F.unidade ? 'selected' : ''}>${esc(v.letra)}${v.rotulo ? ` ${esc(v.rotulo)}` : ''}</option>`).join('')}</select>`;
  const memorias = (M.historico || []).filter((h) => h.tipo === 'memoria');
  $('#manut-testes').innerHTML = `
    ${M.admin ? '' : semAdminHTML('Rodar os testes')}
    ${rodando ? tarefaHTML(t) : ''}
    <div class="pista dica-ordem"><div class="tx"><b>Por onde começar</b>
      <p>Windows estranho, erros aleatórios ou apps fechando sozinhos: rode o <b>Reparar</b> do DISM e depois o
      <b>Verificar e reparar</b> do SFC, nessa ordem. Telas azuis ou travamentos: teste também a memória.</p></div></div>
    <div class="testes-grade">
      ${card('sfc', 'Arquivos do Windows', 'SFC', 'Confere se os arquivos do próprio Windows estão corrompidos e troca os ruins por cópias boas. Leva de 5 a 20 minutos.',
        `<button class="btn ghost" data-iniciar="sfc-verificar" ${des}>Só verificar</button><button class="btn primary" data-iniciar="sfc-reparar" ${des}>Verificar e reparar</button>`,
        ultimoHTML(ultimoTeste('sfc')))}
      ${card('dism', 'Imagem do Windows', 'DISM', 'Confere a cópia de reserva que o Windows usa pra se consertar (é dela que o SFC tira os arquivos bons). O reparo baixa do Windows Update o que estiver faltando. Leva de 5 a 30 minutos.',
        `<button class="btn ghost" data-iniciar="dism-verificar" ${des}>Verificar</button><button class="btn primary" data-iniciar="dism-reparar" ${des}>Reparar</button>`,
        ultimoHTML(ultimoTeste('dism')))}
      ${card('chkdsk', 'Disco', 'CHKDSK', 'Procura erros no sistema de arquivos do disco (não testa o hardware: pra isso veja Saúde dos discos). A verificação roda com o PC ligado; a correção precisa reiniciar.',
        `${selUnidade}<button class="btn ghost" data-iniciar="chkdsk" ${des}>Verificar agora</button><button class="btn ghost" data-agendar ${des}>Corrigir no próximo reinício</button>`,
        ultimoHTML(ultimoTeste('chkdsk')),
        vol.sujo ? `<p class="logs-aviso">O Windows já vai verificar e corrigir o disco ${esc(vol.letra)} no próximo reinício.</p>` : '')}
      ${card('memoria', 'Memória RAM', 'Diagnóstico de Memória', 'Testa os pentes de memória. O PC reinicia e o teste roda antes do Windows abrir (uns 15 a 30 minutos); o resultado aparece aqui depois.',
        `<button class="btn primary" data-memoria ${M.admin ? '' : 'disabled'}>Abrir o teste</button>`,
        memorias.length ? ultimoHTML(memorias[0]) : '<p class="dica">O Windows não tem nenhum resultado de teste de memória guardado.</p>')}
    </div>
    <div class="bloco">
      <div class="bloco-h"><h2>Histórico</h2><span class="dica">dos testes rodados pelo Vigia e dos que o Windows registrou</span></div>
      ${historicoTestesHTML(M.historico || [])}
    </div>`;
  larguras($('#manut-testes'));
}

function historicoTestesHTML(lista) {
  const itens = lista.filter((h) => h.estado !== 'rodando');
  if (!itens.length) return '<p class="dica">Nenhum teste ainda.</p>';
  return `<div class="hist-lista">${itens.map((h) => {
    const [rot, cls] = ESTADO_TESTE[h.estado] || ['?', 'info'];
    const aberto = F.histAberto.has(h.id);
    const tempo = h.fim && h.inicio && h.fim - h.inicio > 5 ? ` · levou ${duracao(h.fim - h.inicio)}` : '';
    return `<div class="hist ${aberto ? 'aberto' : ''}" data-h="${esc(h.id)}">
      <button class="hist-l" aria-expanded="${aberto}">${pillHTML(rot, cls)}
        <span class="hist-t"><b>${esc(h.titulo)} · ${esc(h.modo || '')}${h.unidade ? ` (${esc(h.unidade)})` : ''}</b>
          <span class="dica">${esc(h.resumo || '')}</span></span>
        <span class="hist-n"><span>${esc(dataHora(h.fim || h.inicio))}${esc(tempo)}</span>${h.origem === 'windows' ? '<span>registrado pelo Windows</span>' : ''}</span>${CHEV}</button>
      ${aberto ? `<div class="hist-det">
        ${h.fazer ? `<p class="fazer"><b>O que fazer:</b> ${esc(h.fazer)}</p>` : ''}
        ${h.saida && h.saida.length ? `<pre class="cmd saida">${esc(h.saida.join('\n'))}</pre>` : '<p class="dica">Sem texto de saída.</p>'}
      </div>` : ''}
    </div>`;
  }).join('')}</div>`;
}

// As barras de progresso ganham largura por aqui (a página não aceita style="" no HTML).
function larguras(raiz) {
  raiz.querySelectorAll('[data-w]').forEach((s) => { s.style.width = `${Math.max(0, Math.min(100, Number(s.dataset.w) || 0))}%`; });
}

function acompanharTarefa() {
  clearTimeout(F.tarefaTimer);
  if (!F.tarefa) return;
  F.tarefaTimer = setTimeout(async () => {
    try {
      const r = await api('/api/manutencao/tarefa');
      const antes = F.tarefa;
      F.tarefa = r.tarefa;
      if (!r.tarefa && antes) { await terminouTarefa(antes); return; }
      if (S.pagina === 'manut' && F.aba.manut === 'testes' && F.manut) renderTestes();
      atualizarNavTarefa(F.tarefa);
    } catch { /* tenta de novo */ }
    acompanharTarefa();
  }, S.pagina === 'manut' ? 1500 : 6000);
}

async function terminouTarefa(t) {
  F.manut = await api('/api/manutencao');
  F.tarefa = F.manut.tarefa;
  atualizarNavTarefa(F.tarefa);
  const h = (F.manut.historico || []).find((x) => x.tipo === t.tipo && x.estado !== 'rodando');
  const msg = h ? `${t.titulo}: ${h.resumo}` : `${t.titulo} terminou.`;
  if (h) F.histAberto.add(h.id);
  if (S.pagina === 'manut') renderTestes();
  toast(msg, { fixo: true });
  // A notificação do Windows (com a janela fechada ou em outra tela) vem do motor: avisos.py.
}

function atualizarNavTarefa(t) {
  const el = $('#nav-n-testes');
  if (!el) return;
  el.textContent = t ? (t.progresso != null ? `${Math.floor(t.progresso)}%` : '…') : '';
  el.title = t ? `${t.titulo} rodando` : '';
}

// Chamado pelo app.js a cada atualização do status (a cada 15 s): percebe um teste que terminou
// enquanto a pessoa estava em outra tela.
function aoStatus(s) {
  const t = s.tarefa || null;
  atualizarNavTarefa(t);
  if (t && !F.tarefa) { F.tarefa = t; acompanharTarefa(); }
}

async function iniciarTeste(btn, tipo) {
  const longos = { 'sfc-reparar': 'O SFC vai verificar e consertar os arquivos do Windows. Leva de 5 a 20 minutos.',
    'dism-reparar': 'O DISM vai reparar a imagem do Windows, baixando o que faltar do Windows Update. Leva de 5 a 30 minutos e usa a internet.' };
  if (longos[tipo] && !(await confirmarNoApp({ titulo: 'Começar o reparo?', html: `<p>${esc(longos[tipo])}</p><p class="dica">Dá pra usar o PC enquanto isso. Não desligue no meio.</p>`, ok: 'Começar' }))) return;
  try {
    const r = await ocupado(btn, () => api('/api/manutencao/iniciar', { tipo, unidade: F.unidade }));
    F.tarefa = r.tarefa;
    renderTestes();
    atualizarNavTarefa(F.tarefa);
    acompanharTarefa();
  } catch (e) { erroToast(e); }
}

async function onTestesClick(ev) {
  const alvo = (s) => ev.target.closest(s);
  let x;
  if ((x = alvo('[data-iniciar]'))) { iniciarTeste(x, x.dataset.iniciar); return; }
  if ((x = alvo('[data-agendar]'))) {
    // Quem confirma é o motor, numa janela que outros programas não conseguem clicar.
    try { await ocupado(x, () => api('/api/manutencao/agendar-chkdsk', { unidade: F.unidade })); toast('Agendado pro próximo reinício.'); carregarManut(); } catch (e) { erroToast(e); }
    return;
  }
  if ((x = alvo('[data-memoria]'))) {
    try {
      await ocupado(x, () => api('/api/manutencao/memoria', {}));
      toast('Abriu a janela do Windows: escolha reiniciar agora ou na próxima vez que ligar o PC.', { fixo: true });
    } catch (e) { erroToast(e); }
    return;
  }
  if ((x = alvo('.hist-l'))) {
    const id = x.closest('.hist').dataset.h;
    if (F.histAberto.has(id)) F.histAberto.delete(id); else F.histAberto.add(id);
    renderTestes();
  }
}

// ================================================================== LIMPEZA E ESPAÇO
async function carregarEspaco(atualizar = false, btn = null) {
  const alvos = [$('#manut-limpeza'), $('#armaz-volumes')];
  if (!F.espaco) alvos.forEach((el) => { el.innerHTML = carregandoHTML('Medindo os discos…'); });
  try {
    F.espaco = await ocupado(btn, () => api(`/api/armazenamento${atualizar ? '?atualizar=1' : ''}`));
    if (!F.limpar) F.limpar = new Set(['temp', 'update', 'entrega']);
    renderLimpeza();
    renderVolumes();
    clearTimeout(F.espacoTimer);
    if (F.espaco.medindo) F.espacoTimer = setTimeout(() => carregarEspaco(), 2500);
  } catch (e) {
    if (e.message !== 'sessão') alvos.forEach((el) => { el.innerHTML = erroHTML('Não deu pra medir os discos', e); });
  }
}

const limpavel = (c) => (c.medida ? c.medida.limpavel || 0 : 0);

function renderLimpeza() {
  const E = F.espaco;
  const el = $('#manut-limpeza');
  if (!E.categorias.some((c) => c.medida)) { el.innerHTML = carregandoHTML('Medindo o que dá pra limpar…', 'Lendo as pastas do Windows.'); return; }
  const sel = E.categorias.filter((c) => F.limpar.has(c.id) && limpavel(c) > 0);
  const total = sel.reduce((s, c) => s + limpavel(c), 0);
  const tudo = E.categorias.reduce((s, c) => s + limpavel(c), 0);
  el.innerHTML = `
    ${E.admin ? '' : semAdminHTML('Limpar')}
    ${vereditoHTML(tudo > 2 * 1024 ** 3 ? 'warn' : 'ok', `${tamanho(tudo)} dá pra liberar`, E.medindo ? 'Atualizando as medidas…' : 'Escolha o que apagar. Nada aqui são arquivos seus.')}
    <div class="bloco">
      <div class="limpa-lista">${E.categorias.map((c) => {
        const b = limpavel(c);
        const vazio = !c.medida || b <= 0;
        return `<label class="limpa ${vazio ? 'vazio-item' : ''}">
          <input type="checkbox" data-limpar="${esc(c.id)}" ${F.limpar.has(c.id) && !vazio ? 'checked' : ''} ${vazio || !E.admin ? 'disabled' : ''}>
          <span class="limpa-t"><b>${esc(c.nome)}</b><small>${esc(c.desc)}</small></span>
          <span class="limpa-n">${c.medida ? (vazio ? 'vazio' : esc(tamanho(b))) : '<span class="spin"></span>'}</span>
        </label>`;
      }).join('')}</div>
      <div class="limpa-fim"><span>Selecionado: <b>${esc(total ? tamanho(total) : 'nada')}</b></span><span class="grow"></span>
        <button class="btn ghost sm" data-medir>Medir de novo</button>
        <button class="btn primary" data-limpar-ok ${total && E.admin ? '' : 'disabled'}>Limpar selecionados</button></div>
    </div>
    <div class="bloco">
      <div class="bloco-h"><h2>Também ocupa espaço</h2><span class="dica">o Vigia não apaga esses</span></div>
      <div class="limpa-lista">${E.informativos.map((i) => `<div class="limpa info-item">
        <span class="limpa-t"><b>${esc(i.nome)}</b><small>${esc(i.desc)}</small></span>
        <span class="limpa-n">${i.medida ? esc(i.medida.tamanho ? tamanho(i.medida.tamanho) : '—') : '<span class="spin"></span>'}</span></div>`).join('')}</div>
    </div>`;
}

async function limparSelecionados(btn) {
  const E = F.espaco;
  const sel = E.categorias.filter((c) => F.limpar.has(c.id) && limpavel(c) > 0);
  if (!sel.length) return;
  // Quem confirma é o motor (janela protegida), com a lista e os avisos de cada categoria.
  try {
    const r = await ocupado(btn, () => api('/api/armazenamento/limpar', { ids: sel.map((c) => c.id) }));
    const pulados = r.pulados ? ` (${r.pulados} ${r.pulados === 1 ? 'item ficou' : 'itens ficaram'}: em uso ou marcados pelo Windows)` : '';
    toast([`Liberou ${tamanho(r.bytes || 0)}${pulados}.`, ...(r.avisos || [])].join(' '), { fixo: true });
    F.espaco = null;
    carregarEspaco(true);
  } catch (e) { erroToast(e); }
}

function onLimpezaClick(ev) {
  const x = ev.target.closest('[data-limpar-ok]');
  if (x) { limparSelecionados(x); return; }
  if (ev.target.closest('[data-medir]')) carregarEspaco(true, ev.target.closest('[data-medir]'));
}
function onLimpezaChange(ev) {
  const c = ev.target.closest('[data-limpar]');
  if (!c) return;
  if (c.checked) F.limpar.add(c.dataset.limpar); else F.limpar.delete(c.dataset.limpar);
  renderLimpeza();
}

// --------------------------- Espaço (discos e pastas grandes)
function renderVolumes() {
  const E = F.espaco;
  const vols = E.volumes || [];
  const limp = E.categorias.reduce((s, c) => s + limpavel(c), 0);
  $('#armaz-volumes').innerHTML = `<div class="vols">${vols.map((v) => {
    const usado = v.tamanho - v.livre;
    const pct = v.tamanho ? (usado / v.tamanho) * 100 : 0;
    const cls = pct >= 95 ? 'bad' : pct >= 85 ? 'warn' : '';
    return `<div class="vol ${cls}"><div class="vol-h"><b>${esc(v.letra)}</b> <span>${esc(v.rotulo || '')}</span><span class="grow"></span>
      <em>${esc(tamanho(v.livre))} livres de ${esc(tamanho(v.tamanho))}</em></div>
      <div class="prog"><span data-w="${pct.toFixed(1)}"></span></div>
      <small class="dica">${v.modelo ? `${esc(v.modelo)} · ` : ''}${Math.round(pct)}% usado</small></div>`;
  }).join('')}</div>
  ${limp > 0 ? `<div class="pista"><div class="tx"><b>${esc(tamanho(limp))} dá pra liberar sem perder nada seu</b>
    <p>Temporários, cache do Windows Update, cache de shaders e outros que o Windows acumula.</p></div>
    <button class="btn ghost sm" data-ir-limpeza>Ver na Limpeza</button></div>` : ''}`;
  larguras($('#armaz-volumes'));
  const sel = $('#analise-unidade');
  if (sel && !sel.options.length) {
    sel.innerHTML = vols.map((v) => `<option value="${esc(v.letra)}">${esc(v.letra)}${v.rotulo ? ` ${esc(v.rotulo)}` : ''}</option>`).join('');
    sel.value = F.unidadeAnalise || (vols.find((v) => v.letra === 'C:') ? 'C:' : (vols[0] || {}).letra || '');
  }
}

async function carregarAnalise(pasta = null) {
  clearTimeout(F.analiseTimer);
  try {
    F.analise = await api(`/api/armazenamento/analise${pasta ? `?pasta=${encodeURIComponent(pasta)}` : ''}`);
    renderAnalise();
    if (F.analise.estado === 'lendo' && S.pagina === 'armaz') F.analiseTimer = setTimeout(() => carregarAnalise(), 1000);
  } catch (e) {
    if (e.message !== 'sessão') $('#analise').innerHTML = erroHTML('Não deu pra ler a análise', e);
  }
}

async function analisarDisco(btn) {
  const u = $('#analise-unidade').value;
  if (!u) { toast('Espere a lista de discos carregar.'); return; }
  F.unidadeAnalise = u;
  try {
    F.analise = await ocupado(btn, () => api('/api/armazenamento/analisar', { unidade: u }));
    renderAnalise();
    F.analiseTimer = setTimeout(() => carregarAnalise(), 800);
  } catch (e) { erroToast(e); }
}

function renderAnalise() {
  const A = F.analise;
  const el = $('#analise');
  const sel = $('#analise-unidade');
  if (A && A.raiz && document.activeElement !== sel && [...sel.options].some((o) => o.value === A.raiz.slice(0, 2))) {
    sel.value = A.raiz.slice(0, 2);
    F.unidadeAnalise = sel.value;
  }
  if (!A || A.estado === 'nenhuma') {
    el.innerHTML = '<p class="dica">Escolha um disco e clique em <b>Analisar</b> pra ver as pastas que mais ocupam. Num disco cheio leva de alguns segundos a uns minutos.</p>';
    return;
  }
  if (A.estado === 'lendo') {
    el.innerHTML = `<div class="vazio"><span class="spin"></span><b>Lendo ${esc(A.raiz)}… ${esc(tamanho(A.bytes))} em ${A.arquivos.toLocaleString('pt-BR')} arquivos</b>
      <span class="mono atual">${esc(A.atual || '')}</span></div>`;
    return;
  }
  if (A.estado === 'erro' || !A.pasta) { el.innerHTML = erroHTML('A análise falhou', A.erro || 'sem dados'); return; }
  const P = A.pasta;
  const maior = Math.max(1, ...P.filhos.map((f) => f.tamanho), P.soltos, P.pequenas);
  const linha = (nome, tam, extra, caminho, abre) => `<div class="pasta-l ${abre ? 'abre' : ''}" ${abre ? `data-pasta="${esc(caminho)}" role="button" tabindex="0"` : ''}>
      <span class="pasta-n">${abre ? IC.pasta : ''}<b>${esc(nome)}</b>${extra ? `<small>${esc(extra)}</small>` : ''}</span>
      <span class="pasta-b"><span data-w="${((tam / maior) * 100).toFixed(1)}"></span></span>
      <span class="pasta-t">${esc(tamanho(tam))}</span>
      <span class="pasta-p">${P.tamanho ? Math.round((tam / P.tamanho) * 100) : 0}%</span>
      ${NATIVO && caminho ? `<button class="btn ghost sm" data-mostrar-pasta="${esc(caminho)}" title="Abrir no Explorador">Abrir</button>` : '<span></span>'}
    </div>`;
  el.innerHTML = `
    <div class="trilha">${(A.trilha || []).map((t, i, l) => (i < l.length - 1
      ? `<button class="btn link" data-pasta="${esc(t.caminho)}">${esc(t.nome)}</button><span>›</span>` : `<b>${esc(t.nome)}</b>`)).join('')}
      <span class="grow"></span><span class="dica">${esc(tamanho(P.tamanho))} · ${P.arquivos.toLocaleString('pt-BR')} arquivos · lido ${esc(dataHora(A.fim))}</span></div>
    <div class="pastas">
      ${P.privada ? '<p class="dica privada">Pasta de outro usuário deste PC: o Vigia mostra só o tamanho, não o que tem dentro.</p>' : ''}
      ${P.filhos.map((f) => linha(f.nome, f.tamanho, f.privada ? 'outro usuário' : '', f.caminho, f.abre)).join('')}
      ${P.soltos && !P.privada ? linha('Arquivos soltos nesta pasta', P.soltos, '', null, false) : ''}
      ${P.n_pequenas ? linha(`${P.n_pequenas} pastas menores`, P.pequenas, 'menos de 16 MB cada', null, false) : ''}
    </div>
    ${A.negadas ? `<p class="dica">${A.negadas} pastas não puderam ser lidas${S.admin ? '' : ' (sem permissão de administrador)'}.</p>` : ''}
    ${A.nuvem ? `<p class="dica">${esc(tamanho(A.nuvem))} em arquivos que estão só na nuvem (OneDrive) não contam.</p>` : ''}
    <details class="dobra-sim"><summary>Os maiores arquivos do disco</summary>
      <div class="tbl-wrap"><table class="tbl"><tbody>${(A.maiores || []).map((m) => `<tr><td class="mono">${esc(m.caminho)}</td><td class="nw">${esc(tamanho(m.tamanho))}</td>
        <td>${NATIVO ? `<button class="btn ghost sm" data-mostrar-arquivo="${esc(m.caminho)}">Mostrar</button>` : ''}</td></tr>`).join('')}</tbody></table></div>
    </details>`;
  larguras(el);
}

function onArmazClick(ev) {
  const alvo = (s) => ev.target.closest(s);
  let x;
  if ((x = alvo('[data-mostrar-pasta]'))) { ev.stopPropagation(); NATIVO.mostrarArquivo(x.dataset.mostrarPasta); return; }
  if ((x = alvo('[data-mostrar-arquivo]'))) { NATIVO.mostrarArquivo(x.dataset.mostrarArquivo); return; }
  if ((x = alvo('[data-pasta]'))) { carregarAnalise(x.dataset.pasta); return; }
  if (alvo('#analise-ok')) { analisarDisco(alvo('#analise-ok')); return; }
  if (alvo('[data-ir-limpeza]')) { abrirSecao('manut', 'limpeza'); return; }
  if (alvo('[data-saude-atualizar]')) { carregarSaude(true, alvo('[data-saude-atualizar]')); }
}

// --------------------------- Saúde dos discos
async function carregarSaude(atualizar = false, btn = null) {
  const el = $('#armaz-saude');
  if (!F.saude) el.innerHTML = carregandoHTML('Perguntando aos discos…');
  try {
    F.saude = await ocupado(btn, () => api(`/api/armazenamento/saude${atualizar ? '?atualizar=1' : ''}`));
    renderSaude();
  } catch (e) {
    if (e.message !== 'sessão') el.innerHTML = erroHTML('Não deu pra ler a saúde dos discos', e);
  }
}

const NIVEL_DISCO = { ok: ['Saudável', 'ok'], atencao: ['Atenção', 'warn'], ruim: ['Com problema', 'bad'], desconhecido: ['Sem dados', 'info'] };
const TEXTO_EVENTO_DISCO = { repetiu: 'leituras repetidas', reiniciou: 'vezes que parou de responder', setor_ruim: 'setores ruins',
  erro_controlador: 'erros de comunicação', erro_paginacao: 'erros de memória virtual', removido: 'desconexões',
  corrompido: 'avisos de arquivos corrompidos', precisa_chkdsk: 'pedidos de verificação', outro: 'outros avisos' };

function renderSaude() {
  const D = F.saude;
  const ruins = D.discos.filter((d) => d.nivel === 'ruim').length;
  const atencao = D.discos.filter((d) => d.nivel === 'atencao').length;
  const v = ruins ? vereditoHTML('bad', `${plural(ruins, 'disco com problema', 'discos com problema')}`, 'Faça backup do que importa nesse disco o quanto antes.')
    : atencao ? vereditoHTML('warn', `${plural(atencao, 'disco pede', 'discos pedem')} atenção`, 'Veja os avisos abaixo.')
      : vereditoHTML('ok', 'Nenhum disco com problema', D.admin ? 'Os discos não relatam desgaste alto, erros nem temperatura alta.' : 'Sem administrador, só dá pra ver o que o Windows informa de saúde.');
  const num = (x, suf = '') => (x == null || x === '' ? '—' : `${Number(x).toLocaleString('pt-BR')}${suf}`);
  $('#armaz-saude').innerHTML = `${D.admin ? '' : semAdminHTML('Ler o desgaste, a temperatura e os erros dos discos')}${v}
    <div class="pc-grade">${D.discos.map((d) => {
      const [rot, cls] = NIVEL_DISCO[d.nivel] || NIVEL_DISCO.desconhecido;
      const tipo = [d.bus === 'NVMe' ? 'SSD NVMe' : d.midia === 'SSD' ? `SSD ${d.bus}` : d.midia === 'HDD' ? `HD ${d.bus}` : d.bus, gb(d.tamanho)].filter(Boolean).join(' · ');
      return `<div class="bloco disco-saude ${cls}">
        <div class="bloco-h"><h2>${esc(d.nome)}</h2><span class="grow"></span>${pillHTML(rot, cls)}</div>
        <p class="dica">Disco ${esc(d.numero)} · ${esc(tipo)}${d.letras && d.letras.length ? ` · ${esc(d.letras.join(', '))}` : ' · sem letra'}${d.firmware ? ` · firmware ${esc(d.firmware)}` : ''}</p>
        <dl class="dl">
          <dt>Temperatura</dt><dd>${d.temp ? `${num(d.temp, ' °C')}${d.temp_max ? ` <span class="dica">(máx. ${num(d.temp_max, ' °C')})</span>` : ''}` : '—'}</dd>
          <dt>Vida útil usada</dt><dd>${d.desgaste != null && d.desgaste !== 0 ? num(d.desgaste, '%') : d.desgaste === 0 ? '0% <span class="dica">(ou o disco não informa)</span>' : '—'}</dd>
          <dt>Tempo ligado</dt><dd>${d.horas ? `${num(d.horas, ' h')} <span class="dica">(${num(Math.round(d.horas / 24), ' dias')})</span>` : '—'}</dd>
          <dt>Erros sem correção</dt><dd>${d.leitura_nao_corrigidos == null && d.escrita_nao_corrigidos == null ? '—' : num((d.leitura_nao_corrigidos || 0) + (d.escrita_nao_corrigidos || 0))}</dd>
        </dl>
        ${d.avisos.length ? `<ul class="lista-txt avisos">${d.avisos.map((a) => `<li>${esc(a)}</li>`).join('')}</ul>` : ''}
      </div>`;
    }).join('')}</div>
    ${Object.entries(D.sem_disco || {}).map(([n, ev]) => `<div class="pista media"><div class="tx"><b>Disco ${esc(n)} (não está conectado agora)</b>
      <p>Nos últimos 30 dias: ${Object.entries(ev).map(([t, x]) => `${x.n} ${esc(TEXTO_EVENTO_DISCO[t] || t)}`).join(', ')}. Pode ser um pendrive ou HD externo: se ele dá problema, troque o cabo ou a porta USB.</p></div></div>`).join('')}
    <div class="linha-btn"><button class="btn ghost sm" data-saude-atualizar>Ler de novo</button></div>`;
}

// ================================================================== DRIVERS
async function carregarDrivers(atualizar = false, btn = null) {
  if (F.drvCarregando) return;
  F.drvCarregando = true;
  if (!F.drv) ['#drv-problemas', '#drv-instalados', '#drv-pacotes'].forEach((s) => { $(s).innerHTML = carregandoHTML('Lendo os drivers…'); });
  try {
    F.drv = await ocupado(btn, () => api(`/api/drivers${atualizar ? '?atualizar=1' : ''}`));
    F.pacSel = new Set(F.drv.pacotes.filter((p) => p.situacao === 'antigo').map((p) => p.oem));
    renderDrivers();
  } catch (e) {
    if (e.message !== 'sessão') ['#drv-problemas', '#drv-instalados', '#drv-pacotes'].forEach((s) => { $(s).innerHTML = erroHTML('Não deu pra ler os drivers', e); });
  } finally {
    F.drvCarregando = false;
  }
}

function renderDrivers() {
  renderProblemas();
  renderInstalados();
  renderPacotes();
  const n = F.drv.problemas.filter((p) => !p.desativado).length;
  const b = $('#nav-n-drv');
  b.textContent = n || '';
  b.hidden = !n;
}

function renderProblemas() {
  const D = F.drv;
  const ativos = D.problemas.filter((p) => !p.desativado);
  const desat = D.problemas.filter((p) => p.desativado);
  const card = (p) => `<div class="pista ${p.desativado ? '' : 'alta'}"><div class="tx">
      <b>${esc(p.nome || 'Dispositivo sem nome')}</b>
      <p>${esc(p.explicacao)} <span class="dica">(Código ${esc(p.codigo)}${p.classe ? ` · ${esc(p.classe)}` : ''}${p.fabricante ? ` · ${esc(p.fabricante)}` : ''})</span></p>
      <p class="fazer"><b>O que fazer:</b> ${esc(p.fazer)}</p></div></div>`;
  $('#drv-problemas').innerHTML = `
    ${D.erros.dispositivos ? `<p class="logs-aviso">${esc(D.erros.dispositivos)}</p>` : ''}
    ${ativos.length ? vereditoHTML('bad', `${plural(ativos.length, 'dispositivo com problema', 'dispositivos com problema')}`, 'Cada um mostra o código do Gerenciador de Dispositivos e o que costuma resolver.')
      : vereditoHTML('ok', 'Nenhum dispositivo com problema', 'Todos os dispositivos conectados estão funcionando com driver.')}
    <div class="pistas">${ativos.map(card).join('')}</div>
    ${desat.length ? `<div class="bloco"><div class="bloco-h"><h2>Desativados</h2><span class="dica">não é erro, mas confira se foi você</span></div><div class="pistas">${desat.map(card).join('')}</div></div>` : ''}`;
}

function driversFiltrados() {
  const q = F.drvBusca.trim().toLowerCase();
  return F.drv.drivers.filter((d) => (F.drvMs || !d.microsoft) && (F.drvCat === 'todas' || d.categoria === F.drvCat)
    && (!q || `${d.nome} ${d.provedor} ${d.fabricante} ${d.versao}`.toLowerCase().includes(q)));
}

function renderInstalados() {
  const D = F.drv;
  const visiveis = D.drivers.filter((d) => F.drvMs || !d.microsoft);
  const cats = {};
  visiveis.forEach((d) => { cats[d.categoria] = (cats[d.categoria] || 0) + 1; });
  if (F.drvCat !== 'todas' && !cats[F.drvCat]) F.drvCat = 'todas';
  const lista = driversFiltrados().sort((a, b) => a.categoria.localeCompare(b.categoria) || (a.nome || '').localeCompare(b.nome || ''));
  const chip = (k, rot, n) => `<button class="chip ${F.drvCat === k ? 'on' : ''}" data-drv-cat="${esc(k)}">${esc(rot)} <em>${n}</em></button>`;
  const aviso = (nota) => /falha de segurança/i.test(nota || '');
  const progs = D.programas || [];
  $('#drv-instalados').innerHTML = `
    <div class="filtros sem-fixo">
      <div class="chips">${chip('todas', 'Todos', visiveis.length)}<span class="chips-sep" aria-hidden="true"></span>
        ${Object.keys(cats).sort().map((k) => chip(k, k, cats[k])).join('')}</div>
      <div class="filtros-l2">
        <label class="chk"><input type="checkbox" id="drv-ms" ${F.drvMs ? 'checked' : ''}> mostrar os da Microsoft (vêm com o Windows)</label>
        <label class="busca sm"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="6.5"/><path d="m16 16 4.5 4.5"/></svg>
          <input id="drv-busca" type="search" placeholder="Buscar driver" autocomplete="off" aria-label="Buscar driver" value="${esc(F.drvBusca)}"></label>
        <span class="grow"></span><span class="dica">${plural(lista.length, 'driver', 'drivers')}</span>
        <button class="btn ghost sm" data-drv-atualizar>Ler de novo</button>
      </div>
    </div>
    <div class="tbl-wrap"><table class="tbl drv">
      <thead><tr><th>Dispositivo</th><th>Fabricante do driver</th><th>Versão</th><th>Data</th><th>Assinatura</th></tr></thead>
      <tbody>${lista.length ? lista.map((d) => `<tr><td><b>${esc(d.nome)}</b><br><span class="dica">${esc(d.categoria)}</span></td>
        <td>${esc(d.provedor || d.fabricante || '—')}</td><td class="mono">${esc(d.versao || '—')}</td>
        <td class="nw">${esc(d.data ? dataCurta(d.data) : '—')}<br><span class="dica">${esc(idade(d.data))}</span></td>
        <td>${d.assinado ? pillHTML('assinado', 'ok') : pillHTML('sem assinatura', 'bad')}</td></tr>`).join('')
        : '<tr><td colspan="5" class="vazio-td">Nenhum driver com esse filtro.</td></tr>'}</tbody></table></div>
    <div class="bloco progs">
      <div class="bloco-h"><h2>Drivers instalados por programas</h2><span class="dica">${plural(progs.length, 'ligado', 'ligados')}</span></div>
      <p class="txt">Não são de nenhuma peça: vêm com anti-cheat de jogo, programas de luzes RGB, de monitoramento ou de overclock.
        Rodam com acesso total ao Windows e estão entre as causas mais comuns de tela azul. Se desconfia de um, desinstale o
        programa que o trouxe e veja se os travamentos param.</p>
      <div class="progs-lista">${progs.map((p) => `<div class="prog-drv ${aviso(p.nota) ? 'warn' : ''}">
        <div class="tx"><b>${esc(p.nome || p.servico)}</b> <span class="mono dica">${esc(base(p.caminho))}</span>
          <p class="dica">${esc(p.empresa || 'fabricante não informado')}${p.versao ? ` · versão ${esc(p.versao)}` : ''} ·
            ${p.estado === 'Running' ? 'rodando agora' : 'parado'}${['Boot', 'System', 'Auto'].includes(p.inicio) ? ' · liga junto com o Windows' : ''}</p>
          ${p.nota ? `<p>${esc(p.nota)}</p>` : ''}</div>
        <div class="pills">${aviso(p.nota) ? pillHTML('falha conhecida', 'warn') : ''}${p.assinatura === 'Valid' ? pillHTML('assinado', 'ok') : pillHTML(p.assinatura ? 'assinatura inválida' : 'sem assinatura', 'bad')}</div>
        ${NATIVO ? `<button class="btn ghost sm" data-mostrar-arquivo="${esc(p.caminho)}">Mostrar</button>` : ''}
      </div>`).join('') || '<p class="dica">Nenhum.</p>'}</div>
    </div>`;
}

const SITUACAO = { antigo: ['Versões antigas', 'Ninguém usa: já existe uma versão mais nova instalada.'],
  sem_uso: ['Sem uso agora', 'Nenhum aparelho usa no momento. Pode ser de algo que você conecta de vez em quando (controle, impressora, celular).'],
  desconectado: ['De aparelhos desconectados', 'O aparelho existe no Windows, mas não está ligado agora (um pendrive, ou o vídeo do processador desligado no BIOS). O Vigia não apaga esses.'],
  em_uso: ['Em uso', 'Os drivers que os seus aparelhos usam agora.'] };

function renderPacotes() {
  const D = F.drv;
  const P = D.pacotes;
  const soma = (l) => l.reduce((s, p) => s + p.tamanho, 0);
  const antigos = P.filter((p) => p.situacao === 'antigo');
  const sel = P.filter((p) => F.pacSel.has(p.oem));
  const linha = (p, podeApagar) => `<label class="pac ${podeApagar ? '' : 'fixo'}">
      ${podeApagar ? `<input type="checkbox" data-pac="${esc(p.oem)}" ${F.pacSel.has(p.oem) ? 'checked' : ''} ${D.admin ? '' : 'disabled'}>` : '<span></span>'}
      <span class="tx"><b>${esc(p.provedor || '?')} · ${esc(p.classe || '')}</b>
        <small>versão ${esc(p.versao)}${p.data ? ` de ${esc(dataCurta(p.data))}` : ''} · ${esc(p.original)} (${esc(p.oem)})${p.substituto ? ` · em uso: ${esc(p.substituto)}` : ''}</small>
        ${p.dispositivos.length ? `<small>${esc(p.dispositivos.slice(0, 3).map((d) => `${d.nome}${d.estado === 'Disconnected' ? ' (desconectado)' : ''}`).join(', '))}</small>` : ''}</span>
      <span class="limpa-n">${esc(tamanho(p.tamanho || 0))}</span></label>`;
  const grupo = (sit, podeApagar, aberto) => {
    const l = P.filter((p) => p.situacao === sit);
    if (!l.length) return '';
    const [t, d] = SITUACAO[sit];
    return `<details class="bloco dobra" ${aberto ? 'open' : ''}><summary><h2>${esc(t)}</h2><span class="dica">${plural(l.length, 'pacote', 'pacotes')} · ${esc(tamanho(soma(l)))}</span></summary>
      <p class="txt">${esc(d)}</p><div class="limpa-lista">${l.map((p) => linha(p, podeApagar)).join('')}</div></details>`;
  };
  $('#drv-pacotes').innerHTML = `
    ${D.admin ? '' : semAdminHTML('Apagar versões guardadas')}
    ${D.erros.pacotes ? `<p class="logs-aviso">${esc(D.erros.pacotes)}</p>` : ''}
    ${antigos.length ? vereditoHTML('warn', `${plural(antigos.length, 'versão antiga', 'versões antigas')} ocupando ${tamanho(soma(antigos))}`, 'Cada atualização de driver deixa a anterior guardada. Dá pra apagar as que ninguém usa.')
      : vereditoHTML('ok', 'Nenhuma versão antiga sobrando', `${plural(P.length, 'pacote guardado', 'pacotes guardados')} (${tamanho(soma(P))}).`)}
    <div class="limpa-fim topo"><span>Selecionado: <b>${sel.length ? `${plural(sel.length, 'pacote', 'pacotes')} · ${esc(tamanho(soma(sel)))}` : 'nada'}</b></span><span class="grow"></span>
      <button class="btn primary" data-pac-ok ${sel.length && D.admin ? '' : 'disabled'}>Apagar selecionados</button></div>
    ${grupo('antigo', true, true)}${grupo('sem_uso', true, false)}${grupo('desconectado', false, false)}${grupo('em_uso', false, false)}`;
}

async function apagarPacotes(btn) {
  const sel = F.drv.pacotes.filter((p) => F.pacSel.has(p.oem));
  if (!sel.length) return;
  // O motor lê a lista de novo, confere que ninguém usa e pergunta na janela protegida dele.
  try {
    const r = await ocupado(btn, () => api('/api/drivers/remover', { oems: sel.map((p) => p.oem) }));
    const falhas = (r.falhas || []).length;
    toast(`${plural(r.feitos, 'versão apagada', 'versões apagadas')} (${tamanho(r.bytes || 0)})`
      + `${falhas ? `; ${falhas} o Windows não deixou` : ''}${r.ignorados ? `; ${r.ignorados} já não podiam ser apagadas` : ''}.`,
    { erro: !r.feitos && falhas > 0, fixo: true });
    F.drv = null;
    carregarDrivers(true);
  } catch (e) { erroToast(e); }
}

function onDriversClick(ev) {
  const alvo = (s) => ev.target.closest(s);
  let x;
  if ((x = alvo('[data-drv-cat]'))) { F.drvCat = x.dataset.drvCat; renderInstalados(); return; }
  if ((x = alvo('[data-drv-atualizar]'))) { carregarDrivers(true, x); return; }
  if ((x = alvo('[data-pac-ok]'))) { apagarPacotes(x); return; }
  if ((x = alvo('[data-mostrar-arquivo]')) && NATIVO) NATIVO.mostrarArquivo(x.dataset.mostrarArquivo);
}
function onDriversChange(ev) {
  const t = ev.target;
  if (t.id === 'drv-ms') { F.drvMs = t.checked; renderInstalados(); return; }
  if (t.dataset.pac) {
    if (t.checked) F.pacSel.add(t.dataset.pac); else F.pacSel.delete(t.dataset.pac);
    renderPacotes();
  }
}
function onDriversInput(ev) {
  if (ev.target.id !== 'drv-busca') return;
  F.drvBusca = ev.target.value;
  const pos = ev.target.selectionStart;
  renderInstalados();
  const b = $('#drv-busca');
  b.focus();
  b.setSelectionRange(pos, pos);
}

// ================================================================== PORTAS ABERTAS
async function carregarPortas(btn = null) {
  const el = $('#portas-corpo');
  if (!F.portas) el.innerHTML = carregandoHTML('Lendo as portas abertas…');
  try {
    F.portas = await ocupado(btn, () => api('/api/portas'));
    renderPortas();
  } catch (e) {
    if (e.message !== 'sessão') el.innerHTML = erroHTML('Não deu pra ler as portas', e);
  }
}

function regraTxt(g) {
  const r = g.regra;
  if (r.vigia) return pillHTML('entrada bloqueada pelo Vigia', 'ok');
  if (r.bloqueia) return pillHTML('o firewall bloqueia a entrada', 'ok');
  if (r.permite) return pillHTML('o firewall libera a entrada', 'warn');
  return pillHTML('sem regra: o Windows bloqueia', 'info');
}

function portaHTML(g) {
  const titulo = g.descricao && (g.sistema || !g.caminho) ? g.descricao : g.nome;
  const sub = g.caminho || (g.servicos.length ? `serviços: ${g.servicos.join(', ')}`
    : g.pid === 4 ? 'núcleo do Windows' : 'o Windows só mostra quem é com permissão de administrador');
  return `<div class="porta-prog">
    <div class="tx"><b>${esc(titulo)}</b> ${g.sistema ? '<span class="tag">Windows</span>' : ''}
      <span class="dica sub ${g.caminho ? 'mono' : ''}">${esc(sub)}</span>
      <div class="portas-l">${g.portas.map((p) => `<span class="porta ${p.escopo}" title="${esc(p.enderecos.join(', '))}"><b>${esc(p.proto)} ${p.porta}</b>${p.o_que ? ` ${esc(p.o_que)}` : ''}${p.escopo === 'local' ? ' <em>(só este PC)</em>' : ''}</span>`).join('')}</div>
    </div>
    <div class="acoes">${g.escopo === 'rede' ? regraTxt(g) : ''}
      ${g.escopo === 'rede' && !g.sistema && g.caminho && !g.regra.vigia ? `<button class="btn ghost sm" data-bloq-entrada="${esc(g.caminho)}" title="Cria uma regra no Firewall do Windows que bloqueia as conexões de entrada deste programa">Bloquear entrada</button>` : ''}
      ${NATIVO && g.caminho ? `<button class="btn ghost sm" data-mostrar-arquivo="${esc(g.caminho)}">Mostrar</button>` : ''}</div>
  </div>`;
}

function renderPortas() {
  const P = F.portas;
  const rede = P.programas.filter((g) => g.escopo === 'rede');
  const local = P.programas.filter((g) => g.escopo !== 'rede');
  const apps = rede.filter((g) => !g.sistema);
  const liberados = rede.filter((g) => g.regra.permite && !g.regra.bloqueia && !g.regra.vigia);
  const perfil = P.perfil || {};
  const bloqueiaPadrao = !perfil.entrada || perfil.entrada === 'NotConfigured' || perfil.entrada === 'Block';
  const perfilTxt = perfil.nome ? `Sua rede está como ${PERFIS[perfil.nome] || perfil.nome}${bloqueiaPadrao ? ': o Windows bloqueia toda conexão de entrada que nenhuma regra libere' : ': o firewall está liberando conexões de entrada por padrão!'}.` : '';
  $('#portas-corpo').innerHTML = `
    ${S.admin ? '' : '<p class="logs-aviso">Sem administrador, o Windows esconde o nome de alguns programas do sistema.</p>'}
    ${liberados.length ? vereditoHTML('warn', `${plural(liberados.length, 'programa aceita', 'programas aceitam')} conexões da rede com regra liberando`, perfilTxt)
      : vereditoHTML('ok', `${plural(rede.length, 'programa espera', 'programas esperam')} conexões da rede, nenhum de fora liberado`, perfilTxt)}
    <div class="bloco"><div class="bloco-h"><h2>Aceitam conexões da rede</h2><span class="dica">${plural(apps.length, 'app', 'apps')} e ${plural(rede.length - apps.length, 'parte do Windows', 'partes do Windows')}</span></div>
      <p class="txt">Uma porta aberta só é um risco se o firewall deixar a conexão chegar. Quem tem regra liberando é o que vale conferir:
        se você não reconhece o app ou não usa o recurso (jogar em rede, compartilhar arquivos), bloqueie a entrada.</p>
      <div class="portas-lista">${rede.map(portaHTML).join('') || '<p class="dica">Nenhum.</p>'}</div></div>
    <details class="bloco dobra"><summary><h2>Só dentro deste PC</h2><span class="dica">${plural(local.length, 'programa', 'programas')} · ninguém de fora alcança</span></summary>
      <div class="portas-lista">${local.map(portaHTML).join('')}</div></details>`;
}

async function onPortasClick(ev) {
  const alvo = (s) => ev.target.closest(s);
  let x;
  if ((x = alvo('[data-bloq-entrada]'))) {
    if (!S.admin) { pedirBloqueio(); return; }
    try {
      await ocupado(x, () => api('/api/portas/bloquear', { caminho: x.dataset.bloqEntrada }));
      toast('Entrada bloqueada. Pra desfazer, use a tela Regras.');
      carregarPortas();
    } catch (e) { erroToast(e); }
    return;
  }
  if ((x = alvo('[data-mostrar-arquivo]')) && NATIVO) { NATIVO.mostrarArquivo(x.dataset.mostrarArquivo); return; }
  if ((x = alvo('#portas-atualizar'))) carregarPortas(x);
}

// ================================================================== CONEXÃO
async function carregarConexao(btn = null) {
  const el = $('#conexao-corpo');
  if (!F.conexao) el.innerHTML = carregandoHTML('Lendo o histórico da conexão…');
  try {
    F.conexao = await ocupado(btn, () => api(`/api/conexao?horas=${F.conHoras}`));
    renderConexao();
  } catch (e) {
    if (e.message !== 'sessão' && !F.conexao) el.innerHTML = erroHTML('Não deu pra ler a conexão', e);
  }
}

const ms = (v) => (v == null ? 'sem resposta' : v < 1 ? '< 1 ms' : `${Math.round(v)} ms`);

function renderConexao() {
  const C = F.conexao;
  const R = C.resumo;
  const A = C.agora || {};
  const per = { 1: 'na última hora', 6: 'nas últimas 6 horas', 24: 'nas últimas 24 horas', 72: 'nos últimos 3 dias', 168: 'nos últimos 7 dias' }[C.horas];
  let v;
  if (!C.ligado) v = vereditoHTML('warn', 'O monitor da conexão está desligado', 'Ligue pra começar a registrar as quedas.');
  else if (!C.minutos.length) v = vereditoHTML('ok', 'Começou a monitorar agora', 'Os números aparecem em alguns segundos.');
  else if (R.quedas) v = vereditoHTML(R.quedas >= 3 ? 'bad' : 'warn', `${plural(R.quedas, 'queda', 'quedas')} ${per}`, `Ficou ${duracao(R.tempo_fora)} sem internet no total.`);
  else if (R.perda != null && R.perda >= 2) v = vereditoHTML('warn', 'Conexão instável', `${R.perda.toFixed(1).replace('.', ',')}% dos testes sem resposta ${per}.`);
  else v = vereditoHTML('ok', `Conexão estável ${per}`, R.latencia != null ? `Respondendo em ${ms(R.latencia)} em média.` : '');
  const agoraCls = A.net_ms == null ? 'bad' : A.net_ms > 150 ? 'warn' : '';
  const kpi = (val, rot, u, cls = '') => `<div class="kpi estatico ${cls}"><span class="v">${esc(val)}</span><span class="r">${esc(rot)}</span><span class="u">${esc(u)}</span></div>`;
  const inicio = R.inicio ? `desde ${dataHora(R.inicio)}` : '';
  $('#conexao-corpo').innerHTML = `
    <div class="bloco cfg-linha conex-sw"><span><b>Monitorar a conexão</b>
      <small>A cada 5 segundos o Vigia testa o roteador${C.alvos.gateway ? ` (${esc(C.alvos.gateway)})` : ''} e a internet (${esc(C.alvos.internet)}, da Cloudflare). Fica guardado por 7 dias.</small></span>
      <button class="switch" role="switch" id="conexao-sw" aria-checked="${C.ligado}" aria-label="Monitorar a conexão"></button></div>
    ${v}
    ${C.ligado ? `<div class="kpis">
      ${kpi(A.t ? ms(A.net_ms) : '…', 'Internet agora', 'tempo de resposta', agoraCls)}
      ${kpi(A.t ? (A.sem_rede ? 'sem rede' : ms(A.gw_ms)) : '…', 'Roteador agora', A.gateway || '', A.sem_rede || (A.gateway && A.gw_ms == null) ? 'bad' : '')}
      ${kpi(String(R.quedas), 'Quedas', per, R.quedas ? 'bad' : 'zero')}
      ${kpi(R.tempo_fora ? duracao(R.tempo_fora) : '0 s', 'Tempo fora do ar', per, R.tempo_fora ? 'warn' : 'zero')}
      ${kpi(R.perda == null ? '—' : `${R.perda.toFixed(1).replace('.', ',')}%`, 'Testes sem resposta', inicio, R.perda >= 2 ? 'warn' : 'zero')}
      ${kpi(R.latencia == null ? '—' : ms(R.latencia), 'Resposta média', 'internet', R.latencia > 150 ? 'warn' : '')}
    </div>` : ''}
    <div class="bloco">
      <div class="bloco-h wrap"><h2>Linha do tempo</h2><span class="grow"></span>
        <span class="legenda"><i class="q-bad"></i>fora do ar <i class="q-warn"></i>instável</span>
        <label class="sr" for="conexao-horas">Período</label>
        <select id="conexao-horas">${[[1, 'última hora'], [6, 'últimas 6 horas'], [24, 'últimas 24 horas'], [72, 'últimos 3 dias'], [168, 'últimos 7 dias']]
          .map(([h, t]) => `<option value="${h}" ${h === C.horas ? 'selected' : ''}>${t}</option>`).join('')}</select></div>
      ${graficoConexao(C)}
    </div>
    <div class="bloco"><div class="bloco-h"><h2>Quedas</h2><span class="dica">${per}</span></div>${quedasHTML(C)}</div>
    ${C.eventos.length ? `<details class="bloco dobra"><summary><h2>O que o Windows registrou</h2><span class="dica">${plural(C.eventos.length, 'evento', 'eventos')} de rede ${per}</span></summary>
      <div class="evs">${C.eventos.slice(0, 80).map((e) => `<div class="ev"><div class="ev-l estatico"><span class="q">${esc(dataHora(e.t))}</span>
        <span class="pill ${e.id === 10000 ? 'ok' : 'warn'}">${e.id === 10000 ? 'conectou' : e.id === 8003 ? 'Wi-Fi caiu' : 'desconectou'}</span>
        <span class="t">${esc(e.rede || 'rede')}</span><span></span><span></span></div></div>`).join('')}</div></details>` : ''}`;
  alturas($('#conexao-corpo'));
}

function graficoConexao(C) {
  const n = 48;
  const agora = Date.now() / 1000;
  const ini = agora - C.horas * 3600;
  const passo = (C.horas * 3600) / n;
  const cols = Array.from({ length: n }, (_, i) => ({ t: ini + i * passo, min: 0, fora: 0, inst: 0 }));
  for (const m of C.minutos) {
    const i = Math.floor((m[0] - ini) / passo);
    if (i < 0 || i >= n) continue;
    const c = cols[i];
    c.min++;
    if (m[5] && !m[6]) c.fora++;
    else if (m[5] && (m[6] < m[5] || (m[6] && m[7] / m[6] > 150))) c.inst++;
  }
  const rot = (t) => (C.horas <= 24 ? horaMin(t) : dataCurta(t).slice(0, 5));
  return `<div class="grafico conex">${cols.map((c, i) => {
    const tot = Math.max(1, c.min);
    const fora = (c.fora / tot) * 100;
    const inst = (c.inst / tot) * 100;
    const titulo = c.min ? `${rot(c.t)}: ${c.fora ? `${c.fora} min fora do ar` : c.inst ? `${c.inst} min instável` : 'tudo certo'}` : `${rot(c.t)}: sem dados`;
    return `<div class="gr-col" title="${esc(titulo)}"><div class="gr-barra ${c.min ? 'com' : ''}">
      ${c.fora ? `<span class="s-bad" data-h="${fora.toFixed(1)}"></span>` : ''}${c.inst ? `<span class="s-warn" data-h="${inst.toFixed(1)}"></span>` : ''}</div>
      <span class="gr-rot">${i % 8 === 0 ? esc(rot(c.t)) : ''}</span></div>`;
  }).join('')}</div>`;
}

function quedasHTML(C) {
  if (!C.quedas.length) return `<p class="dica">${C.ligado ? 'Nenhuma queda registrada.' : 'O monitor está desligado.'}</p>`;
  return `<div class="evs">${C.quedas.slice().reverse().map((q) => {
    const [t, d] = CAUSAS[q.causa] || [q.causa, ''];
    const dur = (q.fim || Date.now() / 1000) - q.inicio;
    return `<div class="ev"><div class="ev-l estatico queda"><span class="q">${esc(dataHora(q.inicio))}</span>
      <span class="pill ${q.causa === 'dns' ? 'warn' : 'bad'}">${q.fim ? esc(duracao(dur)) : 'agora'}</span>
      <span class="t"><b>${esc(t)}</b> <span class="dica">${esc(d)}</span></span><span></span><span></span></div></div>`;
  }).join('')}</div>`;
}

async function onConexaoClick(ev) {
  const x = ev.target.closest('#conexao-sw');
  if (!x) return;
  const ligar = x.getAttribute('aria-checked') !== 'true';
  try {
    F.conexao = await ocupado(x, () => api('/api/conexao/ligar', { ligado: ligar }));
    renderConexao();
  } catch (e) { erroToast(e); }
}
function onConexaoChange(ev) {
  if (ev.target.id !== 'conexao-horas') return;
  F.conHoras = Number(ev.target.value);
  carregarConexao();
}

// ================================================================== ligações
function ligarFerramentas() {
  ligarPC(); // pc.js
  $('#page-manut').addEventListener('click', (e) => (F.aba.manut === 'testes' ? onTestesClick(e) : onLimpezaClick(e)));
  $('#page-manut').addEventListener('change', (e) => {
    if (e.target.id === 'chk-unidade') { F.unidade = e.target.value; renderTestes(); return; }
    onLimpezaChange(e);
  });
  $('#manut-atualizar').onclick = (e) => (F.aba.manut === 'testes' ? carregarManut(e.currentTarget) : carregarEspaco(true, e.currentTarget));
  $('#page-armaz').addEventListener('click', onArmazClick);
  ligarVirus(); // antivirus.js
  $('#page-armaz').addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target.dataset.pasta) carregarAnalise(e.target.dataset.pasta); });
  $('#page-drivers').addEventListener('click', onDriversClick);
  $('#page-drivers').addEventListener('change', onDriversChange);
  $('#page-drivers').addEventListener('input', onDriversInput);
  $('#page-portas').addEventListener('click', onPortasClick);
  $('#page-conexao').addEventListener('click', onConexaoClick);
  $('#page-conexao').addEventListener('change', onConexaoChange);
  $('#conf-fundo').onclick = () => fecharConf(false);
  $$('#conf [data-fechar]').forEach((b) => { b.onclick = () => fecharConf(false); });
  $('#conf-ok').onclick = () => fecharConf(true);
}
