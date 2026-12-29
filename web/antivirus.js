'use strict';
// Armazenamento → Verificar vírus: o Vigia pede a verificação ao Microsoft Defender (o antivírus
// que já vem no Windows) e mostra o resultado explicado. Carrega antes do app.js e só declara
// funções e constantes: elas usam S, F, api, $, esc, toast... na hora em que são chamadas.

const AV = { dados: null, timer: 0, carregando: false };

const RESULTADO_AV = {
  limpo: ['Nenhuma ameaça', 'ok'], ameaca: ['Ameaça encontrada', 'bad'], erro: ['Não deu pra verificar', 'warn'],
  cancelado: ['Parada', 'info'],
};
const ESTADO_AMEACA = {
  isolado: ['O Defender já isolou o arquivo', 'ok'],
  removido: ['O arquivo não está mais no PC', 'ok'],
  continua: ['O arquivo continua no PC', 'bad'],
  permitido: ['Você permitiu este arquivo no Defender', 'warn'],
};
const SEV_AV = { alta: ['Grave', 'bad', 'alta'], media: ['Atenção', 'warn', 'media'], info: ['Inofensivo', 'info', 'info'] };

const duracaoTxt = (s) => {
  s = Math.max(0, Math.round(s));
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min ${s % 60} s`;
  return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
};

async function carregarVirus(btn = null) {
  if (AV.carregando) return;
  AV.carregando = true;
  montarVirus();
  if (!AV.dados) $('#av-defender').innerHTML = carregandoHTML('Perguntando ao Microsoft Defender…');
  try {
    AV.dados = await ocupado(btn, () => api('/api/antivirus'));
    renderVirus();
  } catch (e) {
    if (e.message !== 'sessão') $('#av-defender').innerHTML = erroHTML('Não deu pra ler a situação do antivírus', e);
  } finally {
    AV.carregando = false;
  }
  agendarVirus();
}

// Enquanto tem verificação rodando, atualiza a cada 1,5 s; parada, a cada 15 s.
function agendarVirus() {
  clearTimeout(AV.timer);
  const D = AV.dados;
  if (!D || S.pagina !== 'armaz' || F.aba.armaz !== 'virus') return;
  AV.timer = setTimeout(() => {
    if (S.pagina !== 'armaz' || F.aba.armaz !== 'virus') return;
    if (document.hidden) agendarVirus(); else carregarVirus();
  }, D.atual || D.fila.length ? 1500 : 15000);
}

// A parte fixa da tela (o campo de texto não é redesenhado a cada atualização).
function montarVirus() {
  if ($('#av-form')) return;
  $('#armaz-virus').innerHTML = `<div id="av-defender"></div>
    <div class="bloco">
      <div class="bloco-h"><h2>Verificar uma pasta ou um arquivo</h2></div>
      <p class="txt">Bom pra conferir um download, um pen drive ou a pasta de um jogo antes de abrir. Quem verifica é o
        Microsoft Defender, com a lista de vírus que o Windows mantém atualizada.</p>
      <div class="av-form" id="av-form">
        <input id="av-caminho" class="av-caminho" spellcheck="false" autocomplete="off"
          placeholder="Escolha ou cole o caminho de uma pasta ou arquivo" aria-label="Pasta ou arquivo pra verificar">
        <button class="btn ghost" data-av-escolher="pasta">Escolher pasta…</button>
        <button class="btn ghost" data-av-escolher="arquivo">Escolher arquivo…</button>
        <button class="btn primary" data-av-verificar>Verificar</button>
      </div>
      <div id="av-manual"></div>
    </div>
    <div class="bloco">
      <div class="bloco-h wrap"><h2>Apps vigiados</h2><span class="grow"></span>
        <span class="dica" id="av-auto-txt">Verificar sozinho</span>
        <button class="switch" role="switch" id="av-auto" aria-checked="true" aria-labelledby="av-auto-txt"></button></div>
      <p class="txt">Na primeira vez, o Vigia verifica todos os programas da pasta de cada app vigiado (.exe, .dll, scripts).
        Os arquivos de dados ficam de fora: nos jogos eles passam de 100 GB e deixariam o disco ocupado por horas. Depois, de
        30 em 30 minutos, confere se algum programa é novo ou mudou (numa atualização, por exemplo) e verifica só esses. O que
        o app abrir de fora da pasta dele também é verificado. Uma vez por mês, todos os programas de novo.</p>
      <div id="av-apps"></div>
    </div>
    <div id="av-ameacas"></div>
    <div class="bloco"><div class="bloco-h"><h2>Histórico</h2></div><div id="av-hist"></div></div>`;
}

function renderVirus() {
  montarVirus();
  const D = AV.dados;
  const d = D.defender || {};
  const pode = !!d.ativo && d.disponivel !== false;
  const botaoSeg = NATIVO && NATIVO.abrirSeguranca ? '<button class="btn ghost sm" data-seg="protecao">Abrir a Segurança do Windows</button>' : '';
  const cls = { ok: 'ok', warn: 'warn', bad: 'bad', info: 'ok' }[d.sit] || 'warn';
  $('#av-defender').innerHTML = vereditoHTML(cls, d.titulo || 'Não deu pra saber a situação do antivírus', d.texto || '', d.sit !== 'ok' ? botaoSeg : '');
  $$('#av-form button, #av-caminho').forEach((b) => { b.disabled = !pode; });

  // Pedido manual: rodando, na fila ou o último resultado (das últimas 12 h)
  const manualAtual = D.atual && D.atual.tipo === 'manual' ? D.atual : null;
  const naFila = D.fila.filter((i) => i.tipo === 'manual');
  const ultimo = D.historico.find((h) => h.tipo === 'manual');
  let m = manualAtual ? atualAvHTML(manualAtual, D) : '';
  if (naFila.length) {
    m += `<p class="dica av-fila">Na fila: ${naFila.map((i) => esc(i.nome)).join(', ')}
      ${naFila.map((i) => `<button class="btn ghost sm" data-av-cancelar="${i.id}">Tirar ${esc(i.nome)} da fila</button>`).join(' ')}</p>`;
  }
  if (!manualAtual && ultimo && D.agora - ultimo.fim < 12 * 3600) m += `<div class="av-resultado">${resultadoAvHTML(ultimo)}</div>`;
  $('#av-manual').innerHTML = m;

  // Apps vigiados
  $('#av-auto').setAttribute('aria-checked', String(!!D.auto));
  const autoAtual = D.atual && D.atual.tipo !== 'manual' ? D.atual : null;
  const filaAuto = D.fila.filter((i) => i.tipo !== 'manual').length;
  $('#av-apps').innerHTML = (autoAtual ? atualAvHTML(autoAtual, D) : '')
    + (filaAuto ? `<p class="dica av-fila">${plural(filaAuto, 'verificação automática esperando', 'verificações automáticas esperando')} a vez.</p>` : '')
    + (!D.auto ? '<p class="dica">A verificação automática está desligada: os apps vigiados só são verificados quando você clica em <b>Verificar agora</b>.</p>' : '')
    + appsAvHTML(D, pode);

  // Ameaças dos últimos 30 dias
  const am = [];
  for (const h of D.historico) {
    if (D.agora - h.fim > 30 * 86400) continue;
    for (const a of h.ameacas) am.push({ ...a, quando: h.fim, origem: h.nome });
  }
  $('#av-ameacas').innerHTML = am.length ? `<div class="bloco"><div class="bloco-h"><h2>Ameaças encontradas</h2>
      <span class="grow"></span><span class="dica">últimos 30 dias</span></div>
      <div class="pistas">${am.slice(0, 20).map((a) => ameacaHTML(a, true)).join('')}</div></div>` : '';

  // Histórico
  $('#av-hist').innerHTML = D.historico.length ? `<div class="tbl-wrap"><table class="tbl"><thead><tr>
      <th>Quando</th><th>O que foi verificado</th><th>Resultado</th><th>Tempo</th></tr></thead><tbody>
      ${D.historico.slice(0, 40).map((h) => {
        const [rot, c] = RESULTADO_AV[h.resultado] || RESULTADO_AV.erro;
        const sub = h.tipo === 'app' ? (h.modo === 'arquivos' ? `app vigiado · ${plural(h.arquivos || 0, 'programa novo ou atualizado', 'programas novos ou atualizados')}`
          : `app vigiado · ${h.arquivos == null ? 'todos os programas' : plural(h.arquivos, 'programa', 'programas')}`)
          : h.tipo === 'filho' ? 'aberto por um app vigiado' : h.modo === 'pasta' ? 'pasta' : 'arquivo';
        const extra = h.resultado === 'ameaca' ? ` ${plural(h.ameacas.length, 'ameaça', 'ameaças')}` : '';
        return `<tr><td class="nw">${esc(dataHora(h.fim))}</td>
          <td><div>${esc(h.nome)}</div><div class="sub" title="${esc(h.alvo)}">${esc(sub)}</div></td>
          <td class="nw" title="${esc(h.erro || '')}">${pillHTML(rot + (h.resultado === 'ameaca' ? ':' + extra : ''), c)}</td>
          <td class="nw">${esc(duracaoTxt(h.fim - h.t))}</td></tr>`;
      }).join('')}</tbody></table></div>`
    : '<p class="dica">Nenhuma verificação ainda.</p>';

  // Bolinha no menu: ameaças que continuam no PC
  const continua = am.filter((a) => a.estado === 'continua').length;
  const b = $('#nav-n-virus');
  if (b) { b.textContent = continua || ''; b.hidden = !continua; }
}

function atualAvHTML(a, D) {
  const que = a.tipo === 'manual' ? a.nome : a.tipo === 'app' ? `${a.nome} (app vigiado)` : `${a.nome} (aberto por um app vigiado)`;
  const prog = a.total > 1 ? ` · ${a.feitos} de ${a.total} programas` : '';
  const grande = a.modo === 'pasta' ? ' Pastas grandes, como as de jogos, podem levar vários minutos.' : '';
  const tempo = a.inicio ? `Há ${duracaoTxt(D.agora - a.inicio)}${prog}.` : 'Começando…';
  return `<div class="av-rodando"><span class="spin"></span><div class="tx"><b>Verificando ${esc(que)}…</b>
    <p>${esc(tempo + grande)}</p></div>${a.tipo === 'manual' ? `<button class="btn ghost sm" data-av-cancelar="${a.id}">Parar</button>` : ''}</div>`;
}

function resultadoAvHTML(h) {
  if (h.resultado === 'limpo') {
    return vereditoHTML('ok', `Nenhuma ameaça em ${h.nome}`, `Verificado em ${dataHora(h.fim)}, em ${duracaoTxt(h.fim - h.t)}.`);
  }
  if (h.resultado === 'erro') return vereditoHTML('warn', `Não deu pra verificar ${h.nome}`, h.erro || '');
  if (h.resultado === 'cancelado') return `<p class="dica">A verificação de ${esc(h.nome)} foi parada.</p>`;
  const graves = h.ameacas.filter((a) => a.sev === 'alta').length;
  const teste = h.ameacas.every((a) => a.tipo === 'teste');
  return vereditoHTML(teste ? 'ok' : graves ? 'bad' : 'warn',
    teste ? `Arquivo de teste encontrado em ${h.nome}` : `${plural(h.ameacas.length, 'ameaça encontrada', 'ameaças encontradas')} em ${h.nome}`,
    teste ? 'É inofensivo: o Defender encontrou, então ele está funcionando.' : 'Veja abaixo o que é cada uma e o que fazer.')
    + (teste ? '' : `<div class="pistas">${h.ameacas.map((a) => ameacaHTML(a, false)).join('')}</div>`);
}

function ameacaHTML(a, comOrigem) {
  const [rot, cls, pcls] = SEV_AV[a.sev] || SEV_AV.alta;
  const [est, ecls] = ESTADO_AMEACA[a.estado] || ESTADO_AMEACA.continua;
  const pendente = a.estado === 'continua' || a.estado === 'permitido';
  const seg = pendente && NATIVO && NATIVO.abrirSeguranca
    ? '<div class="linha-btn"><button class="btn ghost sm" data-seg="historico">Abrir o histórico de proteção</button></div>' : '';
  const fazer = a.estado === 'continua' && a.tipo !== 'teste'
    ? `${a.fazer} O arquivo ainda está no PC: abra a Segurança do Windows → Histórico de proteção e escolha Remover.` : a.fazer;
  return `<div class="pista ${pcls} av-ameaca"><div class="tx">
    <b>${esc(a.titulo)} ${pillHTML(rot, cls)} ${pillHTML(est, ecls)}</b>
    ${comOrigem ? `<p class="dica">Em ${esc(a.origem)} · ${esc(dataHora(a.quando))}</p>` : ''}
    <p>${esc(a.oque)}</p>
    ${a.nota ? `<p class="dica">${esc(a.nota)}</p>` : ''}
    <p class="fazer"><b>O que fazer:</b> ${esc(fazer)}</p>
    <p class="dica mono av-tec">${esc(a.nome)} · ${esc(a.arquivo)}</p>${seg}
  </div></div>`;
}

function appsAvHTML(D, pode) {
  if (!D.apps.length) {
    return '<div class="vazio"><b>Nenhum app vigiado</b>Vigie um app na tela Apps e ele passa a ser verificado sozinho.</div>';
  }
  return `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>App</th><th>Situação</th><th>Última verificação</th><th></th></tr></thead><tbody>
    ${D.apps.map((a) => {
      let p;
      if (a.rodando) p = pillHTML('Verificando…', 'info');
      else if (a.na_fila) p = pillHTML('Na fila', 'info');
      else if (a.resultado === 'ameaca') p = pillHTML(plural(a.ameacas, 'ameaça', 'ameaças'), 'bad');
      else if (a.resultado === 'erro') p = pillHTML('Não deu pra verificar', 'warn');
      else if (a.resultado === 'limpo') p = pillHTML('Nenhuma ameaça', 'ok');
      else p = pillHTML('Ainda não verificado', 'info');
      const ult = a.ultima ? `${dataHora(a.ultima)}${a.completa ? `<div class="sub">todos os programas: ${esc(idade(a.completa))}</div>` : ''}` : '—';
      return `<tr><td><div>${esc(a.nome)}</div><div class="sub" title="${esc(a.alvos.join('\n'))}">${esc(a.alvos[0] || '')}</div></td>
        <td class="nw" title="${esc(a.erro || '')}">${p}</td><td class="nw">${ult}</td>
        <td class="nw"><button class="btn ghost sm" data-av-app="${esc(a.id)}" ${pode && !a.rodando && !a.na_fila ? '' : 'disabled'}>Verificar agora</button></td></tr>`;
    }).join('')}</tbody></table></div>`;
}

// ------------------------------------------------------------------ ações
async function verificarAv(btn) {
  const caminho = $('#av-caminho').value.trim().replace(/^"|"$/g, '');
  if (!caminho) { toast('Escolha ou cole o caminho de uma pasta ou arquivo.', { erro: true }); $('#av-caminho').focus(); return; }
  try {
    await ocupado(btn, () => api('/api/antivirus/verificar', { caminho }));
    $('#av-caminho').value = '';
    await carregarVirus();
  } catch (e) { erroToast(e); }
}

async function onVirusClick(e) {
  const alvo = (s) => e.target.closest(s);
  let x;
  if ((x = alvo('[data-av-escolher]'))) {
    try {
      const modo = x.dataset.avEscolher;
      const c = NATIVO ? await ocupado(x, () => NATIVO.escolher(`virus-${modo}`))
        : ((await ocupado(x, () => api('/api/escolher', { modo }))) || {}).caminho;
      if (c) $('#av-caminho').value = c;
    } catch (err) { erroToast(err); }
    return;
  }
  if ((x = alvo('[data-av-verificar]'))) { verificarAv(x); return; }
  if ((x = alvo('[data-av-cancelar]'))) {
    try { await ocupado(x, () => api('/api/antivirus/cancelar', { id: Number(x.dataset.avCancelar) })); carregarVirus(); } catch (err) { erroToast(err); }
    return;
  }
  if ((x = alvo('[data-av-app]'))) {
    try { await ocupado(x, () => api('/api/antivirus/verificar-app', { id: x.dataset.avApp })); carregarVirus(); } catch (err) { erroToast(err); }
    return;
  }
  if ((x = alvo('#av-auto'))) {
    const ligar = x.getAttribute('aria-checked') !== 'true';
    try { AV.dados = await ocupado(x, () => api('/api/antivirus/auto', { ligado: ligar })); renderVirus(); } catch (err) { erroToast(err); }
    return;
  }
  if ((x = alvo('[data-seg]')) && NATIVO && NATIVO.abrirSeguranca) NATIVO.abrirSeguranca(x.dataset.seg);
}

function ligarVirus() {
  const el = $('#armaz-virus');
  el.addEventListener('click', onVirusClick);
  el.addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target.id === 'av-caminho') verificarAv(null); });
}
