'use strict';
// Início (o que pede atenção), Ficha do PC, Inicialização e Câmera e microfone.
// Carrega depois do ferramentas.js e antes do app.js; só declara funções e constantes.

const P = { inicio: null, inicioTimer: 0, ficha: null, boot: null, bootAberto: new Set(), priv: null, privRec: 'webcam',
  privTimer: 0 };
F.aba.pc = 'ficha';
SECOES.pc = {
  kicker: 'Este PC',
  ficha: ['Ficha do PC', 'O que tem dentro do PC e o que está configurado abaixo do que ele aguenta.'],
  boot: ['Inicialização', 'Quanto o PC demora pra ligar e o que atrasou, segundo o próprio Windows.'],
};
const SEV_INICIO = { alta: 'bad', media: 'warn', info: 'info', ok: 'ok' };

function aoAbrirPC(p) {
  clearTimeout(P.inicioTimer);
  clearInterval(P.privTimer);
  if (p === 'inicio') carregarInicio();
  if (p === 'pc') {
    $('#pc-copiar').hidden = F.aba.pc !== 'ficha';
    if (F.aba.pc === 'ficha') carregarFicha(); else carregarBoot();
  }
  if (p === 'privacidade') {
    carregarPriv();
    P.privTimer = setInterval(() => { if (!document.hidden) carregarPriv(); }, 10000);
  }
}

// ================================================================== INÍCIO
async function carregarInicio(btn = null) {
  if (!P.inicio) $('#inicio-corpo').innerHTML = carregandoHTML('Olhando o PC…');
  try {
    P.inicio = await ocupado(btn, () => api('/api/inicio'));
    renderInicio();
    clearTimeout(P.inicioTimer);
    // Enquanto alguma verificação não terminou, pergunta de novo (só nesta tela).
    if (P.inicio.pendentes.length && S.pagina === 'inicio') P.inicioTimer = setTimeout(() => carregarInicio(), 3000);
  } catch (e) {
    if (e.message !== 'sessão') $('#inicio-corpo').innerHTML = erroHTML('Não deu pra montar o resumo', e);
  }
}

function renderInicio() {
  const I = P.inicio;
  const atencao = I.itens.filter((i) => i.sev === 'alta' || i.sev === 'media');
  const info = I.itens.filter((i) => i.sev === 'info');
  const ok = I.itens.filter((i) => i.sev === 'ok');
  const graves = I.itens.filter((i) => i.sev === 'alta').length;
  const badge = $('#nav-n-inicio');
  badge.hidden = !atencao.length;
  badge.textContent = atencao.length || '';
  badge.classList.toggle('media', !graves);
  const cartao = (i) => `<div class="pista ${esc(i.sev)}"><div class="tx"><b>${esc(i.titulo)}</b>${i.texto ? `<p>${esc(i.texto)}</p>` : ''}</div>
    ${i.botao === 'ativar' && NATIVO ? '<button class="btn primary sm" data-ativar>Abrir como administrador</button>' : ''}
    ${i.ir ? `<button class="btn ghost sm" data-ir="${esc(i.ir.page)}" data-ir-aba="${esc(i.ir.aba || '')}">Ver</button>` : ''}</div>`;
  const titulo = atencao.length
    ? `${atencao.length} ${atencao.length === 1 ? 'coisa pede' : 'coisas pedem'} atenção`
    : 'Nada pedindo atenção agora';
  const pend = I.pendentes.length ? `Ainda verificando: ${I.pendentes.join(', ')}.` : `Verificado ${horaMin(I.gerado)}.`;
  $('#inicio-corpo').innerHTML = `
    ${vereditoHTML(graves ? 'bad' : atencao.length ? 'warn' : 'ok', titulo, pend)}
    ${atencao.length ? `<div class="bloco"><div class="bloco-h"><h2>Pede atenção</h2></div><div class="pistas">${atencao.map(cartao).join('')}</div></div>` : ''}
    ${info.length ? `<div class="bloco"><div class="bloco-h"><h2>Pra saber</h2></div><div class="pistas">${info.map(cartao).join('')}</div></div>` : ''}
    ${ok.length ? `<div class="bloco"><div class="bloco-h"><h2>Tudo certo</h2></div>
      <ul class="oks">${ok.map((i) => `<li>${ICONES_VEREDITO.ok}<span>${esc(i.titulo)}</span></li>`).join('')}</ul></div>` : ''}
    ${I.pendentes.length ? `<p class="dica centro-txt"><span class="spin"></span> ${esc(pend)}</p>` : ''}`;
}

// ================================================================== FICHA DO PC
async function carregarFicha(atualizar = false, btn = null) {
  if (!P.ficha) $('#pc-ficha').innerHTML = carregandoHTML('Lendo as peças do PC…');
  try {
    P.ficha = await ocupado(btn, () => api(`/api/ficha${atualizar ? '?atualizar=1' : ''}`));
    renderFicha();
  } catch (e) {
    if (e.message !== 'sessão') $('#pc-ficha').innerHTML = erroHTML('Não deu pra ler a ficha do PC', e);
  }
}

const vram = (b) => (b ? `${Math.round(b / 1024 ** 3)} GB` : '');

function linhasFicha(D) {
  // [titulo, [[rotulo, valor], ...]] em texto puro: serve pra tela e pra copiar.
  const w = D.windows || {};
  const sis = [];
  if (w.nome) sis.push(['Windows', `${w.nome} ${w.lancamento || ''} (build ${w.build}${w.ubr != null ? '.' + w.ubr : ''})`.replace(/\s+/g, ' ')]);
  if (w.instalado) sis.push(['Instalado em', dataCurta(w.instalado)]);
  if (w.ligado_desde) sis.push(['Ligado desde', dataHora(w.ligado_desde)]);
  sis.push(['Firmware', [D.firmware || '?', D.secure_boot === true ? 'Secure Boot ligado' : D.secure_boot === false ? 'Secure Boot desligado' : '']
    .filter(Boolean).join(' · ')]);
  const hw = [];
  (D.placa || []).forEach((b) => hw.push(['Placa-mãe', `${b.fabricante || ''} ${b.modelo || ''}`.trim()]));
  (D.bios || []).forEach((b) => hw.push(['BIOS', `${b.fabricante || ''} ${b.versao || ''}${b.data ? ` (${dataCurta(b.data)})` : ''}`.trim()]));
  (D.cpu || []).forEach((c) => hw.push(['Processador', `${c.nome} · ${c.nucleos} núcleos, ${c.threads} threads`]));
  (D.video || []).forEach((v) => hw.push(['Vídeo', [v.nome, vram(v.vram), v.largura ? `${v.largura}×${v.altura} a ${v.hz} Hz` : '',
    v.driver ? `driver ${v.driver}${v.data ? ` de ${dataCurta(v.data)}` : ''}` : ''].filter(Boolean).join(' · ')]));
  const mem = D.memoria || [];
  const total = mem.reduce((s, m) => s + (m.tamanho || 0), 0);
  const memL = mem.length ? [['Total', `${gb(total)} em ${plural(mem.length, 'pente', 'pentes')}${D.slots ? ` (${D.slots} slots)` : ''}`]]
    .concat(mem.map((m) => [m.local || 'Pente', [gb(m.tamanho), m.tipo_txt, `${m.configurada || m.velocidade} MT/s`,
      m.fabricante, m.modelo].filter(Boolean).join(' · ')])) : [];
  const dis = (D.discos || []).map((k) => [`Disco ${k.numero ?? '?'}`, [k.nome, `${k.tipo} ${k.conexao}`.trim(), gb(k.tamanho),
    (SAUDE[k.saude] || [k.saude])[0]].filter(Boolean).join(' · ')]);
  return [['Sistema', sis], ['Placa, processador e vídeo', hw], ['Memória', memL], ['Discos', dis]];
}

function renderFicha() {
  const D = P.ficha;
  const ch = D.checagens || [];
  const ajustar = ch.filter((c) => c.sev !== 'ok');
  $('#nav-n-ficha').textContent = ch.filter((c) => c.sev === 'media').length || '';
  $('#pc-copiar').disabled = false;
  const bloco = ([titulo, linhas]) => (linhas.length ? `<div class="bloco"><div class="bloco-h"><h2>${esc(titulo)}</h2></div>
    <dl class="dl">${linhas.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl></div>` : '');
  $('#pc-ficha').innerHTML = `
    ${ajustar.length ? `<div class="bloco"><div class="bloco-h"><h2>Vale olhar</h2></div><p class="dica sob">O Vigia não muda nada disso: são ajustes no BIOS ou no Windows.</p>
      <div class="pistas">${ajustar.map((c) => `<div class="pista ${c.sev === 'media' ? 'media' : 'info'}"><div class="tx"><b>${esc(c.titulo)}</b><p>${esc(c.texto)}</p></div></div>`).join('')}</div></div>`
      : vereditoHTML('ok', 'Nada configurado abaixo do que o PC aguenta', '')}
    ${ch.some((c) => c.sev === 'ok') ? `<ul class="oks">${ch.filter((c) => c.sev === 'ok').map((c) => `<li>${ICONES_VEREDITO.ok}<span>${esc(c.titulo)}</span></li>`).join('')}</ul>` : ''}
    <div class="pc-grade">${linhasFicha(D).map(bloco).join('')}</div>`;
}

async function copiarFicha() {
  const D = P.ficha;
  if (!D) return;
  const ls = [`# Ficha do PC (Vigia ${S.status ? S.status.versao : ''})`, ''];
  for (const [titulo, linhas] of linhasFicha(D)) {
    if (!linhas.length) continue;
    ls.push(`## ${titulo}`, ...linhas.map(([k, v]) => `- **${k}:** ${v}`), '');
  }
  const ch = (D.checagens || []).filter((c) => c.sev !== 'ok');
  if (ch.length) ls.push('## Vale olhar', ...ch.map((c) => `- ${c.titulo}`), '');
  const texto = ls.join('\n');
  if (NATIVO) { if (await NATIVO.copiar(texto)) toast('Ficha copiada. Cole no fórum ou na conversa.'); return; }
  try { await navigator.clipboard.writeText(texto); toast('Ficha copiada.'); } catch { toast('Não deu pra copiar.', { erro: true }); }
}

// ================================================================== INICIALIZAÇÃO
async function carregarBoot(atualizar = false, btn = null) {
  if (!P.boot) $('#pc-boot').innerHTML = carregandoHTML('Lendo o log de inicialização…');
  try {
    P.boot = await ocupado(btn, () => api(`/api/inicializacao${atualizar ? '?atualizar=1' : ''}`));
    renderBoot();
  } catch (e) {
    if (e.message !== 'sessão') $('#pc-boot').innerHTML = erroHTML('Não deu pra ler a inicialização', e);
  }
}

const segTxt = (ms) => {
  const s = Math.round((ms || 0) / 1000);
  return s >= 60 ? `${Math.floor(s / 60)} min ${s % 60} s` : `${s} s`;
};
const TIPO_CULPADO = { app: 'Programa', driver: 'Driver', servico: 'Serviço', dispositivo: 'Dispositivo',
  otimizacao: 'Windows', politica: 'Política', sessao: 'Windows', windows: 'Windows' };

function renderBoot() {
  const B = P.boot;
  const el = $('#pc-boot');
  const rapida = B.rapida ? `<p class="logs-aviso">A <b>Inicialização rápida</b> do Windows está ligada: desligar e ligar o PC é, na
    verdade, uma volta da hibernação, e o Windows só mede quando você manda <b>Reiniciar</b>.</p>` : '';
  if (B.negado) { el.innerHTML = semAdminHTML('Ler o log de inicialização') + rapida; return; }
  if (!B.boots.length) {
    el.innerHTML = `${rapida}<div class="vazio"><b>Nenhuma inicialização medida nos últimos 90 dias</b>O Windows grava isso alguns minutos depois de ligar. Reinicie o PC e volte aqui.</div>`;
    return;
  }
  const u = B.boots[0];
  const maior = Math.max(...B.boots.map((b) => b.total_ms));
  const cls = u.lenta ? 'warn' : 'ok';
  const sub = B.normal_ms ? `O normal neste PC é ${segTxt(B.normal_ms)} (a mediana das últimas ${B.boots.length}).` : '';
  el.innerHTML = `
    ${vereditoHTML(cls, `A última inicialização levou ${segTxt(u.total_ms)}${u.lenta ? ': mais que o normal' : ''}`,
      `${dataHora(u.t)}. ${sub}`)}
    ${rapida}
    ${B.culpados.length ? `<div class="bloco"><div class="bloco-h"><h2>Quem mais atrasou</h2></div><p class="dica sob">somando as vezes dos últimos 90 dias</p>
      <div class="pistas">${B.culpados.slice(0, 8).map((c) => `<div class="pista media"><div class="tx">
        <b>${esc(TIPO_CULPADO[c.tipo] || 'Item')}: ${esc(c.nome)}</b>
        <p>${esc(c.explicacao)}: atrasou ${esc(segTxt(c.atraso_ms))} no total, em ${plural(c.vezes, 'inicialização', 'inicializações')} (última em ${esc(dataCurta(c.ultimo))}).</p>
        ${c.fazer ? `<p class="dica">${esc(c.fazer)}</p>` : ''}</div></div>`).join('')}</div></div>`
      : '<div class="bloco"><div class="dica">O Windows não apontou nenhum culpado: quando algo atrasa a inicialização, ele anota aqui.</div></div>'}
    <div class="bloco">
      <div class="bloco-h"><h2>Cada inicialização</h2></div><p class="dica sob">a barra é o tempo até a área de trabalho ficar pronta</p>
      <div class="boots">${B.boots.map((b, i) => {
        const aberto = P.bootAberto.has(b.t);
        return `<div class="boot ${b.lenta ? 'lenta' : ''}">
          <button class="boot-l" data-boot="${Number(b.t)}" aria-expanded="${aberto}">
            <span class="boot-d">${esc(dataHora(b.t))}${i === 0 ? ' <em class="tag">última</em>' : ''}${b.atualizacao ? ' <em class="tag">depois de atualizar</em>' : ''}</span>
            <span class="pasta-b"><span data-w="${((b.total_ms / maior) * 100).toFixed(1)}"></span></span>
            <span class="boot-t">${esc(segTxt(b.total_ms))}</span>
            <span class="boot-n">${b.culpados.length ? esc(plural(b.culpados.length, 'culpado', 'culpados')) : ''}</span>${CHEV}
          </button>
          ${aberto ? `<div class="hist-det">
            <dl class="dl">
              <dt>Até a tela de login</dt><dd>${esc(segTxt(b.principal_ms))}</dd>
              <dt>Depois do login</dt><dd>${esc(segTxt(b.pos_ms))} (programas que abrem junto: ${esc(b.apps ?? '?')})</dd>
            </dl>
            ${b.culpados.length ? `<ul class="lista-txt">${b.culpados.map((c) => `<li><b>${esc(TIPO_CULPADO[c.tipo] || 'Item')}: ${esc(c.nome)}</b>
              ${c.atraso_ms ? `: atrasou ${esc(segTxt(c.atraso_ms))}` : ''}${c.arquivo ? ` <span class="mono">${esc(c.arquivo)}</span>` : ''}</li>`).join('')}</ul>` : ''}
          </div>` : ''}
        </div>`;
      }).join('')}</div>
    </div>`;
  larguras(el);
}

// ================================================================== CÂMERA E MICROFONE
async function carregarPriv(btn = null) {
  if (!P.priv) $('#priv-corpo').innerHTML = carregandoHTML('Lendo o registro do Windows…');
  try {
    P.priv = await ocupado(btn, () => api('/api/privacidade'));
    renderPriv();
  } catch (e) {
    if (e.message !== 'sessão') $('#priv-corpo').innerHTML = erroHTML('Não deu pra ler o uso da câmera e do microfone', e);
  }
}

const tempoTxt = (s) => (s >= 3600 ? `${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} min`
  : s >= 60 ? `${Math.round(s / 60)} min` : `${Math.max(1, Math.round(s))} s`);

function renderPriv() {
  const D = P.priv;
  const usando = D.recursos.flatMap((r) => r.em_uso.map((n) => `${r.nome}: ${n}`));
  const badge = $('#nav-n-priv');
  badge.hidden = !usando.length;
  badge.textContent = usando.length || '';
  badge.classList.add('media');
  if (!D.recursos.some((r) => r.id === P.privRec)) P.privRec = D.recursos[0].id;
  const R = D.recursos.find((r) => r.id === P.privRec);
  const agora = Date.now() / 1000;
  const quando = (a) => (a.em_uso ? '<span class="pill warn">usando agora</span>' : esc(dataHora(a.ultimo)));
  const dur = (s) => (s.fim ? tempoTxt(s.fim - s.inicio) : 'em uso');
  $('#priv-corpo').innerHTML = `
    ${usando.length ? vereditoHTML('warn', `Em uso agora: ${usando.join(' · ')}`, 'O ícone perto do relógio do Windows também mostra isso.')
      : vereditoHTML('ok', 'Nenhum app usando a câmera, o microfone ou a localização agora', '')}
    <div class="chips" role="tablist">${D.recursos.map((r) => `<button class="chip ${r.id === P.privRec ? 'on' : ''}" data-rec="${esc(r.id)}"
      role="tab" aria-selected="${r.id === P.privRec}">${esc(r.nome)} <span class="n">${r.apps.length}</span></button>`).join('')}</div>
    <div class="bloco">
      <div class="bloco-h"><h2>Apps que usaram: ${esc(R.nome.toLowerCase())}</h2></div><p class="dica sob">última vez de cada um, segundo o Windows</p>
      ${R.apps.length ? `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>App</th><th>Última vez</th><th>Nos últimos 7 dias</th></tr></thead><tbody>
        ${R.apps.slice(0, 80).map((a) => `<tr><td><b>${esc(a.nome)}</b>${a.sistema ? ' <em class="tag">sistema</em>' : ''}
          ${a.caminho ? `<div class="sub mono" title="${esc(a.caminho)}">${esc(a.caminho)}</div>` : ''}</td>
          <td class="nw">${quando(a)}</td>
          <td class="nw">${a.vezes_7d ? `${plural(a.vezes_7d, 'vez', 'vezes')}, ${esc(tempoTxt(a.tempo_7d))}` : '<span class="dica">—</span>'}</td></tr>`).join('')}
      </tbody></table></div>` : '<div class="vazio"><b>Nenhum app usou isso</b></div>'}
    </div>
    <div class="bloco">
      <div class="bloco-h"><h2>Histórico</h2></div><p class="dica sob">o Vigia anota cada uso desde ${esc(dataCurta(D.desde))}; guarda 30 dias</p>
      ${R.historico.length ? `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>Quando</th><th>App</th><th>Por quanto tempo</th></tr></thead><tbody>
        ${R.historico.slice(0, 100).map((s) => `<tr><td class="nw">${esc(dataHora(s.inicio))}</td><td>${esc(s.nome)}${s.sistema ? ' <em class="tag">sistema</em>' : ''}</td>
          <td class="nw">${esc(dur(s))}</td></tr>`).join('')}
      </tbody></table></div>` : `<div class="dica">Nada ainda. ${agora - D.desde < 86400 ? 'O histórico começa a encher a partir de agora.' : ''}</div>`}
    </div>`;
}

// ================================================================== ligações
function ligarPC() {
  $('#inicio-atualizar').onclick = (e) => carregarInicio(e.currentTarget);
  $('#inicio-corpo').addEventListener('click', (e) => {
    const b = e.target.closest('[data-ir]');
    if (b) abrirSecao(b.dataset.ir, b.dataset.irAba || undefined);
  });
  $('#pc-atualizar').onclick = (e) => (F.aba.pc === 'ficha' ? carregarFicha(true, e.currentTarget) : carregarBoot(true, e.currentTarget));
  $('#pc-copiar').onclick = copiarFicha;
  $('#pc-boot').addEventListener('click', (e) => {
    const b = e.target.closest('[data-boot]');
    if (!b) return;
    const t = Number(b.dataset.boot);
    if (P.bootAberto.has(t)) P.bootAberto.delete(t); else P.bootAberto.add(t);
    renderBoot();
  });
  $('#priv-atualizar').onclick = (e) => carregarPriv(e.currentTarget);
  $('#priv-corpo').addEventListener('click', (e) => {
    const b = e.target.closest('[data-rec]');
    if (b) { P.privRec = b.dataset.rec; renderPriv(); }
  });
}
