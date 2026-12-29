'use strict';
// Ponte mínima entre a página do Vigia e o Windows. A página não tem acesso ao Node.
const { contextBridge, ipcRenderer, webUtils } = require('electron');

contextBridge.exposeInMainWorld('vigiaNative', {
  // Abre a janela nativa do Windows pra escolher um .exe ('arquivo') ou uma pasta ('pasta').
  escolher: (modo) => ipcRenderer.invoke('vigia:escolher', modo),
  // Caminho real de um arquivo arrastado pra janela.
  caminhoDe: (file) => {
    try { return webUtils.getPathForFile(file) || ''; } catch { return ''; }
  },
  janelaVisivel: () => ipcRenderer.invoke('vigia:visivel'),
  notificar: (titulo, corpo) => ipcRenderer.send('vigia:notificar', { titulo, corpo }),
  mostrar: () => ipcRenderer.send('vigia:mostrar'),
  sair: () => ipcRenderer.send('vigia:sair'),
  // Configurações do app (ficam em %APPDATA%\Vigia\preferencias.json).
  prefs: () => ipcRenderer.invoke('vigia:prefs'),
  salvarPrefs: (p) => ipcRenderer.invoke('vigia:prefs-salvar', p),
  // Modo leitura -> pede admin ao Windows e reabre o motor.
  pedirAdmin: () => ipcRenderer.invoke('vigia:admin'),
  info: () => ipcRenderer.invoke('vigia:info'),
  // Assistente de IA (MCP): se está ligado e o comando do servidor MCP.
  mcp: () => ipcRenderer.invoke('vigia:mcp'),
  icone: (arquivo) => ipcRenderer.invoke('vigia:icone', arquivo),
  mostrarArquivo: (arquivo) => ipcRenderer.send('vigia:mostrar-arquivo', arquivo),
  // Relatório de travamentos.
  copiar: (texto) => ipcRenderer.invoke('vigia:copiar', texto),
  salvarTexto: (nome, texto) => ipcRenderer.invoke('vigia:salvar-texto', nome, texto),
  // Mensagens da tela de carregamento.
  aoCarregar: (fn) => ipcRenderer.on('vigia:carregando', (_e, msg) => fn(String(msg))),
  // Sessão com o motor (o processo principal pareia; a janela pode fechar e abrir de novo).
  sessao: () => ipcRenderer.invoke('vigia:sessao'),
  // Avisa em que página está (pra não notificar o que você já está vendo).
  pagina: (p) => ipcRenderer.send('vigia:pagina', p),
  paginaInicial: () => ipcRenderer.invoke('vigia:pagina-inicial'),
  aoAbrir: (fn) => ipcRenderer.on('vigia:abrir', (_e, ir) => fn(ir)),
  aoAviso: (fn) => ipcRenderer.on('vigia:aviso', (_e, a) => fn(a)),
  // Versão nova: 'ver', 'verificar' ou 'abrir' (abre a página de download do GitHub no navegador).
  atualizacao: (acao) => ipcRenderer.invoke('vigia:atualizacao', acao),
  aoAtualizacao: (fn) => ipcRenderer.on('vigia:atualizacao', (_e, a) => fn(a)),
  // Abre a Segurança do Windows: 'protecao' ou 'historico'.
  abrirSeguranca: (qual) => ipcRenderer.send('vigia:seguranca', qual),
});
