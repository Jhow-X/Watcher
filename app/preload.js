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
  icone: (arquivo) => ipcRenderer.invoke('vigia:icone', arquivo),
  mostrarArquivo: (arquivo) => ipcRenderer.send('vigia:mostrar-arquivo', arquivo),
  // Relatório de travamentos.
  copiar: (texto) => ipcRenderer.invoke('vigia:copiar', texto),
  salvarTexto: (nome, texto) => ipcRenderer.invoke('vigia:salvar-texto', nome, texto),
  // Mensagens da tela de carregamento.
  aoCarregar: (fn) => ipcRenderer.on('vigia:carregando', (_e, msg) => fn(String(msg))),
});
