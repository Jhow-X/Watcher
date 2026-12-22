# Vigia: firewall de apps pro Windows

Bloqueia apps de acessar a internet usando o **Firewall do Windows** que já vem no PC, e vigia
apps em que você não confia muito pra descobrir se eles mandam **outro programa** fazer o acesso
por eles.

- **Apps:** acha sozinho os programas instalados. Um interruptor por app libera ou bloqueia a internet.
- **Vigiar:** segue tudo que um app abre (filhos, netos…) e com quem cada um conversa, e avisa
  quando algo parece disfarçado: o app chamou o `powershell`/`curl`, um programa que ele abriu
  conectou na internet, ou um processo fingiu ser filho de outro.
- **Bloqueios de verdade:** as regras ficam no Firewall do Windows (grupo **Vigia**) e continuam
  valendo com o Vigia fechado.
- **Logs do sistema:** junta num lugar só o que o Windows anota sobre travamentos (telas azuis,
  reinícios sem aviso, erros de hardware, driver de vídeo, disco, apps que fecharam), explica cada
  um em português, mostra o histórico de travamentos dos últimos meses e gera um **relatório**
  (o botão **Copiar relatório**, que pode esconder seu nome de usuário e o nome do PC) pra colar
  numa conversa com um assistente de IA ou mandar pra um técnico. Só lê: não muda nada no Windows.

É um app de Windows (`Vigia.exe`, feito com Electron) com um motor em Python que usa só a
biblioteca padrão, o PowerShell e a API do Windows.

## Requisitos

- Windows 10 ou 11 (64 bits)
- [Node.js](https://nodejs.org/) 20+ só pra gerar o app. O app gerado já leva o Python dentro
  (o `build.js` baixa o Python oficial do python.org e confere o SHA-256).
- Python 3.9+ só pra rodar a partir do código (`npm start` ou o modo navegador).

## Instalar

```powershell
git clone https://github.com/Jhow-X/Watcher.git
cd Watcher\app
npm install
npm run build
cd ..
scripts\instalar.bat
```

O `instalar.bat` copia o app pra `C:\Program Files\Vigia` (pede permissão de administrador
uma vez, só pra essa cópia), cria atalhos no Menu Iniciar e na Área de Trabalho e abre o Vigia.
Quando o Windows perguntar se o Vigia pode fazer alterações, **aceite**: só o motor (o processo
que mexe no firewall) roda como administrador; a janela não.

- Recusou o pedido? O Vigia abre em **modo leitura** (vê e vigia, mas não bloqueia). O botão
  **Ativar bloqueio** pede a permissão de novo.
- Atualizar: gere o app de novo e rode `scripts\instalar.bat` outra vez. A lista de apps vigiados
  e o log do motor ficam em `C:\ProgramData\Vigia`; as preferências da janela, em `%APPDATA%\Vigia`.
  Quem instalou a versão 0.3.0 (em `%LOCALAPPDATA%\Programs\Vigia`) não precisa fazer nada: o
  instalador apaga a pasta antiga e o motor importa a lista de apps vigiados.
- Desinstalar: `scripts\instalar.bat -Desinstalar`. As regras de bloqueio continuam no firewall;
  se quiser tirá-las, use antes *Regras → Remover todos os bloqueios do Vigia*.

## Como usar

O menu é dividido em grupos (**Rede** e **Logs**) que abrem e fecham; o Vigia lembra quais ficaram fechados.

| Tela | Pra quê |
|---|---|
| **Apps** | Lista os apps instalados com o interruptor de **Internet** e o botão **Vigiar**. Clique num app pra ver os `.exe` dele e bloquear só alguns. **Adicionar app** (ou arrastar um `.exe` pra janela) serve pra apps que não aparecem na lista, como portáteis e jogos baixados. |
| **Atividade** | Alertas, a árvore do que cada app vigiado abriu, e as conexões abertas agora com **quem iniciou** cada processo. |
| **Regras** | Os bloqueios do Vigia e a **proteção extra**: bloquear a internet das ferramentas do Windows mais usadas pra disfarçar acesso (`curl`, `certutil`, `mshta`…). |
| **Investigar** | Liga o registro de Segurança do próprio Windows pra ver o que aconteceu no passado (inclusive com o Vigia fechado) e lista os downloads do BITS. |
| **Logs → Resumo** | O veredito do período (24 h a 30 dias), os números por tipo de problema, um gráfico de problemas por dia e as pistas do que costuma causar cada um. Cada número, dia ou pista leva aos eventos certos. |
| **Logs → Eventos** | Os eventos do Windows com filtros: tipo (com a contagem de cada um), gravidade, dia e busca. Eventos repetidos viram uma linha só; clique pra ver o que fazer e a mensagem original. |
| **Logs → Histórico** | Os arquivos que o Windows guarda a cada travamento (telas azuis e travamentos do driver de vídeo), agrupados por problema, com um gráfico por mês. Precisa de admin. |
| **Logs → Este computador** | Windows, placa-mãe, BIOS, processador, memória, vídeo (com a versão do driver) e a saúde dos discos. |
| **Configurações** | O que acontece ao fechar a janela (**continuar na bandeja** ou **sair**), notificações, tema claro/escuro. |

Atalhos: `/` busca, `Ctrl+1…8` troca de tela, `Ctrl+,` abre as configurações, `Esc` fecha painéis.

> Um app que se atualiza pode ganhar `.exe` novos (o Discord cria uma pasta `app-x.y.z` a cada
> versão). Ele aparece como **Parcial**: ligue o interruptor de novo pra bloquear os novos.

## Como o Vigia descobre quem abriu quem

O motor mantém uma árvore de processos (PID, pai e **hora de criação**, pra não confundir um PID
reaproveitado) e marca tudo que descende de um app vigiado. Cruzando com a tabela de conexões
do Windows, ele sabe que um `curl.exe` conectado em algum site foi aberto pelo app X.

**Tempo real (ETW).** Com permissão de administrador, o Vigia assina os eventos do kernel do
Windows (*Event Tracing for Windows*): `Microsoft-Windows-Kernel-Process` avisa na hora cada
programa que abre e fecha, e `Microsoft-Windows-Kernel-Network` cada conexão. Assim ele pega até
programas que abrem, conectam e fecham em menos de um segundo, gastando menos CPU que conferir a
lista toda hora. O evento traz também quem **de fato** criou o processo, o que denuncia
processos que mentem o pai (*PPID spoofing*).

Uma conferência completa a cada 30 s fiscaliza o tempo real: se ela acha programas que os eventos
não avisaram, o Vigia volta sozinho pro **modo de 1 segundo** (conferir a lista de processos e
conexões a cada segundo) e mostra o motivo em *Configurações → Monitor*. Sem administrador, ele
já começa nesse modo.

## Limites

O Vigia pega bem o caso mais comum: o app **inicia** outro programa pra fazer o acesso. Mas o
vínculo "quem iniciou quem" se perde quando o app pede pra um **serviço do Windows** fazer o trabalho:

| Técnica | O que aparece |
|---|---|
| BITS (download em segundo plano) | a conexão sai de um `svchost`: veja *Investigar → Downloads em segundo plano* |
| Tarefa agendada | o "pai" vira o Agendador de Tarefas (`svchost`) |
| WMI | o "pai" vira o `WmiPrvSE.exe` |
| Abrir uma URL no navegador já aberto | o tráfego sai da janela do navegador que já existia |
| Injetar código em outro processo | o tráfego sai do processo injetado |

Pra esses casos, a **proteção extra** (tela Regras) e o alerta de *ferramenta do Windows na rede*
ajudam. A defesa mais forte é o modo "lista branca" do firewall (bloquear toda saída por padrão e
liberar só o que você usa), que ainda não está no Vigia. Apps da Microsoft Store (UWP) ainda não
aparecem na lista; dá pra vigiá-los pela tela Atividade (botão *Vigiar* na conexão).

## Segurança do próprio Vigia

O motor roda como administrador, então ele é tratado como a parte mais sensível do app.

**Nenhum arquivo que roda como administrador pode ser alterado sem administrador.**
- O app instalado fica em `C:\Program Files\Vigia` e leva o próprio Python (o oficial do
  python.org, com versão e SHA-256 fixos no `build.js`), rodando em modo isolado (`-I`). Ele
  não usa o Python instalado na sua pasta de usuário.
- O motor grava a configuração e o log em `C:\ProgramData\Vigia`, criada com permissão de escrita
  só pra administradores. Se a pasta já existir e não for de um administrador (ou for um atalho
  de pasta), ela é renomeada e criada de novo. Ele nunca escreve em pastas do usuário: um programa
  poderia trocá-las por um atalho e fazer o motor sobrescrever arquivos do sistema.

**O ambiente do usuário não entra nos programas que o motor executa.**
- PowerShell, `auditpol`, `wevtutil` e o Explorer são chamados pelo caminho completo em
  `System32` (a pasta do Windows vem da API, não de `%SystemRoot%`), com um ambiente limpo:
  sem `PSModulePath` do usuário (módulos falsos), sem `COR_PROFILER`/`COMPlus_*` (DLL injetada
  em todo programa .NET), sem `PATH` do usuário.
- Caminhos de rede (`\\servidor\pasta`) são recusados, pra o motor não se autenticar em
  servidores de fora.

**Mudanças que enfraquecem a proteção pedem um "Sim" numa janela do próprio motor.**
Liberar a internet de um app, remover todos os bloqueios, ligar ou desligar a proteção extra
ou o registro de Segurança, e bloquear programas do Windows, de antivírus ou de serviços. Essa
janela é do processo de administrador, e o Windows não deixa programas comuns clicarem nela nem
mandarem teclas pra ela. Então, mesmo que um programa malicioso roube o token da API, ele não
consegue desbloquear nada sem você ver. O botão padrão é **Não**; depois de 3 recusas seguidas,
o motor para de perguntar por 1 minuto.

**A API local.**
- Só escuta em `127.0.0.1` e só aceita `Host`/`Origin` locais (protege contra *DNS rebinding*).
- Toda chamada exige um token de sessão num cabeçalho próprio, que força o navegador a pedir
  permissão (CORS), e o Vigia nunca concede: nenhum site consegue chamar a API.
- O token sai de um código de uso único que vai na URL de abertura. Na linha de comando do
  motor vai só o hash (SHA-256) do código, que não serve pra parear.
- A janela **nunca** roda como administrador. A página roda isolada (sandbox, sem Node, com
  Content-Security-Policy), não ganha nenhuma permissão do navegador (câmera, downloads,
  janelas novas…) e só pode pedir ao app o que o `preload.js` expõe.
- No app, escolher arquivos é feito pela janela, sem admin; o motor não abre janelas de arquivo.
- Os dados vão pro PowerShell pelo stdin, nunca colados no código do script.
- O motor se encerra sozinho quando o app fecha.

**O que o Vigia não consegue impedir.** Um programa malicioso rodando com o seu usuário pode
fechar o Vigia, ler a memória da janela (e o token) ou tentar te enganar com um pedido de UAC
falso. Ele só não consegue liberar nada sem o seu "Sim", nem virar administrador por causa do
Vigia. Rodando a partir do código (`npm start` ou o modo navegador), o motor elevado usa o
Python e os arquivos da sua pasta de usuário. Pra uso no dia a dia, use o app instalado.

## Estrutura

```
app/                   app de Windows (Electron)
  main.js              processo principal: motor (elevado), janela, bandeja, preferências
  preload.js           a ponte segura entre a página e o app
  build.js             gera dist/Vigia-win32-x64 (copia motor/, web/ e o Python oficial pra dentro)
motor/                 motor em Python (só biblioteca padrão)
  main.py              ponto de entrada (servidor, elevação, modo navegador)
  vigia/winapi.py      API do Windows via ctypes (processos, conexões, serviços)
  vigia/etw.py         eventos em tempo real do kernel (ETW)
  vigia/monitor.py     árvore de processos, alertas, conexões
  vigia/firewall.py    regras do firewall (ler, bloquear, proteção extra)
  vigia/dados.py       pasta protegida dos dados do motor (C:\ProgramData\Vigia)
  vigia/apps.py        scanner de apps instalados
  vigia/audit.py       registro de Segurança do Windows (eventos 4688/5156/5157)
  vigia/sistema.py     logs do sistema: travamentos, telas azuis, dados do PC e o relatório
  vigia/server.py      servidor HTTP local e API
web/                   interface (HTML/CSS/JS, sem dependências)
scripts/
  instalar.bat         instala/atualiza (ou -Desinstalar)
  vigia-navegador.bat  roda só o motor e abre a interface no navegador (sem Electron)
```

## Desenvolvimento

```powershell
cd app
npm install
npm start              # abre o app a partir do código (pede admin)
npm run dev-leitura    # abre em modo leitura, sem pedir admin
```

Sem Electron: `scripts\vigia-navegador.bat` sobe o motor e abre a interface no navegador
(`scripts\vigia-navegador.bat --sem-admin` pra modo leitura). Como administrador, os dados ficam
em `C:\ProgramData\Vigia`; em modo leitura, em `motor\dados\`.

## Licença

[Apache 2.0](LICENSE).
