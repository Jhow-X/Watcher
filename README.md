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
- **Portas abertas e conexão:** quais programas aceitam conexões da rede (e se o firewall deixa
  entrar), e um monitor que registra cada queda da internet, quanto durou e se o problema era o
  roteador, o provedor ou o DNS.
- **Testes do Windows:** SFC, DISM, CHKDSK e o Diagnóstico de Memória num lugar só, com o
  resultado explicado em português e o histórico de cada teste.
- **Drivers:** dispositivos com problema (os códigos do Gerenciador de Dispositivos, com o que
  fazer), todos os drivers com versão, data e assinatura, os drivers que vieram com programas
  (anti-cheat, RGB, overclock) e as **versões antigas** que o Windows guarda e ninguém usa.
- **Armazenamento:** o que está ocupando cada disco (pasta por pasta), a limpeza do que o Windows
  acumula sozinho (temporários, Windows Update, cache de shaders, arquivos de travamento) e a
  saúde dos discos (desgaste, temperatura, erros).
- **Início:** o que pede atenção no PC num lugar só (desligamentos repentinos, disco cheio, SSD
  gastando, dispositivo com problema, driver com falha de segurança, internet caindo, memória
  abaixo da velocidade…), cada item com o botão pra tela certa.
- **Avisos do PC:** notificações do Windows, mesmo com a janela fechada, quando um disco passa de
  90%, um disco perde a saúde, aparece um dispositivo com problema, a internet cai, o PC volta de
  um desligamento repentino, um teste do Windows termina ou o Defender acha um vírus numa
  verificação do Vigia. Cada aviso liga e desliga nas Configurações.
- **Ficha do PC:** as peças (placa, BIOS, processador, memória pente por pente, vídeo, discos) e o
  que está configurado abaixo do que o PC aguenta: memória sem o perfil XMP/EXPO, pentes nos slots
  errados, virtualização ou Secure Boot desligados, BIOS e driver de vídeo velhos. O botão
  **Copiar ficha** gera um texto pra colar num fórum (sem nome de usuário, nome do PC nem número
  de série).
- **Inicialização:** quanto o PC demorou pra ligar em cada vez dos últimos 90 dias, quais foram as
  lentas e quem atrasou (programa, driver, serviço), segundo o próprio Windows.
- **Câmera e microfone:** quais apps usaram a câmera, o microfone, a localização e a captura de
  tela, quando, quantas vezes e por quanto tempo, e quem está usando agora.
- **Verificar vírus:** verifica uma pasta ou um arquivo com o **Microsoft Defender** (o antivírus
  que já vem no Windows) e explica o resultado em português: o que é cada ameaça, se é grave e o
  que fazer. Os **apps vigiados são verificados sozinhos**: todos os programas na primeira vez, depois
  só os programas novos ou atualizados, e também o que eles abrirem de fora da pasta deles.
- **Aviso de versão nova:** uma vez por dia o app confere no GitHub se saiu uma versão nova e, se
  saiu, avisa e abre a página de download. Ele **não se atualiza sozinho**: quem baixa e instala é
  você.

Tudo que muda o sistema (reparos, limpeza, apagar drivers) pede confirmação antes.

É um app de Windows (`Vigia.exe`, feito com Electron) com um motor em Python que usa só a
biblioteca padrão, o PowerShell e a API do Windows.

## Instalar (jeito fácil)

1. Na aba [**Releases**](https://github.com/Jhow-X/Watcher/releases), baixe o arquivo
   `Vigia-Setup-x.y.z.exe` da versão mais nova.
2. Abra o arquivo e siga o assistente (Avançar, Instalar, Concluir). O Windows pede permissão de
   administrador uma vez, pra instalar em `C:\Program Files\Vigia`.
3. Quando o Vigia abrir, o Windows pergunta de novo se ele pode fazer alterações: **aceite**. É o
   que deixa o Vigia mexer no firewall (só o motor roda como administrador; a janela não).

O instalador ainda não tem assinatura digital, então o Windows e o navegador podem avisar que o
arquivo "não é baixado com frequência" ou mostrar **"O Windows protegeu o computador"**. Nesse
caso, clique em **Mais informações → Executar assim mesmo**.

- **Atualizar:** quando sair uma versão nova, o Vigia avisa (dá pra desligar em Configurações).
  Baixe o instalador da versão nova e instale por cima: a lista de apps vigiados e as
  configurações continuam.
- **Desinstalar:** *Configurações do Windows → Aplicativos → Aplicativos instalados → Vigia →
  Desinstalar*. O desinstalador pergunta se você quer remover os bloqueios que o Vigia criou no
  firewall (se não remover, os programas bloqueados continuam sem internet) e se quer apagar as
  configurações e o histórico.

## Requisitos (pra gerar a partir do código)

- Windows 10 ou 11 (64 bits)
- [Node.js](https://nodejs.org/) 20+ só pra gerar o app. O app gerado já leva o Python dentro
  (o `build.js` baixa o Python oficial do python.org e confere o SHA-256).
- Python 3.9+ só pra rodar a partir do código (`npm start` ou o modo navegador).

## Instalar a partir do código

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

**Gerar o instalador de um clique** (o `Vigia-Setup-x.y.z.exe` das Releases): instale o
[Inno Setup 6](https://jrsoftware.org/isinfo.php) (`winget install --id JRSoftware.InnoSetup -e`)
e, depois do `npm run build`, rode `npm run instalador` na pasta `app`. O arquivo sai em `dist\`.

## Como usar

O Vigia abre no **Início**. O menu é dividido em grupos (**Rede**, **Privacidade**, **Logs**,
**Este PC**, **Manutenção**, **Drivers** e **Armazenamento**) que abrem e fecham; o Vigia lembra
quais ficaram fechados.

| Tela | Pra quê |
|---|---|
| **Início** | O resumo do PC: o que pede atenção, o que é bom saber e o que está tudo certo. As verificações rodam em segundo plano (desligamentos e dispositivos a cada 30 min, espaço a cada 10 min, saúde dos discos e inicialização a cada 6 h, drivers 2× por dia), então a tela abre na hora. |
| **Apps** | Lista os apps instalados com o interruptor de **Internet** e o botão **Vigiar**. Clique num app pra ver os `.exe` dele e bloquear só alguns. **Adicionar app** (ou arrastar um `.exe` pra janela) serve pra apps que não aparecem na lista, como portáteis e jogos baixados. |
| **Atividade** | Alertas, a árvore do que cada app vigiado abriu, e as conexões abertas agora com **quem iniciou** cada processo. O botão **Exportar** (no topo, ou em cada app vigiado) salva ou copia tudo isso em texto (Markdown) ou planilha (CSV, que o Excel em português abre direto). |
| **Regras** | Os bloqueios do Vigia e a **proteção extra**: bloquear a internet das ferramentas do Windows mais usadas pra disfarçar acesso (`curl`, `certutil`, `mshta`…). |
| **Investigar** | Liga o registro de Segurança do próprio Windows pra ver o que aconteceu no passado (inclusive com o Vigia fechado) e lista os downloads do BITS. |
| **Portas abertas** | Os programas que esperam conexões, separados entre os que a rede alcança e os que só aceitam do próprio PC, com o que cada porta costuma ser e se alguma regra do firewall libera a entrada. **Bloquear entrada** cria uma regra só de entrada pro programa. |
| **Conexão** | A cada 5 s testa o roteador e a internet (1.1.1.1), e a cada minuto o DNS. Mostra as quedas com a causa provável, a perda e o tempo de resposta, numa linha do tempo de até 7 dias. Pode ser desligado. |
| **Câmera e microfone** | Por recurso (câmera, microfone, localização, captura de tela): os apps que usaram, a última vez, quantas vezes e quanto tempo nos últimos 7 dias, e o histórico de cada uso (o Windows só guarda a última vez de cada app; o Vigia anota cada uso a partir de quando foi instalado e guarda 30 dias). |
| **Logs → Resumo** | O veredito do período (24 h a 30 dias), os números por tipo de problema, um gráfico de problemas por dia e as pistas do que costuma causar cada um. Cada número, dia ou pista leva aos eventos certos. |
| **Logs → Eventos** | Os eventos do Windows com filtros: tipo (com a contagem de cada um), gravidade, dia e busca. Eventos repetidos viram uma linha só; clique pra ver o que fazer e a mensagem original. |
| **Logs → Histórico** | Os arquivos que o Windows guarda a cada travamento (telas azuis e travamentos do driver de vídeo), agrupados por problema, com um gráfico por mês. Precisa de admin. |
| **Este PC → Ficha do PC** | Windows, placa-mãe, BIOS, processador, memória (velocidade de cada pente e o slot), vídeo (memória, resolução, Hz e driver) e discos, com as checagens do que vale ajustar no BIOS ou no Windows. |
| **Este PC → Inicialização** | Cada inicialização com o tempo até a tela de login e depois dela, as que foram mais lentas que o normal deste PC e os culpados, somados nos 90 dias, com o que fazer. Avisa quando a Inicialização rápida do Windows está ligada (aí só o **Reiniciar** é medido). Precisa de admin. |
| **Manutenção → Testes** | SFC (arquivos do Windows), DISM (a imagem de reparo), CHKDSK (verificar agora ou corrigir no próximo reinício) e o Diagnóstico de Memória. Mostra o progresso, avisa quando termina e explica o resultado. O histórico inclui os testes de memória e os CHKDSK que o próprio Windows registrou. Precisa de admin. |
| **Manutenção → Limpeza** | Temporários, downloads do Windows Update, cache da Otimização de Entrega, arquivos de travamento, cache de shaders, instaladores de driver extraídos e a Lixeira, com o tamanho de cada um. Mostra também o que ocupa espaço e o Vigia não apaga (hibernação, memória virtual, Windows.old, Downloads). |
| **Drivers → Com problema** | Os dispositivos com o triângulo amarelo do Gerenciador de Dispositivos, com o código explicado e o que fazer. |
| **Drivers → Instalados** | Cada driver com fabricante, versão, data e assinatura, por categoria, e os drivers que vieram com programas, com avisos dos que têm falha de segurança conhecida. |
| **Drivers → Versões antigas** | Os pacotes de driver guardados pelo Windows: os antigos (já tem uma versão mais nova em uso), os sem uso, os de aparelhos desconectados e os em uso. Dá pra apagar os antigos e os sem uso (o Windows recusa os que estiverem em uso). |
| **Armazenamento → Espaço** | O espaço livre de cada disco e a análise de um disco inteiro: clique numa pasta pra entrar nela, e veja os maiores arquivos. |
| **Armazenamento → Saúde dos discos** | O que cada disco informa: desgaste, temperatura, horas ligado, erros sem correção e os avisos de disco no log do Windows. Com admin. |
| **Armazenamento → Verificar vírus** | A situação do antivírus (Defender ligado, lista de vírus em dia), a verificação de uma pasta ou arquivo que você escolher, a situação de cada app vigiado, as ameaças encontradas com o que fazer e o histórico. Veja [Verificar vírus](#verificar-vírus). |
| **Configurações** | O que acontece ao fechar a janela (**continuar na bandeja** ou **sair**), as notificações (alertas do monitor e cada um dos avisos do PC), o aviso de versão nova, o acesso de assistentes de IA (MCP) e o tema claro/escuro. |

Atalhos: `/` busca, `Ctrl+0` Início, `Ctrl+1…7` as telas de Rede e Logs, `Ctrl+8` Ficha do PC, `Ctrl+,` configurações, `Esc` fecha painéis.

### Leve em segundo plano

A ideia é deixar o Vigia sempre aberto, então ele foi feito pra gastar pouco:
- Fechar a janela (com **continuar na bandeja**) fecha a tela de verdade e libera a memória
  dela; quem continua vigiando e mostrando as notificações é o processo do app, que só pergunta
  ao motor a cada 3 s se tem novidade. Minimizada, a tela para de consultar o motor.
- A análise de disco sai da memória 10 min depois da última vez que alguém olhou (fica gravada
  e volta na hora quando você abre a tela).
- O histórico da conexão acrescenta ~60 bytes por minuto num diário e só regrava o arquivo
  inteiro uma vez por dia e ao fechar.
- As verificações do Início e dos avisos somam cerca de 1 minuto de processador por dia.

Medido num Ryzen 7 5700G (16 núcleos) com a janela fechada: 0,07% do processador, ~150 MB de
memória (sendo ~80 MB do processo de vídeo do Electron) e alguns KB gravados por minuto.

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

### Gravidade dos alertas

A pergunta que importa é "isso fura o que eu decidi?". Um launcher abrir o navegador embutido
(WebView2) pra mostrar a tela dele, e esse navegador buscar as notícias, é normal enquanto o app
pode usar a internet. Vira grave quando o app está **bloqueado**: é o jeito de contornar o bloqueio.
Por isso o Vigia olha o firewall antes de dar a gravidade:

| O que aconteceu | App liberado | App bloqueado |
|---|---|---|
| Um programa aberto pelo app usou a internet | Informativo | **Grave** (*Furou o bloqueio*) |
| O app abriu um componente comum (WebView2, `tasklist`, atualizador…) | Informativo | Informativo |
| O app abriu o navegador, o `cmd` ou o `msiexec` | Informativo | Atenção |
| O app abriu uma ferramenta que baixa ou roda código (PowerShell, `curl`, `mshta`…) | Atenção | **Grave** |
| O app abriu (ou pôs na internet) algo da pasta temporária ou de Downloads | Atenção | Atenção |
| Um processo mentiu quem é o pai (*PPID spoofing*) | **Grave** | **Grave** |
| Ferramenta que baixa arquivos conectou sem ligação com app vigiado | Atenção | — |

Grave e Atenção viram notificação (Atenção só com a opção ligada); os informativos ficam na
Atividade com **mostrar informativos** marcado e na exportação. Cada alerta diz o tipo e o que ele
significa. Uma conexão gera um alerta por processo (os outros endereços ficam na árvore do app).

## Verificar vírus

O Vigia não tem antivírus próprio: quem verifica é o **Microsoft Defender**, pelo `MpCmdRun.exe` que
vem com o Windows, com a lista de vírus que o Windows Update mantém em dia. O Vigia escolhe o que
verificar e traduz o resultado.

- **Uma pasta ou um arquivo:** escolha (ou cole o caminho) e clique em **Verificar**. Pastas grandes,
  como as de jogos, podem levar vários minutos.
- **Apps vigiados** (o interruptor **Verificar sozinho**, ligado por padrão): só os programas da
  pasta (`.exe`, `.dll`, scripts…), um por um. Os arquivos de dados ficam de fora: num jogo eles
  somam centenas de GB (ler tudo deixaria o disco ocupado por horas), enquanto os programas são
  algumas centenas de MB.
  - na primeira vez, todos os programas da pasta do app;
  - de 30 em 30 min, o Vigia confere pelo tamanho e pela data se algum programa é novo ou mudou, e
    verifica só esses;
  - um programa que o app abrir de fora da pasta dele (um `.exe` na pasta temporária, por exemplo)
    é verificado uma vez, e de novo só se mudar;
  - a cada 30 dias, todos os programas de novo, com a lista de vírus mais nova.
- As verificações automáticas rodam uma por vez e com o limite de processador do Defender
  (`-CpuThrottling`). As que você pede vão na frente e sem limite.
- **O que o Vigia mostra de cada ameaça:** o tipo em português (vírus, programa que rouba senhas,
  minerador escondido, ferramenta de crack, programa indesejado…), se é **Grave** ou **Atenção**, o
  que fazer, e se o Defender já isolou o arquivo ou se ele continua no PC. Detecções da inteligência
  artificial do Defender (`!ml`) ganham uma nota: quase sempre acertam, mas às vezes marcam jogos e
  programas pouco conhecidos.
- **Quem decide o que fazer com a ameaça é o Defender**, como sempre (normalmente ele põe o arquivo
  em quarentena). O Vigia não apaga nem restaura nada: o botão leva pra Segurança do Windows.
- **Com outro antivírus** (Avast, Kaspersky…), o Windows desliga o Defender. O Vigia mostra quem
  está protegendo o PC e pede pra verificar por ele.
- A tela **Início** avisa quando não tem antivírus ativo, quando a lista de vírus tem mais de 7 dias,
  e quando uma verificação achou algo nos últimos 7 dias.

## Assistente de IA (MCP)

Com **Configurações → Assistente de IA (MCP)** ligado, um assistente de IA que aceita MCP consulta
o Vigia direto, sem controlar a tela. Cadastre no assistente um servidor MCP do tipo **stdio** com
este comando (ele aparece em Configurações pra copiar, com os caminhos do seu PC):

```
"C:\Program Files\Vigia\resources\backend\python\python.exe" -I "C:\Program Files\Vigia\resources\backend\motor\vigia_mcp.py"
```

O que o assistente pode fazer:

| Ferramenta | Pra quê |
|---|---|
| `vigia_status`, `vigia_inicio` | situação do Vigia e o resumo do que pede atenção |
| `vigia_alertas`, `vigia_atividade`, `vigia_conexoes` | alertas, o relatório da atividade de rede e as conexões de agora |
| `vigia_apps`, `vigia_regras` | apps com a situação no firewall, e as regras de bloqueio |
| `vigia_logs` | o relatório de travamentos e erros do Windows |
| `vigia_ficha`, `vigia_inicializacao`, `vigia_privacidade`, `vigia_internet`, `vigia_portas`, `vigia_drivers`, `vigia_armazenamento`, `vigia_antivirus`, `vigia_manutencao` | o que as outras telas mostram (só consulta) |
| `vigia_vigiar` | começar a vigiar um app |
| `vigia_bloquear`, `vigia_desbloquear`, `vigia_parar_de_vigiar`, `vigia_limpar_alertas` | só com o seu **Sim** numa janela do Vigia |

Limpeza, apagar drivers, reparos do Windows (SFC/DISM/CHKDSK), verificar vírus, proteção extra,
auditoria, remover todos os bloqueios e encerrar o Vigia ficam de fora.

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

**Limpeza, drivers e testes do Windows.**
- O que não dá pra desfazer (limpar, apagar versões de driver, agendar o CHKDSK) pede um "Sim" na
  mesma janela protegida do motor, com a lista do que vai ser feito.
- A limpeza só apaga as pastas fixas de cada categoria (nunca um caminho que venha da página).
  Cada item é aberto sem seguir atalhos de pasta, o motor confere o caminho real dele e só então
  apaga pelo próprio identificador aberto, então um programa não consegue trocar uma pasta por um
  atalho no meio do caminho pra fazer o motor apagar outra coisa. Atalhos de pasta são apagados
  como atalho, sem entrar neles. Os caminhos são comparados sem expandir `%VARIÁVEIS%`.
- Ficam os arquivos que o Windows marcou pra mexer no próximo reinício, e o cache do Windows
  Update quando tem atualização esperando reiniciar.
- A Lixeira é esvaziada apagando a pasta dela direto, sem as funções do Explorer: elas carregam
  extensões que qualquer programa do usuário pode registrar, e isso rodaria dentro do motor.
- Apagar drivers lê a lista de novo na hora e só aceita versões antigas ou sem uso (nunca as em
  uso nem as de aparelhos desconectados); o `pnputil` roda sem `/force`.
- SFC, DISM, CHKDSK, `fsutil` e `pnputil` são chamados pelo caminho completo, com o ambiente
  limpo, e nada que vem da página entra no comando (a letra do disco é conferida com a lista de
  discos do PC).

**A análise de disco não mostra o que é dos outros usuários.** O motor consegue ler as pastas de
todos os usuários do PC; das pastas de perfil e da Lixeira dos outros, a análise mostra só o
tamanho total, sem nenhum nome de dentro.

**O que só você deve ver fica numa pasta só de administradores.** A análise de disco gravada e o
histórico de câmera e microfone (que têm nomes de pastas e de programas) ficam em
`C:\ProgramData\Vigia\privado`, que só o SYSTEM e os administradores conseguem ler. O resto da
pasta do Vigia outros usuários do PC conseguem ler, então ali não vai nada pessoal: o estado dos
avisos guarda os discos pelo hash do número de série, não pelo número. O histórico de câmera e
microfone é só do seu usuário (o motor lê o registro dele, não o dos outros).

**A API local.**
- Só escuta em `127.0.0.1` e só aceita `Host`/`Origin` locais (protege contra *DNS rebinding*).
- Toda chamada exige um token de sessão num cabeçalho próprio, que força o navegador a pedir
  permissão (CORS), e o Vigia nunca concede: nenhum site consegue chamar a API.
- O token sai de um código de uso único. No app, quem pareia é o processo principal (o código
  nem passa pela página): ele entrega o token à janela só quando ela pede pelo `preload.js`, e só
  se for a página do motor. Na linha de comando do motor vai só o hash (SHA-256) do código, que
  não serve pra parear. No modo navegador o código vai na URL de abertura.
- As notificações saem do processo principal, com texto cortado, e só abrem telas de uma lista
  fixa.
- A janela **nunca** roda como administrador. A página roda isolada (sandbox, sem Node, com
  Content-Security-Policy), não ganha nenhuma permissão do navegador (câmera, downloads,
  janelas novas…) e só pode pedir ao app o que o `preload.js` expõe.
- No app, escolher arquivos é feito pela janela, sem admin; o motor não abre janelas de arquivo.
- Os dados vão pro PowerShell pelo stdin, nunca colados no código do script.
- O motor se encerra sozinho quando o app fecha, gravando o histórico da conexão e o de câmera
  e microfone.

**Relatórios e exportações.**
- Escondem o nome de usuário e o do computador por padrão, e são salvos só onde você escolher
  (pela janela do Windows, no processo da janela, nunca pelo motor).
- A exportação da atividade de rede não leva linhas de comando (podem ter senhas e tokens), e os
  nomes que vêm do DNS reverso (escolhidos por quem controla o IP) passam por um filtro.
- No CSV, células que começam com `=`, `+`, `-` ou `@` ganham um apóstrofo, pra o Excel não
  rodar um nome de processo como fórmula.

**Assistente de IA (MCP).**
- Desligado por padrão. Ligado, o app pede ao motor um token **só do assistente** e grava a porta
  e esse token em `%APPDATA%\Vigia\mcp.json` (só o seu usuário e os administradores leem). O
  token muda toda vez que o motor abre; desligar a opção revoga o token e apaga o arquivo, e sair
  do Vigia apaga o arquivo.
- O token do assistente só abre uma lista fixa de rotas no motor (o resto responde 403).
  Bloquear, liberar, parar de vigiar e apagar alertas pedidos por ele sempre passam pelo "Sim"
  protegido do motor, porque qualquer programa do seu usuário consegue ler o arquivo. A janela diz
  que o pedido veio do assistente, e ele pode pedir no máximo 8 programas por vez (todos aparecem).
- Nas janelas de confirmação, nomes e caminhos que vêm de fora passam por um filtro (sem quebras de
  linha nem caracteres que invertem o texto), e liberar só mostra programas que o Vigia bloqueou de
  verdade: ninguém consegue escrever um texto falso na janela pra esconder o que vai ser liberado.
- As respostas pro assistente vão sem linhas de comando (o motor, como administrador, lê as de
  programas do sistema), sem o nome do usuário e do computador, e com os nomes do DNS reverso
  filtrados. O servidor MCP (`motor/vigia_mcp.py`) roda com o seu usuário, sem admin, só com a
  biblioteca padrão do Python embutido.

- **Verificar vírus:** o motor chama só o `MpCmdRun.exe` da pasta do Windows Defender em
  `C:\Program Files` (que só administradores alteram), com o caminho como argumento (sem passar por
  um shell) e o mesmo ambiente limpo dos outros programas. Só aceita caminhos de um disco deste PC.
  Ao conferir as pastas dos apps vigiados, não segue junções nem links de pasta. O histórico (com os
  caminhos verificados) fica na pasta só de administradores.
- **Versão nova:** quem pergunta é o processo do app (sem admin), numa sessão só dele, sem cookies
  nem cache, pra `api.github.com`. Da resposta só usa o número da versão; o botão abre sempre o
  mesmo endereço (`github.com/Jhow-X/Watcher/releases/latest`). Nada é baixado nem instalado.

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
  instalador.js        gera dist/Vigia-Setup-x.y.z.exe com o Inno Setup
motor/                 motor em Python (só biblioteca padrão)
  main.py              ponto de entrada (servidor, elevação, modo navegador)
  vigia/winapi.py      API do Windows via ctypes (processos, conexões, serviços)
  vigia/etw.py         eventos em tempo real do kernel (ETW)
  vigia/monitor.py     árvore de processos, alertas, conexões
  vigia/gravidade.py   gravidade e tipo de cada alerta (olha se o app está bloqueado)
  vigia/relatorio_rede.py  exportar a atividade de rede (texto ou CSV)
  vigia/firewall.py    regras do firewall (ler, bloquear, proteção extra)
  vigia/dados.py       pasta protegida dos dados do motor (C:\ProgramData\Vigia)
  vigia/apps.py        scanner de apps instalados
  vigia/audit.py       registro de Segurança do Windows (eventos 4688/5156/5157)
  vigia/sistema.py     logs do sistema: travamentos, telas azuis, dados do PC e o relatório
  vigia/manutencao.py  testes do Windows (SFC, DISM, CHKDSK, memória) e o histórico
  vigia/drivers.py     dispositivos com problema, drivers instalados e pacotes guardados
  vigia/armazenamento.py  espaço, limpeza segura, análise de pastas e saúde dos discos
  vigia/rede.py        portas abertas e monitor da conexão
  vigia/avisos.py      verificações de fundo e avisos do PC (notificações)
  vigia/ficha.py       ficha do PC e as checagens (XMP, slots, Secure Boot…)
  vigia/inicializacao.py  por que o PC demorou pra ligar (log Diagnostics-Performance)
  vigia/antivirus.py   verificação de vírus com o Microsoft Defender (manual e dos apps vigiados)
  vigia/privacidade.py quem usou câmera, microfone, localização e captura de tela
  vigia/server.py      servidor HTTP local, API e a tela Início
  vigia_mcp.py         servidor MCP (stdio) pra assistentes de IA conversarem com o motor
web/                   interface (HTML/CSS/JS, sem dependências)
  app.js               apps, atividade, regras, logs, configurações
  ferramentas.js       rede, manutenção, drivers, armazenamento
  pc.js                Início, Ficha do PC, Inicialização, Câmera e microfone
  antivirus.js         Verificar vírus
scripts/
  vigia.iss            instalador de um clique (Inno Setup), gerado com "npm run instalador"
  instalar.bat         instala/atualiza a partir do código (ou -Desinstalar)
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
