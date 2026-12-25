"""Quanto pesa cada coisa que um app vigiado faz: grave, atenção ou só informação.

A pergunta que importa num firewall de apps é "isso fura o que eu decidi?". Um programa aberto
pelo app usando a internet é normal quando o app pode usar a internet (é a tela do launcher, as
notícias, a atualização). Vira grave quando o app está bloqueado: é justamente o jeito de
contornar o bloqueio. Grave e atenção viram notificação; informação só aparece na Atividade
(com "mostrar informativos") e na exportação.
"""
from .util import BROWSERS, LOLBINS, QUIET_CHILDREN, norm

# Ferramentas do Windows que sabem baixar ou rodar código de fora. cmd e msiexec ficam de fora:
# launchers e instaladores usam o tempo todo (rodar um .bat, instalar uma dependência).
FERRAMENTAS = LOLBINS - {"cmd.exe", "msiexec.exe"}
COMUNS = {"cmd.exe", "msiexec.exe"}
# rundll32 aparece se conectando em tarefas do próprio Windows: sozinho (sem app vigiado), só informa.
FERRAMENTAS_REDE = FERRAMENTAS - {"rundll32.exe"}

# Onde instaladores (e vírus) costumam rodar: pasta temporária e Downloads.
_TEMPORARIAS = ("\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\downloads\\", "\\$recycle.bin\\")

# categoria: (rótulo curto, o que significa e o que fazer)
CATEGORIAS = {
    "furou": ("Furou o bloqueio",
              "O app está bloqueado, mas um programa aberto por ele usou a internet no lugar dele. Se o programa "
              "é só do app, bloqueie também. Se é um componente que vários apps usam (como o msedgewebview2, o "
              "navegador embutido das telas), bloquear afeta todos eles: aí o melhor é fechar o app."),
    "disfarce": ("Escondeu quem abriu",
                 "O app criou um processo fingindo que o pai era outro programa. Programas comuns não fazem "
                 "isso: é uma técnica pra esconder a origem."),
    "ferramenta": ("Ferramenta do Windows",
                   "O app usou uma ferramenta do Windows que sabe baixar ou rodar código (PowerShell, curl, "
                   "mshta…). Instaladores e alguns launchers fazem isso; vale olhar o comando."),
    "ferramenta_rede": ("Ferramenta do Windows na internet",
                        "Uma ferramenta do Windows que sabe baixar arquivos se conectou. Não veio de um app "
                        "vigiado: pode ser o próprio Windows, um instalador ou um script seu."),
    "temporaria": ("Programa da pasta temporária",
                   "O app abriu (ou pôs na internet) um programa da pasta temporária ou de Downloads. "
                   "Instaladores fazem isso; vírus também."),
    "navegador": ("Abriu o navegador",
                  "O app abriu o navegador. Com o app bloqueado, o acesso pode sair por uma janela do "
                  "navegador que já estava aberta, e essa o Vigia não liga ao app."),
    "fora": ("Abriu outro programa",
             "O app abriu um programa de fora da pasta dele. Quase sempre é um componente: o navegador "
             "embutido da tela (WebView2), um atualizador, o relatório de erros."),
    "internet": ("Programa do app na internet",
                 "Um programa aberto pelo app usou a internet. Como o app pode usar a internet, é normal: "
                 "a tela do launcher, notícias, atualizações."),
    "udp": ("Porta UDP",
            "Um programa aberto pelo app abriu uma porta UDP (chamadas de voz, jogos online e o navegador "
            "embutido usam)."),
    "inicio": ("App abriu", "O app vigiado foi aberto."),
}


def temporaria(caminho):
    n = norm(caminho)
    return any(t in n for t in _TEMPORARIAS)


def filho(nome, caminho, bloqueado):
    """Programa de fora da pasta que o app abriu. (sev, categoria) ou None (nem anota)."""
    n = (nome or "").lower()
    if n in QUIET_CHILDREN:
        return None
    if n in FERRAMENTAS:
        return ("alta" if bloqueado else "media"), "ferramenta"
    if temporaria(caminho):
        return "media", "temporaria"
    if n in BROWSERS:
        return ("media" if bloqueado else "info"), "navegador"
    if n in COMUNS:
        return ("media" if bloqueado else "info"), "fora"
    return "info", "fora"


def conexao(nome, caminho, bloqueado):
    """Um programa aberto pelo app conectou na internet ou na rede local."""
    if bloqueado:
        return "alta", "furou"
    n = (nome or "").lower()
    if n in FERRAMENTAS:
        return "media", "ferramenta"
    if temporaria(caminho):
        return "media", "temporaria"
    return "info", "internet"


def udp(bloqueado):
    return ("media" if bloqueado else "info"), "udp"


def ferramenta_solta(nome):
    """Ferramenta do Windows conectada sem ligação com app vigiado."""
    n = (nome or "").lower()
    if n in FERRAMENTAS_REDE:
        return "media", "ferramenta_rede"
    if n in LOLBINS:
        return "info", "ferramenta_rede"
    return None
