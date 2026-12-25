"""Por que o PC demorou pra ligar.

O Windows mede cada inicialização e, quando algo atrasa, anota o culpado (app, driver, serviço
ou dispositivo) no log "Diagnostics-Performance". Ninguém acha esse log, e ele só abre como
administrador. Aqui o Vigia lê, junta cada culpado com a inicialização em que atrasou e explica.

Com a "Inicialização rápida" do Windows ligada, desligar e ligar o PC é na verdade uma volta da
hibernação: o Windows só mede de verdade quando você manda Reiniciar.
"""
import ntpath
import statistics
import threading
import time
import winreg

from . import ps
from .util import texto_curto

_PS = r"""
$x = @'
<QueryList><Query Id="0"><Select Path="Microsoft-Windows-Diagnostics-Performance/Operational">*[System[(EventID &gt;= 100 and EventID &lt;= 110) and TimeCreated[timediff(@SystemTime) &lt;= 7776000000]]]</Select></Query></QueryList>
'@
$ev = @()
$negado = $false
try {
  $ev = @(Get-WinEvent -FilterXml ([xml]$x) -MaxEvents 600 -ErrorAction Stop | ForEach-Object {
    $d = @{}
    try { foreach ($n in ([xml]$_.ToXml()).Event.EventData.Data) { if ($n.Name) { $v = [string]$n.'#text'; if ($v.Length -gt 300) { $v = $v.Substring(0, 300) }; $d[$n.Name] = $v } } } catch { }
    @{ t = ([DateTimeOffset]$_.TimeCreated).ToUnixTimeSeconds(); id = $_.Id; nivel = [int]$_.Level; d = $d }
  })
} catch {
  if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $ev = @() }
  elseif ($_.Exception -is [System.UnauthorizedAccessException] -or $_.FullyQualifiedErrorId -like '*UnauthorizedAccess*') { $negado = $true }
  else { throw }
}
Out-Json @{ eventos = $ev; negado = $negado }
"""

# id do evento -> (tipo, explicação curta)
CULPADOS = {
    101: ("app", "Programa que demorou pra abrir junto com o Windows"),
    102: ("driver", "Driver que demorou pra carregar"),
    103: ("servico", "Serviço que demorou pra iniciar"),
    106: ("otimizacao", "Otimização em segundo plano do Windows (pré-carregamento)"),
    107: ("politica", "Política da máquina (configurações de empresa)"),
    108: ("politica", "Política do usuário (configurações de empresa)"),
    109: ("dispositivo", "Dispositivo que demorou pra ficar pronto"),
    110: ("sessao", "Preparação da sessão do Windows"),
}
O_QUE_FAZER = {
    "app": "Se não precisa dele abrindo sozinho, desligue em Configurações > Aplicativos > Inicialização "
           "(ou nas configurações do próprio programa).",
    "driver": "Atualize o driver pelo site do fabricante. Se é de um programa que você não usa mais, desinstale o programa.",
    "servico": "Se é de um programa que você não usa, desinstale o programa. Se é do Windows, costuma ser passageiro "
               "(depois de atualizações).",
    "dispositivo": "Atualize o driver do aparelho. Pendrives, HDs externos e leitores de cartão conectados também atrasam: "
                   "teste ligar sem eles.",
    "otimizacao": "É o Windows reorganizando os arquivos pra ligar mais rápido depois. Costuma passar sozinho.",
    "politica": "Configuração de empresa ou escola. Se o PC é seu, pode ser resto de um programa de gerenciamento.",
    "sessao": "Costuma acontecer depois de atualizações do Windows.",
    "windows": "É parte do Windows, não dá pra tirar da inicialização. Costuma ser passageiro (depois de atualizações); "
               "se acontece sempre, o disco do sistema pode estar lento ou quase cheio.",
}

# O log também culpa partes do próprio Windows como "programa". Mandar desligá-las na
# inicialização seria conselho errado (e no caso do antivírus, perigoso): elas ganham tipo e dica próprios.
_DEFENDER = ("É o antivírus do Windows (Microsoft Defender) conferindo os arquivos enquanto o PC liga. Não desligue. "
             "Demora mais depois de atualizações; se acontece sempre, veja se não tem outro antivírus instalado junto.")
DICA_WINDOWS = {
    "msmpeng.exe": _DEFENDER,
    "nissrv.exe": _DEFENDER,
    "mpdefendercoreservice.exe": _DEFENDER,
    "svchost.exe": "É o processo que roda os serviços do Windows, não dá pra desligar. Costuma atrasar depois de "
                   "atualizações do Windows; se acontece sempre, o disco do sistema pode estar lento ou quase cheio.",
    "msedgewebview2.exe": "É um componente da Microsoft que outros programas usam pra mostrar suas telas (Widgets, Teams, "
                          "Outlook e outros). Ele abre quando um deles abre: desligue esses programas na inicialização, "
                          "ou os Widgets em Configurações > Personalização > Barra de tarefas.",
}
DO_WINDOWS = set(DICA_WINDOWS) | {
    "explorer.exe", "searchindexer.exe", "searchhost.exe", "searchapp.exe", "runtimebroker.exe", "sihost.exe",
    "dwm.exe", "ctfmon.exe", "taskhostw.exe", "smartscreen.exe", "securityhealthsystray.exe",
    "securityhealthservice.exe", "startmenuexperiencehost.exe", "shellexperiencehost.exe", "textinputhost.exe",
    "lsass.exe", "services.exe", "wininit.exe", "winlogon.exe", "userinit.exe", "audiodg.exe", "spoolsv.exe",
    "wmiprvse.exe", "fontdrvhost.exe", "widgets.exe", "widgetservice.exe", "phoneexperiencehost.exe",
}


def _classificar(tipo, expl, arquivo):
    """(tipo, explicação, o que fazer) de um culpado, tirando do tipo "app" as partes do Windows."""
    exe = ntpath.basename(arquivo or "").lower()
    if tipo == "app" and exe in DO_WINDOWS:
        return "windows", "Parte do próprio Windows que demorou pra abrir", DICA_WINDOWS.get(exe, O_QUE_FAZER["windows"])
    return tipo, expl, O_QUE_FAZER.get(tipo, "")


def _int(v):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return None


def _sim(v):
    return str(v).strip().lower() in ("true", "1")


def inicializacao_rapida():
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Power") as k:
            return winreg.QueryValueEx(k, "HiberbootEnabled")[0] == 1
    except OSError:
        return None


def montar(eventos):
    """Agrupa os eventos: cada inicialização (evento 100) e os culpados anotados junto dela."""
    boots, culpados = [], []
    for e in eventos:
        d = e.get("d") if isinstance(e.get("d"), dict) else {}
        if e.get("id") == 100:
            total = _int(d.get("BootTime"))
            if total is None:
                continue
            boots.append({"t": e["t"], "total_ms": total, "principal_ms": _int(d.get("MainPathBootTime")),
                          "pos_ms": _int(d.get("BootPostBootTime")), "apps": _int(d.get("BootNumStartupApps")),
                          "atualizacao": _sim(d.get("BootIsRebootAfterInstall")), "degradado": _sim(d.get("BootIsDegradation")),
                          "nivel": e.get("nivel"), "culpados": []})
        elif e.get("id") in CULPADOS:
            tipo, expl, fazer = _classificar(*CULPADOS[e["id"]], d.get("Name"))
            nome = d.get("FriendlyName") or d.get("Name") or ""
            culpados.append({"t": e["t"], "tipo": tipo, "explicacao": expl, "fazer": fazer,
                             "nome": texto_curto(nome, 100) or "(sem nome)",
                             "arquivo": texto_curto(d.get("Name") or "", 200) if d.get("FriendlyName") else "",
                             "versao": texto_curto(d.get("Version") or "", 40),
                             "total_ms": _int(d.get("TotalTime")), "atraso_ms": _int(d.get("DegradationTime"))})
    boots.sort(key=lambda b: b["t"])
    # O Windows anota os culpados logo antes ou logo depois do resumo da inicialização.
    for c in culpados:
        perto = [b for b in boots if b["t"] - 300 <= c["t"] <= b["t"] + 900]
        if perto:
            min(perto, key=lambda b: abs(b["t"] - c["t"]))["culpados"].append(c)
    for b in boots:
        b["culpados"].sort(key=lambda c: -(c.get("atraso_ms") or 0))
    boots.reverse()  # mais recente primeiro
    normal = statistics.median([b["total_ms"] for b in boots]) if boots else None
    for b in boots:
        b["lenta"] = bool(normal and len(boots) >= 3 and b["total_ms"] > normal * 1.3 and b["total_ms"] - normal > 15000)
    # Quem mais atrasou no período, somando todas as vezes
    rank = {}
    for c in culpados:
        k = (c["tipo"], c["nome"])
        r = rank.setdefault(k, {"tipo": c["tipo"], "nome": c["nome"], "explicacao": c["explicacao"], "vezes": 0,
                                "atraso_ms": 0, "ultimo": 0, "fazer": c["fazer"]})
        r["vezes"] += 1
        r["atraso_ms"] += c.get("atraso_ms") or 0
        r["ultimo"] = max(r["ultimo"], c["t"])
    return {"boots": boots[:40], "normal_ms": normal,
            "culpados": sorted(rank.values(), key=lambda r: -r["atraso_ms"])[:25]}


class Inicializacao:
    def __init__(self, admin):
        self.admin = admin
        self.lock = threading.Lock()
        self._c = (0, None)

    def ver(self, atualizar=False):
        with self.lock:  # um PowerShell por vez; guarda 10 min (a inicialização não muda)
            t, c = self._c
            if c and (time.time() - t < 600) and not (atualizar and time.time() - t > 5):
                return c
            base = {"admin": self.admin, "rapida": inicializacao_rapida(), "gerado": time.time()}
            if not self.admin:
                c = {**base, "negado": True, "boots": [], "culpados": []}
            else:
                r = ps.run(_PS, timeout=120) or {}
                if r.get("negado"):
                    c = {**base, "negado": True, "boots": [], "culpados": []}
                else:
                    c = {**base, "negado": False, **montar([e for e in ps.as_list(r.get("eventos"))
                                                           if isinstance(e, dict) and isinstance(e.get("t"), (int, float))])}
            self._c = (time.time(), c)
            return c
