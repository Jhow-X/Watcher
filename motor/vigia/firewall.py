"""Regras do Firewall do Windows (Windows Defender Firewall).

Leitura: objeto COM HNetCfg.FwPolicy2 (rápido, funciona sem admin).
Escrita: cmdlets New/Remove-NetFirewallRule (precisa de admin).

Toda regra criada aqui fica no grupo "Vigia" e tem um ID fixo derivado do caminho
do .exe, então dá pra desfazer exatamente o que o app fez, sem tocar no resto.
Regras de BLOQUEIO sempre vencem regras de permissão no Firewall do Windows.
"""
import hashlib
import os
import re

from . import ps
from .util import PASTA_WINDOWS, PROGRAM_FILES, norm

GROUP = "Vigia"
DIRS = {"out": ("Outbound", "saída"), "in": ("Inbound", "entrada")}

_LIST = r"""
$p = New-Object -ComObject HNetCfg.FwPolicy2
$rules = New-Object System.Collections.Generic.List[object]
foreach ($r in $p.Rules) {
  $a = $r.ApplicationName
  if ($a) {
    $h = @{ n = $r.Name; a = $a; d = [int]$r.Direction; x = [int]$r.Action; e = [bool]$r.Enabled; g = "$($r.Grouping)" }
    if ($r.Grouping -eq 'Vigia') { $h.desc = $r.Description }
    $rules.Add($h)
  }
}
$prof = @(Get-NetFirewallProfile | ForEach-Object {
  @{ nome = "$($_.Name)"; ativo = "$($_.Enabled)"; saida = "$($_.DefaultOutboundAction)"; entrada = "$($_.DefaultInboundAction)" }
})
Out-Json @{ regras = $rules; perfis = $prof; atual = [int]$p.CurrentProfileTypes }
"""

_BLOCK = r"""
Import-Module NetSecurity
$feitos = 0
foreach ($i in $Data) {
  Remove-NetFirewallRule -Name $i.id -ErrorAction SilentlyContinue
  New-NetFirewallRule -Name $i.id -DisplayName $i.nome -Group 'Vigia' -Description $i.desc `
    -Direction $i.dir -Program $i.path -Action Block -Profile Any -Enabled True | Out-Null
  $feitos++
}
Out-Json @{ feitos = $feitos }
"""

_REMOVE = r"""
Import-Module NetSecurity
$feitos = 0
foreach ($id in $Data) {
  $r = Get-NetFirewallRule -Name $id -ErrorAction SilentlyContinue
  if ($r -and $r.Group -eq 'Vigia') { $r | Remove-NetFirewallRule; $feitos++ }
}
Out-Json @{ feitos = $feitos }
"""

_REMOVE_ALL = r"""
Import-Module NetSecurity
$r = @(Get-NetFirewallRule -Group 'Vigia' -ErrorAction SilentlyContinue)
if ($r.Count) { $r | Remove-NetFirewallRule }
Out-Json @{ feitos = $r.Count }
"""

PROFILE_BITS = {"Domain": 1, "Private": 2, "Public": 4}


def rule_id(path, d):
    h = hashlib.sha1(norm(path).encode("utf-8")).hexdigest()[:16]
    return f"Vigia-{h}-{d}"


def list_rules():
    """{'regras': [...], 'perfis': [...], 'atual': bitmask}. Só regras ligadas a programas."""
    r = ps.run(_LIST, timeout=90) or {}
    r["regras"] = ps.as_list(r.get("regras"))
    r["perfis"] = ps.as_list(r.get("perfis"))
    for p in r["perfis"]:
        p["em_uso"] = bool(r.get("atual", 0) & PROFILE_BITS.get(p.get("nome"), 0))
    return r


def _id_from_desc(desc):
    m = re.search(r"vigia-id=([\w-]+)", desc or "")
    return m.group(1) if m else None


def index(rules):
    """{caminho_normalizado: estado} considerando só regras ativas."""
    idx = {}
    for r in rules:
        if not r.get("e"):
            continue
        key = norm(r.get("a"))
        s = idx.setdefault(key, {"bloq_saida": False, "bloq_entrada": False, "vigia_ids": [], "outras": 0})
        if r.get("x") == 0:  # 0 = bloquear, 1 = permitir
            if r.get("d") == 2:
                s["bloq_saida"] = True
            elif r.get("d") == 1:
                s["bloq_entrada"] = True
            if r.get("g") == GROUP:
                rid = _id_from_desc(r.get("desc"))
                if rid:
                    s["vigia_ids"].append(rid)
            else:
                s["outras"] += 1
    return idx


def block(paths, label, dirs=("out", "in")):
    items = []
    label = (label or "").strip()[:60] or "bloqueio"
    for p in paths:
        for d in dirs:
            rid = rule_id(p, d)
            items.append({
                "id": rid,
                "path": p,
                "dir": DIRS[d][0],
                "nome": f"Vigia · {label} · {os.path.basename(p)} ({DIRS[d][1]})",
                "desc": f"vigia-id={rid}; criado pelo Vigia; {p}",
            })
    if not items:
        return 0
    return (ps.run(_BLOCK, data=items, timeout=600) or {}).get("feitos", 0)


def unblock(paths, rules):
    """Remove as regras do Vigia para esses caminhos (só as do Vigia)."""
    wanted = {norm(p) for p in paths}
    ids = set()
    for p in paths:
        for d in DIRS:
            ids.add(rule_id(p, d))
    for r in rules:
        if r.get("g") == GROUP and norm(r.get("a")) in wanted:
            rid = _id_from_desc(r.get("desc"))
            if rid:
                ids.add(rid)
    if not ids:
        return 0
    return (ps.run(_REMOVE, data=sorted(ids), timeout=600) or {}).get("feitos", 0)


def remove_ids(ids):
    ids = [i for i in ids if isinstance(i, str) and i.startswith("Vigia-")]
    if not ids:
        return 0
    return (ps.run(_REMOVE, data=ids, timeout=600) or {}).get("feitos", 0)


def remove_all():
    return (ps.run(_REMOVE_ALL, timeout=600) or {}).get("feitos", 0)


def vigia_rules(rules):
    """Regras do Vigia agrupadas por programa."""
    by = {}
    for r in rules:
        if r.get("g") != GROUP:
            continue
        key = norm(r.get("a"))
        e = by.setdefault(key, {"caminho": os.path.expandvars(r.get("a")), "saida": False, "entrada": False,
                                "ids": [], "nome": r.get("n"), "ativa": True})
        if r.get("d") == 2:
            e["saida"] = True
        elif r.get("d") == 1:
            e["entrada"] = True
        rid = _id_from_desc(r.get("desc"))
        if rid:
            e["ids"].append(rid)
        e["ativa"] = e["ativa"] and bool(r.get("e"))
    return sorted(by.values(), key=lambda x: x["caminho"].lower())


def other_block_rules(rules):
    out = []
    for r in rules:
        if r.get("x") == 0 and r.get("g") != GROUP:
            out.append({"nome": r.get("n"), "caminho": r.get("a"), "grupo": r.get("g"),
                        "direcao": "saída" if r.get("d") == 2 else "entrada", "ativa": bool(r.get("e"))})
    return sorted(out, key=lambda x: (x["caminho"] or "").lower())


# ------------------------------------------------- endurecimento (ferramentas do Windows)

_SYS = PASTA_WINDOWS   # da API do Windows, não de %SystemRoot% (que o usuário pode falsificar)
_PF = PROGRAM_FILES


def _sys(*rels):
    out = []
    for rel in rels:
        out.append(os.path.join(_SYS, "System32", rel))
        out.append(os.path.join(_SYS, "SysWOW64", rel))
    return out


HARDENING = [
    ("curl.exe", _sys("curl.exe"), "baixo", "Baixa e envia dados pela linha de comando."),
    ("certutil.exe", _sys("certutil.exe"), "baixo",
     "Ferramenta de certificados, muito usada por malware pra baixar arquivos."),
    ("bitsadmin.exe", _sys("bitsadmin.exe"), "baixo",
     "Cria transferências BITS. Obs.: o download em si roda num serviço do Windows (svchost)."),
    ("mshta.exe", _sys("mshta.exe"), "baixo", "Executa aplicações HTML. Quase nunca precisa de internet."),
    ("wscript.exe", _sys("wscript.exe"), "baixo", "Executa scripts .vbs/.js do Windows."),
    ("cscript.exe", _sys("cscript.exe"), "baixo", "Executa scripts .vbs/.js no console."),
    ("regsvr32.exe", _sys("regsvr32.exe"), "baixo", "Registra DLLs; pode ser abusado pra baixar scripts."),
    ("hh.exe", [os.path.join(_SYS, "hh.exe"), os.path.join(_SYS, "SysWOW64", "hh.exe")], "baixo",
     "Visualizador de ajuda .chm."),
    ("ftp.exe", _sys("ftp.exe"), "baixo", "Cliente FTP antigo."),
    ("finger.exe", _sys("finger.exe"), "baixo", "Comando antigo, já usado por malware pra baixar dados."),
    ("wmic.exe", _sys(r"wbem\WMIC.exe"), "baixo", "Ferramenta de gerenciamento (WMI)."),
    ("powershell_ise.exe", _sys(r"WindowsPowerShell\v1.0\powershell_ise.exe"), "baixo", "Editor do PowerShell."),
    ("rundll32.exe", _sys("rundll32.exe"), "médio",
     "Executa funções de DLLs. Partes do Windows usam, mas raramente pela internet."),
    ("powershell.exe", _sys(r"WindowsPowerShell\v1.0\powershell.exe"), "médio",
     "Alguns scripts e instaladores usam PowerShell pra baixar coisas."),
    ("pwsh.exe", [os.path.join(_PF, "PowerShell", "7", "pwsh.exe")], "médio", "PowerShell 7 (se instalado)."),
    ("msiexec.exe", _sys("msiexec.exe"), "alto",
     "Instaladores .msi às vezes precisam baixar arquivos. Só bloqueie se souber o que está fazendo."),
]


def hardening(idx):
    out = []
    for nome, cands, risco, desc in HARDENING:
        paths = [p for p in cands if os.path.isfile(p)]
        if not paths:
            continue
        bloq = [p for p in paths if idx.get(norm(p), {}).get("bloq_saida")]
        out.append({"nome": nome, "caminhos": paths, "risco": risco, "desc": desc,
                    "bloqueado": len(bloq) == len(paths), "parcial": 0 < len(bloq) < len(paths)})
    return out


def hardening_risco(nome):
    for n, _c, risco, _d in HARDENING:
        if n == nome:
            return risco
    return "alto"


def hardening_paths(nome):
    for n, cands, _r, _d in HARDENING:
        if n == nome:
            return [p for p in cands if os.path.isfile(p)]
    return []
