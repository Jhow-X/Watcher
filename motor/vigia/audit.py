"""Auditoria pelo log de Segurança do Windows (precisa de admin).

Com a auditoria ligada, o Windows registra:
- 4688: todo processo criado, com o PID de quem criou (e a linha de comando);
- 5156: toda conexão PERMITIDA pelo firewall, com o PID e o .exe;
- 5157: toda conexão BLOQUEADA pelo firewall.

Cruzando os três dá pra reconstruir a cadeia de quem iniciou quem mesmo pra
processos que viveram meio segundo — coisa que o monitor ao vivo pode perder.
"""
import os
import re
import subprocess
import winreg
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from . import ps, winapi
from .util import LOLBINS, PASTA_WINDOWS, env_seguro, exe_sistema, ip_kind, norm, under

GUID_CONEXOES = "{0CCE9226-69AE-11D9-BED3-505054503030}"   # Filtering Platform Connection
GUID_PROCESSOS = "{0CCE922B-69AE-11D9-BED3-505054503030}"  # Process Creation
REG_CMD = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
VAL_CMD = "ProcessCreationIncludeCmdLine_Enabled"
LOG_MIN = 256 * 1024 * 1024
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
CREATE_NO_WINDOW = 0x08000000


def _run(args, timeout=60):
    # Sempre pelo caminho completo em System32 e com ambiente limpo (o motor é admin).
    args = [exe_sistema(args[0] + ".exe")] + list(args[1:])
    return subprocess.run(args, capture_output=True, timeout=timeout, creationflags=CREATE_NO_WINDOW,
                          env=env_seguro(), cwd=PASTA_WINDOWS)


def _decode(b):
    for enc in ("utf-8", "cp850", "mbcs"):
        try:
            return b.decode(enc)
        except (UnicodeDecodeError, LookupError):
            pass
    return b.decode("utf-8", "replace")


def _log_max():
    r = _run(["wevtutil", "gl", "Security"])
    m = re.search(r"maxSize:\s*(\d+)", _decode(r.stdout))
    return int(m.group(1)) if m else None


def status():
    out = {"admin": winapi.is_admin(), "conexoes": None, "processos": None,
           "linha_comando": False, "log_mb": None, "erro": None}
    try:
        q = winapi.audit_query([GUID_CONEXOES, GUID_PROCESSOS])
        c, p = q[GUID_CONEXOES], q[GUID_PROCESSOS]
        out["conexoes"] = {"sucesso": bool(c & 1), "falha": bool(c & 2)}
        out["processos"] = {"sucesso": bool(p & 1), "falha": bool(p & 2)}
    except OSError as e:
        out["erro"] = "Precisa de administrador pra ler a política de auditoria." if not out["admin"] else str(e)
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, REG_CMD) as k:
            out["linha_comando"] = winreg.QueryValueEx(k, VAL_CMD)[0] == 1
    except OSError:
        pass
    try:
        mx = _log_max()
        out["log_mb"] = round(mx / 1048576) if mx else None
    except (OSError, subprocess.SubprocessError):
        pass
    return out


def _auditpol(guid, success, failure):
    r = _run(["auditpol", "/set", f"/subcategory:{guid}",
              f"/success:{'enable' if success else 'disable'}",
              f"/failure:{'enable' if failure else 'disable'}"])
    if r.returncode:
        raise RuntimeError(_decode(r.stderr or r.stdout).strip() or "auditpol falhou")


def enable():
    _auditpol(GUID_CONEXOES, True, True)
    _auditpol(GUID_PROCESSOS, True, False)
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, REG_CMD, 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, VAL_CMD, 0, winreg.REG_DWORD, 1)
    mx = _log_max()
    if mx is not None and mx < LOG_MIN:
        _run(["wevtutil", "sl", "Security", f"/ms:{LOG_MIN}"])


def disable():
    _auditpol(GUID_CONEXOES, False, False)
    _auditpol(GUID_PROCESSOS, False, False)


# ------------------------------------------------------------------ análise

_TIME_RE = re.compile(r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d+))?")


def _ts(s):
    m = _TIME_RE.match(s or "")
    if not m:
        return 0.0
    y, mo, d, h, mi, se, frac = m.groups()
    base = datetime(int(y), int(mo), int(d), int(h), int(mi), int(se), tzinfo=timezone.utc).timestamp()
    return base + (float("0." + frac) if frac else 0.0)


def _hex(v):
    try:
        return int(v, 16) if str(v).lower().startswith("0x") else int(v)
    except (TypeError, ValueError):
        return 0


def _base(path):
    return norm(path).split("\\")[-1] if path else ""


def read_events(minutes, limit=40000):
    ms = int(max(1, minutes) * 60000)
    q = (f"*[System[(EventID=4688 or EventID=5156 or EventID=5157) and "
         f"TimeCreated[timediff(@SystemTime) <= {ms}]]]")
    r = _run(["wevtutil", "qe", "Security", f"/q:{q}", "/f:xml", "/e:Events", "/rd:true", f"/c:{limit}"],
             timeout=240)
    if r.returncode:
        raise RuntimeError(_decode(r.stderr).strip() or "Não deu pra ler o log de Segurança (precisa de admin).")
    root = ET.fromstring(_decode(r.stdout))
    evs = []
    for e in root.iter(NS + "Event"):
        sysn = e.find(NS + "System")
        if sysn is None:
            continue
        eid = int(sysn.findtext(NS + "EventID") or 0)
        tc = sysn.find(NS + "TimeCreated")
        t = _ts(tc.get("SystemTime") if tc is not None else "")
        ed = e.find(NS + "EventData")
        d = {x.get("Name"): (x.text or "") for x in ed} if ed is not None else {}
        evs.append((t, eid, d))
    evs.reverse()  # mais antigo primeiro
    return evs, len(evs) >= limit


def analyze(minutes, watched, monitor=None):
    evs, truncado = read_events(minutes)
    dmap = winapi.device_map()
    wt = [(w["nome"], [norm(a) for a in w["alvos"] if a]) for w in watched]

    def watch_of(path):
        n = norm(path)
        if not n:
            return None
        for nome, alvos in wt:
            if any(under(n, a) for a in alvos):
                return nome
        return None

    creations = {}
    n4688 = 0
    for t, eid, d in evs:
        if eid == 4688:
            n4688 += 1
            rec = {"t": t, "pid": _hex(d.get("NewProcessId")), "ppid": _hex(d.get("ProcessId")),
                   "caminho": d.get("NewProcessName", ""), "pai": d.get("ParentProcessName", ""),
                   "cmd": d.get("CommandLine", "")}
            creations.setdefault(rec["pid"], []).append(rec)

    def lookup(pid, t, hint=None):
        best = None
        for r in creations.get(pid, ()):
            if r["t"] <= t + 0.5:
                best = r
            else:
                break
        if best and hint and _base(best["caminho"]) != _base(hint):
            return None
        return best

    memo = {}

    def chain(pid, t, hint=None):
        cur = lookup(pid, t, hint)
        mk = (pid, cur["t"] if cur else None, _base(hint))
        if mk in memo:
            return memo[mk]
        out = []
        if cur is None:
            live = monitor.chain_for_pid(pid, hint) if monitor else None
            res = live or [{"pid": pid, "caminho": hint, "parcial": True}]
            memo[mk] = res
            return res
        guard = 0
        while cur is not None and guard < 15:
            out.append({"pid": cur["pid"], "caminho": cur["caminho"], "cmd": cur["cmd"]})
            nxt = lookup(cur["ppid"], cur["t"])
            if nxt is None:
                live = monitor.chain_for_pid(cur["ppid"], cur["pai"]) if monitor else None
                if live:
                    out.extend(reversed(live))
                else:
                    out.append({"pid": cur["ppid"], "caminho": cur["pai"], "parcial": True})
                break
            cur, guard = nxt, guard + 1
        out.reverse()
        memo[mk] = out
        return out

    def watched_ancestor(ch):
        for c in ch[:-1]:
            w = watch_of(c.get("caminho"))
            if w:
                return w
        return None

    derivadas, ferramentas, bloqueadas, diretas, filhos = {}, {}, {}, {}, []
    for t, eid, d in evs:
        if eid == 4688:
            if not wt:
                continue
            pid, path = _hex(d.get("NewProcessId")), d.get("NewProcessName", "")
            if watch_of(path) or _base(path) == "conhost.exe":
                continue
            ch = chain(pid, t, path)
            w = watched_ancestor(ch)
            if w and len(filhos) < 400:
                filhos.append({"t": t, "vigia": w, "caminho": path, "cmd": d.get("CommandLine", ""),
                               "lolbin": _base(path) in LOLBINS, "cadeia": ch})
            continue
        app = winapi.device_to_dos(d.get("Application", ""), dmap)
        dest, dport = d.get("DestAddress", ""), d.get("DestPort", "")
        saida = d.get("Direction") == "%%14593"
        remoto = dest if saida else d.get("SourceAddress", "")
        rport = dport if saida else d.get("SourcePort", "")
        kind = ip_kind(remoto)
        if kind == "local":
            continue
        proto = {"6": "TCP", "17": "UDP", "1": "ICMP", "58": "ICMPv6"}.get(d.get("Protocol"), d.get("Protocol"))
        pid = _hex(d.get("ProcessID"))
        if eid == 5157:
            b = bloqueadas.setdefault(norm(app), {"caminho": app, "n": 0, "destinos": [], "ult": 0})
            b["n"] += 1
            b["ult"] = t
            dest_s = f"{remoto}:{rport}"
            if dest_s not in b["destinos"] and len(b["destinos"]) < 6:
                b["destinos"].append(dest_s)
            continue
        w_self = watch_of(app)
        if w_self:
            x = diretas.setdefault(norm(app), {"caminho": app, "vigia": w_self, "n": 0, "destinos": [], "ult": 0})
            x["n"] += 1
            x["ult"] = t
            dest_s = f"{remoto}:{rport}"
            if dest_s not in x["destinos"] and len(x["destinos"]) < 6:
                x["destinos"].append(dest_s)
            continue
        is_tool = _base(app) in LOLBINS
        if not wt and not is_tool:
            continue
        ch = chain(pid, t, app)
        w = watched_ancestor(ch) if wt else None
        key = (norm(app), remoto, rport)
        alvo = derivadas if w else (ferramentas if is_tool else None)
        if alvo is None:
            continue
        x = alvo.setdefault(key, {"caminho": app, "pid": pid, "remoto": remoto, "porta": rport, "proto": proto,
                                  "saida": saida, "tipo": kind, "vigia": w, "n": 0, "prim": t, "ult": t,
                                  "cadeia": ch})
        x["n"] += 1
        x["ult"] = t

    def srt(d):
        return sorted(d.values(), key=lambda x: -x["ult"])

    return {
        "minutos": minutes, "eventos": len(evs), "truncado": truncado, "tem_4688": n4688 > 0,
        "derivadas": srt(derivadas)[:300], "ferramentas": srt(ferramentas)[:200],
        "bloqueadas": srt(bloqueadas)[:200], "diretas": srt(diretas)[:100],
        "filhos": sorted(filhos, key=lambda x: -x["t"]),
    }


_BITS = r"""
Import-Module BitsTransfer
$jobs = $null
try { $jobs = Get-BitsTransfer -AllUsers -ErrorAction Stop } catch { $jobs = Get-BitsTransfer -ErrorAction SilentlyContinue }
$out = @($jobs | ForEach-Object {
  @{ nome = "$($_.DisplayName)"; dono = "$($_.OwnerAccount)"; estado = "$($_.JobState)";
     criado = $(if ($_.CreationTime) { $_.CreationTime.ToString('s') } else { '' });
     arquivos = @($_.FileList | Select-Object -First 5 | ForEach-Object { "$($_.RemoteName)" }) }
})
Out-Json $out
"""


def bits_jobs():
    return ps.as_list(ps.run(_BITS, timeout=60))
