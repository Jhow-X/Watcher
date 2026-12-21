"""Scanner de apps instalados.

Fontes:
1. Registro "Programas e Recursos" (HKLM 64/32 bits e HKCU) — nome, editora, pasta.
2. Atalhos do Menu Iniciar e da Área de Trabalho — pega apps "portáteis" que não
   aparecem no registro.
3. Caminhos adicionados à mão.

Pra cada app, lista todos os .exe da pasta: o Firewall do Windows bloqueia por
executável, e muitos apps têm vários (atualizador, ajudantes, etc.).
"""
import hashlib
import os
import winreg
from concurrent.futures import ThreadPoolExecutor

from . import ps
from .util import WINDIR, caminho_local, norm, under

UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
SKIP_RELEASE = {"Update", "Hotfix", "Security Update", "ServicePack"}

_env = os.environ.get
# Pastas genéricas demais pra ser "a pasta de um app".
_BAD_ROOTS = {norm(p) for p in [
    _env("ProgramFiles", r"C:\Program Files"),
    _env("ProgramFiles(x86)", r"C:\Program Files (x86)"),
    _env("ProgramW6432", r"C:\Program Files"),
    _env("CommonProgramFiles", r"C:\Program Files\Common Files"),
    _env("CommonProgramFiles(x86)", r"C:\Program Files (x86)\Common Files"),
    _env("ProgramData", r"C:\ProgramData"),
    _env("LOCALAPPDATA", ""), _env("APPDATA", ""), _env("USERPROFILE", ""),
    os.path.join(_env("LOCALAPPDATA", ""), "Programs"),
    os.path.join(_env("LOCALAPPDATA", ""), "Microsoft"),
    os.path.join(_env("APPDATA", ""), "Microsoft"),
    os.path.join(_env("USERPROFILE", ""), "Desktop"),
    os.path.join(_env("USERPROFILE", ""), "Downloads"),
] if p}
_BAD_PARTS = ("\\package cache", "\\installer\\", "\\temp\\", "\\start menu\\", "\\windowsapps\\",
              "\\installshield installation information", "\\difx\\")
# Subpastas que não pertencem ao app em si (bibliotecas de jogos da Steam etc.).
_PRUNE_DIRS = {"steamapps"}
_UNINST_DIRS = {"uninstall", "uninst", "_uninst", "uninstaller", "unins", "uninstallers"}

_LNK = r"""
$sh = New-Object -ComObject WScript.Shell
$roots = @('CommonPrograms','Programs','CommonDesktopDirectory','DesktopDirectory') |
  ForEach-Object { [Environment]::GetFolderPath($_) } | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
$out = New-Object System.Collections.Generic.List[object]
foreach ($r in $roots) {
  Get-ChildItem -LiteralPath $r -Recurse -Filter *.lnk -ErrorAction SilentlyContinue | ForEach-Object {
    try {
      $t = $sh.CreateShortcut($_.FullName).TargetPath
      if ($t -and $t.ToLower().EndsWith('.exe')) { $out.Add(@{ n = $_.BaseName; t = $t }) }
    } catch {}
  }
}
Out-Json $out
"""


def app_id(key):
    return hashlib.sha1(key.encode("utf-8")).hexdigest()[:12]


def _read_values(k, names):
    v = {}
    for name in names:
        try:
            v[name] = winreg.QueryValueEx(k, name)[0]
        except OSError:
            pass
    return v


def _registry_entries():
    views = [
        (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY),
        (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY),
        (winreg.HKEY_CURRENT_USER, 0),
    ]
    names = ("DisplayName", "Publisher", "DisplayVersion", "InstallLocation", "DisplayIcon",
             "UninstallString", "SystemComponent", "ParentKeyName", "ReleaseType")
    out = []
    for hive, flag in views:
        try:
            root = winreg.OpenKey(hive, UNINSTALL, 0, winreg.KEY_READ | flag)
        except OSError:
            continue
        with root:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(root, sub, 0, winreg.KEY_READ | flag) as k:
                        v = _read_values(k, names)
                except OSError:
                    continue
                if not isinstance(v.get("DisplayName"), str) or not v["DisplayName"].strip():
                    continue
                if v.get("SystemComponent") == 1 or v.get("ParentKeyName") or v.get("ReleaseType") in SKIP_RELEASE:
                    continue
                out.append(v)
    return out


def _exe_of(cmd):
    """Extrai o caminho do .exe de algo como '"C:\\x\\a.exe",0' ou 'C:\\x\\u.exe /S'."""
    if not isinstance(cmd, str) or not cmd.strip():
        return None
    s = cmd.strip()
    if s.startswith('"'):
        end = s.find('"', 1)
        path = s[1:end] if end > 0 else s[1:]
    else:
        low = s.lower()
        i = low.find(".exe")
        path = s[:i + 4] if i >= 0 else s.split(",")[0]
    return os.path.expandvars(path.strip())


def _good_folder(folder):
    if not isinstance(folder, str) or not folder.strip():
        return None
    folder = caminho_local(folder)  # o registro do usuário pode apontar pra pastas de rede
    if not folder:
        return None
    for _ in range(2):
        k = norm(folder)
        if len(k) <= 3 or under(k, WINDIR) or k in _BAD_ROOTS:
            return None
        if any(part in k + "\\" for part in _BAD_PARTS):
            return None
        if os.path.basename(k) in _UNINST_DIRS:
            folder = os.path.dirname(folder)
            continue
        break
    if not os.path.isdir(folder):
        return None
    return folder


def list_exes(folder, max_exes=300, max_entries=30000, max_depth=7, skip=()):
    """Lista os .exe da pasta. `skip`: pastas (normalizadas) de outros apps aninhados."""
    out, seen, trunc = [], 0, False
    base = folder.rstrip("\\").count("\\")
    for root, dirs, files in os.walk(folder):
        if root.count("\\") - base >= max_depth:
            dirs[:] = []
        else:
            dirs[:] = [d for d in dirs if d.lower() not in _PRUNE_DIRS and norm(os.path.join(root, d)) not in skip]
        seen += len(files) + len(dirs)
        for f in files:
            if f.lower().endswith(".exe"):
                out.append(os.path.join(root, f))
                if len(out) >= max_exes:
                    trunc = True
                    break
        if trunc or seen > max_entries:
            trunc = True
            break
    out.sort(key=lambda p: (p.count("\\"), p.lower()))
    return out, trunc


def _new_app(nome, pasta, origem, editora="", versao="", icone=None):
    key = norm(pasta)
    return {"id": app_id(key), "nome": nome.strip(), "editora": (editora or "").strip(),
            "versao": str(versao or "").strip(), "pasta": pasta, "chave": key, "origem": origem,
            "exes": [], "truncado": False, "so_exe": False, "icone": icone}


_ICONE_RUIM = ("unins", "uninst", "update", "updater", "crash", "helper", "setup", "install", "report",
               "elevate", "service", "notification", "squirrel", "vc_redist")


def _escolher_icone(a):
    """Arquivo de onde tirar o ícone do app: o do registro (DisplayIcon) ou o .exe que mais parece o principal."""
    ic = caminho_local(a.get("icone"))
    if ic and os.path.isfile(ic) and ic.lower().endswith((".exe", ".ico")):
        return ic
    exes = a.get("exes") or []
    if not exes:
        return None
    alvo = "".join(ch for ch in a["nome"].lower() if ch.isalnum())

    def nota(p):
        b = os.path.splitext(os.path.basename(p))[0].lower()
        bb = "".join(ch for ch in b if ch.isalnum())
        ruim = any(w in b for w in _ICONE_RUIM)
        parecido = bool(bb) and (bb in alvo or alvo.startswith(bb) or (len(alvo) > 3 and alvo[:4] in bb))
        return (ruim, not parecido, p.count("\\"), len(b))

    return min(exes, key=nota)


def build_manual(m):
    p = m.get("caminho", "")
    if os.path.isfile(p) and p.lower().endswith(".exe"):
        a = _new_app(m.get("nome") or os.path.splitext(os.path.basename(p))[0], os.path.dirname(p), "manual")
        a["id"] = app_id(norm(p))
        a["chave"] = norm(p)
        a["so_exe"] = True
        a["exes"] = [p]
        return a
    if os.path.isdir(p):
        return _new_app(m.get("nome") or os.path.basename(p.rstrip("\\")) or p, p, "manual")
    return None


def fill_exes(app, skip=()):
    if app.get("so_exe"):
        app["exes"] = [p for p in app["exes"] if os.path.isfile(p)]
        return app
    nested = {k for k in skip if k != app["chave"] and under(k, app["chave"])}
    app["exes"], app["truncado"] = list_exes(app["pasta"], skip=nested)
    return app


def scan(manuais=()):
    apps = {}
    for v in _registry_entries():
        folder = None
        for cand in (v.get("InstallLocation"), _exe_of(v.get("DisplayIcon")), _exe_of(v.get("UninstallString"))):
            if cand and cand.lower().endswith((".exe", ".ico", ".dll")):
                cand = os.path.dirname(cand)
            folder = _good_folder(cand)
            if folder:
                break
        if not folder:
            continue
        key = norm(folder)
        if key in apps:
            continue
        ic = _exe_of(v.get("DisplayIcon"))
        apps[key] = _new_app(v["DisplayName"], folder, "registro", v.get("Publisher"), v.get("DisplayVersion"),
                             icone=ic if ic and os.path.isfile(ic) else None)

    try:
        lnks = ps.as_list(ps.run(_LNK, timeout=120))
    except Exception:
        lnks = []
    for l in lnks:
        t = l.get("t") or ""
        tk = norm(t)
        if not tk or under(tk, WINDIR) or not os.path.isfile(t):
            continue
        if any(under(tk, k) for k in apps):
            continue
        folder = _good_folder(os.path.dirname(t))
        if not folder or norm(folder) in apps:
            continue
        apps[norm(folder)] = _new_app(l.get("n") or os.path.basename(t), folder, "atalho", icone=t)

    for m in manuais:
        a = build_manual(m)
        if a:
            apps[a["chave"]] = a

    lst = list(apps.values())
    keys = {a["chave"] for a in lst if not a.get("so_exe")}
    with ThreadPoolExecutor(8) as ex:
        list(ex.map(lambda a: fill_exes(a, keys), lst))
    lst = [a for a in lst if a["exes"] or a["origem"] == "manual"]
    for a in lst:
        a["icone"] = _escolher_icone(a)
    lst.sort(key=lambda a: a["nome"].lower())
    return lst
