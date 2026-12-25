"""Funções pequenas usadas em todo o app."""
import ctypes
import ipaddress
import os
import re
from ctypes import wintypes


def norm(path):
    """Normaliza um caminho pra comparar: expande %VARS%, resolve .., minúsculas."""
    if not path:
        return ""
    p = os.path.expandvars(str(path).strip().strip('"'))
    return os.path.normcase(os.path.normpath(p))


def norm_disco(path):
    """Como norm(), mas SEM expandir %VARIÁVEIS%: pra caminhos que vêm do disco (um nome de arquivo
    pode ter %...% no meio, e expandir faria o caminho parecer estar em outro lugar)."""
    if not path:
        return ""
    return os.path.normcase(os.path.normpath(str(path)))


def texto_curto(s, n=80):
    """Texto de fora (nome de driver, de arquivo...) pra mostrar numa janela do motor: sem quebras
    de linha nem caracteres de controle (não dá pra fingir linhas a mais) e com tamanho limitado."""
    s = re.sub(r"[\x00-\x1f\x7f\u2028\u2029\u202a-\u202e\u2066-\u2069]", " ", str(s or ""))
    return s if len(s) <= n else s[: n - 1] + "…"


def tamanho_txt(b):
    b = b or 0
    for lim, suf in ((1024 ** 3, "GB"), (1024 ** 2, "MB"), (1024, "KB")):
        if b >= lim:
            return f"{b / lim:.1f} {suf}".replace(".", ",")
    return f"{b} bytes"


def under(path_norm, folder_norm):
    """path_norm é igual a folder_norm ou está dentro dela (os dois já normalizados)."""
    if not path_norm or not folder_norm:
        return False
    return path_norm == folder_norm or path_norm.startswith(folder_norm.rstrip("\\") + "\\")


# ------------------------------------------------------------------ pastas do sistema
# Vêm da API do Windows, nunca de variáveis de ambiente: o motor roda como administrador,
# e qualquer programa do usuário pode criar um %SystemRoot% ou %windir% falso em
# HKCU\Environment (é assim que funcionam vários "bypass" do UAC).

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.GetSystemWindowsDirectoryW.argtypes = [wintypes.LPWSTR, wintypes.UINT]
_k32.GetSystemWindowsDirectoryW.restype = wintypes.UINT
_k32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
_k32.GetDriveTypeW.restype = wintypes.UINT


def _pasta_windows():
    buf = ctypes.create_unicode_buffer(300)
    n = _k32.GetSystemWindowsDirectoryW(buf, 300)
    return buf.value if 0 < n < 300 else r"C:\Windows"


PASTA_WINDOWS = _pasta_windows()                               # C:\Windows
SYSTEM32 = os.path.join(PASTA_WINDOWS, "System32")
UNIDADE_SISTEMA = os.path.splitdrive(PASTA_WINDOWS)[0] or "C:"  # C:
PROGRAM_DATA = UNIDADE_SISTEMA + "\\ProgramData"
PROGRAM_FILES = UNIDADE_SISTEMA + "\\Program Files"
PROGRAM_FILES_X86 = UNIDADE_SISTEMA + "\\Program Files (x86)"
WINDIR = norm(PASTA_WINDOWS)


def exe_sistema(*partes):
    """Caminho completo de um programa do Windows (ex.: exe_sistema('auditpol.exe')).
    Nunca chame programas só pelo nome: o Windows procuraria primeiro na pasta atual."""
    return os.path.join(SYSTEM32, *partes)


POWERSHELL = exe_sistema("WindowsPowerShell", "v1.0", "powershell.exe")
MODULOS_PS = exe_sistema("WindowsPowerShell", "v1.0", "Modules")

# Variáveis que o usuário não controla de forma perigosa (só apontam pras pastas dele).
_ENV_DO_USUARIO = ("USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "USERNAME",
                   "USERDOMAIN", "COMPUTERNAME", "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER",
                   "PROCESSOR_LEVEL", "PROCESSOR_REVISION", "NUMBER_OF_PROCESSORS")


def env_seguro(admin=None):
    """Ambiente limpo pros programas que o motor executa.

    Começa do zero em vez de herdar o do motor: o ambiente de um processo elevado vem do
    registro do usuário, e variáveis como COR_PROFILER/COR_PROFILER_PATH (carregam uma DLL
    em todo programa .NET, inclusive o PowerShell), PSModulePath (módulos falsos do
    PowerShell) ou PATH/ComSpec apontando pra pastas do usuário virariam execução de código
    como administrador."""
    if admin is None:
        admin = sou_admin()
    temp = os.path.join(PASTA_WINDOWS, "Temp") if admin else os.environ.get("TEMP", os.path.join(PASTA_WINDOWS, "Temp"))
    env = {k: os.environ[k] for k in _ENV_DO_USUARIO if k in os.environ}
    env.update({
        "SystemRoot": PASTA_WINDOWS, "windir": PASTA_WINDOWS, "SystemDrive": UNIDADE_SISTEMA,
        "PATH": ";".join([SYSTEM32, PASTA_WINDOWS, exe_sistema("Wbem"), exe_sistema("WindowsPowerShell", "v1.0")]),
        "PATHEXT": ".COM;.EXE",
        "ComSpec": exe_sistema("cmd.exe"),
        "PSModulePath": MODULOS_PS,
        "TEMP": temp, "TMP": temp,
        "ProgramData": PROGRAM_DATA, "ALLUSERSPROFILE": PROGRAM_DATA,
        "ProgramFiles": PROGRAM_FILES, "ProgramW6432": PROGRAM_FILES, "ProgramFiles(x86)": PROGRAM_FILES_X86,
        "CommonProgramFiles": PROGRAM_FILES + "\\Common Files",
        "OS": "Windows_NT",
    })
    return env


def sou_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


_LOCAL = re.compile(r"^[A-Za-z]:\\")
DRIVE_REMOTE = 4


def caminho_local(p):
    """Caminho absoluto num disco deste PC (C:\\...), já normalizado; senão None.

    Recusa caminhos de rede (\\\\servidor\\pasta e unidades mapeadas): o motor elevado
    tocar num caminho de rede faz o Windows se autenticar naquele servidor."""
    # Caractere de controle (quebra de linha, tab...) não existe em caminho do Windows: recusar
    # impede que um "caminho" finja linhas a mais nas janelas de confirmação do motor.
    if not isinstance(p, str) or len(p) > 1000 or re.search(r"[\x00-\x1f\x7f]", p):
        return None
    p = os.path.expandvars(p.strip().strip('"'))
    if not _LOCAL.match(p):
        return None
    if _k32.GetDriveTypeW(p[:3]) == DRIVE_REMOTE:
        return None
    return os.path.normpath(p)

# Programas do próprio Windows que costumam ser usados pra "esconder" um acesso
# à rede atrás de um nome confiável (os famosos LOLBins).
LOLBINS = {
    "powershell.exe", "pwsh.exe", "powershell_ise.exe", "cmd.exe", "curl.exe",
    "wget.exe", "bitsadmin.exe", "certutil.exe", "mshta.exe", "rundll32.exe",
    "regsvr32.exe", "wscript.exe", "cscript.exe", "msiexec.exe", "wmic.exe",
    "schtasks.exe", "hh.exe", "ftp.exe", "tftp.exe", "finger.exe", "msbuild.exe",
    "installutil.exe", "regasm.exe", "regsvcs.exe", "cmstp.exe", "odbcconf.exe",
    "forfiles.exe", "scriptrunner.exe", "msxsl.exe", "ieexec.exe", "presentationhost.exe",
    "esentutl.exe", "expand.exe", "replace.exe", "xwizard.exe", "mavinject.exe",
}

BROWSERS = {
    "chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "opera.exe",
    "brave.exe", "vivaldi.exe", "launcher.exe",
}

# Filhos que todo programa de console cria e que não valem alerta.
QUIET_CHILDREN = {"conhost.exe", "werfault.exe", "wermgr.exe", "openconsole.exe"}


def ip_kind(ip):
    """'local' (loopback/sem destino), 'lan' (rede privada) ou 'internet'."""
    if not ip:
        return "local"
    try:
        a = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return "desconhecido"
    mapped = getattr(a, "ipv4_mapped", None)
    if mapped:
        a = mapped
    if a.is_unspecified or a.is_loopback:
        return "local"
    if a.is_private or a.is_link_local or a.is_multicast or a.is_reserved:
        return "lan"
    return "internet"
