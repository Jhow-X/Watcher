"""Acesso direto à API do Windows via ctypes (sem instalar nada).

- processos (Toolhelp) com PID do pai, caminho do .exe, hora de início e linha de comando
- tabelas TCP/UDP com o PID dono de cada conexão (iphlpapi)
- serviços que rodam dentro de cada PID (svchost etc.)
- conversão de caminhos "\\Device\\HarddiskVolumeN\\..." para "C:\\..."
- consulta da política de auditoria e elevação (UAC)
"""
import ctypes
import socket
import struct
import uuid
from ctypes import wintypes

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
shell32 = ctypes.WinDLL("shell32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")

INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value

# ---------------------------------------------------------------- processos

TH32CS_SNAPPROCESS = 0x00000002
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", ctypes.c_wchar * 260),
    ]


class UNICODE_STRING(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.USHORT),
        ("MaximumLength", wintypes.USHORT),
        ("Buffer", ctypes.c_void_p),
    ]


kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32FirstW.restype = wintypes.BOOL
kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32NextW.restype = wintypes.BOOL
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.QueryFullProcessImageNameW.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
kernel32.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
kernel32.GetProcessTimes.restype = wintypes.BOOL
kernel32.QueryDosDeviceW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
kernel32.QueryDosDeviceW.restype = wintypes.DWORD
kernel32.GetCurrentProcess.restype = wintypes.HANDLE
ntdll.NtQueryInformationProcess.argtypes = [
    wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.ULONG, ctypes.POINTER(wintypes.ULONG)]
ntdll.NtQueryInformationProcess.restype = ctypes.c_long

EPOCH_DIFF = 116444736000000000  # 1601 -> 1970 em unidades de 100ns


def filetime_to_unix(v):
    return (v - EPOCH_DIFF) / 1e7 if v else None


def list_processes():
    """Lista (pid, pid_do_pai, nome_do_exe) de todos os processos."""
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == INVALID_HANDLE_VALUE:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        e = PROCESSENTRY32W()
        e.dwSize = ctypes.sizeof(e)
        out = []
        ok = kernel32.Process32FirstW(snap, ctypes.byref(e))
        while ok:
            out.append((e.th32ProcessID, e.th32ParentProcessID, e.szExeFile))
            ok = kernel32.Process32NextW(snap, ctypes.byref(e))
        return out
    finally:
        kernel32.CloseHandle(snap)


def _cmdline(h):
    size = 4096
    for _ in range(3):
        buf = ctypes.create_string_buffer(size)
        ret = wintypes.ULONG(0)
        st = ntdll.NtQueryInformationProcess(h, 60, buf, size, ctypes.byref(ret))  # ProcessCommandLineInformation
        st &= 0xFFFFFFFF
        if st == 0:
            us = UNICODE_STRING.from_buffer(buf)
            if not us.Buffer or not us.Length:
                return ""
            return ctypes.wstring_at(us.Buffer, us.Length // 2)
        if st in (0xC0000004, 0x80000005, 0xC0000023) and ret.value > size:
            size = ret.value + 64
            continue
        return None
    return None


def process_info(pid):
    """(caminho, hora_de_criação_filetime, linha_de_comando) — None no que não der pra ler."""
    if pid in (0, 4):
        return None, None, None
    h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return None, None, None
    try:
        path = None
        buf = ctypes.create_unicode_buffer(1024)
        n = wintypes.DWORD(1024)
        if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)):
            path = buf.value
        c, e, k, u = (wintypes.FILETIME() for _ in range(4))
        ct = None
        if kernel32.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(e), ctypes.byref(k), ctypes.byref(u)):
            ct = (c.dwHighDateTime << 32) | c.dwLowDateTime
        try:
            cmd = _cmdline(h)
        except OSError:
            cmd = None
        return path, ct, cmd
    finally:
        kernel32.CloseHandle(h)


# ---------------------------------------------------------------- conexões

iphlpapi.GetExtendedTcpTable.argtypes = [
    ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), wintypes.BOOL, wintypes.ULONG, ctypes.c_int, wintypes.ULONG]
iphlpapi.GetExtendedTcpTable.restype = wintypes.DWORD
iphlpapi.GetExtendedUdpTable.argtypes = iphlpapi.GetExtendedTcpTable.argtypes
iphlpapi.GetExtendedUdpTable.restype = wintypes.DWORD

AF_INET, AF_INET6 = 2, 23
TCP_TABLE_OWNER_PID_ALL = 5
UDP_TABLE_OWNER_PID = 1

TCP_STATES = {
    1: "CLOSED", 2: "LISTEN", 3: "SYN_SENT", 4: "SYN_RCVD", 5: "ESTABLISHED",
    6: "FIN_WAIT1", 7: "FIN_WAIT2", 8: "CLOSE_WAIT", 9: "CLOSING", 10: "LAST_ACK",
    11: "TIME_WAIT", 12: "DELETE_TCB",
}


def _table(fn, af, cls):
    size = wintypes.DWORD(0)
    fn(None, ctypes.byref(size), False, af, cls, 0)
    for _ in range(6):
        buf = ctypes.create_string_buffer(size.value + 4096)
        size = wintypes.DWORD(len(buf))
        rc = fn(buf, ctypes.byref(size), False, af, cls, 0)
        if rc == 0:
            return buf.raw
        if rc != 122:  # ERROR_INSUFFICIENT_BUFFER
            return b""
    return b""


def _port(v):
    return ((v & 0xFF) << 8) | ((v >> 8) & 0xFF)


def connections():
    """Lista de (proto, ip_local, porta_local, ip_remoto, porta_remota, estado, pid)."""
    out = []
    raw = _table(iphlpapi.GetExtendedTcpTable, AF_INET, TCP_TABLE_OWNER_PID_ALL)
    if raw:
        n = struct.unpack_from("<I", raw, 0)[0]
        for i in range(n):
            st, la, lp, ra, rp, pid = struct.unpack_from("<I4sI4sII", raw, 4 + i * 24)
            out.append(("TCP", socket.inet_ntoa(la), _port(lp), socket.inet_ntoa(ra), _port(rp),
                        TCP_STATES.get(st, str(st)), pid))
    raw = _table(iphlpapi.GetExtendedTcpTable, AF_INET6, TCP_TABLE_OWNER_PID_ALL)
    if raw:
        n = struct.unpack_from("<I", raw, 0)[0]
        for i in range(n):
            la, _ls, lp, ra, _rs, rp, st, pid = struct.unpack_from("<16sII16sIIII", raw, 4 + i * 56)
            out.append(("TCP", socket.inet_ntop(socket.AF_INET6, la), _port(lp),
                        socket.inet_ntop(socket.AF_INET6, ra), _port(rp), TCP_STATES.get(st, str(st)), pid))
    raw = _table(iphlpapi.GetExtendedUdpTable, AF_INET, UDP_TABLE_OWNER_PID)
    if raw:
        n = struct.unpack_from("<I", raw, 0)[0]
        for i in range(n):
            la, lp, pid = struct.unpack_from("<4sII", raw, 4 + i * 12)
            out.append(("UDP", socket.inet_ntoa(la), _port(lp), None, None, "", pid))
    raw = _table(iphlpapi.GetExtendedUdpTable, AF_INET6, UDP_TABLE_OWNER_PID)
    if raw:
        n = struct.unpack_from("<I", raw, 0)[0]
        for i in range(n):
            la, _ls, lp, pid = struct.unpack_from("<16sIII", raw, 4 + i * 28)
            out.append(("UDP", socket.inet_ntop(socket.AF_INET6, la), _port(lp), None, None, "", pid))
    return out


# ---------------------------------------------------------------- serviços

class SERVICE_STATUS_PROCESS(ctypes.Structure):
    _fields_ = [(n, wintypes.DWORD) for n in (
        "dwServiceType", "dwCurrentState", "dwControlsAccepted", "dwWin32ExitCode",
        "dwServiceSpecificExitCode", "dwCheckPoint", "dwWaitHint", "dwProcessId", "dwServiceFlags")]


class ENUM_SERVICE_STATUS_PROCESSW(ctypes.Structure):
    _fields_ = [
        ("lpServiceName", wintypes.LPWSTR),
        ("lpDisplayName", wintypes.LPWSTR),
        ("ServiceStatusProcess", SERVICE_STATUS_PROCESS),
    ]


advapi32.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
advapi32.OpenSCManagerW.restype = wintypes.HANDLE
advapi32.EnumServicesStatusExW.argtypes = [
    wintypes.HANDLE, ctypes.c_int, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
    wintypes.LPCWSTR]
advapi32.EnumServicesStatusExW.restype = wintypes.BOOL
advapi32.CloseServiceHandle.argtypes = [wintypes.HANDLE]
advapi32.CloseServiceHandle.restype = wintypes.BOOL


def services_by_pid():
    """{pid: [nomes dos serviços rodando nesse processo]}"""
    res = {}
    h = advapi32.OpenSCManagerW(None, None, 0x0004)  # SC_MANAGER_ENUMERATE_SERVICE
    if not h:
        return res
    try:
        resume = wintypes.DWORD(0)
        size = 64 * 1024
        for _ in range(20):
            buf = ctypes.create_string_buffer(size)
            needed, count = wintypes.DWORD(0), wintypes.DWORD(0)
            ok = advapi32.EnumServicesStatusExW(h, 0, 0x30, 1, buf, size, ctypes.byref(needed),
                                                ctypes.byref(count), ctypes.byref(resume), None)
            err = ctypes.get_last_error()
            arr = ctypes.cast(buf, ctypes.POINTER(ENUM_SERVICE_STATUS_PROCESSW))
            for i in range(count.value):
                s = arr[i]
                pid = s.ServiceStatusProcess.dwProcessId
                if pid:
                    res.setdefault(pid, []).append(s.lpServiceName)
            if ok or err != 234:  # ERROR_MORE_DATA
                break
            if count.value == 0:
                size = max(size * 2, needed.value + 1024)
    finally:
        advapi32.CloseServiceHandle(h)
    return res


# ---------------------------------------------------------------- caminhos

def device_map():
    """{'\\device\\harddiskvolume3': 'C:', ...}"""
    m = {}
    for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        buf = ctypes.create_unicode_buffer(1024)
        if kernel32.QueryDosDeviceW(f"{letter}:", buf, 1024):
            m[buf.value.lower()] = f"{letter}:"
    return m


def device_to_dos(path, dmap):
    low = (path or "").lower()
    for dev, drive in dmap.items():
        if low.startswith(dev + "\\"):
            return drive + path[len(dev):]
    return path


# ---------------------------------------------------------------- admin / UAC

shell32.IsUserAnAdmin.restype = wintypes.BOOL
shell32.ShellExecuteW.argtypes = [
    wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_int]
shell32.ShellExecuteW.restype = wintypes.HINSTANCE


def is_admin():
    try:
        return bool(shell32.IsUserAnAdmin())
    except OSError:
        return False


kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
kernel32.WaitForSingleObject.restype = wintypes.DWORD


def wait_process(pid):
    """Espera o processo `pid` terminar (volta na hora se ele já não existe)."""
    h = kernel32.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
    if not h:
        return
    try:
        kernel32.WaitForSingleObject(h, 0xFFFFFFFF)
    finally:
        kernel32.CloseHandle(h)


_CTRL_HANDLERS = []


def ao_fechar_console(fn):
    """Chama fn() quando a janela de console é fechada (ou Ctrl+C), antes do processo morrer."""
    tipo = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)

    def h(_evento):
        try:
            fn()
        except Exception:
            pass
        return False

    cb = tipo(h)
    _CTRL_HANDLERS.append(cb)
    kernel32.SetConsoleCtrlHandler(cb, True)


# ---------------------------------------------------------------- confirmação protegida

user32 = ctypes.WinDLL("user32", use_last_error=True)
user32.MessageBoxW.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT]
user32.MessageBoxW.restype = ctypes.c_int
kernel32.SetConsoleTitleW.argtypes = [wintypes.LPCWSTR]

MB_YESNO, MB_ICONWARNING, MB_DEFBUTTON2 = 0x4, 0x30, 0x100
MB_SYSTEMMODAL, MB_SETFOREGROUND, MB_TOPMOST = 0x1000, 0x10000, 0x40000
IDYES = 6


def confirmar(titulo, texto):
    """Pergunta Sim/Não numa janela do próprio motor.

    Rodando como administrador, essa janela fica protegida pelo Windows (UIPI): programas
    comuns não conseguem clicar nela nem mandar teclas pra ela. Por isso as mudanças que
    enfraquecem a proteção passam por aqui: mesmo que um programa malicioso consiga falar
    com a API do Vigia, quem decide é você. O botão padrão é "Não"."""
    flags = MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_SYSTEMMODAL | MB_SETFOREGROUND | MB_TOPMOST
    return user32.MessageBoxW(None, texto, titulo, flags) == IDYES


def titulo_console(texto):
    kernel32.SetConsoleTitleW(texto)


def run_as_admin(exe, params, cwd, show=7):
    """Relança um programa pedindo elevação (UAC). show=7: minimizado sem foco."""
    r = shell32.ShellExecuteW(None, "runas", exe, params, cwd, show)
    return (r or 0) > 32


# ---------------------------------------------------------------- auditoria

class GUID(ctypes.Structure):
    _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                ("Data4", ctypes.c_ubyte * 8)]


class AUDIT_POLICY_INFORMATION(ctypes.Structure):
    _fields_ = [("AuditSubCategoryGuid", GUID), ("AuditingInformation", wintypes.ULONG),
                ("AuditCategoryGuid", GUID)]


class LUID(ctypes.Structure):
    _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]


class LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Luid", LUID), ("Attributes", wintypes.DWORD)]


class TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [("PrivilegeCount", wintypes.DWORD), ("Privileges", LUID_AND_ATTRIBUTES * 1)]


advapi32.AuditQuerySystemPolicy.argtypes = [
    ctypes.POINTER(GUID), wintypes.ULONG, ctypes.POINTER(ctypes.POINTER(AUDIT_POLICY_INFORMATION))]
advapi32.AuditQuerySystemPolicy.restype = wintypes.BOOLEAN
advapi32.AuditFree.argtypes = [ctypes.c_void_p]
advapi32.AuditFree.restype = None
advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
advapi32.OpenProcessToken.restype = wintypes.BOOL
advapi32.LookupPrivilegeValueW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(LUID)]
advapi32.LookupPrivilegeValueW.restype = wintypes.BOOL
advapi32.AdjustTokenPrivileges.argtypes = [
    wintypes.HANDLE, wintypes.BOOL, ctypes.POINTER(TOKEN_PRIVILEGES), wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p]
advapi32.AdjustTokenPrivileges.restype = wintypes.BOOL


def _enable_privilege(name):
    tok = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x20 | 0x8, ctypes.byref(tok)):
        return False
    try:
        luid = LUID()
        if not advapi32.LookupPrivilegeValueW(None, name, ctypes.byref(luid)):
            return False
        tp = TOKEN_PRIVILEGES()
        tp.PrivilegeCount = 1
        tp.Privileges[0].Luid = luid
        tp.Privileges[0].Attributes = 2  # SE_PRIVILEGE_ENABLED
        return bool(advapi32.AdjustTokenPrivileges(tok, False, ctypes.byref(tp), 0, None, None))
    finally:
        kernel32.CloseHandle(tok)


def audit_query(guids):
    """{guid: flags} — bit 1 = sucesso auditado, bit 2 = falha auditada. Precisa de admin."""
    _enable_privilege("SeSecurityPrivilege")
    arr = (GUID * len(guids))(*[GUID.from_buffer_copy(uuid.UUID(g).bytes_le) for g in guids])
    p = ctypes.POINTER(AUDIT_POLICY_INFORMATION)()
    if not advapi32.AuditQuerySystemPolicy(arr, len(guids), ctypes.byref(p)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return {g: p[i].AuditingInformation for i, g in enumerate(guids)}
    finally:
        advapi32.AuditFree(p)
