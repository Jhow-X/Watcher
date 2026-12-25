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


# ---------------------------------------------------------------- rede: ping, rota e DNS

class _IP_OPTION_INFORMATION(ctypes.Structure):
    _fields_ = [("Ttl", ctypes.c_ubyte), ("Tos", ctypes.c_ubyte), ("Flags", ctypes.c_ubyte),
                ("OptionsSize", ctypes.c_ubyte), ("OptionsData", ctypes.c_void_p)]


class _ICMP_ECHO_REPLY(ctypes.Structure):
    _fields_ = [("Address", wintypes.ULONG), ("Status", wintypes.ULONG), ("RoundTripTime", wintypes.ULONG),
                ("DataSize", wintypes.USHORT), ("Reserved", wintypes.USHORT), ("Data", ctypes.c_void_p),
                ("Options", _IP_OPTION_INFORMATION)]


class _MIB_IPFORWARDROW(ctypes.Structure):
    _fields_ = [(n, wintypes.DWORD) for n in (
        "dwForwardDest", "dwForwardMask", "dwForwardPolicy", "dwForwardNextHop", "dwForwardIfIndex",
        "dwForwardType", "dwForwardProto", "dwForwardAge", "dwForwardNextHopAS", "dwForwardMetric1",
        "dwForwardMetric2", "dwForwardMetric3", "dwForwardMetric4", "dwForwardMetric5")]


iphlpapi.IcmpCreateFile.restype = wintypes.HANDLE
iphlpapi.IcmpCloseHandle.argtypes = [wintypes.HANDLE]
iphlpapi.IcmpCloseHandle.restype = wintypes.BOOL
iphlpapi.IcmpSendEcho.argtypes = [wintypes.HANDLE, wintypes.ULONG, ctypes.c_void_p, wintypes.WORD,
                                  ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD]
iphlpapi.IcmpSendEcho.restype = wintypes.DWORD
iphlpapi.GetBestRoute.argtypes = [wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(_MIB_IPFORWARDROW)]
iphlpapi.GetBestRoute.restype = wintypes.DWORD


def ping(ip, timeout_ms=1000):
    """Tempo de resposta em ms (0 = menos de 1 ms) ou None se não respondeu. Não precisa de admin."""
    try:
        destino = struct.unpack("<I", socket.inet_aton(ip))[0]
    except OSError:
        return None
    h = iphlpapi.IcmpCreateFile()
    if not h or h == INVALID_HANDLE_VALUE:
        return None
    try:
        dados = b"abcdefghijklmnopqrstuvwabcdefghi"  # o mesmo conteúdo do ping do Windows
        tam = ctypes.sizeof(_ICMP_ECHO_REPLY) + len(dados) + 8
        buf = ctypes.create_string_buffer(tam)
        n = iphlpapi.IcmpSendEcho(h, destino, dados, len(dados), None, buf, tam, int(timeout_ms))
        if not n:
            return None
        r = _ICMP_ECHO_REPLY.from_buffer(buf)
        return int(r.RoundTripTime) if r.Status == 0 else None
    finally:
        iphlpapi.IcmpCloseHandle(h)


def gateway(destino="1.1.1.1"):
    """(ip do roteador ou '' se o destino está na própria rede, código de erro). Erro != 0: sem rota."""
    row = _MIB_IPFORWARDROW()
    d = struct.unpack("<I", socket.inet_aton(destino))[0]
    rc = iphlpapi.GetBestRoute(d, 0, ctypes.byref(row))
    if rc:
        return None, rc
    nh = row.dwForwardNextHop
    return (socket.inet_ntoa(struct.pack("<I", nh)) if nh else ""), 0


dnsapi = ctypes.WinDLL("dnsapi", use_last_error=True)
dnsapi.DnsQuery_W.argtypes = [wintypes.LPCWSTR, wintypes.WORD, wintypes.DWORD, ctypes.c_void_p,
                              ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
dnsapi.DnsQuery_W.restype = ctypes.c_long
dnsapi.DnsRecordListFree.argtypes = [ctypes.c_void_p, ctypes.c_int]
dnsapi.DnsRecordListFree.restype = None


def dns_ok(nome="www.microsoft.com"):
    """O servidor de DNS respondeu (sem usar o cache do Windows)? Devolve o código do Windows (0 = ok)."""
    res = ctypes.c_void_p()
    st = dnsapi.DnsQuery_W(nome, 1, 0x8 | 0x40, None, ctypes.byref(res), None)  # A, sem cache, sem hosts
    if res.value:
        dnsapi.DnsRecordListFree(res, 1)
    return st & 0xFFFFFFFF


# ---------------------------------------------------------------- usuário e discos

class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]


advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                         ctypes.POINTER(wintypes.DWORD)]
advapi32.GetTokenInformation.restype = wintypes.BOOL
advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
kernel32.LocalFree.argtypes = [ctypes.c_void_p]
kernel32.LocalFree.restype = ctypes.c_void_p


def sid_usuario():
    """SID (texto) do usuário dono deste processo."""
    tok = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x8, ctypes.byref(tok)):  # TOKEN_QUERY
        return None
    try:
        n = wintypes.DWORD(0)
        advapi32.GetTokenInformation(tok, 1, None, 0, ctypes.byref(n))  # TokenUser
        buf = ctypes.create_string_buffer(n.value or 256)
        if not advapi32.GetTokenInformation(tok, 1, buf, len(buf), ctypes.byref(n)):
            return None
        sa = _SID_AND_ATTRIBUTES.from_buffer(buf)
        txt = ctypes.c_void_p()
        if not advapi32.ConvertSidToStringSidW(sa.Sid, ctypes.byref(txt)):
            return None
        try:
            return ctypes.wstring_at(txt.value)
        finally:
            kernel32.LocalFree(txt)
    finally:
        kernel32.CloseHandle(tok)


kernel32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
kernel32.GetDriveTypeW.restype = wintypes.UINT
kernel32.GetOEMCP.restype = wintypes.UINT


def unidades_fixas():
    """Letras dos discos internos deste PC (C:, D:...), sem pendrive, rede ou CD."""
    return [f"{l}:" for l in "CDEFGHIJKLMNOPQRSTUVWXYZ" if kernel32.GetDriveTypeW(f"{l}:\\") == 3]


kernel32.GetDiskFreeSpaceExW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_ulonglong),
                                         ctypes.POINTER(ctypes.c_ulonglong), ctypes.POINTER(ctypes.c_ulonglong)]
kernel32.GetDiskFreeSpaceExW.restype = wintypes.BOOL


def espaco_disco(unidade):
    """(total, livre) em bytes de um disco, ou None. Sem PowerShell: é instantâneo."""
    livre, total, _livre_todos = ctypes.c_ulonglong(), ctypes.c_ulonglong(), ctypes.c_ulonglong()
    if not kernel32.GetDiskFreeSpaceExW(unidade.rstrip("\\") + "\\", ctypes.byref(livre), ctypes.byref(total),
                                        ctypes.byref(_livre_todos)):
        return None
    return total.value, _livre_todos.value


kernel32.GetFirmwareType.argtypes = [ctypes.POINTER(wintypes.DWORD)]
kernel32.GetFirmwareType.restype = wintypes.BOOL


def tipo_firmware():
    """'UEFI', 'BIOS' (legado) ou None."""
    t = wintypes.DWORD()
    if not kernel32.GetFirmwareType(ctypes.byref(t)):
        return None
    return {1: "BIOS", 2: "UEFI"}.get(t.value)


def codepage_oem():
    return f"cp{kernel32.GetOEMCP()}"


# A Lixeira NÃO é esvaziada pelas funções do Explorer (SHEmptyRecycleBin/SHQueryRecycleBin): elas
# carregam extensões do Explorer, que qualquer programa do usuário pode registrar (HKCU), e isso
# rodaria código dele dentro do motor de administrador. Veja armazenamento._lixeiras.


# ---------------------------------------------------------------- apagar arquivos com segurança
# O motor roda como administrador. Apagar o conteúdo de uma pasta que um programa comum consegue
# mexer (como as pastas temporárias) é perigoso: o programa pode trocar uma subpasta por uma
# junção apontando pra C:\Windows e o motor apagaria arquivos do sistema. Por isso cada item é
# aberto sem seguir junções/links, e só é apagado se o caminho real dele (perguntado ao Windows
# pelo próprio identificador aberto) continua dentro da pasta que se quer limpar.

GENERIC_DELETE, FILE_READ_ATTRIBUTES, SYNCHRONIZE = 0x10000, 0x80, 0x100000
OPEN_EXISTING = 3
FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT = 0x02000000, 0x00200000
ATTR_DIR, ATTR_REPARSE = 0x10, 0x400


class _BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
    _fields_ = [("dwFileAttributes", wintypes.DWORD), ("ftCreationTime", wintypes.FILETIME),
                ("ftLastAccessTime", wintypes.FILETIME), ("ftLastWriteTime", wintypes.FILETIME),
                ("dwVolumeSerialNumber", wintypes.DWORD), ("nFileSizeHigh", wintypes.DWORD),
                ("nFileSizeLow", wintypes.DWORD), ("nNumberOfLinks", wintypes.DWORD),
                ("nFileIndexHigh", wintypes.DWORD), ("nFileIndexLow", wintypes.DWORD)]


kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                 wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
kernel32.CreateFileW.restype = wintypes.HANDLE
kernel32.GetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.POINTER(_BY_HANDLE_FILE_INFORMATION)]
kernel32.GetFileInformationByHandle.restype = wintypes.BOOL
kernel32.GetFinalPathNameByHandleW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
kernel32.GetFinalPathNameByHandleW.restype = wintypes.DWORD
kernel32.SetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
kernel32.SetFileInformationByHandle.restype = wintypes.BOOL


def _ft(ft):
    return filetime_to_unix((ft.dwHighDateTime << 32) | ft.dwLowDateTime) or 0


class Item:
    """Um arquivo ou pasta aberto sem seguir junções. Use com `with`."""

    def __init__(self, caminho):
        self.h = kernel32.CreateFileW("\\\\?\\" + caminho, GENERIC_DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                      0x7, None, OPEN_EXISTING,
                                      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, None)
        if not self.h or self.h == INVALID_HANDLE_VALUE:
            self.h = None
            raise ctypes.WinError(ctypes.get_last_error())
        info = _BY_HANDLE_FILE_INFORMATION()
        if not kernel32.GetFileInformationByHandle(self.h, ctypes.byref(info)):
            self.fechar()
            raise ctypes.WinError(ctypes.get_last_error())
        self.atributos = info.dwFileAttributes
        self.tamanho = (info.nFileSizeHigh << 32) | info.nFileSizeLow
        self.modificado = max(_ft(info.ftLastWriteTime), _ft(info.ftCreationTime))

    @property
    def pasta(self):
        return bool(self.atributos & ATTR_DIR)

    @property
    def atalho(self):
        return bool(self.atributos & ATTR_REPARSE)

    def caminho_real(self):
        buf = ctypes.create_unicode_buffer(1100)
        n = kernel32.GetFinalPathNameByHandleW(self.h, buf, 1100, 0)
        if not n or n >= 1100:
            return None
        p = buf.value
        if p.startswith("\\\\?\\UNC\\"):
            return None
        return p[4:] if p.startswith("\\\\?\\") else p

    def apagar(self):
        """Marca pra apagar (some quando o último identificador fechar). Pasta só se estiver vazia."""
        flags = ctypes.c_ulong(0x1 | 0x2 | 0x10)  # apagar, semântica POSIX, ignorar "somente leitura"
        if kernel32.SetFileInformationByHandle(self.h, 21, ctypes.byref(flags), 4):  # FileDispositionInfoEx
            return True
        sim = ctypes.c_ubyte(1)
        return bool(kernel32.SetFileInformationByHandle(self.h, 4, ctypes.byref(sim), 1))  # FileDispositionInfo

    def fechar(self):
        if self.h:
            kernel32.CloseHandle(self.h)
            self.h = None

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.fechar()
