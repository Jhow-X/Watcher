"""Eventos do Windows em tempo real (ETW — Event Tracing for Windows).

Em vez de perguntar a cada segundo "quais processos existem?", o Vigia pede pro
próprio Windows avisar na hora em que:

- um processo nasce ou termina (provedor Microsoft-Windows-Kernel-Process).
  O evento traz o pai *declarado* e, no cabeçalho, o PID de quem *realmente*
  criou o processo. Quando os dois não batem, alguém falsificou o "pai";
- uma conexão TCP é feita ou aceita (Microsoft-Windows-Kernel-Network).

Quando nada acontece, não há trabalho nenhum. E não escapa processo rápido
demais, porque o aviso vem do kernel, não de uma "foto" tirada de tempos em tempos.

Precisa de administrador. Sem admin (ou se algo falhar), o monitor volta a
verificar a cada 1 segundo.
"""
import ctypes as C
import ipaddress
import struct
import threading
import time
import uuid
from collections import Counter

advapi = C.WinDLL("advapi32", use_last_error=True)
tdh = C.WinDLL("tdh")

NOME_SESSAO = "Vigia-Monitor"

KERNEL_PROCESS = "22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716"
KERNEL_NETWORK = "7DD42A49-5329-4832-8DFD-43D979153A88"
KW_PROCESS = 0x10
KW_IPV4, KW_IPV6 = 0x10, 0x20

EV_PROC_INICIO, EV_PROC_FIM = 1, 2
# id do evento -> (tipo, versão do IP). Só conexões; dados enviados/recebidos ficam de fora (volume alto).
EV_TCP = {12: ("conexao", 4), 15: ("aceita", 4), 28: ("conexao", 6), 31: ("aceita", 6)}

WNODE_FLAG_TRACED_GUID = 0x00020000
EVENT_TRACE_REAL_TIME_MODE = 0x00000100
EVENT_TRACE_CONTROL_QUERY = 0
EVENT_TRACE_CONTROL_STOP = 1
EVENT_CONTROL_CODE_DISABLE_PROVIDER = 0
EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1
PROCESS_TRACE_MODE_REAL_TIME = 0x00000100
PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000
EVENT_FILTER_TYPE_EVENT_ID = 0x80000200
TRACE_LEVEL_VERBOSE = 5
INVALID_PROCESSTRACE_HANDLE = 0xFFFFFFFFFFFFFFFF
ERROR_ACCESS_DENIED = 5
ERROR_WMI_INSTANCE_NOT_FOUND = 4201


# ---------------------------------------------------------------- estruturas (x64)

class GUID(C.Structure):
    _fields_ = [("Data1", C.c_uint32), ("Data2", C.c_uint16), ("Data3", C.c_uint16), ("Data4", C.c_ubyte * 8)]


def _guid(s):
    return GUID.from_buffer_copy(uuid.UUID(s).bytes_le)


class WNODE_HEADER(C.Structure):
    _fields_ = [("BufferSize", C.c_ulong), ("ProviderId", C.c_ulong), ("HistoricalContext", C.c_uint64),
                ("TimeStamp", C.c_int64), ("Guid", GUID), ("ClientContext", C.c_ulong), ("Flags", C.c_ulong)]


class EVENT_TRACE_PROPERTIES(C.Structure):
    _fields_ = [("Wnode", WNODE_HEADER), ("BufferSize", C.c_ulong), ("MinimumBuffers", C.c_ulong),
                ("MaximumBuffers", C.c_ulong), ("MaximumFileSize", C.c_ulong), ("LogFileMode", C.c_ulong),
                ("FlushTimer", C.c_ulong), ("EnableFlags", C.c_ulong), ("AgeLimit", C.c_long),
                ("NumberOfBuffers", C.c_ulong), ("FreeBuffers", C.c_ulong), ("EventsLost", C.c_ulong),
                ("BuffersWritten", C.c_ulong), ("LogBuffersLost", C.c_ulong), ("RealTimeBuffersLost", C.c_ulong),
                ("LoggerThreadId", C.c_void_p), ("LogFileNameOffset", C.c_ulong), ("LoggerNameOffset", C.c_ulong)]


class _Props(C.Structure):
    """EVENT_TRACE_PROPERTIES + espaço pros nomes (o Windows grava o nome da sessão aqui)."""
    _fields_ = [("p", EVENT_TRACE_PROPERTIES), ("nomes", C.c_wchar * 1024)]

    @classmethod
    def nova(cls):
        b = cls()
        b.p.Wnode.BufferSize = C.sizeof(cls)
        b.p.Wnode.Flags = WNODE_FLAG_TRACED_GUID
        b.p.Wnode.ClientContext = 1  # relógio QPC
        b.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE
        b.p.FlushTimer = 1  # entrega os eventos em até 1 s
        b.p.BufferSize = 64  # KB
        b.p.MinimumBuffers = 4
        b.p.MaximumBuffers = 64
        b.p.LoggerNameOffset = cls.nomes.offset
        return b


class EVENT_FILTER_DESCRIPTOR(C.Structure):
    _fields_ = [("Ptr", C.c_uint64), ("Size", C.c_ulong), ("Type", C.c_ulong)]


class ENABLE_TRACE_PARAMETERS(C.Structure):
    _fields_ = [("Version", C.c_ulong), ("EnableProperty", C.c_ulong), ("ControlFlags", C.c_ulong),
                ("SourceId", GUID), ("EnableFilterDesc", C.POINTER(EVENT_FILTER_DESCRIPTOR)),
                ("FilterDescCount", C.c_ulong)]


class EVENT_DESCRIPTOR(C.Structure):
    _fields_ = [("Id", C.c_ushort), ("Version", C.c_ubyte), ("Channel", C.c_ubyte), ("Level", C.c_ubyte),
                ("Opcode", C.c_ubyte), ("Task", C.c_ushort), ("Keyword", C.c_uint64)]


class EVENT_HEADER(C.Structure):
    _fields_ = [("Size", C.c_ushort), ("HeaderType", C.c_ushort), ("Flags", C.c_ushort),
                ("EventProperty", C.c_ushort), ("ThreadId", C.c_ulong), ("ProcessId", C.c_ulong),
                ("TimeStamp", C.c_int64), ("ProviderId", GUID), ("EventDescriptor", EVENT_DESCRIPTOR),
                ("ProcessorTime", C.c_uint64), ("ActivityId", GUID)]


class EVENT_RECORD(C.Structure):
    _fields_ = [("EventHeader", EVENT_HEADER), ("ProcessorIndex", C.c_ushort), ("LoggerId", C.c_ushort),
                ("ExtendedDataCount", C.c_ushort), ("UserDataLength", C.c_ushort),
                ("ExtendedData", C.c_void_p), ("UserData", C.c_void_p), ("UserContext", C.c_void_p)]


EVENT_RECORD_CALLBACK = C.WINFUNCTYPE(None, C.POINTER(EVENT_RECORD))


class EVENT_TRACE_HEADER(C.Structure):
    _fields_ = [("Size", C.c_ushort), ("FieldTypeFlags", C.c_ushort), ("Version", C.c_ulong),
                ("ThreadId", C.c_ulong), ("ProcessId", C.c_ulong), ("TimeStamp", C.c_int64),
                ("Guid", GUID), ("ProcessorTime", C.c_uint64)]


class EVENT_TRACE(C.Structure):
    _fields_ = [("Header", EVENT_TRACE_HEADER), ("InstanceId", C.c_ulong), ("ParentInstanceId", C.c_ulong),
                ("ParentGuid", GUID), ("MofData", C.c_void_p), ("MofLength", C.c_ulong),
                ("ClientContext", C.c_ulong)]


class SYSTEMTIME(C.Structure):
    _fields_ = [(n, C.c_ushort) for n in ("wYear", "wMonth", "wDayOfWeek", "wDay", "wHour", "wMinute",
                                          "wSecond", "wMilliseconds")]


class TIME_ZONE_INFORMATION(C.Structure):
    _fields_ = [("Bias", C.c_long), ("StandardName", C.c_wchar * 32), ("StandardDate", SYSTEMTIME),
                ("StandardBias", C.c_long), ("DaylightName", C.c_wchar * 32), ("DaylightDate", SYSTEMTIME),
                ("DaylightBias", C.c_long)]


class TRACE_LOGFILE_HEADER(C.Structure):
    _fields_ = [("BufferSize", C.c_ulong), ("Version", C.c_ulong), ("ProviderVersion", C.c_ulong),
                ("NumberOfProcessors", C.c_ulong), ("EndTime", C.c_int64), ("TimerResolution", C.c_ulong),
                ("MaximumFileSize", C.c_ulong), ("LogFileMode", C.c_ulong), ("BuffersWritten", C.c_ulong),
                ("LogInstanceGuid", GUID), ("LoggerName", C.c_void_p), ("LogFileName", C.c_void_p),
                ("TimeZone", TIME_ZONE_INFORMATION), ("BootTime", C.c_int64), ("PerfFreq", C.c_int64),
                ("StartTime", C.c_int64), ("ReservedFlags", C.c_ulong), ("BuffersLost", C.c_ulong)]


class EVENT_TRACE_LOGFILEW(C.Structure):
    _fields_ = [("LogFileName", C.c_wchar_p), ("LoggerName", C.c_wchar_p), ("CurrentTime", C.c_int64),
                ("BuffersRead", C.c_ulong), ("ProcessTraceMode", C.c_ulong), ("CurrentEvent", EVENT_TRACE),
                ("LogfileHeader", TRACE_LOGFILE_HEADER), ("BufferCallback", C.c_void_p),
                ("BufferSize", C.c_ulong), ("Filled", C.c_ulong), ("EventsLost", C.c_ulong),
                ("EventRecordCallback", EVENT_RECORD_CALLBACK), ("IsKernelTrace", C.c_ulong),
                ("Context", C.c_void_p)]


class PROPERTY_DATA_DESCRIPTOR(C.Structure):
    _fields_ = [("PropertyName", C.c_uint64), ("ArrayIndex", C.c_ulong), ("Reserved", C.c_ulong)]


# Tamanhos do Windows x64: se algum não bater, a estrutura está errada (melhor falhar já).
for _cls, _tam in ((EVENT_TRACE_PROPERTIES, 120), (ENABLE_TRACE_PARAMETERS, 48), (EVENT_HEADER, 80),
                   (EVENT_RECORD, 112), (EVENT_TRACE, 88), (TRACE_LOGFILE_HEADER, 280),
                   (EVENT_TRACE_LOGFILEW, 448)):
    assert C.sizeof(_cls) == _tam, f"{_cls.__name__}: {C.sizeof(_cls)} != {_tam}"

advapi.StartTraceW.argtypes = [C.POINTER(C.c_uint64), C.c_wchar_p, C.c_void_p]
advapi.StartTraceW.restype = C.c_ulong
advapi.ControlTraceW.argtypes = [C.c_uint64, C.c_wchar_p, C.c_void_p, C.c_ulong]
advapi.ControlTraceW.restype = C.c_ulong
advapi.EnableTraceEx2.argtypes = [C.c_uint64, C.POINTER(GUID), C.c_ulong, C.c_ubyte, C.c_uint64, C.c_uint64,
                                  C.c_ulong, C.POINTER(ENABLE_TRACE_PARAMETERS)]
advapi.EnableTraceEx2.restype = C.c_ulong
advapi.OpenTraceW.argtypes = [C.POINTER(EVENT_TRACE_LOGFILEW)]
advapi.OpenTraceW.restype = C.c_uint64
advapi.ProcessTrace.argtypes = [C.POINTER(C.c_uint64), C.c_ulong, C.c_void_p, C.c_void_p]
advapi.ProcessTrace.restype = C.c_ulong
advapi.CloseTrace.argtypes = [C.c_uint64]
advapi.CloseTrace.restype = C.c_ulong
tdh.TdhGetPropertySize.argtypes = [C.POINTER(EVENT_RECORD), C.c_ulong, C.c_void_p, C.c_ulong,
                                   C.POINTER(PROPERTY_DATA_DESCRIPTOR), C.POINTER(C.c_ulong)]
tdh.TdhGetPropertySize.restype = C.c_ulong
tdh.TdhGetProperty.argtypes = [C.POINTER(EVENT_RECORD), C.c_ulong, C.c_void_p, C.c_ulong,
                               C.POINTER(PROPERTY_DATA_DESCRIPTOR), C.c_ulong, C.c_void_p]
tdh.TdhGetProperty.restype = C.c_ulong
tdh.TdhGetEventInformation.argtypes = [C.POINTER(EVENT_RECORD), C.c_ulong, C.c_void_p, C.c_void_p,
                                       C.POINTER(C.c_ulong)]
tdh.TdhGetEventInformation.restype = C.c_ulong

_G_PROC = bytes(_guid(KERNEL_PROCESS))
_G_NET = bytes(_guid(KERNEL_NETWORK))


# ---------------------------------------------------------------- leitura das propriedades (TDH)

_NOMES = {}


def _pdd(nome):
    d = _NOMES.get(nome)
    if d is None:
        buf = C.create_unicode_buffer(nome)
        d = _NOMES[nome] = (PROPERTY_DATA_DESCRIPTOR(C.addressof(buf), 0xFFFFFFFF, 0), buf)
    return d[0]


def prop(rec_p, nome):
    """Bytes crus de uma propriedade do evento, pelo nome (None se não existir)."""
    d = _pdd(nome)
    n = C.c_ulong()
    if tdh.TdhGetPropertySize(rec_p, 0, None, 1, C.byref(d), C.byref(n)) or not n.value:
        return None
    buf = C.create_string_buffer(n.value)
    if tdh.TdhGetProperty(rec_p, 0, None, 1, C.byref(d), n.value, buf):
        return None
    return buf.raw


def _int(b):
    return int.from_bytes(b, "little") if b else None


def _texto(b):
    return b.decode("utf-16-le", "replace").split("\0", 1)[0] if b else None


def _ip(b):
    if not b:
        return None
    if len(b) == 4:
        return str(ipaddress.IPv4Address(b))
    if len(b) == 16:
        a = ipaddress.IPv6Address(b)
        return str(a.ipv4_mapped) if a.ipv4_mapped else a.compressed
    return None


def _porta(b):
    return int.from_bytes(b[:2], "big") if b else None  # vem na ordem da rede


def nomes_propriedades(rec_p):
    """Nomes das propriedades do evento (pra diagnóstico)."""
    n = C.c_ulong()
    tdh.TdhGetEventInformation(rec_p, 0, None, None, C.byref(n))
    if not n.value:
        return []
    buf = C.create_string_buffer(n.value)
    if tdh.TdhGetEventInformation(rec_p, 0, None, buf, C.byref(n)):
        return []
    raw = buf.raw
    count = struct.unpack_from("<I", raw, 100)[0]  # TRACE_EVENT_INFO.PropertyCount
    out = []
    for i in range(count):
        name_off = struct.unpack_from("<I", raw, 112 + 24 * i + 4)[0]
        fim = name_off
        while raw[fim:fim + 2] != b"\0\0":
            fim += 2
        out.append(raw[name_off:fim].decode("utf-16-le"))
    return out


# ---------------------------------------------------------------- sessão

def _erro(codigo, onde):
    msg = {ERROR_ACCESS_DENIED: "precisa de administrador"}.get(codigo) or C.FormatError(codigo).strip()
    return OSError(codigo, f"{onde}: {msg} ({codigo})")


def parar_sessao(nome=NOME_SESSAO):
    """Para uma sessão com esse nome (sobra de uma execução que caiu). Ignora se não existir."""
    r = advapi.ControlTraceW(0, nome, C.byref(_Props.nova()), EVENT_TRACE_CONTROL_STOP)
    return r == 0


def _habilitar(sessao, guid_txt, palavras, ids, ligar=True):
    guid = _guid(guid_txt)
    if not ligar:
        return advapi.EnableTraceEx2(sessao, C.byref(guid), EVENT_CONTROL_CODE_DISABLE_PROVIDER, 0, 0, 0, 0, None)
    filtro = C.create_string_buffer(struct.pack(f"<BBH{len(ids)}H", 1, 0, len(ids), *ids))
    desc = EVENT_FILTER_DESCRIPTOR(C.addressof(filtro), C.sizeof(filtro) - 1, EVENT_FILTER_TYPE_EVENT_ID)
    params = ENABLE_TRACE_PARAMETERS()
    params.Version = 2
    params.EnableFilterDesc = C.pointer(desc)
    params.FilterDescCount = 1
    r = advapi.EnableTraceEx2(sessao, C.byref(guid), EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_VERBOSE,
                              palavras, 0, 0, C.byref(params))
    if r:  # filtro por id não aceito: liga sem filtro (só vale pra processos, que geram pouco)
        r2 = advapi.EnableTraceEx2(sessao, C.byref(guid), EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_VERBOSE,
                                   palavras, 0, 0, None)
        return ("sem_filtro" if r2 == 0 else r2)
    return 0


class Sessao:
    """Sessão ETW em tempo real com os provedores do Vigia.

    ao_processo(tipo, pid, ppid, criador, ctime_filetime, imagem)  tipo: 'inicio' | 'fim'
    ao_tcp(tipo, pid, ip_local, porta_local, ip_remoto, porta_remota)  tipo: 'conexao' | 'aceita'
    As funções são chamadas na thread do ETW: devem ser rápidas.
    """

    def __init__(self, ao_processo, ao_tcp, nome=NOME_SESSAO, diagnostico=False):
        self.ao_processo = ao_processo
        self.ao_tcp = ao_tcp
        self.nome = nome
        self.diagnostico = diagnostico
        self.esquemas = {}
        self.contagem = Counter()
        self.erros = 0
        self.ultimo_erro = None
        self.rede = False
        self.ativa = False
        self.inicio = None
        self.fim = None
        self._h = None
        self._th = None
        self._cb = EVENT_RECORD_CALLBACK(self._evento)
        self._lock = threading.Lock()

    def iniciar(self):
        parar_sessao(self.nome)
        props = _Props.nova()
        h = C.c_uint64()
        r = advapi.StartTraceW(C.byref(h), self.nome, C.byref(props))
        if r:
            raise _erro(r, "StartTrace")
        self._h = h.value
        try:
            r = _habilitar(self._h, KERNEL_PROCESS, KW_PROCESS, [EV_PROC_INICIO, EV_PROC_FIM])
            if r not in (0, "sem_filtro"):
                raise _erro(r, "EnableTraceEx2 (processos)")
            # Rede: só com o filtro por id funcionando (sem ele viriam todos os pacotes enviados/recebidos).
            self.rede = _habilitar(self._h, KERNEL_NETWORK, KW_IPV4 | KW_IPV6, sorted(EV_TCP)) == 0
            if not self.rede:
                _habilitar(self._h, KERNEL_NETWORK, 0, [], ligar=False)
            lf = EVENT_TRACE_LOGFILEW()
            lf.LoggerName = self.nome
            lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD
            lf.EventRecordCallback = self._cb
            th = advapi.OpenTraceW(C.byref(lf))
            if th == INVALID_PROCESSTRACE_HANDLE:
                raise _erro(C.get_last_error(), "OpenTrace")
            self._th = th
        except Exception:
            self.parar()
            raise
        self.ativa = True
        self.inicio = time.time()
        threading.Thread(target=self._consumir, name="etw", daemon=True).start()

    def _consumir(self):
        h = C.c_uint64(self._th)
        self.fim = advapi.ProcessTrace(C.byref(h), 1, None, None)
        self.ativa = False

    def parar(self):
        with self._lock:
            if self._th is not None:
                advapi.CloseTrace(self._th)
                self._th = None
            if self._h is not None:
                advapi.ControlTraceW(self._h, None, C.byref(_Props.nova()), EVENT_TRACE_CONTROL_STOP)
                self._h = None
            self.ativa = False

    def perdidos(self):
        """Eventos que o Windows descartou (buffer cheio)."""
        if self._h is None:
            return None
        p = _Props.nova()
        if advapi.ControlTraceW(self._h, None, C.byref(p), EVENT_TRACE_CONTROL_QUERY):
            return None
        return p.p.EventsLost + p.p.RealTimeBuffersLost

    def _desligar_rede(self):
        if self._h is not None and self.rede:
            self.rede = False
            _habilitar(self._h, KERNEL_NETWORK, 0, [], ligar=False)

    def _evento(self, rec_p):
        try:
            h = rec_p.contents.EventHeader
            eid = h.EventDescriptor.Id
            prov = bytes(h.ProviderId)
            if prov == _G_PROC:
                self.contagem[("processo", eid)] += 1
                if self.diagnostico and ("processo", eid) not in self.esquemas:
                    self.esquemas[("processo", eid)] = nomes_propriedades(rec_p)
                if eid == EV_PROC_INICIO:
                    self.ao_processo("inicio", _int(prop(rec_p, "ProcessID")), _int(prop(rec_p, "ParentProcessID")),
                                     h.ProcessId, _int(prop(rec_p, "CreateTime")), _texto(prop(rec_p, "ImageName")))
                elif eid == EV_PROC_FIM:
                    self.ao_processo("fim", _int(prop(rec_p, "ProcessID")), None, None,
                                     _int(prop(rec_p, "CreateTime")), None)
            elif prov == _G_NET:
                self.contagem[("rede", eid)] += 1
                if self.diagnostico and ("rede", eid) not in self.esquemas:
                    self.esquemas[("rede", eid)] = nomes_propriedades(rec_p)
                info = EV_TCP.get(eid)
                if info is None:
                    # O filtro não está valendo: desliga a rede antes que vire uma enxurrada.
                    if sum(v for (p, i), v in self.contagem.items() if p == "rede" and i not in EV_TCP) > 200:
                        self._desligar_rede()
                    return
                self.ao_tcp(info[0], _int(prop(rec_p, "PID")), _ip(prop(rec_p, "saddr")),
                            _porta(prop(rec_p, "sport")), _ip(prop(rec_p, "daddr")), _porta(prop(rec_p, "dport")))
        except Exception as e:  # nunca deixa uma exceção subir pro Windows
            self.erros += 1
            self.ultimo_erro = f"{type(e).__name__}: {e}"
