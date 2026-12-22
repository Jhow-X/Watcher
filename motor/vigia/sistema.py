"""Logs do sistema: junta o que o Windows registra sobre travamentos, num formato claro.

Fontes:
- Visualizador de Eventos (logs System e Application): desligamentos inesperados
  (Kernel-Power 41), telas azuis (BugCheck 1001), erros de hardware (WHEA), driver de
  vídeo reiniciado (4101 e LiveKernelEvent), disco, apps que fecharam com erro, serviços,
  drivers e atualizações instaladas, e os liga/desliga do PC pra dar contexto;
- arquivos de despejo de memória (C:\\Windows\\Minidump, MEMORY.DMP, LiveKernelReports):
  o código da tela azul é lido do cabeçalho do arquivo;
- dados do computador (Windows, placa-mãe, BIOS, processador, memória, vídeo, discos,
  arquivo de paginação e configuração de despejo).

Tudo é só leitura. As "pistas" são heurísticas: dizem o que costuma causar cada tipo de
erro, não o que causou com certeza.
"""
import os
import re
import struct
import time
from concurrent.futures import ThreadPoolExecutor

from . import ps
from .util import PASTA_WINDOWS, norm

# ------------------------------------------------------------------ coleta (PowerShell)

_EVENTOS = r"""
$ms = [int64]$Data.dias * 86400000
$t = 'TimeCreated[timediff(@SystemTime) &lt;= ' + $ms + ']'
$sel = @(
  @('System', "*[System[(Level=1 or Level=2) and $t]]"),
  @('System', "*[System[Provider[@Name='Microsoft-Windows-WHEA-Logger' or @Name='Microsoft-Windows-WER-SystemErrorReporting'] and $t]]"),
  @('System', "*[System[Provider[@Name='EventLog'] and (EventID=6005 or EventID=6006 or EventID=6008) and $t]]"),
  @('System', "*[System[Provider[@Name='User32'] and EventID=1074 and $t]]"),
  @('System', "*[System[Provider[@Name='Display'] and EventID=4101 and $t]]"),
  @('System', "*[System[Provider[@Name='disk' or @Name='storahci' or @Name='stornvme' or @Name='iaStorAC' or @Name='iaStorA' or @Name='iaStorAVC'] and (EventID=7 or EventID=11 or EventID=51 or EventID=129 or EventID=153) and $t]]"),
  @('System', "*[System[Provider[@Name='Microsoft-Windows-Kernel-Processor-Power'] and EventID=37 and $t]]"),
  @('System', "*[System[Provider[@Name='Microsoft-Windows-Resource-Exhaustion-Detector'] and EventID=2004 and $t]]"),
  @('System', "*[System[Provider[@Name='Microsoft-Windows-WindowsUpdateClient'] and EventID=19 and $t]]"),
  @('System', "*[System[Provider[@Name='Microsoft-Windows-UserPnp'] and EventID=20001 and $t]]"),
  @('System', "*[System[Provider[@Name='Microsoft-Windows-Kernel-PnP'] and EventID=219 and $t]]"),
  @('Application', "*[System[Level=1 and $t]]"),
  @('Application', "*[System[Provider[@Name='Application Error' or @Name='Application Hang' or @Name='.NET Runtime'] and (EventID=1000 or EventID=1002 or EventID=1026) and $t]]")
)
# Relatórios de erro do kernel (tela azul e "LiveKernelEvent"): o Windows registra um a cada tentativa
# de envio, então são milhares. Lidos à parte, sem formatar a mensagem (que é a parte lenta).
$selWer = @(,@('Application', "*[System[Provider[@Name='Windows Error Reporting'] and EventID=1001 and $t] and EventData[Data[@Name='EventName']='LiveKernelEvent' or Data[@Name='EventName']='BlueScreen']]"))
# Erro de permissão do DCOM: aparece aos milhares e não tem nada a ver com travamento.
$sup = "<Suppress Path=""System"">*[System[Provider[@Name='Microsoft-Windows-DistributedCOM'] and EventID=10016]]</Suppress>"

function Ler($sels, $max, $completo) {
  $x = '<QueryList><Query Id="0">'
  foreach ($s in $sels) { $x += '<Select Path="' + $s[0] + '">' + $s[1] + '</Select>' }
  $x += $sup + '</Query></QueryList>'
  try {
    $ev = @(Get-WinEvent -FilterXml ([xml]$x) -MaxEvents $max -ErrorAction Stop)
  } catch {
    if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $ev = @() } else { throw }
  }
  foreach ($e in $ev) {
    $d = [ordered]@{}
    $m = $null
    if ($completo) {
      try {
        foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) {
          if ($n.Name) { $v = [string]$n.'#text'; if ($v.Length -gt 400) { $v = $v.Substring(0, 400) }; $d[$n.Name] = $v }
        }
      } catch {}
      try { $m = $e.Message } catch {}
      if ($m -and $m.Length -gt 3000) { $m = $m.Substring(0, 3000) }
    }
    $p = @(foreach ($q in @($e.Properties | Select-Object -First 20)) {
      $v = [string]$q.Value; if ($v.Length -gt 400) { $v.Substring(0, 400) } else { $v }
    })
    [ordered]@{
      t = ([DateTimeOffset]$e.TimeCreated).ToUnixTimeSeconds()
      log = $e.LogName; fonte = $e.ProviderName; id = $e.Id; nivel = [int]$e.Level
      msg = $m; p = $p; d = $d
    }
  }
}
$a = @(Ler $sel $Data.max $true)
$b = @(Ler $selWer $Data.max_wer $false)
Out-Json ([ordered]@{ eventos = $a; wer = $b; limite = ($a.Count -ge $Data.max) })
"""

_PC = r"""
function Cim($c, $ns) {
  try { if ($ns) { @(Get-CimInstance -Namespace $ns -ClassName $c -ErrorAction Stop) } else { @(Get-CimInstance -ClassName $c -ErrorAction Stop) } } catch { @() }
}
function U($d) { if ($d) { ([DateTimeOffset]$d).ToUnixTimeSeconds() } else { $null } }
$os = Cim Win32_OperatingSystem | Select-Object -First 1
$cs = Cim Win32_ComputerSystem | Select-Object -First 1
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
$cc = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl' -ErrorAction SilentlyContinue
$discos = @()
try {
  $discos = @(Get-PhysicalDisk -ErrorAction Stop | ForEach-Object {
    $k = $_; $r = $null
    try { $r = $k | Get-StorageReliabilityCounter -ErrorAction Stop } catch {}
    [ordered]@{
      numero = [string]$k.DeviceId; nome = $k.FriendlyName; tipo = [string]$k.MediaType; conexao = [string]$k.BusType
      saude = [string]$k.HealthStatus; estado = (@($k.OperationalStatus | ForEach-Object { [string]$_ }) -join ', ')
      tamanho = [int64]$k.Size; firmware = $k.FirmwareVersion
      temperatura = $r.Temperature; temperatura_max = $r.TemperatureMax; desgaste = $r.Wear
      erros_leitura = $r.ReadErrorsUncorrected; erros_escrita = $r.WriteErrorsUncorrected; horas_ligado = $r.PowerOnHours
    }
  })
} catch {}
Out-Json ([ordered]@{
  windows = [ordered]@{
    nome = $os.Caption; versao = $os.Version; build = $os.BuildNumber; ubr = $cv.UBR; lancamento = $cv.DisplayVersion
    arquitetura = $os.OSArchitecture; instalado = U $os.InstallDate; ligado_desde = U $os.LastBootUpTime
  }
  pc = [ordered]@{ fabricante = $cs.Manufacturer; modelo = $cs.Model; ram = [int64]$cs.TotalPhysicalMemory; paginacao_auto = $cs.AutomaticManagedPagefile }
  placa = @(Cim Win32_BaseBoard | ForEach-Object { [ordered]@{ fabricante = $_.Manufacturer; modelo = $_.Product; versao = $_.Version } })
  bios = @(Cim Win32_BIOS | ForEach-Object { [ordered]@{ fabricante = $_.Manufacturer; versao = $_.SMBIOSBIOSVersion; data = U $_.ReleaseDate } })
  cpu = @(Cim Win32_Processor | ForEach-Object { [ordered]@{ nome = ([string]$_.Name).Trim(); nucleos = $_.NumberOfCores; threads = $_.NumberOfLogicalProcessors; mhz = $_.MaxClockSpeed } })
  memoria = @(Cim Win32_PhysicalMemory | ForEach-Object { [ordered]@{
    local = $_.DeviceLocator; tamanho = [int64]$_.Capacity; velocidade = $_.Speed; configurada = $_.ConfiguredClockSpeed
    fabricante = ([string]$_.Manufacturer).Trim(); modelo = ([string]$_.PartNumber).Trim() } })
  video = @(Cim Win32_VideoController | ForEach-Object { [ordered]@{ nome = $_.Name; driver = $_.DriverVersion; data = U $_.DriverDate } })
  discos = $discos
  paginacao = @(Cim Win32_PageFileUsage | ForEach-Object { [ordered]@{ arquivo = $_.Name; tamanho_mb = $_.AllocatedBaseSize; uso_mb = $_.CurrentUsage; pico_mb = $_.PeakUsage } })
  despejo = [ordered]@{ tipo = $cc.CrashDumpEnabled; reiniciar = $cc.AutoReboot; filtrar = $cc.FilterPages; pasta = $cc.MinidumpDir; arquivo = $cc.DumpFile }
})
"""


# ------------------------------------------------------------------ telas azuis

# Código -> (nome, grupo). O grupo vira a explicação em português (GRUPOS).
BUGCHECKS = {
    0x0A: ("IRQL_NOT_LESS_OR_EQUAL", "driver"), 0x19: ("BAD_POOL_HEADER", "driver"),
    0x1A: ("MEMORY_MANAGEMENT", "memoria"), 0x1E: ("KMODE_EXCEPTION_NOT_HANDLED", "driver"),
    0x24: ("NTFS_FILE_SYSTEM", "disco"), 0x2E: ("DATA_BUS_ERROR", "hardware"),
    0x3B: ("SYSTEM_SERVICE_EXCEPTION", "driver"), 0x3D: ("INTERRUPT_EXCEPTION_NOT_HANDLED", "driver"),
    0x4E: ("PFN_LIST_CORRUPT", "memoria"), 0x50: ("PAGE_FAULT_IN_NONPAGED_AREA", "memoria"),
    0x51: ("REGISTRY_ERROR", "sistema"), 0x77: ("KERNEL_STACK_INPAGE_ERROR", "disco"),
    0x7A: ("KERNEL_DATA_INPAGE_ERROR", "disco"), 0x7B: ("INACCESSIBLE_BOOT_DEVICE", "disco"),
    0x7E: ("SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", "driver"), 0x7F: ("UNEXPECTED_KERNEL_MODE_TRAP", "hardware"),
    0x9C: ("MACHINE_CHECK_EXCEPTION", "hardware"), 0x9F: ("DRIVER_POWER_STATE_FAILURE", "energia"),
    0xA0: ("INTERNAL_POWER_ERROR", "energia"), 0xBE: ("ATTEMPTED_WRITE_TO_READONLY_MEMORY", "driver"),
    0xC1: ("SPECIAL_POOL_DETECTED_MEMORY_CORRUPTION", "driver"), 0xC2: ("BAD_POOL_CALLER", "driver"),
    0xC4: ("DRIVER_VERIFIER_DETECTED_VIOLATION", "driver"), 0xC5: ("DRIVER_CORRUPTED_EXPOOL", "driver"),
    0xD1: ("DRIVER_IRQL_NOT_LESS_OR_EQUAL", "driver"), 0xD5: ("DRIVER_PAGE_FAULT_IN_FREED_SPECIAL_POOL", "driver"),
    0xE2: ("MANUALLY_INITIATED_CRASH", "manual"), 0xEA: ("THREAD_STUCK_IN_DEVICE_DRIVER", "video"),
    0xED: ("UNMOUNTABLE_BOOT_VOLUME", "disco"), 0xEF: ("CRITICAL_PROCESS_DIED", "sistema"),
    0xF4: ("CRITICAL_OBJECT_TERMINATION", "sistema"), 0xFC: ("ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY", "driver"),
    0x101: ("CLOCK_WATCHDOG_TIMEOUT", "hardware"), 0x109: ("CRITICAL_STRUCTURE_CORRUPTION", "memoria"),
    0x10E: ("VIDEO_MEMORY_MANAGEMENT_INTERNAL", "video"), 0x113: ("VIDEO_DXGKRNL_FATAL_ERROR", "video"),
    0x116: ("VIDEO_TDR_FAILURE", "video"), 0x117: ("VIDEO_TDR_TIMEOUT_DETECTED", "video"),
    0x119: ("VIDEO_SCHEDULER_INTERNAL_ERROR", "video"), 0x124: ("WHEA_UNCORRECTABLE_ERROR", "hardware"),
    0x12B: ("FAULTY_HARDWARE_CORRUPTED_PAGE", "memoria"), 0x133: ("DPC_WATCHDOG_VIOLATION", "driver"),
    0x139: ("KERNEL_SECURITY_CHECK_FAILURE", "driver"), 0x13A: ("KERNEL_MODE_HEAP_CORRUPTION", "driver"),
    0x141: ("VIDEO_ENGINE_TIMEOUT_DETECTED", "video"), 0x144: ("BUGCODE_USB3_DRIVER", "driver"),
    0x14F: ("PDC_WATCHDOG_TIMEOUT", "energia"), 0x154: ("UNEXPECTED_STORE_EXCEPTION", "disco"),
    0x157: ("KERNEL_THREAD_PRIORITY_FLOOR_VIOLATION", "driver"),
    0x15F: ("CONNECTED_STANDBY_WATCHDOG_TIMEOUT_LIVEDUMP", "energia"), 0x164: ("WIN32K_CRITICAL_FAILURE", "driver"),
    0x193: ("VIDEO_DXGKRNL_LIVEDUMP", "video"), 0x1C8: ("MANUALLY_INITIATED_POWER_BUTTON_HOLD", "manual"),
    0x1B0: ("VIDEO_MINIPORT_FAILED_LIVEDUMP", "video"), 0x1B8: ("VIDEO_MINIPORT_BLACK_SCREEN_LIVEDUMP", "video"),
    0x1000007E: ("SYSTEM_THREAD_EXCEPTION_NOT_HANDLED_M", "driver"),
    0x1000008E: ("KERNEL_MODE_EXCEPTION_NOT_HANDLED_M", "driver"),
    0x100000EA: ("THREAD_STUCK_IN_DEVICE_DRIVER_M", "video"),
    0xC000021A: ("STATUS_SYSTEM_PROCESS_TERMINATED", "sistema"),
}

GRUPOS = {
    "video": "costuma ser a placa de vídeo ou o driver dela (driver novo ou antigo demais, overclock da placa, "
             "temperatura, ou fonte fraca quando a placa puxa muita energia).",
    "memoria": "costuma ser memória RAM instável (XMP/EXPO ou overclock, pente com defeito ou mal encaixado) "
               "ou um driver que estragou a memória.",
    "hardware": "é um erro grave de hardware: processador, memória, placa-mãe, temperatura ou overclock/undervolt "
                "instável.",
    "driver": "costuma ser um driver com defeito. O arquivo de despejo mostra qual driver estava rodando.",
    "disco": "costuma ser problema no SSD/HD, no cabo ou no driver de armazenamento.",
    "sistema": "um processo essencial do Windows foi encerrado: arquivos do sistema corrompidos, disco com "
               "problema ou malware.",
    "energia": "é um problema de energia/suspensão: driver ou firmware que não respondeu ao suspender ou acordar.",
    "manual": "foi provocada de propósito (por exemplo, segurando o botão de ligar com o PC travado).",
}


def nome_bugcheck(codigo):
    n = BUGCHECKS.get(codigo)
    return n[0] if n else None


def fmt_bugcheck(codigo):
    nome = nome_bugcheck(codigo)
    return f"0x{codigo:08X}" + (f" {nome}" if nome else "")


def _cabecalho_despejo(caminho):
    """Código e parâmetros da tela azul, lidos do cabeçalho do arquivo .dmp do kernel."""
    try:
        with open(caminho, "rb") as f:
            h = f.read(0x60)
    except OSError:
        return None, None
    if len(h) >= 0x60 and h[:8] == b"PAGEDU64":
        return struct.unpack_from("<I", h, 0x38)[0], list(struct.unpack_from("<4Q", h, 0x40))
    if len(h) >= 0x34 and h[:8] == b"PAGEDUMP":  # Windows 32 bits
        return struct.unpack_from("<I", h, 0x20)[0], list(struct.unpack_from("<4I", h, 0x24))
    return None, None


def arquivos_despejo():
    """Arquivos .dmp que o Windows gravou em telas azuis e em erros internos (LiveKernelReports)."""
    alvos = [(os.path.join(PASTA_WINDOWS, "Minidump"), "tela azul (minidump)", 1),
             (os.path.join(PASTA_WINDOWS, "LiveKernelReports"), "erro interno sem tela azul", 2)]
    out, negado = [], False

    def add(caminho, tipo, st, pasta=None):
        codigo, params = _cabecalho_despejo(caminho)
        out.append({"caminho": caminho, "tipo": tipo, "pasta": pasta, "tamanho": st.st_size, "t": int(st.st_mtime),
                    "codigo": codigo, "nome": nome_bugcheck(codigo) if codigo is not None else None,
                    "params": [f"0x{p:X}" for p in params] if params else None})

    for raiz, tipo, prof in alvos:
        pilha = [(raiz, 0)]
        while pilha:
            pasta, nivel = pilha.pop()
            try:
                itens = list(os.scandir(pasta))
            except FileNotFoundError:
                continue
            except PermissionError:
                negado = True
                continue
            except OSError:
                continue
            for it in itens:
                if it.is_symlink() or getattr(it, "is_junction", lambda: False)():
                    continue  # não segue atalhos de pasta
                if it.is_dir(follow_symlinks=False):
                    if nivel + 1 < prof:
                        pilha.append((it.path, nivel + 1))
                elif it.name.lower().endswith(".dmp"):
                    try:
                        add(it.path, tipo, it.stat(follow_symlinks=False),
                            os.path.basename(pasta) if nivel else None)
                    except OSError:
                        pass
    mem = os.path.join(PASTA_WINDOWS, "MEMORY.DMP")
    try:
        add(mem, "tela azul (despejo completo)", os.stat(mem))
    except FileNotFoundError:
        pass
    except OSError:
        negado = True
    out.sort(key=lambda a: -a["t"])
    return {"lista": out[:500], "negado": negado}


# ------------------------------------------------------------------ classificação dos eventos

CATEGORIAS = {
    # chave: (rótulo, cor)
    "desligamento": ("Desligou de repente", "bad"),
    "telaazul": ("Tela azul", "bad"),
    "hardware": ("Erro de hardware", "bad"),
    "video": ("Vídeo", "warn"),
    "disco": ("Disco", "warn"),
    "app": ("App fechou", "warn"),
    "driver": ("Driver", "warn"),
    "servico": ("Serviço", ""),
    "atualizacao": ("Atualização", "info"),
    "liga": ("Liga/desliga", "info"),
    "outros": ("Outros erros", ""),
}
IMPORTANTES = ("desligamento", "telaazul", "hardware", "video", "disco", "app", "driver")
NIVEL = {1: "Crítico", 2: "Erro", 3: "Aviso", 4: "Informação", 0: "Informação", 5: "Detalhe"}

EXCECOES = {
    "c0000005": "acesso inválido à memória", "c0000409": "o app se encerrou ao detectar um erro interno",
    "c0000374": "memória do app corrompida", "c00000fd": "estouro de pilha", "c000001d": "instrução inválida",
    "c0000006": "erro ao ler o programa do disco", "e0434352": "erro .NET não tratado",
    "e06d7363": "erro C++ não tratado", "80000003": "ponto de parada (breakpoint)", "c0000602": "encerramento imediato (fail fast)",
    "40000015": "encerramento fatal", "c0000096": "instrução privilegiada", "c0000094": "divisão por zero",
    "c0000142": "uma DLL não inicializou", "c0000135": "DLL não encontrada", "c06d007e": "DLL não encontrada",
}
# DLLs dos drivers de vídeo (AMD, NVIDIA, Intel). As do DirectX (d3d11/d3d12/dxgi) são do Windows.
_MODULOS_VIDEO = ("atiumd", "atidxx", "amdxc", "amdxx", "aticfx", "amdihk", "amdvlk", "nvwgf2", "nvoglv", "nvd3dum",
                  "nvldumd", "nvumdshim", "nvcuda", "igd10", "igd12", "igxelpicd", "igdumd", "ig9icd", "ig11icd")
_MODULOS_DX = ("d3d11.dll", "d3d12.dll", "d3d12core.dll", "dxgi.dll", "d3d9.dll", "vulkan-1.dll", "dxcore.dll")
_FONTES_VIDEO = ("amdkmdag", "amdkmdap", "amdwddmg", "nvlddmkm", "igfx", "igfxn", "igfxnd", "Microsoft-Windows-DxgKrnl")
_FONTES_DISCO = ("disk", "storahci", "stornvme", "iaStorAC", "iaStorA", "iaStorAVC", "Ntfs", "Microsoft-Windows-Ntfs",
                 "nvme", "partmgr", "Microsoft-Windows-StorPort")
_LIVE_VIDEO = {"117", "141", "193", "1b0", "1b8", "10e", "116", "119"}

_HEX = re.compile(r"0x[0-9a-fA-F]{1,16}")
_DMP = re.compile(r"[A-Za-z]:\\[^\r\n]*?\.dmp", re.IGNORECASE)


def _dmp_anexado(*textos):
    """Primeiro arquivo .dmp citado (o relatório de erro anexa o despejo do travamento)."""
    for t in textos:
        m = _DMP.search((t or "").replace("\\\\?\\", ""))
        if m:
            return m.group(0)
    return None


def _t_nome_dmp(caminho):
    """Data do travamento pelo nome do arquivo: WATCHDOG-20261213-0026.dmp ou 080126-23250-01.dmp (MMDDAA)."""
    b = os.path.basename(caminho or "")
    try:
        m = re.search(r"(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})\.dmp$", b, re.IGNORECASE)
        if m:
            a, me, d, h, mi = map(int, m.groups())
            return int(time.mktime((a, me, d, h, mi, 0, 0, 0, -1)))
        m = re.match(r"(\d{2})(\d{2})(\d{2})-\d+-\d+\.dmp$", b, re.IGNORECASE)
        if m:
            me, d, a = map(int, m.groups())
            return int(time.mktime((2000 + a, me, d, 12, 0, 0, 0, 0, -1)))
    except (ValueError, OverflowError):
        pass
    return None


def _int(v, padrao=None):
    try:
        s = str(v).strip()
        return int(s, 16) if s.lower().startswith("0x") else int(s)
    except (TypeError, ValueError):
        return padrao


def _p(e, i, padrao=""):
    p = e.get("p") or []
    return p[i] if i < len(p) and p[i] is not None else padrao


def _primeira_linha(msg, n=150):
    for linha in (msg or "").splitlines():
        linha = linha.strip()
        if linha:
            return linha if len(linha) <= n else linha[:n - 1] + "…"
    return ""


def _base(caminho):
    return re.split(r"[\\/]", caminho or "")[-1]


def classificar(e):
    """Acrescenta ao evento: cat, titulo, detalhe (e campos úteis pra as pistas)."""
    f, i, d, msg = e.get("fonte") or "", e.get("id"), e.get("d") or {}, e.get("msg") or ""
    cat, titulo, detalhe = "outros", "", ""

    if f == "Microsoft-Windows-Kernel-Power" and i == 41:
        cat = "desligamento"
        bug = _int(d.get("BugcheckCode"), 0) or 0
        botao = (_int(d.get("PowerButtonTimestamp"), 0) or 0) != 0 or str(d.get("LongPowerButtonPressDetected")).lower() == "true"
        suspenso = (_int(d.get("SleepInProgress"), 0) or 0) != 0
        e["bugcheck"], e["botao"] = bug, botao
        titulo = "O PC reiniciou ou desligou sem desligar direito"
        if bug:
            detalhe = f"Foi uma tela azul: {fmt_bugcheck(bug)}."
        elif botao:
            detalhe = "O botão de ligar foi segurado: o PC provavelmente estava travado."
        elif suspenso:
            detalhe = "Aconteceu enquanto o PC entrava ou saía da suspensão."
        else:
            detalhe = "Sem tela azul: corte de energia, fonte, superaquecimento ou travamento total."
    elif f == "EventLog" and i == 6008:
        cat, titulo = "desligamento", "O desligamento anterior foi inesperado"
        detalhe = _primeira_linha(msg)
    elif f == "Microsoft-Windows-WER-SystemErrorReporting" and i == 1001:
        cat = "telaazul"
        m = _HEX.search(_p(e, 0)) or _HEX.search(msg)
        codigo = _int(m.group(0)) if m else None
        e["bugcheck"] = codigo
        params = _HEX.findall(_p(e, 0))[1:5]
        e["params"] = params
        e["despejo"] = _p(e, 1) or None
        e["chave_dmp"] = norm(e["despejo"]) if e["despejo"] else None
        titulo = "Tela azul: " + (fmt_bugcheck(codigo) if codigo is not None else "código desconhecido")
        detalhe = ("Parâmetros: " + ", ".join(params) + ". ") if params else ""
        detalhe += f"Despejo salvo em {e['despejo']}." if e["despejo"] else "Nenhum arquivo de despejo foi salvo."
    elif f == "Windows Error Reporting" and i == 1001:
        # O Windows registra um 1001 a cada tentativa de enviar um relatório, inclusive de travamentos
        # antigos. Então cada travamento é identificado pelo arquivo .dmp anexado, não pelo evento.
        evento = _p(e, 2)
        arq = _dmp_anexado(d.get("AttachedFiles"), _p(e, 15), _p(e, 16)) if evento in ("LiveKernelEvent", "BlueScreen") else None
        if arq:
            e["despejo"], e["chave_dmp"] = arq, norm(arq)
        if evento == "LiveKernelEvent":
            codigo = _p(e, 5).lower().lstrip("0") or "0"
            num = _int("0x" + codigo)
            e["bugcheck"] = num
            nome = nome_bugcheck(num) if num is not None else None
            if codigo in _LIVE_VIDEO:
                cat, titulo = "video", "O driver de vídeo travou e o Windows reiniciou ele"
            else:
                cat, titulo = "driver", "Erro interno do Windows (sem tela azul)"
            detalhe = f"LiveKernelEvent {codigo}" + (f" {nome}" if nome else "") + (f". Arquivo: {_base(arq)}" if arq else "")
        elif evento == "BlueScreen":
            cat = "telaazul"
            num = _int("0x" + (_p(e, 5) or "").lstrip("0")) if _p(e, 5) else None
            e["bugcheck"], e["wer_bluescreen"] = num, True
            titulo = "Tela azul: " + (fmt_bugcheck(num) if num is not None else "código desconhecido")
            detalhe = f"Arquivo: {arq}" if arq else ""
        else:
            e["ignorar"] = True  # APPCRASH/AppHang repetem o 1000/1002; o resto é ruído
    elif f == "Application Error" and i == 1000:
        cat = "app"
        app = d.get("AppName") or _p(e, 0)
        mod = d.get("ModuleName") or _p(e, 3)
        exc = (d.get("ExceptionCode") or _p(e, 6)).lower().replace("0x", "")
        e["app"], e["modulo"], e["excecao"] = app, mod, exc
        titulo = f"{app or 'Um app'} fechou com erro"
        detalhe = f"Falhou em {mod or '?'}, código 0x{exc}" + (f" ({EXCECOES[exc]})" if exc in EXCECOES else "")
        if any(v in (mod or "").lower() for v in _MODULOS_VIDEO):
            e["modulo_video"] = True
            detalhe += ". O erro foi dentro do driver de vídeo."
        elif (mod or "").lower() in _MODULOS_DX:
            detalhe += ". O erro foi no DirectX/Vulkan (pode ser o jogo ou o driver de vídeo)."
    elif f == "Application Hang" and i == 1002:
        cat = "app"
        e["app"] = _p(e, 0)
        titulo = f"{e['app'] or 'Um app'} parou de responder e foi fechado"
    elif f == ".NET Runtime" and i == 1026:
        cat = "app"
        m = re.search(r"(?:Application|Aplicativo|Aplicação):\s*(\S+)", msg)
        e["app"] = m.group(1) if m else ""
        titulo = f"{e['app'] or 'Um app .NET'} fechou com erro (.NET)"
        detalhe = next((ln.strip() for ln in msg.splitlines() if "Exception" in ln or "Exceção" in ln), "")[:200]
    elif f == "Microsoft-Windows-WHEA-Logger":
        cat = "hardware"
        e["whea_fatal"] = i in (1, 18, 20, 46)
        titulo = {17: "Erro de hardware corrigido (PCI Express)", 19: "Erro de hardware corrigido (processador)",
                  47: "Erro de memória corrigido", 18: "Erro FATAL de hardware (processador)",
                  1: "Erro FATAL de hardware (registrado ao ligar)", 20: "Erro FATAL de hardware",
                  46: "Erro FATAL de hardware"}.get(i, "Erro de hardware relatado (WHEA)")
        detalhe = _primeira_linha(msg)
    elif f == "Display" and i == 4101:
        cat, titulo = "video", "O driver de vídeo parou de responder e se recuperou"
        detalhe = _primeira_linha(msg)
    elif f in _FONTES_VIDEO:
        cat, titulo = "video", f"Erro do driver de vídeo ({f})"
        detalhe = _primeira_linha(msg)
    elif f in _FONTES_DISCO:
        cat = "disco"
        titulo = {7: "Bloco defeituoso no disco", 11: "Erro do controlador de disco", 51: "Erro ao ler/gravar a paginação",
                  129: "O Windows reiniciou a conexão com o disco", 153: "O disco demorou e o Windows repetiu a operação",
                  55: "Sistema de arquivos corrompido", 98: "O volume precisa de verificação de disco",
                  130: "O Windows corrigiu o sistema de arquivos"}.get(i, f"Erro de disco ({f})")
        detalhe = _primeira_linha(msg)
    elif f == "volmgr" and i in (45, 46, 49, 161, 162):
        cat, titulo, e["despejo_falhou"] = "outros", "O Windows não conseguiu salvar o despejo de uma tela azul", True
        detalhe = _primeira_linha(msg)
    elif f == "Service Control Manager":
        cat = "servico"
        nome = _p(e, 0)
        titulo = {7031: f"O serviço {nome} parou inesperadamente", 7034: f"O serviço {nome} parou inesperadamente",
                  7000: f"O serviço {nome} não iniciou", 7009: "Um serviço demorou demais pra iniciar",
                  7011: "Um serviço demorou demais pra responder", 7023: f"O serviço {nome} parou com erro",
                  7024: f"O serviço {nome} parou com erro", 7026: "Drivers de inicialização não carregaram",
                  7043: f"O serviço {nome} não desligou direito"}.get(i, f"Problema no serviço {nome}".strip())
        detalhe = _primeira_linha(msg)
    elif f == "EventLog" and i in (6005, 6006):
        cat, titulo = "liga", "O Windows iniciou" if i == 6005 else "O Windows desligou normalmente"
    elif f == "User32" and i == 1074:
        cat = "liga"
        tipo = _p(e, 4).lower()
        acao = "Reinício" if "re" in tipo[:2] or "reinic" in tipo else "Desligamento"
        titulo = f"{acao} pedido por {_base(_p(e, 0)) or 'um programa'}"
        detalhe = _p(e, 2)
    elif f == "Microsoft-Windows-WindowsUpdateClient" and i in (19, 20):
        cat = "atualizacao"
        nome = (_p(e, 1) if i == 20 else _p(e, 0)) or "?"  # no 20, o primeiro campo é o código de erro
        if "KB2267602" in nome:
            nome, e["rotina"] = "definições de vírus do Microsoft Defender", True
        elif "Defender" in nome or "KB890830" in nome:
            e["rotina"] = True
        else:
            loja = re.match(r"^[0-9A-Z]{12}-(.+)$", nome)
            if loja:
                nome, e["rotina"] = f"app da Microsoft Store ({loja.group(1)})", True
        titulo = ("Atualização instalada: " if i == 19 else "Falha ao instalar atualização: ") + nome
        if i == 20:
            cod = _int(_p(e, 0))
            detalhe = f"Erro 0x{cod & 0xFFFFFFFF:08X}" if cod is not None else _primeira_linha(msg)
    elif f == "Microsoft-Windows-UserPnp" and i == 20001:
        cat = "atualizacao"
        nome = " ".join(x for x in (d.get("DriverProvider"), d.get("DriverName"), d.get("DriverVersion")) if x) or _p(e, 1)
        titulo = "Driver instalado: " + (nome or "?")
        detalhe = d.get("DeviceInstanceID") or _p(e, 0)
    elif f == "Microsoft-Windows-Kernel-PnP" and i == 219:
        cat, titulo = "driver", "Um driver não carregou"
        detalhe = _primeira_linha(msg)
    elif f == "Microsoft-Windows-Kernel-Processor-Power" and i == 37:
        cat, titulo, e["cpu_limitada"] = "outros", "O firmware limitou a velocidade do processador", True
        detalhe = _primeira_linha(msg)
    elif f == "Microsoft-Windows-Resource-Exhaustion-Detector" and i == 2004:
        cat, titulo, e["memoria_baixa"] = "outros", "O Windows ficou com pouca memória", True
        detalhe = _primeira_linha(msg)
    else:
        titulo = _primeira_linha(msg) or f"{f} (evento {i})"

    e["cat"], e["titulo"], e["detalhe"] = cat, titulo, detalhe
    return e


# Categorias em que eventos iguais viram um item só ("×N").
_AGRUPAR = {"hardware", "video", "app", "driver", "servico", "atualizacao", "outros", "disco"}


def _agrupar(eventos):
    grupos, out = {}, []
    for e in eventos:  # já em ordem do mais novo pro mais velho
        if e["cat"] not in _AGRUPAR:
            e["n"], e["t0"], e["ts"] = 1, e["t"], [e["t"]]
            out.append(e)
            continue
        chave = (e["cat"], e["fonte"], e["id"], e["titulo"], e.get("detalhe") if e["cat"] == "app" else "")
        g = grupos.get(chave)
        if g is None:
            e["n"], e["t0"], e["ts"] = 1, e["t"], [e["t"]]
            grupos[chave] = e
            out.append(e)
        else:
            g["n"] += 1
            g["t0"] = min(g["t0"], e["t"])
            if len(g["ts"]) < 400:  # pra filtrar por dia na tela
                g["ts"].append(e["t"])
    return out


_VIDEO_KERNEL = {0x117, 0x141, 0x193, 0x1B0, 0x1B8, 0x10E, 0x116, 0x119}


def _consolidar_despejos(eventos, despejos, desde):
    """Um item por travamento (arquivo .dmp), na data do travamento, só os do período.

    Também cria itens pros arquivos de despejo do período que não têm evento (log apagado,
    relatório ainda não processado)."""
    arquivos = {norm(a["caminho"]): a for a in (despejos or {}).get("lista") or []}
    vistos, out = set(), []
    for e in eventos:
        ch = e.get("chave_dmp")
        if not ch:
            out.append(e)
            continue
        if ch in vistos:
            continue
        vistos.add(ch)
        a = arquivos.get(ch)
        if e["fonte"] == "Windows Error Reporting":  # a hora do evento é a do envio, não a do travamento
            e["t"] = (a["t"] if a else None) or _t_nome_dmp(ch) or e["t"]
        if e["t"] >= desde:
            out.append(e)
    t_video = [a["t"] for a in arquivos.values() if "LiveKernelReports" in a["caminho"] and a.get("codigo") in _VIDEO_KERNEL]
    for ch, a in arquivos.items():
        if ch in vistos or a["t"] < desde:
            continue
        codigo = a.get("codigo")
        live = "LiveKernelReports" in a["caminho"]
        fabricante = _PASTAS_DESPEJO.get((a.get("pasta") or "").upper()) if live else None
        if fabricante and any(abs(a["t"] - t) <= 180 for t in t_video):
            continue  # é o mesmo travamento do arquivo do Windows
        cod_txt = fmt_bugcheck(codigo) if codigo is not None else "código não lido"
        e = {"t": a["t"], "log": "arquivo", "fonte": "Arquivo de despejo", "id": 0, "nivel": 2, "p": [], "d": {},
             "msg": f"{a['caminho']} ({_tamanho(a['tamanho'])}), código {cod_txt}"
                    + (f", parâmetros {', '.join(a['params'])}" if a.get("params") else ""),
             "bugcheck": codigo, "despejo": a["caminho"], "chave_dmp": ch}
        if not live:
            e.update(cat="telaazul", titulo=f"Tela azul: {cod_txt}", detalhe=f"Arquivo: {a['caminho']}")
        elif fabricante:
            e.update(cat=fabricante[1] if fabricante[1] in CATEGORIAS else "driver", titulo=fabricante[0],
                     detalhe=f"Arquivo: {_base(a['caminho'])}")
        elif codigo in _VIDEO_KERNEL:
            e.update(cat="video", titulo="O driver de vídeo travou e o Windows reiniciou ele",
                     detalhe=f"LiveKernelEvent {cod_txt}. Arquivo: {_base(a['caminho'])}")
        else:
            e.update(cat="driver", titulo="Erro interno do Windows (sem tela azul)",
                     detalhe=f"LiveKernelEvent {cod_txt}. Arquivo: {_base(a['caminho'])}")
        out.append(e)
    out.sort(key=lambda e: -e["t"])
    return out


def _sem_duplicatas(eventos):
    """6008 repete o Kernel-Power 41; um 41 com código de tela azul repete a própria tela azul."""
    t41 = [e["t"] for e in eventos if e["fonte"] == "Microsoft-Windows-Kernel-Power" and e["id"] == 41]
    tazul = [e["t"] for e in eventos if e["cat"] == "telaazul"]
    out = []
    for e in eventos:
        if e.get("ignorar"):
            continue
        if e["fonte"] == "EventLog" and e["id"] == 6008 and any(abs(e["t"] - t) < 900 for t in t41):
            continue
        if e["fonte"] == "Microsoft-Windows-Kernel-Power" and e["id"] == 41 and e.get("bugcheck"):
            if any(abs(e["t"] - t) < 1800 for t in tazul):
                continue
            e["cat"] = "telaazul"  # tela azul sem arquivo de despejo
        out.append(e)
    return out


# ------------------------------------------------------------------ pistas

def _quando(t):
    return time.strftime("%d/%m %H:%M", time.localtime(t)) if t else "?"


def pistas(eventos, pc, despejos, dias):
    """Explicações em português do que os eventos sugerem. sev: alta | media | info."""
    out = []
    todos = [e for e in eventos]

    def n(lista):
        return sum(e.get("n", 1) for e in lista)

    # Telas azuis por código
    azuis = [e for e in todos if e["cat"] == "telaazul"]
    por_codigo = {}
    for e in azuis:
        por_codigo.setdefault(e.get("bugcheck"), []).append(e)
    for codigo, lst in sorted(por_codigo.items(), key=lambda kv: -len(kv[1])):
        grupo = BUGCHECKS.get(codigo, (None, None))[1]
        nome = fmt_bugcheck(codigo) if codigo is not None else "código desconhecido"
        out.append({"sev": "alta", "titulo": f"Tela azul {nome} ({len(lst)}×, última em {_quando(lst[0]['t'])})",
                    "texto": "Essa tela azul " + (GRUPOS[grupo] if grupo else
                                                  "não está na lista do Vigia. Pesquise o código ou mande o relatório pra alguém analisar."),
                    "ver": {"cat": "telaazul"}})

    # Desligamentos sem tela azul
    d41 = [e for e in todos if e["fonte"] == "Microsoft-Windows-Kernel-Power" and e["id"] == 41]
    sem_bug = [e for e in d41 if not e.get("bugcheck") and not e.get("botao")]
    botao = [e for e in d41 if e.get("botao") and not e.get("bugcheck")]
    if not d41:
        sem_bug = [e for e in todos if e["fonte"] == "EventLog" and e["id"] == 6008]
    if sem_bug:
        out.append({"sev": "alta", "titulo": f"Desligou ou reiniciou sozinho, sem tela azul ({len(sem_bug)}×)",
                    "texto": "Quando o PC apaga de uma vez, sem tela azul, as causas mais comuns são a fonte de energia "
                             "(ou tomada, filtro de linha, nobreak), superaquecimento, ou um travamento tão forte que o "
                             "Windows não conseguiu registrar nada. Se acontece em jogos ou com o PC exigido, desconfie "
                             "primeiro da fonte e da temperatura.", "ver": {"cat": "desligamento"}})
    if botao:
        out.append({"sev": "media", "titulo": f"O PC travou e foi desligado no botão ({len(botao)}×)",
                    "texto": "Nesses casos o Windows não gera tela azul. Se a imagem congela (e o som trava junto), "
                             "costuma ser o driver de vídeo, memória instável ou hardware.", "ver": {"cat": "desligamento"}})

    # Hardware (WHEA)
    whea = [e for e in todos if e["cat"] == "hardware"]
    if whea:
        fatal = [e for e in whea if e.get("whea_fatal")]
        out.append({"sev": "alta" if fatal else "media",
                    "titulo": f"Erros de hardware relatados pelo Windows ({n(whea)}×" + (f", {n(fatal)} fatais)" if fatal else ")"),
                    "texto": "O processador, a memória ou o barramento PCI Express relataram erros (WHEA). Poucos erros "
                             "corrigidos podem ser normais; muitos, ou qualquer erro fatal, indicam instabilidade: "
                             "overclock/undervolt, XMP/EXPO na memória, temperatura alta ou uma peça com defeito. A "
                             "mensagem de cada evento diz qual componente reclamou.", "ver": {"cat": "hardware"}})

    # Vídeo
    video = [e for e in todos if e["cat"] == "video"]
    mod_video = [e for e in todos if e.get("modulo_video")]
    if video or mod_video:
        out.append({"sev": "media", "titulo": f"Problemas com o driver de vídeo ({n(video) + n(mod_video)}×)",
                    "texto": "A tela pisca, fica preta por alguns segundos, ou o jogo fecha. Vale atualizar o driver de "
                             "vídeo (ou voltar pra versão anterior, se começou depois de uma atualização), tirar "
                             "overclock da placa e conferir a temperatura dela.",
                    "ver": {"cat": "video" if video else "app"}})

    # Disco
    disco = [e for e in todos if e["cat"] == "disco"]
    ruins = [k for k in (pc or {}).get("discos") or [] if k.get("saude") and k.get("saude") != "Healthy"]
    for k in ruins:
        out.append({"sev": "alta", "titulo": f"O disco {k.get('nome')} não está saudável ({k.get('saude')})",
                    "texto": "Faça backup dos arquivos importantes e confira o disco com a ferramenta do fabricante.",
                    "ver": {"aba": "pc"}})
    if disco:
        out.append({"sev": "media", "titulo": f"Erros ou lentidão no disco ({n(disco)}×)",
                    "texto": "O Windows teve problemas pra falar com um disco. Confira a saúde dos discos (na aba Este "
                             "computador), os cabos SATA/energia e se há atualização de firmware do SSD.",
                    "ver": {"cat": "disco"}})

    # Despejo de memória
    desp = (pc or {}).get("despejo") or {}
    if desp.get("tipo") == 0:
        out.append({"sev": "media", "titulo": "O Windows não está salvando informações das telas azuis",
                    "texto": "Sem o arquivo de despejo, ninguém consegue ver qual driver causou a tela azul. Em "
                             "Configurações avançadas do sistema → Inicialização e Recuperação, escolha "
                             "\"Despejo automático de memória\"."})
    if pc and not (pc.get("paginacao") or []) and not (pc.get("pc") or {}).get("paginacao_auto"):
        out.append({"sev": "media", "titulo": "Sem arquivo de paginação",
                    "texto": "Sem ele o Windows pode não conseguir salvar o despejo de uma tela azul (e programas podem "
                             "fechar por falta de memória)."})
    if any(e.get("despejo_falhou") for e in todos):
        out.append({"sev": "media", "titulo": "O Windows tentou salvar o despejo de uma tela azul e falhou",
                    "texto": "Normalmente é falta de espaço no disco C: ou o arquivo de paginação desligado/pequeno."})

    # Apps
    apps = {}
    for e in todos:
        if e["cat"] == "app" and e.get("app"):
            a = apps.setdefault(e["app"].lower(), {"nome": e["app"], "n": 0, "modulos": {}})
            a["n"] += e.get("n", 1)
            if e.get("modulo"):
                a["modulos"][e["modulo"]] = a["modulos"].get(e["modulo"], 0) + e.get("n", 1)
    for a in sorted(apps.values(), key=lambda a: -a["n"])[:3]:
        if a["n"] < 2:
            break
        mod = max(a["modulos"].items(), key=lambda kv: kv[1])[0] if a["modulos"] else None
        out.append({"sev": "info", "titulo": f"{a['nome']} fechou com erro {a['n']}×",
                    "texto": (f"O erro mais comum foi em {mod}. " if mod else "")
                    + "Se for sempre o mesmo app, o problema costuma ser dele (reinstale ou atualize). Se vários apps "
                      "diferentes fecham, pode ser memória instável ou driver.",
                    "ver": {"cat": "app", "busca": a["nome"]}})

    if any(e.get("memoria_baixa") for e in todos):
        out.append({"sev": "media", "titulo": "O Windows ficou com pouca memória",
                    "texto": "O evento diz qual programa estava usando mais memória. Programas podem fechar sozinhos "
                             "quando isso acontece."})
    lim = [e for e in todos if e.get("cpu_limitada")]
    if lim:
        out.append({"sev": "info", "titulo": f"O firmware limitou a velocidade do processador ({n(lim)}×)",
                    "texto": "Pode ser temperatura alta ou limite de energia (plano de energia, notebook na bateria)."})

    # Drivers/atualizações pouco antes do primeiro travamento
    graves = [e for e in todos if e["cat"] in ("telaazul", "desligamento")]
    if graves:
        primeiro = min(e.get("t0", e["t"]) for e in graves)
        antes = [e for e in todos if e["cat"] == "atualizacao" and not e.get("rotina") and "Falha" not in e["titulo"]
                 and primeiro - 3 * 86400 <= e["t"] <= primeiro]
        if antes:
            nomes = list(dict.fromkeys(e["titulo"].split(": ", 1)[-1] for e in antes))[:5]
            out.append({"sev": "info", "titulo": "Coisas instaladas pouco antes dos travamentos começarem",
                        "texto": "Nos 3 dias antes do primeiro travamento do período: " + "; ".join(nomes)
                        + ". Se o problema começou depois disso, desfazer essa instalação é um bom teste.",
                        "ver": {"cat": "atualizacao"}})

    hist = historico(despejos)
    vid = [g for g in hist if g["cat"] == "video"]
    t_vid = _incidentes(a["t"] for g in vid for a in g["arquivos"])
    n_vid = len(t_vid)
    if n_vid >= 3:
        desde_v, ult_v = min(t_vid), max(t_vid)
        mes = sum(1 for t in t_vid if t >= time.time() - 30 * 86400)
        out.append({"sev": "alta" if n_vid >= 10 else "media",
                    "titulo": f"O driver de vídeo já travou {n_vid} vezes desde {time.strftime('%m/%Y', time.localtime(desde_v))}",
                    "texto": f"É o que mostram os arquivos que o Windows guarda a cada travamento (o último em "
                             f"{_quando(ult_v)}; {mes} nos últimos 30 dias). Nessas vezes a tela pisca ou fica preta e o "
                             "Windows reinicia o driver. Como se repete há meses, vale testar outra versão do driver de "
                             "vídeo (instalação limpa), tirar overclock/undervolt da placa, conferir a temperatura dela e "
                             "se a fonte aguenta a placa.", "ver": {"aba": "historico", "filtro": "video"}})
    azuis_ant = [g for g in hist if g["cat"] == "telaazul"]
    if azuis_ant and not azuis:
        n_az = sum(g["n"] for g in azuis_ant)
        nomes_az = ", ".join(dict.fromkeys(g["nome"] or g["codigo_txt"] for g in azuis_ant))
        out.append({"sev": "info", "titulo": f"{n_az} {'tela azul antiga guardada' if n_az == 1 else 'telas azuis antigas guardadas'} pelo Windows",
                    "texto": f"De antes do período escolhido (a última em {_quando(max(g['ultimo'] for g in azuis_ant))}): "
                             f"{nomes_az}.", "ver": {"aba": "historico", "filtro": "telaazul"}})

    if not any(e["cat"] in ("telaazul", "desligamento", "hardware", "video", "disco") for e in todos):
        out.append({"sev": "info", "titulo": f"Nenhum travamento registrado nos últimos {dias} dias",
                    "texto": "Se o PC travou mesmo assim, ele pode ter congelado sem chegar a registrar nada, ou o "
                             "log do Windows pode ter sido apagado."})
    return out


# ------------------------------------------------------------------ juntando tudo

def _tamanho(b):
    if b >= 1024 ** 3:
        return f"{b / 1024 ** 3:.1f} GB"
    if b >= 1024 ** 2:
        return f"{b / 1024 ** 2:.1f} MB"
    return f"{max(1, round(b / 1024))} KB"


_TITULOS_DESPEJO = {
    0x141: "A placa de vídeo parou de responder e o Windows reiniciou o driver",
    0x117: "O driver de vídeo demorou demais pra responder e foi reiniciado",
    0x1B0: "O driver de vídeo falhou e o Windows o recuperou",
    0x1B8: "A tela ficou preta: o driver de vídeo falhou",
    0x193: "Erro no sistema gráfico do Windows",
    0x116: "O driver de vídeo não se recuperou de um travamento",
    0x144: "Erro no controlador USB 3",
    0x15F: "Um driver não respondeu ao suspender ou acordar",
}
# Pastas de LiveKernelReports com relatórios dos próprios fabricantes.
_PASTAS_DESPEJO = {"AMD_REPORT_UM": ("Relatório de erro do driver de vídeo da AMD", "video")}
_NOTA_FABRICANTE = " O driver da AMD grava esse relatório junto com os travamentos do driver de vídeo."


def _incidentes(ts, janela=180):
    """Horários de travamentos distintos: arquivos gravados com poucos minutos de diferença são um só."""
    out = []
    for t in sorted(ts):
        if not out or t - out[-1] > janela:
            out.append(t)
    return out


def historico(despejos):
    """Os arquivos de despejo agrupados por tipo de problema, do mais recente pro mais antigo."""
    grupos = {}
    for a in (despejos or {}).get("lista") or []:
        live = "LiveKernelReports" in a["caminho"]
        cod = a.get("codigo")
        pasta = (a.get("pasta") or "").upper()
        if live and pasta in _PASTAS_DESPEJO:
            chave, (titulo, grupo) = ("interno", pasta), _PASTAS_DESPEJO[pasta]
        else:
            grupo = BUGCHECKS.get(cod, (None, None))[1]
            if not live:
                titulo = "Tela azul" + (f": {nome_bugcheck(cod)}" if nome_bugcheck(cod) else "")
            else:
                titulo = _TITULOS_DESPEJO.get(cod) or ("Problema no driver de vídeo" if grupo == "video"
                                                      else "Erro interno do Windows")
            chave = ("telaazul" if not live else "interno", cod)
        g = grupos.get(chave)
        if g is None:
            g = grupos[chave] = {
                "tipo": "telaazul" if not live else "interno",
                "cat": "telaazul" if not live else ("video" if grupo == "video" else "outros"),
                "codigo": cod, "codigo_txt": f"0x{cod:08X}" if cod is not None else "código não lido",
                "nome": nome_bugcheck(cod) if cod is not None and not (live and pasta in _PASTAS_DESPEJO) else None,
                "titulo": titulo, "grupo": grupo,
                "explicacao": ((("Essa tela azul " if not live else
                                 "O Windows se recuperou sozinho (a tela pisca ou fica preta por uns segundos, ou o jogo "
                                 "fecha), mas isso ") + GRUPOS[grupo]) if grupo else "")
                              + (_NOTA_FABRICANTE if live and pasta in _PASTAS_DESPEJO else ""),
                "n": 0, "primeiro": a["t"], "ultimo": a["t"], "arquivos": [],
            }
        g["n"] += 1
        g["primeiro"] = min(g["primeiro"], a["t"])
        g["ultimo"] = max(g["ultimo"], a["t"])
        if len(g["arquivos"]) < 100:
            g["arquivos"].append({"caminho": a["caminho"], "t": a["t"], "tamanho": a["tamanho"], "params": a.get("params")})
    return sorted(grupos.values(), key=lambda g: -g["ultimo"])


def _por_dia(eventos, dias):
    """Quantos problemas importantes por dia (pro gráfico), contando cada ocorrência."""
    hoje = time.localtime()
    meia_noite = int(time.mktime((hoje.tm_year, hoje.tm_mon, hoje.tm_mday, 0, 0, 0, 0, 0, -1)))
    out = []
    for i in range(dias, -1, -1):  # o período começa no meio de um dia: inclui ele
        dia = time.localtime(meia_noite - i * 86400 + 12 * 3600)  # meio-dia: imune a horário de verão
        t = int(time.mktime((dia.tm_year, dia.tm_mon, dia.tm_mday, 0, 0, 0, 0, 0, -1)))
        out.append({"dia": time.strftime("%Y-%m-%d", time.localtime(t)), "t": t, "cats": {}})
    idx = {d["dia"]: d for d in out}
    for e in eventos:
        if e["cat"] not in IMPORTANTES:
            continue
        d = idx.get(time.strftime("%Y-%m-%d", time.localtime(e["t"])))
        if d:
            d["cats"][e["cat"]] = d["cats"].get(e["cat"], 0) + 1
    return out


_NUM_DISCO = re.compile(r"(?:\bDis(?:co|k) |\\Harddisk)(\d+)\b", re.I)


def _nomear_discos(eventos, discos):
    """Os eventos dizem "Disco 4"; acrescenta qual disco é (o modelo), que é o que a pessoa reconhece."""
    nomes = {str(k.get("numero")): k.get("nome") for k in discos if k.get("numero") not in (None, "") and k.get("nome")}
    for e in eventos:
        if e["cat"] != "disco" or not e.get("detalhe"):
            continue
        m = _NUM_DISCO.search(e["detalhe"])
        if not m or not nomes:
            continue
        if m.group(1) in nomes:
            e["detalhe"] += f" (Disco {m.group(1)} = {nomes[m.group(1)]})"
        else:
            e["detalhe"] += f" (o Disco {m.group(1)} não está conectado agora: pode ser um pendrive ou HD externo)"


def coletar(dias, admin, max_eventos=4000):
    dias = max(1, min(int(dias), 30))
    with ThreadPoolExecutor(max_workers=2) as ex:
        f_ev = ex.submit(ps.run, _EVENTOS, {"dias": dias, "max": max_eventos, "max_wer": 5000}, 240)
        f_pc = ex.submit(ps.run, _PC, None, 120)
        erros = {}
        limite = False
        try:
            r = f_ev.result() or {}
            principais = ps.as_list(r.get("eventos"))
            brutos = principais + ps.as_list(r.get("wer"))
            limite = bool(r.get("limite"))
        except Exception as e:  # noqa: BLE001 - mostra o motivo na tela
            principais, brutos, erros["eventos"] = [], [], str(e)
        try:
            pc = f_pc.result() or {}
        except Exception as e:  # noqa: BLE001
            pc, erros["pc"] = {}, str(e)
    for k in ("placa", "bios", "cpu", "memoria", "video", "discos", "paginacao"):
        if k in pc:
            pc[k] = ps.as_list(pc[k])
    brutos = [classificar(e) for e in brutos if isinstance(e, dict) and e.get("t")]
    brutos.sort(key=lambda e: -e["t"])
    _nomear_discos(brutos, pc.get("discos") or [])
    despejos = arquivos_despejo() if admin else {"lista": [], "negado": True}
    desde = int(time.time()) - dias * 86400
    individuais = _sem_duplicatas(_consolidar_despejos(brutos, despejos, desde))
    por_dia = _por_dia(individuais, dias)
    eventos = _agrupar(individuais)

    resumo = {}
    for e in eventos:
        r = resumo.setdefault(e["cat"], {"n": 0, "ultimo": 0})
        r["n"] += e.get("n", 1)
        r["ultimo"] = max(r["ultimo"], e["t"])
    return {
        "gerado": int(time.time()), "dias": dias, "admin": admin,
        "categorias": {k: {"rotulo": v[0], "cor": v[1]} for k, v in CATEGORIAS.items()},
        "importantes": list(IMPORTANTES),
        "resumo": resumo,
        "pistas": pistas(eventos, pc, despejos, dias),
        "eventos": eventos[:1500],
        "total_lidos": len(brutos), "limite": limite,
        "mais_antigo": min((e["t"] for e in principais if isinstance(e, dict) and e.get("t")), default=None),
        "despejos": {"negado": despejos.get("negado"), "total": len(despejos.get("lista") or [])},
        "historico": historico(despejos), "por_dia": por_dia, "pc": pc, "erros": erros,
    }


# ------------------------------------------------------------------ relatório em texto

def _data(t, seg=True):
    return time.strftime("%Y-%m-%d %H:%M:%S" if seg else "%Y-%m-%d %H:%M", time.localtime(t)) if t else "?"


def _gb(b):
    try:
        return f"{int(b) / 1024 ** 3:.0f} GB"
    except (TypeError, ValueError):
        return "?"


def _fuso():
    off = -time.altzone if time.daylight and time.localtime().tm_isdst else -time.timezone
    s = "+" if off >= 0 else "-"
    return f"UTC{s}{abs(off) // 3600:02d}:{abs(off) % 3600 // 60:02d}"


_TIPOS_DESPEJO = {0: "nenhum", 1: "completo", 2: "kernel", 3: "pequeno (minidump)", 7: "automático"}


def _secao_pc(pc):
    linhas = []
    w = pc.get("windows") or {}
    if w:
        build = f"{w.get('build')}.{w.get('ubr')}" if w.get("ubr") is not None else str(w.get("build"))
        linhas.append(f"- Windows: {w.get('nome')} {w.get('lancamento') or ''} (build {build}, {w.get('arquitetura')})".replace("  ", " "))
        if w.get("ligado_desde"):
            horas = (time.time() - w["ligado_desde"]) / 3600
            linhas.append(f"- Ligado desde: {_data(w['ligado_desde'], False)} (há {horas:.0f} h)")
    p = pc.get("pc") or {}
    if p:
        linhas.append(f"- Computador: {p.get('fabricante')} {p.get('modelo')}, {_gb(p.get('ram'))} de RAM")
    for b in pc.get("placa") or []:
        linhas.append(f"- Placa-mãe: {b.get('fabricante')} {b.get('modelo')} {b.get('versao') or ''}".rstrip())
    for b in pc.get("bios") or []:
        linhas.append(f"- BIOS: {b.get('fabricante')} {b.get('versao')}" + (f" de {_data(b['data'], False)[:10]}" if b.get("data") else ""))
    for c in pc.get("cpu") or []:
        linhas.append(f"- Processador: {c.get('nome')} ({c.get('nucleos')} núcleos, {c.get('threads')} threads)")
    mem = pc.get("memoria") or []
    if mem:
        desc = "; ".join(f"{m.get('local')}: {_gb(m.get('tamanho'))} {m.get('fabricante') or ''} {m.get('modelo') or ''} "
                         f"{m.get('velocidade')} MT/s (configurada {m.get('configurada')})".replace("  ", " ")
                         for m in mem)
        linhas.append(f"- Memória ({len(mem)} pentes): {desc}")
    for v in pc.get("video") or []:
        linhas.append(f"- Vídeo: {v.get('nome')}, driver {v.get('driver')}" + (f" de {_data(v['data'], False)[:10]}" if v.get("data") else ""))
    for k in pc.get("discos") or []:
        extra = []
        if k.get("temperatura"):
            extra.append(f"{k['temperatura']} °C (máx. {k.get('temperatura_max')})")
        if k.get("desgaste") is not None:
            extra.append(f"desgaste {k['desgaste']}%")
        if k.get("erros_leitura"):
            extra.append(f"{k['erros_leitura']} erros de leitura não corrigidos")
        linhas.append(f"- Disco: {k.get('nome')} ({k.get('tipo')}, {k.get('conexao')}, {_gb(k.get('tamanho'))}), "
                      f"saúde {k.get('saude')}, estado {k.get('estado')}, firmware {k.get('firmware')}"
                      + (", " + ", ".join(extra) if extra else ""))
    pag = pc.get("paginacao") or []
    if pag:
        linhas.append("- Arquivo de paginação: " + "; ".join(f"{x.get('arquivo')} {x.get('tamanho_mb')} MB (pico de uso {x.get('pico_mb')} MB)" for x in pag)
                      + (" (gerenciado pelo Windows)" if p.get("paginacao_auto") else ""))
    else:
        linhas.append("- Arquivo de paginação: nenhum" + (" (gerenciado pelo Windows)" if p.get("paginacao_auto") else ""))
    d = pc.get("despejo") or {}
    if d:
        linhas.append(f"- Despejo de memória em tela azul: {_TIPOS_DESPEJO.get(d.get('tipo'), d.get('tipo'))}, "
                      f"reiniciar sozinho: {'sim' if d.get('reiniciar') else 'não'}")
    return linhas


def relatorio(dados, descricao="", anonimo=True, versao=""):
    """Texto em Markdown pra copiar e mandar pra um técnico ou um assistente de IA."""
    cats = {k: v[0] for k, v in CATEGORIAS.items()}
    eventos = dados.get("eventos") or []
    r = []
    r.append("# Relatório de travamentos do Windows")
    r.append("")
    r.append(f"Gerado pelo Vigia {versao} em {_data(dados.get('gerado'))} ({_fuso()}), a partir do Visualizador de "
             f"Eventos do Windows, dos arquivos de despejo de memória e dos dados do hardware. Período: últimos "
             f"{dados.get('dias')} dias." + (f" Eventos mais antigos disponíveis: {_data(dados['mais_antigo'], False)}." if dados.get("mais_antigo") else ""))
    if anonimo:
        r.append("Nomes de usuário e do computador foram trocados por <usuário> e <computador>.")
    r.append("")
    r.append("## O que a pessoa relata")
    r.append("")
    r.append((descricao or "").strip() or "(não informado)")
    r.append("")
    r.append("## Resumo")
    r.append("")
    res = dados.get("resumo") or {}
    for k in ("desligamento", "telaazul", "hardware", "video", "disco", "app", "driver", "servico", "atualizacao"):
        x = res.get(k)
        r.append(f"- {cats[k]}: {x['n'] if x else 0}" + (f" (último: {_data(x['ultimo'], False)})" if x else ""))
    r.append("")
    if dados.get("pistas"):
        r.append("## Pistas automáticas do Vigia (heurísticas, não diagnóstico)")
        r.append("")
        for p in dados["pistas"]:
            r.append(f"- [{ {'alta': 'grave', 'media': 'atenção', 'info': 'info'}.get(p['sev'], p['sev']) }] {p['titulo']}: {p['texto']}")
        r.append("")
    pc = dados.get("pc") or {}
    if pc:
        r.append("## Computador")
        r.append("")
        r += _secao_pc(pc)
        r.append("")
    desp = dados.get("despejos") or {}
    hist = dados.get("historico") or []
    r.append("## Histórico de travamentos (arquivos de despejo que o Windows guardou)")
    r.append("")
    if hist:
        r.append("Inclui arquivos de antes do período. Tela azul = C:\\Windows\\Minidump ou MEMORY.DMP; "
                 "erro interno = C:\\Windows\\LiveKernelReports (o Windows se recuperou sem tela azul).")
        r.append("")
        for g in hist:
            nome = f"{g['codigo_txt']} {g['nome']}" if g.get("nome") else g["codigo_txt"]
            tipo = "tela azul" if g["tipo"] == "telaazul" else "erro interno sem tela azul"
            r.append(f"- {g['n']}× · {g['titulo']} · {nome} · {tipo} · primeira {_data(g['primeiro'], False)}, "
                     f"última {_data(g['ultimo'], False)}")
        r.append("")
        r.append("Arquivos mais recentes:")
        r.append("")
        recentes = sorted(((g, a) for g in hist for a in g["arquivos"]), key=lambda ga: -ga[1]["t"])[:25]
        for g, a in recentes:
            par = f" · parâmetros {', '.join(a['params'])}" if a.get("params") else ""
            r.append(f"- {_data(a['t'], False)} · {g['codigo_txt']}{' ' + g['nome'] if g.get('nome') else ''} · "
                     f"{a['caminho']} · {_tamanho(a['tamanho'])}{par}")
    elif desp.get("negado"):
        r.append("(não lidos: precisa de permissão de administrador)")
    else:
        r.append("Nenhum arquivo de despejo encontrado.")
    r.append("")
    def linha(e):
        quando = _data(e["t"])
        if e.get("n", 1) > 1:
            quando += f" (×{e['n']}, desde {_data(e['t0'], False)})"
        det = f" — {e['detalhe']}" if e.get("detalhe") else ""
        return f"- {quando} · {cats.get(e['cat'], e['cat'])} · {e['fonte']} {e['id']} ({NIVEL.get(e.get('nivel'), '?')}) · {e['titulo']}{det}"

    imp = [e for e in eventos if e["cat"] in IMPORTANTES]
    t_imp = [e["t"] for e in imp] + [e.get("t0", e["t"]) for e in imp]
    # Liga/desliga só perto de um problema (1 h antes ou depois): mostra se o PC reiniciou depois do erro.
    perto = [e for e in eventos if e["cat"] == "liga" and any(abs(e["t"] - t) <= 3600 for t in t_imp)]
    linha_tempo = sorted(imp + perto, key=lambda e: -e["t"])
    r.append("## Linha do tempo dos problemas (mais recente primeiro)")
    r.append("")
    r.append("Inclui os liga/desliga do Windows que aconteceram até 1 hora antes ou depois de um problema.")
    r.append("")
    r += [linha(e) for e in linha_tempo[:300]] or ["Nenhum travamento ou erro importante no período."]
    if len(linha_tempo) > 300:
        r.append(f"- … e mais {len(linha_tempo) - 300} itens mais antigos")
    r.append("")
    ligou = [e for e in eventos if e["cat"] == "liga" and e["fonte"] == "EventLog" and e["id"] == 6005]
    if ligou:
        r.append(f"O Windows foi ligado {len(ligou)} vezes no período.")
        r.append("")
    outros = [e for e in eventos if e["cat"] in ("servico", "outros", "driver", "atualizacao")
              and e["cat"] not in IMPORTANTES and not e.get("rotina")]
    if outros:
        r.append("## Outros erros e avisos do período (agrupados, os mais frequentes primeiro)")
        r.append("")
        for e in sorted(outros, key=lambda e: (-e.get("n", 1), -e["t"]))[:80]:
            det = f" — {e['detalhe']}" if e.get("detalhe") else ""
            r.append(f"- ×{e.get('n', 1)} · último {_data(e['t'], False)} · {cats.get(e['cat'], e['cat'])} · "
                     f"{e['fonte']} {e['id']} · {e['titulo']}{det}")
        r.append("")
    rotina = sum(e.get("n", 1) for e in eventos if e.get("rotina"))
    if rotina:
        r.append(f"Também houve {rotina} atualizações de rotina (definições do Defender e apps da Microsoft Store), "
                 "omitidas aqui.")
        r.append("")
    graves = [e for e in eventos if e["cat"] in ("desligamento", "telaazul", "hardware", "video", "disco", "app", "driver")][:40]
    if graves:
        r.append("## Mensagens completas dos eventos mais importantes")
        for e in graves:
            r.append("")
            r.append(f"### {_data(e['t'])} — {e['fonte']} {e['id']} ({NIVEL.get(e.get('nivel'), '?')})")
            r.append("")
            r.append("```")
            r.append((e.get("msg") or "(sem mensagem)").strip())
            if e.get("d"):
                r.append("")
                r += [f"{k}: {v}" for k, v in e["d"].items() if v not in ("", None)][:30]
            r.append("```")
        r.append("")
    texto = "\n".join(r)
    return anonimizar(texto) if anonimo else texto


def anonimizar(texto):
    nomes = {os.environ.get("USERNAME"), os.path.basename(os.environ.get("USERPROFILE", "")),
             os.environ.get("COMPUTERNAME"), os.environ.get("USERDOMAIN")}
    pc = (os.environ.get("COMPUTERNAME") or "").lower()
    dominio = (os.environ.get("USERDOMAIN") or "").lower()
    for nome in sorted((n for n in nomes if n and len(n) >= 2), key=len, reverse=True):
        troca = "<computador>" if nome.lower() in (pc, dominio) else "<usuário>"
        texto = re.sub(r"(?<![A-Za-z0-9])" + re.escape(nome) + r"(?![A-Za-z0-9])", troca, texto, flags=re.IGNORECASE)
    return re.sub(r"S-1-5-21-\d+-\d+-\d+-\d+", "<SID>", texto)
