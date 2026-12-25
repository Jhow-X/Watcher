"""Ficha do PC: o que tem dentro dele e o que está configurado abaixo do que o hardware aguenta.

Só lê (WMI e registro). As checagens são as que costumam passar batido: memória rodando abaixo
da velocidade dos pentes (XMP/DOCP desligado), um pente só, virtualização desligada no BIOS,
Secure Boot desligado, BIOS e driver de vídeo antigos.
"""
import re
import threading
import time
import winreg

from . import ps, winapi
from .util import texto_curto

_PS = r"""
function Cim($c, $ns) { try { if ($ns) { @(Get-CimInstance -Namespace $ns -ClassName $c -ErrorAction Stop) } else { @(Get-CimInstance -ClassName $c -ErrorAction Stop) } } catch { @() } }
function U($d) { if ($d) { ([DateTimeOffset]$d).ToUnixTimeSeconds() } else { $null } }
$os = Cim Win32_OperatingSystem | Select-Object -First 1
$cs = Cim Win32_ComputerSystem | Select-Object -First 1
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
$vram = @{}
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}' -ErrorAction SilentlyContinue | ForEach-Object {
  $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
  if ($p.DriverDesc -and $p.'HardwareInformation.qwMemorySize') { $vram[[string]$p.DriverDesc] = [int64]$p.'HardwareInformation.qwMemorySize' } }
$discos = @()
try { $discos = @(Get-PhysicalDisk -ErrorAction Stop | ForEach-Object { @{ numero = [string]$_.DeviceId; nome = $_.FriendlyName
  tipo = [string]$_.MediaType; conexao = [string]$_.BusType; tamanho = [int64]$_.Size; saude = [string]$_.HealthStatus } }) } catch { }
Out-Json ([ordered]@{
  windows = [ordered]@{ nome = $os.Caption; versao = $os.Version; build = $os.BuildNumber; ubr = $cv.UBR; lancamento = $cv.DisplayVersion
    arquitetura = $os.OSArchitecture; instalado = U $os.InstallDate; ligado_desde = U $os.LastBootUpTime }
  pc = [ordered]@{ fabricante = $cs.Manufacturer; modelo = $cs.Model; ram = [int64]$cs.TotalPhysicalMemory; hipervisor = [bool]$cs.HypervisorPresent }
  placa = @(Cim Win32_BaseBoard | ForEach-Object { [ordered]@{ fabricante = $_.Manufacturer; modelo = $_.Product } })
  bios = @(Cim Win32_BIOS | ForEach-Object { [ordered]@{ fabricante = $_.Manufacturer; versao = $_.SMBIOSBIOSVersion; data = U $_.ReleaseDate } })
  cpu = @(Cim Win32_Processor | ForEach-Object { [ordered]@{ nome = ([string]$_.Name).Trim(); nucleos = $_.NumberOfCores
    threads = $_.NumberOfLogicalProcessors; mhz = $_.MaxClockSpeed; virtualizacao = $_.VirtualizationFirmwareEnabled } })
  slots = (Cim Win32_PhysicalMemoryArray | Measure-Object -Property MemoryDevices -Sum).Sum
  memoria = @(Cim Win32_PhysicalMemory | ForEach-Object { [ordered]@{ local = $_.DeviceLocator; tamanho = [int64]$_.Capacity
    velocidade = $_.Speed; configurada = $_.ConfiguredClockSpeed; tipo = $_.SMBIOSMemoryType
    fabricante = ([string]$_.Manufacturer).Trim(); modelo = ([string]$_.PartNumber).Trim() } })
  video = @(Cim Win32_VideoController | ForEach-Object { [ordered]@{ nome = $_.Name; driver = $_.DriverVersion; data = U $_.DriverDate
    vram = $vram[[string]$_.Name]; hz = $_.CurrentRefreshRate; largura = $_.CurrentHorizontalResolution; altura = $_.CurrentVerticalResolution } })
  discos = $discos
})
"""

TIPOS_MEMORIA = {20: "DDR", 21: "DDR2", 24: "DDR3", 26: "DDR4", 34: "DDR5", 35: "LPDDR5"}
# Velocidades que aparecem no código do modelo dos pentes (ex.: CMW16GX4M2C3600C18 -> 3600)
_VELOCIDADES = r"(?<!\d)(2400|2666|2800|2933|3000|3200|3333|3466|3600|3733|3800|3866|4000|4133|4266|4400|4600|4800|5200|5600|6000|6200|6400|6600|6800|7200|7600|8000)(?!\d)"


def _secure_boot():
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\SecureBoot\State") as k:
            return winreg.QueryValueEx(k, "UEFISecureBootEnabled")[0] == 1
    except OSError:
        return None


def _hvci():
    """Integridade da Memória (proteção de núcleo) ligada no registro?"""
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity") as k:
            return winreg.QueryValueEx(k, "Enabled")[0] == 1
    except OSError:
        return None


def _anos(t):
    return (time.time() - t) / (365.25 * 86400) if isinstance(t, (int, float)) and t > 0 else None


def checagens(d):
    """[{sev: media|info|ok, titulo, texto}] do que vale saber."""
    out = []
    mem = [m for m in d.get("memoria") or [] if isinstance(m, dict)]
    # Memória abaixo da velocidade dos pentes
    conf = min((m.get("configurada") or 0 for m in mem), default=0)
    nominal = 0
    for m in mem:
        achou = re.findall(_VELOCIDADES, m.get("modelo") or "")
        nominal = max([nominal, m.get("velocidade") or 0] + [int(x) for x in achou])
    if mem and conf and nominal and conf < nominal * 0.9:
        out.append({"sev": "media", "id": "xmp", "titulo": f"A memória roda a {conf} MT/s, mas os pentes são de {nominal}",
                    "texto": "O perfil de velocidade (XMP, ou DOCP/EXPO nas placas AMD) está desligado no BIOS. Ligar "
                             "costuma dar uns 5 a 15% a mais em jogos. Se o PC anda desligando ou travando sozinho, "
                             "resolva isso antes: memória mais rápida também pode deixar o PC instável."})
    elif mem and conf:
        out.append({"sev": "ok", "id": "xmp", "titulo": f"A memória roda na velocidade dos pentes ({conf} MT/s)", "texto": ""})
    # Canais
    if len(mem) == 1:
        out.append({"sev": "media", "id": "canal", "titulo": "Só tem um pente de memória",
                    "texto": "Com um pente o processador usa só um canal de memória (metade da velocidade). Dois "
                             "pentes iguais rendem bem mais, principalmente em jogos e no vídeo integrado."})
    slots = d.get("slots") or 0
    locais = [str(m.get("local") or "") for m in mem]
    if len(mem) == 2 and slots == 4 and all(re.search(r"[AB]_?1$|[AB]1$", l, re.I) for l in locais):
        out.append({"sev": "info", "id": "slots", "titulo": "Os pentes estão nos slots A1 e B1",
                    "texto": "Na maioria das placas de 4 slots, o manual manda usar A2 e B2 (o 2º e o 4º) com dois "
                             "pentes: é onde a memória atinge a velocidade máxima com mais estabilidade. Confira no "
                             "manual da sua placa antes de mudar."})
    # Virtualização
    cpu = (d.get("cpu") or [{}])[0] if d.get("cpu") else {}
    hip = (d.get("pc") or {}).get("hipervisor")
    if cpu.get("virtualizacao") is False and not hip:
        amd = "amd" in (cpu.get("nome") or "").lower()
        out.append({"sev": "info", "id": "virt",
                    "titulo": f"A virtualização ({'SVM' if amd else 'VT-x'}) está desligada no BIOS",
                    "texto": "Sem ela não funcionam a Integridade da Memória do Windows (proteção contra drivers "
                             "maliciosos), o WSL, a Área Restrita do Windows e emuladores de Android. Não deixa o PC "
                             f"mais lento: dá pra ligar no BIOS, em {'SVM Mode' if amd else 'Intel Virtualization Technology'}."})
    elif cpu.get("virtualizacao") or hip:
        out.append({"sev": "ok", "id": "virt", "titulo": "Virtualização ligada", "texto": ""})
    # Secure Boot e Integridade da Memória
    sb = d.get("secure_boot")
    if sb is False and d.get("firmware") == "UEFI":
        out.append({"sev": "info", "id": "secureboot", "titulo": "Secure Boot desligado",
                    "texto": "Ele impede que um programa malicioso carregue antes do Windows. Alguns jogos com "
                             "anti-cheat exigem ele ligado no Windows 11. Dá pra ligar no BIOS (às vezes junto com "
                             "o modo de inicialização UEFI, sem CSM)."})
    elif sb:
        out.append({"sev": "ok", "id": "secureboot", "titulo": "Secure Boot ligado", "texto": ""})
    if d.get("hvci"):
        out.append({"sev": "ok", "id": "hvci", "titulo": "Integridade da Memória ligada", "texto": ""})
    # BIOS antigo
    bios = (d.get("bios") or [{}])[0] if d.get("bios") else {}
    a = _anos(bios.get("data"))
    if a and a >= 2:
        out.append({"sev": "info", "id": "bios", "titulo": f"O BIOS é de {time.strftime('%m/%Y', time.localtime(bios['data']))}",
                    "texto": "Versões novas do BIOS corrigem travamentos, compatibilidade de memória e falhas de "
                             "segurança. Veja no site da fabricante da placa-mãe se tem uma mais nova e siga as "
                             "instruções dela (não desligue o PC durante a atualização)."})
    # Driver de vídeo antigo
    for v in d.get("video") or []:
        a = _anos(v.get("data"))
        if a and a >= 0.75 and not re.search(r"microsoft|basic|remote|virtual", v.get("nome") or "", re.I):
            out.append({"sev": "info", "id": "video", "titulo": f"O driver de vídeo é de {time.strftime('%m/%Y', time.localtime(v['data']))}",
                        "texto": f"{texto_curto(v.get('nome') or '', 60)}: drivers novos costumam corrigir travamentos "
                                 "e melhorar jogos recentes. Baixe pelo site da AMD, NVIDIA ou Intel."})
    return out


class Ficha:
    def __init__(self):
        self.lock = threading.Lock()
        self._c = (0, None)

    def ver(self, atualizar=False):
        with self.lock:
            t, c = self._c
            if c and time.time() - t < 600 and not (atualizar and time.time() - t > 5):
                return c
            d = ps.run(_PS, timeout=120) or {}
            for k in ("placa", "bios", "cpu", "memoria", "video", "discos"):
                d[k] = [x for x in ps.as_list(d.get(k)) if isinstance(x, dict)]
            d["secure_boot"] = _secure_boot()
            d["hvci"] = _hvci()
            d["firmware"] = winapi.tipo_firmware()
            for m in d["memoria"]:
                m["tipo_txt"] = TIPOS_MEMORIA.get(m.get("tipo"), "")
            d["checagens"] = checagens(d)
            d["gerado"] = time.time()
            self._c = (time.time(), d)
            return d
