"""Drivers e dispositivos: o que está com problema, o que está instalado e as versões guardadas.

Fontes (todas do próprio Windows, só leitura):
- Win32_PnPEntity: dispositivos com o "triângulo amarelo" do Gerenciador de Dispositivos;
- Win32_PnPSignedDriver: o driver de cada dispositivo (versão, data, quem fez, assinatura);
- Win32_SystemDriver: drivers que não são de dispositivo, instalados por programas (anti-cheat,
  RGB, monitoramento...), que estão entre as causas mais comuns de tela azul;
- pnputil /enum-drivers: os pacotes de driver guardados no Windows (inclusive versões antigas).

A única mudança possível é apagar um pacote guardado que nenhum dispositivo usa (pnputil
/delete-driver, sem /force: o Windows recusa se algum dispositivo estiver usando).
"""
import os
import re
import subprocess
import time
import winreg
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor

from . import ps
from .util import PASTA_WINDOWS, env_seguro, exe_sistema, tamanho_txt, texto_curto

CREATE_NO_WINDOW = 0x08000000
REPO = os.path.join(PASTA_WINDOWS, "System32", "DriverStore", "FileRepository")

_PS = r"""
function Unix($d) { if ($d) { [int64](($d.ToUniversalTime() - [datetime]'1970-01-01').TotalSeconds) } else { $null } }
$prob = @(Get-CimInstance Win32_PnPEntity -Filter 'ConfigManagerErrorCode <> 0' | Where-Object { $_.Present -ne $false } | ForEach-Object {
  @{ nome = $_.Name; classe = [string]$_.PNPClass; codigo = [int]$_.ConfigManagerErrorCode; fabricante = $_.Manufacturer; id = $_.PNPDeviceID }
})
$drv = @(Get-CimInstance Win32_PnPSignedDriver | Where-Object { $_.DeviceName } | ForEach-Object {
  @{ nome = $_.DeviceName; classe = [string]$_.DeviceClass; versao = $_.DriverVersion; data = (Unix $_.DriverDate)
     provedor = $_.DriverProviderName; fabricante = $_.Manufacturer; inf = $_.InfName; assinado = [bool]$_.IsSigned
     assinante = $_.Signer; id = $_.DeviceID }
})
$win = $env:SystemRoot
$prog = @()
foreach ($s in @(Get-CimInstance Win32_SystemDriver)) {
  if ($s.State -ne 'Running' -and @('Boot','System','Auto') -notcontains $s.StartMode) { continue }
  $p = [string]$s.PathName
  $p = $p -replace '^\\\?\?\\', '' -replace '^\\SystemRoot\\', ($win + '\') -replace '^System32\\', ($win + '\System32\') -replace '^"|"$', ''
  if (-not $p -or -not (Test-Path -LiteralPath $p)) { continue }
  if ($p -like '*\DriverStore\FileRepository\*') { continue }
  $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($p)
  if ($v.CompanyName -match 'Microsoft') { continue }
  $sig = $null; $quem = $null
  try { $a = Get-AuthenticodeSignature -LiteralPath $p; $sig = [string]$a.Status; if ($a.SignerCertificate) { $quem = $a.SignerCertificate.Subject } } catch { }
  $prog += @{ servico = $s.Name; nome = $s.DisplayName; caminho = $p; estado = [string]$s.State; inicio = [string]$s.StartMode
              empresa = $v.CompanyName; produto = $v.ProductName; versao = $v.FileVersion; assinatura = $sig; assinante = $quem
              data = (Unix (Get-Item -LiteralPath $p).LastWriteTime) }
}
Out-Json @{ problemas = $prob; drivers = $drv; programas = $prog }
"""

# Código do Gerenciador de Dispositivos -> (o que é, o que fazer)
CODIGOS = {
    1: ("Não está configurado direito.", "Atualize ou reinstale o driver."),
    3: ("O driver pode estar corrompido (ou faltou memória pra carregar).", "Reinstale o driver e reinicie."),
    10: ("Não consegue iniciar.", "Reinstale o driver (do site do fabricante). Se for USB, troque de porta ou de cabo."),
    12: ("Não acha recursos livres: está em conflito com outro dispositivo.", "Desative o que não usa ou atualize o BIOS."),
    14: ("Só funciona depois de reiniciar o PC.", "Reinicie o PC."),
    18: ("O driver precisa ser instalado de novo.", "Reinstale o driver."),
    19: ("A configuração dele no registro do Windows está danificada.", "Desinstale o dispositivo e reinicie pra ele ser instalado de novo."),
    21: ("O Windows está removendo o dispositivo.", "Reinicie o PC."),
    22: ("Está desativado.", "Se não foi você, ative de novo no Gerenciador de Dispositivos."),
    24: ("Não está presente, não funciona direito ou está sem driver.", "Confira a conexão e instale o driver."),
    28: ("Está sem driver.", "Instale o driver do site do fabricante (ou pelo Windows Update, nas atualizações opcionais)."),
    29: ("Está desativado no BIOS.", "Se precisa dele, ative no BIOS."),
    31: ("Não funciona direito: o Windows não conseguiu carregar o driver.", "Reinstale o driver."),
    32: ("O driver dele está desativado.", "Reinstale o driver."),
    33: ("O Windows não conseguiu identificar o que o dispositivo precisa.", "Pode ser defeito no aparelho; teste em outra porta ou PC."),
    37: ("O driver falhou ao iniciar.", "Reinstale ou atualize o driver."),
    38: ("Uma versão anterior do driver ainda está carregada.", "Reinicie o PC."),
    39: ("O driver está corrompido ou faltando.", "Reinstale o driver."),
    40: ("A informação do driver no registro está errada.", "Reinstale o driver."),
    41: ("O driver carregou, mas não encontrou o aparelho.", "Confira a conexão; se foi removido, pode ignorar."),
    42: ("Tem um dispositivo duplicado.", "Reinicie o PC."),
    43: ("O Windows parou o dispositivo porque ele relatou problemas.",
         "Em USB: troque de porta ou de cabo. Em placa de vídeo: reinstale o driver; se continuar, pode ser defeito."),
    44: ("Um programa ou serviço desligou o dispositivo.", "Reinicie o PC."),
    45: ("Não está conectado agora.", "Pode ignorar se você desconectou o aparelho."),
    47: ("Foi preparado pra remoção segura.", "Desconecte e conecte de novo."),
    48: ("O driver foi bloqueado por incompatibilidade.", "Procure uma versão mais nova do driver no site do fabricante."),
    49: ("O registro do Windows está grande demais.", "Desinstale dispositivos que não usa mais."),
    50: ("Esperando outro dispositivo.", "Reinicie o PC."),
    51: ("Esperando outro dispositivo iniciar.", "Resolva primeiro o outro dispositivo com problema."),
    52: ("A assinatura digital do driver não é válida.", "Instale o driver oficial (assinado) do fabricante."),
    54: ("Falhou e está sendo reiniciado.", "Se repete, reinstale o driver."),
}

CATEGORIAS = {
    "DISPLAY": "Vídeo", "MEDIA": "Som", "AUDIOENDPOINT": "Som", "NET": "Rede", "BLUETOOTH": "Bluetooth",
    "HDC": "Armazenamento", "SCSIADAPTER": "Armazenamento", "DISKDRIVE": "Armazenamento", "VOLUME": "Armazenamento",
    "STORAGEVOLUME": "Armazenamento", "CDROM": "Armazenamento", "USB": "USB", "USBDEVICE": "USB",
    "SYSTEM": "Placa-mãe e chipset", "PROCESSOR": "Placa-mãe e chipset", "FIRMWARE": "Placa-mãe e chipset",
    "HIDCLASS": "Teclado, mouse e controles", "KEYBOARD": "Teclado, mouse e controles",
    "MOUSE": "Teclado, mouse e controles", "XNACOMPOSITE": "Teclado, mouse e controles",
    "MONITOR": "Monitor", "CAMERA": "Câmera", "IMAGE": "Câmera", "PRINTER": "Impressora", "PRINTQUEUE": "Impressora",
    "SOFTWARECOMPONENT": "Componentes de software", "EXTENSION": "Componentes de software",
    "SOFTWAREDEVICE": "Componentes de software", "SECURITYDEVICES": "Segurança", "BIOMETRIC": "Segurança",
}

# Drivers de programas conhecidos (nome do arquivo sem extensão, minúsculo; prefixo com *).
CONHECIDOS = {
    "vgk": "Anti-cheat do Riot Vanguard (Valorant, League of Legends). Roda desde que o PC liga.",
    "easyanticheat*": "Anti-cheat EasyAntiCheat (vários jogos).",
    "bedaisy": "Anti-cheat BattlEye (vários jogos).",
    "xhunter1": "Anti-cheat XIGNCODE3 (jogos da Wellbia).",
    "ace-*": "Anti-cheat ACE (AntiCheatExpert, da Tencent).",
    "msio64": "Driver da MICSYS usado por programas de luzes RGB e de placa-mãe. Tem uma falha de segurança "
              "conhecida (CVE-2019-18845); se não usa o programa que o instalou, vale desinstalar.",
    "iomap64": "Driver da ASUS usado pelo Armoury Crate / AI Suite pra ler sensores e controlar a placa-mãe.",
    "asio*": "Driver da ASUS (AI Suite / Armoury Crate). Versões antigas têm falhas de segurança conhecidas.",
    "winring0*": "Driver genérico usado por programas de RGB e monitoramento. Tem falha de segurança conhecida "
                 "e o Microsoft Defender passou a avisar sobre ele.",
    "rtcore64": "Driver do MSI Afterburner / RivaTuner. Versões antigas têm falha de segurança conhecida.",
    "gdrv": "Driver da Gigabyte (programas da placa-mãe). Versões antigas têm falha de segurança conhecida.",
    "amdryzenmasterdriver*": "Driver do AMD Ryzen Master: consegue mudar clock e voltagem do processador. "
                             "Se você usa overclock ou undervolt por ele, teste sem.",
    "signalrgbdriver": "Driver do SignalRGB (controle de luzes RGB).",
    "vigembus": "Controle de videogame virtual (usado por DS4Windows, Steam e afins).",
    "steamstreaming*": "Som virtual do Steam (Remote Play).",
    "libusbk": "Driver USB genérico usado por ferramentas de controle, firmware e afins.",
    "cpuz*": "Driver do CPU-Z (lê informações do processador e da memória).",
    "hwinfo*": "Driver do HWiNFO (lê sensores).",
}


def _nota(caminho):
    n = os.path.splitext(os.path.basename(caminho or ""))[0].lower()
    for k, v in CONHECIDOS.items():
        if (k.endswith("*") and n.startswith(k[:-1])) or n == k:
            return v
    return ""


def _decod(b):
    return (b.decode("utf-16-le", "replace") if b.count(b"\x00") > len(b) // 4 else b.decode("utf-8", "replace")).strip()


def _pnputil(args, timeout=120):
    p = subprocess.run([exe_sistema("pnputil.exe")] + args, capture_output=True, timeout=timeout,
                       creationflags=CREATE_NO_WINDOW, env=env_seguro(), cwd=PASTA_WINDOWS)
    return p.returncode, p.stdout


def _pasta_pacote(oem):
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"DRIVERS\DriverDatabase\DriverInfFiles\{oem}") as k:
            v = winreg.QueryValueEx(k, "Active")[0]
    except OSError:
        return None
    if not isinstance(v, str) or not re.fullmatch(r"[\w.\-]+", v):
        return None
    p = os.path.join(REPO, v)
    return p if os.path.isdir(p) else None


def _tamanho_pasta(p):
    total = 0
    for raiz, pastas, arquivos in os.walk(p):
        for a in arquivos:
            try:
                total += os.stat(os.path.join(raiz, a), follow_symlinks=False).st_size
            except OSError:
                pass
    return total


def _data_versao(txt):
    """'12/10/2026 32.0.21045.35002' -> (unix, '32.0.21045.35002')"""
    m = re.match(r"\s*(\d{1,2})/(\d{1,2})/(\d{4})\s+(.*)", txt or "")
    if not m:
        return None, (txt or "").strip()
    try:
        t = time.mktime((int(m.group(3)), int(m.group(1)), int(m.group(2)), 12, 0, 0, 0, 0, -1))
    except (OverflowError, ValueError):
        t = None
    return t, m.group(4).strip()


def pacotes():
    """Pacotes de driver guardados no Windows (os de fora da Microsoft que vêm com o Windows)."""
    rc, out = _pnputil(["/enum-drivers", "/devices", "/format", "xml"])
    if rc != 0 or not out.strip():
        raise RuntimeError("O pnputil não listou os drivers: " + _decod(out)[:200])
    raiz = ET.fromstring(out.decode("utf-8", "replace").lstrip("\ufeff"))
    lista = []
    for d in raiz.findall("Driver"):
        oem = d.get("DriverName") or ""
        if not re.fullmatch(r"oem\d{1,5}\.inf", oem, re.I):
            continue
        data, versao = _data_versao(d.findtext("DriverVersion"))
        devs = [{"nome": x.findtext("DeviceDescription") or "", "estado": x.findtext("Status") or ""}
                for x in d.findall("Devices/Device")]
        lista.append({"oem": oem.lower(), "original": d.findtext("OriginalName") or "",
                      "provedor": d.findtext("ProviderName") or "", "classe": d.findtext("ClassName") or "",
                      "data": data, "versao": versao, "assinante": d.findtext("SignerName") or "",
                      "dispositivos": devs[:20], "pasta": _pasta_pacote(oem)})
    with ThreadPoolExecutor(max_workers=4) as ex:
        tamanhos = list(ex.map(lambda x: _tamanho_pasta(x["pasta"]) if x["pasta"] else 0, lista))
    for x, t in zip(lista, tamanhos):
        x["tamanho"] = t
        estados = {d["estado"] for d in x["dispositivos"]}
        x["em_uso"] = bool(estados & {"Started", "Stopped"})
    # Versão antiga: nenhum dispositivo usa (nem um desconectado), e outro pacote do mesmo fabricante e
    # tipo está em uso e é mais novo. O de um aparelho desconectado (um pendrive, ou a placa de vídeo do
    # processador desligada no BIOS) pode ser o único driver que serve pra ele: não entra como antigo.
    for x in lista:
        x["situacao"] = "em_uso" if x["em_uso"] else ("desconectado" if x["dispositivos"] else "sem_uso")
        if x["situacao"] != "sem_uso":
            continue
        irmaos = [y for y in lista if y["em_uso"] and y["provedor"] == x["provedor"] and y["classe"] == x["classe"]
                  and (y["data"] or 0) > (x["data"] or 0)]
        if irmaos:
            x["situacao"] = "antigo"
            x["substituto"] = max(irmaos, key=lambda y: y["data"] or 0)["versao"]
    lista.sort(key=lambda x: ({"antigo": 0, "sem_uso": 1, "desconectado": 2, "em_uso": 3}[x["situacao"]], -x["tamanho"]))
    return lista


def coletar():
    with ThreadPoolExecutor(max_workers=2) as ex:
        f_ps = ex.submit(ps.run, _PS, None, 240)
        f_pac = ex.submit(pacotes)
        erros = {}
        try:
            r = f_ps.result() or {}
        except Exception as e:  # noqa: BLE001
            r, erros["dispositivos"] = {}, str(e)
        try:
            pac = f_pac.result()
        except Exception as e:  # noqa: BLE001
            pac, erros["pacotes"] = [], str(e)
    problemas = []
    for p in ps.as_list(r.get("problemas")):
        o, f = CODIGOS.get(p.get("codigo"), ("Está com problema.", "Reinstale o driver."))
        problemas.append({**p, "explicacao": o, "fazer": f, "desativado": p.get("codigo") in (22, 29)})
    vistos, drivers = set(), []
    for d in ps.as_list(r.get("drivers")):
        k = (d.get("inf"), d.get("nome"))
        if k in vistos:
            continue
        vistos.add(k)
        d["categoria"] = CATEGORIAS.get((d.get("classe") or "").upper(), "Outros")
        d["microsoft"] = bool(re.match(r"microsoft", d.get("provedor") or "", re.I))
        drivers.append(d)
    programas = []
    for p in ps.as_list(r.get("programas")):
        p["nota"] = _nota(p.get("caminho"))
        programas.append(p)
    programas.sort(key=lambda p: (p.get("estado") != "Running", (p.get("nome") or "").lower()))
    return {"gerado": time.time(), "problemas": problemas, "drivers": drivers, "programas": programas,
            "pacotes": pac, "erros": erros}


REMOVIVEIS = ("antigo", "sem_uso")


def remover_pacotes(oems, confirmar):
    """Apaga pacotes guardados que nenhum dispositivo usa.

    A lista é lida de novo na hora (a da tela pode estar velha) e só entram os antigos e os sem
    uso: nunca os em uso nem os de um aparelho desconectado (pode ser o único driver dele).
    confirmar(texto) pergunta na janela protegida do motor e levanta exceção se a resposta for não."""
    pedidos = {o.lower() for o in (oems if isinstance(oems, list) else [])[:500]
               if isinstance(o, str) and re.fullmatch(r"oem\d{1,5}\.inf", o, re.I)}
    if not pedidos:
        raise ValueError("Escolha o que apagar.")
    lista = pacotes()
    alvo = [p for p in lista if p["oem"] in pedidos and p["situacao"] in REMOVIVEIS
            and not p["em_uso"] and not p["dispositivos"]]
    if not alvo:
        raise ValueError("Nenhum desses pacotes pode ser apagado agora (estão em uso ou já não existem). Atualize a tela.")
    linhas = [f"   • {texto_curto(p['provedor'] or '?', 40)} · {texto_curto(p['classe'], 24)} "
              f"{texto_curto(p['versao'], 24)} ({p['oem']}, {tamanho_txt(p['tamanho'])})" for p in alvo[:10]]
    if len(alvo) > 10:
        linhas.append(f"   … e mais {len(alvo) - 10}")
    confirmar(f"Apagar {len(alvo)} {'versão guardada' if len(alvo) == 1 else 'versões guardadas'} de driver "
              f"({tamanho_txt(sum(p['tamanho'] for p in alvo))})?\n\n" + "\n".join(linhas)
              + "\n\nNenhum aparelho usa essas versões. Pra ter uma de volta, só instalando de novo pelo site "
                "do fabricante.")
    feitos, bytes_, falhas = 0, 0, []
    for p in alvo:
        rc, out = _pnputil(["/delete-driver", p["oem"]], timeout=180)
        if rc == 0:
            feitos += 1
            bytes_ += p["tamanho"]
        else:
            falhas.append({"oem": p["oem"], "erro": _decod(out)[-300:]})
    return {"feitos": feitos, "bytes": bytes_, "falhas": falhas, "ignorados": len(pedidos) - len(alvo)}
