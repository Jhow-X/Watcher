"""Armazenamento: o que está ocupando espaço, limpeza do que o Windows acumula e saúde dos discos.

- Limpeza: só categorias fixas (temporários, cache do Windows Update, arquivos de travamento,
  cache de shaders...), nunca um caminho vindo da página. Cada item é aberto sem seguir
  junções e só é apagado se o caminho real dele continua dentro da pasta da categoria
  (winapi.Item): o motor roda como administrador e algumas dessas pastas qualquer programa
  consegue mexer.
- As pastas do usuário vêm do registro do Windows (HKLM, que só o administrador muda), não de
  variáveis de ambiente.
- A Lixeira é esvaziada apagando a pasta dela direto (com a mesma proteção), sem as funções do
  Explorer: elas carregam extensões que qualquer programa do usuário pode registrar, e o motor é
  administrador.
- Apagar pede um "Sim" na janela protegida do motor (outros programas não conseguem clicar nela).
- Pula arquivos que o Windows marcou pra mexer no próximo reinício, e o cache do Windows Update
  quando tem atualização esperando reiniciar.
- Pastas grandes: lê o disco em segundo plano, sem seguir junções e sem contar arquivos que
  estão só na nuvem (OneDrive).
- Saúde: o contador de confiabilidade dos discos (desgaste, temperatura, erros) e os avisos de
  disco do log do Windows.
"""
import heapq
import json
import os
import re
import threading
import time
import winreg

from . import ps, winapi
from .util import PASTA_WINDOWS, PROGRAM_DATA, UNIDADE_SISTEMA, norm_disco as _n, tamanho_txt, under

NUVEM = 0x400000 | 0x40000 | 0x1000  # RECALL_ON_DATA_ACCESS, RECALL_ON_OPEN, OFFLINE
LIMIAR_PASTA = 16 * 1024 ** 2         # pastas menores que isso entram como "outras pastas pequenas"
DIA = 86400


def perfil_usuario():
    """Pasta do usuário (C:\\Users\\nome), lida do registro da máquina pelo SID do processo."""
    sid = winapi.sid_usuario()
    if not sid:
        return None
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList" + "\\" + sid) as k:
            v = winreg.QueryValueEx(k, "ProfileImagePath")[0]
    except OSError:
        return None
    v = re.sub(r"(?i)%systemdrive%", UNIDADE_SISTEMA, str(v))
    return v if re.match(r"^[A-Za-z]:\\", v) and "%" not in v else None


def _bases():
    return {"usuario": perfil_usuario(), "windows": PASTA_WINDOWS, "programdata": PROGRAM_DATA,
            "raiz": UNIDADE_SISTEMA + "\\"}


CATEGORIAS = [
    {"id": "temp", "nome": "Arquivos temporários", "idade": DIA,
     "desc": "Sobras de instaladores e programas. Só entra o que tem mais de 1 dia (o resto pode estar em uso).",
     "pastas": [("usuario", r"AppData\Local\Temp"), ("windows", "Temp")]},
    {"id": "update", "nome": "Downloads do Windows Update",
     "desc": "Atualizações que já foram baixadas e instaladas. Se uma estiver baixando agora, ela recomeça.",
     "pastas": [("windows", r"SoftwareDistribution\Download")]},
    {"id": "entrega", "nome": "Otimização de Entrega",
     "desc": "Cópias de atualizações que o Windows guarda pra compartilhar com outros PCs.",
     "pastas": [("windows", r"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache")],
     "especial": "entrega"},
    {"id": "despejos", "nome": "Arquivos de travamento",
     "desc": "Os arquivos que o Windows guarda quando trava (telas azuis, driver de vídeo, apps). "
             "Copie o relatório dos Logs antes, se ainda for investigar.",
     "pastas": [("windows", "LiveKernelReports"), ("windows", "Minidump"),
                ("programdata", r"Microsoft\Windows\WER\ReportArchive"), ("programdata", r"Microsoft\Windows\WER\ReportQueue"),
                ("usuario", r"AppData\Local\CrashDumps"), ("usuario", r"AppData\Local\Microsoft\Windows\WER\ReportArchive")],
     "arquivos": [("windows", "MEMORY.DMP")]},
    {"id": "shaders", "nome": "Cache de shaders",
     "desc": "Os jogos e o driver de vídeo montam de novo. O primeiro carregamento de cada jogo fica mais lento.",
     "pastas": [("usuario", r"AppData\Local\D3DSCache"), ("usuario", r"AppData\Local\AMD\DxCache"),
                ("usuario", r"AppData\Local\AMD\DxcCache"), ("usuario", r"AppData\Local\AMD\VkCache"),
                ("usuario", r"AppData\Local\AMD\GLCache"), ("usuario", r"AppData\Local\NVIDIA\DXCache"),
                ("usuario", r"AppData\Local\NVIDIA\GLCache"), ("usuario", r"AppData\LocalLow\NVIDIA\PerDriverVersion\DXCache")]},
    {"id": "instaladores", "nome": "Instaladores de driver extraídos",
     "desc": "Os instaladores da AMD e da NVIDIA extraem os arquivos em C:\\AMD e C:\\NVIDIA e deixam lá.",
     "pastas": [("raiz", "AMD"), ("raiz", "NVIDIA")]},
    {"id": "lixeira", "nome": "Lixeira", "desc": "Os arquivos que você apagou. Esvaziar apaga de vez.",
     "especial": "lixeira"},
]

# Avisos que vão na janela de confirmação, por categoria.
_AVISO_LIMPEZA = {
    "lixeira": "não dá pra recuperar depois",
    "despejos": "somem do Histórico dos Logs: copie o relatório antes, se ainda for investigar",
    "shaders": "os jogos demoram mais pra abrir na primeira vez",
    "update": "se uma atualização estiver baixando, ela recomeça",
}


def _lixeiras():
    """A pasta da Lixeira deste usuário em cada disco (X:\\$Recycle.Bin\\<SID>)."""
    sid = winapi.sid_usuario()
    if not sid or not re.fullmatch(r"S-1-[0-9-]+", sid):
        return []
    return [f"{u}\\$Recycle.Bin\\{sid}" for u in winapi.unidades_fixas()]


def _renomear_pendentes():
    """Arquivos que o Windows vai mover ou apagar no próximo reinício (instaladores e atualizações
    deixam isso marcado). Apagar um deles antes pode quebrar a instalação."""
    out = set()
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager") as k:
            for nome in ("PendingFileRenameOperations", "PendingFileRenameOperations2"):
                try:
                    vals = winreg.QueryValueEx(k, nome)[0]
                except OSError:
                    continue
                for v in vals if isinstance(vals, list) else []:
                    v = str(v or "").lstrip("!")
                    if v.startswith("\\??\\"):
                        v = v[4:]
                    if re.match(r"^[A-Za-z]:\\", v):
                        out.add(_n(v))
    except OSError:
        pass
    return out


def _reinicio_pendente():
    """O Windows Update (ou outra atualização do sistema) está esperando o PC reiniciar?"""
    for chave in (r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
                  r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"):
        try:
            winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, chave).Close()
            return True
        except OSError:
            pass
    return False

INFORMATIVOS = [
    {"id": "windows_old", "nome": "Instalação anterior do Windows (Windows.old)", "pasta": ("raiz", "Windows.old"),
     "desc": "Fica depois de uma atualização grande, pra poder voltar. Apague por Configurações > Sistema > "
             "Armazenamento > Arquivos temporários."},
    {"id": "hiberfil", "nome": "Hibernação (hiberfil.sys)", "arquivo": "hiberfil.sys",
     "desc": "Usado pela hibernação e pela Inicialização Rápida. Some se desligar a hibernação (powercfg /h off)."},
    {"id": "pagefile", "nome": "Arquivo de paginação (pagefile.sys)", "arquivo": "pagefile.sys",
     "desc": "Memória extra em disco. Não apague: o Windows precisa dele, inclusive pra salvar os arquivos de travamento."},
    {"id": "downloads", "nome": "Sua pasta Downloads", "pasta": ("usuario", "Downloads"),
     "desc": "Seus arquivos: o Vigia não mexe. Vale olhar se tem instaladores velhos."},
]


def _caminho(base, rel):
    b = _bases().get(base)
    return os.path.join(b, rel) if b else None


def _criado(st):
    return max(st.st_mtime, getattr(st, "st_birthtime", 0) or st.st_ctime)


def medir(pasta, idade=0, parar=None):
    """(bytes, bytes que dá pra limpar, arquivos) sem seguir junções."""
    total = limpavel = n = 0
    limite = time.time() - idade
    pilha = [pasta]
    while pilha:
        if parar and parar():
            break
        p = pilha.pop()
        try:
            it = os.scandir(p)
        except OSError:
            continue
        with it:
            for e in it:
                try:
                    if e.is_symlink() or e.is_junction():
                        continue
                    if e.is_dir(follow_symlinks=False):
                        pilha.append(e.path)
                        continue
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if st.st_file_attributes & NUVEM:
                    continue
                total += st.st_size
                n += 1
                if not idade or _criado(st) < limite:
                    limpavel += st.st_size
    return total, limpavel, n


def _tamanho_raiz(nome):
    """Tamanho de um arquivo na raiz do disco do sistema (hiberfil.sys etc.) sem abrir o arquivo."""
    try:
        with os.scandir(UNIDADE_SISTEMA + "\\") as it:
            for e in it:
                if e.name.lower() == nome.lower():
                    return e.stat(follow_symlinks=False).st_size
    except OSError:
        pass
    return None


# ------------------------------------------------------------------ apagar com segurança

def _limpar_pasta(raiz, idade, conta, pendentes=frozenset(), manter=()):
    """Apaga o conteúdo de `raiz` (a pasta fica). conta: {'bytes', 'itens', 'pulados'}.
    pendentes: arquivos marcados pro próximo reinício (não mexe). manter: nomes que ficam na raiz."""
    try:
        with winapi.Item(raiz) as r:
            if r.atalho or not r.pasta or _n(r.caminho_real()) != _n(raiz):
                conta["pulados"] += 1
                return
    except OSError:
        return  # não existe (ou não dá pra abrir): nada pra fazer
    limite = time.time() - idade
    _limpar_dentro(_n(raiz), raiz, limite if idade else None, conta, 0, pendentes, {m.lower() for m in manter})


def _limpar_dentro(raiz_n, pasta, limite, conta, prof, pendentes=frozenset(), manter=frozenset()):
    if prof > 64:
        return
    try:
        nomes = [e.name for e in os.scandir(pasta)]
    except OSError:
        return
    for nome in nomes:
        if prof == 0 and nome.lower() in manter:
            continue
        p = os.path.join(pasta, nome)
        try:
            it = winapi.Item(p)
        except OSError:
            conta["pulados"] += 1  # em uso por outro programa
            continue
        try:
            real = it.caminho_real()
            if not real or not under(_n(real), raiz_n) or _n(real) == raiz_n:
                conta["pulados"] += 1  # trocado por um atalho pra fora da pasta: não toca
                continue
            if _n(real) in pendentes:
                conta["pulados"] += 1  # o Windows vai mexer nele no próximo reinício
                continue
            if it.atalho:  # junção ou link dentro da pasta: apaga só o atalho, nunca o destino
                if it.apagar():
                    conta["itens"] += 1
                continue
            if it.pasta:
                it.fechar()
                _limpar_dentro(raiz_n, real, limite, conta, prof + 1, pendentes)
                try:
                    with winapi.Item(real) as d:
                        r2 = d.caminho_real()
                        if (r2 and under(_n(r2), raiz_n) and _n(r2) != raiz_n and not d.atalho
                                and (limite is None or d.modificado < limite)):
                            d.apagar()  # só some se ficou vazia
                except OSError:
                    pass
                continue
            if limite is not None and it.modificado >= limite:
                continue
            tam = it.tamanho
            if it.apagar():
                conta["bytes"] += tam
                conta["itens"] += 1
            else:
                conta["pulados"] += 1
        finally:
            it.fechar()


def _apagar_arquivo(caminho, conta):
    try:
        with winapi.Item(caminho) as it:
            if it.pasta or it.atalho or _n(it.caminho_real()) != _n(caminho):
                conta["pulados"] += 1
                return
            tam = it.tamanho
            if it.apagar():
                conta["bytes"] += tam
                conta["itens"] += 1
    except OSError:
        pass


# ------------------------------------------------------------------ espaço e limpeza

_VOLUMES = r"""
$out = @()
foreach ($v in @(Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter -and $_.DriveType -eq 'Fixed' })) {
  $disco = $null
  try { $disco = (Get-Partition -DriveLetter $v.DriveLetter -ErrorAction Stop | Get-Disk -ErrorAction Stop) } catch { }
  $out += @{ letra = [string]$v.DriveLetter + ':'; rotulo = $v.FileSystemLabel; fs = [string]$v.FileSystem
             tamanho = [int64]$v.Size; livre = [int64]$v.SizeRemaining
             disco = if ($disco) { [string]$disco.Number } else { $null }; modelo = if ($disco) { $disco.FriendlyName } else { $null } }
}
$sombra = $null
try { $sombra = [int64](@(Get-CimInstance Win32_ShadowStorage -ErrorAction Stop) | Measure-Object UsedSpace -Sum).Sum } catch { }
Out-Json @{ volumes = $out; sombra = $sombra }
"""


SOLTAR_ANALISE = 600  # depois de 10 min sem ninguém olhar, a análise sai da memória (fica no disco)


class Armazenamento:
    def __init__(self, admin, pasta=None):
        self.admin = admin
        self.arquivo_analise = os.path.join(pasta, "analise.json") if pasta else None
        self._analise_vista = 0
        self._analise_salva = None  # a Analise que já está no disco
        self.lock = threading.Lock()
        self._medindo = False
        self._medidas = None      # {id: {...}} das categorias
        self._medidas_t = 0
        self._analise = None      # Analise rodando ou pronta
        self._saude = (0, None)
        self._saude_lock = threading.Lock()
        self._vol = (0, {})
        self._vol_lock = threading.Lock()
        self._limpando = threading.Lock()

    # -------------------------------------------- categorias
    def _medir_tudo(self):
        try:
            out = {}
            for c in CATEGORIAS:
                if c.get("especial") == "lixeira":
                    b = n = 0
                    for p in _lixeiras():
                        if os.path.isdir(p):
                            t, _l, _k = medir(p)
                            b += t
                            try:
                                n += sum(1 for e in os.scandir(p) if e.name.startswith("$R"))
                            except OSError:
                                pass
                    out[c["id"]] = {"tamanho": b, "limpavel": b, "arquivos": n}
                    continue
                total = limp = n = 0
                for base, rel in c.get("pastas", []):
                    p = _caminho(base, rel)
                    if p and os.path.isdir(p):
                        t, l, k = medir(p, c.get("idade", 0))
                        total, limp, n = total + t, limp + l, n + k
                for base, rel in c.get("arquivos", []):
                    p = _caminho(base, rel)
                    try:
                        st = os.stat(p, follow_symlinks=False) if p else None
                    except OSError:
                        st = None
                    if st:
                        total, limp, n = total + st.st_size, limp + st.st_size, n + 1
                out[c["id"]] = {"tamanho": total, "limpavel": limp, "arquivos": n}
            for i in INFORMATIVOS:
                if i.get("arquivo"):
                    out[i["id"]] = {"tamanho": _tamanho_raiz(i["arquivo"])}
                else:
                    p = _caminho(*i["pasta"])
                    out[i["id"]] = {"tamanho": medir(p)[0] if p and os.path.isdir(p) else None}
            with self.lock:
                self._medidas, self._medidas_t = out, time.time()
        finally:
            with self.lock:
                self._medindo = False

    def espaco(self, atualizar=False):
        with self.lock:
            velho = not self._medidas or time.time() - self._medidas_t > 300
            if (atualizar or velho) and not self._medindo:
                self._medindo = True
                threading.Thread(target=self._medir_tudo, daemon=True).start()
            medidas, medindo = self._medidas, self._medindo
        with self._vol_lock:  # a tela pergunta a cada 2,5 s enquanto mede: não abre um PowerShell por vez
            t, v = self._vol
            if atualizar or not v or time.time() - t > 20:
                try:
                    v = ps.run(_VOLUMES, timeout=90) or {}
                except ps.PSError:
                    v = {}
                self._vol = (time.time(), v)
        cats = [{k: c[k] for k in ("id", "nome", "desc") if k in c} | {"medida": (medidas or {}).get(c["id"])}
                for c in CATEGORIAS]
        info = [{k: i[k] for k in ("id", "nome", "desc")} | {"medida": (medidas or {}).get(i["id"])}
                for i in INFORMATIVOS]
        info.append({"id": "restauracao", "nome": "Pontos de restauração", "medida": {"tamanho": v.get("sombra")},
                     "desc": "Cópias do sistema pra voltar no tempo. Gerencie em Proteção do Sistema "
                             "(procure \"Criar um ponto de restauração\" no Iniciar)."})
        return {"admin": self.admin, "volumes": ps.as_list(v.get("volumes")), "categorias": cats,
                "informativos": info, "medindo": medindo, "medido": self._medidas_t or None}

    def limpar(self, ids, confirmar):
        """confirmar(texto): pergunta na janela protegida do motor (levanta exceção se disser não)."""
        if not self.admin:
            raise PermissionError("Precisa abrir o Vigia como administrador pra limpar.")
        ids = [i for i in (ids if isinstance(ids, list) else [])[:20] if isinstance(i, str)]
        escolhidas = [c for c in CATEGORIAS if c["id"] in ids]
        if not escolhidas:
            raise ValueError("Escolha o que limpar.")
        if not self._limpando.acquire(blocking=False):
            raise RuntimeError("Já está limpando. Espere terminar.")
        try:
            return self._limpar(escolhidas, confirmar)
        finally:
            self._limpando.release()

    def _limpar(self, escolhidas, confirmar):
        conta = {"bytes": 0, "itens": 0, "pulados": 0, "avisos": []}
        if any(c["id"] == "update" for c in escolhidas) and _reinicio_pendente():
            escolhidas = [c for c in escolhidas if c["id"] != "update"]
            conta["avisos"].append("O Windows Update está esperando o PC reiniciar: o cache dele ficou. "
                                   "Reinicie e limpe depois.")
            if not escolhidas:
                return conta
        medidas = self._medidas or {}
        linhas = []
        for c in escolhidas:
            m = medidas.get(c["id"]) or {}
            tam = f": {tamanho_txt(m['limpavel'])}" if m.get("limpavel") is not None else ""
            aviso = f" ({_AVISO_LIMPEZA[c['id']]})" if c["id"] in _AVISO_LIMPEZA else ""
            linhas.append(f"   • {c['nome']}{tam}{aviso}")
        confirmar("Apagar de vez?\n\n" + "\n".join(linhas) + "\n\nArquivos em uso ficam onde estão.")
        pendentes = _renomear_pendentes()
        for c in escolhidas:
            if c.get("especial") == "lixeira":
                for p in _lixeiras():
                    _limpar_pasta(p, 0, conta, pendentes, manter=("desktop.ini",))
                continue
            if c.get("especial") == "entrega":
                antes = sum(medir(p)[0] for p in (_caminho(*x) for x in c["pastas"]) if p and os.path.isdir(p))
                try:
                    ps.run("Delete-DeliveryOptimizationCache -Force -ErrorAction Stop | Out-Null; Out-Json @{ ok = $true }",
                           timeout=300)
                except ps.PSError:
                    pass
                depois = sum(medir(p)[0] for p in (_caminho(*x) for x in c["pastas"]) if p and os.path.isdir(p))
                conta["bytes"] += max(0, antes - depois)
                continue
            for base, rel in c.get("pastas", []):
                p = _caminho(base, rel)
                if p:
                    _limpar_pasta(p, c.get("idade", 0), conta, pendentes)
            for base, rel in c.get("arquivos", []):
                p = _caminho(base, rel)
                if p and os.path.exists(p):
                    _apagar_arquivo(p, conta)
        with self.lock:
            self._medidas_t = 0  # mede de novo na próxima visita
        return conta

    # -------------------------------------------- pastas grandes
    def analisar(self, unidade):
        unidade = (unidade or "").upper()
        if unidade not in winapi.unidades_fixas():
            raise ValueError("Escolha um disco deste PC.")
        with self.lock:
            a = self._analise
            if a and a.rodando and a.raiz == unidade + "\\" and time.time() - a.inicio < 5:
                return self.analise()  # acabou de começar: não recomeça (cada leitura usa o disco inteiro)
            if a and a.rodando:
                a.parar = True
            self._analise = Analise(unidade + "\\")
            self._analise.iniciar()
        return self.analise()

    def analise(self, pasta=None):
        with self.lock:
            a = self._analise
            if not a:
                a = self._analise = self._ler_analise()
                self._analise_salva = a
            self._analise_vista = time.time()
        if not a:
            return {"estado": "nenhuma"}
        return a.ver(pasta)

    def manter(self):
        """Chamado de minuto em minuto: grava a análise pronta no disco e, se ninguém olhou nos
        últimos 10 min, tira ela da memória (a do C: inteiro ocupa uns 70 MB)."""
        with self.lock:
            a = self._analise
            if not a or a.rodando:
                return
            salvar = a is not self._analise_salva
        if salvar and self._gravar_analise(a):
            self._analise_salva = a
        with self.lock:
            if (self._analise is a and self._analise_salva is a
                    and time.time() - self._analise_vista > SOLTAR_ANALISE):
                self._analise = None
                self._analise_salva = None

    def _gravar_analise(self, a):
        if not self.arquivo_analise or a.erro:
            return False
        tmp = self.arquivo_analise + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(a.para_json(), f, ensure_ascii=False, separators=(",", ":"))
            os.replace(tmp, self.arquivo_analise)
            return True
        except (OSError, ValueError):
            return False

    def _ler_analise(self):
        if not self.arquivo_analise:
            return None
        try:
            with open(self.arquivo_analise, encoding="utf-8") as f:
                return Analise.de_json(json.load(f))
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            return None

    # -------------------------------------------- saúde dos discos
    def saude(self, atualizar=False):
        with self._saude_lock:
            t, c = self._saude
            if c and (not atualizar or time.time() - t < 5) and time.time() - t < 120:
                return c
            return self._ler_saude()

    def _ler_saude(self):
        r = ps.run(_SAUDE, timeout=120) or {}
        discos = ps.as_list(r.get("discos"))
        eventos = ps.as_list(r.get("eventos"))
        por_disco = {}
        letras = {}
        for d in discos:
            d["letras"] = ps.as_list(d.get("letras"))
            for l in d["letras"]:
                letras[l.upper()] = str(d.get("numero"))
        for e in eventos:
            m = re.search(r"\\Harddisk(\d+)\\", e.get("msg") or "") or re.search(r"\b(?:Disco|Disk) (\d+)\b", e.get("msg") or "")
            num = m.group(1) if m else None
            if not num:
                m = re.search(r"\b([A-Z]):", e.get("msg") or "")
                num = letras.get(m.group(1)) if m else None
            if num is None:
                num = "?"
            tipo = _TIPO_EVENTO.get((e.get("fonte"), e.get("id")), _TIPO_EVENTO.get((None, e.get("id")), "outro"))
            x = por_disco.setdefault(num, {})
            y = x.setdefault(tipo, {"n": 0, "ultimo": 0})
            y["n"] += 1
            y["ultimo"] = max(y["ultimo"], e.get("t") or 0)
        for d in discos:
            d["eventos"] = por_disco.pop(str(d.get("numero")), {})
            d.update(avaliar(d))
        out = {"admin": self.admin, "discos": discos, "sem_disco": por_disco, "gerado": time.time()}
        self._saude = (time.time(), out)
        return out


_SAUDE = r"""
$discos = @()
foreach ($d in @(Get-PhysicalDisk)) {
  $c = $null; $erro = $null
  try { $c = $d | Get-StorageReliabilityCounter -ErrorAction Stop } catch { $erro = $_.Exception.Message }
  $letras = @()
  try { $letras = @(Get-Partition -DiskNumber $d.DeviceId -ErrorAction Stop | Where-Object DriveLetter | ForEach-Object { [string]$_.DriveLetter + ':' }) } catch { }
  $discos += @{ numero = [string]$d.DeviceId; nome = $d.FriendlyName; midia = [string]$d.MediaType; bus = [string]$d.BusType
    tamanho = [int64]$d.Size; saude = [string]$d.HealthStatus; estado = @($d.OperationalStatus | ForEach-Object { [string]$_ })
    firmware = $d.FirmwareVersion; letras = $letras; erro_contador = $erro
    temp = if ($c) { $c.Temperature } else { $null }; temp_max = if ($c) { $c.TemperatureMax } else { $null }
    desgaste = if ($c) { $c.Wear } else { $null }; horas = if ($c) { $c.PowerOnHours } else { $null }
    leitura_erros = if ($c) { $c.ReadErrorsTotal } else { $null }; leitura_nao_corrigidos = if ($c) { $c.ReadErrorsUncorrected } else { $null }
    escrita_erros = if ($c) { $c.WriteErrorsTotal } else { $null }; escrita_nao_corrigidos = if ($c) { $c.WriteErrorsUncorrected } else { $null }
    ligado_vezes = if ($c) { $c.StartStopCycleCount } else { $null } }
}
$x = @'
<QueryList><Query Id="0"><Select Path="System">*[System[Provider[@Name='disk' or @Name='stornvme' or @Name='storahci' or @Name='Ntfs' or @Name='volmgr'] and (EventID=7 or EventID=11 or EventID=51 or EventID=129 or EventID=153 or EventID=55 or EventID=98 or EventID=157) and TimeCreated[timediff(@SystemTime) &lt;= 2592000000]]]</Select></Query></QueryList>
'@
$ev = @()
try { $ev = @(Get-WinEvent -FilterXml ([xml]$x) -MaxEvents 3000 -ErrorAction Stop | ForEach-Object {
  $m = ''; try { $m = $_.FormatDescription() } catch { }
  @{ t = [int64](($_.TimeCreated.ToUniversalTime() - [datetime]'1970-01-01').TotalSeconds); id = $_.Id; fonte = $_.ProviderName
     msg = if ($m) { $m.Substring(0, [Math]::Min(400, $m.Length)) } else { '' } } }) } catch { }
Out-Json @{ discos = $discos; eventos = $ev }
"""

_TIPO_EVENTO = {
    ("disk", 7): "setor_ruim", ("disk", 11): "erro_controlador", ("disk", 51): "erro_paginacao",
    ("disk", 153): "repetiu", ("disk", 157): "removido", ("stornvme", 129): "reiniciou", ("storahci", 129): "reiniciou",
    ("stornvme", 11): "erro_controlador", ("storahci", 11): "erro_controlador",
    ("Ntfs", 55): "corrompido", ("Ntfs", 98): "precisa_chkdsk", ("volmgr", 157): "removido",
}

_TEXTO_EVENTO = {
    "setor_ruim": "setores ruins (o disco não conseguiu ler um pedaço)",
    "erro_controlador": "erros de comunicação com o disco",
    "erro_paginacao": "erros ao ler a memória virtual do disco",
    "repetiu": "leituras que o Windows teve que repetir",
    "reiniciou": "vezes que o disco parou de responder e foi reiniciado",
    "removido": "vezes que o disco sumiu (foi desconectado)",
    "corrompido": "avisos de sistema de arquivos corrompido",
    "precisa_chkdsk": "avisos de que o disco precisa de verificação",
    "outro": "outros avisos",
}


def avaliar(d):
    """Veredito em português de um disco: {nivel: ok|atencao|ruim|desconhecido, avisos: [...]}."""
    avisos, nivel = [], "ok"

    def pior(n):
        nonlocal nivel
        ordem = ["ok", "atencao", "ruim"]
        if ordem.index(n) > ordem.index(nivel):
            nivel = n

    if d.get("saude") == "Unhealthy":
        pior("ruim")
        avisos.append("O próprio disco diz que está com defeito. Faça backup já.")
    elif d.get("saude") == "Warning":
        pior("atencao")
        avisos.append("O próprio disco avisa que tem algo errado. Faça backup.")
    w = d.get("desgaste")
    if isinstance(w, (int, float)) and w > 0:
        if w >= 90:
            pior("ruim")
            avisos.append(f"Já usou {w}% da vida útil prevista. Planeje trocar e mantenha backup.")
        elif w >= 70:
            pior("atencao")
            avisos.append(f"Já usou {w}% da vida útil prevista.")
    t = d.get("temp")
    if isinstance(t, (int, float)) and t > 0:
        lim = 70 if d.get("bus") == "NVMe" else 60
        if t >= lim:
            pior("atencao")
            avisos.append(f"Está quente ({t} °C). Confira a ventilação (SSD NVMe esquenta perto da placa de vídeo).")
    for k, txt in (("leitura_nao_corrigidos", "leitura"), ("escrita_nao_corrigidos", "escrita")):
        v = d.get(k)
        if isinstance(v, (int, float)) and v > 0:
            pior("ruim")
            avisos.append(f"{v} erros de {txt} que o disco não conseguiu corrigir. Faça backup.")
    ev = d.get("eventos") or {}
    for tipo, x in ev.items():
        grave = tipo in ("setor_ruim", "corrompido", "erro_paginacao")
        if grave or x["n"] >= 3:
            pior("ruim" if grave and x["n"] >= 3 else "atencao")
        avisos.append(f"Nos últimos 30 dias: {x['n']} {_TEXTO_EVENTO.get(tipo, tipo)}."
                      + (" Costuma ser cabo, porta ou o próprio disco." if tipo in ("repetiu", "reiniciou",
                                                                                      "erro_controlador") else ""))
    if not any(isinstance(d.get(k), (int, float)) for k in ("temp", "desgaste", "horas")) and d.get("erro_contador"):
        if nivel == "ok" and not ev:
            nivel = "desconhecido"
    return {"nivel": nivel, "avisos": avisos}


_LIVRES = {"public", "default", "default user", "all users"}


def _perfis_de_outros():
    """Pastas de perfil dos OUTROS usuários deste PC, do registro da máquina."""
    meu = winapi.sid_usuario()
    out = set()
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList") as k:
            i = 0
            while True:
                try:
                    sid = winreg.EnumKey(k, i)
                except OSError:
                    break
                i += 1
                if sid == meu or not re.match(r"S-1-(5-21|12-1)-", sid):
                    continue
                try:
                    with winreg.OpenKey(k, sid) as x:
                        v = str(winreg.QueryValueEx(x, "ProfileImagePath")[0])
                except OSError:
                    continue
                v = re.sub(r"(?i)%systemdrive%", UNIDADE_SISTEMA, v)
                if re.match(r"^[A-Za-z]:\\", v) and "%" not in v:
                    out.add(_n(v))
    except OSError:
        pass
    return out


class Analise:
    """Lê um disco inteiro e guarda o tamanho das pastas (só as maiores, pra não gastar memória).

    Privacidade: o motor é administrador e consegue ler as pastas dos outros usuários do PC, que
    você (sem administrador) não veria. Delas a análise mostra só o tamanho total, sem nenhum nome
    de dentro (nem na lista dos maiores arquivos)."""

    def __init__(self, raiz):
        self.raiz = raiz
        meu = perfil_usuario()
        sid = winapi.sid_usuario() or ""
        self._outros = _perfis_de_outros()
        self._perfis = _n(os.path.dirname(meu)) if meu else ""
        self._livres = _LIVRES | ({os.path.basename(meu).lower()} if meu else set())
        self._sid = sid.lower()
        self.rodando = False
        self.parar = False
        self.inicio = time.time()
        self.fim = None
        self.arquivos = self.pastas = self.bytes = self.negadas = 0
        self.nuvem = 0
        self.atual = raiz
        self.dados = {}      # norm(pasta) -> {tamanho, arquivos, soltos, pequenas, n_pequenas, filhos: [(nome, tam)]}
        self.maiores = []    # heap de (tamanho, caminho)
        self.erro = None

    def iniciar(self):
        self.rodando = True
        threading.Thread(target=self._rodar, daemon=True).start()

    def para_json(self):
        return {"v": 1, "raiz": self.raiz, "inicio": self.inicio, "fim": self.fim, "arquivos": self.arquivos,
                "pastas": self.pastas, "bytes": self.bytes, "negadas": self.negadas, "nuvem": self.nuvem,
                "dados": list(self.dados.values()), "maiores": sorted(self.maiores, reverse=True)[:60]}

    @classmethod
    def de_json(cls, d):
        if not isinstance(d, dict) or d.get("v") != 1 or not isinstance(d.get("raiz"), str):
            return None
        a = cls(d["raiz"])
        for k in ("inicio", "fim", "arquivos", "pastas", "bytes", "negadas", "nuvem"):
            v = d.get(k)
            setattr(a, k, v if isinstance(v, (int, float)) else 0)
        a.atual = None
        for x in d.get("dados") or []:
            if isinstance(x, dict) and isinstance(x.get("caminho"), str):
                x["filhos"] = [(str(n), int(t)) for n, t in x.get("filhos") or []]
                a.dados[_n(x["caminho"])] = x
        a.maiores = [(int(t), str(c)) for t, c in d.get("maiores") or []]
        heapq.heapify(a.maiores)
        return a

    def _rodar(self):
        try:
            self._ler_paralelo(self.raiz)
        except Exception as e:  # noqa: BLE001
            self.erro = str(e)
        finally:
            self.rodando = False
            self.fim = time.time()

    def _privada(self, p_n):
        """A pasta de outro usuário que contém p_n (já normalizado), ou None."""
        for r in self._outros:
            if under(p_n, r):
                return r
        if self._perfis and p_n.startswith(self._perfis + "\\"):
            nome = p_n[len(self._perfis) + 1:].split("\\")[0]
            if nome not in self._livres:
                return self._perfis + "\\" + nome
        partes = p_n.split("\\")
        if len(partes) >= 3 and partes[1] == "$recycle.bin" and partes[2] and partes[2] != self._sid:
            return "\\".join(partes[:3])
        return None

    def _guardar(self, p, total, arqs, soltos, filhos, sempre=False):
        if total >= LIMIAR_PASTA or sempre:
            pn = _n(p)
            priv = self._privada(pn)
            if priv and priv != pn:
                return  # dentro da pasta de outro usuário: não guarda nada
            if priv:
                filhos, soltos = [], total
            grandes = sorted([f for f in filhos if f[1] >= LIMIAR_PASTA], key=lambda f: -f[1])
            pequenas = [f for f in filhos if f[1] < LIMIAR_PASTA]
            self.dados[pn] = {"caminho": p, "tamanho": total, "arquivos": arqs, "soltos": soltos,
                              "pequenas": sum(f[1] for f in pequenas), "n_pequenas": len(pequenas),
                              "filhos": grandes[:200], "privada": bool(priv)}

    def _arquivo(self, e, maiores):
        """Tamanho de um arquivo (0 se está só na nuvem ou não dá pra ler)."""
        try:
            st = e.stat(follow_symlinks=False)
        except OSError:
            return None
        if st.st_file_attributes & NUVEM:
            self.nuvem += st.st_size
            return None
        self.arquivos += 1
        self.bytes += st.st_size
        if (len(maiores) < 60 or st.st_size > maiores[0][0]) and not self._privada(_n(e.path)):
            if len(maiores) < 60:
                heapq.heappush(maiores, (st.st_size, e.path))
            else:
                heapq.heapreplace(maiores, (st.st_size, e.path))
        return st.st_size

    def _ler_nivel(self, p, maiores):
        """Lê só uma pasta: (tamanho dos arquivos soltos, quantos, subpastas)."""
        soltos = n = 0
        subs = []
        try:
            it = os.scandir(p)
        except OSError:
            self.negadas += 1
            return 0, 0, []
        with it:
            for e in it:
                try:
                    if e.is_symlink() or e.is_junction():
                        continue
                    if e.is_dir(follow_symlinks=False):
                        subs.append(e.path)
                        continue
                except OSError:
                    continue
                t = self._arquivo(e, maiores)
                if t is not None:
                    soltos += t
                    n += 1
        self.pastas += len(subs)
        return soltos, n, subs

    def _ler_paralelo(self, raiz, niveis=3, fios=8):
        """Os primeiros níveis são lidos aqui; cada pasta do nível 3 vira uma tarefa (o disco responde
        melhor a várias leituras ao mesmo tempo, e a maior parte do tempo é esperando o disco)."""
        from concurrent.futures import ThreadPoolExecutor
        maiores = []
        arvore = {}  # pasta -> (soltos, arquivos, subpastas) dos níveis de cima
        nivel, tarefas = [raiz], []
        for prof in range(niveis):
            prox = []
            for p in nivel:
                if self.parar:
                    return
                self.atual = p
                soltos, n, subs = self._ler_nivel(p, maiores)
                arvore[p] = (soltos, n, subs)
                (prox if prof < niveis - 1 else tarefas).extend(subs)
            nivel = prox
        heaps = []

        def tarefa(p):
            h = []
            heaps.append(h)
            return p, self._dfs(p, h)

        with ThreadPoolExecutor(max_workers=fios) as ex:
            res = dict(ex.map(tarefa, tarefas))
        for h in heaps + [maiores]:
            for x in h:
                if len(self.maiores) < 60:
                    heapq.heappush(self.maiores, x)
                elif x[0] > self.maiores[0][0]:
                    heapq.heapreplace(self.maiores, x)
        if self.parar:
            return

        def total(p):
            if p in res:
                return res[p]
            soltos, n, subs = arvore[p]
            t, a, filhos = soltos, n, []
            for s_ in subs:
                tt, aa = total(s_)
                t, a = t + tt, a + aa
                filhos.append((os.path.basename(s_), tt))
            self._guardar(p, t, a, soltos, filhos, sempre=(p == raiz))
            return t, a

        total(raiz)

    def _dfs(self, raiz, maiores):
        """Busca em profundidade sem recursão. Cada quadro: [pasta, iterador, total, arquivos, soltos, filhos]."""
        def abrir(p):
            try:
                return os.scandir(p)
            except OSError:
                self.negadas += 1
                return None

        pilha = [[raiz, abrir(raiz), 0, 0, 0, []]]
        resultado = (0, 0)
        while pilha:
            if self.parar:
                for q in pilha:
                    if q[1] is not None:
                        q[1].close()
                return resultado
            q = pilha[-1]
            it = q[1]
            entrou = False
            if it is not None:
                for e in it:
                    try:
                        if e.is_symlink() or e.is_junction():
                            continue
                        if e.is_dir(follow_symlinks=False):
                            self.pastas += 1
                            self.atual = e.path
                            pilha.append([e.path, abrir(e.path), 0, 0, 0, []])
                            entrou = True
                            break
                    except OSError:
                        continue
                    t = self._arquivo(e, maiores)
                    if t is not None:
                        q[2] += t
                        q[3] += 1
                        q[4] += t
            if entrou:
                continue
            if it is not None:
                it.close()
            pilha.pop()
            p, _it, total, arqs, soltos, filhos = q
            self._guardar(p, total, arqs, soltos, filhos)
            if pilha:
                pai = pilha[-1]
                pai[2] += total
                pai[3] += arqs
                pai[5].append((os.path.basename(p), total))
            else:
                resultado = (total, arqs)
        return resultado

    def ver(self, pasta=None):
        atual = self.atual
        priv = self._privada(_n(atual)) if atual else None
        if priv:
            atual = "(pasta de outro usuário)"
        out = {"estado": "lendo" if self.rodando else ("erro" if self.erro else "pronta"), "raiz": self.raiz,
               "inicio": self.inicio, "fim": self.fim, "arquivos": self.arquivos, "pastas": self.pastas,
               "bytes": self.bytes, "negadas": self.negadas, "nuvem": self.nuvem, "atual": atual, "erro": self.erro}
        if self.rodando:
            return out
        alvo = _n(pasta) if isinstance(pasta, str) and pasta else _n(self.raiz)
        d = self.dados.get(alvo)
        if not d:
            alvo, d = _n(self.raiz), self.dados.get(_n(self.raiz))
        if d:
            base = d["caminho"]
            out["pasta"] = {"caminho": base, "tamanho": d["tamanho"], "arquivos": d["arquivos"], "soltos": d["soltos"],
                            "pequenas": d["pequenas"], "n_pequenas": d["n_pequenas"], "privada": d.get("privada", False),
                            "filhos": [{"nome": n, "caminho": os.path.join(base, n), "tamanho": t,
                                        "abre": _n(os.path.join(base, n)) in self.dados,
                                        "privada": bool(self._privada(_n(os.path.join(base, n))))}
                                       for n, t in d["filhos"]]}
            # Caminho desde a raiz do disco, pra navegação
            rel = base[len(self.raiz):] if base.lower().startswith(self.raiz.lower()) else ""
            trilha, acc = [{"nome": self.raiz.rstrip("\\"), "caminho": self.raiz}], self.raiz
            for parte in [x for x in rel.split("\\") if x]:
                acc = os.path.join(acc, parte)
                trilha.append({"nome": parte, "caminho": acc})
            out["trilha"] = trilha
        out["maiores"] = [{"caminho": c, "tamanho": t} for t, c in sorted(self.maiores, reverse=True)[:40]]
        return out
