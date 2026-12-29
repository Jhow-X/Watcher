"""Verificação de vírus com o Microsoft Defender, o antivírus que já vem no Windows.

O Vigia não tem antivírus próprio: pede a verificação ao Defender (MpCmdRun.exe), que já recebe a
lista de vírus atualizada pelo Windows Update, e traduz o resultado pra quem não é técnico.

- Verificar uma pasta ou um arquivo, quando você pede.
- Apps vigiados (se a verificação automática estiver ligada), só os programas da pasta (.exe, .dll,
  scripts...), um por um. Os arquivos de dados ficam de fora: num jogo eles somam centenas de GB e
  ler tudo deixaria o disco ocupado por horas, enquanto os programas são algumas centenas de MB.
  - na primeira vez, todos os programas da pasta do app;
  - de 30 em 30 min, o Vigia confere pelo tamanho e pela data se algum programa é novo ou mudou e
    verifica só esses;
  - a cada 30 dias, todos os programas de novo, com a lista de vírus mais nova;
  - um programa que o app abriu de fora da pasta dele (um .exe na pasta temporária, por exemplo) é
    verificado uma vez, e de novo só se o arquivo mudar.
- As verificações automáticas usam o limite de processador do Defender (-CpuThrottling) e rodam uma
  por vez. As que você pede rodam sem limite, na frente da fila. Uma pasta que você escolhe é
  verificada inteira.

Quem decide o que fazer com uma ameaça é o Defender, como sempre: ele mesmo isola (quarentena) o
arquivo conforme a política dele. O Vigia não apaga nem restaura nada.
"""
import hashlib
import json
import os
import re
import subprocess
import threading
import time
from collections import deque

from . import ps
from .util import (PASTA_WINDOWS, PROGRAM_FILES, PROGRAM_FILES_X86, WINDIR, caminho_local, env_seguro, norm, texto_curto,
                   under)

MPCMDRUN = os.path.join(PROGRAM_FILES, "Windows Defender", "MpCmdRun.exe")
CREATE_NO_WINDOW = 0x08000000
BELOW_NORMAL = 0x00004000
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
# Pastas que só administradores alteram: o que um app vigiado abre de lá não é verificado à parte.
PROTEGIDAS = (WINDIR, norm(PROGRAM_FILES), norm(PROGRAM_FILES_X86))

# O que é "programa": o que a verificação dos apps vigiados confere.
EXTENSOES = {".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".msi", ".msp", ".bat", ".cmd", ".ps1",
             ".psm1", ".vbs", ".vbe", ".wsf", ".hta", ".jar", ".asar"}
MAX_ARQUIVOS = 5000       # programas conferidos por app
MAX_VISITAS = 200000      # entradas de pasta lidas por app em cada conferência
MAX_PROF = 12
CHECAR = 30 * 60          # de quanto em quanto tempo confere os apps vigiados
PRIMEIRA = 120            # a primeira conferência, depois de abrir
COMPLETA = 30 * 86400     # todos os programas de cada app de novo
MAX_HIST = 60
MAX_FILA = 40
MAX_FILHOS = 3000
LISTA_VELHA = 7           # dias: a lista de vírus está desatualizada

# Situação de cada detecção no Defender (MSFT_MpThreatDetection.ThreatStatusID)
ISOLADO = {2, 3, 4, 6}    # limpo, em quarentena, removido, bloqueado
PERMITIDO = {5}


def agora():
    return time.time()


# ------------------------------------------------------------------ o que cada ameaça é, em português

_GRAVE_FAZER = ("Deixe o Defender remover e não restaure o arquivo. Se veio junto com um programa ou jogo, "
                "desinstale esse programa e, se ainda quiser usar, baixe de novo só do site oficial.")
_SENHAS_FAZER = ("Deixe o Defender remover. Depois, troque as senhas importantes (comece pelo e-mail) usando "
                 "outro aparelho, como o celular, e ligue a verificação em duas etapas nas contas.")

# (chave, gravidade, título, o que é, o que fazer)
_TIPOS = {
    "ransom": ("alta", "Vírus de sequestro (ransomware)",
               "Embaralha os seus arquivos e pede dinheiro pra devolver.",
               "Não pague nada. Desligue a internet do PC, rode a Verificação Offline do Microsoft Defender "
               "(na Segurança do Windows) e peça ajuda a um técnico. Guarde backup fora do PC."),
    "senhas": ("alta", "Programa que rouba senhas e dados",
               "Tenta pegar senhas, contas de jogos e redes sociais, carteiras de criptomoeda e o que o "
               "navegador guarda.", _SENHAS_FAZER),
    "backdoor": ("alta", "Porta dos fundos (controle escondido)",
                 "Deixa alguém de fora controlar o seu PC escondido.", _SENHAS_FAZER),
    "minerador": ("alta", "Minerador de criptomoeda escondido",
                  "Usa o processador e a placa de vídeo do seu PC pra ganhar dinheiro pra outra pessoa. "
                  "O PC fica lento, quente e barulhento.", _GRAVE_FAZER),
    "worm": ("alta", "Vírus que se espalha sozinho",
             "Copia a si mesmo pra pen drives, pastas compartilhadas e outros PCs da rede.",
             _GRAVE_FAZER + " Verifique também os pen drives que você usou neste PC."),
    "exploit": ("alta", "Arquivo que ataca uma falha de segurança",
                "Tenta usar um defeito de um programa ou do Windows pra instalar vírus sem você perceber.",
                "Deixe o Defender remover e instale as atualizações do Windows e dos seus programas."),
    "rootkit": ("alta", "Vírus que se esconde no sistema",
                "Se esconde dentro do Windows pra não ser encontrado nem removido.",
                "Rode a Verificação Offline do Microsoft Defender (na Segurança do Windows): ela reinicia o "
                "PC e procura antes do Windows abrir."),
    "trojan": ("alta", "Vírus (cavalo de troia)",
               "Programa malicioso disfarçado de coisa normal. Pode baixar outros vírus, roubar dados ou "
               "dar o controle do PC a outra pessoa.", _GRAVE_FAZER),
    "hacktool": ("media", "Ferramenta de crack, ativador ou trapaça",
                 "Comum em jogos e programas piratas (cracks, ativadores do Windows e do Office, cheats). "
                 "Nem sempre é vírus, mas muitas vezes vem junto com um.",
                 "Se você não sabe o que é, deixe o Defender remover. Programa pirata é o jeito mais comum "
                 "de pegar vírus."),
    "remoto": ("media", "Programa de acesso remoto",
               "Deixa alguém controlar o PC à distância (como AnyDesk ou TeamViewer). Normal se foi você "
               "que instalou; perigoso se alguém pediu pra você instalar por telefone ou mensagem.",
               "Se você não reconhece, remova. Golpistas pedem pra instalar esses programas fingindo ser "
               "banco ou suporte técnico."),
    "monitor": ("media", "Programa de monitoramento",
                "Grava o que é digitado, a tela ou as conversas. Pode ser controle dos pais ou alguém "
                "espionando.",
                "Se não foi você nem alguém de confiança que instalou, remova e troque as senhas."),
    "indesejado": ("media", "Programa indesejado",
                   "Não é vírus, mas costuma mostrar propaganda, trocar a página inicial do navegador ou "
                   "instalar outros programas sem pedir.",
                   "Se não foi você que instalou de propósito, desinstale em Configurações do Windows → "
                   "Aplicativos."),
    "teste": ("info", "Arquivo de teste de antivírus",
              "É um arquivo inofensivo, feito de propósito pra testar se o antivírus funciona.",
              "Nada a fazer: ele existe só pra teste."),
    "outro": ("alta", "Ameaça encontrada",
              "O Defender achou algo perigoso neste arquivo.", _GRAVE_FAZER),
}

_PREFIXOS = (
    ("ransom", "ransom"), ("pws", "senhas"), ("trojanspy", "senhas"), ("spyware", "senhas"),
    ("backdoor", "backdoor"), ("worm", "worm"), ("exploit", "exploit"), ("rootkit", "rootkit"),
    ("hacktool", "hacktool"), ("remoteaccess", "remoto"), ("monitoringtool", "monitor"),
    ("pua", "indesejado"), ("adware", "indesejado"), ("browsermodifier", "indesejado"),
    ("softwarebundler", "indesejado"), ("program", "indesejado"), ("misleading", "indesejado"),
    ("settingsmodifier", "indesejado"), ("joke", "indesejado"), ("app", "indesejado"), ("tool", "indesejado"),
    ("trojan", "trojan"), ("virus", "trojan"), ("virtool", "trojan"), ("behavior", "trojan"),
    ("ddos", "trojan"), ("dialer", "trojan"), ("spammer", "trojan"), ("constructor", "trojan"),
)


def classificar(nome):
    """Nome do Defender (Tipo:Plataforma/Família!sufixo) -> o que mostrar."""
    n = str(nome or "")
    nl = n.lower()
    tipo = nl.split(":", 1)[0] if ":" in nl else ""
    if "eicar" in nl:
        chave = "teste"
    elif "miner" in nl and not tipo.startswith("pua"):
        chave = "minerador"
    else:
        chave = next((c for p, c in _PREFIXOS if tipo.startswith(p)), "outro")
        if tipo.startswith("pua") and "miner" in nl:
            chave = "indesejado"
    sev, titulo, oque, fazer = _TIPOS[chave]
    # !ml: detecção da inteligência artificial do Defender (pega vírus novos, mas erra mais)
    ia = bool(re.search(r"!ml\b", nl)) or "wacatac" in nl
    nota = ("Esta detecção veio da inteligência artificial do Defender: quase sempre acerta, mas às vezes "
            "marca jogos e programas pouco conhecidos. Na dúvida, não restaure o arquivo.") if ia and sev == "alta" else ""
    return {"tipo": chave, "sev": sev, "titulo": titulo, "oque": oque, "fazer": fazer, "nota": nota}


# ------------------------------------------------------------------ Defender

_STATUS = r"""
$s = $null
try { $s = Get-MpComputerStatus -ErrorAction Stop } catch { }
$av = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue |
  ForEach-Object { @{ nome = [string]$_.displayName; estado = [int64]$_.productState } })
$t = $null
if ($s -and $s.AntivirusSignatureLastUpdated) { try { $t = ([DateTimeOffset]$s.AntivirusSignatureLastUpdated).ToUnixTimeSeconds() } catch { } }
Out-Json @{
  ok = [bool]$s
  modo = if ($s) { [string]$s.AMRunningMode } else { $null }
  servico = if ($s) { [bool]$s.AMServiceEnabled } else { $false }
  ligado = if ($s) { [bool]$s.AntivirusEnabled } else { $false }
  tempo_real = if ($s) { [bool]$s.RealTimeProtectionEnabled } else { $false }
  lista_versao = if ($s) { [string]$s.AntivirusSignatureVersion } else { $null }
  lista_t = $t
  outros = $av
}
"""

_DETECCOES = r"""
$desde = [DateTimeOffset]::FromUnixTimeSeconds([int64]$Data.desde).UtcDateTime
$nomes = @{}
foreach ($t in @(Get-MpThreat -ErrorAction SilentlyContinue)) {
  $nomes[[string]$t.ThreatID] = @{ nome = [string]$t.ThreatName; sev = [int]$t.SeverityID }
}
$out = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object {
    ($_.InitialDetectionTime -and $_.InitialDetectionTime.ToUniversalTime() -ge $desde) -or
    ($_.LastThreatStatusChangeTime -and $_.LastThreatStatusChangeTime.ToUniversalTime() -ge $desde) } |
  ForEach-Object {
    $n = $nomes[[string]$_.ThreatID]
    @{ id = [string]$_.ThreatID; nome = if ($n) { $n.nome } else { $null }; status = [int]$_.ThreatStatusID
       recursos = @($_.Resources | ForEach-Object { [string]$_ }) }
  })
Out-Json @{ itens = $out }
"""


def _ligado(estado):
    """productState do Centro de Segurança: o 2º byte diz se está ligado (0x10/0x11)."""
    try:
        return (int(estado) >> 12) & 0xF == 1
    except (TypeError, ValueError):
        return False


def resumo_defender(s):
    """O status cru -> o que a tela mostra (situação, título e texto)."""
    s = s if isinstance(s, dict) else {}
    outros = [o for o in ps.as_list(s.get("outros")) if isinstance(o, dict)]
    terceiros = [texto_curto(o.get("nome") or "antivírus", 60) for o in outros
                 if _ligado(o.get("estado")) and "defender" not in str(o.get("nome") or "").lower()]
    ativo = bool(s.get("ok") and s.get("ligado") and s.get("servico") and str(s.get("modo") or "Normal") == "Normal")
    lista_t = s.get("lista_t") if isinstance(s.get("lista_t"), (int, float)) else None
    dias = (agora() - lista_t) / 86400 if lista_t else None
    out = {"ativo": ativo, "tempo_real": bool(s.get("tempo_real")), "lista_versao": s.get("lista_versao"),
           "lista_t": lista_t, "lista_dias": round(dias, 1) if dias is not None else None, "outros": terceiros}
    if ativo:
        if dias is not None and dias > LISTA_VELHA:
            out.update(sit="warn", titulo=f"A lista de vírus do Defender está desatualizada (de {int(dias)} dias atrás)",
                       texto="Conecte na internet e abra o Windows Update, ou a Segurança do Windows → Proteção "
                             "contra vírus e ameaças → Atualizações de proteção.")
        elif not s.get("tempo_real"):
            out.update(sit="warn", titulo="A proteção em tempo real do Defender está desligada",
                       texto="As verificações funcionam, mas o Defender não confere os arquivos quando eles abrem. "
                             "Ligue de novo na Segurança do Windows → Proteção contra vírus e ameaças.")
        else:
            out.update(sit="ok", titulo="Protegido pelo Microsoft Defender",
                       texto="Proteção em tempo real ligada" + (f" e lista de vírus de {_quando_dias(dias)}." if dias is not None else "."))
    elif terceiros:
        out.update(sit="info", titulo=f"Quem protege este PC é o {terceiros[0]}",
                   texto=f"Com outro antivírus instalado, o Windows desliga o Microsoft Defender, e é com ele que o "
                         f"Vigia verifica. Use o {terceiros[0]} pra verificar pastas e arquivos.")
    else:
        out.update(sit="bad", titulo="Nenhum antivírus ativo neste PC",
                   texto="Ligue o Microsoft Defender: Segurança do Windows → Proteção contra vírus e ameaças.")
    return out


def _quando_dias(d):
    if d < 1:
        return "hoje"
    if d < 2:
        return "ontem"
    return f"{int(d)} dias atrás"


_LINHA_AMEACA = re.compile(r"^\s*Threat\s*:\s*(.+?)\s*$", re.M)
_LINHA_ARQUIVO = re.compile(r"^\s*(?:file|containerfile)\s*:\s*(.+?)\s*$", re.M | re.I)
_ACHOU = re.compile(r"found\s+(no|\d+)\s+threats?", re.I)
_FALHOU = re.compile(r"Failed with hr\s*=\s*(0x[0-9a-fA-F]{8})", re.I)
_HR = re.compile(r"0x[0-9a-fA-F]{8}")

_ERROS = {
    "0x800106ba": "O Microsoft Defender está desligado neste PC (outro antivírus pode estar cuidando dele).",
    "0x80070002": "O arquivo ou a pasta não foi encontrado.",
    "0x80070003": "O arquivo ou a pasta não foi encontrado.",
    "0x80508023": "O arquivo ou a pasta não foi encontrado.",
    "0x80508019": "O arquivo ou a pasta não foi encontrado.",
    "0x80508007": "O Defender não conseguiu abrir o arquivo (talvez esteja em uso ou sem permissão).",
    "0x80070005": "Sem permissão pra verificar esse local.",
    "0x800704c7": "A verificação foi cancelada.",
}


def _decodificar(b):
    for enc in ("utf-8", "mbcs", "cp850"):
        try:
            return b.decode(enc)
        except (UnicodeDecodeError, LookupError):
            pass
    return b.decode("utf-8", "replace")


def _recurso(r):
    """'file:_C:\\pasta\\x.exe' -> 'C:\\pasta\\x.exe' (outros tipos, como chave de registro, ficam None)."""
    r = str(r or "")
    m = re.match(r"^(?:file|containerfile):_(.+)$", r, re.I)
    return m.group(1).split("->")[0] if m else None


# ------------------------------------------------------------------ a verificação

class Antivirus:
    def __init__(self, pasta_privada, vigiados, derivados=None, auto=lambda: True, ao_terminar=None):
        """vigiados(): a lista de apps vigiados (id, nome, alvos); derivados(): {caminho normalizado:
        (caminho, id do app)} do que os apps vigiados abriram de fora da pasta deles; auto(): se a
        verificação automática está ligada; ao_terminar(item): chamado quando uma verificação acaba."""
        self.path = os.path.join(pasta_privada, "antivirus.json") if pasta_privada else None
        self.vigiados = vigiados
        self.derivados = derivados or (lambda: {})
        self.auto = auto
        self.ao_terminar = ao_terminar
        self.lock = threading.RLock()  # _novo() é chamado com a trava já pega
        self.fila = deque()
        self.atual = None
        self._proc = None
        self._cancelar = None
        self._seq = 0
        self._parar = threading.Event()
        self._acordar = threading.Event()
        self._prox = agora() + PRIMEIRA
        self._status = (0, None)
        self._status_lock = threading.Lock()
        self.estado = self._ler()

    # -------------------------------------------- arquivo
    def _ler(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
        except (OSError, ValueError, TypeError):
            d = {}
        d = d if isinstance(d, dict) else {}
        apps_ = {}
        for k, v in (d.get("apps") or {}).items() if isinstance(d.get("apps"), dict) else []:
            if isinstance(k, str) and isinstance(v, dict):
                marcas = v.get("marcas") if isinstance(v.get("marcas"), dict) else {}
                apps_[k[:64]] = {
                    "ultima": v.get("ultima") if isinstance(v.get("ultima"), (int, float)) else None,
                    "completa": v.get("completa") if isinstance(v.get("completa"), (int, float)) else None,
                    "resultado": v.get("resultado") if v.get("resultado") in ("limpo", "ameaca", "erro") else None,
                    "ameacas": v.get("ameacas") if isinstance(v.get("ameacas"), int) else 0,
                    "erro": texto_curto(v.get("erro"), 200) if isinstance(v.get("erro"), str) else None,
                    "marcas": {str(a)[:16]: str(b)[:40] for a, b in list(marcas.items())[:MAX_ARQUIVOS]},
                }
        filhos = d.get("filhos") if isinstance(d.get("filhos"), dict) else {}
        hist = [h for h in d.get("historico") or [] if isinstance(h, dict) and isinstance(h.get("t"), (int, float))]
        return {"apps": apps_, "filhos": {str(a)[:16]: str(b)[:40] for a, b in list(filhos.items())[-MAX_FILHOS:]},
                "historico": [self._limpar_hist(h) for h in hist[-MAX_HIST:]]}

    @staticmethod
    def _limpar_hist(h):
        am = []
        for a in h.get("ameacas") or []:
            if isinstance(a, dict):
                c = classificar(a.get("nome"))
                am.append({"nome": texto_curto(a.get("nome"), 120), "arquivo": texto_curto(a.get("arquivo"), 400),
                           "estado": a.get("estado") if a.get("estado") in ("isolado", "continua", "permitido", "removido") else "continua",
                           **c})
        return {"id": h.get("id") if isinstance(h.get("id"), int) else 0, "t": h["t"],
                "fim": h.get("fim") if isinstance(h.get("fim"), (int, float)) else h["t"],
                "tipo": h.get("tipo") if h.get("tipo") in ("manual", "app", "filho") else "manual",
                "modo": h.get("modo") if h.get("modo") in ("pasta", "arquivo", "arquivos", "completa") else "pasta",
                "alvo": texto_curto(h.get("alvo"), 400), "nome": texto_curto(h.get("nome"), 120),
                "app": texto_curto(h.get("app"), 64) if h.get("app") else None,
                "arquivos": h.get("arquivos") if isinstance(h.get("arquivos"), int) else None,
                "resultado": h.get("resultado") if h.get("resultado") in ("limpo", "ameaca", "erro", "cancelado") else "erro",
                "erro": texto_curto(h.get("erro"), 300) if h.get("erro") else None, "ameacas": am}

    def _gravar(self):
        if not self.path:
            return
        with self.lock:
            d = json.dumps(self.estado, ensure_ascii=False)
        try:
            with open(self.path + ".tmp", "w", encoding="utf-8") as f:
                f.write(d)
            os.replace(self.path + ".tmp", self.path)
        except OSError:
            pass

    # -------------------------------------------- Defender
    def status(self, forcar=False):
        """Situação do antivírus (guardada por 5 min: cada consulta é um PowerShell)."""
        with self._status_lock:
            t, s = self._status
            if forcar or s is None or agora() - t > 300:
                try:
                    cru = ps.run(_STATUS, timeout=60) or {}
                except Exception as e:  # noqa: BLE001
                    cru = {"erro": str(e)[:200]}
                s = resumo_defender(cru)
                s["disponivel"] = os.path.isfile(MPCMDRUN)
                self._status = (agora(), s)
            return dict(s)

    # -------------------------------------------- fila
    def iniciar(self):
        threading.Thread(target=self._rodar, name="antivirus", daemon=True).start()

    def parar(self):
        self._parar.set()
        self._acordar.set()
        p = self._proc
        if p is not None:
            try:
                p.kill()
            except OSError:
                pass

    def acordar(self, conferir_apps=False):
        if conferir_apps:
            self._prox = 0
        self._acordar.set()

    def limpar_automaticas(self):
        """Verificação automática desligada: tira da fila as que ela mesma pôs."""
        with self.lock:
            for i in [i for i in self.fila if i.get("leve")]:
                self.fila.remove(i)

    def _novo(self, **kw):
        with self.lock:
            self._seq += 1
            return {"id": self._seq, "pedido": agora(), **kw}

    def _na_fila(self, chave):
        return any(i.get("chave") == chave for i in self.fila) or (self.atual or {}).get("chave") == chave

    def verificar(self, caminho):
        """Pedido seu: uma pasta ou um arquivo deste PC. Vai pra frente da fila."""
        c = caminho_local(str(caminho or "").strip().strip('"').replace("/", "\\"))
        if not c or not os.path.exists(c):
            raise ValueError("Escolha uma pasta ou um arquivo que exista neste PC.")
        if not os.path.isfile(MPCMDRUN):
            raise ValueError("O Microsoft Defender não está instalado neste PC.")
        c = c.rstrip("\\") if len(c) > 3 else c
        pasta = os.path.isdir(c)
        item = self._novo(tipo="manual", modo="pasta" if pasta else "arquivo", alvos=[c],
                          nome=os.path.basename(c) or c, app=None, chave=("manual", norm(c)), leve=False)
        with self.lock:
            if self._na_fila(item["chave"]):
                raise ValueError("Esse local já está na fila de verificação.")
            self.fila.appendleft(item)
        self._acordar.set()
        return self._publico(item)

    def verificar_app(self, wid):
        """Todos os programas de um app vigiado, já (na frente das automáticas)."""
        v = next((v for v in self.vigiados() if v.get("id") == wid), None)
        if not v:
            raise ValueError("Esse app não está sendo vigiado.")
        item = self._item_app(v, "completa", [], leve=False)
        if item is None:
            raise ValueError("A pasta desse app não existe mais.")
        with self.lock:
            if self._na_fila(item["chave"]):
                raise ValueError("Esse app já está na fila de verificação.")
            self.fila.appendleft(item)
        self._acordar.set()
        return self._publico(item)

    def cancelar(self, iid):
        with self.lock:
            for i in list(self.fila):
                if i["id"] == iid:
                    self.fila.remove(i)
                    return {"ok": True}
            if self.atual and self.atual["id"] == iid:
                self._cancelar = iid
                p = self._proc
            else:
                return {"ok": False}
        if p is not None:
            try:
                p.kill()  # o Defender para a verificação quando o MpCmdRun sai
            except OSError:
                pass
        return {"ok": True}

    def _item_app(self, v, modo, arquivos, leve=True, marcas=None):
        alvos = [a for a in v.get("alvos") or [] if os.path.exists(a)]
        if not alvos:
            return None
        # "completa": a lista de programas é montada na hora de verificar (ler a pasta leva uns segundos)
        return self._novo(tipo="app", modo=modo, alvos=alvos if modo == "completa" else arquivos,
                          nome=v.get("nome") or "app", app=v["id"], chave=("app", v["id"]), leve=leve,
                          marcas=marcas)

    def _rodar(self):
        while not self._parar.is_set():
            with self.lock:
                item = self.fila.popleft() if self.fila else None
                if item and item.get("leve") and not self.auto():
                    continue  # automática que ficou na fila depois de desligar
                self.atual = item
            if item:
                try:
                    self._executar(item)
                except Exception as e:  # noqa: BLE001 - uma verificação nunca derruba o motor
                    self._registrar(item, "erro", [], f"Erro inesperado: {str(e)[:200]}")
                finally:
                    with self.lock:
                        self.atual = None
                continue
            try:
                if self.auto():
                    if agora() >= self._prox:
                        self._prox = agora() + CHECAR
                        self._conferir_apps()
                    self._conferir_derivados()
            except Exception:  # noqa: BLE001
                pass
            self._acordar.wait(30)
            self._acordar.clear()

    # -------------------------------------------- apps vigiados
    @staticmethod
    def _chave(caminho):
        return hashlib.sha1(norm(caminho).encode("utf-8")).hexdigest()[:16]

    def _marcas(self, alvos):
        """{hash do caminho: "tamanho:data"} dos programas da pasta (sem seguir junções e atalhos de pasta)."""
        out, paths = {}, {}
        visitas = 0
        for alvo in alvos:
            if os.path.isfile(alvo):
                try:
                    st = os.stat(alvo)
                except OSError:
                    continue
                k = self._chave(alvo)
                out[k], paths[k] = f"{st.st_size}:{st.st_mtime_ns}", alvo
                continue
            pilha = [(alvo, 0)]
            while pilha and len(out) < MAX_ARQUIVOS and visitas < MAX_VISITAS:
                pasta, prof = pilha.pop()
                try:
                    it = os.scandir(pasta)
                except OSError:
                    continue
                with it:
                    for e in it:
                        visitas += 1
                        try:
                            st = e.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT:
                            continue
                        if e.is_dir(follow_symlinks=False):
                            if prof < MAX_PROF:
                                pilha.append((e.path, prof + 1))
                        elif os.path.splitext(e.name)[1].lower() in EXTENSOES:
                            k = self._chave(e.path)
                            out[k], paths[k] = f"{st.st_size}:{st.st_mtime_ns}", e.path
                            if len(out) >= MAX_ARQUIVOS:
                                break
        return out, paths

    def _conferir_apps(self):
        vs = self.vigiados()
        ids = {v["id"] for v in vs}
        with self.lock:
            for k in [k for k in self.estado["apps"] if k not in ids]:
                del self.estado["apps"][k]  # parou de vigiar: esquece
        for v in vs:
            if self._parar.is_set() or not self.auto():
                return
            with self.lock:
                if self._na_fila(("app", v["id"])) or len(self.fila) >= MAX_FILA:
                    continue
                st = dict(self.estado["apps"].get(v["id"]) or {})
            marcas, paths = self._marcas([a for a in v.get("alvos") or [] if os.path.exists(a)])
            if not st.get("completa") or agora() - st["completa"] > COMPLETA:
                item = self._item_app(v, "completa", [])
            else:
                antes = st.get("marcas") or {}
                mudou = [paths[k] for k, m in marcas.items() if antes.get(k) != m]
                if not mudou:
                    if marcas != antes:  # só sumiu arquivo: atualiza sem verificar
                        with self.lock:
                            self.estado["apps"].setdefault(v["id"], {})["marcas"] = marcas
                    continue
                item = self._item_app(v, "arquivos", sorted(mudou), marcas=marcas)
            if item:
                with self.lock:
                    self.fila.append(item)

    def _conferir_derivados(self):
        try:
            der = self.derivados() or {}
        except Exception:  # noqa: BLE001
            return
        nomes = {v["id"]: v.get("nome") for v in self.vigiados()}
        for n, (caminho, wid) in list(der.items())[:200]:
            c = caminho_local(caminho)
            if not c or any(under(n, p) for p in PROTEGIDAS) or wid not in nomes:
                continue
            try:
                st = os.stat(c)
            except OSError:
                continue
            k, m = self._chave(c), f"{st.st_size}:{st.st_mtime_ns}"
            with self.lock:
                if self.estado["filhos"].get(k) == m or self._na_fila(("filho", k)) or len(self.fila) >= MAX_FILA:
                    continue
                self.fila.append(self._novo(tipo="filho", modo="arquivo", alvos=[c], nome=os.path.basename(c),
                                            app=wid, app_nome=nomes.get(wid), chave=("filho", k), leve=True,
                                            marca=(k, m)))

    # -------------------------------------------- execução
    def _mpcmdrun(self, alvo, leve, timeout):
        args = [MPCMDRUN, "-Scan", "-ScanType", "3", "-File", alvo]
        if leve:
            args.append("-CpuThrottling")
        p = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             creationflags=CREATE_NO_WINDOW | BELOW_NORMAL, env=env_seguro(), cwd=PASTA_WINDOWS)
        self._proc = p
        try:
            out, _ = p.communicate(timeout=timeout)
            codigo = p.returncode
        except subprocess.TimeoutExpired:
            p.kill()
            out, _ = p.communicate()
            codigo = None
        finally:
            self._proc = None
        return codigo, _decodificar(out or b"")

    def _executar(self, item):
        if item["tipo"] == "app" and item["modo"] == "completa":
            # como a pasta está antes de verificar, e a lista dos programas dela
            item["marcas"], paths = self._marcas(item["alvos"])
            item["alvos"] = sorted(paths.values())
            if not item["alvos"]:
                item["inicio"], item["total"], item["feitos"] = agora(), 0, 0
                self._registrar(item, "limpo", [], None)  # nenhum programa na pasta
                return
        item["inicio"] = agora()
        alvos = item["alvos"]
        item["total"], item["feitos"] = len(alvos), 0
        achou, erros, verificados = False, [], 0
        lidas = []  # ameaças lidas da saída do MpCmdRun (se a consulta ao Defender falhar)
        for alvo in alvos:
            if self._cancelar == item["id"] or self._parar.is_set():
                break
            if not os.path.exists(alvo):
                item["feitos"] += 1
                continue
            pasta = os.path.isdir(alvo)
            codigo, saida = self._mpcmdrun(alvo, item.get("leve"), 6 * 3600 if pasta else 900)
            item["feitos"] += 1
            verificados += 1
            if self._cancelar == item["id"]:
                break
            # O código de saída não basta: o MpCmdRun devolve 2 tanto pra "achou ameaça" quanto pra
            # erro (arquivo não encontrado, Defender desligado...). Quem diz é o texto.
            m = _ACHOU.search(saida)
            falhou = _FALHOU.search(saida)
            if (m and m.group(1).lower() != "no" and int(m.group(1)) > 0) or "LIST OF DETECTED THREATS" in saida:
                achou = True
                nomes = _LINHA_AMEACA.findall(saida)
                arqs = _LINHA_ARQUIVO.findall(saida)
                for i, nome in enumerate(nomes):
                    lidas.append({"nome": nome, "arquivo": arqs[i] if i < len(arqs) else alvo})
            elif m and not falhou:
                pass  # "found no threats"
            elif codigo is None:
                erros.append("A verificação demorou demais e foi interrompida.")
            else:
                hr = (falhou.group(1) if falhou else (_HR.findall(saida) or [""])[-1]).lower()
                erros.append(_ERROS.get(hr) or f"O Defender não conseguiu verificar (código {hr or codigo}).")
        if self._cancelar == item["id"]:
            self._cancelar = None
            self._registrar(item, "cancelado", [], None)
            return
        ameacas = self._ameacas(item, lidas) if achou else []
        if ameacas:
            self._registrar(item, "ameaca", ameacas, None)
        elif achou:
            self._registrar(item, "ameaca", [{"nome": "Ameaça encontrada", "arquivo": alvos[0], "estado": "continua"}], None)
        elif not verificados:
            self._registrar(item, "erro", [], "O arquivo ou a pasta não existe mais.")
        elif erros and len(erros) >= verificados:
            self._registrar(item, "erro", [], erros[0])
        else:
            self._registrar(item, "limpo", [], None)

    def _ameacas(self, item, lidas):
        """Pergunta ao Defender o que ele detectou desde o começo da verificação, nestes locais."""
        alvos = [norm(a) for a in item["alvos"]]
        out = []
        try:
            r = ps.run(_DETECCOES, data={"desde": int(item["inicio"]) - 60}, timeout=60) or {}
            for d in ps.as_list(r.get("itens")):
                if not isinstance(d, dict):
                    continue
                for rec in ps.as_list(d.get("recursos")):
                    arq = _recurso(rec)
                    if not arq or not any(under(norm(arq), a) or norm(arq) == a for a in alvos):
                        continue
                    st = d.get("status")
                    estado = ("isolado" if st in ISOLADO or not os.path.exists(arq) else
                              "permitido" if st in PERMITIDO else "continua")
                    out.append({"nome": d.get("nome") or "Ameaça", "arquivo": arq, "estado": estado})
        except Exception:  # noqa: BLE001
            pass
        if not out:
            for a in lidas:
                out.append({"nome": a["nome"], "arquivo": a["arquivo"],
                            "estado": "continua" if os.path.exists(a["arquivo"]) else "isolado"})
        vistos, unicos = set(), []
        for a in out:
            k = (a["nome"], norm(a["arquivo"]))
            if k not in vistos:
                vistos.add(k)
                unicos.append(a)
        return unicos[:50]

    def _registrar(self, item, resultado, ameacas, erro):
        fim = agora()
        h = self._limpar_hist({"id": item["id"], "t": item.get("inicio") or fim, "fim": fim, "tipo": item["tipo"],
                               "modo": item["modo"], "alvo": item["alvos"][0] if item["alvos"] else "",
                               "nome": item.get("app_nome") and f"{item['nome']} (aberto por {item['app_nome']})" or item["nome"],
                               "app": item.get("app"), "arquivos": item.get("total") if item["modo"] in ("arquivos", "completa") else None,
                               "resultado": resultado, "erro": erro, "ameacas": ameacas})
        with self.lock:
            hist = self.estado["historico"]
            hist.append(h)
            del hist[:-MAX_HIST]
            if item["tipo"] == "app" and resultado != "cancelado":
                st = self.estado["apps"].setdefault(item["app"], {})
                st.update(ultima=fim, resultado=resultado, ameacas=len(ameacas), erro=erro)
                if resultado != "erro":
                    if item["modo"] == "completa":
                        st["completa"] = fim
                    if item.get("marcas") is not None:
                        st["marcas"] = item["marcas"]
            if item["tipo"] == "filho" and resultado in ("limpo", "ameaca") and item.get("marca"):
                k, m = item["marca"]
                self.estado["filhos"][k] = m
                while len(self.estado["filhos"]) > MAX_FILHOS:
                    self.estado["filhos"].pop(next(iter(self.estado["filhos"])))
        self._gravar()
        if self.ao_terminar:
            try:
                self.ao_terminar(h)
            except Exception:  # noqa: BLE001
                pass

    # -------------------------------------------- tela
    def _publico(self, i):
        return {"id": i["id"], "tipo": i["tipo"], "modo": i["modo"], "nome": i["nome"],
                "alvo": i["alvos"][0] if i["alvos"] else "", "app": i.get("app"), "inicio": i.get("inicio"),
                "total": i.get("total") or len(i["alvos"]), "feitos": i.get("feitos", 0)}

    @staticmethod
    def _agora_estado(a):
        """Uma ameaça que "continua" e cujo arquivo já sumiu (você ou o Defender tirou depois)."""
        if a.get("estado") == "continua" and a.get("arquivo") and not os.path.exists(a["arquivo"]):
            return dict(a, estado="removido")
        return dict(a)

    def recentes(self, dias=7):
        """Ameaças dos últimos dias (pra tela Início)."""
        limite = agora() - dias * 86400
        with self.lock:
            hist = [h for h in self.estado["historico"] if h["fim"] >= limite]
        return [dict(self._agora_estado(a), quando=h["fim"], origem=h["nome"]) for h in hist
                for a in h["ameacas"] if a.get("tipo") != "teste"]

    def visao(self):
        s = self.status()
        with self.lock:
            atual = self._publico(self.atual) if self.atual else None
            fila = [self._publico(i) for i in self.fila]
            st_apps = {k: dict(v) for k, v in self.estado["apps"].items()}
            hist = [dict(h) for h in reversed(self.estado["historico"])]
        for h in hist:
            h["ameacas"] = [self._agora_estado(a) for a in h["ameacas"]]
        apps_ = []
        for v in self.vigiados():
            st = st_apps.get(v["id"]) or {}
            apps_.append({"id": v["id"], "nome": v.get("nome"), "alvos": v.get("alvos") or [],
                          "ultima": st.get("ultima"), "completa": st.get("completa"), "resultado": st.get("resultado"),
                          "ameacas": st.get("ameacas") or 0, "erro": st.get("erro"),
                          "programas": len(st.get("marcas") or {}),
                          "rodando": bool(atual and atual["app"] == v["id"] and atual["tipo"] == "app"),
                          "na_fila": any(i["app"] == v["id"] and i["tipo"] == "app" for i in fila)})
        return {"defender": s, "auto": bool(self.auto()), "atual": atual, "fila": fila, "apps": apps_,
                "historico": hist, "agora": agora(), "proxima": self._prox if self.auto() else None}
