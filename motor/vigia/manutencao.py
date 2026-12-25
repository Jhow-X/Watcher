"""Testes do Windows (SFC, DISM, CHKDSK e Diagnóstico de Memória), com o resultado explicado.

As ferramentas são as do próprio Windows, chamadas pelo caminho completo e com o ambiente
limpo. Uma por vez: o SFC e o DISM usam o mesmo serviço do Windows e brigam se rodam juntos.
A saída de cada uma vem numa codificação diferente (o SFC escreve em UTF-16, o CHKDSK na
página de código do console), e o DISM é chamado com /English pra dar pra entender o
resultado em qualquer idioma do Windows.

O histórico fica em manutencao.json, na pasta de dados do motor.
"""
import json
import os
import re
import subprocess
import threading
import time
import unicodedata

from . import ps, winapi
from .util import PASTA_WINDOWS, env_seguro, exe_sistema

CREATE_NO_WINDOW = 0x08000000
MAX_SAIDA = 2_000_000

FERRAMENTAS = {
    "sfc-verificar": ("Arquivos do Windows (SFC)", "Só verificar", ["sfc.exe", "/verifyonly"], "utf-16-le"),
    "sfc-reparar": ("Arquivos do Windows (SFC)", "Verificar e reparar", ["sfc.exe", "/scannow"], "utf-16-le"),
    "dism-verificar": ("Imagem do Windows (DISM)", "Verificar", ["dism.exe", "/English", "/Online", "/Cleanup-Image",
                                                                  "/ScanHealth"], "ascii"),
    "dism-reparar": ("Imagem do Windows (DISM)", "Reparar", ["dism.exe", "/English", "/Online", "/Cleanup-Image",
                                                              "/RestoreHealth"], "ascii"),
    "chkdsk": ("Disco (CHKDSK)", "Verificar agora", ["chkdsk.exe", "{unidade}", "/scan"], "oem"),
}

_ERROS_DISM = {
    0x800F081F: ("O Windows não achou os arquivos necessários pro reparo (nem no Windows Update).",
                 "Confira se a internet está funcionando e tente de novo. Se continuar, dá pra reparar usando "
                 "um pendrive ou ISO de instalação do Windows."),
    0x800F0906: ("Não deu pra baixar os arquivos do reparo pelo Windows Update.",
                 "Confira a internet (e se algum firewall está bloqueando o Windows Update) e tente de novo."),
    0x800F0907: ("Uma configuração do Windows impede baixar os arquivos do reparo.",
                 "Comum em PCs de empresa. Tente de novo em outra rede ou use uma ISO do Windows."),
    0x800F0950: ("Não deu pra baixar os arquivos do reparo.", "Confira a internet e tente de novo."),
    0x800F0954: ("O Windows tentou baixar o reparo de um servidor de atualização da empresa (WSUS).",
                 "Em PC de empresa, fale com o suporte. Em casa, isso indica uma configuração errada do Windows Update."),
    0x800F082F: ("Há uma instalação ou atualização pendente.", "Reinicie o PC e rode de novo."),
    0x800F0915: ("Há uma instalação ou atualização pendente.", "Reinicie o PC e rode de novo."),
    740: ("Precisa de permissão de administrador.", "Abra o Vigia como administrador."),
    87: ("Essa opção não existe nesta versão do Windows.", ""),
    1726: ("O serviço do Windows que faz o reparo parou no meio.", "Reinicie o PC e rode de novo."),
    1910: ("O serviço do Windows que faz o reparo parou no meio.", "Reinicie o PC e rode de novo."),
    0x800706BE: ("O serviço do Windows que faz o reparo parou no meio.", "Reinicie o PC e rode de novo."),
}

_EVENTOS = r"""
$x = @'
<QueryList><Query Id="0">
<Select Path="System">*[System[Provider[@Name='Microsoft-Windows-MemoryDiagnostics-Results']]]</Select>
<Select Path="Application">*[System[Provider[@Name='Microsoft-Windows-Wininit'] and EventID=1001]]</Select>
<Select Path="Application">*[System[Provider[@Name='Chkdsk']]]</Select>
</Query></QueryList>
'@
$out = @()
try { $ev = @(Get-WinEvent -FilterXml ([xml]$x) -MaxEvents 40 -ErrorAction Stop) } catch { $ev = @() }
foreach ($e in $ev) {
  $m = ''
  try { $m = $e.FormatDescription() } catch { }
  if (-not $m) { $m = $e.Message }
  $out += @{ t = [int64](($e.TimeCreated.ToUniversalTime() - [datetime]'1970-01-01').TotalSeconds); id = $e.Id
             fonte = $e.ProviderName; msg = if ($m) { $m.Substring(0, [Math]::Min(6000, $m.Length)) } else { '' } }
}
Out-Json @($out)
"""

_VOLUMES = r"""
$out = @()
foreach ($v in @(Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter -and $_.DriveType -eq 'Fixed' })) {
  $out += @{ letra = [string]$v.DriveLetter + ':'; rotulo = $v.FileSystemLabel; fs = [string]$v.FileSystem
             tamanho = [int64]$v.Size; livre = [int64]$v.SizeRemaining }
}
Out-Json @($out)
"""


def _sem_acento(s):
    return "".join(c for c in unicodedata.normalize("NFKD", s.lower()) if not unicodedata.combining(c))


def _hex(c):
    return f"0x{c & 0xFFFFFFFF:08X}" if c and (c < 0 or c > 0xFFFF) else str(c)


def resultado(tipo, texto, codigo):
    """{estado, resumo, fazer}: estado = ok | reparado | problema | reiniciar | erro."""
    t = _sem_acento(texto or "")
    if tipo.startswith("sfc"):
        if "nao encontrou nenhuma violacao" in t or "did not find any integrity violation" in t:
            return {"estado": "ok", "resumo": "Nenhum arquivo do Windows está corrompido.", "fazer": ""}
        if "reparou com exito" in t or "successfully repaired" in t:
            return {"estado": "reparado", "resumo": "Encontrou arquivos do Windows corrompidos e consertou todos.",
                    "fazer": "Reinicie o PC pra terminar de aplicar o reparo."}
        if "nao pode corrigir" in t or "nao conseguiu corrigir" in t or "unable to fix" in t:
            return {"estado": "problema", "resumo": "Encontrou arquivos corrompidos, mas não conseguiu consertar alguns.",
                    "fazer": "Rode o Reparar do DISM (ele busca arquivos bons no Windows Update) e depois o "
                             "Verificar e reparar do SFC de novo."}
        if "encontrou violacoes de integridade" in t or "found integrity violations" in t:
            return {"estado": "problema", "resumo": "Encontrou arquivos do Windows corrompidos.",
                    "fazer": "Rode o Verificar e reparar."}
        if "pendente" in t or "repair pending" in t:
            return {"estado": "reiniciar", "resumo": "Tem um reparo do Windows esperando o PC reiniciar.",
                    "fazer": "Reinicie o PC e rode de novo."}
        if "nao pode executar" in t or "could not perform" in t:
            return {"estado": "erro", "resumo": "O SFC não conseguiu fazer a verificação.",
                    "fazer": "Reinicie o PC e tente de novo. Se continuar, rode o Reparar do DISM antes."}
        if codigo == 0:
            return {"estado": "ok", "resumo": "Terminou. Veja a saída abaixo.", "fazer": ""}
        return {"estado": "erro", "resumo": f"O SFC terminou com o código {_hex(codigo)}.", "fazer": ""}
    if tipo.startswith("dism"):
        if codigo:
            c = codigo & 0xFFFFFFFF
            r, f = _ERROS_DISM.get(c, (f"O DISM terminou com o erro {_hex(codigo)}.",
                                       "Reinicie o PC e tente de novo."))
            return {"estado": "erro", "resumo": r, "fazer": f}
        if "no component store corruption detected" in t:
            return {"estado": "ok", "resumo": "A imagem do Windows está boa (nada corrompido).", "fazer": ""}
        if "component store cannot be repaired" in t:
            return {"estado": "problema", "resumo": "A imagem do Windows está corrompida e não dá pra reparar por aqui.",
                    "fazer": "O jeito é reparar com uma ISO do Windows (instalação por cima, mantendo os arquivos)."}
        if "component store is repairable" in t:
            return {"estado": "problema", "resumo": "A imagem do Windows tem partes corrompidas, mas dá pra reparar.",
                    "fazer": "Rode o Reparar do DISM e depois o Verificar e reparar do SFC."}
        if "restore operation completed successfully" in t:
            return {"estado": "reparado", "resumo": "A imagem do Windows foi reparada (ou já estava boa).",
                    "fazer": "Agora rode o Verificar e reparar do SFC pra consertar os arquivos que estiverem ruins."}
        return {"estado": "ok", "resumo": "Terminou sem erro.", "fazer": ""}
    if tipo == "chkdsk":
        if codigo == 0 or codigo == 2:
            return {"estado": "ok", "resumo": "Nenhum problema no sistema de arquivos do disco.", "fazer": ""}
        if codigo == 1:
            return {"estado": "reparado", "resumo": "Encontrou erros no sistema de arquivos e corrigiu.", "fazer": ""}
        if codigo == 3:
            return {"estado": "problema", "resumo": "Encontrou problemas que só dá pra corrigir com o disco parado.",
                    "fazer": "Use Corrigir no próximo reinício e reinicie o PC quando puder."}
        return {"estado": "erro", "resumo": f"O CHKDSK terminou com o código {_hex(codigo)}.", "fazer": ""}
    return {"estado": "ok" if not codigo else "erro", "resumo": "", "fazer": ""}


_PORCENTO = re.compile(r"(\d{1,3}(?:[.,]\d+)?)\s?%")


def _linhas(texto, n):
    ls = [l.strip() for l in re.split(r"[\r\n]+", texto or "") if l.strip()]
    # O DISM e o SFC redesenham a mesma linha de progresso: só a última de cada sequência conta.
    out = []
    for l in ls:
        if out and _PORCENTO.search(l) and _PORCENTO.search(out[-1]) and l[:12] == out[-1][:12]:
            out[-1] = l
        else:
            out.append(l)
    return out[-n:]


def _memoria(ev):
    """Resultado do Diagnóstico de Memória do Windows."""
    est = {1101: "ok", 1201: "ok", 1102: "problema", 1202: "problema", 1103: "cancelado", 1104: "erro"}.get(ev["id"])
    if not est:
        return None
    res = {"ok": "Testou a memória e não achou erros.",
           "problema": "Achou erros de hardware na memória.",
           "cancelado": "O teste foi cancelado antes de terminar.",
           "erro": "O teste não conseguiu terminar."}[est]
    fazer = {"problema": "Teste um pente de cada vez pra achar o defeituoso. Se usa XMP/EXPO, desligue no BIOS e "
                         "teste de novo: memória instável dá erro mesmo sem defeito.",
             "cancelado": "Rode de novo e deixe terminar (leva uns 15 a 30 minutos).",
             "erro": "Rode de novo."}.get(est, "")
    return {"id": f"mem-{ev['t']}", "tipo": "memoria", "titulo": "Memória RAM", "modo": "Diagnóstico de Memória",
            "inicio": ev["t"], "fim": ev["t"], "estado": "problema" if est == "problema" else
            ("ok" if est == "ok" else "erro"), "resumo": res, "fazer": fazer, "origem": "windows"}


def _chkdsk_boot(ev):
    t = _sem_acento(ev.get("msg") or "")
    problema = any(k in t for k in ("encontrou problemas", "found problems", "corrupt", "corromp", "errors found"))
    corrigiu = any(k in t for k in ("fez correcoes", "made corrections", "corrigiu", "fixed"))
    nada = any(k in t for k in ("nao encontrou problemas", "found no problems", "nenhum problema", "no further action"))
    estado = "reparado" if corrigiu and not nada else ("problema" if problema and not nada else "ok")
    resumo = {"ok": "Não encontrou problemas.", "reparado": "Encontrou problemas no disco e corrigiu.",
              "problema": "Encontrou problemas no disco."}[estado]
    m = re.search(r"\b([A-Z]):", ev.get("msg") or "")
    na_inicializacao = ev["fonte"] != "Chkdsk"
    return {"id": f"chk-{ev['t']}", "tipo": "chkdsk", "titulo": "Disco (CHKDSK)",
            "modo": "Na inicialização" if na_inicializacao else "Verificação",
            "unidade": f"{m.group(1)}:" if m else "", "inicio": ev["t"], "fim": ev["t"], "estado": estado,
            "resumo": resumo, "fazer": "", "saida": _linhas(ev.get("msg"), 60), "origem": "windows"}


class Manutencao:
    def __init__(self, pasta, admin):
        self.admin = admin
        self.path = os.path.join(pasta, "manutencao.json") if pasta else None
        self.lock = threading.Lock()
        self.atual = None  # tarefa rodando
        self.hist = self._ler()
        self._cache = (0, None)
        self._visao_lock = threading.Lock()
        self._memoria_t = 0
        self.ao_terminar = None  # avisos: chamada quando um teste termina
        # Uma tarefa que estava rodando quando o motor fechou não tem resultado.
        mudou = False
        for h in self.hist:
            if h.get("estado") == "rodando":
                h.update(estado="erro", resumo="Interrompido: o Vigia fechou antes de terminar.", fim=h.get("inicio"))
                mudou = True
        if mudou:
            self._gravar()

    # ------------------------------------------------------------ histórico
    def _ler(self):
        if not self.path:
            return []
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
        except (OSError, ValueError):
            return []
        out = []
        for h in d if isinstance(d, list) else []:
            if isinstance(h, dict) and h.get("tipo") in FERRAMENTAS | {"chkdsk-agendar": 1, "memoria-abrir": 1}:
                out.append({k: h.get(k) for k in ("id", "tipo", "titulo", "modo", "unidade", "inicio", "fim",
                                                   "codigo", "estado", "resumo", "fazer", "saida")})
        return out[-60:]

    def _gravar(self):
        if not self.path:
            return
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.hist[-60:], f, ensure_ascii=False)
        os.replace(tmp, self.path)

    def _registrar(self, item):
        with self.lock:
            self.hist = [h for h in self.hist if h.get("id") != item["id"]] + [item]
            try:
                self._gravar()
            except OSError:
                pass

    # ------------------------------------------------------------ tarefas
    def tarefa(self):
        a = self.atual
        if not a:
            return None
        texto = self._texto(a)
        pct = _PORCENTO.findall(texto[-4000:])
        out = {k: a[k] for k in ("id", "tipo", "titulo", "modo", "unidade", "inicio")}
        out.update(agora=time.time(), progresso=float(pct[-1].replace(",", ".")) if pct else None,
                   saida=_linhas(texto, 14))
        return out

    @staticmethod
    def _texto(a):
        b = bytes(a["bytes"])
        if a["enc"] == "utf-16-le" and len(b) % 2:
            b = b[:-1]
        return b.decode(a["enc"], "replace").replace("\x00", "")

    def iniciar(self, tipo, unidade=None):
        if tipo not in FERRAMENTAS:
            raise ValueError("Teste desconhecido.")
        if not self.admin:
            raise PermissionError("Precisa abrir o Vigia como administrador pra rodar os testes do Windows.")
        titulo, modo, args, enc = FERRAMENTAS[tipo]
        if "{unidade}" in args:
            unidade = (unidade or "").upper()
            if unidade not in winapi.unidades_fixas():
                raise ValueError("Escolha um disco deste PC.")
            args = [unidade if a == "{unidade}" else a for a in args]
        with self.lock:
            if self.atual:
                raise RuntimeError(f"Já tem um teste rodando ({self.atual['titulo']}). Espere ele terminar.")
            enc = winapi.codepage_oem() if enc == "oem" else enc
            p = subprocess.Popen([exe_sistema(args[0])] + args[1:], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, creationflags=CREATE_NO_WINDOW, env=env_seguro(),
                                 cwd=PASTA_WINDOWS)
            a = {"id": f"{tipo}-{int(time.time())}", "tipo": tipo, "titulo": titulo, "modo": modo,
                 "unidade": unidade if tipo == "chkdsk" else "", "inicio": time.time(), "enc": enc,
                 "bytes": bytearray(), "proc": p}
            self.atual = a
        self._registrar({**{k: a[k] for k in ("id", "tipo", "titulo", "modo", "unidade", "inicio")},
                         "estado": "rodando", "fim": None, "codigo": None, "resumo": "", "fazer": "", "saida": []})
        threading.Thread(target=self._acompanhar, args=(a,), daemon=True).start()
        return self.tarefa()

    def _acompanhar(self, a):
        p = a["proc"]
        try:
            while True:
                b = p.stdout.read1(4096)
                if not b:
                    break
                if len(a["bytes"]) < MAX_SAIDA:
                    a["bytes"] += b
            codigo = p.wait()
        except Exception:  # noqa: BLE001
            codigo = -1
        texto = self._texto(a)
        r = resultado(a["tipo"], texto, codigo)
        item = {k: a[k] for k in ("id", "tipo", "titulo", "modo", "unidade", "inicio")}
        item.update(fim=time.time(), codigo=codigo, saida=_linhas(texto, 60), **r)
        with self.lock:
            self.atual = None
        self._registrar(item)
        if self.ao_terminar:
            try:
                self.ao_terminar(item)
            except Exception:  # noqa: BLE001
                pass

    def agendar_chkdsk(self, unidade, confirmar):
        """Marca o disco pra o Windows verificar e corrigir no próximo reinício (fsutil dirty set).
        Não dá pra desmarcar, então pede um "Sim" na janela protegida do motor (confirmar)."""
        if not self.admin:
            raise PermissionError("Precisa abrir o Vigia como administrador.")
        unidade = (unidade or "").upper()
        if unidade not in winapi.unidades_fixas():
            raise ValueError("Escolha um disco deste PC.")
        confirmar(f"Verificar e corrigir o disco {unidade} no próximo reinício?\n\nNa próxima vez que o PC ligar, "
                  "o Windows confere o disco antes de abrir (num SSD leva poucos minutos; num HD grande, bem "
                  "mais). Não dá pra cancelar depois de agendar.")
        p = subprocess.run([exe_sistema("fsutil.exe"), "dirty", "set", unidade], capture_output=True, timeout=60,
                           creationflags=CREATE_NO_WINDOW, env=env_seguro(), cwd=PASTA_WINDOWS)
        ok = p.returncode == 0
        agora = time.time()
        self._registrar({"id": f"chkdsk-agendar-{int(agora)}", "tipo": "chkdsk-agendar", "titulo": "Disco (CHKDSK)",
                         "modo": "Corrigir no próximo reinício", "unidade": unidade, "inicio": agora, "fim": agora,
                         "codigo": p.returncode, "estado": "ok" if ok else "erro",
                         "resumo": "Agendado: o Windows verifica e corrige o disco no próximo reinício." if ok
                         else "Não deu pra agendar.", "fazer": "Reinicie quando puder. Pode demorar uns minutos "
                         "(num HD grande, mais)." if ok else "", "saida": []})
        self._cache = (0, None)
        return ok

    def abrir_memoria(self):
        """Abre a janela do Windows que agenda o Diagnóstico de Memória (ele roda reiniciando o PC)."""
        if not self.admin:
            raise PermissionError("Precisa abrir o Vigia como administrador.")
        if time.time() - self._memoria_t < 10:
            raise RuntimeError("A janela do teste de memória já foi aberta.")
        self._memoria_t = time.time()
        subprocess.Popen([exe_sistema("MdSched.exe")], env=env_seguro(), cwd=PASTA_WINDOWS)

    # ------------------------------------------------------------ visão geral
    def _sujos(self):
        out = {}
        if not self.admin:
            return out
        for u in winapi.unidades_fixas():
            try:
                p = subprocess.run([exe_sistema("fsutil.exe"), "dirty", "query", u], capture_output=True, timeout=20,
                                   creationflags=CREATE_NO_WINDOW, env=env_seguro(), cwd=PASTA_WINDOWS)
            except (OSError, subprocess.SubprocessError):
                continue
            raw = p.stdout
            t = _sem_acento(raw.decode("utf-16-le", "replace") if b"\x00" in raw else raw.decode(winapi.codepage_oem(), "replace"))
            if p.returncode == 0 and t.strip():
                out[u] = not ("nao" in t or "not" in t)
        return out

    def visao(self):
        with self._visao_lock:  # vários pedidos ao mesmo tempo não abrem vários PowerShell
            c = self._ler_windows()
        with self.lock:
            hist = [dict(h) for h in self.hist]
        todos = sorted(hist + c["windows"], key=lambda h: -(h.get("inicio") or 0))
        return {"admin": self.admin, "tarefa": self.tarefa(), "historico": todos[:80], "volumes": c["volumes"]}

    def _ler_windows(self):
        t, c = self._cache
        if not c or time.time() - t > 60:
            try:
                eventos = ps.as_list(ps.run(_EVENTOS, timeout=90))
            except ps.PSError:
                eventos = []
            try:
                volumes = ps.as_list(ps.run(_VOLUMES, timeout=60))
            except ps.PSError:
                volumes = [{"letra": u} for u in winapi.unidades_fixas()]
            sujos = self._sujos()
            for v in volumes:
                v["sujo"] = sujos.get(v.get("letra"))
            win = [x for x in ([_memoria(e) for e in eventos if "Memory" in (e.get("fonte") or "")]
                               + [_chkdsk_boot(e) for e in eventos if "Memory" not in (e.get("fonte") or "")]) if x]
            c = {"windows": win, "volumes": volumes}
            self._cache = (time.time(), c)
        return c
