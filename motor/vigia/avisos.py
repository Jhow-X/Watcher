"""Avisos do PC e as verificações de fundo que alimentam a tela Início.

Tudo bem leve, de tempos em tempos (nada roda o tempo todo):
- espaço dos discos: a cada 10 min, sem PowerShell (é instantâneo);
- desligamentos repentinos, telas azuis e dispositivos com problema: a cada 30 min, num PowerShell
  só (uns poucos décimos de segundo de processador);
- saúde dos SSDs: a cada 6 h;
- drivers com falha de segurança conhecida e versões antigas guardadas: a cada 12 h;
- tempo da última inicialização: logo depois de abrir e a cada 6 h;
- situação do antivírus (Defender ligado, lista de vírus em dia): a cada 3 h.
A tela Início só lê o que já foi medido.

Os avisos (notificações do Windows) ficam numa fila; quem mostra é o app (processo principal),
perguntando de 3 em 3 s o que tem de novo. Assim a janela pode ficar fechada na bandeja.
"""
import hashlib
import json
import os
import threading
import time
from collections import deque

from . import ps, winapi
from .util import tamanho_txt, texto_curto

CHEIO = 0.90        # avisa quando o disco passa de 90% usado...
REARMAR = 0.87      # ...e só avisa de novo depois de voltar pra menos de 87%

_FUNDO = r"""
$x = @'
<QueryList><Query Id="0"><Select Path="System">*[System[((Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41) or (Provider[@Name='EventLog'] and EventID=6008) or (Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] and EventID=1001)) and TimeCreated[timediff(@SystemTime) &lt;= 604800000]]]</Select></Query></QueryList>
'@
$ev = @()
try { $ev = @(Get-WinEvent -FilterXml ([xml]$x) -MaxEvents 60 -ErrorAction Stop | ForEach-Object {
  $bug = $null; $botao = $null
  if ($_.Id -eq 41) { try { $bug = [int64]$_.Properties[0].Value; $botao = [int64]$_.Properties[6].Value } catch { } }
  @{ t = ([DateTimeOffset]$_.TimeCreated).ToUnixTimeSeconds(); id = $_.Id; bug = $bug; botao = $botao } }) } catch { }
$pr = @(Get-CimInstance Win32_PnPEntity -Filter 'ConfigManagerErrorCode <> 0' -ErrorAction SilentlyContinue |
  Where-Object { $_.Present -ne $false } | ForEach-Object {
  @{ id = $_.PNPDeviceID; nome = $_.Name; codigo = [int]$_.ConfigManagerErrorCode; classe = [string]$_.PNPClass } })
Out-Json @{ eventos = $ev; problemas = $pr }
"""

_SSD = r"""
$out = @(foreach ($d in @(Get-PhysicalDisk)) {
  $c = $null; try { $c = $d | Get-StorageReliabilityCounter -ErrorAction Stop } catch { }
  @{ numero = [string]$d.DeviceId; nome = $d.FriendlyName; serie = ([string]$d.SerialNumber).Trim(); midia = [string]$d.MediaType
     saude = [string]$d.HealthStatus; desgaste = if ($c) { $c.Wear } else { $null }; temp = if ($c) { $c.Temperature } else { $null }
     erros = if ($c) { [int64]$c.ReadErrorsUncorrected + [int64]$c.WriteErrorsUncorrected } else { $null } }
})
Out-Json @{ discos = $out }
"""

# Cada verificação: (nome, primeira vez depois de abrir, de quanto em quanto tempo), em segundos.
AGENDA = (("discos", 5, 600), ("fundo", 20, 1800), ("ssd", 90, 6 * 3600),
          ("boot", 180, 6 * 3600), ("ficha", 240, 24 * 3600), ("drivers", 300, 12 * 3600),
          ("antivirus", 60, 3 * 3600))


class Avisos:
    def __init__(self, pasta, vigia):
        self.vigia = vigia               # o motor (server.Vigia): drivers, inicialização...
        self.path = os.path.join(pasta, "avisos.json") if pasta else None
        self.lock = threading.Lock()
        self.fila = deque(maxlen=60)     # avisos pra notificação: {id, t, tipo, titulo, corpo, ir}
        self._seq = 0
        self.inicio = time.time()
        self.instancia = f"{os.getpid()}-{int(self.inicio)}"
        self.r = {}                      # último resultado de cada verificação
        self.quando = {}                 # quando cada uma rodou
        self.estado = self._ler()        # o que já foi avisado (sobrevive a reinícios)
        self._parar = threading.Event()
        self._agora = threading.Event()
        self._adiantar = False

    # -------------------------------------------- arquivo
    def _ler(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
        except (OSError, ValueError, TypeError):
            d = {}
        d = d if isinstance(d, dict) else {}
        return {
            "cheios": [x for x in d.get("cheios") or [] if isinstance(x, str)][:30],
            "problemas": [x for x in d.get("problemas") or [] if isinstance(x, str)][:300],
            "ssd": {k: v for k, v in (d.get("ssd") or {}).items() if isinstance(k, str) and isinstance(v, dict)},
            "travamento": d.get("travamento") if isinstance(d.get("travamento"), (int, float)) else None,
        }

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

    # -------------------------------------------- fila de avisos
    def publicar(self, tipo, titulo, corpo, ir=None):
        with self.lock:
            self._seq += 1
            self.fila.append({"id": self._seq, "t": time.time(), "tipo": tipo, "titulo": texto_curto(titulo, 110),
                              "corpo": texto_curto(corpo, 280), "ir": ir})

    def novidades(self, desde_alerta, desde_aviso, instancia):
        """O que apareceu desde a última pergunta do app. Na primeira (ou se o motor reiniciou),
        devolve só onde a fila está, pra não avisar de coisa velha."""
        alertas = self.vigia.monitor.alertas_desde(desde_alerta if instancia == self.instancia else None)
        with self.lock:
            n = self._seq
            novos = [dict(a) for a in self.fila if a["id"] > desde_aviso] if instancia == self.instancia else []
        return {"instancia": self.instancia, "a": alertas["ultimo"], "n": n, "alertas": alertas["novos"], "avisos": novos}

    # -------------------------------------------- laço
    def iniciar(self):
        threading.Thread(target=self._rodar, name="avisos", daemon=True).start()

    def parar(self):
        self._parar.set()
        self._agora.set()

    def adiantar(self):
        """A tela Início abriu: roda já as verificações que ainda esperavam o intervalo do começo."""
        if not self._adiantar:
            self._adiantar = True
            self._agora.set()

    def _rodar(self):
        while not self._parar.is_set():
            agora = time.time()
            for nome, primeira, cada in AGENDA:
                t = self.quando.get(nome)
                devida = (self._adiantar or agora - self.inicio >= primeira) if t is None else (agora - t >= cada)
                if devida:
                    self.quando[nome] = time.time()
                    try:
                        getattr(self, "_" + nome)()
                    except Exception as e:  # noqa: BLE001 - uma verificação nunca derruba o motor
                        self.r[nome + "_erro"] = str(e)[:300]
            try:
                self.vigia.armaz.manter()  # solta a análise de disco que ninguém olha
            except Exception:  # noqa: BLE001
                pass
            self._agora.wait(5 if time.time() - self.inicio < 400 else 60)
            self._agora.clear()

    # -------------------------------------------- verificações
    def _discos(self):
        out = []
        for u in winapi.unidades_fixas():
            e = winapi.espaco_disco(u)
            if not e or not e[0]:
                continue
            total, livre = e
            out.append({"unidade": u, "total": total, "livre": livre, "uso": 1 - livre / total})
        self.r["discos"] = out
        mudou = False
        with self.lock:
            cheios = set(self.estado["cheios"])
        for d in out:
            u = d["unidade"]
            if d["uso"] >= CHEIO and u not in cheios:
                cheios.add(u)
                mudou = True
                self.publicar("disco", f"O disco {u} está quase cheio",
                              f"Sobram {tamanho_txt(d['livre'])} ({round((1 - d['uso']) * 100)}% livre). "
                              "Veja o que está ocupando espaço.", {"page": "armaz", "aba": "espaco"})
            elif d["uso"] < REARMAR and u in cheios:
                cheios.discard(u)
                mudou = True
        if mudou:
            with self.lock:
                self.estado["cheios"] = sorted(cheios)
            self._gravar()

    def _fundo(self):
        r = ps.run(_FUNDO, timeout=90) or {}
        eventos = [e for e in ps.as_list(r.get("eventos")) if isinstance(e, dict) and isinstance(e.get("t"), (int, float))]
        problemas = [p for p in ps.as_list(r.get("problemas")) if isinstance(p, dict) and isinstance(p.get("id"), str)]
        self.r["travamentos"] = eventos
        self.r["problemas"] = problemas
        mudou = False
        # Desligamento repentino ou tela azul desde o último aviso
        with self.lock:
            visto = self.estado["travamento"]
        if visto is None:  # primeira vez: só conta o que aconteceu nas últimas 24 h
            visto = time.time() - 86400
        novos = sorted((e for e in eventos if e["t"] > visto), key=lambda e: e["t"])
        if novos:
            ult = novos[-1]["t"]
            azul = any(e["id"] == 1001 or (e["id"] == 41 and e.get("bug")) for e in novos)
            botao = any(e["id"] == 41 and e.get("botao") for e in novos)
            quando = time.strftime("%d/%m, %H:%M", time.localtime(ult))
            if azul:
                titulo = "O PC teve uma tela azul"
            elif botao:
                titulo = "O PC travou e foi desligado no botão"
            else:
                titulo = "O PC desligou de repente"
            self.publicar("desligamento", titulo, f"O Windows registrou isso quando ligou de novo ({quando}). "
                          "Clique pra ver o que aconteceu antes.", {"page": "logs", "aba": "resumo"})
        with self.lock:
            if self.estado["travamento"] != max([visto] + [e["t"] for e in eventos]):
                self.estado["travamento"] = max([visto] + [e["t"] for e in eventos])
                mudou = True
        # Dispositivo novo com problema (desativado por você não conta)
        with self.lock:
            conhecidos = set(self.estado["problemas"])
        atuais = {p["id"] for p in problemas if p.get("codigo") not in (22,)}
        for p in problemas:
            if p["id"] in atuais and p["id"] not in conhecidos:
                from .drivers import CODIGOS
                expl = CODIGOS.get(p.get("codigo"), ("Está com problema.", ""))[0]
                self.publicar("dispositivo", f"{texto_curto(p.get('nome') or 'Um dispositivo', 70)} está com problema",
                              f"Código {p.get('codigo')}: {expl}", {"page": "drivers", "aba": "problemas"})
        if atuais != conhecidos:
            with self.lock:
                self.estado["problemas"] = sorted(atuais)
            mudou = True
        if mudou:
            self._gravar()

    def _ssd(self):
        r = ps.run(_SSD, timeout=90) or {}
        discos = [d for d in ps.as_list(r.get("discos")) if isinstance(d, dict)]
        self.r["ssd"] = discos
        mudou = False
        for d in discos:
            # avisos.json fica numa pasta que todo usuário do PC lê: o número de série vai só como hash.
            chave = hashlib.sha256(f"{d.get('serie') or ''}|{d.get('nome') or ''}".encode()).hexdigest()[:16]
            nome = texto_curto(d.get("nome") or f"Disco {d.get('numero')}", 60)
            with self.lock:
                antes = dict(self.estado["ssd"].get(chave) or {})
            novo = {"saude": d.get("saude"), "desgaste": d.get("desgaste"), "erros": d.get("erros")}
            ir = {"page": "armaz", "aba": "saude"}
            if d.get("saude") and d["saude"] != "Healthy" and antes.get("saude") != d["saude"]:
                self.publicar("ssd", f"O disco {nome} não está saudável",
                              f"O Windows diz: {d['saude']}. Faça backup do que é importante.", ir)
            w, w0 = d.get("desgaste"), antes.get("desgaste")
            if isinstance(w, (int, float)) and isinstance(w0, (int, float)):
                for limite in (70, 90):
                    if w0 < limite <= w:
                        self.publicar("ssd", f"O SSD {nome} já gastou {w}% da vida útil",
                                      "Ainda funciona, mas vale planejar a troca e manter backup.", ir)
            e, e0 = d.get("erros"), antes.get("erros")
            if isinstance(e, (int, float)) and isinstance(e0, (int, float)) and e > e0:
                self.publicar("ssd", f"O disco {nome} teve erros que não conseguiu corrigir",
                              f"{int(e - e0)} novo(s). Faça backup do que é importante.", ir)
            if novo != antes:
                with self.lock:
                    self.estado["ssd"][chave] = novo
                mudou = True
        if mudou:
            self._gravar()

    def _boot(self):
        self.r["boot"] = self.vigia.inicializacao_ver()

    def _antivirus(self):
        self.r["antivirus"] = self.vigia.antivirus.status(forcar=True)

    def _ficha(self):
        self.r["ficha"] = self.vigia.ficha.ver()

    def _drivers(self):
        d = self.vigia.drivers_ver()
        falhas = [p for p in d.get("programas") or [] if "falha de segurança" in (p.get("nota") or "")]
        antigos = [p for p in d.get("pacotes") or [] if p.get("situacao") in ("antigo", "sem_uso")]
        self.r["drivers"] = {"falhas": falhas, "antigos": len(antigos),
                             "antigos_bytes": sum(p.get("tamanho") or 0 for p in antigos)}
