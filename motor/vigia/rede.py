"""Rede: portas abertas (quem aceita conexões) e monitor da conexão com a internet.

Portas: a tabela de conexões do Windows (as mesmas que o monitor usa), juntando quem está
"escutando" por programa, com o que cada porta costuma ser e se alguma regra do firewall
libera ou bloqueia a entrada.

Conexão: a cada 5 s um ping no roteador e um na internet (1.1.1.1, e 8.8.8.8 se o primeiro
falhar); a cada 60 s uma consulta de DNS sem cache. Assim dá pra separar "a rede de casa
caiu" (o roteador não responde) de "a internet caiu" (o roteador responde, o resto não) e de
"o DNS parou" (tudo responde, menos os nomes). Guarda os últimos 7 dias, minuto a minuto, em
conexao.json. Pode ser desligado.
"""
import json
import os
import threading
import time

from . import ps, winapi
from .util import WINDIR, norm, under

INTERNET = ("1.1.1.1", "8.8.8.8")
INTERVALO = 5
DIAS = 7
ANEXAR = 60         # a cada minuto, acrescenta o minuto que terminou no fim do diário (~60 bytes):
                    # se o PC desligar de repente, perde no máximo uns 2 min do histórico
COMPACTAR = 86400   # uma vez por dia (e ao fechar), regrava o arquivo inteiro e zera o diário

PORTAS = {
    135: "RPC do Windows (comunicação entre programas do sistema)",
    137: "NetBIOS (nomes de PCs na rede local, antigo)",
    138: "NetBIOS (rede local, antigo)",
    139: "Compartilhamento de arquivos antigo (NetBIOS)",
    445: "Compartilhamento de arquivos e impressoras (SMB)",
    1900: "Descoberta de aparelhos na rede (UPnP/SSDP)",
    2869: "Descoberta de aparelhos na rede (UPnP)",
    3389: "Área de Trabalho Remota",
    3702: "Descoberta de aparelhos na rede (WS-Discovery)",
    5040: "Plataforma de Dispositivos Conectados do Windows",
    5353: "Descoberta de aparelhos na rede (mDNS)",
    5355: "Resolução de nomes na rede local (LLMNR)",
    5357: "Descoberta de impressoras e aparelhos (WSD)",
    5985: "Gerenciamento remoto do Windows (WinRM)",
    7680: "Otimização de Entrega do Windows Update (compartilha atualizações com outros PCs)",
    22: "SSH (acesso remoto por terminal)",
    80: "Servidor web",
    443: "Servidor web (HTTPS)",
    27036: "Steam (Remote Play e transferência na rede local)",
    27015: "Servidor de jogo (Steam)",
    57621: "Spotify (tocar em outros aparelhos da rede)",
    6463: "Discord (integração com jogos e o navegador)",
}

SERVICOS = {
    "LanmanServer": "Compartilhamento de arquivos", "RpcSs": "RPC do Windows", "RpcEptMapper": "RPC do Windows",
    "CDPSvc": "Plataforma de Dispositivos Conectados", "DoSvc": "Otimização de Entrega",
    "Dnscache": "Cliente DNS", "SSDPSRV": "Descoberta SSDP", "upnphost": "Host UPnP", "TermService": "Área de Trabalho Remota",
    "fdPHost": "Descoberta de aparelhos", "FDResPub": "Publicação de aparelhos", "Spooler": "Impressão",
    "WinRM": "Gerenciamento remoto", "iphlpsvc": "Auxiliar de IP", "EventLog": "Log de eventos",
    "Schedule": "Agendador de tarefas", "LSM": "Gerenciador de sessões", "SessionEnv": "Área de Trabalho Remota",
}

_EVENTOS_REDE = r"""
$x = @'
<QueryList><Query Id="0">
<Select Path="Microsoft-Windows-NetworkProfile/Operational">*[System[(EventID=10000 or EventID=10001) and TimeCreated[timediff(@SystemTime) &lt;= 604800000]]]</Select>
<Select Path="Microsoft-Windows-WLAN-AutoConfig/Operational">*[System[(EventID=8003) and TimeCreated[timediff(@SystemTime) &lt;= 604800000]]]</Select>
</Query></QueryList>
'@
$ev = @()
try { $ev = @(Get-WinEvent -FilterXml ([xml]$x) -MaxEvents 300 -ErrorAction Stop | ForEach-Object {
  $nome = $null; try { $nome = [string]$_.Properties[0].Value } catch { }
  @{ t = [int64](($_.TimeCreated.ToUniversalTime() - [datetime]'1970-01-01').TotalSeconds); id = $_.Id; rede = $nome } }) } catch { }
Out-Json @($ev)
"""


# ================================================================== portas abertas

def _escopo(ip):
    ip = (ip or "").split("%")[0]
    if ip.startswith("127.") or ip == "::1":
        return "local"
    return "rede"


def portas(regras, perfis, nomes_proc=None):
    """Programas que aceitam conexões. regras: firewall.list_rules()['regras']."""
    linhas = winapi.connections()
    servicos = winapi.services_by_pid()
    cache = dict(nomes_proc or {})
    entrada = {}  # regras de entrada por programa
    for r in regras:
        if r.get("d") != 1 or not r.get("e"):
            continue
        x = entrada.setdefault(norm(r.get("a")), {"permite": 0, "bloqueia": 0, "vigia": False})
        if r.get("x") == 1:
            x["permite"] += 1
        else:
            x["bloqueia"] += 1
            if r.get("g") == "Vigia":
                x["vigia"] = True
    grupos = {}
    for proto, la, lp, _ra, _rp, st, pid in linhas:
        if proto == "TCP" and st != "LISTEN":
            continue
        if proto == "UDP" and lp >= 49152:  # porta alta de UDP: normalmente é o lado "cliente" (DNS etc.)
            continue
        if pid not in cache:
            caminho = winapi.process_info(pid)[0] if pid not in (0, 4) else None
            cache[pid] = caminho
        caminho = cache[pid]
        servs = servicos.get(pid, [])
        nome = ("Sistema (Windows)" if pid == 4 else os.path.basename(caminho) if caminho
                else "Serviço do Windows" if servs else f"Processo protegido (PID {pid})")
        chave = (caminho or nome, tuple(sorted(servs)))
        g = grupos.setdefault(chave, {"nome": nome, "caminho": caminho, "pid": pid, "servicos": servs,
                                      "portas": {}, "escopo": "local"})
        k = (proto, lp)
        o_que = PORTAS.get(lp) or ("Porta de comunicação de um serviço do Windows (RPC)"
                                   if proto == "TCP" and 49664 <= lp <= 49700 and (servs or pid in (0, 4) or not caminho) else "")
        p = g["portas"].setdefault(k, {"proto": proto, "porta": lp, "enderecos": set(), "o_que": o_que})
        p["enderecos"].add(la)
        if _escopo(la) == "rede":
            g["escopo"] = "rede"
    perfil = next((p for p in perfis if p.get("em_uso")), None)
    out = []
    for g in grupos.values():
        ps_ = sorted(g["portas"].values(), key=lambda p: (p["proto"], p["porta"]))
        for p in ps_:
            p["enderecos"] = sorted(p["enderecos"])
            p["escopo"] = "rede" if any(_escopo(a) == "rede" for a in p["enderecos"]) else "local"
        c = norm(g["caminho"]) if g["caminho"] else ""
        regra = entrada.get(c, {"permite": 0, "bloqueia": 0, "vigia": False})
        sistema = g["pid"] in (0, 4) or (c and under(c, WINDIR)) or not c  # sem caminho: processo protegido do Windows (sem admin não dá pra abrir)
        descr = ", ".join(SERVICOS.get(s, s) for s in g["servicos"][:3])
        out.append({**g, "portas": ps_, "regra": regra, "sistema": bool(sistema), "descricao": descr,
                    "n_rede": sum(p["escopo"] == "rede" for p in ps_)})
    out.sort(key=lambda g: (g["escopo"] != "rede", g["sistema"], g["nome"].lower()))
    return {"programas": out, "perfil": perfil, "gerado": time.time()}


# ================================================================== monitor de conexão

def _minuto_ok(m):
    return isinstance(m, list) and len(m) == 12 and all(isinstance(v, (int, float)) for v in m)


def _queda_ok(q):
    if not (isinstance(q, dict) and isinstance(q.get("inicio"), (int, float)) and isinstance(q.get("fim"), (int, float))):
        return None
    return {"inicio": float(q["inicio"]), "fim": float(q["fim"]), "causa": str(q.get("causa"))[:20]}


class Conexao:
    def __init__(self, pasta, ligado=True):
        self.path = os.path.join(pasta, "conexao.json") if pasta else None
        self.diario = os.path.join(pasta, "conexao.log") if pasta else None
        self._ate = 0          # último minuto completo já gravado
        self._q_novas = []     # quedas fechadas ainda não gravadas
        self._anexado = 0
        self.ao_cair = None    # função chamada quando uma queda termina (avisos)
        self.lock = threading.Lock()
        self.ligado = ligado
        self.parar = threading.Event()
        self.minutos = []   # [t, gw_env, gw_ok, gw_ms, gw_max, net_env, net_ok, net_ms, net_max, dns_env, dns_ok, sem_rede]
        self.quedas = []    # {inicio, fim, causa}
        self.agora = {}
        self.gw = None
        self._gw_t = 0
        self._falhas = 0
        self._queda = None
        self._dns_falhas = 0
        self._ultimo_tick = 0
        self._gravado = 0
        self._ev = (0, [])
        self._ev_lock = threading.Lock()
        self._ler()
        self._gravar()  # junta o diário no arquivo principal

    # -------------------------------------------- arquivo
    def _ler(self):
        if not self.path:
            return
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
        except (OSError, ValueError):
            d = {}
        lim = time.time() - DIAS * 86400
        ms = d.get("minutos") if isinstance(d, dict) else None
        if isinstance(ms, list):
            self.minutos = [m for m in ms if _minuto_ok(m) and m[0] >= lim]
        qs = d.get("quedas") if isinstance(d, dict) else None
        if isinstance(qs, list):
            self.quedas = [_queda_ok(q) for q in qs if _queda_ok(q) and q["inicio"] >= lim][-300:]
        # O diário: uma linha por minuto completo ou queda, gravadas depois do arquivo principal.
        try:
            with open(self.diario, encoding="utf-8") as f:
                linhas = f.read(4 * 1024 * 1024).splitlines()
        except OSError:
            linhas = []
        for linha in linhas:
            try:
                x = json.loads(linha)
            except ValueError:
                continue
            if not isinstance(x, dict):
                continue
            m = x.get("m")
            if _minuto_ok(m) and m[0] >= lim:
                if self.minutos and self.minutos[-1][0] == m[0]:
                    self.minutos[-1] = m
                elif not self.minutos or m[0] > self.minutos[-1][0]:
                    self.minutos.append(m)
            q = _queda_ok(x.get("q"))
            if q and q["inicio"] >= lim and not any(o["inicio"] == q["inicio"] for o in self.quedas[-50:]):
                self.quedas.append(q)
        self.quedas = self.quedas[-300:]

    def _gravar(self):
        """Regrava o arquivo inteiro (até ~420 KB com 7 dias) e zera o diário. Só uma vez por dia."""
        if not self.path:
            return
        with self.lock:
            d = {"minutos": self.minutos[-DIAS * 1440:], "quedas": self.quedas[-300:]}
            ate = self.minutos[-2][0] if len(self.minutos) >= 2 else 0
            self._q_novas = []
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(d, f, separators=(",", ":"))
            os.replace(tmp, self.path)
            with open(self.diario, "w", encoding="utf-8"):
                pass
            self._ate = ate
        except OSError:
            pass
        self._gravado = self._anexado = time.time()

    def _anexar(self):
        """Acrescenta no diário só os minutos completos e as quedas novas (uns poucos KB por hora)."""
        if not self.path:
            return
        with self.lock:
            novos = [list(m) for m in self.minutos[:-1] if m[0] > self._ate]
            quedas, self._q_novas = self._q_novas, []
        self._anexado = time.time()
        if not novos and not quedas:
            return
        linhas = [json.dumps({"m": m}, separators=(",", ":")) for m in novos]
        linhas += [json.dumps({"q": q}, separators=(",", ":")) for q in quedas]
        try:
            with open(self.diario, "a", encoding="utf-8") as f:
                f.write("\n".join(linhas) + "\n")
            if novos:
                self._ate = novos[-1][0]
        except OSError:
            with self.lock:
                self._q_novas = quedas + self._q_novas

    # -------------------------------------------- laço
    def iniciar(self):
        threading.Thread(target=self._rodar, daemon=True).start()

    def parar_e_gravar(self):
        self.parar.set()
        self._gravar()

    def ligar(self, sim):
        self.ligado = bool(sim)
        if not self.ligado:
            with self.lock:
                self._fechar_queda(time.time())
                self.agora = {}
            self._gravar()

    def _rodar(self):
        while not self.parar.wait(INTERVALO):
            if not self.ligado:
                continue
            try:
                self._tick()
            except Exception:  # noqa: BLE001 - o monitor nunca pode derrubar o motor
                pass
            if time.time() - self._gravado > COMPACTAR:
                self._gravar()
            elif time.time() - self._anexado > ANEXAR:
                self._anexar()

    def _tick(self):
        agora = time.time()
        # O PC estava dormindo (ou o motor travado): não conta esse tempo como queda.
        if self._ultimo_tick and agora - self._ultimo_tick > 30:
            with self.lock:
                self._fechar_queda(self._ultimo_tick)
            self._falhas = 0
        self._ultimo_tick = agora
        if agora - self._gw_t > 60 or self.gw is None:
            self.gw, _erro = winapi.gateway(INTERNET[0])
            self._gw_t = agora
        sem_rede = self.gw is None
        gw_ms = winapi.ping(self.gw, 1000) if self.gw else None
        net_ms = winapi.ping(INTERNET[0], 1500)
        if net_ms is None:
            net_ms = winapi.ping(INTERNET[1], 1500)
        if net_ms is None and self.gw is None:
            self.gw, _erro = winapi.gateway(INTERNET[0])  # a rede pode ter acabado de voltar
            self._gw_t = agora
        dns = None
        if int(agora) // 60 != int(self.agora.get("dns_t", 0)) // 60:
            st = winapi.dns_ok()
            dns = st in (0, 9003, 9501)  # respondeu (mesmo que "nome não existe")
            self.agora["dns_t"] = agora
            self.agora["dns"] = dns
        with self.lock:
            self._somar(agora, gw_ms, net_ms, dns, sem_rede)
            self.agora.update(t=agora, gateway=self.gw, gw_ms=gw_ms, net_ms=net_ms, sem_rede=sem_rede)
            if net_ms is None:
                self._falhas += 1
                if self._falhas >= 2 and not self._queda:
                    causa = "sem_rede" if sem_rede else ("rede_local" if self.gw and gw_ms is None else "internet")
                    self._queda = {"inicio": agora - INTERVALO * (self._falhas - 1), "causa": causa}
                elif self._queda and self._queda["causa"] == "internet" and self.gw and gw_ms is None:
                    self._queda["causa"] = "rede_local"
            else:
                self._falhas = 0
                self._fechar_queda(agora)
                if dns is False:
                    self._dns_falhas += 1
                    if self._dns_falhas == 2:
                        self._queda = {"inicio": agora - 60, "causa": "dns"}
                        self._fechar_queda(agora)
                elif dns:
                    self._dns_falhas = 0

    def _fechar_queda(self, fim):
        if self._queda:
            q = {"inicio": self._queda["inicio"], "fim": fim, "causa": self._queda["causa"]}
            self.quedas.append(q)
            self.quedas = self.quedas[-300:]
            self._q_novas.append(q)
            self._queda = None
            if self.ao_cair:
                try:
                    self.ao_cair(dict(q))
                except Exception:  # noqa: BLE001
                    pass

    def _somar(self, agora, gw_ms, net_ms, dns, sem_rede):
        t = int(agora // 60 * 60)
        if not self.minutos or self.minutos[-1][0] != t:
            self.minutos.append([t, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
            corte = agora - DIAS * 86400
            while self.minutos and self.minutos[0][0] < corte:
                self.minutos.pop(0)
        m = self.minutos[-1]
        if self.gw:
            m[1] += 1
            if gw_ms is not None:
                m[2] += 1
                m[3] += gw_ms
                m[4] = max(m[4], gw_ms)
        m[5] += 1
        if net_ms is not None:
            m[6] += 1
            m[7] += net_ms
            m[8] = max(m[8], net_ms)
        if dns is not None:
            m[9] += 1
            m[10] += bool(dns)
        if sem_rede:
            m[11] += 1

    # -------------------------------------------- leitura
    def eventos_windows(self):
        with self._ev_lock:  # a tela pergunta a cada 5 s: um PowerShell por vez, no máximo a cada 2 min
            t, ev = self._ev
            if time.time() - t > 120:
                try:
                    ev = ps.as_list(ps.run(_EVENTOS_REDE, timeout=60))
                except ps.PSError:
                    ev = []
                self._ev = (time.time(), ev)
            return ev

    def ver(self, horas=24):
        horas = horas if horas in (1, 6, 24, 72, 168) else 24
        corte = time.time() - horas * 3600
        with self.lock:
            minutos = [m for m in self.minutos if m[0] >= corte]
            quedas = [q for q in self.quedas if q["fim"] >= corte]
            if self._queda:
                quedas.append({"inicio": self._queda["inicio"], "fim": None, "causa": self._queda["causa"]})
            agora = dict(self.agora)
        env = sum(m[5] for m in minutos)
        ok = sum(m[6] for m in minutos)
        gw_env = sum(m[1] for m in minutos)
        gw_ok = sum(m[2] for m in minutos)
        fora = sum(((q["fim"] or time.time()) - q["inicio"]) for q in quedas if q["causa"] != "dns")
        resumo = {
            "perda": (1 - ok / env) * 100 if env else None,
            "latencia": (sum(m[7] for m in minutos) / ok) if ok else None,
            "latencia_gw": (sum(m[3] for m in minutos) / gw_ok) if gw_ok else None,
            "perda_gw": (1 - gw_ok / gw_env) * 100 if gw_env else None,
            "quedas": sum(q["causa"] != "dns" for q in quedas), "tempo_fora": fora,
            "dns_falhas": sum(q["causa"] == "dns" for q in quedas),
            "inicio": minutos[0][0] if minutos else None,
        }
        return {"ligado": self.ligado, "alvos": {"gateway": self.gw, "internet": INTERNET[0]}, "agora": agora,
                "horas": horas, "minutos": minutos, "quedas": quedas, "resumo": resumo,
                "eventos": [e for e in self.eventos_windows() if (e.get("t") or 0) >= corte]}
