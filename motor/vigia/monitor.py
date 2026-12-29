"""Monitor de rede ao vivo, com rastreio de "quem iniciou quem".

Um app vigiado pode tentar esconder a comunicação mandando outro programa
(powershell, curl, o navegador...) fazer o acesso por ele. Aí a conexão aparece
no nome do outro programa. Pra pegar isso, o monitor guarda a árvore de
processos (PID do pai + hora de início, pra não confundir PIDs reciclados) e
marca como "derivado" qualquer processo que descende de um app vigiado.

Dois modos:
- tempo real (com administrador): o Windows avisa cada processo que nasce ou
  termina e cada conexão TCP feita (ETW, ver etw.py). Não escapa processo rápido
  e pega quem falsifica o "pai". Uma conferência completa roda a cada 30 s só
  pra corrigir algum evento perdido;
- periódico (sem admin, ou se o ETW falhar): olha tudo a cada ~1 s. Processos que
  nascem e morrem em menos de 1 s podem passar batido.

Nos dois modos: se o app pede pra um serviço do Windows (BITS, Agendador de
Tarefas, WMI) fazer o trabalho, o "pai" vira o serviço e a cadeia se perde.
"""
import os
import socket
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor

from . import gravidade, winapi
from .util import LOLBINS, ip_kind, norm, under

TICK = 1.0                # modo periódico: intervalo da verificação completa
RT_CONEXOES = 2.0         # tempo real: tabela de conexões (lista "agora" e UDP)
RT_CONFERENCIA = 30.0     # tempo real: conferência completa dos processos
ACTIVE = {"ESTABLISHED", "SYN_SENT", "SYN_RCVD", "CLOSE_WAIT", "FIN_WAIT1", "FIN_WAIT2", "LAST_ACK", "CLOSING"}
SEGUNDO_FT = 10_000_000   # 1 s em unidades de FILETIME (100 ns)


def _end(ip, porta):
    return f"[{ip}]:{porta}" if ip and ":" in ip else f"{ip}:{porta}"


class Proc:
    __slots__ = ("key", "pid", "ppid", "name", "path", "cmd", "ctime", "parent", "children",
                 "alive", "first", "last", "watch", "depth", "remotes", "udp", "disfarce")

    def __init__(self, key, pid, ppid, name, path, cmd, ctime, now):
        self.key, self.pid, self.ppid, self.name = key, pid, ppid, name
        self.path, self.cmd, self.ctime = path, cmd, ctime
        self.parent = None
        self.children = []
        self.alive = True
        self.first = winapi.filetime_to_unix(ctime) or now
        self.last = now
        self.watch = None
        self.depth = 0
        self.remotes = {}
        self.udp = False
        self.disfarce = None  # nome do "pai" falso, quando quem criou não é o pai declarado


class Resolver:
    """DNS reverso em segundo plano, com cache (só pra exibir nomes de host)."""

    def __init__(self):
        self.cache = {}
        self.pending = set()
        self.pool = ThreadPoolExecutor(4, thread_name_prefix="dns")
        self.lock = threading.Lock()

    def get(self, ip):
        if not ip:
            return None
        with self.lock:
            if ip in self.cache:
                return self.cache[ip] or None
            if ip in self.pending or len(self.pending) > 64:
                return None
            self.pending.add(ip)
        self.pool.submit(self._do, ip)
        return None

    def _do(self, ip):
        try:
            name = socket.gethostbyaddr(ip)[0]
        except (OSError, UnicodeError):
            name = ""
        with self.lock:
            self.cache[ip] = name
            self.pending.discard(ip)


class Monitor:
    def __init__(self, tempo_real=True):
        self.lock = threading.RLock()
        self.procs = {}
        self.alive = {}
        self.watch = []
        self.alerts = deque(maxlen=400)
        self.inicio = time.time()  # desde quando a memória do monitor vale (pra exportação)
        self.bloqueados = frozenset()  # .exe com bloqueio de saída no firewall (o servidor atualiza)
        self._bloq_app = {}            # id do app vigiado -> está bloqueado? (cache)
        self._alert_keys = set()
        self._seq = 0
        self.conns = []
        self.services = {}
        self._svc_t = 0
        self.dns = Resolver()
        self.ticks = 0
        self.erro = None
        self.own_pid = os.getpid()
        self._stop = threading.Event()
        self.tempo_real = tempo_real
        self.etw = None
        self.modo = "periodico"
        self.modo_motivo = "iniciando"
        self._dmap = winapi.device_map()
        self._tcp_pendente = deque(maxlen=300)  # conexões que chegaram antes do processo
        self.eventos = 0
        self._rt_vistos = 0     # programas que os eventos trouxeram desde a última conferência
        self._rt_perdidos = 0   # programas que a conferência achou e os eventos não trouxeram

    # ------------------------------------------------------------ ciclo

    def start(self):
        threading.Thread(target=self._run, name="monitor", daemon=True).start()

    def stop(self):
        self._stop.set()
        if self.etw is not None:
            self.etw.parar()

    def _iniciar_etw(self):
        if not self.tempo_real:
            self.modo_motivo = "tempo real desligado"
            return False
        try:
            from . import etw
            s = etw.Sessao(self._etw_processo, self._etw_tcp)
            s.iniciar()
        except Exception as e:
            if isinstance(e, OSError) and e.errno == 5:
                self.modo_motivo = "o tempo real precisa da permissão de administrador"
            elif isinstance(e, OSError):
                self.modo_motivo = e.strerror or str(e)
            else:
                self.modo_motivo = f"{type(e).__name__}: {e}"
            return False
        self.etw = s
        self.modo = "tempo_real"
        self.modo_motivo = None if s.rede else "conexões pela tabela (filtro de eventos de rede indisponível)"
        return True

    def _run(self):
        # Liga os eventos antes da primeira "foto": o que nascer no meio do caminho não se perde.
        self._iniciar_etw()
        initial = True
        ult_conf = ult_conn = 0.0
        while not self._stop.is_set():
            t0 = time.time()
            try:
                if self.modo == "tempo_real" and self.etw is not None and not self.etw.ativa:
                    self.modo, self.modo_motivo = "periodico", "a sessão de eventos do Windows parou"
                    self.etw.parar()
                    self.etw = None
                if self.modo == "tempo_real":
                    if initial or t0 - ult_conf >= RT_CONFERENCIA:
                        self._tick(initial)
                        ult_conf = ult_conn = t0
                        self._conferir_etw(initial)
                    elif t0 - ult_conn >= RT_CONEXOES:
                        self._tick_conexoes(t0)
                        ult_conn = t0
                else:
                    self._tick(initial)
                initial = False
                self.erro = None
            except Exception as e:  # nunca deixa o monitor morrer
                self.erro = f"{type(e).__name__}: {e}"
            espera = RT_CONEXOES if self.modo == "tempo_real" else TICK
            self._stop.wait(max(0.2, espera - (time.time() - t0)))

    def _tick(self, initial):
        """Foto completa: processos (diferença com o que já sabemos) + conexões."""
        now = time.time()
        snap = winapi.list_processes()
        novos = []
        with self.lock:
            seen = set()
            for pid, ppid, name in snap:
                seen.add(pid)
                k = self.alive.get(pid)
                if k is not None:
                    p = self.procs.get(k)
                    if p is not None and p.ppid == ppid and p.name.lower() == name.lower():
                        p.last = now
                        continue
                    self._dead(k, now)
                novos.append((pid, ppid, name))
            for pid in [pid for pid in self.alive if pid not in seen]:
                self._dead(self.alive[pid], now)
        infos = []
        for pid, ppid, name in novos:  # syscalls fora do lock
            path, ct, cmd = winapi.process_info(pid)
            infos.append((ct or 0, pid, ppid, name, path, cmd))
        infos.sort()
        if not initial and self.modo == "tempo_real":
            # Nasceu há mais de 5 s e ninguém avisou: o evento se perdeu.
            limite = int((now - 5 + 11644473600) * SEGUNDO_FT)
            self._rt_perdidos += sum(1 for i in infos if i[0] and i[0] < limite)
        with self.lock:
            for ct, pid, ppid, name, path, cmd in infos:
                self._add(pid, ppid, name, path, cmd, ct, now, initial)
            self.ticks += 1
            if self.ticks % 30 == 0 or self.modo == "tempo_real":
                self._prune(now)
        self._tick_conexoes(now)

    def _conferir_etw(self, initial):
        """A conferência é o fiscal do tempo real: se ela acha programas que os eventos
        não trouxeram, os eventos não estão funcionando e o monitor volta pro modo de 1 s."""
        perdidos, vistos = self._rt_perdidos, self._rt_vistos
        self._rt_perdidos = self._rt_vistos = 0
        if initial or perdidos < 3 or perdidos * 4 <= perdidos + vistos:  # tolera até 25%
            return
        if self.etw is not None:
            self.etw.parar()
            self.etw = None
        self.modo = "periodico"
        self.modo_motivo = (f"os eventos do Windows deixaram de avisar {perdidos} programas, "
                            "então o Vigia voltou a conferir a cada 1 segundo")

    def caminhos_servicos(self):
        """Caminhos (normalizados) dos programas que estão rodando serviços do Windows."""
        with self.lock:
            out = set()
            for pid in self.services:
                k = self.alive.get(pid)
                p = self.procs.get(k) if k is not None else None
                if p is not None and p.path:
                    out.add(norm(p.path))
            return out

    def _tick_conexoes(self, now):
        svc = None
        if now - self._svc_t > 15:
            self._svc_t = now
            try:
                svc = winapi.services_by_pid()
            except OSError:
                svc = None
        conns = winapi.connections()
        with self.lock:
            if svc is not None:
                self.services = svc
            self._conns(conns, now)

    def _dead(self, key, now):
        p = self.procs.get(key)
        if p is None:
            return
        p.alive = False
        p.last = now
        if self.alive.get(p.pid) == key:
            del self.alive[p.pid]

    def _add(self, pid, ppid, name, path, cmd, ct, now, initial, criador=None):
        key = (pid, ct)
        if key in self.procs:
            p = self.procs[key]
            p.alive, p.last = True, now
            self.alive[pid] = key
            return p
        p = Proc(key, pid, ppid, name, path, cmd, ct, now)
        par = self._pai(ppid, ct, pid)
        cri = self._pai(criador, ct, pid) if criador and criador not in (ppid, pid) else None
        if cri is not None and cri.watch and not (par is not None and par.watch):
            # Quem criou é um app vigiado, mas o processo diz ser filho de outro: pendura no criador real.
            p.disfarce = par.name if par is not None else f"PID {ppid}"
            par = cri
        if par is not None:
            p.parent = par.key
            par.children.append(key)
        self.procs[key] = p
        self.alive[pid] = key
        self._taint(p, par, initial)
        if self.modo == "tempo_real":
            self._adotar(p, initial)
        return p

    def _pai(self, pid, ct, filho):
        """O processo vivo com esse PID, se ele já existia quando o filho nasceu."""
        if not pid or pid == filho:
            return None
        k = self.alive.get(pid)
        par = self.procs.get(k) if k is not None else None
        if par is None or (ct and par.ctime and par.ctime > ct):
            return None
        return par

    def _adotar(self, p, initial):
        """Filhos cujo evento chegou antes do evento do pai (acontece com vários núcleos)."""
        for c in self.procs.values():
            if c.parent is None and c.ppid == p.pid and c.key != p.key and (
                    not c.ctime or not p.ctime or p.ctime <= c.ctime):
                c.parent = p.key
                p.children.append(c.key)
                if p.watch and not c.watch:
                    self._herdar(c, p, initial)

    def _herdar(self, c, par, initial, prof=0):
        self._taint(c, par, initial)
        if c.watch and prof < 12:
            for k in c.children:
                cc = self.procs.get(k)
                if cc is not None and not cc.watch:
                    self._herdar(cc, c, initial, prof + 1)

    # ------------------------------------------------------------ eventos em tempo real (thread do ETW)

    def _etw_processo(self, tipo, pid, ppid, criador, ct, imagem):
        if not pid:
            return
        self.eventos += 1
        now = time.time()
        if tipo == "fim":
            with self.lock:
                k = self.alive.get(pid)
                if k is not None and (not ct or not k[1] or abs(k[1] - ct) < SEGUNDO_FT):
                    self._dead(k, now)
            return
        path = winapi.device_to_dos(imagem, self._dmap) if imagem else None
        if path and path.startswith("\\"):  # unidade nova (pendrive, VHD): atualiza o mapa
            self._dmap = winapi.device_map()
            path = winapi.device_to_dos(imagem, self._dmap)
        p2, ct2, cmd = winapi.process_info(pid)
        if ct2 and ct and abs(ct2 - ct) >= SEGUNDO_FT:
            p2 = cmd = None  # o PID já é de outro processo
        path = path or p2
        name = os.path.basename(path) if path else f"PID {pid}"
        self._rt_vistos += 1
        with self.lock:
            k = self.alive.get(pid)
            if k is not None and k != (pid, ct):
                self._dead(k, now)
            self._add(pid, ppid, name, path, cmd, ct, now, False, criador=criador)
            if self._tcp_pendente:
                pend = [x for x in self._tcp_pendente if x[1] == pid]
                for x in pend:
                    self._tcp_pendente.remove(x)
                    self._etw_tcp_locked(*x)

    def _etw_tcp(self, tipo, pid, la, lp, ra, rp):
        if not pid or not ra:
            return
        self.eventos += 1
        with self.lock:
            self._etw_tcp_locked(time.time(), pid, ra, rp)

    def _etw_tcp_locked(self, now, pid, ra, rp):
        k = self.alive.get(pid)
        p = self.procs.get(k) if k is not None else None
        if p is None:
            while self._tcp_pendente and now - self._tcp_pendente[0][0] > 5:
                self._tcp_pendente.popleft()
            self._tcp_pendente.append((now, pid, ra, rp))
            return
        self._marcar(p, k, "TCP", ra, rp, "ESTABLISHED", ip_kind(ra), now)

    # ------------------------------------------------------------ vigilância

    def set_bloqueados(self, caminhos):
        """Os .exe (normalizados) que o firewall bloqueia na saída. Decide se um alerta é grave."""
        with self.lock:
            self.bloqueados = frozenset(caminhos)
            self._bloq_app = {}

    def _bloqueado(self, wid):
        """O app vigiado tem algum .exe bloqueado? Aí um programa aberto por ele na internet fura o bloqueio."""
        if wid not in self._bloq_app:
            alvos = next((w["alvos"] for w in self.watch if w["id"] == wid), [])
            self._bloq_app[wid] = any(under(b, a) for a in alvos for b in self.bloqueados)
        return self._bloq_app[wid]

    def set_watch(self, items):
        """items: [{'id','nome','alvos':[caminhos]}] — alvo pode ser pasta ou .exe."""
        with self.lock:
            self._bloq_app = {}
            self.watch = [{"id": w["id"], "nome": w["nome"], "alvos": [norm(a) for a in w["alvos"] if a]}
                          for w in items]
            for p in sorted(self.procs.values(), key=lambda p: (p.ctime or 0, p.first)):
                p.watch, p.depth = None, 0
                if p.pid == self.own_pid or p.ppid == self.own_pid:
                    continue
                wid = self._match(p.path)
                if wid:
                    p.watch = wid
                    continue
                par = self.procs.get(p.parent) if p.parent else None
                if par is not None and par.watch:
                    p.watch, p.depth = par.watch, par.depth + 1

    def exes_derivados(self):
        """Programas que os apps vigiados abriram de fora da pasta deles (pra verificação de vírus):
        {caminho normalizado: (caminho, id do app)}."""
        out = {}
        with self.lock:
            for p in self.procs.values():
                if p.watch and p.depth > 0 and p.path:
                    out.setdefault(norm(p.path), (p.path, p.watch))
        return out

    def _match(self, path):
        if not path:
            return None
        n = norm(path)
        for w in self.watch:
            for a in w["alvos"]:
                if under(n, a):
                    return w["id"]
        return None

    def _wname(self, wid):
        for w in self.watch:
            if w["id"] == wid:
                return w["nome"]
        return "?"

    def _taint(self, p, par, initial):
        if p.pid == self.own_pid or (par is not None and par.pid == self.own_pid):
            return  # o próprio Vigia (e o PowerShell que ele usa) nunca conta
        wid = self._match(p.path)
        if wid:
            p.watch, p.depth = wid, 0
            if not initial and not (par is not None and par.watch == wid):
                self._alert("info", "inicio", f"{self._wname(wid)} iniciou ({p.name}, PID {p.pid})", p,
                            ("inicio", p.key))
        elif par is not None and par.watch:
            p.watch, p.depth = par.watch, par.depth + 1
            if not initial:
                self._alert_child(p)

    def _alert_child(self, p):
        w = self._wname(p.watch)
        par = self.procs.get(p.parent) if p.parent else None
        if p.disfarce:
            self._alert("alta", "disfarce",
                        f"{w}: {par.name if par else 'o app'} criou {p.name} fingindo que o pai é {p.disfarce}",
                        p, ("disfarce", p.key))
            return
        r = gravidade.filho(p.name, p.path, self._bloqueado(p.watch))
        if r is None:
            return
        sev, cat = r
        msg = {
            "ferramenta": f"{w} abriu {p.name}, ferramenta do Windows que sabe baixar ou rodar código",
            "temporaria": f"{w} abriu {p.name}, da pasta temporária ou de Downloads",
            "navegador": f"{w} abriu o navegador ({p.name})",
        }.get(cat, f"{w} abriu {p.name} (de fora da pasta dele)")
        self._alert(sev, cat, msg, p, ("filho", p.key))

    def _flags(self, p, proto, kind, st):
        flags = []
        if p is not None and p.watch:
            flags.append("vigiado" if p.depth == 0 else "derivado")
        externo = proto == "TCP" and kind in ("internet", "lan") and st in ACTIVE
        if p is not None and externo and p.name.lower() in LOLBINS:
            flags.append("ferramenta")
        return flags, externo

    def _marcar(self, p, k, proto, ra, rp, st, kind, now, lp=None):
        """Registra a conexão no processo e alerta se for de um derivado ou de uma ferramenta."""
        flags, externo = self._flags(p, proto, kind, st)
        if p is None or not flags:
            return flags
        w = self._wname(p.watch) if p.watch else None
        if externo:
            p.remotes.setdefault((ra, rp), [now, now])[1] = now
            # Um alerta por processo e categoria (o resto dos endereços fica na árvore). Se o app for
            # bloqueado depois, a categoria muda pra "furou" e sai um alerta novo.
            if "derivado" in flags:
                sev, cat = gravidade.conexao(p.name, p.path, self._bloqueado(p.watch))
                msg = (f"{w} está bloqueado, mas {p.name} (aberto por ele) conectou em {_end(ra, rp)}"
                       if cat == "furou" else f"{w}: {p.name} (aberto pelo app) conectou em {_end(ra, rp)}")
                self._alert(sev, cat, msg, p, ("conn", k, cat), remoto=(ra, rp))
            elif "ferramenta" in flags:
                r = gravidade.ferramenta_solta(p.name)
                if r:
                    self._alert(r[0], r[1], f"{p.name} (ferramenta do Windows) conectou em {_end(ra, rp)}",
                                p, ("ferr", k), remoto=(ra, rp))
        elif proto == "UDP" and "derivado" in flags and not p.udp:
            p.udp = True
            sev, cat = gravidade.udp(self._bloqueado(p.watch))
            self._alert(sev, cat, f"{w}: {p.name} (aberto pelo app) abriu uma porta UDP ({lp})", p, ("udp", k))
        return flags

    def _conns(self, rows, now):
        out = []
        for proto, la, lp, ra, rp, st, pid in rows:
            k = self.alive.get(pid)
            p = self.procs.get(k) if k is not None else None
            kind = ip_kind(ra) if ra else None
            flags = self._marcar(p, k, proto, ra, rp, st, kind, now, lp)
            out.append((proto, la, lp, ra, rp, st, pid, k, kind, flags))
        self.conns = out

    def _alert(self, sev, tipo, msg, p, key, remoto=None):
        if key in self._alert_keys:
            return
        if len(self._alert_keys) > 50000:
            self._alert_keys.clear()
        self._alert_keys.add(key)
        self._seq += 1
        self.alerts.append({
            "id": self._seq, "t": time.time(), "sev": sev, "tipo": tipo,
            "cat": gravidade.CATEGORIAS.get(tipo, (tipo, ""))[0], "msg": msg,
            "pid": p.pid, "nome": p.name, "caminho": p.path, "cmd": p.cmd,
            "cadeia": self._chain(p), "vigia": self._wname(p.watch) if p.watch else None,
            "remoto": {"ip": remoto[0], "porta": remoto[1]} if remoto else None,
        })

    def _prune(self, now):
        for k in [k for k, p in self.procs.items() if not p.alive]:
            p = self.procs[k]
            ttl = 6 * 3600 if p.watch else 300
            if now - p.last > ttl:
                del self.procs[k]

    # ------------------------------------------------------------ leitura

    def _chain(self, p, limit=10):
        out = []
        cur, guard = p, 0
        while cur is not None and guard < limit:
            out.append({"pid": cur.pid, "nome": cur.name, "caminho": cur.path, "vivo": cur.alive,
                        "disfarce": cur.disfarce})
            cur = self.procs.get(cur.parent) if cur.parent else None
            guard += 1
        out.reverse()
        return out

    def chain_for_pid(self, pid, path_hint=None):
        with self.lock:
            k = self.alive.get(pid)
            p = self.procs.get(k) if k is not None else None
            if p is None:
                return None
            if path_hint and p.path and norm(p.path).split("\\")[-1] != norm(path_hint).split("\\")[-1]:
                return None
            return [{"pid": c["pid"], "caminho": c["caminho"] or c["nome"]} for c in self._chain(p)]

    def _node(self, p, wid, budget, depth=0, max_rem=12):
        budget[0] -= 1
        kids = []
        if depth < 12 and budget[0] > 0:
            for c in p.children:
                cp = self.procs.get(c)
                if cp is not None and cp.watch == wid and budget[0] > 0:
                    kids.append(self._node(cp, wid, budget, depth + 1, max_rem))
        rem = sorted(p.remotes.items(), key=lambda kv: -kv[1][1])[:max_rem]
        return {
            "pid": p.pid, "nome": p.name, "caminho": p.path, "cmd": p.cmd, "vivo": p.alive,
            "inicio": p.first, "fim": None if p.alive else p.last, "derivado": p.depth > 0,
            "disfarce": p.disfarce, "n_remotos": len(p.remotes),
            "remotos": [{"ip": ip, "porta": port, "host": self.dns.get(ip), "prim": v[0], "ult": v[1]}
                        for (ip, port), v in rem],
            "filhos": kids,
        }

    def estado(self):
        """Modo do monitor, pra tela de status."""
        e = self.etw
        return {
            "modo": self.modo, "motivo": self.modo_motivo, "erro": self.erro, "ticks": self.ticks,
            "eventos": self.eventos, "rede_eventos": bool(e and e.rede),
            "perdidos": e.perdidos() if e is not None and e.ativa else None,
        }

    def snapshot(self, completo=False):
        """O que a tela Atividade mostra. completo=True (exportação): sem os cortes que deixam a tela leve."""
        n_raizes, n_nos, n_rem = (200, 3000, 500) if completo else (30, 400, 12)
        with self.lock:
            conns = []
            for proto, la, lp, ra, rp, st, pid, k, kind, flags in self.conns:
                p = self.procs.get(k) if k is not None else None
                nome = p.name if p else ("System" if pid == 4 else ("Ocioso" if pid == 0 else f"PID {pid}"))
                cad = self._chain(p, 6) if p else []
                conns.append({
                    "proto": proto, "local": la, "lporta": lp, "remoto": ra, "rporta": rp, "estado": st,
                    "pid": pid, "nome": nome, "caminho": p.path if p else None, "cmd": p.cmd if p else None,
                    "servicos": self.services.get(pid, [])[:8],
                    "cadeia": [c["nome"] for c in cad],
                    "tipo": kind, "flags": flags,
                    "host": self.dns.get(ra) if kind == "internet" else None,
                    "vigia": self._wname(p.watch) if p is not None and p.watch else None,
                })
            arvores = []
            for w in self.watch:
                nodes = [p for p in self.procs.values() if p.watch == w["id"]]
                keys = {p.key for p in nodes}
                roots = sorted((p for p in nodes if p.parent not in keys), key=lambda p: p.first)[-n_raizes:]
                budget = [n_nos]
                arvores.append({
                    "id": w["id"], "nome": w["nome"], "alvos": w["alvos"], "bloqueado": self._bloqueado(w["id"]),
                    "vivos": sum(1 for p in nodes if p.alive),
                    "derivados": sum(1 for p in nodes if p.depth > 0),
                    "derivados_vivos": sum(1 for p in nodes if p.depth > 0 and p.alive),
                    "fechados": sum(1 for p in nodes if not p.alive),
                    "raizes": [self._node(r, w["id"], budget, 0, n_rem) for r in roots],
                })
            return {
                "conexoes": conns,
                "alertas": list(self.alerts),
                "arvores": arvores,
                "processos": len(self.alive),
                "ticks": self.ticks,
                "erro": self.erro,
                "modo": self.modo,
                "motivo": self.modo_motivo,
                "inicio": self.inicio,
                "categorias": {k: list(v) for k, v in gravidade.CATEGORIAS.items()},
            }

    def alertas_desde(self, desde):
        """Só os alertas novos, pra notificação (o app pergunta a cada 3 s: tem que ser leve).
        desde=None: devolve só o número do último."""
        with self.lock:
            ultimo = self._seq
            if desde is None or not isinstance(desde, int):
                return {"ultimo": ultimo, "novos": []}
            novos = [{"id": a["id"], "t": a["t"], "sev": a["sev"], "cat": a.get("cat"), "msg": a["msg"]}
                     for a in self.alerts if a["id"] > desde]
        return {"ultimo": ultimo, "novos": novos[-20:]}

    def clear_alerts(self):
        with self.lock:
            self.alerts.clear()
