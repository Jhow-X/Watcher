"""Servidor HTTP local (só 127.0.0.1) que serve a interface e a API.

Proteções, já que ele roda como administrador:
- só aceita Host 127.0.0.1/localhost na porta certa (contra DNS rebinding);
- toda chamada da API exige um token de sessão num cabeçalho próprio, o que
  obriga o navegador a fazer "preflight" CORS — que este servidor nunca aprova,
  então nenhum site da internet consegue chamar a API;
- o token é obtido trocando um código de uso único que vai na URL de abertura;
- o token não basta pra enfraquecer a proteção: liberar internet, remover bloqueios,
  mexer na proteção extra/auditoria ou bloquear programas do Windows/serviços pede um
  "Sim" numa janela do próprio motor (winapi.confirmar), que outros programas não
  conseguem clicar. Um programa do usuário pode ler a memória do app e roubar o token;
  essa janela, não.
"""
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import VERSAO, apps, audit, dados, firewall, ps, sistema, winapi
from .config import Config
from .monitor import Monitor
from .util import PROGRAM_DATA, PROGRAM_FILES, WINDIR, caminho_local, norm, under

_PICK = r"""
Add-Type -AssemblyName System.Windows.Forms
$owner = New-Object System.Windows.Forms.Form -Property @{ TopMost = $true; ShowInTaskbar = $false }
$path = $null
if ($Data.modo -eq 'pasta') {
  $d = New-Object System.Windows.Forms.FolderBrowserDialog
  $d.Description = 'Escolha a pasta do app'
  if ($d.ShowDialog($owner) -eq 'OK') { $path = $d.SelectedPath }
} else {
  $d = New-Object System.Windows.Forms.OpenFileDialog
  $d.Filter = 'Programas (*.exe)|*.exe'
  $d.Title = 'Escolha o executável'
  if ($d.ShowDialog($owner) -eq 'OK') { $path = $d.FileName }
}
Out-Json @{ caminho = $path }
"""


class ApiError(Exception):
    def __init__(self, msg, code=400, cancelado=False):
        super().__init__(msg)
        self.code = code
        self.cancelado = cancelado


AVISO = ("\n\nSe você não acabou de pedir isso no Vigia, clique em Não: algum programa "
         "pode estar tentando mexer no seu firewall.")

# Pastas de antivírus/segurança: bloquear a internet delas cega a proteção do PC.
_SEGURANCA = [norm(p) for p in (
    PROGRAM_FILES + r"\Windows Defender", PROGRAM_FILES + r"\Windows Defender Advanced Threat Protection",
    PROGRAM_DATA + r"\Microsoft\Windows Defender", PROGRAM_FILES + r"\Microsoft Security Client")]


def _lista(paths, n=8):
    ps_ = sorted(set(paths), key=str.lower)
    linhas = ["   • " + p for p in ps_[:n]]
    if len(ps_) > n:
        linhas.append(f"   … e mais {len(ps_) - n}")
    return "\n".join(linhas)


class Confirmacao:
    """Uma confirmação por vez. Depois de 3 "Não" em 1 minuto, para de perguntar por 1 minuto
    (pra um programa malicioso não encher a tela de janelas)."""

    def __init__(self):
        self._lock = threading.Lock()
        self._recusas = []
        self._pausa_ate = 0.0

    def pedir(self, texto):
        if not self._lock.acquire(blocking=False):
            raise ApiError("Já tem uma confirmação aberta: responda a janela do Vigia.", 409, cancelado=True)
        try:
            agora = time.time()
            if agora < self._pausa_ate:
                raise ApiError("Muitos pedidos recusados seguidos. Tente de novo em 1 minuto.", 429, cancelado=True)
            if not winapi.confirmar("Vigia: confirme a mudança no firewall", texto + AVISO):
                self._recusas = [t for t in self._recusas if agora - t < 60] + [agora]
                if len(self._recusas) >= 3:
                    self._pausa_ate, self._recusas = agora + 60, []
                raise ApiError("Cancelado: nada foi alterado.", 409, cancelado=True)
        finally:
            self._lock.release()


class Vigia:
    def __init__(self, admin, pasta, importar_de=None):
        self.admin = admin
        self.pasta = pasta
        self.cfg = Config(pasta, importar_de)
        self.confirmacao = Confirmacao()
        self._sis_lock = threading.Lock()
        self._sis_cache = {}
        self.monitor = Monitor(tempo_real=True)  # sem admin o ETW recusa e ele volta ao modo periódico
        self._sync_watch()
        self.monitor.start()
        self._apps = None
        self._apps_lock = threading.Lock()
        self._rules = None
        self._rules_t = 0
        self._rules_lock = threading.Lock()
        self._op_lock = threading.Lock()
        threading.Thread(target=self._warm, daemon=True).start()

    def _warm(self):
        try:
            self.list_apps()
        except Exception:
            pass

    def _need_admin(self):
        if not self.admin:
            raise ApiError("Precisa abrir o Vigia como administrador pra mudar o firewall.", 403)

    def _sensiveis(self, paths):
        """Programas do Windows, de antivírus ou que rodam como serviço."""
        serv = self.monitor.caminhos_servicos()
        return [p for p in paths if under(norm(p), WINDIR) or norm(p) in serv
                or any(under(norm(p), d) for d in _SEGURANCA)]

    def _confirmar_bloqueio(self, paths):
        sens = self._sensiveis(paths)
        if sens:
            self.confirmacao.pedir(
                "Bloquear a internet destes programas do Windows, de segurança ou de serviços?\n\n"
                + _lista(sens) + "\n\nO bloqueio vale pra TODOS os programas que usam esses arquivos, não só pro app "
                  "suspeito, e pode atrapalhar o Windows Update, o antivírus ou outros apps.")

    # ------------------------------------------------------------ firewall

    def rules(self, force=False):
        with self._rules_lock:
            if force or self._rules is None or time.time() - self._rules_t > 30:
                self._rules = firewall.list_rules()
                self._rules_t = time.time()
            return self._rules

    def _invalidate(self):
        with self._rules_lock:
            self._rules = None

    # ------------------------------------------------------------ apps

    def _scan(self, refresh=False):
        with self._apps_lock:
            if refresh or self._apps is None:
                self._apps = apps.scan(self.cfg.get("manuais"))
            return self._apps

    def _find_app(self, app_id):
        for a in self._scan():
            if a["id"] == app_id:
                return a
        raise ApiError("App não encontrado (escaneie de novo).", 404)

    def list_apps(self, refresh=False):
        lst = self._scan(refresh)
        idx = firewall.index(self.rules()["regras"])
        vig = {w["id"] for w in self.cfg.get("vigiados")}
        out = []
        for a in lst:
            exes, nb, outras = [], 0, 0
            base = a["pasta"].rstrip("\\") + "\\"
            for p in a["exes"]:
                s = idx.get(norm(p), {})
                bo = bool(s.get("bloq_saida"))
                nb += bo
                outras += bool(s.get("outras"))
                exes.append({"caminho": p, "rel": p[len(base):] if p.lower().startswith(base.lower()) else p,
                             "saida": bo, "entrada": bool(s.get("bloq_entrada")),
                             "vigia": bool(s.get("vigia_ids")), "outras": s.get("outras", 0)})
            status = "bloqueado" if exes and nb == len(exes) else ("parcial" if nb else "liberado")
            item = {k: v for k, v in a.items() if k not in ("exes", "chave")}
            item.update(exes=exes, status=status, n_bloq=nb, outras=outras, vigiado=a["id"] in vig)
            out.append(item)
        return out

    def add_manual(self, caminho, nome=None):
        caminho = caminho_local(caminho)
        if not caminho:
            raise ApiError("Use o caminho completo de um .exe ou pasta deste PC (ex.: C:\\Jogos\\app.exe).")
        if not (os.path.isdir(caminho) or (os.path.isfile(caminho) and caminho.lower().endswith(".exe"))):
            raise ApiError("Caminho não existe ou não é um .exe/pasta.")
        if norm(caminho) == WINDIR or len(norm(caminho)) <= 3:
            raise ApiError("Pasta genérica demais.")
        ms = [m for m in self.cfg.get("manuais") if norm(m.get("caminho")) != norm(caminho)]
        ms.append({"caminho": caminho, "nome": (nome.strip()[:200] if isinstance(nome, str) else "") or None})
        self.cfg.set("manuais", ms)
        self._scan(refresh=True)
        return apps.app_id(norm(caminho))

    def add_manual_and_watch(self, caminho, nome=None, vigiar=False):
        app_id = self.add_manual(caminho, nome)
        item = self.watch(app_id) if vigiar else None
        return {"ok": True, "id": app_id, "vigiado": item}

    def remove_manual(self, app_id):
        a = self._find_app(app_id)
        ms = [m for m in self.cfg.get("manuais") if apps.app_id(norm(m.get("caminho"))) != a["id"]]
        self.cfg.set("manuais", ms)
        self._scan(refresh=True)

    # ------------------------------------------------------------ bloqueio

    def block_app(self, app_id):
        self._need_admin()
        a = self._find_app(app_id)
        keys = {x["chave"] for x in self._scan() if not x.get("so_exe")}
        apps.fill_exes(a, keys)  # pega .exe novos (ex.: depois de uma atualização)
        if not a["exes"]:
            raise ApiError("Nenhum .exe encontrado nesse app.")
        self._confirmar_bloqueio(a["exes"])
        with self._op_lock:
            n = firewall.block(a["exes"], a["nome"])
        self._invalidate()
        return n

    def unblock_app(self, app_id):
        self._need_admin()
        a = self._find_app(app_id)
        regras = self.rules(force=True)["regras"]
        paths = set(a["exes"])
        for r in regras:  # inclui .exe que já sumiram da pasta
            if r.get("g") == firewall.GROUP and (under(norm(r.get("a")), a["chave"])):
                paths.add(os.path.expandvars(r.get("a")))
        self.confirmacao.pedir(f"Liberar a internet de {a['nome']}?\n\n" + _lista(paths))
        with self._op_lock:
            n = firewall.unblock(sorted(paths), regras)
        self._invalidate()
        return n

    def block_paths(self, paths, label):
        self._need_admin()
        paths = paths if isinstance(paths, list) else []
        ok = [p for p in (caminho_local(x) for x in paths[:500]) if p and p.lower().endswith(".exe") and os.path.isfile(p)]
        if not ok:
            raise ApiError("Nenhum .exe válido.")
        self._confirmar_bloqueio(ok)
        label = label if isinstance(label, str) else None
        with self._op_lock:
            n = firewall.block(ok, label or "manual")
        self._invalidate()
        return n

    def unblock_paths(self, paths):
        self._need_admin()
        paths = [p for p in (caminho_local(x) for x in (paths if isinstance(paths, list) else [])[:500]) if p]
        if not paths:
            raise ApiError("Nenhum programa válido.")
        self.confirmacao.pedir("Liberar a internet destes programas?\n\n" + _lista(paths))
        with self._op_lock:
            n = firewall.unblock(paths, self.rules(force=True)["regras"])
        self._invalidate()
        return n

    def rules_view(self):
        r = self.rules()
        idx = firewall.index(r["regras"])
        return {"vigia": firewall.vigia_rules(r["regras"]), "outras": firewall.other_block_rules(r["regras"]),
                "endurecimento": firewall.hardening(idx), "perfis": r["perfis"]}

    def hardening_set(self, nomes, ligar):
        """Liga/desliga a proteção extra de uma ou várias ferramentas (uma confirmação só)."""
        self._need_admin()
        nomes = [nomes] if isinstance(nomes, str) else [n for n in (nomes or []) if isinstance(n, str)]
        paths, riscos = [], set()
        for nome in nomes:
            ps_ = firewall.hardening_paths(nome)
            if ps_:
                paths += ps_
                riscos.add(firewall.hardening_risco(nome))
        if not paths:
            raise ApiError("Ferramenta não encontrada.")
        if ligar:
            extra = ("\n\nRisco: algum programa legítimo pode parar de funcionar direito."
                     if riscos - {"baixo"} else "")
            self.confirmacao.pedir("Bloquear a internet destas ferramentas do Windows?\n\n" + _lista(paths) + extra)
        else:
            self.confirmacao.pedir("Tirar a proteção extra e liberar a internet destas ferramentas do Windows?\n\n"
                                   + _lista(paths))
        with self._op_lock:
            if ligar:
                firewall.block(paths, "Endurecimento", dirs=("out",))
            else:
                firewall.unblock(paths, self.rules(force=True)["regras"])
        self._invalidate()

    def remove_all(self):
        self._need_admin()
        n = len(firewall.vigia_rules(self.rules(force=True)["regras"]))
        if not n:
            return 0
        self.confirmacao.pedir(f"Remover TODOS os bloqueios do Vigia ({n} programas)?\n\n"
                               "Esses programas voltam a acessar a internet.")
        with self._op_lock:
            n = firewall.remove_all()
        self._invalidate()
        return n

    # ------------------------------------------------------------ vigilância

    def _sync_watch(self):
        self.monitor.set_watch(self.cfg.get("vigiados"))

    def watch(self, app_id=None, caminho=None):
        vs = self.cfg.get("vigiados")
        if app_id:
            a = self._find_app(app_id)
            item = {"id": a["id"], "nome": a["nome"], "alvos": a["exes"] if a.get("so_exe") else [a["pasta"]]}
        elif caminho_local(caminho) and os.path.isfile(caminho_local(caminho)):
            caminho = caminho_local(caminho)
            pasta = os.path.dirname(caminho)
            generic = under(norm(pasta), WINDIR) or norm(pasta) in apps._BAD_ROOTS
            alvo = caminho if generic else pasta
            item = {"id": hashlib.sha1(norm(alvo).encode()).hexdigest()[:12],
                    "nome": os.path.basename(caminho), "alvos": [alvo]}
        else:
            raise ApiError("Informe um app ou um .exe existente.")
        vs = [v for v in vs if v["id"] != item["id"]] + [item]
        self.cfg.set("vigiados", vs)
        self._sync_watch()
        return item

    def unwatch(self, wid):
        self.cfg.set("vigiados", [v for v in self.cfg.get("vigiados") if v["id"] != wid])
        self._sync_watch()

    # ------------------------------------------------------------ logs do sistema

    def logs_sistema(self, dias, forcar=False):
        """Travamentos e erros do Windows (só leitura). Guarda o resultado por 2 min: ler o log é lento."""
        with self._sis_lock:  # uma leitura por vez
            c = self._sis_cache.get(dias)
            if c and not forcar and time.time() - c[0] < 120:
                return c[1]
            d = sistema.coletar(dias, self.admin)
            self._sis_cache = {dias: (time.time(), d)}
            return d

    # ------------------------------------------------------------ status

    def status(self):
        perfis = []
        try:
            perfis = self.rules()["perfis"]
        except Exception:
            pass
        return {"admin": self.admin, "versao": VERSAO, "perfis": perfis,
                "monitor": self.monitor.estado(),
                "vigiados": len(self.cfg.get("vigiados")),
                "dados": self.pasta, "dados_erro": dados.erro}


# ====================================================================== HTTP

# motor/vigia/server.py -> <raiz>/web (no app empacotado: resources/backend/web)
WEB = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "web")
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}
CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")


def hash_codigo(s):
    return hashlib.sha256(s.encode("utf-8", "replace")).digest()


class Sessions:
    """Guarda só o hash (SHA-256) dos códigos e tokens. Assim quem lança o motor pode passar
    o hash do código na linha de comando (que qualquer programa lê) sem entregar o código."""

    def __init__(self):
        self.lock = threading.Lock()
        self.codes = set()
        self.tokens = set()

    def new_code(self):
        c = secrets.token_urlsafe(24)
        self.add_hash(hash_codigo(c))
        return c

    def add_hash(self, h):
        if isinstance(h, bytes) and len(h) == 32:
            with self.lock:
                self.codes.add(h)

    def pair(self, code):
        if not isinstance(code, str) or not code:
            return None
        h = hash_codigo(code)
        with self.lock:
            for c in list(self.codes):
                if hmac.compare_digest(c, h):
                    self.codes.discard(c)
                    t = secrets.token_urlsafe(32)
                    self.tokens.add(hash_codigo(t))
                    return t
        return None

    def valid(self, token):
        if not isinstance(token, str) or not token:
            return False
        h = hash_codigo(token)
        with self.lock:
            return any(hmac.compare_digest(t, h) for t in self.tokens)


def make_server(port, admin, first_code=None, pasta=None, importar_de=None, modo_app=False, first_hash=None):
    """first_code: código de pareamento. first_hash: ou só o SHA-256 dele, em hexadecimal."""
    state = Vigia(admin, pasta, importar_de)
    sessions = Sessions()
    if first_code:
        sessions.add_hash(hash_codigo(first_code))
    if first_hash:
        try:
            sessions.add_hash(bytes.fromhex(first_hash))
        except (TypeError, ValueError):
            pass
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    origins = {f"http://{h}" for h in hosts}
    holder = {}

    def b(body):
        return body if isinstance(body, dict) else {}

    routes_get = {
        "/api/status": lambda q, body: state.status(),
        "/api/apps": lambda q, body: state.list_apps(refresh=q.get("refresh") == "1"),
        "/api/regras": lambda q, body: state.rules_view(),
        "/api/monitor": lambda q, body: state.monitor.snapshot(),
        "/api/vigiados": lambda q, body: state.cfg.get("vigiados"),
        "/api/auditoria": lambda q, body: audit.status(),
        "/api/auditoria/analisar": lambda q, body: _analyze(q),
        "/api/bits": lambda q, body: audit.bits_jobs(),
        "/api/sistema": lambda q, body: state.logs_sistema(_dias(q.get("dias")), q.get("atualizar") == "1"),
    }

    def _dias(v):
        try:
            n = int(v)
        except (TypeError, ValueError):
            return 7
        return n if n in (1, 3, 7, 14, 30) else 7

    def _relatorio(body):
        desc = body.get("descricao")
        desc = desc[:4000] if isinstance(desc, str) else ""
        dados = state.logs_sistema(_dias(body.get("dias")))
        return {"texto": sistema.relatorio(dados, desc, body.get("anonimo") is not False, VERSAO)}

    def _analyze(q):
        if not state.admin:
            raise ApiError("Precisa de administrador pra ler o log de Segurança.", 403)
        try:
            minutos = max(1, min(24 * 60, int(q.get("minutos", "30"))))
        except ValueError:
            minutos = 30
        return audit.analyze(minutos, state.cfg.get("vigiados"), state.monitor)

    def _audit_toggle(ligar):
        if not state.admin:
            raise ApiError("Precisa de administrador.", 403)
        state.confirmacao.pedir(
            "Ligar o registro de Segurança do Windows (programas abertos, com o comando usado, e conexões)?"
            if ligar else "Desligar o registro de Segurança do Windows?\n\nO Windows para de anotar "
                          "os programas abertos e as conexões.")
        audit.enable() if ligar else audit.disable()
        return audit.status()

    def _escolher(modo):
        # No app de Windows quem abre a janela de escolher arquivo é o próprio app (sem admin).
        # Uma janela de "Abrir arquivo" num processo de administrador deixa abrir qualquer coisa como admin.
        if modo_app:
            raise ApiError("Indisponível no app.", 404)
        return ps.run(_PICK, data={"modo": "pasta" if modo == "pasta" else "arquivo"}, sta=True, timeout=900)

    def _shutdown():
        state.monitor.stop()
        threading.Timer(0.4, lambda: os._exit(0)).start()
        return {"ok": True}

    routes_post = {
        "/api/apps/adicionar": lambda body: state.add_manual_and_watch(
            b(body).get("caminho"), b(body).get("nome"), bool(b(body).get("vigiar"))),
        "/api/apps/remover": lambda body: state.remove_manual(b(body).get("id")) or {"ok": True},
        "/api/escolher": lambda body: _escolher(b(body).get("modo")),
        "/api/bloquear": lambda body: {"feitos": state.block_app(b(body)["id"]) if b(body).get("id")
                                       else state.block_paths(b(body).get("caminhos", []), b(body).get("rotulo"))},
        "/api/desbloquear": lambda body: {"feitos": state.unblock_app(b(body)["id"]) if b(body).get("id")
                                          else state.unblock_paths(b(body).get("caminhos", []))},
        "/api/regras/remover-todas": lambda body: {"feitos": state.remove_all()},
        "/api/endurecimento": lambda body: state.hardening_set(b(body).get("nomes") or b(body).get("nome"),
                                                               bool(b(body).get("ligar"))) or {"ok": True},
        "/api/vigiar": lambda body: state.watch(b(body).get("id"), b(body).get("caminho")),
        "/api/desvigiar": lambda body: state.unwatch(b(body).get("id")) or {"ok": True},
        "/api/alertas/limpar": lambda body: state.monitor.clear_alerts() or {"ok": True},
        "/api/auditoria/ligar": lambda body: _audit_toggle(True),
        "/api/auditoria/desligar": lambda body: _audit_toggle(False),
        "/api/sistema/relatorio": lambda body: _relatorio(b(body)),
        "/api/encerrar": lambda body: _shutdown(),
    }

    class Handler(BaseHTTPRequestHandler):
        server_version = "Vigia"
        sys_version = ""
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _send(self, code, body, ctype="application/json; charset=utf-8"):
            if not isinstance(body, (bytes, bytearray)):
                body = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", CSP)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self._handle("GET")

        def do_POST(self):
            self._handle("POST")

        def _handle(self, method):
            if self.headers.get("Host", "") not in hosts:
                return self._send(403, {"erro": "Host não permitido"})
            u = urlparse(self.path)
            if method == "GET" and u.path in STATIC:
                fn, ctype = STATIC[u.path]
                with open(os.path.join(WEB, fn), "rb") as f:
                    return self._send(200, f.read(), ctype)
            if not u.path.startswith("/api/"):
                return self._send(404, {"erro": "não encontrado"})
            origin = self.headers.get("Origin")
            if origin and origin not in origins:
                return self._send(403, {"erro": "Origem não permitida"})
            body = None
            if method == "POST":
                if "application/json" not in (self.headers.get("Content-Type") or ""):
                    return self._send(415, {"erro": "Use JSON"})
                try:
                    n = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    return self._send(400, {"erro": "Content-Length inválido"})
                if n < 0 or n > 1_000_000:
                    return self._send(413, {"erro": "Tamanho inválido"})
                try:
                    body = json.loads(self.rfile.read(n) or b"null")
                except ValueError:
                    return self._send(400, {"erro": "JSON inválido"})
            if u.path == "/api/pair" and method == "POST":
                tok = sessions.pair(b(body).get("codigo"))
                return self._send(200, {"token": tok}) if tok else self._send(401, {"erro": "código inválido"})
            if not sessions.valid(self.headers.get("X-Vigia-Token", "")):
                return self._send(401, {"erro": "sessão inválida"})
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            try:
                if method == "GET" and u.path in routes_get:
                    return self._send(200, routes_get[u.path](q, None))
                if method == "POST" and u.path in routes_post:
                    return self._send(200, routes_post[u.path](body))
                return self._send(404, {"erro": "rota não encontrada"})
            except ApiError as e:
                return self._send(e.code, {"erro": str(e), "cancelado": e.cancelado})
            except ps.PSError as e:
                return self._send(500, {"erro": f"PowerShell: {e}"})
            except Exception as e:
                return self._send(500, {"erro": f"{type(e).__name__}: {e}"})

    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    srv.daemon_threads = True
    holder["srv"] = srv
    return srv, sessions, state
