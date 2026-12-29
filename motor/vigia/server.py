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

from . import (VERSAO, antivirus, apps, armazenamento, audit, avisos, dados, drivers, ficha, firewall, inicializacao, manutencao,
               privacidade, ps, rede, relatorio_rede, sistema, winapi)
from .config import Config
from .monitor import Monitor
from .util import PROGRAM_DATA, PROGRAM_FILES, PROGRAM_FILES_X86, WINDIR, caminho_local, norm, tamanho_txt, texto_curto, under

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
AVISO_PC = ("\n\nSe você não acabou de pedir isso no Vigia, clique em Não: algum programa "
            "pode estar tentando usar o Vigia pra mexer no seu PC.")
TITULO_PC = "Vigia: confirme"

# Pastas de antivírus/segurança: bloquear a internet delas cega a proteção do PC.
_SEGURANCA = [norm(p) for p in (
    PROGRAM_FILES + r"\Windows Defender", PROGRAM_FILES + r"\Windows Defender Advanced Threat Protection",
    PROGRAM_DATA + r"\Microsoft\Windows Defender", PROGRAM_FILES + r"\Microsoft Security Client",
    # Componentes que vários apps dividem: o navegador embutido (WebView2) e o atualizador do Edge.
    PROGRAM_FILES_X86 + r"\Microsoft\EdgeWebView", PROGRAM_FILES + r"\Microsoft\EdgeWebView",
    PROGRAM_FILES_X86 + r"\Microsoft\EdgeUpdate")]


# Quantos programas uma janela de confirmação mostra. Pedidos do assistente (MCP) com mais que isso
# são recusados: nada que ele peça pode ficar escondido atrás do "… e mais N".
MAX_LISTA = 8


def _lista(paths, n=MAX_LISTA):
    ps_ = sorted(set(paths), key=str.lower)
    # texto_curto: sem quebras de linha nem caracteres de direção, ninguém finge linhas a mais.
    linhas = ["   • " + texto_curto(p, 160) for p in ps_[:n]]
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

    def pedir(self, texto, titulo="Vigia: confirme a mudança no firewall", aviso=AVISO):
        if not self._lock.acquire(blocking=False):
            raise ApiError("Já tem uma confirmação aberta: responda a janela do Vigia.", 409, cancelado=True)
        try:
            agora = time.time()
            if agora < self._pausa_ate:
                raise ApiError("Muitos pedidos recusados seguidos. Tente de novo em 1 minuto.", 429, cancelado=True)
            if not winapi.confirmar(titulo, texto + aviso):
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
        privado = dados.pasta_privada(pasta)  # o que é só seu: nem os outros usuários do PC leem
        self.manut = manutencao.Manutencao(pasta, admin)
        self.armaz = armazenamento.Armazenamento(admin, privado)
        self.conexao = rede.Conexao(pasta, ligado=not self.cfg.get("conexao_desligada"))
        self.conexao.iniciar()
        self.boot = inicializacao.Inicializacao(admin)
        self.ficha = ficha.Ficha()
        self.privacidade = privacidade.Privacidade(privado)
        self.privacidade.iniciar()
        self._drv_lock = threading.Lock()
        self._drv_op = threading.Lock()
        self._drv = (0, None)
        self.monitor = Monitor(tempo_real=True)  # sem admin o ETW recusa e ele volta ao modo periódico
        self._sync_watch()
        self.monitor.start()
        self._apps = None
        self._apps_lock = threading.Lock()
        self._rules = None
        self._rules_t = 0
        self._rules_lock = threading.Lock()
        self._op_lock = threading.Lock()
        self.avisos = avisos.Avisos(pasta, self)
        self.conexao.ao_cair = self._ao_cair_internet
        self.manut.ao_terminar = self._ao_terminar_teste
        self.antivirus = antivirus.Antivirus(privado, lambda: self.cfg.get("vigiados"), self.monitor.exes_derivados,
                                             auto=lambda: self.cfg.get("antivirus_auto") is not False,
                                             ao_terminar=self._ao_terminar_verificacao)
        self.avisos.iniciar()
        self.antivirus.iniciar()
        threading.Thread(target=self._warm, daemon=True).start()

    # ------------------------------------------------------------ avisos
    def _ao_cair_internet(self, q):
        dur = q["fim"] - q["inicio"]
        if dur < 60 or (q["causa"] == "sem_rede" and dur < 300):
            return
        causa = {"internet": "do provedor (o roteador respondia)", "rede_local": "na rede de casa (nem o roteador respondia)",
                 "dns": "no DNS (os sites não eram encontrados)", "sem_rede": "o PC ficou sem rede"}.get(q["causa"], "")
        de, ate = (time.strftime("%H:%M", time.localtime(x)) for x in (q["inicio"], q["fim"]))
        self.avisos.publicar("internet", f"A internet caiu por {max(1, round(dur / 60))} min ({de} até {ate})",
                             f"Causa provável: {causa}." if causa else "", {"page": "conexao"})

    def _ao_terminar_teste(self, item):
        self.avisos.publicar("tarefa", f"{item.get('titulo') or 'O teste'} terminou",
                             item.get("resumo") or "Veja o resultado no Vigia.", {"page": "manut", "aba": "testes"})

    def _ao_terminar_verificacao(self, h):
        ir = {"page": "armaz", "aba": "virus"}
        if h["resultado"] == "ameaca" and h["ameacas"]:
            am = h["ameacas"]
            nome = texto_curto(h["nome"], 50)
            if all(a.get("tipo") == "teste" for a in am):
                self.avisos.publicar("virus", f"Arquivo de teste de antivírus em {nome}",
                                     "É inofensivo: o Defender encontrou, então ele está funcionando.", ir)
                return
            am = [a for a in am if a.get("tipo") != "teste"]
            titulo = f"{am[0]['titulo']}: {nome}" if len(am) == 1 else f"{len(am)} ameaças encontradas: {nome}"
            continua = any(a.get("estado") == "continua" for a in am)
            self.avisos.publicar("virus", titulo, "O arquivo continua no PC. Clique pra ver o que fazer." if continua else
                                 "O Defender já isolou o arquivo. Clique pra ver o que era e o que fazer.", ir)
        elif h["tipo"] == "manual" and h["fim"] - h["t"] >= 60 and h["resultado"] in ("limpo", "erro"):
            self.avisos.publicar("tarefa", "A verificação de vírus terminou",
                                 f"Nenhuma ameaça em {texto_curto(h['nome'], 60)}." if h["resultado"] == "limpo"
                                 else (h.get("erro") or "Não deu pra verificar."), ir)

    def antivirus_auto(self, ligado):
        self.cfg.set("antivirus_auto", bool(ligado))
        if ligado:
            self.antivirus.acordar(conferir_apps=True)
        else:
            self.antivirus.limpar_automaticas()
        return self.antivirus.visao()

    def inicializacao_ver(self, atualizar=False):
        return self.boot.ver(atualizar)

    def _warm(self):
        try:
            self.list_apps()
        except Exception:
            pass

    def _need_admin(self, o_que="mudar o firewall"):
        if not self.admin:
            raise ApiError(f"Precisa abrir o Vigia como administrador pra {o_que}.", 403)

    def _sensiveis(self, paths):
        """Programas do Windows, de antivírus, componentes divididos entre apps ou que rodam como serviço."""
        serv = self.monitor.caminhos_servicos()
        return [p for p in paths if under(norm(p), WINDIR) or norm(p) in serv
                or any(under(norm(p), d) for d in _SEGURANCA)]

    def _confirmar_bloqueio(self, paths, assistente=False):
        sens = self._sensiveis(paths)
        aviso = ("\n\nO bloqueio vale pra TODOS os programas que usam esses arquivos, não só pro app suspeito, "
                 "e pode atrapalhar o Windows Update, o antivírus ou outros apps.")
        if assistente:
            # Pedido do assistente de IA (MCP): toda mudança no firewall passa pelos seus olhos.
            self.confirmacao.pedir("O assistente de IA (MCP) pediu pra bloquear a internet destes programas:\n\n"
                                   + _lista(paths) + (aviso if sens else ""))
        elif sens:
            self.confirmacao.pedir(
                "Bloquear a internet destes programas do Windows, de segurança ou de serviços?\n\n"
                + _lista(sens) + aviso)

    # ------------------------------------------------------------ firewall

    def rules(self, force=False):
        with self._rules_lock:
            if force or self._rules is None or time.time() - self._rules_t > 30:
                self._rules = firewall.list_rules()
                self._rules_t = time.time()
                # O monitor usa isso pra saber se um app vigiado está bloqueado (e o alerta é grave).
                idx = firewall.index(self._rules["regras"])
                self.monitor.set_bloqueados(c for c, x in idx.items() if x.get("bloq_saida"))
            return self._rules

    def _invalidate(self):
        with self._rules_lock:
            self._rules = None
        # Lê de novo já (em segundo plano), pro monitor saber na hora do bloqueio novo.
        threading.Thread(target=self._reler_regras, daemon=True).start()

    def _reler_regras(self):
        try:
            self.rules()
        except Exception:
            pass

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

    def block_app(self, app_id, assistente=False):
        self._need_admin()
        a = self._find_app(app_id)
        keys = {x["chave"] for x in self._scan() if not x.get("so_exe")}
        apps.fill_exes(a, keys)  # pega .exe novos (ex.: depois de uma atualização)
        if not a["exes"]:
            raise ApiError("Nenhum .exe encontrado nesse app.")
        self._confirmar_bloqueio(a["exes"], assistente)
        with self._op_lock:
            n = firewall.block(a["exes"], a["nome"])
        self._invalidate()
        return n

    def unblock_app(self, app_id, assistente=False):
        self._need_admin()
        a = self._find_app(app_id)
        regras = self.rules(force=True)["regras"]
        paths = set(a["exes"])
        for r in regras:  # inclui .exe que já sumiram da pasta
            if r.get("g") == firewall.GROUP and (under(norm(r.get("a")), a["chave"])):
                paths.add(os.path.expandvars(r.get("a")))
        nome = texto_curto(a["nome"], 80)  # vem do registro do Windows, que o usuário comum altera
        self.confirmacao.pedir((f"O assistente de IA (MCP) pediu pra LIBERAR a internet de {nome}:\n\n" if assistente
                                else f"Liberar a internet de {nome}?\n\n") + _lista(paths))
        with self._op_lock:
            n = firewall.unblock(sorted(paths), regras)
        self._invalidate()
        return n

    def block_paths(self, paths, label, dirs=("out", "in"), assistente=False):
        self._need_admin()
        paths = paths if isinstance(paths, list) else []
        ok = [p for p in (caminho_local(x) for x in paths[:500]) if p and p.lower().endswith(".exe") and os.path.isfile(p)]
        if not ok:
            raise ApiError("Nenhum .exe válido.")
        if assistente and len(set(map(norm, ok))) > MAX_LISTA:
            raise ApiError(f"O assistente pode pedir no máximo {MAX_LISTA} programas por vez.")
        self._confirmar_bloqueio(ok, assistente)
        label = label if isinstance(label, str) else None
        with self._op_lock:
            n = firewall.block(ok, label or "manual", dirs=dirs)
        self._invalidate()
        return n

    def unblock_paths(self, paths, assistente=False):
        self._need_admin()
        paths = [p for p in (caminho_local(x) for x in (paths if isinstance(paths, list) else [])[:500]) if p]
        if not paths:
            raise ApiError("Nenhum programa válido.")
        # Só o que tem bloqueio do Vigia de verdade entra na janela (nada de nomes inventados enchendo a lista).
        regras = self.rules(force=True)["regras"]
        do_vigia = {norm(r.get("a")) for r in regras if r.get("g") == firewall.GROUP}
        paths = sorted({norm(p): p for p in paths if norm(p) in do_vigia}.values(), key=str.lower)
        if not paths:
            raise ApiError("Nenhum desses programas está bloqueado pelo Vigia.")
        if assistente and len(paths) > MAX_LISTA:
            raise ApiError(f"O assistente pode pedir no máximo {MAX_LISTA} programas por vez.")
        self.confirmacao.pedir(("O assistente de IA (MCP) pediu pra LIBERAR a internet destes programas:\n\n"
                                if assistente else "Liberar a internet destes programas?\n\n") + _lista(paths))
        with self._op_lock:
            n = firewall.unblock(paths, regras)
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
        self.antivirus.acordar(conferir_apps=True)  # app novo: verifica a pasta dele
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

    # ------------------------------------------------------------ drivers
    def drivers_ver(self, forcar=False):
        with self._drv_lock:
            t, d = self._drv
            if d and not forcar and time.time() - t < 300:
                return d
            d = drivers.coletar()
            d["admin"] = self.admin
            self._drv = (time.time(), d)
            return d

    def _confirmar_pc(self, texto):
        """Ações que não dá pra desfazer (apagar, agendar o CHKDSK) pedem um "Sim" na janela
        protegida do motor: um programa que roube o token da API não consegue fazer sozinho."""
        self.confirmacao.pedir(texto, titulo=TITULO_PC, aviso=AVISO_PC)

    def drivers_remover(self, oems):
        self._need_admin("apagar drivers")
        if not self._drv_op.acquire(blocking=False):
            raise ApiError("Já está apagando drivers. Espere terminar.", 409)
        try:
            r = drivers.remover_pacotes(oems, self._confirmar_pc)
        finally:
            self._drv_op.release()
            with self._drv_lock:
                self._drv = (0, None)
        return r

    def limpar(self, ids):
        self._need_admin("limpar")
        return self.armaz.limpar(ids, self._confirmar_pc)

    def agendar_chkdsk(self, unidade):
        self._need_admin("agendar a verificação do disco")
        return {"ok": self.manut.agendar_chkdsk(unidade, self._confirmar_pc)}

    # ------------------------------------------------------------ portas abertas
    def portas_ver(self):
        r = self.rules()
        return rede.portas(r["regras"], r["perfis"])

    def portas_bloquear(self, caminho):
        return {"feitos": self.block_paths([caminho], "Entrada", dirs=("in",))}

    def conexao_ligar(self, ligado):
        self.cfg.set("conexao_desligada", not ligado)
        self.conexao.ligar(ligado)
        return self.conexao.ver()

    def encerrar(self):
        self.avisos.parar()
        self.antivirus.parar()
        self.privacidade.parar()
        self.monitor.stop()
        self.conexao.parar_e_gravar()

    # ------------------------------------------------------------ tela Início
    def inicio(self):
        """O que pede atenção no PC, montado com o que as verificações de fundo já mediram
        (nada pesado roda aqui). pendentes: o que ainda não foi verificado desde que o Vigia abriu."""
        r = self.avisos.r
        itens = []
        agora = time.time()

        def add(sev, id_, titulo, texto="", ir=None, botao=None):
            itens.append({"sev": sev, "id": id_, "titulo": titulo, "texto": texto, "ir": ir, "botao": botao})

        def quando(t):
            return time.strftime("%d/%m, %H:%M", time.localtime(t))

        if not self.admin:
            add("media", "admin", "Modo leitura: o Vigia vê tudo, mas não bloqueia",
                "Abra como administrador pra bloquear apps, ler a saúde dos discos e o log de inicialização.",
                None, "ativar")
        try:
            perfis = self.rules()["perfis"]
        except Exception:  # noqa: BLE001
            perfis = []
        desl = [p.get("nome") for p in perfis if str(p.get("ativo")).lower() == "false"]
        if desl:
            add("alta", "firewall", "O firewall do Windows está desligado", "Perfil: " + ", ".join(desl) + ".")
        elif perfis:
            add("ok", "firewall", "Firewall do Windows ligado")
        graves = [a for a in self.monitor.alertas_desde(0)["novos"] if a["sev"] == "alta" and agora - a["t"] < 86400]
        if graves:
            add("alta", "alertas", f"{len(graves)} {'alerta grave' if len(graves) == 1 else 'alertas graves'} do monitor hoje",
                graves[-1]["msg"], {"page": "atividade"})
        # Antivírus e ameaças encontradas (7 dias)
        av = r.get("antivirus")
        if av and av.get("sit"):
            sev = {"bad": "alta", "warn": "media", "info": "info"}.get(av["sit"], "ok")
            add(sev, "antivirus", av["titulo"], av.get("texto", "") if sev != "ok" else "", {"page": "armaz", "aba": "virus"})
        rec = self.antivirus.recentes(7)
        continua = [a for a in rec if a.get("estado") == "continua"]
        if continua:
            u = continua[-1]
            add("alta", "virus", f"{len(continua)} {'ameaça encontrada continua' if len(continua) == 1 else 'ameaças encontradas continuam'} no PC",
                f"{u['titulo']} em {texto_curto(u['origem'], 60)}.", {"page": "armaz", "aba": "virus"})
        elif rec:
            u = rec[-1]
            add("info", "virus", f"O Defender isolou {len(rec)} {'ameaça' if len(rec) == 1 else 'ameaças'} nos últimos 7 dias",
                f"A última: {u['titulo']} em {texto_curto(u['origem'], 60)}.", {"page": "armaz", "aba": "virus"})
        # Desligamentos e telas azuis (7 dias)
        if "travamentos" in r:
            # Cada desligamento deixa um evento 41 quando o PC liga de novo (igual aos Logs). Sem
            # nenhum 41 (log apagado/cheio), vale o 6008. A tela azul (1001) chega junto, na mesma volta.
            ev = r["travamentos"]
            base = [e for e in ev if e["id"] == 41] or [e for e in ev if e["id"] == 6008]
            azuis_t = [e["t"] for e in ev if e["id"] == 1001]
            inc = sorted(({"t": e["t"], "azul": bool(e.get("bug")) or any(abs(t - e["t"]) <= 600 for t in azuis_t)}
                          for e in base), key=lambda i: i["t"])
            if inc:
                azuis = sum(1 for i in inc if i["azul"])
                tit = (f"O PC desligou de repente {len(inc)}× nos últimos 7 dias" if not azuis else
                       f"{len(inc)} travamentos nos últimos 7 dias ({azuis} com tela azul)")
                add("alta", "travamentos", tit, f"O último foi registrado em {quando(inc[-1]['t'])}.",
                    {"page": "logs", "aba": "resumo"})
            else:
                add("ok", "travamentos", "Nenhum desligamento repentino nos últimos 7 dias")
        # Espaço
        if "discos" in r:
            cheios = [d for d in r["discos"] if d["uso"] >= avisos.CHEIO]
            for d in cheios:
                add("alta" if d["livre"] < 5 * 1024 ** 3 else "media", "disco-" + d["unidade"],
                    f"O disco {d['unidade']} está {round(d['uso'] * 100)}% cheio",
                    f"Sobram {tamanho_txt(d['livre'])}.", {"page": "armaz", "aba": "espaco"})
            if not cheios and r["discos"]:
                add("ok", "discos", "Todos os discos com espaço livre")
        # Saúde dos discos
        if r.get("ssd"):
            ruins = [d for d in r["ssd"] if d.get("saude") and d["saude"] != "Healthy"]
            gastos = [d for d in r["ssd"] if isinstance(d.get("desgaste"), (int, float)) and d["desgaste"] >= 80]
            erros = [d for d in r["ssd"] if isinstance(d.get("erros"), (int, float)) and d["erros"] > 0]
            for d in ruins:
                add("alta", "ssd", f"O disco {d.get('nome')} não está saudável", f"O Windows diz: {d['saude']}.",
                    {"page": "armaz", "aba": "saude"})
            for d in gastos:
                add("media", "ssd-gasto", f"O SSD {d.get('nome')} já gastou {d['desgaste']}% da vida útil",
                    "Vale manter backup e planejar a troca.", {"page": "armaz", "aba": "saude"})
            for d in erros:
                add("media", "ssd-erros", f"O disco {d.get('nome')} tem erros que não conseguiu corrigir",
                    f"{d['erros']} no total.", {"page": "armaz", "aba": "saude"})
            if not (ruins or gastos or erros):
                add("ok", "ssd", "Discos saudáveis")
        # Dispositivos e drivers
        if "problemas" in r:
            prob = [p for p in r["problemas"] if p.get("codigo") not in (22,)]
            if prob:
                add("media", "dispositivos", f"{len(prob)} {'dispositivo com problema' if len(prob) == 1 else 'dispositivos com problema'}",
                    ", ".join(texto_curto(p.get("nome") or "?", 40) for p in prob[:3]), {"page": "drivers", "aba": "problemas"})
            else:
                add("ok", "dispositivos", "Nenhum dispositivo com problema")
        drv = r.get("drivers") or {}
        for p in [p for p in drv.get("falhas") or [] if p.get("estado") == "Running"][:3]:
            add("media", "drv-" + str(p.get("servico")), f"Driver com falha de segurança conhecida: {p.get('servico')}",
                (p.get("nota") or "").split(". ")[0] + ".", {"page": "drivers", "aba": "instalados"})
        if (drv.get("antigos_bytes") or 0) >= 1024 ** 3:
            add("info", "drv-antigos", f"Dá pra liberar {tamanho_txt(drv['antigos_bytes'])} em versões antigas de drivers",
                f"{drv['antigos']} versões que nenhum aparelho usa.", {"page": "drivers", "aba": "pacotes"})
        if armazenamento._reinicio_pendente():
            add("info", "reiniciar", "O Windows está esperando reiniciar", "Pra terminar de instalar uma atualização.")
        # Internet (24 h)
        if self.conexao.ligado:
            c = self.conexao.ver(24)
            q = [x for x in c.get("quedas") or [] if x.get("causa") != "sem_rede" or ((x.get("fim") or agora) - x["inicio"]) >= 300]
            if q:
                tot = sum(((x.get("fim") or agora) - x["inicio"]) for x in q)
                add("media", "internet", f"A internet caiu {len(q)}× nas últimas 24 h",
                    f"No total, {max(1, round(tot / 60))} min sem internet.", {"page": "conexao"})
            elif agora - self.avisos.inicio > 600 or c.get("minutos"):
                add("ok", "internet", "Internet sem quedas nas últimas 24 h")
        # Inicialização
        b = r.get("boot") or {}
        if b.get("boots"):
            u = b["boots"][0]
            seg = round(u["total_ms"] / 1000)
            txt = f"{seg // 60} min {seg % 60} s" if seg >= 60 else f"{seg} s"
            if u.get("lenta"):
                add("info", "boot", f"A última inicialização foi lenta: {txt}",
                    f"O normal neste PC é {round((b.get('normal_ms') or 0) / 1000)} s.", {"page": "pc", "aba": "boot"})
            else:
                add("ok", "boot", f"Última inicialização: {txt}")
        # Ficha do PC (o que vale a pena ajustar)
        for c in [c for c in (r.get("ficha") or {}).get("checagens") or [] if c["sev"] == "media"]:
            add("info", "ficha-" + c["id"], c["titulo"], c["texto"].split(". ")[0] + ".", {"page": "pc", "aba": "ficha"})
        # Agora
        for rot, apps_ in self.privacidade.em_uso().items():
            add("info", "uso-" + rot, f"{rot} em uso agora: {', '.join(sorted(set(apps_))[:3])}", "",
                {"page": "privacidade"})
        t = self.manut.tarefa()
        if t:
            add("info", "teste", f"Rodando: {t.get('titulo')}", "", {"page": "manut", "aba": "testes"})
        med = self.armaz._medidas or {}
        limp = sum((m or {}).get("limpavel") or 0 for m in med.values())
        if limp >= 5 * 1024 ** 3:
            add("info", "limpeza", f"Dá pra liberar {tamanho_txt(limp)} na Limpeza", "", {"page": "manut", "aba": "limpeza"})
        ordem = {"alta": 0, "media": 1, "info": 2, "ok": 3}
        itens.sort(key=lambda i: ordem[i["sev"]])
        self.avisos.adiantar()  # alguém abriu a tela: não espera o intervalo do começo
        chave = {"fundo": "travamentos"}
        pend = [n for n, _p, _c in avisos.AGENDA if chave.get(n, n) not in r and n + "_erro" not in r]
        nomes = {"discos": "espaço", "fundo": "travamentos e dispositivos", "ssd": "saúde dos discos",
                 "boot": "inicialização", "ficha": "ficha do PC", "drivers": "drivers", "antivirus": "antivírus"}
        return {"itens": itens, "pendentes": [nomes[n] for n in pend], "gerado": agora, "admin": self.admin}

    # ------------------------------------------------------------ status

    def status(self):
        perfis = []
        try:
            perfis = self.rules()["perfis"]
        except Exception:
            pass
        return {"admin": self.admin, "versao": VERSAO, "perfis": perfis,
                "monitor": self.monitor.estado(), "tarefa": _resumo_tarefa(self.manut.tarefa()),
                "vigiados": len(self.cfg.get("vigiados")),
                "dados": self.pasta, "dados_erro": dados.erro}


def _resumo_tarefa(t):
    return {k: t.get(k) for k in ("tipo", "titulo", "modo", "progresso", "inicio")} if t else None


# ====================================================================== HTTP

# motor/vigia/server.py -> <raiz>/web (no app empacotado: resources/backend/web)
WEB = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "web")
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/ferramentas.js": ("ferramentas.js", "text/javascript; charset=utf-8"),
    "/pc.js": ("pc.js", "text/javascript; charset=utf-8"),
    "/antivirus.js": ("antivirus.js", "text/javascript; charset=utf-8"),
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
        self.tokens = {}  # hash -> "app" (a janela e o processo principal) ou "mcp" (assistente de IA)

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
                    self.tokens[hash_codigo(t)] = "app"
                    return t
        return None

    def novo_mcp(self):
        """Token do assistente de IA: um por vez (o novo revoga o anterior), só pras rotas de MCP_ROTAS."""
        t = secrets.token_urlsafe(32)
        with self.lock:
            self.tokens = {h: k for h, k in self.tokens.items() if k != "mcp"}
            self.tokens[hash_codigo(t)] = "mcp"
        return t

    def revogar_mcp(self):
        with self.lock:
            self.tokens = {h: k for h, k in self.tokens.items() if k != "mcp"}

    def tipo(self, token):
        """'app', 'mcp' ou None (token inválido)."""
        if not isinstance(token, str) or not token:
            return None
        h = hash_codigo(token)
        with self.lock:
            achado = None
            for t, k in self.tokens.items():  # compara todos (tempo constante por token)
                if hmac.compare_digest(t, h):
                    achado = k
            return achado


# O que o assistente de IA (MCP) pode usar: consultar quase tudo, vigiar, exportar, limpar alertas e
# bloquear/liberar (os dois pedem um "Sim" na janela protegida do motor quando vêm dele). Fica de
# fora o que apaga ou repara (limpeza, drivers, CHKDSK, SFC/DISM), a proteção extra, a auditoria,
# remover todos os bloqueios, adicionar apps, escolher arquivos e encerrar o motor.
MCP_ROTAS = {
    ("GET", r) for r in (
        "/api/status", "/api/inicio", "/api/apps", "/api/regras", "/api/monitor", "/api/vigiados",
        "/api/sistema", "/api/manutencao", "/api/drivers", "/api/armazenamento", "/api/armazenamento/saude",
        "/api/portas", "/api/conexao", "/api/inicializacao", "/api/privacidade", "/api/ficha", "/api/antivirus",
    )
} | {
    ("POST", r) for r in (
        "/api/monitor/exportar", "/api/sistema/relatorio", "/api/vigiar", "/api/desvigiar",
        "/api/bloquear", "/api/desbloquear", "/api/alertas/limpar",
    )
}


def _do_mcp(body):
    """O pedido veio do assistente (marcado pelo servidor, nunca pelo cliente)?"""
    return isinstance(body, dict) and body.get("_mcp") is True


def _sem_cmd(x):
    """Respostas pro assistente vão sem linhas de comando: o motor (admin) lê as de programas de
    administrador e do sistema, que podem ter senhas, e o token do assistente fica num arquivo que
    qualquer programa do seu usuário consegue ler."""
    if isinstance(x, dict):
        return {k: _sem_cmd(v) for k, v in x.items() if k != "cmd"}
    if isinstance(x, list):
        return [_sem_cmd(v) for v in x]
    return x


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
        "/api/manutencao": lambda q, body: state.manut.visao(),
        "/api/manutencao/tarefa": lambda q, body: {"tarefa": state.manut.tarefa()},
        "/api/drivers": lambda q, body: state.drivers_ver(q.get("atualizar") == "1"),
        "/api/armazenamento": lambda q, body: state.armaz.espaco(q.get("atualizar") == "1"),
        "/api/armazenamento/analise": lambda q, body: state.armaz.analise(q.get("pasta")),
        "/api/armazenamento/saude": lambda q, body: state.armaz.saude(q.get("atualizar") == "1"),
        "/api/portas": lambda q, body: state.portas_ver(),
        "/api/conexao": lambda q, body: state.conexao.ver(_int(q.get("horas"), 24)),
        "/api/novidades": lambda q, body: state.avisos.novidades(_int(q.get("a"), None), _int(q.get("n"), 0),
                                                                 str(q.get("i") or "")[:40]),
        "/api/inicio": lambda q, body: state.inicio(),
        "/api/inicializacao": lambda q, body: state.inicializacao_ver(q.get("atualizar") == "1"),
        "/api/privacidade": lambda q, body: state.privacidade.ver(),
        "/api/ficha": lambda q, body: state.ficha.ver(q.get("atualizar") == "1"),
        "/api/antivirus": lambda q, body: state.antivirus.visao(),
    }

    def _int(v, padrao):
        try:
            return int(v)
        except (TypeError, ValueError):
            return padrao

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

    # Parar de vigiar e apagar alertas escondem o que um app fez: pedidos do assistente passam pelo
    # "Sim" protegido (um programa qualquer do seu usuário pode ler o token dele).
    def _desvigiar(body):
        wid = body.get("id")
        if _do_mcp(body):
            nome = next((v["nome"] for v in state.cfg.get("vigiados") if v["id"] == wid), None)
            if not nome:
                raise ApiError("Esse app não está sendo vigiado.")
            state.confirmacao.pedir(f"O assistente de IA (MCP) pediu pra parar de vigiar {texto_curto(nome, 80)}.\n\n"
                                    "O Vigia deixa de anotar o que ele abre e com quem conversa.",
                                    titulo="Vigia: confirme")
        state.unwatch(wid)
        return {"ok": True}

    def _limpar_alertas(body):
        if _do_mcp(body):
            state.confirmacao.pedir("O assistente de IA (MCP) pediu pra apagar os alertas da Atividade.",
                                    titulo="Vigia: confirme")
        state.monitor.clear_alerts()
        return {"ok": True}

    _exportando = threading.Lock()

    def _exportar_rede(body):
        # Uma exportação por vez: com "todas as conexões" o texto passa de 1 MB.
        if not _exportando.acquire(blocking=False):
            raise ApiError("Já tem uma exportação em andamento.", 409)
        try:
            return relatorio_rede.exportar(state.monitor.snapshot(completo=True), body, VERSAO)
        finally:
            _exportando.release()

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
        state.encerrar()
        threading.Timer(0.4, lambda: os._exit(0)).start()
        return {"ok": True}

    routes_post = {
        "/api/apps/adicionar": lambda body: state.add_manual_and_watch(
            b(body).get("caminho"), b(body).get("nome"), bool(b(body).get("vigiar"))),
        "/api/apps/remover": lambda body: state.remove_manual(b(body).get("id")) or {"ok": True},
        "/api/escolher": lambda body: _escolher(b(body).get("modo")),
        "/api/bloquear": lambda body: {"feitos": state.block_app(b(body)["id"], _do_mcp(body)) if b(body).get("id")
                                       else state.block_paths(b(body).get("caminhos", []), b(body).get("rotulo"),
                                                              assistente=_do_mcp(body))},
        "/api/desbloquear": lambda body: {"feitos": state.unblock_app(b(body)["id"], _do_mcp(body)) if b(body).get("id")
                                          else state.unblock_paths(b(body).get("caminhos", []), _do_mcp(body))},
        "/api/regras/remover-todas": lambda body: {"feitos": state.remove_all()},
        "/api/endurecimento": lambda body: state.hardening_set(b(body).get("nomes") or b(body).get("nome"),
                                                               bool(b(body).get("ligar"))) or {"ok": True},
        "/api/vigiar": lambda body: state.watch(b(body).get("id"), b(body).get("caminho")),
        "/api/desvigiar": lambda body: _desvigiar(b(body)),
        "/api/alertas/limpar": lambda body: _limpar_alertas(b(body)),
        "/api/auditoria/ligar": lambda body: _audit_toggle(True),
        "/api/auditoria/desligar": lambda body: _audit_toggle(False),
        "/api/sistema/relatorio": lambda body: _relatorio(b(body)),
        "/api/monitor/exportar": lambda body: _exportar_rede(b(body)),
        "/api/manutencao/iniciar": lambda body: {"tarefa": state.manut.iniciar(b(body).get("tipo"), b(body).get("unidade"))},
        "/api/manutencao/agendar-chkdsk": lambda body: state.agendar_chkdsk(b(body).get("unidade")),
        "/api/manutencao/memoria": lambda body: state.manut.abrir_memoria() or {"ok": True},
        "/api/drivers/remover": lambda body: state.drivers_remover(b(body).get("oems")),
        "/api/armazenamento/limpar": lambda body: state.limpar(b(body).get("ids")),
        "/api/armazenamento/analisar": lambda body: state.armaz.analisar(b(body).get("unidade")),
        "/api/portas/bloquear": lambda body: state.portas_bloquear(b(body).get("caminho")),
        "/api/conexao/ligar": lambda body: state.conexao_ligar(bool(b(body).get("ligado"))),
        "/api/antivirus/verificar": lambda body: state.antivirus.verificar(b(body).get("caminho")),
        "/api/antivirus/verificar-app": lambda body: state.antivirus.verificar_app(b(body).get("id")),
        "/api/antivirus/cancelar": lambda body: state.antivirus.cancelar(_int(b(body).get("id"), 0)),
        "/api/antivirus/auto": lambda body: state.antivirus_auto(b(body).get("ligado") is True),
        "/api/mcp/token": lambda body: {"token": sessions.novo_mcp()},
        "/api/mcp/revogar": lambda body: sessions.revogar_mcp() or {"ok": True},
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
            tipo = sessions.tipo(self.headers.get("X-Vigia-Token", ""))
            if not tipo:
                return self._send(401, {"erro": "sessão inválida"})
            if tipo == "mcp" and (method, u.path) not in MCP_ROTAS:
                return self._send(403, {"erro": "O assistente de IA (MCP) não tem acesso a isso no Vigia."})
            if method == "POST":
                # "_mcp" diz pras rotas que o pedido veio do assistente; só o servidor põe.
                body = body if isinstance(body, dict) else {}
                body.pop("_mcp", None)
                if tipo == "mcp":
                    body["_mcp"] = True
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            try:
                limpar = _sem_cmd if tipo == "mcp" else (lambda x: x)
                if method == "GET" and u.path in routes_get:
                    return self._send(200, limpar(routes_get[u.path](q, None)))
                if method == "POST" and u.path in routes_post:
                    return self._send(200, limpar(routes_post[u.path](body)))
                return self._send(404, {"erro": "rota não encontrada"})
            except ApiError as e:
                return self._send(e.code, {"erro": str(e), "cancelado": e.cancelado})
            except ps.PSError as e:
                return self._send(500, {"erro": f"PowerShell: {e}"})
            except PermissionError as e:
                return self._send(403, {"erro": str(e)})
            except (ValueError, RuntimeError) as e:
                return self._send(400, {"erro": str(e)})
            except Exception as e:
                return self._send(500, {"erro": f"{type(e).__name__}: {e}"})

    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    srv.daemon_threads = True
    holder["srv"] = srv
    return srv, sessions, state
