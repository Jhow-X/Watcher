"""Exportar a atividade de rede (tela Atividade).

Junta os alertas, o que cada app vigiado abriu e com quem conversou, e as conexões do momento.
Sai em texto (Markdown), pra ler ou mandar pra alguém, ou em planilha (CSV), pra filtrar no Excel.

O monitor guarda tudo isso só na memória: vale desde que o motor ligou, os programas vigiados que
fecharam ficam 6 horas e os alertas são os últimos 400. O texto avisa isso no começo.
"""
import csv
import io
import ipaddress
import re
import time

from .sistema import _data, _fuso, anonimizar

SEV = {"alta": "grave", "media": "atenção", "info": "info"}
CONEXOES = ("nenhuma", "marcadas", "internet", "todas")
MAX_CONEXOES = 3000
MAX_ALERTAS = 400
MAX_TEXTO = 4 * 1024 * 1024

_CONTROLE = re.compile(r"[\x00-\x1f\x7f]+")
_HOST_OK = re.compile(r"[^A-Za-z0-9._-]")


def _limpo(v):
    """Uma linha, sem caracteres de controle (o texto vem de nomes de processo e DNS reverso)."""
    return _CONTROLE.sub(" ", str(v)).strip() if v not in (None, "") else ""


def _host(h):
    # O nome do DNS reverso é escolhido por quem controla o IP: só passa o que um nome de host tem.
    return _HOST_OK.sub("?", h)[:120] if h else ""


def _celula(v):
    """Célula de CSV que o Excel não executa: =, +, -, @ no começo viram fórmula."""
    v = _limpo(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@") else v


def _md(v):
    return _limpo(v).replace("|", "\\|").replace("`", "'")


def _meus_ips(conexoes):
    """Os endereços deste PC que aparecem nas conexões (o IPv6 público identifica a sua internet)."""
    out = set()
    for c in conexoes:
        ip = c.get("local")
        try:
            a = ipaddress.ip_address(str(ip).split("%")[0])
        except ValueError:
            continue
        if not (a.is_unspecified or a.is_loopback):
            out.add(str(ip))
    return out


def _esconder_ips(texto, ips):
    for ip in sorted(ips, key=len, reverse=True):
        if ":" in ip:  # IPv6: não pode encostar em outro dígito hexa ou ":"
            borda = r"(?<![0-9A-Fa-f:])", r"(?![0-9A-Fa-f:])"
        else:          # IPv4: ":porta" e ponto final pode; outro dígito não
            borda = r"(?<![0-9.])", r"(?![0-9]|\.[0-9])"
        texto = re.sub(borda[0] + re.escape(ip) + borda[1], "<meu IP>", texto)
    return texto


def _pl(n, um, muitos):
    return f"{n} {um if n == 1 else muitos}"


def _end(ip, porta):
    if not ip:
        return ""
    return f"[{ip}]:{porta}" if ":" in ip else f"{ip}:{porta}"


def _filtrar_conexoes(conexoes, qual, nome_app):
    out = []
    for c in conexoes:
        if c.get("pid") == 0:
            continue
        flags = c.get("flags") or []
        if nome_app and c.get("vigia") != nome_app:
            continue
        if qual == "marcadas" and not flags:
            continue
        if qual == "internet" and not flags and not (c.get("proto") == "TCP" and c.get("tipo") == "internet"):
            continue
        if qual == "todas" and c.get("proto") == "TCP" and c.get("tipo") == "local":
            continue
        out.append(c)
    out.sort(key=lambda c: (not c.get("flags"), (c.get("nome") or "").lower(), c.get("pid") or 0))
    return out[:MAX_CONEXOES]


def _nos(raizes):
    """Percorre as árvores: (profundidade, nó)."""
    pilha = [(0, r) for r in reversed(raizes)]
    while pilha:
        d, n = pilha.pop()
        yield d, n
        pilha += [(d + 1, f) for f in reversed(n.get("filhos") or [])]


def _opcoes(op):
    op = op if isinstance(op, dict) else {}
    qual = op.get("conexoes") if op.get("conexoes") in CONEXOES else "marcadas"
    app = op.get("app") if isinstance(op.get("app"), str) else ""
    return {
        "formato": "csv" if op.get("formato") == "csv" else "md",
        "alertas": op.get("alertas") is not False,
        "apps": op.get("apps") is not False,
        "conexoes": qual,
        "app": app[:80],
        "anonimo": op.get("anonimo") is not False,
    }


def exportar(snap, opcoes, versao=""):
    op = _opcoes(opcoes)
    arvores = snap.get("arvores") or []
    alvo = next((a for a in arvores if a.get("id") == op["app"]), None) if op["app"] else None
    nome_app = alvo["nome"] if alvo else None
    alertas = []
    if op["alertas"]:
        alertas = [a for a in snap.get("alertas") or [] if not nome_app or a.get("vigia") == nome_app]
        alertas = sorted(alertas, key=lambda a: -a.get("t", 0))[:MAX_ALERTAS]
    arv = [a for a in arvores if not nome_app or a is alvo] if op["apps"] else []
    cons = _filtrar_conexoes(snap.get("conexoes") or [], op["conexoes"], nome_app) if op["conexoes"] != "nenhuma" else []
    agora = time.time()
    dados = {"snap": snap, "alertas": alertas, "arvores": arv, "conexoes": cons, "agora": agora,
             "nome_app": nome_app, "op": op, "versao": versao}
    texto = _csv(dados) if op["formato"] == "csv" else _markdown(dados)
    if op["anonimo"]:
        texto = _esconder_ips(anonimizar(texto), _meus_ips(snap.get("conexoes") or []))
    if len(texto) > MAX_TEXTO:  # o app só aceita até 5 MB; corta numa linha inteira
        texto = texto[:texto.rfind("\n", 0, MAX_TEXTO) + 1]
        texto += "cortado;passou de 4 MB\r\n" if op["formato"] == "csv" else "\n… (cortado: o texto passou de 4 MB)\n"
    sufixo = re.sub(r"[^\w-]+", "-", nome_app).strip("-").lower()[:30] if nome_app else ""
    nome = f"atividade-rede-{sufixo + '-' if sufixo else ''}{time.strftime('%Y-%m-%d-%H%M', time.localtime(agora))}"
    return {"texto": texto, "nome": f"{nome}.{op['formato']}",
            "n": {"alertas": len(alertas), "apps": len(arv), "conexoes": len(cons)}}


QUAIS = {"marcadas": "dos apps vigiados e das ferramentas do Windows", "internet": "com a internet",
         "todas": "todas, menos as internas do próprio PC"}


def _markdown(d):
    snap, op = d["snap"], d["op"]
    r = [f"# Atividade de rede{' — ' + _md(d['nome_app']) if d['nome_app'] else ''}", ""]
    r.append(f"Gerado pelo Vigia {d['versao']} em {_data(d['agora'])} ({_fuso()}).")
    r.append(f"O Vigia guarda isso na memória desde {_data(snap.get('inicio'), False)}, quando o motor ligou. "
             "Programas vigiados que fecharam ficam 6 horas; alertas, os últimos 400.")
    modo = "tempo real (eventos do Windows)" if snap.get("modo") == "tempo_real" else "conferência periódica"
    r.append(f"Monitor: {modo}{' — ' + _md(snap['motivo']) if snap.get('motivo') else ''}.")
    if op["anonimo"]:
        r.append("Nomes de usuário e do computador foram trocados por <usuário> e <computador>, e os endereços "
                 "deste PC por <meu IP>.")
    r.append("")

    if op["alertas"]:
        r += [f"## Alertas ({len(d['alertas'])}, mais recentes primeiro)", ""]
        for a in d["alertas"]:
            rem = a.get("remoto") or {}
            extra = [f"{_md(a.get('nome'))} (PID {a.get('pid')})"]
            if a.get("caminho"):
                extra.append(_md(a["caminho"]))
            cad = " > ".join(_md(c.get("nome")) for c in a.get("cadeia") or [])
            if cad:
                extra.append(f"cadeia: {cad}")
            if rem.get("ip"):
                extra.append(f"remoto {_end(rem['ip'], rem.get('porta'))}")
            cat = f"{_md(a['cat'])}: " if a.get("cat") else ""
            r.append(f"- {_data(a.get('t'))} · [{SEV.get(a.get('sev'), a.get('sev'))}] {cat}{_md(a.get('msg'))}  ")
            r.append(f"  {' · '.join(extra)}")
        if not d["alertas"]:
            r.append("Nenhum alerta guardado.")
        r.append("")
        # O que cada tipo quer dizer (só os que apareceram), pra quem for ler sem conhecer o Vigia.
        cats = snap.get("categorias") or {}
        usados = sorted({a.get("tipo") for a in d["alertas"] if a.get("tipo") in cats})
        if usados:
            r += ["O que cada tipo de alerta quer dizer:", ""]
            r += [f"- **{_md(cats[k][0])}**: {_md(cats[k][1])}" for k in usados]
            r.append("")

    if op["apps"]:
        r += ["## Apps vigiados: o que abriram e com quem conversaram", ""]
        if not d["arvores"]:
            r += ["Nenhum app vigiado.", ""]
        for a in d["arvores"]:
            r.append(f"### {_md(a.get('nome'))}")
            r.append("")
            vivos, fora = a.get("vivos", 0), a.get("derivados_vivos", 0)
            linha = _pl(vivos, "processo aberto", "processos abertos") + " agora"
            if fora:
                linha += f", {fora} {'dele' if fora == 1 else 'deles'} de fora da pasta do app"
            if a.get("fechados"):
                linha += f"; {_pl(a['fechados'], 'já fechou', 'já fecharam')}"
            r.append(linha + "." + (" O app está bloqueado no firewall." if a.get("bloqueado") else ""))
            r.append("")
            if not a.get("raizes"):
                r += ["Não abriu desde que o Vigia ligou (ou fechou há mais de 6 horas).", ""]
                continue
            for prof, n in _nos(a["raizes"]):
                ind = "  " * prof
                quando = f"aberto em {_data(n.get('inicio'), False)}"
                quando += "" if n.get("vivo") else f", fechou em {_data(n.get('fim'), False)}"
                tags = []
                if n.get("derivado"):
                    tags.append("iniciado pelo app")
                if n.get("disfarce"):
                    tags.append(f"fingiu que o pai era {_md(n['disfarce'])}")
                r.append(f"{ind}- **{_md(n.get('nome'))}** (PID {n.get('pid')}) · {quando}"
                         f"{' · ' + ', '.join(tags) if tags else ''}  ")
                if n.get("caminho"):
                    r.append(f"{ind}  {_md(n['caminho'])}")
                rems = n.get("remotos") or []
                for x in rems:
                    host = _host(x.get("host"))
                    r.append(f"{ind}  - conectou em {_end(x.get('ip'), x.get('porta'))}{' (' + host + ')' if host else ''}"
                             f" · primeira vez {_data(x.get('prim'))}, última {_data(x.get('ult'))}")
                if n.get("n_remotos", 0) > len(rems):
                    r.append(f"{ind}  - … e mais {_pl(n['n_remotos'] - len(rems), 'endereço', 'endereços')}")
            r.append("")

    if op["conexoes"] != "nenhuma":
        r += [f"## Conexões abertas no momento ({len(d['conexoes'])}: {QUAIS[op['conexoes']]})", ""]
        if d["conexoes"]:
            r.append("| Programa | PID | Protocolo | Local | Remoto | Site | Estado | Marcação |")
            r.append("|---|---|---|---|---|---|---|---|")
            for c in d["conexoes"]:
                marca = ", ".join(_marcacao(c))
                r.append(f"| {_md(c.get('nome'))} | {c.get('pid')} | {_md(c.get('proto'))} | "
                         f"{_md(_end(c.get('local'), c.get('lporta')))} | {_md(_end(c.get('remoto'), c.get('rporta')))} | "
                         f"{_host(c.get('host'))} | {_md(c.get('estado'))} | {_md(marca)} |")
            caminhos = sorted({c["caminho"] for c in d["conexoes"] if c.get("caminho")})
            if caminhos:
                r += ["", "Caminhos dos programas acima:", ""]
                r += [f"- {_md(p)}" for p in caminhos]
        else:
            r.append("Nenhuma.")
        r.append("")
    return "\n".join(r)


def _marcacao(c):
    flags = c.get("flags") or []
    out = []
    if "vigiado" in flags:
        out.append(f"vigiado ({c.get('vigia')})")
    if "derivado" in flags:
        out.append(f"iniciado por {c.get('vigia')}")
    if "ferramenta" in flags:
        out.append("ferramenta do Windows")
    if c.get("tipo") == "lan":
        out.append("rede local")
    return out


COLUNAS = ["registro", "data_hora", "primeira_vez", "app_vigiado", "programa", "pid", "caminho", "protocolo",
           "local", "remoto", "porta_remota", "site", "estado", "gravidade", "categoria", "detalhe"]


def _csv(d):
    """Uma tabela só, uma linha por registro: alerta, conexão de app vigiado ou conexão do momento.
    Ponto e vírgula e BOM: é o que o Excel em português abre direto, com os acentos certos."""
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";", lineterminator="\r\n")
    w.writerow(COLUNAS)

    def linha(**k):
        w.writerow([_celula(k.get(c, "")) for c in COLUNAS])

    for a in d["alertas"]:
        rem = a.get("remoto") or {}
        cad = " > ".join(_limpo(c.get("nome")) for c in a.get("cadeia") or [])
        linha(registro="alerta", data_hora=_data(a.get("t")), app_vigiado=a.get("vigia") or "", programa=a.get("nome"),
              pid=a.get("pid"), caminho=a.get("caminho") or "", remoto=rem.get("ip") or "",
              porta_remota=rem.get("porta") or "", gravidade=SEV.get(a.get("sev"), a.get("sev")),
              categoria=a.get("cat") or "",
              detalhe=f"{a.get('msg')}{' | cadeia: ' + cad if cad else ''}")
    for a in d["arvores"]:
        for _, n in _nos(a.get("raizes") or []):
            base = dict(app_vigiado=a.get("nome"), programa=n.get("nome"), pid=n.get("pid"), caminho=n.get("caminho") or "")
            fim = "" if n.get("vivo") else f"; fechou em {_data(n.get('fim'))}"
            linha(registro="processo", data_hora=_data(n.get("inicio")), estado="aberto" if n.get("vivo") else "fechado",
                  detalhe=("iniciado pelo app" if n.get("derivado") else "do próprio app") + fim, **base)
            for x in n.get("remotos") or []:
                linha(registro="conexao_do_app", data_hora=_data(x.get("ult")), primeira_vez=_data(x.get("prim")),
                      protocolo="TCP", remoto=x.get("ip"), porta_remota=x.get("porta"), site=_host(x.get("host")),
                      detalhe="iniciado pelo app" if n.get("derivado") else "", **base)
    agora = _data(d["agora"])
    for c in d["conexoes"]:
        linha(registro="conexao_agora", data_hora=agora, app_vigiado=c.get("vigia") or "", programa=c.get("nome"),
              pid=c.get("pid"), caminho=c.get("caminho") or "", protocolo=c.get("proto"),
              local=_end(c.get("local"), c.get("lporta")), remoto=c.get("remoto") or "",
              porta_remota=c.get("rporta") if c.get("remoto") else "", site=_host(c.get("host")),
              estado=c.get("estado") or "", detalhe=", ".join(_marcacao(c)))
    return "\ufeff" + buf.getvalue()
