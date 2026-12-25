"""Vigia — ponto de entrada.

Fluxo normal (duplo clique no Vigia.bat):
  1. este processo (sem admin) escolhe uma porta e um código de uso único;
  2. relança a si mesmo como administrador (pedido do UAC) só pra rodar o servidor;
  3. abre a janela do app no Edge (modo app) SEM admin — o navegador nunca
     roda elevado.

Opções:
  --sem-admin    roda tudo sem pedir admin (só leitura: vê tudo, não bloqueia)
  --sem-janela   não abre o navegador; só imprime o endereço
"""
import argparse
import os
import secrets
import socket
import subprocess
import sys
import hashlib
import threading
import time
import webbrowser
import winreg

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)  # o app roda o Python em modo isolado (-I), que não põe a pasta do script no caminho

from vigia import VERSAO, dados, winapi  # noqa: E402
from vigia.util import PASTA_WINDOWS  # noqa: E402


def hash_hex(codigo):
    """Só o hash do código de pareamento vai na linha de comando do motor elevado: qualquer
    programa consegue ler a linha de comando de outro (e o registro de auditoria do Windows
    a guarda), e com o hash não dá pra parear."""
    return hashlib.sha256(codigo.encode()).hexdigest()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_port(port, timeout):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.3)
    return False


def edge_path():
    for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        try:
            with winreg.OpenKey(hive, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe") as k:
                v = winreg.QueryValueEx(k, "")[0]
                if os.path.isfile(v):
                    return v
        except OSError:
            pass
    return None


def open_window(url, elevated):
    if elevated:
        # Não abre navegador como admin: pede pro Explorer (que roda sem admin) abrir o link.
        subprocess.Popen([os.path.join(PASTA_WINDOWS, "explorer.exe"), url])
        return
    e = edge_path()
    if e:
        subprocess.Popen([e, f"--app={url}", "--window-size=1360,900"])
    else:
        webbrowser.open(url)


def serve(port, code, admin, open_first, can_open, code_hash=None):
    """Roda o servidor. open_first: abre a janela agora. can_open: Enter reabre a janela
    (senão só imprime o endereço)."""
    from vigia.server import make_server

    pasta, importar = dados.escolher(admin, os.path.join(BASE, "dados"))
    srv, sessions, state = make_server(port, admin, first_code=code, pasta=pasta, importar_de=importar,
                                       first_hash=code_hash)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    winapi.ao_fechar_console(state.encerrar)  # fecha a sessão de eventos do Windows junto
    winapi.titulo_console(f"Vigia {VERSAO} - servidor {'(admin)' if admin else '(modo leitura)'}")
    print(f"\n  Vigia {VERSAO} rodando em http://127.0.0.1:{port}", flush=True)
    print("  " + ("Administrador: sim (pode bloquear)" if admin else "Modo leitura: sem admin, não bloqueia nada"))
    print("\n  - Feche esta janela (ou use 'Encerrar' no app) pra parar o Vigia.")
    print("  - Aperte Enter aqui pra abrir a janela do app de novo.\n", flush=True)
    if open_first:
        open_window(f"http://127.0.0.1:{port}/#p={code}", elevated=admin)
    elif not can_open:
        print(f"  Abra: http://127.0.0.1:{port}/#p={code}\n", flush=True)
    while True:
        try:
            input()
        except (EOFError, KeyboardInterrupt):
            while True:
                time.sleep(3600)
        url = f"http://127.0.0.1:{port}/#p={sessions.new_code()}"
        if can_open:
            open_window(url, elevated=admin)
        else:
            print(f"  Abra: {url}", flush=True)


def serve_app(port, code_hash, parent_pid, pasta_usuario):
    """Modo usado pelo app de Windows (Electron): sem console, sem abrir navegador.
    Sai sozinho quando o processo do app (parent_pid) termina."""
    from vigia.server import make_server

    admin = winapi.is_admin()
    pasta, importar = dados.escolher(admin, pasta_usuario or None)
    if pasta:
        if not admin:
            os.makedirs(pasta, exist_ok=True)
        log = open(os.path.join(pasta, "motor.log"), "a", encoding="utf-8", buffering=1)
        sys.stdout = sys.stderr = log
    else:
        sys.stdout = sys.stderr = open(os.devnull, "w")
    print(f"--- {time.strftime('%Y-%m-%d %H:%M:%S')} Vigia {VERSAO} porta {port} admin={admin}")
    if dados.erro:
        print("dados:", dados.erro)
    srv, _sessions, state = make_server(port, admin, first_hash=code_hash, pasta=pasta, importar_de=importar,
                                       modo_app=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    if parent_pid:
        winapi.wait_process(parent_pid)  # bloqueia até o app fechar
        state.encerrar()  # fecha a sessão de eventos do Windows e grava o histórico da conexão
        os._exit(0)
    while True:
        time.sleep(3600)


def main():
    ap = argparse.ArgumentParser(description="Vigia — firewall de apps")
    ap.add_argument("--sem-admin", action="store_true", help="roda sem pedir admin (só leitura)")
    ap.add_argument("--sem-janela", action="store_true", help="não abre o navegador")
    ap.add_argument("--servidor", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--app", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--pai", type=int, default=0, help=argparse.SUPPRESS)
    ap.add_argument("--dados", default="", help=argparse.SUPPRESS)
    ap.add_argument("--porta", type=int, default=0, help=argparse.SUPPRESS)
    ap.add_argument("--codigo-hash", default="", help=argparse.SUPPRESS)
    a = ap.parse_args()
    admin = winapi.is_admin()

    if a.app:  # lançado pelo app de Windows (Electron)
        serve_app(a.porta, a.codigo_hash, a.pai, a.dados)
        return

    if a.servidor:  # processo elevado lançado pelo passo 2 — a janela é aberta pelo lançador
        serve(a.porta, None, admin, open_first=False, can_open=True, code_hash=a.codigo_hash)
        return

    port = a.porta or free_port()
    code = secrets.token_urlsafe(24)

    if admin or a.sem_admin:
        serve(port, code, admin, open_first=not a.sem_janela, can_open=not a.sem_janela)
        return

    print("Pedindo permissão de administrador (precisa pra mexer no firewall)...")
    params = f'-I "{os.path.abspath(__file__)}" --servidor --porta {port} --codigo-hash {hash_hex(code)}'
    if not winapi.run_as_admin(sys.executable, params, BASE):
        print("Permissão negada. Abrindo em modo leitura (dá pra ver tudo, mas não bloquear).")
        serve(port, code, False, open_first=not a.sem_janela, can_open=not a.sem_janela)
        return
    if not wait_port(port, 60):
        print("O servidor do Vigia não respondeu. Veja a outra janela pra ver o erro.")
        input("Enter pra sair...")
        return
    if a.sem_janela:
        print(f"Abra: http://127.0.0.1:{port}/#p={code}")
    else:
        open_window(f"http://127.0.0.1:{port}/#p={code}", elevated=False)


if __name__ == "__main__":
    main()
