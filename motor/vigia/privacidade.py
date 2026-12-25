"""Quem usou a câmera, o microfone, a localização e a captura de tela, e quando.

O Windows anota no registro, pra cada app, o início e o fim do último uso de cada um desses
recursos (é daí que vem o ícone de "microfone em uso" na barra de tarefas). Só guarda a última
vez. O Vigia lê isso e vai juntando um histórico (30 dias), sem perguntar de tempos em tempos:
ele pede pro Windows avisar quando o registro muda (RegNotifyChangeKeyValue), então parado não
gasta nada.

O histórico fica na pasta protegida do motor ("privado"), que os outros usuários do PC não leem.
"""
import ctypes
import json
import os
import re
import threading
import time
import winreg
from ctypes import wintypes

from . import winapi
from .util import texto_curto

RECURSOS = (
    ("webcam", "Câmera"),
    ("microphone", "Microfone"),
    ("location", "Localização"),
    ("graphicsCaptureProgrammatic", "Captura de tela"),
    ("graphicsCaptureWithoutBorder", "Captura de tela"),
)
CHAVE = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
DIAS = 30
MAX_SESSOES = 4000

# Apps da Loja: nome do pacote -> nome que a pessoa conhece
PACOTES = {
    "microsoft.windowscamera": "Câmera do Windows", "microsoft.windowssoundrecorder": "Gravador de Som",
    "microsoft.xboxgamingoverlay": "Xbox Game Bar", "microsoft.gamingapp": "Xbox", "msteams": "Microsoft Teams",
    "microsoftteams": "Microsoft Teams", "microsoft.skypeapp": "Skype", "5319275a.whatsappdesktop": "WhatsApp",
    "microsoft.windowsmaps": "Mapas", "microsoft.bingweather": "Clima", "microsoft.windows.photos": "Fotos",
    "microsoft.screensketch": "Ferramenta de Captura", "microsoft.windowsalarms": "Relógio",
    "microsoft.windows.cortana": "Cortana", "microsoft.copilot": "Copilot", "microsoftwindows.client.webexperience": "Widgets",
    "spotifyab.spotifymusic": "Spotify", "microsoft.windowsterminal": "Terminal", "microsoft.zunevideo": "Filmes e TV",
}

_adv = ctypes.WinDLL("advapi32", use_last_error=True)
_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_adv.RegNotifyChangeKeyValue.argtypes = [wintypes.HANDLE, wintypes.BOOL, wintypes.DWORD, wintypes.HANDLE, wintypes.BOOL]
_adv.RegNotifyChangeKeyValue.restype = wintypes.LONG
_k32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
_k32.CreateEventW.restype = wintypes.HANDLE
_k32.WaitForMultipleObjects.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE), wintypes.BOOL, wintypes.DWORD]
_k32.WaitForMultipleObjects.restype = wintypes.DWORD
_k32.CloseHandle.argtypes = [wintypes.HANDLE]
REG_NOTIFY_CHANGE_NAME = 0x1
REG_NOTIFY_CHANGE_LAST_SET = 0x4


def _ft(v):
    """FILETIME (QWORD do registro) -> segundos Unix, ou 0."""
    if not isinstance(v, int) or v <= 0:
        return 0
    return winapi.filetime_to_unix(v)


def _nome_app(chave, sem_pacote):
    """'C:#Program Files#Discord#Discord.exe' -> ('Discord', 'C:\\Program Files\\Discord\\Discord.exe')."""
    if sem_pacote:
        caminho = chave.replace("#", "\\")
        base = os.path.basename(caminho)
        nome = re.sub(r"\.exe$", "", base, flags=re.I)
        return texto_curto(nome, 60) or "?", texto_curto(caminho, 260)
    pacote = chave.split("_")[0]
    nome = PACOTES.get(pacote.lower())
    if not nome:
        nome = pacote.split(".")[-1] if "." in pacote else pacote
        nome = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", nome)
    return texto_curto(nome, 60) or "?", ""


def ler_registro(sid):
    """{(recurso, chave_do_app, sistema): {inicio, fim, nome, caminho}} lido agora."""
    out = {}
    raizes = []
    if sid:
        raizes.append((winreg.HKEY_USERS, sid + "\\" + CHAVE, False))
    raizes.append((winreg.HKEY_LOCAL_MACHINE, "SOFTWARE\\" + CHAVE[len("Software\\"):], True))
    for hive, base, sistema in raizes:
        for rec, _rotulo in RECURSOS:
            for sub, sem_pacote in (("", False), ("NonPackaged", True)):
                caminho = base + "\\" + rec + ("\\" + sub if sub else "")
                try:
                    k = winreg.OpenKey(hive, caminho)
                except OSError:
                    continue
                with k:
                    i = 0
                    while True:
                        try:
                            nome = winreg.EnumKey(k, i)
                        except OSError:
                            break
                        i += 1
                        if nome == "NonPackaged":
                            continue
                        try:
                            with winreg.OpenKey(k, nome) as a:
                                ini = _ft(_valor(a, "LastUsedTimeStart"))
                                fim = _ft(_valor(a, "LastUsedTimeStop"))
                        except OSError:
                            continue
                        if not ini:
                            continue
                        app, exe = _nome_app(nome, sem_pacote)
                        out[(rec, nome.lower(), sistema)] = {"inicio": ini, "fim": fim, "nome": app, "caminho": exe}
    return out


def _ligado_desde():
    _k32.GetTickCount64.restype = ctypes.c_ulonglong
    return time.time() - _k32.GetTickCount64() / 1000


def _usando(v, boot):
    """Em uso agora: começou depois de o PC ligar e ainda não terminou. (Se o PC desligou no meio,
    o Windows deixa o "fim" em branco pra sempre.)"""
    return v["fim"] < v["inicio"] and v["inicio"] >= boot - 60


def _valor(k, nome):
    try:
        return winreg.QueryValueEx(k, nome)[0]
    except OSError:
        return None


class Privacidade:
    def __init__(self, pasta):
        self.path = os.path.join(pasta, "privacidade.json") if pasta else None
        self.lock = threading.Lock()
        self.sid = winapi.sid_usuario()
        self.atual = {}
        self.sessoes = []          # {rec, app, nome, caminho, sistema, inicio, fim}
        self.desde = time.time()   # desde quando o Vigia acompanha
        self._parar = threading.Event()
        self._ler()

    # -------------------------------------------- arquivo
    def _ler(self):
        if not self.path:
            return
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
        except (OSError, ValueError):
            return
        if not isinstance(d, dict):
            return
        lim = time.time() - DIAS * 86400
        if isinstance(d.get("desde"), (int, float)):
            self.desde = d["desde"]
        for s in d.get("sessoes") or []:
            if (isinstance(s, dict) and isinstance(s.get("inicio"), (int, float)) and s["inicio"] >= lim
                    and isinstance(s.get("rec"), str) and isinstance(s.get("app"), str)):
                self.sessoes.append({"rec": s["rec"], "app": s["app"], "nome": str(s.get("nome") or "?")[:60],
                                     "caminho": str(s.get("caminho") or "")[:260], "sistema": bool(s.get("sistema")),
                                     "inicio": s["inicio"],
                                     "fim": s["fim"] if isinstance(s.get("fim"), (int, float)) else None})

    def _gravar(self):
        if not self.path:
            return
        with self.lock:
            d = json.dumps({"desde": self.desde, "sessoes": self.sessoes[-MAX_SESSOES:]}, ensure_ascii=False,
                           separators=(",", ":"))
        try:
            with open(self.path + ".tmp", "w", encoding="utf-8") as f:
                f.write(d)
            os.replace(self.path + ".tmp", self.path)
        except OSError:
            pass

    # -------------------------------------------- acompanhamento
    def iniciar(self):
        threading.Thread(target=self._rodar, name="privacidade", daemon=True).start()

    def parar(self):
        self._parar.set()

    def _juntar(self, novo):
        """Compara com a última leitura e anota sessões novas ou terminadas."""
        mudou = False
        with self.lock:
            for k, v in novo.items():
                rec, app, sistema = k
                velho = self.atual.get(k)
                if velho and velho["inicio"] == v["inicio"] and velho["fim"] == v["fim"]:
                    continue
                fim = v["fim"] if v["fim"] >= v["inicio"] else None
                s = next((s for s in reversed(self.sessoes) if s["rec"] == rec and s["app"] == app
                          and s["sistema"] == sistema and s["inicio"] == v["inicio"]), None)
                if s:
                    if s["fim"] != fim:
                        s["fim"] = fim
                        mudou = True
                    continue
                # Um app que abre e fecha o microfone toda hora vira uma sessão só (intervalo < 1 min).
                ant = next((s for s in reversed(self.sessoes) if s["rec"] == rec and s["app"] == app
                            and s["sistema"] == sistema), None)
                if ant and ant["fim"] and 0 <= v["inicio"] - ant["fim"] < 60:
                    ant["fim"] = fim
                else:
                    self.sessoes.append({"rec": rec, "app": app, "nome": v["nome"], "caminho": v["caminho"],
                                         "sistema": sistema, "inicio": v["inicio"], "fim": fim})
                mudou = True
            self.atual = novo
            if mudou:
                lim = time.time() - DIAS * 86400
                self.sessoes = [s for s in self.sessoes if s["inicio"] >= lim][-MAX_SESSOES:]
                self.sessoes.sort(key=lambda s: s["inicio"])
        return mudou

    def _rodar(self):
        self._juntar(ler_registro(self.sid))
        self._gravar()
        chaves = []
        for hive, sub in ((winreg.HKEY_USERS, (self.sid + "\\" + CHAVE) if self.sid else None),
                          (winreg.HKEY_LOCAL_MACHINE, "SOFTWARE\\" + CHAVE[len("Software\\"):])):
            if not sub:
                continue
            try:
                chaves.append(winreg.OpenKey(hive, sub, 0, winreg.KEY_NOTIFY | winreg.KEY_READ))
            except OSError:
                pass
        eventos = [_k32.CreateEventW(None, False, False, None) for _ in chaves]
        gravado = time.time()
        pendente = False
        try:
            while not self._parar.is_set():
                for k, ev in zip(chaves, eventos):
                    _adv.RegNotifyChangeKeyValue(k.handle, True, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET,
                                                 ev, True)
                if eventos:
                    arr = (wintypes.HANDLE * len(eventos))(*eventos)
                    r = _k32.WaitForMultipleObjects(len(eventos), arr, False, 60000)
                else:
                    r = 0x102
                    self._parar.wait(60)
                if r != 0x102:  # mudou algo (0x102 = tempo esgotado)
                    self._parar.wait(0.5)  # junta várias mudanças seguidas numa leitura só
                    if self._juntar(ler_registro(self.sid)):
                        pendente = True
                if pendente and time.time() - gravado > 120:
                    self._gravar()
                    gravado, pendente = time.time(), False
        finally:
            for ev in eventos:
                _k32.CloseHandle(ev)
            for k in chaves:
                k.Close()
            if pendente:
                self._gravar()

    # -------------------------------------------- tela
    def ver(self):
        agora = time.time()
        boot = _ligado_desde()
        with self.lock:
            atual = dict(self.atual)
            sessoes = [dict(s) for s in self.sessoes]
        rotulos = {}
        for rec, rot in RECURSOS:
            rotulos.setdefault(rot, []).append(rec)
        out = []
        for rot, recs in rotulos.items():
            apps = {}
            # Um app atualizado muda de pasta (o Discord cria uma por versão): junta pelo nome.
            for (rec, app, sistema), v in atual.items():
                if rec not in recs:
                    continue
                a = apps.setdefault((v["nome"].lower(), sistema), {
                    "app": app, "nome": v["nome"], "caminho": v["caminho"], "sistema": sistema, "ultimo": 0,
                    "fim": None, "em_uso": False, "vezes_7d": 0, "tempo_7d": 0})
                a["em_uso"] = a["em_uso"] or _usando(v, boot)
                if v["inicio"] >= a["ultimo"]:
                    a.update(app=app, caminho=v["caminho"], ultimo=v["inicio"],
                             fim=v["fim"] if v["fim"] >= v["inicio"] else None)
            for s in sessoes:
                if s["rec"] not in recs or s["inicio"] < agora - 7 * 86400:
                    continue
                a = apps.get((s["nome"].lower(), s["sistema"]))
                if a:
                    a["vezes_7d"] += 1
                    fim = s["fim"] or (agora if a["em_uso"] and s["inicio"] == a["ultimo"] else s["inicio"])
                    a["tempo_7d"] += max(0, fim - s["inicio"])
            lista = sorted(apps.values(), key=lambda a: (not a["em_uso"], -a["ultimo"]))
            hist = sorted((s for s in sessoes if s["rec"] in recs), key=lambda s: -s["inicio"])[:200]
            out.append({"id": recs[0], "nome": rot, "em_uso": [a["nome"] for a in lista if a["em_uso"]],
                        "apps": lista, "historico": hist})
        return {"recursos": out, "desde": self.desde, "gerado": agora}

    def em_uso(self):
        with self.lock:
            atual = dict(self.atual)
        rot = dict(RECURSOS)
        usados = {}
        boot = _ligado_desde()
        for (rec, _app, _s), v in atual.items():
            if _usando(v, boot):
                usados.setdefault(rot[rec], []).append(v["nome"])
        return usados
