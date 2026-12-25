"""Onde o motor guarda config.json e motor.log.

Como administrador, o motor NUNCA escreve numa pasta que o usuário comum controla
(como %APPDATA%): um programa qualquer poderia trocar essa pasta por uma junção
(atalho de pasta) apontando pra uma pasta do sistema e fazer o motor, que é admin,
criar ou sobrescrever arquivos lá.

Então o motor elevado usa C:\\ProgramData\\Vigia, criada com permissão de escrita só
pra administradores e o SYSTEM (os outros só leem). Se a pasta já existir e não for de
um administrador (alguém criou antes, ou é uma junção), ela é tirada do caminho e
criada de novo. Sem admin (modo leitura), o motor usa a pasta do usuário, já que aí ele
não tem nenhum poder a mais que o próprio usuário.
"""
import ctypes
import os
import time
from ctypes import wintypes

from .util import PROGRAM_DATA

PASTA_ADMIN = os.path.join(PROGRAM_DATA, "Vigia")
NOSSOS = ("config.json", "config.json.tmp", "motor.log", "manutencao.json", "manutencao.json.tmp",
          "conexao.json", "conexao.json.tmp", "conexao.log", "avisos.json", "avisos.json.tmp", "privado")
# Na subpasta "privado" fica o que só diz respeito a você (nomes das suas pastas na análise de
# disco, quando cada app usou a câmera ou o microfone): nem leitura pros outros usuários do PC.
NOSSOS_PRIVADO = ("analise.json", "analise.json.tmp", "privacidade.json", "privacidade.json.tmp")

# Dono: Administradores. SYSTEM e Administradores: controle total. Usuários: só leitura.
# "P" = não herda as permissões da pasta-mãe (C:\ProgramData deixa usuários criarem arquivos).
SDDL = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
SDDL_PRIVADO = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
DONOS_OK = {"S-1-5-18", "S-1-5-32-544"}  # SYSTEM, Administradores

ATTR_DIRETORIO = 0x10
ATTR_REPARSE = 0x400  # junção, link simbólico...
INVALIDO = 0xFFFFFFFF
SE_FILE_OBJECT = 1
OWNER_INFO = 0x1
DACL_INFO = 0x4
PROTECTED_DACL_INFO = 0x80000000

_adv = ctypes.WinDLL("advapi32", use_last_error=True)
_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_PV = ctypes.POINTER(ctypes.c_void_p)


class _SA(ctypes.Structure):
    _fields_ = [("nLength", wintypes.DWORD), ("lpSecurityDescriptor", ctypes.c_void_p),
                ("bInheritHandle", wintypes.BOOL)]


_adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, _PV, ctypes.POINTER(wintypes.ULONG)]
_adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
_adv.GetNamedSecurityInfoW.argtypes = [wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD, _PV, _PV, _PV, _PV, _PV]
_adv.GetNamedSecurityInfoW.restype = wintypes.DWORD
_adv.SetNamedSecurityInfoW.argtypes = [wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD,
                                       ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
_adv.SetNamedSecurityInfoW.restype = wintypes.DWORD
_adv.GetSecurityDescriptorDacl.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL), _PV,
                                           ctypes.POINTER(wintypes.BOOL)]
_adv.GetSecurityDescriptorDacl.restype = wintypes.BOOL
_adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, _PV]
_adv.ConvertSidToStringSidW.restype = wintypes.BOOL
_k32.CreateDirectoryW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(_SA)]
_k32.CreateDirectoryW.restype = wintypes.BOOL
_k32.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
_k32.GetFileAttributesW.restype = wintypes.DWORD
_k32.MoveFileExW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
_k32.MoveFileExW.restype = wintypes.BOOL
_k32.LocalFree.argtypes = [ctypes.c_void_p]
_k32.LocalFree.restype = ctypes.c_void_p

erro = None  # por que a pasta protegida não pôde ser usada (aparece no status)


def _falha(onde):
    return ctypes.WinError(ctypes.get_last_error(), onde)


def _descritor(sddl=SDDL):
    sd = ctypes.c_void_p()
    if not _adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(sd), None):
        raise _falha("ConvertStringSecurityDescriptor")
    return sd


def _atributos(caminho):
    a = _k32.GetFileAttributesW(caminho)
    return None if a == INVALIDO else a


def _dono(caminho):
    dono, sd = ctypes.c_void_p(), ctypes.c_void_p()
    e = _adv.GetNamedSecurityInfoW(caminho, SE_FILE_OBJECT, OWNER_INFO, ctypes.byref(dono), None, None, None,
                                   ctypes.byref(sd))
    if e:
        raise OSError(e, "GetNamedSecurityInfo", caminho)
    try:
        txt = ctypes.c_void_p()
        if not _adv.ConvertSidToStringSidW(dono, ctypes.byref(txt)):
            raise _falha("ConvertSidToStringSid")
        try:
            return ctypes.wstring_at(txt.value)
        finally:
            _k32.LocalFree(txt)
    finally:
        _k32.LocalFree(sd)


def _de_admin(caminho, diretorio):
    """É uma pasta (ou arquivo) de verdade, não um atalho, e o dono é um administrador?"""
    a = _atributos(caminho)
    if a is None or a & ATTR_REPARSE or bool(a & ATTR_DIRETORIO) != diretorio:
        return False
    return _dono(caminho) in DONOS_OK


def _aplicar_permissao(caminho, sddl=SDDL):
    sd = _descritor(sddl)
    try:
        tem, dacl, padrao = wintypes.BOOL(), ctypes.c_void_p(), wintypes.BOOL()
        if not _adv.GetSecurityDescriptorDacl(sd, ctypes.byref(tem), ctypes.byref(dacl), ctypes.byref(padrao)):
            raise _falha("GetSecurityDescriptorDacl")
        e = _adv.SetNamedSecurityInfoW(caminho, SE_FILE_OBJECT, DACL_INFO | PROTECTED_DACL_INFO, None, None, dacl, None)
        if e:
            raise OSError(e, "SetNamedSecurityInfo", caminho)
    finally:
        _k32.LocalFree(sd)


def _tirar_do_caminho(caminho):
    destino = f"{caminho}.suspeito-{int(time.time())}"
    if not _k32.MoveFileExW(caminho, destino, 0):
        raise _falha("MoveFileEx")


def pasta_admin():
    """Cria (ou confere) C:\\ProgramData\\Vigia protegida e devolve o caminho. OSError se não der."""
    return _pasta_protegida(PASTA_ADMIN, SDDL, NOSSOS)


def pasta_privada(pasta):
    """Subpasta só de administradores (os outros usuários nem leem). Sem admin, a própria pasta
    do usuário. None se não der (aí o motor guarda só na memória)."""
    if not pasta:
        return None
    if os.path.normcase(os.path.normpath(pasta)) != os.path.normcase(PASTA_ADMIN):
        return pasta
    try:
        return _pasta_protegida(os.path.join(PASTA_ADMIN, "privado"), SDDL_PRIVADO, NOSSOS_PRIVADO)
    except OSError:
        return None


def _pasta_protegida(c, sddl, nossos):
    if _atributos(c) is not None and not _de_admin(c, diretorio=True):
        _tirar_do_caminho(c)  # criada por outro usuário/programa, ou é uma junção: não confia
    if _atributos(c) is None:
        sd = _descritor(sddl)
        try:
            sa = _SA(ctypes.sizeof(_SA), sd, False)
            if not _k32.CreateDirectoryW(c, ctypes.byref(sa)):
                raise _falha("CreateDirectory")
        finally:
            _k32.LocalFree(sd)
    if not _de_admin(c, diretorio=True):
        raise OSError(f"a pasta {c} não é segura")
    _aplicar_permissao(c, sddl)  # garante a permissão mesmo numa pasta que já existia
    # Nossos arquivos lá dentro precisam ser de um administrador (nada de atalho ou arquivo plantado).
    for nome in nossos:
        f = os.path.join(c, nome)
        if _atributos(f) is not None and not _de_admin(f, diretorio=nome == "privado"):
            _tirar_do_caminho(f)
    return c


def escolher(admin, pasta_usuario):
    """(pasta onde o motor grava, pasta de onde importar uma configuração já existente)."""
    global erro
    if admin:
        try:
            return pasta_admin(), pasta_usuario
        except OSError as e:
            erro = f"não deu pra usar {PASTA_ADMIN} ({e}); as mudanças valem só até fechar o Vigia"
            return None, pasta_usuario
    return pasta_usuario, PASTA_ADMIN
