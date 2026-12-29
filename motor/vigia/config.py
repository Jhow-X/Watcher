"""Configuração salva em config.json (apps vigiados e apps adicionados à mão).

A pasta vem de dados.escolher(). O conteúdo é validado ao ler: o arquivo pode ter vindo
de uma pasta que qualquer programa do usuário consegue editar.
"""
import copy
import json
import os
import threading

from .util import caminho_local

PADRAO = {"vigiados": [], "manuais": [], "conexao_desligada": False, "antivirus_auto": True}


def _texto(v, n=200):
    return v.strip()[:n] if isinstance(v, str) and v.strip() else None


def limpar(lido):
    """Só o que tem o formato esperado; caminhos só se forem de um disco deste PC."""
    out = copy.deepcopy(PADRAO)
    if not isinstance(lido, dict):
        return out
    for v in lido.get("vigiados") if isinstance(lido.get("vigiados"), list) else []:
        if not isinstance(v, dict) or not _texto(v.get("id"), 64) or not isinstance(v.get("alvos"), list):
            continue
        alvos = [a for a in (caminho_local(x) for x in v["alvos"][:50]) if a]
        if alvos:
            out["vigiados"].append({"id": _texto(v["id"], 64), "nome": _texto(v.get("nome")) or "app", "alvos": alvos})
    for m in lido.get("manuais") if isinstance(lido.get("manuais"), list) else []:
        c = caminho_local(m.get("caminho")) if isinstance(m, dict) else None
        if c:
            out["manuais"].append({"caminho": c, "nome": _texto(m.get("nome"))})
    out["conexao_desligada"] = lido.get("conexao_desligada") is True
    out["antivirus_auto"] = lido.get("antivirus_auto") is not False
    return out


def _ler(path):
    try:
        with open(path, encoding="utf-8") as f:
            return limpar(json.load(f))
    except (OSError, ValueError):
        return None


class Config:
    def __init__(self, pasta, importar_de=None):
        """pasta: onde gravar (None = só na memória). importar_de: pasta com uma config antiga,
        usada se ainda não houver uma em `pasta`."""
        self.path = os.path.join(pasta, "config.json") if pasta else None
        self.lock = threading.Lock()
        self.data = (_ler(self.path) if self.path else None)
        if self.data is None and importar_de:
            self.data = _ler(os.path.join(importar_de, "config.json"))
            if self.data is not None and self.path:
                self._gravar()
        if self.data is None:
            self.data = copy.deepcopy(PADRAO)

    def get(self, key):
        with self.lock:
            return copy.deepcopy(self.data.get(key, []))

    def set(self, key, value):
        with self.lock:
            self.data[key] = value
            self._gravar()

    def _gravar(self):
        if not self.path:
            return
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.path)
