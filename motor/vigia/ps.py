"""Roda scripts PowerShell e devolve o JSON que eles escrevem.

Os dados de entrada vão pelo stdin (base64 de JSON), nunca colados no texto
do script, então caminhos com aspas ou acentos não quebram nada.

Como o motor roda como administrador, o PowerShell é chamado pelo caminho completo,
sem perfil (-NoProfile) e com um ambiente limpo (util.env_seguro): só carrega módulos
das pastas do Windows, nunca da pasta Documentos do usuário.
"""
import base64
import json
import subprocess

from .util import POWERSHELL, PASTA_WINDOWS, env_seguro

CREATE_NO_WINDOW = 0x08000000


class PSError(RuntimeError):
    pass


_PRELUDE = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$__raw = [Console]::In.ReadToEnd().Trim()
$Data = $null
if ($__raw) { $Data = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($__raw)) | ConvertFrom-Json }
function Out-Json($o) { [Console]::Out.Write((ConvertTo-Json -InputObject $o -Depth 6 -Compress)) }
"""


def _decode(b):
    for enc in ("utf-8", "cp850"):
        try:
            return b.decode(enc)
        except UnicodeDecodeError:
            pass
    return b.decode("utf-8", "replace")


def run(body, data=None, timeout=180, sta=False):
    script = (_PRELUDE + "try {\n" + body + "\n} catch {\n"
              "  [Console]::Out.Write((ConvertTo-Json -Compress -InputObject @{ __erro = $_.Exception.Message }))\n"
              "  exit 1\n}\n")
    enc = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    args = [POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"]
    if sta:
        args.append("-STA")
    args += ["-EncodedCommand", enc]
    payload = b""
    if data is not None:
        payload = base64.b64encode(json.dumps(data, ensure_ascii=False).encode("utf-8"))
    p = subprocess.run(args, input=payload, capture_output=True, timeout=timeout,
                       creationflags=CREATE_NO_WINDOW, env=env_seguro(), cwd=PASTA_WINDOWS)
    out = p.stdout.decode("utf-8", "replace").strip()
    if not out:
        if p.returncode:
            raise PSError(_decode(p.stderr).strip() or f"PowerShell saiu com código {p.returncode}")
        return None
    try:
        val = json.loads(out)
    except json.JSONDecodeError:
        try:
            val = json.loads(out.splitlines()[-1])
        except (json.JSONDecodeError, IndexError):
            raise PSError("Resposta inesperada do PowerShell: " + out[:300])
    if isinstance(val, dict) and "__erro" in val:
        raise PSError(val["__erro"])
    return val


def as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]
