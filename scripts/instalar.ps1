# Instala o Vigia em C:\Program Files\Vigia e cria atalhos no Menu Iniciar e na Área de Trabalho.
# Uso:  instalar.bat              (instala ou atualiza)
#       instalar.bat -Desinstalar (remove o app; as regras de bloqueio continuam no firewall)
#
# Por que Program Files: o motor do Vigia roda como administrador. Numa pasta do usuário
# (como %LOCALAPPDATA%), qualquer programa aberto por você conseguiria trocar um arquivo
# do Vigia e ganhar administrador na próxima vez que ele abrisse. Em Program Files só
# administradores alteram os arquivos. Por isso a cópia pede permissão (UAC) uma vez;
# o resto (atalhos, abrir o app) roda sem admin.
param([switch]$Desinstalar)
$ErrorActionPreference = 'Stop'

$sistema = [Environment]::GetFolderPath('System')          # C:\Windows\System32
$windows = [Environment]::GetFolderPath('Windows')
$origem  = Join-Path (Split-Path $PSScriptRoot) 'dist\Vigia-win32-x64'
$destino = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Vigia'
$antigo  = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Programs\Vigia'  # até a versão 0.3.0
$atalhos = @(
  (Join-Path ([Environment]::GetFolderPath('Programs')) 'Vigia.lnk'),
  (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Vigia.lnk')
)

# Roda um programa do Windows como administrador (pede o UAC) e espera terminar.
function Invoke-ComoAdmin([string]$exe, [string[]]$argumentos) {
  try {
    $p = Start-Process -FilePath (Join-Path $sistema $exe) -ArgumentList $argumentos -Verb RunAs -Wait -PassThru -WindowStyle Hidden
  } catch {
    throw 'Cancelado: o Windows não deu a permissão de administrador. Nada foi alterado em Program Files.'
  }
  return $p.ExitCode
}

# Fecha o Vigia, se estiver aberto (o motor dele sai junto). Primeiro junta a lista e depois fecha:
# fechar o processo principal derruba os outros no meio do caminho, e o caminho deles some.
$abertos = @(Get-Process Vigia -ErrorAction SilentlyContinue | Where-Object {
  $caminho = $null
  try { $caminho = $_.Path } catch { }
  $caminho -and (@($destino, $antigo) | Where-Object { $caminho.StartsWith($_ + '\', [StringComparison]::OrdinalIgnoreCase) })
})
$abertos | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2  # dá tempo do motor perceber e sair

if ($Desinstalar) {
  if (Test-Path $destino) {
    Write-Host 'Removendo o Vigia de Program Files (vai pedir permissão de administrador)...'
    Invoke-ComoAdmin 'cmd.exe' @('/d', '/c', 'rmdir', '/s', '/q', "`"$destino`"") | Out-Null
  }
  if (Test-Path $antigo) { Remove-Item $antigo -Recurse -Force }
  foreach ($l in $atalhos) { if (Test-Path $l) { Remove-Item $l -Force } }
  Write-Host 'Vigia removido.'
  Write-Host 'As regras de bloqueio continuam no Firewall do Windows (grupo "Vigia").'
  Write-Host 'Pra apagar: abra o Firewall do Windows com Segurança Avançada e remova o grupo Vigia,'
  Write-Host 'ou, antes de desinstalar, use Regras > Remover todas no próprio Vigia.'
  Write-Host 'A lista de apps vigiados fica em C:\ProgramData\Vigia (pode apagar à vontade).'
  exit 0
}

if (-not (Test-Path (Join-Path $origem 'Vigia.exe'))) {
  throw "Não achei $origem\Vigia.exe. Gere o app antes: na pasta app, rode 'npm install' e 'npm run build'."
}
if (-not (Test-Path (Join-Path $origem 'resources\backend\python\pythonw.exe'))) {
  throw "O app gerado não tem o Python embutido. Gere de novo com 'npm run build' na pasta app."
}

Write-Host "Copiando o Vigia para $destino (vai pedir permissão de administrador)..."
# /MIR: deixa a pasta igual à do build (apaga sobras de versões antigas). /XJ: não segue atalhos de pasta.
$codigo = Invoke-ComoAdmin 'Robocopy.exe' @("`"$origem`"", "`"$destino`"", '/MIR', '/XJ', '/R:10', '/W:1', '/NP', '/NFL', '/NDL')
if ($codigo -ge 8) { throw "A cópia falhou (código do Robocopy: $codigo)." }

# Versões antigas ficavam numa pasta do usuário: tira de lá.
if (Test-Path $antigo) {
  try { Remove-Item $antigo -Recurse -Force } catch { Write-Host "Não deu pra apagar a versão antiga em $antigo (apague à mão)." }
}

$exe = Join-Path $destino 'Vigia.exe'
$sh = New-Object -ComObject WScript.Shell
foreach ($l in $atalhos) {
  $s = $sh.CreateShortcut($l)
  $s.TargetPath = $exe
  $s.WorkingDirectory = $destino
  $s.IconLocation = $exe + ',0'
  $s.Description = 'Vigia - firewall de apps'
  $s.Save()
}

Write-Host "Vigia instalado em $destino"
Write-Host 'Atalhos criados no Menu Iniciar e na Área de Trabalho.'
# Abre pelo Explorer: assim o app abre sem admin mesmo se este script estiver rodando como admin.
Start-Process (Join-Path $windows 'explorer.exe') -ArgumentList "`"$exe`""
