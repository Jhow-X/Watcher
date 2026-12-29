; Instalador do Vigia (Inno Setup 6): um Vigia-Setup-x.y.z.exe que qualquer pessoa instala com
; dois cliques. Gere com "npm run instalador" na pasta app (depois do "npm run build").
;
; Segurança: o motor do Vigia roda como administrador, então os arquivos têm que ficar onde só
; administradores alteram. Por isso o instalador pede admin e instala sempre em Program Files
; (sem a tela de escolher pasta: numa pasta do usuário, qualquer programa poderia trocar um
; arquivo do Vigia e virar administrador).

#ifndef Versao
  #define Versao "0.0.0"
#endif
#define Origem "..\dist\Vigia-win32-x64"
#define AUMID "Vigia.FirewallDeApps"

[Setup]
AppId={{99794815-F1B4-42A0-BEC3-1C57EF70534E}
AppName=Vigia
AppVersion={#Versao}
AppVerName=Vigia {#Versao}
AppPublisher=Projeto Vigia
AppPublisherURL=https://github.com/Jhow-X/Watcher
AppSupportURL=https://github.com/Jhow-X/Watcher/issues
AppUpdatesURL=https://github.com/Jhow-X/Watcher/releases
AppComments=Firewall de apps e central do PC para Windows
DefaultDirName={autopf}\Vigia
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableReadyPage=yes
DisableWelcomePage=no
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=..\dist
OutputBaseFilename=Vigia-Setup-{#Versao}
SetupIconFile=..\app\assets\icon.ico
UninstallDisplayIcon={app}\Vigia.exe
UninstallDisplayName=Vigia
WizardStyle=modern
Compression=lzma2/ultra64
SolidCompression=yes
LZMAUseSeparateProcess=yes
CloseApplications=no
RestartApplications=no
SetupLogging=yes
ShowLanguageDialog=no
UsedUserAreasWarning=no
VersionInfoVersion={#Versao}
VersionInfoProductName=Vigia
VersionInfoDescription=Instalador do Vigia
VersionInfoCopyright=Apache License 2.0

[Languages]
Name: "ptbr"; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl"

[Messages]
ptbr.WelcomeLabel2=Isto vai instalar o [name/ver] no seu computador.%n%nO Vigia mostra quem cada programa abre e com quem conversa na internet, bloqueia a internet dos apps que você escolher e junta num lugar só os logs, os discos, os drivers e a saúde do PC.%n%nQuando o Vigia abrir, o Windows vai pedir permissão de administrador: é o que deixa ele mexer no firewall.

[Tasks]
Name: "atalho"; Description: "Criar um atalho na Área de Trabalho"; GroupDescription: "Atalhos:"

[InstallDelete]
; Igual ao "espelhar" do instalar.ps1: tira sobras de versões antigas (cache do Python, arquivos que saíram).
Type: filesandordirs; Name: "{app}\resources"
Type: filesandordirs; Name: "{app}\locales"
; Atalhos que o instalar.ps1 criava só pro seu usuário (agora o instalador cria pra todos).
Type: files; Name: "{userprograms}\Vigia.lnk"
Type: files; Name: "{userdesktop}\Vigia.lnk"

[Files]
Source: "{#Origem}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\Vigia"; Filename: "{app}\Vigia.exe"; WorkingDir: "{app}"; Comment: "Vigia - firewall de apps"; AppUserModelID: "{#AUMID}"
Name: "{autodesktop}\Vigia"; Filename: "{app}\Vigia.exe"; WorkingDir: "{app}"; Comment: "Vigia - firewall de apps"; AppUserModelID: "{#AUMID}"; Tasks: atalho

[Run]
; runasoriginaluser: a janela do Vigia abre sem admin (só o motor pede, pelo pedido normal do Windows).
Filename: "{app}\Vigia.exe"; Description: "Abrir o Vigia agora"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallDelete]
; O motor cria o cache do Python (__pycache__) quando roda.
Type: filesandordirs; Name: "{app}\resources"
; O Electron cria um atalho só do usuário no Menu Iniciar ao mostrar a primeira notificação.
Type: files; Name: "{userprograms}\Vigia.lnk"

[Code]
function PowerShell(const Comando: String): Integer;
var
  Codigo: Integer;
begin
  if not Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
              '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' + Comando + '"',
              '', SW_HIDE, ewWaitUntilTerminated, Codigo) then
    Codigo := -1;
  Result := Codigo;
end;

{ Fecha o Vigia (janela e motor) que estiver rodando desta pasta. Primeiro a janela: o motor
  percebe e sai sozinho, gravando o histórico. O que sobrar depois de 3 s é encerrado. }
procedure FecharVigia();
var
  Pasta: String;
begin
  Pasta := ExpandConstant('{app}') + '\';
  StringChangeEx(Pasta, '''', '''''', True);
  PowerShell('$p = ''' + Pasta + '''; ' +
    'function Sob($x) { try { $c = $x.Path; [bool]($c -and $c.StartsWith($p, [StringComparison]::OrdinalIgnoreCase)) } catch { $false } }; ' +
    '$j = @(Get-Process Vigia -ErrorAction SilentlyContinue | Where-Object { Sob $_ }); ' +
    'if ($j.Count) { $j | Stop-Process -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 3 }; ' +
    'Get-Process -ErrorAction SilentlyContinue | Where-Object { Sob $_ } | Stop-Process -Force -ErrorAction SilentlyContinue');
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  FecharVigia();
  Result := '';
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    FecharVigia();
    { Sem perguntar (desinstalação silenciosa), os bloqueios e os dados ficam. }
    if not UninstallSilent() then
    begin
      if MsgBox('Remover também os bloqueios que o Vigia criou no Firewall do Windows?' + #13#10#13#10 +
                'Se não remover, os programas que você bloqueou continuam sem internet mesmo sem o Vigia.',
                mbConfirmation, MB_YESNO or MB_DEFBUTTON1) = IDYES then
        PowerShell('Get-NetFirewallRule -Group ''Vigia'' -ErrorAction SilentlyContinue | Remove-NetFirewallRule');
      if MsgBox('Apagar também as configurações e o histórico do Vigia (apps vigiados, alertas, histórico da conexão)?',
                mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      begin
        DelTree(ExpandConstant('{commonappdata}\Vigia'), True, True, True);
        DelTree(ExpandConstant('{userappdata}\Vigia'), True, True, True);
      end;
    end;
  end;
end;
