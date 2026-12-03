; =============================================================================
;  desjanjador — instalador do cliente Windows (Inno Setup 6)
; =============================================================================
;  Gera o Desjanjador-Setup-x64.exe autocontido: app (desjanjador.exe) + serviço
;  (desjanjador-service.exe) + wireguard.dll oficial + licenças.
;
;  Como compilar (Windows, com Inno Setup 6.3+ instalado — o parâmetro
;  ArchitecturesInstallIn64BitMode=x64compatible exige 6.3 ou mais novo):
;
;      "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\setup.iss
;
;  COMO O PIPELINE COMPILA (contrato com .github/workflows/release.yml +
;  scripts/package-dist.ps1):
;
;      ISCC.exe /DMyAppVersion=<versao> /DSourceDir=dist\stage installer\setup.iss
;
;  - `SourceDir` aponta para a RAIZ do staging (`dist\stage`), NÃO para a pasta
;    da versão. O instalador sempre anexa `\desjanjador-<versao>`, então os arquivos
;    ficam em `dist\stage\desjanjador-<versao>\` (é o layout que package-dist.ps1 cria).
;  - `MyAppVersion` vem por `/D`; sem `/D` (build local) o default abaixo vale.
;  - ISCC ajusta caminhos relativos a `installer\`, então `dist\stage` no /D vira
;    o caminho certo relativo a este arquivo — os `Source:` abaixo já são
;    relativos a `installer\`.
;
;  Estrutura de origem esperada:
;
;      dist\stage\desjanjador-<versao>\desjanjador.exe            app (assinado pelo pipeline)
;      dist\stage\desjanjador-<versao>\desjanjador-service.exe     serviço
;      dist\stage\desjanjador-<versao>\docs\*.md          guias (INSTALLATION.md etc.)
;      dist\stage\desjanjador-<versao>\CHANGELOG.md       novidades da versão
;      dist\stage\desjanjador-<versao>\SHA256SUMS.json    inventário com hashes
;      dist\stage\desjanjador-<versao>\README.md          leia-me (vira o "Ler antes")
;      dist\stage\desjanjador-<versao>\licenses\*         licenças de terceiros
;      installer\third-party\wireguard.dll        DLL oficial (NÃO versionada)
;      installer\resources\fio.ico                ícone opcional (make-icon.ps1)
;
;  Falta de arquivo opcional NUNCA quebra o build: tudo o que pode não existir
;  está com `skipifsourcedoesntexist` (só desjanjador.exe/desjanjador-service.exe são
;  obrigatórios — sem eles não há o que instalar).
;
;  ASSINATURA DIGITAL (feita pelo PIPELINE, nunca por este script):
;  ---------------------------------------------------------------------------
;  Este .iss NÃO assina nada. No GitHub Actions/Runners o passo é:
;
;    ISCC.exe /Qp installer\setup.iss ^
;        /SignTool "signtool sign /fd sha256 /tr http://timestamp.digicert.com ^
;                   /td sha256 /f cert.pfx /p %CERT_PASS% $f"
;
;  e, no [Setup], o parâmetro `SignTool=signtool` (nome definido em
;  Tools > Configure Sign Tools do Inno). O certificado e a senha vivem nos
;  secrets do repositório — nunca aqui.
;
;  Sobre antivírus: este instalador NUNCA pede para desativar o Microsoft
;  Defender, o SmartScreen ou o Secure Boot. Instaladores não assinados geram
;  aviso do SmartScreen ("Windows protegeu o seu PC"); a solução é assinar no
;  pipeline, não desativar proteções da máquina do usuário.
; =============================================================================

#define MyAppName "desjanjador"
#define MyAppPublisher "desjanjador Project"
#define MyAppURL "https://github.com/alikwelyn/desjanjador"
#define MyAppExeName "desjanjador.exe"
#define MyAppServiceExeName "desjanjador-service.exe"
#define MyAppServiceName "DesjanjadorService"
#define MyAppDescription "Rede privada seletiva via WireGuard para o seu próprio servidor"

; Atualizado pelo pipeline de release (junto com Cargo.toml / dist/manifest.json).
; Se você muda a versão, mude também em Cargo.toml: o app confere a versão do
; serviço por IPC e recusa falar com um serviço mais antigo.
; Versão do produto: o pipeline de release passa `/DMyAppVersion=<versao>`
; (vinda de Cargo.toml / dist/manifest.json). O default abaixo só é usado em
; build local sem /D. O guard `#ifndef` é obrigatório: sem ele o ISCC recusa o
; /D com "redefinition of MyAppVersion".
#ifndef MyAppVersion
  #define MyAppVersion "0.2.2"
#endif

; GUID estável: NUNCA mude, senão o Windows trata como outro produto e não
; atualiza/desinstala o anterior.
#define MyAppId "{{4C8F1E4E-6E0B-4C6E-9F2B-1A7D3D2F5B91}"

; Raiz do staging de release.
; CONTRATO: este caminho é SEMPRE relativo à RAIZ do repositório (não a
; `installer\`), porque é assim que o pipeline chama:
;     ISCC.exe /DMyAppVersion=<versao> /DSourceDir=dist\stage installer\setup.iss
; Como o Inno resolve `Source:` relativo à pasta DESTE script, as linhas do
; [Files] usam `..\{#SourceDir}\...` para chegar na raiz do repositório.
; Build local sem /D: rode o build a partir da raiz do repositório, com o
; staging em `dist\stage\desjanjador-<versao>\`.
#ifndef SourceDir
  #define SourceDir "dist\stage"
#endif

[Setup]
AppId={#MyAppId}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
VersionInfoVersion={#MyAppVersion}
VersionInfoDescription={#MyAppDescription}
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion={#MyAppVersion}
VersionInfoCompany={#MyAppPublisher}
VersionInfoCopyright=MIT OR Apache-2.0
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
; x64 obrigatório: os binários são x86_64 e o wireguard.dll é o x64.
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Windows 10 1809 (build 17763) ou mais novo: é o mínimo do projeto.
MinVersion=10.0.17763
; Só a arquitetura/sistema acima; nada de Windows antigo nem ARM.
; admin obrigatório: instalar serviço + regra de firewall exige elevação.
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=dialog
; Compressão máxima mantendo a instalação rápida.
Compression=lzma2/ultra64
; Saída no diretório que o pipeline publica: dist\Desjanjador-Setup-x64.exe
OutputDir=..\dist
OutputBaseFilename=Desjanjador-Setup-x64
SolidCompression=yes
LZMAUseSeparateProcess=yes
; Instalação por usuário desabilitada (serviço é por máquina).
UsePreviousAppDir=yes
UsePreviousGroup=yes
DisableDirPage=auto
DisableProgramGroupPage=yes
UninstallDisplayName={#MyAppName}
UninstallDisplayIcon={app}\{#MyAppExeName}
; Fecha o desjanjador/DesjanjadorService sozinho se estiverem abertos (o [Code] também para o
; serviço antes de copiar os arquivos).
CloseApplications=yes
RestartApplications=no
AllowNoIcons=yes
WizardStyle=modern
SetupLogging=yes
; Assinatura pelo pipeline — veja o cabeçalho. Descomente quando o pipeline
; definir o Sign Tool "signtool" no runner:
;SignTool=signtool
; Ícone: `scripts/make-icon.ps1` gera `installer/resources/fio.ico`. O #if
; mantém o build funcionando quando o ícone ainda não foi gerado.
#if FileExists(AddBackslash(SourcePath) + "resources\fio.ico")
SetupIconFile=resources\fio.ico
#endif

[Languages]
Name: "brazilianportuguese"; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl"

[CustomMessages]
brazilianportuguese.WireGuardDllMissing=O componente wireguard.dll não está presente neste pacote.%n%nO desjanjador continua abrindo, mas em modo simulado: sem essa DLL não existe transporte real (o túnel WireGuard e a instalação automática do driver falham).%n%nO executável do desjanjador roda e você pode importar perfis; para conectar de verdade, obtenha a DLL oficial (wireguard.com/embedding) e reinstale. Detalhes: installer\third-party\README.md.
brazilianportuguese.ProfileKept=Já existe uma instalação do desjanjador nesta máquina.%n%nSeus perfis, configurações e chaves (%ProgramData%\desjanjador e %LOCALAPPDATA%\desjanjador) serão PRESERVADOS — o instalador nunca sobrescreve configuração existente.
brazilianportuguese.StopService=Parando o serviço do desjanjador antes de atualizar os arquivos...
brazilianportuguese.RemoveData=Remover também TODOS os dados do desjanjador desta máquina?%n%nIsto apaga permanentemente:%n  • perfis e chaves do cofre (%ProgramData%\desjanjador)%n  • cache e preferências do usuário atual (%LOCALAPPDATA%\desjanjador)%n%nOs servidores WireGuard do desjanjador NÃO são afetados (eles estão no seu bare metal).%n%nResponda Não para manter os dados e poder reinstalar depois sem reconfigurar.

[Tasks]
; Opcional: iniciar a interface com o Windows (o serviço já sobe sozinho).
Name: "startup"; Description: "Iniciar o {#MyAppName} com o Windows"; GroupDescription: "Opções:"; Flags: checkedonce
Name: "desktopicon"; Description: "Criar atalho na área de trabalho"; GroupDescription: "Atalhos:"; Flags: unchecked

[Files]
; Binários principais — ÚNICOS obrigatórios (vêm de scripts/package-dist.ps1,
; em `dist\stage\desjanjador-<versao>\`). Se faltarem, o ISCC falha com erro
; claro em vez de gerar um instalador quebrado.
Source: "..\{#SourceDir}\desjanjador-{#MyAppVersion}\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\{#SourceDir}\desjanjador-{#MyAppVersion}\{#MyAppServiceExeName}"; DestDir: "{app}"; Flags: ignoreversion

; wireguard.dll oficial (wireguard.com/embedding). NÃO é versionada no
; repositório: `scripts/fetch-wireguard.ps1` deixa o arquivo em
; `installer\third-party\` (fonte canônica deste instalador) e o
; `scripts/package-dist.ps1` ainda copia uma via para o ZIP de release.
; O `skipifsourcedoesntexist` é proposital — sem a DLL o app ainda abre (modo
; simulado/auto-instalação do driver), e o [Code] avisa o usuário no fim.
Source: "..\{#SourceDir}\desjanjador-{#MyAppVersion}\wireguard.dll"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist

; Licenças: primeiro as do staging (autoritativas, geradas pelo pipeline) e
; depois as locais de `installer\licenses\` como fallback.
Source: "..\{#SourceDir}\desjanjador-{#MyAppVersion}\licenses\*"; DestDir: "{app}\licenses"; Flags: ignoreversion recursesubdirs createallsubdirs skipifsourcedoesntexist
Source: "licenses\*"; DestDir: "{app}\licenses"; Flags: ignoreversion recursesubdirs createallsubdirs skipifsourcedoesntexist

; Documentação no pacote (docs/*.md, CHANGELOG, inventário de hashes).
Source: "..\{#SourceDir}\desjanjador-{#MyAppVersion}\docs\*"; DestDir: "{app}\docs"; Flags: ignoreversion recursesubdirs createallsubdirs skipifsourcedoesntexist
Source: "..\{#SourceDir}\desjanjador-{#MyAppVersion}\CHANGELOG.md"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "..\{#SourceDir}\desjanjador-{#MyAppVersion}\SHA256SUMS.json"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist

; Leia-me (vira a opção "Ler antes de instalar" do assistente).
Source: "..\{#SourceDir}\desjanjador-{#MyAppVersion}\README.md"; DestDir: "{app}"; Flags: ignoreversion isreadme skipifsourcedoesntexist

; Ícone opcional do staging (o `SetupIconFile` usa o mesmo arquivo).
#if FileExists(AddBackslash(SourcePath) + "resources\fio.ico")
Source: "resources\fio.ico"; DestDir: "{app}"; Flags: ignoreversion
#endif

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
; "Iniciar com o Windows" — chave Run do usuário atual, removida no uninstall.
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; \
    ValueName: "desjanjador"; ValueData: """{app}\{#MyAppExeName}"""; \
    Flags: uninsdeletevalue; Tasks: startup

[Run]
; 1) Instala o serviço (modo console, escondido, esperando terminar).
Filename: "{app}\{#MyAppServiceExeName}"; Parameters: "--install-service"; \
    Flags: runhidden waituntilterminated; StatusMsg: "Instalando o serviço do desjanjador..."
; 2) Sobe o serviço pelo SCM (garante que fica "Running" e com início automático).
Filename: "{sys}\sc.exe"; Parameters: "start {#MyAppServiceName}"; \
    Flags: runhidden waituntilterminated; StatusMsg: "Iniciando o serviço do desjanjador..."
; 3) Abre o app (opcional, ao final do assistente).
Filename: "{app}\{#MyAppExeName}"; Description: "Abrir o {#MyAppName} agora"; \
    Flags: nowait postinstall skipifsilent

[UninstallRun]
; Ordem importa: para processos, para o serviço, desinstala o serviço e remove
; a regra de firewall que o app pode ter criado. RunOnceId garante uma execução
; só, mesmo se o desinstalador for retomado.
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM {#MyAppExeName}"; \
    Flags: runhidden; RunOnceId: "KillApp"
Filename: "{sys}\sc.exe"; Parameters: "stop {#MyAppServiceName}"; \
    Flags: runhidden waituntilterminated; RunOnceId: "StopService"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM {#MyAppServiceExeName}"; \
    Flags: runhidden; RunOnceId: "KillService"
Filename: "{app}\{#MyAppServiceExeName}"; Parameters: "--uninstall-service"; \
    Flags: runhidden waituntilterminated skipifdoesntexist; RunOnceId: "UninstallService"
; Remove a regra de firewall criada pelo app (best-effort: se não existir, o
; netsh retorna erro e o desinstalador segue).
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""desjanjador"""; \
    Flags: runhidden; RunOnceId: "DelFirewallRule"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""desjanjador Service"""; \
    Flags: runhidden; RunOnceId: "DelFirewallRule2"

[UninstallDelete]
; Artefatos nossos que não vêm do [Files] (logs e restos do app no diretório).
; Os dados em %ProgramData%\desjanjador são tratados no [Code], com confirmação.
Type: filesandordirs; Name: "{app}\logs"
Type: files; Name: "{app}\*.log"
Type: dirifempty; Name: "{app}"

; =============================================================================
; [Code] — Pascal Script do Inno Setup
; =============================================================================
[Code]
const
  FioAppExe = 'desjanjador.exe';
  DesjanjadorServiceExe = 'desjanjador-service.exe';
  DesjanjadorServiceName = 'DesjanjadorService';
  WireguardDll = 'wireguard.dll';

  { A DLL oficial do WireGuard NÃO é versionada neste repositório (licença do
    projeto WireGuard). O valor abaixo é resolvido pelo ISPP em tempo de
    compilação; a função Pascal fica depois das declarações de var. }
#if FileExists(AddBackslash(SourcePath) + "..\" + SourceDir + "\desjanjador-" + MyAppVersion + "\wireguard.dll") || FileExists(AddBackslash(SourcePath) + "third-party\wireguard.dll")
  #define WG_DLL_INCLUDED "True"
#else
  #define WG_DLL_INCLUDED "False"
#endif

var
  { Detectado em InitializeSetup para poder avisar antes de copiar arquivos. }
  WireGuardDllMissing: Boolean;
  ProfileAlreadyExists: Boolean;

{ Diz se a DLL oficial foi empacotada neste build (valor resolvido pelo ISPP). }
function WireGuardDllIncluded: Boolean;
begin
  Result := {#WG_DLL_INCLUDED};
end;
{ Executa um comando escondido e devolve True se o exit code foi 0. }
function RunHidden(const FileName, Params: String): Boolean;
var
  ResultCode: Integer;
begin
  ResultCode := -1;
  Result := Exec(FileName, Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode)
            and (ResultCode = 0);
end;

{ Igual a RunHidden, mas ignora o exit code (para taskkill/netsh de limpeza). }
procedure RunQuiet(const FileName, Params: String);
var
  ResultCode: Integer;
begin
  Exec(FileName, Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

{ Para o serviço e mata os processos do desjanjador.
  Chamado antes de copiar arquivos (atualização sobre instalação existente) e
  antes da desinstalação: no Windows não dá para sobrescrever um .exe em uso. }
procedure StopFio();
begin
  RunQuiet(ExpandConstant('{sys}\sc.exe'), 'stop ' + DesjanjadorServiceName);
  { taskkill falha (com erro) quando o processo não existe — é esperado. }
  RunQuiet(ExpandConstant('{sys}\taskkill.exe'), '/F /IM ' + FioAppExe);
  RunQuiet(ExpandConstant('{sys}\taskkill.exe'), '/F /IM ' + DesjanjadorServiceExe);
  Sleep(1500);
end;

{ Antes de qualquer coisa: detecta a DLL e uma instalação anterior. }
function InitializeSetup(): Boolean;
begin
  Result := True;
  WireGuardDllMissing := not WireGuardDllIncluded;
  ProfileAlreadyExists := DirExists(ExpandConstant('{commonappdata}\desjanjador'))
    or DirExists(ExpandConstant('{localappdata}\desjanjador'));
end;

{ ssInstall: roda ANTES de copiar os arquivos. }
procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then
  begin
    if WireGuardDllMissing then
      MsgBox(CustomMessage('WireGuardDllMissing'), mbCriticalError, MB_OK);

    { Atualização por cima de uma instalação em uso: paramos tudo antes de
      copiar (não bloqueamos a instalação: parar e seguir é o comportamento
      correto — o [Run] sobe o serviço de novo no final). }
    StopFio();

    if ProfileAlreadyExists then
      MsgBox(CustomMessage('ProfileKept'), mbInformation, MB_OK);
  end;
end;

{ Desinstalação: para tudo primeiro e, no fim, pergunta sobre os dados. }
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    { Antes de remover arquivos: serviço parado e processos mortos. }
    StopFio();
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    { Confirmação EXPLÍCITA antes de apagar perfis/chaves. O padrão é NÃO
      apagar (o usuário responde Não e mantém a configuração). }
    if MsgBox(CustomMessage('RemoveData'), mbConfirmation, MB_YESNO) = IDYES then
    begin
      DelTree(ExpandConstant('{commonappdata}\desjanjador'), True, True, True);
      DelTree(ExpandConstant('{localappdata}\desjanjador'), True, True, True);
      DelTree(ExpandConstant('{userappdata}\desjanjador'), True, True, True);
    end;
  end;
end;

{ Depois de instalar: confere se o serviço subiu e se a DLL foi para o destino. }
procedure CurPageChanged(CurPageID: Integer);
begin
  if CurPageID = wpFinished then
  begin
    if not FileExists(ExpandConstant('{app}\' + WireguardDll)) then
      MsgBox(CustomMessage('WireGuardDllMissing'), mbCriticalError, MB_OK);

    if not RunHidden(ExpandConstant('{sys}\sc.exe'), 'query ' + DesjanjadorServiceName) then
      MsgBox('O serviço do desjanjador não respondeu ao comando de status.' + #13#10 +
             'Abra "Serviços" e confira, ou reinstale como administrador. ' +
             'Logs em %ProgramData%\desjanjador\logs.',
             mbInformation, MB_OK);
  end;
end;
