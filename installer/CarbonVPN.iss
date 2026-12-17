; CarbonVPN Windows 10/11 (x64) Installer Script for Inno Setup 6

#ifndef AppVersion
  #define AppVersion "2.1.4"
#endif

#ifndef SourceDir
  #define SourceDir "..\publish\win-x64"
#endif

#ifndef OutputDir
  #define OutputDir "..\out"
#endif

#define AppName "CarbonVPN"
#define AppPublisher "MisterAnchous"
#define AppURL "https://github.com/MisterAnchous/CarbonVPN"
#define AppExeName "CarbonVPN.exe"

[Setup]
AppId={{8F3D4B7A-9C21-4E56-A81E-3B9D74C52E10}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL={#AppURL}
AppSupportURL={#AppURL}/issues
AppUpdatesURL={#AppURL}/releases
DefaultDirName={autopf}\{#AppName}
UsePreviousAppDir=yes
DisableDirPage=auto
DefaultGroupName={#AppName}
AllowNoIcons=yes
LicenseFile=..\LICENSE
OutputDir={#OutputDir}
OutputBaseFilename=CarbonVPN-Setup-{#AppVersion}-win-x64
SetupIconFile=..\src\CarbonVPN.App\Assets\CarbonVPN.ico
UninstallDisplayIcon={app}\{#AppExeName}
UninstallDisplayName={#AppName}
Compression=lzma2/ultra64
SolidCompression=yes
TimeStampsInUTC=yes
LZMAUseSeparateProcess=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
PrivilegesRequired=admin
WizardStyle=modern dynamic
DisableProgramGroupPage=yes
AppMutex=Local\CarbonVPN_SingleInstance
VersionInfoVersion={#AppVersion}.0
VersionInfoProductName={#AppName}
VersionInfoProductVersion={#AppVersion}
VersionInfoCompany={#AppPublisher}
VersionInfoCopyright=Copyright (c) 2026 {#AppPublisher}
VersionInfoDescription={#AppName} Setup

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
russian.GetWebView=Открыть страницу Microsoft для установки WebView2 Runtime, необходимого для запуска CarbonVPN
english.GetWebView=Open Microsoft's download page for the WebView2 Runtime required by CarbonVPN
russian.LaunchApp=Запустить {#AppName} после установки
english.LaunchApp=Launch {#AppName} after installation
russian.CreateDesktopIcon=Создать ярлык на Рабочем столе
english.CreateDesktopIcon=Create a desktop shortcut
russian.RegisterClashProtocol=Открывать ссылки clash:// в CarbonVPN (импорт в 1 клик)
english.RegisterClashProtocol=Associate clash:// links with CarbonVPN (one-click import)
russian.RemoveUserData=Удалить сохранённые настройки и зашифрованную подписку {#AppName} (%LOCALAPPDATA%\CarbonVPN)?
english.RemoveUserData=Remove saved {#AppName} settings and encrypted subscription (%LOCALAPPDATA%\CarbonVPN)?

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "registerclash"; Description: "{cm:RegisterClashProtocol}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Registry]
Root: HKLM; Subkey: "Software\Classes\carbonvpn"; ValueType: string; ValueName: ""; ValueData: "URL:CarbonVPN Protocol"
Root: HKLM; Subkey: "Software\Classes\carbonvpn"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: HKLM; Subkey: "Software\Classes\carbonvpn\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExeName}"",0"
Root: HKLM; Subkey: "Software\Classes\carbonvpn\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExeName}"" ""%1"""
Root: HKLM; Subkey: "Software\Classes\clash"; ValueType: string; ValueName: ""; ValueData: "URL:Clash Protocol"; Tasks: registerclash
Root: HKLM; Subkey: "Software\Classes\clash"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""; Tasks: registerclash
Root: HKLM; Subkey: "Software\Classes\clash\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExeName}"",0"; Tasks: registerclash
Root: HKLM; Subkey: "Software\Classes\clash\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExeName}"" ""%1"""; Tasks: registerclash

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\{#AppExeName}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\{#AppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExeName}"; Description: "{cm:LaunchApp}"; WorkingDir: "{app}"; Flags: nowait postinstall skipifsilent runasoriginaluser; Check: HasWebViewRuntime
Filename: "https://developer.microsoft.com/microsoft-edge/webview2/"; Description: "{cm:GetWebView}"; Flags: shellexec nowait postinstall skipifsilent runasoriginaluser; Check: not HasWebViewRuntime

[UninstallRun]
; Reuse the legacy RunOnceId to supersede the unconditional schtasks deletion in older uninstall logs.
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "{code:OwnedTaskCommand|remove}"; WorkingDir: "{app}"; Flags: runhidden; RunOnceId: "DeleteCarbonVPNAutostartTask"

[UninstallDelete]
Type: filesandordirs; Name: "{app}\_work"
Type: filesandordirs; Name: "{app}\probe_work"
Type: filesandordirs; Name: "{commonappdata}\CarbonVPN"; Check: IsTrustedProgramFilesDir

[Code]
var
  ResumeService: Boolean;

function HasWebViewRuntime: Boolean;
var
  Version: String;
  Key: String;
begin
  Key := 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';
  Result := RegQueryStringValue(HKLM32, Key, 'pv', Version) and (Version <> '') and (Version <> '0.0.0.0');
  if not Result then
    Result := RegQueryStringValue(HKCU, Key, 'pv', Version) and (Version <> '') and (Version <> '0.0.0.0');
end;

function IsTrustedProgramFilesDir: Boolean;
begin
  Result := CompareText(ExpandConstant('{app}'), ExpandConstant('{pf64}\CarbonVPN')) = 0;
end;

function HasService: Boolean;
begin
  Result := IsTrustedProgramFilesDir
    and RegKeyExists(HKLM64, 'SYSTEM\CurrentControlSet\Services\CarbonVPNGuard');
end;

function RunGuard(Mode: String): Boolean;
var
  ExitCode: Integer;
begin
  Result := Exec(ExpandConstant('{app}\guard\CarbonVPN.Guard.exe'), Mode, ExpandConstant('{app}'),
    SW_HIDE, ewWaitUntilTerminated, ExitCode) and (ExitCode = 0);
end;

// The same ownership check runs for service migration and uninstall. Resolve
// the executable via the working directory instead of quoting a user path
// inside PowerShell code. A foreign task or an ambiguous identity is left alone.
function OwnedTaskCommand(Operation: String): String;
begin
  Result := '-NoLogo -NoProfile -NonInteractive -Command "' +
    '$ErrorActionPreference = ''Stop''; ' +
    '$t = Get-ScheduledTask -TaskPath ''\'' -TaskName ''CarbonVPN'' -ErrorAction SilentlyContinue; ' +
    'if (!$t -or $t.Description -cne ''CarbonVPN background TUN autostart'' -or ' +
    '$t.Actions.Count -ne 1 -or $t.Triggers.Count -ne 1 -or ' +
    '$t.Triggers[0].CimClass.CimClassName -ne ''MSFT_TaskLogonTrigger'' -or ' +
    '$t.Actions[0].Execute -ine (Join-Path $pwd ''CarbonVPN.exe'') -or ' +
    '$t.Actions[0].WorkingDirectory -ine $pwd.Path -or ' +
    '$t.Actions[0].Arguments -notin ''--start-on-launch'',''--start-on-launch --minimized'') { exit 0 }; ' +
    '$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value; ' +
    'foreach ($u in $t.Principal.UserId,$t.Triggers[0].UserId) { ' +
    'if (!$u -or ($u -ne $me -and [Security.Principal.NTAccount]::new($u).Translate([Security.Principal.SecurityIdentifier]).Value -ne $me)) { exit 0 } }; ';
  if Operation = 'remove' then
    Result := Result + 'Unregister-ScheduledTask -InputObject $t -Confirm:$false"'
  else
    Result := Result + '$t.Principal.RunLevel = ''Limited''; Set-ScheduledTask -InputObject $t | Out-Null"';
end;

procedure DowngradeLegacyAutostartTask;
var
  ExitCode: Integer;
begin
  Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), OwnedTaskCommand('migrate'),
    ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, ExitCode);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if HasService then
  begin
    ResumeService := RunGuard('--prepare-update');
    if not ResumeService then Result := 'CarbonVPN Service could not be prepared for an update.';
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    if IsTrustedProgramFilesDir then
    begin
      // --install-service atomically pre-creates %ProgramData%\CarbonVPN\core with Admins/SYSTEM-only ACL
      // before registering and starting the LocalSystem CarbonVPNGuard service.
      if not RunGuard('--install-service') then
        RaiseException('Could not install or start CarbonVPN Service.');
      ResumeService := False;
      DowngradeLegacyAutostartTask;
    end
    else if ResumeService then
    begin
      if not RunGuard('--resume') then RaiseException('Could not restart CarbonVPN Service.');
      ResumeService := False;
    end;
  end;
end;

procedure DeinitializeSetup();
begin
  if ResumeService then RunGuard('--resume');
end;

procedure RemoveOwnedProtocolScheme(RootKey: Integer; Scheme, ExpectedExe: String);
var
  Cmd: String;
  Subkey: String;
begin
  Subkey := 'Software\Classes\' + Scheme;
  if RegQueryStringValue(RootKey, Subkey + '\shell\open\command', '', Cmd) then
  begin
    if CompareText(Cmd, '"' + ExpectedExe + '" "%1"') = 0 then
    begin
      RegDeleteKeyIncludingSubkeys(RootKey, Subkey);
    end;
  end;
end;

procedure RemoveOwnedRunEntry(AppExePath: String);
var
  Key, Cmd, Expected: String;
begin
  Key := 'Software\Microsoft\Windows\CurrentVersion\Run';
  Expected := '"' + AppExePath + '" --start-on-launch';
  if RegQueryStringValue(HKCU, Key, 'CarbonVPN', Cmd) and
     ((CompareText(Cmd, Expected) = 0) or (CompareText(Cmd, Expected + ' --minimized') = 0)) then
    RegDeleteValue(HKCU, Key, 'CarbonVPN');
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  UserDataDir: String;
  AppExePath: String;
begin
  if (CurUninstallStep = usUninstall) and HasService then
    if not RunGuard('--uninstall') then RaiseException('Could not remove CarbonVPN Service. Run Unlock-CarbonVPN.bat and try again.');
  if CurUninstallStep = usPostUninstall then
  begin
    AppExePath := ExpandConstant('{app}\{#AppExeName}');
    RemoveOwnedProtocolScheme(HKLM, 'clash', AppExePath);
    RemoveOwnedProtocolScheme(HKCU, 'clash', AppExePath);
    RemoveOwnedProtocolScheme(HKCU, 'carbonvpn', AppExePath);
    RemoveOwnedProtocolScheme(HKLM, 'carbonvpn', AppExePath);
    RemoveOwnedRunEntry(AppExePath);
    UserDataDir := ExpandConstant('{localappdata}\CarbonVPN');
    if DirExists(UserDataDir) and (not UninstallSilent) then
    begin
      if MsgBox(CustomMessage('RemoveUserData'), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      begin
        DelTree(UserDataDir, True, True, True);
      end;
    end;
  end;
end;
