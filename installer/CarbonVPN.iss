; CarbonVPN Windows 10/11 (x64) Installer Script for Inno Setup 6

#ifndef AppVersion
  #define AppVersion "1.2.0"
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
russian.LaunchApp=Запустить {#AppName} после установки
english.LaunchApp=Launch {#AppName} after installation
russian.CreateDesktopIcon=Создать ярлык на Рабочем столе
english.CreateDesktopIcon=Create a desktop shortcut
russian.RemoveUserData=Удалить сохранённые настройки и зашифрованную подписку {#AppName} (%LOCALAPPDATA%\CarbonVPN)?
english.RemoveUserData=Remove saved {#AppName} settings and encrypted subscription (%LOCALAPPDATA%\CarbonVPN)?

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\{#AppExeName}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\{#AppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExeName}"; Description: "{cm:LaunchApp}"; WorkingDir: "{app}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""CarbonVPN"" /F"; Flags: runhidden; RunOnceId: "DeleteCarbonVPNAutostartTask"

[UninstallDelete]
Type: filesandordirs; Name: "{app}\_work"
Type: filesandordirs; Name: "{app}\probe_work"

[Code]
var
  ResumeGuard: Boolean;

function HasGuard: Boolean;
begin
  Result := (CompareText(ExpandConstant('{app}'), ExpandConstant('{pf64}\CarbonVPN')) = 0)
    and RegKeyExists(HKLM64, 'SYSTEM\CurrentControlSet\Services\CarbonVPNGuard');
end;

function RunGuard(Mode: String): Boolean;
var
  ExitCode: Integer;
begin
  Result := Exec(ExpandConstant('{app}\guard\CarbonVPN.Guard.exe'), Mode, ExpandConstant('{app}'),
    SW_HIDE, ewWaitUntilTerminated, ExitCode) and (ExitCode = 0);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if HasGuard then
  begin
    ResumeGuard := RunGuard('--prepare-update');
    if not ResumeGuard then Result := 'CarbonVPN Guard could not be prepared for an update.';
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and ResumeGuard then
  begin
    if not RunGuard('--resume') then RaiseException('Could not restart CarbonVPN Guard.');
    ResumeGuard := False;
  end;
end;

procedure DeinitializeSetup();
begin
  if ResumeGuard then RunGuard('--resume');
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  UserDataDir: String;
begin
  if (CurUninstallStep = usUninstall) and HasGuard then
    if not RunGuard('--unlock') then RaiseException('Could not remove CarbonVPN Guard. Run Unlock-CarbonVPN.bat and try again.');
  if CurUninstallStep = usPostUninstall then
  begin
    RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'CarbonVPN');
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
