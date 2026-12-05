#define VersionFile FileOpen(SourcePath + "..\VERSION")
#define UniNetVersion Trim(FileRead(VersionFile))
#expr FileClose(VersionFile)

[Setup]
AppId=UniNet.Network.Desktop
AppName=UniNet
AppVersion={#UniNetVersion}
AppPublisher=gl1st4321
DefaultDirName={autopf64}\UniNet
DisableDirPage=yes
DisableProgramGroupPage=yes
OutputDir=..\dist
OutputBaseFilename=UniNet-Setup-{#UniNetVersion}
SetupIconFile=..\frontend\uninet.ico
Compression=lzma2
SolidCompression=yes
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
MinVersion=10.0
PrivilegesRequired=admin
CloseApplications=yes
UninstallDisplayIcon={app}\UniNet.exe
WizardStyle=modern

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"

[Tasks]
Name: "desktopicon"; Description: "Создать ярлык на рабочем столе"

[Files]
Source: "..\dist\UniNet-{#UniNetVersion}.exe"; DestDir: "{app}"; DestName: "UniNet.exe"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\UniNet"; Filename: "{app}\UniNet.exe"
Name: "{autodesktop}\UniNet"; Filename: "{app}\UniNet.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\UniNet.exe"; Description: "Открыть UniNet"; Flags: nowait postinstall skipifsilent runasoriginaluser

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
  Previous: String;
begin
  Result := '';
  Previous := ExpandConstant('{app}\UniNet.exe');
  if FileExists(Previous) then begin
    if (not Exec(Previous, '--uninstall-service', '', SW_HIDE, ewWaitUntilTerminated, Code)) or (Code <> 0) then
      Result := 'Не удалось остановить существующую службу UniNet.';
  end;
end;

procedure CurStepChanged(Step: TSetupStep);
var
  Code: Integer;
begin
  if Step = ssPostInstall then begin
    if (not Exec(ExpandConstant('{app}\UniNet.exe'), '--install-service', '', SW_HIDE, ewWaitUntilTerminated, Code)) or (Code <> 0) then
      RaiseException('Не удалось зарегистрировать службу UniNet.');
  end;
end;

procedure CurUninstallStepChanged(Step: TUninstallStep);
var
  Code: Integer;
begin
  if Step = usUninstall then begin
    if (not Exec(ExpandConstant('{app}\UniNet.exe'), '--uninstall-service', '', SW_HIDE, ewWaitUntilTerminated, Code)) or (Code <> 0) then
      RaiseException('Не удалось удалить службу UniNet.');
    RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'UniNet');
  end;
end;
