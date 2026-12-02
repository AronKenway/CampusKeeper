; Inno Setup script for CampusKeeper Windows Installer
; Pass /DAppVersion=2.5.0 /DSourceDir=... /DOutputDir=... via ISCC.exe

#ifndef AppVersion
  #define AppVersion "2.5.0"
#endif
#ifndef SourceDir
  #define SourceDir "CampusKeeperClientPortable_2.5.0"
#endif
#ifndef OutputDir
  #define OutputDir "release_output"
#endif

[Setup]
AppId={{8E9A54F2-9D6C-4E7A-9B31-3C45B2A19E01}
AppName=CampusKeeper
AppVersion={#AppVersion}
AppVerName=CampusKeeper {#AppVersion}
AppPublisher=AronKenway
AppPublisherURL=https://github.com/AronKenway/CampusKeeper
AppSupportURL=https://github.com/AronKenway/CampusKeeper/issues
AppUpdatesURL=https://github.com/AronKenway/CampusKeeper/releases
DefaultDirName={localappdata}\Programs\CampusKeeper
DefaultGroupName=CampusKeeper
PrivilegesRequired=lowest
DisableProgramGroupPage=yes
OutputDir={#OutputDir}
OutputBaseFilename=CampusKeeper-Setup-{#AppVersion}
Compression=lzma2/normal
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes
RestartApplications=no
UninstallDisplayIcon={app}\CampusKeeper.exe

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut (CampusKeeper)"; GroupDescription: "Additional icons:"

[Files]
Source: "{#SourceDir}\CampusKeeper.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\_internal\*"; DestDir: "{app}\_internal"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#SourceDir}\drivers\*"; DestDir: "{app}\drivers"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#SourceDir}\start_campus_keeper.bat"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\stop_campus_keeper.bat"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\README.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\CampusKeeper"; Filename: "{app}\CampusKeeper.exe"; WorkingDir: "{app}"
Name: "{group}\Uninstall CampusKeeper"; Filename: "{uninstallexe}"
Name: "{autodesktop}\CampusKeeper"; Filename: "{app}\CampusKeeper.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\CampusKeeper.exe"; Description: "Launch CampusKeeper now"; Flags: nowait postinstall skipifsilent

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Result := '';
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM CampusKeeper.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(600);
end;
