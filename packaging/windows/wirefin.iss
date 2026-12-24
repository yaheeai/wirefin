; Wirefin Windows Installer (Inno Setup 6)
; Builds Wirefin-<tag>-windows-x86_64-setup.exe with desktop shortcut, CLI PATH,
; .pcap/.pcapng file associations, and seamless in-app silent upgrade relaunch.

#ifndef MyAppVersion
  #define MyAppVersion "0.1.0"
#endif
#ifndef MyAppTag
  #define MyAppTag "v0.1.0"
#endif
#ifndef MySourceDir
  #define MySourceDir "..\..\target\x86_64-pc-windows-msvc\release"
#endif
#ifndef MyOutputDir
  #define MyOutputDir "..\..\dist-installer"
#endif

[Setup]
AppId={{8F6A9C2D-5E1B-4C7A-9B3E-2D4F6A8C1E05}
AppName=Wirefin
AppVersion={#MyAppVersion}
AppVerName=Wirefin {#MyAppVersion}
AppPublisher=Sichuan Yahee Technology Co., Ltd.
AppPublisherURL=https://github.com/yaheeai/wirefin
AppSupportURL=https://github.com/yaheeai/wirefin/issues
AppUpdatesURL=https://github.com/yaheeai/wirefin/releases
DefaultDirName={autopf}\Wirefin
DefaultGroupName=Wirefin
AllowNoIcons=yes
LicenseFile=..\..\LICENSE
OutputDir={#MyOutputDir}
OutputBaseFilename=Wirefin-{#MyAppTag}-windows-x86_64-setup
SetupIconFile=..\..\assets\brand\wirefin.ico
UninstallDisplayIcon={app}\wirefin-desktop.exe
Compression=lzma2/ultra64
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ChangesEnvironment=yes
ChangesAssociations=yes
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "addtopath"; Description: "Add wirefin CLI to PATH (recommended for terminal & MCP clients)"; GroupDescription: "System Integration"
Name: "associatepcap"; Description: "Associate .pcap, .pcapng, and .cap files with Wirefin"; GroupDescription: "System Integration"

[Files]
Source: "{#MySourceDir}\wirefin-desktop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#MySourceDir}\wirefin.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\NOTICE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Wirefin"; Filename: "{app}\wirefin-desktop.exe"
Name: "{group}\{cm:UninstallProgram,Wirefin}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Wirefin"; Filename: "{app}\wirefin-desktop.exe"; Tasks: desktopicon

[Registry]
; User PATH integration
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Tasks: addtopath; Check: NeedsAddPath(ExpandConstant('{app}'))

; Always register Wirefin in Windows "Open with" (Applications + OpenWithProgids) so right-click
; "Open with -> Wirefin" passes "%1" cleanly whether installed per-user or for all users (HKA).
Root: HKA; Subkey: "Software\Classes\Applications\wirefin-desktop.exe"; ValueType: string; ValueName: "FriendlyAppName"; ValueData: "Wirefin"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Applications\wirefin-desktop.exe\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\wirefin-desktop.exe,0"
Root: HKA; Subkey: "Software\Classes\Applications\wirefin-desktop.exe\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\wirefin-desktop.exe"" ""%1"""
Root: HKA; Subkey: "Software\Classes\Applications\wirefin-desktop.exe\SupportedTypes"; ValueType: string; ValueName: ".pcap"; ValueData: ""
Root: HKA; Subkey: "Software\Classes\Applications\wirefin-desktop.exe\SupportedTypes"; ValueType: string; ValueName: ".pcapng"; ValueData: ""
Root: HKA; Subkey: "Software\Classes\Applications\wirefin-desktop.exe\SupportedTypes"; ValueType: string; ValueName: ".cap"; ValueData: ""
Root: HKA; Subkey: "Software\Classes\Wirefin.CaptureFile"; ValueType: string; ValueName: ""; ValueData: "Wirefin Packet Capture"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Wirefin.CaptureFile\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\wirefin-desktop.exe,0"
Root: HKA; Subkey: "Software\Classes\Wirefin.CaptureFile\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\wirefin-desktop.exe"" ""%1"""
Root: HKA; Subkey: "Software\Classes\.pcap\OpenWithProgids"; ValueType: string; ValueName: "Wirefin.CaptureFile"; ValueData: ""; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.pcapng\OpenWithProgids"; ValueType: string; ValueName: "Wirefin.CaptureFile"; ValueData: ""; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.cap\OpenWithProgids"; ValueType: string; ValueName: "Wirefin.CaptureFile"; ValueData: ""; Flags: uninsdeletevalue

; Optional default file associations for .pcapng, .pcap, and .cap
Root: HKA; Subkey: "Software\Classes\.pcapng"; ValueType: string; ValueName: ""; ValueData: "Wirefin.CaptureFile"; Flags: uninsdeletevalue; Tasks: associatepcap
Root: HKA; Subkey: "Software\Classes\.pcap"; ValueType: string; ValueName: ""; ValueData: "Wirefin.CaptureFile"; Flags: uninsdeletevalue; Tasks: associatepcap
Root: HKA; Subkey: "Software\Classes\.cap"; ValueType: string; ValueName: ""; ValueData: "Wirefin.CaptureFile"; Flags: uninsdeletevalue; Tasks: associatepcap

[Run]
; Interactive install: launch as original unelevated user (`runasoriginaluser`) so Windows UIPI
; does not block drag-and-drop from File Explorer when Setup ran elevated for All Users.
Filename: "{app}\wirefin-desktop.exe"; Description: "{cm:LaunchProgram,Wirefin}"; Flags: nowait postinstall skipifsilent runasoriginaluser
; Interactive install only (when Npcap is not yet detected): offer link to official Npcap download page
Filename: "https://npcap.com/#download"; Description: "Download Npcap driver (required for Windows live packet capture)"; Flags: shellexec postinstall unchecked skipifsilent; Check: NeedsNpcap
; Silent in-app self-update (/SILENT): always relaunch updated Wirefin as original user
Filename: "{app}\wirefin-desktop.exe"; Flags: nowait skipifnotsilent runasoriginaluser

[Code]
function NeedsNpcap(): boolean;
begin
  Result := (not FileExists(ExpandConstant('{sys}\Npcap\wpcap.dll'))) and
            (not FileExists(ExpandConstant('{sys}\wpcap.dll')));
end;

function NeedsAddPath(Param: string): boolean;
var
  OrigPath: string;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', OrigPath) then
  begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + UpperCase(Param) + ';', ';' + UpperCase(OrigPath) + ';') = 0;
end;
