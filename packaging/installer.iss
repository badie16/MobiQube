; Inno Setup script - builds mobiqube-<version>-setup.exe from the PyInstaller onedir output.
; Invoked (from the repo root) as:
;   iscc /DVersion=0.3.3 /DSource=dist\mobiqube packaging\installer.iss
#ifndef Version
  #define Version "0.0.0"
#endif
#ifndef Source
  #define Source "dist\mobiqube"
#endif
#ifndef TargetArchitecture
  #define TargetArchitecture "x64compatible"
#endif

[Setup]
; All relative paths below (and /DSource) resolve from the repository root.
SourceDir=..
AppId={{A8C5F6D6-A212-4390-8201-8509D023EB0F}
AppName=MobiQube
AppVersion={#Version}
AppVerName=MobiQube {#Version}
AppPublisher=MobiQube
DefaultDirName={autopf}\MobiQube
DefaultGroupName=MobiQube
UninstallDisplayIcon={app}\mobiqube.exe
OutputDir=dist
OutputBaseFilename=MobiQube-{#Version}-setup
SetupIconFile=src\mobiqube\data\icon.ico
LicenseFile=LICENSE
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ArchitecturesInstallIn64BitMode={#TargetArchitecture}
ArchitecturesAllowed={#TargetArchitecture}
PrivilegesRequiredOverridesAllowed=dialog
ChangesEnvironment=yes

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional icons:"
Name: "addtopath"; Description: "Add the mobiqube command-line tool to PATH (for the CLI and MCP clients)"; GroupDescription: "Command line:"

[Files]
Source: "{#Source}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\MobiQube"; Filename: "{app}\mobiqube.exe"; Comment: "Mobile SAST/DAST/pentest toolkit"
Name: "{group}\Uninstall MobiQube"; Filename: "{uninstallexe}"
Name: "{autodesktop}\MobiQube"; Filename: "{app}\mobiqube.exe"; Tasks: desktopicon

[Registry]
Root: HKA; Subkey: "{code:PathRegKey}"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Tasks: addtopath; Check: NeedsAddPath(ExpandConstant('{app}'))

[Run]
Filename: "{app}\mobiqube.exe"; Description: "Launch MobiQube"; Flags: nowait postinstall skipifsilent

[Code]
// After the app files are removed, offer to remove the per-user workspace
// (reports, captures, logs, downloaded emulator/SDK, config) so an uninstall
// can be complete. Default is No, to keep it for a later reinstall.
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Answer: Integer;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    Answer := MsgBox('Also remove your mobiqube workspace (reports, captures, logs, ' +
                     'downloaded emulator/SDK and config)?' + #13#10 + #13#10 +
                     'Choose No to keep it for a later reinstall.',
                     mbConfirmation, MB_YESNO or MB_DEFBUTTON2);
    if Answer = IDYES then
    begin
      DelTree(ExpandConstant('{localappdata}\mobiqube'), True, True, True);
      DelTree(ExpandConstant('{userappdata}\mobiqube'), True, True, True);
    end;
  end;
end;

function PathRegKey(Param: string): string;
begin
  if IsAdminInstallMode then
    Result := 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
  else
    Result := 'Environment';
end;

function NeedsAddPath(Param: string): boolean;
var
  OrigPath: string;
  Root: Integer;
begin
  if IsAdminInstallMode then Root := HKLM else Root := HKCU;
  if not RegQueryStringValue(Root, PathRegKey(''), 'Path', OrigPath) then
  begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + Uppercase(Param) + ';', ';' + Uppercase(OrigPath) + ';') = 0;
end;
