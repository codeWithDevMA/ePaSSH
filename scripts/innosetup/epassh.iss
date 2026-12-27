#ifndef AppVersion
#error AppVersion must be supplied with /DAppVersion=...
#endif
#ifndef AppArchitecture
#error AppArchitecture must be supplied with /DAppArchitecture=amd64 or /DAppArchitecture=arm64
#endif
#ifndef AppArchitecturesAllowed
#error AppArchitecturesAllowed must be supplied explicitly
#endif
#ifndef AppArchitecturesInstallIn64BitMode
#error AppArchitecturesInstallIn64BitMode must be supplied explicitly
#endif
#ifndef AppSourceBinary
#error AppSourceBinary must be supplied explicitly
#endif
#ifndef AppOutputDir
#error AppOutputDir must be supplied explicitly
#endif

#define AppName "ePassh"
#define AppPublisher "ePassh"
#define AppExeName "epassh.exe"

[Setup]
AppId={{7C0CB2BE-2608-4A9C-9A7B-7E4CCFD7FDF2}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\ePassh
DisableDirPage=yes
UsePreviousAppDir=no
ArchitecturesAllowed={#AppArchitecturesAllowed}
ArchitecturesInstallIn64BitMode={#AppArchitecturesInstallIn64BitMode}
PrivilegesRequired=admin
OutputDir={#AppOutputDir}
OutputBaseFilename=epassh-{#AppVersion}-windows-{#AppArchitecture}-setup
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
ChangesEnvironment=yes
UninstallDisplayIcon={app}\{#AppExeName}
Uninstallable=yes

[Files]
Source: "{#AppSourceBinary}"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\ePassh\ePassh"; Filename: "{app}\{#AppExeName}"; WorkingDir: "{app}"
Name: "{autoprograms}\ePassh\Uninstall ePassh"; Filename: "{uninstallexe}"

[Code]
const
  EnvironmentSubKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';
  InstallerStateSubKey = 'Software\ePassh\InstallerState';
  InstallerStateValueName = 'SystemPathInstallState';
  PathValueName = 'Path';
  WM_SETTINGCHANGE = $001A;

var
  SystemPathChanged: Boolean;

procedure Fail(const ErrorMessage: String);
begin
  RaiseException(ErrorMessage);
end;

function CanonicalPath(const Value: String): String;
var
  S: String;
begin
  S := Trim(Value);
  if (Length(S) >= 2) and (S[1] = '"') and (S[Length(S)] = '"') then begin
    Delete(S, Length(S), 1);
    Delete(S, 1, 1);
    S := Trim(S);
  end;

  StringChange(S, '/', '\');
  while (Length(S) > 3) and (S[Length(S)] = '\') do
    Delete(S, Length(S), 1);

  Result := S;
end;

function AppInstallPath: String;
begin
  Result := CanonicalPath(ExpandConstant('{app}'));
  if Result = '' then
    Fail('The selected installation path is empty. Installation cannot continue.');
  if Pos(';', Result) <> 0 then
    Fail('The selected installation path contains an invalid semicolon. Installation cannot continue.');
  if Pos('|', Result) <> 0 then
    Fail('The selected installation path contains an invalid pipe character. Installation cannot continue.');
end;

function SamePath(const LeftPath, RightPath: String): Boolean;
begin
  Result := CompareText(CanonicalPath(LeftPath), CanonicalPath(RightPath)) = 0;
end;

procedure AppendPathToken(var Output: String; var HasTokens: Boolean; const Token: String);
begin
  if HasTokens then
    Output := Output + ';';
  Output := Output + Token;
  HasTokens := True;
end;

function RemovePathToken(const PathValue, TargetPath: String;
  var HasRemainingTokens, RemovedAny: Boolean): String;
var
  Remaining: String;
  Entry: String;
  Target: String;
  SeparatorPos: Integer;
  IsLast: Boolean;
begin
  Result := '';
  HasRemainingTokens := False;
  RemovedAny := False;
  Remaining := PathValue;
  Target := CanonicalPath(TargetPath);

  while True do begin
    SeparatorPos := Pos(';', Remaining);
    if SeparatorPos = 0 then begin
      Entry := Remaining;
      IsLast := True;
    end else begin
      Entry := Copy(Remaining, 1, SeparatorPos - 1);
      Delete(Remaining, 1, SeparatorPos);
      IsLast := False;
    end;

    if CompareText(CanonicalPath(Entry), Target) = 0 then
      RemovedAny := True
    else
      AppendPathToken(Result, HasRemainingTokens, Entry);

    if IsLast then
      Break;
  end;
end;

function ReadSystemPath(var ValuePresent: Boolean): String;
begin
  ValuePresent := RegValueExists(HKLM, EnvironmentSubKey, PathValueName);
  if not ValuePresent then begin
    Result := '';
    Exit;
  end;

  if not RegQueryStringValue(HKLM, EnvironmentSubKey, PathValueName, Result) then
    Fail('The machine PATH registry value exists but could not be read. Installation cannot continue.');
end;

function ReadInstallState(var PathExistedBeforeInstall: Boolean;
  var InstalledPath: String): Boolean;
var
  State: String;
  Flag: String;
begin
  Result := RegValueExists(HKLM, InstallerStateSubKey, InstallerStateValueName);
  if not Result then begin
    PathExistedBeforeInstall := False;
    InstalledPath := '';
    Exit;
  end;

  if not RegQueryStringValue(HKLM, InstallerStateSubKey,
    InstallerStateValueName, State) then
    Fail('The ePassh installer state exists but could not be read. Installation cannot continue.');

  if (Length(State) < 3) or (State[2] <> '|') then
    Fail('The ePassh installer state is malformed. Uninstall the existing ePassh installation before continuing.');

  Flag := Copy(State, 1, 1);
  if Flag = '1' then
    PathExistedBeforeInstall := True
  else if Flag = '0' then
    PathExistedBeforeInstall := False
  else
    Fail('The ePassh installer state contains an invalid PATH-presence flag. Uninstall the existing ePassh installation before continuing.');

  InstalledPath := CanonicalPath(Copy(State, 3, Length(State)));
  if InstalledPath = '' then
    Fail('The ePassh installer state does not contain an installation path. Uninstall the existing ePassh installation before continuing.');
end;

function BooleanFlag(const Value: Boolean): String;
begin
  if Value then
    Result := '1'
  else
    Result := '0';
end;

procedure SaveInstallState(const PathExistedBeforeInstall: Boolean;
  const InstalledPath: String);
var
  State: String;
begin
  State := BooleanFlag(PathExistedBeforeInstall) + '|' + InstalledPath;
  if not RegWriteStringValue(HKLM, InstallerStateSubKey,
    InstallerStateValueName, State) then
    Fail('The ePassh installer state could not be written. Installation cannot continue.');
end;

procedure NotifyEnvironmentChanged;
begin
  SendBroadcastNotifyMessage(WM_SETTINGCHANGE, 0, 0);
end;

procedure UpdateSystemPathForInstall;
var
  PathExistedBeforeInstall: Boolean;
  InstalledPath: String;
  StateExists: Boolean;
  CurrentPathPresent: Boolean;
  CurrentPath: String;
  NewPath: String;
  HasRemainingTokens: Boolean;
  RemovedAny: Boolean;
  TargetPath: String;
begin
  TargetPath := AppInstallPath;
  StateExists := ReadInstallState(PathExistedBeforeInstall, InstalledPath);
  if StateExists then begin
    if not SamePath(InstalledPath, TargetPath) then
      Fail('The existing ePassh installation uses a different directory. Uninstall it before changing the installation directory.');
  end else begin
    CurrentPath := ReadSystemPath(CurrentPathPresent);
    SaveInstallState(CurrentPathPresent, TargetPath);
  end;

  CurrentPath := ReadSystemPath(CurrentPathPresent);
  if CurrentPathPresent then
    NewPath := RemovePathToken(CurrentPath, TargetPath, HasRemainingTokens, RemovedAny)
  else begin
    NewPath := '';
    HasRemainingTokens := False;
  end;

  AppendPathToken(NewPath, HasRemainingTokens, TargetPath);
  if not RegWriteExpandStringValue(HKLM, EnvironmentSubKey,
    PathValueName, NewPath) then
    Fail('The machine PATH registry value could not be updated. Installation cannot continue.');

  NotifyEnvironmentChanged;
  SystemPathChanged := True;
end;

procedure DeleteInstallState;
begin
  if not RegDeleteValue(HKLM, InstallerStateSubKey,
    InstallerStateValueName) then
    Fail('The ePassh installer state could not be removed. Uninstallation cannot continue.');

  if RegKeyExists(HKLM, InstallerStateSubKey) and
    (not RegDeleteKeyIfEmpty(HKLM, InstallerStateSubKey)) then
    Fail('The ePassh installer state key could not be removed. Uninstallation cannot continue.');
end;

procedure RemoveSystemPathForUninstall;
var
  PathExistedBeforeInstall: Boolean;
  InstalledPath: String;
  StateExists: Boolean;
  CurrentPathPresent: Boolean;
  CurrentPath: String;
  NewPath: String;
  HasRemainingTokens: Boolean;
  RemovedAny: Boolean;
begin
  StateExists := ReadInstallState(PathExistedBeforeInstall, InstalledPath);
  if not StateExists then
    Fail('The ePassh installer state is missing. PATH was not changed because the original PATH state cannot be proven.');

  CurrentPath := ReadSystemPath(CurrentPathPresent);
  if CurrentPathPresent then begin
    NewPath := RemovePathToken(CurrentPath, InstalledPath,
      HasRemainingTokens, RemovedAny);
    if RemovedAny then begin
      if HasRemainingTokens then begin
        if not RegWriteExpandStringValue(HKLM, EnvironmentSubKey,
          PathValueName, NewPath) then
          Fail('The machine PATH registry value could not be updated. Uninstallation cannot continue.');
      end else if PathExistedBeforeInstall then begin
        if not RegWriteExpandStringValue(HKLM, EnvironmentSubKey,
          PathValueName, '') then
          Fail('The original empty machine PATH value could not be restored. Uninstallation cannot continue.');
      end else begin
        if not RegDeleteValue(HKLM, EnvironmentSubKey, PathValueName) then
          Fail('The machine PATH registry value could not be removed. Uninstallation cannot continue.');
      end;
      NotifyEnvironmentChanged;
    end;
  end;

  DeleteInstallState;
end;

function CheckOpenSSHClient: Boolean;
var
  ExitCode: Integer;
begin
  Result := False;
  if not FileExists(ExpandConstant('{sys}\where.exe')) then begin
    MsgBox('Windows where.exe is required to verify the OpenSSH client. Installation was stopped.', mbError, MB_OK);
    Exit;
  end;

  if not Exec(ExpandConstant('{sys}\where.exe'), '/q ssh.exe', '',
    SW_HIDE, ewWaitUntilTerminated, ExitCode) then begin
    MsgBox('The Windows OpenSSH client could not be checked. Installation was stopped.', mbError, MB_OK);
    Exit;
  end;

  if ExitCode <> 0 then begin
    MsgBox('The Windows OpenSSH client (ssh.exe) is required on PATH. Install the Windows OpenSSH Client and run this installer again.', mbError, MB_OK);
    Exit;
  end;

  Result := True;
end;

function InitializeSetup: Boolean;
begin
  Result := CheckOpenSSHClient;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssInstall) and (not SystemPathChanged) then
    UpdateSystemPathForInstall;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
    RemoveSystemPathForUninstall;
end;
