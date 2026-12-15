{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

/// <summary>
/// The command line of the interop endpoint:
/// QuicInteropEndpoint server --testcase NAME --cert FILE --key FILE --www DIR
///   [--listen ADDRESS] [--port N] [--keylog FILE] [--qlog DIR] [--trace]
/// QuicInteropEndpoint client --testcase NAME --ca FILE --downloads DIR
///   [--server-name NAME] [--keylog FILE] [--qlog DIR] [--trace] [--rebind] URL...
/// It ends with 127 for a test case it does not run. Without --keylog the SSLKEYLOGFILE
/// variable names the key log, and without --qlog QLOGDIR the directory the qlog files go
/// to. With --rebind the client moves to another local port in the middle of the downloads.
/// </summary>
unit QuicInteropProgram;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QuicInteropSupport,
  QuicInteropClient,
  QuicInteropServer;

type
  TQuicInteropProgram = class sealed(TObject)
  strict private
    class function Parse(AOptions: TQuicInteropOptions): Boolean; static;
  public
    class function Run: Int32; static;
  end;

implementation

const
  Usage = 'usage: QuicInteropEndpoint server|client --testcase NAME [options] [URL...]';

{ TQuicInteropProgram }

class function TQuicInteropProgram.Parse(AOptions: TQuicInteropOptions): Boolean;
var
  LI, LPort: Int32;
  LName, LValue: string;
begin
  AOptions.Listen := '::';
  AOptions.Port := 443;
  AOptions.TestCase := 'transfer';
  AOptions.KeyLogFile := GetEnvironmentVariable('SSLKEYLOGFILE');
  AOptions.QlogDir := GetEnvironmentVariable('QLOGDIR');
  LI := 2;
  while LI <= ParamCount do
  begin
    LName := ParamStr(LI);
    Inc(LI);
    if LName = '--trace' then
      AOptions.TraceToErrors := True
    else if LName = '--rebind' then
      AOptions.Rebind := True
    else if Copy(LName, 1, 2) = '--' then
    begin
      if LI > ParamCount then
        Exit(False);
      LValue := ParamStr(LI);
      Inc(LI);
      if LName = '--testcase' then
        AOptions.TestCase := LValue
      else if LName = '--listen' then
        AOptions.Listen := LValue
      else if LName = '--port' then
      begin
        LPort := StrToIntDef(LValue, -1);
        if (LPort < 0) or (LPort > High(UInt16)) then
          Exit(False);
        AOptions.Port := UInt16(LPort);
      end
      else if LName = '--cert' then
        AOptions.CertFile := LValue
      else if LName = '--key' then
        AOptions.KeyFile := LValue
      else if LName = '--www' then
        AOptions.WwwDir := LValue
      else if LName = '--ca' then
        AOptions.CaFile := LValue
      else if LName = '--downloads' then
        AOptions.DownloadDir := LValue
      else if LName = '--server-name' then
        AOptions.ServerName := LValue
      else if LName = '--keylog' then
        AOptions.KeyLogFile := LValue
      else if LName = '--qlog' then
        AOptions.QlogDir := LValue
      else
        Exit(False);
    end
    else
    begin
      SetLength(AOptions.Urls, System.Length(AOptions.Urls) + 1);
      AOptions.Urls[System.High(AOptions.Urls)] := LName;
    end;
  end;
  Result := True;
end;

class function TQuicInteropProgram.Run: Int32;
var
  LOptions: TQuicInteropOptions;
  LServer: Boolean;
begin
  LServer := ParamStr(1) = 'server';
  LOptions := TQuicInteropOptions.Create;
  try
    if ((not LServer) and (ParamStr(1) <> 'client')) or (not Parse(LOptions)) then
    begin
      Writeln(Usage);
      Exit(TQuicInteropSupport.ExitUsage);
    end;
    if not TQuicInteropSupport.IsSupported(LOptions.TestCase) then
    begin
      Writeln('unsupported test case: ', LOptions.TestCase);
      Exit(TQuicInteropSupport.ExitUnsupported);
    end;
    if (LOptions.QlogDir <> '') and not ForceDirectories(LOptions.QlogDir) then
    begin
      Writeln('the qlog directory cannot be made: ', LOptions.QlogDir);
      Exit(TQuicInteropSupport.ExitFailed);
    end;
    try
      if LServer then
        Result := TQuicInteropServer.Run(LOptions)
      else
        Result := TQuicInteropClient.Run(LOptions);
    except
      on E: Exception do
      begin
        Writeln(E.ClassName, ': ', E.Message);
        Result := TQuicInteropSupport.ExitFailed;
      end;
    end;
  finally
    LOptions.Free;
  end;
end;

end.
