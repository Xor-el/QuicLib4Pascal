{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicEchoExampleBase;

{$I ..\..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  Classes,
  QlpQuicCommonTypes;

type
  /// <summary>What the echo client and server share.</summary>
  TQuicEchoExampleBase = class abstract(TObject)
  strict protected
  const
    DefaultPort = 4433;
    EchoProtocol = 'quic-echo';
    class function ReadFileBytes(const APath: string): TBytes; static;
    class function Loopback(APort: UInt16): TQuicAddress; static;
    /// <summary>The port in parameter AIndex, DefaultPort when there is none.</summary>
    class function PortParameter(AIndex: Int32): UInt16; static;
  end;

implementation

resourcestring
  SBadPort = 'the port must be a number from 0 to 65535';

{ TQuicEchoExampleBase }

class function TQuicEchoExampleBase.ReadFileBytes(const APath: string): TBytes;
var
  LStream: TFileStream;
begin
  LStream := TFileStream.Create(APath, fmOpenRead or fmShareDenyWrite);
  try
    Result := nil;
    SetLength(Result, LStream.Size);
    if System.Length(Result) > 0 then
      LStream.ReadBuffer(Result[0], System.Length(Result));
  finally
    LStream.Free;
  end;
end;

class function TQuicEchoExampleBase.Loopback(APort: UInt16): TQuicAddress;
begin
  Result := Default(TQuicAddress);
  Result.Family := TQuicAddressFamily.IPv4;
  Result.Port := APort;
  Result.Octets[0] := 127;
  Result.Octets[3] := 1;
end;

class function TQuicEchoExampleBase.PortParameter(AIndex: Int32): UInt16;
var
  LPort: Int32;
begin
  if ParamCount < AIndex then
    Exit(DefaultPort);
  LPort := StrToIntDef(ParamStr(AIndex), -1);
  if (LPort < 0) or (LPort > High(UInt16)) then
    raise EArgumentException.CreateRes(@SBadPort);
  Result := UInt16(LPort);
end;

end.
