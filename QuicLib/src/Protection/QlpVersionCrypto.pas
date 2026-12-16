{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpVersionCrypto;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicVersions;

type
  /// <summary>The per-version constants of packet protection: RFC 9001 and RFC 9369. Every
  /// accessor but IsSupported raises EQuicNotSupportedException for any other
  /// version.</summary>
  TVersionCrypto = class sealed(TObject)
  strict private
    class procedure CheckSupported(AVersion: UInt32); static;
  public
    class function IsSupported(AVersion: UInt32): Boolean; static;
    class function InitialSalt(AVersion: UInt32): TBytes; static;
    class function KeyLabel(AVersion: UInt32): string; static;
    class function IvLabel(AVersion: UInt32): string; static;
    class function HpLabel(AVersion: UInt32): string; static;
    class function KeyUpdateLabel(AVersion: UInt32): string; static;
    class function RetryKey(AVersion: UInt32): TBytes; static;
    class function RetryNonce(AVersion: UInt32): TBytes; static;
  end;

implementation

resourcestring
  SUnsupportedVersion = 'unsupported QUIC version $%.8x';

{ TVersionCrypto }

class function TVersionCrypto.IsSupported(AVersion: UInt32): Boolean;
begin
  Result := (AVersion = TQuicVersions.V1) or (AVersion = TQuicVersions.V2);
end;

class procedure TVersionCrypto.CheckSupported(AVersion: UInt32);
begin
  if not IsSupported(AVersion) then
    raise EQuicNotSupportedException.CreateResFmt(@SUnsupportedVersion, [AVersion]);
end;

class function TVersionCrypto.InitialSalt(AVersion: UInt32): TBytes;
begin
  CheckSupported(AVersion);
  // RFC 9001 5.2, RFC 9369 3.3.1
  if AVersion = TQuicVersions.V1 then
    Result := TBytes.Create($38, $76, $2C, $F7, $F5, $59, $34, $B3, $4D, $17, $9A, $E6, $A4,
      $C8, $0C, $AD, $CC, $BB, $7F, $0A)
  else
    Result := TBytes.Create($0D, $ED, $E3, $DE, $F7, $00, $A6, $DB, $81, $93, $81, $BE, $6E,
      $26, $9D, $CB, $F9, $BD, $2E, $D9);
end;

class function TVersionCrypto.KeyLabel(AVersion: UInt32): string;
begin
  CheckSupported(AVersion);
  // RFC 9369 3.3.2
  if AVersion = TQuicVersions.V1 then
    Result := 'quic key'
  else
    Result := 'quicv2 key';
end;

class function TVersionCrypto.IvLabel(AVersion: UInt32): string;
begin
  CheckSupported(AVersion);
  if AVersion = TQuicVersions.V1 then
    Result := 'quic iv'
  else
    Result := 'quicv2 iv';
end;

class function TVersionCrypto.HpLabel(AVersion: UInt32): string;
begin
  CheckSupported(AVersion);
  if AVersion = TQuicVersions.V1 then
    Result := 'quic hp'
  else
    Result := 'quicv2 hp';
end;

class function TVersionCrypto.KeyUpdateLabel(AVersion: UInt32): string;
begin
  CheckSupported(AVersion);
  if AVersion = TQuicVersions.V1 then
    Result := 'quic ku'
  else
    Result := 'quicv2 ku';
end;

class function TVersionCrypto.RetryKey(AVersion: UInt32): TBytes;
begin
  CheckSupported(AVersion);
  // RFC 9001 5.8, RFC 9369 3.3.3
  if AVersion = TQuicVersions.V1 then
    Result := TBytes.Create($BE, $0C, $69, $0B, $9F, $66, $57, $5A, $1D, $76, $6B, $54, $E3,
      $68, $C8, $4E)
  else
    Result := TBytes.Create($8F, $B4, $B0, $1B, $56, $AC, $48, $E2, $60, $FB, $CB, $CE, $AD,
      $7C, $CC, $92);
end;

class function TVersionCrypto.RetryNonce(AVersion: UInt32): TBytes;
begin
  CheckSupported(AVersion);
  if AVersion = TQuicVersions.V1 then
    Result := TBytes.Create($46, $15, $99, $D3, $5D, $63, $2B, $F2, $23, $98, $25, $BB)
  else
    Result := TBytes.Create($D8, $69, $69, $BC, $2D, $7C, $6D, $99, $90, $EF, $B0, $4A);
end;

end.
