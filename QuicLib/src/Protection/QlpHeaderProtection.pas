{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpHeaderProtection;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicCryptoTypes,
  QlpIQuicCryptoProvider;

type
  /// <summary>
  /// Applies and removes header protection in place (RFC 9001 5.4). The packet is
  /// APacket[APacketOffset, APacketLength) and its packet number field starts at APnOffset. A
  /// packet too short to be sampled is refused and left as it is.
  /// </summary>
  THeaderProtection = class sealed(TObject)
  strict private
    class function TryMask(const AKey: IQuicHeaderKey; const APacket: TBytes;
      APacketOffset, APacketLength, APnOffset: Int32; out AMask: TQuicHeaderMask): Boolean; static;
    class function FirstByteBits(AFirstByte: Byte): Byte; static;
  public
    /// <summary>Protects a header whose first byte states the packet number length.</summary>
    class function Protect(const AKey: IQuicHeaderKey; const APacket: TBytes;
      APacketOffset, APacketLength, APnOffset: Int32): Boolean; static;
    /// <summary>Removes protection and reports the packet number length.</summary>
    class function Unprotect(const AKey: IQuicHeaderKey; const APacket: TBytes;
      APacketOffset, APacketLength, APnOffset: Int32; out APnLength: Int32): Boolean; static;
  end;

implementation

resourcestring
  SInvalidPacketSpan = 'invalid packet span or packet number offset';

const
  // the sample starts as if the packet number took its maximum length (RFC 9001 5.4.2)
  SampleDistance = 4;

{ THeaderProtection }

class function THeaderProtection.TryMask(const AKey: IQuicHeaderKey; const APacket: TBytes;
  APacketOffset, APacketLength, APnOffset: Int32; out AMask: TQuicHeaderMask): Boolean;
var
  LSample: Int64;
begin
  if (AKey = nil) or (APacketOffset < 0) or (APacketLength < 0) or
    (Int64(APacketOffset) + APacketLength > System.Length(APacket)) or
    (APnOffset <= APacketOffset) then
    raise EQuicArgumentException.CreateRes(@SInvalidPacketSpan);
  LSample := Int64(APnOffset) + SampleDistance;
  if LSample + AKey.SampleSize > Int64(APacketOffset) + APacketLength then
    Exit(False);
  AKey.ComputeMask(APacket, Int32(LSample), AMask);
  Result := True;
end;

class function THeaderProtection.FirstByteBits(AFirstByte: Byte): Byte;
begin
  // four bits in a long header, five in a short header (RFC 9001 5.4.1)
  if (AFirstByte and $80) <> 0 then
    Result := $0F
  else
    Result := $1F;
end;

class function THeaderProtection.Protect(const AKey: IQuicHeaderKey; const APacket: TBytes;
  APacketOffset, APacketLength, APnOffset: Int32): Boolean;
var
  LMask: TQuicHeaderMask;
  LI, LPnLength: Int32;
begin
  Result := TryMask(AKey, APacket, APacketOffset, APacketLength, APnOffset, LMask);
  if not Result then
    Exit;
  LPnLength := (APacket[APacketOffset] and $03) + 1;
  APacket[APacketOffset] := APacket[APacketOffset] xor
    (LMask[0] and FirstByteBits(APacket[APacketOffset]));
  for LI := 0 to LPnLength - 1 do
    APacket[APnOffset + LI] := APacket[APnOffset + LI] xor LMask[1 + LI];
end;

class function THeaderProtection.Unprotect(const AKey: IQuicHeaderKey; const APacket: TBytes;
  APacketOffset, APacketLength, APnOffset: Int32; out APnLength: Int32): Boolean;
var
  LMask: TQuicHeaderMask;
  LI: Int32;
begin
  APnLength := 0;
  Result := TryMask(AKey, APacket, APacketOffset, APacketLength, APnOffset, LMask);
  if not Result then
    Exit;
  APacket[APacketOffset] := APacket[APacketOffset] xor
    (LMask[0] and FirstByteBits(APacket[APacketOffset]));
  // the length is known only once the first byte is clear
  APnLength := (APacket[APacketOffset] and $03) + 1;
  for LI := 0 to APnLength - 1 do
    APacket[APnOffset + LI] := APacket[APnOffset + LI] xor LMask[1 + LI];
end;

end.
