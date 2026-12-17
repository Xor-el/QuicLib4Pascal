{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpPacketBuilder;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicCommonTypes,
  SysUtils,
  QlpQuicExceptions,
  QlpQuicWriter,
  QlpPacketNumber,
  QlpQuicPacketHeader;

type
  /// <summary>
  /// Writes the header of one packet, then patches the Length field once the payload is
  /// written. The payload goes through the same writer between TryBegin and TryFinish. Pass by
  /// var.
  /// </summary>
  TPacketBuilder = record
  strict private
  var
    // 0 for a short header
    FLengthWidth: Int32;
    FLengthOffset: Int32;
    FPacketOffset: Int32;
    FPnOffset: Int32;
    FPnLength: Int32;
  public
    /// <summary>
    /// An Initial, 0-RTT or Handshake header; only an Initial takes a token. AQuicBit is the
    /// 0x40 bit, which may be cleared only for a peer that accepts either value (RFC 9287 3.1).
    /// False, with the writer unmoved, when the header does not fit.
    /// </summary>
    class function TryBeginLong(var AWriter: TQuicWriter; AVersion: UInt32;
      APacketType: TQuicPacketType; AQuicBit: Boolean; const ADcid, AScid, AToken: TBytes;
      APacketNumber: UInt64; APnLength: Int32; out ABuilder: TPacketBuilder): Boolean; static;
    /// <summary>A 1-RTT header, with AQuicBit as for a long header.</summary>
    class function TryBeginShort(var AWriter: TQuicWriter; const ADcid: TBytes;
      AQuicBit, ASpin, AKeyPhase: Boolean; APacketNumber: UInt64; APnLength: Int32;
      out ABuilder: TPacketBuilder): Boolean; static;
    /// <summary>Reserves ATagLength bytes for the authentication tag and fills in the Length
    /// field. False, with the writer unmoved, when the tag does not fit.</summary>
    function TryFinish(var AWriter: TQuicWriter; ATagLength: Int32): Boolean;
    /// <summary>Where the packet starts in the writer's array.</summary>
    function PacketOffset: Int32;
    function PnOffset: Int32;
    /// <summary>Bytes from the packet start through the packet number: the associated
    /// data of the packet protection.</summary>
    function HeaderLength: Int32;
  end;

implementation

resourcestring
  SInvalidHeader = 'invalid packet header fields';

const
  // the largest value of a two byte variable-length integer
  MaxShortLength = $3FFF;
  HeaderFormBit = $80;
  QuicBitMask = $40;

{ TPacketBuilder }

class function TPacketBuilder.TryBeginLong(var AWriter: TQuicWriter; AVersion: UInt32;
  APacketType: TQuicPacketType; AQuicBit: Boolean; const ADcid, AScid, AToken: TBytes;
  APacketNumber: UInt64; APnLength: Int32; out ABuilder: TPacketBuilder): Boolean;
var
  LWriter: TQuicWriter;
  LTypeBits, LFirst: Byte;
  LDcidLength, LScidLength, LTokenLength: Int32;
begin
  ABuilder := Default(TPacketBuilder);
  LDcidLength := System.Length(ADcid);
  LScidLength := System.Length(AScid);
  LTokenLength := System.Length(AToken);
  if (not TQuicPacketHeader.TryGetTypeBits(AVersion, APacketType, LTypeBits)) or
    (APacketType = TQuicPacketType.Retry) or (LDcidLength > TQuicPacketHeader.MaxCidLength) or
    (LScidLength > TQuicPacketHeader.MaxCidLength) or (APnLength < 1) or
    (APnLength > TPacketNumber.MaxEncodedLength) or
    ((LTokenLength > 0) and (APacketType <> TQuicPacketType.Initial)) then
    raise EQuicArgumentException.CreateRes(@SInvalidHeader);

  LFirst := HeaderFormBit or (LTypeBits shl 4) or Byte(APnLength - 1);
  if AQuicBit then
    LFirst := LFirst or QuicBitMask;

  LWriter := AWriter;
  ABuilder.FPacketOffset := LWriter.Position;
  Result := LWriter.TryWriteUInt8(LFirst) and
    LWriter.TryWriteUInt32(AVersion) and LWriter.TryWriteUInt8(Byte(LDcidLength)) and
    LWriter.TryWriteBytes(ADcid, 0, LDcidLength) and
    LWriter.TryWriteUInt8(Byte(LScidLength)) and
    LWriter.TryWriteBytes(AScid, 0, LScidLength);
  if Result and (APacketType = TQuicPacketType.Initial) then
    Result := LWriter.TryWriteVarInt(UInt64(LTokenLength)) and
      LWriter.TryWriteBytes(AToken, 0, LTokenLength);
  if not Result then
    Exit;

  ABuilder.FLengthOffset := LWriter.Position;
  if LWriter.Remaining - 2 <= MaxShortLength then
    ABuilder.FLengthWidth := 2
  else
    ABuilder.FLengthWidth := 4;
  Result := LWriter.TryWriteZeros(ABuilder.FLengthWidth);
  if not Result then
    Exit;
  ABuilder.FPnOffset := LWriter.Position;
  ABuilder.FPnLength := APnLength;
  Result := TPacketNumber.TryWrite(LWriter, APacketNumber, APnLength);
  if Result then
    AWriter := LWriter;
end;

class function TPacketBuilder.TryBeginShort(var AWriter: TQuicWriter; const ADcid: TBytes;
  AQuicBit, ASpin, AKeyPhase: Boolean; APacketNumber: UInt64; APnLength: Int32;
  out ABuilder: TPacketBuilder): Boolean;
var
  LWriter: TQuicWriter;
  LFirst: Byte;
begin
  ABuilder := Default(TPacketBuilder);
  if (System.Length(ADcid) > TQuicPacketHeader.MaxCidLength) or (APnLength < 1) or
    (APnLength > TPacketNumber.MaxEncodedLength) then
    raise EQuicArgumentException.CreateRes(@SInvalidHeader);
  LFirst := Byte(APnLength - 1);
  if AQuicBit then
    LFirst := LFirst or QuicBitMask;
  if ASpin then
    LFirst := LFirst or $20;
  if AKeyPhase then
    LFirst := LFirst or TQuicPacketHeader.KeyPhaseBit;

  LWriter := AWriter;
  ABuilder.FPacketOffset := LWriter.Position;
  Result := LWriter.TryWriteUInt8(LFirst) and
    LWriter.TryWriteBytes(ADcid, 0, System.Length(ADcid));
  if not Result then
    Exit;
  ABuilder.FPnOffset := LWriter.Position;
  ABuilder.FPnLength := APnLength;
  Result := TPacketNumber.TryWrite(LWriter, APacketNumber, APnLength);
  if Result then
    AWriter := LWriter;
end;

function TPacketBuilder.TryFinish(var AWriter: TQuicWriter; ATagLength: Int32): Boolean;
begin
  Result := AWriter.TryWriteZeros(ATagLength);
  if Result and (FLengthWidth > 0) then
    AWriter.RewriteVarInt(FLengthOffset, UInt64(AWriter.Position - FPnOffset), FLengthWidth);
end;

function TPacketBuilder.PacketOffset: Int32;
begin
  Result := FPacketOffset;
end;

function TPacketBuilder.PnOffset: Int32;
begin
  Result := FPnOffset;
end;

function TPacketBuilder.HeaderLength: Int32;
begin
  Result := FPnOffset + FPnLength - FPacketOffset;
end;

end.
