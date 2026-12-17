{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicPacketHeader;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicReader,
  QlpQuicVersions,
  QlpQuicTransportErrorCodes,
  QlpVersionCrypto;

type
  TQuicHeaderForm = (Long, Short);

  /// <summary>
  /// The cleartext part of one packet header (RFC 8999 5, RFC 9000 17.2 and 17.3, RFC 9369
  /// 3.2), as TryParse read it. Offsets index the array that was parsed. Pass by const or var.
  /// </summary>
  TQuicPacketHeader = record
  public const
    /// <summary>The longest connection ID of versions 1 and 2.</summary>
    MaxCidLength = 20;
    StatelessResetTokenLength = 16;
    /// <summary>The Key Phase bit of a short header, once unprotected (RFC 9000
    /// 17.3.1).</summary>
    KeyPhaseBit = $04;
    /// <summary>The shortest datagram that can be a stateless reset (RFC 9000 10.3).</summary>
    MinStatelessResetLength = 21;
  strict private
  var
    FForm: TQuicHeaderForm;
    FPacketType: TQuicPacketType;
    FFirstByte: Byte;
    FFixedBit: Boolean;
    FVersion: UInt32;
    FPacketOffset, FPacketLength: Int32;
    FDcidOffset, FDcidLength: Int32;
    FScidOffset, FScidLength: Int32;
    FTokenOffset, FTokenLength: Int32;
    FLengthField: Int32;
    FPnOffset: Int32;
    class function TryGetPacketType(AVersion: UInt32; ATypeBits: Byte;
      out APacketType: TQuicPacketType): Boolean; static;
  public
    /// <summary>
    /// Parses the packet starting at AData[AOffset], of the datagram that ends at AOffset +
    /// ALength. AShortHeaderCidLength is the length of the connection IDs this endpoint issued.
    /// False for a packet to be discarded: no header fault is a connection error, as nothing is
    /// authenticated yet.
    /// </summary>
    class function TryParse(const AData: TBytes; AOffset, ALength,
      AShortHeaderCidLength: Int32; out AHeader: TQuicPacketHeader): Boolean; static;
    /// <summary>The long header type bits of APacketType in AVersion. False for a type that has
    /// none or a version that is not supported.</summary>
    class function TryGetTypeBits(AVersion: UInt32; APacketType: TQuicPacketType;
      out ATypeBits: Byte): Boolean; static;
    /// <summary>PROTOCOL_VIOLATION when the reserved bits of a first byte are set, else
    /// NoError. Only for a byte whose header and packet protection are both removed (RFC 9000
    /// 17.2, 17.3.1).</summary>
    class function CheckReservedBits(AFirstByte: Byte): UInt64; static;
    /// <summary>Where the stateless reset token of the datagram would be (RFC 9000 10.3,
    /// 10.3.1). False for a datagram too short to be a stateless reset.</summary>
    class function TryGetStatelessResetToken(const AData: TBytes; AOffset, ALength: Int32;
      out ATokenOffset: Int32): Boolean; static;

    property Form: TQuicHeaderForm read FForm;
    property PacketType: TQuicPacketType read FPacketType;
    /// <summary>As received: the low bits are still under header protection.</summary>
    property FirstByte: Byte read FFirstByte;
    /// <summary>Whether the 0x40 bit is set. A receiver that has not offered to accept either
    /// value discards a packet without it (RFC 9000 17.2, RFC 9287 3).</summary>
    property FixedBit: Boolean read FFixedBit;
    property Version: UInt32 read FVersion;
    /// <summary>The packet is PacketLength bytes from PacketOffset.</summary>
    property PacketOffset: Int32 read FPacketOffset;
    property PacketLength: Int32 read FPacketLength;
    property DcidOffset: Int32 read FDcidOffset;
    property DcidLength: Int32 read FDcidLength;
    property ScidOffset: Int32 read FScidOffset;
    property ScidLength: Int32 read FScidLength;
    /// <summary>The Initial token; empty for every other type.</summary>
    property TokenOffset: Int32 read FTokenOffset;
    property TokenLength: Int32 read FTokenLength;
    /// <summary>The Length field: packet number and payload.</summary>
    property LengthField: Int32 read FLengthField;
    /// <summary>Where the packet number starts; 0 where the type has none.</summary>
    property PnOffset: Int32 read FPnOffset;
  end;

implementation

resourcestring
  SInvalidCidLength = 'a short header connection ID is 0 to 20 bytes';
  SInvalidDatagramSpan = 'invalid datagram span';

const
  HeaderFormBit = $80;
  FixedBitMask = $40;
  LongTypeShift = 4;
  LongReservedMask = $0C;
  ShortReservedMask = $18;

  // indexed by the two type bits (RFC 9000 17.2, RFC 9369 3.2)
  V1Types: array[0..3] of TQuicPacketType = (TQuicPacketType.Initial, TQuicPacketType.ZeroRtt,
    TQuicPacketType.Handshake, TQuicPacketType.Retry);
  V2Types: array[0..3] of TQuicPacketType = (TQuicPacketType.Retry, TQuicPacketType.Initial,
    TQuicPacketType.ZeroRtt, TQuicPacketType.Handshake);

{ TQuicPacketHeader }

class function TQuicPacketHeader.TryGetPacketType(AVersion: UInt32; ATypeBits: Byte;
  out APacketType: TQuicPacketType): Boolean;
begin
  APacketType := TQuicPacketType.UnsupportedVersion;
  Result := TVersionCrypto.IsSupported(AVersion);
  if not Result then
    Exit;
  if AVersion = TQuicVersions.V1 then
    APacketType := V1Types[ATypeBits and 3]
  else
    APacketType := V2Types[ATypeBits and 3];
end;

class function TQuicPacketHeader.TryGetTypeBits(AVersion: UInt32; APacketType: TQuicPacketType;
  out ATypeBits: Byte): Boolean;
var
  LBits: Byte;
  LType: TQuicPacketType;
begin
  ATypeBits := 0;
  for LBits := 0 to 3 do
    if TryGetPacketType(AVersion, LBits, LType) and (LType = APacketType) then
    begin
      ATypeBits := LBits;
      Exit(True);
    end;
  Result := False;
end;

class function TQuicPacketHeader.CheckReservedBits(AFirstByte: Byte): UInt64;
var
  LMask: Byte;
begin
  if (AFirstByte and HeaderFormBit) <> 0 then
    LMask := LongReservedMask
  else
    LMask := ShortReservedMask;
  if (AFirstByte and LMask) <> 0 then
    Result := TQuicTransportErrorCodes.ProtocolViolation
  else
    Result := TQuicTransportErrorCodes.NoError;
end;

class function TQuicPacketHeader.TryGetStatelessResetToken(const AData: TBytes;
  AOffset, ALength: Int32; out ATokenOffset: Int32): Boolean;
begin
  ATokenOffset := 0;
  if (AOffset < 0) or (ALength < 0) or (Int64(AOffset) + ALength > System.Length(AData)) then
    raise EQuicArgumentException.CreateRes(@SInvalidDatagramSpan);
  Result := ALength >= MinStatelessResetLength;
  if Result then
    ATokenOffset := AOffset + ALength - StatelessResetTokenLength;
end;

class function TQuicPacketHeader.TryParse(const AData: TBytes; AOffset, ALength,
  AShortHeaderCidLength: Int32; out AHeader: TQuicPacketHeader): Boolean;
var
  LReader: TQuicReader;
  LCidLength: Byte;
  LWireLength: UInt64;
  LSpanOffset, LSpanCount: Int32;
begin
  AHeader := Default(TQuicPacketHeader);
  if (AShortHeaderCidLength < 0) or (AShortHeaderCidLength > MaxCidLength) then
    raise EQuicArgumentException.CreateRes(@SInvalidCidLength);
  LReader.Init(AData, AOffset, ALength);
  AHeader.FPacketOffset := AOffset;
  AHeader.FPacketLength := ALength;
  if not LReader.TryReadUInt8(AHeader.FFirstByte) then
    Exit(False);
  AHeader.FFixedBit := (AHeader.FFirstByte and FixedBitMask) <> 0;

  if (AHeader.FFirstByte and HeaderFormBit) = 0 then
  begin
    AHeader.FForm := TQuicHeaderForm.Short;
    AHeader.FPacketType := TQuicPacketType.OneRtt;
    if not LReader.TryReadSpan(UInt64(AShortHeaderCidLength), AHeader.FDcidOffset,
      AHeader.FDcidLength) then
      Exit(False);
    AHeader.FPnOffset := LReader.Position;
    Exit(True);
  end;

  // the invariant fields of a long header (RFC 8999 5.1)
  AHeader.FForm := TQuicHeaderForm.Long;
  if not LReader.TryReadUInt32(AHeader.FVersion) then
    Exit(False);
  if not (LReader.TryReadUInt8(LCidLength) and
    LReader.TryReadSpan(LCidLength, AHeader.FDcidOffset, AHeader.FDcidLength)) then
    Exit(False);
  if not (LReader.TryReadUInt8(LCidLength) and
    LReader.TryReadSpan(LCidLength, AHeader.FScidOffset, AHeader.FScidLength)) then
    Exit(False);

  if AHeader.FVersion = 0 then
  begin
    AHeader.FPacketType := TQuicPacketType.VersionNegotiation;
    Exit(True);
  end;
  if not TryGetPacketType(AHeader.FVersion, AHeader.FFirstByte shr LongTypeShift,
    AHeader.FPacketType) then
    Exit(True);
  // RFC 9000 17.2: a longer connection ID in these versions drops the packet
  if (AHeader.FDcidLength > MaxCidLength) or (AHeader.FScidLength > MaxCidLength) then
    Exit(False);
  if AHeader.FPacketType = TQuicPacketType.Retry then
    Exit(True);

  if AHeader.FPacketType = TQuicPacketType.Initial then
  begin
    if not (LReader.TryReadVarInt(LWireLength) and
      LReader.TryReadSpan(LWireLength, AHeader.FTokenOffset, AHeader.FTokenLength)) then
      Exit(False);
  end;
  if not (LReader.TryReadVarInt(LWireLength) and
    LReader.TryReadSpan(LWireLength, LSpanOffset, LSpanCount)) then
    Exit(False);
  AHeader.FPnOffset := LSpanOffset;
  AHeader.FLengthField := LSpanCount;
  AHeader.FPacketLength := LSpanOffset + LSpanCount - AOffset;
  Result := True;
end;

end.
