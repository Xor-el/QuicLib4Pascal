{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicRetryPacket;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicCommonTypes,
  SysUtils,
  QlpQuicExceptions,
  QlpQuicWriter,
  QlpQuicPacketHeader,
  QlpRetryIntegrity;

type
  /// <summary>
  /// A Retry packet (RFC 9000 17.2.5) as TryParse read it. The integrity tag is not checked here.
  /// Offsets index the array that was parsed. Pass by const or var.
  /// </summary>
  TQuicRetryPacket = record
  strict private
  var
    FVersion: UInt32;
    FFixedBit: Boolean;
    FDcidOffset, FDcidLength: Int32;
    FScidOffset, FScidLength: Int32;
    FTokenOffset, FTokenLength: Int32;
    FTagOffset: Int32;
  public
    /// <summary>The datagram is AData[AOffset .. AOffset + ALength). False for a packet to be
    /// discarded, among them one whose token is empty (RFC 9000 17.2.5.2).</summary>
    class function TryParse(const AData: TBytes; AOffset, ALength: Int32;
      out APacket: TQuicRetryPacket): Boolean; static;
    /// <summary>Writes the packet up to, not including, the integrity tag. ARandomByte fills the
    /// unused bits of the first byte. False when it does not fit.</summary>
    class function TryWriteWithoutTag(var AWriter: TQuicWriter; AVersion: UInt32;
      ARandomByte: Byte; const ADcid, AScid, AToken: TBytes): Boolean; static;

    property Version: UInt32 read FVersion;
    property FixedBit: Boolean read FFixedBit;
    property DcidOffset: Int32 read FDcidOffset;
    property DcidLength: Int32 read FDcidLength;
    property ScidOffset: Int32 read FScidOffset;
    property ScidLength: Int32 read FScidLength;
    property TokenOffset: Int32 read FTokenOffset;
    property TokenLength: Int32 read FTokenLength;
    property TagOffset: Int32 read FTagOffset;
  end;

implementation

resourcestring
  SInvalidFields =
    'a Retry needs a supported version, connection IDs of at most 20 bytes and a token';

{ TQuicRetryPacket }

class function TQuicRetryPacket.TryParse(const AData: TBytes; AOffset, ALength: Int32;
  out APacket: TQuicRetryPacket): Boolean;
var
  LHeader: TQuicPacketHeader;
  LTokenOffset: Int32;
begin
  APacket := Default(TQuicRetryPacket);
  if not (TQuicPacketHeader.TryParse(AData, AOffset, ALength, 0, LHeader) and
    (LHeader.PacketType = TQuicPacketType.Retry)) then
    Exit(False);
  LTokenOffset := LHeader.ScidOffset + LHeader.ScidLength;
  if AOffset + ALength - LTokenOffset <= TRetryIntegrity.TagLength then
    Exit(False);
  APacket.FVersion := LHeader.Version;
  APacket.FFixedBit := LHeader.FixedBit;
  APacket.FDcidOffset := LHeader.DcidOffset;
  APacket.FDcidLength := LHeader.DcidLength;
  APacket.FScidOffset := LHeader.ScidOffset;
  APacket.FScidLength := LHeader.ScidLength;
  APacket.FTagOffset := AOffset + ALength - TRetryIntegrity.TagLength;
  APacket.FTokenOffset := LTokenOffset;
  APacket.FTokenLength := APacket.FTagOffset - LTokenOffset;
  Result := True;
end;

class function TQuicRetryPacket.TryWriteWithoutTag(var AWriter: TQuicWriter; AVersion: UInt32;
  ARandomByte: Byte; const ADcid, AScid, AToken: TBytes): Boolean;
var
  LTypeBits: Byte;
  LDcidLength, LScidLength, LTokenLength: Int32;
begin
  LDcidLength := System.Length(ADcid);
  LScidLength := System.Length(AScid);
  LTokenLength := System.Length(AToken);
  if (not TQuicPacketHeader.TryGetTypeBits(AVersion, TQuicPacketType.Retry, LTypeBits)) or
    (LDcidLength > TQuicPacketHeader.MaxCidLength) or
    (LScidLength > TQuicPacketHeader.MaxCidLength) or (LTokenLength = 0) then
    raise EQuicArgumentException.CreateRes(@SInvalidFields);
  Result := Int64(1 + 4 + 1 + LDcidLength + 1 + LScidLength) + LTokenLength <= AWriter.Remaining;
  if not Result then
    Exit;
  AWriter.TryWriteUInt8($C0 or (LTypeBits shl 4) or (ARandomByte and $0F));
  AWriter.TryWriteUInt32(AVersion);
  AWriter.TryWriteUInt8(Byte(LDcidLength));
  AWriter.TryWriteBytes(ADcid, 0, LDcidLength);
  AWriter.TryWriteUInt8(Byte(LScidLength));
  AWriter.TryWriteBytes(AScid, 0, LScidLength);
  AWriter.TryWriteBytes(AToken, 0, LTokenLength);
end;

end.
