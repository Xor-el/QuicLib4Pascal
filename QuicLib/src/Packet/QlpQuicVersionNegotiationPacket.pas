{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicVersionNegotiationPacket;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicReader,
  QlpQuicWriter;

type
  /// <summary>
  /// A Version Negotiation packet (RFC 8999 6, RFC 9000 17.2.1) as TryParse read it. Offsets
  /// index the array that was parsed. Its connection IDs may be up to 255 bytes. Pass by const
  /// or var.
  /// </summary>
  TQuicVersionNegotiationPacket = record
  strict private
  var
    FDcidOffset, FDcidLength: Int32;
    FScidOffset, FScidLength: Int32;
    FVersions: TArray<UInt32>;
    function GetVersionCount: Int32;
    function GetVersion(AIndex: Int32): UInt32;
  public
    /// <summary>The datagram is AData[AOffset .. AOffset + ALength). False for a packet to be
    /// ignored: not version 0, or a version list that is empty or truncated.</summary>
    class function TryParse(const AData: TBytes; AOffset, ALength: Int32;
      out APacket: TQuicVersionNegotiationPacket): Boolean; static;
    /// <summary>Writes a packet answering a packet whose Source and Destination Connection IDs
    /// are ADcid and AScid. ARandomByte fills the unused bits of the first byte. False when it
    /// does not fit.</summary>
    class function TryWrite(var AWriter: TQuicWriter; ARandomByte: Byte;
      const ADcid, AScid: TBytes; const AVersions: TArray<UInt32>): Boolean; static;

    property DcidOffset: Int32 read FDcidOffset;
    property DcidLength: Int32 read FDcidLength;
    property ScidOffset: Int32 read FScidOffset;
    property ScidLength: Int32 read FScidLength;
    property VersionCount: Int32 read GetVersionCount;
    /// <summary>The versions listed, 0 to VersionCount - 1. Raises EQuicArgumentException for
    /// another index.</summary>
    property Versions[AIndex: Int32]: UInt32 read GetVersion;
  end;

implementation

resourcestring
  SInvalidFields = 'connection IDs are at most 255 bytes and a version list is not empty';
  SNoSuchVersion = 'there is no version %d in the list';

const
  // the header form bit and, as RFC 9000 17.2.1 advises, the 0x40 bit
  FirstByteBase = $C0;

{ TQuicVersionNegotiationPacket }

class function TQuicVersionNegotiationPacket.TryParse(const AData: TBytes;
  AOffset, ALength: Int32; out APacket: TQuicVersionNegotiationPacket): Boolean;
var
  LReader: TQuicReader;
  LFirst, LCidLength: Byte;
  LVersion: UInt32;
  LI: Int32;
begin
  APacket := Default(TQuicVersionNegotiationPacket);
  LReader := TQuicReader.Create(AData, AOffset, ALength);
  if not (LReader.TryReadUInt8(LFirst) and ((LFirst and $80) <> 0) and
    LReader.TryReadUInt32(LVersion) and (LVersion = 0)) then
    Exit(False);
  if not (LReader.TryReadUInt8(LCidLength) and
    LReader.TryReadSpan(LCidLength, APacket.FDcidOffset, APacket.FDcidLength)) then
    Exit(False);
  if not (LReader.TryReadUInt8(LCidLength) and
    LReader.TryReadSpan(LCidLength, APacket.FScidOffset, APacket.FScidLength)) then
    Exit(False);
  if (LReader.Remaining = 0) or ((LReader.Remaining and 3) <> 0) then
    Exit(False);
  SetLength(APacket.FVersions, LReader.Remaining shr 2);
  for LI := 0 to System.Length(APacket.FVersions) - 1 do
    if not LReader.TryReadUInt32(APacket.FVersions[LI]) then
      Exit(False);
  Result := True;
end;

function TQuicVersionNegotiationPacket.GetVersionCount: Int32;
begin
  Result := System.Length(FVersions);
end;

function TQuicVersionNegotiationPacket.GetVersion(AIndex: Int32): UInt32;
begin
  if (AIndex < 0) or (AIndex >= System.Length(FVersions)) then
    raise EQuicArgumentException.CreateResFmt(@SNoSuchVersion, [AIndex]);
  Result := FVersions[AIndex];
end;

class function TQuicVersionNegotiationPacket.TryWrite(var AWriter: TQuicWriter;
  ARandomByte: Byte; const ADcid, AScid: TBytes; const AVersions: TArray<UInt32>): Boolean;
var
  LDcidLength, LScidLength: Int32;
  LSize: Int64;
  LI: Int32;
begin
  LDcidLength := System.Length(ADcid);
  LScidLength := System.Length(AScid);
  if (LDcidLength > 255) or (LScidLength > 255) or (System.Length(AVersions) = 0) then
    raise EQuicArgumentException.CreateRes(@SInvalidFields);
  LSize := 1 + 4 + 1 + LDcidLength + 1 + LScidLength + Int64(4) * System.Length(AVersions);
  Result := LSize <= AWriter.Remaining;
  if not Result then
    Exit;
  AWriter.TryWriteUInt8(FirstByteBase or (ARandomByte and $3F));
  AWriter.TryWriteUInt32(0);
  AWriter.TryWriteUInt8(Byte(LDcidLength));
  AWriter.TryWriteBytes(ADcid, 0, LDcidLength);
  AWriter.TryWriteUInt8(Byte(LScidLength));
  AWriter.TryWriteBytes(AScid, 0, LScidLength);
  for LI := 0 to System.Length(AVersions) - 1 do
    AWriter.TryWriteUInt32(AVersions[LI]);
end;

end.
