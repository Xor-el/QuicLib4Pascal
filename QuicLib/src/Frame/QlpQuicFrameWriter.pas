{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicFrameWriter;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicWriter,
  QlpQuicVarInt,
  QlpQuicPacketHeader,
  QlpAckRanges,
  QlpQuicFrameTypes,
  QlpQuicFrame;

type
  /// <summary>
  /// Encodes frames (RFC 9000 19, RFC 9221 4), each in its shortest form. A frame that does not
  /// fit is not written at all. Fields that break a rule of the encoding raise
  /// EQuicArgumentException.
  /// </summary>
  TQuicFrameWriter = class sealed(TObject)
  strict private
    class function WireType(const AFrame: TQuicFrame): UInt64; static;
    class function InData(const AData: TBytes; AOffset, ACount: Int32): Boolean; static;
    class procedure CheckFrame(const AData: TBytes; const AFrame: TQuicFrame); static;
    class function DecodedRanges(const AData: TBytes;
      const AFrame: TQuicFrame): TArray<TAckRange>; static;
  public
    /// <summary>The bytes AFrame takes. Its data, token, reason, path data, connection ID and
    /// reset token, and for an ACK its ranges, are spans of AData.</summary>
    class function EncodedSize(const AData: TBytes; const AFrame: TQuicFrame): Int32; static;
    class function TryWrite(var AWriter: TQuicWriter; const AData: TBytes;
      const AFrame: TQuicFrame): Boolean; static;
    /// <summary>The bytes of an ACK frame for the first ACount ranges, highest first. AAckDelay
    /// is the wire value, already divided by the ack_delay_exponent.</summary>
    class function AckSize(const ARanges: TArray<TAckRange>; ACount: Int32;
      AAckDelay: UInt64; AHasEcnCounts: Boolean; AEct0, AEct1, ACe: UInt64): Int32; static;
    class function TryWriteAck(var AWriter: TQuicWriter; const ARanges: TArray<TAckRange>;
      ACount: Int32; AAckDelay: UInt64; AHasEcnCounts: Boolean;
      AEct0, AEct1, ACe: UInt64): Boolean; static;
    /// <summary>The bytes before the data of a STREAM frame carrying ALength bytes.</summary>
    class function StreamHeaderSize(AStreamId, AOffset: UInt64; ALength: Int32;
      AHasLength: Boolean): Int32; static;
    class function CryptoHeaderSize(AOffset: UInt64; ALength: Int32): Int32; static;
    class function DatagramHeaderSize(ALength: Int32; AHasLength: Boolean): Int32; static;
  end;

implementation

resourcestring
  SInvalidFrame = 'invalid frame fields';

{ TQuicFrameWriter }

class function TQuicFrameWriter.WireType(const AFrame: TQuicFrame): UInt64;
begin
  case AFrame.Kind of
    TQuicFrameKind.Padding:
      Result := TQuicFrameTypes.Padding;
    TQuicFrameKind.Ping:
      Result := TQuicFrameTypes.Ping;
    TQuicFrameKind.Ack:
      if AFrame.HasEcnCounts then
        Result := TQuicFrameTypes.AckEcn
      else
        Result := TQuicFrameTypes.Ack;
    TQuicFrameKind.ResetStream:
      Result := TQuicFrameTypes.ResetStream;
    TQuicFrameKind.StopSending:
      Result := TQuicFrameTypes.StopSending;
    TQuicFrameKind.Crypto:
      Result := TQuicFrameTypes.Crypto;
    TQuicFrameKind.NewToken:
      Result := TQuicFrameTypes.NewToken;
    TQuicFrameKind.Stream:
      begin
        Result := TQuicFrameTypes.Stream;
        if AFrame.Fin then
          Result := Result or TQuicFrameTypes.StreamFinBit;
        if AFrame.HasLength then
          Result := Result or TQuicFrameTypes.StreamLengthBit;
        if AFrame.Offset > 0 then
          Result := Result or TQuicFrameTypes.StreamOffsetBit;
      end;
    TQuicFrameKind.MaxData:
      Result := TQuicFrameTypes.MaxData;
    TQuicFrameKind.MaxStreamData:
      Result := TQuicFrameTypes.MaxStreamData;
    TQuicFrameKind.MaxStreams:
      if AFrame.Bidirectional then
        Result := TQuicFrameTypes.MaxStreamsBidi
      else
        Result := TQuicFrameTypes.MaxStreamsUni;
    TQuicFrameKind.DataBlocked:
      Result := TQuicFrameTypes.DataBlocked;
    TQuicFrameKind.StreamDataBlocked:
      Result := TQuicFrameTypes.StreamDataBlocked;
    TQuicFrameKind.StreamsBlocked:
      if AFrame.Bidirectional then
        Result := TQuicFrameTypes.StreamsBlockedBidi
      else
        Result := TQuicFrameTypes.StreamsBlockedUni;
    TQuicFrameKind.NewConnectionId:
      Result := TQuicFrameTypes.NewConnectionId;
    TQuicFrameKind.RetireConnectionId:
      Result := TQuicFrameTypes.RetireConnectionId;
    TQuicFrameKind.PathChallenge:
      Result := TQuicFrameTypes.PathChallenge;
    TQuicFrameKind.PathResponse:
      Result := TQuicFrameTypes.PathResponse;
    TQuicFrameKind.ConnectionClose:
      if AFrame.IsApplication then
        Result := TQuicFrameTypes.ApplicationClose
      else
        Result := TQuicFrameTypes.ConnectionClose;
    TQuicFrameKind.HandshakeDone:
      Result := TQuicFrameTypes.HandshakeDone;
    TQuicFrameKind.Datagram:
      if AFrame.HasLength then
        Result := TQuicFrameTypes.DatagramWithLength
      else
        Result := TQuicFrameTypes.Datagram;
  else
    raise EQuicArgumentException.CreateRes(@SInvalidFrame);
  end;
end;

class function TQuicFrameWriter.InData(const AData: TBytes; AOffset, ACount: Int32): Boolean;
begin
  Result := (AOffset >= 0) and (ACount >= 0) and
    (Int64(AOffset) + ACount <= System.Length(AData));
end;

class procedure TQuicFrameWriter.CheckFrame(const AData: TBytes; const AFrame: TQuicFrame);
var
  LValid: Boolean;
begin
  case AFrame.Kind of
    TQuicFrameKind.Padding:
      LValid := AFrame.DataLength >= 1;
    TQuicFrameKind.Crypto, TQuicFrameKind.Stream:
      LValid := InData(AData, AFrame.DataOffset, AFrame.DataLength) and
        (AFrame.Offset <= TQuicVarInt.MaxValue) and
        (UInt64(AFrame.DataLength) <= TQuicVarInt.MaxValue - AFrame.Offset);
    TQuicFrameKind.NewToken:
      LValid := InData(AData, AFrame.DataOffset, AFrame.DataLength) and (AFrame.DataLength > 0);
    TQuicFrameKind.Datagram, TQuicFrameKind.ConnectionClose:
      LValid := InData(AData, AFrame.DataOffset, AFrame.DataLength);
    TQuicFrameKind.PathChallenge, TQuicFrameKind.PathResponse:
      LValid := InData(AData, AFrame.DataOffset, AFrame.DataLength) and
        (AFrame.DataLength = TQuicFrameTypes.PathDataLength);
    TQuicFrameKind.MaxStreams, TQuicFrameKind.StreamsBlocked:
      LValid := AFrame.Limit <= TQuicFrameTypes.MaxStreamCount;
    TQuicFrameKind.NewConnectionId:
      LValid := (AFrame.RetirePriorTo <= AFrame.SequenceNumber) and
        (AFrame.ConnectionIdLength >= 1) and
        (AFrame.ConnectionIdLength <= TQuicPacketHeader.MaxCidLength) and
        InData(AData, AFrame.ConnectionIdOffset, AFrame.ConnectionIdLength) and
        InData(AData, AFrame.ResetTokenOffset, TQuicPacketHeader.StatelessResetTokenLength);
  else
    LValid := True;
  end;
  if not LValid then
    raise EQuicArgumentException.CreateRes(@SInvalidFrame);
end;

class function TQuicFrameWriter.DecodedRanges(const AData: TBytes;
  const AFrame: TQuicFrame): TArray<TAckRange>;
var
  LRanges: TAckRanges;
  LI: Int32;
begin
  // each pair takes at least two bytes of the packet
  if (AFrame.AckRangeCount < 0) or (AFrame.AckRangeCount > System.Length(AData) div 2) then
    raise EQuicArgumentException.CreateRes(@SInvalidFrame);
  LRanges := TAckRanges.Create(AData, AFrame.AckRangeOffset, System.Length(AData),
    AFrame.LargestAcknowledged, UInt64(AFrame.AckRangeCount));
  Result := nil;
  SetLength(Result, AFrame.AckRangeCount + 1);
  for LI := 0 to AFrame.AckRangeCount do
    if not LRanges.TryNext(Result[LI].Smallest, Result[LI].Largest) then
      raise EQuicArgumentException.CreateRes(@SInvalidFrame);
end;

class function TQuicFrameWriter.StreamHeaderSize(AStreamId, AOffset: UInt64; ALength: Int32;
  AHasLength: Boolean): Int32;
begin
  Result := 1 + TQuicVarInt.EncodedLength(AStreamId);
  if AOffset > 0 then
    Inc(Result, TQuicVarInt.EncodedLength(AOffset));
  if AHasLength then
    Inc(Result, TQuicVarInt.EncodedLength(UInt64(ALength)));
end;

class function TQuicFrameWriter.CryptoHeaderSize(AOffset: UInt64; ALength: Int32): Int32;
begin
  Result := 1 + TQuicVarInt.EncodedLength(AOffset) + TQuicVarInt.EncodedLength(UInt64(ALength));
end;

class function TQuicFrameWriter.DatagramHeaderSize(ALength: Int32;
  AHasLength: Boolean): Int32;
begin
  Result := 1;
  if AHasLength then
    Inc(Result, TQuicVarInt.EncodedLength(UInt64(ALength)));
end;

class function TQuicFrameWriter.AckSize(const ARanges: TArray<TAckRange>; ACount: Int32;
  AAckDelay: UInt64; AHasEcnCounts: Boolean; AEct0, AEct1, ACe: UInt64): Int32;
begin
  Result := TAckRanges.EncodedSize(ARanges, ACount);
  Inc(Result, 1 + TQuicVarInt.EncodedLength(ARanges[0].Largest) +
    TQuicVarInt.EncodedLength(AAckDelay) + TQuicVarInt.EncodedLength(UInt64(ACount - 1)));
  if AHasEcnCounts then
    Inc(Result, TQuicVarInt.EncodedLength(AEct0) + TQuicVarInt.EncodedLength(AEct1) +
      TQuicVarInt.EncodedLength(ACe));
end;

class function TQuicFrameWriter.TryWriteAck(var AWriter: TQuicWriter;
  const ARanges: TArray<TAckRange>; ACount: Int32; AAckDelay: UInt64; AHasEcnCounts: Boolean;
  AEct0, AEct1, ACe: UInt64): Boolean;
begin
  Result := AckSize(ARanges, ACount, AAckDelay, AHasEcnCounts, AEct0, AEct1, ACe) <=
    AWriter.Remaining;
  if not Result then
    Exit;
  if AHasEcnCounts then
    AWriter.TryWriteVarInt(TQuicFrameTypes.AckEcn)
  else
    AWriter.TryWriteVarInt(TQuicFrameTypes.Ack);
  AWriter.TryWriteVarInt(ARanges[0].Largest);
  AWriter.TryWriteVarInt(AAckDelay);
  AWriter.TryWriteVarInt(UInt64(ACount - 1));
  TAckRanges.TryWrite(AWriter, ARanges, ACount);
  if AHasEcnCounts then
  begin
    AWriter.TryWriteVarInt(AEct0);
    AWriter.TryWriteVarInt(AEct1);
    AWriter.TryWriteVarInt(ACe);
  end;
end;

class function TQuicFrameWriter.EncodedSize(const AData: TBytes;
  const AFrame: TQuicFrame): Int32;
var
  LRanges: TArray<TAckRange>;
begin
  CheckFrame(AData, AFrame);
  // every frame type here fits one byte
  Result := 1;
  case AFrame.Kind of
    TQuicFrameKind.Padding:
      Result := AFrame.DataLength;
    TQuicFrameKind.Ack:
      begin
        LRanges := DecodedRanges(AData, AFrame);
        Result := AckSize(LRanges, System.Length(LRanges), AFrame.AckDelay, AFrame.HasEcnCounts,
          AFrame.Ect0, AFrame.Ect1, AFrame.Ce);
      end;
    TQuicFrameKind.ResetStream:
      Inc(Result, TQuicVarInt.EncodedLength(AFrame.StreamId) +
        TQuicVarInt.EncodedLength(AFrame.ErrorCode) +
        TQuicVarInt.EncodedLength(AFrame.FinalSize));
    TQuicFrameKind.StopSending:
      Inc(Result, TQuicVarInt.EncodedLength(AFrame.StreamId) +
        TQuicVarInt.EncodedLength(AFrame.ErrorCode));
    TQuicFrameKind.Crypto:
      Result := CryptoHeaderSize(AFrame.Offset, AFrame.DataLength) + AFrame.DataLength;
    TQuicFrameKind.NewToken:
      Inc(Result, TQuicVarInt.EncodedLength(UInt64(AFrame.DataLength)) + AFrame.DataLength);
    TQuicFrameKind.Stream:
      Result := StreamHeaderSize(AFrame.StreamId, AFrame.Offset, AFrame.DataLength,
        AFrame.HasLength) + AFrame.DataLength;
    TQuicFrameKind.MaxData, TQuicFrameKind.MaxStreams, TQuicFrameKind.DataBlocked,
      TQuicFrameKind.StreamsBlocked:
      Inc(Result, TQuicVarInt.EncodedLength(AFrame.Limit));
    TQuicFrameKind.MaxStreamData, TQuicFrameKind.StreamDataBlocked:
      Inc(Result, TQuicVarInt.EncodedLength(AFrame.StreamId) +
        TQuicVarInt.EncodedLength(AFrame.Limit));
    TQuicFrameKind.NewConnectionId:
      Inc(Result, TQuicVarInt.EncodedLength(AFrame.SequenceNumber) +
        TQuicVarInt.EncodedLength(AFrame.RetirePriorTo) + 1 + AFrame.ConnectionIdLength +
        TQuicPacketHeader.StatelessResetTokenLength);
    TQuicFrameKind.RetireConnectionId:
      Inc(Result, TQuicVarInt.EncodedLength(AFrame.SequenceNumber));
    TQuicFrameKind.PathChallenge, TQuicFrameKind.PathResponse:
      Inc(Result, TQuicFrameTypes.PathDataLength);
    TQuicFrameKind.ConnectionClose:
      begin
        Inc(Result, TQuicVarInt.EncodedLength(AFrame.ErrorCode) +
          TQuicVarInt.EncodedLength(UInt64(AFrame.DataLength)) + AFrame.DataLength);
        if not AFrame.IsApplication then
          Inc(Result, TQuicVarInt.EncodedLength(AFrame.CausingFrameType));
      end;
    TQuicFrameKind.Datagram:
      Result := DatagramHeaderSize(AFrame.DataLength, AFrame.HasLength) + AFrame.DataLength;
  end;
end;

class function TQuicFrameWriter.TryWrite(var AWriter: TQuicWriter; const AData: TBytes;
  const AFrame: TQuicFrame): Boolean;
var
  LRanges: TArray<TAckRange>;
begin
  Result := EncodedSize(AData, AFrame) <= AWriter.Remaining;
  if not Result then
    Exit;
  case AFrame.Kind of
    TQuicFrameKind.Padding:
      AWriter.TryWriteZeros(AFrame.DataLength);
    TQuicFrameKind.Ack:
      begin
        LRanges := DecodedRanges(AData, AFrame);
        TryWriteAck(AWriter, LRanges, System.Length(LRanges), AFrame.AckDelay,
          AFrame.HasEcnCounts, AFrame.Ect0, AFrame.Ect1, AFrame.Ce);
      end;
  else
    AWriter.TryWriteVarInt(WireType(AFrame));
  end;

  case AFrame.Kind of
    TQuicFrameKind.ResetStream:
      begin
        AWriter.TryWriteVarInt(AFrame.StreamId);
        AWriter.TryWriteVarInt(AFrame.ErrorCode);
        AWriter.TryWriteVarInt(AFrame.FinalSize);
      end;
    TQuicFrameKind.StopSending:
      begin
        AWriter.TryWriteVarInt(AFrame.StreamId);
        AWriter.TryWriteVarInt(AFrame.ErrorCode);
      end;
    TQuicFrameKind.Crypto:
      begin
        AWriter.TryWriteVarInt(AFrame.Offset);
        AWriter.TryWriteVarInt(UInt64(AFrame.DataLength));
        AWriter.TryWriteBytes(AData, AFrame.DataOffset, AFrame.DataLength);
      end;
    TQuicFrameKind.NewToken:
      begin
        AWriter.TryWriteVarInt(UInt64(AFrame.DataLength));
        AWriter.TryWriteBytes(AData, AFrame.DataOffset, AFrame.DataLength);
      end;
    TQuicFrameKind.Stream:
      begin
        AWriter.TryWriteVarInt(AFrame.StreamId);
        if AFrame.Offset > 0 then
          AWriter.TryWriteVarInt(AFrame.Offset);
        if AFrame.HasLength then
          AWriter.TryWriteVarInt(UInt64(AFrame.DataLength));
        AWriter.TryWriteBytes(AData, AFrame.DataOffset, AFrame.DataLength);
      end;
    TQuicFrameKind.MaxData, TQuicFrameKind.MaxStreams, TQuicFrameKind.DataBlocked,
      TQuicFrameKind.StreamsBlocked:
      AWriter.TryWriteVarInt(AFrame.Limit);
    TQuicFrameKind.MaxStreamData, TQuicFrameKind.StreamDataBlocked:
      begin
        AWriter.TryWriteVarInt(AFrame.StreamId);
        AWriter.TryWriteVarInt(AFrame.Limit);
      end;
    TQuicFrameKind.NewConnectionId:
      begin
        AWriter.TryWriteVarInt(AFrame.SequenceNumber);
        AWriter.TryWriteVarInt(AFrame.RetirePriorTo);
        AWriter.TryWriteUInt8(Byte(AFrame.ConnectionIdLength));
        AWriter.TryWriteBytes(AData, AFrame.ConnectionIdOffset, AFrame.ConnectionIdLength);
        AWriter.TryWriteBytes(AData, AFrame.ResetTokenOffset,
          TQuicPacketHeader.StatelessResetTokenLength);
      end;
    TQuicFrameKind.RetireConnectionId:
      AWriter.TryWriteVarInt(AFrame.SequenceNumber);
    TQuicFrameKind.PathChallenge, TQuicFrameKind.PathResponse:
      AWriter.TryWriteBytes(AData, AFrame.DataOffset, TQuicFrameTypes.PathDataLength);
    TQuicFrameKind.ConnectionClose:
      begin
        AWriter.TryWriteVarInt(AFrame.ErrorCode);
        if not AFrame.IsApplication then
          AWriter.TryWriteVarInt(AFrame.CausingFrameType);
        AWriter.TryWriteVarInt(UInt64(AFrame.DataLength));
        AWriter.TryWriteBytes(AData, AFrame.DataOffset, AFrame.DataLength);
      end;
    TQuicFrameKind.Datagram:
      begin
        if AFrame.HasLength then
          AWriter.TryWriteVarInt(UInt64(AFrame.DataLength));
        AWriter.TryWriteBytes(AData, AFrame.DataOffset, AFrame.DataLength);
      end;
  end;
end;

end.
