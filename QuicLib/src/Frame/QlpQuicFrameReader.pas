{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicFrameReader;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicCommonTypes,
  SysUtils,
  QlpQuicExceptions,
  QlpQuicReader,
  QlpQuicVarInt,
  QlpQuicTransportErrorCodes,
  QlpQuicPacketHeader,
  QlpAckRanges,
  QlpQuicFrameTypes,
  QlpQuicFrame;

type
  /// <summary>
  /// Decodes the frames of one unprotected packet payload, checking each against the packet
  /// type (RFC 9000 12.4 table 3, RFC 9221 4). Pass it by var.
  /// </summary>
  TQuicFrameReader = record
  strict private
  var
    FData: TBytes;
    FReader: TQuicReader;
    FLimit: Int32;
    FPacketType: TQuicPacketType;
    FHasFrame: Boolean;
    FError: UInt64;
    class function TryGetKind(AFrameType: UInt64; out AKind: TQuicFrameKind): Boolean; static;
    class function IsPermitted(AFrameType: UInt64; AKind: TQuicFrameKind;
      APacketType: TQuicPacketType): Boolean; static;
    function TryReadPrefixed(out AOffset, ACount: Int32): Boolean;
    function TryReadBytes(ACount: Int32; out AOffset: Int32): Boolean;
    procedure ReadPadding(var AFrame: TQuicFrame);
    function TryReadAck(var AFrame: TQuicFrame): Boolean;
    function TryReadStream(var AFrame: TQuicFrame): Boolean;
    function TryReadNewConnectionId(var AFrame: TQuicFrame): Boolean;
    function TryReadBody(var AFrame: TQuicFrame): Boolean;
  public
    /// <summary>The frames in AData[AOffset .. AOffset + ALength) of a packet of APacketType:
    /// Initial, ZeroRtt, Handshake or OneRtt.</summary>
    class function Create(const AData: TBytes; AOffset, ALength: Int32;
      APacketType: TQuicPacketType): TQuicFrameReader; static;
    /// <summary>Makes this reader the one Create gives, in place.</summary>
    procedure Init(const AData: TBytes; AOffset, ALength: Int32;
      APacketType: TQuicPacketType);
    /// <summary>
    /// The next frame. False at the end of the payload, with AError NoError, or on an error
    /// that stops the walk: PROTOCOL_VIOLATION for a payload with no frames or a frame the
    /// packet type does not permit, FRAME_ENCODING_ERROR for an unknown or malformed frame (RFC
    /// 9000 12.4). On an error AFrame.FrameType holds the type read, if any.
    /// </summary>
    function TryNext(out AFrame: TQuicFrame; out AError: UInt64): Boolean;
  end;

implementation

resourcestring
  SInvalidPacketType = 'only Initial, 0-RTT, Handshake and 1-RTT packets carry frames';

const
  // the largest offset a stream can deliver (RFC 9000 19.8)
  MaxStreamOffset = TQuicVarInt.MaxValue;

{ TQuicFrameReader }

class function TQuicFrameReader.Create(const AData: TBytes; AOffset, ALength: Int32;
  APacketType: TQuicPacketType): TQuicFrameReader;
begin
  Result.Init(AData, AOffset, ALength, APacketType);
end;

procedure TQuicFrameReader.Init(const AData: TBytes; AOffset, ALength: Int32;
  APacketType: TQuicPacketType);
begin
  if not (APacketType in [TQuicPacketType.Initial, TQuicPacketType.ZeroRtt,
    TQuicPacketType.Handshake, TQuicPacketType.OneRtt]) then
    raise EQuicArgumentException.CreateRes(@SInvalidPacketType);
  FData := AData;
  FReader.Init(AData, AOffset, ALength);
  FLimit := AOffset + ALength;
  FPacketType := APacketType;
  FHasFrame := False;
  FError := TQuicTransportErrorCodes.NoError;
end;

class function TQuicFrameReader.TryGetKind(AFrameType: UInt64;
  out AKind: TQuicFrameKind): Boolean;
const
  Kinds: array[0..$1E] of TQuicFrameKind = (TQuicFrameKind.Padding, TQuicFrameKind.Ping,
    TQuicFrameKind.Ack, TQuicFrameKind.Ack, TQuicFrameKind.ResetStream,
    TQuicFrameKind.StopSending, TQuicFrameKind.Crypto, TQuicFrameKind.NewToken,
    TQuicFrameKind.Stream, TQuicFrameKind.Stream, TQuicFrameKind.Stream,
    TQuicFrameKind.Stream, TQuicFrameKind.Stream, TQuicFrameKind.Stream,
    TQuicFrameKind.Stream, TQuicFrameKind.Stream, TQuicFrameKind.MaxData,
    TQuicFrameKind.MaxStreamData, TQuicFrameKind.MaxStreams, TQuicFrameKind.MaxStreams,
    TQuicFrameKind.DataBlocked, TQuicFrameKind.StreamDataBlocked,
    TQuicFrameKind.StreamsBlocked, TQuicFrameKind.StreamsBlocked,
    TQuicFrameKind.NewConnectionId, TQuicFrameKind.RetireConnectionId,
    TQuicFrameKind.PathChallenge, TQuicFrameKind.PathResponse,
    TQuicFrameKind.ConnectionClose, TQuicFrameKind.ConnectionClose,
    TQuicFrameKind.HandshakeDone);
begin
  Result := True;
  if AFrameType <= High(Kinds) then
    AKind := Kinds[Int32(AFrameType)]
  else if (AFrameType = TQuicFrameTypes.Datagram) or
    (AFrameType = TQuicFrameTypes.DatagramWithLength) then
    AKind := TQuicFrameKind.Datagram
  else
  begin
    AKind := TQuicFrameKind.Padding;
    Result := False;
  end;
end;

class function TQuicFrameReader.IsPermitted(AFrameType: UInt64; AKind: TQuicFrameKind;
  APacketType: TQuicPacketType): Boolean;
begin
  case APacketType of
    TQuicPacketType.Initial, TQuicPacketType.Handshake:
      // only the transport variant of CONNECTION_CLOSE
      Result := (AKind in [TQuicFrameKind.Padding, TQuicFrameKind.Ping, TQuicFrameKind.Ack,
        TQuicFrameKind.Crypto]) or (AFrameType = TQuicFrameTypes.ConnectionClose);
    TQuicPacketType.ZeroRtt:
      Result := not (AKind in [TQuicFrameKind.Ack, TQuicFrameKind.Crypto,
        TQuicFrameKind.NewToken, TQuicFrameKind.PathResponse, TQuicFrameKind.HandshakeDone]);
  else
    Result := True;
  end;
end;

function TQuicFrameReader.TryReadPrefixed(out AOffset, ACount: Int32): Boolean;
var
  LLength: UInt64;
begin
  AOffset := 0;
  ACount := 0;
  Result := FReader.TryReadVarInt(LLength) and FReader.TryReadSpan(LLength, AOffset, ACount);
end;

function TQuicFrameReader.TryReadBytes(ACount: Int32; out AOffset: Int32): Boolean;
var
  LCount: Int32;
begin
  Result := FReader.TryReadSpan(UInt64(ACount), AOffset, LCount);
end;

procedure TQuicFrameReader.ReadPadding(var AFrame: TQuicFrame);
var
  LOffset, LCount, LRun: Int32;
begin
  // a run of padding is one frame: a padded packet costs one step
  LRun := 0;
  while (FReader.Position + LRun < FLimit) and (FData[FReader.Position + LRun] = 0) do
    Inc(LRun);
  if FReader.TryReadSpan(UInt64(LRun), LOffset, LCount) then
    AFrame.DataLength := LRun + 1;
end;

function TQuicFrameReader.TryReadAck(var AFrame: TQuicFrame): Boolean;
var
  LCount: UInt64;
  LRanges: TAckRanges;
  LSmallest, LLargest: UInt64;
  LOffset, LLength: Int32;
begin
  if not (FReader.TryReadVarInt(AFrame.LargestAcknowledged) and
    FReader.TryReadVarInt(AFrame.AckDelay) and FReader.TryReadVarInt(LCount)) then
    Exit(False);
  // every pair takes at least two bytes
  if LCount > UInt64(FReader.Remaining) div 2 then
    Exit(False);
  AFrame.AckRangeOffset := FReader.Position;
  AFrame.AckRangeCount := Int32(LCount);
  LRanges := TAckRanges.Create(FData, FReader.Position, FLimit, AFrame.LargestAcknowledged,
    LCount);
  while LRanges.TryNext(LSmallest, LLargest) do
    ;
  if LRanges.Failed then
    Exit(False);
  if not FReader.TryReadSpan(UInt64(LRanges.Position - FReader.Position), LOffset,
    LLength) then
    Exit(False);
  AFrame.HasEcnCounts := AFrame.FrameType = TQuicFrameTypes.AckEcn;
  Result := (not AFrame.HasEcnCounts) or (FReader.TryReadVarInt(AFrame.Ect0) and
    FReader.TryReadVarInt(AFrame.Ect1) and FReader.TryReadVarInt(AFrame.Ce));
end;

function TQuicFrameReader.TryReadStream(var AFrame: TQuicFrame): Boolean;
var
  LLength: Int32;
begin
  AFrame.Fin := (AFrame.FrameType and TQuicFrameTypes.StreamFinBit) <> 0;
  AFrame.HasLength := (AFrame.FrameType and TQuicFrameTypes.StreamLengthBit) <> 0;
  if not FReader.TryReadVarInt(AFrame.StreamId) then
    Exit(False);
  if ((AFrame.FrameType and TQuicFrameTypes.StreamOffsetBit) <> 0) and
    (not FReader.TryReadVarInt(AFrame.Offset)) then
    Exit(False);
  if AFrame.HasLength then
    Result := TryReadPrefixed(AFrame.DataOffset, AFrame.DataLength)
  else
  begin
    LLength := FReader.Remaining;
    Result := FReader.TryReadSpan(UInt64(LLength), AFrame.DataOffset, AFrame.DataLength);
  end;
  // the final offset of the data must stay a variable-length integer (RFC 9000 19.8)
  Result := Result and (UInt64(AFrame.DataLength) <= MaxStreamOffset - AFrame.Offset);
end;

function TQuicFrameReader.TryReadNewConnectionId(var AFrame: TQuicFrame): Boolean;
var
  LLength: Byte;
begin
  if not (FReader.TryReadVarInt(AFrame.SequenceNumber) and
    FReader.TryReadVarInt(AFrame.RetirePriorTo)) then
    Exit(False);
  if AFrame.RetirePriorTo > AFrame.SequenceNumber then
    Exit(False);
  if not (FReader.TryReadUInt8(LLength) and (LLength >= 1) and
    (LLength <= TQuicPacketHeader.MaxCidLength)) then
    Exit(False);
  AFrame.ConnectionIdLength := LLength;
  Result := TryReadBytes(LLength, AFrame.ConnectionIdOffset) and
    TryReadBytes(TQuicPacketHeader.StatelessResetTokenLength, AFrame.ResetTokenOffset);
end;

function TQuicFrameReader.TryReadBody(var AFrame: TQuicFrame): Boolean;
begin
  case AFrame.Kind of
    TQuicFrameKind.Padding:
      begin
        ReadPadding(AFrame);
        Result := True;
      end;
    TQuicFrameKind.Ping, TQuicFrameKind.HandshakeDone:
      Result := True;
    TQuicFrameKind.Ack:
      Result := TryReadAck(AFrame);
    TQuicFrameKind.ResetStream:
      Result := FReader.TryReadVarInt(AFrame.StreamId) and
        FReader.TryReadVarInt(AFrame.ErrorCode) and FReader.TryReadVarInt(AFrame.FinalSize);
    TQuicFrameKind.StopSending:
      Result := FReader.TryReadVarInt(AFrame.StreamId) and
        FReader.TryReadVarInt(AFrame.ErrorCode);
    TQuicFrameKind.Crypto:
      // offset plus length stays within the stream offsets (RFC 9000 19.6)
      Result := FReader.TryReadVarInt(AFrame.Offset) and
        TryReadPrefixed(AFrame.DataOffset, AFrame.DataLength) and
        (UInt64(AFrame.DataLength) <= MaxStreamOffset - AFrame.Offset);
    TQuicFrameKind.NewToken:
      Result := TryReadPrefixed(AFrame.DataOffset, AFrame.DataLength) and
        (AFrame.DataLength > 0);
    TQuicFrameKind.Stream:
      Result := TryReadStream(AFrame);
    TQuicFrameKind.MaxData, TQuicFrameKind.DataBlocked:
      Result := FReader.TryReadVarInt(AFrame.Limit);
    TQuicFrameKind.MaxStreamData, TQuicFrameKind.StreamDataBlocked:
      Result := FReader.TryReadVarInt(AFrame.StreamId) and
        FReader.TryReadVarInt(AFrame.Limit);
    TQuicFrameKind.MaxStreams, TQuicFrameKind.StreamsBlocked:
      begin
        AFrame.Bidirectional := (AFrame.FrameType = TQuicFrameTypes.MaxStreamsBidi) or
          (AFrame.FrameType = TQuicFrameTypes.StreamsBlockedBidi);
        Result := FReader.TryReadVarInt(AFrame.Limit) and
          (AFrame.Limit <= TQuicFrameTypes.MaxStreamCount);
      end;
    TQuicFrameKind.NewConnectionId:
      Result := TryReadNewConnectionId(AFrame);
    TQuicFrameKind.RetireConnectionId:
      Result := FReader.TryReadVarInt(AFrame.SequenceNumber);
    TQuicFrameKind.PathChallenge, TQuicFrameKind.PathResponse:
      begin
        AFrame.DataLength := TQuicFrameTypes.PathDataLength;
        Result := TryReadBytes(TQuicFrameTypes.PathDataLength, AFrame.DataOffset);
      end;
    TQuicFrameKind.ConnectionClose:
      begin
        AFrame.IsApplication := AFrame.FrameType = TQuicFrameTypes.ApplicationClose;
        Result := FReader.TryReadVarInt(AFrame.ErrorCode) and
          (AFrame.IsApplication or FReader.TryReadVarInt(AFrame.CausingFrameType)) and
          TryReadPrefixed(AFrame.DataOffset, AFrame.DataLength);
      end;
    TQuicFrameKind.Datagram:
      begin
        AFrame.HasLength := AFrame.FrameType = TQuicFrameTypes.DatagramWithLength;
        if AFrame.HasLength then
          Result := TryReadPrefixed(AFrame.DataOffset, AFrame.DataLength)
        else
          Result := FReader.TryReadSpan(UInt64(FReader.Remaining), AFrame.DataOffset,
            AFrame.DataLength);
      end;
  else
    Result := False;
  end;
end;

function TQuicFrameReader.TryNext(out AFrame: TQuicFrame; out AError: UInt64): Boolean;
var
  LStart: Int32;
  LFrameType: UInt64;
  LKind: TQuicFrameKind;
begin
  AFrame := Default(TQuicFrame);
  AError := FError;
  if FError <> TQuicTransportErrorCodes.NoError then
    Exit(False);
  LStart := FReader.Position;
  if FReader.Remaining = 0 then
  begin
    // a packet carries at least one frame (RFC 9000 12.4)
    if not FHasFrame then
      FError := TQuicTransportErrorCodes.ProtocolViolation;
    AError := FError;
    Exit(False);
  end;

  FError := TQuicTransportErrorCodes.FrameEncodingError;
  // a type encoded longer than needed is accepted
  if FReader.TryReadVarInt(LFrameType) then
  begin
    AFrame.FrameType := LFrameType;
    if TryGetKind(LFrameType, LKind) then
    begin
      AFrame.Kind := LKind;
      if not IsPermitted(LFrameType, LKind, FPacketType) then
        FError := TQuicTransportErrorCodes.ProtocolViolation
      else if TryReadBody(AFrame) then
        FError := TQuicTransportErrorCodes.NoError;
    end;
  end;
  AError := FError;
  Result := FError = TQuicTransportErrorCodes.NoError;
  if Result then
  begin
    FHasFrame := True;
    AFrame.Size := FReader.Position - LStart;
    if AFrame.Kind = TQuicFrameKind.Padding then
      AFrame.DataOffset := LStart;
  end;
end;

end.
