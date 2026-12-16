{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicFrame;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicCommonTypes;

type
  /// <summary>One value for each frame of RFC 9000 19 and RFC 9221 4; the variants a type value
  /// carries are fields of TQuicFrame.</summary>
  TQuicFrameKind = (Padding, Ping, Ack, ResetStream, StopSending, Crypto, NewToken, Stream,
    MaxData, MaxStreamData, MaxStreams, DataBlocked, StreamDataBlocked, StreamsBlocked,
    NewConnectionId, RetireConnectionId, PathChallenge, PathResponse, ConnectionClose,
    HandshakeDone, Datagram);

  /// <summary>
  /// One frame. Only the fields of its kind are meaningful. Offsets index the packet array,
  /// which the frame does not hold. Pass by const, var or out.
  /// </summary>
  TQuicFrame = record
    Kind: TQuicFrameKind;
    /// <summary>The frame type as received, for CONNECTION_CLOSE reporting.</summary>
    FrameType: UInt64;
    /// <summary>RESET_STREAM, STOP_SENDING, STREAM, MAX_STREAM_DATA and
    /// STREAM_DATA_BLOCKED.</summary>
    StreamId: UInt64;
    /// <summary>RESET_STREAM, STOP_SENDING and CONNECTION_CLOSE.</summary>
    ErrorCode: UInt64;
    /// <summary>STREAM and CRYPTO.</summary>
    Offset: UInt64;
    /// <summary>The value of a MAX_* or *_BLOCKED frame.</summary>
    Limit: UInt64;
    /// <summary>RESET_STREAM.</summary>
    FinalSize: UInt64;
    /// <summary>NEW_CONNECTION_ID and RETIRE_CONNECTION_ID.</summary>
    SequenceNumber: UInt64;
    RetirePriorTo: UInt64;
    /// <summary>The frame type a transport CONNECTION_CLOSE blames.</summary>
    CausingFrameType: UInt64;
    LargestAcknowledged: UInt64;
    /// <summary>As on the wire, not yet scaled by ack_delay_exponent.</summary>
    AckDelay: UInt64;
    Ect0, Ect1, Ce: UInt64;
    /// <summary>The First ACK Range and the pairs: AckRangeCount is the ACK Range
    /// Count.</summary>
    AckRangeOffset, AckRangeCount: Int32;
    /// <summary>STREAM, CRYPTO and DATAGRAM data, a NEW_TOKEN token, a reason phrase, path
    /// data; for PADDING, DataLength is the number of padding bytes in a row.</summary>
    DataOffset, DataLength: Int32;
    /// <summary>The bytes of the whole frame as read; not used for writing.</summary>
    Size: Int32;
    /// <summary>NEW_CONNECTION_ID.</summary>
    ConnectionIdOffset, ConnectionIdLength, ResetTokenOffset: Int32;
    /// <summary>MAX_STREAMS and STREAMS_BLOCKED.</summary>
    Bidirectional: Boolean;
    /// <summary>STREAM.</summary>
    Fin: Boolean;
    /// <summary>STREAM and DATAGRAM: whether a Length field is present.</summary>
    HasLength: Boolean;
    /// <summary>ACK.</summary>
    HasEcnCounts: Boolean;
    /// <summary>CONNECTION_CLOSE: the application variant.</summary>
    IsApplication: Boolean;
  end;

  /// <summary>A decoded ACK frame, its ranges referenced in the packet. Pass by const or
  /// var.</summary>
  TQuicAckFrameView = record
  public const
    /// <summary>The largest ack_delay_exponent (RFC 9000 18.2).</summary>
    MaxAckDelayExponent = 20;
  strict private
  var
    FSpace: TQuicPacketSpace;
    FLargestAcknowledged: UInt64;
    FAckDelay: TQuicDuration;
    FRangeData: TBytes;
    FRangeOffset, FRangeCount: Int32;
    FHasEcnCounts: Boolean;
    FEct0, FEct1, FCe: UInt64;
  public
    /// <summary>The view of an ACK frame decoded from AData in a packet of ASpace.</summary>
    class function FromFrame(const AData: TBytes; const AFrame: TQuicFrame;
      ASpace: TQuicPacketSpace; AAckDelayExponent: Int32): TQuicAckFrameView; static;

    property Space: TQuicPacketSpace read FSpace;
    property LargestAcknowledged: UInt64 read FLargestAcknowledged;
    /// <summary>Scaled by the peer's ack_delay_exponent.</summary>
    property AckDelay: TQuicDuration read FAckDelay;
    /// <summary>The packet array.</summary>
    property RangeData: TBytes read FRangeData;
    /// <summary>The First ACK Range and the Gap and ACK Range Length pairs (RFC 9000 19.3.1);
    /// RangeCount is the number of pairs.</summary>
    property RangeOffset: Int32 read FRangeOffset;
    property RangeCount: Int32 read FRangeCount;
    property HasEcnCounts: Boolean read FHasEcnCounts;
    property Ect0: UInt64 read FEct0;
    property Ect1: UInt64 read FEct1;
    property Ce: UInt64 read FCe;
  end;

implementation

resourcestring
  SNotAnAck = 'the frame is not an ACK or the exponent is not 0 to 20';

{ TQuicAckFrameView }

class function TQuicAckFrameView.FromFrame(const AData: TBytes; const AFrame: TQuicFrame;
  ASpace: TQuicPacketSpace; AAckDelayExponent: Int32): TQuicAckFrameView;
begin
  if (AFrame.Kind <> TQuicFrameKind.Ack) or (AAckDelayExponent < 0) or
    (AAckDelayExponent > MaxAckDelayExponent) then
    raise EQuicArgumentException.CreateRes(@SNotAnAck);
  Result.FSpace := ASpace;
  Result.FLargestAcknowledged := AFrame.LargestAcknowledged;
  // a delay too large to scale saturates
  if AFrame.AckDelay > (High(UInt64) shr AAckDelayExponent) then
    Result.FAckDelay := High(UInt64)
  else
    Result.FAckDelay := AFrame.AckDelay shl AAckDelayExponent;
  Result.FRangeData := AData;
  Result.FRangeOffset := AFrame.AckRangeOffset;
  Result.FRangeCount := AFrame.AckRangeCount;
  Result.FHasEcnCounts := AFrame.HasEcnCounts;
  Result.FEct0 := AFrame.Ect0;
  Result.FEct1 := AFrame.Ect1;
  Result.FCe := AFrame.Ce;
end;

end.
