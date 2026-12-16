{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpStreamManager;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicVarInt,
  QlpQuicTransportErrorCodes,
  QlpQuicFrameTypes,
  QlpQuicFrame,
  QlpQuicFrameWriter,
  QlpQuicTransportParameters,
  QlpQuicConnectionTypes,
  QlpIQuicConfig,
  QlpSpanSet,
  QlpUInt64Map,
  QlpQuicStreamId,
  QlpFlowControl,
  QlpSendStream,
  QlpRecvStream,
  QlpStreamCollections,
  QlpStreamTypes;

type
  /// <summary>
  /// The streams of one connection (RFC 9000 2 to 4): their IDs and limits, states, flow
  /// control, priorities and the frames they send. It takes the peer's frames and the
  /// application's calls and gives frames, events and transport error codes. A call the
  /// application may not make raises before anything changes; a call on a stream that is done
  /// does nothing. After Terminate nothing new is accepted or sent, and what was received can
  /// still be taken: Read, TryAccept and the events already due, but for StreamWritable and
  /// StreamsAvailable. Single-threaded.
  /// </summary>
  TStreamManager = class sealed(TObject)
  public const
    /// <summary>The urgency values, 0 the most urgent.</summary>
    MaxUrgency = 7;
    /// <summary>The runs of consecutive streams remembered as read to their end, per type;
    /// the lowest is forgotten first.</summary>
    MaxEndedRuns = 256;
  strict private
  var
    FSide: TQuicSide;
    FStreamWindow, FSendBufferLimit, FBuffered, FSalt: UInt64;
    // the connection's credit in both directions
    FFlow: TFlowControl;
    // streams this side opens: Limit from the peer, Used the number opened
    FOpenCredit: array[TQuicStreamDirection] of TFlowControl;
    // streams the peer opens: Advertised is the most it may have opened, Consumed the closed
    FAcceptCredit: array[TQuicStreamDirection] of TFlowControl;
    FNextRemote, FNextAccept: array[TQuicStreamDirection] of UInt64;
    // peer streams opened by a higher one, for which nothing is held yet
    FUntouched: array[TQuicStreamDirection] of TSpanSet;
    // peer streams that closed before the host took them: their credit comes back when it does
    FClosedUntaken: array[TQuicStreamDirection] of TSpanSet;
    FPeerKnown, FTerminated: Boolean;
    FPeerBidiLocal, FPeerBidiRemote, FPeerUni: UInt64;
    // the streams of this side that rejected 0-RTT took away, which stay known
    FRejected: array[TQuicStreamDirection] of UInt64;
    // the released streams the application read to their end, by whether this side opened
    // them: what a later Read of one answers
    FEnded: array[Boolean, TQuicStreamDirection] of TSpanSet;

    // owns the streams, by ID
    FMap: TUInt64Map<TStreamEntry>;
    FNotices, FControls, FBlocked: TStreamList;
    FHeap: TStreamPriorityHeap;
    FTurn: UInt64;

    // the streams whose last write was short, which the application has not followed with a
    // write
    FShortWriteCount: Int32;
    FMaxDataPending, FDataBlockedPending, FRecheckBlocked: Boolean;
    FMaxStreamsPending, FStreamsBlockedPending: array[TQuicStreamDirection] of Boolean;
    FOpened, FAvailable: array[TQuicStreamDirection] of Boolean;

    class function Closed(AEntry: TStreamEntry): Boolean; static;
    function IsLocal(AId: UInt64): Boolean;
    function CreateEntry(AId: UInt64): TStreamEntry;
    function Materialize(AId: UInt64): TStreamEntry;
    procedure RememberEnd(AId: UInt64);
    procedure ReturnCredit(ADirection: TQuicStreamDirection);
    procedure CheckStreamCredit(ADirection: TQuicStreamDirection);
    procedure TryRelease(AEntry: TStreamEntry);
    procedure Unblock(AEntry: TStreamEntry);
    procedure SetShortWrite(AEntry: TStreamEntry; AValue: Boolean);
    // Write, adopting the bytes taken when AAdopt
    function Take(AId: UInt64; const AData: TBytes; AOffset, ALength: Int32;
      AAdopt: Boolean): Int32;
    function CheckFrameId(AId: UInt64; AForSendPart: Boolean): UInt64;
    procedure CheckCallId(AId: UInt64; ASendPart: Boolean);
    function Lookup(AId: UInt64; ASendPart: Boolean): TStreamEntry;

    procedure Notify(AEntry: TStreamEntry; ANotice: TStreamNotice);
    procedure Drop(AEntry: TStreamEntry; ANotice: TStreamNotice);
    procedure Ask(AEntry: TStreamEntry; AControl: TStreamControl);
    procedure Reschedule(AEntry: TStreamEntry);
    function Writable(AEntry: TStreamEntry): UInt64;
    procedure RecheckBlocked;

    procedure Consume(ABytes: UInt64);
    function CountReceived(ABytes: UInt64): UInt64;
    procedure GiveUp(AEntry: TStreamEntry);
    procedure AbandonSend(AEntry: TStreamEntry; AErrorCode: UInt64);
    function OnStreamData(const AData: TBytes; const AFrame: TQuicFrame): UInt64;
    function OnResetStream(const AFrame: TQuicFrame): UInt64;
    function OnSendPartFrame(const AFrame: TQuicFrame): UInt64;

    procedure RaiseStreamLimit(AEntry: TStreamEntry; ALimit: UInt64);
    function MaxStreamsValue(ADirection: TQuicStreamDirection): UInt64;
    procedure PruneControls(AEntry: TStreamEntry);
    function PeekControl(out AFrame: TQuicFrame; out ASent: TStreamSent): Boolean;
    procedure TakeControl(const ASent: TStreamSent);
  public
    /// <summary>ASalt is a random secret of the connection, for the lookups by a number the
    /// peer chooses.</summary>
    constructor Create(ASide: TQuicSide; const ATransport: IQuicTransportConfig;
      ASalt: UInt64);
    destructor Destroy; override;
    /// <summary>The limits of the peer's transport parameters (RFC 9000 18.2); a second call,
    /// as after 0-RTT is accepted, only raises them.</summary>
    procedure SetPeerLimits(const AParameters: TQuicTransportParameters);
    /// <summary>Gives up every stream of this side and the peer's limits, which 0-RTT had
    /// relied on and the peer refused (RFC 9001 4.6.2); no stream of the peer exists
    /// then.</summary>
    procedure RejectEarlyData;
    /// <summary>Data up to AEnd of the stream AId arrived in a 0-RTT packet.</summary>
    procedure NoteEarlyData(AId, AEnd: UInt64);
    /// <summary>
    /// Takes a RESET_STREAM, STOP_SENDING, STREAM, MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS,
    /// DATA_BLOCKED, STREAM_DATA_BLOCKED or STREAMS_BLOCKED frame of a packet in AData.
    /// STREAM_STATE_ERROR, STREAM_LIMIT_ERROR, FLOW_CONTROL_ERROR, FINAL_SIZE_ERROR or
    /// NoError.
    /// </summary>
    function Receive(const AData: TBytes; const AFrame: TQuicFrame): UInt64;
    /// <summary>Whether a frame waits to be sent.</summary>
    function HasPending: Boolean;
    /// <summary>Whether the last write of a stream was cut short by the credit of the peer (RFC
    /// 9000 4.1) and the application has not written to it, finished it or reset it
    /// since.</summary>
    function HasShortWrite: Boolean;
    /// <summary>
    /// The next frame of at most ARoom bytes, which then counts as sent; ASent describes it for
    /// OnAcked or OnLost. A STREAM frame's data is at AData. False when nothing fits.
    /// </summary>
    function TryNextFrame(ARoom: Int32; out AFrame: TQuicFrame; out AData: TBytes;
      out ASent: TStreamSent): Boolean;
    procedure OnAcked(const ASent: TStreamSent);
    procedure OnLost(const ASent: TStreamSent);
    /// <summary>The next stream event; AEvent keeps its other fields.</summary>
    function TryNextEvent(var AEvent: TQuicConnectionEvent): Boolean;
    /// <summary>The connection is closing.</summary>
    procedure Terminate;

    function TryOpen(ADirection: TQuicStreamDirection; out AId: UInt64): Boolean;
    function TryAccept(ADirection: TQuicStreamDirection; out AId: UInt64): Boolean;
    function Write(AId: UInt64; const AData: TBytes; AOffset, ALength: Int32): Int32;
    /// <summary>As Write; see IQuicStreams.WriteAdopted.</summary>
    function WriteAdopted(AId: UInt64; const AData: TBytes; AOffset, ALength: Int32): Int32;
    procedure Finish(AId: UInt64);
    procedure Reset(AId: UInt64; AErrorCode: UInt64);
    function Read(AId: UInt64; const ADest: TBytes; ADestOffset, AMaxLength: Int32;
      out AFinished: Boolean): Int32;
    procedure StopSending(AId: UInt64; AErrorCode: UInt64);
    procedure SetPriority(AId: UInt64; AUrgency: Int32; AIncremental: Boolean);
    function WritableBytes(AId: UInt64): Int64;
    procedure SetMaxConcurrent(ADirection: TQuicStreamDirection; ACount: UInt64);
    function MaxConcurrent(ADirection: TQuicStreamDirection): UInt64;
    function EarlyDataEnd(AId: UInt64): UInt64;

    /// <summary>The streams state is held for.</summary>
    function StreamCount: Int32;
    /// <summary>The bytes held for sending.</summary>
    property BufferedBytes: UInt64 read FBuffered;
  end;

implementation

resourcestring
  SBadStreamId = 'the stream ID is not one this side can use that way';
  SBadSpan = 'the data span is out of range';
  SBadErrorCode = 'an error code is at most 2^62-1';
  SBadUrgency = 'an urgency is 0 to 7';
  SBadStreamCount = 'a stream count is at most 2^60';
  SWriteAfterEnd = 'the stream was finished or reset';

{ TStreamManager }

constructor TStreamManager.Create(ASide: TQuicSide; const ATransport: IQuicTransportConfig;
  ASalt: UInt64);
var
  LDirection: TQuicStreamDirection;
begin
  inherited Create;
  FSide := ASide;
  FSalt := ASalt;
  FStreamWindow := ATransport.StreamWindow;
  FSendBufferLimit := ATransport.SendBufferLimit;
  FFlow.Init(ATransport.ConnectionWindow, 0);
  for LDirection := Low(TQuicStreamDirection) to High(TQuicStreamDirection) do
  begin
    FOpenCredit[LDirection].Init(0, 0);
    FUntouched[LDirection] := TSpanSet.Create;
    FClosedUntaken[LDirection] := TSpanSet.Create;
    FEnded[False, LDirection] := TSpanSet.Create;
    FEnded[True, LDirection] := TSpanSet.Create;
  end;
  FAcceptCredit[TQuicStreamDirection.Bidirectional].Init(ATransport.MaxStreamsBidi, 0);
  FAcceptCredit[TQuicStreamDirection.Unidirectional].Init(ATransport.MaxStreamsUni, 0);
  FMap := TUInt64Map<TStreamEntry>.Create(ASalt);
  FNotices := TStreamList.Create(TStreamListKind.Notices);
  FControls := TStreamList.Create(TStreamListKind.Controls);
  FBlocked := TStreamList.Create(TStreamListKind.Blocked);
  FHeap := TStreamPriorityHeap.Create;
end;

destructor TStreamManager.Destroy;
var
  LDirection: TQuicStreamDirection;
begin
  FHeap.Free;
  FBlocked.Free;
  FControls.Free;
  FNotices.Free;
  // the map frees the streams
  FMap.Free;
  for LDirection := Low(TQuicStreamDirection) to High(TQuicStreamDirection) do
  begin
    FUntouched[LDirection].Free;
    FClosedUntaken[LDirection].Free;
    FEnded[False, LDirection].Free;
    FEnded[True, LDirection].Free;
  end;
  inherited Destroy;
end;

procedure TStreamManager.SetPeerLimits(const AParameters: TQuicTransportParameters);
var
  LDirection: TQuicStreamDirection;
  LLimit, LIndex: UInt64;
  LEntry: TStreamEntry;
  LRaised: Boolean;
begin
  if FFlow.RaiseLimit(AParameters.InitialMaxData) then
    FRecheckBlocked := True;
  FPeerBidiLocal := AParameters.InitialMaxStreamDataBidiLocal;
  FPeerBidiRemote := AParameters.InitialMaxStreamDataBidiRemote;
  FPeerUni := AParameters.InitialMaxStreamDataUni;
  for LDirection := Low(TQuicStreamDirection) to High(TQuicStreamDirection) do
  begin
    if LDirection = TQuicStreamDirection.Bidirectional then
    begin
      LRaised := FOpenCredit[LDirection].RaiseLimit(AParameters.InitialMaxStreamsBidi);
      LLimit := FPeerBidiRemote;
    end
    else
    begin
      LRaised := FOpenCredit[LDirection].RaiseLimit(AParameters.InitialMaxStreamsUni);
      LLimit := FPeerUni;
    end;
    if not FPeerKnown then
      Continue;
    // an open the old limit refused may now go ahead
    if LRaised and FOpenCredit[LDirection].HasBlockedAt then
      FAvailable[LDirection] := True;
    // the streams opened under the remembered limits take the new ones
    LIndex := 0;
    while LIndex < FOpenCredit[LDirection].Used do
    begin
      LEntry := FMap.Find(TQuicStreamIds.Make(FSide, LDirection, LIndex));
      if LEntry <> nil then
        RaiseStreamLimit(LEntry, LLimit);
      Inc(LIndex);
    end;
  end;
  FPeerKnown := True;
end;

procedure TStreamManager.RaiseStreamLimit(AEntry: TStreamEntry; ALimit: UInt64);
begin
  if not (AEntry.Send.Flow.RaiseLimit(ALimit) and AEntry.WriteBlocked) then
    Exit;
  if Writable(AEntry) > 0 then
  begin
    Unblock(AEntry);
    Notify(AEntry, TStreamNotice.Writable);
  end
  else
    // now the connection or the send buffer holds it, and is watched
    FBlocked.Add(AEntry);
end;

procedure TStreamManager.RejectEarlyData;
var
  LDirection: TQuicStreamDirection;
begin
  for LDirection := Low(TQuicStreamDirection) to High(TQuicStreamDirection) do
  begin
    if FOpenCredit[LDirection].Used > FRejected[LDirection] then
      FRejected[LDirection] := FOpenCredit[LDirection].Used;
    FOpenCredit[LDirection].Init(0, 0);
    FStreamsBlockedPending[LDirection] := False;
    FAvailable[LDirection] := False;
  end;
  // the lists hold the streams the map owns
  FHeap.Free;
  FBlocked.Free;
  FControls.Free;
  FNotices.Free;
  FMap.Free;
  FMap := TUInt64Map<TStreamEntry>.Create(FSalt);
  FNotices := TStreamList.Create(TStreamListKind.Notices);
  FControls := TStreamList.Create(TStreamListKind.Controls);
  FBlocked := TStreamList.Create(TStreamListKind.Blocked);
  FHeap := TStreamPriorityHeap.Create;
  FShortWriteCount := 0;
  FFlow.Limit := 0;
  FFlow.Used := 0;
  FFlow.BlockedAt := 0;
  FFlow.HasBlockedAt := False;
  FBuffered := 0;
  FDataBlockedPending := False;
  FRecheckBlocked := False;
  FPeerKnown := False;
end;

procedure TStreamManager.NoteEarlyData(AId, AEnd: UInt64);
var
  LEntry: TStreamEntry;
begin
  LEntry := FMap.Find(AId);
  if (LEntry <> nil) and (AEnd > LEntry.EarlyDataEnd) then
    LEntry.EarlyDataEnd := AEnd;
end;

function TStreamManager.EarlyDataEnd(AId: UInt64): UInt64;
var
  LEntry: TStreamEntry;
begin
  CheckCallId(AId, False);
  Result := 0;
  LEntry := FMap.Find(AId);
  if LEntry <> nil then
    Result := LEntry.EarlyDataEnd;
end;

class function TStreamManager.Closed(AEntry: TStreamEntry): Boolean;
begin
  Result := ((AEntry.Send = nil) or (AEntry.Send.State in [TSendStreamState.DataRecvd,
    TSendStreamState.ResetRecvd])) and ((AEntry.Recv = nil) or
    (AEntry.Recv.State in [TRecvStreamState.DataRead, TRecvStreamState.ResetRead])) and
    (AEntry.Notices * [TStreamNotice.StoppedByPeer, TStreamNotice.ResetByPeer,
    TStreamNotice.Acknowledged] = []);
end;

function TStreamManager.IsLocal(AId: UInt64): Boolean;
begin
  Result := TQuicStreamIds.Initiator(AId) = FSide;
end;

function TStreamManager.CreateEntry(AId: UInt64): TStreamEntry;
var
  LBidirectional: Boolean;
  LLimit: UInt64;
begin
  LBidirectional := TQuicStreamIds.Direction(AId) = TQuicStreamDirection.Bidirectional;
  Result := TStreamEntry.Create(AId);
  // a stream takes the peer's limit of its kind (RFC 9000 18.2)
  if IsLocal(AId) or LBidirectional then
  begin
    if not IsLocal(AId) then
      LLimit := FPeerBidiLocal
    else if LBidirectional then
      LLimit := FPeerBidiRemote
    else
      LLimit := FPeerUni;
    Result.Send := TSendStream.Create(LLimit);
  end;
  if (not IsLocal(AId)) or LBidirectional then
    Result.Recv := TRecvStream.Create(FStreamWindow, FSalt);
  Inc(FTurn);
  Result.Turn := FTurn;
  FMap.Add(AId, Result);
end;

function TStreamManager.Materialize(AId: UInt64): TStreamEntry;
var
  LDirection: TQuicStreamDirection;
  LIndex: UInt64;
begin
  Result := FMap.Find(AId);
  // a stream of this side that is not held is done
  if (Result <> nil) or IsLocal(AId) then
    Exit;
  LDirection := TQuicStreamIds.Direction(AId);
  LIndex := TQuicStreamIds.Index(AId);
  if LIndex >= FNextRemote[LDirection] then
  begin
    // the lower streams of the type open with it (RFC 9000 3.2); an index is below 2^60
    FUntouched[LDirection].Add(Int64(FNextRemote[LDirection]), Int64(LIndex));
    FNextRemote[LDirection] := LIndex + 1;
    // the streams the peer opens may leave it short of the ones it has closed
    CheckStreamCredit(LDirection);
    FOpened[LDirection] := True;
  end
  else if FUntouched[LDirection].Contains(Int64(LIndex)) then
    FUntouched[LDirection].Remove(Int64(LIndex), Int64(LIndex) + 1)
  else
    Exit;
  Result := CreateEntry(AId);
end;

procedure TStreamManager.RememberEnd(AId: UInt64);
var
  LRuns: TSpanSet;
  LIndex, LStart, LFinish: Int64;
begin
  LRuns := FEnded[IsLocal(AId), TQuicStreamIds.Direction(AId)];
  LIndex := Int64(TQuicStreamIds.Index(AId));
  LRuns.Add(LIndex, LIndex + 1);
  // bounded however the peer orders its streams; a forgotten one reads as nothing yet
  if (LRuns.Count > MaxEndedRuns) and LRuns.TryNext(0, LStart, LFinish) then
    LRuns.Remove(LStart, LFinish);
end;

procedure TStreamManager.Unblock(AEntry: TStreamEntry);
begin
  AEntry.WriteBlocked := False;
  FBlocked.Remove(AEntry);
end;

procedure TStreamManager.SetShortWrite(AEntry: TStreamEntry; AValue: Boolean);
begin
  if AEntry.ShortWrite = AValue then
    Exit;
  AEntry.ShortWrite := AValue;
  if AValue then
    Inc(FShortWriteCount)
  else
    Dec(FShortWriteCount);
end;

procedure TStreamManager.ReturnCredit(ADirection: TQuicStreamDirection);
begin
  Inc(FAcceptCredit[ADirection].Consumed);
  CheckStreamCredit(ADirection);
end;

procedure TStreamManager.CheckStreamCredit(ADirection: TQuicStreamDirection);
begin
  if FAcceptCredit[ADirection].WantsUpdate(FNextRemote[ADirection]) then
    FMaxStreamsPending[ADirection] := True;
end;

procedure TStreamManager.TryRelease(AEntry: TStreamEntry);
var
  LDirection: TQuicStreamDirection;
  LIndex: Int64;
begin
  if not Closed(AEntry) then
    Exit;
  if (AEntry.Recv <> nil) and AEntry.Recv.ReadToEnd then
    RememberEnd(AEntry.Id);
  FNotices.Remove(AEntry);
  FControls.Remove(AEntry);
  FBlocked.Remove(AEntry);
  FHeap.Remove(AEntry);
  FMap.Remove(AEntry.Id);
  if not IsLocal(AEntry.Id) then
  begin
    // a closed stream the host has taken makes room for another (RFC 9000 4.6); one it has not
    // taken still counts against the limit, so that the peer cannot open and reset streams
    // faster than the host takes them
    LDirection := TQuicStreamIds.Direction(AEntry.Id);
    LIndex := Int64(TQuicStreamIds.Index(AEntry.Id));
    if UInt64(LIndex) >= FNextAccept[LDirection] then
      FClosedUntaken[LDirection].Add(LIndex, LIndex + 1)
    else
      ReturnCredit(LDirection);
  end;
  AEntry.Free;
end;

function TStreamManager.CheckFrameId(AId: UInt64; AForSendPart: Boolean): UInt64;
var
  LDirection: TQuicStreamDirection;
  LUnidirectional: Boolean;
begin
  LDirection := TQuicStreamIds.Direction(AId);
  LUnidirectional := LDirection = TQuicStreamDirection.Unidirectional;
  // RFC 9000 19.4 to 19.13: a receive-only or send-only stream, or one not yet opened
  if IsLocal(AId) then
  begin
    if (LUnidirectional and not AForSendPart) or
      (TQuicStreamIds.Index(AId) >= FOpenCredit[LDirection].Used) then
      Exit(TQuicTransportErrorCodes.StreamStateError);
  end
  else
  begin
    if LUnidirectional and AForSendPart then
      Exit(TQuicTransportErrorCodes.StreamStateError);
    if TQuicStreamIds.Index(AId) >= FAcceptCredit[LDirection].Advertised then
      Exit(TQuicTransportErrorCodes.StreamLimitError);
  end;
  Result := TQuicTransportErrorCodes.NoError;
end;

procedure TStreamManager.CheckCallId(AId: UInt64; ASendPart: Boolean);
var
  LDirection: TQuicStreamDirection;
  LOpened: UInt64;
begin
  if AId > TQuicVarInt.MaxValue then
    raise EQuicArgumentException.CreateRes(@SBadStreamId);
  LDirection := TQuicStreamIds.Direction(AId);
  if (LDirection = TQuicStreamDirection.Unidirectional) and (IsLocal(AId) <> ASendPart) then
    raise EQuicInvalidOperationException.CreateRes(@SBadStreamId);
  if IsLocal(AId) then
  begin
    LOpened := FOpenCredit[LDirection].Used;
    // one rejected 0-RTT took away is done
    if FRejected[LDirection] > LOpened then
      LOpened := FRejected[LDirection];
  end
  else
    LOpened := FNextRemote[LDirection];
  if TQuicStreamIds.Index(AId) >= LOpened then
    raise EQuicInvalidOperationException.CreateRes(@SBadStreamId);
end;

function TStreamManager.Lookup(AId: UInt64; ASendPart: Boolean): TStreamEntry;
begin
  CheckCallId(AId, ASendPart);
  Result := nil;
  if not FTerminated then
    Result := Materialize(AId);
end;

procedure TStreamManager.Notify(AEntry: TStreamEntry; ANotice: TStreamNotice);
begin
  Include(AEntry.Notices, ANotice);
  FNotices.Add(AEntry);
end;

procedure TStreamManager.Drop(AEntry: TStreamEntry; ANotice: TStreamNotice);
begin
  Exclude(AEntry.Notices, ANotice);
  if AEntry.Notices = [] then
    FNotices.Remove(AEntry);
end;

procedure TStreamManager.Ask(AEntry: TStreamEntry; AControl: TStreamControl);
begin
  Include(AEntry.Controls, AControl);
  FControls.Add(AEntry);
end;

procedure TStreamManager.Reschedule(AEntry: TStreamEntry);
begin
  if (AEntry.Send <> nil) and AEntry.Send.HasPending then
    FHeap.Update(AEntry)
  else
    FHeap.Remove(AEntry);
end;

function TStreamManager.Writable(AEntry: TStreamEntry): UInt64;
var
  LRoom: UInt64;
begin
  Result := 0;
  if (AEntry.Send = nil) or AEntry.Send.Finished or
    not (AEntry.Send.State in [TSendStreamState.Ready, TSendStreamState.Send]) then
    Exit;
  // within the stream's and the connection's credit (RFC 9000 4.1) and the send buffer
  if FBuffered >= FSendBufferLimit then
    Exit;
  LRoom := FSendBufferLimit - FBuffered;
  Result := AEntry.Send.Flow.Available;
  if FFlow.Available < Result then
    Result := FFlow.Available;
  if LRoom < Result then
    Result := LRoom;
end;

procedure TStreamManager.RecheckBlocked;
var
  LEntry, LNext: TStreamEntry;
begin
  FRecheckBlocked := False;
  if (FFlow.Available = 0) or (FBuffered >= FSendBufferLimit) then
    Exit;
  LEntry := FBlocked.First;
  while LEntry <> nil do
  begin
    LNext := LEntry.Links[TStreamListKind.Blocked].Next;
    if Writable(LEntry) > 0 then
    begin
      Unblock(LEntry);
      Notify(LEntry, TStreamNotice.Writable);
    end;
    LEntry := LNext;
  end;
end;

procedure TStreamManager.Consume(ABytes: UInt64);
begin
  Inc(FFlow.Consumed, ABytes);
  if FFlow.WantsUpdate then
    FMaxDataPending := True;
end;

function TStreamManager.CountReceived(ABytes: UInt64): UInt64;
begin
  // Received never passes Advertised
  if ABytes > FFlow.Advertised - FFlow.Received then
    Exit(TQuicTransportErrorCodes.FlowControlError);
  Inc(FFlow.Received, ABytes);
  Result := TQuicTransportErrorCodes.NoError;
end;

procedure TStreamManager.GiveUp(AEntry: TStreamEntry);
var
  LRest: UInt64;
begin
  // what will never be read is given back to the connection at once
  LRest := AEntry.Recv.Flow.Received - AEntry.Recv.Flow.Consumed;
  AEntry.Recv.Flow.Consumed := AEntry.Recv.Flow.Received;
  Consume(LRest);
end;

procedure TStreamManager.AbandonSend(AEntry: TStreamEntry; AErrorCode: UInt64);
var
  LHeld, LUnsent: UInt64;
begin
  LHeld := AEntry.Send.Buffered;
  if not AEntry.Send.Reset(AErrorCode) then
    Exit;
  Dec(FBuffered, LHeld);
  // the final size is what was sent, so credit taken for the rest returns
  LUnsent := AEntry.Send.Flow.Used - UInt64(AEntry.Send.SentEnd);
  Dec(FFlow.Used, LUnsent);
  AEntry.Send.Flow.Used := UInt64(AEntry.Send.SentEnd);
  Ask(AEntry, TStreamControl.ResetStream);
  SetShortWrite(AEntry, False);
  Unblock(AEntry);
  Drop(AEntry, TStreamNotice.Writable);
  FHeap.Remove(AEntry);
  FRecheckBlocked := True;
end;

function TStreamManager.OnStreamData(const AData: TBytes; const AFrame: TQuicFrame): UInt64;
var
  LEntry: TStreamEntry;
  LRecv: TRecvStream;
  LNewBytes, LContiguous: UInt64;
  LState: TRecvStreamState;
begin
  LEntry := Materialize(AFrame.StreamId);
  if LEntry = nil then
    Exit(TQuicTransportErrorCodes.NoError);
  LRecv := LEntry.Recv;
  LContiguous := LRecv.Contiguous;
  LState := LRecv.State;
  Result := LRecv.OnData(AFrame.Offset, AData, AFrame.DataOffset, AFrame.DataLength,
    AFrame.Fin, LNewBytes);
  if Result = TQuicTransportErrorCodes.NoError then
    Result := CountReceived(LNewBytes);
  if Result <> TQuicTransportErrorCodes.NoError then
    Exit;
  if LRecv.Stopped then
    GiveUp(LEntry)
  else if (LRecv.Contiguous > LContiguous) or
    ((LRecv.State = TRecvStreamState.DataRecvd) and (LState <> TRecvStreamState.DataRecvd)) then
    Notify(LEntry, TStreamNotice.Readable);
  TryRelease(LEntry);
end;

function TStreamManager.OnResetStream(const AFrame: TQuicFrame): UInt64;
var
  LEntry: TStreamEntry;
  LNewBytes: UInt64;
  LReset: Boolean;
begin
  LEntry := Materialize(AFrame.StreamId);
  if LEntry = nil then
    Exit(TQuicTransportErrorCodes.NoError);
  Result := LEntry.Recv.OnReset(AFrame.FinalSize, AFrame.ErrorCode, LNewBytes, LReset);
  if Result = TQuicTransportErrorCodes.NoError then
    Result := CountReceived(LNewBytes);
  if Result <> TQuicTransportErrorCodes.NoError then
    Exit;
  if LReset and not LEntry.Recv.Stopped then
  begin
    Drop(LEntry, TStreamNotice.Readable);
    Notify(LEntry, TStreamNotice.ResetByPeer);
  end;
  if LReset or LEntry.Recv.Stopped then
    GiveUp(LEntry);
  TryRelease(LEntry);
end;

function TStreamManager.OnSendPartFrame(const AFrame: TQuicFrame): UInt64;
var
  LEntry: TStreamEntry;
begin
  Result := TQuicTransportErrorCodes.NoError;
  LEntry := Materialize(AFrame.StreamId);
  if LEntry = nil then
    Exit;
  if AFrame.Kind = TQuicFrameKind.MaxStreamData then
  begin
    if not (LEntry.Send.Flow.RaiseLimit(AFrame.Limit) and LEntry.WriteBlocked) then
      Exit;
    if Writable(LEntry) > 0 then
    begin
      Unblock(LEntry);
      Notify(LEntry, TStreamNotice.Writable);
    end
    else
      // now the connection or the send buffer holds it, and is watched
      FBlocked.Add(LEntry);
    Exit;
  end;
  // STOP_SENDING is answered with RESET_STREAM and its code (RFC 9000 3.5)
  if LEntry.Send.State in [TSendStreamState.Ready, TSendStreamState.Send,
    TSendStreamState.DataSent] then
  begin
    LEntry.PeerStopCode := AFrame.ErrorCode;
    AbandonSend(LEntry, AFrame.ErrorCode);
    Notify(LEntry, TStreamNotice.StoppedByPeer);
  end;
end;

function TStreamManager.Receive(const AData: TBytes; const AFrame: TQuicFrame): UInt64;
var
  LDirection: TQuicStreamDirection;
begin
  Result := TQuicTransportErrorCodes.NoError;
  case AFrame.Kind of
    TQuicFrameKind.Stream, TQuicFrameKind.ResetStream, TQuicFrameKind.StreamDataBlocked:
      begin
        Result := CheckFrameId(AFrame.StreamId, False);
        if Result <> TQuicTransportErrorCodes.NoError then
          Exit;
        if AFrame.Kind = TQuicFrameKind.Stream then
          Result := OnStreamData(AData, AFrame)
        else if AFrame.Kind = TQuicFrameKind.ResetStream then
          Result := OnResetStream(AFrame)
        else
          // it opens the stream and says nothing more
          Materialize(AFrame.StreamId);
      end;
    TQuicFrameKind.MaxStreamData, TQuicFrameKind.StopSending:
      begin
        Result := CheckFrameId(AFrame.StreamId, True);
        if Result = TQuicTransportErrorCodes.NoError then
          Result := OnSendPartFrame(AFrame);
      end;
    TQuicFrameKind.MaxData:
      if FFlow.RaiseLimit(AFrame.Limit) then
        FRecheckBlocked := True;
    TQuicFrameKind.MaxStreams:
      begin
        if AFrame.Bidirectional then
          LDirection := TQuicStreamDirection.Bidirectional
        else
          LDirection := TQuicStreamDirection.Unidirectional;
        if FOpenCredit[LDirection].RaiseLimit(AFrame.Limit) then
          FAvailable[LDirection] := True;
      end;
  end;
end;

function TStreamManager.MaxStreamsValue(ADirection: TQuicStreamDirection): UInt64;
begin
  Result := FAcceptCredit[ADirection].NextLimit;
  if Result > TQuicFrameTypes.MaxStreamCount then
    Result := TQuicFrameTypes.MaxStreamCount;
  // a limit once told is never taken back (RFC 9000 4.6)
  if Result < FAcceptCredit[ADirection].Advertised then
    Result := FAcceptCredit[ADirection].Advertised;
end;

procedure TStreamManager.PruneControls(AEntry: TStreamEntry);
var
  LSend: TSendStream;
  LRecv: TRecvStream;
begin
  // drops what the stream no longer has to say (RFC 9000 13.3)
  LSend := AEntry.Send;
  LRecv := AEntry.Recv;
  if (TStreamControl.ResetStream in AEntry.Controls) and
    (LSend.State <> TSendStreamState.ResetSent) then
    Exclude(AEntry.Controls, TStreamControl.ResetStream);
  // wanted until answered, while not all data or a reset is in (RFC 9000 3.5)
  if (TStreamControl.StopSending in AEntry.Controls) and
    (LRecv.StopAnswered or not (LRecv.State in [TRecvStreamState.Recv,
    TRecvStreamState.SizeKnown])) then
    Exclude(AEntry.Controls, TStreamControl.StopSending);
  if (TStreamControl.MaxStreamData in AEntry.Controls) and
    ((LRecv.State <> TRecvStreamState.Recv) or LRecv.Stopped) then
    Exclude(AEntry.Controls, TStreamControl.MaxStreamData);
  if (TStreamControl.StreamDataBlocked in AEntry.Controls) and
    (not (LSend.State in [TSendStreamState.Ready, TSendStreamState.Send]) or
    (LSend.Flow.BlockedAt <> LSend.Flow.Limit) or (LSend.Flow.Available > 0)) then
    Exclude(AEntry.Controls, TStreamControl.StreamDataBlocked);
end;

function TStreamManager.PeekControl(out AFrame: TQuicFrame; out ASent: TStreamSent): Boolean;
var
  LEntry: TStreamEntry;
  LDirection: TQuicStreamDirection;
begin
  AFrame := Default(TQuicFrame);
  ASent := Default(TStreamSent);
  Result := True;
  if FMaxDataPending then
  begin
    AFrame.Kind := TQuicFrameKind.MaxData;
    AFrame.Limit := FFlow.NextLimit;
    ASent.Kind := TStreamSentKind.MaxData;
    ASent.Value := AFrame.Limit;
    Exit;
  end;
  while FControls.First <> nil do
  begin
    LEntry := FControls.First;
    PruneControls(LEntry);
    if LEntry.Controls = [] then
    begin
      FControls.Remove(LEntry);
      Continue;
    end;
    AFrame.StreamId := LEntry.Id;
    ASent.StreamId := LEntry.Id;
    if TStreamControl.ResetStream in LEntry.Controls then
    begin
      AFrame.Kind := TQuicFrameKind.ResetStream;
      AFrame.ErrorCode := LEntry.Send.ResetCode;
      AFrame.FinalSize := UInt64(LEntry.Send.SentEnd);
      ASent.Kind := TStreamSentKind.ResetStream;
    end
    else if TStreamControl.StopSending in LEntry.Controls then
    begin
      AFrame.Kind := TQuicFrameKind.StopSending;
      AFrame.ErrorCode := LEntry.LocalStopCode;
      ASent.Kind := TStreamSentKind.StopSending;
    end
    else if TStreamControl.MaxStreamData in LEntry.Controls then
    begin
      AFrame.Kind := TQuicFrameKind.MaxStreamData;
      AFrame.Limit := LEntry.Recv.Flow.NextLimit;
      ASent.Kind := TStreamSentKind.MaxStreamData;
      ASent.Value := AFrame.Limit;
    end
    else
    begin
      AFrame.Kind := TQuicFrameKind.StreamDataBlocked;
      AFrame.Limit := LEntry.Send.Flow.BlockedAt;
      ASent.Kind := TStreamSentKind.StreamDataBlocked;
      ASent.Value := AFrame.Limit;
    end;
    Exit;
  end;
  for LDirection := Low(TQuicStreamDirection) to High(TQuicStreamDirection) do
  begin
    AFrame.Bidirectional := LDirection = TQuicStreamDirection.Bidirectional;
    ASent.Direction := LDirection;
    if FMaxStreamsPending[LDirection] then
    begin
      AFrame.Kind := TQuicFrameKind.MaxStreams;
      AFrame.Limit := MaxStreamsValue(LDirection);
      ASent.Kind := TStreamSentKind.MaxStreams;
      ASent.Value := AFrame.Limit;
      Exit;
    end;
    // only while still blocked by the limit that blocked
    if FStreamsBlockedPending[LDirection] and ((FOpenCredit[LDirection].Available > 0) or
      (FOpenCredit[LDirection].BlockedAt <> FOpenCredit[LDirection].Limit)) then
      FStreamsBlockedPending[LDirection] := False;
    if FStreamsBlockedPending[LDirection] then
    begin
      AFrame.Kind := TQuicFrameKind.StreamsBlocked;
      AFrame.Limit := FOpenCredit[LDirection].Limit;
      ASent.Kind := TStreamSentKind.StreamsBlocked;
      ASent.Value := AFrame.Limit;
      Exit;
    end;
  end;
  if FDataBlockedPending and
    ((FFlow.Available > 0) or (FFlow.BlockedAt <> FFlow.Limit)) then
  begin
    FDataBlockedPending := False;
    // credit a reset gave back took the block away untold: the next one at this limit is told
    FFlow.HasBlockedAt := False;
  end;
  if FDataBlockedPending then
  begin
    AFrame.Kind := TQuicFrameKind.DataBlocked;
    AFrame.Limit := FFlow.Limit;
    ASent.Kind := TStreamSentKind.DataBlocked;
    ASent.Value := AFrame.Limit;
    Exit;
  end;
  Result := False;
end;

procedure TStreamManager.TakeControl(const ASent: TStreamSent);
var
  LEntry: TStreamEntry;
begin
  LEntry := nil;
  case ASent.Kind of
    TStreamSentKind.MaxData:
      begin
        FMaxDataPending := False;
        FFlow.Advertised := ASent.Value;
      end;
    TStreamSentKind.MaxStreams:
      begin
        FMaxStreamsPending[ASent.Direction] := False;
        FAcceptCredit[ASent.Direction].Advertised := ASent.Value;
      end;
    TStreamSentKind.StreamsBlocked:
      FStreamsBlockedPending[ASent.Direction] := False;
    TStreamSentKind.DataBlocked:
      FDataBlockedPending := False;
  else
    LEntry := FControls.First;
  end;
  if LEntry = nil then
    Exit;
  case ASent.Kind of
    TStreamSentKind.ResetStream:
      Exclude(LEntry.Controls, TStreamControl.ResetStream);
    TStreamSentKind.StopSending:
      Exclude(LEntry.Controls, TStreamControl.StopSending);
    TStreamSentKind.MaxStreamData:
      begin
        Exclude(LEntry.Controls, TStreamControl.MaxStreamData);
        LEntry.Recv.Flow.Advertised := ASent.Value;
      end;
  else
    Exclude(LEntry.Controls, TStreamControl.StreamDataBlocked);
    LEntry.Send.OnBlockedSent;
  end;
  if LEntry.Controls = [] then
    FControls.Remove(LEntry);
end;

function TStreamManager.HasShortWrite: Boolean;
begin
  Result := FShortWriteCount > 0;
end;

function TStreamManager.HasPending: Boolean;
var
  LFrame: TQuicFrame;
  LSent: TStreamSent;
begin
  Result := (not FTerminated) and (PeekControl(LFrame, LSent) or (FHeap.Top <> nil));
end;

function TStreamManager.TryNextFrame(ARoom: Int32; out AFrame: TQuicFrame; out AData: TBytes;
  out ASent: TStreamSent): Boolean;
var
  LEntry: TStreamEntry;
  LOffset: UInt64;
  LHeader, LLength, LDataOffset: Int32;
  LFin: Boolean;
begin
  AData := nil;
  if FTerminated then
  begin
    AFrame := Default(TQuicFrame);
    ASent := Default(TStreamSent);
    Exit(False);
  end;
  // control frames go before data
  if PeekControl(AFrame, ASent) then
  begin
    Result := TQuicFrameWriter.EncodedSize(nil, AFrame) <= ARoom;
    if Result then
      TakeControl(ASent);
    Exit;
  end;
  LEntry := FHeap.Top;
  if LEntry = nil then
    Exit(False);
  // the length field is sized for the whole room
  LHeader := TQuicFrameWriter.StreamHeaderSize(LEntry.Id, LEntry.Send.NextOffset, ARoom, True);
  if not LEntry.Send.TryTake(ARoom - LHeader, LOffset, LLength, LFin, AData, LDataOffset) then
    Exit(False);
  AFrame := Default(TQuicFrame);
  AFrame.Kind := TQuicFrameKind.Stream;
  AFrame.StreamId := LEntry.Id;
  AFrame.Offset := LOffset;
  AFrame.DataOffset := LDataOffset;
  AFrame.DataLength := LLength;
  AFrame.HasLength := True;
  AFrame.Fin := LFin;
  ASent := Default(TStreamSent);
  ASent.Kind := TStreamSentKind.Data;
  ASent.StreamId := LEntry.Id;
  ASent.Value := LOffset;
  ASent.Length := LLength;
  ASent.Fin := LFin;
  // incremental streams of one urgency take turns
  if LEntry.Incremental then
  begin
    Inc(FTurn);
    LEntry.Turn := FTurn;
  end;
  Reschedule(LEntry);
  Result := True;
end;

procedure TStreamManager.OnAcked(const ASent: TStreamSent);
var
  LEntry: TStreamEntry;
  LHeld: UInt64;
  LState: TSendStreamState;
begin
  if not (ASent.Kind in [TStreamSentKind.Data, TStreamSentKind.ResetStream,
    TStreamSentKind.StopSending]) then
    Exit;
  LEntry := FMap.Find(ASent.StreamId);
  if LEntry = nil then
    Exit;
  if ASent.Kind <> TStreamSentKind.Data then
  begin
    if ASent.Kind = TStreamSentKind.ResetStream then
      LEntry.Send.OnResetAcked
    else
      LEntry.Recv.ConfirmStop;
    TryRelease(LEntry);
    Exit;
  end;
  LHeld := LEntry.Send.Buffered;
  LState := LEntry.Send.State;
  LEntry.Send.OnAcked(ASent.Value, ASent.Length, ASent.Fin);
  if LHeld > LEntry.Send.Buffered then
  begin
    Dec(FBuffered, LHeld - LEntry.Send.Buffered);
    FRecheckBlocked := True;
  end;
  if (LState <> TSendStreamState.DataRecvd) and
    (LEntry.Send.State = TSendStreamState.DataRecvd) then
  begin
    Unblock(LEntry);
    Drop(LEntry, TStreamNotice.Writable);
    Notify(LEntry, TStreamNotice.Acknowledged);
  end;
  Reschedule(LEntry);
  TryRelease(LEntry);
end;

procedure TStreamManager.OnLost(const ASent: TStreamSent);
var
  LEntry: TStreamEntry;
begin
  // a limit frame is sent again only while it is still the latest (RFC 9000 13.3)
  case ASent.Kind of
    TStreamSentKind.MaxData:
      if ASent.Value = FFlow.Advertised then
        FMaxDataPending := True;
    TStreamSentKind.MaxStreams:
      if ASent.Value = FAcceptCredit[ASent.Direction].Advertised then
        FMaxStreamsPending[ASent.Direction] := True;
    TStreamSentKind.DataBlocked:
      if ASent.Value = FFlow.BlockedAt then
        FDataBlockedPending := True;
    TStreamSentKind.StreamsBlocked:
      if ASent.Value = FOpenCredit[ASent.Direction].BlockedAt then
        FStreamsBlockedPending[ASent.Direction] := True;
  else
    LEntry := FMap.Find(ASent.StreamId);
    if LEntry = nil then
      Exit;
    case ASent.Kind of
      TStreamSentKind.Data:
        begin
          LEntry.Send.OnLost(ASent.Value, ASent.Length, ASent.Fin);
          Reschedule(LEntry);
        end;
      TStreamSentKind.ResetStream:
        Ask(LEntry, TStreamControl.ResetStream);
      TStreamSentKind.StopSending:
        Ask(LEntry, TStreamControl.StopSending);
      TStreamSentKind.MaxStreamData:
        if ASent.Value = LEntry.Recv.Flow.Advertised then
          Ask(LEntry, TStreamControl.MaxStreamData);
    else
      if ASent.Value = LEntry.Send.Flow.BlockedAt then
        Ask(LEntry, TStreamControl.StreamDataBlocked);
    end;
  end;
end;

function TStreamManager.TryNextEvent(var AEvent: TQuicConnectionEvent): Boolean;
var
  LDirection: TQuicStreamDirection;
  LEntry: TStreamEntry;
  LNotice: TStreamNotice;
begin
  for LDirection := Low(TQuicStreamDirection) to High(TQuicStreamDirection) do
    if FOpened[LDirection] or FAvailable[LDirection] then
    begin
      AEvent := Default(TQuicConnectionEvent);
      if FOpened[LDirection] then
      begin
        FOpened[LDirection] := False;
        AEvent.Kind := TQuicConnectionEventKind.StreamOpened;
      end
      else
      begin
        FAvailable[LDirection] := False;
        AEvent.Kind := TQuicConnectionEventKind.StreamsAvailable;
      end;
      AEvent.Direction := LDirection;
      Exit(True);
    end;
  // after the end nothing becomes writable
  if FRecheckBlocked and not FTerminated then
    RecheckBlocked;
  LEntry := FNotices.First;
  if LEntry = nil then
    Exit(False);
  LNotice := Low(TStreamNotice);
  while not (LNotice in LEntry.Notices) do
    LNotice := Succ(LNotice);
  AEvent := Default(TQuicConnectionEvent);
  AEvent.StreamId := LEntry.Id;
  AEvent.Direction := TQuicStreamIds.Direction(LEntry.Id);
  case LNotice of
    TStreamNotice.StoppedByPeer:
      begin
        AEvent.Kind := TQuicConnectionEventKind.StreamStoppedByPeer;
        AEvent.ErrorCode := LEntry.PeerStopCode;
      end;
    TStreamNotice.ResetByPeer:
      begin
        AEvent.Kind := TQuicConnectionEventKind.StreamResetByPeer;
        AEvent.ErrorCode := LEntry.Recv.ResetCode;
        LEntry.Recv.ConfirmReset;
      end;
    TStreamNotice.Writable:
      AEvent.Kind := TQuicConnectionEventKind.StreamWritable;
    TStreamNotice.Readable:
      AEvent.Kind := TQuicConnectionEventKind.StreamReadable;
  else
    AEvent.Kind := TQuicConnectionEventKind.StreamAcknowledged;
  end;
  Drop(LEntry, LNotice);
  TryRelease(LEntry);
  Result := True;
end;

procedure TStreamManager.Terminate;
var
  LDirection: TQuicStreamDirection;
  LEntry, LNext: TStreamEntry;
begin
  FTerminated := True;
  // nothing can be written or opened any more, so no event invites it
  for LDirection := Low(TQuicStreamDirection) to High(TQuicStreamDirection) do
    FAvailable[LDirection] := False;
  LEntry := FNotices.First;
  while LEntry <> nil do
  begin
    LNext := LEntry.Links[TStreamListKind.Notices].Next;
    Drop(LEntry, TStreamNotice.Writable);
    LEntry := LNext;
  end;
end;

function TStreamManager.TryOpen(ADirection: TQuicStreamDirection; out AId: UInt64): Boolean;
begin
  AId := 0;
  // before the peer's parameters its limit is unknown
  if FTerminated or not FPeerKnown then
    Exit(False);
  if FOpenCredit[ADirection].Available = 0 then
  begin
    if FOpenCredit[ADirection].MarkBlocked then
      FStreamsBlockedPending[ADirection] := True;
    Exit(False);
  end;
  AId := TQuicStreamIds.Make(FSide, ADirection, FOpenCredit[ADirection].Used);
  Inc(FOpenCredit[ADirection].Used);
  CreateEntry(AId);
  Result := True;
end;

function TStreamManager.TryAccept(ADirection: TQuicStreamDirection; out AId: UInt64): Boolean;
var
  LIndex: Int64;
begin
  AId := 0;
  Result := FNextAccept[ADirection] < FNextRemote[ADirection];
  if not Result then
    Exit;
  AId := TQuicStreamIds.Make(FSide.Peer, ADirection, FNextAccept[ADirection]);
  LIndex := Int64(FNextAccept[ADirection]);
  Inc(FNextAccept[ADirection]);
  // a stream that closed before it was taken gives its credit back now
  if FClosedUntaken[ADirection].Contains(LIndex) then
  begin
    FClosedUntaken[ADirection].Remove(LIndex, LIndex + 1);
    ReturnCredit(ADirection);
  end;
end;

function TStreamManager.MaxConcurrent(ADirection: TQuicStreamDirection): UInt64;
begin
  Result := FAcceptCredit[ADirection].Window;
end;

function TStreamManager.Write(AId: UInt64; const AData: TBytes; AOffset, ALength: Int32): Int32;
begin
  Result := Take(AId, AData, AOffset, ALength, False);
end;

function TStreamManager.WriteAdopted(AId: UInt64; const AData: TBytes;
  AOffset, ALength: Int32): Int32;
begin
  Result := Take(AId, AData, AOffset, ALength, True);
end;

function TStreamManager.Take(AId: UInt64; const AData: TBytes; AOffset, ALength: Int32;
  AAdopt: Boolean): Int32;
var
  LEntry: TStreamEntry;
  LSend: TSendStream;
  LRoom: UInt64;
  LCreditBinds: Boolean;
begin
  if (AOffset < 0) or (ALength < 0) or (Int64(AOffset) + ALength > System.Length(AData)) then
    raise EQuicArgumentException.CreateRes(@SBadSpan);
  Result := 0;
  LEntry := Lookup(AId, True);
  if LEntry = nil then
    Exit;
  LSend := LEntry.Send;
  if LSend.Finished or LEntry.ResetByApplication then
    raise EQuicInvalidOperationException.CreateRes(@SWriteAfterEnd);
  // a stream the peer stopped takes nothing
  if not (LSend.State in [TSendStreamState.Ready, TSendStreamState.Send]) then
    Exit;
  LRoom := Writable(LEntry);
  // whether the credit of the peer, not the send buffer, is what stops a write that is short
  LCreditBinds := (LSend.Flow.Available = LRoom) or (FFlow.Available = LRoom);
  if LRoom > UInt64(ALength) then
    LRoom := UInt64(ALength);
  Result := Int32(LRoom);
  if AAdopt then
    LSend.Adopt(AData, AOffset, Result)
  else
    LSend.Append(AData, AOffset, Result);
  Inc(LSend.Flow.Used, LRoom);
  Inc(FFlow.Used, LRoom);
  Inc(FBuffered, LRoom);
  if Result < ALength then
  begin
    SetShortWrite(LEntry, LCreditBinds);
    LEntry.WriteBlocked := True;
    // only what the connection or the send buffer stopped is rechecked: the stream's own limit
    // is raised by its MAX_STREAM_DATA
    if LSend.Flow.Available > 0 then
      FBlocked.Add(LEntry)
    else
      FBlocked.Remove(LEntry);
    // each blocking limit is told once (RFC 9000 4.1)
    if (LSend.Flow.Available = 0) and LSend.Flow.MarkBlocked then
      Ask(LEntry, TStreamControl.StreamDataBlocked);
    if (FFlow.Available = 0) and FFlow.MarkBlocked then
      FDataBlockedPending := True;
  end
  else
  begin
    // a call that offers nothing says nothing of what the application holds
    if ALength > 0 then
      SetShortWrite(LEntry, False);
    Unblock(LEntry);
    Drop(LEntry, TStreamNotice.Writable);
  end;
  Reschedule(LEntry);
end;

procedure TStreamManager.Finish(AId: UInt64);
var
  LEntry: TStreamEntry;
begin
  LEntry := Lookup(AId, True);
  if (LEntry = nil) or LEntry.ResetByApplication then
    Exit;
  LEntry.Send.Finish;
  SetShortWrite(LEntry, False);
  Unblock(LEntry);
  Drop(LEntry, TStreamNotice.Writable);
  Reschedule(LEntry);
end;

procedure TStreamManager.Reset(AId: UInt64; AErrorCode: UInt64);
var
  LEntry: TStreamEntry;
begin
  if AErrorCode > TQuicVarInt.MaxValue then
    raise EQuicArgumentException.CreateRes(@SBadErrorCode);
  LEntry := Lookup(AId, True);
  if LEntry = nil then
    Exit;
  LEntry.ResetByApplication := True;
  AbandonSend(LEntry, AErrorCode);
end;

function TStreamManager.Read(AId: UInt64; const ADest: TBytes;
  ADestOffset, AMaxLength: Int32; out AFinished: Boolean): Int32;
var
  LEntry: TStreamEntry;
  LRecv: TRecvStream;
begin
  if (ADestOffset < 0) or (AMaxLength < 0) or
    (Int64(ADestOffset) + AMaxLength > System.Length(ADest)) then
    raise EQuicArgumentException.CreateRes(@SBadSpan);
  Result := 0;
  AFinished := False;
  CheckCallId(AId, False);
  // what was received stays readable after the end, and nothing new is created then
  if FTerminated then
    LEntry := FMap.Find(AId)
  else
    LEntry := Materialize(AId);
  if LEntry = nil then
  begin
    // a stream read to its end answers so again
    AFinished := FEnded[IsLocal(AId), TQuicStreamIds.Direction(AId)].Contains(
      Int64(TQuicStreamIds.Index(AId)));
    Exit;
  end;
  LRecv := LEntry.Recv;
  Result := LRecv.Read(ADest, ADestOffset, AMaxLength, AFinished);
  // what the application takes is credit for the peer again (RFC 9000 4.2)
  if Result > 0 then
  begin
    Inc(LRecv.Flow.Consumed, UInt64(Result));
    Consume(UInt64(Result));
    if (LRecv.State = TRecvStreamState.Recv) and LRecv.Flow.WantsUpdate then
      Ask(LEntry, TStreamControl.MaxStreamData);
  end;
  if AFinished then
  begin
    Drop(LEntry, TStreamNotice.Readable);
    TryRelease(LEntry);
  end;
end;

procedure TStreamManager.StopSending(AId: UInt64; AErrorCode: UInt64);
var
  LEntry: TStreamEntry;
  LTell: Boolean;
begin
  if AErrorCode > TQuicVarInt.MaxValue then
    raise EQuicArgumentException.CreateRes(@SBadErrorCode);
  LEntry := Lookup(AId, False);
  if (LEntry = nil) or LEntry.Recv.Stopped or not (LEntry.Recv.State in [TRecvStreamState.Recv,
    TRecvStreamState.SizeKnown, TRecvStreamState.DataRecvd]) then
    Exit;
  LTell := LEntry.Recv.Stop;
  Drop(LEntry, TStreamNotice.Readable);
  GiveUp(LEntry);
  if LTell then
  begin
    LEntry.LocalStopCode := AErrorCode;
    Ask(LEntry, TStreamControl.StopSending);
  end;
  TryRelease(LEntry);
end;

procedure TStreamManager.SetPriority(AId: UInt64; AUrgency: Int32; AIncremental: Boolean);
var
  LEntry: TStreamEntry;
begin
  if (AUrgency < 0) or (AUrgency > MaxUrgency) then
    raise EQuicArgumentException.CreateRes(@SBadUrgency);
  LEntry := Lookup(AId, True);
  if LEntry = nil then
    Exit;
  LEntry.Urgency := AUrgency;
  LEntry.Incremental := AIncremental;
  Reschedule(LEntry);
end;

function TStreamManager.WritableBytes(AId: UInt64): Int64;
var
  LEntry: TStreamEntry;
begin
  Result := 0;
  LEntry := Lookup(AId, True);
  // at most 2^62-1, as every limit is
  if LEntry <> nil then
    Result := Int64(Writable(LEntry));
end;

procedure TStreamManager.SetMaxConcurrent(ADirection: TQuicStreamDirection; ACount: UInt64);
begin
  if ACount > TQuicFrameTypes.MaxStreamCount then
    raise EQuicArgumentException.CreateRes(@SBadStreamCount);
  if FTerminated then
    Exit;
  FAcceptCredit[ADirection].Window := ACount;
  if MaxStreamsValue(ADirection) > FAcceptCredit[ADirection].Advertised then
    FMaxStreamsPending[ADirection] := True;
end;

function TStreamManager.StreamCount: Int32;
begin
  Result := FMap.Count;
end;

end.
