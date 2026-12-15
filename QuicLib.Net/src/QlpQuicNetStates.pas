{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

/// <summary>What the layer knows of each connection and stream, and the small types the
/// application threads and the I/O thread share: failures as values, deadlines, waiter lists and
/// the records of the verdict workers. Nothing here references a core connection.</summary>
unit QlpQuicNetStates;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  SyncObjs,
  Generics.Collections,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicSystemTime,
  QlpQuicConnectionHandle,
  QlpQuicConnectionTypes,
  QlpQuicStreamId,
  QlpQuicTlsTypes,
  QlpDatagramQueue,
  QlpQuicNetTypes,
  QlpQuicNetExceptions;

type
  TQuicNetFailureKind = (None, Closed, ConnectionLost, StreamReset, StreamStopped,
    EarlyDataRejected, SendEnded, ReceiveStopped, BadArgument, NotSupported, HandshakeTimeout,
    SocketFailed, MigrationRefused);

  /// <summary>An error as a value, which crosses threads; the thread that takes it raises an
  /// exception of its own. Pass by const or var.</summary>
  TQuicNetFailure = record
    Kind: TQuicNetFailureKind;
    /// <summary>ConnectionLost.</summary>
    Error: TQuicConnectionError;
    /// <summary>StreamReset and StreamStopped.</summary>
    Code: UInt64;
    /// <summary>BadArgument, NotSupported and SocketFailed.</summary>
    Message: string;
    /// <summary>MigrationRefused.</summary>
    PathResult: TQuicPathRequestResult;
    /// <summary>Raises the exception of Kind; does nothing for None.</summary>
    procedure Check;
  end;

  /// <summary>One park for a verdict worker, with what it needs to answer it. Pass by const or
  /// var.</summary>
  TQuicNetVerdictJob = record
    Handle: TQuicConnectionHandle;
    /// <summary>Tells this park from every other of the owner, as handles are reused.</summary>
    Serial: UInt64;
    Context: TQuicPeerVerdictContext;
    Budget: TQuicPeerVerdictBudget;
  end;

  /// <summary>What a verdict worker decided for the park of a handle and serial.</summary>
  TQuicNetVerdict = record
    Handle: TQuicConnectionHandle;
    Serial: UInt64;
    Accept: Boolean;
    Alert: Byte;
  end;

  /// <summary>The waits and the deadlines of the layer, in monotonic microseconds of the
  /// system; a deadline below zero is none.</summary>
  TQuicNetDeadline = record
  public
    /// <summary>The deadline ATimeoutMs from now; none for zero or less.</summary>
    class function After(ATimeoutMs: Int32): Int64; static;
    /// <summary>The milliseconds left to ADeadline, rounded up; infinite for none.</summary>
    class function WaitMs(ADeadline: Int64): Cardinal; static;
    class function Expired(ADeadline: Int64): Boolean; static;
  end;

  /// <summary>The waits, with a timeout or without, for a condition of the state. An event
  /// belongs to the routine that waits on it, which removes it before it frees it.</summary>
  TQuicNetWaiterList = class sealed(TObject)
  strict private
  var
    FItems: TList<TEvent>;
  public
    constructor Create;
    destructor Destroy; override;
    procedure Add(AWaiter: TEvent);
    procedure Remove(AWaiter: TEvent);
    procedure SignalAll;
  end;

  /// <summary>What the layer knows of one stream. Every field but the identity, set before the
  /// state is shared, is under the owner lock.</summary>
  TQuicNetStreamState = class sealed(TObject)
  public
  var
    Id: TQuicStreamId;
    /// <summary>The rejections of 0-RTT seen when the stream was opened.</summary>
    Epoch: Int32;
    HasSend, HasReceive: Boolean;
    /// <summary>The application called Finish or Reset.</summary>
    SendEnded: Boolean;
    /// <summary>The application called Finish.</summary>
    SendFinished: Boolean;
    /// <summary>The application called Reset.</summary>
    SendReset: Boolean;
    /// <summary>The peer acknowledged every byte written and the end (RFC 9000 3.1, Data
    /// Recvd).</summary>
    Acknowledged: Boolean;
    /// <summary>The application called StopSending.</summary>
    ReceiveStopped: Boolean;
    ReaderBusy, WriterBusy: Boolean;
    /// <summary>The bytes counted by earlier Write calls that the core has not taken and that
    /// were not discarded.</summary>
    Unsent: Int32;
    /// <summary>A Write waits for room on the connection's Waiters, so that taking bytes into the
    /// core signals it.</summary>
    WriterWaiting: Boolean;
    /// <summary>The end of the data received in 0-RTT, and the bytes read so far.</summary>
    EarlyEnd, ReadOffset: UInt64;
    /// <summary>ReadEarlyData returned 0 for the stream, which it does from then on.</summary>
    EarlyOver: Boolean;
    /// <summary>The application has been given the end of the stream.</summary>
    EndRead: Boolean;
    ResetByPeer: Boolean;
    ResetCode: UInt64;
    StoppedByPeer: Boolean;
    StopCode: UInt64;
  end;

  /// <summary>What the layer knows of one path a handle was made for. Every field is under the
  /// owner lock.</summary>
  TQuicNetPathState = class sealed(TObject)
  public
  var
    Info: TQuicNetPathInfo;
    /// <summary>The path was validated, or its validation failed; neither while it
    /// runs.</summary>
    Validated, Failed: Boolean;
  end;

  /// <summary>What the layer knows of one connection. Every field is under the owner
  /// lock.</summary>
  TQuicNetConnectionState = class sealed(TObject)
  strict private
  var
    FEvents: TList<TQuicConnectionEvent>;
    // the streams the peer opened that were not taken, oldest first
    FAccepted: TList<TQuicNetStreamState>;
    FAcceptedCount: array[TQuicStreamDirection] of Int32;
    FAcceptStalled: array[TQuicStreamDirection] of Boolean;
  public
  var
    /// <summary>Names the connection in requests; never given to another connection of the
    /// owner.</summary>
    Serial: UInt64;
    Handle: TQuicConnectionHandle;
    Retried: Boolean;
    Info: TQuicConnectionInfo;
    /// <summary>One per path handle, which the I/O thread alone adds and removes.</summary>
    Paths: TObjectList<TQuicNetPathState>;
    State: TQuicConnectionState;
    Error: TQuicConnectionError;
    /// <summary>The closing or draining period is over, or the owner is gone.</summary>
    Finalized: Boolean;
    HandshakeDone: Boolean;
    /// <summary>The connection was lost, or this side closed it: LostError says why.</summary>
    Lost: Boolean;
    LostError: TQuicConnectionError;
    /// <summary>Counts the rejections of 0-RTT; a stream of an older count is
    /// gone.</summary>
    EarlyEpoch: Int32;
    /// <summary>The connection handle and the stream handles in use.</summary>
    Handles: Int32;
    DroppedEvents: Int64;
    Waiters: TQuicNetWaiterList;
    /// <summary>The core's MaxSize as of the last pass that touched the connection; -1 while the
    /// peer has not enabled datagrams or its value is not known.</summary>
    MaxDatagramSize: Int32;
    /// <summary>The charged bytes of the datagrams the send calls took that the core has not
    /// taken, or dropped.</summary>
    UnsentDatagramBytes: Int64;
    /// <summary>The SendDatagram calls that wait for room on Waiters, so that taking a datagram
    /// into the core signals them.</summary>
    WaitingDatagramWriters: Int32;
    /// <summary>The datagrams received that were not taken, oldest first; the I/O thread fills
    /// it with the limit of the moment.</summary>
    Datagrams: TDatagramQueue;
    DroppedReceivedDatagrams, DroppedSentDatagrams: Int64;
    /// <summary>The streams of ADirection the peer opened that were not taken.</summary>
    function AcceptedCount(ADirection: TQuicStreamDirection): Int32;
    procedure AddAccepted(AStream: TQuicNetStreamState);
    /// <summary>Takes the oldest accepted stream. AResume is set when the I/O thread left
    /// streams of that stream's direction in the core for want of room, and must take them
    /// now.</summary>
    function TakeAccepted(out AStream: TQuicNetStreamState; out AResume: Boolean): Boolean;
    procedure ClearAccepted;
    /// <summary>Notes that the I/O thread left the streams of ADirection in the core, because
    /// as many are held as the connection allows.</summary>
    procedure StallAccept(ADirection: TQuicStreamDirection);
    /// <summary>ADatagramLimit is the charged bytes Datagrams holds.</summary>
    constructor Create(ADatagramLimit: Int64);
    destructor Destroy; override;
    /// <summary>Keeps an event for the application: one equal to a kept one is not kept again,
    /// and beyond AMaxPending the oldest goes, but never ConnectionLost.</summary>
    procedure Enqueue(const AEvent: TQuicConnectionEvent; AMaxPending: Int32);
    function TryDequeue(out AEvent: TQuicConnectionEvent): Boolean;
  end;

implementation

const
  MicrosPerMilli = 1000;

resourcestring
  SOwnerClosed = 'the client or server was closed';
  SRejected = 'the stream was opened in 0-RTT, which was rejected';
  SSendEnded = 'the stream was finished or reset';
  SReceiveStopped = 'the stream was asked to stop sending';
  SHandshakeTimeout = 'the handshake did not complete in time';

{ TQuicNetFailure }

procedure TQuicNetFailure.Check;
begin
  case Kind of
    TQuicNetFailureKind.Closed:
      raise EQuicNetClosed.CreateRes(@SOwnerClosed);
    TQuicNetFailureKind.ConnectionLost:
      raise EQuicNetConnectionLost.Create(Error);
    TQuicNetFailureKind.StreamReset:
      raise EQuicNetStreamReset.Create(Code);
    TQuicNetFailureKind.StreamStopped:
      raise EQuicNetStreamStopped.Create(Code);
    TQuicNetFailureKind.EarlyDataRejected:
      raise EQuicNetEarlyDataRejected.CreateRes(@SRejected);
    TQuicNetFailureKind.SendEnded:
      raise EQuicInvalidOperationException.CreateRes(@SSendEnded);
    TQuicNetFailureKind.ReceiveStopped:
      raise EQuicInvalidOperationException.CreateRes(@SReceiveStopped);
    TQuicNetFailureKind.BadArgument:
      raise EQuicArgumentException.Create(Message);
    TQuicNetFailureKind.NotSupported:
      raise EQuicNotSupportedException.Create(Message);
    TQuicNetFailureKind.HandshakeTimeout:
      raise EQuicNetHandshakeTimeout.CreateRes(@SHandshakeTimeout);
    TQuicNetFailureKind.SocketFailed:
      raise EQuicNetException.Create(Message);
    TQuicNetFailureKind.MigrationRefused:
      raise EQuicNetMigrationRefused.Create(PathResult);
  end;
end;

{ TQuicNetDeadline }

class function TQuicNetDeadline.After(ATimeoutMs: Int32): Int64;
begin
  // zero or less waits without bound
  if ATimeoutMs <= 0 then
    Exit(-1);
  Result := TQuicSystemTime.MonotonicMicros + Int64(ATimeoutMs) * MicrosPerMilli;
end;

class function TQuicNetDeadline.WaitMs(ADeadline: Int64): Cardinal;
var
  LLeft: Int64;
begin
  if ADeadline < 0 then
    Exit(INFINITE);
  LLeft := ADeadline - TQuicSystemTime.MonotonicMicros;
  if LLeft <= 0 then
    Exit(0);
  // rounded up, so that a wait does not end just short of its deadline
  Result := Cardinal((LLeft + MicrosPerMilli - 1) div MicrosPerMilli);
end;

class function TQuicNetDeadline.Expired(ADeadline: Int64): Boolean;
begin
  Result := (ADeadline >= 0) and (TQuicSystemTime.MonotonicMicros >= ADeadline);
end;
{ TQuicNetWaiterList }

constructor TQuicNetWaiterList.Create;
begin
  inherited Create;
  FItems := TList<TEvent>.Create;
end;

destructor TQuicNetWaiterList.Destroy;
begin
  FItems.Free;
  inherited Destroy;
end;

procedure TQuicNetWaiterList.Add(AWaiter: TEvent);
begin
  FItems.Add(AWaiter);
end;

procedure TQuicNetWaiterList.Remove(AWaiter: TEvent);
var
  LI: Int32;
begin
  for LI := FItems.Count - 1 downto 0 do
    if FItems[LI] = AWaiter then
    begin
      FItems.Delete(LI);
      Exit;
    end;
end;

procedure TQuicNetWaiterList.SignalAll;
var
  LI: Int32;
begin
  for LI := 0 to FItems.Count - 1 do
    FItems[LI].SetEvent;
end;

{ TQuicNetConnectionState }

function TQuicNetConnectionState.AcceptedCount(ADirection: TQuicStreamDirection): Int32;
begin
  Result := FAcceptedCount[ADirection];
end;

procedure TQuicNetConnectionState.AddAccepted(AStream: TQuicNetStreamState);
begin
  FAccepted.Add(AStream);
  Inc(FAcceptedCount[TQuicStreamIds.Direction(AStream.Id)]);
end;

function TQuicNetConnectionState.TakeAccepted(out AStream: TQuicNetStreamState;
  out AResume: Boolean): Boolean;
var
  LDirection: TQuicStreamDirection;
begin
  AStream := nil;
  AResume := False;
  Result := FAccepted.Count > 0;
  if not Result then
    Exit;
  AStream := FAccepted[0];
  FAccepted.Delete(0);
  LDirection := TQuicStreamIds.Direction(AStream.Id);
  Dec(FAcceptedCount[LDirection]);
  AResume := FAcceptStalled[LDirection];
  FAcceptStalled[LDirection] := False;
end;

procedure TQuicNetConnectionState.ClearAccepted;
var
  LDirection: TQuicStreamDirection;
begin
  FAccepted.Clear;
  for LDirection := Low(TQuicStreamDirection) to High(TQuicStreamDirection) do
  begin
    FAcceptedCount[LDirection] := 0;
    FAcceptStalled[LDirection] := False;
  end;
end;

procedure TQuicNetConnectionState.StallAccept(ADirection: TQuicStreamDirection);
begin
  FAcceptStalled[ADirection] := True;
end;

constructor TQuicNetConnectionState.Create(ADatagramLimit: Int64);
begin
  inherited Create;
  FEvents := TList<TQuicConnectionEvent>.Create;
  FAccepted := TList<TQuicNetStreamState>.Create;
  Paths := TObjectList<TQuicNetPathState>.Create(True);
  Waiters := TQuicNetWaiterList.Create;
  Datagrams := TDatagramQueue.Create(ADatagramLimit);
  MaxDatagramSize := -1;
end;

destructor TQuicNetConnectionState.Destroy;
begin
  FreeAndNil(Datagrams);
  Waiters.Free;
  FAccepted.Free;
  Paths.Free;
  FEvents.Free;
  inherited Destroy;
end;

procedure TQuicNetConnectionState.Enqueue(const AEvent: TQuicConnectionEvent;
  AMaxPending: Int32);
var
  LI: Int32;
  LKept: TQuicConnectionEvent;
begin
  for LI := 0 to FEvents.Count - 1 do
  begin
    LKept := FEvents[LI];
    if (LKept.Kind = AEvent.Kind) and (LKept.StreamId = AEvent.StreamId) and
      (LKept.Direction = AEvent.Direction) and (LKept.PathId = AEvent.PathId) then
      Exit;
  end;
  // a lowered limit drops as many as it must
  while FEvents.Count >= AMaxPending do
  begin
    LI := 0;
    while (LI < FEvents.Count) and
      (FEvents[LI].Kind = TQuicConnectionEventKind.ConnectionLost) do
      Inc(LI);
    if LI = FEvents.Count then
      Break;
    FEvents.Delete(LI);
    Inc(DroppedEvents);
  end;
  if (FEvents.Count >= AMaxPending) and
    (AEvent.Kind <> TQuicConnectionEventKind.ConnectionLost) then
  begin
    Inc(DroppedEvents);
    Exit;
  end;
  FEvents.Add(AEvent);
end;

function TQuicNetConnectionState.TryDequeue(out AEvent: TQuicConnectionEvent): Boolean;
begin
  AEvent := Default(TQuicConnectionEvent);
  Result := FEvents.Count > 0;
  if not Result then
    Exit;
  AEvent := FEvents[0];
  FEvents.Delete(0);
end;

end.
