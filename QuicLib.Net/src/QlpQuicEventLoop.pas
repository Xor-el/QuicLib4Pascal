{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicEventLoop;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpConnectionPaths,
  QlpIQuicMonotonicClock,
  QlpQuicSystemMonotonicClock,
  QlpQuicSystemTime,
  QlpIQuicEndpointDriver,
  QlpIQuicNetSocket,
  QlpQuicNetTypes;

type
  /// <summary>
  /// Runs an endpoint driver over a set of datagram sockets, one pass at a time, on the thread
  /// that calls it. Between passes the host takes the driver's events and incomings and calls
  /// its connections; Wake on the set, from another thread, ends the wait of a pass. A datagram
  /// goes out through the socket the set names for the local address it is sent from. Over a
  /// socket that segments, datagrams that follow one another on one path go in one call, and a
  /// socket that reads in batches is read that way. A datagram held back for room holds back
  /// those behind it, whatever their socket; removing its socket from the set drops it. It owns
  /// neither the driver nor the set. Single-threaded.
  /// </summary>
  TQuicEventLoop = class sealed(TObject)
  public
  const
    /// <summary>The longest one pass waits, whatever it was asked: the bound on the delay a
    /// lost wake causes.</summary>
    MaxWait = TQuicDuration(1000000);
    /// <summary>The datagrams one pass takes at most; a flood cannot hold back the timers. A
    /// batched read is handed over whole, so a pass may take what the last one read beyond
    /// it.</summary>
    ReceiveBatch = 64;
    /// <summary>The datagrams one send takes at most, a pass having two; a window of them
    /// cannot keep the loop from the acknowledgments that arrive meanwhile.</summary>
    SendBatch = 64;
    /// <summary>The datagrams one segmented send takes at most, whatever the socket
    /// allows.</summary>
    MaxSegments = 32;
    /// <summary>The most bytes one segmented send takes: what a system can cut, less room for the
    /// headers.</summary>
    MaxSegmentedBytes = 65000;
  strict private
  const
    BufferSize = 65535;
    // the runs one batched read is asked for at most
    ReceiveRuns = 8;
  var
    FDriver: IQuicEndpointDriver;
    FServerDriver: IQuicServerEndpointDriver;
    FSockets: IQuicDatagramSocketSet;
    FClock: IQuicMonotonicClock;
    FSendBuffer, FReceiveBuffer: TBytes;
    FRuns: array [0 .. ReceiveRuns - 1] of TQuicReceivedRun;
    // the socket a pass starts its reads with: the one after that which filled the last batch
    FNextSocket: Int32;
    // the sockets to read from after the last wait
    FReadable: TArray<Boolean>;
    FUnroutedDatagrams: UInt64;
    // the datagrams polled and not yet sent: FPendingCount of them in FPendingLength bytes at
    // FPendingOffset of FSendBuffer, all but the last of FPending.Size bytes
    FPending: TQuicTransmit;
    FPendingOffset, FPendingLength, FPendingCount: Int32;
    // a datagram that could not join them, behind them in FSendBuffer, to go next
    FCarry: TQuicTransmit;
    FCarryOffset: Int32;
    FCarried: Boolean;
    // whether the last send used up its batch, the driver maybe having more
    FMoreToSend: Boolean;
    function Gather(AMaxCount: Int32): Boolean;
    function SendPending(out ACount: Int32): Boolean;
    procedure Flush;
    // hands over the datagrams of a run; returns how many
    function Deliver(const ARun: TQuicReceivedRun): Int32;
    // one read of ASocket, at most AWanted datagrams where they are not joined; False when
    // there was none, else ATaken came
    function ReadFrom(AIndex, AWanted: Int32; out ATaken: Int32): Boolean;
    procedure Receive;
    // reads and drops one datagram of each socket the last wait found readable
    procedure Discard;
  public
    /// <summary>A loop on the system's monotonic clock. Raises EQuicArgumentException for a nil
    /// argument.</summary>
    constructor Create(const ADriver: IQuicEndpointDriver;
      const ASockets: IQuicDatagramSocketSet); overload;
    constructor Create(const ADriver: IQuicEndpointDriver;
      const ASockets: IQuicDatagramSocketSet; const AClock: IQuicMonotonicClock); overload;
    /// <summary>
    /// Sends what the driver has to send, up to SendBatch datagrams; waits at most AMaxWait
    /// (0 for none, never more than MaxWait nor past the driver's next
    /// deadline, and not at all with datagrams left to send) for a datagram, a wake or, with a
    /// datagram held back, room to send it; hands over what arrived and the due timers; and
    /// sends again. Datagrams a socket cannot take yet are kept and sent first. Raises
    /// EQuicNetException when a socket fails. The same as PollInput and then
    /// HandleTimeouts.
    /// </summary>
    procedure RunOnce(AMaxWait: TQuicDuration);
    /// <summary>The first part of a pass: sends, waits as RunOnce does and hands over what
    /// arrived. A host acts between the two parts to be ahead of the timers. The same as Send
    /// and then ReceiveInput.</summary>
    procedure PollInput(AMaxWait: TQuicDuration);
    /// <summary>Sends what the driver has to send, up to SendBatch datagrams. A host that takes
    /// the driver's events here acts on what the send announced before the wait.</summary>
    procedure Send;
    /// <summary>Waits as RunOnce does and hands over what arrived, without sending
    /// first.</summary>
    procedure ReceiveInput(AMaxWait: TQuicDuration);
    /// <summary>Sends until the driver has nothing left, waiting at most AMaxWait in all for a
    /// socket that takes nothing; what is not sent by then stays held, and what arrives
    /// meanwhile is read and dropped. For the end of a loop, once no connection has more than a
    /// last datagram to send.</summary>
    procedure Drain(AMaxWait: TQuicDuration);
    /// <summary>The second part of a pass: hands over the due timers and sends.</summary>
    procedure HandleTimeouts;
    /// <summary>The clock of the instants to pass to the driver and its connections.</summary>
    property Clock: IQuicMonotonicClock read FClock;
    property Driver: IQuicEndpointDriver read FDriver;
    /// <summary>The server role of the driver; nil over a client-only endpoint.</summary>
    property ServerDriver: IQuicServerEndpointDriver read FServerDriver;
    /// <summary>The datagrams dropped because the set has no socket for the local address they
    /// were to go from, as after its socket was removed.</summary>
    property UnroutedDatagrams: UInt64 read FUnroutedDatagrams;
  end;

implementation

resourcestring
  SNilArgument = 'a nil argument';
  SBadRuns = 'a batched read gave runs that are not in the buffer or more than it had room for';

{ TQuicEventLoop }

constructor TQuicEventLoop.Create(const ADriver: IQuicEndpointDriver;
  const ASockets: IQuicDatagramSocketSet);
begin
  Create(ADriver, ASockets, TQuicSystemMonotonicClock.Create as IQuicMonotonicClock);
end;

constructor TQuicEventLoop.Create(const ADriver: IQuicEndpointDriver;
  const ASockets: IQuicDatagramSocketSet; const AClock: IQuicMonotonicClock);
begin
  inherited Create;
  if (ADriver = nil) or (ASockets = nil) or (AClock = nil) then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  FDriver := ADriver;
  Supports(ADriver, IQuicServerEndpointDriver, FServerDriver);
  FSockets := ASockets;
  FClock := AClock;
  SetLength(FSendBuffer, BufferSize);
  SetLength(FReceiveBuffer, BufferSize);
end;

function TQuicEventLoop.Gather(AMaxCount: Int32): Boolean;
var
  LNext: TQuicTransmit;
  LLast, LLimit, LIndex: Int32;
  LSegmented: IQuicSegmentedDatagramSocket;
begin
  if FCarried then
  begin
    FPending := FCarry;
    Move(FSendBuffer[FCarryOffset], FSendBuffer[0], FPending.Size);
    FCarried := False;
  end
  else if not FDriver.PollTransmit(FClock.Now, FSendBuffer, 0, BufferSize, FPending) then
    Exit(False);
  FPendingOffset := 0;
  FPendingLength := FPending.Size;
  FPendingCount := 1;
  Result := True;
  if FPending.Size < 1 then
    Exit;
  LIndex := FSockets.IndexOf(FPending.Local);
  if LIndex < 0 then
    Exit;
  LSegmented := FSockets.Segmented(LIndex);
  if LSegmented = nil then
    Exit;
  LLimit := LSegmented.SegmentLimit;
  if LLimit > AMaxCount then
    LLimit := AMaxCount;
  LLast := FPending.Size;
  // the room left at each poll, BufferSize - FPendingLength, is at least 535 + S (a datagram of
  // S bytes is polled only while the bytes held and S stay within MaxSegmentedBytes) and at
  // least 65535 - 31 * S (at most MaxSegments - 1 datagrams of S are held). So it is never
  // below 2566 bytes, which holds any datagram of a link of 1500 bytes; a probe for a larger
  // one than the room holds waits for a poll that has the room
  while (FPendingCount < LLimit) and (LLast = FPending.Size) and
    (FPendingLength + FPending.Size <= MaxSegmentedBytes) do
  begin
    if not FDriver.PollTransmit(FClock.Now, FSendBuffer, FPendingLength,
      BufferSize - FPendingLength, LNext) then
      Break;
    if (LNext.Size > FPending.Size) or (LNext.Ecn <> FPending.Ecn) or
      not TConnectionPaths.SamePath(LNext.Local, LNext.Remote, FPending.Local,
      FPending.Remote) then
    begin
      FCarry := LNext;
      FCarryOffset := FPendingLength;
      FCarried := True;
      Break;
    end;
    LLast := LNext.Size;
    Inc(FPendingLength, LLast);
    Inc(FPendingCount);
  end;
end;

function TQuicEventLoop.SendPending(out ACount: Int32): Boolean;
var
  LLength, LIndex: Int32;
  LStatus: TQuicDatagramSendStatus;
  LSegmented: IQuicSegmentedDatagramSocket;
begin
  LLength := FPendingLength;
  LIndex := FSockets.IndexOf(FPending.Local);
  if LIndex < 0 then
  begin
    // lost, which loss recovery repairs
    ACount := FPendingCount;
    Inc(FUnroutedDatagrams, ACount);
    FPendingCount := 0;
    FPendingLength := 0;
    Exit(True);
  end;
  LSegmented := nil;
  if FPendingCount > 1 then
    LSegmented := FSockets.Segmented(LIndex);
  // a socket that has come to take fewer segments than are held gets them one at a time
  if (LSegmented <> nil) and (FPendingCount <= LSegmented.SegmentLimit) then
  begin
    ACount := FPendingCount;
    LStatus := LSegmented.TrySendSegments(FSendBuffer, FPendingOffset, LLength, FPending.Size,
      FPending.Remote, FPending.Ecn);
  end
  else
  begin
    ACount := 1;
    if FPendingCount > 1 then
      LLength := FPending.Size;
    LStatus := FSockets.Socket(LIndex).TrySend(FSendBuffer, FPendingOffset, LLength,
      FPending.Remote, FPending.Ecn);
  end;
  // a dropped datagram counts as sent and lost, which loss recovery repairs
  Result := LStatus <> TQuicDatagramSendStatus.WouldBlock;
  if not Result then
    Exit;
  Inc(FPendingOffset, LLength);
  Dec(FPendingLength, LLength);
  Dec(FPendingCount, ACount);
end;

procedure TQuicEventLoop.Flush;
var
  LSent, LCount, LMax: Int32;
begin
  FMoreToSend := False;
  LSent := 0;
  while LSent < SendBatch do
  begin
    if FPendingCount = 0 then
    begin
      LMax := SendBatch - LSent;
      if LMax > MaxSegments then
        LMax := MaxSegments;
      if not Gather(LMax) then
        Exit;
    end;
    if not SendPending(LCount) then
      Exit;
    Inc(LSent, LCount);
  end;
  FMoreToSend := True;
end;

function TQuicEventLoop.Deliver(const ARun: TQuicReceivedRun): Int32;
var
  LAt, LLength: Int32;
begin
  Result := 0;
  LAt := 0;
  repeat
    LLength := ARun.Length - LAt;
    if (ARun.SegmentSize > 0) and (LLength > ARun.SegmentSize) then
      LLength := ARun.SegmentSize;
    FDriver.HandleDatagram(FClock.Now, ARun.Info, FReceiveBuffer, ARun.Offset + LAt, LLength);
    Inc(Result);
    Inc(LAt, LLength);
  until LAt >= ARun.Length;
end;

function TQuicEventLoop.ReadFrom(AIndex, AWanted: Int32; out ATaken: Int32): Boolean;
var
  LBatched: IQuicBatchReceiveDatagramSocket;
  LSize, LCount, LLength, LI: Int32;
  LRemote: TQuicAddress;
  LInfo: TQuicDatagramInfo;
begin
  ATaken := 0;
  LSize := 0;
  LBatched := FSockets.Batched(AIndex);
  if LBatched <> nil then
    LSize := LBatched.BatchBufferSize;
  if LSize > 0 then
  begin
    if System.Length(FReceiveBuffer) < LSize then
      SetLength(FReceiveBuffer, LSize);
    if AWanted > ReceiveRuns then
      AWanted := ReceiveRuns;
    if not LBatched.TryReceiveBatch(FReceiveBuffer, Slice(FRuns, AWanted), LCount) or
      (LCount = 0) then
      Exit(False);
    // the socket may be the host's own
    if (LCount < 0) or (LCount > AWanted) then
      raise EQuicArgumentException.CreateRes(@SBadRuns);
    for LI := 0 to LCount - 1 do
    begin
      if (FRuns[LI].Offset < 0) or (FRuns[LI].Length < 0) or (FRuns[LI].SegmentSize < 0) or
        (FRuns[LI].Offset > System.Length(FReceiveBuffer) - FRuns[LI].Length) then
        raise EQuicArgumentException.CreateRes(@SBadRuns);
      Inc(ATaken, Deliver(FRuns[LI]));
    end;
    Exit(True);
  end;
  if not FSockets.Socket(AIndex).TryReceive(FReceiveBuffer, LLength, LRemote, LInfo) then
    Exit(False);
  FDriver.HandleDatagram(FClock.Now, LInfo, FReceiveBuffer, 0, LLength);
  ATaken := 1;
  Result := True;
end;

procedure TQuicEventLoop.Receive;
var
  LI, LStep, LCount, LTaken, LRead: Int32;
  LTookOne: Boolean;
begin
  // one read from each socket in turn, and a pass that fills its batch leaves the next one to
  // start after that socket, so that a flood on one cannot hold back another
  LCount := System.Length(FReadable);
  LTaken := 0;
  repeat
    LTookOne := False;
    for LStep := 0 to LCount - 1 do
    begin
      LI := (FNextSocket + LStep) mod LCount;
      if not FReadable[LI] then
        Continue;
      if not ReadFrom(LI, ReceiveBatch - LTaken, LRead) then
      begin
        FReadable[LI] := False;
        Continue;
      end;
      LTookOne := True;
      Inc(LTaken, LRead);
      if LTaken >= ReceiveBatch then
      begin
        FNextSocket := (LI + 1) mod LCount;
        Exit;
      end;
    end;
  until not LTookOne;
end;

procedure TQuicEventLoop.RunOnce(AMaxWait: TQuicDuration);
begin
  PollInput(AMaxWait);
  HandleTimeouts;
end;

procedure TQuicEventLoop.PollInput(AMaxWait: TQuicDuration);
begin
  Send;
  ReceiveInput(AMaxWait);
end;

procedure TQuicEventLoop.Send;
begin
  Flush;
end;

procedure TQuicEventLoop.ReceiveInput(AMaxWait: TQuicDuration);
var
  LWait: TQuicDuration;
  LDeadline, LNow: TQuicInstant;
  LWriteIndex: Int32;
begin
  LWait := AMaxWait;
  if LWait > MaxWait then
    LWait := MaxWait;
  if FMoreToSend then
    LWait := 0;
  if FDriver.NextTimeout(LDeadline) then
  begin
    LNow := FClock.Now;
    if LDeadline <= LNow then
      LWait := 0
    else if LDeadline - LNow < LWait then
      LWait := LDeadline - LNow;
  end;
  // asking for writability with nothing held back would spin
  LWriteIndex := -1;
  if FPendingCount > 0 then
    LWriteIndex := FSockets.IndexOf(FPending.Local)
  else if FCarried then
    LWriteIndex := FSockets.IndexOf(FCarry.Local);
  FSockets.Wait(LWait, LWriteIndex, FReadable);
  Receive;
end;

procedure TQuicEventLoop.Discard;
var
  LI, LLength: Int32;
  LRemote: TQuicAddress;
  LInfo: TQuicDatagramInfo;
begin
  for LI := 0 to High(FReadable) do
    if FReadable[LI] then
      FSockets.Socket(LI).TryReceive(FReceiveBuffer, LLength, LRemote, LInfo);
end;

procedure TQuicEventLoop.Drain(AMaxWait: TQuicDuration);
var
  LEndsAt, LNow: Int64;
begin
  // the system's clock: the wait for room is real time, whatever clock the connections run on
  LEndsAt := TQuicSystemTime.MonotonicMicros + Int64(AMaxWait);
  repeat
    Flush;
    if FMoreToSend then
      Continue;
    if FPendingCount = 0 then
      Exit;
    LNow := TQuicSystemTime.MonotonicMicros;
    if LNow >= LEndsAt then
      Exit;
    FSockets.Wait(TQuicDuration(LEndsAt - LNow), FSockets.IndexOf(FPending.Local), FReadable);
    // a datagram left unread would end every wait at once
    Discard;
  until False;
end;

procedure TQuicEventLoop.HandleTimeouts;
begin
  FDriver.HandleTimeout(FClock.Now);
  Flush;
end;

end.
