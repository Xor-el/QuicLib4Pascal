{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

/// <summary>The inside of a client or server, with no thread of its own: the driver, the loop,
/// the connections and their streams, and the requests of the application threads, which it
/// applies. One thread at a time runs its pass; the thread that does is its pumper.</summary>
unit QlpQuicNetEngine;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  QlpQuicConnectSteps,
  SysUtils,
  Generics.Collections,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicConnectionHandle,
  QlpQuicConnectionTypes,
  QlpQuicTransportErrorCodes,
  QlpQuicStreamId,
  QlpQuicSystemTime,
  QlpQuicTimeMath,
  QlpDatagramQueue,
  QlpIQuicMonotonicClock,
  QlpIQuicConfig,
  QlpIQuicIncoming,
  QlpIQuicConnection,
  QlpIQuicPaths,
  QlpConnectionPaths,
  QlpQuicEndpointTypes,
  QlpIQuicEndpointDriver,
  QlpQuicPeerVerdicts,
  QlpIQuicNetSocket,
  QlpQuicEventLoop,
  QlpQuicUdpSocket,
  QlpQuicNetExceptions,
  QlpQuicNetTypes,
  QlpQuicHostResolver,
  QlpQuicNetStates,
  QlpQuicNetRequests,
  QlpIQuicNetVerdictPool;

type
  // what the engine holds for one stream
  TQuicNetIoStream = class(TObject)
  strict private
  var
    FOwnsState: Boolean;
  public
  var
    // its own, until a rejection of 0-RTT hands it to the entry
    State: TQuicNetStreamState;
    // a Read waiting for bytes, or one its caller gave up
    ReadSlot: TQuicNetRequest;
    // the Write requests the core has not taken in full, in order, and at most one Finish, which
    // waits for them
    Writes: TQuicNetRequestList;
    // Finish or Reset reached the core
    SendClosed: Boolean;
    // the handle is gone: the stream is kept until Writes is empty
    Released: Boolean;
    /// <summary>Makes its state.</summary>
    constructor Create;
    /// <summary>Frees its requests, none of which has a caller by then, and its state, unless it
    /// was handed over.</summary>
    destructor Destroy; override;
    // frees every request on Writes
    procedure FreeWrites;
    /// <summary>The stream no longer frees its state, which another holder has taken.</summary>
    procedure HandOverState;
  end;

  TQuicNetConnectPlan = class;

  // what the peer did to a stream of its own that the application has not taken yet: the core
  // reports it once, and may have let the stream go by the time it is taken
  TQuicNetHeldEnd = record
    ResetByPeer, StoppedByPeer: Boolean;
    ResetCode, StopCode: UInt64;
  end;

  // what the engine holds for one connection; the only holder of the core connection
  TQuicNetEntry = class(TObject)
  public
  var
    Connection: IQuicConnection;
    // its own; kept until the entry is removed, which only an orphaned entry is
    State: TQuicNetConnectionState;
    Handle: TQuicConnectionHandle;
    // a server connection, whether it went to the accept queue, and whether it counts against
    // the backlog still, as one never offered does until it is finalized
    Server, Queued, Counted: Boolean;
    // a server connection whose handshake must complete by HandshakeEndsAt
    HasHandshakeEnd: Boolean;
    HandshakeEndsAt: TQuicInstant;
    // a server connection of a validated address, while it counts against the source key of
    // that address: until its handshake completes or it is finalized
    AddressCounted: Boolean;
    AddressKey: string;
    Lost, Finalized, Dirty: Boolean;
    // the park a verdict is awaited for, 0 when none
    ParkSerial: UInt64;
    // no handle will ever reach it: removed once finalized
    Orphaned: Boolean;
    // a move to the address of the last rebind that is still to be made: MovePath is probed once
    // MoveProbed, and waits to be validated
    Moving, MoveNow, MoveProbed: Boolean;
    MovePath: TQuicPathId;
    // the requests of Connect and of the opens that wait, or were given up
    ConnectSlot: TQuicNetRequest;
    // the plan whose attempt this is, nil for any other entry and for an attempt that has won,
    // lost or been closed by its plan
    Plan: TQuicNetConnectPlan;
    OpenSlots: TList<TQuicNetRequest>;
    Streams: TObjectDictionary<UInt64, TQuicNetIoStream>;
    // the streams the peer opened that this layer has taken from the core, per direction; the
    // core hands them over in order, so a peer stream whose index is not below the count is
    // still in the core
    TakenPeerStreams: array[TQuicStreamDirection] of UInt64;
    // the resets and stops of the peer streams still in the core, at most as many as the
    // stream limit allows; the stream takes its entry once it is taken
    HeldEnds: TDictionary<UInt64, TQuicNetHeldEnd>;
    // the states of the streams a rejection of 0-RTT took away, kept until their handles go
    Rejected: TObjectList<TQuicNetStreamState>;
    // the SendDatagram requests the core answered QueueFull to, in order, which go again when it
    // has room
    HeldDatagrams: TQuicNetRequestList;
    /// <summary>Makes its state, whose queue of received datagrams holds ADatagramLimit charged
    /// bytes.</summary>
    constructor Create(ADatagramLimit: Int64);
    /// <summary>Frees its streams, the requests left in its slots and its list of datagrams, none
    /// of which has a caller by then, and its state.</summary>
    destructor Destroy; override;
  end;

  // a connect over several candidates, which the I/O thread alone holds: the request stays
  // Pending in it, as a Connect's does in its entry's slot, until an attempt wins or the plan
  // fails
  TQuicNetConnectPlan = class(TObject)
  public
  var
    // nil once handed back to its caller or freed
    Request: TQuicNetRequest;
    Serial: UInt64;
    Mode: TQuicConnectMode;
    Candidates: TArray<TQuicAddress>;
    ServerName: string;
    // the next candidate to start
    Next: Int32;
    // the attempts running, in the order they started, the newest last; the entries are the
    // engine's
    Attempts: TList<TQuicNetEntry>;
    HasBudget: Boolean;
    EndsAt: TQuicInstant;
    // Race: when the next attempt starts. Serial: when the running attempt's share ends
    HasTimer: Boolean;
    TimerAt: TQuicInstant;
    AttemptDelayUs: Int64;
    // the next candidate starts in the next AdvancePlans
    StartNow: Boolean;
    // the first failure of an attempt, in the order they happened
    HasFailure: Boolean;
    FirstFailure: TQuicNetFailure;
    constructor Create;
    /// <summary>Frees the list of attempts and the request, which has no caller by
    /// then.</summary>
    destructor Destroy; override;
  end;

  /// <summary>The engine of one client or server. Its methods but the constructor and the
  /// destructor run on its pumper.</summary>
  TQuicNetEngine = class(TObject)
  strict private
  var
    FQueue: TQuicNetRequestQueue;
    FDriver: IQuicEndpointDriver;
    FLoop: TQuicEventLoop;
    FSockets: IQuicDatagramSocketSet;
    // the address new connections of a client start from, and the family and reach of the
    // socket it was opened on, which the addresses of every connection follow
    FClientLocal: TQuicAddress;
    // the socket the client was opened on, which says what a further one is to be like
    FFirstSocket: IQuicDatagramSocket;
    FFamily: TQuicAddressFamily;
    FDualStack: Boolean;
    FClientConfig: IQuicClientConfig;
    // shared with the core and the verdict workers; without a resolver it rejects every park
    FPool: IQuicNetVerdictPool;
    // the last park given to the pool
    FParks: UInt64;
    // every connection held, and those the driver still knows by handle
    FEntries: TObjectList<TQuicNetEntry>;
    FByHandle: TDictionary<TQuicConnectionHandle, TQuicNetEntry>;
    FBySerial: TDictionary<UInt64, TQuicNetEntry>;
    // the connects over several candidates, and the same by the serial of their requests
    FPlans: TObjectList<TQuicNetConnectPlan>;
    // the places each source key of a validated address holds
    FByAddress: TDictionary<string, Int32>;
    FPlanBySerial: TDictionary<UInt64, TQuicNetConnectPlan>;
    FDirty: TList<TQuicNetEntry>;
    // the requests taken from the queue and not yet applied, and the one being applied
    FBatch: TQuicNetRequestList;
    FCurrent: TQuicNetRequest;
    FClosingStarted: Boolean;
    function SelfClosing: Boolean;
    function IsClosing: Boolean;
    function NewEntry(const AConnection: IQuicConnection; AHandle: TQuicConnectionHandle;
      AServer, ARetried: Boolean; ASerial: UInt64): TQuicNetEntry;
    function NewStream(AEntry: TQuicNetEntry; AId: TQuicStreamId): TQuicNetIoStream;
    procedure Touch(AEntry: TQuicNetEntry);
    procedure Publish(AEntry: TQuicNetEntry);
    procedure UpdateEarlyEnd(AEntry: TQuicNetEntry; AStream: TQuicNetIoStream);
    function FindStream(AEntry: TQuicNetEntry;
      AState: TQuicNetStreamState): TQuicNetIoStream;
    procedure QueueEvent(AEntry: TQuicNetEntry; const AEvent: TQuicConnectionEvent);
    procedure QueueAccept(AEntry: TQuicNetEntry);
    procedure Uncount(AEntry: TQuicNetEntry);
    // the connection no longer counts against its address
    procedure Discount(AEntry: TQuicNetEntry);
    procedure MarkLost(AEntry: TQuicNetEntry; const AError: TQuicConnectionError);
    procedure RejectEarlyData(AEntry: TQuicNetEntry);
    procedure TakeStreams(AEntry: TQuicNetEntry; ADirection: TQuicStreamDirection);
    // keeps the reset or stop of a peer stream that is still in the core for the stream
    procedure HoldEnd(AEntry: TQuicNetEntry; const AEvent: TQuicConnectionEvent);
    // gives a stream just taken from the core what the peer did to it meanwhile; under the
    // owner lock
    procedure ApplyHeldEnd(AEntry: TQuicNetEntry; AStream: TQuicNetIoStream);
    procedure DecideVerdict(AEntry: TQuicNetEntry);
    procedure ApplyVerdict(const AVerdict: TQuicNetVerdict);
    procedure ApplyVerdicts;
    // ends the job of every park that has ended
    procedure EndParks;
    // forgets every park, as no verdict is applied any more
    procedure ClearVerdicts;
    procedure RouteEvent(AEntry: TQuicNetEntry; const AEvent: TQuicConnectionEvent);
    // whether there was an event to route
    function RouteEvents: Boolean;
    procedure DecideIncomings;
    // closes the server connections whose handshake did not complete in time
    procedure ExpireHandshakes;
    // the microseconds until the next such close; at most TQuicEventLoop.MaxWait
    function HandshakeWait: TQuicDuration;

    // a request the engine lets go of when nobody waits for it: freed
    procedure Drop(ARequest: TQuicNetRequest);
    // False when its caller gave it up; it is then freed
    function BeginRequest(ARequest: TQuicNetRequest): Boolean;
    // ends a request: Done and back to its caller, or freed when nobody waits for it
    procedure Complete(ARequest: TQuicNetRequest);
    // the request waits in the slot or list it was just put in
    procedure Keep(ARequest: TQuicNetRequest);
    // ends a request with a failure, and frees one its caller gave up
    procedure FailRequest(ARequest: TQuicNetRequest; const AFailure: TQuicNetFailure);
    procedure FailLost(ARequest: TQuicNetRequest; AEntry: TQuicNetEntry;
      AKind: TQuicNetFailureKind);
    procedure FailSlot(var ASlot: TQuicNetRequest; const AFailure: TQuicNetFailure);
    function AttemptOpen(AEntry: TQuicNetEntry; ARequest: TQuicNetRequest): Boolean;
    function AttemptRead(AEntry: TQuicNetEntry; ARequest: TQuicNetRequest): Boolean;
    function AttemptWrite(AEntry: TQuicNetEntry; ARequest: TQuicNetRequest): Boolean;
    function Attempt(AEntry: TQuicNetEntry; ARequest: TQuicNetRequest): Boolean;
    // the bytes buffered for a stream are gone with its send part: Unsent is 0 from then on
    procedure DropWrites(AEntry: TQuicNetEntry; AStream: TQuicNetIoStream);
    // gives the core what its credit takes of the stream's buffered bytes, in order, and then the
    // Finish that waited for them
    procedure DrainWrites(AEntry: TQuicNetEntry; AStream: TQuicNetIoStream);
    procedure FinishNow(AEntry: TQuicNetEntry; AStream: TQuicNetIoStream);
    procedure ApplyWrite(AEntry: TQuicNetEntry; ARequest: TQuicNetRequest);
    // ends the charge of a datagram request, counting it dropped when ADropped, and wakes the
    // SendDatagram calls that wait for room
    procedure ReleaseDatagram(AEntry: TQuicNetEntry; ARequest: TQuicNetRequest;
      ADropped: Boolean);
    // gives the core the datagram; False only when it has no room, which keeps the request
    function AttemptDatagram(AEntry: TQuicNetEntry; ARequest: TQuicNetRequest): Boolean;
    // gives the core what its room takes of the held datagrams, in order
    procedure DrainDatagrams(AEntry: TQuicNetEntry);
    procedure DropHeldDatagrams(AEntry: TQuicNetEntry);
    procedure ApplyDatagram(AEntry: TQuicNetEntry; ARequest: TQuicNetRequest);
    // whether the datagrams the core received may be handed to the application: on a server only
    // once the handshake has completed, as for the bytes of a stream (RFC 9001 9.2)
    function MayDeliverDatagrams(AEntry: TQuicNetEntry): Boolean;
    // moves the datagrams the core received to the entry's queue, dropping its oldest beyond the
    // limit, and wakes the readers
    procedure TakeDatagrams(AEntry: TQuicNetEntry);
    procedure Retry(AEntry: TQuicNetEntry; var ASlot: TQuicNetRequest);
    procedure RetrySlots(AEntry: TQuicNetEntry);
    // queues what an early stream sends, in an engine-owned form: the bytes of a Write request
    // and a Finish request on the stream's list, which are charged as Write charges them
    procedure QueueEarly(AEntry: TQuicNetEntry; AStream: TQuicNetIoStream;
      const AEarly: TQuicNetEarlyStream);
    // opens the early streams of a Connect in order, as many as the core allows, and gives the
    // core what it takes of their bytes; the states opened are set in ARequest.Opened
    procedure OpenEarlyStreams(AEntry: TQuicNetEntry; ARequest: TQuicNetRequest);
    procedure ApplyPlan(ARequest: TQuicNetRequest);
    // starts the next candidate of the plan; the plan ends instead when the driver refuses an
    // argument
    procedure StartAttempt(APlan: TQuicNetConnectPlan);
    // whether the address new connections start from has a way to ARemote
    function Reaches(const ARemote: TQuicAddress): Boolean;
    // closes an attempt and lets go of it: it has no handle and never will
    procedure AbortAttempt(AEntry: TQuicNetEntry);
    // removes the plan, which closes every attempt it still runs
    procedure EndPlan(APlan: TQuicNetConnectPlan);
    // ends the plan and its request with AFailure
    procedure FailPlan(APlan: TQuicNetConnectPlan; const AFailure: TQuicNetFailure);
    // the handshake of an attempt completed: its plan hands it to the caller and closes the others
    procedure PlanWon(AEntry: TQuicNetEntry);
    procedure PlanAttemptLost(AEntry: TQuicNetEntry; const AError: TQuicConnectionError);
    // runs the timers of the plans and starts the next candidate of those that call for it
    procedure AdvancePlans;
    // the microseconds until a plan next has something to do; at most TQuicEventLoop.MaxWait
    function PlanWait: TQuicDuration;
    // fails the request of every plan and lets go of its attempts without closing them: the
    // callers of the close go on to close every entry
    procedure ReleasePlans(const AFailure: TQuicNetFailure);
    procedure ApplyConnect(ARequest: TQuicNetRequest);
    // whether AEntry is a connection of a client that the core still answers for
    function IsMovable(AEntry: TQuicNetEntry): Boolean;
    // makes the set hold a socket on ALocal; False with AFailure when it cannot. ABound is its
    // address, the port the system chose included
    function TryEnsureSocket(const ALocal: TQuicAddress; out ABound: TQuicAddress;
      out AFailure: TQuicNetFailure): Boolean;
    procedure ApplyRebind(ARequest: TQuicNetRequest);
    procedure ApplyPathCall(AEntry: TQuicNetEntry; ARequest: TQuicNetRequest);
    procedure OpenPath(AEntry: TQuicNetEntry; ARequest: TQuicNetRequest);
    procedure ReleasePath(AEntry: TQuicNetEntry; APath: TQuicNetPathState);
    // gives up the path APath unless a handle or a move holds it; the current one stays
    procedure AbandonUnheld(AEntry: TQuicNetEntry; APath: TQuicPathId);
    procedure StartMove(AEntry: TQuicNetEntry; AImmediate: Boolean);
    procedure ContinueMove(AEntry: TQuicNetEntry);
    // whether ALocal is an IPv6 address whose socket carries no IPv4, for an IPv4 server
    function MissesIpv4Server(AEntry: TQuicNetEntry; const ALocal: TQuicAddress): Boolean;
    procedure MarkPath(AEntry: TQuicNetEntry; APath: TQuicPathId; AValidated: Boolean);
    // brings what the path handles of a connection see up to date
    procedure RefreshPaths(AEntry: TQuicNetEntry);
    // closes the sockets no path of a connection is on, but the one of the last rebind
    procedure CloseUnusedSockets;
    procedure ApplyStreamCall(AEntry: TQuicNetEntry; ARequest: TQuicNetRequest);
    procedure ReleaseStream(AEntry: TQuicNetEntry; AState: TQuicNetStreamState);
    procedure ApplyRelease(AEntry: TQuicNetEntry; ARequest: TQuicNetRequest);
    procedure CloseCore(AEntry: TQuicNetEntry; AErrorCode: UInt64; const AReason: TBytes);
    procedure Apply(ARequest: TQuicNetRequest);
    procedure ApplyBatch;

    procedure Finalize(AEntry: TQuicNetEntry);
    procedure RetryTouched;
    procedure FinalizeDrained;
    procedure RemoveOrphans;
    procedure RefreshTouched;
    function ChooseWait: TQuicDuration;
    // fails or lets go of every request an entry and its streams hold
    procedure ReleaseEntry(AEntry: TQuicNetEntry; const AFailure: TQuicNetFailure);
    procedure ReleaseWaiting(const AFailure: TQuicNetFailure);
    procedure CloseAll;
    function CloseIsDone: Boolean;
  strict protected
    /// <summary>A UDP socket bound to ALocal, for a path or a rebind of a client.</summary>
    function OpenSocket(const ALocal: TQuicAddress;
      const AOptions: TQuicUdpSocketOptions): IQuicDatagramSocket; virtual;
  public
  var
    /// <summary>The thread that pumps; set before the first pass.</summary>
    ThreadId: TThreadID;
    constructor Create(AQueue: TQuicNetRequestQueue; const ADriver: IQuicEndpointDriver;
      const ASockets: IQuicDatagramSocketSet;
      const AClock: IQuicMonotonicClock; const AClientConfig: IQuicClientConfig;
      const APool: IQuicNetVerdictPool);
    destructor Destroy; override;
    /// <summary>The handshakes one validated source address may have running on a server of
    /// AAcceptBacklog places: an eighth of it, at least 1.</summary>
    class function HandshakesPerAddress(AAcceptBacklog: Int32): Int32; static;
    /// <summary>The connects over several candidates that have not ended.</summary>
    function PlanCount: Int32;
    /// <summary>The connections held, those closed and not yet freed included.</summary>
    function EntryCount: Int32;
    /// <summary>One pass, on the pumper: sends, waits on the sockets at most as long as the
    /// loop, the posted requests and the close allow, then routes the events, applies the
    /// requests and the verdicts, runs the timers and ends what is done. True once a close is
    /// done. A set whose Wait returns at once makes a pass that never blocks. Only the thread
    /// named by ThreadId calls it, and never while Run runs. When it raises, the pumper calls
    /// Fail and then RunExitRoutine; once it returns True, RunExitRoutine follows. A pass after
    /// that only flushes and routes.</summary>
    function Step: Boolean;
    /// <summary>Passes until the close is done.</summary>
    procedure Run;
    // the failure path: an owner-level fault fails every connection and sends nothing
    procedure Fail;
    // the last thing the pumper does, however its loop was left
    procedure RunExitRoutine;
  end;

implementation

const
  // certificate_unknown, for a certificate no verdict can be had on
  NoVerdictAlert = Byte(46);
  // how long a close that cannot go on waits in all for a socket with no room for its closes
  AbortSendWait = TQuicDuration(100000);

resourcestring
  SLocalFamily = 'the client cannot reach its servers from an address of that family';
  SUnreachable = 'the address of the server is not one this client socket can reach';
  SFragments = 'the system fragments datagrams from that address';

{ TQuicNetIoStream }

constructor TQuicNetIoStream.Create;
begin
  inherited Create;
  State := TQuicNetStreamState.Create;
  FOwnsState := True;
end;

destructor TQuicNetIoStream.Destroy;
begin
  ReadSlot.Free;
  FreeWrites;
  if FOwnsState then
    State.Free;
  inherited Destroy;
end;

procedure TQuicNetIoStream.FreeWrites;
var
  LRequest: TQuicNetRequest;
begin
  repeat
    LRequest := Writes.TakeFirst;
    LRequest.Free;
  until LRequest = nil;
end;

procedure TQuicNetIoStream.HandOverState;
begin
  FOwnsState := False;
end;

{ TQuicNetEntry }

constructor TQuicNetEntry.Create(ADatagramLimit: Int64);
begin
  inherited Create;
  State := TQuicNetConnectionState.Create(ADatagramLimit);
  OpenSlots := TList<TQuicNetRequest>.Create;
  Streams := TObjectDictionary<UInt64, TQuicNetIoStream>.Create([doOwnsValues]);
  Rejected := TObjectList<TQuicNetStreamState>.Create(True);
  HeldEnds := TDictionary<UInt64, TQuicNetHeldEnd>.Create;
end;

destructor TQuicNetEntry.Destroy;
var
  LRequest: TQuicNetRequest;
begin
  Streams.Free;
  HeldEnds.Free;
  Rejected.Free;
  ConnectSlot.Free;
  for LRequest in OpenSlots do
    LRequest.Free;
  OpenSlots.Free;
  // not released: the entry is removed only once no handle can reach its state (see
  // ReleaseDatagram)
  repeat
    LRequest := HeldDatagrams.TakeFirst;
    LRequest.Free;
  until LRequest = nil;
  State.Free;
  inherited Destroy;
end;

{ TQuicNetConnectPlan }

constructor TQuicNetConnectPlan.Create;
begin
  inherited Create;
  Attempts := TList<TQuicNetEntry>.Create;
end;

destructor TQuicNetConnectPlan.Destroy;
begin
  Request.Free;
  Attempts.Free;
  inherited Destroy;
end;

{ TQuicNetEngine }

constructor TQuicNetEngine.Create(AQueue: TQuicNetRequestQueue;
  const ADriver: IQuicEndpointDriver;
  const ASockets: IQuicDatagramSocketSet; const AClock: IQuicMonotonicClock;
  const AClientConfig: IQuicClientConfig; const APool: IQuicNetVerdictPool);
var
  LSocket: IQuicDatagramSocket;
begin
  inherited Create;
  FQueue := AQueue;
  FDriver := ADriver;
  FSockets := ASockets;
  LSocket := ASockets.Socket(0);
  FFirstSocket := LSocket;
  FClientLocal := LSocket.LocalAddress;
  FQueue.Local := FClientLocal;
  FFamily := FClientLocal.Family;
  FDualStack := TQuicDatagramSocketCapability.DualStack in LSocket.Capabilities;
  FClientConfig := AClientConfig;
  FPool := APool;
  FEntries := TObjectList<TQuicNetEntry>.Create(True);
  FByHandle := TDictionary<TQuicConnectionHandle, TQuicNetEntry>.Create;
  FBySerial := TDictionary<UInt64, TQuicNetEntry>.Create;
  FPlans := TObjectList<TQuicNetConnectPlan>.Create(True);
  FByAddress := TDictionary<string, Int32>.Create;
  FPlanBySerial := TDictionary<UInt64, TQuicNetConnectPlan>.Create;
  FDirty := TList<TQuicNetEntry>.Create;
  FLoop := TQuicEventLoop.Create(ADriver, ASockets, AClock);
end;

destructor TQuicNetEngine.Destroy;
begin
  FPlanBySerial.Free;
  FPlans.Free;
  FByAddress.Free;
  FDirty.Free;
  FBySerial.Free;
  FByHandle.Free;
  FEntries.Free;
  FLoop.Free;
  inherited Destroy;
end;

function TQuicNetEngine.SelfClosing: Boolean;
begin
  FQueue.Enter;
  try
    Result := FQueue.Closing and FQueue.HasCloser and (FQueue.Closer = ThreadId);
  finally
    FQueue.Leave;
  end;
end;

function TQuicNetEngine.IsClosing: Boolean;
begin
  FQueue.Enter;
  try
    Result := FQueue.Closing;
  finally
    FQueue.Leave;
  end;
end;

procedure TQuicNetEngine.Touch(AEntry: TQuicNetEntry);
begin
  if AEntry.Dirty then
    Exit;
  AEntry.Dirty := True;
  FDirty.Add(AEntry);
end;

procedure TQuicNetEngine.Publish(AEntry: TQuicNetEntry);
var
  LInfo: TQuicConnectionInfo;
  LState: TQuicConnectionState;
  LError: TQuicConnectionError;
  LMaxDatagram: Int32;
begin
  // the core is read outside the lock
  LInfo := AEntry.Connection.Info;
  LState := AEntry.Connection.State;
  LError := AEntry.Connection.Error;
  LMaxDatagram := AEntry.Connection.Datagrams.MaxSize;
  FQueue.Enter;
  try
    AEntry.State.Info := LInfo;
    AEntry.State.State := LState;
    AEntry.State.MaxDatagramSize := LMaxDatagram;
    // what a Close of the application said stands until the core has taken it
    if (LError.Kind <> TQuicConnectionErrorKind.None) or not AEntry.State.Lost then
      AEntry.State.Error := LError;
  finally
    FQueue.Leave;
  end;
end;

function TQuicNetEngine.NewEntry(const AConnection: IQuicConnection;
  AHandle: TQuicConnectionHandle; AServer, ARetried: Boolean; ASerial: UInt64): TQuicNetEntry;
var
  LOld: TQuicNetEntry;
  LDatagramLimit: Int64;
begin
  // the driver gives a handle out again only once its connection is gone
  if FByHandle.TryGetValue(AHandle, LOld) then
  begin
    MarkLost(LOld, LOld.Connection.Error);
    Finalize(LOld);
  end;
  FQueue.Enter;
  try
    LDatagramLimit := FQueue.Limits.MaxReceivedDatagramBytes;
  finally
    FQueue.Leave;
  end;
  Result := TQuicNetEntry.Create(LDatagramLimit);
  FEntries.Add(Result);
  Result.Connection := AConnection;
  Result.Handle := AHandle;
  Result.Server := AServer;
  Result.State.Handle := AHandle;
  Result.State.Retried := ARetried;
  Result.State.Serial := ASerial;
  FBySerial.Add(ASerial, Result);
  FByHandle.AddOrSetValue(AHandle, Result);
  Publish(Result);
  Touch(Result);
end;

function TQuicNetEngine.NewStream(AEntry: TQuicNetEntry; AId: TQuicStreamId): TQuicNetIoStream;
var
  LState: TQuicNetStreamState;
  LLocal, LBidirectional: Boolean;
  LSide: TQuicSide;
begin
  if AEntry.Server then
    LSide := TQuicSide.Server
  else
    LSide := TQuicSide.Client;
  LLocal := TQuicStreamIds.Initiator(AId) = LSide;
  LBidirectional := TQuicStreamIds.Direction(AId) = TQuicStreamDirection.Bidirectional;
  Result := TQuicNetIoStream.Create;
  LState := Result.State;
  LState.Id := AId;
  LState.Epoch := AEntry.State.EarlyEpoch;
  LState.HasSend := LBidirectional or LLocal;
  LState.HasReceive := LBidirectional or not LLocal;
  AEntry.Streams.AddOrSetValue(AId, Result);
  UpdateEarlyEnd(AEntry, Result);
end;

procedure TQuicNetEngine.UpdateEarlyEnd(AEntry: TQuicNetEntry; AStream: TQuicNetIoStream);
var
  LEnd: UInt64;
begin
  if not (AEntry.Server and AStream.State.HasReceive) then
    Exit;
  // the largest seen: the core forgets it once the stream is done
  LEnd := AEntry.Connection.Streams.EarlyDataEnd(AStream.State.Id);
  FQueue.Enter;
  try
    if LEnd > AStream.State.EarlyEnd then
      AStream.State.EarlyEnd := LEnd;
  finally
    FQueue.Leave;
  end;
end;

function TQuicNetEngine.FindStream(AEntry: TQuicNetEntry;
  AState: TQuicNetStreamState): TQuicNetIoStream;
begin
  // after a rejection the ID may name another stream
  if not (AEntry.Streams.TryGetValue(AState.Id, Result) and (Result.State = AState)) then
    Result := nil;
end;

procedure TQuicNetEngine.QueueEvent(AEntry: TQuicNetEntry; const AEvent: TQuicConnectionEvent);
var
  LEvent: TQuicConnectionEvent;
begin
  LEvent := AEvent;
  LEvent.Error.Reason := System.Copy(AEvent.Error.Reason);
  FQueue.Enter;
  try
    AEntry.State.Enqueue(LEvent, FQueue.Limits.MaxPendingEvents);
    AEntry.State.Waiters.SignalAll;
  finally
    FQueue.Leave;
  end;
end;

procedure TQuicNetEngine.QueueAccept(AEntry: TQuicNetEntry);
begin
  if not AEntry.Server or AEntry.Queued or AEntry.Lost then
    Exit;
  AEntry.Queued := True;
  Publish(AEntry);
  FQueue.Enter;
  try
    FQueue.AcceptQueue.Add(AEntry.State);
    FQueue.AcceptWaiters.SignalAll;
  finally
    FQueue.Leave;
  end;
end;

procedure TQuicNetEngine.Uncount(AEntry: TQuicNetEntry);
begin
  if not AEntry.Counted then
    Exit;
  AEntry.Counted := False;
  FQueue.Enter;
  try
    Dec(FQueue.PendingAccepts);
  finally
    FQueue.Leave;
  end;
end;

class function TQuicNetEngine.HandshakesPerAddress(AAcceptBacklog: Int32): Int32;
begin
  Result := AAcceptBacklog div 8;
  if Result < 1 then
    Result := 1;
end;

procedure TQuicNetEngine.Discount(AEntry: TQuicNetEntry);
var
  LHeld: Int32;
begin
  if not AEntry.AddressCounted then
    Exit;
  AEntry.AddressCounted := False;
  LHeld := FByAddress[AEntry.AddressKey] - 1;
  if LHeld > 0 then
    FByAddress[AEntry.AddressKey] := LHeld
  else
    FByAddress.Remove(AEntry.AddressKey);
end;

procedure TQuicNetEngine.MarkLost(AEntry: TQuicNetEntry; const AError: TQuicConnectionError);
var
  LFailure: TQuicNetFailure;
  LStream: TQuicNetIoStream;
begin
  if AEntry.Lost then
    Exit;
  AEntry.Lost := True;
  Publish(AEntry);
  FQueue.Enter;
  try
    if not AEntry.State.Lost then
    begin
      AEntry.State.Lost := True;
      AEntry.State.LostError := AError;
      AEntry.State.LostError.Reason := System.Copy(AError.Reason);
    end;
    LFailure := Default(TQuicNetFailure);
    LFailure.Kind := TQuicNetFailureKind.ConnectionLost;
    LFailure.Error := AEntry.State.LostError;
    AEntry.State.Waiters.SignalAll;
  finally
    FQueue.Leave;
  end;
  for LStream in AEntry.Streams.Values do
    DropWrites(AEntry, LStream);
  // the datagrams that waited for the core's room are lost with the connection
  DropHeldDatagrams(AEntry);
  // a connect that fails gets no handle
  if AEntry.ConnectSlot <> nil then
  begin
    FailSlot(AEntry.ConnectSlot, LFailure);
    AEntry.Orphaned := True;
  end;
  // an attempt of a plan: the plan decides what follows
  if AEntry.Plan <> nil then
    PlanAttemptLost(AEntry, AError);
  // no handle will reach a server connection lost before it was offered
  if AEntry.Server and not AEntry.Queued then
    AEntry.Orphaned := True;
  Touch(AEntry);
end;

procedure TQuicNetEngine.RejectEarlyData(AEntry: TQuicNetEntry);
var
  LStream: TQuicNetIoStream;
  LFailure: TQuicNetFailure;
begin
  LFailure := Default(TQuicNetFailure);
  LFailure.Kind := TQuicNetFailureKind.EarlyDataRejected;
  FQueue.Enter;
  try
    Inc(AEntry.State.EarlyEpoch);
    AEntry.State.ClearAccepted;
    AEntry.State.Waiters.SignalAll;
  finally
    FQueue.Leave;
  end;
  // every stream is gone, and the IDs are given out again (RFC 9001 4.6.2)
  for LStream in AEntry.Streams.Values do
  begin
    FailSlot(LStream.ReadSlot, LFailure);
    DropWrites(AEntry, LStream);
    // a handle may still hold the state: it is kept until that handle goes
    AEntry.Rejected.Add(LStream.State);
    LStream.HandOverState;
  end;
  AEntry.Streams.Clear;
end;

procedure TQuicNetEngine.TakeStreams(AEntry: TQuicNetEntry; ADirection: TQuicStreamDirection);
var
  LId, LLimit: UInt64;
  LStream: TQuicNetIoStream;
  LRoom: Boolean;
begin
  // A stream the peer opened stays with the core until the application has room for it, so that
  // the stream limit bounds what the peer can make this layer hold (RFC 9000 4.6): the core
  // gives the credit of a stream back once it was taken and closed.
  LLimit := AEntry.Connection.Streams.MaxConcurrent(ADirection);
  repeat
    FQueue.Enter;
    try
      LRoom := UInt64(AEntry.State.AcceptedCount(ADirection)) < LLimit;
      if not LRoom then
        AEntry.State.StallAccept(ADirection);
    finally
      FQueue.Leave;
    end;
    if not (LRoom and AEntry.Connection.Streams.TryAccept(ADirection, LId)) then
      Break;
    LStream := NewStream(AEntry, LId);
    Inc(AEntry.TakenPeerStreams[ADirection]);
    FQueue.Enter;
    try
      ApplyHeldEnd(AEntry, LStream);
      AEntry.State.AddAccepted(LStream.State);
      AEntry.State.Waiters.SignalAll;
    finally
      FQueue.Leave;
    end;
  until False;
  // with accepted 0-RTT a stream comes before the handshake completes
  QueueAccept(AEntry);
end;

procedure TQuicNetEngine.HoldEnd(AEntry: TQuicNetEntry; const AEvent: TQuicConnectionEvent);
var
  LHeld: TQuicNetHeldEnd;
  LSide: TQuicSide;
begin
  if AEntry.Server then
    LSide := TQuicSide.Server
  else
    LSide := TQuicSide.Client;
  // a stream of this side is in Streams until it is done, and a peer stream taken before is
  // done: the event is for no one
  if (TQuicStreamIds.Initiator(AEvent.StreamId) = LSide) or
    (TQuicStreamIds.Index(AEvent.StreamId) <
    AEntry.TakenPeerStreams[TQuicStreamIds.Direction(AEvent.StreamId)]) then
    Exit;
  AEntry.HeldEnds.TryGetValue(AEvent.StreamId, LHeld);
  if AEvent.Kind = TQuicConnectionEventKind.StreamResetByPeer then
  begin
    LHeld.ResetByPeer := True;
    LHeld.ResetCode := AEvent.ErrorCode;
  end
  else
  begin
    LHeld.StoppedByPeer := True;
    LHeld.StopCode := AEvent.ErrorCode;
  end;
  AEntry.HeldEnds.AddOrSetValue(AEvent.StreamId, LHeld);
end;

procedure TQuicNetEngine.ApplyHeldEnd(AEntry: TQuicNetEntry; AStream: TQuicNetIoStream);
var
  LHeld: TQuicNetHeldEnd;
begin
  if not AEntry.HeldEnds.TryGetValue(AStream.State.Id, LHeld) then
    Exit;
  AEntry.HeldEnds.Remove(AStream.State.Id);
  AStream.State.ResetByPeer := LHeld.ResetByPeer;
  AStream.State.ResetCode := LHeld.ResetCode;
  AStream.State.StoppedByPeer := LHeld.StoppedByPeer;
  AStream.State.StopCode := LHeld.StopCode;
end;

procedure TQuicNetEngine.DecideVerdict(AEntry: TQuicNetEntry);
var
  LJob: TQuicNetVerdictJob;
  LMaxWorkers, LMaxQueued: Int32;
begin
  if not AEntry.Connection.PeerVerdict.Awaiting then
    Exit;
  LJob.Context := TQuicPeerVerdicts.CaptureContext(AEntry.Connection, LJob.Budget);
  LJob.Handle := AEntry.Handle;
  Inc(FParks);
  LJob.Serial := FParks;
  AEntry.ParkSerial := LJob.Serial;
  // the pool has a lock of its own: not asked under the owner lock
  FQueue.Enter;
  try
    LMaxWorkers := FQueue.Limits.MaxConcurrentVerdicts;
    LMaxQueued := FQueue.Limits.MaxPendingVerdicts;
  finally
    FQueue.Leave;
  end;
  if FPool.Admit(LJob, LMaxWorkers, LMaxQueued) then
    Exit;
  AEntry.ParkSerial := 0;
  // no resolver, or no room for the park: fail closed
  AEntry.Connection.PeerVerdict.Reject(FLoop.Clock.Now, NoVerdictAlert);
end;

procedure TQuicNetEngine.ApplyVerdict(const AVerdict: TQuicNetVerdict);
var
  LEntry: TQuicNetEntry;
begin
  // a handle names another connection by now, unless it still awaits this very park
  if FByHandle.TryGetValue(AVerdict.Handle, LEntry) and
    (LEntry.ParkSerial = AVerdict.Serial) then
  begin
    LEntry.ParkSerial := 0;
    Touch(LEntry);
    // a call on a connection that closed meanwhile does nothing
    if AVerdict.Accept then
      LEntry.Connection.PeerVerdict.Accept(FLoop.Clock.Now)
    else
      LEntry.Connection.PeerVerdict.Reject(FLoop.Clock.Now, AVerdict.Alert);
  end;
end;

procedure TQuicNetEngine.ApplyVerdicts;
var
  LVerdict: TQuicNetVerdict;
begin
  while FPool.TakeVerdict(LVerdict) do
    ApplyVerdict(LVerdict);
end;

procedure TQuicNetEngine.EndParks;
var
  LI: Int32;
  LEntry: TQuicNetEntry;
begin
  for LI := 0 to FEntries.Count - 1 do
  begin
    LEntry := FEntries[LI];
    // false once the connection rejected by itself or began to close
    if (LEntry.ParkSerial <> 0) and
      not LEntry.Connection.PeerVerdict.Awaiting then
    begin
      FPool.Remove(LEntry.ParkSerial);
      LEntry.ParkSerial := 0;
    end;
  end;
end;

procedure TQuicNetEngine.ClearVerdicts;
var
  LI: Int32;
begin
  FPool.Clear;
  for LI := 0 to FEntries.Count - 1 do
    FEntries[LI].ParkSerial := 0;
end;

procedure TQuicNetEngine.RouteEvent(AEntry: TQuicNetEntry; const AEvent: TQuicConnectionEvent);
var
  LStream: TQuicNetIoStream;
  LRequest: TQuicNetRequest;
begin
  case AEvent.Kind of
    TQuicConnectionEventKind.PeerCertificateReceived:
      begin
        // the layer answers this one itself
        DecideVerdict(AEntry);
        Exit;
      end;
    TQuicConnectionEventKind.DatagramReceived:
      begin
        // not an event of the application: the readers wait on the connection's waiters. The
        // core does not tell again while it holds a datagram, so what a server holds before its
        // handshake completes is taken when it does
        if MayDeliverDatagrams(AEntry) then
          TakeDatagrams(AEntry);
        Exit;
      end;
    TQuicConnectionEventKind.DatagramsUnblocked:
      begin
        DrainDatagrams(AEntry);
        Exit;
      end;
    TQuicConnectionEventKind.EarlyDataRejected:
      begin
        RejectEarlyData(AEntry);
        // the core dropped what no longer fits; the same holds for the datagrams it refused
        DrainDatagrams(AEntry);
      end;
    TQuicConnectionEventKind.PathValidated,
      TQuicConnectionEventKind.PathValidationFailed:
      MarkPath(AEntry, AEvent.PathId,
        AEvent.Kind = TQuicConnectionEventKind.PathValidated);
    TQuicConnectionEventKind.StreamResetByPeer,
      TQuicConnectionEventKind.StreamStoppedByPeer:
      if AEntry.Streams.TryGetValue(AEvent.StreamId, LStream) then
      begin
        FQueue.Enter;
        try
          if AEvent.Kind = TQuicConnectionEventKind.StreamResetByPeer then
          begin
            LStream.State.ResetByPeer := True;
            LStream.State.ResetCode := AEvent.ErrorCode;
          end
          else
          begin
            LStream.State.StoppedByPeer := True;
            LStream.State.StopCode := AEvent.ErrorCode;
          end;
        finally
          FQueue.Leave;
        end;
        // the core answers a stop with a reset and takes no more bytes
        if AEvent.Kind = TQuicConnectionEventKind.StreamStoppedByPeer then
          DropWrites(AEntry, LStream);
      end
      else
        HoldEnd(AEntry, AEvent);
    TQuicConnectionEventKind.StreamReadable:
      if AEntry.Streams.TryGetValue(AEvent.StreamId, LStream) then
        UpdateEarlyEnd(AEntry, LStream);
    TQuicConnectionEventKind.StreamAcknowledged:
      if AEntry.Streams.TryGetValue(AEvent.StreamId, LStream) then
      begin
        FQueue.Enter;
        try
          LStream.State.Acknowledged := True;
          AEntry.State.Waiters.SignalAll;
        finally
          FQueue.Leave;
        end;
      end;
  end;
  // whoever takes one of these events then finds Info up to date
  if AEvent.Kind in [TQuicConnectionEventKind.HandshakeComplete,
    TQuicConnectionEventKind.PathSwitched, TQuicConnectionEventKind.PeerMigrated,
    TQuicConnectionEventKind.DatagramSizeChanged, TQuicConnectionEventKind.ConnectionLost] then
    Publish(AEntry);
  QueueEvent(AEntry, AEvent);
  // the actions that wake a caller come after the event it may then look for
  case AEvent.Kind of
    TQuicConnectionEventKind.StreamOpened:
      TakeStreams(AEntry, AEvent.Direction);
    TQuicConnectionEventKind.HandshakeComplete:
      begin
        FQueue.Enter;
        try
          AEntry.State.HandshakeDone := True;
          AEntry.State.Waiters.SignalAll;
        finally
          FQueue.Leave;
        end;
        AEntry.HasHandshakeEnd := False;
        Discount(AEntry);
        // what a server held until now may be handed over
        TakeDatagrams(AEntry);
        // the request stays in its slot while the early streams open, so that a fault there
        // still finds it
        LRequest := AEntry.ConnectSlot;
        if (LRequest <> nil) and BeginRequest(LRequest) then
        begin
          // a plain Connect has no early streams, and this sets Opened to empty
          OpenEarlyStreams(AEntry, LRequest);
          AEntry.ConnectSlot := nil;
          Complete(LRequest);
        end
        else
          AEntry.ConnectSlot := nil;
        if AEntry.Plan <> nil then
          PlanWon(AEntry);
        QueueAccept(AEntry);
      end;
    TQuicConnectionEventKind.HandshakeConfirmed:
      // a move that had to wait for it
      if AEntry.Moving and not AEntry.MoveProbed then
        ContinueMove(AEntry);
    TQuicConnectionEventKind.PathValidated:
      if AEntry.Moving and AEntry.MoveProbed and (AEvent.PathId = AEntry.MovePath) then
      begin
        AEntry.Moving := False;
        if not (AEntry.Connection.Paths.Switch(FLoop.Clock.Now, AEntry.MovePath) in
          [TQuicPathRequestResult.Started, TQuicPathRequestResult.AlreadyCurrent]) then
          AbandonUnheld(AEntry, AEntry.MovePath);
      end;
    TQuicConnectionEventKind.PathValidationFailed:
      if AEntry.MoveProbed and (AEvent.PathId = AEntry.MovePath) then
        AEntry.Moving := False;
    TQuicConnectionEventKind.ConnectionLost:
      MarkLost(AEntry, AEvent.Error);
  end;
end;

function TQuicNetEngine.RouteEvents: Boolean;
var
  LHandle: TQuicConnectionHandle;
  LEvent: TQuicConnectionEvent;
  LEntry: TQuicNetEntry;
begin
  Result := False;
  while FDriver.TryNextConnectionEvent(LHandle, LEvent) do
    if FByHandle.TryGetValue(LHandle, LEntry) then
    begin
      Result := True;
      Touch(LEntry);
      RouteEvent(LEntry, LEvent);
    end;
end;

procedure TQuicNetEngine.DecideIncomings;
var
  LServer: IQuicServerEndpointDriver;
  LIncoming: IQuicIncoming;
  LConnection: IQuicConnection;
  LHandle: TQuicConnectionHandle;
  LEntry: TQuicNetEntry;
  LFull, LCrowded, LClosing, LRetried: Boolean;
  LSerial: UInt64;
  LTimeoutMs, LPerAddress, LHeld: Int32;
  LKey: string;
begin
  LServer := FLoop.ServerDriver;
  if LServer = nil then
    Exit;
  while LServer.TryNextIncoming(LIncoming) do
  begin
    FQueue.Enter;
    try
      LClosing := FQueue.Closing;
      LFull := FQueue.PendingAccepts >= FQueue.Limits.AcceptBacklog;
      LCrowded := FQueue.PendingAccepts >= FQueue.Limits.AcceptBacklog div 2;
      LTimeoutMs := FQueue.Limits.HandshakeTimeoutMs;
      LPerAddress := HandshakesPerAddress(FQueue.Limits.AcceptBacklog);
      LSerial := FQueue.NewSerial;
    finally
      FQueue.Leave;
    end;
    // only a validated address is counted: a spoofed one could otherwise use up the places of
    // the host it names
    LKey := '';
    if LIncoming.HasValidatedAddress then
      LKey := LIncoming.Remote.SourceKey;
    if not FByAddress.TryGetValue(LKey, LHeld) then
      LHeld := 0;
    if LClosing then
      LServer.Ignore(LIncoming)
    else if LFull then
      LServer.Refuse(FLoop.Clock.Now, LIncoming)
    // only a client that shows it receives at its address takes a place of the other half
    else if LCrowded and LIncoming.MayRetry and not LIncoming.HasValidatedAddress then
    begin
      if not LServer.Retry(FLoop.Clock.Now, LIncoming) then
        LServer.Ignore(LIncoming);
    end
    else if LHeld >= LPerAddress then
      LServer.Refuse(FLoop.Clock.Now, LIncoming)
    else
    begin
      LRetried := not LIncoming.MayRetry;
      LConnection := LServer.Accept(FLoop.Clock.Now, LIncoming, LHandle);
      LEntry := NewEntry(LConnection, LHandle, True, LRetried, LSerial);
      LEntry.Counted := True;
      if LKey <> '' then
      begin
        LEntry.AddressKey := LKey;
        LEntry.AddressCounted := True;
        FByAddress.AddOrSetValue(LKey, LHeld + 1);
      end;
      LEntry.HasHandshakeEnd := LTimeoutMs > 0;
      if LEntry.HasHandshakeEnd then
        LEntry.HandshakeEndsAt := TQuicTimeMath.Add(FLoop.Clock.Now,
          UInt64(LTimeoutMs) * 1000);
      FQueue.Enter;
      try
        Inc(FQueue.PendingAccepts);
      finally
        FQueue.Leave;
      end;
    end;
    LIncoming := nil;
  end;
end;

procedure TQuicNetEngine.ExpireHandshakes;
var
  LI: Int32;
  LEntry: TQuicNetEntry;
  LNow: TQuicInstant;
begin
  LNow := FLoop.Clock.Now;
  for LI := 0 to FEntries.Count - 1 do
  begin
    LEntry := FEntries[LI];
    if LEntry.HasHandshakeEnd and not LEntry.Lost and (LNow >= LEntry.HandshakeEndsAt) then
    begin
      LEntry.HasHandshakeEnd := False;
      Touch(LEntry);
      CloseCore(LEntry, 0, nil);
    end;
  end;
end;

function TQuicNetEngine.HandshakeWait: TQuicDuration;
var
  LI: Int32;
  LEntry: TQuicNetEntry;
  LNow: TQuicInstant;
begin
  Result := TQuicEventLoop.MaxWait;
  LNow := FLoop.Clock.Now;
  for LI := 0 to FEntries.Count - 1 do
  begin
    LEntry := FEntries[LI];
    if not LEntry.HasHandshakeEnd or LEntry.Lost then
      Continue;
    if LEntry.HandshakeEndsAt <= LNow then
      Exit(0);
    if LEntry.HandshakeEndsAt - LNow < Result then
      Result := LEntry.HandshakeEndsAt - LNow;
  end;
end;

procedure TQuicNetEngine.Drop(ARequest: TQuicNetRequest);
begin
  if ARequest = FCurrent then
    FCurrent := nil;
  ARequest.Free;
end;

function TQuicNetEngine.BeginRequest(ARequest: TQuicNetRequest): Boolean;
begin
  FQueue.Enter;
  try
    Result := ARequest.State <> TQuicNetRequestState.Abandoned;
    if Result then
      ARequest.State := TQuicNetRequestState.Running;
  finally
    FQueue.Leave;
  end;
  if not Result then
    Drop(ARequest);
end;

procedure TQuicNetEngine.Complete(ARequest: TQuicNetRequest);
begin
  // nobody waits
  if ARequest.Signal = nil then
  begin
    Drop(ARequest);
    Exit;
  end;
  if ARequest = FCurrent then
    FCurrent := nil;
  FQueue.Enter;
  try
    ARequest.Accepted := ARequest.Progress;
    ARequest.State := TQuicNetRequestState.Done;
    // its caller's from here on
    ARequest.Signal.SetEvent;
  finally
    FQueue.Leave;
  end;
end;

procedure TQuicNetEngine.Keep(ARequest: TQuicNetRequest);
begin
  if ARequest = FCurrent then
    FCurrent := nil;
  FQueue.Enter;
  try
    ARequest.Accepted := ARequest.Progress;
    ARequest.State := TQuicNetRequestState.Pending;
    if ARequest.Overdue then
      ARequest.Signal.SetEvent;
  finally
    FQueue.Leave;
  end;
end;

procedure TQuicNetEngine.FailRequest(ARequest: TQuicNetRequest; const AFailure: TQuicNetFailure);
var
  LGivenUp: Boolean;
begin
  // the request is out of its place: nobody waits for it, or it goes back to its caller
  if ARequest.Signal = nil then
  begin
    Drop(ARequest);
    Exit;
  end;
  if ARequest = FCurrent then
    FCurrent := nil;
  FQueue.Enter;
  try
    LGivenUp := ARequest.State = TQuicNetRequestState.Abandoned;
    if not LGivenUp then
    begin
      ARequest.Failure := AFailure;
      ARequest.Accepted := ARequest.Progress;
      ARequest.State := TQuicNetRequestState.Done;
      ARequest.Signal.SetEvent;
    end;
  finally
    FQueue.Leave;
  end;
  if LGivenUp then
    ARequest.Free;
end;

procedure TQuicNetEngine.FailLost(ARequest: TQuicNetRequest; AEntry: TQuicNetEntry;
  AKind: TQuicNetFailureKind);
begin
  ARequest.Failure.Kind := AKind;
  if (AKind <> TQuicNetFailureKind.ConnectionLost) or (AEntry = nil) then
    Exit;
  FQueue.Enter;
  try
    ARequest.Failure.Error := AEntry.State.LostError;
  finally
    FQueue.Leave;
  end;
end;

procedure TQuicNetEngine.FailSlot(var ASlot: TQuicNetRequest; const AFailure: TQuicNetFailure);
var
  LRequest: TQuicNetRequest;
begin
  LRequest := ASlot;
  if LRequest = nil then
    Exit;
  ASlot := nil;
  FailRequest(LRequest, AFailure);
end;

function TQuicNetEngine.AttemptOpen(AEntry: TQuicNetEntry;
  ARequest: TQuicNetRequest): Boolean;
var
  LId: UInt64;
  LStream: TQuicNetIoStream;
  LOpened: TArray<TQuicNetStreamState>;
  LCount: Int32;
begin
  if AEntry.Lost then
  begin
    FailLost(ARequest, AEntry, TQuicNetFailureKind.ConnectionLost);
    Exit(True);
  end;
  LCount := 0;
  LOpened := nil;
  // grown as streams open: the count is the caller's, the peer's limit bounds what opens
  while (LCount < ARequest.OpenCount) and
    AEntry.Connection.Streams.TryOpen(ARequest.Direction, LId) do
  begin
    LStream := NewStream(AEntry, LId);
    SetLength(LOpened, LCount + 1);
    LOpened[LCount] := LStream.State;
    Inc(LCount);
  end;
  if LCount = 0 then
    Exit(False);
  FQueue.Enter;
  try
    ARequest.Opened := LOpened;
  finally
    FQueue.Leave;
  end;
  Result := True;
end;

function TQuicNetEngine.AttemptRead(AEntry: TQuicNetEntry;
  ARequest: TQuicNetRequest): Boolean;
var
  LState: TQuicNetStreamState;
  LStream: TQuicNetIoStream;
  LLocalClose, LReset, LEnded, LHandshake, LEarlyOver: Boolean;
  LEarlyEnd, LOffset, LCode: UInt64;
  LCount, LRoom: Int32;
  LFinished: Boolean;
begin
  LState := ARequest.Stream;
  LStream := FindStream(AEntry, LState);
  if (LStream = nil) then
  begin
    FailLost(ARequest, AEntry, TQuicNetFailureKind.ConnectionLost);
    Exit(True);
  end;
  UpdateEarlyEnd(AEntry, LStream);
  FQueue.Enter;
  try
    LLocalClose := AEntry.State.Lost and
      (AEntry.State.LostError.Kind = TQuicConnectionErrorKind.ApplicationLocal);
    LReset := LState.ResetByPeer;
    LCode := LState.ResetCode;
    LEnded := LState.EndRead;
    LEarlyEnd := LState.EarlyEnd;
    LOffset := LState.ReadOffset;
    LHandshake := AEntry.State.HandshakeDone;
    LEarlyOver := LState.EarlyOver;
  finally
    FQueue.Leave;
  end;
  Result := True;
  if LLocalClose then
  begin
    FailLost(ARequest, AEntry, TQuicNetFailureKind.ConnectionLost);
    Exit;
  end;
  // the data of a reset stream is gone
  if LReset then
  begin
    ARequest.Failure.Kind := TQuicNetFailureKind.StreamReset;
    ARequest.Failure.Code := LCode;
    Exit;
  end;
  LRoom := ARequest.Count;
  if ARequest.Kind = TQuicNetRequestKind.ReadEarlyData then
  begin
    // 0 for a client, and from then on once it was returned
    if LEarlyOver or not AEntry.Server then
      Exit;
    if LOffset >= LEarlyEnd then
    begin
      // before the handshake completes more may still come in 0-RTT: only the end of the
      // stream, which a FIN that carried no data tells without taking a byte, or the handshake
      // ends the early data
      if not (LEnded or LHandshake) then
      begin
        AEntry.Connection.Streams.Read(LState.Id, ARequest.Data, ARequest.Offset, 0, LEnded);
        if LEnded then
        begin
          FQueue.Enter;
          try
            LState.EndRead := True;
          finally
            FQueue.Leave;
          end;
        end;
      end;
      if LEnded or LHandshake then
      begin
        FQueue.Enter;
        try
          LState.EarlyOver := True;
        finally
          FQueue.Leave;
        end;
      end
      else if AEntry.Lost then
        FailLost(ARequest, AEntry, TQuicNetFailureKind.ConnectionLost)
      else
        Result := False;
      Exit;
    end;
    if UInt64(LRoom) > LEarlyEnd - LOffset then
      LRoom := Int32(LEarlyEnd - LOffset);
  end
  else
  begin
    if LEnded then
      Exit;
    // a connection that has not completed its handshake may be a replay
    if AEntry.Server and not LHandshake then
    begin
      if AEntry.Lost then
        FailLost(ARequest, AEntry, TQuicNetFailureKind.ConnectionLost)
      else
        Result := False;
      Exit;
    end;
  end;
  LCount := AEntry.Connection.Streams.Read(LState.Id, ARequest.Data, ARequest.Offset, LRoom,
    LFinished);
  FQueue.Enter;
  try
    Inc(LState.ReadOffset, UInt64(LCount));
    if LFinished then
      LState.EndRead := True;
  finally
    FQueue.Leave;
  end;
  ARequest.Progress := LCount;
  // a read of early data that took nothing waits for a gap below the early end to fill
  if (LCount > 0) or LFinished then
    Exit;
  // what had arrived has been read; nothing more will
  if AEntry.Lost then
    FailLost(ARequest, AEntry, TQuicNetFailureKind.ConnectionLost)
  else
    Result := False;
end;

function TQuicNetEngine.AttemptWrite(AEntry: TQuicNetEntry;
  ARequest: TQuicNetRequest): Boolean;
var
  LState: TQuicNetStreamState;
  LStream: TQuicNetIoStream;
  LStopped: Boolean;
  LCode: UInt64;
  LTaken: Int32;
begin
  LState := ARequest.Stream;
  LStream := FindStream(AEntry, LState);
  Result := True;
  if AEntry.Lost or (LStream = nil) then
  begin
    FailLost(ARequest, AEntry, TQuicNetFailureKind.ConnectionLost);
    Exit;
  end;
  FQueue.Enter;
  try
    LStopped := LState.StoppedByPeer;
    LCode := LState.StopCode;
  finally
    FQueue.Leave;
  end;
  if LStopped then
  begin
    ARequest.Failure.Kind := TQuicNetFailureKind.StreamStopped;
    ARequest.Failure.Code := LCode;
    Exit;
  end;
  if LStream.SendClosed then
  begin
    ARequest.Failure.Kind := TQuicNetFailureKind.SendEnded;
    Exit;
  end;
  // the request holds its own copy of the application's bytes, which nothing changes
  LTaken := AEntry.Connection.Streams.WriteAdopted(LState.Id, ARequest.Data, ARequest.Progress,
    System.Length(ARequest.Data) - ARequest.Progress);
  Inc(ARequest.Progress, LTaken);
  if LTaken > 0 then
  begin
    FQueue.Enter;
    try
      Dec(LState.Unsent, LTaken);
      // a writer waits for room
      if LState.WriterWaiting then
        AEntry.State.Waiters.SignalAll;
    finally
      FQueue.Leave;
    end;
  end;
  Result := ARequest.Progress = System.Length(ARequest.Data);
end;

function TQuicNetEngine.Attempt(AEntry: TQuicNetEntry; ARequest: TQuicNetRequest): Boolean;
begin
  case ARequest.Kind of
    TQuicNetRequestKind.OpenStream:
      Result := AttemptOpen(AEntry, ARequest);
  else
    Result := AttemptRead(AEntry, ARequest);
  end;
end;

procedure TQuicNetEngine.DropWrites(AEntry: TQuicNetEntry; AStream: TQuicNetIoStream);
begin
  AStream.FreeWrites;
  FQueue.Enter;
  try
    AStream.State.Unsent := 0;
    if AStream.State.WriterWaiting then
      AEntry.State.Waiters.SignalAll;
  finally
    FQueue.Leave;
  end;
end;

procedure TQuicNetEngine.FinishNow(AEntry: TQuicNetEntry; AStream: TQuicNetIoStream);
begin
  AEntry.Connection.Streams.Finish(AStream.State.Id);
  AStream.SendClosed := True;
end;

procedure TQuicNetEngine.DrainWrites(AEntry: TQuicNetEntry; AStream: TQuicNetIoStream);
var
  LRequest: TQuicNetRequest;
begin
  while AStream.Writes.First <> nil do
  begin
    LRequest := AStream.Writes.First;
    if LRequest.Kind = TQuicNetRequestKind.Finish then
    begin
      // after the FIN nothing can follow
      Drop(AStream.Writes.TakeFirst);
      FinishNow(AEntry, AStream);
      Exit;
    end;
    // nobody waits for a Write, so it is never abandoned: the result of BeginRequest is
    // ignored on purpose, and no drop is missed
    BeginRequest(LRequest);
    if not AttemptWrite(AEntry, LRequest) then
    begin
      Keep(LRequest);
      Exit;
    end;
    if LRequest.Failure.Kind <> TQuicNetFailureKind.None then
    begin
      DropWrites(AEntry, AStream);
      Exit;
    end;
    // out of the list before it is ended
    AStream.Writes.TakeFirst;
    Complete(LRequest);
  end;
end;

procedure TQuicNetEngine.ApplyWrite(AEntry: TQuicNetEntry; ARequest: TQuicNetRequest);
var
  LStream: TQuicNetIoStream;
begin
  LStream := FindStream(AEntry, ARequest.Stream);
  // behind the bytes that wait, so that none overtakes them
  if (LStream <> nil) and not LStream.Writes.IsEmpty then
  begin
    LStream.Writes.Append(ARequest);
    Keep(ARequest);
    Exit;
  end;
  if AttemptWrite(AEntry, ARequest) then
  begin
    if (ARequest.Failure.Kind <> TQuicNetFailureKind.None) and (LStream <> nil) then
      DropWrites(AEntry, LStream);
    Complete(ARequest);
  end
  else
  begin
    LStream.Writes.Append(ARequest);
    Keep(ARequest);
  end;
end;

procedure TQuicNetEngine.ReleaseDatagram(AEntry: TQuicNetEntry; ARequest: TQuicNetRequest;
  ADropped: Boolean);
begin
  // Every datagram request is released here exactly once, as the length and charge it was
  // counted with, while a handle can see the count. Two paths skip it, and neither can be seen:
  // a batch failed while the owner closes (ApplyBatch, ReleaseWaiting), after which every call
  // raises, and the destructor of an entry, after which no handle reaches the state.
  FQueue.Enter;
  try
    Dec(AEntry.State.UnsentDatagramBytes,
      Int64(System.Length(ARequest.Data)) + TDatagramQueue.EntryCharge);
    if ADropped then
      Inc(AEntry.State.DroppedSentDatagrams);
    // a SendDatagram waits for room
    if AEntry.State.WaitingDatagramWriters > 0 then
      AEntry.State.Waiters.SignalAll;
  finally
    FQueue.Leave;
  end;
end;

function TQuicNetEngine.AttemptDatagram(AEntry: TQuicNetEntry;
  ARequest: TQuicNetRequest): Boolean;
var
  LSent: TQuicDatagramSendResult;
begin
  if AEntry.Lost then
  begin
    ReleaseDatagram(AEntry, ARequest, False);
    Exit(True);
  end;
  LSent := AEntry.Connection.Datagrams.TrySend(ARequest.Data, 0, System.Length(ARequest.Data));
  if LSent = TQuicDatagramSendResult.QueueFull then
    Exit(False);
  // a datagram promises no delivery: one the connection has closed on is lost with it, and
  // one the peer's limit, lowered after a rejection of 0-RTT, no longer takes is dropped and
  // counted
  ReleaseDatagram(AEntry, ARequest, LSent in [TQuicDatagramSendResult.TooLarge,
    TQuicDatagramSendResult.NotSupportedByPeer]);
  Result := True;
end;

procedure TQuicNetEngine.DrainDatagrams(AEntry: TQuicNetEntry);
var
  LRequest: TQuicNetRequest;
begin
  while AEntry.HeldDatagrams.First <> nil do
  begin
    LRequest := AEntry.HeldDatagrams.First;
    // nobody waits for a datagram, so it is never abandoned and keeps its place when the core
    // is still full
    if not AttemptDatagram(AEntry, LRequest) then
      Exit;
    // out of the list before it is ended
    AEntry.HeldDatagrams.TakeFirst;
    Complete(LRequest);
  end;
end;

procedure TQuicNetEngine.DropHeldDatagrams(AEntry: TQuicNetEntry);
var
  LRequest: TQuicNetRequest;
begin
  repeat
    LRequest := AEntry.HeldDatagrams.TakeFirst;
    if LRequest <> nil then
    begin
      ReleaseDatagram(AEntry, LRequest, False);
      LRequest.Free;
    end;
  until LRequest = nil;
end;

procedure TQuicNetEngine.ApplyDatagram(AEntry: TQuicNetEntry; ARequest: TQuicNetRequest);
begin
  // behind the datagrams that wait, so that none overtakes them
  if (not AEntry.HeldDatagrams.IsEmpty) or not AttemptDatagram(AEntry, ARequest) then
  begin
    AEntry.HeldDatagrams.Append(ARequest);
    Keep(ARequest);
    Exit;
  end;
  Complete(ARequest);
end;

function TQuicNetEngine.MayDeliverDatagrams(AEntry: TQuicNetEntry): Boolean;
begin
  if not AEntry.Server then
    Exit(True);
  FQueue.Enter;
  try
    Result := AEntry.State.HandshakeDone;
  finally
    FQueue.Leave;
  end;
end;

procedure TQuicNetEngine.TakeDatagrams(AEntry: TQuicNetEntry);
var
  LData: TBytes;
  LDropped: Int32;
  LMoved: Boolean;
begin
  LMoved := False;
  while AEntry.Connection.Datagrams.TryReceive(LData) do
  begin
    LMoved := True;
    FQueue.Enter;
    try
      // a limit lowered meanwhile applies from this push
      AEntry.State.Datagrams.SetLimit(FQueue.Limits.MaxReceivedDatagramBytes);
      if AEntry.State.Datagrams.PushDroppingOldest(LData, LDropped) then
        Inc(AEntry.State.DroppedReceivedDatagrams, LDropped)
      else
        // larger than the whole queue
        Inc(AEntry.State.DroppedReceivedDatagrams);
    finally
      FQueue.Leave;
    end;
  end;
  if not LMoved then
    Exit;
  FQueue.Enter;
  try
    AEntry.State.Waiters.SignalAll;
  finally
    FQueue.Leave;
  end;
end;

procedure TQuicNetEngine.Retry(AEntry: TQuicNetEntry; var ASlot: TQuicNetRequest);
var
  LRequest: TQuicNetRequest;
begin
  LRequest := ASlot;
  if LRequest = nil then
    Exit;
  if not BeginRequest(LRequest) then
    ASlot := nil
  else if Attempt(AEntry, LRequest) then
  begin
    // out of its slot before it is ended
    ASlot := nil;
    Complete(LRequest);
  end
  else
    Keep(LRequest);
end;

procedure TQuicNetEngine.RetrySlots(AEntry: TQuicNetEntry);
var
  LI: Int32;
  LSlot: TQuicNetRequest;
  LStream: TQuicNetIoStream;
  LDone: TArray<UInt64>;
  LCount: Int32;
begin
  LI := 0;
  while LI < AEntry.OpenSlots.Count do
  begin
    LSlot := AEntry.OpenSlots[LI];
    Retry(AEntry, LSlot);
    // a request Retry has ended may be freed by its caller already: the pointer is only
    // removed from the list here and never read
    if LSlot = nil then
      AEntry.OpenSlots.Delete(LI)
    else
      Inc(LI);
  end;
  LDone := nil;
  LCount := 0;
  for LStream in AEntry.Streams.Values do
  begin
    Retry(AEntry, LStream.ReadSlot);
    DrainWrites(AEntry, LStream);
    // a released stream is let go once its bytes are
    if LStream.Released and LStream.Writes.IsEmpty then
    begin
      System.SetLength(LDone, LCount + 1);
      LDone[LCount] := LStream.State.Id;
      Inc(LCount);
    end;
  end;
  // never inside the loop over the streams
  for LI := 0 to LCount - 1 do
    AEntry.Streams.Remove(LDone[LI]);
end;

procedure TQuicNetEngine.QueueEarly(AEntry: TQuicNetEntry; AStream: TQuicNetIoStream;
  const AEarly: TQuicNetEarlyStream);
var
  LRequest: TQuicNetRequest;
begin
  if System.Length(AEarly.Data) > 0 then
  begin
    // nobody waits for it, as for the Write of a caller
    LRequest := TQuicNetRequest.Create(TQuicNetRequestKind.Write, False);
    LRequest.Data := AEarly.Data;
    LRequest.Serial := AEntry.State.Serial;
    LRequest.Stream := AStream.State;
    AStream.Writes.Append(LRequest);
    FQueue.Enter;
    try
      Inc(AStream.State.Unsent, System.Length(AEarly.Data));
    finally
      FQueue.Leave;
    end;
  end;
  if AEarly.Finish then
  begin
    LRequest := TQuicNetRequest.Create(TQuicNetRequestKind.Finish, False);
    LRequest.Serial := AEntry.State.Serial;
    LRequest.Stream := AStream.State;
    AStream.Writes.Append(LRequest);
    FQueue.Enter;
    try
      AStream.State.SendEnded := True;
      AStream.State.SendFinished := True;
    finally
      FQueue.Leave;
    end;
  end;
  DrainWrites(AEntry, AStream);
end;

procedure TQuicNetEngine.OpenEarlyStreams(AEntry: TQuicNetEntry; ARequest: TQuicNetRequest);
var
  LId: UInt64;
  LStream: TQuicNetIoStream;
  LOpened: TArray<TQuicNetStreamState>;
  LI: Int32;
begin
  LOpened := nil;
  SetLength(LOpened, System.Length(ARequest.EarlyStreams));
  LI := 0;
  // the peer's limit bounds what opens
  while (LI < System.Length(ARequest.EarlyStreams)) and
    AEntry.Connection.Streams.TryOpen(ARequest.EarlyStreams[LI].Direction, LId) do
  begin
    LStream := NewStream(AEntry, LId);
    LOpened[LI] := LStream.State;
    QueueEarly(AEntry, LStream, ARequest.EarlyStreams[LI]);
    Inc(LI);
  end;
  SetLength(LOpened, LI);
  FQueue.Enter;
  try
    ARequest.Opened := LOpened;
  finally
    FQueue.Leave;
  end;
  ARequest.EarlyStreams := nil;
end;

function TQuicNetEngine.PlanCount: Int32;
begin
  Result := FPlans.Count;
end;

function TQuicNetEngine.EntryCount: Int32;
begin
  Result := FEntries.Count;
end;

procedure TQuicNetEngine.ApplyPlan(ARequest: TQuicNetRequest);
var
  LPlan: TQuicNetConnectPlan;
begin
  LPlan := TQuicNetConnectPlan.Create;
  LPlan.Request := ARequest;
  LPlan.Serial := ARequest.Serial;
  LPlan.Mode := ARequest.Mode;
  LPlan.Candidates := ARequest.Candidates;
  LPlan.ServerName := ARequest.ServerName;
  LPlan.AttemptDelayUs := ARequest.AttemptDelayUs;
  LPlan.HasBudget := ARequest.BudgetUs >= 0;
  if LPlan.HasBudget then
    LPlan.EndsAt := FLoop.Clock.Now + TQuicInstant(ARequest.BudgetUs);
  FPlans.Add(LPlan);
  FPlanBySerial.Add(LPlan.Serial, LPlan);
  Keep(ARequest);
  StartAttempt(LPlan);
end;

function TQuicNetEngine.OpenSocket(const ALocal: TQuicAddress;
  const AOptions: TQuicUdpSocketOptions): IQuicDatagramSocket;
begin
  Result := TQuicUdpSocket.Open(ALocal, AOptions);
end;

function TQuicNetEngine.IsMovable(AEntry: TQuicNetEntry): Boolean;
begin
  Result := not (AEntry.Server or AEntry.Lost) and (AEntry.Connection.State in
    [TQuicConnectionState.Handshaking, TQuicConnectionState.Established]);
end;

function TQuicNetEngine.TryEnsureSocket(const ALocal: TQuicAddress; out ABound: TQuicAddress;
  out AFailure: TQuicNetFailure): Boolean;
var
  LSocket: IQuicDatagramSocket;
  LOptions: TQuicUdpSocketOptions;
begin
  AFailure := Default(TQuicNetFailure);
  ABound := ALocal;
  // a port of 0 names no socket held
  if (ALocal.Port <> 0) and (FSockets.IndexOf(ALocal) >= 0) then
    Exit(True);
  // every connection holds the addresses of its peer in the form of the first socket
  if ((FFamily = TQuicAddressFamily.IPv4) and (ALocal.Family <> FFamily)) or
    ((FFamily = TQuicAddressFamily.IPv6) and (ALocal.Family <> FFamily) and
    not FDualStack) then
  begin
    AFailure.Kind := TQuicNetFailureKind.BadArgument;
    AFailure.Message := SLocalFamily;
    Exit(False);
  end;
  try
    // a socket of the options of the first one; every connection holds the addresses of its
    // peer in the form of the first socket
    LOptions := TQuicUdpSocket.OptionsOf(FFirstSocket);
    LOptions.MapIpv4Peers := FFamily = TQuicAddressFamily.IPv6;
    LSocket := OpenSocket(ALocal, LOptions);
    // the connections that move onto it keep probing for larger datagrams, and fragmented
    // probes would all pass (RFC 9000 14): no family it fragments in may be one the first
    // socket does not
    if not (LSocket.Capabilities * [TQuicDatagramSocketCapability.MayFragmentIpv4,
      TQuicDatagramSocketCapability.MayFragmentIpv6] <= FFirstSocket.Capabilities) then
    begin
      AFailure.Kind := TQuicNetFailureKind.NotSupported;
      AFailure.Message := SFragments;
      Exit(False);
    end;
    FSockets.Add(LSocket);
  except
    on E: EQuicArgumentException do
    begin
      AFailure.Kind := TQuicNetFailureKind.BadArgument;
      AFailure.Message := E.Message;
    end;
    on E: EQuicNotSupportedException do
    begin
      AFailure.Kind := TQuicNetFailureKind.NotSupported;
      AFailure.Message := E.Message;
    end;
    on E: EQuicNetException do
    begin
      AFailure.Kind := TQuicNetFailureKind.SocketFailed;
      AFailure.Message := E.Message;
    end;
  end;
  if AFailure.Kind <> TQuicNetFailureKind.None then
    Exit(False);
  ABound := LSocket.LocalAddress;
  Result := True;
end;

procedure TQuicNetEngine.ApplyRebind(ARequest: TQuicNetRequest);
var
  LBound, LLeft: TQuicAddress;
  LFailure: TQuicNetFailure;
  LI: Int32;
begin
  if not TryEnsureSocket(ARequest.Local, LBound, LFailure) then
  begin
    FailRequest(ARequest, LFailure);
    Exit;
  end;
  LLeft := FClientLocal;
  FClientLocal := LBound;
  FQueue.Enter;
  try
    FQueue.Local := LBound;
  finally
    FQueue.Leave;
  end;
  if not TConnectionPaths.SameAddress(LLeft, LBound) then
  begin
    // the network is gone: what is held for its socket goes with it, before any switch
    if ARequest.Immediate then
      FSockets.Remove(LLeft);
    for LI := 0 to FEntries.Count - 1 do
      if IsMovable(FEntries[LI]) then
      begin
        Touch(FEntries[LI]);
        StartMove(FEntries[LI], ARequest.Immediate);
      end;
  end;
  ARequest.Local := LBound;
  Complete(ARequest);
end;

procedure TQuicNetEngine.StartMove(AEntry: TQuicNetEntry; AImmediate: Boolean);
var
  LProbed: Boolean;
begin
  LProbed := AEntry.Moving and AEntry.MoveProbed;
  AEntry.Moving := False;
  AEntry.MoveProbed := False;
  // the path of a move that another replaces
  if LProbed then
    AbandonUnheld(AEntry, AEntry.MovePath);
  AEntry.Moving := True;
  AEntry.MoveNow := AImmediate;
  ContinueMove(AEntry);
end;

function TQuicNetEngine.MissesIpv4Server(AEntry: TQuicNetEntry;
  const ALocal: TQuicAddress): Boolean;
var
  LSocket: IQuicDatagramSocket;
begin
  Result := False;
  if (ALocal.Family <> TQuicAddressFamily.IPv6) or
    not AEntry.Connection.Info.Remote.IsIpv4 then
    Exit;
  LSocket := FSockets.Socket(FSockets.IndexOf(ALocal));
  Result := not (TQuicDatagramSocketCapability.DualStack in LSocket.Capabilities);
end;

procedure TQuicNetEngine.ContinueMove(AEntry: TQuicNetEntry);
var
  LPaths: IQuicPaths;
  LPath: TQuicPathId;
  LResult: TQuicPathRequestResult;
begin
  if MissesIpv4Server(AEntry, FClientLocal) then
  begin
    AEntry.Moving := False;
    Exit;
  end;
  LPaths := AEntry.Connection.Paths;
  try
    LResult := LPaths.Probe(FLoop.Clock.Now, FClientLocal, LPath);
  except
    // the server cannot be reached from the family of the address
    on E: EQuicArgumentException do
    begin
      AEntry.Moving := False;
      Exit;
    end;
  end;
  // tried again once the handshake is confirmed
  if LResult = TQuicPathRequestResult.HandshakeNotConfirmed then
    Exit;
  if (LResult = TQuicPathRequestResult.Started) and not AEntry.MoveNow then
  begin
    AEntry.MovePath := LPath;
    AEntry.MoveProbed := True;
    Exit;
  end;
  AEntry.Moving := False;
  // AlreadyCurrent names the path left while the move from it is not validated
  if LResult in [TQuicPathRequestResult.Started, TQuicPathRequestResult.AlreadyCurrent] then
    LPaths.Switch(FLoop.Clock.Now, LPath);
end;

procedure TQuicNetEngine.AbandonUnheld(AEntry: TQuicNetEntry; APath: TQuicPathId);
var
  LI: Int32;
begin
  if AEntry.Moving and AEntry.MoveProbed and (AEntry.MovePath = APath) then
    Exit;
  for LI := 0 to AEntry.State.Paths.Count - 1 do
    if AEntry.State.Paths[LI].Info.Path.Id = APath then
      Exit;
  AEntry.Connection.Paths.Abandon(FLoop.Clock.Now, APath);
end;

procedure TQuicNetEngine.OpenPath(AEntry: TQuicNetEntry; ARequest: TQuicNetRequest);
var
  LBound: TQuicAddress;
  LFailure: TQuicNetFailure;
  LPaths: IQuicPaths;
  LPath: TQuicPathId;
  LInfo: TQuicPathInfo;
  LState: TQuicNetPathState;
  LResult: TQuicPathRequestResult;
begin
  LFailure := Default(TQuicNetFailure);
  LResult := TQuicPathRequestResult.Started;
  // before a socket is opened for it
  if AEntry.Server then
    LResult := TQuicPathRequestResult.NotClient
  else if not IsMovable(AEntry) then
    LResult := TQuicPathRequestResult.Closed
  else if not TryEnsureSocket(ARequest.Local, LBound, LFailure) then
  begin
    FailRequest(ARequest, LFailure);
    Exit;
  end
  else if MissesIpv4Server(AEntry, LBound) then
  begin
    LFailure.Kind := TQuicNetFailureKind.BadArgument;
    LFailure.Message := SLocalFamily;
    FailRequest(ARequest, LFailure);
    Exit;
  end;
  LPaths := AEntry.Connection.Paths;
  if LResult = TQuicPathRequestResult.Started then
    try
      LResult := LPaths.Probe(FLoop.Clock.Now, LBound, LPath);
    except
      on E: EQuicArgumentException do
      begin
        LFailure.Kind := TQuicNetFailureKind.BadArgument;
        LFailure.Message := E.Message;
        FailRequest(ARequest, LFailure);
        Exit;
      end;
    end;
  if not (LResult in [TQuicPathRequestResult.Started,
    TQuicPathRequestResult.AlreadyCurrent]) then
  begin
    LFailure.Kind := TQuicNetFailureKind.MigrationRefused;
    LFailure.PathResult := LResult;
    FailRequest(ARequest, LFailure);
    Exit;
  end;
  LPaths.TryGetInfo(LPath, LInfo);
  LState := TQuicNetPathState.Create;
  LState.Info.Path.Id := LPath;
  LState.Info.Held := True;
  LState.Validated := LInfo.Validated and (LInfo.Phase <> TQuicPathPhase.Probing);
  FQueue.Enter;
  try
    AEntry.State.Paths.Add(LState);
  finally
    FQueue.Leave;
  end;
  RefreshPaths(AEntry);
  ARequest.Path := LState;
  Complete(ARequest);
end;

procedure TQuicNetEngine.ApplyPathCall(AEntry: TQuicNetEntry; ARequest: TQuicNetRequest);
var
  LResult: TQuicPathRequestResult;
  LFailure: TQuicNetFailure;
  LProbed: Boolean;
begin
  if ARequest.Kind = TQuicNetRequestKind.OpenPath then
  begin
    if AEntry.Lost then
    begin
      FailLost(ARequest, AEntry, TQuicNetFailureKind.ConnectionLost);
      Complete(ARequest);
    end
    else
      OpenPath(AEntry, ARequest);
    Exit;
  end;
  if AEntry.Lost then
  begin
    if ARequest.Kind = TQuicNetRequestKind.SwitchPath then
      FailLost(ARequest, AEntry, TQuicNetFailureKind.ConnectionLost);
    Complete(ARequest);
    Exit;
  end;
  if ARequest.Kind = TQuicNetRequestKind.SwitchPath then
  begin
    // the application's move stands over a rebind still under way, and the path that one
    // probed is given up
    LProbed := AEntry.Moving and AEntry.MoveProbed and
      (AEntry.MovePath <> ARequest.Path.Info.Path.Id);
    AEntry.Moving := False;
    if LProbed then
      AbandonUnheld(AEntry, AEntry.MovePath);
    LResult := AEntry.Connection.Paths.Switch(FLoop.Clock.Now, ARequest.Path.Info.Path.Id);
    Publish(AEntry);
    RefreshPaths(AEntry);
    if not (LResult in [TQuicPathRequestResult.Started,
      TQuicPathRequestResult.AlreadyCurrent]) then
    begin
      LFailure := Default(TQuicNetFailure);
      LFailure.Kind := TQuicNetFailureKind.MigrationRefused;
      LFailure.PathResult := LResult;
      FailRequest(ARequest, LFailure);
      Exit;
    end;
  end
  else
  begin
    AEntry.Connection.Paths.Abandon(FLoop.Clock.Now, ARequest.Path.Info.Path.Id);
    RefreshPaths(AEntry);
  end;
  Complete(ARequest);
end;

procedure TQuicNetEngine.ReleasePath(AEntry: TQuicNetEntry; APath: TQuicNetPathState);
var
  LId: TQuicPathId;
begin
  LId := APath.Info.Path.Id;
  FQueue.Enter;
  try
    AEntry.State.Paths.Remove(APath);
  finally
    FQueue.Leave;
  end;
  if not AEntry.Lost then
    AbandonUnheld(AEntry, LId);
end;

procedure TQuicNetEngine.MarkPath(AEntry: TQuicNetEntry; APath: TQuicPathId;
  AValidated: Boolean);
var
  LI: Int32;
  LState: TQuicNetPathState;
begin
  for LI := 0 to AEntry.State.Paths.Count - 1 do
  begin
    LState := AEntry.State.Paths[LI];
    if LState.Info.Path.Id <> APath then
      Continue;
    FQueue.Enter;
    try
      LState.Validated := AValidated;
      LState.Failed := not AValidated;
    finally
      FQueue.Leave;
    end;
  end;
  RefreshPaths(AEntry);
end;

procedure TQuicNetEngine.RefreshPaths(AEntry: TQuicNetEntry);
var
  LI: Int32;
  LState: TQuicNetPathState;
  LPath: TQuicPathInfo;
  LHeld: Boolean;
begin
  for LI := 0 to AEntry.State.Paths.Count - 1 do
  begin
    LState := AEntry.State.Paths[LI];
    LHeld := AEntry.Connection.Paths.TryGetInfo(LState.Info.Path.Id, LPath);
    FQueue.Enter;
    try
      if LHeld then
      begin
        LState.Info.Path := LPath;
      end
      else if LState.Info.Held then
      begin
        LState.Info.Held := False;
        // a wait for its validation ends
        AEntry.State.Waiters.SignalAll;
      end;
    finally
      FQueue.Leave;
    end;
  end;
end;

procedure TQuicNetEngine.CloseUnusedSockets;
var
  LUsed: TArray<Boolean>;
  LUnused: TArray<TQuicAddress>;
  LPaths: IQuicPaths;
  LInfo: TQuicPathInfo;
  LEntry: TQuicNetEntry;
  LI, LJ, LIndex, LCount: Int32;
begin
  // a server's sockets are those of its addresses
  if (FClientConfig = nil) or (FSockets.Count <= 1) then
    Exit;
  LUsed := nil;
  SetLength(LUsed, FSockets.Count);
  LUsed[FSockets.IndexOf(FClientLocal)] := True;
  for LI := 0 to FEntries.Count - 1 do
  begin
    LEntry := FEntries[LI];
    // a closing connection still sends on its path
    if LEntry.Finalized then
      Continue;
    LPaths := LEntry.Connection.Paths;
    for LJ := 0 to LPaths.Count - 1 do
      if LPaths.TryGetInfo(LPaths.IdAt(LJ), LInfo) and
        (LInfo.Local.Family <> TQuicAddressFamily.None) then
      begin
        LIndex := FSockets.IndexOf(LInfo.Local);
        if LIndex >= 0 then
          LUsed[LIndex] := True;
      end;
  end;
  LUnused := nil;
  LCount := 0;
  for LI := 0 to High(LUsed) do
    if not LUsed[LI] then
    begin
      SetLength(LUnused, LCount + 1);
      LUnused[LCount] := FSockets.Socket(LI).LocalAddress;
      Inc(LCount);
    end;
  for LI := 0 to LCount - 1 do
    FSockets.Remove(LUnused[LI]);
end;

function TQuicNetEngine.Reaches(const ARemote: TQuicAddress): Boolean;
var
  LSocket: IQuicDatagramSocket;
begin
  // an IPv6 socket carries IPv4 only when it is dual-stack
  if (FClientLocal.Family = TQuicAddressFamily.IPv6) and ARemote.IsIpv4 then
  begin
    LSocket := FSockets.Socket(FSockets.IndexOf(FClientLocal));
    Exit(TQuicDatagramSocketCapability.DualStack in LSocket.Capabilities);
  end;
  // an address of no family is left to the driver, which refuses it
  Result := (FClientLocal.Family <> TQuicAddressFamily.IPv4) or
    (ARemote.Family <> TQuicAddressFamily.IPv6) or ARemote.IsIpv4;
end;

procedure TQuicNetEngine.StartAttempt(APlan: TQuicNetConnectPlan);
var
  LConnection: IQuicConnection;
  LHandle: TQuicConnectionHandle;
  LEntry: TQuicNetEntry;
  LFailure: TQuicNetFailure;
  LNow: TQuicInstant;
  LSerial: UInt64;
  LLeft: Int64;
begin
  LNow := FLoop.Clock.Now;
  LFailure := Default(TQuicNetFailure);
  // a rebind since the candidates were fitted may have left some out of reach
  while (APlan.Next < System.Length(APlan.Candidates)) and
    not Reaches(APlan.Candidates[APlan.Next]) do
    Inc(APlan.Next);
  if APlan.Next = System.Length(APlan.Candidates) then
  begin
    if APlan.Attempts.Count > 0 then
      Exit;
    if APlan.HasFailure then
      LFailure := APlan.FirstFailure
    else
    begin
      LFailure.Kind := TQuicNetFailureKind.BadArgument;
      LFailure.Message := SUnreachable;
    end;
    FailPlan(APlan, LFailure);
    Exit;
  end;
  try
    LConnection := FDriver.Connect(LNow, FClientConfig, FClientLocal,
      APlan.Candidates[APlan.Next], APlan.ServerName, LHandle);
  except
    // what the arguments or the configuration are refused for is the same for every candidate:
    // it ends the connect
    on E: EQuicArgumentException do
    begin
      LFailure.Kind := TQuicNetFailureKind.BadArgument;
      LFailure.Message := E.Message;
    end;
    on E: EQuicNotSupportedException do
    begin
      LFailure.Kind := TQuicNetFailureKind.NotSupported;
      LFailure.Message := E.Message;
    end;
  end;
  if LFailure.Kind <> TQuicNetFailureKind.None then
  begin
    FailPlan(APlan, LFailure);
    Exit;
  end;
  FQueue.Enter;
  try
    LSerial := FQueue.NewSerial;
  finally
    FQueue.Leave;
  end;
  LEntry := NewEntry(LConnection, LHandle, False, False, LSerial);
  LEntry.Plan := APlan;
  APlan.Attempts.Add(LEntry);
  Inc(APlan.Next);
  if APlan.Mode = TQuicConnectMode.Serial then
  begin
    LLeft := -1;
    if APlan.HasBudget then
    begin
      LLeft := 0;
      if APlan.EndsAt > LNow then
        LLeft := Int64(APlan.EndsAt - LNow);
    end;
    LLeft := TQuicConnectSteps.SerialSliceUs(LLeft, System.Length(APlan.Candidates) -
      (APlan.Next - 1));
    APlan.HasTimer := LLeft >= 0;
    if APlan.HasTimer then
      APlan.TimerAt := LNow + TQuicInstant(LLeft);
  end
  else
  begin
    APlan.HasTimer := APlan.Next < System.Length(APlan.Candidates);
    APlan.TimerAt := LNow + TQuicInstant(APlan.AttemptDelayUs);
  end;
end;

procedure TQuicNetEngine.AbortAttempt(AEntry: TQuicNetEntry);
begin
  // first: closing marks the entry lost, which must not come back to the plan
  AEntry.Plan := nil;
  CloseCore(AEntry, 0, nil);
  AEntry.Orphaned := True;
end;

procedure TQuicNetEngine.EndPlan(APlan: TQuicNetConnectPlan);
var
  LI: Int32;
begin
  for LI := 0 to APlan.Attempts.Count - 1 do
    AbortAttempt(APlan.Attempts[LI]);
  APlan.Attempts.Clear;
  FPlanBySerial.Remove(APlan.Serial);
  // frees the plan, whose request is its caller's or was handed on
  FPlans.Remove(APlan);
end;

procedure TQuicNetEngine.FailPlan(APlan: TQuicNetConnectPlan; const AFailure: TQuicNetFailure);
var
  LRequest: TQuicNetRequest;
  LFailure: TQuicNetFailure;
begin
  // the failure may be the plan's own
  LFailure := AFailure;
  LRequest := APlan.Request;
  APlan.Request := nil;
  // before the attempts are closed, which runs the application's trace sink: a fault there
  // must not leave the caller waiting
  if LRequest <> nil then
    FailRequest(LRequest, LFailure);
  EndPlan(APlan);
end;

procedure TQuicNetEngine.PlanWon(AEntry: TQuicNetEntry);
var
  LPlan: TQuicNetConnectPlan;
  LRequest: TQuicNetRequest;
  LWon: Boolean;
begin
  LPlan := AEntry.Plan;
  AEntry.Plan := nil;
  LPlan.Attempts.Remove(AEntry);
  LRequest := LPlan.Request;
  LPlan.Request := nil;
  // the caller has the connection before the other attempts are closed, which runs the
  // application's trace sink: a fault there must not leave it waiting
  LWon := BeginRequest(LRequest);
  if LWon then
  begin
    FQueue.Enter;
    try
      LRequest.Connection := AEntry.State;
      LRequest.Opened := nil;
    finally
      FQueue.Leave;
    end;
    Complete(LRequest);
  end;
  EndPlan(LPlan);
  // the caller gave up: no handle will reach the connection
  if not LWon then
    AbortAttempt(AEntry);
end;

procedure TQuicNetEngine.PlanAttemptLost(AEntry: TQuicNetEntry;
  const AError: TQuicConnectionError);
var
  LPlan: TQuicNetConnectPlan;
  LFailure: TQuicNetFailure;
  LNewest: Boolean;
begin
  LPlan := AEntry.Plan;
  AEntry.Plan := nil;
  // no handle will ever reach it
  AEntry.Orphaned := True;
  LNewest := (LPlan.Attempts.Count > 0) and (LPlan.Attempts[LPlan.Attempts.Count - 1] = AEntry);
  LPlan.Attempts.Remove(AEntry);
  LFailure := Default(TQuicNetFailure);
  LFailure.Kind := TQuicNetFailureKind.ConnectionLost;
  LFailure.Error := AError;
  LFailure.Error.Reason := System.Copy(AError.Reason);
  if not LPlan.HasFailure then
  begin
    LPlan.HasFailure := True;
    LPlan.FirstFailure := LFailure;
  end;
  // every attempt would meet the same certificate
  if TQuicConnectSteps.IsCertificateFailure(AError) then
    FailPlan(LPlan, LFailure)
  else if LNewest or (LPlan.Mode = TQuicConnectMode.Serial) then
    // started in the next AdvancePlans: not from inside the driver's event iteration
    LPlan.StartNow := True;
end;

procedure TQuicNetEngine.AdvancePlans;
var
  LI: Int32;
  LNow: TQuicInstant;
  LPlan: TQuicNetConnectPlan;
  LFailure: TQuicNetFailure;
begin
  LNow := FLoop.Clock.Now;
  LFailure := Default(TQuicNetFailure);
  LFailure.Kind := TQuicNetFailureKind.HandshakeTimeout;
  for LI := FPlans.Count - 1 downto 0 do
  begin
    LPlan := FPlans[LI];
    if LPlan.HasBudget and (LNow >= LPlan.EndsAt) then
    begin
      FailPlan(LPlan, LFailure);
      Continue;
    end;
    if LPlan.HasTimer and (LNow >= LPlan.TimerAt) then
    begin
      LPlan.HasTimer := False;
      // the share of the running attempt is over
      if (LPlan.Mode = TQuicConnectMode.Serial) and (LPlan.Attempts.Count > 0) then
      begin
        if not LPlan.HasFailure then
        begin
          LPlan.HasFailure := True;
          LPlan.FirstFailure := LFailure;
        end;
        AbortAttempt(LPlan.Attempts[0]);
        LPlan.Attempts.Delete(0);
      end;
      LPlan.StartNow := True;
    end;
    if not LPlan.StartNow then
      Continue;
    LPlan.StartNow := False;
    if LPlan.Next < System.Length(LPlan.Candidates) then
      StartAttempt(LPlan)
    else if LPlan.Attempts.Count = 0 then
    begin
      // every candidate failed before the budget ran out: the first failure is the answer
      if LPlan.HasFailure then
        FailPlan(LPlan, LPlan.FirstFailure)
      else
        FailPlan(LPlan, LFailure);
    end;
  end;
end;

function TQuicNetEngine.PlanWait: TQuicDuration;
var
  LPlan: TQuicNetConnectPlan;
  LNow: TQuicInstant;

  function Left(AAt: TQuicInstant): TQuicDuration;
  begin
    if AAt <= LNow then
      Result := 0
    else
      Result := AAt - LNow;
  end;

begin
  Result := TQuicEventLoop.MaxWait;
  LNow := FLoop.Clock.Now;
  for LPlan in FPlans do
  begin
    if LPlan.StartNow then
      Exit(0);
    if LPlan.HasTimer and (Left(LPlan.TimerAt) < Result) then
      Result := Left(LPlan.TimerAt);
    if LPlan.HasBudget and (Left(LPlan.EndsAt) < Result) then
      Result := Left(LPlan.EndsAt);
  end;
end;

procedure TQuicNetEngine.ReleasePlans(const AFailure: TQuicNetFailure);
var
  LI, LJ: Int32;
  LPlan: TQuicNetConnectPlan;
  LRequest: TQuicNetRequest;
  LFailure: TQuicNetFailure;
begin
  LFailure := AFailure;
  for LI := FPlans.Count - 1 downto 0 do
  begin
    LPlan := FPlans[LI];
    for LJ := 0 to LPlan.Attempts.Count - 1 do
    begin
      LPlan.Attempts[LJ].Plan := nil;
      LPlan.Attempts[LJ].Orphaned := True;
    end;
    LPlan.Attempts.Clear;
    LRequest := LPlan.Request;
    LPlan.Request := nil;
    FPlanBySerial.Remove(LPlan.Serial);
    FPlans.Delete(LI);
    if LRequest <> nil then
      FailRequest(LRequest, LFailure);
  end;
end;

procedure TQuicNetEngine.ApplyConnect(ARequest: TQuicNetRequest);
var
  LConnection: IQuicConnection;
  LHandle: TQuicConnectionHandle;
  LEntry: TQuicNetEntry;
begin
  if not Reaches(ARequest.Remote) then
  begin
    ARequest.Failure.Kind := TQuicNetFailureKind.BadArgument;
    ARequest.Failure.Message := SUnreachable;
    Complete(ARequest);
    Exit;
  end;
  try
    LConnection := FDriver.Connect(FLoop.Clock.Now, FClientConfig, FClientLocal,
      ARequest.Remote, ARequest.ServerName, LHandle);
  except
    // what the arguments or the configuration are refused for fails this call alone; every
    // other fault is the owner's
    on E: EQuicArgumentException do
    begin
      ARequest.Failure.Kind := TQuicNetFailureKind.BadArgument;
      ARequest.Failure.Message := E.Message;
      Complete(ARequest);
      Exit;
    end;
    on E: EQuicNotSupportedException do
    begin
      ARequest.Failure.Kind := TQuicNetFailureKind.NotSupported;
      ARequest.Failure.Message := E.Message;
      Complete(ARequest);
      Exit;
    end;
  end;
  LEntry := NewEntry(LConnection, LHandle, False, False, ARequest.Serial);
  FQueue.Enter;
  try
    ARequest.Connection := LEntry.State;
  finally
    FQueue.Leave;
  end;
  if ARequest.Early and
    (LConnection.Info.EarlyData = TQuicEarlyDataState.Pending) then
  begin
    // the streams are opened and written before the Flush of this pass, so that the ClientHello
    // and the early data leave together
    OpenEarlyStreams(LEntry, ARequest);
    // the caller wakes to Info and MaxDatagramSize of the ticket, not to those of a connection
    // not yet looked at
    Publish(LEntry);
    Complete(ARequest);
  end
  else
  begin
    LEntry.ConnectSlot := ARequest;
    Keep(ARequest);
  end;
end;

procedure TQuicNetEngine.ApplyStreamCall(AEntry: TQuicNetEntry; ARequest: TQuicNetRequest);
var
  LStream: TQuicNetIoStream;
  LFailure: TQuicNetFailure;
begin
  if AEntry.Lost then
  begin
    Complete(ARequest);
    Exit;
  end;
  LStream := FindStream(AEntry, ARequest.Stream);
  if LStream = nil then
  begin
    Complete(ARequest);
    Exit;
  end;
  case ARequest.Kind of
    TQuicNetRequestKind.Finish:
      // after every byte written before it: with some waiting, the request waits with them
      if LStream.Writes.IsEmpty then
      begin
        FinishNow(AEntry, LStream);
        Complete(ARequest);
      end
      else
      begin
        LStream.Writes.Append(ARequest);
        Keep(ARequest);
      end;
    TQuicNetRequestKind.Reset:
      begin
        AEntry.Connection.Streams.Reset(LStream.State.Id, ARequest.Code);
        LStream.SendClosed := True;
        DropWrites(AEntry, LStream);
        Complete(ARequest);
      end;
    TQuicNetRequestKind.SetPriority:
      begin
        AEntry.Connection.Streams.SetPriority(LStream.State.Id, Int32(ARequest.Code),
          ARequest.Incremental);
        Complete(ARequest);
      end;
  else
    AEntry.Connection.Streams.StopSending(LStream.State.Id, ARequest.Code);
    LFailure := Default(TQuicNetFailure);
    LFailure.Kind := TQuicNetFailureKind.ReceiveStopped;
    FailSlot(LStream.ReadSlot, LFailure);
    Complete(ARequest);
  end;
end;

procedure TQuicNetEngine.ReleaseStream(AEntry: TQuicNetEntry; AState: TQuicNetStreamState);
var
  LStream: TQuicNetIoStream;
  LReset, LStop: Boolean;
begin
  LStream := FindStream(AEntry, AState);
  // a stream a rejection of 0-RTT took away is not found: its state goes with its handle
  if LStream = nil then
  begin
    AEntry.Rejected.Remove(AState);
    Exit;
  end;
  if not AEntry.Lost then
  begin
    FQueue.Enter;
    try
      // never a Finish: a message cut short must not look complete
      LReset := AState.HasSend and not AState.SendEnded;
      LStop := AState.HasReceive and not AState.EndRead;
    finally
      FQueue.Leave;
    end;
    if LReset then
    begin
      AEntry.Connection.Streams.Reset(AState.Id, 0);
      LStream.SendClosed := True;
      DropWrites(AEntry, LStream);
    end;
    if LStop then
      AEntry.Connection.Streams.StopSending(AState.Id, 0);
  end;
  // what a Finish left to send is still sent
  if LStream.Writes.IsEmpty then
    AEntry.Streams.Remove(AState.Id)
  else
    LStream.Released := True;
end;

procedure TQuicNetEngine.ApplyRelease(AEntry: TQuicNetEntry; ARequest: TQuicNetRequest);
begin
  if ARequest.Kind = TQuicNetRequestKind.ReleaseStream then
    ReleaseStream(AEntry, ARequest.Stream)
  else if ARequest.Kind = TQuicNetRequestKind.ReleasePath then
    ReleasePath(AEntry, ARequest.Path);
  // the stream's reset goes ahead of the close of the connection its last handle ends
  if (ARequest.Kind = TQuicNetRequestKind.ReleaseConnection) or ARequest.LastHandle then
  begin
    CloseCore(AEntry, 0, nil);
    AEntry.Orphaned := True;
  end;
end;

procedure TQuicNetEngine.CloseCore(AEntry: TQuicNetEntry; AErrorCode: UInt64;
  const AReason: TBytes);
begin
  if AEntry.Connection.State in [TQuicConnectionState.Handshaking,
    TQuicConnectionState.Established] then
    AEntry.Connection.Close(FLoop.Clock.Now, AErrorCode, AReason);
  // the core tells of no loss after a close of this side
  MarkLost(AEntry, AEntry.Connection.Error);
end;

procedure TQuicNetEngine.Apply(ARequest: TQuicNetRequest);
var
  LEntry: TQuicNetEntry;
  LPlan: TQuicNetConnectPlan;
  LFailure: TQuicNetFailure;
  LRejected, LUpdated: Boolean;
  LStream: TQuicNetIoStream;
begin
  if not BeginRequest(ARequest) then
    Exit;
  if ARequest.Kind = TQuicNetRequestKind.Connect then
  begin
    ApplyConnect(ARequest);
    Exit;
  end;
  if ARequest.Kind = TQuicNetRequestKind.ConnectPlan then
  begin
    ApplyPlan(ARequest);
    Exit;
  end;
  if ARequest.Kind = TQuicNetRequestKind.Rebind then
  begin
    ApplyRebind(ARequest);
    Exit;
  end;
  // the give-up of a plan: every attempt it still runs is closed with it
  if (ARequest.Kind = TQuicNetRequestKind.ReleaseConnection) and
    FPlanBySerial.TryGetValue(ARequest.Serial, LPlan) then
  begin
    LFailure := Default(TQuicNetFailure);
    LFailure.Kind := TQuicNetFailureKind.Closed;
    FailPlan(LPlan, LFailure);
    Complete(ARequest);
    Exit;
  end;
  if not FBySerial.TryGetValue(ARequest.Serial, LEntry) then
  begin
    // the release of a connection a Connect gave up, or of one already gone
    if ARequest.Kind in [TQuicNetRequestKind.ReleaseStream,
      TQuicNetRequestKind.ReleasePath, TQuicNetRequestKind.ReleaseConnection] then
    begin
      Complete(ARequest);
      Exit;
    end;
    FailLost(ARequest, nil, TQuicNetFailureKind.ConnectionLost);
    Complete(ARequest);
    Exit;
  end;
  Touch(LEntry);
  // a stream that rejected 0-RTT took away never reaches the core
  FQueue.Enter;
  try
    // a release is for the stream whatever its epoch: it also ends the connection when it is
    // the last handle
    LRejected := (ARequest.Stream <> nil) and
      not (ARequest.Kind in [TQuicNetRequestKind.ReleaseStream,
        TQuicNetRequestKind.ReleaseConnection]) and
      (ARequest.Stream.Epoch < LEntry.State.EarlyEpoch);
  finally
    FQueue.Leave;
  end;
  if LRejected then
  begin
    ARequest.Failure.Kind := TQuicNetFailureKind.EarlyDataRejected;
    Complete(ARequest);
    Exit;
  end;
  case ARequest.Kind of
    TQuicNetRequestKind.OpenStream:
      if AttemptOpen(LEntry, ARequest) then
        Complete(ARequest)
      else
      begin
        LEntry.OpenSlots.Add(ARequest);
        Keep(ARequest);
      end;
    TQuicNetRequestKind.Write:
      ApplyWrite(LEntry, ARequest);
    TQuicNetRequestKind.SendDatagram:
      ApplyDatagram(LEntry, ARequest);
    TQuicNetRequestKind.Read, TQuicNetRequestKind.ReadEarlyData:
      if Attempt(LEntry, ARequest) then
        Complete(ARequest)
      else
      begin
        // a slot left by an abandoned request is taken over: that one is freed
        LStream := FindStream(LEntry, ARequest.Stream);
        if LStream.ReadSlot <> nil then
          Drop(LStream.ReadSlot);
        LStream.ReadSlot := ARequest;
        Keep(ARequest);
      end;
    TQuicNetRequestKind.Finish, TQuicNetRequestKind.Reset, TQuicNetRequestKind.StopSending,
      TQuicNetRequestKind.SetPriority:
      ApplyStreamCall(LEntry, ARequest);
    TQuicNetRequestKind.TakeStreams:
      begin
        if not LEntry.Lost then
        begin
          TakeStreams(LEntry, TQuicStreamDirection.Bidirectional);
          TakeStreams(LEntry, TQuicStreamDirection.Unidirectional);
        end;
        Complete(ARequest);
      end;
    TQuicNetRequestKind.CloseConnection:
      begin
        CloseCore(LEntry, ARequest.Code, ARequest.Reason);
        Complete(ARequest);
      end;
    TQuicNetRequestKind.InitiateKeyUpdate:
      begin
        if LEntry.Lost then
          FailLost(ARequest, LEntry, TQuicNetFailureKind.ConnectionLost)
        else
        begin
          LUpdated := LEntry.Connection.InitiateKeyUpdate(FLoop.Clock.Now);
          // so that the peer sees the new keys at once
          if LUpdated then
            LEntry.Connection.Ping;
          ARequest.Updated := LUpdated;
        end;
        Complete(ARequest);
      end;
    TQuicNetRequestKind.OpenPath, TQuicNetRequestKind.SwitchPath,
      TQuicNetRequestKind.AbandonPath:
      ApplyPathCall(LEntry, ARequest);
    TQuicNetRequestKind.ReleaseStream, TQuicNetRequestKind.ReleasePath,
      TQuicNetRequestKind.ReleaseConnection:
      begin
        ApplyRelease(LEntry, ARequest);
        Complete(ARequest);
      end;
  end;
end;

procedure TQuicNetEngine.ApplyBatch;
var
  LRequest: TQuicNetRequest;
  LClosing: Boolean;
  LFailure: TQuicNetFailure;
begin
  repeat
    LRequest := FBatch.TakeFirst;
    if LRequest = nil then
      Exit;
    // in no list now: every routine that hands it on clears FCurrent, and nothing here does
    FCurrent := LRequest;
    FQueue.Enter;
    try
      LClosing := FQueue.Closing;
      LFailure := FQueue.ClosedFailure;
    finally
      FQueue.Leave;
    end;
    // a datagram request failed here is not released: every call raises from now on (see
    // ReleaseDatagram)
    if LClosing then
      FailRequest(LRequest, LFailure)
    else
      Apply(LRequest);
  until False;
end;

procedure TQuicNetEngine.Finalize(AEntry: TQuicNetEntry);
var
  LFound: TQuicNetEntry;
begin
  if AEntry.Finalized then
    Exit;
  AEntry.Finalized := True;
  Publish(AEntry);
  FQueue.Enter;
  try
    AEntry.State.Finalized := True;
    AEntry.State.Waiters.SignalAll;
  finally
    FQueue.Leave;
  end;
  RetrySlots(AEntry);
  // A handshake that ended early keeps its share and its place while its state is held, so that
  // one that is closed at once counts as one left unfinished does. An offered connection holds
  // its place until it is taken.
  Discount(AEntry);
  if not AEntry.Queued then
    Uncount(AEntry);
  // the driver is done with it; the entry stays while a handle may still read
  if FByHandle.TryGetValue(AEntry.Handle, LFound) and (LFound = AEntry) then
    FByHandle.Remove(AEntry.Handle);
end;

procedure TQuicNetEngine.RetryTouched;
var
  LI: Int32;
begin
  for LI := 0 to FDirty.Count - 1 do
    RetrySlots(FDirty[LI]);
end;

procedure TQuicNetEngine.FinalizeDrained;
var
  LI: Int32;
  LEntry: TQuicNetEntry;
begin
  for LI := 0 to FEntries.Count - 1 do
  begin
    LEntry := FEntries[LI];
    if (not LEntry.Finalized) and
      (LEntry.Connection.State = TQuicConnectionState.Drained) then
    begin
      MarkLost(LEntry, LEntry.Connection.Error);
      Finalize(LEntry);
    end;
  end;
end;

procedure TQuicNetEngine.RemoveOrphans;
var
  LI: Int32;
  LEntry: TQuicNetEntry;
  LFailure: TQuicNetFailure;
begin
  for LI := FEntries.Count - 1 downto 0 do
  begin
    LEntry := FEntries[LI];
    // an entry is removed only once no handle can reach its states: its last handle was
    // released, or none was ever made, and what a caller still waits for is ended first
    if not (LEntry.Orphaned and LEntry.Finalized) then
      Continue;
    LFailure := Default(TQuicNetFailure);
    LFailure.Kind := TQuicNetFailureKind.ConnectionLost;
    FQueue.Enter;
    try
      LFailure.Error := LEntry.State.LostError;
      LEntry.State.ClearAccepted;
    finally
      FQueue.Leave;
    end;
    ReleaseEntry(LEntry, LFailure);
    FBySerial.Remove(LEntry.State.Serial);
    if LEntry.Dirty then
      FDirty.Remove(LEntry);
    // frees the core connection, here on the pumper
    FEntries.Delete(LI);
  end;
end;

procedure TQuicNetEngine.RefreshTouched;
var
  LI: Int32;
begin
  for LI := 0 to FDirty.Count - 1 do
  begin
    FDirty[LI].Dirty := False;
    Publish(FDirty[LI]);
  end;
  FDirty.Clear;
end;

function TQuicNetEngine.ChooseWait: TQuicDuration;
var
  LLeft: TQuicDuration;
  LRemaining: Int64;
begin
  FQueue.Enter;
  try
    Result := TQuicEventLoop.MaxWait;
    if (not FQueue.Requests.IsEmpty) or (FQueue.Closing and not FClosingStarted) then
      Result := 0
    else if FQueue.Closing and FQueue.HasDeadline then
    begin
      LRemaining := FQueue.Deadline - TQuicSystemTime.MonotonicMicros;
      if LRemaining < 0 then
        LRemaining := 0;
      if TQuicDuration(LRemaining) < Result then
        Result := TQuicDuration(LRemaining);
    end;
  finally
    FQueue.Leave;
  end;
  LLeft := PlanWait;
  if LLeft < Result then
    Result := LLeft;
  LLeft := HandshakeWait;
  if LLeft < Result then
    Result := LLeft;
end;

procedure TQuicNetEngine.ReleaseEntry(AEntry: TQuicNetEntry; const AFailure: TQuicNetFailure);
var
  LStream: TQuicNetIoStream;
  LRequest: TQuicNetRequest;
begin
  FailSlot(AEntry.ConnectSlot, AFailure);
  // each is out of the list before it is ended
  while AEntry.OpenSlots.Count > 0 do
  begin
    LRequest := AEntry.OpenSlots[AEntry.OpenSlots.Count - 1];
    AEntry.OpenSlots.Delete(AEntry.OpenSlots.Count - 1);
    FailRequest(LRequest, AFailure);
  end;
  for LStream in AEntry.Streams.Values do
  begin
    FailSlot(LStream.ReadSlot, AFailure);
    DropWrites(AEntry, LStream);
  end;
end;

procedure TQuicNetEngine.ReleaseWaiting(const AFailure: TQuicNetFailure);
var
  LRequest: TQuicNetRequest;
  LEntry: TQuicNetEntry;
  LI: Int32;
  LPosted: TQuicNetRequestList;
begin
  ReleasePlans(AFailure);
  if FCurrent <> nil then
  begin
    LRequest := FCurrent;
    FCurrent := nil;
    FailRequest(LRequest, AFailure);
  end;
  repeat
    LRequest := FBatch.TakeFirst;
    if LRequest <> nil then
      FailRequest(LRequest, AFailure);
  until LRequest = nil;
  LPosted := Default(TQuicNetRequestList);
  FQueue.Enter;
  try
    LPosted.Take(FQueue.Requests);
  finally
    FQueue.Leave;
  end;
  repeat
    LRequest := LPosted.TakeFirst;
    if LRequest <> nil then
      FailRequest(LRequest, AFailure);
  until LRequest = nil;
  for LI := 0 to FEntries.Count - 1 do
  begin
    LEntry := FEntries[LI];
    ReleaseEntry(LEntry, AFailure);
    // the waits on a condition look again and see the owner closing
    FQueue.Enter;
    try
      LEntry.State.Waiters.SignalAll;
    finally
      FQueue.Leave;
    end;
  end;
  FQueue.Enter;
  try
    FQueue.AcceptWaiters.SignalAll;
  finally
    FQueue.Leave;
  end;
end;

procedure TQuicNetEngine.CloseAll;
var
  LI: Int32;
  LFailure: TQuicNetFailure;
begin
  FQueue.Enter;
  try
    LFailure := FQueue.ClosedFailure;
  finally
    FQueue.Leave;
  end;
  ClearVerdicts;
  ReleaseWaiting(LFailure);
  // every connection is closed before the first close is sent
  for LI := 0 to FEntries.Count - 1 do
    if not FEntries[LI].Finalized then
      CloseCore(FEntries[LI], 0, nil);
end;

function TQuicNetEngine.CloseIsDone: Boolean;
var
  LClosing, LAbortive, LHasDeadline: Boolean;
  LDeadline: Int64;
  LI: Int32;
begin
  FQueue.Enter;
  try
    LClosing := FQueue.Closing;
    LAbortive := FQueue.Abortive;
    LHasDeadline := FQueue.HasDeadline;
    LDeadline := FQueue.Deadline;
  finally
    FQueue.Leave;
  end;
  if not LClosing then
    Exit(False);
  if not FClosingStarted then
  begin
    FClosingStarted := True;
    CloseAll;
  end;
  if LAbortive or (LHasDeadline and (TQuicSystemTime.MonotonicMicros >= LDeadline)) then
  begin
    // no pass follows: every close leaves now, or not at all
    FLoop.Drain(AbortSendWait);
    Exit(True);
  end;
  for LI := 0 to FEntries.Count - 1 do
    if not FEntries[LI].Finalized then
      Exit(False);
  Result := True;
end;

function TQuicNetEngine.Step: Boolean;
var
  LAbortive, LSendTold: Boolean;
  LWait: TQuicDuration;
  LI: Int32;
begin
  FLoop.Send;
  // What a send announces, such as room for datagrams, is acted on before the wait, which would
  // otherwise sit it out. What that gives the core goes out in the next pass, at once.
  LSendTold := (not SelfClosing) and RouteEvents;
  LWait := ChooseWait;
  if LSendTold then
    LWait := 0;
  FLoop.ReceiveInput(LWait);
  // before the requests, so that none acts on streams a rejection of 0-RTT took away
  if not SelfClosing then
    RouteEvents;
  FQueue.Enter;
  try
    FBatch.Take(FQueue.Requests);
  finally
    FQueue.Leave;
  end;
  ApplyBatch;
  if not IsClosing then
    ApplyVerdicts;
  AdvancePlans;
  // after the requests, so that what they decided is ahead of the timers
  FQueue.Enter;
  try
    LAbortive := FQueue.Closing and FQueue.Abortive;
  finally
    FQueue.Leave;
  end;
  if not LAbortive then
    FLoop.HandleTimeouts;
  if not SelfClosing then
  begin
    DecideIncomings;
    RouteEvents;
    AdvancePlans;
    // after the events, so that a handshake that completed in this pass stays
    ExpireHandshakes;
    RetryTouched;
    FinalizeDrained;
    EndParks;
    RemoveOrphans;
    RefreshTouched;
    // the core gives some paths up without an event
    for LI := 0 to FEntries.Count - 1 do
      RefreshPaths(FEntries[LI]);
    CloseUnusedSockets;
  end;
  Result := CloseIsDone;
end;

procedure TQuicNetEngine.Run;
begin
  repeat
  until Step;
end;

procedure TQuicNetEngine.Fail;
var
  LI: Int32;
  LFailure: TQuicNetFailure;
begin
  LFailure := Default(TQuicNetFailure);
  LFailure.Kind := TQuicNetFailureKind.ConnectionLost;
  LFailure.Error.Kind := TQuicConnectionErrorKind.TransportLocal;
  LFailure.Error.Code := TQuicTransportErrorCodes.InternalError;
  // no wake: the pumper is the one awake
  try
    FQueue.Enter;
    try
      FQueue.Closing := True;
      FQueue.Failed := True;
      FQueue.Failure := LFailure.Error;
    finally
      FQueue.Leave;
    end;
  except
  end;
  // no worker wakes the sockets from here on
  try
    FPool.Shut;
  except
  end;
  try
    ClearVerdicts;
  except
  end;
  try
    ReleaseWaiting(LFailure);
  except
  end;
  // the code is never sent: no output is polled, as a socket may be what failed
  for LI := 0 to FEntries.Count - 1 do
  begin
    try
      if FEntries[LI].Connection.State in [TQuicConnectionState.Handshaking,
        TQuicConnectionState.Established] then
        FEntries[LI].Connection.Close(FLoop.Clock.Now, 0, nil);
    except
    end;
    try
      MarkLost(FEntries[LI], LFailure.Error);
    except
    end;
  end;
end;

procedure TQuicNetEngine.RunExitRoutine;
var
  LI: Int32;
  LFailure: TQuicNetFailure;
  LCloser: Boolean;
begin
  // every action is guarded on its own, so that one fault skips no other
  try
    FQueue.Enter;
    try
      LFailure := FQueue.ClosedFailure;
    finally
      FQueue.Leave;
    end;
    ReleaseWaiting(LFailure);
  except
  end;
  for LI := 0 to FEntries.Count - 1 do
  begin
    try
      FQueue.Enter;
      try
        FEntries[LI].State.Finalized := True;
        FEntries[LI].State.Waiters.SignalAll;
      finally
        FQueue.Leave;
      end;
    except
    end;
    try
      Publish(FEntries[LI]);
    except
    end;
  end;
  LCloser := False;
  try
    LCloser := SelfClosing;
    FQueue.Enter;
    try
      FQueue.IoEnded := True;
    finally
      FQueue.Leave;
    end;
  except
  end;
  // closed by itself: no other thread will close the sockets
  if not LCloser then
    Exit;
  // the second Shut: ReleaseOwner has made the first, and this one is kept as the guarantee
  // that every worker is signalled before the sockets are closed; each worker exits and frees
  // itself, and none is waited for
  try
    FPool.Shut;
  except
  end;
  // taken from the queue first, so that no later Abort wakes a set being closed
  try
    FQueue.Enter;
    try
      FQueue.Sockets := nil;
    finally
      FQueue.Leave;
    end;
  except
  end;
  try
    FSockets.Close;
  except
  end;
  try
    FQueue.Closed.SetEvent;
  except
  end;
end;

end.
