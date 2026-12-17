{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicNetShutdownTests;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  Classes,
  SyncObjs,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicConnectionTypes,
  QlpQuicConnectionHandle,
  QlpQuicTraceTypes,
  QlpQuicSystemTime,
  QlpIQuicTraceSink,
  QlpIQuicMonotonicClock,
  QlpIQuicConfig,
  QlpQuicConfigTypes,
  QlpQuicConfigBuilders,
  QlpIQuicPeerVerdict,
  QlpQuicNetExceptions,
  QlpQuicNetTypes,
  QlpIQuicNetSocket,
  QlpQuicUdpSocket,
  QlpIQuicNet,
  QlpQuicClient,
  QlpQuicServer,
  SupportQuicNet,
  QuicNetInMemoryTests;

type
  TShutdownSinkMode = (ReleaseAtOnce, ReleaseInFailure, ReleaseThenRaise);

  /// <summary>What a test learns of the sinks and the factory that made them.</summary>
  TShutdownProbe = class(TObject)
  public
  var
    Armed: Boolean;
    Mode: TShutdownSinkMode;
    Socket: TSupportQuicMemorySocket;
    // the server, which the factory moves into the first connection's sink
    Owner: IQuicServer;
    Released, Raised: Boolean;
    SendsAtRaise: Int32;
    RaisedOn: TThreadID;
    FactoryDestroyed, Sinks, SinksDestroyed: ISupportQuicCounter;
    constructor Create;
  end;

  /// <summary>A sink that holds the owner and releases it on the I/O thread.</summary>
  TShutdownOwnerSink = class(TInterfacedObject, IQuicTraceSink)
  strict private
  var
    FProbe: TShutdownProbe;
    FOwner: IQuicServer;
    FDestroyed: ISupportQuicCounter;
  public
    constructor Create(AProbe: TShutdownProbe; const AOwner: IQuicServer);
    destructor Destroy; override;
    procedure Write(const AEvent: TQuicTraceEvent);
  end;

  TShutdownOwnerSinks = class(TInterfacedObject, IQuicTraceSinkFactory)
  strict private
  var
    FProbe: TShutdownProbe;
    FDestroyed: ISupportQuicCounter;
  public
    constructor Create(AProbe: TShutdownProbe);
    destructor Destroy; override;
    function CreateSink(AHandle: TQuicConnectionHandle): IQuicTraceSink;
  end;

  /// <summary>A sink that, once armed, runs a method of the test on the I/O thread.</summary>
  TShutdownCallingSink = class(TInterfacedObject, IQuicTraceSinkFactory, IQuicTraceSink)
  public
  var
    Armed: Boolean;
    Call: TThreadMethod;
    Done: TEvent;
    constructor Create;
    destructor Destroy; override;
    function CreateSink(AHandle: TQuicConnectionHandle): IQuicTraceSink;
    procedure Write(const AEvent: TQuicTraceEvent);
  end;

  /// <summary>Sinks that take nothing, from a factory a test may make raise.</summary>
  TShutdownRaisingSinks = class(TInterfacedObject, IQuicTraceSinkFactory, IQuicTraceSink)
  public
  var
    /// <summary>What CreateSink raises; nil while it raises nothing.</summary>
    Fault: ExceptClass;
    function CreateSink(AHandle: TQuicConnectionHandle): IQuicTraceSink;
    procedure Write(const AEvent: TQuicTraceEvent);
  end;

  /// <summary>A factory that, once armed, holds the I/O thread in its next CreateSink until
  /// Release, at most TSupportQuicNetPair.TimeoutMs.</summary>
  TShutdownHoldingSinks = class(TInterfacedObject, IQuicTraceSinkFactory, IQuicTraceSink)
  strict private
  var
    FEntered: TEvent;
    FGate: TEvent;
  public
  var
    Armed: Boolean;
    EnteredOn: TThreadID;
    /// <summary>When CreateSink returned; 0 before.</summary>
    ReturnedAt: Int64;
    constructor Create;
    destructor Destroy; override;
    function CreateSink(AHandle: TQuicConnectionHandle): IQuicTraceSink;
    procedure Write(const AEvent: TQuicTraceEvent);
    /// <summary>Whether the I/O thread entered CreateSink, waiting at most
    /// ATimeoutMs.</summary>
    function WaitEntered(ATimeoutMs: Int32): Boolean;
    /// <summary>Lets the held CreateSink go.</summary>
    procedure Release;
  end;

  /// <summary>Close, Abort, failure and the ownership rules of the client and server.</summary>
  TTestQuicNetShutdown = class(TQuicNetLayerTestCaseBase)
  strict private
  var
    FConnection, FPeer: IQuicNetConnection;
    FStream, FPeerStream: IQuicNetStream;
    FBuffer: TBytes;
    FSinkFailures: string;
    FResolver: IQuicPeerVerdictResolver;
    FAborter: TSupportQuicCallThread;
    FParked: array [0 .. 2] of IQuicNetConnection;
    // what the methods run inside the resolver measured
    FInnerMs: array [0 .. 1] of Int64;
    FLowest: Int32;
    FReleased: Boolean;
    // when the connect of DoConnectToASilentServer began and ended
    FConnectStartedAt, FConnectEndedAt: Int64;
    procedure ConnectAndAccept;
    function Resolver: TSupportQuicResolver;
    procedure NewResolver;
    // a client that parks on the server certificate, its resolver holding the first call
    procedure HeldClientPair;
    // a server that parks on the client certificate, and AConnections clients of it
    procedure HeldServerPair(AWorkers, AConnections: Int32);
    procedure DoConnectParked;
    procedure DoCloseClientLong;
    procedure DoCloseClientWithoutGrace;
    procedure DoAbortClient;
    // called inside the close of the client's socket: an Abort on another thread
    procedure AbortInSocketClose;
    procedure DoWatchOccupied;
    // called inside the close of the client's socket: lets the held resolver go and waits for
    // its worker to be done with the answer
    procedure ReleaseResolverInSocketClose;
    // a pair whose client allows its peer no unidirectional stream, so that the server's open
    // waits for room
    procedure NoUnidirectionalPair;
    procedure CloseServerFromResolve(AIndex: Int32);
    procedure CloseServerFromTheLast(AIndex: Int32);
    procedure CloseClientFromResolve(AIndex: Int32);
    procedure ReleaseServerFromResolve(AIndex: Int32);
    procedure CheckWithin(AValue, ALimitMs: Int64; const AName: string);
    procedure DoCloseClient;
    procedure DoReadWithoutBound;
    procedure DoReadPeerWithoutBound;
    procedure DoAcceptWithoutBound;
    procedure DoAcceptShort;
    procedure DoReadPeer;
    procedure DoOpenStream;
    procedure DoWriteStream;
    procedure DoAcceptServer;
    procedure DoSetLimits;
    procedure DoConnect;
    procedure DoConnectToASilentServer;
    procedure DoWriteUntilClosed;
    procedure DoWriteWithoutBound;
    procedure DoCloseConnection;
    // a writer waits for room in a stream whose peer reads nothing, and ACall ends it
    procedure CheckAWaitingWriterIsReleased(const ACall: TThreadMethod; AExpected: TClass;
      const AName: string);
    procedure DoNextEvent;
    procedure CheckCallFromSink(const ACall: TThreadMethod; const AName: string);
    procedure CallsFromTheSink;
    procedure OpenDeferred(AProbe: TShutdownProbe; const AResolver: IQuicPeerVerdictResolver;
      out AClient: IQuicClient;
      out AClientConnection, ASecond, AThird, AKept: IQuicNetConnection; out APort: UInt16;
      out AClock: TSupportQuicCountingClock; AMemory: Boolean;
      out AServerSocket: TSupportQuicMemorySocket);
    procedure CheckRefCount(AResolver: TSupportQuicResolver; AExpected: Int32;
      const AName: string);
    procedure WaitFor(var AFlag: Boolean; const AName: string);
    procedure CheckClosedByItself(AMode: TShutdownSinkMode; AFailClose: Boolean);
  protected
    procedure TearDown; override;
  published
    procedure TestCloseOfAnIdleOwnerWakesItsThread;
    procedure TestCloseIsGraceful;
    procedure TestAnAbortDuringACloseWakesNoClosedSocket;
    procedure TestCloseWithAShortGraceClosesTheConnection;
    procedure TestABlockedReadIsReleasedByClose;
    procedure TestCallsAfterCloseRaiseClosed;
    procedure TestTwoThreadsMayCloseAtOnce;
    procedure TestAbortClosesAtOnce;
    procedure TestNoSocketCallFollowsTheClose;
    procedure TestHandlesOutliveTheOwner;
    procedure TestAnOwnerFaultReleasesEveryWaiter;
    procedure TestAnOwnerFaultWithGivenUpRequestsInSlots;
    procedure TestAWriterWaitingForRoomIsReleasedByCloseOfTheOwner;
    procedure TestAWriterWaitingForRoomIsReleasedByCloseOfItsConnection;
    procedure TestOnlyAnotherFaultOfAConnectFailsTheOwner;
    procedure TestWaitingCallsFromTheIoThreadAreRefused;
    procedure TestAReleaseOnTheIoThreadClosesByItself;
    procedure TestTheFailurePathBeforeTheReleaseOnTheIoThread;
    procedure TestAFaultWhileClosingByItself;
    procedure TestASocketThatRaisesOnClose;
    procedure TestASocketThatCannotBeWokenLosesOnlyTheWake;
    procedure TestAGiveUpWaitsForACoreCallUnderWay;
    procedure TestABindFailureAndAFailedHandshakeLeaveNothing;
    procedure TestAResolverReleasedAfterTheSocketCloseEndsInTime;
    procedure TestCloseWithoutAGraceWaitsForAResolverWithoutABound;
    procedure TestAnAbortDuringACloseWithoutAGraceDoesNotWaitForAResolver;
    procedure TestCloseReturnsWithinItsGraceWhileAResolverRuns;
    procedure TestAResolverThatReturnsInTheSocketCloseWakesNothing;
    procedure TestAbortDoesNotWaitForAResolver;
    procedure TestCloseFromInsideResolveDoesNotWaitForItself;
    procedure TestCloseFromOneOfSeveralThreads;
    procedure TestASecondCloseFromAVerdictThreadReturnsAtOnce;
    procedure TestTheLastReferenceReleasedInsideResolve;
    procedure TestAnOwnerFaultForgetsTheVerdicts;
  end;

implementation

const
  ShortMs = 100;
  MicrosPerMilli = 1000;
  // long enough for an I/O thread to take a connect well before its deadline
  GiveUpConnectMs = 1000 * TSupportQuicNetScale.Time;
  // how long after its deadline a connect that waits for a core call is looked at
  GiveUpSlackMs = 250 * TSupportQuicNetScale.Time;

{ TShutdownProbe }

constructor TShutdownProbe.Create;
begin
  inherited Create;
  FactoryDestroyed := TSupportQuicCounter.Create;
  Sinks := TSupportQuicCounter.Create;
  SinksDestroyed := TSupportQuicCounter.Create;
end;

{ TShutdownOwnerSink }

constructor TShutdownOwnerSink.Create(AProbe: TShutdownProbe; const AOwner: IQuicServer);
begin
  inherited Create;
  FProbe := AProbe;
  FOwner := AOwner;
  FDestroyed := AProbe.SinksDestroyed;
  AProbe.Sinks.Increment;
end;

destructor TShutdownOwnerSink.Destroy;
begin
  FDestroyed.Increment;
  inherited Destroy;
end;

procedure TShutdownOwnerSink.Write(const AEvent: TQuicTraceEvent);
var
  LClosed: Boolean;
begin
  LClosed := AEvent.Kind = TQuicTraceEventKind.ConnectionClosed;
  if FProbe.Released and (FProbe.Mode = TShutdownSinkMode.ReleaseThenRaise) and LClosed
    and not FProbe.Raised then
  begin
    FProbe.SendsAtRaise := FProbe.Socket.SendCalls;
    FProbe.RaisedOn := TThread.CurrentThread.ThreadID;
    FProbe.Raised := True;
    raise Exception.Create('an injected sink fault');
  end;
  if (FOwner = nil) or not FProbe.Armed then
    Exit;
  if (FProbe.Mode = TShutdownSinkMode.ReleaseInFailure) and
    not (LClosed and FProbe.Socket.HasRaised) then
    Exit;
  // else the release comes in the handling of a received packet, where the stream's datagram
  // brings it, and a late datagram of the handshake does the same
  if (FProbe.Mode <> TShutdownSinkMode.ReleaseInFailure) and
    (AEvent.Kind <> TQuicTraceEventKind.PacketReceived) then
    Exit;
  // the last reference: the owner's destructor runs here, on the I/O thread
  FOwner := nil;
  FProbe.Released := True;
end;

{ TShutdownOwnerSinks }

constructor TShutdownOwnerSinks.Create(AProbe: TShutdownProbe);
begin
  inherited Create;
  FProbe := AProbe;
  FDestroyed := AProbe.FactoryDestroyed;
end;

destructor TShutdownOwnerSinks.Destroy;
begin
  FDestroyed.Increment;
  inherited Destroy;
end;

function TShutdownOwnerSinks.CreateSink(AHandle: TQuicConnectionHandle): IQuicTraceSink;
begin
  Result := TShutdownOwnerSink.Create(FProbe, FProbe.Owner);
  // the factory keeps no reference, so the sink's release is the last
  FProbe.Owner := nil;
end;

{ TShutdownCallingSink }

constructor TShutdownCallingSink.Create;
begin
  inherited Create;
  Done := TEvent.Create(nil, True, False, '');
end;

destructor TShutdownCallingSink.Destroy;
begin
  Done.Free;
  inherited Destroy;
end;

function TShutdownCallingSink.CreateSink(AHandle: TQuicConnectionHandle): IQuicTraceSink;
begin
  Result := Self;
end;

procedure TShutdownCallingSink.Write(const AEvent: TQuicTraceEvent);
begin
  if not Armed then
    Exit;
  Armed := False;
  Call;
  Done.SetEvent;
end;

{ TShutdownRaisingSinks }

function TShutdownRaisingSinks.CreateSink(AHandle: TQuicConnectionHandle): IQuicTraceSink;
begin
  if Fault <> nil then
    raise Fault.Create('an injected factory fault');
  Result := Self;
end;

procedure TShutdownRaisingSinks.Write(const AEvent: TQuicTraceEvent);
begin
end;

{ TShutdownHoldingSinks }

constructor TShutdownHoldingSinks.Create;
begin
  inherited Create;
  FEntered := TEvent.Create(nil, True, False, '');
  FGate := TEvent.Create(nil, True, False, '');
end;

destructor TShutdownHoldingSinks.Destroy;
begin
  FGate.Free;
  FEntered.Free;
  inherited Destroy;
end;

function TShutdownHoldingSinks.CreateSink(AHandle: TQuicConnectionHandle): IQuicTraceSink;
begin
  if Armed then
  begin
    Armed := False;
    EnteredOn := TThread.CurrentThread.ThreadID;
    FEntered.SetEvent;
    // bounded so that a test which never releases cannot hang the run
    FGate.WaitFor(Cardinal(TSupportQuicNetPair.TimeoutMs));
    ReturnedAt := TQuicSystemTime.MonotonicMicros;
  end;
  Result := Self;
end;

function TShutdownHoldingSinks.WaitEntered(ATimeoutMs: Int32): Boolean;
begin
  Result := FEntered.WaitFor(Cardinal(ATimeoutMs)) = wrSignaled;
end;

procedure TShutdownHoldingSinks.Release;
begin
  FGate.SetEvent;
end;

procedure TShutdownHoldingSinks.Write(const AEvent: TQuicTraceEvent);
begin
end;

{ TTestQuicNetShutdown }

procedure TTestQuicNetShutdown.TearDown;
var
  LI: Int32;
begin
  // so that no thread stays in a call the test holds
  if FResolver <> nil then
    Resolver.ReleaseAll;
  for LI := 0 to System.High(FParked) do
    FParked[LI] := nil;
  FResolver := nil;
  FStream := nil;
  FPeerStream := nil;
  FConnection := nil;
  FPeer := nil;
  inherited TearDown;
end;

procedure TTestQuicNetShutdown.ConnectAndAccept;
begin
  FConnection := FPair.Connect;
  FPeer := FPair.Accept;
end;

procedure TTestQuicNetShutdown.DoCloseClient;
begin
  FPair.Client.Close;
end;

procedure TTestQuicNetShutdown.DoReadWithoutBound;
begin
  FStream.Read(FBuffer, 0, System.Length(FBuffer), 0);
end;

procedure TTestQuicNetShutdown.DoReadPeerWithoutBound;
begin
  FPeerStream.Read(FBuffer, 0, System.Length(FBuffer), 0);
end;

procedure TTestQuicNetShutdown.DoAcceptWithoutBound;
var
  LConnection: IQuicNetConnection;
begin
  FPair.Server.TryAccept(0, LConnection);
end;

procedure TTestQuicNetShutdown.DoAcceptShort;
var
  LConnection: IQuicNetConnection;
begin
  FPair.Server.TryAccept(ShortMs, LConnection);
end;

procedure TTestQuicNetShutdown.DoReadPeer;
begin
  FPeerStream.Read(FBuffer, 0, System.Length(FBuffer), ShortMs);
end;

procedure TTestQuicNetShutdown.DoOpenStream;
var
  LStream: IQuicNetStream;
begin
  FConnection.TryOpenStream(TQuicStreamDirection.Bidirectional, ShortMs, LStream);
end;

procedure TTestQuicNetShutdown.DoWriteStream;
begin
  FStream.Write(FBuffer, 0, System.Length(FBuffer), ShortMs);
end;

procedure TTestQuicNetShutdown.DoAcceptServer;
var
  LConnection: IQuicNetConnection;
begin
  FPair.Server.TryAccept(LConnection);
end;

procedure TTestQuicNetShutdown.DoSetLimits;
begin
  FPair.Client.SetLimits(TQuicNetLimits.Default);
end;

procedure TTestQuicNetShutdown.DoConnect;
begin
  FPair.Client.Connect(FPair.ServerAddress, TSupportQuicNetConfigs.ServerName, ShortMs);
end;

procedure TTestQuicNetShutdown.DoNextEvent;
var
  LEvent: TQuicConnectionEvent;
begin
  FConnection.TryNextEvent(LEvent);
end;

procedure TTestQuicNetShutdown.DoWriteUntilClosed;
var
  LStream: IQuicNetStream;
begin
  repeat
    try
      FStream.Write(FBuffer, 0, System.Length(FBuffer), ShortMs);
    except
      on EQuicNetWriteTimeout do
        ;
    end;
    FStream.Id;
    if FConnection.TryOpenStream(TQuicStreamDirection.Unidirectional, 1, LStream) then
      LStream.Finish;
    LStream := nil;
  until False;
end;

procedure TTestQuicNetShutdown.DoCloseConnection;
begin
  FConnection.Close(3, nil);
end;

procedure TTestQuicNetShutdown.DoWriteWithoutBound;
begin
  FStream.Write(FBuffer, 0, System.Length(FBuffer), 0);
end;

procedure TTestQuicNetShutdown.CheckAWaitingWriterIsReleased(const ACall: TThreadMethod;
  AExpected: TClass; const AName: string);
var
  LWriter: TSupportQuicCallThread;
begin
  OpenSmallWindow(4096, 1000);
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  // far more than the window and the buffer of the layer take
  FBuffer := TSupportQuicNetStreams.Pattern(200000, 3);
  LWriter := TSupportQuicCallThread.Create(DoWriteWithoutBound);
  try
    FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
    CheckFalse(LWriter.Returned(ShortMs), 'the writer waits for room');
    ACall;
    CheckTrue(LWriter.Returned(2000 * TSupportQuicNetScale.Time), AName + ': released');
    CheckTrue(LWriter.RaisedClass = AExpected, AName + ': ' + LWriter.RaisedMessage);
  finally
    LWriter.Free;
  end;
end;

procedure TTestQuicNetShutdown.TestAWriterWaitingForRoomIsReleasedByCloseOfTheOwner;
begin
  CheckAWaitingWriterIsReleased(DoCloseClient, EQuicNetClosed, 'the owner closed');
end;

procedure TTestQuicNetShutdown.TestAWriterWaitingForRoomIsReleasedByCloseOfItsConnection;
begin
  CheckAWaitingWriterIsReleased(DoCloseConnection, EQuicNetConnectionLost,
    'the connection closed');
end;

procedure TTestQuicNetShutdown.TestCloseOfAnIdleOwnerWakesItsThread;
var
  LServerWakes, LClientWakes: Int32;
begin
  FPair := TSupportQuicNetPair.Create;
  LServerWakes := FPair.ServerSocket.WakeCalls;
  LClientWakes := FPair.ClientSocket.WakeCalls;
  FPair.Server.Close;
  FPair.Client.Close;
  CheckTrue(FPair.ServerSocket.WakeCalls > LServerWakes, 'the server thread was woken');
  CheckTrue(FPair.ClientSocket.WakeCalls > LClientWakes, 'the client thread was woken');
  CheckEquals(1, FPair.ServerSocket.CloseCalls, 'the socket once');
end;

procedure TTestQuicNetShutdown.TestCloseIsGraceful;
var
  LStart: Int64;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  CheckFalse(FPair.Client.WaitVerdictsDone(ShortMs), 'not before a close');
  LStart := TQuicSystemTime.MonotonicMicros;
  // a grace that outlasts the closing period on any host: that period grows with the round
  // trip time of the handshake, which holds the time of its cryptography
  FPair.Client.Close(TSupportQuicNetPair.TimeoutMs);
  CheckTrue(TQuicSystemTime.MonotonicMicros - LStart <
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli, 'within the grace');
  CheckTrue(TSupportQuicNetStreams.WaitEvent(FPeer,
    TQuicConnectionEventKind.ConnectionLost), 'the peer is told');
  CheckEquals(Ord(TQuicConnectionErrorKind.ApplicationPeer), Ord(FPeer.Info.Error.Kind),
    'an application close');
  CheckEqualsUInt64(0, FPeer.Info.Error.Code, 'with code 0');
  // the core reports a close of this side with no event
  CheckTrue(FConnection.WaitClosed(ShortMs), 'closed');
  CheckEquals(Ord(TQuicConnectionState.Drained), Ord(FConnection.Info.State), 'drained');
  CheckTrue(FPair.Client.WaitVerdictsDone(ShortMs), 'none after it');
  CheckEquals(0, FPair.Client.ActiveVerdicts, 'none occupied');
  CheckEquals(0, FPair.Client.PendingVerdicts, 'none queued');
  LStart := TQuicSystemTime.MonotonicMicros;
  FPair.Client.Close;
  FPair.Client.Abort;
  CheckTrue(TQuicSystemTime.MonotonicMicros - LStart <
    500 * TSupportQuicNetScale.Time * MicrosPerMilli, 'again at once');
  CheckEquals(1, FPair.ClientSocket.CloseCalls, 'the socket once');
end;

procedure TTestQuicNetShutdown.TestCloseWithAShortGraceClosesTheConnection;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  // the closing period alone takes longer
  FPair.Client.Close(50);
  CheckTrue(FConnection.WaitClosed(ShortMs), 'closed all the same');
  CheckEquals(1, FPair.ClientSocket.CloseCalls, 'the socket once');
end;

procedure TTestQuicNetShutdown.TestABlockedReadIsReleasedByClose;
var
  LReader, LAcceptor: TSupportQuicCallThread;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  FBuffer := nil;
  SetLength(FBuffer, 10);
  LReader := TSupportQuicCallThread.Create(DoReadWithoutBound);
  LAcceptor := TSupportQuicCallThread.Create(DoAcceptWithoutBound);
  try
    CheckFalse(LReader.Returned(ShortMs), 'reading');
    CheckFalse(LAcceptor.Returned(ShortMs), 'accepting');
    FPair.Client.Close;
    CheckTrue(LReader.Returned(TSupportQuicNetPair.TimeoutMs), 'the read is released');
    CheckTrue(LReader.RaisedClass = EQuicNetClosed, 'closed');
    FPair.Server.Close;
    CheckTrue(LAcceptor.Returned(TSupportQuicNetPair.TimeoutMs), 'the accept is released');
    CheckTrue(LAcceptor.RaisedClass = EQuicNetClosed, 'closed');
  finally
    LReader.Free;
    LAcceptor.Free;
  end;
end;

procedure TTestQuicNetShutdown.TestCallsAfterCloseRaiseClosed;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  FBuffer := nil;
  SetLength(FBuffer, 10);
  // long enough for the closing period, as checked below
  FPair.Client.Close(TSupportQuicNetPair.TimeoutMs);
  CheckRaises(DoOpenStream, EQuicNetClosed, 'open');
  CheckRaises(DoWriteStream, EQuicNetClosed, 'write');
  CheckRaises(DoReadWithoutBound, EQuicNetClosed, 'read');
  CheckRaises(DoSetLimits, EQuicNetClosed, 'limits');
  CheckRaises(DoConnect, EQuicNetClosed, 'connect');
  CheckRaises(DoNextEvent, EQuicNetClosed, 'events');
  CheckTrue(FConnection.WaitClosed(ShortMs), 'waiting for the close answers');
  CheckEquals(Ord(TQuicConnectionState.Drained), Ord(FConnection.Info.State),
    'info answers');
  CheckEquals(TSupportQuicNetPair.ClientPort, FPair.Client.LocalAddress.Port,
    'the address answers');
  FStream := nil;
  FConnection := nil;
  CheckEquals(0, FPair.ClientSocket.CallsAfterClose, 'and nothing reaches the socket');
end;

procedure TTestQuicNetShutdown.TestTwoThreadsMayCloseAtOnce;
var
  LFirst, LSecond: TSupportQuicCallThread;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  LFirst := TSupportQuicCallThread.Create(DoCloseClient);
  LSecond := TSupportQuicCallThread.Create(DoCloseClient);
  try
    CheckTrue(LFirst.Returned(TSupportQuicNetPair.TimeoutMs), 'the first');
    CheckTrue(LSecond.Returned(TSupportQuicNetPair.TimeoutMs), 'the second');
    CheckTrue(LFirst.RaisedClass = nil, LFirst.RaisedMessage);
    CheckTrue(LSecond.RaisedClass = nil, LSecond.RaisedMessage);
    CheckEquals(1, FPair.ClientSocket.CloseCalls, 'the socket once');
  finally
    LFirst.Free;
    LSecond.Free;
  end;
end;

procedure TTestQuicNetShutdown.TestAbortClosesAtOnce;
var
  LStart: Int64;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  LStart := TQuicSystemTime.MonotonicMicros;
  FPair.Client.Abort;
  CheckTrue(TQuicSystemTime.MonotonicMicros - LStart <
    500 * TSupportQuicNetScale.Time * MicrosPerMilli, 'at once');
  CheckTrue(TSupportQuicNetStreams.WaitEvent(FPeer,
    TQuicConnectionEventKind.ConnectionLost), 'one close reaches the peer');
  CheckEquals(Ord(TQuicConnectionErrorKind.ApplicationPeer), Ord(FPeer.Info.Error.Kind),
    'an application close');
  CheckTrue(FConnection.WaitClosed(ShortMs), 'closed');
end;

procedure TTestQuicNetShutdown.TestNoSocketCallFollowsTheClose;
var
  LWriter: TSupportQuicCallThread;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  FBuffer := nil;
  SetLength(FBuffer, 1000);
  LWriter := TSupportQuicCallThread.Create(DoWriteUntilClosed);
  try
    CheckFalse(LWriter.Returned(ShortMs), 'writing');
    FPair.Client.Close(50);
    CheckTrue(LWriter.Returned(TSupportQuicNetPair.TimeoutMs), 'the writer ends');
    CheckTrue(LWriter.RaisedClass = EQuicNetClosed, LWriter.RaisedMessage);
  finally
    LWriter.Free;
  end;
  // Close joined the I/O thread before it closed the socket, and the pair has no resolver: no
  // thread that holds the socket is left
  CheckEquals(0, FPair.ClientSocket.CallsAfterClose, 'no call after the close');
end;

procedure TTestQuicNetShutdown.TestHandlesOutliveTheOwner;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  FBuffer := nil;
  SetLength(FBuffer, 10);
  FPair.Client := nil;
  CheckRaises(DoOpenStream, EQuicNetClosed, 'open');
  CheckRaises(DoWriteStream, EQuicNetClosed, 'write');
  CheckEquals(1, FPair.ClientSocket.CloseCalls, 'closed by the release');
  FConnection := nil;
  CheckRaises(DoWriteStream, EQuicNetClosed, 'a stream alone');
end;

procedure TTestQuicNetShutdown.NoUnidirectionalPair;
var
  LTransport: IQuicTransportConfigBuilder;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
begin
  LTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LTransport.WithMaxStreamsUni(0);
  TSupportQuicNetConfigs.ClientWithTransport(LTransport.Build, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  FPair := TSupportQuicNetPair.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
end;

procedure TTestQuicNetShutdown.TestAnOwnerFaultWithGivenUpRequestsInSlots;
var
  LRaised: Boolean;
  LOpened: IQuicNetStream;
begin
  NoUnidirectionalPair;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  TSupportQuicNetStreams.Send(FStream, TBytes.Create(1), False);
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  TSupportQuicNetStreams.Receive(FPeerStream, 1);
  FBuffer := nil;
  SetLength(FBuffer, 10);
  // nothing more comes: the read gives up, and its request stays in the slot of the stream
  LRaised := False;
  try
    DoReadPeer;
  except
    on EQuicNetReadTimeout do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'the read gave up');
  // the peer allows no stream of this kind: the open gives up too, and its request stays in
  // the slots of the connection
  CheckFalse(FPeer.TryOpenStream(TQuicStreamDirection.Unidirectional, ShortMs, LOpened),
    'the open gave up');
  CheckTrue(LOpened = nil, 'no stream');
  FPair.ServerSocket.FailReceive;
  CheckTrue(FPeer.WaitClosed(TSupportQuicNetPair.TimeoutMs), 'the connection ends');
  CheckEquals(0, FPair.ServerSocket.CloseCalls, 'the socket stays until Close');
end;

procedure TTestQuicNetShutdown.TestAnOwnerFaultReleasesEveryWaiter;
var
  LReader, LAcceptor: TSupportQuicCallThread;
  LError: TQuicConnectionError;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  TSupportQuicNetStreams.Send(FStream, TBytes.Create(1), False);
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  TSupportQuicNetStreams.Receive(FPeerStream, 1);
  FBuffer := nil;
  SetLength(FBuffer, 10);
  LReader := TSupportQuicCallThread.Create(DoReadPeerWithoutBound);
  LAcceptor := TSupportQuicCallThread.Create(DoAcceptWithoutBound);
  try
    CheckFalse(LReader.Returned(ShortMs), 'reading');
    CheckFalse(LAcceptor.Returned(ShortMs), 'accepting');
    FPair.ServerSocket.FailReceive;
    CheckTrue(LReader.Returned(TSupportQuicNetPair.TimeoutMs), 'the read is released');
    CheckTrue(LAcceptor.Returned(TSupportQuicNetPair.TimeoutMs), 'the accept is released');
    CheckTrue(LReader.RaisedClass = EQuicNetConnectionLost, LReader.RaisedMessage);
    CheckTrue(LAcceptor.RaisedClass = EQuicNetConnectionLost, LAcceptor.RaisedMessage);
  finally
    LReader.Free;
    LAcceptor.Free;
  end;
  LError := LostBy(DoAcceptServer, 'later calls');
  CheckEquals(Ord(TQuicConnectionErrorKind.TransportLocal), Ord(LError.Kind), 'ours');
  CheckEqualsUInt64(1, LError.Code, 'INTERNAL_ERROR');
  LError := LostBy(DoReadPeer, 'the stream too');
  CheckEqualsUInt64(1, LError.Code, 'INTERNAL_ERROR again');
  CheckTrue(FPeer.WaitClosed(TSupportQuicNetPair.TimeoutMs), 'failed connections are closed');
  CheckEquals(Ord(TQuicConnectionErrorKind.TransportLocal), Ord(FPeer.Info.Error.Kind),
    'Info says ours');
  CheckEqualsUInt64(1, FPeer.Info.Error.Code, 'Info says INTERNAL_ERROR');
  CheckFalse(FPair.Server.WaitVerdictsDone(ShortMs), 'no close yet');
  CheckEquals(0, FPair.Server.ActiveVerdicts, 'the counters answer');
  CheckEquals(0, FPair.ServerSocket.CloseCalls, 'the socket stays until Close');
  FPair.Server.Close;
  CheckEquals(1, FPair.ServerSocket.CloseCalls, 'closed once');
  // nothing is sent once the owner failed: Close joined the I/O thread, so that the count
  // covers everything it ever sent
  CheckEquals(FPair.ServerSocket.SendCallsAtFault, FPair.ServerSocket.SendCalls,
    'no send after the fault');
  CheckRaises(DoAcceptServer, EQuicNetClosed, 'closed from here on');
  CheckEqualsUInt64(1, FPeer.Info.Error.Code, 'Info keeps INTERNAL_ERROR');
  FPair.Server.Close;
  CheckEquals(1, FPair.ServerSocket.CloseCalls, 'still once');
end;

procedure TTestQuicNetShutdown.TestOnlyAnotherFaultOfAConnectFailsTheOwner;
var
  LSinks: IQuicTraceSinkFactory;
  LRaising: TShutdownRaisingSinks;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LError: TQuicConnectionError;
begin
  LSinks := TShutdownRaisingSinks.Create;
  LRaising := LSinks as TShutdownRaisingSinks;
  TSupportQuicNetConfigs.Client(False, LSinks, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  FPair := TSupportQuicNetPair.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  ConnectAndAccept;
  LRaising.Fault := EQuicNotSupportedException;
  CheckRaises(DoConnect, EQuicNotSupportedException, 'what the configuration is refused for');
  CheckEquals(Ord(TQuicConnectionState.Established), Ord(FConnection.Info.State),
    'the other connection stays');
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  TSupportQuicNetStreams.Send(FStream, TBytes.Create(1), False);
  LRaising.Fault := EQuicArgumentException;
  CheckRaises(DoConnect, EQuicArgumentException, 'and an argument');
  CheckEquals(Ord(TQuicConnectionErrorKind.None), Ord(FConnection.Info.Error.Kind),
    'no error');
  LRaising.Fault := Exception;
  LError := LostBy(DoConnect, 'any other fault');
  CheckEqualsUInt64(1, LError.Code, 'INTERNAL_ERROR');
  LError := LostBy(DoOpenStream, 'every connection fails');
  CheckEqualsUInt64(1, LError.Code, 'INTERNAL_ERROR again');
  CheckEquals(Ord(TQuicConnectionErrorKind.TransportLocal), Ord(FConnection.Info.Error.Kind),
    'Info says ours');
  CheckEqualsUInt64(1, FConnection.Info.Error.Code, 'Info says INTERNAL_ERROR');
end;

procedure TTestQuicNetShutdown.CheckCallFromSink(const ACall: TThreadMethod;
  const AName: string);
begin
  try
    ACall;
    FSinkFailures := FSinkFailures + AName + ' did not raise; ';
  except
    on EQuicInvalidOperationException do
      ;
    on E: Exception do
      FSinkFailures := FSinkFailures + AName + ' raised ' + E.ClassName + '; ';
  end;
end;

procedure TTestQuicNetShutdown.CallsFromTheSink;
var
  LStream: IQuicNetStream;
  LConnection: IQuicNetConnection;
  LEvent: TQuicConnectionEvent;
  LDatagram: TBytes;
  LI: Int32;
begin
  for LI := 0 to 15 do
    try
      case LI of
        0: FPair.Server.Close;
        1: FPair.Server.Close(10);
        2: FPair.Server.Abort;
        3: FPair.Server.TryAccept(1000, LConnection);
        4: FPeerStream.Read(FBuffer, 0, 1, ShortMs);
        5: FPeerStream.Write(FBuffer, 0, 1, ShortMs);
        6: FPeerStream.ReadEarlyData(FBuffer, 0, 1, ShortMs);
        7: FPeer.TryOpenStream(TQuicStreamDirection.Bidirectional, ShortMs, LStream);
        8: FPeer.TryAcceptStream(ShortMs, LStream);
        9: FPeer.TryNextEvent(ShortMs, LEvent);
        10: FPeer.WaitClosed(ShortMs);
        11: FPeer.WaitHandshake(ShortMs);
        12: FPair.Server.WaitVerdictsDone(ShortMs);
        13: FPeer.SendDatagram(FBuffer, 0, 1, ShortMs);
        14: FPeer.TryReceiveDatagram(ShortMs, LDatagram);
      else
        FPeer.InitiateKeyUpdate;
      end;
      FSinkFailures := FSinkFailures + 'call ' + IntToStr(LI) + ' did not raise; ';
    except
      on EQuicInvalidOperationException do
        ;
      on E: Exception do
        FSinkFailures := FSinkFailures + 'call ' + IntToStr(LI) + ' raised ' +
          E.ClassName + '; ';
    end;
  // answers that never wait stay allowed there
  try
    CheckCallFromSink(DoAcceptShort, 'accept');
    FPeer.Info;
    FPeer.MaxDatagramSize;
    FPeer.TrySendDatagram(FBuffer, 0, 1);
    FPeer.TryReceiveDatagram(LDatagram);
    FPair.Server.LocalAddress;
    FPair.Server.ActiveVerdicts;
    FPair.Server.PendingVerdicts;
    FPair.Server.SetLimits(TQuicNetLimits.Default);
    FPair.Server.TryAccept(LConnection);
    FPeer.TryAcceptStream(LStream);
    FPeer.TryNextEvent(LEvent);
  except
    on E: Exception do
      FSinkFailures := FSinkFailures + 'an answer raised ' + E.ClassName + ': ' +
        E.Message + '; ';
  end;
end;

procedure TTestQuicNetShutdown.TestWaitingCallsFromTheIoThreadAreRefused;
var
  LSink: IQuicTraceSinkFactory;
  LCalling: TShutdownCallingSink;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LData: TBytes;
begin
  LSink := TShutdownCallingSink.Create;
  LCalling := LSink as TShutdownCallingSink;
  TSupportQuicNetConfigs.Client(False, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, LSink, LServerEndpoint, LServerConfig);
  FPair := TSupportQuicNetPair.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  TSupportQuicNetStreams.Send(FStream, TBytes.Create(1), False);
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  TSupportQuicNetStreams.Receive(FPeerStream, 1);
  FBuffer := nil;
  SetLength(FBuffer, 10);
  FSinkFailures := '';
  LCalling.Call := CallsFromTheSink;
  LCalling.Armed := True;
  TSupportQuicNetStreams.Send(FStream, TBytes.Create(2), False);
  CheckTrue(LCalling.Done.WaitFor(TSupportQuicNetPair.TimeoutMs) = wrSignaled, 'the sink ran');
  CheckEquals('', FSinkFailures, 'every waiting call is refused');
  // the owner was left as it was
  LData := TSupportQuicNetStreams.Receive(FPeerStream, 1);
  CheckEquals(2, LData[0], 'the data still arrives');
  FPair.Server.Close;
  CheckEquals(1, FPair.ServerSocket.CloseCalls, 'and closes normally');
end;

procedure TTestQuicNetShutdown.WaitFor(var AFlag: Boolean; const AName: string);
var
  LEndsAt: Int64;
begin
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  while (not AFlag) and (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    Sleep(10);
  CheckTrue(AFlag, AName);
end;

procedure TTestQuicNetShutdown.OpenDeferred(AProbe: TShutdownProbe;
  const AResolver: IQuicPeerVerdictResolver;
  out AClient: IQuicClient; out AClientConnection, ASecond, AThird, AKept: IQuicNetConnection;
  out APort: UInt16; out AClock: TSupportQuicCountingClock; AMemory: Boolean;
  out AServerSocket: TSupportQuicMemorySocket);
var
  LResolver: TSupportQuicResolver;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LServer: IQuicServer;
  LServerSocket, LClientSocket: IQuicDatagramSocket;
  LClock: IQuicMonotonicClock;
  LAddress: TQuicAddress;
  LAccepted: IQuicNetConnection;
begin
  LResolver := AResolver as TSupportQuicResolver;
  TSupportQuicNetConfigs.CertifiedClient(LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.ParkingServer(10000,
    TShutdownOwnerSinks.Create(AProbe) as IQuicTraceSinkFactory,
    LServerEndpoint, LServerConfig);
  LClock := TSupportQuicCountingClock.Create;
  AClock := LClock as TSupportQuicCountingClock;
  AServerSocket := nil;
  if AMemory then
  begin
    LServerSocket := TSupportQuicMemorySocket.Create(
      TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 4433));
    AServerSocket := LServerSocket as TSupportQuicMemorySocket;
    LClientSocket := TSupportQuicMemorySocket.Create(
      TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 50000));
    TSupportQuicMemorySocket.Join(LClientSocket as TSupportQuicMemorySocket, AServerSocket);
    AClient := TQuicClient.Open(
      TQuicClientSetup.Create(LClientEndpoint, LClientConfig),
      LClientSocket,
      TSupportQuicCountingClock.Create as IQuicMonotonicClock);
  end
  else
  begin
    LServerSocket := TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0);
    AClient := TQuicClient.Open(
      TQuicClientSetup.Create(LClientEndpoint, LClientConfig),
      TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0));
  end;
  AProbe.Socket := AServerSocket;
  LServer := TQuicServer.Open(
    TQuicServerSetup.Create(LServerEndpoint, LServerConfig),
    LServerSocket, LClock,
    AResolver);
  LAddress := LServer.LocalAddress;
  APort := LAddress.Port;
  AProbe.Owner := LServer;
  // the first verdict is given, and its thread free once the connection is offered
  AClientConnection := AClient.Connect(LAddress, TSupportQuicNetConfigs.ServerName,
    TSupportQuicNetPair.TimeoutMs);
  CheckTrue(LServer.TryAccept(TSupportQuicNetPair.TimeoutMs, AKept), 'accepted');
  // the same thread is held by the second
  LResolver.Hold(1);
  ASecond := AClient.Connect(LAddress, TSupportQuicNetConfigs.ServerName,
    TSupportQuicNetPair.TimeoutMs);
  CheckTrue(LResolver.WaitEntered(2), 'held');
  // another is made for the third, and is free again
  AThird := AClient.Connect(LAddress, TSupportQuicNetConfigs.ServerName,
    TSupportQuicNetPair.TimeoutMs);
  CheckTrue(LServer.TryAccept(TSupportQuicNetPair.TimeoutMs, LAccepted), 'accepted too');
  // from here on only the sink holds the server, and no handle but the kept one
  LAccepted := nil;
  LServer := nil;
end;

procedure TTestQuicNetShutdown.CheckRefCount(AResolver: TSupportQuicResolver;
  AExpected: Int32; const AName: string);
var
  LEndsAt: Int64;
begin
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(2000) * TSupportQuicNetScale.Time * MicrosPerMilli;
  while (AResolver.RefCount <> AExpected) and (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    Sleep(10);
  CheckEquals(AExpected, AResolver.RefCount, AName);
end;

procedure TTestQuicNetShutdown.CheckClosedByItself(AMode: TShutdownSinkMode;
  AFailClose: Boolean);
var
  LProbe: TShutdownProbe;
  LClient: IQuicClient;
  LConnection, LSecond, LThird: IQuicNetConnection;
  LStream: IQuicNetStream;
  LPort: UInt16;
  LClock: TSupportQuicCountingClock;
  LSocket: TSupportQuicMemorySocket;
  LRaised, LEnded: Boolean;
  LDestroyed: ISupportQuicCounter;
  LEvent: TQuicConnectionEvent;
  LEndsAt: Int64;
  // the one reference of the test, and the object to read its count from
  LResolver: IQuicPeerVerdictResolver;
  LCounted: TSupportQuicResolver;
begin
  LDestroyed := TSupportQuicCounter.Create;
  LResolver := TSupportQuicResolver.Create(LDestroyed);
  LCounted := LResolver as TSupportQuicResolver;
  LProbe := TShutdownProbe.Create;
  try
    LProbe.Mode := AMode;
    OpenDeferred(LProbe, LResolver, LClient, LConnection, LSecond, LThird, FPeer,
      LPort, LClock, AMode <> TShutdownSinkMode.ReleaseAtOnce, LSocket);
    if AFailClose then
      LSocket.FailClose;
    // the test, the server and its two threads
    CheckRefCount(LCounted, 4, 'before');
    LProbe.Armed := True;
    if AMode = TShutdownSinkMode.ReleaseInFailure then
      LSocket.FailReceive;
    // straight into the variable: no hidden reference then keeps the core alive
    CheckTrue(LConnection.TryOpenStream(TQuicStreamDirection.Bidirectional,
      TSupportQuicNetPair.TimeoutMs, LStream), 'opened');
    TSupportQuicNetStreams.Send(LStream, TBytes.Create(1), False);
    WaitFor(LProbe.Released, 'the sink released the server');
    // the free thread was woken and has gone
    CheckRefCount(LCounted, 3, 'the free thread left');
    if AMode = TShutdownSinkMode.ReleaseThenRaise then
      WaitFor(LProbe.Raised, 'the sink raised');
    LEndsAt := TQuicSystemTime.MonotonicMicros +
      Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
    // the loop closes the socket after its last pass: the memory socket counts the close, and
    // the port of the real one can be opened again once it is closed
    if LSocket <> nil then
    begin
      while (LSocket.CloseCalls < 1) and (TQuicSystemTime.MonotonicMicros < LEndsAt) do
        Sleep(10);
      CheckEquals(1, LSocket.CloseCalls, 'the loop closed the socket');
    end
    else
    begin
      LEnded := False;
      while not LEnded and (TQuicSystemTime.MonotonicMicros < LEndsAt) do
        try
          // the port is free, so the socket was closed
          (TQuicUdpSocket.Open(TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, LPort))
            as IQuicDatagramSocket).Close;
          LEnded := True;
        except
          on E: Exception do
            Sleep(10);
        end;
      CheckTrue(LEnded, 'the loop closed the socket');
    end;
    LRaised := False;
    try
      FPeer.TryNextEvent(LEvent);
    except
      on EQuicNetClosed do
        LRaised := True;
    end;
    CheckTrue(LRaised, 'a closer is recorded');
    CheckTrue(FPeer.WaitClosed(ShortMs), 'the connections are closed');
    if AMode <> TShutdownSinkMode.ReleaseAtOnce then
    begin
      CheckEquals(1, LSocket.CloseCalls, 'closed once');
      CheckEquals(0, LSocket.CallsAfterClose, 'and nothing after');
      CheckTrue(LSocket.CloseThread = LSocket.ReceiveThread, 'by the I/O thread');
      if AMode = TShutdownSinkMode.ReleaseThenRaise then
      begin
        CheckTrue(LProbe.RaisedOn = LSocket.ReceiveThread, 'raised on the I/O thread');
        CheckEquals(LProbe.SendsAtRaise, LSocket.SendCalls, 'no send after the fault');
      end
      else
        CheckEquals(LSocket.SendCallsAtFault, LSocket.SendCalls, 'no send after the fault');
    end;
    LCounted.Release(1);
    CheckRefCount(LCounted, 2, 'the held thread left once its call returned');
    CheckEquals(0, LProbe.FactoryDestroyed.Value, 'the kept handle holds the core');
    LStream := nil;
    LConnection := nil;
    LSecond := nil;
    LThird := nil;
    LClient.Abort;
    LClient := nil;
    FPeer := nil;
    // only the core going frees its reference
    CheckRefCount(LCounted, 1, 'the core let go of it');
    CheckTrue(LProbe.FactoryDestroyed.WaitFor(1, TSupportQuicNetPair.TimeoutMs),
      'the core is freed with the last handle');
    CheckTrue(LProbe.SinksDestroyed.WaitFor(LProbe.Sinks.Value, TSupportQuicNetPair.TimeoutMs),
      'and the connections with it');
    CheckEquals(0, LDestroyed.Value, 'the test still holds it');
    LResolver := nil;
    CheckEquals(1, LDestroyed.Value, 'and was the last');
  finally
    // the probe outlives every sink
    FPeer := nil;
    LProbe.Free;
  end;
end;

procedure TTestQuicNetShutdown.TestAReleaseOnTheIoThreadClosesByItself;
begin
  CheckClosedByItself(TShutdownSinkMode.ReleaseAtOnce, False);
end;

procedure TTestQuicNetShutdown.TestTheFailurePathBeforeTheReleaseOnTheIoThread;
begin
  CheckClosedByItself(TShutdownSinkMode.ReleaseInFailure, False);
end;

procedure TTestQuicNetShutdown.TestAFaultWhileClosingByItself;
begin
  CheckClosedByItself(TShutdownSinkMode.ReleaseThenRaise, False);
end;

procedure TTestQuicNetShutdown.TestASocketThatRaisesOnClose;
begin
  CheckClosedByItself(TShutdownSinkMode.ReleaseInFailure, True);
end;

procedure TTestQuicNetShutdown.TestASocketThatCannotBeWokenLosesOnlyTheWake;
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LSecond: IQuicNetConnection;
  LData: TBytes;
begin
  NewResolver;
  TSupportQuicNetConfigs.ParkingClient(LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  FPair := TSupportQuicNetPair.CreateResolving(LClientEndpoint, LClientConfig, FResolver,
    LServerEndpoint, LServerConfig, nil);
  FPair.ClientSocket.FailWake(True);
  // a post, the verdict of a worker and the close each find the wake raising: the request, the
  // verdict and the close are taken at the next wake of the loop
  FConnection := FPair.Connect;
  CheckTrue(Resolver.WaitReturned(1), 'the resolver answered');
  FPeer := FPair.Accept;
  // the same worker again, if the first died of its wake
  LSecond := FPair.Connect;
  CheckTrue(Resolver.WaitReturned(2), 'and again');
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  TSupportQuicNetStreams.Send(FStream, TBytes.Create(1, 2, 3), False);
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  LData := TSupportQuicNetStreams.Receive(FPeerStream, 3);
  CheckEquals(3, System.Length(LData), 'the bytes arrive');
  CheckTrue(FPair.ClientSocket.WakeCalls > 0, 'the wakes were tried');
  FPair.Client.Close(TSupportQuicNetPair.TimeoutMs);
  CheckEquals(1, FPair.ClientSocket.CloseCalls, 'the close ran to its end');
end;

procedure TTestQuicNetShutdown.DoConnectToASilentServer;
begin
  FConnectStartedAt := TQuicSystemTime.MonotonicMicros;
  try
    FPair.Client.Connect(FPair.ServerAddress, TSupportQuicNetConfigs.ServerName,
      GiveUpConnectMs);
  finally
    FConnectEndedAt := TQuicSystemTime.MonotonicMicros;
  end;
end;

procedure TTestQuicNetShutdown.TestAGiveUpWaitsForACoreCallUnderWay;
var
  LSinks: IQuicTraceSinkFactory;
  LHolding: TShutdownHoldingSinks;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LConnect: TSupportQuicCallThread;
  LEntered: Boolean;
  LLeftMs, LBoundAt: Int64;
begin
  LSinks := TShutdownHoldingSinks.Create;
  LHolding := LSinks as TShutdownHoldingSinks;
  TSupportQuicNetConfigs.Client(False, LSinks, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  FPair := TSupportQuicNetPair.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  // the server cannot answer, so the connect ends only at its deadline
  FPair.ServerSocket.SetWritable(False);
  // the factory is called by the I/O thread inside the connect of the driver, and holds the
  // thread until the test lets it go, after the deadline of the connect
  LHolding.Armed := True;
  LBoundAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  LConnect := TSupportQuicCallThread.Create(DoConnectToASilentServer);
  try
    // the connect ends at its own deadline, so the wait for the factory ends with it; the bound
    // only lets a connect that never ends reach the check of its end below (freeing the call
    // thread still waits for it)
    repeat
      LEntered := LHolding.WaitEntered(10);
    until LEntered or LConnect.Returned(0) or (TQuicSystemTime.MonotonicMicros > LBoundAt);
    if not LEntered then
      LEntered := LHolding.WaitEntered(0);
    if LEntered then
    begin
      // the deadline is GiveUpConnectMs after the connect began, later only by the moment the
      // call took to read the clock; a connect thread that is late to see the deadline only
      // makes this check pass without testing the wait
      LLeftMs := (FConnectStartedAt - TQuicSystemTime.MonotonicMicros) div MicrosPerMilli +
        GiveUpConnectMs + GiveUpSlackMs;
      if LLeftMs < 0 then
        LLeftMs := 0;
      CheckFalse(LConnect.Returned(Int32(LLeftMs)), 'the connect waits for the core call');
    end;
    LHolding.Release;
    CheckTrue(LConnect.Returned(TSupportQuicNetPair.TimeoutMs), 'the connect ended');
    CheckTrue(LConnect.RaisedClass = EQuicNetHandshakeTimeout, 'the connect gave up');
    if not LEntered then
    begin
      // an I/O thread that takes the connect only after its deadline never enters the
      // factory: the pending request is abandoned, there is no core call to wait for, and the
      // case does not apply; a connect that ended any sooner is a failure
      CheckTrue(FConnectEndedAt - FConnectStartedAt >= Int64(GiveUpConnectMs) * MicrosPerMilli,
        'at its deadline');
      CheckFalse(LHolding.WaitEntered(ShortMs), 'the abandoned connect was not taken');
      NotRun('the I/O thread took the connect only after its deadline');
      Exit;
    end;
    CheckTrue(LHolding.ReturnedAt > 0, 'the core call returned');
    CheckTrue(FConnectEndedAt >= LHolding.ReturnedAt, 'only after it');
    CheckTrue(LHolding.EnteredOn <> TThread.CurrentThread.ThreadID, 'on the I/O thread');
  finally
    LHolding.Release;
    LConnect.Free;
  end;
end;

procedure TTestQuicNetShutdown.TestABindFailureAndAFailedHandshakeLeaveNothing;
var
  LI: Int32;
  LNoAddress: TQuicAddress;
  LClientEndpoint, LServerEndpoint, LParkingEndpoint: IQuicEndpointConfig;
  LClientConfig, LParkingConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LServer: IQuicServer;
  LClient: IQuicClient;
  LRaised: Boolean;
begin
  TSupportQuicNetConfigs.Client(False, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  LServer := TQuicServer.Open(
    TQuicServerSetup.Create(LServerEndpoint, LServerConfig),
    TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0));
  LNoAddress := Default(TQuicAddress);
  LRaised := False;
  try
    TQuicServer.Open(
      TQuicServerSetup.Create(LServerEndpoint, LServerConfig),
      LServer.LocalAddress);
  except
    on EQuicNetException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'the port is taken');
  LRaised := False;
  try
    TQuicClient.Open(
      TQuicClientSetup.Create(LClientEndpoint, LClientConfig),
      LNoAddress);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'an address of no family');
  LRaised := False;
  try
    TQuicClient.Open(
      TQuicClientSetup.Create(LClientEndpoint, LClientConfig),
      IQuicDatagramSocket(nil));
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'no socket');
  // a setup with either field missing
  for LI := 0 to 3 do
  begin
    LRaised := False;
    try
      case LI of
        0:
          TQuicClient.Open(TQuicClientSetup.Create(nil, LClientConfig),
            TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0));
        1:
          TQuicClient.Open(TQuicClientSetup.Create(LClientEndpoint, nil),
            TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0));
        2:
          TQuicServer.Open(TQuicServerSetup.Create(nil, LServerConfig),
            TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0));
        3:
          TQuicServer.Open(TQuicServerSetup.Create(LServerEndpoint, nil),
            TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0));
      end;
    except
      on EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, 'a setup field missing, case ' + IntToStr(LI));
  end;
  TSupportQuicNetConfigs.ParkingClient(LParkingEndpoint, LParkingConfig);
  LClient := TQuicClient.Open(
    TQuicClientSetup.Create(LParkingEndpoint, LParkingConfig),
    TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0));
  LRaised := False;
  try
    LClient.Connect(LServer.LocalAddress, TSupportQuicNetConfigs.ServerName,
      TSupportQuicNetPair.TimeoutMs);
  except
    on EQuicNetConnectionLost do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'the handshake failed');
end;

function TTestQuicNetShutdown.Resolver: TSupportQuicResolver;
begin
  Result := FResolver as TSupportQuicResolver;
end;

procedure TTestQuicNetShutdown.NewResolver;
begin
  FResolver := TSupportQuicResolver.Create;
end;

procedure TTestQuicNetShutdown.HeldClientPair;
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
begin
  NewResolver;
  Resolver.Hold(0);
  TSupportQuicNetConfigs.ParkingClient(LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  FPair := TSupportQuicNetPair.CreateResolving(LClientEndpoint, LClientConfig, FResolver,
    LServerEndpoint, LServerConfig, nil);
end;

procedure TTestQuicNetShutdown.HeldServerPair(AWorkers, AConnections: Int32);
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LLimits: TQuicNetLimits;
  LI: Int32;
begin
  NewResolver;
  Resolver.HoldAll;
  TSupportQuicNetConfigs.CertifiedClient(LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.ParkingServer(LServerEndpoint, LServerConfig);
  FPair := TSupportQuicNetPair.CreateResolving(LClientEndpoint, LClientConfig, nil,
    LServerEndpoint, LServerConfig, FResolver);
  LLimits := TQuicNetLimits.Default;
  LLimits.MaxConcurrentVerdicts := AWorkers;
  FPair.Server.SetLimits(LLimits);
  for LI := 0 to AConnections - 1 do
    FParked[LI] := FPair.Connect;
end;

procedure TTestQuicNetShutdown.DoConnectParked;
begin
  FPair.Connect;
end;

procedure TTestQuicNetShutdown.DoAbortClient;
begin
  FPair.Client.Abort;
end;

procedure TTestQuicNetShutdown.AbortInSocketClose;
begin
  FAborter := TSupportQuicCallThread.Create(DoAbortClient);
  // it waits for the end of the loop, which this close holds back; long enough to reach a wake
  FAborter.Returned(ShortMs);
end;

procedure TTestQuicNetShutdown.TestAnAbortDuringACloseWakesNoClosedSocket;
begin
  FPair := TSupportQuicNetPair.Create;
  FAborter := nil;
  FPair.ClientSocket.SetCloseHook(AbortInSocketClose);
  try
    FPair.Client.Close;
    CheckNotNull(FAborter, 'the abort ran inside the close');
    CheckTrue(FAborter.Returned(TSupportQuicNetPair.TimeoutMs), 'and ended');
    CheckEquals(0, FPair.ClientSocket.CallsAfterClose, 'no call after the close');
  finally
    FPair.ClientSocket.SetCloseHook(nil);
    FreeAndNil(FAborter);
  end;
end;

procedure TTestQuicNetShutdown.DoCloseClientLong;
begin
  FPair.Client.Close(TSupportQuicNetPair.TimeoutMs);
end;

procedure TTestQuicNetShutdown.DoCloseClientWithoutGrace;
begin
  FPair.Client.Close(0);
end;

procedure TTestQuicNetShutdown.DoWatchOccupied;
var
  LCount: Int32;
  LEndsAt: Int64;
begin
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  repeat
    LCount := FPair.Client.ActiveVerdicts;
    if LCount < FLowest then
      FLowest := LCount;
  until FReleased or (TQuicSystemTime.MonotonicMicros >= LEndsAt);
end;

procedure TTestQuicNetShutdown.CloseServerFromResolve(AIndex: Int32);
var
  LStart: Int64;
begin
  LStart := TQuicSystemTime.MonotonicMicros;
  FPair.Server.Close(20000);
  FInnerMs[AIndex] := (TQuicSystemTime.MonotonicMicros - LStart) div MicrosPerMilli;
end;

procedure TTestQuicNetShutdown.CloseServerFromTheLast(AIndex: Int32);
begin
  if AIndex = 2 then
    CloseServerFromResolve(0);
end;

procedure TTestQuicNetShutdown.CloseClientFromResolve(AIndex: Int32);
var
  LStart: Int64;
begin
  LStart := TQuicSystemTime.MonotonicMicros;
  FPair.Client.Close(20000);
  FInnerMs[0] := (TQuicSystemTime.MonotonicMicros - LStart) div MicrosPerMilli;
end;

procedure TTestQuicNetShutdown.ReleaseServerFromResolve(AIndex: Int32);
begin
  FPair.Server := nil;
  FReleased := True;
end;

procedure TTestQuicNetShutdown.CheckWithin(AValue, ALimitMs: Int64; const AName: string);
begin
  CheckTrue(AValue < ALimitMs, AName + ': ' + IntToStr(AValue) + ' ms');
end;

procedure TTestQuicNetShutdown.TestAResolverReleasedAfterTheSocketCloseEndsInTime;
var
  LConnect, LClose: TSupportQuicCallThread;
  LStart, LEndsAt: Int64;
begin
  HeldClientPair;
  LClose := nil;
  LConnect := TSupportQuicCallThread.Create(DoConnectParked);
  try
    CheckTrue(Resolver.WaitEntered(1), 'held');
    LStart := TQuicSystemTime.MonotonicMicros;
    LClose := TSupportQuicCallThread.Create(DoCloseClientLong);
    LEndsAt := LStart + Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
    while (FPair.ClientSocket.CloseCalls = 0) and
      (TQuicSystemTime.MonotonicMicros < LEndsAt) do
      Sleep(5);
    CheckEquals(1, FPair.ClientSocket.CloseCalls, 'the socket is closed');
    CheckFalse(LClose.Returned(ShortMs), 'the close waits for the thread');
    Resolver.Release(0);
    CheckTrue(LClose.Returned(TSupportQuicNetPair.TimeoutMs), 'it returns');
    CheckWithin((TQuicSystemTime.MonotonicMicros - LStart) div MicrosPerMilli,
      TSupportQuicNetPair.TimeoutMs - 5000, 'before its deadline');
    CheckTrue(LClose.RaisedClass = nil, LClose.RaisedMessage);
    CheckTrue(FPair.Client.WaitVerdictsDone(ShortMs), 'no thread left');
    CheckEquals(0, FPair.Client.ActiveVerdicts, 'none occupied');
    CheckTrue(LConnect.Returned(TSupportQuicNetPair.TimeoutMs), 'the connect is released');
    CheckTrue(LConnect.RaisedClass = EQuicNetClosed, LConnect.RaisedMessage);
    CheckEquals(0, FPair.ClientSocket.CallsAfterClose, 'nothing after the close');
  finally
    LClose.Free;
    LConnect.Free;
  end;
end;

procedure TTestQuicNetShutdown.TestCloseWithoutAGraceWaitsForAResolverWithoutABound;
var
  LConnect, LClose: TSupportQuicCallThread;
  LEndsAt: Int64;
begin
  HeldClientPair;
  LClose := nil;
  LConnect := TSupportQuicCallThread.Create(DoConnectParked);
  try
    CheckTrue(Resolver.WaitEntered(1), 'held');
    LClose := TSupportQuicCallThread.Create(DoCloseClientWithoutGrace);
    LEndsAt := TQuicSystemTime.MonotonicMicros +
      Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
    while (FPair.ClientSocket.CloseCalls = 0) and
      (TQuicSystemTime.MonotonicMicros < LEndsAt) do
      Sleep(5);
    CheckEquals(1, FPair.ClientSocket.CloseCalls, 'the socket is closed');
    CheckFalse(LClose.Returned(ShortMs), 'the close waits for the thread, with no bound');
    Resolver.Release(0);
    CheckTrue(LClose.Returned(TSupportQuicNetPair.TimeoutMs), 'it returns');
    CheckTrue(LClose.RaisedClass = nil, LClose.RaisedMessage);
    CheckEquals(0, FPair.Client.ActiveVerdicts, 'none occupied');
    CheckTrue(LConnect.Returned(TSupportQuicNetPair.TimeoutMs), 'the connect is released');
    CheckTrue(LConnect.RaisedClass = EQuicNetClosed, LConnect.RaisedMessage);
  finally
    LClose.Free;
    LConnect.Free;
  end;
end;

procedure TTestQuicNetShutdown.TestAnAbortDuringACloseWithoutAGraceDoesNotWaitForAResolver;
var
  LConnect, LClose: TSupportQuicCallThread;
  LEndsAt, LStart: Int64;
begin
  HeldClientPair;
  LClose := nil;
  LConnect := TSupportQuicCallThread.Create(DoConnectParked);
  try
    CheckTrue(Resolver.WaitEntered(1), 'held');
    LClose := TSupportQuicCallThread.Create(DoCloseClientWithoutGrace);
    LEndsAt := TQuicSystemTime.MonotonicMicros +
      Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
    while (FPair.ClientSocket.CloseCalls = 0) and
      (TQuicSystemTime.MonotonicMicros < LEndsAt) do
      Sleep(5);
    CheckEquals(1, FPair.ClientSocket.CloseCalls, 'the socket is closed');
    CheckFalse(LClose.Returned(ShortMs), 'the close waits for the resolver');
    // the abort comes while the close waits for a worker that runs application code
    LStart := TQuicSystemTime.MonotonicMicros;
    FPair.Client.Abort;
    CheckWithin((TQuicSystemTime.MonotonicMicros - LStart) div MicrosPerMilli,
      1000 * TSupportQuicNetScale.Time, 'the abort returns at once');
    CheckFalse(LClose.Returned(ShortMs), 'and the close still waits');
    Resolver.Release(0);
    CheckTrue(LClose.Returned(TSupportQuicNetPair.TimeoutMs), 'the close returns');
    CheckTrue(LClose.RaisedClass = nil, LClose.RaisedMessage);
    CheckTrue(LConnect.Returned(TSupportQuicNetPair.TimeoutMs), 'the connect is released');
  finally
    LClose.Free;
    LConnect.Free;
  end;
end;

procedure TTestQuicNetShutdown.TestCloseReturnsWithinItsGraceWhileAResolverRuns;
var
  LConnect, LWatch: TSupportQuicCallThread;
  LStart: Int64;
begin
  HeldClientPair;
  FReleased := False;
  FLowest := 0;
  LWatch := nil;
  LConnect := TSupportQuicCallThread.Create(DoConnectParked);
  try
    CheckTrue(Resolver.WaitEntered(1), 'held');
    LWatch := TSupportQuicCallThread.Create(DoWatchOccupied);
    CheckFalse(FPair.Client.WaitVerdictsDone(ShortMs), 'not before a close');
    LStart := TQuicSystemTime.MonotonicMicros;
    FPair.Client.Close(500);
    CheckWithin((TQuicSystemTime.MonotonicMicros - LStart) div MicrosPerMilli,
      3000 * TSupportQuicNetScale.Time, 'within the grace');
    CheckTrue(LConnect.Returned(TSupportQuicNetPair.TimeoutMs), 'the connect is released');
    CheckTrue(LConnect.RaisedClass = EQuicNetClosed, LConnect.RaisedMessage);
    CheckEquals(1, FPair.ClientSocket.CloseCalls, 'the socket is closed');
    CheckRaises(DoConnect, EQuicNetClosed, 'a later call');
    CheckFalse(FPair.Client.WaitVerdictsDone(ShortMs), 'a thread is still in its call');
    CheckEquals(1, FPair.Client.ActiveVerdicts, 'occupied');
    Resolver.Release(0);
    CheckTrue(FPair.Client.WaitVerdictsDone(TSupportQuicNetPair.TimeoutMs), 'then none');
    CheckEquals(0, FPair.Client.ActiveVerdicts, 'none occupied');
    FReleased := True;
    CheckTrue(LWatch.Returned(TSupportQuicNetPair.TimeoutMs), 'watched');
    CheckEquals(0, FLowest, 'never below zero');
    // WaitVerdictsDone returned True, so that every worker has retired, and its wake of the
    // socket came before that; Close joined the I/O thread
    CheckEquals(0, FPair.ClientSocket.CallsAfterClose,
      'the resolver that returned late reached no socket');
  finally
    FReleased := True;
    LWatch.Free;
    LConnect.Free;
  end;
end;

procedure TTestQuicNetShutdown.ReleaseResolverInSocketClose;
var
  LEndsAt: Int64;
begin
  Resolver.Release(0);
  // the worker has answered, or been refused, once it no longer counts as occupied
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  while (FPair.Client.ActiveVerdicts > 0) and
    (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    Sleep(1);
end;

procedure TTestQuicNetShutdown.TestAResolverThatReturnsInTheSocketCloseWakesNothing;
var
  LConnect: TSupportQuicCallThread;
begin
  HeldClientPair;
  FPair.ClientSocket.SetCloseHook(ReleaseResolverInSocketClose);
  LConnect := TSupportQuicCallThread.Create(DoConnectParked);
  try
    CheckTrue(Resolver.WaitEntered(1), 'held');
    FPair.Client.Close(TSupportQuicNetPair.TimeoutMs);
    CheckEquals(1, FPair.ClientSocket.CloseCalls, 'the socket is closed');
    CheckEquals(0, FPair.Client.ActiveVerdicts, 'the resolver returned in the close');
    CheckEquals(0, FPair.ClientSocket.CallsAfterClose,
      'its worker found the pool shut and woke no closed socket');
    CheckTrue(LConnect.Returned(TSupportQuicNetPair.TimeoutMs), 'the connect is released');
    CheckTrue(LConnect.RaisedClass = EQuicNetClosed, LConnect.RaisedMessage);
  finally
    LConnect.Free;
  end;
end;

procedure TTestQuicNetShutdown.TestAbortDoesNotWaitForAResolver;
var
  LStart: Int64;
begin
  HeldServerPair(4, 1);
  CheckTrue(Resolver.WaitEntered(1), 'held');
  LStart := TQuicSystemTime.MonotonicMicros;
  FPair.Server.Abort;
  CheckWithin((TQuicSystemTime.MonotonicMicros - LStart) div MicrosPerMilli,
    1000 * TSupportQuicNetScale.Time, 'at once');
  CheckFalse(FPair.Server.WaitVerdictsDone(ShortMs), 'the thread is still in its call');
  Resolver.Release(0);
  // without a bound
  CheckTrue(FPair.Server.WaitVerdictsDone(0), 'then none');
end;

procedure TTestQuicNetShutdown.TestCloseFromInsideResolveDoesNotWaitForItself;
begin
  HeldClientPair;
  Resolver.Release(0);
  Resolver.OnResolve := CloseClientFromResolve;
  FInnerMs[0] := -1;
  CheckRaises(DoConnectParked, EQuicNetClosed, 'the connect is released');
  CheckTrue(Resolver.WaitReturned(1), 'the resolver returns');
  CheckTrue(FInnerMs[0] >= 0, 'its close returned');
  CheckWithin(FInnerMs[0], 10000 * TSupportQuicNetScale.Time, 'without waiting for its own thread');
  CheckTrue(FPair.Client.WaitVerdictsDone(TSupportQuicNetPair.TimeoutMs), 'then none');
  CheckEquals(1, FPair.ClientSocket.CloseCalls, 'closed');
end;

procedure TTestQuicNetShutdown.TestCloseFromOneOfSeveralThreads;
begin
  HeldServerPair(4, 3);
  CheckTrue(Resolver.WaitEntered(3), 'three held');
  Resolver.Release(0);
  Resolver.Release(1);
  CheckTrue(Resolver.WaitReturned(2), 'two done');
  Resolver.OnResolve := CloseServerFromTheLast;
  FInnerMs[0] := -1;
  Resolver.Release(2);
  CheckTrue(Resolver.WaitReturned(3), 'the last too');
  CheckTrue(FInnerMs[0] >= 0, 'its close returned');
  CheckWithin(FInnerMs[0], 10000 * TSupportQuicNetScale.Time, 'it waited for the others alone');
  CheckTrue(FPair.Server.WaitVerdictsDone(TSupportQuicNetPair.TimeoutMs), 'then none');
  CheckEquals(0, FPair.Server.ActiveVerdicts, 'none occupied');
end;

procedure TTestQuicNetShutdown.TestASecondCloseFromAVerdictThreadReturnsAtOnce;
var
  LEndsAt: Int64;
begin
  HeldServerPair(4, 2);
  CheckTrue(Resolver.WaitEntered(2), 'both held');
  Resolver.OnResolve := CloseServerFromResolve;
  FInnerMs[0] := -1;
  FInnerMs[1] := -1;
  Resolver.Release(0);
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  while (FPair.ServerSocket.CloseCalls = 0) and (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    Sleep(5);
  // the first close now waits for this very thread
  Resolver.Release(1);
  CheckTrue(Resolver.WaitReturned(2), 'both resolvers return');
  CheckWithin(FInnerMs[1], 1000 * TSupportQuicNetScale.Time, 'the second at once');
  CheckWithin(FInnerMs[0], 10000 * TSupportQuicNetScale.Time,
    'and the first once the other thread ended');
  CheckTrue(FPair.Server.WaitVerdictsDone(TSupportQuicNetPair.TimeoutMs), 'then none');
end;

procedure TTestQuicNetShutdown.TestTheLastReferenceReleasedInsideResolve;
var
  LSocket: IQuicDatagramSocket;
  LMemory: TSupportQuicMemorySocket;
  LEndsAt: Int64;
begin
  HeldServerPair(4, 1);
  LSocket := FPair.ServerSocket;
  LMemory := LSocket as TSupportQuicMemorySocket;
  CheckTrue(Resolver.WaitEntered(1), 'held');
  FReleased := False;
  Resolver.OnResolve := ReleaseServerFromResolve;
  Resolver.Release(0);
  WaitFor(FReleased, 'released');
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  while (LMemory.CloseCalls = 0) and (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    Sleep(5);
  CheckEquals(1, LMemory.CloseCalls, 'closed by the release');
  CheckEquals(0, LMemory.CallsAfterClose, 'and nothing after');
end;

procedure TTestQuicNetShutdown.TestAnOwnerFaultForgetsTheVerdicts;
var
  LEndsAt: Int64;
begin
  HeldServerPair(1, 2);
  CheckTrue(Resolver.WaitEntered(1), 'held');
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  while (FPair.Server.PendingVerdicts <> 1) and (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    Sleep(5);
  CheckEquals(1, FPair.Server.PendingVerdicts, 'one waits');
  FPair.ServerSocket.FailReceive;
  while (FPair.Server.PendingVerdicts <> 0) and (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    Sleep(5);
  CheckEquals(0, FPair.Server.PendingVerdicts, 'forgotten');
  CheckEquals(1, FPair.Server.ActiveVerdicts, 'the call goes on');
  Resolver.Release(0);
  while (FPair.Server.ActiveVerdicts <> 0) and
    (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    Sleep(5);
  CheckEquals(0, FPair.Server.ActiveVerdicts, 'then done');
  CheckEquals(1, Resolver.Entered, 'the waiting park is never asked about');
  CheckFalse(FPair.Server.WaitVerdictsDone(ShortMs), 'no close yet');
  FPair.Server.Close;
  CheckTrue(FPair.Server.WaitVerdictsDone(TSupportQuicNetPair.TimeoutMs), 'none after it');
end;

initialization
{$IFDEF FPC}
  RegisterTest(TTestQuicNetShutdown);
{$ELSE}
  RegisterTest(TTestQuicNetShutdown.Suite);
{$ENDIF FPC}

end.
