{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicNetEngineTests;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  Classes,
  SyncObjs,
  Generics.Collections,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicCommonTypes,
  QlpQuicConnectionTypes,
  QlpQuicConnectionHandle,
  QlpQuicTraceTypes,
  QlpQuicTransportErrorCodes,
  QlpDatagramQueue,
  QlpIQuicConfig,
  QlpQuicConfigBuilders,
  QlpQuicNetExceptions,
  QlpQuicNetTypes,
  QlpQuicNetStates,
  QlpQuicNetRequests,
  QlpQuicEventLoop,
  QlpQuicNetEngine,
  QlpIQuicTraceSink,
  QlpIQuicNetSocket,
  SupportQuicCrypto,
  SupportQuicTls,
  SupportQuicNet,
  SupportQuicNetEngine,
  QuicLibTestBase;

type
  /// <summary>
  /// The engine of a client or server with no thread: two engines over joined memory sockets
  /// and a manual clock, which the test pumps one pass at a time. Nothing waits and no real
  /// time is read, so each case says exactly what a pass did.
  /// </summary>
  TTestQuicNetEngine = class(TQuicLibTestCaseBase)
  strict private
  var
    FRig: TSupportQuicNetEngineRig;
    FShutsAtClose: Int32;
    // the relayed clients of a test, freed before the rig
    FRelayed: TObjectList<TSupportQuicRelayedClient>;
    // a rig whose server requires a Retry and has ABacklog places
    procedure RetryingRig(ABacklog: Int32);
    // a new relayed client from 127.0.0.AHost, which has sent nothing yet
    function NewRelayed(AHost: Byte): TSupportQuicRelayedClient;
    // a relayed client from 127.0.0.AHost, brought to where the server has decided on its
    // token Initial: True when it took the connection
    function HoldFrom(AHost: Byte): Boolean;
    // the socket's close hook: what the pool had been asked when the socket closed
    procedure NoteShutsAtClose;
    // opens one bidirectional stream of the client and gives its state
    function OpenStream(AConnection: TQuicNetConnectionState): TQuicNetStreamState;
    // a connection whose server takes AWindow bytes of a stream, and a stream of the client
    procedure WindowRig(AWindow: Int32; out AClient, AServer: TQuicNetConnectionState;
      out AStream: TQuicNetStreamState);
    // lists a waiter on the connection for the stream's writer, as a Write that waits does
    procedure ListWriter(AConnection: TQuicNetConnectionState; AStream: TQuicNetStreamState;
      AWaiter: TEvent);
    // a read of a server that is answered in its pass: the bytes, and what failed
    function ReadOf(ASide: TSupportQuicNetEngineSide; AConnection: TQuicNetConnectionState;
      AStream: TQuicNetStreamState; ACount: Int32; out AFailure: TQuicNetFailure): TBytes;
    // the stream of the server that the first bytes of the client opened
    function PeerStream(AServer: TQuicNetConnectionState): TQuicNetStreamState;
    // an early connect to a server of other ticket keys than the one that gave the ticket, and
    // a stream of it that holds 500 bytes of 0-RTT, sent
    procedure EarlyToAnotherServer(out AOther: TSupportQuicNetEngineSide;
      out AConnection: TQuicNetConnectionState; out AStream: TQuicNetStreamState);
    // gives the server the first Initials of ACount silent clients and lets it answer
    procedure SendSilentInitials(ACount: Int32);
    // the Retry packets the server has sent
    function ServerRetries: Int32;
    // a rig whose server has ATimeoutMs for a handshake, holding one silent client's connection
    procedure SilentConnection(ATimeoutMs: Int32);
    // moves the clock AMillis on and runs a pass of the server
    procedure PassAfter(AMillis: Int32);
  protected
    procedure TearDown; override;
  published
    procedure TestARequestsBatchLeavesInOnePass;
    procedure TestAGivenUpConnectSendsOnlyItsClose;
    procedure TestAConnectGivenUpBeforeItsPassMakesNoConnection;
    procedure TestTheExitRoutineShutsThePoolBeforeClosingTheSocket;
    procedure TestDataArrivedStaysReadableAfterTheLoss;
    procedure TestAnIdleConnectionIsLostAtItsTimeout;
    procedure TestARejectedEpochRequestNeverReachesTheNewStream;
    procedure TestEventsAreRoutedBeforeTheRequestsOfThePass;
    procedure TestUnsentCountsWhatTheCoreRefused;
    procedure TestAWriterIsSignalledWhenTheCoreTakesBytes;
    procedure TestAFinishWaitsForTheBytesTheCoreRefused;
    procedure TestAResetDiscardsTheBytesTheCoreRefused;
    procedure TestAReleasedFinishedStreamIsKeptUntilItsBytesAreSent;
    procedure TestReleasingAHandleThatIsNotTheLastLeavesTheConnectionOpen;
    procedure TestTheBacklogRefusesTheNextConnection;
    procedure TestSilentClientsDoNotLockOutAClient;
    procedure TestHalfTheDefaultBacklogTakenAnUnvalidatedClientGetsARetry;
    procedure TestAHandshakeNotCompletedInTimeIsClosed;
    procedure TestAHandshakeTimeoutOfZeroLeavesTheIdleTimeout;
    procedure TestACompletedHandshakeOutlivesTheHandshakeTimeout;
    procedure TestTheHandshakeTimeoutBoundsTheWait;
    procedure TestAClientWithANewTokenIsTakenWithoutARetry;
    procedure TestAnOfferedConnectionKeepsItsPlaceAfterTheTimeout;
    procedure TestAnAddressHoldsAtMostAnEighthOfTheBacklog;
    procedure TestAnotherAddressIsTakenWhileOneIsAtItsShare;
    procedure TestACompletedHandshakeGivesBackItsAddressPlace;
    procedure TestAHandshakeTimeoutGivesBackItsAddressPlace;
    procedure TestAHandshakeThePeerClosesAtOnceKeepsItsPlaceUntilDrained;
    procedure TestAnAbortSendsEveryCloseBeyondOneBatch;
    procedure TestAnAbortWaitsForASocketWithNoRoom;
    procedure TestUnvalidatedClientsUseNoAddressPlace;
    procedure TestTheShareOfAnAddressFollowsTheBacklog;
    procedure TestAnIdleLossInTheAcceptingPassGivesBackItsAddressPlace;
    procedure TestAClosingServerIgnoresAnInitial;
    procedure TestARequestForAnUnknownConnectionFailsAsLost;
    procedure TestAWriteAfterAnAppliedFinishIsRefused;
    procedure TestAReadSlotIsEndedByStopSending;
    procedure TestAWriteOnAStreamThePeerStoppedFailsAsStopped;
    procedure TestAnOpenOnALostConnectionFailsAsLost;
    procedure TestAFaultFailsEveryWaiterAndSendsNothing;
    procedure TestAPassWithPostedRequestsDoesNotWait;
  end;

  /// <summary>The parks for a verdict, with a scripted pool in place of the workers.</summary>
  TTestQuicNetEngineVerdicts = class(TQuicLibTestCaseBase)
  strict private
  const
    // certificate_unknown, as a CRYPTO_ERROR
    CryptoCertificateUnknown = UInt64($012E);
    BadCertificateAlert = Byte(42);
  var
    FRig: TSupportQuicNetEngineRig;
    // a client that parks on the server certificate, against a plain server
    procedure ParkingClientRig(const ATransport: IQuicTransportConfig);
    // a server that parks on the client certificate, against a client that has one
    procedure ParkingServerRig;
    // a client that parks, with an idle timeout of 3 s and a verdict deadline of 10 s, and
    // never gets an answer; the deadline of the park, once it is given to the pool
    function ParkTheClient(out ARequest: TQuicNetRequest): TQuicInstant;
    // the next connection of the client, whose handshake completes before the server's park
    // ends; the serial of the server's park
    function ConnectAndPark(out AConnection: TQuicNetConnectionState): UInt64;
  protected
    procedure TearDown; override;
  published
    procedure TestARejectedParkClosesInItsOwnPass;
    procedure TestTheVerdictDeadlineEndsTheParkBeforeTheIdleTimeout;
    procedure TestABothExpiredDeadlineAndIdleTimeoutRejectThePark;
    procedure TestAVerdictIsAppliedOnlyToItsOwnPark;
    procedure TestAnEndedParkLeavesThePool;
    procedure TestNoVerdictIsTakenWhileClosing;
    procedure TestAVerdictAtTheHandshakeTimeoutKeepsTheConnection;
  end;

  /// <summary>The datagrams of a connection through the engine with no thread: the layer's
  /// bounds, the order, the wait for the core's room, the hold of a server and the end of a
  /// connection, one pass at a time.</summary>
  TTestQuicNetEngineDatagrams = class(TQuicLibTestCaseBase)
  strict private
  const
    // the largest payload of a datagram in 1-RTT, and in 0-RTT
    MaxPayload = 1156;
    EarlyPayload = 1128;
    SmallLength = 100;
    // what a datagram of SmallLength bytes is charged
    SmallCharge = SmallLength + TDatagramQueue.EntryCharge;
    BigLength = 500;
    BigCharge = BigLength + TDatagramQueue.EntryCharge;
    // the least a bound may be
    Bound = 4096;
    OtherPort = 4434;
  var
    FRig: TSupportQuicNetEngineRig;
    // a datagram of ALength bytes whose first byte is AIndex
    function Numbered(ALength: Int32; AIndex: Byte): TBytes;
    // a connection of a client and server that advertise the given frame sizes, the client's core
    // holding AClientSendBuffer charged bytes of datagrams to send, the default when 0
    procedure DatagramRig(AClientFrame, AServerFrame: UInt64; AClientSendBuffer: Int32;
      out AClient, AServer: TQuicNetConnectionState);
    // a rig whose client holds a 0-RTT ticket of a server that advertises 65535
    procedure EarlyRig(AClientSendBuffer: Int32);
    // an open of a stream of the client, answered in its pass
    function OpenStream(AConnection: TQuicNetConnectionState): TQuicNetStreamState;
    // sends the datagrams numbered from 0 as the client's application does, one by one
    procedure SendMany(AConnection: TQuicNetConnectionState; ACount, ALength: Int32);
    // takes the datagram the server's application finds next, and checks its number
    procedure CheckNext(AConnection: TQuicNetConnectionState; AIndex: Byte; ALength: Int32;
      const AName: string);
    // lists, and unlists, a SendDatagram that waits for room, as the waiting call does
    procedure ListWriter(AConnection: TQuicNetConnectionState; AWaiter: TEvent);
    procedure UnlistWriter(AConnection: TQuicNetConnectionState; AWaiter: TEvent);
    procedure SetBounds(ASide: TSupportQuicNetEngineSide; AUnsent, AReceived: Int32);
    // whether the server's application is told the connection was lost
    function ReceiveRaisesLost(ASide: TSupportQuicNetEngineSide;
      AConnection: TQuicNetConnectionState): Boolean;
  protected
    procedure TearDown; override;
  published
    procedure TestADatagramGoesBothWays;
    procedure TestNoPeerSupportIsNotSupported;
    procedure TestTheUnsentBoundAnswersQueueFull;
    procedure TestEmptyDatagramsAreChargedToo;
    procedure TestHeldDatagramsKeepTheirOrder;
    procedure TestRoomASendFreesIsFilledWithoutAWait;
    procedure TestAWaitingSenderIsReleasedByRoom;
    procedure TestTheReceiveBoundDropsTheOldest;
    procedure TestALoweredReceiveBoundAppliesAtTheNextPush;
    procedure TestAServerHoldsDatagramsUntilTheHandshake;
    procedure TestARejectedEarlyLimitDropsWhatNoLongerFits;
    procedure TestALostConnectionKeepsWhatArrived;
    procedure TestACloseOfThisSideReturnsNothingMore;
    procedure TestALossFreesHeldDatagrams;
    procedure TestASendPostedBeforeALossIsReleased;
    procedure TestACloseAfterASendLeavesNoCharge;
  end;

  /// <summary>
  /// The ECN states of two engines over memory sockets that carry the codepoint, or do not:
  /// what a client and a server make of a transfer, with no thread and no real time.
  /// </summary>
  TTestQuicNetEngineEcn = class(TQuicLibTestCaseBase)
  strict private
  var
    FRig: TSupportQuicNetEngineRig;
    FClientTrace, FServerTrace: IQuicTraceSinkFactory;
    // a rig whose sockets carry the codepoint when AEcn, and a transfer of the client to the
    // server of 60000 bytes, read to the end
    procedure Transfer(AEcn: Boolean);
    function ClientEcn: TSupportQuicEcnTrace;
    function ServerEcn: TSupportQuicEcnTrace;
  protected
    procedure TearDown; override;
  published
    procedure TestEnginesOverEcnSocketsBecomeCapable;
    procedure TestEnginesOverSocketsWithoutEcnNeverBecomeCapable;
    procedure TestTheFirstDatagramOfEachSideIsMarked;
  end;

  /// <summary>Rebind and OpenPath with no thread: the client engine takes further memory
  /// sockets, and the manual clock alone moves.</summary>
  TTestQuicNetEngineMigration = class(TQuicLibTestCaseBase)
  strict private
  var
    FRig: TSupportQuicNetEngineRig;
    FClient, FServer: TQuicNetConnectionState;
    // a rig with one connection, confirmed
    procedure Connected;
    procedure Advance(AMillis: Int32);
    function LocalPort(AIndex: Int32): UInt16;
    // the request is done without the clock moving, and it did not fail
    procedure Done(var ARequest: TQuicNetRequest);
    function Rebound(APort: UInt16; AImmediate: Boolean): TQuicAddress;
    function Opened(AConnection: TQuicNetConnectionState; APort: UInt16): TQuicNetPathState;
    function OpenStream: TQuicNetStreamState;
    // the server takes AData from the stream the client opened
    procedure CheckServerReads(const AData: TBytes);
  protected
    procedure TearDown; override;
  published
    procedure TestARebindMovesTheConnectionAndClosesTheOldSocket;
    procedure TestAnImmediateRebindDropsTheBatchTheOldSocketHolds;
    procedure TestARebindBeforeConfirmationMovesOnceConfirmed;
    procedure TestASecondRebindGivesUpThePathOfTheFirst;
    procedure TestAnOpenedPathHoldsItsSocketUntilReleased;
    procedure TestPathsOfTwoConnectionsShareASocket;
    procedure TestASwitchedPathStaysWhenReleased;
    procedure TestAPathThatIsNotAnsweredFails;
    procedure TestAServerConnectionOpensNoPath;
    procedure TestAnIpv4ClientCannotLeaveFromIpv6;
    procedure TestAnIpv4ClientCannotConnectToIpv6;
    procedure TestASocketThatFragmentsIsRefused;
    procedure TestARebindOpensItsSocketWithTheOptionsOfTheFirstOne;
    procedure TestASocketThatFragmentsInTheFamiliesOfTheFirstIsTaken;
    procedure TestASwitchGivesUpThePathOfARebind;
  end;

  /// <summary>Sinks that raise once, on the first close of a connection they see after
  /// Arm.</summary>
  TRaisingCloseSinks = class(TInterfacedObject, IQuicTraceSinkFactory, IQuicTraceSink)
  strict private
  var
    FArmed: Boolean;
  public
    procedure Arm;
    function CreateSink(AHandle: TQuicConnectionHandle): IQuicTraceSink;
    procedure Write(const AEvent: TQuicTraceEvent);
  end;

  /// <summary>The connects over several candidates with no thread: a client engine, the server
  /// the rig has at TSupportQuicNetPair.ServerPort, another at PortB and candidates nobody
  /// listens at, all on a manual clock that only the test moves.</summary>
  TTestQuicNetEnginePlans = class(TQuicLibTestCaseBase)
  strict private
  const
    PortA = TSupportQuicNetPair.ServerPort;
    PortB = 4434;
    PortC = 4435;
    PortDead = 4999;
    PortDeadToo = 4998;
    // a name no endpoint refuses
    NameOfTheHost = TSupportQuicNetConfigs.ServerName;
    // bad_certificate, as a CRYPTO_ERROR
    CryptoBadCertificate = UInt64($012A);
    BadCertificateAlert = Byte(42);
    // no_application_protocol, as a CRYPTO_ERROR
    CryptoNoApplicationProtocol = UInt64($0178);
    Millisecond = 1000;
  var
    FRig: TSupportQuicNetEngineRig;
    FOther: TSupportQuicNetEngineSide;
    function Addr(APort: UInt16): TQuicAddress;
    // the datagrams the client sent to a port, and the first of them
    function SentTo(APort: UInt16): Int32;
    function FirstSentTo(APort: UInt16): Int32;
    // a rig of the default configurations with the other server, which a connect reaches
    procedure PlainRig;
    // the server of the rig offers a protocol the client does not, and the other is plain
    procedure MismatchedRig;
    // the rig of the parking client, whose scripted pool the test answers, and the other server
    procedure ParkingRig;
    procedure Advance(AMillis: Int32);
    // ends a request: taken when done, else given up
    procedure Release(var ARequest: TQuicNetRequest);
    // rounds of the client and both servers until the request is done, without moving the clock
    function PumpUntilDone(ARequest: TQuicNetRequest): Boolean;
    procedure CheckPeerPort(ARequest: TQuicNetRequest; APort: UInt16);
  protected
    procedure TearDown; override;
  published
    procedure TestARaceStartsOneAttemptThenWaitsTheDelay;
    procedure TestTheRaceDelayBoundsTheWait;
    procedure TestEachAttemptSendsItsOwnInitial;
    procedure TestTheNewestFailingStartsTheNextAtOnce;
    procedure TestAnOlderFailureDoesNotStartTheNext;
    procedure TestTheFirstHandshakeWins;
    procedure TestTheLosersAreClosedAndFreed;
    procedure TestACertificateFailureEndsTheWholeConnect;
    procedure TestADriverRefusalEndsTheConnectAtOnce;
    procedure TestSerialMovesOnAtTheEndOfTheSlice;
    procedure TestSerialKeepsTheTwoSecondFloor;
    procedure TestSerialMovesOnAtOnceWhenAnAttemptFails;
    procedure TestEveryFailureGivesTheFirst;
    procedure TestEveryAttemptFailingGivesTheFirstFailure;
    procedure TestSerialWithoutABudgetHasNoShares;
    procedure TestTheBudgetEndsTheRace;
    procedure TestAGivenUpPlanClosesEveryAttempt;
    procedure TestAWinOnTheGiveUpPassClosesTheWinner;
    procedure TestAPlanPendingAtItsDeadlineNeverStarts;
    procedure TestClosingTheOwnerFailsAPlan;
    procedure TestAFaultFailsAPlanWithoutSending;
    procedure TestAFaultWhileTheLosersAreClosedStillHandsTheWinnerOver;
    procedure TestAFaultWhileAFailedPlanClosesItsAttemptsStillFailsTheWaiter;
  end;

implementation

const
  // the largest number of datagrams the requests of the early flight may take; their
  // 5140 bytes fill about five
  MaxEarlyDatagrams = 6;
  // a stream window the writes of a case fill: 5096 bytes leave 1000 outside the core
  SmallWindow = 4096;
  WriteSize = 5096;
  // the most a pass may wait, in microseconds
  MaxWait = 1000000;
  MicrosPerSecond = 1000000;
  MicrosPerMilli = 1000;
  IdleMs = 5000;
  ConnectionRefused = UInt64($02);

{ TTestQuicNetEngine }

procedure TTestQuicNetEngine.TearDown;
begin
  FreeAndNil(FRelayed);
  FreeAndNil(FRig);
  inherited TearDown;
end;

procedure TTestQuicNetEngine.RetryingRig(ABacklog: Int32);
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServer: IQuicServerConfigBuilder;
  LLimits: TQuicNetLimits;
begin
  TSupportQuicNetConfigs.Client(False, nil, LClientEndpoint, LClientConfig);
  LServerEndpoint := (TQuicEndpointConfigBuilder.Create(TSupportQuicCrypto.Provider)
    as IQuicEndpointConfigBuilder).Build;
  LServer := TQuicServerConfigBuilder.Create(TSupportQuicTls.ServerFactory(
    TSupportQuicTls.ServerBuilder(TSupportQuicTls.EcP256Chain)))
    as IQuicServerConfigBuilder;
  LServer.WithRetryRequired(True);
  FRig := TSupportQuicNetEngineRig.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServer.Build);
  LLimits := TQuicNetLimits.Default;
  LLimits.AcceptBacklog := ABacklog;
  FRig.Server.SetLimits(LLimits);
end;

function TTestQuicNetEngine.NewRelayed(AHost: Byte): TSupportQuicRelayedClient;
const
  FirstPort = 30000;
var
  LSource: TQuicAddress;
begin
  if FRelayed = nil then
    FRelayed := TObjectList<TSupportQuicRelayedClient>.Create(True);
  LSource := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4,
    UInt16(FirstPort + FRelayed.Count));
  LSource.Octets[3] := AHost;
  Result := TSupportQuicRelayedClient.Create(FRig.Server, FRig.Clock, LSource,
    FRig.ServerAddress);
  FRelayed.Add(Result);
end;

function TTestQuicNetEngine.HoldFrom(AHost: Byte): Boolean;
var
  LClient: TSupportQuicRelayedClient;
  LBefore: Int32;
begin
  LClient := NewRelayed(AHost);
  LBefore := FRig.Server.Queue.PendingAccepts;
  // the Initial and the Retry, then the token Initial and what the server answers
  LClient.Relay;
  LClient.Relay;
  Result := FRig.Server.Queue.PendingAccepts > LBefore;
end;

procedure TTestQuicNetEngine.TestAnAddressHoldsAtMostAnEighthOfTheBacklog;
begin
  RetryingRig(16);
  CheckTrue(HoldFrom(1), 'the first');
  CheckTrue(HoldFrom(1), 'the second');
  CheckFalse(HoldFrom(1), 'the third is not taken');
  FRelayed.Last.Relay;
  CheckTrue(FRelayed.Last.Refused, 'but refused');
  CheckEquals(2, FRig.Server.Queue.PendingAccepts, 'two places are taken');
end;

procedure TTestQuicNetEngine.TestAnotherAddressIsTakenWhileOneIsAtItsShare;
begin
  RetryingRig(16);
  CheckTrue(HoldFrom(1), 'the first');
  CheckTrue(HoldFrom(1), 'the second');
  CheckTrue(HoldFrom(2), 'another address');
  CheckTrue(HoldFrom(2), 'with a share of its own');
  CheckFalse(HoldFrom(1), 'the first has used its own');
end;

procedure TTestQuicNetEngine.TestACompletedHandshakeGivesBackItsAddressPlace;
begin
  RetryingRig(16);
  CheckTrue(HoldFrom(1), 'the first');
  CheckTrue(HoldFrom(1), 'the second');
  // the client takes the server's flight and its Finished reaches the server
  FRelayed[0].Relay;
  CheckEquals(1, FRig.Server.Queue.AcceptQueue.Count, 'the first completed');
  CheckTrue(HoldFrom(1), 'its address has room again');
  CheckFalse(HoldFrom(1), 'for one');
end;

procedure TTestQuicNetEngine.TestAHandshakeTimeoutGivesBackItsAddressPlace;
begin
  RetryingRig(16);
  CheckTrue(HoldFrom(1), 'the first');
  CheckTrue(HoldFrom(1), 'the second');
  PassAfter(TQuicNetLimits.DefaultHandshakeTimeoutMs);
  CheckFalse(HoldFrom(1), 'the closed handshakes hold their places while they drain');
  PassAfter(20000);
  CheckTrue(HoldFrom(1), 'both places are back');
  CheckTrue(HoldFrom(1), 'and the second too');
end;

procedure TTestQuicNetEngine.TestAHandshakeThePeerClosesAtOnceKeepsItsPlaceUntilDrained;
var
  LRequest: TQuicNetRequest;
  LSerial: UInt64;
begin
  FRig := TSupportQuicNetEngineRig.Create(False);
  LRequest := FRig.Client.Connect(FRig.ServerAddress, TSupportQuicNetConfigs.ServerName,
    False);
  LSerial := LRequest.Serial;
  // the first flight, and at once the close behind it
  FRig.Client.Step;
  FRig.Client.Abandon(LRequest);
  FRig.Client.GiveUp(LSerial);
  FRig.Client.Step;
  FRig.Server.Step;
  FRig.Server.Step;
  CheckEquals(1, FRig.Server.Queue.PendingAccepts, 'the closed handshake holds its place');
  CheckEquals(1, FRig.Server.Engine.EntryCount, 'as its state is held');
  PassAfter(20000);
  CheckEquals(0, FRig.Server.Engine.EntryCount, 'drained');
  CheckEquals(0, FRig.Server.Queue.PendingAccepts, 'and the place with it');
end;

procedure TTestQuicNetEngine.TestAnAbortSendsEveryCloseBeyondOneBatch;
const
  Count = TQuicEventLoop.SendBatch + 16;
var
  LClients: array [0 .. Count - 1] of TQuicNetConnectionState;
  LServer: TQuicNetConnectionState;
  LLimits: TQuicNetLimits;
  LI, LRounds: Int32;
begin
  FRig := TSupportQuicNetEngineRig.Create(False);
  LLimits := TQuicNetLimits.Default;
  LLimits.AcceptBacklog := 16 * Count;
  FRig.Server.SetLimits(LLimits);
  for LI := 0 to Count - 1 do
    FRig.Handshake(False, LClients[LI], LServer);
  FRig.Server.Close(True);
  LRounds := 0;
  repeat
    FRig.Client.Step;
    Inc(LRounds);
  until (FRig.Client.Socket.Waiting = 0) or (LRounds > Count);
  FRig.Client.Step;
  for LI := 0 to Count - 1 do
    CheckTrue(LClients[LI].Lost, 'connection ' + IntToStr(LI) + ' was told');
end;

procedure TTestQuicNetEngine.TestAnAbortWaitsForASocketWithNoRoom;
var
  LClient, LServer: TQuicNetConnectionState;
  LSends: Int32;
begin
  FRig := TSupportQuicNetEngineRig.Create(False);
  FRig.Handshake(False, LClient, LServer);
  LSends := FRig.Server.Socket.SendCalls;
  FRig.Server.Socket.SetWritable(False);
  FRig.Server.Socket.SetWritableOnWriteWait;
  FRig.Server.Close(True);
  CheckTrue(FRig.Server.Socket.SendCallsAtFlip > LSends, 'room was waited for');
  CheckTrue(FRig.Server.Socket.SendCalls > FRig.Server.Socket.SendCallsAtFlip,
    'and the close sent once there was some');
  FRig.Client.Step;
  FRig.Client.Step;
  CheckTrue(LClient.Lost, 'and the client told');
end;

procedure TTestQuicNetEngine.TestUnvalidatedClientsUseNoAddressPlace;
var
  LLimits: TQuicNetLimits;
begin
  FRig := TSupportQuicNetEngineRig.Create(False);
  LLimits := TQuicNetLimits.Default;
  LLimits.AcceptBacklog := 16;
  FRig.Server.SetLimits(LLimits);
  // as from 127.0.0.1, unvalidated, up to where the server asks for a Retry
  SendSilentInitials(8);
  CheckEquals(8, FRig.Server.Queue.PendingAccepts, 'half is taken');
  CheckTrue(HoldFrom(1), 'a validated client of that address');
  CheckTrue(HoldFrom(1), 'has its whole share');
  CheckFalse(HoldFrom(1), 'and no more');
end;

procedure TTestQuicNetEngine.TestTheShareOfAnAddressFollowsTheBacklog;
begin
  CheckEquals(1, TQuicNetEngine.HandshakesPerAddress(1), 'one place');
  CheckEquals(1, TQuicNetEngine.HandshakesPerAddress(15), 'a small backlog');
  CheckEquals(2, TQuicNetEngine.HandshakesPerAddress(16), 'an eighth');
  CheckEquals(16, TQuicNetEngine.HandshakesPerAddress(TQuicNetLimits.DefaultAcceptBacklog),
    'the default');
end;

procedure TTestQuicNetEngine.TestAnIdleLossInTheAcceptingPassGivesBackItsAddressPlace;
const
  // the idle timeout of both sides
  IdleMs = 30000;
var
  LLimits: TQuicNetLimits;
  LNext: TSupportQuicRelayedClient;
begin
  RetryingRig(16);
  LLimits := TQuicNetLimits.Default;
  LLimits.AcceptBacklog := 16;
  LLimits.HandshakeTimeoutMs := 0;
  FRig.Server.SetLimits(LLimits);
  CheckTrue(HoldFrom(1), 'the first');
  PassAfter(IdleMs - 1);
  LNext := NewRelayed(1);
  LNext.Relay;
  // the pass that takes the token Initial is also the one in which the first idles out, whose
  // loss is routed after the new connection was taken
  FRig.Clock.Advance(1000);
  LNext.Relay;
  CheckEquals(1, FRig.Server.Queue.PendingAccepts, 'the second took the place of the first');
  CheckTrue(HoldFrom(1), 'one of the share is left');
end;

procedure TTestQuicNetEngine.NoteShutsAtClose;
begin
  FShutsAtClose := FRig.Client.Pool.ShutCalls;
end;

function TTestQuicNetEngine.OpenStream(
  AConnection: TQuicNetConnectionState): TQuicNetStreamState;
var
  LRequest: TQuicNetRequest;
  LFailure: TQuicNetFailure;
begin
  LRequest := FRig.Client.Open(AConnection, TQuicStreamDirection.Bidirectional, 1);
  FRig.Client.Step;
  CheckTrue(FRig.Client.IsDone(LRequest), 'opened');
  Result := LRequest.Opened[0];
  LFailure := FRig.Client.Take(LRequest);
  CheckEquals(Ord(TQuicNetFailureKind.None), Ord(LFailure.Kind), 'no failure to open');
end;

procedure TTestQuicNetEngine.WindowRig(AWindow: Int32; out AClient,
  AServer: TQuicNetConnectionState; out AStream: TQuicNetStreamState);
var
  LTransport: IQuicTransportConfigBuilder;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
begin
  LTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LTransport.WithStreamWindow(AWindow);
  TSupportQuicNetConfigs.Client(False, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.ServerWithTransport(LTransport.Build, LServerEndpoint, LServerConfig);
  FRig := TSupportQuicNetEngineRig.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  FRig.Handshake(False, AClient, AServer);
  AStream := OpenStream(AClient);
end;

procedure TTestQuicNetEngine.ListWriter(AConnection: TQuicNetConnectionState;
  AStream: TQuicNetStreamState; AWaiter: TEvent);
begin
  FRig.Client.Queue.Enter;
  try
    AConnection.Waiters.Add(AWaiter);
    AStream.WriterWaiting := True;
  finally
    FRig.Client.Queue.Leave;
  end;
end;

function TTestQuicNetEngine.ReadOf(ASide: TSupportQuicNetEngineSide;
  AConnection: TQuicNetConnectionState; AStream: TQuicNetStreamState; ACount: Int32;
  out AFailure: TQuicNetFailure): TBytes;
var
  LRead: TQuicNetRequest;
begin
  LRead := ASide.Read(AConnection, AStream, ACount, False);
  ASide.Step;
  CheckTrue(ASide.IsDone(LRead), 'the read is answered in its pass');
  Result := ASide.TakeRead(AStream, LRead, AFailure);
end;

function TTestQuicNetEngine.PeerStream(AServer: TQuicNetConnectionState): TQuicNetStreamState;
begin
  CheckEquals(1, TSupportQuicNetAccepted.Total(AServer), 'the server was told of the stream');
  Result := TSupportQuicNetAccepted.Take(AServer);
end;

procedure TTestQuicNetEngine.EarlyToAnotherServer(out AOther: TSupportQuicNetEngineSide;
  out AConnection: TQuicNetConnectionState; out AStream: TQuicNetStreamState);
const
  OtherPort = 4434;
var
  LEndpoint: IQuicEndpointConfig;
  LConfig: IQuicServerConfig;
  LRequest: TQuicNetRequest;
  LFailure: TQuicNetFailure;
begin
  FRig := TSupportQuicNetEngineRig.Create(True);
  FRig.EarnTicket;
  // the same certificate under other ticket keys: it cannot take the ticket offered
  TSupportQuicNetConfigs.Server(True, nil, LEndpoint, LConfig);
  AOther := FRig.AddServer(OtherPort, LEndpoint, LConfig);
  LRequest := FRig.Client.Connect(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, OtherPort),
    TSupportQuicNetConfigs.ServerName, True);
  FRig.Client.Step;
  CheckTrue(FRig.Client.IsDone(LRequest), 'connected early');
  AConnection := LRequest.Connection;
  LFailure := FRig.Client.Take(LRequest);
  CheckEquals(Ord(TQuicNetFailureKind.None), Ord(LFailure.Kind), 'no failure to connect');
  CheckEquals(Ord(TQuicEarlyDataState.Pending), Ord(AConnection.Info.EarlyData), 'pending');
  AStream := OpenStream(AConnection);
  CheckEqualsUInt64(0, AStream.Id, 'stream 0');
  FRig.Client.Write(AConnection, AStream, TSupportQuicNetStreams.Pattern(500, 5), False);
  FRig.Client.Step;
end;

procedure TTestQuicNetEngine.TestARequestsBatchLeavesInOnePass;
const
  Streams = 20;
  Size = 257;
var
  LClient, LServer: TQuicNetConnectionState;
  LRequest: TQuicNetRequest;
  LReads: array [0 .. Streams - 1] of TQuicNetRequest;
  LStreams, LPeerStreams: TArray<TQuicNetStreamState>;
  LData, LGot: TBytes;
  LFailure: TQuicNetFailure;
  LI, LSends: Int32;
begin
  FRig := TSupportQuicNetEngineRig.Create(True);
  FRig.EarnTicket;
  // an early connect is done in the pass that applies it
  LRequest := FRig.Client.Connect(FRig.ServerAddress, TSupportQuicNetConfigs.ServerName, True);
  FRig.Client.Step;
  CheckTrue(FRig.Client.IsDone(LRequest), 'connected');
  LClient := LRequest.Connection;
  LFailure := FRig.Client.Take(LRequest);
  CheckEquals(Ord(TQuicNetFailureKind.None), Ord(LFailure.Kind), 'no failure');
  CheckEquals(Ord(TQuicEarlyDataState.Pending), Ord(LClient.Info.EarlyData), 'pending');
  LRequest := FRig.Client.Open(LClient, TQuicStreamDirection.Bidirectional, Streams);
  FRig.Client.Step;
  CheckTrue(FRig.Client.IsDone(LRequest), 'opened');
  LStreams := LRequest.Opened;
  LFailure := FRig.Client.Take(LRequest);
  CheckEquals(Ord(TQuicNetFailureKind.None), Ord(LFailure.Kind), 'no failure to open');
  CheckEquals(Streams, System.Length(LStreams), 'all of them');
  // every request is posted before a pass is made
  LData := TSupportQuicNetStreams.Pattern(Size, 5);
  for LI := 0 to Streams - 1 do
  begin
    FRig.Client.Write(LClient, LStreams[LI], LData, False);
    FRig.Client.Finish(LClient, LStreams[LI]);
  end;
  LSends := FRig.Client.Socket.SendCalls;
  FRig.Client.Step;
  // one pass applied them all, and sent them in a few datagrams
  CheckTrue(FRig.Client.Queue.Requests.IsEmpty, 'every request was taken');
  CheckTrue(FRig.Client.Socket.SendCalls > LSends, 'sent');
  CheckTrue(FRig.Client.Socket.SendCalls - LSends <= MaxEarlyDatagrams,
    'they share datagrams');
  // and one pass of the server takes them in
  FRig.Server.Step;
  LServer := FRig.Server.Accept;
  CheckTrue(LServer <> nil, 'offered before the handshake');
  CheckEquals(Ord(TQuicConnectionState.Handshaking), Ord(LServer.State), 'handshaking');
  CheckEquals(Streams, TSupportQuicNetAccepted.Total(LServer), 'every stream');
  SetLength(LPeerStreams, Streams);
  for LI := 0 to Streams - 1 do
    LPeerStreams[LI] := TSupportQuicNetAccepted.Take(LServer);
  for LI := 0 to Streams - 1 do
    LReads[LI] := FRig.Server.Read(LServer, LPeerStreams[LI], Size + 10, True);
  FRig.Server.Step;
  for LI := 0 to Streams - 1 do
  begin
    CheckTrue(FRig.Server.IsDone(LReads[LI]), 'read ' + IntToStr(LI));
    LGot := FRig.Server.TakeRead(LPeerStreams[LI], LReads[LI], LFailure);
    CheckEquals(Ord(TQuicNetFailureKind.None), Ord(LFailure.Kind), 'no failure to read');
    CheckEqualBytes('the request of stream ' + IntToStr(LI), LData, LGot);
  end;
  // then the end of each
  for LI := 0 to Streams - 1 do
    LReads[LI] := FRig.Server.Read(LServer, LPeerStreams[LI], Size + 10, True);
  FRig.Server.Step;
  for LI := 0 to Streams - 1 do
  begin
    CheckTrue(FRig.Server.IsDone(LReads[LI]), 'the end of ' + IntToStr(LI));
    LGot := FRig.Server.TakeRead(LPeerStreams[LI], LReads[LI], LFailure);
    CheckEquals(0, System.Length(LGot), 'nothing more of ' + IntToStr(LI));
  end;
  CheckEquals(Ord(TQuicConnectionState.Handshaking), Ord(LServer.State), 'still handshaking');
end;

procedure TTestQuicNetEngine.TestAGivenUpConnectSendsOnlyItsClose;
var
  LRequest: TQuicNetRequest;
  LSerial: UInt64;
  LFirstFlight: Int32;
begin
  FRig := TSupportQuicNetEngineRig.Create(False);
  LRequest := FRig.Client.Connect(FRig.ServerAddress, TSupportQuicNetConfigs.ServerName,
    False);
  LSerial := LRequest.Serial;
  FRig.Client.Step;
  LFirstFlight := FRig.Client.Socket.SendCalls;
  CheckTrue(LFirstFlight > 0, 'the first flight is out');
  CheckFalse(FRig.Client.IsDone(LRequest), 'the connect waits for the handshake');
  // the caller's time ran out
  FRig.Client.Abandon(LRequest);
  CheckTrue(LRequest = nil, 'the request is the engine''s');
  FRig.Client.GiveUp(LSerial);
  FRig.Client.Step;
  CheckEquals(LFirstFlight + 1, FRig.Client.Socket.SendCalls, 'only the close');
  FRig.PumpUntilQuiet;
  CheckEquals(0, FRig.Server.Queue.AcceptQueue.Count, 'never offered');
  CheckEquals(1, FRig.Server.Queue.PendingAccepts, 'counted while it drains');
  PassAfter(20000);
  CheckEquals(0, FRig.Server.Queue.PendingAccepts, 'free once it is gone');
end;

procedure TTestQuicNetEngine.TestAConnectGivenUpBeforeItsPassMakesNoConnection;
var
  LRequest: TQuicNetRequest;
begin
  FRig := TSupportQuicNetEngineRig.Create(False);
  LRequest := FRig.Client.Connect(FRig.ServerAddress, TSupportQuicNetConfigs.ServerName,
    False);
  FRig.Client.GiveUp(LRequest.Serial);
  FRig.Client.Abandon(LRequest);
  FRig.Client.Step;
  CheckEquals(0, FRig.Client.Socket.SendCalls, 'nothing was sent');
  FRig.Server.Step;
  CheckEquals(0, FRig.Server.Queue.PendingAccepts, 'the server heard of none');
end;

procedure TTestQuicNetEngine.TestTheExitRoutineShutsThePoolBeforeClosingTheSocket;
begin
  FRig := TSupportQuicNetEngineRig.Create(False);
  FShutsAtClose := -1;
  FRig.Client.Socket.SetCloseHook(NoteShutsAtClose);
  // the pumper closes by itself, with no Shut before the exit routine
  FRig.Client.CloseBy(True);
  CheckTrue(FShutsAtClose >= 1, 'the pool was shut before the socket closed');
  CheckEquals(1, FRig.Client.Socket.CloseCalls, 'the socket is closed once');
  CheckTrue(FRig.Client.Queue.IoEnded, 'the I/O is over');
  CheckTrue(FRig.Client.Queue.Closed.WaitFor(0) = wrSignaled, 'closed');
  CheckTrue(FRig.Client.Queue.Sockets = nil, 'the socket is let go');
  // the close of another thread leaves the socket to it
  FRig.Server.CloseBy(False);
  CheckEquals(0, FRig.Server.Socket.CloseCalls, 'not closed by the pumper');
  CheckTrue(FRig.Server.Queue.IoEnded, 'the I/O is over too');
  CheckTrue(FRig.Server.Queue.Closed.WaitFor(0) = wrTimeout, 'not yet closed');
  CheckTrue(FRig.Server.Queue.Sockets <> nil, 'the socket is still held');
end;

procedure TTestQuicNetEngine.TestDataArrivedStaysReadableAfterTheLoss;
var
  LClient, LServer: TQuicNetConnectionState;
  LStream, LPeerStream: TQuicNetStreamState;
  LData, LGot: TBytes;
  LRead: TQuicNetRequest;
  LFailure: TQuicNetFailure;
begin
  FRig := TSupportQuicNetEngineRig.Create(False);
  FRig.Handshake(False, LClient, LServer);
  LStream := OpenStream(LClient);
  FRig.Client.Write(LClient, LStream, TBytes.Create(1), False);
  FRig.PumpUntilQuiet;
  LPeerStream := PeerStream(LServer);
  LData := TSupportQuicNetStreams.Pattern(5000, 8);
  FRig.Server.Write(LServer, LPeerStream, LData, False);
  // all of it is in before the close, which gives up what is not sent
  FRig.PumpUntilQuiet;
  FRig.Server.CloseConnection(LServer, 5, nil);
  FRig.PumpUntilQuiet;
  CheckTrue(LClient.Lost, 'lost');
  CheckEquals(Ord(TQuicConnectionErrorKind.ApplicationPeer), Ord(LClient.LostError.Kind),
    'by the peer');
  // long after the closing period, when the engine has let the connection go
  FRig.Clock.Advance(60 * MicrosPerSecond);
  FRig.PumpUntilQuiet;
  CheckTrue(LClient.Finalized, 'let go');
  // what arrived is read first
  LRead := FRig.Client.Read(LClient, LStream, 6000, False);
  FRig.Client.Step;
  CheckTrue(FRig.Client.IsDone(LRead), 'the read is answered');
  LGot := FRig.Client.TakeRead(LStream, LRead, LFailure);
  CheckEquals(Ord(TQuicNetFailureKind.None), Ord(LFailure.Kind), 'no failure');
  CheckEqualBytes('what arrived', LData, LGot);
  // and the loss follows it
  LRead := FRig.Client.Read(LClient, LStream, 6000, False);
  FRig.Client.Step;
  CheckTrue(FRig.Client.IsDone(LRead), 'the next read is answered');
  LGot := FRig.Client.TakeRead(LStream, LRead, LFailure);
  CheckEquals(Ord(TQuicNetFailureKind.ConnectionLost), Ord(LFailure.Kind), 'then the loss');
  CheckEquals(Ord(TQuicConnectionErrorKind.ApplicationPeer), Ord(LFailure.Error.Kind),
    'the peer''s');
  CheckEqualsUInt64(5, LFailure.Error.Code, 'its code');
end;

procedure TTestQuicNetEngine.TestAnIdleConnectionIsLostAtItsTimeout;
var
  LTransport: IQuicTransportConfigBuilder;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LClient, LServer: TQuicNetConnectionState;
  LIdle: TQuicInstant;
begin
  // the idle timeout of the client is the smaller of the two, and the clock has stood still
  // since the connection began, so that it ends IdleMs after the start
  LTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LTransport.WithMaxIdleTimeoutMs(IdleMs);
  TSupportQuicNetConfigs.ClientWithTransport(LTransport.Build, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  FRig := TSupportQuicNetEngineRig.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  FRig.Handshake(False, LClient, LServer);
  LIdle := FRig.Clock.Now + IdleMs * MicrosPerMilli;
  FRig.Clock.AdvanceTo(LIdle - 1);
  FRig.Client.Step;
  CheckFalse(LClient.Lost, 'not before its time');
  FRig.Clock.AdvanceTo(LIdle);
  FRig.Client.Step;
  CheckTrue(LClient.Lost, 'lost at its time');
  CheckEquals(Ord(TQuicConnectionErrorKind.IdleTimeout), Ord(LClient.LostError.Kind),
    'by the idle timeout');
  // an idle connection is closed silently, with no closing period
  CheckTrue(LClient.Finalized, 'and let go');
end;

procedure TTestQuicNetEngine.TestARejectedEpochRequestNeverReachesTheNewStream;
var
  LOther: TSupportQuicNetEngineSide;
  LClient, LPeer: TQuicNetConnectionState;
  LStale, LNew, LPeerStream: TQuicNetStreamState;
  LWrite: TQuicNetRequest;
  LFailure: TQuicNetFailure;
  LFresh, LGot: TBytes;
begin
  EarlyToAnotherServer(LOther, LClient, LStale);
  FRig.PumpUntilQuiet;
  CheckEquals(1, LClient.EarlyEpoch, 'the rejection was seen');
  CheckEquals(Ord(TQuicEarlyDataState.Rejected), Ord(LClient.Info.EarlyData), 'rejected');
  LNew := OpenStream(LClient);
  CheckEqualsUInt64(0, LNew.Id, 'the ID again');
  // a write on the stream of the old epoch, which its caller may have posted before it knew
  LWrite := FRig.Client.Write(LClient, LStale, TSupportQuicNetStreams.Pattern(100, 6), True);
  FRig.Client.Step;
  CheckTrue(FRig.Client.IsDone(LWrite), 'answered');
  LFailure := FRig.Client.Take(LWrite);
  CheckEquals(Ord(TQuicNetFailureKind.EarlyDataRejected), Ord(LFailure.Kind), 'rejected');
  // and the release of its handle, which leaves the new stream alone
  FRig.Client.ReleaseStream(LClient, LStale, False);
  FRig.Client.Step;
  LFresh := TSupportQuicNetStreams.Pattern(200, 7);
  FRig.Client.Write(LClient, LNew, LFresh, False);
  FRig.Client.Finish(LClient, LNew);
  FRig.PumpUntilQuiet;
  LPeer := LOther.Accept;
  CheckTrue(LPeer <> nil, 'accepted');
  LPeerStream := PeerStream(LPeer);
  // exactly the new bytes and the end, and no reset
  LGot := ReadOf(LOther, LPeer, LPeerStream, 1000, LFailure);
  CheckEquals(Ord(TQuicNetFailureKind.None), Ord(LFailure.Kind), 'no reset');
  CheckEqualBytes('only the new bytes', LFresh, LGot);
  LGot := ReadOf(LOther, LPeer, LPeerStream, 1000, LFailure);
  CheckEquals(Ord(TQuicNetFailureKind.None), Ord(LFailure.Kind), 'no reset at the end');
  CheckEquals(0, System.Length(LGot), 'then the end');
  CheckTrue(LPeerStream.EndRead, 'ended');
end;

procedure TTestQuicNetEngine.TestEventsAreRoutedBeforeTheRequestsOfThePass;
var
  LOther: TSupportQuicNetEngineSide;
  LClient: TQuicNetConnectionState;
  LStale: TQuicNetStreamState;
  LWrite: TQuicNetRequest;
  LFailure: TQuicNetFailure;
  LRounds: Int32;
begin
  EarlyToAnotherServer(LOther, LClient, LStale);
  // the answer of the other server, which rejects the early data, is in the inbox of the
  // client, which has not looked at it
  LRounds := 0;
  while FRig.Client.Socket.Waiting = 0 do
  begin
    Inc(LRounds);
    CheckTrue(LRounds <= TSupportQuicNetEngineRig.MaxRounds, 'the server answers');
    LOther.Step;
  end;
  CheckEquals(0, LClient.EarlyEpoch, 'not seen yet');
  LWrite := FRig.Client.Write(LClient, LStale, TSupportQuicNetStreams.Pattern(100, 6), True);
  FRig.Client.Step;
  // the pass routed the rejection before it applied the write
  CheckEquals(1, LClient.EarlyEpoch, 'seen');
  CheckTrue(FRig.Client.IsDone(LWrite), 'answered');
  LFailure := FRig.Client.Take(LWrite);
  CheckEquals(Ord(TQuicNetFailureKind.EarlyDataRejected), Ord(LFailure.Kind), 'rejected');
end;

procedure TTestQuicNetEngine.TestUnsentCountsWhatTheCoreRefused;
var
  LClient, LServer: TQuicNetConnectionState;
  LStream, LPeer: TQuicNetStreamState;
  LData, LGot: TBytes;
  LFailure: TQuicNetFailure;
begin
  WindowRig(SmallWindow, LClient, LServer, LStream);
  LData := TSupportQuicNetStreams.Pattern(WriteSize, 3);
  FRig.Client.Write(LClient, LStream, LData, False);
  CheckEquals(WriteSize, LStream.Unsent, 'counted when posted');
  FRig.Client.Step;
  CheckEquals(WriteSize - SmallWindow, LStream.Unsent, 'the core took its credit');
  FRig.PumpUntilQuiet;
  CheckEquals(WriteSize - SmallWindow, LStream.Unsent, 'and no more without credit');
  LPeer := PeerStream(LServer);
  LGot := ReadOf(FRig.Server, LServer, LPeer, WriteSize, LFailure);
  CheckEquals(SmallWindow, System.Length(LGot), 'the window');
  // the credit that comes takes the rest
  FRig.PumpUntilQuiet;
  CheckEquals(0, LStream.Unsent, 'taken');
  LGot := ConcatBytes(LGot, ReadOf(FRig.Server, LServer, LPeer, WriteSize, LFailure));
  CheckEqualBytes('every byte', LData, LGot);
end;

procedure TTestQuicNetEngine.TestAWriterIsSignalledWhenTheCoreTakesBytes;
var
  LClient, LServer: TQuicNetConnectionState;
  LStream: TQuicNetStreamState;
  LWaiter: TEvent;
begin
  WindowRig(SmallWindow, LClient, LServer, LStream);
  LWaiter := TEvent.Create(nil, True, False, '');
  try
    ListWriter(LClient, LStream, LWaiter);
    FRig.Client.Write(LClient, LStream, TSupportQuicNetStreams.Pattern(WriteSize, 3), False);
    CheckTrue(LWaiter.WaitFor(0) = wrTimeout, 'not before the pass');
    FRig.Client.Step;
    CheckTrue(LWaiter.WaitFor(0) = wrSignaled, 'signalled when the core took bytes');
    LWaiter.ResetEvent;
    FRig.Client.Step;
    CheckTrue(LWaiter.WaitFor(0) = wrTimeout, 'not by a pass that took nothing');
  finally
    // out of the list before it is freed, as a Write leaves it
    FRig.Client.Queue.Enter;
    try
      LClient.Waiters.Remove(LWaiter);
      LStream.WriterWaiting := False;
    finally
      FRig.Client.Queue.Leave;
    end;
    LWaiter.Free;
  end;
end;

procedure TTestQuicNetEngine.TestAFinishWaitsForTheBytesTheCoreRefused;
var
  LClient, LServer: TQuicNetConnectionState;
  LStream, LPeer: TQuicNetStreamState;
  LData, LGot: TBytes;
  LFailure: TQuicNetFailure;
begin
  WindowRig(SmallWindow, LClient, LServer, LStream);
  LData := TSupportQuicNetStreams.Pattern(WriteSize, 3);
  FRig.Client.Write(LClient, LStream, LData, False);
  FRig.Client.Finish(LClient, LStream);
  FRig.Client.Step;
  CheckEquals(WriteSize - SmallWindow, LStream.Unsent, 'the end waits behind them');
  FRig.PumpUntilQuiet;
  LPeer := PeerStream(LServer);
  LGot := ReadOf(FRig.Server, LServer, LPeer, WriteSize, LFailure);
  CheckEquals(SmallWindow, System.Length(LGot), 'the window');
  CheckFalse(LPeer.EndRead, 'not the end');
  // the credit that comes takes the rest and then the end
  FRig.PumpUntilQuiet;
  LGot := ConcatBytes(LGot, ReadOf(FRig.Server, LServer, LPeer, WriteSize, LFailure));
  CheckEqualBytes('every byte', LData, LGot);
  LGot := ReadOf(FRig.Server, LServer, LPeer, WriteSize, LFailure);
  CheckEquals(Ord(TQuicNetFailureKind.None), Ord(LFailure.Kind), 'no failure');
  CheckEquals(0, System.Length(LGot), 'then the end');
  CheckTrue(LPeer.EndRead, 'ended');
  CheckEquals(0, LStream.Unsent, 'taken');
end;

procedure TTestQuicNetEngine.TestAResetDiscardsTheBytesTheCoreRefused;
var
  LClient, LServer: TQuicNetConnectionState;
  LStream, LPeer: TQuicNetStreamState;
  LWaiter: TEvent;
  LFailure: TQuicNetFailure;
begin
  WindowRig(SmallWindow, LClient, LServer, LStream);
  LWaiter := TEvent.Create(nil, True, False, '');
  try
    ListWriter(LClient, LStream, LWaiter);
    FRig.Client.Write(LClient, LStream, TSupportQuicNetStreams.Pattern(WriteSize, 3), False);
    FRig.Client.Step;
    CheckEquals(WriteSize - SmallWindow, LStream.Unsent, 'some are kept');
    FRig.Client.Reset(LClient, LStream, 9);
    // the post signalled the writer, as Reset does; only the engine's own signal counts now
    LWaiter.ResetEvent;
    FRig.Client.Step;
    CheckEquals(0, LStream.Unsent, 'discarded');
    CheckTrue(LWaiter.WaitFor(0) = wrSignaled, 'the writer is released');
  finally
    FRig.Client.Queue.Enter;
    try
      LClient.Waiters.Remove(LWaiter);
      LStream.WriterWaiting := False;
    finally
      FRig.Client.Queue.Leave;
    end;
    LWaiter.Free;
  end;
  FRig.PumpUntilQuiet;
  LPeer := PeerStream(LServer);
  ReadOf(FRig.Server, LServer, LPeer, WriteSize, LFailure);
  CheckEquals(Ord(TQuicNetFailureKind.StreamReset), Ord(LFailure.Kind), 'the peer reads a reset');
  CheckEqualsUInt64(9, LFailure.Code, 'with its code');
end;

procedure TTestQuicNetEngine.TestAReleasedFinishedStreamIsKeptUntilItsBytesAreSent;
var
  LClient, LServer: TQuicNetConnectionState;
  LStream, LPeer: TQuicNetStreamState;
  LData, LGot: TBytes;
  LFailure: TQuicNetFailure;
begin
  WindowRig(SmallWindow, LClient, LServer, LStream);
  LData := TSupportQuicNetStreams.Pattern(WriteSize, 3);
  FRig.Client.Write(LClient, LStream, LData, False);
  FRig.Client.Finish(LClient, LStream);
  // the handle goes while bytes are still kept; the state goes with the stream, so it is not
  // read after
  FRig.Client.ReleaseStream(LClient, LStream, False);
  FRig.Client.Step;
  FRig.PumpUntilQuiet;
  LPeer := PeerStream(LServer);
  LGot := ReadOf(FRig.Server, LServer, LPeer, WriteSize, LFailure);
  CheckEquals(SmallWindow, System.Length(LGot), 'the window');
  FRig.PumpUntilQuiet;
  LGot := ConcatBytes(LGot, ReadOf(FRig.Server, LServer, LPeer, WriteSize, LFailure));
  CheckEqualBytes('every byte', LData, LGot);
  LGot := ReadOf(FRig.Server, LServer, LPeer, WriteSize, LFailure);
  CheckEquals(0, System.Length(LGot), 'then the end');
  CheckTrue(LPeer.EndRead, 'ended');
  CheckFalse(LServer.Lost, 'the connection stays');
end;

procedure TTestQuicNetEngine.TestReleasingAHandleThatIsNotTheLastLeavesTheConnectionOpen;
var
  LClient, LServer: TQuicNetConnectionState;
  LFirst, LSecond: TQuicNetStreamState;
begin
  FRig := TSupportQuicNetEngineRig.Create(False);
  FRig.Handshake(False, LClient, LServer);
  LFirst := OpenStream(LClient);
  FRig.Client.ReleaseStream(LClient, LFirst, False);
  FRig.PumpUntilQuiet;
  CheckFalse(LServer.Lost, 'a handle that is not the last leaves it open');
  LSecond := OpenStream(LClient);
  FRig.Client.ReleaseStream(LClient, LSecond, True);
  FRig.PumpUntilQuiet;
  CheckTrue(LServer.Lost, 'the last closes it');
  CheckEquals(Ord(TQuicConnectionErrorKind.ApplicationPeer), Ord(LServer.LostError.Kind),
    'by the peer');
  CheckEqualsUInt64(0, LServer.LostError.Code, 'with code 0');
end;

procedure TTestQuicNetEngine.TestTheBacklogRefusesTheNextConnection;
const
  Connects = 3;
  Backlog = 2;
var
  LLimits: TQuicNetLimits;
  LRequests: array [0 .. Connects - 1] of TQuicNetRequest;
  LFailure: TQuicNetFailure;
  LI: Int32;
begin
  FRig := TSupportQuicNetEngineRig.Create(False);
  LLimits := TQuicNetLimits.Default;
  LLimits.AcceptBacklog := Backlog;
  FRig.Server.SetLimits(LLimits);
  for LI := 0 to Connects - 1 do
    LRequests[LI] := FRig.Client.Connect(FRig.ServerAddress,
      TSupportQuicNetConfigs.ServerName, False);
  FRig.Client.Step;
  FRig.Server.Step;
  CheckEquals(Backlog div 2, FRig.Server.Queue.PendingAccepts,
    'half is taken at once, the others are sent a Retry');
  FRig.PumpUntilQuiet;
  for LI := 0 to Backlog - 1 do
  begin
    CheckTrue(FRig.Client.IsDone(LRequests[LI]), 'connected ' + IntToStr(LI));
    LFailure := FRig.Client.Take(LRequests[LI]);
    CheckEquals(Ord(TQuicNetFailureKind.None), Ord(LFailure.Kind), 'no failure');
  end;
  CheckTrue(FRig.Client.IsDone(LRequests[Backlog]), 'the next is answered');
  LFailure := FRig.Client.Take(LRequests[Backlog]);
  CheckEquals(Ord(TQuicNetFailureKind.ConnectionLost), Ord(LFailure.Kind), 'refused');
  CheckEquals(Ord(TQuicConnectionErrorKind.TransportPeer), Ord(LFailure.Error.Kind),
    'by the server');
  CheckEqualsUInt64(ConnectionRefused, LFailure.Error.Code, 'connection refused');
  CheckEquals(Backlog, FRig.Server.Queue.AcceptQueue.Count, 'two are offered');
end;

procedure TTestQuicNetEngine.SendSilentInitials(ACount: Int32);
var
  LInitials: TArray<TBytes>;
  LI: Int32;
begin
  LInitials := TSupportQuicSilentClients.Initials(ACount);
  for LI := 0 to ACount - 1 do
    FRig.Server.Socket.Deliver(LInitials[LI], TSupportQuicSilentClients.Address(LI));
  LI := 0;
  repeat
    FRig.Server.Step;
    Inc(LI);
  until (FRig.Server.Socket.Waiting = 0) or (LI > ACount);
  CheckEquals(0, FRig.Server.Socket.Waiting, 'every Initial was taken');
  // an answer the last pass decided on leaves in the next one
  FRig.Server.Step;
end;

procedure TTestQuicNetEngine.TestSilentClientsDoNotLockOutAClient;
const
  Backlog = 4;
var
  LLimits: TQuicNetLimits;
  LRequest: TQuicNetRequest;
  LFailure: TQuicNetFailure;
begin
  FRig := TSupportQuicNetEngineRig.Create(False);
  LLimits := TQuicNetLimits.Default;
  LLimits.AcceptBacklog := Backlog;
  FRig.Server.SetLimits(LLimits);
  SendSilentInitials(2 * Backlog);
  LRequest := FRig.Client.Connect(FRig.ServerAddress, TSupportQuicNetConfigs.ServerName,
    False);
  FRig.PumpUntilQuiet;
  CheckTrue(FRig.Client.IsDone(LRequest), 'the client is answered');
  LFailure := FRig.Client.Take(LRequest);
  CheckEquals(Ord(TQuicNetFailureKind.None), Ord(LFailure.Kind), 'and connects');
  CheckTrue(FRig.Server.Accept <> nil, 'the server offers it');
end;

function TTestQuicNetEngine.ServerRetries: Int32;
const
  // the form and packet type bits of a version 1 first byte, both set for Retry
  RetryBits = $B0;
var
  LI: Int32;
begin
  Result := 0;
  for LI := 0 to FRig.Server.Socket.SendCalls - 1 do
    if FRig.Server.Socket.SendData(LI)[0] and RetryBits = RetryBits then
      Inc(Result);
end;

procedure TTestQuicNetEngine.TestHalfTheDefaultBacklogTakenAnUnvalidatedClientGetsARetry;
const
  Half = TQuicNetLimits.DefaultAcceptBacklog div 2;
begin
  FRig := TSupportQuicNetEngineRig.Create(False);
  SendSilentInitials(Half);
  CheckEquals(Half, FRig.Server.Queue.PendingAccepts, 'the first half is taken');
  CheckEquals(0, ServerRetries, 'without a Retry');
  SendSilentInitials(2);
  CheckEquals(Half, FRig.Server.Queue.PendingAccepts, 'no further one is taken');
  CheckEquals(2, ServerRetries, 'each is sent a Retry');
end;

procedure TTestQuicNetEngine.SilentConnection(ATimeoutMs: Int32);
var
  LLimits: TQuicNetLimits;
begin
  FRig := TSupportQuicNetEngineRig.Create(False);
  LLimits := TQuicNetLimits.Default;
  LLimits.HandshakeTimeoutMs := ATimeoutMs;
  FRig.Server.SetLimits(LLimits);
  SendSilentInitials(1);
  CheckEquals(1, FRig.Server.Queue.PendingAccepts, 'it holds a place');
end;

procedure TTestQuicNetEngine.PassAfter(AMillis: Int32);
begin
  FRig.Clock.Advance(UInt64(AMillis) * 1000);
  FRig.Server.Step;
end;

procedure TTestQuicNetEngine.TestAHandshakeNotCompletedInTimeIsClosed;
begin
  SilentConnection(TQuicNetLimits.Default.HandshakeTimeoutMs);
  PassAfter(9999);
  CheckEquals(1, FRig.Server.Queue.PendingAccepts, 'held until the timeout');
  PassAfter(1);
  // the closing period, after which the connection is gone and its place free
  PassAfter(20000);
  CheckEquals(0, FRig.Server.Queue.PendingAccepts, 'the place is free');
  CheckEquals(0, FRig.Server.Engine.EntryCount, 'and the connection goes');
end;

procedure TTestQuicNetEngine.TestAHandshakeTimeoutOfZeroLeavesTheIdleTimeout;
begin
  SilentConnection(0);
  PassAfter(29000);
  CheckEquals(1, FRig.Server.Queue.PendingAccepts, 'held before the idle timeout');
  PassAfter(2000);
  CheckEquals(0, FRig.Server.Queue.PendingAccepts, 'lost at it');
end;

procedure TTestQuicNetEngine.TestACompletedHandshakeOutlivesTheHandshakeTimeout;
var
  LClient, LServer: TQuicNetConnectionState;
begin
  FRig := TSupportQuicNetEngineRig.Create(False);
  FRig.Handshake(False, LClient, LServer);
  FRig.Clock.Advance(UInt64(TQuicNetLimits.DefaultHandshakeTimeoutMs + 1000) * 1000);
  FRig.PumpUntilQuiet;
  CheckFalse(LServer.Lost, 'the server keeps it');
  CheckFalse(LClient.Lost, 'and so does the client');
end;

procedure TTestQuicNetEngine.TestTheHandshakeTimeoutBoundsTheWait;
const
  Left = 100;
begin
  SilentConnection(TQuicNetLimits.DefaultHandshakeTimeoutMs);
  PassAfter(TQuicNetLimits.DefaultHandshakeTimeoutMs - Left);
  FRig.Server.Step;
  CheckEqualsUInt64(Left * 1000, FRig.Server.Socket.LastWait, 'the wait ends with the timeout');
end;

procedure TTestQuicNetEngine.TestAClientWithANewTokenIsTakenWithoutARetry;
const
  Backlog = 4;
var
  LLimits: TQuicNetLimits;
  LClient, LServer: TQuicNetConnectionState;
begin
  FRig := TSupportQuicNetEngineRig.Create(False);
  // the client keeps the token of this connection
  FRig.EarnTicket;
  LLimits := TQuicNetLimits.Default;
  LLimits.AcceptBacklog := Backlog;
  FRig.Server.SetLimits(LLimits);
  SendSilentInitials(Backlog div 2);
  CheckEquals(Backlog div 2, FRig.Server.Queue.PendingAccepts, 'half is taken');
  FRig.Handshake(False, LClient, LServer);
  CheckEquals(0, ServerRetries, 'no Retry was sent');
  CheckFalse(LServer.Retried, 'nor answered');
end;

procedure TTestQuicNetEngine.TestAnOfferedConnectionKeepsItsPlaceAfterTheTimeout;
var
  LRequest: TQuicNetRequest;
  LClient, LServer: TQuicNetConnectionState;
  LStream: TQuicNetStreamState;
begin
  FRig := TSupportQuicNetEngineRig.Create(True);
  FRig.EarnTicket;
  LRequest := FRig.Client.Connect(FRig.ServerAddress, TSupportQuicNetConfigs.ServerName, True);
  FRig.Client.Step;
  LClient := LRequest.Connection;
  CheckEquals(Ord(TQuicNetFailureKind.None), Ord(FRig.Client.Take(LRequest).Kind),
    'connected early');
  LStream := OpenStream(LClient);
  FRig.Client.Write(LClient, LStream, TSupportQuicNetStreams.Pattern(500, 5), False);
  FRig.Client.Step;
  // the client takes no further part, so the handshake cannot complete
  FRig.Server.Step;
  CheckEquals(1, FRig.Server.Queue.AcceptQueue.Count, 'offered on its 0-RTT stream');
  PassAfter(TQuicNetLimits.DefaultHandshakeTimeoutMs);
  CheckEquals(1, FRig.Server.Queue.PendingAccepts, 'the place is kept');
  LServer := FRig.Server.Accept;
  CheckTrue(LServer.Lost, 'closed');
  CheckEquals(Ord(TQuicConnectionErrorKind.ApplicationLocal), Ord(LServer.LostError.Kind),
    'by this side');
  CheckEquals(0, FRig.Server.Queue.PendingAccepts, 'and free once taken');
end;

procedure TTestQuicNetEngine.TestAClosingServerIgnoresAnInitial;
var
  LRequest: TQuicNetRequest;
begin
  FRig := TSupportQuicNetEngineRig.Create(False);
  // a close begun, and not yet carried out
  FRig.Server.Queue.Enter;
  try
    FRig.Server.Queue.Closing := True;
  finally
    FRig.Server.Queue.Leave;
  end;
  LRequest := FRig.Client.Connect(FRig.ServerAddress, TSupportQuicNetConfigs.ServerName,
    False);
  FRig.Client.Step;
  // a second pass, which would send the close of a connection that the first one accepted and
  // ended with the rest
  FRig.Server.Step;
  FRig.Server.Step;
  CheckEquals(0, FRig.Server.Queue.PendingAccepts, 'not accepted');
  CheckEquals(0, FRig.Server.Socket.SendCalls, 'and not answered');
  FRig.Client.Abandon(LRequest);
end;

procedure TTestQuicNetEngine.TestARequestForAnUnknownConnectionFailsAsLost;
var
  LUnknown: TQuicNetConnectionState;
  LRequest: TQuicNetRequest;
  LFailure: TQuicNetFailure;
  LSends: Int32;
begin
  FRig := TSupportQuicNetEngineRig.Create(False);
  LUnknown := TQuicNetConnectionState.Create(TQuicNetLimits.DefaultMaxReceivedDatagramBytes);
  try
    LUnknown.Serial := 9999;
    LRequest := FRig.Client.Open(LUnknown, TQuicStreamDirection.Bidirectional, 1);
    // the release of a connection the engine does not know is done and does nothing
    FRig.Client.ReleaseConnection(LUnknown);
    LSends := FRig.Client.Socket.SendCalls;
    FRig.Client.Step;
    CheckTrue(FRig.Client.IsDone(LRequest), 'answered');
    LFailure := FRig.Client.Take(LRequest);
    CheckEquals(Ord(TQuicNetFailureKind.ConnectionLost), Ord(LFailure.Kind), 'lost');
    CheckEquals(LSends, FRig.Client.Socket.SendCalls, 'nothing was sent');
  finally
    LUnknown.Free;
  end;
end;

procedure TTestQuicNetEngine.TestAWriteAfterAnAppliedFinishIsRefused;
var
  LClient, LServer: TQuicNetConnectionState;
  LStream: TQuicNetStreamState;
  LWrite: TQuicNetRequest;
  LFailure: TQuicNetFailure;
begin
  FRig := TSupportQuicNetEngineRig.Create(False);
  FRig.Handshake(False, LClient, LServer);
  LStream := OpenStream(LClient);
  FRig.Client.Finish(LClient, LStream);
  FRig.Client.Step;
  LWrite := FRig.Client.Write(LClient, LStream, TSupportQuicNetStreams.Pattern(10, 1), True);
  FRig.Client.Step;
  CheckTrue(FRig.Client.IsDone(LWrite), 'answered');
  LFailure := FRig.Client.Take(LWrite);
  CheckEquals(Ord(TQuicNetFailureKind.SendEnded), Ord(LFailure.Kind), 'the send part ended');
  CheckEquals(0, LStream.Unsent, 'its bytes are not kept');
end;

procedure TTestQuicNetEngine.TestAReadSlotIsEndedByStopSending;
var
  LClient, LServer: TQuicNetConnectionState;
  LStream: TQuicNetStreamState;
  LRead: TQuicNetRequest;
  LFailure: TQuicNetFailure;
begin
  FRig := TSupportQuicNetEngineRig.Create(False);
  FRig.Handshake(False, LClient, LServer);
  LStream := OpenStream(LClient);
  LRead := FRig.Client.Read(LClient, LStream, 100, False);
  FRig.Client.Step;
  CheckFalse(FRig.Client.IsDone(LRead), 'the read waits for bytes');
  FRig.Client.StopSending(LClient, LStream, 3);
  FRig.Client.Step;
  CheckTrue(FRig.Client.IsDone(LRead), 'ended by the stop');
  FRig.Client.TakeRead(LStream, LRead, LFailure);
  CheckEquals(Ord(TQuicNetFailureKind.ReceiveStopped), Ord(LFailure.Kind), 'stopped');
end;

procedure TTestQuicNetEngine.TestAWriteOnAStreamThePeerStoppedFailsAsStopped;
var
  LClient, LServer: TQuicNetConnectionState;
  LStream, LPeer: TQuicNetStreamState;
  LWrite: TQuicNetRequest;
  LFailure: TQuicNetFailure;
begin
  FRig := TSupportQuicNetEngineRig.Create(False);
  FRig.Handshake(False, LClient, LServer);
  LStream := OpenStream(LClient);
  FRig.Client.Write(LClient, LStream, TBytes.Create(1), False);
  FRig.PumpUntilQuiet;
  LPeer := PeerStream(LServer);
  FRig.Server.StopSending(LServer, LPeer, 4);
  FRig.PumpUntilQuiet;
  CheckTrue(LStream.StoppedByPeer, 'the stop was routed');
  LWrite := FRig.Client.Write(LClient, LStream, TSupportQuicNetStreams.Pattern(10, 1), True);
  FRig.Client.Step;
  CheckTrue(FRig.Client.IsDone(LWrite), 'answered');
  LFailure := FRig.Client.Take(LWrite);
  CheckEquals(Ord(TQuicNetFailureKind.StreamStopped), Ord(LFailure.Kind), 'stopped');
  CheckEqualsUInt64(4, LFailure.Code, 'with the code of the stop');
end;

procedure TTestQuicNetEngine.TestAnOpenOnALostConnectionFailsAsLost;
var
  LClient, LServer: TQuicNetConnectionState;
  LOpen: TQuicNetRequest;
  LFailure: TQuicNetFailure;
begin
  FRig := TSupportQuicNetEngineRig.Create(False);
  FRig.Handshake(False, LClient, LServer);
  FRig.Client.CloseConnection(LClient, 7, nil);
  FRig.Client.Step;
  LOpen := FRig.Client.Open(LClient, TQuicStreamDirection.Bidirectional, 1);
  FRig.Client.Step;
  CheckTrue(FRig.Client.IsDone(LOpen), 'answered');
  LFailure := FRig.Client.Take(LOpen);
  CheckEquals(Ord(TQuicNetFailureKind.ConnectionLost), Ord(LFailure.Kind), 'lost');
  CheckEquals(Ord(TQuicConnectionErrorKind.ApplicationLocal), Ord(LFailure.Error.Kind),
    'by this side');
  CheckEqualsUInt64(7, LFailure.Error.Code, 'with its code');
end;

procedure TTestQuicNetEngine.TestAFaultFailsEveryWaiterAndSendsNothing;
var
  LClient, LServer: TQuicNetConnectionState;
  LStream: TQuicNetStreamState;
  LRead, LConnect, LOpen: TQuicNetRequest;
  LFailure: TQuicNetFailure;
  LGot: TBytes;
  LSends: Int32;
  LRaised: Boolean;

  procedure CheckFailedByTheFault(var ARequest: TQuicNetRequest; const AName: string);
  begin
    CheckTrue(FRig.Client.IsDone(ARequest), AName + ' is ended');
    LFailure := FRig.Client.Take(ARequest);
    CheckEquals(Ord(TQuicNetFailureKind.ConnectionLost), Ord(LFailure.Kind), AName + ' is lost');
    CheckEquals(Ord(TQuicConnectionErrorKind.TransportLocal), Ord(LFailure.Error.Kind),
      AName + ' by the owner');
    CheckEqualsUInt64(TQuicTransportErrorCodes.InternalError, LFailure.Error.Code,
      AName + ' with an internal error');
  end;

begin
  FRig := TSupportQuicNetEngineRig.Create(False);
  FRig.Handshake(False, LClient, LServer);
  LStream := OpenStream(LClient);
  // a read waits in the slot of its stream, and a connect for its handshake
  LRead := FRig.Client.Read(LClient, LStream, 100, False);
  LConnect := FRig.Client.Connect(FRig.ServerAddress, TSupportQuicNetConfigs.ServerName,
    False);
  FRig.Client.Step;
  CheckFalse(FRig.Client.IsDone(LRead), 'the read waits');
  CheckFalse(FRig.Client.IsDone(LConnect), 'the connect waits');
  // and one is posted, not yet taken
  LOpen := FRig.Client.Open(LClient, TQuicStreamDirection.Bidirectional, 1);
  LSends := FRig.Client.Socket.SendCalls;
  FRig.Client.Socket.FailReceive;
  LRaised := False;
  try
    FRig.Client.Step;
  except
    on EQuicNetException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'the pass raises');
  FRig.Client.Fail;
  CheckEquals(LSends, FRig.Client.Socket.SendCalls, 'nothing is sent');
  CheckEquals(1, FRig.Client.Pool.ShutCalls, 'the pool is shut');
  CheckFailedByTheFault(LOpen, 'the posted open');
  CheckFailedByTheFault(LConnect, 'the connect');
  CheckTrue(FRig.Client.IsDone(LRead), 'the read is ended');
  LGot := FRig.Client.TakeRead(LStream, LRead, LFailure);
  CheckEquals(Ord(TQuicNetFailureKind.ConnectionLost), Ord(LFailure.Kind), 'the read is lost');
  CheckEqualsUInt64(TQuicTransportErrorCodes.InternalError, LFailure.Error.Code,
    'the read with an internal error');
end;

procedure TTestQuicNetEngine.TestAPassWithPostedRequestsDoesNotWait;
var
  LRequest: TQuicNetRequest;
  LClient, LServer: TQuicNetConnectionState;
  LNext: TQuicInstant;
  LExpected: Int64;
begin
  FRig := TSupportQuicNetEngineRig.Create(False);
  // idle, with no timer armed
  FRig.Client.Step;
  CheckEqualsUInt64(MaxWait, FRig.Client.Socket.LastWait, 'the longest wait');
  LRequest := FRig.Client.Connect(FRig.ServerAddress, TSupportQuicNetConfigs.ServerName,
    False);
  FRig.Client.Step;
  CheckEqualsUInt64(0, FRig.Client.Socket.LastWait, 'no wait with a request posted');
  FRig.Client.Abandon(LRequest);
  FRig.Client.Close(True);
  // a new rig: idle with a timer armed, which bounds the wait
  FreeAndNil(FRig);
  FRig := TSupportQuicNetEngineRig.Create(False);
  FRig.Handshake(False, LClient, LServer);
  CheckTrue(FRig.Client.Driver.NextTimeout(LNext), 'a timer is armed');
  LExpected := Int64(LNext - FRig.Clock.Now);
  if LExpected > MaxWait then
    LExpected := MaxWait;
  FRig.Client.Step;
  CheckEqualsUInt64(LExpected, FRig.Client.Socket.LastWait, 'the wait is the timer''s');
end;

{ TTestQuicNetEngineVerdicts }

procedure TTestQuicNetEngineVerdicts.TearDown;
begin
  FreeAndNil(FRig);
  inherited TearDown;
end;

procedure TTestQuicNetEngineVerdicts.ParkingClientRig(const ATransport: IQuicTransportConfig);
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
begin
  TSupportQuicNetConfigs.ParkingClient(10000, False, ATransport, LClientEndpoint,
    LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  FRig := TSupportQuicNetEngineRig.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
end;

procedure TTestQuicNetEngineVerdicts.ParkingServerRig;
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
begin
  TSupportQuicNetConfigs.CertifiedClient(LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.ParkingServer(10000, nil, LServerEndpoint, LServerConfig);
  FRig := TSupportQuicNetEngineRig.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
end;

function TTestQuicNetEngineVerdicts.ConnectAndPark(
  out AConnection: TQuicNetConnectionState): UInt64;
var
  LRequest: TQuicNetRequest;
  LFailure: TQuicNetFailure;
  LParks: Int32;
begin
  LParks := FRig.Server.Pool.JobCount;
  LRequest := FRig.Client.Connect(FRig.ServerAddress, TSupportQuicNetConfigs.ServerName,
    False);
  FRig.PumpUntilQuiet;
  CheckEquals(LParks + 1, FRig.Server.Pool.JobCount, 'the server parks');
  CheckTrue(FRig.Client.IsDone(LRequest), 'the client connects before the server judges');
  AConnection := LRequest.Connection;
  LFailure := FRig.Client.Take(LRequest);
  CheckEquals(Ord(TQuicNetFailureKind.None), Ord(LFailure.Kind), 'no failure');
  Result := FRig.Server.Pool.Jobs(LParks).Serial;
end;

procedure TTestQuicNetEngineVerdicts.TestAVerdictAtTheHandshakeTimeoutKeepsTheConnection;
const
  // short of the verdict deadline
  TimeoutMs = 5000;
var
  LLimits: TQuicNetLimits;
  LConnection, LServer: TQuicNetConnectionState;
  LSerial: UInt64;
begin
  ParkingServerRig;
  LLimits := TQuicNetLimits.Default;
  LLimits.HandshakeTimeoutMs := TimeoutMs;
  FRig.Server.SetLimits(LLimits);
  LSerial := ConnectAndPark(LConnection);
  CheckEquals(0, FRig.Server.Queue.AcceptQueue.Count, 'not completed while parked');
  // the verdict completes the handshake after the first events of the pass were routed
  FRig.Server.Pool.Answer(LSerial, FRig.Server.Pool.Jobs(0).Handle, True, 0);
  FRig.Clock.Advance(UInt64(TimeoutMs) * 1000);
  FRig.Server.Step;
  LServer := FRig.Server.Accept;
  CheckTrue(LServer <> nil, 'it completes at the timeout');
  CheckFalse(LServer.Lost, 'and stays');
end;

procedure TTestQuicNetEngineVerdicts.TestARejectedParkClosesInItsOwnPass;
var
  LRequest: TQuicNetRequest;
  LFailure: TQuicNetFailure;
  LSends, LRounds: Int32;
  LDone: Boolean;
begin
  ParkingClientRig(nil);
  FRig.Client.Pool.SetAdmitting(False);
  LRequest := FRig.Client.Connect(FRig.ServerAddress, TSupportQuicNetConfigs.ServerName,
    False);
  LRounds := 0;
  repeat
    Inc(LRounds);
    CheckTrue(LRounds <= TSupportQuicNetEngineRig.MaxRounds, 'the park is rejected');
    LSends := FRig.Client.Socket.SendCalls;
    FRig.Client.Step;
    LDone := FRig.Client.IsDone(LRequest);
    if not LDone then
      FRig.Server.Step;
  until LDone;
  // the pass that routed the certificate also ended the connection and sent its close
  CheckTrue(FRig.Client.Socket.SendCalls > LSends, 'the close is sent in that pass');
  LFailure := FRig.Client.Take(LRequest);
  CheckEquals(Ord(TQuicNetFailureKind.ConnectionLost), Ord(LFailure.Kind), 'lost');
  CheckEquals(Ord(TQuicConnectionErrorKind.TransportLocal), Ord(LFailure.Error.Kind),
    'by the client');
  CheckEqualsUInt64(CryptoCertificateUnknown, LFailure.Error.Code, 'certificate_unknown');
  CheckEquals(1, FRig.Client.Pool.AdmitCalls, 'asked once');
  CheckEquals(0, FRig.Client.Pool.JobCount, 'and given to nobody');
  // the server counted the connection until the close came
  CheckEquals(1, FRig.Server.Queue.PendingAccepts, 'counted');
  FRig.Server.Step;
  CheckEquals(1, FRig.Server.Queue.PendingAccepts, 'counted while it drains');
  FRig.Clock.Advance(20 * MicrosPerSecond);
  FRig.Server.Step;
  CheckEquals(0, FRig.Server.Queue.PendingAccepts, 'then gone');
  CheckEquals(0, FRig.Server.Queue.AcceptQueue.Count, 'never offered');
end;

function TTestQuicNetEngineVerdicts.ParkTheClient(out ARequest: TQuicNetRequest): TQuicInstant;
var
  LTransport: IQuicTransportConfigBuilder;
  LRounds: Int32;
begin
  LTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LTransport.WithMaxIdleTimeoutMs(3000);
  ParkingClientRig(LTransport.Build);
  ARequest := FRig.Client.Connect(FRig.ServerAddress, TSupportQuicNetConfigs.ServerName,
    False);
  LRounds := 0;
  while FRig.Client.Pool.JobCount = 0 do
  begin
    Inc(LRounds);
    CheckTrue(LRounds <= TSupportQuicNetEngineRig.MaxRounds, 'the client parks');
    FRig.Pump;
  end;
  Result := FRig.Client.Pool.Jobs(0).Budget.Deadline;
  CheckTrue(Result > FRig.Clock.Now, 'the deadline is ahead');
end;

procedure TTestQuicNetEngineVerdicts.TestTheVerdictDeadlineEndsTheParkBeforeTheIdleTimeout;
var
  LRequest: TQuicNetRequest;
  LFailure: TQuicNetFailure;
  LDeadline: TQuicInstant;
begin
  LDeadline := ParkTheClient(LRequest);
  // the park is never answered
  FRig.Clock.AdvanceTo(LDeadline - 1);
  FRig.Client.Step;
  CheckFalse(FRig.Client.IsDone(LRequest), 'still parked a microsecond before');
  FRig.Clock.AdvanceTo(LDeadline);
  FRig.Client.Step;
  CheckTrue(FRig.Client.IsDone(LRequest), 'ended at the deadline');
  LFailure := FRig.Client.Take(LRequest);
  CheckEquals(Ord(TQuicNetFailureKind.ConnectionLost), Ord(LFailure.Kind), 'lost');
  CheckEquals(Ord(TQuicConnectionErrorKind.TransportLocal), Ord(LFailure.Error.Kind),
    'not by the idle timeout');
  CheckEqualsUInt64(CryptoCertificateUnknown, LFailure.Error.Code, 'certificate_unknown');
  CheckTrue(FRig.Client.Pool.Removed(FRig.Client.Pool.Jobs(0).Serial),
    'the park left the pool');
end;

procedure TTestQuicNetEngineVerdicts.TestABothExpiredDeadlineAndIdleTimeoutRejectThePark;
var
  LRequest: TQuicNetRequest;
  LFailure: TQuicNetFailure;
begin
  ParkTheClient(LRequest);
  // a pass that comes late finds both expired: the park is rejected, never closed silently
  FRig.Clock.Advance(60 * MicrosPerSecond);
  FRig.Client.Step;
  CheckTrue(FRig.Client.IsDone(LRequest), 'ended');
  LFailure := FRig.Client.Take(LRequest);
  CheckEquals(Ord(TQuicNetFailureKind.ConnectionLost), Ord(LFailure.Kind), 'lost');
  CheckEquals(Ord(TQuicConnectionErrorKind.TransportLocal), Ord(LFailure.Error.Kind),
    'not by the idle timeout');
  CheckEqualsUInt64(CryptoCertificateUnknown, LFailure.Error.Code, 'certificate_unknown');
end;

procedure TTestQuicNetEngineVerdicts.TestAVerdictIsAppliedOnlyToItsOwnPark;
var
  LFirst, LSecond, LAccepted: TQuicNetConnectionState;
  LOldSerial, LNewSerial: UInt64;
begin
  ParkingServerRig;
  LOldSerial := ConnectAndPark(LFirst);
  FRig.Client.CloseConnection(LFirst, 0, nil);
  FRig.PumpUntilQuiet;
  // past the closing period, after which the driver gives the handle out again
  FRig.Clock.Advance(60 * MicrosPerSecond);
  FRig.PumpUntilQuiet;
  LNewSerial := ConnectAndPark(LSecond);
  CheckTrue(LNewSerial <> LOldSerial, 'another park');
  CheckEquals(FRig.Server.Pool.Jobs(0).Handle, FRig.Server.Pool.Jobs(1).Handle,
    'under the handle of the first');
  // the verdict of the connection that is gone
  FRig.Server.Pool.Answer(LOldSerial, FRig.Server.Pool.Jobs(0).Handle, False,
    BadCertificateAlert);
  FRig.PumpUntilQuiet;
  CheckEquals(0, FRig.Server.Pool.AnswersLeft, 'taken');
  CheckFalse(LSecond.Lost, 'not applied to the new connection');
  CheckTrue(FRig.Server.Accept = nil, 'which still awaits its own');
  FRig.Server.Pool.Answer(LNewSerial, FRig.Server.Pool.Jobs(1).Handle, True, 0);
  FRig.PumpUntilQuiet;
  LAccepted := FRig.Server.Accept;
  CheckTrue(LAccepted <> nil, 'and gets it');
  CheckFalse(LSecond.Lost, 'still open');
end;

procedure TTestQuicNetEngineVerdicts.TestAnEndedParkLeavesThePool;
var
  LConnection: TQuicNetConnectionState;
  LSerial: UInt64;
begin
  ParkingServerRig;
  LSerial := ConnectAndPark(LConnection);
  CheckFalse(FRig.Server.Pool.Removed(LSerial), 'parked');
  // the peer closes the connection that is parked
  FRig.Client.CloseConnection(LConnection, 0, nil);
  FRig.Client.Step;
  FRig.Server.Step;
  CheckTrue(FRig.Server.Pool.Removed(LSerial), 'its park left the pool in that pass');
end;

procedure TTestQuicNetEngineVerdicts.TestNoVerdictIsTakenWhileClosing;
var
  LConnection: TQuicNetConnectionState;
  LSerial: UInt64;
  LTaken: Int32;
begin
  ParkingServerRig;
  LSerial := ConnectAndPark(LConnection);
  FRig.Server.Pool.Answer(LSerial, FRig.Server.Pool.Jobs(0).Handle, True, 0);
  LTaken := FRig.Server.Pool.TakeCalls;
  CheckEquals(0, FRig.Server.Pool.ClearCalls, 'nothing cleared yet');
  FRig.Server.Close(True);
  CheckEquals(LTaken, FRig.Server.Pool.TakeCalls, 'no verdict is taken once closing');
  CheckEquals(1, FRig.Server.Pool.ClearCalls, 'the parks are forgotten');
end;

{ TTestQuicNetEngineDatagrams }

procedure TTestQuicNetEngineDatagrams.TearDown;
begin
  FreeAndNil(FRig);
  inherited TearDown;
end;

function TTestQuicNetEngineDatagrams.Numbered(ALength: Int32; AIndex: Byte): TBytes;
begin
  Result := TSupportQuicNetStreams.Pattern(ALength, AIndex);
  if ALength > 0 then
    Result[0] := AIndex;
end;

procedure TTestQuicNetEngineDatagrams.DatagramRig(AClientFrame, AServerFrame: UInt64;
  AClientSendBuffer: Int32; out AClient, AServer: TQuicNetConnectionState);
var
  LClientTransport, LServerTransport: IQuicTransportConfig;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
begin
  LClientTransport := TSupportQuicNetConfigs.DatagramTransport(AClientFrame,
    AClientSendBuffer);
  LServerTransport := TSupportQuicNetConfigs.DatagramTransport(AServerFrame, 0);
  TSupportQuicNetConfigs.ClientWithTransport(False, LClientTransport, LClientEndpoint,
    LClientConfig);
  TSupportQuicNetConfigs.ServerWithTransport(False, LServerTransport, LServerEndpoint,
    LServerConfig);
  FRig := TSupportQuicNetEngineRig.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  FRig.Handshake(False, AClient, AServer);
  FRig.PumpUntilQuiet;
end;

procedure TTestQuicNetEngineDatagrams.EarlyRig(AClientSendBuffer: Int32);
var
  LClientTransport, LServerTransport: IQuicTransportConfig;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
begin
  LClientTransport := TSupportQuicNetConfigs.DatagramTransport(65535, AClientSendBuffer);
  LServerTransport := TSupportQuicNetConfigs.DatagramTransport(65535, 0);
  TSupportQuicNetConfigs.ClientWithTransport(True, LClientTransport, LClientEndpoint,
    LClientConfig);
  TSupportQuicNetConfigs.ServerWithTransport(True, LServerTransport, LServerEndpoint,
    LServerConfig);
  FRig := TSupportQuicNetEngineRig.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  FRig.EarnTicket;
end;

function TTestQuicNetEngineDatagrams.OpenStream(
  AConnection: TQuicNetConnectionState): TQuicNetStreamState;
var
  LRequest: TQuicNetRequest;
  LFailure: TQuicNetFailure;
begin
  LRequest := FRig.Client.Open(AConnection, TQuicStreamDirection.Bidirectional, 1);
  FRig.Client.Step;
  CheckTrue(FRig.Client.IsDone(LRequest), 'opened');
  Result := LRequest.Opened[0];
  LFailure := FRig.Client.Take(LRequest);
  CheckEquals(Ord(TQuicNetFailureKind.None), Ord(LFailure.Kind), 'no failure to open');
end;

procedure TTestQuicNetEngineDatagrams.SendMany(AConnection: TQuicNetConnectionState;
  ACount, ALength: Int32);
var
  LI: Int32;
begin
  for LI := 0 to ACount - 1 do
    CheckTrue(FRig.Client.SendDatagram(AConnection, Numbered(ALength, Byte(LI))) =
      TQuicDatagramSendResult.Queued, 'datagram ' + IntToStr(LI) + ' is taken');
end;

procedure TTestQuicNetEngineDatagrams.CheckNext(AConnection: TQuicNetConnectionState;
  AIndex: Byte; ALength: Int32; const AName: string);
var
  LData: TBytes;
begin
  CheckTrue(FRig.Server.ReceiveDatagram(AConnection, LData), AName + ' is there');
  CheckEqualBytes(AName, Numbered(ALength, AIndex), LData);
end;

procedure TTestQuicNetEngineDatagrams.ListWriter(AConnection: TQuicNetConnectionState;
  AWaiter: TEvent);
begin
  FRig.Client.Queue.Enter;
  try
    AConnection.Waiters.Add(AWaiter);
    Inc(AConnection.WaitingDatagramWriters);
  finally
    FRig.Client.Queue.Leave;
  end;
end;

procedure TTestQuicNetEngineDatagrams.UnlistWriter(AConnection: TQuicNetConnectionState;
  AWaiter: TEvent);
begin
  // out of the list before it is freed, as a SendDatagram leaves it
  FRig.Client.Queue.Enter;
  try
    AConnection.Waiters.Remove(AWaiter);
    Dec(AConnection.WaitingDatagramWriters);
  finally
    FRig.Client.Queue.Leave;
  end;
end;

procedure TTestQuicNetEngineDatagrams.SetBounds(ASide: TSupportQuicNetEngineSide;
  AUnsent, AReceived: Int32);
var
  LLimits: TQuicNetLimits;
begin
  LLimits := TQuicNetLimits.Default;
  LLimits.MaxUnsentDatagramBytes := AUnsent;
  LLimits.MaxReceivedDatagramBytes := AReceived;
  ASide.SetLimits(LLimits);
end;

function TTestQuicNetEngineDatagrams.ReceiveRaisesLost(ASide: TSupportQuicNetEngineSide;
  AConnection: TQuicNetConnectionState): Boolean;
var
  LData: TBytes;
begin
  Result := False;
  try
    ASide.ReceiveDatagram(AConnection, LData);
  except
    on EQuicNetConnectionLost do
      Result := True;
  end;
end;

procedure TTestQuicNetEngineDatagrams.TestADatagramGoesBothWays;
var
  LClient, LServer: TQuicNetConnectionState;
  LData, LGot: TBytes;
begin
  DatagramRig(65535, 65535, 0, LClient, LServer);
  CheckEquals(MaxPayload, LClient.MaxDatagramSize, 'the size the client may send');
  CheckEquals(MaxPayload, LServer.MaxDatagramSize, 'the size the server may send');
  LData := Numbered(MaxPayload, 1);
  CheckTrue(FRig.Client.SendDatagram(LClient, LData) = TQuicDatagramSendResult.Queued,
    'the largest, from the client');
  FRig.PumpUntilQuiet;
  CheckTrue(FRig.Server.ReceiveDatagram(LServer, LGot), 'it arrives');
  CheckEqualBytes('as it was sent', LData, LGot);
  CheckFalse(FRig.Server.ReceiveDatagram(LServer, LGot), 'only that one');
  LData := Numbered(MaxPayload, 2);
  CheckTrue(FRig.Server.SendDatagram(LServer, LData) = TQuicDatagramSendResult.Queued,
    'the largest, from the server');
  FRig.PumpUntilQuiet;
  CheckTrue(FRig.Client.ReceiveDatagram(LClient, LGot), 'it arrives too');
  CheckEqualBytes('the other way', LData, LGot);
  CheckEqualsInt64(0, LClient.UnsentDatagramBytes, 'nothing is left unsent');
  // one more is refused with nothing posted
  CheckTrue(FRig.Client.SendDatagram(LClient, Numbered(MaxPayload + 1, 3)) =
    TQuicDatagramSendResult.TooLarge, 'one more');
  CheckTrue(FRig.Client.Queue.Requests.IsEmpty, 'nothing was posted');
  CheckEqualsInt64(0, LClient.UnsentDatagramBytes, 'nothing was charged');
end;

procedure TTestQuicNetEngineDatagrams.TestNoPeerSupportIsNotSupported;
var
  LClient, LServer: TQuicNetConnectionState;
begin
  // the server advertises none: the client has nothing to send to
  DatagramRig(65535, 0, 0, LClient, LServer);
  CheckEquals(-1, LClient.MaxDatagramSize, 'the peer has not enabled datagrams');
  CheckEquals(MaxPayload, LServer.MaxDatagramSize, 'the client did');
  CheckTrue(FRig.Client.SendDatagram(LClient, Numbered(10, 1)) =
    TQuicDatagramSendResult.NotSupportedByPeer, 'refused');
  CheckTrue(FRig.Client.Queue.Requests.IsEmpty, 'nothing was posted');
  CheckEqualsInt64(0, LClient.UnsentDatagramBytes, 'nothing was charged');
end;

procedure TTestQuicNetEngineDatagrams.TestTheUnsentBoundAnswersQueueFull;
var
  LClient, LServer: TQuicNetConnectionState;
  LI: Int32;
begin
  DatagramRig(65535, 65535, 0, LClient, LServer);
  SetBounds(FRig.Client, Bound, TQuicNetLimits.DefaultMaxReceivedDatagramBytes);
  // no pass between the calls: each datagram is charged its length and 64, so that 24 fit and
  // not 40
  for LI := 0 to Bound div SmallCharge - 1 do
    CheckTrue(FRig.Client.SendDatagram(LClient, Numbered(SmallLength, Byte(LI))) =
      TQuicDatagramSendResult.Queued, 'datagram ' + IntToStr(LI));
  CheckEquals(24, Bound div SmallCharge, 'the arithmetic of the case');
  CheckTrue(FRig.Client.SendDatagram(LClient, Numbered(SmallLength, 99)) =
    TQuicDatagramSendResult.QueueFull, 'the next');
  CheckEqualsInt64(24 * SmallCharge, LClient.UnsentDatagramBytes, 'what is charged');
  // the core takes them, and the charge goes with them
  FRig.Client.Step;
  CheckEqualsInt64(0, LClient.UnsentDatagramBytes, 'taken by the core');
  CheckTrue(FRig.Client.SendDatagram(LClient, Numbered(SmallLength, 98)) =
    TQuicDatagramSendResult.Queued, 'room again');
  FRig.PumpUntilQuiet;
  CheckEqualsInt64(0, LClient.UnsentDatagramBytes, 'and again');
end;

procedure TTestQuicNetEngineDatagrams.TestEmptyDatagramsAreChargedToo;
var
  LClient, LServer: TQuicNetConnectionState;
  LEmpty: TBytes;
  LI: Int32;
begin
  DatagramRig(65535, 65535, 0, LClient, LServer);
  SetBounds(FRig.Client, Bound, TQuicNetLimits.DefaultMaxReceivedDatagramBytes);
  LEmpty := nil;
  for LI := 1 to Bound div TDatagramQueue.EntryCharge do
    CheckTrue(FRig.Client.SendDatagram(LClient, LEmpty) = TQuicDatagramSendResult.Queued,
      'empty datagram ' + IntToStr(LI));
  CheckTrue(FRig.Client.SendDatagram(LClient, LEmpty) = TQuicDatagramSendResult.QueueFull,
    'the next');
  FRig.PumpUntilQuiet;
  CheckEqualsInt64(0, LClient.UnsentDatagramBytes, 'all taken');
end;

procedure TTestQuicNetEngineDatagrams.TestHeldDatagramsKeepTheirOrder;
const
  Count = 60;
var
  LClient, LServer: TQuicNetConnectionState;
  LI: Int32;
  LData: TBytes;
begin
  // the core holds 4096 charged bytes: 24 of the datagrams, and the layer holds the rest
  DatagramRig(65535, 65535, Bound, LClient, LServer);
  FRig.Client.Socket.SetWritable(False);
  SendMany(LClient, Count, SmallLength);
  FRig.Client.Step;
  CheckTrue(LClient.UnsentDatagramBytes > 0, 'some wait for the core');
  // the core refused the first of them for 4 bytes of room too few, and a smaller datagram would
  // fit in what is left of it: it still goes behind those that wait
  CheckTrue(FRig.Client.SendDatagram(LClient, Numbered(10, 200)) =
    TQuicDatagramSendResult.Queued, 'a small one behind them');
  FRig.Client.Socket.SetWritable(True);
  FRig.PumpUntilQuiet;
  CheckEqualsInt64(0, LClient.UnsentDatagramBytes, 'all went in');
  for LI := 0 to Count - 1 do
    CheckNext(LServer, Byte(LI), SmallLength, 'datagram ' + IntToStr(LI));
  CheckNext(LServer, 200, 10, 'the small one, last');
  CheckFalse(FRig.Server.ReceiveDatagram(LServer, LData), 'no more');
  CheckEqualsInt64(0, LServer.DroppedReceivedDatagrams, 'none dropped');
  CheckEqualsInt64(0, LClient.DroppedSentDatagrams, 'none refused');
end;

procedure TTestQuicNetEngineDatagrams.TestRoomASendFreesIsFilledWithoutAWait;
const
  Count = 60;
var
  LClient, LServer: TQuicNetConnectionState;
begin
  DatagramRig(65535, 65535, Bound, LClient, LServer);
  SendMany(LClient, Count, SmallLength);
  // the pass ends with a send that empties the core's queue
  FRig.Client.Step;
  CheckTrue(LClient.UnsentDatagramBytes > 0, 'some wait for the core');
  FRig.Client.Step;
  CheckEqualsUInt64(0, FRig.Client.Socket.LastWait, 'the next pass does not wait');
end;

procedure TTestQuicNetEngineDatagrams.TestAWaitingSenderIsReleasedByRoom;
var
  LClient, LServer: TQuicNetConnectionState;
  LWaiter: TEvent;
begin
  DatagramRig(65535, 65535, 0, LClient, LServer);
  LWaiter := TEvent.Create(nil, True, False, '');
  try
    ListWriter(LClient, LWaiter);
    CheckTrue(FRig.Client.SendDatagram(LClient, Numbered(SmallLength, 1)) =
      TQuicDatagramSendResult.Queued, 'taken');
    CheckTrue(LWaiter.WaitFor(0) = wrTimeout, 'not before the pass');
    FRig.Client.Step;
    CheckTrue(LWaiter.WaitFor(0) = wrSignaled, 'signalled when the core took it');
    LWaiter.ResetEvent;
    FRig.Client.Step;
    CheckTrue(LWaiter.WaitFor(0) = wrTimeout, 'not by a pass that took nothing');
  finally
    UnlistWriter(LClient, LWaiter);
    LWaiter.Free;
  end;
end;

procedure TTestQuicNetEngineDatagrams.TestTheReceiveBoundDropsTheOldest;
const
  Sent = 30;
var
  LClient, LServer: TQuicNetConnectionState;
  LI: Int32;
  LData: TBytes;
begin
  DatagramRig(65535, 65535, 0, LClient, LServer);
  SetBounds(FRig.Server, TQuicNetLimits.DefaultMaxUnsentDatagramBytes, Bound);
  SendMany(LClient, Sent, SmallLength);
  FRig.PumpUntilQuiet;
  // the application took none: the last 24 are left
  CheckEqualsInt64(Sent - Bound div SmallCharge, LServer.DroppedReceivedDatagrams,
    'the oldest were dropped');
  for LI := Sent - Bound div SmallCharge to Sent - 1 do
    CheckNext(LServer, Byte(LI), SmallLength, 'datagram ' + IntToStr(LI));
  CheckFalse(FRig.Server.ReceiveDatagram(LServer, LData), 'no more');
end;

procedure TTestQuicNetEngineDatagrams.TestALoweredReceiveBoundAppliesAtTheNextPush;
const
  Before = 30;
var
  LClient, LServer: TQuicNetConnectionState;
  LI, LKept: Int32;
  LData: TBytes;
begin
  DatagramRig(65535, 65535, 0, LClient, LServer);
  SendMany(LClient, Before, SmallLength);
  FRig.PumpUntilQuiet;
  CheckEqualsInt64(0, LServer.DroppedReceivedDatagrams, 'all are held under the default');
  SetBounds(FRig.Server, TQuicNetLimits.DefaultMaxUnsentDatagramBytes, Bound);
  CheckEqualsInt64(0, LServer.DroppedReceivedDatagrams, 'nothing happens at once');
  // the next datagram makes room for itself under the new bound
  CheckTrue(FRig.Client.SendDatagram(LClient, Numbered(SmallLength, Before)) =
    TQuicDatagramSendResult.Queued, 'one more');
  FRig.PumpUntilQuiet;
  LKept := Bound div SmallCharge;
  CheckEqualsInt64(Before + 1 - LKept, LServer.DroppedReceivedDatagrams, 'the oldest went');
  for LI := Before + 1 - LKept to Before do
    CheckNext(LServer, Byte(LI), SmallLength, 'datagram ' + IntToStr(LI));
  CheckFalse(FRig.Server.ReceiveDatagram(LServer, LData), 'no more');
end;

procedure TTestQuicNetEngineDatagrams.TestAServerHoldsDatagramsUntilTheHandshake;
var
  LRequest: TQuicNetRequest;
  LFailure: TQuicNetFailure;
  LClient, LServer: TQuicNetConnectionState;
  LStream: TQuicNetStreamState;
  LData: TBytes;
begin
  EarlyRig(0);
  LRequest := FRig.Client.Connect(FRig.ServerAddress, TSupportQuicNetConfigs.ServerName, True);
  FRig.Client.Step;
  CheckTrue(FRig.Client.IsDone(LRequest), 'connected early');
  LClient := LRequest.Connection;
  LFailure := FRig.Client.Take(LRequest);
  CheckEquals(Ord(TQuicNetFailureKind.None), Ord(LFailure.Kind), 'no failure to connect');
  CheckEquals(EarlyPayload, LClient.MaxDatagramSize, 'the bound of 0-RTT');
  // a stream so that the server offers the connection before its handshake completes
  LStream := OpenStream(LClient);
  FRig.Client.Write(LClient, LStream, TSupportQuicNetStreams.Pattern(50, 4), False);
  SendMany(LClient, 3, SmallLength);
  FRig.Client.Step;
  FRig.Server.Step;
  LServer := FRig.Server.Accept;
  CheckTrue(LServer <> nil, 'offered before the handshake');
  CheckFalse(LServer.HandshakeDone, 'which has not completed');
  CheckFalse(FRig.Server.ReceiveDatagram(LServer, LData), 'no datagram is returned yet');
  CheckEquals(0, LServer.Datagrams.Count, 'none is taken from the core');
  FRig.PumpUntilQuiet;
  CheckTrue(LServer.HandshakeDone, 'completed');
  CheckNext(LServer, 0, SmallLength, 'the first');
  CheckNext(LServer, 1, SmallLength, 'the second');
  CheckNext(LServer, 2, SmallLength, 'the third');
  CheckFalse(FRig.Server.ReceiveDatagram(LServer, LData), 'no more');
end;

procedure TTestQuicNetEngineDatagrams.TestARejectedEarlyLimitDropsWhatNoLongerFits;
const
  Posted = 12;
var
  LTransport: IQuicTransportConfig;
  LEndpoint: IQuicEndpointConfig;
  LConfig: IQuicServerConfig;
  LOther: TSupportQuicNetEngineSide;
  LRequest: TQuicNetRequest;
  LFailure: TQuicNetFailure;
  LClient: TQuicNetConnectionState;
  LHeld: Int64;
  LRounds: Int32;
begin
  // the core of the client holds 4096 charged bytes of datagrams
  EarlyRig(Bound);
  // the same certificate under other ticket keys, which advertises 100: it cannot take the
  // ticket, and the datagrams it allows are smaller than those the ticket promised
  LTransport := TSupportQuicNetConfigs.DatagramTransport(100, 0);
  TSupportQuicNetConfigs.ServerWithTransport(True, LTransport, LEndpoint, LConfig);
  LOther := FRig.AddServer(OtherPort, LEndpoint, LConfig);
  LRequest := FRig.Client.Connect(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, OtherPort),
    TSupportQuicNetConfigs.ServerName, True);
  FRig.Client.Step;
  CheckTrue(FRig.Client.IsDone(LRequest), 'connected early');
  LClient := LRequest.Connection;
  LFailure := FRig.Client.Take(LRequest);
  CheckEquals(Ord(TQuicNetFailureKind.None), Ord(LFailure.Kind), 'no failure to connect');
  CheckEquals(EarlyPayload, LClient.MaxDatagramSize, 'the ticket promised more');
  // nothing leaves the client: the core's queue stays full and the layer holds the rest
  FRig.Client.Socket.SetWritable(False);
  SendMany(LClient, Posted, BigLength);
  FRig.Client.Step;
  CheckTrue(LClient.UnsentDatagramBytes > 0, 'some are held by the layer');
  LHeld := LClient.UnsentDatagramBytes div BigCharge;
  CheckEqualsInt64(0, LClient.UnsentDatagramBytes mod BigCharge, 'whole datagrams');
  LRounds := 0;
  while FRig.Client.Socket.Waiting = 0 do
  begin
    Inc(LRounds);
    CheckTrue(LRounds <= TSupportQuicNetEngineRig.MaxRounds, 'the server answers');
    LOther.Step;
  end;
  FRig.Client.Step;
  CheckEquals(1, LClient.EarlyEpoch, 'the rejection was seen');
  CheckTrue(LClient.MaxDatagramSize < BigLength, 'the new limit is lower');
  // the held ones do not fit and are dropped, and counted; the core dropped its own
  CheckEqualsInt64(0, LClient.UnsentDatagramBytes, 'none is left unsent');
  CheckEqualsInt64(LHeld, LClient.DroppedSentDatagrams, 'the held ones were dropped');
  CheckTrue(FRig.Client.SendDatagram(LClient, Numbered(BigLength, 1)) =
    TQuicDatagramSendResult.TooLarge, 'and no more is taken');
end;

procedure TTestQuicNetEngineDatagrams.TestALostConnectionKeepsWhatArrived;
var
  LClient, LServer: TQuicNetConnectionState;
begin
  DatagramRig(65535, 65535, 0, LClient, LServer);
  SendMany(LClient, 2, SmallLength);
  FRig.PumpUntilQuiet;
  FRig.Client.CloseConnection(LClient, 5, nil);
  FRig.PumpUntilQuiet;
  CheckTrue(LServer.Lost, 'lost');
  CheckEquals(Ord(TQuicConnectionErrorKind.ApplicationPeer), Ord(LServer.LostError.Kind),
    'by the peer');
  // what arrived is returned first, and the loss follows it
  CheckNext(LServer, 0, SmallLength, 'the first');
  CheckNext(LServer, 1, SmallLength, 'the second');
  CheckTrue(ReceiveRaisesLost(FRig.Server, LServer), 'then the loss');
end;

procedure TTestQuicNetEngineDatagrams.TestACloseOfThisSideReturnsNothingMore;
var
  LClient, LServer: TQuicNetConnectionState;
begin
  DatagramRig(65535, 65535, 0, LClient, LServer);
  SendMany(LClient, 2, SmallLength);
  FRig.PumpUntilQuiet;
  FRig.Server.CloseConnection(LServer, 6, nil);
  CheckTrue(ReceiveRaisesLost(FRig.Server, LServer), 'what was not taken is not returned');
  FRig.PumpUntilQuiet;
end;

procedure TTestQuicNetEngineDatagrams.TestALossFreesHeldDatagrams;
var
  LClient, LServer: TQuicNetConnectionState;
  LRaised: Boolean;
begin
  DatagramRig(65535, 65535, Bound, LClient, LServer);
  FRig.Client.Socket.SetWritable(False);
  SendMany(LClient, 60, SmallLength);
  FRig.Client.Step;
  CheckTrue(LClient.UnsentDatagramBytes > 0, 'some are held');
  FRig.Client.CloseConnection(LClient, 7, nil);
  FRig.Client.Step;
  CheckTrue(LClient.Lost, 'lost');
  CheckEqualsInt64(0, LClient.UnsentDatagramBytes, 'nothing is held any more');
  CheckEqualsInt64(0, LClient.DroppedSentDatagrams, 'a loss is not a drop');
  LRaised := False;
  try
    FRig.Client.SendDatagram(LClient, Numbered(SmallLength, 1));
  except
    on EQuicNetConnectionLost do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'the next send raises');
end;

procedure TTestQuicNetEngineDatagrams.TestASendPostedBeforeALossIsReleased;
var
  LClient, LServer: TQuicNetConnectionState;
  LRounds: Int32;
begin
  DatagramRig(65535, 65535, 0, LClient, LServer);
  FRig.Server.CloseConnection(LServer, 7, nil);
  // the close reaches the client, which has not looked at it
  LRounds := 0;
  while FRig.Client.Socket.Waiting = 0 do
  begin
    Inc(LRounds);
    CheckTrue(LRounds <= TSupportQuicNetEngineRig.MaxRounds, 'the close is sent');
    FRig.Server.Step;
  end;
  CheckFalse(LClient.Lost, 'not seen yet');
  CheckTrue(FRig.Client.SendDatagram(LClient, Numbered(SmallLength, 1)) =
    TQuicDatagramSendResult.Queued, 'taken before the loss');
  FRig.Client.Step;
  // the pass routed the loss before it applied the send
  CheckTrue(LClient.Lost, 'seen');
  CheckEqualsInt64(0, LClient.UnsentDatagramBytes, 'the charge was released');
  CheckEqualsInt64(0, LClient.DroppedSentDatagrams, 'a loss is not a drop');
end;

procedure TTestQuicNetEngineDatagrams.TestACloseAfterASendLeavesNoCharge;
var
  LClient, LServer: TQuicNetConnectionState;
begin
  DatagramRig(65535, 65535, 0, LClient, LServer);
  CheckTrue(FRig.Client.SendDatagram(LClient, Numbered(SmallLength, 1)) =
    TQuicDatagramSendResult.Queued, 'taken');
  FRig.Client.CloseConnection(LClient, 8, nil);
  // from here the application's calls raise
  CheckTrue(ReceiveRaisesLost(FRig.Client, LClient), 'a close of this side');
  FRig.Client.Step;
  CheckEqualsInt64(0, LClient.UnsentDatagramBytes, 'the charge was released');
  CheckEqualsInt64(0, LClient.DroppedSentDatagrams, 'not counted dropped');
  FRig.PumpUntilQuiet;
end;


{ TTestQuicNetEngineEcn }

function TTestQuicNetEngineEcn.ClientEcn: TSupportQuicEcnTrace;
begin
  Result := FClientTrace as TSupportQuicEcnTrace;
end;

function TTestQuicNetEngineEcn.ServerEcn: TSupportQuicEcnTrace;
begin
  Result := FServerTrace as TSupportQuicEcnTrace;
end;

procedure TTestQuicNetEngineEcn.TearDown;
begin
  FreeAndNil(FRig);
  FClientTrace := nil;
  FServerTrace := nil;
  inherited TearDown;
end;

procedure TTestQuicNetEngineEcn.Transfer(AEcn: Boolean);
const
  Size = 60000;
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LClient, LServer: TQuicNetConnectionState;
  LOpen, LRead: TQuicNetRequest;
  LStream, LPeer: TQuicNetStreamState;
  LFailure: TQuicNetFailure;
  LData, LGot: TBytes;
begin
  FClientTrace := TSupportQuicEcnTrace.Create;
  FServerTrace := TSupportQuicEcnTrace.Create;
  TSupportQuicNetConfigs.Client(False, FClientTrace, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, FServerTrace, LServerEndpoint, LServerConfig);
  FRig := TSupportQuicNetEngineRig.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  FRig.SetEcn(AEcn);
  FRig.Handshake(False, LClient, LServer);
  LOpen := FRig.Client.Open(LClient, TQuicStreamDirection.Bidirectional, 1);
  FRig.Client.Step;
  CheckTrue(FRig.Client.IsDone(LOpen), 'opened');
  LStream := LOpen.Opened[0];
  LFailure := FRig.Client.Take(LOpen);
  CheckEquals(Ord(TQuicNetFailureKind.None), Ord(LFailure.Kind), 'no failure to open');
  LData := TSupportQuicNetStreams.Pattern(Size, 7);
  FRig.Client.Write(LClient, LStream, LData, False);
  FRig.Client.Finish(LClient, LStream);
  FRig.PumpUntilQuiet;
  CheckEquals(1, TSupportQuicNetAccepted.Total(LServer), 'the server was told of the stream');
  LPeer := TSupportQuicNetAccepted.Take(LServer);
  LRead := FRig.Server.Read(LServer, LPeer, Size + 10, False);
  FRig.PumpUntilQuiet;
  CheckTrue(FRig.Server.IsDone(LRead), 'read');
  LGot := FRig.Server.TakeRead(LPeer, LRead, LFailure);
  CheckEquals(Ord(TQuicNetFailureKind.None), Ord(LFailure.Kind), 'no failure to read');
  CheckEqualBytes('the transfer is whole', LData, LGot);
end;

procedure TTestQuicNetEngineEcn.TestEnginesOverEcnSocketsBecomeCapable;
begin
  Transfer(True);
  CheckEquals('capable', ClientEcn.Last, 'the client');
  CheckEquals('capable', ServerEcn.Last, 'the server');
end;

procedure TTestQuicNetEngineEcn.TestEnginesOverSocketsWithoutEcnNeverBecomeCapable;
begin
  // the sockets cannot mark, so the peer counts nothing and validation fails; the transfer
  // goes through all the same
  Transfer(False);
  CheckFalse(ClientEcn.Reached('capable'), 'not the client');
  CheckFalse(ServerEcn.Reached('capable'), 'not the server');
  CheckEquals('failed', ClientEcn.Last, 'the client says so');
  CheckEquals('failed', ServerEcn.Last, 'the server says so');
end;

procedure TTestQuicNetEngineEcn.TestTheFirstDatagramOfEachSideIsMarked;
begin
  Transfer(True);
  CheckTrue(FRig.Client.Socket.SentEcn(0) = TQuicEcn.Ect0, 'the first Initial of the client');
  CheckTrue(FRig.Server.Socket.SentEcn(0) = TQuicEcn.Ect0, 'the first flight of the server');
end;

{ TRaisingCloseSinks }

procedure TRaisingCloseSinks.Arm;
begin
  FArmed := True;
end;

function TRaisingCloseSinks.CreateSink(AHandle: TQuicConnectionHandle): IQuicTraceSink;
begin
  Result := Self;
end;

procedure TRaisingCloseSinks.Write(const AEvent: TQuicTraceEvent);
begin
  if FArmed and (AEvent.Kind = TQuicTraceEventKind.ConnectionClosed) then
  begin
    FArmed := False;
    raise Exception.Create('an injected sink fault');
  end;
end;

{ TTestQuicNetEnginePlans }

procedure TTestQuicNetEnginePlans.TearDown;
begin
  FreeAndNil(FRig);
  inherited TearDown;
end;

function TTestQuicNetEnginePlans.Addr(APort: UInt16): TQuicAddress;
begin
  Result := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, APort);
end;

function TTestQuicNetEnginePlans.SentTo(APort: UInt16): Int32;
var
  LI: Int32;
begin
  Result := 0;
  for LI := 0 to FRig.Client.Socket.SendCalls - 1 do
    if FRig.Client.Socket.SendRemote(LI).Port = APort then
      Inc(Result);
end;

function TTestQuicNetEnginePlans.FirstSentTo(APort: UInt16): Int32;
begin
  for Result := 0 to FRig.Client.Socket.SendCalls - 1 do
    if FRig.Client.Socket.SendRemote(Result).Port = APort then
      Exit;
  Result := -1;
end;

procedure TTestQuicNetEnginePlans.PlainRig;
var
  LEndpoint: IQuicEndpointConfig;
  LConfig: IQuicServerConfig;
begin
  FRig := TSupportQuicNetEngineRig.Create(False);
  TSupportQuicNetConfigs.Server(False, nil, LEndpoint, LConfig);
  FOther := FRig.AddServer(PortB, LEndpoint, LConfig);
end;

procedure TTestQuicNetEnginePlans.MismatchedRig;
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
begin
  TSupportQuicNetConfigs.Client(False, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.ServerWithAlpn(
    ['other'], LServerEndpoint,
    LServerConfig);
  FRig := TSupportQuicNetEngineRig.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  FOther := FRig.AddServer(PortB, LServerEndpoint, LServerConfig);
end;

procedure TTestQuicNetEnginePlans.ParkingRig;
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
begin
  TSupportQuicNetConfigs.ParkingClient(10000, False, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  FRig := TSupportQuicNetEngineRig.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  FOther := FRig.AddServer(PortB, LServerEndpoint, LServerConfig);
end;

procedure TTestQuicNetEnginePlans.Advance(AMillis: Int32);
begin
  FRig.Clock.Advance(UInt64(AMillis) * Millisecond);
end;

procedure TTestQuicNetEnginePlans.Release(var ARequest: TQuicNetRequest);
begin
  if ARequest = nil then
    Exit;
  if FRig.Client.IsDone(ARequest) then
    FRig.Client.Take(ARequest)
  else
    FRig.Client.Abandon(ARequest);
end;

function TTestQuicNetEnginePlans.PumpUntilDone(ARequest: TQuicNetRequest): Boolean;
var
  LRounds: Int32;
begin
  LRounds := 0;
  while (LRounds < TSupportQuicNetEngineRig.MaxRounds) and
    not FRig.Client.IsDone(ARequest) do
  begin
    Inc(LRounds);
    FRig.Client.Step;
    FRig.Server.Step;
    FOther.Step;
  end;
  Result := FRig.Client.IsDone(ARequest);
end;

procedure TTestQuicNetEnginePlans.CheckPeerPort(ARequest: TQuicNetRequest; APort: UInt16);
begin
  CheckEquals(APort, ARequest.Connection.Info.Remote.Port,
    'the candidate that won');
end;

procedure TTestQuicNetEnginePlans.TestARaceStartsOneAttemptThenWaitsTheDelay;
var
  LRequest: TQuicNetRequest;
begin
  PlainRig;
  LRequest := FRig.Client.ConnectPlan(TArray<TQuicAddress>.Create(Addr(PortDead), Addr(PortA)),
    NameOfTheHost, TQuicConnectMode.Race, 250, -1);
  FRig.Client.Step;
  CheckEquals(1, FRig.Client.Engine.PlanCount, 'the plan runs');
  CheckTrue(SentTo(PortDead) >= 1, 'the first candidate gets its Initial');
  CheckEquals(0, SentTo(PortA), 'the second waits');
  Advance(249);
  FRig.Client.Step;
  CheckEquals(0, SentTo(PortA), 'still waiting one millisecond short of the delay');
  Advance(1);
  FRig.Client.Step;
  CheckTrue(SentTo(PortA) >= 1, 'the second starts at the delay');
  Release(LRequest);
end;

procedure TTestQuicNetEnginePlans.TestTheRaceDelayBoundsTheWait;
var
  LRequest: TQuicNetRequest;
begin
  PlainRig;
  LRequest := FRig.Client.ConnectPlan(TArray<TQuicAddress>.Create(Addr(PortDead), Addr(PortA)),
    NameOfTheHost, TQuicConnectMode.Race, 250, -1);
  FRig.Client.Step;
  FRig.Client.Step;
  CheckEqualsUInt64(250 * Millisecond, FRig.Client.Socket.LastWait,
    'the wait ends when the next attempt starts');
  Release(LRequest);
end;

procedure TTestQuicNetEnginePlans.TestEachAttemptSendsItsOwnInitial;
var
  LRequest: TQuicNetRequest;
  LFirst, LSecond: TBytes;
begin
  PlainRig;
  LRequest := FRig.Client.ConnectPlan(TArray<TQuicAddress>.Create(Addr(PortDead), Addr(PortA)),
    NameOfTheHost, TQuicConnectMode.Race, 250, -1);
  FRig.Client.Step;
  Advance(250);
  FRig.Client.Step;
  LFirst := FRig.Client.Socket.SendData(FirstSentTo(PortDead));
  LSecond := FRig.Client.Socket.SendData(FirstSentTo(PortA));
  // a long header: flags, version, the length of the destination connection ID and the ID
  CheckTrue(LFirst[5] > 0, 'the first has a connection ID');
  CheckEquals(LFirst[5], LSecond[5], 'of the same length');
  CheckFalse(CompareMem(@LFirst[6], @LSecond[6], LFirst[5]), 'but another one');
  Release(LRequest);
end;

procedure TTestQuicNetEnginePlans.TestTheNewestFailingStartsTheNextAtOnce;
var
  LRequest: TQuicNetRequest;
  LRounds: Int32;
begin
  MismatchedRig;
  LRequest := FRig.Client.ConnectPlan(TArray<TQuicAddress>.Create(Addr(PortA), Addr(PortB)),
    NameOfTheHost, TQuicConnectMode.Race, 2000, -1);
  FRig.Client.Step;
  CheckEquals(0, SentTo(PortB), 'the second waits for the delay');
  LRounds := 0;
  // the server refuses the protocol and closes: no time passes
  while (SentTo(PortB) = 0) and (LRounds < TSupportQuicNetEngineRig.MaxRounds) do
  begin
    Inc(LRounds);
    FRig.Server.Step;
    FRig.Client.Step;
  end;
  CheckTrue(SentTo(PortB) >= 1, 'the second candidate starts without a wait');
  Release(LRequest);
end;

procedure TTestQuicNetEnginePlans.TestAnOlderFailureDoesNotStartTheNext;
var
  LRequest: TQuicNetRequest;
  LRounds: Int32;
begin
  MismatchedRig;
  // the first candidate refuses the protocol while the second, the newest attempt, is silent
  LRequest := FRig.Client.ConnectPlan(TArray<TQuicAddress>.Create(Addr(PortA),
    Addr(PortDead), Addr(PortB)), NameOfTheHost, TQuicConnectMode.Race, 2000, -1);
  FRig.Client.Step;
  Advance(2000);
  FRig.Client.Step;
  CheckTrue(SentTo(PortDead) >= 1, 'the second attempt runs');
  for LRounds := 1 to 20 do
  begin
    FRig.Server.Step;
    FRig.Client.Step;
  end;
  CheckEquals(1, FRig.Client.Engine.PlanCount, 'the plan goes on');
  CheckEquals(0, SentTo(PortB), 'the third waits for its delay: the failure was not the newest');
  Release(LRequest);
end;

procedure TTestQuicNetEnginePlans.TestTheFirstHandshakeWins;
var
  LRequest: TQuicNetRequest;
  LSends: Int32;
  LRounds: Int32;
begin
  PlainRig;
  LRequest := FRig.Client.ConnectPlan(TArray<TQuicAddress>.Create(Addr(PortA), Addr(PortB)),
    NameOfTheHost, TQuicConnectMode.Race, 250, -1);
  FRig.Client.Step;
  Advance(250);
  FRig.Client.Step;
  // the first server is never pumped: its answer never comes, and no time passes
  LSends := SentTo(PortA);
  LRounds := 0;
  while (not FRig.Client.IsDone(LRequest)) and (LRounds < TSupportQuicNetEngineRig.MaxRounds) do
  begin
    Inc(LRounds);
    FOther.Step;
    FRig.Client.Step;
  end;
  CheckTrue(FRig.Client.IsDone(LRequest), 'the second candidate completed the handshake');
  CheckPeerPort(LRequest, PortB);
  CheckEquals(0, FRig.Client.Engine.PlanCount, 'the plan is over');
  // the first attempt is closed, which says so to its server
  CheckTrue(SentTo(PortA) > LSends, 'the first attempt was closed');
  Release(LRequest);
end;

procedure TTestQuicNetEnginePlans.TestTheLosersAreClosedAndFreed;
var
  LRequest: TQuicNetRequest;
  LRounds, LBefore: Int32;
begin
  PlainRig;
  LRequest := FRig.Client.ConnectPlan(TArray<TQuicAddress>.Create(Addr(PortA), Addr(PortB)),
    NameOfTheHost, TQuicConnectMode.Race, 250, -1);
  FRig.Client.Step;
  Advance(250);
  FRig.Client.Step;
  // the first server is never pumped, so the second wins
  LBefore := SentTo(PortA);
  LRounds := 0;
  while (not FRig.Client.IsDone(LRequest)) and (LRounds < TSupportQuicNetEngineRig.MaxRounds) do
  begin
    Inc(LRounds);
    FOther.Step;
    FRig.Client.Step;
  end;
  CheckTrue(FRig.Client.IsDone(LRequest), 'connected');
  CheckTrue(SentTo(PortA) > LBefore, 'the loser is closed');
  CheckEquals(2, FRig.Client.Engine.EntryCount, 'the loser is held while it drains');
  // far past the closing period of a connection that never had an RTT sample
  for LRounds := 1 to 20 do
  begin
    Advance(1000);
    FRig.Pump;
  end;
  CheckEquals(1, FRig.Client.Engine.EntryCount, 'only the winner is left');
  Release(LRequest);
end;

procedure TTestQuicNetEnginePlans.TestACertificateFailureEndsTheWholeConnect;
var
  LRequest: TQuicNetRequest;
  LFailure: TQuicNetFailure;
  LJob: TQuicNetVerdictJob;
  LRounds, LBefore: Int32;
begin
  ParkingRig;
  LRequest := FRig.Client.ConnectPlan(TArray<TQuicAddress>.Create(Addr(PortA), Addr(PortB),
    Addr(PortC)), NameOfTheHost, TQuicConnectMode.Race, 250, -1);
  FRig.Client.Step;
  Advance(250);
  FRig.Client.Step;
  // the second attempt runs, and only the first server answers: its certificate is parked
  LRounds := 0;
  while (FRig.Client.Pool.JobCount = 0) and (LRounds < TSupportQuicNetEngineRig.MaxRounds) do
  begin
    Inc(LRounds);
    FRig.Server.Step;
    FRig.Client.Step;
  end;
  CheckEquals(1, FRig.Client.Pool.JobCount, 'the first certificate is parked');
  CheckFalse(FRig.Client.IsDone(LRequest), 'the connect goes on');
  LBefore := SentTo(PortB);
  LJob := FRig.Client.Pool.Jobs(0);
  FRig.Client.Pool.Answer(LJob.Serial, LJob.Handle, False, BadCertificateAlert);
  FRig.Client.Step;
  CheckTrue(FRig.Client.IsDone(LRequest), 'the refusal ends the connect in its pass');
  LFailure := FRig.Client.Take(LRequest);
  CheckEquals(Ord(TQuicNetFailureKind.ConnectionLost), Ord(LFailure.Kind), 'lost');
  CheckEquals(Ord(TQuicConnectionErrorKind.TransportLocal), Ord(LFailure.Error.Kind),
    'by the client');
  CheckEqualsUInt64(CryptoBadCertificate, LFailure.Error.Code, 'bad_certificate');
  CheckEquals(0, FRig.Client.Engine.PlanCount, 'the plan is over');
  CheckEquals(0, SentTo(PortC), 'no third attempt');
  // the close of the second attempt leaves with the next pass
  FRig.Client.Step;
  CheckTrue(SentTo(PortB) > LBefore, 'the second attempt, whose server is live, is closed');
  FRig.PumpUntilQuiet;
  CheckEquals(0, FOther.Queue.AcceptQueue.Count, 'the live second server was never offered one');
end;

procedure TTestQuicNetEnginePlans.TestADriverRefusalEndsTheConnectAtOnce;
var
  LRequest: TQuicNetRequest;
  LFailure: TQuicNetFailure;
  LNoAddress: TQuicAddress;
begin
  PlainRig;
  LNoAddress := Default(TQuicAddress);
  LRequest := FRig.Client.ConnectPlan(TArray<TQuicAddress>.Create(LNoAddress,
    Addr(PortA)), NameOfTheHost, TQuicConnectMode.Race, 250, -1);
  FRig.Client.Step;
  CheckTrue(FRig.Client.IsDone(LRequest), 'ended in its pass');
  LFailure := FRig.Client.Take(LRequest);
  CheckEquals(Ord(TQuicNetFailureKind.BadArgument), Ord(LFailure.Kind), 'refused');
  CheckEquals(0, FRig.Client.Socket.SendCalls, 'nothing was sent');
  CheckEquals(0, FRig.Client.Engine.PlanCount, 'the plan is over');
end;

procedure TTestQuicNetEnginePlans.TestSerialMovesOnAtTheEndOfTheSlice;
var
  LRequest: TQuicNetRequest;
  LDeadSends: Int32;
begin
  PlainRig;
  LRequest := FRig.Client.ConnectPlan(TArray<TQuicAddress>.Create(Addr(PortDead), Addr(PortA)),
    NameOfTheHost, TQuicConnectMode.Serial, 250, 6000);
  FRig.Client.Step;
  // 6 s for two candidates: 3 s each
  Advance(2999);
  FRig.Client.Step;
  CheckEquals(0, SentTo(PortA), 'the second waits for the end of the share');
  LDeadSends := SentTo(PortDead);
  Advance(1);
  FRig.Client.Step;
  CheckTrue(SentTo(PortDead) > LDeadSends, 'the first is closed');
  CheckTrue(SentTo(PortA) >= 1, 'the second starts');
  CheckTrue(PumpUntilDone(LRequest), 'connected');
  CheckPeerPort(LRequest, PortA);
  Release(LRequest);
end;

procedure TTestQuicNetEnginePlans.TestSerialKeepsTheTwoSecondFloor;
var
  LRequest: TQuicNetRequest;
  LFailure: TQuicNetFailure;
begin
  PlainRig;
  LRequest := FRig.Client.ConnectPlan(TArray<TQuicAddress>.Create(Addr(PortDead),
    Addr(PortDeadToo), Addr(PortA)), NameOfTheHost, TQuicConnectMode.Serial, 250, 3000);
  FRig.Client.Step;
  // a third of 3 s is below the floor: the first gets 2 s
  Advance(1999);
  FRig.Client.Step;
  CheckEquals(0, SentTo(PortDeadToo), 'the second waits for the floor');
  Advance(1);
  FRig.Client.Step;
  CheckTrue(SentTo(PortDeadToo) >= 1, 'the second starts after 2 s');
  // what is left, 1 s, is below the floor: the second gets all of it
  Advance(999);
  FRig.Client.Step;
  CheckEquals(0, SentTo(PortA), 'the last never starts');
  CheckFalse(FRig.Client.IsDone(LRequest), 'the budget has 1 ms left');
  Advance(1);
  FRig.Client.Step;
  CheckTrue(FRig.Client.IsDone(LRequest), 'the budget ended');
  LFailure := FRig.Client.Take(LRequest);
  CheckEquals(Ord(TQuicNetFailureKind.HandshakeTimeout), Ord(LFailure.Kind), 'timed out');
  CheckEquals(0, SentTo(PortA), 'the last was never tried');
end;

procedure TTestQuicNetEnginePlans.TestSerialMovesOnAtOnceWhenAnAttemptFails;
var
  LRequest: TQuicNetRequest;
  LRounds: Int32;
begin
  MismatchedRig;
  LRequest := FRig.Client.ConnectPlan(TArray<TQuicAddress>.Create(Addr(PortA), Addr(PortB)),
    NameOfTheHost, TQuicConnectMode.Serial, 250, 60000);
  FRig.Client.Step;
  LRounds := 0;
  while (SentTo(PortB) = 0) and (LRounds < TSupportQuicNetEngineRig.MaxRounds) do
  begin
    Inc(LRounds);
    FRig.Server.Step;
    FRig.Client.Step;
  end;
  CheckTrue(SentTo(PortB) >= 1, 'the second starts when the first fails');
  Release(LRequest);
end;

procedure TTestQuicNetEnginePlans.TestEveryFailureGivesTheFirst;
var
  LRequest: TQuicNetRequest;
  LFailure: TQuicNetFailure;
begin
  MismatchedRig;
  // the first candidate is silent and loses its share; the second refuses the protocol
  LRequest := FRig.Client.ConnectPlan(TArray<TQuicAddress>.Create(Addr(PortDead), Addr(PortA)),
    NameOfTheHost, TQuicConnectMode.Serial, 250, 20000);
  FRig.Client.Step;
  Advance(10000);
  FRig.Client.Step;
  CheckTrue(PumpUntilDone(LRequest), 'the connect ends');
  LFailure := FRig.Client.Take(LRequest);
  CheckEquals(Ord(TQuicNetFailureKind.HandshakeTimeout), Ord(LFailure.Kind),
    'the first failure, not the refusal of the last');
end;

procedure TTestQuicNetEnginePlans.TestEveryAttemptFailingGivesTheFirstFailure;
var
  LRequest: TQuicNetRequest;
  LFailure: TQuicNetFailure;
begin
  MismatchedRig;
  // the server refuses the protocol of each attempt, and the answer is the first refusal
  LRequest := FRig.Client.ConnectPlan(TArray<TQuicAddress>.Create(Addr(PortA), Addr(PortA)),
    NameOfTheHost, TQuicConnectMode.Serial, 250, 60000);
  FRig.Client.Step;
  CheckTrue(PumpUntilDone(LRequest), 'the connect ends');
  LFailure := FRig.Client.Take(LRequest);
  CheckEquals(Ord(TQuicNetFailureKind.ConnectionLost), Ord(LFailure.Kind), 'lost');
  CheckEquals(Ord(TQuicConnectionErrorKind.TransportPeer), Ord(LFailure.Error.Kind),
    'by the server');
  CheckEqualsUInt64(CryptoNoApplicationProtocol, LFailure.Error.Code,
    'no_application_protocol');
  CheckEquals(0, FRig.Client.Engine.PlanCount, 'the plan is over');
end;

procedure TTestQuicNetEnginePlans.TestSerialWithoutABudgetHasNoShares;
var
  LRequest: TQuicNetRequest;
begin
  PlainRig;
  LRequest := FRig.Client.ConnectPlan(TArray<TQuicAddress>.Create(Addr(PortDead), Addr(PortA)),
    NameOfTheHost, TQuicConnectMode.Serial, 250, -1);
  FRig.Client.Step;
  // far past any share a budget would give, short of the idle timeout of the attempt
  Advance(10000);
  FRig.Client.Step;
  CheckEquals(0, SentTo(PortA), 'the second waits for the first to fail');
  CheckEquals(1, FRig.Client.Engine.PlanCount, 'the plan goes on');
  Release(LRequest);
end;

procedure TTestQuicNetEnginePlans.TestTheBudgetEndsTheRace;
var
  LRequest: TQuicNetRequest;
  LFailure: TQuicNetFailure;
  LDeadSends, LDeadTooSends: Int32;
begin
  PlainRig;
  LRequest := FRig.Client.ConnectPlan(TArray<TQuicAddress>.Create(Addr(PortDead),
    Addr(PortDeadToo)), NameOfTheHost, TQuicConnectMode.Race, 250, 1000);
  FRig.Client.Step;
  Advance(250);
  FRig.Client.Step;
  Advance(749);
  FRig.Client.Step;
  CheckFalse(FRig.Client.IsDone(LRequest), 'pending a millisecond before the end');
  LDeadSends := SentTo(PortDead);
  LDeadTooSends := SentTo(PortDeadToo);
  Advance(1);
  FRig.Client.Step;
  CheckTrue(FRig.Client.IsDone(LRequest), 'ended with the budget');
  LFailure := FRig.Client.Take(LRequest);
  CheckEquals(Ord(TQuicNetFailureKind.HandshakeTimeout), Ord(LFailure.Kind), 'timed out');
  CheckEquals(0, FRig.Client.Engine.PlanCount, 'the plan is over');
  CheckTrue(SentTo(PortDead) > LDeadSends, 'the first attempt is closed');
  CheckTrue(SentTo(PortDeadToo) > LDeadTooSends, 'the second attempt is closed');
end;

procedure TTestQuicNetEnginePlans.TestAGivenUpPlanClosesEveryAttempt;
var
  LRequest: TQuicNetRequest;
  LSerial: UInt64;
  LDeadSends, LStalledSends: Int32;
begin
  PlainRig;
  LRequest := FRig.Client.ConnectPlan(TArray<TQuicAddress>.Create(Addr(PortDead), Addr(PortA)),
    NameOfTheHost, TQuicConnectMode.Race, 250, -1);
  LSerial := LRequest.Serial;
  FRig.Client.Step;
  Advance(250);
  FRig.Client.Step;
  LDeadSends := SentTo(PortDead);
  LStalledSends := SentTo(PortA);
  FRig.Client.Abandon(LRequest);
  FRig.Client.GiveUp(LSerial);
  FRig.Client.Step;
  CheckEquals(0, FRig.Client.Engine.PlanCount, 'the plan is over');
  CheckTrue(SentTo(PortDead) > LDeadSends, 'the first attempt is closed');
  CheckTrue(SentTo(PortA) > LStalledSends, 'the second attempt is closed');
end;

procedure TTestQuicNetEnginePlans.TestAWinOnTheGiveUpPassClosesTheWinner;
var
  LRequest: TQuicNetRequest;
  LSerial: UInt64;
  LPasses, LRound, LI: Int32;
begin
  // how many passes of the client the handshake takes, each followed by one of the server
  PlainRig;
  LRequest := FRig.Client.ConnectPlan(TArray<TQuicAddress>.Create(Addr(PortA), Addr(PortB)),
    NameOfTheHost, TQuicConnectMode.Race, 250, -1);
  LPasses := 0;
  repeat
    Inc(LPasses);
    CheckTrue(LPasses <= TSupportQuicNetEngineRig.MaxRounds, 'the handshake completes');
    FRig.Client.Step;
    FRig.Server.Step;
  until FRig.Client.IsDone(LRequest);
  FRig.Client.Take(LRequest);
  FreeAndNil(FRig);
  // the same again, but its caller gives up before the last of them: the answer of the server
  // is in the inbox of the client, which applies the give-up in the pass that completes it
  PlainRig;
  LRequest := FRig.Client.ConnectPlan(TArray<TQuicAddress>.Create(Addr(PortA), Addr(PortB)),
    NameOfTheHost, TQuicConnectMode.Race, 250, -1);
  LSerial := LRequest.Serial;
  for LRound := 1 to LPasses - 1 do
  begin
    FRig.Client.Step;
    FRig.Server.Step;
  end;
  CheckFalse(FRig.Client.IsDone(LRequest), 'not yet won');
  FRig.Client.Abandon(LRequest);
  FRig.Client.GiveUp(LSerial);
  FRig.Client.Step;
  // the input is polled before the request is applied: the handshake completes first
  CheckEquals(0, FRig.Client.Engine.PlanCount, 'the plan is over');
  CheckEquals(0, SentTo(PortB), 'the second candidate never started');
  // the winner is closed with its plan: past its closing period nothing of it is left
  for LI := 1 to 20 do
  begin
    Advance(1000);
    FRig.Pump;
  end;
  CheckEquals(0, FRig.Client.Engine.EntryCount, 'no connection is held');
end;

procedure TTestQuicNetEnginePlans.TestAPlanPendingAtItsDeadlineNeverStarts;
var
  LRequest: TQuicNetRequest;
  LSerial: UInt64;
begin
  PlainRig;
  LRequest := FRig.Client.ConnectPlan(TArray<TQuicAddress>.Create(Addr(PortA), Addr(PortB)),
    NameOfTheHost, TQuicConnectMode.Race, 250, 1000);
  LSerial := LRequest.Serial;
  FRig.Client.Abandon(LRequest);
  FRig.Client.GiveUp(LSerial);
  FRig.Client.Step;
  CheckEquals(0, FRig.Client.Socket.SendCalls, 'no Initial was sent');
  CheckEquals(0, FRig.Client.Engine.PlanCount, 'no plan was made');
end;

procedure TTestQuicNetEnginePlans.TestClosingTheOwnerFailsAPlan;
var
  LRequest: TQuicNetRequest;
  LFailure: TQuicNetFailure;
  LDeadSends, LStalledSends: Int32;
begin
  PlainRig;
  LRequest := FRig.Client.ConnectPlan(TArray<TQuicAddress>.Create(Addr(PortDead), Addr(PortA)),
    NameOfTheHost, TQuicConnectMode.Race, 250, -1);
  FRig.Client.Step;
  Advance(250);
  FRig.Client.Step;
  LDeadSends := SentTo(PortDead);
  LStalledSends := SentTo(PortA);
  FRig.Client.CloseBy(False);
  CheckTrue(FRig.Client.IsDone(LRequest), 'the request is ended');
  LFailure := FRig.Client.Take(LRequest);
  CheckEquals(Ord(TQuicNetFailureKind.Closed), Ord(LFailure.Kind), 'closed');
  CheckEquals(0, FRig.Client.Engine.PlanCount, 'the plan is over');
  // the close of the owner ends every connection the plan still ran
  CheckTrue(SentTo(PortDead) > LDeadSends, 'the first attempt is closed');
  CheckTrue(SentTo(PortA) > LStalledSends, 'the second attempt is closed');
end;

procedure TTestQuicNetEnginePlans.TestAFaultFailsAPlanWithoutSending;
var
  LRequest: TQuicNetRequest;
  LFailure: TQuicNetFailure;
  LSends: Int32;
  LRaised: Boolean;
begin
  PlainRig;
  LRequest := FRig.Client.ConnectPlan(TArray<TQuicAddress>.Create(Addr(PortDead), Addr(PortA)),
    NameOfTheHost, TQuicConnectMode.Race, 250, -1);
  FRig.Client.Step;
  Advance(250);
  FRig.Client.Step;
  LSends := FRig.Client.Socket.SendCalls;
  FRig.Client.Socket.FailReceive;
  LRaised := False;
  try
    FRig.Client.Step;
  except
    on EQuicNetException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'the pass raises');
  FRig.Client.Fail;
  CheckEquals(LSends, FRig.Client.Socket.SendCalls, 'nothing is sent after the fault');
  CheckTrue(FRig.Client.IsDone(LRequest), 'the request is ended');
  LFailure := FRig.Client.Take(LRequest);
  CheckEquals(Ord(TQuicNetFailureKind.ConnectionLost), Ord(LFailure.Kind), 'lost');
  CheckEqualsUInt64(TQuicTransportErrorCodes.InternalError, LFailure.Error.Code, 'internal');
  CheckEquals(0, FRig.Client.Engine.PlanCount, 'the plan is over');
end;

procedure TTestQuicNetEnginePlans.TestAFaultWhileTheLosersAreClosedStillHandsTheWinnerOver;
var
  LFailure: TQuicNetFailure;
  LSinks: TRaisingCloseSinks;
  LFactory: IQuicTraceSinkFactory;
  LClientEndpoint, LServerEndpoint, LOtherEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig, LOtherConfig: IQuicServerConfig;
  LRequest: TQuicNetRequest;
  LRounds: Int32;
  LRaised: Boolean;
begin
  LSinks := TRaisingCloseSinks.Create;
  LFactory := LSinks as IQuicTraceSinkFactory;
  TSupportQuicNetConfigs.Client(False, LFactory, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  FRig := TSupportQuicNetEngineRig.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  TSupportQuicNetConfigs.Server(False, nil, LOtherEndpoint, LOtherConfig);
  FOther := FRig.AddServer(PortB, LOtherEndpoint, LOtherConfig);
  LRequest := FRig.Client.ConnectPlan(TArray<TQuicAddress>.Create(Addr(PortA), Addr(PortB)),
    NameOfTheHost, TQuicConnectMode.Race, 250, -1);
  FRig.Client.Step;
  Advance(250);
  FRig.Client.Step;
  // the first server is never pumped, so the second wins; closing the first runs the sink,
  // which raises
  LSinks.Arm;
  LRaised := False;
  LRounds := 0;
  try
    while (not FRig.Client.IsDone(LRequest)) and (LRounds < TSupportQuicNetEngineRig.MaxRounds) do
    begin
      Inc(LRounds);
      FOther.Step;
      FRig.Client.Step;
    end;
  except
    on Exception do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'the sink fault leaves the pass');
  FRig.Client.Fail;
  CheckTrue(FRig.Client.IsDone(LRequest), 'the waiter is released');
  // the winner was handed over before its losers were closed
  CheckPeerPort(LRequest, PortB);
  LFailure := FRig.Client.Take(LRequest);
  CheckTrue(LFailure.Kind = TQuicNetFailureKind.None, 'the connect succeeded');
end;

procedure TTestQuicNetEnginePlans.TestAFaultWhileAFailedPlanClosesItsAttemptsStillFailsTheWaiter;
var
  LFailure: TQuicNetFailure;
  LSinks: TRaisingCloseSinks;
  LFactory: IQuicTraceSinkFactory;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LRequest: TQuicNetRequest;
  LRaised: Boolean;
begin
  LSinks := TRaisingCloseSinks.Create;
  LFactory := LSinks as IQuicTraceSinkFactory;
  TSupportQuicNetConfigs.Client(False, LFactory, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  FRig := TSupportQuicNetEngineRig.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  LRequest := FRig.Client.ConnectPlan(TArray<TQuicAddress>.Create(Addr(PortA), Addr(PortB)),
    NameOfTheHost, TQuicConnectMode.Race, 250, 400);
  FRig.Client.Step;
  Advance(250);
  FRig.Client.Step;
  // no server answers, and the budget ends the plan: closing its attempts runs the sink, which
  // raises
  LSinks.Arm;
  Advance(200);
  LRaised := False;
  try
    FRig.Client.Step;
  except
    on Exception do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'the sink fault leaves the pass');
  FRig.Client.Fail;
  CheckTrue(FRig.Client.IsDone(LRequest), 'the waiter is released');
  LFailure := FRig.Client.Take(LRequest);
  CheckTrue(LFailure.Kind = TQuicNetFailureKind.HandshakeTimeout, 'the plan failed in its pass');
end;

{ TTestQuicNetEngineMigration }

procedure TTestQuicNetEngineMigration.TearDown;
begin
  FreeAndNil(FRig);
  inherited TearDown;
end;

procedure TTestQuicNetEngineMigration.Connected;
begin
  FRig := TSupportQuicNetEngineRig.CreateMigrating;
  FRig.Handshake(False, FClient, FServer);
  FRig.PumpUntilQuiet;
end;

procedure TTestQuicNetEngineMigration.Advance(AMillis: Int32);
var
  LI: Int32;
begin
  // in steps, so that the timers of a step are answered before the next
  for LI := 1 to AMillis div 100 do
  begin
    FRig.Clock.Advance(100000);
    FRig.PumpUntilQuiet;
  end;
end;

function TTestQuicNetEngineMigration.LocalPort(AIndex: Int32): UInt16;
begin
  Result := FRig.Client.Sockets.Socket(AIndex).LocalAddress.Port;
end;

procedure TTestQuicNetEngineMigration.Done(var ARequest: TQuicNetRequest);
var
  LFailure: TQuicNetFailure;
begin
  FRig.PumpUntilQuiet;
  CheckTrue(FRig.Client.IsDone(ARequest), 'the request is done');
  LFailure := FRig.Client.Take(ARequest);
  CheckEquals(Ord(TQuicNetFailureKind.None), Ord(LFailure.Kind), LFailure.Message);
end;

function TTestQuicNetEngineMigration.Rebound(APort: UInt16;
  AImmediate: Boolean): TQuicAddress;
var
  LRequest: TQuicNetRequest;
begin
  LRequest := FRig.Client.Rebind(TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, APort),
    AImmediate);
  FRig.PumpUntilQuiet;
  Result := LRequest.Local;
  Done(LRequest);
end;

function TTestQuicNetEngineMigration.Opened(AConnection: TQuicNetConnectionState;
  APort: UInt16): TQuicNetPathState;
var
  LRequest: TQuicNetRequest;
begin
  LRequest := FRig.Client.OpenPath(AConnection,
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, APort));
  FRig.PumpUntilQuiet;
  Result := LRequest.Path;
  Done(LRequest);
end;

function TTestQuicNetEngineMigration.OpenStream: TQuicNetStreamState;
var
  LRequest: TQuicNetRequest;
begin
  LRequest := FRig.Client.Open(FClient, TQuicStreamDirection.Unidirectional, 1);
  FRig.PumpUntilQuiet;
  Result := LRequest.Opened[0];
  Done(LRequest);
end;

procedure TTestQuicNetEngineMigration.CheckServerReads(const AData: TBytes);
var
  LStream: TQuicNetStreamState;
  LRead: TQuicNetRequest;
  LFailure: TQuicNetFailure;
  LGot, LAll: TBytes;
  LLength: Int32;
begin
  CheckEquals(1, TSupportQuicNetAccepted.Total(FServer), 'the server has the stream');
  LStream := TSupportQuicNetAccepted.Take(FServer);
  LAll := nil;
  while System.Length(LAll) < System.Length(AData) do
  begin
    LRead := FRig.Server.Read(FServer, LStream, System.Length(AData), False);
    FRig.PumpUntilQuiet;
    CheckTrue(FRig.Server.IsDone(LRead), 'bytes arrived');
    LGot := FRig.Server.TakeRead(LStream, LRead, LFailure);
    CheckEquals(Ord(TQuicNetFailureKind.None), Ord(LFailure.Kind), 'read');
    CheckTrue(LGot <> nil, 'not the end');
    LLength := System.Length(LAll);
    SetLength(LAll, LLength + System.Length(LGot));
    Move(LGot[0], LAll[LLength], System.Length(LGot));
  end;
  CheckEqualBytes('the data', AData, LAll);
end;

procedure TTestQuicNetEngineMigration.TestARebindMovesTheConnectionAndClosesTheOldSocket;
var
  LStream: TQuicNetStreamState;
  LData: TBytes;
  LBound: TQuicAddress;
begin
  Connected;
  LBound := Rebound(0, False);
  CheckEquals(TSupportQuicMigratingEngine.FirstPort, LBound.Port, 'the port bound');
  CheckEquals(LBound.Port, FClient.Info.Local.Port, 'the connection moved');
  CheckEquals(LBound.Port, FServer.Info.Remote.Port, 'and the server follows');
  CheckEquals(LBound.Port, FRig.Client.Queue.Local.Port, 'new connections start there');
  CheckEquals(2, FRig.Client.Sockets.Count, 'the path left is kept for a return');
  Advance(10000);
  CheckEquals(1, FRig.Client.Sockets.Count, 'and then given up');
  CheckEquals(LBound.Port, LocalPort(0), 'the socket left');
  LStream := OpenStream;
  LData := TSupportQuicNetStreams.Pattern(3000, 1);
  FRig.Client.Write(FClient, LStream, LData, False);
  FRig.PumpUntilQuiet;
  CheckServerReads(LData);
end;

procedure TTestQuicNetEngineMigration.TestAnImmediateRebindDropsTheBatchTheOldSocketHolds;
var
  LStream: TQuicNetStreamState;
  LData: TBytes;
  LOld: IQuicDatagramSocket;
  LSends: Int32;
  LRequest: TQuicNetRequest;
begin
  Connected;
  LStream := OpenStream;
  LData := TSupportQuicNetStreams.Pattern(3000, 1);
  LOld := FRig.Client.Sockets.Socket(0);
  FRig.Client.Socket.SetWritable(False);
  FRig.Client.Write(FClient, LStream, LData, False);
  FRig.Client.Step;
  FRig.Client.Step;
  CheckTrue(FRig.Client.Socket.SendCalls > 0, 'a batch is held');
  LRequest := FRig.Client.Rebind(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0), True);
  FRig.Client.Step;
  // the held batch was offered once more before the request was applied
  LSends := (LOld as TSupportQuicMemorySocket).SendCalls;
  CheckEquals(1, FRig.Client.Sockets.Count, 'the old socket is gone at once');
  CheckFalse(FRig.Client.Sockets.Socket(0) = LOld, 'the new one is left');
  FRig.PumpUntilQuiet;
  Done(LRequest);
  // what the dropped datagrams carried is sent again (RFC 9002 6)
  Advance(3000);
  CheckEquals(LSends, (LOld as TSupportQuicMemorySocket).SendCalls, 'the old socket sends no more');
  CheckServerReads(LData);
end;

procedure TTestQuicNetEngineMigration.TestARebindBeforeConfirmationMovesOnceConfirmed;
var
  LConnect, LRequest: TQuicNetRequest;
  LFailure: TQuicNetFailure;
begin
  FRig := TSupportQuicNetEngineRig.CreateMigrating;
  LConnect := FRig.Client.Connect(FRig.ServerAddress, TSupportQuicNetConfigs.ServerName,
    False);
  FRig.Client.Step;
  LRequest := FRig.Client.Rebind(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0), False);
  FRig.PumpUntilQuiet;
  Done(LRequest);
  FClient := LConnect.Connection;
  LFailure := FRig.Client.Take(LConnect);
  CheckEquals(Ord(TQuicNetFailureKind.None), Ord(LFailure.Kind), 'connected');
  FServer := FRig.Server.Accept;
  CheckEquals(TSupportQuicMigratingEngine.FirstPort, FClient.Info.Local.Port, 'moved');
  CheckEquals(TSupportQuicMigratingEngine.FirstPort, FServer.Info.Remote.Port,
    'the server follows');
end;

procedure TTestQuicNetEngineMigration.TestASecondRebindGivesUpThePathOfTheFirst;
var
  LFirst, LSecond: TQuicNetRequest;
begin
  Connected;
  LFirst := FRig.Client.Rebind(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0), False);
  // its path is probed and the server has not answered
  FRig.Client.Step;
  LSecond := FRig.Client.Rebind(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0), False);
  FRig.PumpUntilQuiet;
  Done(LFirst);
  Done(LSecond);
  Advance(10000);
  CheckEquals(TSupportQuicMigratingEngine.FirstPort + 1, FClient.Info.Local.Port, 'on the second');
  CheckEquals(1, FRig.Client.Sockets.Count, 'the socket of the first is closed');
end;

procedure TTestQuicNetEngineMigration.TestAnOpenedPathHoldsItsSocketUntilReleased;
var
  LPath: TQuicNetPathState;
begin
  Connected;
  LPath := Opened(FClient, 0);
  CheckTrue(LPath.Validated, 'validated');
  CheckEquals(Ord(TQuicPathPhase.Validated), Ord(LPath.Info.Path.Phase), 'not moved to');
  CheckEquals(TSupportQuicMigratingEngine.FirstPort, LPath.Info.Path.Local.Port, 'its local');
  CheckEquals(TSupportQuicNetPair.ClientPort, FClient.Info.Local.Port, 'the connection stayed');
  Advance(10000);
  CheckEquals(2, FRig.Client.Sockets.Count, 'held');
  FRig.Client.ReleasePath(FClient, LPath);
  FRig.PumpUntilQuiet;
  CheckEquals(1, FRig.Client.Sockets.Count, 'closed');
  CheckEquals(TSupportQuicNetPair.ClientPort, LocalPort(0), 'the first is left');
end;

procedure TTestQuicNetEngineMigration.TestPathsOfTwoConnectionsShareASocket;
var
  LOne, LTwo: TQuicNetPathState;
  LSecond, LSecondServer: TQuicNetConnectionState;
begin
  Connected;
  FRig.Handshake(False, LSecond, LSecondServer);
  FRig.PumpUntilQuiet;
  LOne := Opened(FClient, 6500);
  LTwo := Opened(LSecond, 6500);
  CheckEquals(2, FRig.Client.Sockets.Count, 'one socket for the address');
  FRig.Client.ReleasePath(FClient, LOne);
  FRig.PumpUntilQuiet;
  CheckEquals(2, FRig.Client.Sockets.Count, 'the other still uses it');
  FRig.Client.ReleasePath(LSecond, LTwo);
  FRig.PumpUntilQuiet;
  CheckEquals(1, FRig.Client.Sockets.Count, 'closed with its last path');
end;

procedure TTestQuicNetEngineMigration.TestASwitchedPathStaysWhenReleased;
var
  LPath: TQuicNetPathState;
  LRequest: TQuicNetRequest;
  LEvent: TQuicConnectionEvent;
  LSwitched: Boolean;
  LStream: TQuicNetStreamState;
  LData: TBytes;
begin
  Connected;
  LPath := Opened(FClient, 0);
  LRequest := FRig.Client.SwitchPath(FClient, LPath);
  Done(LRequest);
  CheckEquals(Ord(TQuicPathPhase.Current), Ord(LPath.Info.Path.Phase), 'current');
  CheckEquals(TSupportQuicMigratingEngine.FirstPort, FClient.Info.Local.Port, 'moved');
  LSwitched := False;
  while FClient.TryDequeue(LEvent) do
    LSwitched := LSwitched or ((LEvent.Kind = TQuicConnectionEventKind.PathSwitched) and
      (LEvent.PathId = LPath.Info.Path.Id));
  CheckTrue(LSwitched, 'PathSwitched names it');
  FRig.Client.ReleasePath(FClient, LPath);
  Advance(10000);
  CheckEquals(TSupportQuicMigratingEngine.FirstPort, FClient.Info.Local.Port, 'still on it');
  // new connections still start from the first socket
  CheckEquals(2, FRig.Client.Sockets.Count, 'both sockets');
  CheckEquals(TSupportQuicNetPair.ClientPort, FRig.Client.Queue.Local.Port, 'not rebound');
  LStream := OpenStream;
  LData := TSupportQuicNetStreams.Pattern(3000, 1);
  FRig.Client.Write(FClient, LStream, LData, False);
  FRig.PumpUntilQuiet;
  CheckServerReads(LData);
end;

procedure TTestQuicNetEngineMigration.TestAPathThatIsNotAnsweredFails;
var
  LPath: TQuicNetPathState;
  LRequest: TQuicNetRequest;
begin
  Connected;
  FRig.Server.Socket.SetDropping(True);
  LPath := Opened(FClient, 0);
  CheckFalse(LPath.Validated or LPath.Failed, 'still probing');
  Advance(5000);
  CheckTrue(LPath.Failed, 'failed');
  CheckFalse(LPath.Info.Held, 'given up');
  CheckEquals(1, FRig.Client.Sockets.Count, 'its socket is closed');
  LRequest := FRig.Client.SwitchPath(FClient, LPath);
  FRig.PumpUntilQuiet;
  CheckEquals(Ord(TQuicNetFailureKind.MigrationRefused),
    Ord(FRig.Client.Take(LRequest).Kind), 'no move to a path given up');
end;

procedure TTestQuicNetEngineMigration.TestAServerConnectionOpensNoPath;
var
  LRequest: TQuicNetRequest;
  LFailure: TQuicNetFailure;
begin
  Connected;
  LRequest := FRig.Server.OpenPath(FServer,
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0));
  FRig.PumpUntilQuiet;
  LFailure := FRig.Server.Take(LRequest);
  CheckEquals(Ord(TQuicNetFailureKind.MigrationRefused), Ord(LFailure.Kind), 'refused');
  CheckEquals(Ord(TQuicPathRequestResult.NotClient), Ord(LFailure.PathResult), 'a server');
end;

procedure TTestQuicNetEngineMigration.TestAnIpv4ClientCannotConnectToIpv6;
var
  LRequest: TQuicNetRequest;
begin
  Connected;
  // as when a rebind to IPv4 is applied after the addresses of a host were fitted
  LRequest := FRig.Client.Connect(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv6, 4433),
    TSupportQuicNetConfigs.ServerName, False);
  FRig.PumpUntilQuiet;
  CheckEquals(Ord(TQuicNetFailureKind.BadArgument),
    Ord(FRig.Client.Take(LRequest).Kind), 'refused');
  LRequest := FRig.Client.ConnectPlan(
    TArray<TQuicAddress>.Create(TSupportQuicLoopback.Address(TQuicAddressFamily.IPv6, 4433)),
    TSupportQuicNetConfigs.ServerName, TQuicConnectMode.Serial, 250, -1);
  FRig.PumpUntilQuiet;
  CheckEquals(Ord(TQuicNetFailureKind.BadArgument),
    Ord(FRig.Client.Take(LRequest).Kind), 'the plan too');
end;

procedure TTestQuicNetEngineMigration.TestARebindOpensItsSocketWithTheOptionsOfTheFirstOne;
var
  LRequest: TQuicNetRequest;
  LOpened: TQuicUdpSocketOptions;
begin
  Connected;
  LRequest := FRig.Client.Rebind(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0), False);
  FRig.PumpUntilQuiet;
  CheckEquals(Ord(TQuicNetFailureKind.None), Ord(FRig.Client.Take(LRequest).Kind), 'rebound');
  LOpened := (FRig.Client.Engine as TSupportQuicMigratingEngine).LastOptions;
  // the first socket is no TQuicUdpSocket: the default options, and no mapping beside an
  // IPv4 first socket
  CheckTrue(LOpened.DualStack and LOpened.Segmentation and LOpened.ReceiveCoalescing,
    'the default options');
  CheckFalse(LOpened.MapIpv4Peers, 'IPv4 peers are named as IPv4');
end;

procedure TTestQuicNetEngineMigration.TestASocketThatFragmentsInTheFamiliesOfTheFirstIsTaken;
var
  LRequest: TQuicNetRequest;
begin
  Connected;
  FRig.Client.Socket.SetMayFragment([TQuicDatagramSocketCapability.MayFragmentIpv4]);
  (FRig.Client.Engine as TSupportQuicMigratingEngine).OpensFragmenting :=
    [TQuicDatagramSocketCapability.MayFragmentIpv6];
  LRequest := FRig.Client.Rebind(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0), False);
  FRig.PumpUntilQuiet;
  CheckEquals(Ord(TQuicNetFailureKind.NotSupported),
    Ord(FRig.Client.Take(LRequest).Kind), 'a family the first does not fragment in');
  (FRig.Client.Engine as TSupportQuicMigratingEngine).OpensFragmenting :=
    [TQuicDatagramSocketCapability.MayFragmentIpv4];
  LRequest := FRig.Client.Rebind(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0), False);
  FRig.PumpUntilQuiet;
  CheckEquals(Ord(TQuicNetFailureKind.None), Ord(FRig.Client.Take(LRequest).Kind),
    'a family the first fragments in too');
end;

procedure TTestQuicNetEngineMigration.TestASocketThatFragmentsIsRefused;
var
  LRequest: TQuicNetRequest;
begin
  Connected;
  (FRig.Client.Engine as TSupportQuicMigratingEngine).OpensFragmenting :=
    [TQuicDatagramSocketCapability.MayFragmentIpv4, TQuicDatagramSocketCapability.MayFragmentIpv6];
  LRequest := FRig.Client.Rebind(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0), False);
  FRig.PumpUntilQuiet;
  CheckEquals(Ord(TQuicNetFailureKind.NotSupported),
    Ord(FRig.Client.Take(LRequest).Kind), 'no rebind');
  LRequest := FRig.Client.OpenPath(FClient,
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0));
  FRig.PumpUntilQuiet;
  CheckEquals(Ord(TQuicNetFailureKind.NotSupported),
    Ord(FRig.Client.Take(LRequest).Kind), 'no path');
  CheckEquals(1, FRig.Client.Sockets.Count, 'no socket');
  CheckEquals(TSupportQuicNetPair.ClientPort, FClient.Info.Local.Port, 'nothing changed');
end;

procedure TTestQuicNetEngineMigration.TestASwitchGivesUpThePathOfARebind;
var
  LPath: TQuicNetPathState;
  LRebind, LSwitch, LAgain: TQuicNetRequest;
begin
  Connected;
  LPath := Opened(FClient, 0);
  LRebind := FRig.Client.Rebind(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0), False);
  // its path is probed and the server has not answered
  FRig.Client.Step;
  LSwitch := FRig.Client.SwitchPath(FClient, LPath);
  Done(LSwitch);
  Done(LRebind);
  Advance(1000);
  LAgain := FRig.Client.Rebind(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0), False);
  Done(LAgain);
  Advance(10000);
  CheckEquals(TSupportQuicMigratingEngine.FirstPort + 2, FClient.Info.Local.Port, 'moved again');
  CheckEquals(1, FRig.Client.Sockets.Count, 'no socket kept for the path given up');
  FRig.Client.ReleasePath(FClient, LPath);
end;

procedure TTestQuicNetEngineMigration.TestAnIpv4ClientCannotLeaveFromIpv6;
var
  LRequest: TQuicNetRequest;
begin
  Connected;
  LRequest := FRig.Client.Rebind(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv6, 0), False);
  FRig.PumpUntilQuiet;
  CheckEquals(Ord(TQuicNetFailureKind.BadArgument),
    Ord(FRig.Client.Take(LRequest).Kind), 'refused');
  CheckEquals(1, FRig.Client.Sockets.Count, 'no socket');
  CheckEquals(TSupportQuicNetPair.ClientPort, FClient.Info.Local.Port, 'nothing changed');
end;

initialization
{$IFDEF FPC}
  RegisterTest(TTestQuicNetEngineMigration);
  RegisterTest(TTestQuicNetEngine);
  RegisterTest(TTestQuicNetEngineVerdicts);
  RegisterTest(TTestQuicNetEngineDatagrams);
  RegisterTest(TTestQuicNetEngineEcn);
  RegisterTest(TTestQuicNetEnginePlans);
{$ELSE}
  RegisterTest(TTestQuicNetEngine.Suite);
  RegisterTest(TTestQuicNetEngineVerdicts.Suite);
  RegisterTest(TTestQuicNetEngineDatagrams.Suite);
  RegisterTest(TTestQuicNetEngineEcn.Suite);
  RegisterTest(TTestQuicNetEnginePlans.Suite);
  RegisterTest(TTestQuicNetEngineMigration.Suite);
{$ENDIF FPC}

end.
