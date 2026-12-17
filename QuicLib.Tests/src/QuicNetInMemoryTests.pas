{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicNetInMemoryTests;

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
  QlpQuicSystemTime,
  QlpArrayUtilities,
  QlpDatagramQueue,
  QlpIQuicConfig,
  QlpQuicConfigTypes,
  QlpQuicConfigBuilders,
  QlpQuicTlsTypes,
  QlpIQuicPeerVerdict,
  QlpIQuicMonotonicClock,
  QlpIQuicTraceSink,
  QlpIQuicNetSocket,
  QlpQuicNetExceptions,
  QlpQuicNetTypes,
  QlpIQuicHostResolver,
  QlpITokenStore,
  QlpIQuicNet,
  QlpQuicClient,
  QlpQuicServer,
  SupportQuicCrypto,
  SupportQuicTls,
  SupportQuicNet,
  SupportQuicNetEngine,
  QuicLibTestBase;

type
  /// <summary>What the network suites share.</summary>
  TQuicNetLayerTestCaseBase = class abstract(TQuicLibTestCaseBase)
  protected
  const
    // certificate_unknown, as a CRYPTO_ERROR
    CryptoCertificateUnknown = UInt64($012E);
    ConnectionRefused = UInt64($02);
  protected
  var
    FPair: TSupportQuicNetPair;
    procedure TearDown; override;
    /// <summary>A pair whose server takes AWindow bytes of a stream, and whose client holds at
    /// most AUnsent bytes of a stream that the core has not taken, so that a write meets a full
    /// buffer.</summary>
    procedure OpenSmallWindow(AWindow, AUnsent: Int32);
    /// <summary>Holds the I/O thread of ASocket where it waits; the test resumes it.</summary>
    procedure Hold(ASocket: TSupportQuicMemorySocket);
    /// <summary>Waits until the I/O thread of ASocket has made a whole pass that began now: it
    /// took what was posted and delivered before, and flushed what that produced.</summary>
    procedure Quiesce(ASocket: TSupportQuicMemorySocket);
    /// <summary>Gives a datagram of the thread of AFirst to the thread of AOther and its
    /// answer back: a pass of AFirst, one of AOther and another of AFirst.</summary>
    procedure RoundTrip(AFirst, AOther: TSupportQuicMemorySocket);
    /// <summary>The bytes AStream has to read now: it reads until nothing more comes.</summary>
    function Buffered(const AStream: IQuicNetStream): Int32;
    /// <summary>Waits until the I/O thread of ASender has made a pass that began now, and
    /// checks that what it sent is in the inbox of AReceiver.</summary>
    procedure WaitForFlight(ASender, AReceiver: TSupportQuicMemorySocket);
    /// <summary>Raises EQuicNetConnectionLost, whose error it gives.</summary>
    function LostBy(const ACall: TThreadMethod; const AName: string): TQuicConnectionError;
    /// <summary>Whether ACall raises an exception of AClass.</summary>
    procedure CheckRaises(const ACall: TThreadMethod; AClass: TClass; const AName: string);
  end;

  /// <summary>The client and server over memory sockets: the network is removed, not
  /// time.</summary>
  TTestQuicNetInMemory = class(TQuicNetLayerTestCaseBase)
  strict private
  var
    FConnection, FPeer, FThird: IQuicNetConnection;
    FStream, FPeerStream: IQuicNetStream;
    FStopTrickle: TEvent;
    FBuffer: TBytes;
    FCount: Int32;
    FEventTaken: Boolean;
    // what the writing thread of a test found
    FWriteRaised: TClass;
    FBoundedRaised: TClass;
    FWriteCode: UInt64;
    // the server name and the sink factory of the refused connects
    FServerName: string;
    // the early streams a test hands to ConnectEarly, and the streams it opened
    FEarly: TArray<TQuicNetEarlyStream>;
    FOpened: TArray<IQuicNetStream>;
    procedure ConnectAndAccept;
    // ACount streams of ASize bytes each, each of its own pattern
    procedure MakeEarly(ACount, ASize: Int32; AFinish: Boolean);
    // whether ADatagram holds an Initial packet followed by a 0-RTT one
    function CoalescesZeroRttWithInitial(const ADatagram: TBytes): Boolean;
    // whether one of the first ACount datagrams the client sent does
    function SomeDatagramCoalescesZeroRtt(ACount: Int32): Boolean;
    // the index in FEarly of the stream the client opened with AId
    function EarlyIndexOf(AId: UInt64): Int32;
    // the early bytes of AStream, ACount of them; when AEnded, the stream ends after them
    function ReadEarlyExactly(const AStream: IQuicNetStream; ACount: Int32;
      AEnded: Boolean): TBytes;
    // a pair whose server takes AWindow bytes of a stream and both sides attempt 0-RTT
    procedure OpenEarlyWindow(AWindow: Int32);
    // a client with a ticket whose early streams a second server rejects: FEarly holds ACount
    // streams of ASize bytes, the last one finished
    procedure CheckRejectedEarlyStreams(ACount, ASize: Int32);
    procedure DoConnectEarlyStreams;
    procedure DoConnectEarlyShort;
    procedure DoConnectEarlyNamed;
    procedure DoConnectEarlyWithoutFamily;
    // the server's next ACount streams hold, as early data, the bytes of FEarly
    procedure CheckEarlyBytes(ACount: Int32);
    // the same through Read, to the end of each stream
    procedure CheckLaterBytes(ACount: Int32);
    // waits until the client socket has sent a datagram
    procedure WaitForSend;
    // writes FBuffer in pieces until it raises, FCount being what the writes returned
    procedure DoWriteToTheEnd;
    procedure DoWaitAcknowledgedUnbounded;
    procedure DoWaitAcknowledgedBounded;
    procedure DoCloseThePeer;
    procedure DoResetAndStop;
    // a writer waits for room, and another thread ends the send part
    procedure CheckABlockedWriterIsEnded(AFinish: Boolean);
    procedure DoReadEarly;
    procedure DoReadEarlyShort;
    procedure DoReadPeerShort;
    procedure DoReadPeerOnce;
    // a client holding a 0-RTT ticket, and a server whose handshake cannot complete: FStream is
    // its first stream
    procedure EarlyClient(const AClock: IQuicMonotonicClock = nil);
    // writes and waits until the client socket has sent, giving the number of that datagram
    function WriteEarly(const AData: TBytes; AOffset, ACount: Int32): Int32;
    // the early bytes up to ACount of FBuffer, from FCount on
    procedure ReadEarlyUpTo(ACount: Int32);
    // the same through Read
    procedure ReadPeerUpTo(ACount: Int32);
    procedure AcceptEarlyStream;
    procedure DoWaitEvent;
    procedure DoReadStopped;
    procedure DoConnectNamed;
    // straight into FStream: a function result could stay referenced until the caller returns
    // in a routine of its own, so that no temporary of the call keeps the handle
    procedure ConnectEarlyIntoField(APort: UInt16);
    procedure OpenStreamIntoField(ADirection: TQuicStreamDirection);
    procedure DoReadOnce;
    procedure DoWriteOnce;
    procedure DoReadToEndOfNothing;
    procedure DoReadToEndOfThePeer;
    procedure DoReadToEndOfTheStream;
    // a byte at a time, then the end, unless FStopTrickle is set first
    procedure DoTrickle;
    procedure DoWriteWithoutBound;
    // a Write that must time out: the bytes it says the stream took
    function TakenBeforeTimeout(const AStream: IQuicNetStream; const AData: TBytes;
      AOffset, ACount: Int32): Int32;
    procedure DoWaitRead;
    procedure DoReadShort;
    procedure DoWaitHandshake;
    procedure DoOpenStream;
    procedure DoOpenNoStreams;
    procedure DoNextEvent;
    procedure DoReadPeer;
    procedure DoConnectParking;
    procedure DoConnectThird;
    procedure DoConnectGivingUp;
    // a pair whose server lets the client open ALimit bidirectional streams
    procedure OpenWithBidiLimit(ALimit: UInt64);
    // a client resuming against FPair's server, held so that nothing of it answers
    procedure Earn(const AClient: IQuicClient; AServerPort: UInt16;
      const AServer: IQuicServer);
  protected
    procedure TearDown; override;
  published
    procedure TestAConnectionCarriesAStreamBothWays;
    procedure TestInfoTellsOfTheConnection;
    procedure TestUnidirectionalStreamsAndStreamLimit;
    procedure TestAPeerThatResetsStreamsCannotOutrunTheServersAccept;
    procedure TestAPeerThatStopsStreamsCannotOutrunTheServersAccept;
    procedure TestAClientWithoutAResolverRejectsTheServerCertificate;
    procedure TestAServerWithoutAResolverClosesOnlyThatConnection;
    procedure TestZeroRttIsAcceptedThroughConnectEarly;
    procedure TestARejectedZeroRttStreamNeverReachesTheNewOne;
    procedure TestEarlyStreamsLeaveWithTheClientHello;
    procedure TestEarlyBytesAreAllInZeroRttWithASlowEngineAndCaller;
    procedure TestEarlyStreamsOpenOnlyUpToTheRememberedLimit;
    procedure TestEarlyBytesTheCoreTookAreNotCountedAsUnsent;
    procedure TestWithoutATicketTheEarlyBytesGoAfterTheHandshake;
    procedure TestARejectedTicketDropsTheEarlyBytes;
    procedure TestAStreamFinishedByConnectEarlyIsAcknowledged;
    procedure TestCloseAndTheOtherGiveUpCallsDoNothingOnWhatIsGone;
    procedure TestARejectedTicketDropsTheEarlyBytesBeyondTheWindow;
    procedure TestEarlyBytesBeyondTheRememberedWindowGoAfterTheHandshake;
    procedure TestEarlyStreamsOfBothDirectionsAndWithoutBytes;
    procedure TestAnEarlyStreamThatIsNotFinishedTakesALaterWrite;
    procedure TestAnEarlyConnectThatTimesOutLeavesNothing;
    procedure TestAnEarlyConnectThatTheServerRefusesLeavesNothing;
    procedure TestShutdownRacingAnEarlyConnect;
    procedure TestShutdownRacingAnEarlyConnectWithATicket;
    procedure TestEarlyConnectArgumentsAreChecked;
    procedure TestAClientInitiatedKeyUpdate;
    procedure TestTheEventQueueIsBounded;
    procedure TestTheAcceptBacklogRefusesTheNext;
    procedure TestSilentClientsDoNotStopARealClient;
    procedure TestInvalidLimitsAreRefused;
    procedure TestEqualEventsAreKeptOnce;
    procedure TestALocalCloseIsReportedWithoutAnEvent;
    procedure TestAPeerResetAndStopSendingReachTheCaller;
    procedure TestMisuseIsRefused;
    procedure TestReleasingAnUnfinishedStreamResetsIt;
    procedure TestReleasingAFinishedStreamSendsTheEnd;
    procedure TestReleasingAnUnreadStreamStopsIt;
    procedure TestReleasingTheLastHandleClosesTheConnection;
    procedure TestAStreamHandleThatGoesLastClosesTheConnection;
    procedure TestAConnectThatGaveUpClosesItsConnection;
    procedure TestAStreamRejectedInZeroRttStillClosesTheConnectionWhenItGoesLast;
    procedure TestTimeoutsAgainstASilentPeer;
    procedure TestAnIdleConnectionIsLost;
    procedure TestARetriedClientIsReported;
    procedure TestEarlyBytesBehindAGapAreWaitedFor;
    procedure TestEarlyBytesThatFollowTheFirstAreWaitedFor;
    procedure TestALateZeroRttPacketAfterTheHandshakeIsReadByRead;
    procedure TestAnEndAfterTheEarlyBytesEndsTheEarlyDataBeforeTheHandshake;
    procedure TestAnImplicitlyOpenedStreamWaitsForItsEarlyBytes;
    procedure TestAReaderThatOnlyCallsReadGetsNothingBeforeTheHandshake;
    procedure TestALostConnectionBeforeTheHandshakeIsNotAnEnd;
    procedure TestARequestThatEndsOutsideItsEarlyDataEndsWithTheHandshake;
    procedure TestAWaitForAnEventEndsOnceTheConnectionIsClosed;
    procedure TestAReadAfterStopSendingIsRefused;
    procedure TestAConnectRefusedForItsArgumentsFailsAlone;
    procedure TestATimedOutReadLosesNothing;
    procedure TestAReadWritesOnlyItsOwnSpan;
    procedure TestAnEarlyReadWritesOnlyItsOwnSpan;
    procedure TestOneReadTakesAllThatHasArrived;
    procedure TestAWriteReturnsWhileTheIoThreadIsHeld;
    procedure TestAFullBufferTimesOutWithTheExactCount;
    procedure TestReadToEndTakesAWholeStreamUpToItsBound;
    procedure TestReadToEndGivesUpAStreamThatIsTooLong;
    procedure TestReadToEndHasOneBudgetForTheWholeStream;
    procedure TestReadToEndWaitsForTheHandshakeOnAServer;
    procedure TestAWriteWithoutATimeoutWaitsOnAFullBuffer;
    procedure TestAStreamTellsItsDirection;
    procedure TestCloseWithoutArgumentsIsCodeZeroAndNoReason;
    procedure TestAnEarlyRequestIsSentAndAnswered;
    procedure TestFinishFollowsEveryBufferedByte;
    procedure TestResetDiscardsBufferedBytes;
    procedure TestReleasingAFinishedStreamStillDeliversItsBytes;
    procedure TestReleasingAnUnfinishedStreamDiscardsItsBufferedBytes;
    procedure TestAStopReleasesAWriterWaitingForRoom;
    procedure TestWaitAcknowledgedReturnsTrueOnceThePeerAcknowledgedTheEnd;
    procedure TestAnUrgentStreamIsSentBeforeAnEarlierOne;
    procedure TestAnUrgencyOutOfRangeIsRefused;
    procedure TestAStreamWithNothingToSendTakesNoPriority;
    procedure TestWaitAcknowledgedBeforeFinishRaises;
    procedure TestWaitAcknowledgedAfterFinishAndResetRaises;
    procedure TestAResetEndsAWaitAcknowledgedWithoutATimeout;
    procedure TestAResetAfterTheAcknowledgmentLeavesWaitAcknowledgedTrue;
    procedure TestWaitAcknowledgedAfterAPeerStopRaisesStopped;
    procedure TestWaitAcknowledgedTimesOutWhileNothingIsAcknowledged;
    procedure TestFinishFromAnotherThreadEndsAWriterWaitingForRoom;
    procedure TestResetFromAnotherThreadEndsAWriterWaitingForRoom;
    procedure TestTryOpenStreamsOpensManyAtOnce;
    procedure TestTryOpenStreamsOpensWhatThePeersLimitAllows;
    procedure TestTryOpenStreamsWithAHugeCountOpensWhatThePeersLimitAllows;
    procedure TestTryOpenStreamsRefusesACountBelowOne;
    procedure TestEarlyRequestsLeaveInTheFirstFlight;
  end;

  /// <summary>Connect by name through a fake host resolver, over memory sockets. The server's
  /// certificate is for localhost alone, so a client that checks it refuses every other
  /// name, which shows that the address answered was tried.</summary>
  TTestQuicNetConnectByName = class(TQuicNetLayerTestCaseBase)
  strict private
  const
    // a port the memory server does not listen at: the memory network gives every datagram of a
    // lone peer to the server whatever its destination
    OtherPort = 4434;
    // bad_certificate, as a CRYPTO_ERROR
    CryptoBadCertificate = UInt64($012A);
  var
    FResolver: IQuicPeerVerdictResolver;
    FFake: IQuicHostResolver;
    FStore: ITokenStoreFactory;
    function Resolver: TSupportQuicResolver;
    function Fake: TSupportQuicFakeHostResolver;
    function Store: TSupportQuicRecordingTokenStore;
    procedure NamePair;
    // a client whose endpoint keeps its tokens in FStore, and a plain server
    procedure TokenPair;
    // a client that parks the certificate for FResolver, which accepts, and a plain server
    procedure ParkingPair;
    function Address(APort: UInt16): TQuicAddress;
    function IsSentTo(APort: UInt16): Boolean;
    // the call raises EQuicNetResolveFailed of AExpected, whose text holds AMessagePart
    procedure CheckResolveError(const AHost: string; AExpected: TQuicResolveError;
      const AMessagePart: string);
    // the connect to AHost at the server ends with this side refusing its certificate
    procedure CheckCertificateRefused(const AHost: string; ATimeoutMs: Int32);
  protected
    procedure TearDown; override;
  published
    procedure TestConnectByNameAsksTheResolverOnce;
    procedure TestConnectByNameWithoutBudgetPassesZero;
    procedure TestALiteralOrLocalhostNeverReachesTheResolver;
    procedure TestAResolveFailureRaisesItsError;
    procedure TestNoCandidateOfTheSocketFamilyIsNotFound;
    procedure TestARaisingResolverPropagates;
    procedure TestSetHostResolverNilRaises;
    procedure TestSetConnectPolicyChecksTheDelay;
    procedure TestTheCandidateOverloadKeepsTheCallersOrder;
    procedure TestACandidateListConnectsThroughThePlan;
    procedure TestTheFirstPolicyTriesOnlyTheFirstAddress;
    procedure TestTheRacePolicyStartsTheSecondAddress;
    procedure TestConnectEarlyByNameFailsWhenEveryAddressEnds;
    procedure TestConnectEarlyByNameRaisesTheFirstFailure;
    procedure TestTheServerNameIsTheHostWithoutItsDot;
    procedure TestTheTokenStoreIsAskedForTheHostWithoutItsDot;
    procedure TestConnectEarlyByNameAsksTheStoreForTheHostWithoutItsDot;
  end;

  /// <summary>Certificate verdicts through a resolver and the pool of threads that ask
  /// it.</summary>
  TTestQuicNetVerdicts = class(TQuicNetLayerTestCaseBase)
  strict private
  var
    FResolver: IQuicPeerVerdictResolver;
    FConnections: array [0 .. 4] of IQuicNetConnection;
    FAccepted: IQuicNetConnection;
    FReadersStop: Boolean;
    FBeganAt: Int64;
    FQuiescedInCall: Boolean;
    FAcceptedCount: Int32;
    function Resolver: TSupportQuicResolver;
    procedure NewResolver;
    // a pair whose server parks on the client certificate and asks FResolver
    procedure ParkingServerPair(ADeadlineMs: Cardinal; AWorkers, AQueued: Int32;
      const AServerClock: IQuicMonotonicClock = nil);
    // a pair whose client parks on the server certificate and asks AResolver
    procedure ParkingClientPair(ADeadlineMs: Cardinal; ALive: Boolean;
      const ATransport: IQuicTransportConfig; const AResolver: IQuicPeerVerdictResolver;
      const AClock: IQuicMonotonicClock);
    // the client's handshake completes before the server judges its certificate
    procedure Connect(AIndex: Int32);
    procedure DoConnect;
    // a whole pass of the client's I/O thread, at the time the responder moved the clock to
    procedure DoQuiesceClient;
    procedure CheckServerCounts(AOccupied, AQueued: Int32; const AName: string);
    procedure CheckClientIdle(const AName: string);
    // the code the connection was lost with, as the other side sent it
    function LostCode(AIndex: Int32): UInt64;
    function IsLost(AIndex: Int32): Boolean;
    // what a failed wait says of the case: the time since it began, the counts of the verdict
    // workers and the calls of the resolver
    function VerdictState: string;
    procedure CheckAccepted(const AName: string);
    // reads both counts of the verdict workers until FReadersStop
    procedure DoReadCounts;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestAResolverAcceptsAndSeesTheParkedContext;
    procedure TestAResolverRejectsAsTold;
    procedure TestAResolverThatRaisesRejectsWithInternalError;
    procedure TestAResolverThatIgnoresItsBudgetIsRejectedByTheConnection;
    procedure TestASoftResolverWithASlowResponderAcceptsWithinTheGrace;
    procedure TestAClientConnectsBeforeTheServerRejectsItsCertificate;
    procedure TestABlockedResolverDoesNotDelayAnotherConnection;
    procedure TestABurstOfParksWaitsInTheQueue;
    procedure TestAFullQueueRejectsAtOnce;
    procedure TestAQueuedParkAgesOutAndAWorkerKeepsItsSlot;
    procedure TestAQueuedSoftJobTakenAfterItsBudgetAccepts;
    procedure TestAPeerCloseFreesAQueuedSlot;
    procedure TestAClockThatRaisesOnAVerdictThreadRejectsThatPark;
    procedure TestAVerdictPostedInTimeIsAppliedBeforeItsDeadline;
    procedure TestAFirstJobRunsOnce;
    procedure TestVerdictsPostedTogetherAreAllApplied;
    procedure TestTheVerdictCountsAreReadFromManyThreads;
  end;

  /// <summary>The datagrams of a connection over memory sockets, with the I/O threads of a
  /// client and a server: the bounds, the waits and the end of a connection.</summary>
  TTestQuicNetDatagrams = class(TQuicNetLayerTestCaseBase)
  strict private
  const
    SmallLength = 100;
    // the least a bound may be, and the datagrams of SmallLength bytes it holds
    Bound = 4096;
    BoundDatagrams = Bound div (SmallLength + TDatagramQueue.EntryCharge);
  var
    FConnection, FPeer: IQuicNetConnection;
    // the connection the methods that a thread or CheckRaises runs act on
    FSubject: IQuicNetConnection;
    FDatagram: TBytes;
    FResult: TQuicDatagramSendResult;
    FSendMs: Int32;
    // a connection whose client holds at most AUnsent charged bytes of datagrams to send, with
    // 0-RTT in both when AEarly
    procedure OpenPair(AClientFrame, AServerFrame: UInt64; AUnsent: Int32;
      AEarly: Boolean = False);
    // a first connection, closed, after which the client holds a ticket
    procedure Earn;
    procedure ConnectAndAccept;
    function Numbered(ALength: Int32; AIndex: Byte): TBytes;
    // the next datagram of AConnection, waiting for it
    function Next(const AConnection: IQuicNetConnection): TBytes;
    // fills the client's bound while its I/O thread is held; the datagrams are numbered from 0
    procedure FillTheBound;
    procedure DoSendWaiting;
    procedure DoReceiveNow;
    procedure DoSendOutsideTheData;
    procedure DoSendNegativeCount;
    procedure DoSendAfterTheClose;
    procedure DoReceiveAfterTheClose;
  protected
    procedure TearDown; override;
  published
    procedure TestDatagramsGoBothWaysInOrder;
    procedure TestAPeerWithoutDatagramsAndOneThatIsTooLargeAreRefused;
    procedure TestASendWaitsOnlyWhileTheBoundIsFull;
    procedure TestAWaitingSendIsReleasedByRoom;
    procedure TestAWaitingSendEndsWithTheConnection;
    procedure TestAReceiveWaitsAndTimesOut;
    procedure TestALostConnectionKeepsWhatArrived;
    procedure TestACloseOfThisSideRaises;
    procedure TestTheReceiveBoundDropsTheOldestAndInfoCountsThem;
    procedure TestMisuseAndLimitsAreRefused;
    procedure TestTheBoundIsExactAtItsLimit;
    procedure TestAnEarlyConnectionKnowsItsSizeAtOnce;
    procedure TestAClosedOwnerRaisesAndTheSizeAnswers;
  end;

implementation

const
  ShortMs = 100;
  MicrosPerMilli = 1000;
  // a stream window small enough for a few writes to fill
  SmallWindow = 4096;
  // what a read's array holds where nothing was read
  Untouched = $AA;
  // internal_error and bad_certificate, as CRYPTO_ERRORs
  CryptoInternalError = UInt64($0150);
  CryptoBadCertificate = UInt64($012A);
  BadCertificateAlert = Byte(42);
  // the budget of a connect that gives up
  GiveUpMs = 500 * TSupportQuicNetScale.Time;

{ TQuicNetLayerTestCaseBase }

procedure TQuicNetLayerTestCaseBase.TearDown;
begin
  FreeAndNil(FPair);
  inherited TearDown;
end;

procedure TQuicNetLayerTestCaseBase.OpenSmallWindow(AWindow, AUnsent: Int32);
var
  LTransport: IQuicTransportConfigBuilder;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LLimits: TQuicNetLimits;
begin
  LTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LTransport.WithStreamWindow(AWindow);
  TSupportQuicNetConfigs.Client(False, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.ServerWithTransport(LTransport.Build, LServerEndpoint, LServerConfig);
  FPair := TSupportQuicNetPair.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  LLimits := TQuicNetLimits.Default;
  LLimits.MaxUnsentPerStream := AUnsent;
  FPair.Client.SetLimits(LLimits);
end;

procedure TQuicNetLayerTestCaseBase.Hold(ASocket: TSupportQuicMemorySocket);
var
  LEndsAt: Int64;
begin
  ASocket.Stall;
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  while (not ASocket.Stalled) and (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    Sleep(1);
  CheckTrue(ASocket.Stalled, 'the thread is held');
end;

procedure TQuicNetLayerTestCaseBase.Quiesce(ASocket: TSupportQuicMemorySocket);
begin
  CheckTrue(ASocket.Quiesce(TSupportQuicNetPair.TimeoutMs),
    'the I/O thread made a whole pass, with at most one batch in its inbox');
end;

function TQuicNetLayerTestCaseBase.Buffered(const AStream: IQuicNetStream): Int32;
var
  LBuffer: TBytes;
  LTaken: Int32;
begin
  Result := 0;
  SetLength(LBuffer, 4096);
  try
    repeat
      LTaken := AStream.Read(LBuffer, 0, System.Length(LBuffer), ShortMs);
      Inc(Result, LTaken);
    until LTaken = 0;
  except
    on EQuicNetReadTimeout do
      Exit;
  end;
end;

procedure TQuicNetLayerTestCaseBase.RoundTrip(AFirst, AOther: TSupportQuicMemorySocket);
begin
  Quiesce(AFirst);
  Quiesce(AOther);
  Quiesce(AFirst);
end;

procedure TQuicNetLayerTestCaseBase.WaitForFlight(ASender, AReceiver: TSupportQuicMemorySocket);
begin
  Quiesce(ASender);
  CheckTrue(AReceiver.Waiting > 0, 'the flight arrives');
end;

function TQuicNetLayerTestCaseBase.LostBy(const ACall: TThreadMethod;
  const AName: string): TQuicConnectionError;
var
  LRaised: Boolean;
begin
  Result := Default(TQuicConnectionError);
  LRaised := False;
  try
    ACall;
  except
    on E: EQuicNetConnectionLost do
    begin
      LRaised := True;
      Result := E.Error;
    end;
  end;
  CheckTrue(LRaised, AName);
end;

procedure TQuicNetLayerTestCaseBase.CheckRaises(const ACall: TThreadMethod; AClass: TClass;
  const AName: string);
var
  LClass: string;
begin
  LClass := 'nothing';
  try
    ACall;
  except
    on E: Exception do
      if E.ClassType = AClass then
        Exit
      else
        LClass := E.ClassName + ': ' + E.Message;
  end;
  Fail(AName + ': ' + AClass.ClassName + ' expected, got ' + LClass);
end;

{ TTestQuicNetInMemory }

procedure TTestQuicNetInMemory.TearDown;
begin
  FOpened := nil;
  FStream := nil;
  FPeerStream := nil;
  FConnection := nil;
  FPeer := nil;
  FThird := nil;
  inherited TearDown;
end;

procedure TTestQuicNetInMemory.ConnectAndAccept;
begin
  FConnection := FPair.Connect;
  FPeer := FPair.Accept;
end;

procedure TTestQuicNetInMemory.ConnectEarlyIntoField(APort: UInt16);
begin
  FConnection := TSupportQuicNetStreams.ConnectEarly(FPair.Client,
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, APort),
    TSupportQuicNetConfigs.ServerName, TSupportQuicNetPair.TimeoutMs);
end;

procedure TTestQuicNetInMemory.OpenStreamIntoField(ADirection: TQuicStreamDirection);
begin
  CheckTrue(FConnection.TryOpenStream(ADirection, TSupportQuicNetPair.TimeoutMs, FStream),
    'opened');
end;

procedure TTestQuicNetInMemory.DoReadOnce;
begin
  FCount := FStream.Read(FBuffer, 0, System.Length(FBuffer), TSupportQuicNetPair.TimeoutMs);
end;

procedure TTestQuicNetInMemory.DoReadShort;
begin
  FCount := FStream.Read(FBuffer, 0, System.Length(FBuffer), ShortMs);
end;

procedure TTestQuicNetInMemory.DoReadPeer;
begin
  FCount := FPeerStream.Read(FBuffer, 0, System.Length(FBuffer),
    TSupportQuicNetPair.TimeoutMs);
end;

function TTestQuicNetInMemory.TakenBeforeTimeout(const AStream: IQuicNetStream;
  const AData: TBytes; AOffset, ACount: Int32): Int32;
begin
  Result := -1;
  try
    AStream.Write(AData, AOffset, ACount, ShortMs);
  except
    on E: EQuicNetWriteTimeout do
      Result := E.BytesWritten;
  end;
  CheckTrue(Result >= 0, 'the write times out');
end;

procedure TTestQuicNetInMemory.DoReadToEndOfNothing;
begin
  FPeerStream.ReadToEnd(0, ShortMs);
end;

procedure TTestQuicNetInMemory.DoReadToEndOfThePeer;
begin
  FPeerStream.ReadToEnd(100, ShortMs);
end;

procedure TTestQuicNetInMemory.DoReadToEndOfTheStream;
begin
  FStream.ReadToEnd(100, ShortMs);
end;

procedure TTestQuicNetInMemory.DoTrickle;
const
  // together ten times the budget of the reader
  Count = 30;
var
  LByte: TBytes;
  LI: Int32;
begin
  LByte := TSupportQuicNetStreams.Pattern(1, 2);
  for LI := 1 to Count do
  begin
    if FStopTrickle.WaitFor(ShortMs div 3) = wrSignaled then
      Exit;
    FStream.Write(LByte, 0, 1, TSupportQuicNetPair.TimeoutMs);
  end;
  FStream.Finish;
end;

procedure TTestQuicNetInMemory.DoWriteWithoutBound;
begin
  FStream.Write(FBuffer, 0, System.Length(FBuffer), 0);
end;

procedure TTestQuicNetInMemory.TestReadToEndTakesAWholeStreamUpToItsBound;
const
  Total = 30000;
var
  LData: TBytes;
  LI, LBound: Int32;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  LData := TSupportQuicNetStreams.Pattern(Total, 7);
  for LI := 0 to 1 do
  begin
    if LI = 0 then
      LBound := Total
    else
      LBound := High(Int32);
    FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
    TSupportQuicNetStreams.Send(FStream, LData, True);
    FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
    CheckEqualBytes('every byte', LData,
      FPeerStream.ReadToEnd(LBound, TSupportQuicNetPair.TimeoutMs));
    CheckEquals(0, System.Length(FPeerStream.ReadToEnd(1, TSupportQuicNetPair.TimeoutMs)),
      'nothing after the end');
  end;
  CheckRaises(DoReadToEndOfNothing, EQuicArgumentException, 'a bound below 1');
end;

procedure TTestQuicNetInMemory.TestReadToEndGivesUpAStreamThatIsTooLong;
var
  LRaised: Boolean;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  TSupportQuicNetStreams.Send(FStream, TSupportQuicNetStreams.Pattern(101, 2), True);
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  LRaised := False;
  try
    FPeerStream.ReadToEnd(100, TSupportQuicNetPair.TimeoutMs);
  except
    on EQuicNetStreamTooLong do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'one byte too many');
end;

procedure TTestQuicNetInMemory.TestReadToEndHasOneBudgetForTheWholeStream;
var
  LWriter: TSupportQuicCallThread;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  TSupportQuicNetStreams.Send(FStream, TSupportQuicNetStreams.Pattern(1, 2), False);
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  FStopTrickle := TEvent.Create(nil, True, False, '');
  try
    // bytes keep coming well within the timeout, so only a budget for the whole call runs out
    LWriter := TSupportQuicCallThread.Create(DoTrickle);
    try
      CheckRaises(DoReadToEndOfThePeer, EQuicNetReadTimeout, 'no end in time');
    finally
      FStopTrickle.SetEvent;
      LWriter.Free;
    end;
  finally
    FreeAndNil(FStopTrickle);
  end;
end;

procedure TTestQuicNetInMemory.TestAWriteWithoutATimeoutWaitsOnAFullBuffer;
const
  Limit = 1000;
  Total = 5000;
var
  LLimits: TQuicNetLimits;
  LWriter: TSupportQuicCallThread;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  LLimits := TQuicNetLimits.Default;
  LLimits.MaxUnsentPerStream := Limit;
  FPair.Client.SetLimits(LLimits);
  FBuffer := TSupportQuicNetStreams.Pattern(Total, 3);
  LWriter := nil;
  try
    // the I/O thread is held, so that the buffer stays full
    Hold(FPair.ClientSocket);
    try
      LWriter := TSupportQuicCallThread.Create(DoWriteWithoutBound);
      CheckFalse(LWriter.Returned(ShortMs), 'the write waits');
    finally
      FPair.ClientSocket.Resume;
    end;
    CheckTrue(LWriter.Returned(TSupportQuicNetPair.TimeoutMs), 'and ends once there is room');
    CheckTrue(LWriter.RaisedClass = nil, 'without raising');
  finally
    LWriter.Free;
  end;
  FStream.Finish;
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  CheckEqualBytes('every byte', FBuffer, TSupportQuicNetStreams.ReceiveAll(FPeerStream));
end;

procedure TTestQuicNetInMemory.TestReadToEndWaitsForTheHandshakeOnAServer;
var
  LData: TBytes;
begin
  FPair := TSupportQuicNetPair.Create(True);
  Earn(FPair.Client, TSupportQuicNetPair.ServerPort, FPair.Server);
  FPair.ServerSocket.SetWritable(False);
  FConnection := TSupportQuicNetStreams.ConnectEarly(FPair.Client,
    FPair.ServerAddress, TSupportQuicNetConfigs.ServerName, TSupportQuicNetPair.TimeoutMs);
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  LData := TSupportQuicNetStreams.Pattern(60, 4);
  TSupportQuicNetStreams.Send(FStream, LData, True);
  FPeer := FPair.Accept;
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  CheckRaises(DoReadToEndOfThePeer, EQuicNetReadTimeout, 'nothing before the handshake');
  FPair.ServerSocket.SetWritable(True);
  CheckEqualBytes('all of it after', LData,
    FPeerStream.ReadToEnd(100, TSupportQuicNetPair.TimeoutMs));
end;

procedure TTestQuicNetInMemory.TestAStreamTellsItsDirection;
var
  LBoth: IQuicNetStream;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  // held, so that releasing it sends the peer nothing
  LBoth := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  CheckEquals(Ord(TQuicStreamDirection.Bidirectional), Ord(LBoth.Direction), 'opened both ways');
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Unidirectional);
  CheckEquals(Ord(TQuicStreamDirection.Unidirectional), Ord(FStream.Direction), 'opened one way');
  TSupportQuicNetStreams.Send(FStream, TBytes.Create(1), True);
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  CheckEquals(Ord(TQuicStreamDirection.Unidirectional), Ord(FPeerStream.Direction),
    'accepted one way');
end;

procedure TTestQuicNetInMemory.TestCloseWithoutArgumentsIsCodeZeroAndNoReason;
var
  LError: TQuicConnectionError;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FConnection.Close;
  CheckTrue(FPeer.WaitClosed(TSupportQuicNetPair.TimeoutMs), 'the peer sees the close');
  LError := FPeer.Info.Error;
  CheckEquals(Ord(TQuicConnectionErrorKind.ApplicationPeer), Ord(LError.Kind), 'by the peer');
  CheckEqualsUInt64(0, LError.Code, 'code 0');
  CheckEquals(0, System.Length(LError.Reason), 'no reason');
end;

procedure TTestQuicNetInMemory.TestAnEarlyRequestIsSentAndAnswered;
var
  LData: TBytes;
  LStreams: TArray<IQuicNetStream>;
begin
  FPair := TSupportQuicNetPair.Create(True);
  Earn(FPair.Client, TSupportQuicNetPair.ServerPort, FPair.Server);
  LData := TSupportQuicNetStreams.Pattern(200, 9);
  FConnection := FPair.Client.ConnectEarly(FPair.ServerAddress,
    TSupportQuicNetConfigs.ServerName, [TQuicNetEarlyStream.Request(LData)],
    TSupportQuicNetPair.TimeoutMs, LStreams);
  CheckEquals(1, System.Length(LStreams), 'one stream');
  FPeer := FPair.Accept;
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  CheckEqualBytes('the request, finished', LData,
    FPeerStream.ReadToEnd(1000, TSupportQuicNetPair.TimeoutMs));
  TSupportQuicNetStreams.Send(FPeerStream, LData, True);
  CheckEqualBytes('the answer', LData,
    LStreams[0].ReadToEnd(1000, TSupportQuicNetPair.TimeoutMs));
  CheckEquals(Ord(TQuicEarlyDataState.Accepted), Ord(FConnection.Info.Connection.EarlyData),
    'in 0-RTT');
end;

procedure TTestQuicNetInMemory.DoWriteOnce;
begin
  FStream.Write(FBuffer, 0, System.Length(FBuffer), TSupportQuicNetPair.TimeoutMs);
end;

procedure TTestQuicNetInMemory.DoWaitRead;
begin
  FCount := FStream.Read(FBuffer, 0, System.Length(FBuffer), 0);
end;

procedure TTestQuicNetInMemory.DoWaitHandshake;
begin
  FConnection.WaitHandshake(TSupportQuicNetPair.TimeoutMs);
end;

procedure TTestQuicNetInMemory.DoOpenStream;
begin
  FConnection.TryOpenStream(TQuicStreamDirection.Bidirectional, ShortMs, FStream);
end;

procedure TTestQuicNetInMemory.DoOpenNoStreams;
var
  LStreams: TArray<IQuicNetStream>;
begin
  FConnection.TryOpenStreams(TQuicStreamDirection.Bidirectional, 0, ShortMs, LStreams);
end;

procedure TTestQuicNetInMemory.DoNextEvent;
var
  LEvent: TQuicConnectionEvent;
begin
  FConnection.TryNextEvent(LEvent);
end;

procedure TTestQuicNetInMemory.TestAConnectionCarriesAStreamBothWays;
var
  LData: TBytes;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  CheckEqualsUInt64(0, FStream.Id, 'the first stream of the client');
  LData := TSupportQuicNetStreams.Pattern(300000, 3);
  TSupportQuicNetStreams.Send(FStream, LData, True);
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  CheckEqualsUInt64(0, FPeerStream.Id, 'the same stream');
  CheckEqualBytes('to the server', LData, TSupportQuicNetStreams.ReceiveAll(FPeerStream));
  LData := TSupportQuicNetStreams.Pattern(100000, 9);
  TSupportQuicNetStreams.Send(FPeerStream, LData, True);
  CheckEqualBytes('to the client', LData, TSupportQuicNetStreams.ReceiveAll(FStream));
  FBuffer := nil;
  SetLength(FBuffer, 16);
  DoReadOnce;
  CheckEquals(0, FCount, 'the end again');
end;

procedure TTestQuicNetInMemory.TestInfoTellsOfTheConnection;
var
  LInfo, LPeer: TQuicNetConnectionInfo;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  LInfo := FConnection.Info;
  LPeer := FPeer.Info;
  CheckEquals(Ord(TQuicConnectionState.Established), Ord(LInfo.State), 'established');
  CheckEquals(Ord(TQuicConnectionErrorKind.None), Ord(LInfo.Error.Kind), 'no error');
  CheckEquals(Ord(TQuicEarlyDataState.NotAttempted), Ord(LInfo.Connection.EarlyData),
    'no early data');
  CheckEquals(Ord(TQuicSide.Client), Ord(LInfo.Connection.Side), 'a client');
  CheckEquals(Ord(TQuicSide.Server), Ord(LPeer.Connection.Side), 'a server');
  CheckEquals(TSupportQuicNetConfigs.ServerName, LInfo.Connection.ServerName, 'the name asked');
  CheckEquals(TSupportQuicNetConfigs.ServerName, LPeer.Connection.ServerName, 'the name offered');
  CheckFalse(LPeer.Retried, 'no retry');
  CheckTrue(LInfo.Connection.Stats.PacketsSent > 0, 'the packets sent');
  CheckTrue(LPeer.Connection.Stats.DatagramsReceived > 0, 'the datagrams received');
  CheckTrue(System.Length(LInfo.Connection.PeerCertificates) > 0, 'the chain');
  CheckEqualsUInt64(0, UInt64(LInfo.DroppedEvents), 'nothing dropped');
  CheckEquals(TSupportQuicNetPair.ServerPort, FPair.Server.LocalAddress.Port, 'bound');
  CheckEquals(TSupportQuicNetPair.ClientPort, LPeer.Connection.Remote.Port,
    'the client');
  // what is handed out is a copy
  LInfo.Connection.PeerCertificates[0][0] := Byte(not LInfo.Connection.PeerCertificates[0][0]);
  CheckFalse(SameBytes(LInfo.Connection.PeerCertificates[0],
    FConnection.Info.Connection.PeerCertificates[0]), 'a copy');
end;

procedure TTestQuicNetInMemory.TestUnidirectionalStreamsAndStreamLimit;
var
  LTransport: IQuicTransportConfigBuilder;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LFirst, LSecond: IQuicNetStream;
  LData: TBytes;
begin
  LTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LTransport.WithMaxStreamsUni(1);
  TSupportQuicNetConfigs.Client(False, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.ServerWithTransport(LTransport.Build, LServerEndpoint,
    LServerConfig);
  FPair := TSupportQuicNetPair.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  ConnectAndAccept;
  LFirst := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Unidirectional);
  CheckFalse(FConnection.TryOpenStream(TQuicStreamDirection.Unidirectional, ShortMs, LSecond),
    'the limit');
  CheckTrue(LSecond = nil, 'no stream');
  LData := TSupportQuicNetStreams.Pattern(10, 1);
  TSupportQuicNetStreams.Send(LFirst, LData, True);
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  CheckEqualBytes('the data', LData, TSupportQuicNetStreams.ReceiveAll(FPeerStream));
  // the stream read to its end gives the peer room again
  CheckTrue(FConnection.TryOpenStream(TQuicStreamDirection.Unidirectional,
    TSupportQuicNetPair.TimeoutMs, LSecond), 'once the first is done');
end;

procedure TTestQuicNetInMemory.TestAPeerThatResetsStreamsCannotOutrunTheServersAccept;
const
  Limit = 4;
var
  LTransport: IQuicTransportConfigBuilder;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LStream, LTaken: IQuicNetStream;
  LOpened, LAccepted, LI: Int32;
  LBuffer: TBytes;
  LCode: UInt64;
begin
  LTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LTransport.WithMaxStreamsUni(Limit);
  TSupportQuicNetConfigs.Client(False, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.ServerWithTransport(LTransport.Build, LServerEndpoint,
    LServerConfig);
  FPair := TSupportQuicNetPair.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  ConnectAndAccept;
  // the client opens a stream and resets it at once, as often as the server lets it, while the
  // server application accepts nothing
  LOpened := 0;
  for LI := 1 to 6 * Limit do
    if FConnection.TryOpenStream(TQuicStreamDirection.Unidirectional, ShortMs, LStream) then
    begin
      Inc(LOpened);
      LStream.Reset(7);
      LStream := nil;
    end;
  // the server holds the streams it has taken and leaves the rest to the core, which gives
  // no place back for them: the client is stopped after two rounds of the limit
  CheckTrue(LOpened >= Limit, 'the streams within the limit opened');
  CheckTrue(LOpened <= 2 * Limit, 'the flood is bounded by the limit of the server');
  // every one that was opened reaches the application, as a stream reset by the peer
  LAccepted := 0;
  LBuffer := nil;
  SetLength(LBuffer, 16);
  while FPeer.TryAcceptStream(TSupportQuicNetPair.TimeoutMs, LTaken) do
  begin
    Inc(LAccepted);
    // the streams the core still held when the peer reset them are told of it too
    LCode := 0;
    try
      LTaken.Read(LBuffer, 0, System.Length(LBuffer), TSupportQuicNetPair.TimeoutMs);
      Fail('stream ' + IntToStr(LAccepted) + ' was not reset');
    except
      on E: EQuicNetStreamReset do
        LCode := E.ErrorCode;
    end;
    CheckEqualsUInt64(7, LCode, 'the reset code of stream ' + IntToStr(LAccepted));
    LTaken := nil;
    if LAccepted = LOpened then
      Break;
  end;
  CheckEquals(LOpened, LAccepted, 'each stream was handed over');
  // and the connection lives: what the application took gives the client its places back
  CheckTrue(FConnection.TryOpenStream(TQuicStreamDirection.Unidirectional,
    TSupportQuicNetPair.TimeoutMs, LStream), 'room again');
end;

procedure TTestQuicNetInMemory.TestAPeerThatStopsStreamsCannotOutrunTheServersAccept;
const
  Limit = 4;
var
  LTransport: IQuicTransportConfigBuilder;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LStream, LTaken: IQuicNetStream;
  LOpened, LAccepted, LI: Int32;
  LBuffer: TBytes;
  LCode: UInt64;
begin
  LTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LTransport.WithMaxStreamsBidi(Limit);
  TSupportQuicNetConfigs.Client(False, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.ServerWithTransport(LTransport.Build, LServerEndpoint,
    LServerConfig);
  FPair := TSupportQuicNetPair.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  ConnectAndAccept;
  // the client opens a stream, asks the server to stop sending on it and ends its own side, as
  // often as the server lets it, while the server application accepts nothing
  LOpened := 0;
  for LI := 1 to 6 * Limit do
    if FConnection.TryOpenStream(TQuicStreamDirection.Bidirectional, ShortMs, LStream) then
    begin
      Inc(LOpened);
      LStream.StopSending(9);
      LStream.Reset(7);
      LStream := nil;
    end;
  CheckTrue(LOpened >= Limit, 'the streams within the limit opened');
  CheckTrue(LOpened <= 2 * Limit, 'the flood is bounded by the limit of the server');
  LAccepted := 0;
  LBuffer := nil;
  SetLength(LBuffer, 16);
  while FPeer.TryAcceptStream(TSupportQuicNetPair.TimeoutMs, LTaken) do
  begin
    Inc(LAccepted);
    // a write to a stream the peer asked to stop is refused, whether the core held it or not
    LCode := 0;
    try
      LTaken.Write(LBuffer, 0, System.Length(LBuffer), TSupportQuicNetPair.TimeoutMs);
      Fail('a write to stream ' + IntToStr(LAccepted) + ' was taken');
    except
      on E: EQuicNetStreamStopped do
        LCode := E.ErrorCode;
    end;
    CheckEqualsUInt64(9, LCode, 'the stop code of stream ' + IntToStr(LAccepted));
    LTaken := nil;
    if LAccepted = LOpened then
      Break;
  end;
  CheckEquals(LOpened, LAccepted, 'each stream was handed over');
end;

procedure TTestQuicNetInMemory.DoConnectGivingUp;
begin
  FPair.Client.Connect(FPair.ServerAddress, TSupportQuicNetConfigs.ServerName,
    GiveUpMs);
end;

procedure TTestQuicNetInMemory.DoConnectThird;
begin
  FThird := FPair.Client.Connect(FPair.ServerAddress, TSupportQuicNetConfigs.ServerName,
    TSupportQuicNetPair.TimeoutMs);
end;

procedure TTestQuicNetInMemory.DoConnectParking;
begin
  FConnection := FPair.Client.Connect(FPair.ServerAddress,
    TSupportQuicNetConfigs.ServerName, TSupportQuicNetPair.TimeoutMs);
end;

procedure TTestQuicNetInMemory.TestAClientWithoutAResolverRejectsTheServerCertificate;
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LError: TQuicConnectionError;
  LStart: Int64;
begin
  TSupportQuicNetConfigs.ParkingClient(LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  FPair := TSupportQuicNetPair.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  LStart := TQuicSystemTime.MonotonicMicros;
  LError := LostBy(DoConnectParking, 'connect');
  CheckEquals(Ord(TQuicConnectionErrorKind.TransportLocal), Ord(LError.Kind), 'ours');
  CheckEqualsUInt64(CryptoCertificateUnknown, LError.Code, 'certificate_unknown');
  // the verdict deadline is 10 s: a park left to wait for it would end near it
  CheckTrue(TQuicSystemTime.MonotonicMicros - LStart <
    2000 * TSupportQuicNetScale.Time * MicrosPerMilli, 'at once, not at the deadline');
end;

procedure TTestQuicNetInMemory.TestAServerWithoutAResolverClosesOnlyThatConnection;
var
  LClientEndpoint, LServerEndpoint, LPlainEndpoint: IQuicEndpointConfig;
  LClientConfig, LPlainConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LPlain: IQuicClient;
  LSocket: IQuicDatagramSocket;
  LEvent: TQuicConnectionEvent;
  LPlainConnection, LAccepted, LOther: IQuicNetConnection;
begin
  TSupportQuicNetConfigs.CertifiedClient(LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.ParkingServer(LServerEndpoint, LServerConfig);
  FPair := TSupportQuicNetPair.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  // a second client, without a certificate, on the same server
  LSocket := TSupportQuicMemorySocket.Create(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 50001));
  TSupportQuicMemorySocket.Join(LSocket as TSupportQuicMemorySocket, FPair.ServerSocket);
  TSupportQuicNetConfigs.Client(False, nil, LPlainEndpoint, LPlainConfig);
  LPlain := TQuicClient.Open(
    TQuicClientSetup.Create(LPlainEndpoint, LPlainConfig),
    LSocket,
    TSupportQuicCountingClock.Create as IQuicMonotonicClock);
  try
    // the client's handshake completes before the server judges its certificate
    FConnection := FPair.Connect;
    LPlainConnection := LPlain.Connect(FPair.ServerAddress, TSupportQuicNetConfigs.ServerName,
      TSupportQuicNetPair.TimeoutMs);
    CheckTrue(TSupportQuicNetStreams.WaitEvent(FConnection,
      TQuicConnectionEventKind.ConnectionLost), 'the rejected one is lost');
    CheckEqualsUInt64(CryptoCertificateUnknown, FConnection.Info.Error.Code,
      'certificate_unknown');
    LAccepted := FPair.Accept;
    CheckEquals(50001, LAccepted.Info.Connection.Remote.Port, 'the good client');
    // the server's thread has decided every datagram that came: nothing else is offered
    Quiesce(FPair.ServerSocket);
    CheckFalse(FPair.Server.TryAccept(LOther), 'and no other');
    CheckEquals(Ord(TQuicConnectionState.Established), Ord(LAccepted.Info.State),
      'unaffected');
    CheckFalse(LPlainConnection.TryNextEvent(LEvent) and
      (LEvent.Kind = TQuicConnectionEventKind.ConnectionLost), 'nor its client');
  finally
    LPlainConnection := nil;
    LAccepted := nil;
    LPlain.Abort;
  end;
end;

procedure TTestQuicNetInMemory.Earn(const AClient: IQuicClient; AServerPort: UInt16;
  const AServer: IQuicServer);
var
  LConnection, LPeer: IQuicNetConnection;
  LStream, LPeerStream: IQuicNetStream;
  LData: TBytes;
begin
  LConnection := AClient.Connect(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, AServerPort),
    TSupportQuicNetConfigs.ServerName, TSupportQuicNetPair.TimeoutMs);
  CheckTrue(AServer.TryAccept(TSupportQuicNetPair.TimeoutMs, LPeer), 'accepted');
  // an echo after the ticket, so that the client has it
  LStream := TSupportQuicNetStreams.Open(LConnection, TQuicStreamDirection.Bidirectional);
  TSupportQuicNetStreams.Send(LStream, TSupportQuicNetStreams.Pattern(10, 2), True);
  LPeerStream := TSupportQuicNetStreams.Accept(LPeer);
  LData := TSupportQuicNetStreams.ReceiveAll(LPeerStream);
  TSupportQuicNetStreams.Send(LPeerStream, LData, True);
  CheckEqualBytes('echoed', LData, TSupportQuicNetStreams.ReceiveAll(LStream));
  LStream := nil;
  LPeerStream := nil;
  LConnection.Close(0, nil);
  CheckTrue(LPeer.WaitClosed(TSupportQuicNetPair.TimeoutMs), 'closed');
end;

function TTestQuicNetInMemory.CoalescesZeroRttWithInitial(const ADatagram: TBytes): Boolean;
var
  LPos: Int32;
  LLength: UInt64;

  function Varint: UInt64;
  var
    LCount, LI: Int32;
  begin
    LCount := 1 shl (ADatagram[LPos] shr 6);
    Result := ADatagram[LPos] and $3F;
    for LI := 1 to LCount - 1 do
      Result := (Result shl 8) or ADatagram[LPos + LI];
    Inc(LPos, LCount);
  end;

begin
  Result := False;
  // a long header packet of type Initial, whose length field says where the next one starts
  if (System.Length(ADatagram) < 64) or ((ADatagram[0] and $F0) <> $C0) then
    Exit;
  LPos := 5;
  Inc(LPos, 1 + ADatagram[LPos]);
  Inc(LPos, 1 + ADatagram[LPos]);
  // the token, then the packet
  LLength := Varint;
  Inc(LPos, Int32(LLength));
  LLength := Varint;
  Inc(LPos, Int32(LLength));
  Result := (LPos < System.Length(ADatagram)) and ((ADatagram[LPos] and $F0) = $D0);
end;

function TTestQuicNetInMemory.SomeDatagramCoalescesZeroRtt(ACount: Int32): Boolean;
var
  LI: Int32;
begin
  Result := False;
  for LI := 0 to ACount - 1 do
    if CoalescesZeroRttWithInitial(FPair.ClientSocket.SendData(LI)) then
      Exit(True);
end;

function TTestQuicNetInMemory.EarlyIndexOf(AId: UInt64): Int32;
var
  LI, LBidi, LUni: Int32;
begin
  LBidi := 0;
  LUni := 0;
  for LI := 0 to High(FEarly) do
    if FEarly[LI].Direction = TQuicStreamDirection.Bidirectional then
    begin
      if AId = UInt64(LBidi) * 4 then
        Exit(LI);
      Inc(LBidi);
    end
    else
    begin
      if AId = UInt64(LUni) * 4 + 2 then
        Exit(LI);
      Inc(LUni);
    end;
  Fail('no early stream has the ID ' + IntToStr(AId));
  Result := -1;
end;

function TTestQuicNetInMemory.ReadEarlyExactly(const AStream: IQuicNetStream; ACount: Int32;
  AEnded: Boolean): TBytes;
var
  LTotal, LRead: Int32;
begin
  Result := nil;
  SetLength(Result, ACount + 1);
  LTotal := 0;
  while LTotal < ACount do
  begin
    LRead := AStream.ReadEarlyData(Result, LTotal, ACount - LTotal,
      TSupportQuicNetPair.TimeoutMs);
    CheckTrue(LRead > 0, 'the early bytes arrive');
    Inc(LTotal, LRead);
  end;
  if AEnded then
    CheckEquals(0, AStream.ReadEarlyData(Result, ACount, 1, TSupportQuicNetPair.TimeoutMs),
      'the stream ends inside its early data');
  SetLength(Result, ACount);
end;

procedure TTestQuicNetInMemory.OpenEarlyWindow(AWindow: Int32);
var
  LTransport: IQuicTransportConfigBuilder;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
begin
  LTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LTransport.WithStreamWindow(AWindow);
  TSupportQuicNetConfigs.Client(True, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.ServerWithTransport(True, LTransport.Build, LServerEndpoint,
    LServerConfig);
  FPair := TSupportQuicNetPair.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
end;

procedure TTestQuicNetInMemory.MakeEarly(ACount, ASize: Int32; AFinish: Boolean);
var
  LI: Int32;
begin
  FEarly := nil;
  SetLength(FEarly, ACount);
  for LI := 0 to ACount - 1 do
  begin
    FEarly[LI].Direction := TQuicStreamDirection.Bidirectional;
    FEarly[LI].Data := TSupportQuicNetStreams.Pattern(ASize, Byte(LI + 1));
    FEarly[LI].Finish := AFinish;
  end;
end;

procedure TTestQuicNetInMemory.DoConnectEarlyStreams;
begin
  FConnection := FPair.Client.ConnectEarly(FPair.ServerAddress,
    TSupportQuicNetConfigs.ServerName, FEarly, TSupportQuicNetPair.TimeoutMs, FOpened);
end;

procedure TTestQuicNetInMemory.DoConnectEarlyShort;
begin
  FConnection := FPair.Client.ConnectEarly(FPair.ServerAddress,
    TSupportQuicNetConfigs.ServerName, FEarly, 250 * TSupportQuicNetScale.Time, FOpened);
end;

procedure TTestQuicNetInMemory.DoConnectEarlyNamed;
begin
  FConnection := FPair.Client.ConnectEarly(FPair.ServerAddress, '', FEarly,
    TSupportQuicNetPair.TimeoutMs, FOpened);
end;

procedure TTestQuicNetInMemory.DoConnectEarlyWithoutFamily;
var
  LNoAddress: TQuicAddress;
begin
  LNoAddress := Default(TQuicAddress);
  FConnection := FPair.Client.ConnectEarly(LNoAddress,
    TSupportQuicNetConfigs.ServerName, FEarly, TSupportQuicNetPair.TimeoutMs, FOpened);
end;

procedure TTestQuicNetInMemory.CheckEarlyBytes(ACount: Int32);
var
  LI, LTotal, LRead, LIndex: Int32;
  LStream: IQuicNetStream;
  LBytes: TBytes;
begin
  for LI := 0 to ACount - 1 do
  begin
    LStream := TSupportQuicNetStreams.Accept(FPeer);
    LIndex := EarlyIndexOf(LStream.Id);
    // one byte more than expected, to see any extra
    LBytes := nil;
    SetLength(LBytes, System.Length(FEarly[LIndex].Data) + 1);
    LTotal := 0;
    repeat
      LRead := LStream.ReadEarlyData(LBytes, LTotal, System.Length(LBytes) - LTotal,
        TSupportQuicNetPair.TimeoutMs);
      Inc(LTotal, LRead);
    until LRead = 0;
    SetLength(LBytes, LTotal);
    CheckEqualBytes('the early bytes of stream ' + IntToStr(LIndex), FEarly[LIndex].Data,
      LBytes);
  end;
end;

procedure TTestQuicNetInMemory.WaitForSend;
var
  LEndsAt: Int64;
begin
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  while (FPair.ClientSocket.SendCalls = 0) and (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    Sleep(1);
  CheckTrue(FPair.ClientSocket.SendCalls > 0, 'the first flight is sent');
end;

procedure TTestQuicNetInMemory.CheckLaterBytes(ACount: Int32);
var
  LI, LIndex: Int32;
  LStream: IQuicNetStream;
begin
  for LI := 0 to ACount - 1 do
  begin
    LStream := TSupportQuicNetStreams.Accept(FPeer);
    LIndex := EarlyIndexOf(LStream.Id);
    CheckEqualBytes('the bytes of stream ' + IntToStr(LIndex), FEarly[LIndex].Data,
      TSupportQuicNetStreams.ReceiveAll(LStream));
  end;
end;

procedure TTestQuicNetInMemory.TestEarlyStreamsLeaveWithTheClientHello;
var
  LI, LSent: Int32;
begin
  FPair := TSupportQuicNetPair.Create(True);
  Earn(FPair.Client, TSupportQuicNetPair.ServerPort, FPair.Server);
  // nothing of the server gets out, so the client never has 1-RTT keys: what the server
  // reads as early data is all that was sent
  FPair.ServerSocket.SetWritable(False);
  MakeEarly(6, 1500, True);
  DoConnectEarlyStreams;
  CheckEquals(Ord(TQuicEarlyDataState.Pending), Ord(FConnection.Info.Connection.EarlyData),
    'pending');
  CheckEquals(6, System.Length(FOpened), 'every stream opened');
  for LI := 0 to 5 do
    CheckEqualsUInt64(UInt64(LI * 4), FOpened[LI].Id, 'in order');
  FPeer := FPair.Accept;
  // the server took the connection from what the client had sent by now, a long time before
  // the first timer of the client could send its first packet again
  LSent := FPair.ClientSocket.SendCalls;
  CheckEarlyBytes(6);
  // the early data went with the ClientHello, in the datagram that holds its end
  CheckTrue(SomeDatagramCoalescesZeroRtt(LSent), 'a datagram of the first flight holds both');
  FPair.ServerSocket.SetWritable(True);
  CheckTrue(FConnection.WaitHandshake(TSupportQuicNetPair.TimeoutMs), 'completes');
  CheckEquals(Ord(TQuicEarlyDataState.Accepted), Ord(FConnection.Info.Connection.EarlyData),
    'accepted');
end;

procedure TTestQuicNetInMemory.TestEarlyBytesAreAllInZeroRttWithASlowEngineAndCaller;
var
  LConnect: TSupportQuicCallThread;
  LEndsAt: Int64;
begin
  FPair := TSupportQuicNetPair.Create(True);
  Earn(FPair.Client, TSupportQuicNetPair.ServerPort, FPair.Server);
  MakeEarly(6, 1500, True);
  // the I/O thread is late to the request
  Hold(FPair.ClientSocket);
  LConnect := TSupportQuicCallThread.Create(DoConnectEarlyStreams);
  try
    CheckFalse(LConnect.Returned(ShortMs), 'the call waits for the engine');
    FPair.ClientSocket.Resume;
    CheckTrue(LConnect.Returned(TSupportQuicNetPair.TimeoutMs), 'it returns');
    CheckTrue(LConnect.RaisedClass = nil, 'without a fault');
  finally
    LConnect.Free;
  end;
  // the caller is late too: the server answers, and the handshake completes, before it goes
  // on; Info posts no request, so asking it leaves the caller as late as it was
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  while (FConnection.Info.State = TQuicConnectionState.Handshaking) and
    (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    Sleep(1);
  CheckTrue(FConnection.WaitHandshake(TSupportQuicNetPair.TimeoutMs), 'completes');
  FPeer := FPair.Accept;
  CheckEarlyBytes(6);
end;

procedure TTestQuicNetInMemory.TestEarlyStreamsOpenOnlyUpToTheRememberedLimit;
var
  LTransport: IQuicTransportConfigBuilder;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LExtra: IQuicNetStream;
begin
  LTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LTransport.WithMaxStreamsBidi(3);
  TSupportQuicNetConfigs.Client(True, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.ServerWithTransport(True, LTransport.Build, LServerEndpoint,
    LServerConfig);
  FPair := TSupportQuicNetPair.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  Earn(FPair.Client, TSupportQuicNetPair.ServerPort, FPair.Server);
  FPair.ServerSocket.SetWritable(False);
  MakeEarly(5, 1000, True);
  DoConnectEarlyStreams;
  CheckEquals(Ord(TQuicEarlyDataState.Pending), Ord(FConnection.Info.Connection.EarlyData),
    'pending');
  CheckEquals(3, System.Length(FOpened), 'as many as the limit allows');
  FPeer := FPair.Accept;
  CheckEarlyBytes(3);
  RoundTrip(FPair.ClientSocket, FPair.ServerSocket);
  CheckFalse(FPeer.TryAcceptStream(LExtra), 'and no other was sent');
end;

procedure TTestQuicNetInMemory.TestEarlyBytesTheCoreTookAreNotCountedAsUnsent;
const
  Limit = 1000;
  Early = 1500;
var
  LTotal, LRead: Int32;
  LLimits: TQuicNetLimits;
begin
  FPair := TSupportQuicNetPair.Create(True);
  Earn(FPair.Client, TSupportQuicNetPair.ServerPort, FPair.Server);
  MakeEarly(1, Early, False);
  DoConnectEarlyStreams;
  // the server has the bytes: the core has taken them
  FPeer := FPair.Accept;
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  FBuffer := nil;
  SetLength(FBuffer, Early);
  LTotal := 0;
  while LTotal < Early do
  begin
    LRead := FPeerStream.ReadEarlyData(FBuffer, LTotal, Early - LTotal,
      TSupportQuicNetPair.TimeoutMs);
    CheckTrue(LRead > 0, 'the early bytes arrive');
    Inc(LTotal, LRead);
  end;
  LLimits := TQuicNetLimits.Default;
  LLimits.MaxUnsentPerStream := Limit;
  FPair.Client.SetLimits(LLimits);
  // the I/O thread is held, so that a write takes no more than the layer may hold
  Hold(FPair.ClientSocket);
  try
    CheckEquals(Limit, TakenBeforeTimeout(FOpened[0], TSupportQuicNetStreams.Pattern(5000, 3),
      0, 5000), 'the limit, as the early bytes are no longer unsent');
  finally
    FPair.ClientSocket.Resume;
  end;
end;

procedure TTestQuicNetInMemory.TestWithoutATicketTheEarlyBytesGoAfterTheHandshake;
var
  LConnect: TSupportQuicCallThread;
  LI: Int32;
begin
  // no ticket: the client has made no connection before
  FPair := TSupportQuicNetPair.Create(True);
  FPair.ServerSocket.SetWritable(False);
  MakeEarly(4, 1200, True);
  LConnect := TSupportQuicCallThread.Create(DoConnectEarlyStreams);
  try
    WaitForSend;
    CheckFalse(LConnect.Returned(ShortMs), 'the call waits for the handshake');
    // the call has its own copy of the bytes
    for LI := 0 to 3 do
      FillChar(FEarly[LI].Data[0], System.Length(FEarly[LI].Data), $FF);
    FPair.ServerSocket.SetWritable(True);
    CheckTrue(LConnect.Returned(TSupportQuicNetPair.TimeoutMs), 'it returns');
    CheckTrue(LConnect.RaisedClass = nil, 'without a fault');
  finally
    LConnect.Free;
  end;
  CheckEquals(Ord(TQuicEarlyDataState.NotAttempted),
    Ord(FConnection.Info.Connection.EarlyData), 'no 0-RTT');
  CheckEquals(Ord(TQuicConnectionState.Established), Ord(FConnection.Info.State),
    'established');
  CheckEquals(4, System.Length(FOpened), 'every stream opened');
  MakeEarly(4, 1200, True);
  FPeer := FPair.Accept;
  CheckLaterBytes(4);
end;

procedure TTestQuicNetInMemory.TestARejectedTicketDropsTheEarlyBytes;
begin
  FPair := TSupportQuicNetPair.Create(True);
  CheckRejectedEarlyStreams(3, 800);
end;

procedure TTestQuicNetInMemory.TestARejectedTicketDropsTheEarlyBytesBeyondTheWindow;
begin
  // the ticket remembers a window that the early stream is larger than
  OpenEarlyWindow(SmallWindow);
  CheckRejectedEarlyStreams(1, 3 * SmallWindow);
end;

procedure TTestQuicNetInMemory.CheckRejectedEarlyStreams(ACount, ASize: Int32);
const
  OtherPort = 4434;
var
  LOtherEndpoint: IQuicEndpointConfig;
  LOtherConfig: IQuicServerConfig;
  LOtherSocket: IQuicDatagramSocket;
  LOtherMemory: TSupportQuicMemorySocket;
  LOther: IQuicServer;
  LPeer: IQuicNetConnection;
  LPeerStream, LNew, LUnused: IQuicNetStream;
  LFresh: TBytes;
  LI: Int32;
  LBounded, LUnbounded: TSupportQuicCallThread;
begin
  Earn(FPair.Client, TSupportQuicNetPair.ServerPort, FPair.Server);
  // the same certificate under other ticket keys: it cannot take the ticket offered
  TSupportQuicNetConfigs.Server(True, nil, LOtherEndpoint, LOtherConfig);
  LOtherSocket := TSupportQuicMemorySocket.Create(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, OtherPort));
  LOtherMemory := LOtherSocket as TSupportQuicMemorySocket;
  TSupportQuicMemorySocket.Join(FPair.ClientSocket, LOtherMemory);
  LOther := TQuicServer.Open(
    TQuicServerSetup.Create(LOtherEndpoint, LOtherConfig),
    LOtherSocket,
    TSupportQuicCountingClock.Create as IQuicMonotonicClock);
  try
    LOtherMemory.SetWritable(False);
    MakeEarly(ACount, ASize, False);
    // the shape of the interop requests: the last one ends with its data
    FEarly[ACount - 1].Finish := True;
    FConnection := FPair.Client.ConnectEarly(
      TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, OtherPort),
      TSupportQuicNetConfigs.ServerName, FEarly, TSupportQuicNetPair.TimeoutMs, FOpened);
    CheckEquals(Ord(TQuicEarlyDataState.Pending), Ord(FConnection.Info.Connection.EarlyData),
      'pending');
    CheckEquals(ACount, System.Length(FOpened), 'every stream opened');
    // the last one is finished: a wait with a bound and one without, both ended by the rejection
    FStream := FOpened[ACount - 1];
    LBounded := nil;
    LUnbounded := nil;
    try
      LUnbounded := TSupportQuicCallThread.Create(DoWaitAcknowledgedUnbounded);
      LBounded := TSupportQuicCallThread.Create(DoWaitAcknowledgedBounded);
      CheckFalse(LUnbounded.Returned(ShortMs), 'it waits');
      LOtherMemory.SetWritable(True);
      CheckTrue(LUnbounded.Returned(TSupportQuicNetPair.TimeoutMs), 'released');
      CheckTrue(LBounded.Returned(TSupportQuicNetPair.TimeoutMs), 'released too');
      CheckTrue(FWriteRaised = EQuicNetEarlyDataRejected, 'the unbounded wait raised');
      CheckTrue(FBoundedRaised = EQuicNetEarlyDataRejected, 'the bounded wait raised');
    finally
      // the threads are let go first, so that a wait that did not end fails a check above
      LOtherMemory.SetWritable(True);
      if (LUnbounded <> nil) and not LUnbounded.Returned(TSupportQuicNetPair.TimeoutMs) then
        FConnection.Close;
      LBounded.Free;
      LUnbounded.Free;
    end;
    CheckTrue(FConnection.WaitHandshake(TSupportQuicNetPair.TimeoutMs), 'completes');
    CheckEquals(Ord(TQuicEarlyDataState.Rejected), Ord(FConnection.Info.Connection.EarlyData),
      'rejected');
    // dropped, and not sent again
    FBuffer := TSupportQuicNetStreams.Pattern(100, 6);
    for LI := 0 to ACount - 1 do
    begin
      FStream := FOpened[LI];
      // a stream that ended with its data takes no write, whatever else is true of it
      if FEarly[LI].Finish then
        CheckRaises(DoWriteOnce, EQuicInvalidOperationException, 'a write after the end')
      else
        CheckRaises(DoWriteOnce, EQuicNetEarlyDataRejected, 'a write on the stale stream');
      CheckRaises(DoReadShort, EQuicNetEarlyDataRejected, 'a read of it');
    end;
    // nothing is left of them to give up
    DoResetAndStop;
    FStream := nil;
    CheckTrue(LOther.TryAccept(TSupportQuicNetPair.TimeoutMs, LPeer), 'accepted');
    RoundTrip(FPair.ClientSocket, LOtherMemory);
    CheckFalse(LPeer.TryAcceptStream(LUnused), 'the server saw no stream');
    // asking again works, on the IDs given out again
    LNew := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
    CheckEqualsUInt64(0, LNew.Id, 'the ID again');
    LFresh := TSupportQuicNetStreams.Pattern(200, 7);
    TSupportQuicNetStreams.Send(LNew, LFresh, True);
    LPeerStream := TSupportQuicNetStreams.Accept(LPeer);
    CheckEqualBytes('only the new bytes', LFresh,
      TSupportQuicNetStreams.ReceiveAll(LPeerStream));
  finally
    FOpened := nil;
    LPeerStream := nil;
    LPeer := nil;
    LNew := nil;
    LOther.Abort;
  end;
end;

procedure TTestQuicNetInMemory.TestEarlyBytesBeyondTheRememberedWindowGoAfterTheHandshake;
var
  LEarlyBytes, LRest: TBytes;
begin
  OpenEarlyWindow(SmallWindow);
  Earn(FPair.Client, TSupportQuicNetPair.ServerPort, FPair.Server);
  // nothing of the server gets out, so that the window cannot grow before the handshake
  FPair.ServerSocket.SetWritable(False);
  MakeEarly(1, 3 * SmallWindow, True);
  DoConnectEarlyStreams;
  CheckEquals(Ord(TQuicEarlyDataState.Pending), Ord(FConnection.Info.Connection.EarlyData),
    'pending');
  FStream := FOpened[0];
  FBuffer := TSupportQuicNetStreams.Pattern(10, 9);
  CheckRaises(DoWriteOnce, EQuicInvalidOperationException, 'a write after the end');
  // the handle is let go before the data has left: the end is still sent, and no reset
  FStream := nil;
  FOpened := nil;
  FPeer := FPair.Accept;
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  // the window is all that goes before the handshake
  LEarlyBytes := ReadEarlyExactly(FPeerStream, SmallWindow, False);
  FPair.ServerSocket.SetWritable(True);
  CheckTrue(FConnection.WaitHandshake(TSupportQuicNetPair.TimeoutMs), 'completes');
  FBuffer := nil;
  SetLength(FBuffer, 1);
  CheckEquals(0, FPeerStream.ReadEarlyData(FBuffer, 0, 1, TSupportQuicNetPair.TimeoutMs),
    'no more early data');
  LRest := TSupportQuicNetStreams.ReceiveAll(FPeerStream);
  CheckEqualBytes('the early bytes and the rest', FEarly[0].Data,
    TArrayUtilities.Concat(LEarlyBytes, LRest));
end;

procedure TTestQuicNetInMemory.TestEarlyStreamsOfBothDirectionsAndWithoutBytes;
var
  LLater: TArray<TBytes>;
  LPeerStreams: TArray<IQuicNetStream>;
  LStream: IQuicNetStream;
  LI, LIndex: Int32;
begin
  FPair := TSupportQuicNetPair.Create(True);
  Earn(FPair.Client, TSupportQuicNetPair.ServerPort, FPair.Server);
  FPair.ServerSocket.SetWritable(False);
  // stream IDs 0, 2, 4 and 8: data alone, data and the end on a stream that goes one way, the
  // end alone, and nothing at all
  FEarly := nil;
  SetLength(FEarly, 4);
  FEarly[0].Direction := TQuicStreamDirection.Bidirectional;
  FEarly[0].Data := TSupportQuicNetStreams.Pattern(600, 1);
  FEarly[1].Direction := TQuicStreamDirection.Unidirectional;
  FEarly[1].Data := TSupportQuicNetStreams.Pattern(700, 2);
  FEarly[1].Finish := True;
  FEarly[2].Direction := TQuicStreamDirection.Bidirectional;
  FEarly[2].Finish := True;
  FEarly[3].Direction := TQuicStreamDirection.Bidirectional;
  DoConnectEarlyStreams;
  CheckEquals(4, System.Length(FOpened), 'every stream opened');
  CheckEqualsUInt64(0, FOpened[0].Id, 'the first');
  CheckEqualsUInt64(2, FOpened[1].Id, 'the one that goes one way');
  CheckEqualsUInt64(4, FOpened[2].Id, 'the empty one that ends');
  CheckEqualsUInt64(8, FOpened[3].Id, 'the empty one that stays open');
  FPeer := FPair.Accept;
  // the server sees three streams: nothing tells it of the fourth
  LPeerStreams := nil;
  SetLength(LPeerStreams, 4);
  for LI := 0 to 2 do
  begin
    LStream := TSupportQuicNetStreams.Accept(FPeer);
    LIndex := EarlyIndexOf(LStream.Id);
    LPeerStreams[LIndex] := LStream;
    CheckEqualBytes('the early bytes of stream ' + IntToStr(LIndex), FEarly[LIndex].Data,
      ReadEarlyExactly(LStream, System.Length(FEarly[LIndex].Data), FEarly[LIndex].Finish));
  end;
  RoundTrip(FPair.ClientSocket, FPair.ServerSocket);
  CheckFalse(FPeer.TryAcceptStream(LStream), 'no fourth stream');
  FPair.ServerSocket.SetWritable(True);
  CheckTrue(FConnection.WaitHandshake(TSupportQuicNetPair.TimeoutMs), 'completes');
  // what is written later reaches the streams that are open, the empty one included
  LLater := nil;
  SetLength(LLater, 4);
  LLater[0] := TSupportQuicNetStreams.Pattern(300, 90);
  LLater[3] := TSupportQuicNetStreams.Pattern(400, 91);
  TSupportQuicNetStreams.Send(FOpened[0], LLater[0], True);
  TSupportQuicNetStreams.Send(FOpened[3], LLater[3], True);
  LPeerStreams[3] := TSupportQuicNetStreams.Accept(FPeer);
  CheckEqualsUInt64(8, LPeerStreams[3].Id, 'the fourth is stream 8');
  for LI := 0 to 3 do
    CheckEqualBytes('what follows on stream ' + IntToStr(LI), LLater[LI],
      TSupportQuicNetStreams.ReceiveAll(LPeerStreams[LI]));
end;

procedure TTestQuicNetInMemory.TestAnEarlyStreamThatIsNotFinishedTakesALaterWrite;
var
  LLater: TBytes;
begin
  FPair := TSupportQuicNetPair.Create(True);
  Earn(FPair.Client, TSupportQuicNetPair.ServerPort, FPair.Server);
  MakeEarly(2, 700, False);
  DoConnectEarlyStreams;
  CheckEquals(2, System.Length(FOpened), 'both opened');
  LLater := TSupportQuicNetStreams.Pattern(300, 90);
  TSupportQuicNetStreams.Send(FOpened[0], LLater, True);
  FOpened[1].Finish;
  FPeer := FPair.Accept;
  CheckEqualBytes('the bytes of stream 0', TArrayUtilities.Concat(FEarly[0].Data, LLater),
    TSupportQuicNetStreams.ReceiveAll(TSupportQuicNetStreams.Accept(FPeer)));
  CheckEqualBytes('the bytes of stream 1', FEarly[1].Data,
    TSupportQuicNetStreams.ReceiveAll(TSupportQuicNetStreams.Accept(FPeer)));
end;

procedure TTestQuicNetInMemory.TestAnEarlyConnectThatTimesOutLeavesNothing;
var
  LAccepted: IQuicNetConnection;
begin
  // no ticket and a server that cannot answer: the call waits for a handshake that never comes
  FPair := TSupportQuicNetPair.Create(True);
  FPair.ServerSocket.SetWritable(False);
  MakeEarly(3, 500, True);
  CheckRaises(DoConnectEarlyShort, EQuicNetHandshakeTimeout, 'the handshake times out');
  CheckEquals(0, System.Length(FOpened), 'no stream');
  CheckTrue(FConnection = nil, 'no connection');
  // the connection it made is closed, and never offered: the give-up was posted before the call
  // returned, so this pass applies it and flushes the close ahead of anything the server sends
  Quiesce(FPair.ClientSocket);
  FPair.ServerSocket.SetWritable(True);
  RoundTrip(FPair.ServerSocket, FPair.ClientSocket);
  CheckFalse(FPair.Server.TryAccept(LAccepted), 'never offered');
end;

procedure TTestQuicNetInMemory.TestAnEarlyConnectThatTheServerRefusesLeavesNothing;
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LAccepted: IQuicNetConnection;
  LError: TQuicConnectionError;
begin
  // no ticket, and a server that offers no protocol the client does: the handshake is lost
  // while the call waits for it
  TSupportQuicNetConfigs.Client(True, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.ServerWithAlpn(
    ['other'], LServerEndpoint,
    LServerConfig);
  FPair := TSupportQuicNetPair.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  MakeEarly(3, 500, True);
  LError := LostBy(DoConnectEarlyStreams, 'the handshake is lost');
  CheckEquals(Ord(TQuicConnectionErrorKind.TransportPeer), Ord(LError.Kind), 'by the server');
  // the server took no connection from it
  CheckFalse(FPair.Server.TryAccept(250 * TSupportQuicNetScale.Time, LAccepted),
    'none offered');
end;

procedure TTestQuicNetInMemory.TestShutdownRacingAnEarlyConnect;
var
  LConnect: TSupportQuicCallThread;
begin
  // the call waits for a handshake that never comes, and the client closes
  FPair := TSupportQuicNetPair.Create(True);
  FPair.ServerSocket.SetWritable(False);
  MakeEarly(3, 500, True);
  LConnect := TSupportQuicCallThread.Create(DoConnectEarlyStreams);
  try
    WaitForSend;
    FPair.Client.Abort;
    CheckTrue(LConnect.Returned(TSupportQuicNetPair.TimeoutMs), 'the call is released');
    CheckTrue((LConnect.RaisedClass = EQuicNetClosed) or
      (LConnect.RaisedClass = EQuicNetConnectionLost), 'with the close');
  finally
    LConnect.Free;
  end;
  CheckEquals(0, System.Length(FOpened), 'no stream');
  // and a call after the close
  CheckRaises(DoConnectEarlyStreams, EQuicNetClosed, 'a call after the close');
end;

procedure TTestQuicNetInMemory.TestShutdownRacingAnEarlyConnectWithATicket;
var
  LConnect: TSupportQuicCallThread;
begin
  FPair := TSupportQuicNetPair.Create(True);
  Earn(FPair.Client, TSupportQuicNetPair.ServerPort, FPair.Server);
  MakeEarly(3, 500, True);
  LConnect := TSupportQuicCallThread.Create(DoConnectEarlyStreams);
  try
    FPair.Client.Abort;
    CheckTrue(LConnect.Returned(TSupportQuicNetPair.TimeoutMs), 'the call returns');
    // it returned a connection before the close, or was refused by it: never one without the
    // other, and never half of its streams
    if LConnect.RaisedClass = nil then
    begin
      CheckTrue(FConnection <> nil, 'a connection');
      CheckEquals(3, System.Length(FOpened), 'with its streams');
    end
    else
    begin
      CheckTrue((LConnect.RaisedClass = EQuicNetClosed) or
        (LConnect.RaisedClass = EQuicNetConnectionLost), 'refused by the close');
      CheckTrue(FConnection = nil, 'no connection');
      CheckEquals(0, System.Length(FOpened), 'no stream');
    end;
  finally
    LConnect.Free;
  end;
end;

procedure TTestQuicNetInMemory.TestEarlyConnectArgumentsAreChecked;
begin
  FPair := TSupportQuicNetPair.Create(True);
  Earn(FPair.Client, TSupportQuicNetPair.ServerPort, FPair.Server);
  MakeEarly(2, 100, True);
  CheckRaises(DoConnectEarlyWithoutFamily, EQuicArgumentException, 'no family');
  // refused by the engine: this call alone fails
  MakeEarly(2, 100, True);
  CheckRaises(DoConnectEarlyNamed, EQuicArgumentException, 'no server name');
  CheckEquals(0, System.Length(FOpened), 'no stream');
  // the timeout rules are those of Connect: none for zero or less
  FConnection := FPair.Client.ConnectEarly(FPair.ServerAddress,
    TSupportQuicNetConfigs.ServerName, FEarly, 0, FOpened);
  CheckEquals(2, System.Length(FOpened), 'a timeout of zero');
  FOpened := nil;
  FConnection := nil;
  FConnection := FPair.Client.ConnectEarly(FPair.ServerAddress,
    TSupportQuicNetConfigs.ServerName, [], -1, FOpened);
  CheckEquals(0, System.Length(FOpened), 'no early stream');
  CheckEquals(Ord(TQuicEarlyDataState.Pending), Ord(FConnection.Info.Connection.EarlyData),
    'and 0-RTT is attempted');
end;

procedure TTestQuicNetInMemory.TestZeroRttIsAcceptedThroughConnectEarly;
var
  LData, LRead: TBytes;
  LEarly: Int32;
begin
  FPair := TSupportQuicNetPair.Create(True);
  Earn(FPair.Client, TSupportQuicNetPair.ServerPort, FPair.Server);
  // nothing of the server gets out, so the handshake cannot complete
  FPair.ServerSocket.SetWritable(False);
  FConnection := TSupportQuicNetStreams.ConnectEarly(FPair.Client,
    FPair.ServerAddress, TSupportQuicNetConfigs.ServerName, TSupportQuicNetPair.TimeoutMs);
  CheckEquals(Ord(TQuicEarlyDataState.Pending), Ord(FConnection.Info.Connection.EarlyData),
    'pending');
  CheckFalse(FConnection.WaitHandshake(ShortMs), 'not complete');
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  LData := TSupportQuicNetStreams.Pattern(3000, 4);
  TSupportQuicNetStreams.Send(FStream, LData, True);
  // handed out at its first 0-RTT stream, before the handshake completes
  FPeer := FPair.Accept;
  CheckEquals(Ord(TQuicConnectionState.Handshaking), Ord(FPeer.Info.State), 'handshaking');
  CheckEquals(Ord(TQuicEarlyDataState.Accepted), Ord(FPeer.Info.Connection.EarlyData),
    'accepted');
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  FBuffer := nil;
  SetLength(FBuffer, 4000);
  CheckRaises(DoReadPeerShort, EQuicNetReadTimeout, 'a read waits for the handshake');
  LRead := nil;
  SetLength(LRead, 4000);
  LEarly := 0;
  repeat
    FCount := FPeerStream.ReadEarlyData(LRead, LEarly, 4000 - LEarly,
      TSupportQuicNetPair.TimeoutMs);
    Inc(LEarly, FCount);
  until (FCount = 0) or (LEarly >= System.Length(LData));
  SetLength(LRead, LEarly);
  CheckEqualBytes('the early bytes', LData, LRead);
  // the stream ended inside its early data, so there is no more to wait for
  CheckEquals(0, FPeerStream.ReadEarlyData(FBuffer, 0, 10, TSupportQuicNetPair.TimeoutMs),
    'none left');
  DoReadPeerShort;
  CheckEquals(0, FCount, 'then the end, at once');
  CheckEquals(0, FStream.ReadEarlyData(FBuffer, 0, 10, 0), 'a client has none');
  FPair.ServerSocket.SetWritable(True);
  CheckTrue(FConnection.WaitHandshake(TSupportQuicNetPair.TimeoutMs), 'completes');
  CheckTrue(FPeer.WaitHandshake(TSupportQuicNetPair.TimeoutMs), 'on the server');
  CheckEquals(Ord(TQuicEarlyDataState.Accepted), Ord(FConnection.Info.Connection.EarlyData),
    'the client knows');
  CheckTrue(FConnection.Info.Connection.Resumed, 'resumed');
end;

procedure TTestQuicNetInMemory.TestARejectedZeroRttStreamNeverReachesTheNewOne;
const
  OtherPort = 4434;
var
  LOtherEndpoint: IQuicEndpointConfig;
  LOtherConfig: IQuicServerConfig;
  LOtherSocket: IQuicDatagramSocket;
  LOtherMemory: TSupportQuicMemorySocket;
  LOther: IQuicServer;
  LPeer: IQuicNetConnection;
  LPeerStream, LNew: IQuicNetStream;
  LReader: TSupportQuicCallThread;
  LFresh: TBytes;
begin
  FPair := TSupportQuicNetPair.Create(True);
  Earn(FPair.Client, TSupportQuicNetPair.ServerPort, FPair.Server);
  // the same certificate under other ticket keys: it cannot take the ticket offered
  TSupportQuicNetConfigs.Server(True, nil, LOtherEndpoint, LOtherConfig);
  LOtherSocket := TSupportQuicMemorySocket.Create(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, OtherPort));
  LOtherMemory := LOtherSocket as TSupportQuicMemorySocket;
  TSupportQuicMemorySocket.Join(FPair.ClientSocket, LOtherMemory);
  LOther := TQuicServer.Open(
    TQuicServerSetup.Create(LOtherEndpoint, LOtherConfig),
    LOtherSocket,
    TSupportQuicCountingClock.Create as IQuicMonotonicClock);
  try
    LOtherMemory.SetWritable(False);
    FConnection := TSupportQuicNetStreams.ConnectEarly(FPair.Client,
      TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, OtherPort),
      TSupportQuicNetConfigs.ServerName, TSupportQuicNetPair.TimeoutMs);
    CheckEquals(Ord(TQuicEarlyDataState.Pending), Ord(FConnection.Info.Connection.EarlyData),
      'pending');
    // straight into FStream, so that releasing it below is the last reference
    OpenStreamIntoField(TQuicStreamDirection.Bidirectional);
    CheckEqualsUInt64(0, FStream.Id, 'stream 0');
    TSupportQuicNetStreams.Send(FStream, TSupportQuicNetStreams.Pattern(500, 5), False);
    FBuffer := nil;
    SetLength(FBuffer, 100);
    LReader := TSupportQuicCallThread.Create(DoWaitRead);
    try
      CheckFalse(LReader.Returned(ShortMs), 'the read waits');
      // bytes written while the I/O thread is held wait in the layer. The answer of the server
      // is in the inbox of the client before the thread goes on, so that it sees the rejection
      // in the step that then applies them: they are applied as bytes of a rejected epoch
      Hold(FPair.ClientSocket);
      try
        FStream.Write(TSupportQuicNetStreams.Pattern(3000, 9), 0, 3000, ShortMs);
        LOtherMemory.SetWritable(True);
        WaitForFlight(LOtherMemory, FPair.ClientSocket);
      finally
        FPair.ClientSocket.Resume;
      end;
      CheckTrue(FConnection.WaitHandshake(TSupportQuicNetPair.TimeoutMs), 'completes');
      CheckTrue(LReader.Returned(TSupportQuicNetPair.TimeoutMs), 'the read is released');
      CheckTrue(LReader.RaisedClass = EQuicNetEarlyDataRejected, 'rejected');
    finally
      LReader.Free;
    end;
    CheckEquals(Ord(TQuicEarlyDataState.Rejected), Ord(FConnection.Info.Connection.EarlyData),
      'the client knows');
    LNew := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
    CheckEqualsUInt64(0, LNew.Id, 'the ID again');
    FBuffer := TSupportQuicNetStreams.Pattern(100, 6);
    CheckRaises(DoWriteOnce, EQuicNetEarlyDataRejected, 'the stale handle');
    CheckRaises(DoReadShort, EQuicNetEarlyDataRejected, 'reading it');
    // releasing the stale handle leaves the new stream alone: it is let go before the new
    // stream is written, so that a release sent to the new stream would show in what follows;
    // WaitForFlight orders the held write and this release
    FStream := nil;
    LFresh := TSupportQuicNetStreams.Pattern(200, 7);
    TSupportQuicNetStreams.Send(LNew, LFresh, True);
    CheckTrue(LOther.TryAccept(TSupportQuicNetPair.TimeoutMs, LPeer), 'accepted');
    LPeerStream := TSupportQuicNetStreams.Accept(LPeer);
    // exactly the new bytes and the end, and no reset
    CheckEqualBytes('only the new bytes', LFresh,
      TSupportQuicNetStreams.ReceiveAll(LPeerStream));
    TSupportQuicNetStreams.Send(LPeerStream, LFresh, True);
    CheckEqualBytes('echoed', LFresh, TSupportQuicNetStreams.ReceiveAll(LNew));
  finally
    LPeerStream := nil;
    LPeer := nil;
    LNew := nil;
    LOther.Abort;
  end;
end;

procedure TTestQuicNetInMemory.TestAClientInitiatedKeyUpdate;
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LPeerTrace, LClientTrace: IQuicTraceSinkFactory;
  LClientCounter, LPeerCounter: TSupportQuicKeyUpdateCounter;
  LEndsAt: Int64;
  LUpdated: Boolean;
begin
  LPeerTrace := TSupportQuicKeyUpdateCounter.Create;
  LPeerCounter := LPeerTrace as TSupportQuicKeyUpdateCounter;
  LClientTrace := TSupportQuicKeyUpdateCounter.Create;
  LClientCounter := LClientTrace as TSupportQuicKeyUpdateCounter;
  TSupportQuicNetConfigs.Client(True, LClientTrace, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(True, LPeerTrace, LServerEndpoint, LServerConfig);
  FPair := TSupportQuicNetPair.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  Earn(FPair.Client, TSupportQuicNetPair.ServerPort, FPair.Server);
  FPair.ServerSocket.SetWritable(False);
  FConnection := TSupportQuicNetStreams.ConnectEarly(FPair.Client,
    FPair.ServerAddress, TSupportQuicNetConfigs.ServerName, TSupportQuicNetPair.TimeoutMs);
  CheckFalse(FConnection.InitiateKeyUpdate, 'not before the handshake is confirmed');
  FPair.ServerSocket.SetWritable(True);
  CheckTrue(FConnection.WaitHandshake(TSupportQuicNetPair.TimeoutMs), 'completes');
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  repeat
    LUpdated := FConnection.InitiateKeyUpdate;
    if not LUpdated then
      Sleep(10);
  until LUpdated or (TQuicSystemTime.MonotonicMicros > LEndsAt);
  CheckTrue(LUpdated, 'once confirmed and acknowledged');
  // the discard of the previous phase is the last step of the update on each side: a second
  // update that the first set off, at the discard or before, is traced where it starts
  while ((LPeerCounter.DiscardsAfterUpdate = 0) or (LClientCounter.DiscardsAfterUpdate = 0)) and
    (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    Sleep(10);
  CheckTrue(LPeerCounter.DiscardsAfterUpdate >= 1, 'the peer discarded the previous phase');
  CheckTrue(LClientCounter.DiscardsAfterUpdate >= 1, 'the client discarded the previous phase');
  CheckEquals(1, LPeerCounter.PeerUpdates, 'the peer saw one update, with no data sent');
  // a phase change that nothing traced would show on the wire; a byte each way is taken
  // after the discards, so that whatever the discard passes traced is written by then
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  TSupportQuicNetStreams.Send(FStream, TBytes.Create(1), False);
  FPeer := FPair.Accept;
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  TSupportQuicNetStreams.Receive(FPeerStream, 1);
  TSupportQuicNetStreams.Send(FPeerStream, TBytes.Create(2), False);
  TSupportQuicNetStreams.Receive(FStream, 1);
  CheckEquals(1, LClientCounter.LocalUpdates, 'the client updated once');
  CheckEquals(0, LPeerCounter.LocalUpdates, 'the server started none');
  CheckEquals(1, LPeerCounter.PeerUpdates, 'and still one after a byte');
  CheckEquals(0, LClientCounter.PeerUpdates, 'the client saw none from the server');
end;

procedure TTestQuicNetInMemory.TestTheEventQueueIsBounded;
var
  LLimits: TQuicNetLimits;
  LStreams: array[0..9] of IQuicNetStream;
  LEvent: TQuicConnectionEvent;
  LI, LCount: Int32;
  LLost, LOldest, LNewest: Boolean;
begin
  FPair := TSupportQuicNetPair.Create;
  LLimits := TQuicNetLimits.Default;
  LLimits.MaxPendingEvents := 4;
  FPair.Server.SetLimits(LLimits);
  ConnectAndAccept;
  for LI := 0 to High(LStreams) do
  begin
    LStreams[LI] := TSupportQuicNetStreams.Open(FConnection,
      TQuicStreamDirection.Unidirectional);
    TSupportQuicNetStreams.Send(LStreams[LI], TSupportQuicNetStreams.Pattern(10, Byte(LI)),
      True);
  end;
  for LI := 0 to High(LStreams) do
    CheckEquals(10, System.Length(TSupportQuicNetStreams.ReceiveAll(
      TSupportQuicNetStreams.Accept(FPeer))), 'every stream arrives');
  FConnection.Close(3, nil);
  CheckTrue(FPeer.WaitClosed(TSupportQuicNetPair.TimeoutMs), 'closed');
  LCount := 0;
  LLost := False;
  LOldest := False;
  LNewest := False;
  while FPeer.TryNextEvent(LEvent) do
  begin
    Inc(LCount);
    if LEvent.Kind = TQuicConnectionEventKind.ConnectionLost then
      LLost := True
    else if LEvent.Kind in [TQuicConnectionEventKind.StreamReadable,
      TQuicConnectionEventKind.StreamAcknowledged] then
    begin
      LOldest := LOldest or (LEvent.StreamId = LStreams[0].Id);
      LNewest := LNewest or (LEvent.StreamId = LStreams[High(LStreams)].Id);
    end;
  end;
  CheckTrue(LCount <= 4, 'bounded');
  CheckTrue(LLost, 'the loss is never dropped');
  CheckTrue(LNewest, 'the newest events are kept');
  CheckFalse(LOldest, 'and the oldest are the ones dropped');
  CheckTrue(FPeer.Info.DroppedEvents > 0, 'counted');
end;

procedure TTestQuicNetInMemory.TestTheAcceptBacklogRefusesTheNext;
var
  LLimits: TQuicNetLimits;
  LSecond: IQuicNetConnection;
  LError: TQuicConnectionError;
  LConnect: TSupportQuicCallThread;
  LHeld, LInitial, LI, LPasses: Int32;
  LReturned: Boolean;
  LEndsAt: Int64;
begin
  FPair := TSupportQuicNetPair.Create;
  // set after the server was opened: it applies to the next incoming
  LLimits := TQuicNetLimits.Default;
  LLimits.AcceptBacklog := 1;
  FPair.Server.SetLimits(LLimits);
  FConnection := FPair.Connect;
  LError := LostBy(DoConnectParking, 'refused while the first is not taken');
  CheckEquals(Ord(TQuicConnectionErrorKind.TransportPeer), Ord(LError.Kind), 'by the server');
  CheckEqualsUInt64(ConnectionRefused, LError.Code, 'CONNECTION_REFUSED');
  // a datagram of a client that comes late is a new incoming, which must be decided while there
  // is no room: the first datagram of a third client is lost on its way, and reaches the
  // server after the refusal above; what the refused client still had to send is out first
  Quiesce(FPair.ClientSocket);
  FPair.ClientSocket.SetDropping(True);
  LHeld := FPair.ClientSocket.SendCalls;
  LConnect := TSupportQuicCallThread.Create(DoConnectThird);
  try
    LEndsAt := TQuicSystemTime.MonotonicMicros +
      Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
    // a datagram that carries an Initial is padded to 1200 bytes; nothing else the client
    // sends here is that long. Everything it sends is lost until the test has made room
    LInitial := -1;
    while (LInitial < 0) and (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    begin
      for LI := LHeld to FPair.ClientSocket.SendCalls - 1 do
        if System.Length(FPair.ClientSocket.SendData(LI)) >= 1200 then
        begin
          LInitial := LI;
          Break;
        end;
      if LInitial < 0 then
        Sleep(1);
    end;
    CheckTrue(LInitial >= 0, 'the third client sent its Initial');
    // the pass that reads it decides it; the loop then sleeps until a datagram, a timer or
    // its longest wait ends, and the room is made before then
    Hold(FPair.ServerSocket);
    LPasses := FPair.ServerSocket.Passes;
    FPair.ServerSocket.Deliver(FPair.ClientSocket.SendData(LInitial), FPair.ClientAddress);
    FPair.ServerSocket.Resume;
    LEndsAt := TQuicSystemTime.MonotonicMicros +
      Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
    while (FPair.ServerSocket.Passes < LPasses + 2) and
      (TQuicSystemTime.MonotonicMicros < LEndsAt) do
      Sleep(1);
    CheckTrue(FPair.ServerSocket.Passes >= LPasses + 2, 'the pass that read it is over');
    // the room is made now: a client decided late takes it, and the next connect is refused
    FPeer := FPair.Accept;
    // the refusal is read at once; a third client that was admitted never ends, and the wait
    // stays shorter than the time the server keeps its unfinished handshake
    LReturned := LConnect.Returned(2000 * TSupportQuicNetScale.Time);
    // from here what the client sends arrives; until now all of it was lost
    FPair.ClientSocket.SetDropping(False);
    LSecond := FPair.Connect;
    CheckTrue(LSecond <> nil, 'room again');
    CheckTrue(LReturned, 'the third connect returned');
    CheckTrue(LConnect.RaisedClass = EQuicNetConnectionLost, 'refused: ' + LConnect.RaisedMessage);
  finally
    LConnect.Free;
  end;
end;

procedure TTestQuicNetInMemory.TestSilentClientsDoNotStopARealClient;
const
  Backlog = 4;
  Silent = 3 * Backlog;
var
  LLimits: TQuicNetLimits;
  LInitials: TArray<TBytes>;
  LI: Int32;
begin
  LInitials := TSupportQuicSilentClients.Initials(Silent);
  FPair := TSupportQuicNetPair.Create;
  LLimits := TQuicNetLimits.Default;
  LLimits.AcceptBacklog := Backlog;
  FPair.Server.SetLimits(LLimits);
  // ahead of the client's first datagram in the server's inbox
  for LI := 0 to Silent - 1 do
    FPair.ServerSocket.Deliver(LInitials[LI], TSupportQuicSilentClients.Address(LI));
  ConnectAndAccept;
  CheckTrue(FPeer.Info.Retried, 'the client proved its address');
end;

procedure TTestQuicNetInMemory.TestInvalidLimitsAreRefused;
var
  LI: Int32;
  LLimits: TQuicNetLimits;
  LRaised: Boolean;
begin
  FPair := TSupportQuicNetPair.Create;
  for LI := 0 to 5 do
  begin
    LLimits := TQuicNetLimits.Default;
    case LI of
      0: LLimits.MaxPendingEvents := 0;
      1: LLimits.AcceptBacklog := 0;
      2: LLimits.MaxUnsentPerStream := 0;
      3: LLimits.MaxConcurrentVerdicts := 0;
      4: LLimits.HandshakeTimeoutMs := -1;
    else
      LLimits.MaxPendingVerdicts := -1;
    end;
    LRaised := False;
    try
      FPair.Server.SetLimits(LLimits);
    except
      on EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, 'limit ' + IntToStr(LI));
  end;
  LLimits := TQuicNetLimits.Default;
  LLimits.MaxPendingVerdicts := 0;
  FPair.Client.SetLimits(LLimits);
end;

procedure TTestQuicNetInMemory.TestEqualEventsAreKeptOnce;
var
  LEvent: TQuicConnectionEvent;
  LReadable, LCompletes, LOpened: Int32;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  TSupportQuicNetStreams.Send(FStream, TSupportQuicNetStreams.Pattern(10, 1), False);
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  TSupportQuicNetStreams.Receive(FPeerStream, 10);
  TSupportQuicNetStreams.Send(FStream, TSupportQuicNetStreams.Pattern(10, 2), False);
  TSupportQuicNetStreams.Receive(FPeerStream, 10);
  LReadable := 0;
  LCompletes := 0;
  LOpened := 0;
  while FPeer.TryNextEvent(LEvent) do
  begin
    case LEvent.Kind of
      TQuicConnectionEventKind.StreamReadable:
        Inc(LReadable);
      TQuicConnectionEventKind.HandshakeComplete:
        Inc(LCompletes);
      TQuicConnectionEventKind.StreamOpened:
        Inc(LOpened);
    end;
    CheckFalse(LEvent.Kind = TQuicConnectionEventKind.PeerCertificateReceived,
      'answered by the layer');
  end;
  CheckEquals(1, LReadable, 'readable once');
  CheckEquals(1, LCompletes, 'complete once');
  CheckEquals(1, LOpened, 'opened once');
end;

procedure TTestQuicNetInMemory.TestALocalCloseIsReportedWithoutAnEvent;
var
  LEvent: TQuicConnectionEvent;
  LError: TQuicConnectionError;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  while FConnection.TryNextEvent(LEvent) do
    ;
  FBuffer := nil;
  SetLength(FBuffer, 10);
  FConnection.Close(7, TBytes.Create(1, 2));
  CheckEquals(Ord(TQuicConnectionErrorKind.ApplicationLocal),
    Ord(FConnection.Info.Error.Kind), 'at once');
  CheckEqualsUInt64(7, FConnection.Info.Error.Code, 'the code');
  LError := LostBy(DoReadShort, 'reading');
  CheckEquals(Ord(TQuicConnectionErrorKind.ApplicationLocal), Ord(LError.Kind), 'local');
  CheckEqualsUInt64(7, LError.Code, 'the code again');
  CheckEquals(2, System.Length(LError.Reason), 'the reason');
  LostBy(DoOpenStream, 'opening');
  LostBy(DoWaitHandshake, 'waiting for the handshake');
  CheckTrue(FConnection.WaitClosed(TSupportQuicNetPair.TimeoutMs), 'closed');
  CheckEquals(Ord(TQuicConnectionState.Drained), Ord(FConnection.Info.State), 'drained');
  while FConnection.TryNextEvent(LEvent) do
    CheckFalse(LEvent.Kind = TQuicConnectionEventKind.ConnectionLost, 'no loss event');
  CheckTrue(TSupportQuicNetStreams.WaitEvent(FPeer,
    TQuicConnectionEventKind.ConnectionLost), 'the peer is told');
  CheckEquals(Ord(TQuicConnectionErrorKind.ApplicationPeer), Ord(FPeer.Info.Error.Kind),
    'by the peer');
  CheckEqualsUInt64(7, FPeer.Info.Error.Code, 'with the code');
end;

procedure TTestQuicNetInMemory.TestAPeerResetAndStopSendingReachTheCaller;
var
  LCode: UInt64;
  LRaised: Boolean;
  LEndsAt: Int64;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  TSupportQuicNetStreams.Send(FStream, TBytes.Create(1), False);
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  FPeerStream.Reset(11);
  FBuffer := nil;
  SetLength(FBuffer, 100);
  LCode := 0;
  try
    DoReadOnce;
    Fail('no reset');
  except
    on E: EQuicNetStreamReset do
      LCode := E.ErrorCode;
  end;
  CheckEqualsUInt64(11, LCode, 'the reset code');
  FPeerStream.StopSending(12);
  LRaised := False;
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  while (not LRaised) and (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    try
      FStream.Write(FBuffer, 0, 100, TSupportQuicNetPair.TimeoutMs);
      Sleep(5);
    except
      on E: EQuicNetStreamStopped do
      begin
        LRaised := True;
        LCode := E.ErrorCode;
      end;
    end;
  CheckTrue(LRaised, 'the writer is told');
  CheckEqualsUInt64(12, LCode, 'the stop code');
end;

procedure TTestQuicNetInMemory.TestMisuseIsRefused;
var
  LUni: IQuicNetStream;
  LFirst, LSecond, LRefused, LReader: TSupportQuicCallThread;
  LRaised, LFirstReturned: Boolean;
  LEndsAt: Int64;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  LUni := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Unidirectional);
  FStream := LUni;
  FBuffer := nil;
  SetLength(FBuffer, 10);
  CheckRaises(DoReadShort, EQuicInvalidOperationException, 'a send-only stream');
  CheckRaises(DoReadToEndOfTheStream, EQuicInvalidOperationException,
    'ReadToEnd of a send-only stream');
  LUni.Finish;
  CheckRaises(DoWriteOnce, EQuicInvalidOperationException, 'a write after Finish');
  LUni.Finish;
  LRaised := False;
  try
    LUni.Reset(UInt64(1) shl 62);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'an error code above 2^62-1');
  LRaised := False;
  try
    LUni.Write(FBuffer, 5, 6, ShortMs);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'a span beyond the data');
  LRaised := False;
  try
    FConnection.Close(UInt64(1) shl 62, nil);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'a close code above 2^62-1');
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  LRaised := False;
  try
    FStream.Read(FBuffer, 0, 0, ShortMs);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'a read of nothing');
  // two readers: whichever of them enters second is refused, and which it is does not matter
  LFirst := TSupportQuicCallThread.Create(DoReadOnce);
  LSecond := TSupportQuicCallThread.Create(DoReadOnce);
  try
    LEndsAt := TQuicSystemTime.MonotonicMicros +
      Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
    repeat
    until LFirst.Returned(5) or LSecond.Returned(5) or
      (TQuicSystemTime.MonotonicMicros >= LEndsAt);
    LFirstReturned := LFirst.Returned(0);
    CheckTrue(LFirstReturned <> LSecond.Returned(0), 'exactly one is refused');
    if LFirstReturned then
    begin
      LRefused := LFirst;
      LReader := LSecond;
    end
    else
    begin
      LRefused := LSecond;
      LReader := LFirst;
    end;
    CheckTrue(LRefused.RaisedClass = EQuicInvalidOperationException, 'the refusal');
    CheckFalse(LReader.Returned(ShortMs), 'the other keeps waiting');
    FConnection.Close(0, nil);
    CheckTrue(LReader.Returned(TSupportQuicNetPair.TimeoutMs), 'released by the close');
    CheckTrue(LReader.RaisedClass = EQuicNetConnectionLost, 'as lost');
  finally
    LSecond.Free;
    LFirst.Free;
  end;
end;

procedure TTestQuicNetInMemory.TestReleasingAnUnfinishedStreamResetsIt;
var
  LCount, LTotal: Int32;
  LCode: UInt64;
  LReset: Boolean;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  OpenStreamIntoField(TQuicStreamDirection.Unidirectional);
  TSupportQuicNetStreams.Send(FStream, TSupportQuicNetStreams.Pattern(100, 1), False);
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  TSupportQuicNetStreams.Receive(FPeerStream, 100);
  FStream := nil;
  FBuffer := nil;
  SetLength(FBuffer, 100);
  LReset := False;
  LCode := 1;
  LTotal := 0;
  try
    repeat
      LCount := FPeerStream.Read(FBuffer, 0, 100, TSupportQuicNetPair.TimeoutMs);
      Inc(LTotal, LCount);
    until LCount = 0;
  except
    on E: EQuicNetStreamReset do
    begin
      LReset := True;
      LCode := E.ErrorCode;
    end;
  end;
  CheckTrue(LReset, 'a reset, never an end');
  CheckEqualsUInt64(0, LCode, 'with code 0');
  CheckEquals(0, LTotal, 'and nothing more');
end;

procedure TTestQuicNetInMemory.TestReleasingAFinishedStreamSendsTheEnd;
var
  LData: TBytes;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  OpenStreamIntoField(TQuicStreamDirection.Unidirectional);
  LData := TSupportQuicNetStreams.Pattern(50000, 2);
  TSupportQuicNetStreams.Send(FStream, LData, True);
  FStream := nil;
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  CheckEqualBytes('all of it, and the end', LData,
    TSupportQuicNetStreams.ReceiveAll(FPeerStream));
end;

procedure TTestQuicNetInMemory.TestReleasingAnUnreadStreamStopsIt;
var
  LRaised: Boolean;
  LCode: UInt64;
  LEndsAt: Int64;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  OpenStreamIntoField(TQuicStreamDirection.Bidirectional);
  TSupportQuicNetStreams.Send(FStream, TBytes.Create(1), False);
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  TSupportQuicNetStreams.Send(FPeerStream, TBytes.Create(2), False);
  TSupportQuicNetStreams.Receive(FPeerStream, 1);
  FStream := nil;
  FBuffer := nil;
  SetLength(FBuffer, 10);
  LRaised := False;
  LCode := 1;
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  while (not LRaised) and (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    try
      FPeerStream.Write(FBuffer, 0, 10, TSupportQuicNetPair.TimeoutMs);
      Sleep(5);
    except
      on E: EQuicNetStreamStopped do
      begin
        LRaised := True;
        LCode := E.ErrorCode;
      end;
    end;
  CheckTrue(LRaised, 'asked to stop');
  CheckEqualsUInt64(0, LCode, 'with code 0');
end;

procedure TTestQuicNetInMemory.TestReleasingTheLastHandleClosesTheConnection;
var
  LEvent: TQuicConnectionEvent;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  OpenStreamIntoField(TQuicStreamDirection.Bidirectional);
  TSupportQuicNetStreams.Send(FStream, TBytes.Create(1), True);
  FConnection := nil;
  // a stream handle still keeps it open: the client pass took the release and flushed what it
  // produced, and the server pass read it and routed its events
  Quiesce(FPair.ClientSocket);
  Quiesce(FPair.ServerSocket);
  while FPeer.TryNextEvent(LEvent) do
    CheckFalse(LEvent.Kind = TQuicConnectionEventKind.ConnectionLost, 'still open');
  FStream := nil;
  CheckTrue(TSupportQuicNetStreams.WaitEvent(FPeer,
    TQuicConnectionEventKind.ConnectionLost), 'closed with the last handle');
  CheckEquals(Ord(TQuicConnectionErrorKind.ApplicationPeer), Ord(FPeer.Info.Error.Kind),
    'by the client');
  CheckEqualsUInt64(0, FPeer.Info.Error.Code, 'with code 0');
end;

procedure TTestQuicNetInMemory.TestAConnectThatGaveUpClosesItsConnection;
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LConnect: TSupportQuicCallThread;
  LAccepted: IQuicNetConnection;
  LEndsAt, LStartedAt, LHeldAt: Int64;
  LFirstFlight: Int32;
  LLate: Boolean;
begin
  TSupportQuicNetConfigs.Client(False, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  // the clock of the client stands still, so that no probe timeout adds a datagram to the first
  // flight: what it sends after the first flight is the close
  FPair := TSupportQuicNetPair.CreateResolving(LClientEndpoint, LClientConfig, nil,
    LServerEndpoint, LServerConfig, nil, TSupportQuicFixedClock.Create as IQuicMonotonicClock);
  // the server cannot answer, so the handshake of the client never completes
  FPair.ServerSocket.SetWritable(False);
  // the deadline of the connect is later than this instant
  LStartedAt := TQuicSystemTime.MonotonicMicros;
  LConnect := TSupportQuicCallThread.Create(DoConnectGivingUp);
  try
    LEndsAt := LStartedAt + Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
    while (FPair.ClientSocket.SendCalls = 0) and
      (TQuicSystemTime.MonotonicMicros < LEndsAt) do
      Sleep(1);
    CheckTrue(FPair.ClientSocket.SendCalls > 0, 'the first flight was sent');
    // the Flush that sends the flight has begun, and the thread is held at the Wait that
    // follows both of its Flushes: the sends so far are the flight
    Hold(FPair.ClientSocket);
    LHeldAt := TQuicSystemTime.MonotonicMicros;
    LFirstFlight := FPair.ClientSocket.SendCalls;
    FPair.ClientSocket.Resume;
    CheckTrue(LConnect.Returned(TSupportQuicNetPair.TimeoutMs), 'the connect returned');
    CheckTrue(LConnect.RaisedClass = EQuicNetHandshakeTimeout, 'the connect gave up');
    // the give-up is posted at or after the deadline: before it, none was posted when the
    // thread was held
    LLate := LHeldAt - LStartedAt >= Int64(GiveUpMs) * MicrosPerMilli;
    if LLate then
      NotRun('the I/O thread was held after the deadline of the connect')
    else
    begin
      LEndsAt := TQuicSystemTime.MonotonicMicros +
        Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
      while (FPair.ClientSocket.SendCalls = LFirstFlight) and
        (TQuicSystemTime.MonotonicMicros < LEndsAt) do
        Sleep(5);
      CheckTrue(FPair.ClientSocket.SendCalls > LFirstFlight, 'the client sent the close');
    end;
  finally
    LConnect.Free;
  end;
  if LLate then
    Exit;
  // the close is in the inbox of the server, which can answer from now on
  FPair.ServerSocket.SetWritable(True);
  RoundTrip(FPair.ServerSocket, FPair.ClientSocket);
  CheckFalse(FPair.Server.TryAccept(LAccepted), 'the connection is never offered');
end;

procedure TTestQuicNetInMemory.TestAStreamHandleThatGoesLastClosesTheConnection;
var
  LEvent: TQuicConnectionEvent;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  // a stream left open, so that its release resets it before the connection closes
  OpenStreamIntoField(TQuicStreamDirection.Bidirectional);
  TSupportQuicNetStreams.Send(FStream, TBytes.Create(1), False);
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  FConnection := nil;
  Quiesce(FPair.ClientSocket);
  Quiesce(FPair.ServerSocket);
  while FPeer.TryNextEvent(LEvent) do
    CheckFalse(LEvent.Kind = TQuicConnectionEventKind.ConnectionLost, 'still open');
  FStream := nil;
  CheckTrue(TSupportQuicNetStreams.WaitEvent(FPeer,
    TQuicConnectionEventKind.ConnectionLost), 'closed with the stream handle that went last');
  CheckEquals(Ord(TQuicConnectionErrorKind.ApplicationPeer), Ord(FPeer.Info.Error.Kind),
    'by the client');
  CheckEqualsUInt64(0, FPeer.Info.Error.Code, 'with code 0');
end;

procedure TTestQuicNetInMemory.TestAStreamRejectedInZeroRttStillClosesTheConnectionWhenItGoesLast;
const
  OtherPort = 4434;
var
  LOtherEndpoint: IQuicEndpointConfig;
  LOtherConfig: IQuicServerConfig;
  LOtherSocket: IQuicDatagramSocket;
  LOtherMemory: TSupportQuicMemorySocket;
  LOther: IQuicServer;
  LPeer: IQuicNetConnection;
  LEvent: TQuicConnectionEvent;
begin
  FPair := TSupportQuicNetPair.Create(True);
  Earn(FPair.Client, TSupportQuicNetPair.ServerPort, FPair.Server);
  // the same certificate under other ticket keys: it cannot take the ticket offered
  TSupportQuicNetConfigs.Server(True, nil, LOtherEndpoint, LOtherConfig);
  LOtherSocket := TSupportQuicMemorySocket.Create(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, OtherPort));
  LOtherMemory := LOtherSocket as TSupportQuicMemorySocket;
  TSupportQuicMemorySocket.Join(FPair.ClientSocket, LOtherMemory);
  LOther := TQuicServer.Open(
    TQuicServerSetup.Create(LOtherEndpoint, LOtherConfig),
    LOtherSocket,
    TSupportQuicCountingClock.Create as IQuicMonotonicClock);
  try
    LOtherMemory.SetWritable(False);
    ConnectEarlyIntoField(OtherPort);
    OpenStreamIntoField(TQuicStreamDirection.Bidirectional);
    TSupportQuicNetStreams.Send(FStream, TSupportQuicNetStreams.Pattern(500, 5), False);
    LOtherMemory.SetWritable(True);
    CheckTrue(FConnection.WaitHandshake(TSupportQuicNetPair.TimeoutMs), 'completes');
    CheckEquals(Ord(TQuicEarlyDataState.Rejected), Ord(FConnection.Info.Connection.EarlyData),
      'the client knows');
    CheckTrue(LOther.TryAccept(TSupportQuicNetPair.TimeoutMs, LPeer), 'accepted');
    // the stale stream handle is the last one: its release must still end the connection
    FConnection := nil;
    Quiesce(FPair.ClientSocket);
    Quiesce(LOtherMemory);
    while LPeer.TryNextEvent(LEvent) do
      CheckFalse(LEvent.Kind = TQuicConnectionEventKind.ConnectionLost, 'still open');
    FStream := nil;
    CheckTrue(TSupportQuicNetStreams.WaitEvent(LPeer,
      TQuicConnectionEventKind.ConnectionLost), 'closed with the rejected stream handle');
    CheckEquals(Ord(TQuicConnectionErrorKind.ApplicationPeer), Ord(LPeer.Info.Error.Kind),
      'by the client');
    CheckEqualsUInt64(0, LPeer.Info.Error.Code, 'with code 0');
  finally
    LPeer := nil;
    LOther.Abort;
  end;
end;

procedure TTestQuicNetInMemory.TestTimeoutsAgainstASilentPeer;
var
  LPeer: IQuicNetConnection;
  LStream: IQuicNetStream;
  LEvent: TQuicConnectionEvent;
  LRaised: Boolean;
  LStart: Int64;
begin
  FPair := TSupportQuicNetPair.Create;
  CheckFalse(FPair.Server.TryAccept(LPeer), 'nothing to take');
  LStart := TQuicSystemTime.MonotonicMicros;
  CheckFalse(FPair.Server.TryAccept(ShortMs, LPeer), 'nothing came');
  CheckTrue(TQuicSystemTime.MonotonicMicros - LStart >= ShortMs * MicrosPerMilli,
    'after the time');
  FPair.ServerSocket.SetWritable(False);
  LRaised := False;
  try
    FPair.Client.Connect(FPair.ServerAddress, TSupportQuicNetConfigs.ServerName, ShortMs);
  except
    on EQuicNetHandshakeTimeout do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'the handshake timed out');
  // the give-up was posted before the call returned: this pass applies it, and the close is
  // flushed ahead of anything the server sends
  Quiesce(FPair.ClientSocket);
  FPair.ServerSocket.SetWritable(True);
  // the server's answer, and what the client would reply to it, are taken: no connection
  // was made by the abandoned handshake
  RoundTrip(FPair.ServerSocket, FPair.ClientSocket);
  CheckFalse(FPair.Server.TryAccept(LPeer), 'the abandoned handshake is never offered');
  ConnectAndAccept;
  CheckFalse(FConnection.TryAcceptStream(LStream), 'no stream');
  CheckFalse(FConnection.TryAcceptStream(ShortMs, LStream), 'none came');
  CheckTrue(FConnection.WaitHandshake(ShortMs), 'complete');
  CheckFalse(FConnection.WaitClosed(ShortMs), 'open');
  while FConnection.TryNextEvent(LEvent) do
    ;
  CheckFalse(FConnection.TryNextEvent(ShortMs, LEvent), 'no event');
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  FBuffer := nil;
  SetLength(FBuffer, 10);
  CheckRaises(DoReadShort, EQuicNetReadTimeout, 'the read');
  // the stream is intact
  TSupportQuicNetStreams.Send(FStream, TBytes.Create(1), True);
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  TSupportQuicNetStreams.Send(FPeerStream, TBytes.Create(2, 3), True);
  CheckEqualBytes('after the timeout', TBytes.Create(2, 3),
    TSupportQuicNetStreams.ReceiveAll(FStream));
end;

procedure TTestQuicNetInMemory.TestAnIdleConnectionIsLost;
var
  LTransport: IQuicTransportConfigBuilder;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LError: TQuicConnectionError;
begin
  LTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LTransport.WithMaxIdleTimeoutMs(500 * TSupportQuicNetScale.Time).WithInitialRttMs(20);
  TSupportQuicNetConfigs.ClientWithTransport(LTransport.Build, LClientEndpoint,
    LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  FPair := TSupportQuicNetPair.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  FBuffer := nil;
  SetLength(FBuffer, 10);
  LError := LostBy(DoReadOnce, 'a blocked read');
  CheckEquals(Ord(TQuicConnectionErrorKind.IdleTimeout), Ord(LError.Kind), 'idle');
  CheckTrue(FConnection.WaitClosed(TSupportQuicNetPair.TimeoutMs), 'closed');
  LostBy(DoWriteOnce, 'writing');
end;

procedure TTestQuicNetInMemory.TestARetriedClientIsReported;
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServer: IQuicServerConfigBuilder;
begin
  TSupportQuicNetConfigs.Client(False, nil, LClientEndpoint, LClientConfig);
  LServerEndpoint := (TQuicEndpointConfigBuilder.Create(TSupportQuicCrypto.Provider)
    as IQuicEndpointConfigBuilder).Build;
  LServer := TQuicServerConfigBuilder.Create(TSupportQuicTls.ServerFactory(
    TSupportQuicTls.ServerBuilder(TSupportQuicTls.EcP256Chain)))
    as IQuicServerConfigBuilder;
  LServer.WithRetryRequired(True);
  FPair := TSupportQuicNetPair.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServer.Build);
  ConnectAndAccept;
  CheckTrue(FPeer.Info.Retried, 'the client came back with the token');
  CheckFalse(FConnection.Info.Retried, 'a server''s flag');
end;

{ TTestQuicNetVerdicts }

procedure TTestQuicNetVerdicts.TearDown;
var
  LI: Int32;
begin
  // so that no thread stays in a call the test holds
  if FResolver <> nil then
    Resolver.ReleaseAll;
  for LI := 0 to System.High(FConnections) do
    FConnections[LI] := nil;
  FAccepted := nil;
  inherited TearDown;
  FResolver := nil;
end;

procedure TTestQuicNetVerdicts.SetUp;
begin
  inherited SetUp;
  FBeganAt := TQuicSystemTime.MonotonicMicros;
end;

function TTestQuicNetVerdicts.Resolver: TSupportQuicResolver;
begin
  Result := FResolver as TSupportQuicResolver;
end;

procedure TTestQuicNetVerdicts.NewResolver;
begin
  FResolver := TSupportQuicResolver.Create;
end;

procedure TTestQuicNetVerdicts.ParkingServerPair(ADeadlineMs: Cardinal;
  AWorkers, AQueued: Int32; const AServerClock: IQuicMonotonicClock);
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LLimits: TQuicNetLimits;
begin
  NewResolver;
  TSupportQuicNetConfigs.CertifiedClient(LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.ParkingServer(ADeadlineMs, nil, LServerEndpoint, LServerConfig);
  FPair := TSupportQuicNetPair.CreateResolving(LClientEndpoint, LClientConfig, nil,
    LServerEndpoint, LServerConfig, FResolver, nil, AServerClock);
  LLimits := TQuicNetLimits.Default;
  LLimits.MaxConcurrentVerdicts := AWorkers;
  LLimits.MaxPendingVerdicts := AQueued;
  FPair.Server.SetLimits(LLimits);
end;

procedure TTestQuicNetVerdicts.ParkingClientPair(ADeadlineMs: Cardinal; ALive: Boolean;
  const ATransport: IQuicTransportConfig; const AResolver: IQuicPeerVerdictResolver;
  const AClock: IQuicMonotonicClock);
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
begin
  TSupportQuicNetConfigs.ParkingClient(ADeadlineMs, ALive, ATransport, LClientEndpoint,
    LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  FPair := TSupportQuicNetPair.CreateResolving(LClientEndpoint, LClientConfig, AResolver,
    LServerEndpoint, LServerConfig, nil, AClock);
end;

procedure TTestQuicNetVerdicts.Connect(AIndex: Int32);
begin
  FConnections[AIndex] := FPair.Connect;
end;

procedure TTestQuicNetVerdicts.DoConnect;
begin
  Connect(0);
end;

procedure TTestQuicNetVerdicts.DoQuiesceClient;
begin
  FQuiescedInCall := FPair.ClientSocket.Quiesce(TSupportQuicNetPair.TimeoutMs);
end;

procedure TTestQuicNetVerdicts.CheckServerCounts(AOccupied, AQueued: Int32;
  const AName: string);
var
  LEndsAt: Int64;
begin
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  while ((FPair.Server.ActiveVerdicts <> AOccupied) or
    (FPair.Server.PendingVerdicts <> AQueued)) and
    (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    Sleep(5);
  if (FPair.Server.ActiveVerdicts <> AOccupied) or
    (FPair.Server.PendingVerdicts <> AQueued) then
    Fail(AName + ': expected ' + IntToStr(AOccupied) + ' occupied and ' + IntToStr(AQueued) +
      ' queued; ' + VerdictState);
end;

function TTestQuicNetVerdicts.VerdictState: string;
begin
  Result := IntToStr((TQuicSystemTime.MonotonicMicros - FBeganAt) div MicrosPerMilli) +
    ' ms since the case began; server: ' + IntToStr(FPair.Server.ActiveVerdicts) +
    ' occupied, ' + IntToStr(FPair.Server.PendingVerdicts) + ' queued; client: ' +
    IntToStr(FPair.Client.ActiveVerdicts) + ' occupied; ' +
    IntToStr(FAcceptedCount) + ' accepted;';
  if FResolver <> nil then
    Result := Result + ' resolver:' + Resolver.Describe;
end;

procedure TTestQuicNetVerdicts.CheckClientIdle(const AName: string);
var
  LEndsAt: Int64;
begin
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  while (FPair.Client.ActiveVerdicts <> 0) and
    (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    Sleep(5);
  CheckEquals(0, FPair.Client.ActiveVerdicts, AName);
end;

function TTestQuicNetVerdicts.LostCode(AIndex: Int32): UInt64;
var
  LInfo: TQuicNetConnectionInfo;
begin
  CheckTrue(TSupportQuicNetStreams.WaitEvent(FConnections[AIndex],
    TQuicConnectionEventKind.ConnectionLost), 'lost');
  LInfo := FConnections[AIndex].Info;
  CheckEquals(Ord(TQuicConnectionErrorKind.TransportPeer), Ord(LInfo.Error.Kind),
    'by the peer');
  Result := LInfo.Error.Code;
end;

function TTestQuicNetVerdicts.IsLost(AIndex: Int32): Boolean;
begin
  Result := FConnections[AIndex].Info.Error.Kind <> TQuicConnectionErrorKind.None;
end;

procedure TTestQuicNetVerdicts.CheckAccepted(const AName: string);
begin
  if not FPair.Server.TryAccept(TSupportQuicNetPair.TimeoutMs, FAccepted) then
    Fail(AName + ': no connection was accepted in time; ' + VerdictState);
  Inc(FAcceptedCount);
end;

procedure TTestQuicNetVerdicts.TestAResolverAcceptsAndSeesTheParkedContext;
var
  LContext: TQuicPeerVerdictContext;
begin
  NewResolver;
  ParkingClientPair(10000, True, nil, FResolver, nil);
  Connect(0);
  CheckAccepted('the handshake completed');
  CheckEquals(1, Resolver.Entered, 'asked once');
  LContext := Resolver.Context(0);
  CheckEquals(Ord(TQuicRevocationPosture.Hard), Ord(LContext.RevocationPosture),
    'the posture of the park');
  CheckEquals(TSupportQuicNetConfigs.ServerName, LContext.HostName, 'the host');
  CheckFalse(LContext.VerifyingClient, 'a server certificate');
  CheckTrue(System.Length(LContext.Chain) > 0, 'the chain');
  CheckTrue(System.Length(LContext.ValidatedPath) > 0, 'the path');
  CheckTrue((LContext.DeadlineMs > 1) and (LContext.DeadlineMs <= 10000),
    'the budget left: ' + IntToStr(LContext.DeadlineMs));
  CheckTrue(Resolver.ThreadId(0) <> TThread.CurrentThread.ThreadID, 'on another thread');
  CheckClientIdle('the thread is free again');
end;

procedure TTestQuicNetVerdicts.TestAResolverRejectsAsTold;
var
  LError: TQuicConnectionError;
begin
  NewResolver;
  Resolver.Reject(0, BadCertificateAlert);
  Resolver.Reject(1, 46);
  ParkingClientPair(10000, False, nil, FResolver, nil);
  LError := LostBy(DoConnect, 'rejected');
  CheckEquals(Ord(TQuicConnectionErrorKind.TransportLocal), Ord(LError.Kind), 'ours');
  CheckEqualsUInt64(CryptoBadCertificate, LError.Code, 'with the alert given');
  LError := LostBy(DoConnect, 'rejected again');
  CheckEqualsUInt64(CryptoCertificateUnknown, LError.Code, 'certificate_unknown');
end;

procedure TTestQuicNetVerdicts.TestAResolverThatRaisesRejectsWithInternalError;
var
  LError: TQuicConnectionError;
begin
  NewResolver;
  Resolver.Fault(0);
  ParkingClientPair(10000, False, nil, FResolver, nil);
  LError := LostBy(DoConnect, 'rejected');
  CheckEqualsUInt64(CryptoInternalError, LError.Code, 'internal_error');
  Connect(1);
  CheckEquals(2, Resolver.Entered, 'the pool goes on');
end;

procedure TTestQuicNetVerdicts.TestAResolverThatIgnoresItsBudgetIsRejectedByTheConnection;
var
  LError: TQuicConnectionError;
  LStart: Int64;
begin
  NewResolver;
  Resolver.Hold(0);
  ParkingClientPair(1000, False, nil, FResolver, nil);
  LStart := TQuicSystemTime.MonotonicMicros;
  LError := LostBy(DoConnect, 'rejected');
  CheckEquals(Ord(TQuicConnectionErrorKind.TransportLocal), Ord(LError.Kind), 'ours');
  CheckEqualsUInt64(CryptoCertificateUnknown, LError.Code, 'certificate_unknown');
  // the budget of 1 s, and the grace of 1 s that follows it: the park ends at the deadline
  CheckTrue(TQuicSystemTime.MonotonicMicros - LStart >= 1950 * MicrosPerMilli,
    'not before the deadline');
  CheckEquals(1, FPair.Client.ActiveVerdicts, 'the thread is still in the call');
  Resolver.Release(0);
  CheckClientIdle('free once it returns');
end;

procedure TTestQuicNetVerdicts.TestASoftResolverWithASlowResponderAcceptsWithinTheGrace;
const
  BudgetMs = 1000;
  OverrunMs = 300;
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LFetcher: ISupportQuicFetcher;
  LCheck: TSupportQuicRevocationCheck;
  LClock: ISupportQuicManualClock;
begin
  // the clock of the client moves only when the responder takes time: all of the time it is
  // given and 300 ms of the grace
  LClock := TSupportQuicManualClock.Create;
  LFetcher := TSupportQuicFetcher.Create(nil, LClock, OverrunMs);
  // the I/O thread makes a whole pass at that time, before the verdict is posted
  (LFetcher as TSupportQuicFetcher).AfterAdvance := DoQuiesceClient;
  LCheck := TSupportQuicRevocationCheck.Create(LFetcher, False, nil, LClock);
  TSupportQuicNetConfigs.LiveParkingClient(BudgetMs, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.LiveServer(LServerEndpoint, LServerConfig);
  FPair := TSupportQuicNetPair.CreateResolving(LClientEndpoint, LClientConfig,
    LCheck.Resolver(True), LServerEndpoint, LServerConfig, nil, LClock);
  Connect(0);
  CheckTrue(FQuiescedInCall, 'the I/O thread made a pass after the budget');
  CheckEquals(1, LFetcher.Requests, 'the responder was asked');
  CheckEquals(BudgetMs, LFetcher.LastTimeoutMs, 'given the whole budget');
  CheckEqualsUInt64(UInt64(BudgetMs + OverrunMs) * MicrosPerMilli,
    LClock.Now - TSupportQuicManualClock.StartMicros, 'the answer came after the budget');
  CheckAccepted('and accepted');
end;

procedure TTestQuicNetVerdicts.TestAClientConnectsBeforeTheServerRejectsItsCertificate;
var
  LContext: TQuicPeerVerdictContext;
begin
  ParkingServerPair(10000, 4, 32);
  Resolver.Hold(0);
  Resolver.Reject(0, BadCertificateAlert);
  Connect(0);
  CheckTrue(Resolver.WaitEntered(1), 'asked');
  CheckFalse(IsLost(0), 'connected');
  // the park is held: the connection is not offered while it is judged
  Quiesce(FPair.ServerSocket);
  CheckFalse(FPair.Server.TryAccept(FAccepted), 'not offered while judged');
  LContext := Resolver.Context(0);
  CheckTrue(LContext.VerifyingClient, 'a client certificate');
  CheckEquals('', LContext.HostName, 'no host');
  Resolver.Release(0);
  CheckEqualsUInt64(CryptoBadCertificate, LostCode(0), 'the rejection arrives as a loss');
  Quiesce(FPair.ServerSocket);
  CheckFalse(FPair.Server.TryAccept(FAccepted), 'never offered');
end;

procedure TTestQuicNetVerdicts.TestABlockedResolverDoesNotDelayAnotherConnection;
begin
  ParkingServerPair(10000, 4, 32);
  Resolver.Hold(0);
  Connect(0);
  CheckTrue(Resolver.WaitEntered(1), 'the first is held');
  Connect(1);
  CheckAccepted('the second is decided');
  CheckServerCounts(1, 0, 'the first still');
end;

procedure TTestQuicNetVerdicts.TestABurstOfParksWaitsInTheQueue;
var
  LI: Int32;
begin
  ParkingServerPair(10000, 2, 32);
  Resolver.HoldAll;
  for LI := 0 to 4 do
    Connect(LI);
  CheckServerCounts(2, 3, 'two at once, the rest waiting');
  // a worker is occupied from its hand-over, before it is in the resolver
  CheckTrue(Resolver.WaitEntered(2), 'both are in the resolver');
  CheckEquals(2, Resolver.Entered, 'no more threads');
  Resolver.ReleaseAll;
  for LI := 0 to 4 do
    CheckAccepted('answered ' + IntToStr(LI));
  CheckEquals(5, Resolver.Entered, 'each park once');
  CheckServerCounts(0, 0, 'all done');
end;

procedure TTestQuicNetVerdicts.TestAFullQueueRejectsAtOnce;
var
  LStart: Int64;
begin
  ParkingServerPair(10000, 1, 1);
  Resolver.Hold(0);
  Connect(0);
  CheckTrue(Resolver.WaitEntered(1), 'held');
  Connect(1);
  CheckServerCounts(1, 1, 'one waits');
  LStart := TQuicSystemTime.MonotonicMicros;
  Connect(2);
  CheckEqualsUInt64(CryptoCertificateUnknown, LostCode(2), 'no room');
  CheckTrue(TQuicSystemTime.MonotonicMicros - LStart <
    5000 * TSupportQuicNetScale.Time * MicrosPerMilli, 'at once');
  CheckServerCounts(1, 1, 'as before');
  CheckFalse(IsLost(1), 'the waiting one stays');
end;

procedure TTestQuicNetVerdicts.TestAQueuedParkAgesOutAndAWorkerKeepsItsSlot;
var
  LClock: ISupportQuicManualClock;
begin
  // the server's clock moves only when the test says so
  LClock := TSupportQuicManualClock.Create;
  ParkingServerPair(2000, 1, 1, LClock);
  Resolver.Hold(0);
  Connect(0);
  CheckTrue(Resolver.WaitEntered(1), 'held');
  Connect(1);
  CheckServerCounts(1, 1, 'one waits');
  // past the budget and the grace of 1 s that follows it; the I/O thread handles its timers
  // at the new time in the pass that follows
  LClock.Advance((2000 + 1000 + 500) * MicrosPerMilli);
  Quiesce(FPair.ServerSocket);
  CheckEqualsUInt64(CryptoCertificateUnknown, LostCode(1), 'rejected unanswered');
  CheckEqualsUInt64(CryptoCertificateUnknown, LostCode(0), 'the held one too');
  CheckServerCounts(1, 0, 'its job is gone; the thread is still in the call');
  Connect(2);
  CheckServerCounts(1, 1, 'the next waits');
  Resolver.Release(0);
  CheckAccepted('the thread takes it');
  CheckEquals(2, Resolver.Entered, 'the aged one was never asked');
  CheckServerCounts(0, 0, 'done');
end;

procedure TTestQuicNetVerdicts.TestAQueuedSoftJobTakenAfterItsBudgetAccepts;
var
  LClock: ISupportQuicManualClock;
begin
  // the server's clock moves only when the test says so
  LClock := TSupportQuicManualClock.Create;
  ParkingServerPair(2000, 1, 1, LClock);
  // the certificate lists no responder, which a Soft check accepts
  Resolver.Inner := TSupportQuicTls.UnreachableSoftResolver;
  Resolver.Hold(0);
  Connect(0);
  CheckTrue(Resolver.WaitEntered(1), 'held');
  Connect(1);
  CheckServerCounts(1, 1, 'one waits');
  // past its budget of 2 s, within the grace that follows, which is at least 1 s
  LClock.Advance((2000 + 500) * MicrosPerMilli);
  Resolver.Release(0);
  // the server confirms the handshake only once it has accepted the certificate
  CheckTrue(TSupportQuicNetStreams.WaitEvent(FConnections[1],
    TQuicConnectionEventKind.HandshakeConfirmed), 'accepted');
  CheckEquals(1, Resolver.Context(1).DeadlineMs, 'started after its budget');
  CheckFalse(IsLost(1), 'not rejected');
end;

procedure TTestQuicNetVerdicts.TestAPeerCloseFreesAQueuedSlot;
begin
  ParkingServerPair(10000, 1, 1);
  Resolver.Hold(0);
  Connect(0);
  CheckTrue(Resolver.WaitEntered(1), 'held');
  Connect(1);
  CheckServerCounts(1, 1, 'one waits');
  FConnections[1].Close(0, nil);
  CheckServerCounts(1, 0, 'its job is gone');
  Connect(2);
  CheckServerCounts(1, 1, 'the next has its place');
  CheckFalse(IsLost(2), 'not rejected');
  Resolver.Release(0);
  CheckAccepted('the first');
  CheckAccepted('the third');
  CheckEquals(2, Resolver.Entered, 'the closed one was never asked');
end;

procedure TTestQuicNetVerdicts.TestAClockThatRaisesOnAVerdictThreadRejectsThatPark;
var
  LClock: IQuicMonotonicClock;
  LRaising: TSupportQuicRaisingClock;
  LError: TQuicConnectionError;
  LLimits: TQuicNetLimits;
begin
  NewResolver;
  LClock := TSupportQuicRaisingClock.Create;
  LRaising := LClock as TSupportQuicRaisingClock;
  ParkingClientPair(10000, False, nil, FResolver, LClock);
  LLimits := TQuicNetLimits.Default;
  LLimits.MaxConcurrentVerdicts := 1;
  FPair.Client.SetLimits(LLimits);
  LRaising.Arm(True);
  LError := LostBy(DoConnect, 'rejected');
  CheckEqualsUInt64(CryptoInternalError, LError.Code, 'internal_error');
  CheckEquals(1, LRaising.Raised, 'once');
  CheckEquals(0, Resolver.Entered, 'the resolver was not asked');
  CheckClientIdle('the thread is free');
  LRaising.Arm(False);
  Connect(1);
  CheckEquals(1, Resolver.Entered, 'and usable');
  CheckTrue(Resolver.ThreadId(0) = LRaising.RaisedOn, 'by the thread that met the fault');
end;

procedure TTestQuicNetVerdicts.TestVerdictsPostedTogetherAreAllApplied;
var
  LI: Int32;
begin
  ParkingServerPair(10000, 4, 32);
  Resolver.HoldAll;
  for LI := 0 to 3 do
    Connect(LI);
  CheckTrue(Resolver.WaitEntered(4), 'four threads hold a park each');
  CheckServerCounts(4, 0, 'all four occupied');
  // all four answer at once: their verdicts are posted together
  Resolver.ReleaseAll;
  for LI := 0 to 3 do
    CheckAccepted('decided ' + IntToStr(LI));
  CheckServerCounts(0, 0, 'every worker is free again');
end;

procedure TTestQuicNetVerdicts.DoReadCounts;
begin
  while not FReadersStop do
  begin
    FPair.Server.ActiveVerdicts;
    FPair.Server.PendingVerdicts;
    Sleep(1);
  end;
end;

procedure TTestQuicNetVerdicts.TestTheVerdictCountsAreReadFromManyThreads;
var
  LReaders: array [0 .. 3] of TSupportQuicCallThread;
  LI: Int32;
begin
  ParkingServerPair(10000 * TSupportQuicNetScale.Time, 2, 32);
  FReadersStop := False;
  for LI := 0 to 3 do
    LReaders[LI] := nil;
  try
    for LI := 0 to 3 do
      LReaders[LI] := TSupportQuicCallThread.Create(DoReadCounts);
    Resolver.HoldAll;
    for LI := 0 to 4 do
      try
        Connect(LI);
      except
        on E: Exception do
          Fail('connect ' + IntToStr(LI) + ': ' + E.Message + '; ' + VerdictState);
      end;
    CheckServerCounts(2, 3, 'two at once, the rest waiting');
    Resolver.ReleaseAll;
    for LI := 0 to 4 do
      CheckAccepted('answered ' + IntToStr(LI));
    CheckServerCounts(0, 0, 'all done');
  finally
    FReadersStop := True;
    for LI := 0 to 3 do
    begin
      if LReaders[LI] <> nil then
      begin
        if not LReaders[LI].Returned(TSupportQuicNetPair.TimeoutMs) then
          Fail('reader ' + IntToStr(LI) + ' did not end; ' + VerdictState);
        CheckTrue(LReaders[LI].RaisedClass = nil,
          'reader ' + IntToStr(LI) + ' raised ' + LReaders[LI].RaisedMessage);
      end;
      LReaders[LI].Free;
    end;
  end;
end;

procedure TTestQuicNetVerdicts.TestAFirstJobRunsOnce;
var
  LLimits: TQuicNetLimits;
begin
  NewResolver;
  ParkingClientPair(10000, False, nil, FResolver, nil);
  LLimits := TQuicNetLimits.Default;
  LLimits.MaxConcurrentVerdicts := 1;
  FPair.Client.SetLimits(LLimits);
  // the first job of a worker is in its mailbox before the thread runs, and signalled with it
  Connect(0);
  CheckClientIdle('the job is done');
  // the worker takes its jobs in turn, so that a second run of the first comes before it takes
  // the second, which Connect returns after
  Connect(1);
  CheckEquals(2, Resolver.Entered, 'each job ran once');
  CheckClientIdle('the second job is done');
end;

procedure TTestQuicNetVerdicts.TestAVerdictPostedInTimeIsAppliedBeforeItsDeadline;
const
  BudgetMs = 2000;
  // the budget and the grace of 1 s that follows it
  DeadlineMs = BudgetMs + 1000;
var
  LConnect: TSupportQuicCallThread;
  LClock: ISupportQuicManualClock;
  LEndsAt: Int64;
  LWakes: Int32;
begin
  NewResolver;
  Resolver.Hold(0);
  // the clock of the client moves only when the test says so
  LClock := TSupportQuicManualClock.Create;
  ParkingClientPair(BudgetMs, False, nil, FResolver, LClock);
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  LConnect := TSupportQuicCallThread.Create(DoConnect);
  try
    CheckTrue(Resolver.WaitEntered(1), 'held');
    // the I/O thread is held where it waits, so that it sees the verdict and the passed deadline
    // in one step
    Hold(FPair.ClientSocket);
    LWakes := FPair.ClientSocket.WakeCalls;
    Resolver.Release(0);
    // the verdict thread wakes the I/O thread once it has posted
    while (FPair.ClientSocket.WakeCalls = LWakes) and
      (TQuicSystemTime.MonotonicMicros < LEndsAt) do
      Sleep(1);
    CheckTrue(FPair.ClientSocket.WakeCalls > LWakes, 'posted');
    // the clock did not move before it was decided, so it was decided in time; the deadline
    // passes before the thread goes on
    LClock.Advance((DeadlineMs + 100) * MicrosPerMilli);
    FPair.ClientSocket.Resume;
    CheckTrue(LConnect.Returned(TSupportQuicNetPair.TimeoutMs), 'the connect returns');
    CheckTrue(LConnect.RaisedClass = nil, 'accepted: ' + LConnect.RaisedMessage);
  finally
    FPair.ClientSocket.Resume;
    LConnect.Free;
  end;
  CheckEquals(Ord(TQuicConnectionState.Established), Ord(FConnections[0].Info.State),
    'established');
end;

procedure TTestQuicNetInMemory.DoReadEarly;
begin
  FCount := FPeerStream.ReadEarlyData(FBuffer, 0, System.Length(FBuffer),
    TSupportQuicNetPair.TimeoutMs);
end;

procedure TTestQuicNetInMemory.DoReadEarlyShort;
begin
  FCount := FPeerStream.ReadEarlyData(FBuffer, 0, System.Length(FBuffer), ShortMs);
end;

procedure TTestQuicNetInMemory.TestEarlyBytesBehindAGapAreWaitedFor;
const
  Part = 500;
var
  LData: TBytes;
  LFirst, LSends: Int32;
  LReader: TSupportQuicCallThread;
  LEndsAt: Int64;

  procedure AwaitSend;
  begin
    while (FPair.ClientSocket.SendCalls = LSends) and
      (TQuicSystemTime.MonotonicMicros < LEndsAt) do
      Sleep(1);
    CheckTrue(FPair.ClientSocket.SendCalls > LSends, 'sent');
  end;

begin
  // the clock of the client stands still: no probe can be the datagram that is held back
  EarlyClient(TSupportQuicFixedClock.Create as IQuicMonotonicClock);
  LData := TSupportQuicNetStreams.Pattern(2 * Part, 4);
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  // the datagram of the first part is held back, and that of the second overtakes it; what
  // the client sent before is out
  Quiesce(FPair.ClientSocket);
  FPair.ClientSocket.SetDropping(True);
  LFirst := FPair.ClientSocket.SendCalls;
  LSends := LFirst;
  FStream.Write(LData, 0, Part, TSupportQuicNetPair.TimeoutMs);
  AwaitSend;
  FPair.ClientSocket.SetDropping(False);
  LSends := FPair.ClientSocket.SendCalls;
  FStream.Write(LData, Part, Part, TSupportQuicNetPair.TimeoutMs);
  AwaitSend;
  FPeer := FPair.Accept;
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  FBuffer := nil;
  SetLength(FBuffer, 2 * Part);
  // not 0, which says that no early byte is left
  CheckRaises(DoReadEarlyShort, EQuicNetReadTimeout, 'the gap');
  CheckRaises(DoReadPeerShort, EQuicNetReadTimeout, 'a read waits for the handshake');
  LReader := TSupportQuicCallThread.Create(DoReadEarly);
  try
    CheckFalse(LReader.Returned(ShortMs), 'it waits');
    FPair.ServerSocket.Deliver(FPair.ClientSocket.SendData(LFirst), FPair.ClientAddress);
    CheckTrue(LReader.Returned(TSupportQuicNetPair.TimeoutMs), 'the gap is filled');
    CheckTrue(LReader.RaisedClass = nil, LReader.RaisedMessage);
  finally
    LReader.Free;
  end;
  CheckTrue(FCount > 0, 'early bytes');
  while FCount < 2 * Part do
    Inc(FCount, FPeerStream.ReadEarlyData(FBuffer, FCount, 2 * Part - FCount,
      TSupportQuicNetPair.TimeoutMs));
  CheckEqualBytes('in order', LData, FBuffer);
  FPair.ServerSocket.SetWritable(True);
  CheckTrue(FPeer.WaitHandshake(TSupportQuicNetPair.TimeoutMs), 'completes');
  CheckEquals(0, FPeerStream.ReadEarlyData(FBuffer, 0, 10, TSupportQuicNetPair.TimeoutMs),
    'then none is left');
end;

procedure TTestQuicNetInMemory.DoReadPeerShort;
begin
  FCount := FPeerStream.Read(FBuffer, 0, System.Length(FBuffer), ShortMs);
end;

procedure TTestQuicNetInMemory.DoReadPeerOnce;
begin
  FCount := FPeerStream.Read(FBuffer, 0, System.Length(FBuffer), 1);
end;

procedure TTestQuicNetInMemory.EarlyClient(const AClock: IQuicMonotonicClock);
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
begin
  if AClock = nil then
    FPair := TSupportQuicNetPair.Create(True)
  else
  begin
    TSupportQuicNetConfigs.Client(True, nil, LClientEndpoint, LClientConfig);
    TSupportQuicNetConfigs.Server(True, nil, LServerEndpoint, LServerConfig);
    FPair := TSupportQuicNetPair.CreateResolving(LClientEndpoint, LClientConfig, nil,
      LServerEndpoint, LServerConfig, nil, AClock);
  end;
  Earn(FPair.Client, TSupportQuicNetPair.ServerPort, FPair.Server);
  // nothing of the server gets out, so the handshake cannot complete
  FPair.ServerSocket.SetWritable(False);
  FConnection := TSupportQuicNetStreams.ConnectEarly(FPair.Client,
    FPair.ServerAddress, TSupportQuicNetConfigs.ServerName, TSupportQuicNetPair.TimeoutMs);
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
end;

function TTestQuicNetInMemory.WriteEarly(const AData: TBytes; AOffset, ACount: Int32): Int32;
var
  LEndsAt: Int64;
begin
  Result := FPair.ClientSocket.SendCalls;
  FStream.Write(AData, AOffset, ACount, TSupportQuicNetPair.TimeoutMs);
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  while (FPair.ClientSocket.SendCalls = Result) and
    (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    Sleep(1);
  CheckTrue(FPair.ClientSocket.SendCalls > Result, 'sent');
end;

procedure TTestQuicNetInMemory.ReadEarlyUpTo(ACount: Int32);
begin
  while FCount < ACount do
    Inc(FCount, FPeerStream.ReadEarlyData(FBuffer, FCount, ACount - FCount,
      TSupportQuicNetPair.TimeoutMs));
end;

procedure TTestQuicNetInMemory.ReadPeerUpTo(ACount: Int32);
begin
  while FCount < ACount do
    Inc(FCount, FPeerStream.Read(FBuffer, FCount, ACount - FCount,
      TSupportQuicNetPair.TimeoutMs));
end;

procedure TTestQuicNetInMemory.AcceptEarlyStream;
begin
  // handed out at its first 0-RTT stream, before the handshake completes
  FPeer := FPair.Accept;
  CheckEquals(Ord(TQuicConnectionState.Handshaking), Ord(FPeer.Info.State), 'handshaking');
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  FCount := 0;
end;

procedure TTestQuicNetInMemory.TestEarlyBytesThatFollowTheFirstAreWaitedFor;
const
  Part = 500;
var
  LData: TBytes;
begin
  EarlyClient;
  LData := TSupportQuicNetStreams.Pattern(2 * Part, 4);
  WriteEarly(LData, 0, Part);
  AcceptEarlyStream;
  FBuffer := nil;
  SetLength(FBuffer, 2 * Part);
  ReadEarlyUpTo(Part);
  // not 0: before the handshake completes, more may still come in 0-RTT
  CheckRaises(DoReadEarlyShort, EQuicNetReadTimeout, 'nothing yet');
  WriteEarly(LData, Part, Part);
  ReadEarlyUpTo(2 * Part);
  CheckEqualBytes('in order', LData, FBuffer);
  FPair.ServerSocket.SetWritable(True);
end;

procedure TTestQuicNetInMemory.TestALateZeroRttPacketAfterTheHandshakeIsReadByRead;
const
  Part = 500;
  MaxDatagrams = 20;
var
  LData: TBytes;
  LHeld, LNext, LEnd: Int32;
  LEndsAt: Int64;
begin
  // the clock of the client stands still: it sends only what the datagrams it gets call for
  EarlyClient(TSupportQuicFixedClock.Create as IQuicMonotonicClock);
  LData := TSupportQuicNetStreams.Pattern(2 * Part, 5);
  WriteEarly(LData, 0, Part);
  AcceptEarlyStream;
  FBuffer := nil;
  SetLength(FBuffer, 2 * Part);
  ReadEarlyUpTo(Part);
  // the second part is sent and lost, as is all that the client sends from then on
  FPair.ClientSocket.SetDropping(True);
  LHeld := WriteEarly(LData, Part, Part);
  LNext := LHeld + 1;
  FPair.ServerSocket.SetWritable(True);
  // the datagrams that follow, which end with the client's Finished, reach the server, so that
  // its handshake completes
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  LEnd := LNext + MaxDatagrams;
  while (FPeer.Info.State = TQuicConnectionState.Handshaking) and (LNext < LEnd) do
  begin
    while (FPair.ClientSocket.SendCalls <= LNext) and
      (TQuicSystemTime.MonotonicMicros < LEndsAt) do
      Sleep(1);
    CheckTrue(FPair.ClientSocket.SendCalls > LNext, 'the client sent');
    FPair.ServerSocket.Deliver(FPair.ClientSocket.SendData(LNext), FPair.ClientAddress);
    Inc(LNext);
    Quiesce(FPair.ServerSocket);
  end;
  CheckTrue(FPeer.WaitHandshake(TSupportQuicNetPair.TimeoutMs), 'completes');
  CheckEquals(0, FPeerStream.ReadEarlyData(FBuffer, Part, Part, TSupportQuicNetPair.TimeoutMs),
    'no more early data once the handshake completed');
  // the held packet comes late, before any 1-RTT packet
  FPair.ServerSocket.Deliver(FPair.ClientSocket.SendData(LHeld), FPair.ClientAddress);
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  while (FPair.ServerSocket.Waiting > 0) and (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    Sleep(1);
  CheckEquals(0, FPair.ServerSocket.Waiting, 'the packet was taken');
  // its bytes are not early: the 0 returned was final for the stream
  CheckEquals(0, FPeerStream.ReadEarlyData(FBuffer, Part, Part, ShortMs), 'the 0 is final');
  ReadPeerUpTo(2 * Part);
  CheckEqualBytes('and is read like any other', LData, FBuffer);
  CheckEquals(0, FPeerStream.ReadEarlyData(FBuffer, 0, 10, ShortMs), 'the 0 stays');
end;

procedure TTestQuicNetInMemory.TestAnEndAfterTheEarlyBytesEndsTheEarlyDataBeforeTheHandshake;
var
  LData: TBytes;
  LSent: Int32;
  LEndsAt: Int64;
begin
  EarlyClient;
  LData := TSupportQuicNetStreams.Pattern(300, 10);
  WriteEarly(LData, 0, System.Length(LData));
  AcceptEarlyStream;
  FBuffer := nil;
  SetLength(FBuffer, 300);
  ReadEarlyUpTo(300);
  CheckRaises(DoReadEarlyShort, EQuicNetReadTimeout, 'it may still come');
  // the end comes alone, in a 0-RTT frame of its own, while the server is still unwritable
  LSent := FPair.ClientSocket.SendCalls;
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  FStream.Finish;
  while (FPair.ClientSocket.SendCalls = LSent) and
    (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    Sleep(1);
  CheckTrue(FPair.ClientSocket.SendCalls > LSent, 'sent');
  CheckEquals(0, FPeerStream.ReadEarlyData(FBuffer, 0, 10, TSupportQuicNetPair.TimeoutMs),
    'the end is the end of the early data');
  CheckEquals(0, FPeerStream.ReadEarlyData(FBuffer, 0, 10, ShortMs), 'and it stays');
  CheckEquals(Ord(TQuicConnectionState.Handshaking), Ord(FPeer.Info.State), 'handshaking');
  // a client that gives up now has sent all of it
  FConnection.Close(0, nil);
  CheckTrue(TSupportQuicNetStreams.WaitEvent(FPeer, TQuicConnectionEventKind.ConnectionLost),
    'lost');
  CheckEquals(0, FPeerStream.ReadEarlyData(FBuffer, 0, 10, ShortMs), 'no loss for an end');
  CheckEquals(0, FPeerStream.Read(FBuffer, 0, 10, ShortMs), 'Read has the end too');
end;

procedure TTestQuicNetInMemory.TestAnImplicitlyOpenedStreamWaitsForItsEarlyBytes;
var
  LData: TBytes;
  LHeld: Int32;
  LSecond: IQuicNetStream;
begin
  // the clock of the client stands still: no probe can be the datagram that is lost
  EarlyClient(TSupportQuicFixedClock.Create as IQuicMonotonicClock);
  LSecond := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  CheckEqualsUInt64(4, LSecond.Id, 'the second stream');
  LData := TSupportQuicNetStreams.Pattern(300, 6);
  // the packet of stream 0 is lost, and the next one, of stream 4, opens stream 0 as well
  FPair.ClientSocket.SetDropping(True);
  LHeld := WriteEarly(LData, 0, System.Length(LData));
  FPair.ClientSocket.SetDropping(False);
  TSupportQuicNetStreams.Send(LSecond, TSupportQuicNetStreams.Pattern(10, 1), True);
  FPeer := FPair.Accept;
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  CheckEqualsUInt64(0, FPeerStream.Id, 'stream 0 first');
  FBuffer := nil;
  SetLength(FBuffer, System.Length(LData));
  FCount := 0;
  // no byte of it yet, which is not the end of its early data
  CheckRaises(DoReadEarlyShort, EQuicNetReadTimeout, 'it waits');
  FPair.ServerSocket.Deliver(FPair.ClientSocket.SendData(LHeld), FPair.ClientAddress);
  ReadEarlyUpTo(System.Length(LData));
  CheckEqualBytes('then its bytes', LData, FBuffer);
  FPair.ServerSocket.SetWritable(True);
end;

procedure TTestQuicNetInMemory.TestAReaderThatOnlyCallsReadGetsNothingBeforeTheHandshake;
var
  LData: TBytes;
begin
  EarlyClient;
  LData := TSupportQuicNetStreams.Pattern(700, 7);
  TSupportQuicNetStreams.Send(FStream, LData, True);
  AcceptEarlyStream;
  FBuffer := nil;
  SetLength(FBuffer, 1000);
  CheckRaises(DoReadPeerShort, EQuicNetReadTimeout, 'nothing of a possible replay');
  FPair.ServerSocket.SetWritable(True);
  CheckTrue(FPeer.WaitHandshake(TSupportQuicNetPair.TimeoutMs), 'completes');
  CheckEqualBytes('then every byte', LData, TSupportQuicNetStreams.ReceiveAll(FPeerStream));
end;

procedure TTestQuicNetInMemory.TestALostConnectionBeforeTheHandshakeIsNotAnEnd;
var
  LData: TBytes;
  LCount: Int32;
  LCaught: Boolean;
begin
  EarlyClient;
  LData := TSupportQuicNetStreams.Pattern(400, 8);
  WriteEarly(LData, 0, System.Length(LData));
  AcceptEarlyStream;
  // the client gives up before the server completes its handshake
  FConnection.Close(0, nil);
  CheckTrue(TSupportQuicNetStreams.WaitEvent(FPeer, TQuicConnectionEventKind.ConnectionLost),
    'lost');
  FBuffer := nil;
  SetLength(FBuffer, 1000);
  LCaught := False;
  try
    // the early bytes first, then the loss and never a 0
    repeat
      LCount := FPeerStream.ReadEarlyData(FBuffer, FCount, 1000 - FCount,
        TSupportQuicNetPair.TimeoutMs);
      CheckTrue(LCount > 0, 'a 0 would be the end of the early data');
      Inc(FCount, LCount);
    until False;
  except
    on EQuicNetConnectionLost do
      LCaught := True;
  end;
  CheckTrue(LCaught, 'the loss');
  CheckEquals(System.Length(LData), FCount, 'after all the early bytes');
  CheckRaises(DoReadPeerShort, EQuicNetConnectionLost, 'Read raises');
end;

procedure TTestQuicNetInMemory.TestARequestThatEndsOutsideItsEarlyDataEndsWithTheHandshake;
begin
  EarlyClient;
  WriteEarly(TSupportQuicNetStreams.Pattern(300, 9), 0, 300);
  AcceptEarlyStream;
  FBuffer := nil;
  SetLength(FBuffer, 300);
  ReadEarlyUpTo(300);
  CheckRaises(DoReadEarlyShort, EQuicNetReadTimeout, 'it may still come');
  FPair.ServerSocket.SetWritable(True);
  CheckTrue(FPeer.WaitHandshake(TSupportQuicNetPair.TimeoutMs), 'completes');
  CheckEquals(0, FPeerStream.ReadEarlyData(FBuffer, 0, 10, TSupportQuicNetPair.TimeoutMs),
    'then there is none');
end;

procedure TTestQuicNetInMemory.DoWaitEvent;
var
  LEvent: TQuicConnectionEvent;
begin
  // what was queued before the close is handed out first
  while FConnection.TryNextEvent(0, LEvent) do
    ;
  FEventTaken := True;
end;

procedure TTestQuicNetInMemory.TestAWaitForAnEventEndsOnceTheConnectionIsClosed;
var
  LWaiter: TSupportQuicCallThread;
  LEvent: TQuicConnectionEvent;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  // a close of this side releases a wait already under way
  FEventTaken := False;
  LWaiter := TSupportQuicCallThread.Create(DoWaitEvent);
  try
    CheckFalse(LWaiter.Returned(ShortMs), 'it waits');
    FConnection.Close(0, nil);
    CheckTrue(LWaiter.Returned(TSupportQuicNetPair.TimeoutMs), 'released');
    CheckTrue(LWaiter.RaisedClass = nil, LWaiter.RaisedMessage);
    CheckTrue(FEventTaken, 'with False');
  finally
    LWaiter.Free;
  end;
  CheckFalse(FConnection.TryNextEvent(0, LEvent), 'at once, without bound too');
  CheckFalse(FConnection.TryNextEvent(TSupportQuicNetPair.TimeoutMs, LEvent), 'with a bound');
  // so does a close of the peer, once its loss was taken
  CheckTrue(TSupportQuicNetStreams.WaitEvent(FPeer, TQuicConnectionEventKind.ConnectionLost),
    'the loss is handed out');
  while FPeer.TryNextEvent(0, LEvent) do
    ;
  CheckFalse(FPeer.TryNextEvent(LEvent), 'nothing left');
end;

procedure TTestQuicNetInMemory.DoReadStopped;
begin
  FCount := FStream.Read(FBuffer, 0, System.Length(FBuffer), 0);
end;

procedure TTestQuicNetInMemory.TestAReadAfterStopSendingIsRefused;
var
  LReader: TSupportQuicCallThread;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  TSupportQuicNetStreams.Send(FStream, TBytes.Create(1), False);
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  FBuffer := nil;
  SetLength(FBuffer, 10);
  LReader := TSupportQuicCallThread.Create(DoReadStopped);
  try
    CheckFalse(LReader.Returned(ShortMs), 'the read waits');
    FStream.StopSending(3);
    CheckTrue(LReader.Returned(TSupportQuicNetPair.TimeoutMs), 'released');
    CheckTrue(LReader.RaisedClass = EQuicInvalidOperationException, LReader.RaisedMessage);
  finally
    LReader.Free;
  end;
  CheckRaises(DoReadStopped, EQuicInvalidOperationException, 'and a later one at once');
  CheckRaises(DoReadShort, EQuicInvalidOperationException, 'with a timeout too');
  // the other part of the stream goes on
  TSupportQuicNetStreams.Send(FStream, TBytes.Create(2), True);
  CheckEqualBytes('still sent', TBytes.Create(1, 2),
    TSupportQuicNetStreams.ReceiveAll(FPeerStream));
end;

procedure TTestQuicNetInMemory.DoConnectNamed;
begin
  FPair.Client.Connect(FPair.ServerAddress, FServerName, TSupportQuicNetPair.TimeoutMs);
end;

procedure TTestQuicNetInMemory.TestAConnectRefusedForItsArgumentsFailsAlone;
var
  LSecond, LSecondPeer: IQuicNetConnection;
  LData: TBytes;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  // the client checks the certificate against a name, so it needs one
  FServerName := '';
  CheckRaises(DoConnectNamed, EQuicArgumentException, 'no server name');
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  LData := TSupportQuicNetStreams.Pattern(100, 1);
  TSupportQuicNetStreams.Send(FStream, LData, True);
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  CheckEqualBytes('the other connection goes on', LData,
    TSupportQuicNetStreams.ReceiveAll(FPeerStream));
  LSecond := FPair.Connect;
  LSecondPeer := FPair.Accept;
  CheckEquals(Ord(TQuicConnectionState.Established), Ord(LSecond.Info.State),
    'and the client takes new ones');
end;

procedure TTestQuicNetInMemory.TestATimedOutReadLosesNothing;
var
  LData: TBytes;
  LI: Int32;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  LData := TSupportQuicNetStreams.Pattern(3000, 12);
  TSupportQuicNetStreams.Send(FStream, LData, True);
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  // the I/O thread is held where it waits, so that the request of the read stays unanswered
  Hold(FPair.ServerSocket);
  try
    FBuffer := nil;
    SetLength(FBuffer, 100);
    FillChar(FBuffer[0], System.Length(FBuffer), Untouched);
    CheckRaises(DoReadPeerOnce, EQuicNetReadTimeout, 'the read times out');
  finally
    FPair.ServerSocket.Resume;
  end;
  // the read that timed out took nothing
  CheckEqualBytes('every byte', LData, TSupportQuicNetStreams.ReceiveAll(FPeerStream));
  for LI := 0 to System.Length(FBuffer) - 1 do
    CheckEquals(Untouched, FBuffer[LI], 'byte ' + IntToStr(LI));
end;

procedure TTestQuicNetInMemory.TestAReadWritesOnlyItsOwnSpan;
const
  Offset = 7;
  Room = 1000;
var
  LData, LGot, LBuffer: TBytes;
  LCount, LTotal, LI: Int32;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  LData := TSupportQuicNetStreams.Pattern(3000, 13);
  TSupportQuicNetStreams.Send(FStream, LData, True);
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  LGot := nil;
  SetLength(LGot, System.Length(LData));
  LTotal := 0;
  // one read after another of one stream, each into the middle of a marked array
  repeat
    LBuffer := nil;
    SetLength(LBuffer, Offset + Room + Offset);
    FillChar(LBuffer[0], System.Length(LBuffer), Untouched);
    LCount := FPeerStream.Read(LBuffer, Offset, Room, TSupportQuicNetPair.TimeoutMs);
    for LI := 0 to System.Length(LBuffer) - 1 do
      if (LI < Offset) or (LI >= Offset + LCount) then
        CheckEquals(Untouched, LBuffer[LI], 'byte ' + IntToStr(LI));
    if LCount > 0 then
      Move(LBuffer[Offset], LGot[LTotal], LCount);
    Inc(LTotal, LCount);
  until LCount = 0;
  CheckEquals(System.Length(LData), LTotal, 'every byte');
  CheckEqualBytes('in order', LData, LGot);
end;

procedure TTestQuicNetInMemory.TestAnEarlyReadWritesOnlyItsOwnSpan;
const
  Offset = 7;
  Part = 500;
  Room = 1000;
var
  LData: TBytes;
  LCount, LI: Int32;
begin
  EarlyClient;
  LData := TSupportQuicNetStreams.Pattern(Part, 14);
  WriteEarly(LData, 0, Part);
  AcceptEarlyStream;
  FBuffer := nil;
  SetLength(FBuffer, Offset + Room + Offset);
  FillChar(FBuffer[0], System.Length(FBuffer), Untouched);
  LCount := FPeerStream.ReadEarlyData(FBuffer, Offset, Room, TSupportQuicNetPair.TimeoutMs);
  CheckEquals(Part, LCount, 'what has arrived');
  for LI := 0 to System.Length(FBuffer) - 1 do
    if (LI < Offset) or (LI >= Offset + LCount) then
      CheckEquals(Untouched, FBuffer[LI], 'byte ' + IntToStr(LI));
  CheckEqualBytes('in place', LData, System.Copy(FBuffer, Offset, LCount));
  FPair.ServerSocket.SetWritable(True);
end;

procedure TTestQuicNetInMemory.TestOneReadTakesAllThatHasArrived;
const
  Size = 200000;
var
  LData: TBytes;
  LEvent: TQuicConnectionEvent;
begin
  // a window that holds it all, so that it can all arrive before the read
  OpenSmallWindow(2 * Size, TQuicNetLimits.DefaultMaxUnsentPerStream);
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  LData := TSupportQuicNetStreams.Pattern(Size, 15);
  TSupportQuicNetStreams.Send(FStream, LData, True);
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  // every byte is acknowledged, so the peer holds them all
  repeat
    CheckTrue(FConnection.TryNextEvent(TSupportQuicNetPair.TimeoutMs, LEvent), 'finished');
  until LEvent.Kind = TQuicConnectionEventKind.StreamAcknowledged;
  FBuffer := nil;
  SetLength(FBuffer, Size);
  CheckEquals(Size, FPeerStream.Read(FBuffer, 0, Size, TSupportQuicNetPair.TimeoutMs),
    'in one read');
  CheckEqualBytes('in order', LData, FBuffer);
end;

procedure TTestQuicNetInMemory.DoWriteToTheEnd;
var
  LPiece: Int32;
begin
  FCount := 0;
  FWriteRaised := nil;
  FWriteCode := 0;
  try
    while FCount < System.Length(FBuffer) do
    begin
      LPiece := System.Length(FBuffer) - FCount;
      if LPiece > 500 then
        LPiece := 500;
      FStream.Write(FBuffer, FCount, LPiece, TSupportQuicNetPair.TimeoutMs);
      Inc(FCount, LPiece);
    end;
  except
    on E: Exception do
    begin
      FWriteRaised := E.ClassType;
      if E is EQuicNetStreamStopped then
        FWriteCode := (E as EQuicNetStreamStopped).ErrorCode;
    end;
  end;
end;

procedure TTestQuicNetInMemory.TestAWriteReturnsWhileTheIoThreadIsHeld;
var
  LData: TBytes;
  LI: Int32;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  LData := TSupportQuicNetStreams.Pattern(50000, 3);
  Hold(FPair.ClientSocket);
  try
    // nothing is applied while the thread is held, and these all fit the buffer of the stream
    for LI := 0 to 499 do
      FStream.Write(LData, LI * 100, 100, ShortMs);
    FStream.Finish;
  finally
    FPair.ClientSocket.Resume;
  end;
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  CheckEqualBytes('all of it, in order', LData, TSupportQuicNetStreams.ReceiveAll(FPeerStream));
end;

procedure TTestQuicNetInMemory.TestAFullBufferTimesOutWithTheExactCount;
const
  Held = 1000;
  Total = 10000;
var
  LData, LFirst, LRest: TBytes;
  LTaken, LBuffered: Int32;
begin
  OpenSmallWindow(SmallWindow, Held);
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  LData := TSupportQuicNetStreams.Pattern(Total, 6);
  // the reader takes nothing: the window of the stream fills, then the buffer of the layer
  FStream.Write(LData, 0, SmallWindow, TSupportQuicNetPair.TimeoutMs);
  // what the layer held is in the core, and the window cannot grow while nothing is read
  Quiesce(FPair.ClientSocket);
  LBuffered := TakenBeforeTimeout(FStream, LData, SmallWindow, Total - SmallWindow);
  CheckEquals(Held, LBuffered, 'what the layer holds');
  LTaken := SmallWindow + LBuffered;
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  LFirst := TSupportQuicNetStreams.Receive(FPeerStream, LTaken);
  // the retry resumes where the first call stopped
  FStream.Write(LData, LTaken, Total - LTaken, TSupportQuicNetPair.TimeoutMs);
  FStream.Finish;
  LRest := TSupportQuicNetStreams.ReceiveAll(FPeerStream);
  CheckEqualBytes('every byte once, in order', LData, TArrayUtilities.Concat(LFirst, LRest));
end;

procedure TTestQuicNetInMemory.TestFinishFollowsEveryBufferedByte;
const
  Part = 4000;
var
  LData: TBytes;
  LStream: IQuicNetStream;
  LI: Int32;
begin
  // the buffer holds every write, and the window takes less than the first two
  OpenSmallWindow(SmallWindow, 3 * Part);
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  LData := TSupportQuicNetStreams.Pattern(3 * Part, 4);
  Hold(FPair.ClientSocket);
  try
    for LI := 0 to 2 do
      FStream.Write(LData, LI * Part, Part, ShortMs);
    FStream.Finish;
  finally
    FPair.ClientSocket.Resume;
  end;
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  CheckEqualBytes('every byte, then the end', LData,
    TSupportQuicNetStreams.ReceiveAll(FPeerStream));
  // the owner was not failed by a write after the end
  CheckTrue(FConnection.TryOpenStream(TQuicStreamDirection.Bidirectional,
    TSupportQuicNetPair.TimeoutMs, LStream), 'the owner goes on');
end;

procedure TTestQuicNetInMemory.TestResetDiscardsBufferedBytes;
const
  Total = 20000;
var
  LNew, LPeerNew: IQuicNetStream;
  LData: TBytes;
  LTotal: Int32;
  LCode: UInt64;
  LReset: Boolean;
begin
  OpenSmallWindow(SmallWindow, Total);
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  Hold(FPair.ClientSocket);
  try
    FStream.Write(TSupportQuicNetStreams.Pattern(Total, 1), 0, Total, ShortMs);
    FStream.Reset(7);
  finally
    FPair.ClientSocket.Resume;
  end;
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  FBuffer := nil;
  SetLength(FBuffer, 4096);
  LReset := False;
  LCode := 0;
  LTotal := 0;
  try
    repeat
      FCount := FPeerStream.Read(FBuffer, 0, System.Length(FBuffer),
        TSupportQuicNetPair.TimeoutMs);
      Inc(LTotal, FCount);
    until FCount = 0;
  except
    on E: EQuicNetStreamReset do
    begin
      LReset := True;
      LCode := E.ErrorCode;
    end;
  end;
  CheckTrue(LReset, 'a reset, never an end');
  CheckEqualsUInt64(7, LCode, 'with its code');
  CheckTrue(LTotal <= SmallWindow, 'what the window took is all that was sent');
  // the connection is still usable
  LNew := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  LData := TSupportQuicNetStreams.Pattern(300, 8);
  TSupportQuicNetStreams.Send(LNew, LData, True);
  LPeerNew := TSupportQuicNetStreams.Accept(FPeer);
  CheckEqualBytes('a new stream', LData, TSupportQuicNetStreams.ReceiveAll(LPeerNew));
end;

procedure TTestQuicNetInMemory.TestReleasingAFinishedStreamStillDeliversItsBytes;
const
  Total = 20000;
var
  LData: TBytes;
begin
  OpenSmallWindow(SmallWindow, Total);
  ConnectAndAccept;
  OpenStreamIntoField(TQuicStreamDirection.Bidirectional);
  LData := TSupportQuicNetStreams.Pattern(Total, 5);
  // most of it waits outside the core, as the reader takes none yet
  FStream.Write(LData, 0, Total, TSupportQuicNetPair.TimeoutMs);
  FStream.Finish;
  FStream := nil;
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  CheckEqualBytes('all of it, and the end', LData,
    TSupportQuicNetStreams.ReceiveAll(FPeerStream));
end;

procedure TTestQuicNetInMemory.TestReleasingAnUnfinishedStreamDiscardsItsBufferedBytes;
const
  Total = 20000;
var
  LCount, LTotal: Int32;
  LCode: UInt64;
  LReset: Boolean;
  LNew: IQuicNetStream;
begin
  OpenSmallWindow(SmallWindow, Total);
  ConnectAndAccept;
  OpenStreamIntoField(TQuicStreamDirection.Bidirectional);
  FStream.Write(TSupportQuicNetStreams.Pattern(Total, 5), 0, Total,
    TSupportQuicNetPair.TimeoutMs);
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  FStream := nil;
  FBuffer := nil;
  SetLength(FBuffer, 4096);
  LReset := False;
  LCode := 1;
  LTotal := 0;
  try
    repeat
      LCount := FPeerStream.Read(FBuffer, 0, System.Length(FBuffer),
        TSupportQuicNetPair.TimeoutMs);
      Inc(LTotal, LCount);
    until LCount = 0;
  except
    on E: EQuicNetStreamReset do
    begin
      LReset := True;
      LCode := E.ErrorCode;
    end;
  end;
  CheckTrue(LReset, 'a reset, never an end');
  CheckEqualsUInt64(0, LCode, 'with code 0');
  CheckTrue(LTotal < Total, 'not every byte');
  // nothing of the discarded bytes was written to the reset stream, which would fail the owner
  LNew := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  CheckTrue(LNew <> nil, 'the owner goes on');
end;

procedure TTestQuicNetInMemory.TestAnUrgentStreamIsSentBeforeAnEarlierOne;
const
  Total = 30000;
var
  LFirst, LSecond, LServerFirst, LServerSecond: IQuicNetStream;
  LData: TBytes;
  LFirstBytes, LSecondBytes: Int32;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  LFirst := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  LSecond := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  LData := TSupportQuicNetStreams.Pattern(Total, 3);
  // no acknowledgment reaches the client: it sends what its congestion window holds and
  // waits, so the order of the streams in that flight is all that arrives
  FPair.ServerSocket.SetDropping(True);
  // nothing is applied while the thread is held, and both writes are in before the flight
  Hold(FPair.ClientSocket);
  try
    LFirst.Write(LData, 0, Total, ShortMs);
    LSecond.Write(LData, 0, Total, ShortMs);
    LSecond.SetPriority(0, False);
  finally
    FPair.ClientSocket.Resume;
  end;
  RoundTrip(FPair.ClientSocket, FPair.ServerSocket);
  RoundTrip(FPair.ClientSocket, FPair.ServerSocket);
  // the peer's streams are opened in order: the earlier one is taken first
  LServerFirst := TSupportQuicNetStreams.Accept(FPeer);
  LServerSecond := TSupportQuicNetStreams.Accept(FPeer);
  CheckEqualsUInt64(LFirst.Id, LServerFirst.Id, 'the earlier stream');
  LFirstBytes := Buffered(LServerFirst);
  LSecondBytes := Buffered(LServerSecond);
  CheckTrue(LSecondBytes > 0, 'the urgent stream has data');
  CheckTrue(LSecondBytes > LFirstBytes, 'the urgent stream has more than the earlier one');
end;

procedure TTestQuicNetInMemory.TestAnUrgencyOutOfRangeIsRefused;
var
  LRefused: Int32;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  LRefused := 0;
  try
    FStream.SetPriority(8, True);
  except
    on EQuicArgumentException do
      Inc(LRefused);
  end;
  try
    FStream.SetPriority(-1, True);
  except
    on EQuicArgumentException do
      Inc(LRefused);
  end;
  FStream.SetPriority(0, True);
  FStream.SetPriority(7, False);
  CheckEquals(2, LRefused, 'both');
end;

procedure TTestQuicNetInMemory.TestAStreamWithNothingToSendTakesNoPriority;
var
  LRaised: Boolean;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Unidirectional);
  TSupportQuicNetStreams.Send(FStream, TSupportQuicNetStreams.Pattern(10, 1), True);
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  LRaised := False;
  try
    FPeerStream.SetPriority(1, True);
  except
    on EQuicInvalidOperationException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'the receiving end of a one-way stream');
end;

procedure TTestQuicNetInMemory.TestWaitAcknowledgedReturnsTrueOnceThePeerAcknowledgedTheEnd;
var
  LData, LGot: TBytes;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  LData := TSupportQuicNetStreams.Pattern(5000, 3);
  TSupportQuicNetStreams.Send(FStream, LData, True);
  CheckTrue(FStream.WaitAcknowledged(TSupportQuicNetPair.TimeoutMs), 'acknowledged');
  // the release closes the connection at once, and nothing written is lost
  FStream := nil;
  FConnection := nil;
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  LGot := TSupportQuicNetStreams.ReceiveAll(FPeerStream);
  CheckEqualBytes('every byte arrived', LData, LGot);
end;

procedure TTestQuicNetInMemory.TestWaitAcknowledgedBeforeFinishRaises;
var
  LRaised: Boolean;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  TSupportQuicNetStreams.Send(FStream, TSupportQuicNetStreams.Pattern(10, 1), False);
  LRaised := False;
  try
    FStream.WaitAcknowledged(ShortMs);
  except
    on EQuicInvalidOperationException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'the stream was not finished');
end;

procedure TTestQuicNetInMemory.DoWaitAcknowledgedUnbounded;
begin
  FWriteRaised := nil;
  try
    FStream.WaitAcknowledged(0);
  except
    on E: Exception do
      FWriteRaised := E.ClassType;
  end;
end;

procedure TTestQuicNetInMemory.TestWaitAcknowledgedAfterFinishAndResetRaises;
var
  LRaised: Boolean;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  // nothing reaches the peer before the reset: the end is never acknowledged
  Hold(FPair.ClientSocket);
  try
    TSupportQuicNetStreams.Send(FStream, TSupportQuicNetStreams.Pattern(10, 1), True);
    FStream.Reset(3);
  finally
    FPair.ClientSocket.Resume;
  end;
  LRaised := False;
  try
    FStream.WaitAcknowledged(ShortMs);
  except
    on EQuicInvalidOperationException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'a reset send part is never acknowledged as received');
end;

procedure TTestQuicNetInMemory.TestAResetEndsAWaitAcknowledgedWithoutATimeout;
var
  LWaiter: TSupportQuicCallThread;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  Hold(FPair.ClientSocket);
  try
    TSupportQuicNetStreams.Send(FStream, TSupportQuicNetStreams.Pattern(10, 1), True);
    LWaiter := TSupportQuicCallThread.Create(DoWaitAcknowledgedUnbounded);
    try
      CheckFalse(LWaiter.Returned(ShortMs), 'it waits for the acknowledgment');
      FStream.Reset(3);
      CheckTrue(LWaiter.Returned(2000 * TSupportQuicNetScale.Time), 'released by the reset');
    finally
      // the thread is let go first, so that a wait that did not end fails the check below
      FPair.ClientSocket.Resume;
      LWaiter.Free;
    end;
  finally
    FPair.ClientSocket.Resume;
  end;
  CheckTrue(FWriteRaised = EQuicInvalidOperationException, 'it raised');
end;

procedure TTestQuicNetInMemory.DoWaitAcknowledgedBounded;
begin
  FBoundedRaised := nil;
  try
    FStream.WaitAcknowledged(TSupportQuicNetPair.TimeoutMs);
  except
    on E: Exception do
      FBoundedRaised := E.ClassType;
  end;
end;

procedure TTestQuicNetInMemory.DoCloseThePeer;
begin
  FPeer.Close(UInt64(1) shl 62, nil);
end;

procedure TTestQuicNetInMemory.DoResetAndStop;
begin
  FStream.Reset(1);
  FStream.StopSending(2);
end;

procedure TTestQuicNetInMemory.TestAStreamFinishedByConnectEarlyIsAcknowledged;
begin
  FPair := TSupportQuicNetPair.Create(True);
  MakeEarly(1, 800, True);
  DoConnectEarlyStreams;
  FPeer := FPair.Accept;
  CheckLaterBytes(1);
  CheckTrue(FOpened[0].WaitAcknowledged(TSupportQuicNetPair.TimeoutMs), 'acknowledged');
end;

procedure TTestQuicNetInMemory.TestCloseAndTheOtherGiveUpCallsDoNothingOnWhatIsGone;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  TSupportQuicNetStreams.Send(FStream, TSupportQuicNetStreams.Pattern(10, 1), False);
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  // closed by this side
  FConnection.Close;
  FConnection.Close(3, nil);
  DoResetAndStop;
  // lost by the close of the peer
  CheckTrue(FPeer.WaitClosed(TSupportQuicNetPair.TimeoutMs), 'the peer saw the close');
  FPeer.Close;
  FPeerStream.Reset(1);
  FPeerStream.StopSending(2);
  CheckRaises(DoCloseThePeer, EQuicArgumentException, 'the code is still checked');
  // closed with the owner
  FPair.Client.Close;
  FPair.Server.Close;
  FConnection.Close;
  FPeer.Close(1, nil);
  DoResetAndStop;
end;

procedure TTestQuicNetInMemory.TestAResetAfterTheAcknowledgmentLeavesWaitAcknowledgedTrue;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  TSupportQuicNetStreams.Send(FStream, TSupportQuicNetStreams.Pattern(10, 1), True);
  CheckTrue(FStream.WaitAcknowledged(TSupportQuicNetPair.TimeoutMs), 'acknowledged');
  FStream.Reset(3);
  CheckTrue(FStream.WaitAcknowledged(TSupportQuicNetPair.TimeoutMs), 'still acknowledged');
end;

procedure TTestQuicNetInMemory.TestWaitAcknowledgedAfterAPeerStopRaisesStopped;
var
  LCode: UInt64;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  TSupportQuicNetStreams.Send(FStream, TSupportQuicNetStreams.Pattern(10, 1), False);
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  // the I/O thread of the client is held until the stop is in its inbox: the end of its stream
  // can then reach nobody before the stop does, so the end is never acknowledged
  Hold(FPair.ClientSocket);
  try
    FStream.Finish;
    FPeerStream.StopSending(21);
    WaitForFlight(FPair.ServerSocket, FPair.ClientSocket);
  finally
    FPair.ClientSocket.Resume;
  end;
  LCode := 0;
  try
    FStream.WaitAcknowledged(TSupportQuicNetPair.TimeoutMs);
    Fail('no stop');
  except
    on E: EQuicNetStreamStopped do
      LCode := E.ErrorCode;
  end;
  CheckEqualsUInt64(21, LCode, 'with the code of the stop');
end;

procedure TTestQuicNetInMemory.TestWaitAcknowledgedTimesOutWhileNothingIsAcknowledged;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  Quiesce(FPair.ClientSocket);
  FPair.ClientSocket.SetDropping(True);
  try
    TSupportQuicNetStreams.Send(FStream, TSupportQuicNetStreams.Pattern(100, 1), True);
    CheckFalse(FStream.WaitAcknowledged(ShortMs), 'nothing came back in time');
  finally
    FPair.ClientSocket.SetDropping(False);
  end;
end;

procedure TTestQuicNetInMemory.TestAStopReleasesAWriterWaitingForRoom;
var
  LWriter: TSupportQuicCallThread;
  LStart: Int64;
begin
  OpenSmallWindow(SmallWindow, 1000);
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  FBuffer := TSupportQuicNetStreams.Pattern(200000, 2);
  LWriter := TSupportQuicCallThread.Create(DoWriteToTheEnd);
  try
    FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
    CheckFalse(LWriter.Returned(ShortMs), 'the writer waits for room');
    LStart := TQuicSystemTime.MonotonicMicros;
    FPeerStream.StopSending(9);
    CheckTrue(LWriter.Returned(2000 * TSupportQuicNetScale.Time), 'released by the stop');
    CheckTrue(TQuicSystemTime.MonotonicMicros - LStart <
      2000 * TSupportQuicNetScale.Time * MicrosPerMilli, 'at once, not at its timeout');
  finally
    LWriter.Free;
  end;
  CheckTrue(FWriteRaised = EQuicNetStreamStopped, 'told of the stop');
  CheckEqualsUInt64(9, FWriteCode, 'with its code');
end;

procedure TTestQuicNetInMemory.CheckABlockedWriterIsEnded(AFinish: Boolean);
var
  LWriter: TSupportQuicCallThread;
  LReceived: TBytes;
  LCode: UInt64;
begin
  OpenSmallWindow(SmallWindow, 1000);
  ConnectAndAccept;
  FStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  FBuffer := TSupportQuicNetStreams.Pattern(200000, 2);
  LWriter := TSupportQuicCallThread.Create(DoWriteToTheEnd);
  try
    FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
    CheckFalse(LWriter.Returned(ShortMs), 'the writer waits for room');
    if AFinish then
      FStream.Finish
    else
      FStream.Reset(5);
    CheckTrue(LWriter.Returned(2000 * TSupportQuicNetScale.Time), 'released');
  finally
    LWriter.Free;
  end;
  CheckTrue(FWriteRaised = EQuicInvalidOperationException, 'the send part ended');
  if AFinish then
  begin
    // what the writer put in is ahead of the end, and nothing else follows
    LReceived := TSupportQuicNetStreams.ReceiveAll(FPeerStream);
    CheckTrue(System.Length(LReceived) >= FCount, 'every byte it was told of');
    CheckEqualBytes('in order', System.Copy(FBuffer, 0, System.Length(LReceived)), LReceived);
  end
  else
  begin
    LCode := 0;
    try
      TSupportQuicNetStreams.ReceiveAll(FPeerStream);
    except
      on E: EQuicNetStreamReset do
        LCode := E.ErrorCode;
    end;
    CheckEqualsUInt64(5, LCode, 'the peer sees the reset');
  end;
end;

procedure TTestQuicNetInMemory.TestFinishFromAnotherThreadEndsAWriterWaitingForRoom;
begin
  CheckABlockedWriterIsEnded(True);
end;

procedure TTestQuicNetInMemory.TestResetFromAnotherThreadEndsAWriterWaitingForRoom;
begin
  CheckABlockedWriterIsEnded(False);
end;

procedure TTestQuicNetInMemory.TestTryOpenStreamsOpensManyAtOnce;
var
  LStreams: TArray<IQuicNetStream>;
  LI: Int32;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  CheckTrue(FConnection.TryOpenStreams(TQuicStreamDirection.Bidirectional, 10,
    TSupportQuicNetPair.TimeoutMs, LStreams), 'opened');
  CheckEquals(10, System.Length(LStreams), 'all of them');
  for LI := 0 to 9 do
    CheckEqualsUInt64(UInt64(LI) * 4, LStreams[LI].Id, 'the ID of ' + IntToStr(LI));
end;

procedure TTestQuicNetInMemory.OpenWithBidiLimit(ALimit: UInt64);
var
  LTransport: IQuicTransportConfigBuilder;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
begin
  LTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LTransport.WithMaxStreamsBidi(ALimit);
  TSupportQuicNetConfigs.Client(False, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.ServerWithTransport(LTransport.Build, LServerEndpoint,
    LServerConfig);
  FPair := TSupportQuicNetPair.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
end;

procedure TTestQuicNetInMemory.TestTryOpenStreamsWithAHugeCountOpensWhatThePeersLimitAllows;
var
  LStreams, LMore: TArray<IQuicNetStream>;
  LUni: IQuicNetStream;
begin
  OpenWithBidiLimit(3);
  ConnectAndAccept;
  CheckTrue(FConnection.TryOpenStreams(TQuicStreamDirection.Bidirectional, High(Int32),
    TSupportQuicNetPair.TimeoutMs, LStreams), 'the limit allows three');
  CheckEquals(3, System.Length(LStreams), 'three, whatever the count');
  // an open that finds no room waits for it with no more than it has opened
  CheckFalse(FConnection.TryOpenStreams(TQuicStreamDirection.Bidirectional, High(Int32),
    ShortMs, LMore), 'no more');
  CheckEquals(0, System.Length(LMore), 'none');
  // the owner goes on
  CheckTrue(FConnection.TryOpenStream(TQuicStreamDirection.Unidirectional,
    TSupportQuicNetPair.TimeoutMs, LUni), 'the owner goes on');
end;

procedure TTestQuicNetInMemory.TestTryOpenStreamsOpensWhatThePeersLimitAllows;
var
  LStreams, LMore: TArray<IQuicNetStream>;
  LData: TBytes;
begin
  OpenWithBidiLimit(3);
  ConnectAndAccept;
  CheckTrue(FConnection.TryOpenStreams(TQuicStreamDirection.Bidirectional, 10,
    TSupportQuicNetPair.TimeoutMs, LStreams), 'the limit allows three');
  CheckEquals(3, System.Length(LStreams), 'three');
  CheckFalse(FConnection.TryOpenStreams(TQuicStreamDirection.Bidirectional, 10, ShortMs,
    LMore), 'no more');
  CheckEquals(0, System.Length(LMore), 'none');
  // a stream ended on both sides gives the peer room again
  LData := TSupportQuicNetStreams.Pattern(10, 1);
  TSupportQuicNetStreams.Send(LStreams[0], LData, True);
  FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  CheckEqualBytes('the data', LData, TSupportQuicNetStreams.ReceiveAll(FPeerStream));
  FPeerStream.Finish;
  CheckEquals(0, System.Length(TSupportQuicNetStreams.ReceiveAll(LStreams[0])), 'its end');
  CheckTrue(FConnection.TryOpenStreams(TQuicStreamDirection.Bidirectional, 10,
    TSupportQuicNetPair.TimeoutMs, LMore), 'room again');
  CheckEquals(1, System.Length(LMore), 'for one');
end;

procedure TTestQuicNetInMemory.TestTryOpenStreamsRefusesACountBelowOne;
begin
  FPair := TSupportQuicNetPair.Create;
  ConnectAndAccept;
  CheckRaises(DoOpenNoStreams, EQuicArgumentException, 'none asked for');
end;

procedure TTestQuicNetInMemory.TestEarlyRequestsLeaveInTheFirstFlight;
const
  Streams = 20;
  Size = 257;
var
  LOpened: TArray<IQuicNetStream>;
  LData, LGot: TBytes;
  LI, LSends: Int32;
begin
  FPair := TSupportQuicNetPair.Create(True);
  Earn(FPair.Client, TSupportQuicNetPair.ServerPort, FPair.Server);
  // nothing of the server gets out, so the handshake cannot complete
  FPair.ServerSocket.SetWritable(False);
  FConnection := TSupportQuicNetStreams.ConnectEarly(FPair.Client,
    FPair.ServerAddress, TSupportQuicNetConfigs.ServerName, TSupportQuicNetPair.TimeoutMs);
  CheckTrue(FConnection.TryOpenStreams(TQuicStreamDirection.Bidirectional, Streams,
    TSupportQuicNetPair.TimeoutMs, LOpened), 'opened');
  CheckEquals(Streams, System.Length(LOpened), 'all of them');
  LData := TSupportQuicNetStreams.Pattern(Size, 5);
  Hold(FPair.ClientSocket);
  try
    // each call returns while the I/O thread is held
    for LI := 0 to Streams - 1 do
    begin
      LOpened[LI].Write(LData, 0, Size, ShortMs);
      LOpened[LI].Finish;
    end;
    LSends := FPair.ClientSocket.SendCalls;
  finally
    FPair.ClientSocket.Resume;
  end;
  FPeer := FPair.Accept;
  FBuffer := nil;
  SetLength(FBuffer, Size);
  for LI := 0 to Streams - 1 do
  begin
    FPeerStream := TSupportQuicNetStreams.Accept(FPeer);
    LGot := nil;
    repeat
      FCount := FPeerStream.ReadEarlyData(FBuffer, 0, Size, TSupportQuicNetPair.TimeoutMs);
      LGot := TArrayUtilities.Concat(LGot, System.Copy(FBuffer, 0, FCount));
    until FCount = 0;
    CheckEqualBytes('the request of stream ' + IntToStr(LI), LData, LGot);
  end;
  CheckEquals(Ord(TQuicConnectionState.Handshaking), Ord(FPeer.Info.State), 'handshaking');
  CheckTrue(FPair.ClientSocket.SendCalls - LSends < Streams, 'they share datagrams');
end;

{ TTestQuicNetDatagrams }

procedure TTestQuicNetDatagrams.TearDown;
begin
  FSubject := nil;
  FDatagram := nil;
  FConnection := nil;
  FPeer := nil;
  inherited TearDown;
end;

procedure TTestQuicNetDatagrams.Earn;
var
  LConnection, LPeer: IQuicNetConnection;
  LStream, LPeerStream: IQuicNetStream;
  LData: TBytes;
begin
  LConnection := FPair.Connect;
  LPeer := FPair.Accept;
  // an echo after the ticket, so that the client has it
  LStream := TSupportQuicNetStreams.Open(LConnection, TQuicStreamDirection.Bidirectional);
  TSupportQuicNetStreams.Send(LStream, TSupportQuicNetStreams.Pattern(10, 2), True);
  LPeerStream := TSupportQuicNetStreams.Accept(LPeer);
  LData := TSupportQuicNetStreams.ReceiveAll(LPeerStream);
  TSupportQuicNetStreams.Send(LPeerStream, LData, True);
  CheckEqualBytes('echoed', LData, TSupportQuicNetStreams.ReceiveAll(LStream));
  LStream := nil;
  LPeerStream := nil;
  LConnection.Close(0, nil);
  CheckTrue(LPeer.WaitClosed(TSupportQuicNetPair.TimeoutMs), 'closed');
end;

procedure TTestQuicNetDatagrams.OpenPair(AClientFrame, AServerFrame: UInt64; AUnsent: Int32;
  AEarly: Boolean);
var
  LClientTransport, LServerTransport: IQuicTransportConfig;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LLimits: TQuicNetLimits;
begin
  LClientTransport := TSupportQuicNetConfigs.DatagramTransport(AClientFrame, 0);
  LServerTransport := TSupportQuicNetConfigs.DatagramTransport(AServerFrame, 0);
  TSupportQuicNetConfigs.ClientWithTransport(AEarly, LClientTransport, LClientEndpoint,
    LClientConfig);
  TSupportQuicNetConfigs.ServerWithTransport(AEarly, LServerTransport, LServerEndpoint,
    LServerConfig);
  FPair := TSupportQuicNetPair.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  if AUnsent > 0 then
  begin
    LLimits := TQuicNetLimits.Default;
    LLimits.MaxUnsentDatagramBytes := AUnsent;
    FPair.Client.SetLimits(LLimits);
  end;
end;

procedure TTestQuicNetDatagrams.ConnectAndAccept;
begin
  FConnection := FPair.Connect;
  FPeer := FPair.Accept;
end;

function TTestQuicNetDatagrams.Numbered(ALength: Int32; AIndex: Byte): TBytes;
begin
  Result := TSupportQuicNetStreams.Pattern(ALength, AIndex);
  if ALength > 0 then
    Result[0] := AIndex;
end;

function TTestQuicNetDatagrams.Next(const AConnection: IQuicNetConnection): TBytes;
begin
  CheckTrue(AConnection.TryReceiveDatagram(TSupportQuicNetPair.TimeoutMs, Result),
    'a datagram comes');
end;

procedure TTestQuicNetDatagrams.FillTheBound;
var
  LI: Int32;
begin
  for LI := 0 to BoundDatagrams - 1 do
  begin
    FDatagram := Numbered(SmallLength, Byte(LI));
    CheckTrue(FConnection.TrySendDatagram(FDatagram, 0, SmallLength) =
      TQuicDatagramSendResult.Queued, 'datagram ' + IntToStr(LI));
  end;
  FDatagram := Numbered(SmallLength, 250);
  CheckTrue(FConnection.TrySendDatagram(FDatagram, 0, SmallLength) =
    TQuicDatagramSendResult.QueueFull, 'one more');
end;

procedure TTestQuicNetDatagrams.DoSendWaiting;
begin
  FResult := FSubject.SendDatagram(FDatagram, 0, System.Length(FDatagram), FSendMs);
end;

procedure TTestQuicNetDatagrams.DoReceiveNow;
begin
  FSubject.TryReceiveDatagram(FDatagram);
end;

procedure TTestQuicNetDatagrams.DoSendOutsideTheData;
begin
  if FSendMs > 0 then
    FResult := FSubject.SendDatagram(FDatagram, 5, 6, FSendMs)
  else
    FResult := FSubject.TrySendDatagram(FDatagram, 5, 6);
end;

procedure TTestQuicNetDatagrams.DoSendNegativeCount;
begin
  FResult := FSubject.TrySendDatagram(FDatagram, 0, -1);
end;

procedure TTestQuicNetDatagrams.DoSendAfterTheClose;
begin
  FResult := FSubject.TrySendDatagram(FDatagram, 0, 1);
end;

procedure TTestQuicNetDatagrams.DoReceiveAfterTheClose;
begin
  FSubject.TryReceiveDatagram(ShortMs, FDatagram);
end;

procedure TTestQuicNetDatagrams.TestDatagramsGoBothWaysInOrder;
const
  Count = 150;
var
  LI: Int32;
  LData: TBytes;
begin
  OpenPair(65535, 65535, 0);
  ConnectAndAccept;
  CheckEquals(1156, FConnection.MaxDatagramSize, 'the size the client may send');
  CheckEquals(1156, FPeer.MaxDatagramSize, 'the size the server may send');
  // together more than the bound of the client's sends, so that some calls wait for room
  for LI := 0 to Count - 1 do
  begin
    LData := Numbered(1 + (LI * 37) mod 1156, Byte(LI));
    CheckTrue(FConnection.SendDatagram(LData, 0, System.Length(LData),
      TSupportQuicNetPair.TimeoutMs) = TQuicDatagramSendResult.Queued, 'sent ' + IntToStr(LI));
  end;
  for LI := 0 to Count - 1 do
    CheckEqualBytes('datagram ' + IntToStr(LI), Numbered(1 + (LI * 37) mod 1156, Byte(LI)),
      Next(FPeer));
  CheckFalse(FPeer.TryReceiveDatagram(LData), 'no more');
  for LI := 0 to Count - 1 do
  begin
    LData := Numbered(1 + (LI * 53) mod 1156, Byte(LI));
    CheckTrue(FPeer.SendDatagram(LData, 0, System.Length(LData),
      TSupportQuicNetPair.TimeoutMs) = TQuicDatagramSendResult.Queued,
      'sent back ' + IntToStr(LI));
  end;
  for LI := 0 to Count - 1 do
    CheckEqualBytes('datagram back ' + IntToStr(LI),
      Numbered(1 + (LI * 53) mod 1156, Byte(LI)), Next(FConnection));
  CheckEqualsInt64(0, FConnection.Info.DroppedReceivedDatagrams, 'none dropped');
  CheckEqualsInt64(0, FPeer.Info.DroppedSentDatagrams, 'none refused');
end;

procedure TTestQuicNetDatagrams.TestAPeerWithoutDatagramsAndOneThatIsTooLargeAreRefused;
var
  LStart: Int64;
begin
  // the server advertises none
  OpenPair(65535, 0, 0);
  ConnectAndAccept;
  CheckEquals(-1, FConnection.MaxDatagramSize, 'the peer has not enabled datagrams');
  FDatagram := Numbered(10, 1);
  CheckTrue(FConnection.TrySendDatagram(FDatagram, 0, 10) =
    TQuicDatagramSendResult.NotSupportedByPeer, 'a send is refused');
  // not a reason to wait
  LStart := TQuicSystemTime.MonotonicMicros;
  CheckTrue(FConnection.SendDatagram(FDatagram, 0, 10, TSupportQuicNetPair.TimeoutMs) =
    TQuicDatagramSendResult.NotSupportedByPeer, 'and so is a waiting one');
  CheckTrue(TQuicSystemTime.MonotonicMicros - LStart <
    Int64(TSupportQuicNetPair.TimeoutMs div 2) * MicrosPerMilli, 'without a wait');
  // the other way, the client's value is known
  CheckEquals(1156, FPeer.MaxDatagramSize, 'the client enabled them');
  FDatagram := Numbered(1157, 2);
  CheckTrue(FPeer.TrySendDatagram(FDatagram, 0, 1157) = TQuicDatagramSendResult.TooLarge,
    'one more than the largest');
  FDatagram := Numbered(1156, 3);
  CheckTrue(FPeer.TrySendDatagram(FDatagram, 0, 1156) = TQuicDatagramSendResult.Queued,
    'the largest');
  CheckEqualBytes('arrives', FDatagram, Next(FConnection));
end;

procedure TTestQuicNetDatagrams.TestASendWaitsOnlyWhileTheBoundIsFull;
var
  LI: Int32;
  LStart, LWaitedMs: Int64;
begin
  OpenPair(65535, 65535, Bound);
  ConnectAndAccept;
  Hold(FPair.ClientSocket);
  try
    FillTheBound;
    FDatagram := Numbered(SmallLength, 200);
    LStart := TQuicSystemTime.MonotonicMicros;
    CheckTrue(FConnection.SendDatagram(FDatagram, 0, SmallLength, 60) =
      TQuicDatagramSendResult.QueueFull, 'the time ran out');
    LWaitedMs := (TQuicSystemTime.MonotonicMicros - LStart) div MicrosPerMilli;
    CheckTrue(LWaitedMs >= 50, 'it waited for its time');
    CheckTrue(LWaitedMs < 2000 * TSupportQuicNetScale.Time, 'and no more');
  finally
    FPair.ClientSocket.Resume;
  end;
  // the datagrams that were taken arrive, and the one that was refused does not
  for LI := 0 to BoundDatagrams - 1 do
    CheckEqualBytes('datagram ' + IntToStr(LI), Numbered(SmallLength, Byte(LI)), Next(FPeer));
  FDatagram := Numbered(SmallLength, 201);
  CheckTrue(FConnection.SendDatagram(FDatagram, 0, SmallLength,
    TSupportQuicNetPair.TimeoutMs) = TQuicDatagramSendResult.Queued, 'room again');
  CheckEqualBytes('the next', FDatagram, Next(FPeer));
end;

procedure TTestQuicNetDatagrams.TestAWaitingSendIsReleasedByRoom;
var
  LCaller: TSupportQuicCallThread;
  LI: Int32;
begin
  OpenPair(65535, 65535, Bound);
  ConnectAndAccept;
  Hold(FPair.ClientSocket);
  try
    FillTheBound;
    FDatagram := Numbered(SmallLength, 200);
    // no time limit: only a wake can release the call, and the I/O thread's signal for room is
    // the one that matters
    FSendMs := 0;
    FSubject := FConnection;
    LCaller := TSupportQuicCallThread.Create(DoSendWaiting);
    try
      CheckFalse(LCaller.Returned(2 * ShortMs), 'it waits for room');
      // the core takes the datagrams once the I/O thread runs
      FPair.ClientSocket.Resume;
      CheckTrue(LCaller.Returned(TSupportQuicNetPair.TimeoutMs), 'room releases it');
      CheckTrue(LCaller.RaisedClass = nil, 'without a fault');
    finally
      FPair.ClientSocket.Resume;
      // ends a call that still waits, so that a failure does not hang here
      if not LCaller.Returned(0) then
        FConnection.Close(0, nil);
      LCaller.Free;
    end;
  except
    FPair.ClientSocket.Resume;
    raise;
  end;
  CheckTrue(FResult = TQuicDatagramSendResult.Queued, 'and takes the datagram');
  for LI := 0 to BoundDatagrams - 1 do
    CheckEqualBytes('datagram ' + IntToStr(LI), Numbered(SmallLength, Byte(LI)), Next(FPeer));
  CheckEqualBytes('the one that waited', FDatagram, Next(FPeer));
end;

procedure TTestQuicNetDatagrams.TestAWaitingSendEndsWithTheConnection;
var
  LCaller: TSupportQuicCallThread;
begin
  OpenPair(65535, 65535, Bound);
  ConnectAndAccept;
  Hold(FPair.ClientSocket);
  try
    FillTheBound;
    FDatagram := Numbered(SmallLength, 200);
    FSendMs := TSupportQuicNetPair.TimeoutMs;
    FSubject := FConnection;
    LCaller := TSupportQuicCallThread.Create(DoSendWaiting);
    try
      CheckFalse(LCaller.Returned(2 * ShortMs), 'it waits for room');
      FConnection.Close(3, nil);
      CheckTrue(LCaller.Returned(TSupportQuicNetPair.TimeoutMs), 'the close releases it');
      CheckTrue(LCaller.RaisedClass = EQuicNetConnectionLost, 'with the loss');
    finally
      LCaller.Free;
    end;
  finally
    FPair.ClientSocket.Resume;
  end;
end;

procedure TTestQuicNetDatagrams.TestAReceiveWaitsAndTimesOut;
var
  LData: TBytes;
  LStart, LWaitedMs: Int64;
begin
  OpenPair(65535, 65535, 0);
  ConnectAndAccept;
  CheckFalse(FPeer.TryReceiveDatagram(LData), 'none, and no wait');
  LStart := TQuicSystemTime.MonotonicMicros;
  CheckFalse(FPeer.TryReceiveDatagram(60, LData), 'none within the time');
  LWaitedMs := (TQuicSystemTime.MonotonicMicros - LStart) div MicrosPerMilli;
  CheckTrue(LWaitedMs >= 50, 'it waited for its time');
  CheckEquals(0, System.Length(LData), 'and gave nothing');
  FDatagram := Numbered(SmallLength, 9);
  CheckTrue(FConnection.TrySendDatagram(FDatagram, 0, SmallLength) =
    TQuicDatagramSendResult.Queued, 'sent');
  CheckEqualBytes('then it comes', FDatagram, Next(FPeer));
end;

procedure TTestQuicNetDatagrams.TestALostConnectionKeepsWhatArrived;
var
  LSends: Int32;
  LEndsAt: Int64;
begin
  OpenPair(65535, 65535, 0);
  ConnectAndAccept;
  // the server's I/O thread takes nothing until the datagrams and the close are both in its
  // inbox, in that order
  Hold(FPair.ServerSocket);
  try
    CheckTrue(FConnection.TrySendDatagram(Numbered(SmallLength, 1), 0, SmallLength) =
      TQuicDatagramSendResult.Queued, 'the first');
    CheckTrue(FConnection.TrySendDatagram(Numbered(SmallLength, 2), 0, SmallLength) =
      TQuicDatagramSendResult.Queued, 'the second');
    WaitForFlight(FPair.ClientSocket, FPair.ServerSocket);
    LSends := FPair.ClientSocket.SendCalls;
    FConnection.Close(5, nil);
    LEndsAt := TQuicSystemTime.MonotonicMicros +
      Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
    while (FPair.ClientSocket.SendCalls = LSends) and
      (TQuicSystemTime.MonotonicMicros < LEndsAt) do
      Sleep(1);
    CheckTrue(FPair.ClientSocket.SendCalls > LSends, 'the close was sent');
    WaitForFlight(FPair.ClientSocket, FPair.ServerSocket);
  finally
    FPair.ServerSocket.Resume;
  end;
  CheckTrue(TSupportQuicNetStreams.WaitEvent(FPeer, TQuicConnectionEventKind.ConnectionLost),
    'the server is told');
  // what arrived before is returned, and the loss follows
  CheckEqualBytes('the first', Numbered(SmallLength, 1), Next(FPeer));
  CheckEqualBytes('the second', Numbered(SmallLength, 2), Next(FPeer));
  FSubject := FPeer;
  CheckRaises(DoReceiveAfterTheClose, EQuicNetConnectionLost, 'then it raises');
end;

procedure TTestQuicNetDatagrams.TestACloseOfThisSideRaises;
const
  Count = 40;
var
  LLimits: TQuicNetLimits;
  LI: Int32;
  LEndsAt: Int64;
begin
  OpenPair(65535, 65535, 0);
  // the client keeps at most 24 of what it is sent, so that the count of those it dropped tells
  // when all the 40 have been taken in, though none was read
  LLimits := TQuicNetLimits.Default;
  LLimits.MaxReceivedDatagramBytes := Bound;
  FPair.Client.SetLimits(LLimits);
  ConnectAndAccept;
  for LI := 0 to Count - 1 do
    CheckTrue(FPeer.TrySendDatagram(Numbered(SmallLength, Byte(LI)), 0, SmallLength) =
      TQuicDatagramSendResult.Queued, 'datagram ' + IntToStr(LI));
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  while (FConnection.Info.DroppedReceivedDatagrams < Count - BoundDatagrams) and
    (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    Sleep(1);
  CheckEqualsInt64(Count - BoundDatagrams, FConnection.Info.DroppedReceivedDatagrams,
    'every datagram came in');
  FConnection.Close(4, nil);
  FSubject := FConnection;
  CheckEquals(-1, FConnection.MaxDatagramSize, 'nothing can be sent');
  FDatagram := Numbered(SmallLength, 1);
  CheckRaises(DoSendAfterTheClose, EQuicNetConnectionLost, 'a send');
  CheckRaises(DoReceiveNow, EQuicNetConnectionLost, 'a receive');
  CheckRaises(DoReceiveAfterTheClose, EQuicNetConnectionLost, 'a receive that waits');
end;

procedure TTestQuicNetDatagrams.TestTheReceiveBoundDropsTheOldestAndInfoCountsThem;
const
  Count = 40;
var
  LLimits: TQuicNetLimits;
  LI: Int32;
  LEndsAt: Int64;
  LData: TBytes;
begin
  OpenPair(65535, 65535, 0);
  LLimits := TQuicNetLimits.Default;
  LLimits.MaxReceivedDatagramBytes := Bound;
  FPair.Server.SetLimits(LLimits);
  ConnectAndAccept;
  for LI := 0 to Count - 1 do
    CheckTrue(FConnection.TrySendDatagram(Numbered(SmallLength, Byte(LI)), 0, SmallLength) =
      TQuicDatagramSendResult.Queued, 'datagram ' + IntToStr(LI));
  // the server's application takes none
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  while (FPeer.Info.DroppedReceivedDatagrams < Count - BoundDatagrams) and
    (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    Sleep(1);
  CheckEqualsInt64(Count - BoundDatagrams, FPeer.Info.DroppedReceivedDatagrams,
    'the oldest were dropped and counted');
  for LI := Count - BoundDatagrams to Count - 1 do
    CheckEqualBytes('datagram ' + IntToStr(LI), Numbered(SmallLength, Byte(LI)), Next(FPeer));
  CheckFalse(FPeer.TryReceiveDatagram(LData), 'no more');
end;

procedure TTestQuicNetDatagrams.TestMisuseAndLimitsAreRefused;
var
  LLimits: TQuicNetLimits;
  LRaised: Boolean;
begin
  // the client's send bound is the least, 4096
  OpenPair(65535, 65535, Bound);
  ConnectAndAccept;
  FSubject := FConnection;
  FDatagram := Numbered(10, 1);
  FSendMs := 0;
  CheckRaises(DoSendOutsideTheData, EQuicArgumentException, 'a span beyond the data');
  FSendMs := ShortMs;
  CheckRaises(DoSendOutsideTheData, EQuicArgumentException, 'the same, waiting');
  CheckRaises(DoSendNegativeCount, EQuicArgumentException, 'a negative count');
  // each bound has a least value; a call refused for one changes nothing, though its record
  // also holds a valid change of the other
  LLimits := TQuicNetLimits.Default;
  LLimits.MaxUnsentDatagramBytes := TQuicNetLimits.MinDatagramBytes - 1;
  LLimits.MaxReceivedDatagramBytes := 2 * TQuicNetLimits.DefaultMaxReceivedDatagramBytes;
  LRaised := False;
  try
    FPair.Client.SetLimits(LLimits);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'a send bound below the least');
  LLimits := TQuicNetLimits.Default;
  LLimits.MaxUnsentDatagramBytes := 100 * TQuicNetLimits.DefaultMaxUnsentDatagramBytes;
  LLimits.MaxReceivedDatagramBytes := TQuicNetLimits.MinDatagramBytes - 1;
  LRaised := False;
  try
    FPair.Client.SetLimits(LLimits);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'a receive bound below the least');
  // the send bound is still the earlier one: 24 datagrams, and the next is refused
  Hold(FPair.ClientSocket);
  try
    FillTheBound;
  finally
    FPair.ClientSocket.Resume;
  end;
  // the least itself is accepted
  LLimits := TQuicNetLimits.Default;
  LLimits.MaxUnsentDatagramBytes := TQuicNetLimits.MinDatagramBytes;
  LLimits.MaxReceivedDatagramBytes := TQuicNetLimits.MinDatagramBytes;
  FPair.Client.SetLimits(LLimits);
end;

procedure TTestQuicNetDatagrams.TestTheBoundIsExactAtItsLimit;
var
  LEmpty: TBytes;
  LI: Int32;
begin
  OpenPair(65535, 65535, Bound);
  ConnectAndAccept;
  LEmpty := nil;
  // with the I/O thread held nothing is released: 64 empty datagrams of 64 charged bytes fill
  // the 4096 exactly, and the 65th does not fit
  Hold(FPair.ClientSocket);
  try
    for LI := 1 to Bound div TDatagramQueue.EntryCharge do
      CheckTrue(FConnection.TrySendDatagram(LEmpty, 0, 0) = TQuicDatagramSendResult.Queued,
        'empty datagram ' + IntToStr(LI));
    CheckTrue(FConnection.TrySendDatagram(LEmpty, 0, 0) = TQuicDatagramSendResult.QueueFull,
      'the 65th');
  finally
    FPair.ClientSocket.Resume;
  end;
  for LI := 1 to Bound div TDatagramQueue.EntryCharge do
    CheckEquals(0, System.Length(Next(FPeer)), 'empty datagram ' + IntToStr(LI) + ' arrives');
end;

procedure TTestQuicNetDatagrams.TestAnEarlyConnectionKnowsItsSizeAtOnce;
var
  LStream: IQuicNetStream;
begin
  OpenPair(65535, 65535, 0, True);
  Earn;
  // nothing of the server gets out, so the handshake cannot complete
  FPair.ServerSocket.SetWritable(False);
  FConnection := TSupportQuicNetStreams.ConnectEarly(FPair.Client,
    FPair.ServerAddress, TSupportQuicNetConfigs.ServerName, TSupportQuicNetPair.TimeoutMs);
  // the size of the ticket, as the call returns
  CheckEquals(1128, FConnection.MaxDatagramSize, 'the bound of 0-RTT');
  FDatagram := Numbered(SmallLength, 7);
  CheckTrue(FConnection.TrySendDatagram(FDatagram, 0, SmallLength) =
    TQuicDatagramSendResult.Queued, 'a datagram is taken at once');
  // a stream so that the server offers the connection before its handshake completes
  LStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  TSupportQuicNetStreams.Send(LStream, TSupportQuicNetStreams.Pattern(10, 3), False);
  FPeer := FPair.Accept;
  CheckFalse(FPeer.WaitHandshake(ShortMs), 'the server has not completed');
  CheckEquals(1156, FPeer.MaxDatagramSize, 'the offered connection answers at once');
  // and the datagram is held until the handshake completes
  RoundTrip(FPair.ClientSocket, FPair.ServerSocket);
  CheckFalse(FPeer.TryReceiveDatagram(FDatagram), 'held');
  FPair.ServerSocket.SetWritable(True);
  CheckTrue(FPeer.WaitHandshake(TSupportQuicNetPair.TimeoutMs), 'completes');
  CheckEqualBytes('then it is returned', Numbered(SmallLength, 7), Next(FPeer));
end;

procedure TTestQuicNetDatagrams.TestAClosedOwnerRaisesAndTheSizeAnswers;
begin
  OpenPair(65535, 65535, 0);
  ConnectAndAccept;
  CheckEquals(1156, FConnection.MaxDatagramSize, 'known');
  FPair.Client.Close;
  CheckEquals(-1, FConnection.MaxDatagramSize, 'nothing can be sent, and it does not raise');
  FSubject := FConnection;
  FDatagram := Numbered(SmallLength, 1);
  CheckRaises(DoSendAfterTheClose, EQuicNetClosed, 'a send');
  CheckRaises(DoReceiveNow, EQuicNetClosed, 'a receive');
end;

{ TTestQuicNetConnectByName }

procedure TTestQuicNetConnectByName.TearDown;
begin
  // so that no thread stays in a call the test holds
  if FResolver <> nil then
    Resolver.ReleaseAll;
  inherited TearDown;
end;

function TTestQuicNetConnectByName.Resolver: TSupportQuicResolver;
begin
  Result := FResolver as TSupportQuicResolver;
end;

function TTestQuicNetConnectByName.Store: TSupportQuicRecordingTokenStore;
begin
  Result := FStore as TSupportQuicRecordingTokenStore;
end;

function TTestQuicNetConnectByName.Fake: TSupportQuicFakeHostResolver;
begin
  Result := FFake as TSupportQuicFakeHostResolver;
end;

procedure TTestQuicNetConnectByName.ParkingPair;
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
begin
  FResolver := TSupportQuicResolver.Create;
  TSupportQuicNetConfigs.ParkingClient(10000, True, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  FPair := TSupportQuicNetPair.CreateResolving(LClientEndpoint, LClientConfig, FResolver,
    LServerEndpoint, LServerConfig, nil, nil);
end;

procedure TTestQuicNetConnectByName.TestACandidateListConnectsThroughThePlan;
var
  LConnection, LPeer: IQuicNetConnection;
begin
  NamePair;
  // the default policy races: two candidates take the plan, and the first one wins
  LConnection := FPair.Client.Connect(TArray<TQuicAddress>.Create(FPair.ServerAddress,
    Address(OtherPort)), TSupportQuicNetConfigs.ServerName, TSupportQuicNetPair.TimeoutMs);
  CheckEquals(FPair.ServerAddress.Port, LConnection.Info.Connection.Remote.Port,
    'the first address');
  CheckTrue(FPair.Server.TryAccept(TSupportQuicNetPair.TimeoutMs, LPeer), 'accepted');
  CheckEquals(Ord(TQuicConnectionState.Established), Ord(LConnection.Info.State), 'open');
end;

procedure TTestQuicNetConnectByName.TokenPair;
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
begin
  FStore := TSupportQuicRecordingTokenStore.Create;
  TSupportQuicNetConfigs.ClientWithTokenStore(FStore, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  FPair := TSupportQuicNetPair.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
end;

procedure TTestQuicNetConnectByName.TestTheTokenStoreIsAskedForTheHostWithoutItsDot;
begin
  TokenPair;
  // the store and the ticket versions are keyed on the server name the connection is given
  FPair.Client.Connect('localhost.', FPair.ServerAddress.Port, TSupportQuicNetPair.TimeoutMs);
  CheckTrue(Store.WasAsked('localhost'), 'asked for the host without its dot');
  CheckFalse(Store.WasAsked('localhost.'), 'and not for the host as written');
end;

procedure TTestQuicNetConnectByName.TestConnectEarlyByNameAsksTheStoreForTheHostWithoutItsDot;
var
  LStreams: TArray<IQuicNetStream>;
begin
  TokenPair;
  FPair.Client.ConnectEarly('localhost.', FPair.ServerAddress.Port, [],
    TSupportQuicNetPair.TimeoutMs, LStreams);
  CheckTrue(Store.WasAsked('localhost'), 'asked for the host without its dot');
  CheckFalse(Store.WasAsked('localhost.'), 'and not for the host as written');
end;

procedure TTestQuicNetConnectByName.TestTheServerNameIsTheHostWithoutItsDot;
var
  LConnection: IQuicNetConnection;
begin
  ParkingPair;
  // the certificate is checked for the name without its dot
  LConnection := FPair.Client.Connect('localhost.', FPair.ServerAddress.Port,
    TSupportQuicNetPair.TimeoutMs);
  CheckEquals(FPair.ServerAddress.Port, LConnection.Info.Connection.Remote.Port,
    'connected');
  CheckTrue(Resolver.WaitEntered(1), 'the certificate was decided');
  CheckEquals('localhost', Resolver.Context(0).HostName, 'the name of the certificate check');
end;

procedure TTestQuicNetConnectByName.NamePair;
begin
  FPair := TSupportQuicNetPair.Create(False);
  FFake := TSupportQuicFakeHostResolver.Create;
  FPair.Client.SetHostResolver(FFake);
end;

function TTestQuicNetConnectByName.Address(APort: UInt16): TQuicAddress;
begin
  Result := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, APort);
end;

function TTestQuicNetConnectByName.IsSentTo(APort: UInt16): Boolean;
var
  LI: Int32;
begin
  Result := False;
  for LI := 0 to FPair.ClientSocket.SendCalls - 1 do
    if FPair.ClientSocket.SendRemote(LI).Port = APort then
      Exit(True);
end;

procedure TTestQuicNetConnectByName.CheckResolveError(const AHost: string;
  AExpected: TQuicResolveError; const AMessagePart: string);
var
  LRaised: Boolean;
begin
  LRaised := False;
  try
    FPair.Client.Connect(AHost, 443, TSupportQuicNetPair.TimeoutMs);
  except
    on LException: EQuicNetResolveFailed do
    begin
      LRaised := True;
      CheckTrue(LException.Error = AExpected, AHost + ' error');
      CheckTrue(Pos(AMessagePart, LException.Message) > 0, AHost + ' message');
    end;
  end;
  CheckTrue(LRaised, AHost + ' raises');
  CheckEquals(0, FPair.ClientSocket.SendCalls, AHost + ' sent nothing');
end;

procedure TTestQuicNetConnectByName.CheckCertificateRefused(const AHost: string;
  ATimeoutMs: Int32);
var
  LRaised: Boolean;
begin
  LRaised := False;
  try
    FPair.Client.Connect(AHost, FPair.ServerAddress.Port, ATimeoutMs);
  except
    on LException: EQuicNetConnectionLost do
    begin
      LRaised := True;
      CheckEquals(Ord(TQuicConnectionErrorKind.TransportLocal), Ord(LException.Error.Kind),
        AHost + ' refused by the client');
      CheckEqualsUInt64(CryptoBadCertificate, LException.Error.Code, AHost + ' bad_certificate');
    end;
  end;
  CheckTrue(LRaised, AHost + ' ends with the refusal');
end;

procedure TTestQuicNetConnectByName.TestConnectByNameAsksTheResolverOnce;
begin
  NamePair;
  Fake.Answer('svc.test', TArray<TQuicAddress>.Create(FPair.ServerAddress));
  // the certificate of the server is for localhost alone: the handshake ends in its refusal,
  // which says that the address was tried
  CheckCertificateRefused('svc.test', TSupportQuicNetPair.TimeoutMs);
  CheckEquals(1, Fake.Calls, 'asked once');
  CheckEquals('svc.test', Fake.LastHost, 'the host');
  CheckEquals(FPair.ServerAddress.Port, Fake.LastPort, 'the port');
  CheckTrue((Fake.LastTimeoutMs > 0) and (Fake.LastTimeoutMs <= TSupportQuicNetPair.TimeoutMs),
    'the time left of the budget');
  CheckTrue(IsSentTo(FPair.ServerAddress.Port), 'the address answered was tried');
  // a name with a trailing dot goes to the resolver as written
  Fake.Answer('svc.test.', TArray<TQuicAddress>.Create(FPair.ServerAddress));
  CheckCertificateRefused('svc.test.', TSupportQuicNetPair.TimeoutMs);
  CheckEquals('svc.test.', Fake.LastHost, 'the host as written');
end;

procedure TTestQuicNetConnectByName.TestConnectByNameWithoutBudgetPassesZero;
begin
  NamePair;
  Fake.Answer('svc.test', TArray<TQuicAddress>.Create(FPair.ServerAddress));
  CheckCertificateRefused('svc.test', 0);
  CheckEquals(0, Fake.LastTimeoutMs, 'no bound');
end;

procedure TTestQuicNetConnectByName.TestALiteralOrLocalhostNeverReachesTheResolver;
var
  LConnection: IQuicNetConnection;
begin
  NamePair;
  LConnection := FPair.Client.Connect('localhost', FPair.ServerAddress.Port,
    TSupportQuicNetPair.TimeoutMs);
  CheckEquals(FPair.ServerAddress.Port, LConnection.Info.Connection.Remote.Port,
    'localhost is 127.0.0.1 for an IPv4 client');
  // no certificate is for these: the handshakes end in its refusal
  CheckCertificateRefused('127.0.0.1', TSupportQuicNetPair.TimeoutMs);
  CheckCertificateRefused('a.localhost.', TSupportQuicNetPair.TimeoutMs);
  CheckEquals(0, Fake.Calls, 'the resolver was not asked');
end;

procedure TTestQuicNetConnectByName.TestAResolveFailureRaisesItsError;
begin
  NamePair;
  Fake.Fail('gone.test', TQuicResolveError.NotFound);
  Fake.Fail('later.test', TQuicResolveError.TryAgain);
  Fake.Fail('broken.test', TQuicResolveError.Failed);
  CheckResolveError('gone.test', TQuicResolveError.NotFound, 'was not found');
  CheckResolveError('later.test', TQuicResolveError.TryAgain, 'try again');
  CheckResolveError('broken.test', TQuicResolveError.Failed, 'could not be resolved');
  CheckResolveError('010.0.0.1', TQuicResolveError.InvalidHost, 'not a valid');
  CheckResolveError('fe80::1%eth0', TQuicResolveError.InvalidHost, 'not a valid');
  CheckEquals(3, Fake.Calls, 'only names reached the resolver');
end;

procedure TTestQuicNetConnectByName.TestNoCandidateOfTheSocketFamilyIsNotFound;
var
  LV6: TQuicAddress;
  LRaised: Boolean;
begin
  NamePair;
  LV6 := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv6, 443);
  Fake.Answer('v6.test', TArray<TQuicAddress>.Create(LV6));
  CheckResolveError('v6.test', TQuicResolveError.NotFound, 'reach');
  // the same for addresses the caller found: no lookup happened, and nothing is "not found"
  LRaised := False;
  try
    FPair.Client.Connect(TArray<TQuicAddress>.Create(LV6), 'svc.test',
      TSupportQuicNetPair.TimeoutMs);
  except
    on LException: EQuicNetResolveFailed do
    begin
      LRaised := True;
      CheckTrue(LException.Error = TQuicResolveError.NotFound, 'error');
      CheckTrue(Pos('reach', LException.Message) > 0, 'says that no address can be reached');
      CheckTrue(Pos('not found', LException.Message) = 0, 'and not that a host was not found');
    end;
  end;
  CheckTrue(LRaised, 'raises');
end;

procedure TTestQuicNetConnectByName.TestARaisingResolverPropagates;
var
  LRaised: Boolean;
begin
  NamePair;
  Fake.RaiseFor('bad.test');
  LRaised := False;
  try
    FPair.Client.Connect('bad.test', 443, TSupportQuicNetPair.TimeoutMs);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'what the resolver raises reaches the caller');
end;

procedure TTestQuicNetConnectByName.TestSetHostResolverNilRaises;
var
  LRaised: Boolean;
begin
  NamePair;
  LRaised := False;
  try
    FPair.Client.SetHostResolver(nil);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'nil is refused');
end;

procedure TTestQuicNetConnectByName.TestSetConnectPolicyChecksTheDelay;
var
  LPolicy: TQuicConnectPolicy;

  function Refused: Boolean;
  begin
    Result := False;
    try
      FPair.Client.SetConnectPolicy(LPolicy);
    except
      on EQuicArgumentException do
        Result := True;
    end;
  end;

begin
  NamePair;
  LPolicy := TQuicConnectPolicy.Default;
  LPolicy.AttemptDelayMs := TQuicConnectPolicy.MinAttemptDelayMs - 1;
  CheckTrue(Refused, 'below the least');
  LPolicy.AttemptDelayMs := TQuicConnectPolicy.MaxAttemptDelayMs + 1;
  CheckTrue(Refused, 'above the most');
  LPolicy.AttemptDelayMs := TQuicConnectPolicy.MinAttemptDelayMs;
  CheckFalse(Refused, 'the least is taken');
  LPolicy.AttemptDelayMs := TQuicConnectPolicy.MaxAttemptDelayMs;
  CheckFalse(Refused, 'the most is taken');
  LPolicy.Mode := TQuicConnectMode(Ord(High(TQuicConnectMode)) + 1);
  CheckTrue(Refused, 'a mode out of range');
end;

procedure TTestQuicNetConnectByName.TestTheCandidateOverloadKeepsTheCallersOrder;
var
  LPolicy: TQuicConnectPolicy;
  LConnection: IQuicNetConnection;
  LNone: TArray<TQuicAddress>;
  LNoAddress: TQuicAddress;
  LRaised: Boolean;
begin
  LNoAddress := Default(TQuicAddress);
  NamePair;
  LPolicy := TQuicConnectPolicy.Default;
  LPolicy.Mode := TQuicConnectMode.First;
  FPair.Client.SetConnectPolicy(LPolicy);
  // the first of the list is the one tried, and the duplicate of it is dropped
  LConnection := FPair.Client.Connect(TArray<TQuicAddress>.Create(FPair.ServerAddress,
    Address(OtherPort), FPair.ServerAddress), TSupportQuicNetConfigs.ServerName,
    TSupportQuicNetPair.TimeoutMs);
  CheckEquals(FPair.ServerAddress.Port, LConnection.Info.Connection.Remote.Port,
    'the first address');
  LRaised := False;
  try
    FPair.Client.Connect(LNone, TSupportQuicNetConfigs.ServerName,
      TSupportQuicNetPair.TimeoutMs);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'an empty list');
  LRaised := False;
  try
    FPair.Client.Connect(TArray<TQuicAddress>.Create(LNoAddress),
      TSupportQuicNetConfigs.ServerName, TSupportQuicNetPair.TimeoutMs);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'an address of no family');
end;

procedure TTestQuicNetConnectByName.TestTheFirstPolicyTriesOnlyTheFirstAddress;
var
  LPolicy: TQuicConnectPolicy;
  LRaised: Boolean;
begin
  NamePair;
  LPolicy := TQuicConnectPolicy.Default;
  LPolicy.Mode := TQuicConnectMode.First;
  FPair.Client.SetConnectPolicy(LPolicy);
  Fake.Answer('two.test', TArray<TQuicAddress>.Create(Address(4435), Address(OtherPort)));
  // the datagrams reach nobody: the connect ends with its budget
  FPair.ClientSocket.SetDropping(True);
  LRaised := False;
  try
    FPair.Client.Connect('two.test', 443, 1000 * TSupportQuicNetScale.Time);
  except
    on EQuicNetHandshakeTimeout do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'the budget ended it');
  CheckTrue(IsSentTo(4435), 'the first address was tried');
  CheckFalse(IsSentTo(OtherPort), 'the second never');
end;

procedure TTestQuicNetConnectByName.TestTheRacePolicyStartsTheSecondAddress;
var
  LPolicy: TQuicConnectPolicy;
  LRaised: Boolean;
begin
  NamePair;
  LPolicy := TQuicConnectPolicy.Default;
  LPolicy.AttemptDelayMs := TQuicConnectPolicy.MinAttemptDelayMs;
  FPair.Client.SetConnectPolicy(LPolicy);
  Fake.Answer('two.test', TArray<TQuicAddress>.Create(Address(4435), Address(OtherPort)));
  FPair.ClientSocket.SetDropping(True);
  LRaised := False;
  try
    FPair.Client.Connect('two.test', 443, 3000 * TSupportQuicNetScale.Time);
  except
    on EQuicNetHandshakeTimeout do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'the budget ended it');
  CheckTrue(IsSentTo(4435), 'the first address was tried');
  CheckTrue(IsSentTo(OtherPort), 'and the second, after the delay');
end;

procedure TTestQuicNetConnectByName.TestConnectEarlyByNameFailsWhenEveryAddressEnds;
var
  LStreams: TArray<IQuicNetStream>;
  LRaised: Boolean;
begin
  NamePair;
  Fake.Answer('two.test', TArray<TQuicAddress>.Create(Address(4435), Address(OtherPort)));
  FPair.ClientSocket.SetDropping(True);
  LRaised := False;
  try
    FPair.Client.ConnectEarly('two.test', 443, [], 4000 * TSupportQuicNetScale.Time, LStreams);
  except
    on EQuicNetHandshakeTimeout do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'the budget ended it');
  CheckTrue(IsSentTo(4435), 'the first address was tried');
  CheckTrue(IsSentTo(OtherPort), 'and the second');
end;

procedure TTestQuicNetConnectByName.TestConnectEarlyByNameRaisesTheFirstFailure;
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LSink: TSupportQuicMemorySocket;
  LSinkSocket: IQuicDatagramSocket;
  LStreams: TArray<IQuicNetStream>;
  LRaised: Boolean;
begin
  TSupportQuicNetConfigs.Client(False, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.ServerWithAlpn(['other'], LServerEndpoint, LServerConfig);
  FPair := TSupportQuicNetPair.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  FFake := TSupportQuicFakeHostResolver.Create;
  FPair.Client.SetHostResolver(FFake);
  // with a second peer only the server's port arrives: the first address stays silent
  LSink := TSupportQuicMemorySocket.Create(Address(OtherPort + 1));
  LSinkSocket := LSink;
  TSupportQuicMemorySocket.Join(FPair.ClientSocket, LSink);
  Fake.Answer('two.test', TArray<TQuicAddress>.Create(Address(OtherPort),
    Address(FPair.ServerAddress.Port)));
  LRaised := False;
  try
    FPair.Client.ConnectEarly('two.test', 443, [], 4000 * TSupportQuicNetScale.Time, LStreams);
  except
    on EQuicNetHandshakeTimeout do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'the timeout of the first, not the refusal of the second');
  CheckTrue(IsSentTo(FPair.ServerAddress.Port), 'the second was tried');
end;

initialization
{$IFDEF FPC}
  RegisterTest(TTestQuicNetInMemory);
  RegisterTest(TTestQuicNetVerdicts);
  RegisterTest(TTestQuicNetConnectByName);
  RegisterTest(TTestQuicNetDatagrams);
{$ELSE}
  RegisterTest(TTestQuicNetInMemory.Suite);
  RegisterTest(TTestQuicNetVerdicts.Suite);
  RegisterTest(TTestQuicNetConnectByName.Suite);
  RegisterTest(TTestQuicNetDatagrams.Suite);
{$ENDIF FPC}

end.
