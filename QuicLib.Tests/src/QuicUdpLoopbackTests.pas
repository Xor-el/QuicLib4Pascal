{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicUdpLoopbackTests;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
{$IFDEF QUICLIB_MSWINDOWS}
  Windows,
  WinSock2,
  QlpQuicWindowsUdpOs,
{$ELSE}
{$IFDEF FPC}
  BaseUnix,
{$ELSE}
  Posix.Errno,
{$ENDIF FPC}
  QlpQuicPosixUdpOs,
{$ENDIF QUICLIB_MSWINDOWS}
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicConnectionHandle,
  QlpQuicSystemTime,
  QlpQuicConnectionTypes,
  QlpIQuicConfig,
  QlpQuicSocketAddress,
  QlpIQuicIncoming,
  QlpIQuicConnection,
  QlpIQuicPaths,
  QlpConnectionPaths,
  QlpIQuicEndpoint,
  QlpQuicEndpoint,
  QlpIQuicEndpointDriver,
  QlpQuicEndpointDriver,
  QlpQuicNetExceptions,
  QlpQuicNetTypes,
  QlpIQuicNetSocket,
  QlpQuicUdpSocket,
  QlpQuicEventLoop,
  SupportQuicTls,
  SupportQuicEndpoint,
  SupportQuicNet,
  SupportQuicNetEngine,
  QuicLibTestBase;

type
  /// <summary>What both suites ask of the host.</summary>
  TQuicNetTestCaseBase = class abstract(TQuicLibTestCaseBase)
  protected
    /// <summary>False, with the test reported as not run, on a host without ::1.</summary>
    function CanUseIPv6: Boolean;
  end;

  /// <summary>The UDP socket over the loopback interface, as every system has it. A per-system
  /// suite supplies the hooks. Never registered on its own.</summary>
  TQuicUdpSocketTestBase = class abstract(TQuicNetTestCaseBase)
  strict private
    function Receive(const ASocket: IQuicDatagramSocket; out AData: TBytes;
      out ARemote: TQuicAddress): Boolean;
    procedure CheckDatagramGoesBothWays(AFamily: TQuicAddressFamily);
    procedure CheckDontFragment(AFamily: TQuicAddressFamily);
    // every codepoint, each way, between two sockets of AFamily: it arrives as sent where both
    // sockets have the Ecn capability, else as NotEct, and a send is never refused
    procedure CheckCodepoints(AFamily: TQuicAddressFamily);
    procedure CheckEcnCapability(AFamily: TQuicAddressFamily);
    // a socket bound to the IPv6 wildcard address
    function OpenAnyIPv6: IQuicDatagramSocket;
    // a raw IPv6 handle bound to :: that takes IPv4 where the system allows; False when none opens
    function OpenRawDualStack(out AHandle: TQuicUdpHandle; out APort: UInt16): Boolean;
    // a raw IPv6 handle bound to ::, dual-stack where ADualStack and the system allows, else at
    // the system default; False when none opens
    function OpenRawIPv6(out AHandle: TQuicUdpHandle; out APort: UInt16;
      ADualStack: Boolean): Boolean;
    // whether the system lets an IPv6 socket take IPv4 hosts, asked of a raw handle
    function SystemAllowsDualStack: Boolean;
    function ReceiveRaw(AHandle: TQuicUdpHandle; AWaitUs: Int64; AControlSize: Int32;
      out AData: TBytes; out ATos: Int32; out AHasTos: Boolean): Boolean;
    procedure CheckSameAddress(const AExpected, AActual: TQuicAddress; const AName: string);
    // one datagram marked ECT(0), sent from a raw IPv4 handle, which marks where the system can
    // whether or not an IPv4 socket of the library reads the mark; 0 or the error of the send
    function SendMarkedFromIPv4(const AData: TBytes; APort: UInt16): Int32;
    // batched reads of ASocket until ACount datagrams came or the time is up: their bytes and
    // codepoints, and whether a run held more than one of them
    procedure ReceiveRuns(const ASocket: IQuicBatchReceiveDatagramSocket; ACount: Int32;
      out ADatagrams: TArray<TBytes>; out AEcns: TArray<TQuicEcn>; out AJoined: Boolean);
    // three datagrams of different codepoints between two sockets of AFamily, read in batches
    procedure CheckBatchedCodepoints(AFamily: TQuicAddressFamily);
  protected
    function Open(AFamily: TQuicAddressFamily): IQuicDatagramSocket;
    // a loopback IPv4 socket that sends one datagram per call, or that joins nothing
    function WithoutSegmentation: IQuicDatagramSocket;
    function WithoutCoalescing: IQuicDatagramSocket;
    // a loopback socket of AFamily opened with AOptions
    function OpenWith(AFamily: TQuicAddressFamily;
      const AOptions: TQuicUdpSocketOptions): IQuicDatagramSocket;
    // a socket on ALocal with only DualStack set as given
    function OpenAt(const ALocal: TQuicAddress; ADualStack: Boolean): IQuicDatagramSocket;
    function ReceiveInfo(const ASocket: IQuicDatagramSocket; AWaitUs: Int64; out AData: TBytes;
      out ARemote: TQuicAddress; out AInfo: TQuicDatagramInfo): Boolean;
    // ---- per-system hooks ----
    /// <summary>Whether this system sets don't-fragment for both address families on a
    /// dual-stack socket.</summary>
    function SetsDontFragmentOnADualStackSocket: Boolean; virtual; abstract;
  published
    procedure TestAnIPv4DatagramGoesBothWays;
    procedure TestAnIPv6DatagramGoesBothWays;
    procedure TestAnEmptyDatagramIsReceived;
    procedure TestNothingToReceiveIsFalse;
    procedure TestAWaitEndsWhenTheTimeElapses;
    procedure TestADatagramEndsTheWait;
    procedure TestAWakeBeforeTheWaitEndsIt;
    procedure TestEveryWakeIsDrainedAtOnce;
    procedure TestAWakeFromAnotherThreadEndsTheWait;
    procedure TestAnIdleSocketIsWritable;
    procedure TestABindFailureRaisesAndLeavesThePortUsable;
    procedure TestAnAddressWithNoFamilyIsRefused;
    procedure TestABadSpanIsRefused;
    procedure TestASendToAClosedPortIsNotAFault;
    procedure TestIPv4SetsDontFragmentOrSaysSo;
    procedure TestIPv6SetsDontFragmentOrSaysSo;
    procedure TestAnIPv4CodepointIsReadBack;
    procedure TestAnIPv6CodepointIsReadBack;
    procedure TestADualStackSocketReadsAnIPv4Codepoint;
    procedure TestADualStackSocketMarksToAMappedPeer;
    procedure TestTheEcnCapabilityMatchesThePlatform;
    procedure TestADualStackHandleReadsAnIPv4Codepoint;
    procedure TestADualStackHandleMarksToAMappedPeer;
    procedure TestADualStackOpenHasTheCapability;
    procedure TestTheSystemQuestionDecidesWhetherDualStackIsTaken;
    procedure TestADefaultIPv6SocketTakesIPv4OnlyWhereTheSystemCarriesIt;
    procedure TestADualStackOpenClaimsMayFragmentPerFamilyAsTheOptionsReadBack;
    procedure TestAnOpenWithoutDualStackClaimsNone;
    procedure TestAnOpenWithoutDualStackTakesNoIPv4;
    procedure TestATooSmallControlBufferLeavesTheCodepointUnread;
    procedure TestARefusedCodepointDoesNotStopTheNextOnesBeingMarked;
    procedure TestAnIPv4MappedAddressIsRecognised;
    procedure TestAModestBufferRequestIsGranted;
    procedure TestAHugeBufferRequestIsNotAnError;
    procedure TestANegativeBufferSizeIsRefused;
    procedure TestOneBufferSizeAloneLeavesTheOtherAsItIs;
    procedure TestSegmentsArriveAsDatagrams;
    procedure TestARunToPortZeroKeepsSegmentation;
    procedure TestACeRunKeepsSegmentation;
    procedure TestSegmentationOffLeavesOneDatagramPerSend;
    procedure TestADualStackRequestOnASpecificIPv6AddressClaimsNone;
    procedure TestMappedIPv4PeersAreNamedAsAnIPv6SocketNamesThem;
    procedure TestBadSegmentsAreRefused;
    procedure TestCoalescedReceiveSplitsIntoDatagrams;
    procedure TestReceiveCoalescingOff;
    procedure TestTheOptionsReadBackAsOpened;
    procedure TestTheOptionsOfASocketOfAnotherKindAreTheDefaults;
    procedure TestASocketThatJoinsReceivesRefusesTryReceive;
    procedure TestSeveralDatagramsComeInOneRead;
    procedure TestABatchedReadTakesNoMoreMessagesThanItsRoom;
    procedure TestABatchedReadTakesEachIPv4Codepoint;
    procedure TestABatchedReadTakesEachIPv6Codepoint;
    procedure TestABatchedReadOfADualStackSocketTakesIPv4;
    procedure TestABadBatchedReadIsRefused;
  end;

{$IFDEF QUICLIB_MSWINDOWS}

  /// <summary>Windows instantiation. Registered only on QUICLIB_MSWINDOWS.</summary>
  TTestWindowsQuicUdpSocket = class(TQuicUdpSocketTestBase)
  protected
    function SetsDontFragmentOnADualStackSocket: Boolean; override;
  published
    procedure TestWindowsSocketsIgnoreAPathMtuTheSystemLearned;
    procedure TestAnUnreachableReportDoesNotFailAReceive;
  end;

{$ELSE}

  /// <summary>POSIX instantiation. Registered only where QUICLIB_MSWINDOWS is not
  /// defined.</summary>
  TTestPosixQuicUdpSocket = class(TQuicUdpSocketTestBase)
  protected
    function SetsDontFragmentOnADualStackSocket: Boolean; override;
  published
    procedure TestARefusedRunGoesOneByOne;
    procedure TestAnUnreachableReportDoesNotFailAReceive;
  end;

{$ENDIF QUICLIB_MSWINDOWS}

  /// <summary>The event loop over memory sockets and over UDP.</summary>
  TTestQuicEventLoop = class(TQuicNetTestCaseBase)
  strict private
    function NewSetup: TSupportQuicEndpointSetup;
    function ClientDriver(ASetup: TSupportQuicEndpointSetup): IQuicEndpointDriver;
    function ServerDriver(ASetup: TSupportQuicEndpointSetup): IQuicEndpointDriver;
    // a stream echoed between two loops over UDP; with ASecondSocket, the server's set holds two
    // sockets and the client talks to the second; with AClientMoves, the client's set holds two
    // and the connection moves to the second one halfway
    procedure CheckEcho(AFamily: TQuicAddressFamily; ASecondSocket: Boolean = False;
      AClientMoves: Boolean = False);
  published
    procedure TestAHeldDatagramGoesWhenTheSocketIsWritable;
    procedure TestAPassTakesAtMostABatch;
    procedure TestAPassSendsAtMostTwoBatchesAndComesBackAtOnce;
    procedure TestAPassWaitsNoLongerThanAsked;
    procedure TestAWakeEndsAPass;
    procedure TestTheServerRoleIsThereOnlyOverAServer;
    procedure TestNilArgumentsAreRefused;
    procedure TestTheLoopHandlesTheTimersOfAConnection;
    procedure TestAPassIsPollInputThenHandleTimeouts;
    procedure TestRunOnceIsAPass;
    procedure TestAStreamEchoesOverIPv4;
    procedure TestAStreamEchoesOverIPv6;
    procedure TestAStreamGoesOnWhenTheClientMovesToAnotherSocket;
    procedure TestAServerAnswersFromTheSocketADatagramCameTo;
    procedure TestASingleSocketSendsRepliesFromAnyLocalItReports;
    procedure TestTheLoopSendsTheTransmitCodepoint;
    procedure TestAHeldDatagramKeepsItsCodepoint;
    procedure TestTheLoopHandsOverTheReceivedCodepoint;
    procedure TestAMemorySocketCarriesACodepointOnlyBetweenCapableSockets;
  end;

  /// <summary>The datagrams the event loop sends over a socket that segments.</summary>
  TTestQuicEventLoopSegments = class(TQuicNetTestCaseBase)
  strict private
  var
    FSocket: IQuicDatagramSocket;
    FDriver: IQuicEndpointDriver;
    FLoop: TQuicEventLoop;
    FSizes: TArray<Int32>;
    FRemotes: TArray<TQuicAddress>;
    FLocals: TArray<TQuicAddress>;
    FEcns: TArray<TQuicEcn>;
    // one more datagram of ASize bytes, to port 4433 and marked ECT(0)
    procedure Queue(ASize: Int32; ACount: Int32 = 1);
    // APlain: the loop gets the socket as an IQuicDatagramSocket only
    procedure Start(ALimit: Int32; APlain: Boolean = False);
    // the sends took the datagrams queued, each once, in order, with its bytes, remote and
    // codepoint, from the AFirst-th datagram the socket recorded
    procedure CheckSent(AFirst: Int32 = 0);
    // the datagrams of each send call
    procedure CheckCalls(const AExpected: array of Int32);
    function Memory: TSupportQuicMemorySocket;
  protected
    procedure TearDown; override;
  published
    procedure TestEqualDatagramsGoInOneSend;
    procedure TestAShorterDatagramEndsTheBatch;
    procedure TestADatagramThatCannotJoinGoesNext;
    procedure TestAHeldBatchGoesWhenTheSocketIsWritable;
    procedure TestADrainDoesNotSpinOnADatagramWaiting;
    procedure TestACarriedDatagramGoesAfterTheBatchHeld;
    procedure TestALimitOfOneSendsEachDatagramAlone;
    procedure TestAHeldBatchGoesOneByOneOnceTheSocketStopsSegmenting;
    procedure TestASendBatchCountsDatagrams;
    procedure TestABatchStaysWithinTheSegmentedBytes;
    procedure TestABatchFillsTheSegmentedBytes;
    procedure TestASocketWithoutSegmentsGetsEachDatagramAlone;
    procedure TestTheMemorySocketChecksASegmentedSend;
  end;

  /// <summary>The event loop over a set of two sockets.</summary>
  TTestQuicEventLoopSockets = class(TQuicNetTestCaseBase)
  strict private
  var
    FFirst, FSecond: IQuicDatagramSocket;
    FSet: IQuicDatagramSocketSet;
    FDriver: IQuicEndpointDriver;
    FLoop: TQuicEventLoop;
    FSizes: TArray<Int32>;
    FRemotes: TArray<TQuicAddress>;
    FLocals: TArray<TQuicAddress>;
    FEcns: TArray<TQuicEcn>;
    // ACount more datagrams of 1000 bytes to send from ALocal
    procedure Queue(const ALocal: TQuicAddress; ACount: Int32 = 1);
    procedure Start(AFirstLimit: Int32 = 1; ASecondLimit: Int32 = 1);
    // ASocket sent the queued datagrams named, in that order, and no other
    procedure CheckSent(ASocket: TSupportQuicMemorySocket; const AIndexes: array of Int32);
    procedure CheckCalls(ASocket: TSupportQuicMemorySocket; const AExpected: array of Int32);
    function First: TSupportQuicMemorySocket;
    function Second: TSupportQuicMemorySocket;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestADatagramGoesThroughTheSocketOfItsLocal;
    procedure TestADatagramFromAnUnknownLocalIsDropped;
    procedure TestAHeldBatchWhoseSocketIsRemovedIsDropped;
    procedure TestEachSocketSegmentsAsItCan;
    procedure TestAHeldDatagramWaitsForRoomOnItsSocket;
    procedure TestAPassReadsEverySocketInTurn;
  end;

  /// <summary>The datagrams the event loop takes from a socket that reads in batches.</summary>
  TTestQuicEventLoopBatches = class(TQuicNetTestCaseBase)
  strict private
  var
    FSocket: IQuicDatagramSocket;
    FDriver: IQuicEndpointDriver;
    FLoop: TQuicEventLoop;
    // ACount runs of ALength bytes in datagrams of ASegmentSize bytes
    procedure Script(ALength, ASegmentSize: Int32; ACount: Int32 = 1);
    // the datagrams handed over are those of the runs of a Script, in order
    procedure CheckHandedOver(const ARunLengths, ASegmentSizes: array of Int32);
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestARunIsHandedOverAsItsDatagrams;
    procedure TestARunOfOneDatagramAndAnEmptyOne;
    procedure TestARunThatPassesTheBatchIsHandedOverWhole;
    procedure TestAPassAsksForNoMoreRunsThanItsBatchHasLeft;
    procedure TestASocketThatReadsOneAtATimeIsReadByTryReceive;
    procedure TestABatchedReadOfNoRunsEndsThePass;
    procedure TestARunThatIsNotInTheBufferIsRefused;
    procedure TestAFloodOnOneSocketDoesNotHoldBackAnother;
    procedure TestADrainReadsABatchedSocketInBatches;
  end;

  /// <summary>The socket sets: over one socket of any kind, and over UDP sockets.</summary>
  TTestQuicSocketSets = class(TQuicNetTestCaseBase)
  strict private
    function OpenUdp: IQuicDatagramSocket;
    // one datagram of one byte from AFrom to ATo
    procedure Send(const AFrom, ATo: IQuicDatagramSocket);
    procedure Take(const ASocket: IQuicDatagramSocket);
    procedure CheckReadable(const AExpected: array of Boolean;
      const AReadable: TArray<Boolean>; const AMessage: string);
  published
    procedure TestTheSingleSetHoldsItsSocket;
    procedure TestTheSingleSetTakesNoOtherSocket;
    procedure TestTheSingleSetWaitsAndWakesWithItsSocket;
    procedure TestTheUdpSetRefusesWhatItCannotHold;
    procedure TestTheUdpSetHoldsAtMostMaxSockets;
    procedure TestRemovingASocketClosesItAndKeepsTheRest;
    procedure TestAWaitListsTheSocketsWithDatagrams;
    procedure TestAWakeEndsTheWaitOfTheUdpSet;
    procedure TestAWaitAsksRoomOfOneSocket;
    procedure TestASetNamesTheSocketsThatReadInBatches;
  end;

implementation


type
  /// <summary>An endpoint driver that has nothing but datagrams to send, with the codepoints it
  /// is told, and that notes the codepoint of the last one handed to it.</summary>
  TScriptedDriver = class(TInterfacedObject, IQuicEndpointDriver)
  strict private
  var
    FEcns: TArray<TQuicEcn>;
    FNext, FReceived: Int32;
    FReceivedEcn: TQuicEcn;
  public
    constructor Create(const AEcns: TArray<TQuicEcn>);
    procedure HandleDatagram(ANow: TQuicInstant; const AInfo: TQuicDatagramInfo;
      const AData: TBytes; AOffset, ALength: Int32);
    procedure HandleTimeout(ANow: TQuicInstant);
    function PollTransmit(ANow: TQuicInstant; const ABuffer: TBytes;
      ABufferOffset, ACapacity: Int32; out ATransmit: TQuicTransmit): Boolean;
    function NextTimeout(out ADeadline: TQuicInstant): Boolean;
    function TryNextConnectionEvent(out AHandle: TQuicConnectionHandle;
      out AEvent: TQuicConnectionEvent): Boolean;
    function Connect(ANow: TQuicInstant; const AConfig: IQuicClientConfig;
      const ALocal, ARemote: TQuicAddress; const AServerName: string;
      out AHandle: TQuicConnectionHandle): IQuicConnection;
    function TryGetConnection(AHandle: TQuicConnectionHandle;
      out AConnection: IQuicConnection): Boolean;
    property Received: Int32 read FReceived;
    property ReceivedEcn: TQuicEcn read FReceivedEcn;
  end;

const
  WaitUs = 5000000;
  ShortWaitUs = 50000;
  EchoSize = 262144;
  EchoDeadlineUs = 60000000;
  MicrosPerMilli = 1000;

{ TQuicNetTestCaseBase }

function TQuicNetTestCaseBase.CanUseIPv6: Boolean;
var
  LWhy: string;
begin
  LWhy := TSupportQuicLoopback.WhyNoIPv6;
  Result := LWhy = '';
  if not Result then
    NotRun('no IPv6 loopback address: ' + LWhy);
end;

{ TQuicUdpSocketTestBase }

function TQuicUdpSocketTestBase.Open(AFamily: TQuicAddressFamily): IQuicDatagramSocket;
begin
  Result := TQuicUdpSocket.Open(TSupportQuicLoopback.Address(AFamily, 0));
end;

function TQuicUdpSocketTestBase.WithoutSegmentation: IQuicDatagramSocket;
var
  LOptions: TQuicUdpSocketOptions;
begin
  LOptions := TQuicUdpSocketOptions.Default;
  LOptions.Segmentation := False;
  Result := OpenWith(TQuicAddressFamily.IPv4, LOptions);
end;

function TQuicUdpSocketTestBase.WithoutCoalescing: IQuicDatagramSocket;
var
  LOptions: TQuicUdpSocketOptions;
begin
  LOptions := TQuicUdpSocketOptions.Default;
  LOptions.ReceiveCoalescing := False;
  Result := OpenWith(TQuicAddressFamily.IPv4, LOptions);
end;

function TQuicUdpSocketTestBase.OpenWith(AFamily: TQuicAddressFamily;
  const AOptions: TQuicUdpSocketOptions): IQuicDatagramSocket;
begin
  Result := TQuicUdpSocket.Open(TSupportQuicLoopback.Address(AFamily, 0), AOptions);
end;

function TQuicUdpSocketTestBase.OpenAt(const ALocal: TQuicAddress;
  ADualStack: Boolean): IQuicDatagramSocket;
var
  LOptions: TQuicUdpSocketOptions;
begin
  LOptions := TQuicUdpSocketOptions.Default;
  LOptions.DualStack := ADualStack;
  Result := TQuicUdpSocket.Open(ALocal, LOptions);
end;

function TQuicUdpSocketTestBase.Receive(const ASocket: IQuicDatagramSocket; out AData: TBytes;
  out ARemote: TQuicAddress): Boolean;
var
  LInfo: TQuicDatagramInfo;
begin
  Result := ReceiveInfo(ASocket, WaitUs, AData, ARemote, LInfo);
end;

function TQuicUdpSocketTestBase.ReceiveInfo(const ASocket: IQuicDatagramSocket; AWaitUs: Int64;
  out AData: TBytes; out ARemote: TQuicAddress; out AInfo: TQuicDatagramInfo): Boolean;
var
  LBuffer: TBytes;
  LLength: Int32;
  LEndsAt: Int64;
begin
  AData := nil;
  LBuffer := nil;
  SetLength(LBuffer, 2048);
  LEndsAt := TQuicSystemTime.MonotonicMicros + AWaitUs;
  repeat
    if ASocket.TryReceive(LBuffer, LLength, ARemote, AInfo) then
    begin
      AData := System.Copy(LBuffer, 0, LLength);
      CheckSameAddress(ARemote, AInfo.Remote, 'the datagram info repeats the source');
      CheckSameAddress(ASocket.LocalAddress, AInfo.Local, 'the datagram info names the socket');
      Exit(True);
    end;
    ASocket.Wait(ShortWaitUs, False);
  until TQuicSystemTime.MonotonicMicros > LEndsAt;
  Result := False;
end;

procedure TQuicUdpSocketTestBase.CheckSameAddress(const AExpected, AActual: TQuicAddress;
  const AName: string);
begin
  CheckEquals(Ord(AExpected.Family), Ord(AActual.Family), AName + ': family');
  CheckEquals(AExpected.Port, AActual.Port, AName + ': port');
  CheckEquals(AExpected.ScopeId, AActual.ScopeId, AName + ': scope');
  CheckTrue(CompareMem(@AExpected.Octets[0], @AActual.Octets[0], 16), AName + ': octets');
end;

procedure TQuicUdpSocketTestBase.CheckDatagramGoesBothWays(AFamily: TQuicAddressFamily);
var
  LFirst, LSecond: IQuicDatagramSocket;
  LData, LReceived: TBytes;
  LRemote: TQuicAddress;
begin
  LFirst := Open(AFamily);
  LSecond := Open(AFamily);
  CheckTrue(LFirst.LocalAddress.Port <> 0, 'a port was chosen');
  CheckTrue(LFirst.LocalAddress.Port <> LSecond.LocalAddress.Port, 'the ports differ');
  LData := TBytes.Create(1, 2, 3, 4, 5, 6, 7, 8, 9);
  CheckEquals(Ord(TQuicDatagramSendStatus.Sent),
    Ord(LFirst.TrySend(LData, 2, 5, LSecond.LocalAddress, TQuicEcn.NotEct)), 'sent');
  CheckTrue(Receive(LSecond, LReceived, LRemote), 'received');
  CheckEqualBytes('the span arrives', System.Copy(LData, 2, 5), LReceived);
  CheckSameAddress(LFirst.LocalAddress, LRemote, 'the source is the sender');
  CheckEquals(Ord(TQuicDatagramSendStatus.Sent),
    Ord(LSecond.TrySend(LData, 0, System.Length(LData), LRemote, TQuicEcn.NotEct)), 'sent back');
  CheckTrue(Receive(LFirst, LReceived, LRemote), 'received back');
  CheckEqualBytes('the answer arrives', LData, LReceived);
  CheckSameAddress(LSecond.LocalAddress, LRemote, 'the answer is from the second socket');
end;

procedure TQuicUdpSocketTestBase.TestAnIPv4DatagramGoesBothWays;
begin
  CheckDatagramGoesBothWays(TQuicAddressFamily.IPv4);
end;

procedure TQuicUdpSocketTestBase.TestAnIPv6DatagramGoesBothWays;
begin
  if CanUseIPv6 then
    CheckDatagramGoesBothWays(TQuicAddressFamily.IPv6);
end;

procedure TQuicUdpSocketTestBase.TestAnEmptyDatagramIsReceived;
var
  LFirst, LSecond: IQuicDatagramSocket;
  LReceived: TBytes;
  LRemote: TQuicAddress;
begin
  LFirst := Open(TQuicAddressFamily.IPv4);
  LSecond := Open(TQuicAddressFamily.IPv4);
  CheckEquals(Ord(TQuicDatagramSendStatus.Sent),
    Ord(LFirst.TrySend(nil, 0, 0, LSecond.LocalAddress, TQuicEcn.NotEct)), 'sent');
  CheckTrue(Receive(LSecond, LReceived, LRemote), 'received');
  CheckEquals(0, System.Length(LReceived), 'empty');
end;

procedure TQuicUdpSocketTestBase.TestNothingToReceiveIsFalse;
var
  LSocket: IQuicDatagramSocket;
  LBuffer: TBytes;
  LLength: Int32;
  LRemote: TQuicAddress;
  LInfo: TQuicDatagramInfo;
begin
  LSocket := Open(TQuicAddressFamily.IPv4);
  LBuffer := nil;
  SetLength(LBuffer, 2048);
  CheckFalse(LSocket.TryReceive(LBuffer, LLength, LRemote, LInfo), 'nothing waits');
end;

procedure TQuicUdpSocketTestBase.TestAWaitEndsWhenTheTimeElapses;
var
  LSocket: IQuicDatagramSocket;
  LStart, LElapsed: Int64;
begin
  LSocket := Open(TQuicAddressFamily.IPv4);
  LStart := TQuicSystemTime.MonotonicMicros;
  CheckFalse(LSocket.Wait(200000, False), 'nothing happens');
  LElapsed := TQuicSystemTime.MonotonicMicros - LStart;
  // the timer of a system may run a tick short
  CheckTrue(LElapsed >= 150000, 'the wait lasted the time asked for');
  CheckTrue(LElapsed < WaitUs, 'the wait ended');
end;

procedure TQuicUdpSocketTestBase.TestADatagramEndsTheWait;
var
  LFirst, LSecond: IQuicDatagramSocket;
  LData: TBytes;
begin
  LFirst := Open(TQuicAddressFamily.IPv4);
  LSecond := Open(TQuicAddressFamily.IPv4);
  LData := TBytes.Create(1);
  LFirst.TrySend(LData, 0, 1, LSecond.LocalAddress, TQuicEcn.NotEct);
  CheckTrue(LSecond.Wait(WaitUs, False), 'the datagram is seen');
end;

procedure TQuicUdpSocketTestBase.TestAWakeBeforeTheWaitEndsIt;
var
  LSocket: IQuicDatagramSocket;
begin
  LSocket := Open(TQuicAddressFamily.IPv4);
  LSocket.Wake;
  CheckTrue(LSocket.Wait(WaitUs, False), 'the wake is kept for the wait');
  CheckFalse(LSocket.Wait(ShortWaitUs, False), 'and taken by it');
end;

procedure TQuicUdpSocketTestBase.TestEveryWakeIsDrainedAtOnce;
const
  Wakes = 100;
  MostLate = Wakes * 4 div 5;
var
  LSocket: IQuicDatagramSocket;
  LI, LLate: Int32;
  LEndsAt: Int64;
  LQuiet, LTooMany: Boolean;
begin
  LSocket := Open(TQuicAddressFamily.IPv4);
  for LI := 1 to Wakes do
    LSocket.Wake;
  CheckTrue(LSocket.Wait(WaitUs, False), 'woken');
  // a wake that the host delivers after that Wait wakes the next one, and each Wait takes all
  // that arrived. A drain that took one wake per call is woken Wakes - 1 more times; one that
  // takes all is woken once per late batch, and under load the host delivers up to about two
  // thirds of the self-sent wakes one or a few at a time. MostLate lies between the two, so a
  // drain of two or three per call is not told from one that takes all
  LLate := 0;
  LQuiet := False;
  LTooMany := False;
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  while not (LQuiet or LTooMany) and (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    if LSocket.Wait(ShortWaitUs, False) then
    begin
      Inc(LLate);
      LTooMany := LLate >= MostLate;
    end
    else
      LQuiet := True;
  CheckTrue(LQuiet or LTooMany, 'the wakes came to an end');
  CheckFalse(LTooMany, 'each Wait took every wake that had arrived: ' + IntToStr(LLate));
end;

procedure TQuicUdpSocketTestBase.TestAWakeFromAnotherThreadEndsTheWait;
var
  LSocket: IQuicDatagramSocket;
  LThread: TSupportQuicWakeThread;
  LWoken: Boolean;
begin
  if not CanUseIPv6 then
    Exit;
  // the wake socket is IPv4 whatever the family of this one
  LSocket := Open(TQuicAddressFamily.IPv6);
  LThread := TSupportQuicWakeThread.Create(LSocket, 100);
  try
    // the wait is bounded by the suite timeout: a wake that came ended it, whatever the time
    LWoken := LSocket.Wait(Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli, False);
  finally
    LThread.WaitFor;
    LThread.Free;
  end;
  CheckTrue(LWoken, 'woken');
end;

procedure TQuicUdpSocketTestBase.TestAnIdleSocketIsWritable;
var
  LSocket: IQuicDatagramSocket;
begin
  LSocket := Open(TQuicAddressFamily.IPv4);
  CheckTrue(LSocket.Wait(WaitUs, True), 'there is room to send');
  CheckFalse(LSocket.Wait(ShortWaitUs, False), 'and nothing to read');
end;

procedure TQuicUdpSocketTestBase.TestABindFailureRaisesAndLeavesThePortUsable;
var
  LFirst: IQuicDatagramSocket;
  LAddress: TQuicAddress;
  LRaised: Boolean;
begin
  LFirst := Open(TQuicAddressFamily.IPv4);
  LAddress := LFirst.LocalAddress;
  LRaised := False;
  try
    TQuicUdpSocket.Open(LAddress);
  except
    on E: EQuicNetException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'a bound port is refused');
  CheckTrue(LFirst.Wait(WaitUs, True), 'the first socket still works');
  LFirst.Close;
  LFirst := nil;
  LFirst := TQuicUdpSocket.Open(LAddress);
  CheckEquals(LAddress.Port, LFirst.LocalAddress.Port, 'the port is free again');
end;

procedure TQuicUdpSocketTestBase.TestAnAddressWithNoFamilyIsRefused;
var
  LNoAddress: TQuicAddress;
  LRaised: Boolean;
begin
  LNoAddress := Default(TQuicAddress);
  LRaised := False;
  try
    TQuicUdpSocket.Open(LNoAddress);
  except
    on E: EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'refused');
end;

procedure TQuicUdpSocketTestBase.TestABadSpanIsRefused;
var
  LSocket: IQuicDatagramSocket;
  LData: TBytes;
  LRaised: Boolean;
begin
  LSocket := Open(TQuicAddressFamily.IPv4);
  LData := TBytes.Create(1, 2, 3);
  LRaised := False;
  try
    LSocket.TrySend(LData, 2, 2, LSocket.LocalAddress, TQuicEcn.NotEct);
  except
    on E: EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'a span past the end is refused');
end;

procedure TQuicUdpSocketTestBase.TestASendToAClosedPortIsNotAFault;
var
  LSocket, LPeer: IQuicDatagramSocket;
  LClosed: IQuicDatagramSocket;
  LDead: TQuicAddress;
  LData, LReceived: TBytes;
  LRemote: TQuicAddress;
begin
  LSocket := Open(TQuicAddressFamily.IPv4);
  LPeer := Open(TQuicAddressFamily.IPv4);
  LClosed := Open(TQuicAddressFamily.IPv4);
  LDead := LClosed.LocalAddress;
  LClosed.Close;
  LClosed := nil;
  LData := TBytes.Create(7, 7);
  LSocket.TrySend(LData, 0, 2, LDead, TQuicEcn.NotEct);
  // time for an ICMP answer to come back
  LSocket.Wait(100000, False);
  LPeer.TrySend(LData, 0, 2, LSocket.LocalAddress, TQuicEcn.NotEct);
  CheckTrue(Receive(LSocket, LReceived, LRemote), 'the next datagram arrives');
  CheckEqualBytes('as sent', LData, LReceived);
end;

procedure TQuicUdpSocketTestBase.CheckDontFragment(AFamily: TQuicAddressFamily);
var
  LSocket: IQuicDatagramSocket;
  LUdp: TQuicUdpSocket;
  LMay, LSet: Boolean;
begin
  LSocket := TQuicUdpSocket.Open(TSupportQuicLoopback.Address(AFamily, 0));
  LUdp := LSocket as TQuicUdpSocket;
  if AFamily = TQuicAddressFamily.IPv4 then
    LMay := TQuicDatagramSocketCapability.MayFragmentIpv4 in LSocket.Capabilities
  else
    LMay := TQuicDatagramSocketCapability.MayFragmentIpv6 in LSocket.Capabilities;
  LSet := TQuicUdpOs.IsDontFragment(LUdp.Handle, AFamily);
  CheckEquals(not LMay, LSet, 'the option reads back as the capability says');
  CheckFalse((AFamily = TQuicAddressFamily.IPv4) and
    (TQuicDatagramSocketCapability.MayFragmentIpv6 in LSocket.Capabilities), 'IPv4 claims no IPv6');
  CheckFalse((AFamily = TQuicAddressFamily.IPv6) and
    (TQuicDatagramSocketCapability.MayFragmentIpv4 in LSocket.Capabilities), 'IPv6 claims no IPv4');
  if not TQuicUdpOs.HasDontFragment(AFamily) then
    NotRun('the system has no don''t-fragment option for this address family')
  else if TSupportQuicQemuUser.IsActive and (AFamily = TQuicAddressFamily.IPv6) then
    NotRun(TSupportQuicQemuUser.NoIPv6DontFragmentReason)
  else
    CheckFalse(LMay, 'the system has the option');
end;

procedure TQuicUdpSocketTestBase.TestIPv4SetsDontFragmentOrSaysSo;
begin
  CheckDontFragment(TQuicAddressFamily.IPv4);
end;

procedure TQuicUdpSocketTestBase.TestIPv6SetsDontFragmentOrSaysSo;
begin
  if CanUseIPv6 then
    CheckDontFragment(TQuicAddressFamily.IPv6);
end;

function TQuicUdpSocketTestBase.OpenAnyIPv6: IQuicDatagramSocket;
var
  LAny: TQuicAddress;
begin
  LAny := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv6, 0);
  // :: in place of ::1
  LAny.Octets[15] := 0;
  Result := OpenAt(LAny, True);
end;

procedure TQuicUdpSocketTestBase.CheckCodepoints(AFamily: TQuicAddressFamily);
var
  LFirst, LSecond: IQuicDatagramSocket;
  LEcn: Boolean;
  LData, LGot: TBytes;
  LCodepoint, LExpected: TQuicEcn;
  LRemote: TQuicAddress;
  LInfo: TQuicDatagramInfo;
  LDirection: Int32;
begin
  LFirst := Open(AFamily);
  LSecond := Open(AFamily);
  LEcn := (TQuicDatagramSocketCapability.Ecn in LFirst.Capabilities) and
    (TQuicDatagramSocketCapability.Ecn in LSecond.Capabilities);
  LData := TSupportQuicNetStreams.Pattern(40, 3);
  for LDirection := 0 to 1 do
    for LCodepoint := Low(TQuicEcn) to High(TQuicEcn) do
    begin
      if (LCodepoint = TQuicEcn.Ce) and not TQuicUdpOs.CanSendCe then
        Continue;
      if LDirection = 0 then
        CheckEquals(Ord(TQuicDatagramSendStatus.Sent), Ord(LFirst.TrySend(LData, 0,
          System.Length(LData), LSecond.LocalAddress, LCodepoint)), 'sent')
      else
        CheckEquals(Ord(TQuicDatagramSendStatus.Sent), Ord(LSecond.TrySend(LData, 0,
          System.Length(LData), LFirst.LocalAddress, LCodepoint)), 'sent back');
      if LDirection = 0 then
        CheckTrue(ReceiveInfo(LSecond, WaitUs, LGot, LRemote, LInfo), 'arrives')
      else
        CheckTrue(ReceiveInfo(LFirst, WaitUs, LGot, LRemote, LInfo), 'arrives back');
      CheckEqualBytes('as sent', LData, LGot);
      LExpected := TQuicEcn.NotEct;
      if LEcn then
        LExpected := LCodepoint;
      CheckEquals(Ord(LExpected), Ord(LInfo.Ecn), Format('codepoint %d, direction %d',
        [Ord(LCodepoint), LDirection]));
    end;
  // the sockets sent and read the codepoints as a self-test of the system: where they cannot,
  // the datagrams above went unmarked and arrived unmarked, and the run says so
  if not LEcn then
    NotRun('the socket has no Ecn capability on this system; its datagrams stay unmarked');
end;

procedure TQuicUdpSocketTestBase.TestAnIPv4CodepointIsReadBack;
begin
  CheckCodepoints(TQuicAddressFamily.IPv4);
end;

procedure TQuicUdpSocketTestBase.TestAnIPv6CodepointIsReadBack;
begin
  if CanUseIPv6 then
    CheckCodepoints(TQuicAddressFamily.IPv6);
end;

function TQuicUdpSocketTestBase.SendMarkedFromIPv4(const AData: TBytes; APort: UInt16): Int32;
var
  LHandle: TQuicUdpHandle;
  LAddress, LControl: TBytes;
begin
  Result := TQuicUdpOs.Open(TQuicAddressFamily.IPv4, LHandle);
  if Result <> 0 then
    Exit;
  try
    LAddress := nil;
    SetLength(LAddress, TQuicSocketAddress.BufferSize);
    LControl := nil;
    SetLength(LControl, 128);
    Result := TQuicUdpOs.SendMarked(LHandle, AData, 0, System.Length(AData), LAddress,
      TQuicSocketAddress.Encode(TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, APort),
      LAddress), Ord(TQuicEcn.Ect0), True, LControl);
  finally
    TQuicUdpOs.Close(LHandle);
  end;
end;

procedure TQuicUdpSocketTestBase.TestADualStackOpenHasTheCapability;
var
  LDual, LPlain: IQuicDatagramSocket;
  LData, LGot: TBytes;
  LRemote: TQuicAddress;
  LInfo: TQuicDatagramInfo;
begin
  if not CanUseIPv6 then
    Exit;
  if not SystemAllowsDualStack then
  begin
    NotRun('the system keeps an IPv6 socket IPv6-only');
    Exit;
  end;
  LDual := OpenAnyIPv6;
  CheckTrue(TQuicDatagramSocketCapability.DualStack in LDual.Capabilities,
    'the capability, as the system took the option');
  LPlain := Open(TQuicAddressFamily.IPv4);
  LData := TSupportQuicNetStreams.Pattern(20, 5);
  CheckTrue(LPlain.TrySend(LData, 0, System.Length(LData),
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, LDual.LocalAddress.Port),
    TQuicEcn.NotEct) = TQuicDatagramSendStatus.Sent, 'sent');
  CheckTrue(ReceiveInfo(LDual, WaitUs, LGot, LRemote, LInfo), 'the IPv4 datagram arrives');
  CheckEqualBytes('as sent', LData, LGot);
  CheckTrue(LRemote.IsIpv4Mapped, 'from a mapped address');
  CheckEquals(LPlain.LocalAddress.Port, LRemote.Port, 'the sender''s port');
end;

procedure TQuicUdpSocketTestBase.TestTheSystemQuestionDecidesWhetherDualStackIsTaken;
var
  LAny: TQuicAddress;
  LSocket: IQuicDatagramSocket;
begin
  if not CanUseIPv6 then
    Exit;
  // the system's answer, the option and the socket's capability say the same
  CheckEquals(TQuicUdpOs.CarriesIpv4OnIpv6, SystemAllowsDualStack,
    'the option is taken exactly where the system carries IPv4 on an IPv6 socket');
  LAny := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv6, 0);
  // :: in place of ::1
  LAny.Octets[15] := 0;
  LSocket := OpenAt(LAny, True);
  CheckEquals(TQuicUdpOs.CarriesIpv4OnIpv6,
    TQuicDatagramSocketCapability.DualStack in LSocket.Capabilities,
    'the capability is claimed exactly where the system carries IPv4 on an IPv6 socket');
end;

procedure TQuicUdpSocketTestBase.TestADefaultIPv6SocketTakesIPv4OnlyWhereTheSystemCarriesIt;
var
  LProbe, LHandle: TQuicUdpHandle;
  LPort: UInt16;
  LIpv4, LIpv6: IQuicDatagramSocket;
  LData, LSentinel, LGot: TBytes;
  LTos: Int32;
  LHasTos, LArrived, LSentinelSeen: Boolean;
begin
  if not CanUseIPv6 then
    Exit;
  // a system the unit has no option number for refuses even the option that makes the socket
  // IPv6-only
  CheckEquals(0, TQuicUdpOs.Open(TQuicAddressFamily.IPv6, LProbe), 'opened');
  try
    if TQuicUdpOs.SetDualStack(LProbe, False) <> 0 then
    begin
      NotRun('the unit has no IPv6 option number for this system');
      Exit;
    end;
  finally
    TQuicUdpOs.Close(LProbe);
  end;
  if not OpenRawIPv6(LHandle, LPort, False) then
  begin
    NotRun('no IPv6 socket could be opened');
    Exit;
  end;
  try
    LIpv4 := Open(TQuicAddressFamily.IPv4);
    LIpv6 := Open(TQuicAddressFamily.IPv6);
    // the IPv4 datagram first, then one that always arrives: the IPv4 one is queued before it
    // when the socket takes IPv4
    LData := TSupportQuicNetStreams.Pattern(20, 8);
    LSentinel := TSupportQuicNetStreams.Pattern(21, 9);
    CheckTrue(LIpv4.TrySend(LData, 0, System.Length(LData),
      TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, LPort), TQuicEcn.NotEct) =
      TQuicDatagramSendStatus.Sent, 'the IPv4 datagram is sent');
    CheckTrue(LIpv6.TrySend(LSentinel, 0, System.Length(LSentinel),
      TSupportQuicLoopback.Address(TQuicAddressFamily.IPv6, LPort), TQuicEcn.NotEct) =
      TQuicDatagramSendStatus.Sent, 'the IPv6 datagram is sent');
    LArrived := False;
    LSentinelSeen := False;
    while (not LSentinelSeen) and
      ReceiveRaw(LHandle, WaitUs, 128, LGot, LTos, LHasTos) do
    begin
      if System.Length(LGot) = System.Length(LData) then
        LArrived := True
      else
        LSentinelSeen := True;
    end;
    CheckTrue(LSentinelSeen, 'the IPv6 datagram arrives');
    // a socket at the system default may be IPv6-only where the option can be cleared; where
    // it takes IPv4 the system carries it
    if LArrived then
      CheckTrue(TQuicUdpOs.CarriesIpv4OnIpv6, 'the IPv4 datagram arrived on an IPv6 socket');
  finally
    TQuicUdpOs.Close(LHandle);
  end;
end;

procedure TQuicUdpSocketTestBase.TestADualStackOpenClaimsMayFragmentPerFamilyAsTheOptionsReadBack;
var
  LSocket: IQuicDatagramSocket;
  LUdp: TQuicUdpSocket;
  LAny: TQuicAddress;
begin
  if not CanUseIPv6 then
    Exit;
  if not SystemAllowsDualStack then
  begin
    NotRun('the system keeps an IPv6 socket IPv6-only');
    Exit;
  end;
  LAny := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv6, 0);
  // :: in place of ::1
  LAny.Octets[15] := 0;
  LSocket := OpenAt(LAny, True);
  LUdp := LSocket as TQuicUdpSocket;
  CheckTrue(TQuicDatagramSocketCapability.DualStack in LSocket.Capabilities, 'dual-stack');
  // the option of each address family must read back as set, or the socket says so for that
  // family alone
  CheckEquals(not (TQuicDatagramSocketCapability.MayFragmentIpv6 in LSocket.Capabilities),
    TQuicUdpOs.IsDontFragment(LUdp.Handle, TQuicAddressFamily.IPv6),
    'the IPv6 option reads back as the capability says');
  CheckEquals(not (TQuicDatagramSocketCapability.MayFragmentIpv4 in LSocket.Capabilities),
    TQuicUdpOs.IsDontFragment(LUdp.Handle, TQuicAddressFamily.IPv4),
    'the IPv4 option reads back as the capability says');
  // a datagram to an IPv4 peer leaves through the IPv4 option of the socket, so where the
  // system has it for both families it must hold, or discovery would take a fragmented probe
  // for one that passed
  if SetsDontFragmentOnADualStackSocket and not TSupportQuicQemuUser.IsActive then
    CheckTrue(LSocket.Capabilities * [TQuicDatagramSocketCapability.MayFragmentIpv4,
      TQuicDatagramSocketCapability.MayFragmentIpv6] = [], 'both options are set');
end;

procedure TQuicUdpSocketTestBase.TestAnOpenWithoutDualStackClaimsNone;
var
  LAny: TQuicAddress;
  LSocket: IQuicDatagramSocket;
begin
  LAny := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0);
  LSocket := OpenAt(LAny, True);
  CheckFalse(TQuicDatagramSocketCapability.DualStack in LSocket.Capabilities,
    'IPv4 ignores the request');
  if not CanUseIPv6 then
    Exit;
  LAny := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv6, 0);
  // :: in place of ::1
  LAny.Octets[15] := 0;
  LSocket := TQuicUdpSocket.Open(LAny);
  CheckEquals(TQuicUdpOs.CarriesIpv4OnIpv6,
    TQuicDatagramSocketCapability.DualStack in LSocket.Capabilities,
    'a plain open takes IPv4 where the system carries it');
  LSocket := OpenAt(LAny, False);
  CheckFalse(TQuicDatagramSocketCapability.DualStack in LSocket.Capabilities,
    'an open that does not ask claims nothing');
end;

procedure TQuicUdpSocketTestBase.TestAnOpenWithoutDualStackTakesNoIPv4;
var
  LProbe: TQuicUdpHandle;
  LAny: TQuicAddress;
  LSocket, LIpv4, LIpv6: IQuicDatagramSocket;
  LData, LSentinel, LGot: TBytes;
  LRemote: TQuicAddress;
  LInfo: TQuicDatagramInfo;
begin
  if not CanUseIPv6 then
    Exit;
  CheckEquals(0, TQuicUdpOs.Open(TQuicAddressFamily.IPv6, LProbe), 'opened');
  try
    if TQuicUdpOs.SetDualStack(LProbe, False) <> 0 then
    begin
      NotRun('the unit has no IPv6 option number for this system');
      Exit;
    end;
  finally
    TQuicUdpOs.Close(LProbe);
  end;
  LAny := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv6, 0);
  // :: in place of ::1
  LAny.Octets[15] := 0;
  LIpv4 := Open(TQuicAddressFamily.IPv4);
  LIpv6 := Open(TQuicAddressFamily.IPv6);
  LData := TSupportQuicNetStreams.Pattern(20, 8);
  LSentinel := TSupportQuicNetStreams.Pattern(21, 9);
  LSocket := OpenAt(LAny, False);
  // the IPv4 datagram first, then one that always arrives: a socket that takes IPv4 has the
  // IPv4 one queued ahead of it
  CheckTrue(LIpv4.TrySend(LData, 0, System.Length(LData),
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, LSocket.LocalAddress.Port),
    TQuicEcn.NotEct) = TQuicDatagramSendStatus.Sent, 'the IPv4 datagram is sent');
  CheckTrue(LIpv6.TrySend(LSentinel, 0, System.Length(LSentinel),
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv6, LSocket.LocalAddress.Port),
    TQuicEcn.NotEct) = TQuicDatagramSendStatus.Sent, 'the IPv6 datagram is sent');
  CheckTrue(ReceiveInfo(LSocket, WaitUs, LGot, LRemote, LInfo), 'a datagram arrives');
  CheckEqualBytes('the IPv6 one, the IPv4 one not taken', LSentinel, LGot);
end;

procedure TQuicUdpSocketTestBase.TestADualStackSocketReadsAnIPv4Codepoint;
var
  LDual: IQuicDatagramSocket;
  LData, LGot: TBytes;
  LRemote: TQuicAddress;
  LInfo: TQuicDatagramInfo;
begin
  if not CanUseIPv6 then
    Exit;
  if not TQuicUdpOs.CanMark(True) then
  begin
    NotRun('the system marks no IPv4 datagram');
    Exit;
  end;
  LDual := OpenAnyIPv6;
  LData := TSupportQuicNetStreams.Pattern(20, 5);
  // the sender marks whether or not an IPv4 socket of the library reads the mark
  if SendMarkedFromIPv4(LData, LDual.LocalAddress.Port) <> 0 then
  begin
    NotRun('the system refuses a marked IPv4 datagram');
    Exit;
  end;
  if not ReceiveInfo(LDual, ShortWaitUs * 10, LGot, LRemote, LInfo) then
  begin
    NotRun('the IPv6 socket takes no IPv4 datagram here (it is IPv6-only)');
    Exit;
  end;
  CheckEqualBytes('as sent', LData, LGot);
  if not (TQuicDatagramSocketCapability.Ecn in LDual.Capabilities) then
  begin
    NotRun('the IPv6 socket has no Ecn capability on this system');
    Exit;
  end;
  CheckEquals(Ord(TQuicEcn.Ect0), Ord(LInfo.Ecn), 'read through the IPv4 option or the IPv6 one');
end;

procedure TQuicUdpSocketTestBase.TestADualStackSocketMarksToAMappedPeer;
var
  LDual, LPlain: IQuicDatagramSocket;
  LData, LGot: TBytes;
  LMapped, LRemote: TQuicAddress;
  LInfo: TQuicDatagramInfo;
begin
  if not CanUseIPv6 then
    Exit;
  LDual := OpenAnyIPv6;
  LPlain := Open(TQuicAddressFamily.IPv4);
  LData := TSupportQuicNetStreams.Pattern(20, 6);
  // ::ffff:127.0.0.1
  LMapped := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv6, LPlain.LocalAddress.Port);
  LMapped.Octets[10] := $FF;
  LMapped.Octets[11] := $FF;
  LMapped.Octets[12] := 127;
  CheckTrue(LMapped.IsIpv4Mapped, 'the destination is mapped');
  if (LDual.TrySend(LData, 0, System.Length(LData), LMapped, TQuicEcn.Ect0) <>
    TQuicDatagramSendStatus.Sent) or
    not ReceiveInfo(LPlain, ShortWaitUs * 10, LGot, LRemote, LInfo) then
  begin
    NotRun('the IPv6 socket sends to no IPv4-mapped address here (it is IPv6-only)');
    Exit;
  end;
  CheckEqualBytes('as sent', LData, LGot);
  if TQuicDatagramSocketCapability.Ecn in LPlain.Capabilities then
    if TQuicUdpOs.MarksMapped then
      CheckEquals(Ord(TQuicEcn.Ect0), Ord(LInfo.Ecn), 'sent with the IPv4 control message')
    else
      CheckEquals(Ord(TQuicEcn.NotEct), Ord(LInfo.Ecn), 'the system sends it unmarked');
end;

procedure TQuicUdpSocketTestBase.CheckEcnCapability(AFamily: TQuicAddressFamily);
var
  LSocket: IQuicDatagramSocket;
  LHas: Boolean;
begin
  LSocket := Open(AFamily);
  LHas := TQuicDatagramSocketCapability.Ecn in LSocket.Capabilities;
  case TQuicUdpOs.EcnSupport(AFamily) of
    TQuicEcnSupport.Supported:
      CheckTrue(LHas, 'the system marks and reads');
    TQuicEcnSupport.Unsupported:
      CheckFalse(LHas, 'the system runs unmarked');
    TQuicEcnSupport.Unsettled:
      // systems of one kind differ: asserted neither way
      ;
  end;
end;

procedure TQuicUdpSocketTestBase.TestTheEcnCapabilityMatchesThePlatform;
begin
  CheckEcnCapability(TQuicAddressFamily.IPv4);
  if CanUseIPv6 then
    CheckEcnCapability(TQuicAddressFamily.IPv6);
end;

function TQuicUdpSocketTestBase.SystemAllowsDualStack: Boolean;
var
  LHandle: TQuicUdpHandle;
begin
  Result := False;
  if TQuicUdpOs.Open(TQuicAddressFamily.IPv6, LHandle) <> 0 then
    Exit;
  try
    Result := TQuicUdpOs.SetDualStack(LHandle, True) = 0;
  finally
    TQuicUdpOs.Close(LHandle);
  end;
end;

function TQuicUdpSocketTestBase.OpenRawDualStack(out AHandle: TQuicUdpHandle;
  out APort: UInt16): Boolean;
begin
  Result := OpenRawIPv6(AHandle, APort, True);
end;

function TQuicUdpSocketTestBase.OpenRawIPv6(out AHandle: TQuicUdpHandle; out APort: UInt16;
  ADualStack: Boolean): Boolean;
var
  LAny, LBound: TQuicAddress;
  LBuffer: TBytes;
  LLength: Int32;
begin
  Result := False;
  APort := 0;
  if TQuicUdpOs.Open(TQuicAddressFamily.IPv6, AHandle) <> 0 then
    Exit;
  // a system may make an IPv6 socket IPv6-only; a refusal leaves it so
  if ADualStack then
    TQuicUdpOs.SetDualStack(AHandle, True);
  LAny := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv6, 0);
  // :: in place of ::1
  LAny.Octets[15] := 0;
  LBuffer := nil;
  SetLength(LBuffer, TQuicSocketAddress.BufferSize);
  LLength := TQuicSocketAddress.Encode(LAny, LBuffer);
  Result := (TQuicUdpOs.Bind(AHandle, LBuffer, LLength) = 0) and
    (TQuicUdpOs.LocalAddress(AHandle, LBuffer, LLength) = 0) and
    TQuicSocketAddress.TryDecode(LBuffer, LLength, LBound);
  if Result then
    APort := LBound.Port
  else
    TQuicUdpOs.Close(AHandle);
end;

function TQuicUdpSocketTestBase.ReceiveRaw(AHandle: TQuicUdpHandle; AWaitUs: Int64;
  AControlSize: Int32; out AData: TBytes; out ATos: Int32; out AHasTos: Boolean): Boolean;
var
  LBuffer, LAddress, LControl: TBytes;
  LLength, LAddressLength, LError: Int32;
  LEndsAt: Int64;
begin
  AData := nil;
  LBuffer := nil;
  SetLength(LBuffer, 2048);
  LAddress := nil;
  SetLength(LAddress, TQuicSocketAddress.BufferSize);
  LControl := nil;
  SetLength(LControl, AControlSize);
  LEndsAt := TQuicSystemTime.MonotonicMicros + AWaitUs;
  repeat
    LError := TQuicUdpOs.ReceiveMarked(AHandle, LBuffer, LAddress, LControl, LLength,
      LAddressLength, ATos, AHasTos);
    if LError = 0 then
    begin
      AData := System.Copy(LBuffer, 0, LLength);
      Exit(True);
    end;
    CheckTrue(TQuicUdpOs.IsWouldBlock(LError), 'the receive fails only for want of a datagram,' +
      ' error ' + IntToStr(LError));
    Sleep(5);
  until TQuicSystemTime.MonotonicMicros > LEndsAt;
  Result := False;
end;

procedure TQuicUdpSocketTestBase.TestADualStackHandleReadsAnIPv4Codepoint;
var
  LHandle: TQuicUdpHandle;
  LPort: UInt16;
  LData, LGot: TBytes;
  LTos: Int32;
  LHasTos: Boolean;
begin
  if not CanUseIPv6 then
    Exit;
  if not TQuicUdpOs.CanMark(True) then
  begin
    NotRun('the system marks no IPv4 datagram');
    Exit;
  end;
  if not OpenRawDualStack(LHandle, LPort) then
  begin
    NotRun('no IPv6 socket could be opened');
    Exit;
  end;
  try
    if not TQuicUdpOs.EnableEcn(LHandle, TQuicAddressFamily.IPv6) then
    begin
      NotRun('the IPv6 socket reads no codepoint on this system');
      Exit;
    end;
    LData := TSupportQuicNetStreams.Pattern(20, 5);
    if SendMarkedFromIPv4(LData, LPort) <> 0 then
    begin
      NotRun('the system refuses a marked IPv4 datagram');
      Exit;
    end;
    if not ReceiveRaw(LHandle, ShortWaitUs * 10, 128, LGot, LTos, LHasTos) then
    begin
      NotRun('the IPv6 socket takes no IPv4 datagram here (the system keeps it IPv6-only)');
      Exit;
    end;
    CheckEqualBytes('as sent', LData, LGot);
    CheckTrue(LHasTos, 'the IPv4 peer''s codepoint is reported');
    CheckEquals(Ord(TQuicEcn.Ect0), LTos and 3, 'read as it was sent');
  finally
    TQuicUdpOs.Close(LHandle);
  end;
end;

procedure TQuicUdpSocketTestBase.TestADualStackHandleMarksToAMappedPeer;
var
  LHandle: TQuicUdpHandle;
  LPort: UInt16;
  LPlain: IQuicDatagramSocket;
  LData, LGot, LAddress, LControl: TBytes;
  LMapped, LRemote: TQuicAddress;
  LInfo: TQuicDatagramInfo;
  LError: Int32;
begin
  if not CanUseIPv6 then
    Exit;
  if not TQuicUdpOs.MarksMapped then
  begin
    NotRun('the system refuses the IPv4 control message on an IPv6 socket');
    Exit;
  end;
  if not OpenRawDualStack(LHandle, LPort) then
  begin
    NotRun('no IPv6 socket could be opened');
    Exit;
  end;
  try
    LPlain := Open(TQuicAddressFamily.IPv4);
    if not (TQuicUdpOs.CanMark(True) and (TQuicDatagramSocketCapability.Ecn in
      LPlain.Capabilities)) then
    begin
      NotRun('the system marks no IPv4 datagram');
      Exit;
    end;
    // ::ffff:127.0.0.1
    LMapped := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv6,
      LPlain.LocalAddress.Port);
    LMapped.Octets[10] := $FF;
    LMapped.Octets[11] := $FF;
    LMapped.Octets[12] := 127;
    CheckTrue(LMapped.IsIpv4Mapped, 'the destination is mapped');
    LAddress := nil;
    SetLength(LAddress, TQuicSocketAddress.BufferSize);
    LControl := nil;
    SetLength(LControl, 128);
    LData := TSupportQuicNetStreams.Pattern(20, 6);
    LError := TQuicUdpOs.SendMarked(LHandle, LData, 0, System.Length(LData), LAddress,
      TQuicSocketAddress.Encode(LMapped, LAddress), Ord(TQuicEcn.Ect0), True, LControl);
    if LError <> 0 then
    begin
      NotRun('the IPv6 socket sends no marked datagram to an IPv4-mapped address here, error ' +
        IntToStr(LError));
      Exit;
    end;
    if not ReceiveInfo(LPlain, ShortWaitUs * 10, LGot, LRemote, LInfo) then
    begin
      NotRun('the IPv6 socket sends to no IPv4-mapped address here (the system keeps it ' +
        'IPv6-only)');
      Exit;
    end;
    CheckEqualBytes('as sent', LData, LGot);
    CheckEquals(Ord(TQuicEcn.Ect0), Ord(LInfo.Ecn), 'sent with the IPv4 control message');
  finally
    TQuicUdpOs.Close(LHandle);
  end;
end;

procedure TQuicUdpSocketTestBase.TestATooSmallControlBufferLeavesTheCodepointUnread;
var
  LHandle: TQuicUdpHandle;
  LPort: UInt16;
  LPlain: IQuicDatagramSocket;
  LData, LGot: TBytes;
  LTos: Int32;
  LHasTos: Boolean;
begin
  if not TQuicUdpOs.KeepsDatagramOnShortControl then
  begin
    NotRun('the system answers a control buffer too small with an error and drops the datagram');
    Exit;
  end;
  if not CanUseIPv6 then
    Exit;
  if not OpenRawDualStack(LHandle, LPort) then
  begin
    NotRun('no IPv6 socket could be opened');
    Exit;
  end;
  try
    TQuicUdpOs.EnableEcn(LHandle, TQuicAddressFamily.IPv6);
    LPlain := Open(TQuicAddressFamily.IPv4);
    LData := TSupportQuicNetStreams.Pattern(20, 7);
    LPlain.TrySend(LData, 0, System.Length(LData),
      TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, LPort), TQuicEcn.Ect0);
    // room for less than one control message header: the datagram still comes, with no codepoint
    if not ReceiveRaw(LHandle, ShortWaitUs * 10, 4, LGot, LTos, LHasTos) then
    begin
      NotRun('the IPv6 socket takes no IPv4 datagram here (the system keeps it IPv6-only)');
      Exit;
    end;
    CheckEqualBytes('as sent', LData, LGot);
    CheckFalse(LHasTos, 'a truncated control message reports no codepoint');
  finally
    TQuicUdpOs.Close(LHandle);
  end;
end;

procedure TQuicUdpSocketTestBase.TestARefusedCodepointDoesNotStopTheNextOnesBeingMarked;
var
  LFirst, LSecond: IQuicDatagramSocket;
  LData, LGot: TBytes;
  LRemote: TQuicAddress;
  LInfo: TQuicDatagramInfo;
  LSequence: array [0 .. 3] of TQuicEcn;
  LI: Int32;
  LExpected: TQuicEcn;
begin
  LFirst := Open(TQuicAddressFamily.IPv4);
  LSecond := Open(TQuicAddressFamily.IPv4);
  if not ((TQuicDatagramSocketCapability.Ecn in LFirst.Capabilities) and
    TQuicUdpOs.CanMark(True)) then
  begin
    NotRun('the system marks no IPv4 datagram');
    Exit;
  end;
  // a system that refuses CE (CanSendCe is False) sends it unmarked, and the codepoints after
  // it, in both orders, still go marked
  LSequence[0] := TQuicEcn.Ce;
  LSequence[1] := TQuicEcn.Ect0;
  LSequence[2] := TQuicEcn.Ce;
  LSequence[3] := TQuicEcn.Ect1;
  LData := TSupportQuicNetStreams.Pattern(30, 9);
  for LI := 0 to High(LSequence) do
  begin
    CheckEquals(Ord(TQuicDatagramSendStatus.Sent), Ord(LFirst.TrySend(LData, 0,
      System.Length(LData), LSecond.LocalAddress, LSequence[LI])), 'sent, never refused');
    CheckTrue(ReceiveInfo(LSecond, WaitUs, LGot, LRemote, LInfo), 'arrives');
    LExpected := LSequence[LI];
    if (LExpected = TQuicEcn.Ce) and not TQuicUdpOs.CanSendCe then
      LExpected := TQuicEcn.NotEct;
    CheckEquals(Ord(LExpected), Ord(LInfo.Ecn), Format('step %d', [LI]));
  end;
end;

procedure TQuicUdpSocketTestBase.TestAnIPv4MappedAddressIsRecognised;
var
  LAddress: TQuicAddress;
begin
  LAddress := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv6, 4433);
  CheckFalse(LAddress.IsIpv4Mapped, '::1');
  LAddress.Octets[15] := 0;
  LAddress.Octets[10] := $FF;
  LAddress.Octets[11] := $FF;
  CheckTrue(LAddress.IsIpv4Mapped, '::ffff:0.0.0.0');
  LAddress.Octets[3] := 1;
  CheckFalse(LAddress.IsIpv4Mapped, 'a bit in the zeros');
  LAddress.Octets[3] := 0;
  LAddress.Octets[11] := 0;
  CheckFalse(LAddress.IsIpv4Mapped, 'not ::ffff:');
  LAddress.Octets[11] := $FF;
  LAddress.Family := TQuicAddressFamily.IPv4;
  CheckFalse(LAddress.IsIpv4Mapped, 'an IPv4 address');
end;

procedure TQuicUdpSocketTestBase.TestAModestBufferRequestIsGranted;
const
  Wanted = 128 * 1024;
var
  LOptions: TQuicUdpSocketOptions;
  LSocket: TQuicUdpSocket;
  LHeld: IQuicDatagramSocket;
begin
  LOptions := TQuicUdpSocketOptions.Default;
  LOptions.ReceiveBufferSize := Wanted;
  LOptions.SendBufferSize := Wanted;
  LHeld := OpenWith(TQuicAddressFamily.IPv4, LOptions);
  LSocket := LHeld as TQuicUdpSocket;
  // Linux reports twice what it granted
  CheckTrue(LSocket.ReceiveBufferSize >= Wanted, 'receive');
  CheckTrue(LSocket.SendBufferSize >= Wanted, 'send');
  CheckEquals(Wanted, LSocket.Options.ReceiveBufferSize, 'the options as opened');
end;

procedure TQuicUdpSocketTestBase.TestAHugeBufferRequestIsNotAnError;
const
  Wanted = 64 * 1024 * 1024;
var
  LOptions: TQuicUdpSocketOptions;
  LSocket: TQuicUdpSocket;
  LHeld: IQuicDatagramSocket;
begin
  LOptions := TQuicUdpSocketOptions.Default;
  LOptions.ReceiveBufferSize := Wanted;
  LOptions.SendBufferSize := Wanted;
  // what the system does with it is its own: some clamp it, some refuse it
  LHeld := OpenWith(TQuicAddressFamily.IPv4, LOptions);
  LSocket := LHeld as TQuicUdpSocket;
  CheckTrue(LSocket.ReceiveBufferSize > 0, 'receive');
  CheckTrue(LSocket.SendBufferSize > 0, 'send');
end;

procedure TQuicUdpSocketTestBase.TestANegativeBufferSizeIsRefused;
const
  Sizes: array[0..1, 0..1] of Int32 = ((-1, 4096), (4096, -1));
var
  LOptions: TQuicUdpSocketOptions;
  LI: Int32;
  LRaised: Boolean;
begin
  for LI := Low(Sizes) to High(Sizes) do
  begin
    LOptions := TQuicUdpSocketOptions.Default;
    LOptions.ReceiveBufferSize := Sizes[LI, 0];
    LOptions.SendBufferSize := Sizes[LI, 1];
    LRaised := False;
    try
      OpenWith(TQuicAddressFamily.IPv4, LOptions);
    except
      on E: EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, IntToStr(Sizes[LI, 0]) + ' and ' + IntToStr(Sizes[LI, 1]));
  end;
end;

procedure TQuicUdpSocketTestBase.TestOneBufferSizeAloneLeavesTheOtherAsItIs;
const
  Wanted = 128 * 1024;
var
  LOptions: TQuicUdpSocketOptions;
  LUsual, LAsked: TQuicUdpSocket;
  LUsualHeld, LAskedHeld: IQuicDatagramSocket;
begin
  LUsualHeld := Open(TQuicAddressFamily.IPv4);
  LUsual := LUsualHeld as TQuicUdpSocket;
  LOptions := TQuicUdpSocketOptions.Default;
  LOptions.ReceiveBufferSize := Wanted;
  LAskedHeld := OpenWith(TQuicAddressFamily.IPv4, LOptions);
  LAsked := LAskedHeld as TQuicUdpSocket;
  CheckTrue(LAsked.ReceiveBufferSize >= Wanted, 'receive');
  CheckEquals(LUsual.SendBufferSize, LAsked.SendBufferSize, 'send, as the system has it');
end;

type
  /// <summary>A driver with a queue of datagrams of given sizes, addresses and codepoints; the
  /// bytes of the AIndex-th say its index.</summary>
  TQueuedDriver = class(TInterfacedObject, IQuicEndpointDriver)
  strict private
  var
    FSizes: TArray<Int32>;
    FRemotes, FLocals: TArray<TQuicAddress>;
    FEcns: TArray<TQuicEcn>;
    FNext: Int32;
    FReceivedOn: TArray<TQuicAddress>;
    FReceived: TArray<TBytes>;
    FReceivedInfos: TArray<TQuicDatagramInfo>;
  public
    constructor Create(const ASizes: TArray<Int32>; const ARemotes,
      ALocals: TArray<TQuicAddress>; const AEcns: TArray<TQuicEcn>);
    /// <summary>The local address of each datagram handed over, in order.</summary>
    property ReceivedOn: TArray<TQuicAddress> read FReceivedOn;
    /// <summary>The bytes and the information of each, likewise.</summary>
    property Received: TArray<TBytes> read FReceived;
    property ReceivedInfos: TArray<TQuicDatagramInfo> read FReceivedInfos;
    class function Datagram(AIndex, ASize: Int32): TBytes; static;
    procedure HandleDatagram(ANow: TQuicInstant; const AInfo: TQuicDatagramInfo;
      const AData: TBytes; AOffset, ALength: Int32);
    procedure HandleTimeout(ANow: TQuicInstant);
    function PollTransmit(ANow: TQuicInstant; const ABuffer: TBytes;
      ABufferOffset, ACapacity: Int32; out ATransmit: TQuicTransmit): Boolean;
    function NextTimeout(out ADeadline: TQuicInstant): Boolean;
    function TryNextConnectionEvent(out AHandle: TQuicConnectionHandle;
      out AEvent: TQuicConnectionEvent): Boolean;
    function Connect(ANow: TQuicInstant; const AConfig: IQuicClientConfig;
      const ALocal, ARemote: TQuicAddress; const AServerName: string;
      out AHandle: TQuicConnectionHandle): IQuicConnection;
    function TryGetConnection(AHandle: TQuicConnectionHandle;
      out AConnection: IQuicConnection): Boolean;
  end;

type
  /// <summary>What a scripted read gets wrong.</summary>
  TScriptedFault = (None, NoRuns, TooManyRuns, NegativeLength, PastTheBuffer,
    NegativeSegment);

  /// <summary>A memory socket that also reads in batches: the runs a test scripts, at most
  /// PerRead to a read, each at a place of its own in the buffer. It notes what each read
  /// gave it. With a BatchSize above 0 it refuses TryReceive, as a socket that joins received
  /// datagrams does.</summary>
  TScriptedBatchSocket = class(TSupportQuicMemorySocket, IQuicDatagramSocket,
    IQuicBatchReceiveDatagramSocket)
  strict private
  const
    // the room between the places of two runs
    RunRoom = 8192;
  var
    FRuns: TArray<TQuicReceivedRun>;
    FNext, FBatchSize, FPerRead, FBatchReads, FBufferLength: Int32;
    FAsked: TArray<Int32>;
    FFault: TScriptedFault;
  public
    constructor Create(const AAddress: TQuicAddress);
    /// <summary>A run of ALength bytes in datagrams of ASegmentSize; the bytes of the AIndex-th
    /// run are those of TQueuedDriver.Datagram(AIndex, ALength).</summary>
    procedure Script(ALength, ASegmentSize: Int32);
    function TryReceive(const ABuffer: TBytes; out ALength: Int32; out ARemote: TQuicAddress;
      out AInfo: TQuicDatagramInfo): Boolean;
    function BatchBufferSize: Int32;
    function TryReceiveBatch(const ABuffer: TBytes; var ARuns: array of TQuicReceivedRun;
      out ACount: Int32): Boolean;
    property BatchSize: Int32 write FBatchSize;
    property PerRead: Int32 write FPerRead;
    property Fault: TScriptedFault write FFault;
    property BatchReads: Int32 read FBatchReads;
    property BufferLength: Int32 read FBufferLength;
    /// <summary>The runs each read had room for.</summary>
    property Asked: TArray<Int32> read FAsked;
  end;

const
  ScriptedPort = 5000;

{ TScriptedBatchSocket }

constructor TScriptedBatchSocket.Create(const AAddress: TQuicAddress);
begin
  inherited Create(AAddress);
  FBatchSize := 8 * 65535;
  FPerRead := 8;
end;

procedure TScriptedBatchSocket.Script(ALength, ASegmentSize: Int32);
var
  LRun: TQuicReceivedRun;
begin
  LRun := Default(TQuicReceivedRun);
  LRun.Length := ALength;
  LRun.SegmentSize := ASegmentSize;
  LRun.Info.Remote := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4,
    ScriptedPort + System.Length(FRuns));
  LRun.Info.Local := LocalAddress;
  LRun.Info.Ecn := TQuicEcn.Ect0;
  SetLength(FRuns, System.Length(FRuns) + 1);
  FRuns[High(FRuns)] := LRun;
end;

function TScriptedBatchSocket.TryReceive(const ABuffer: TBytes; out ALength: Int32;
  out ARemote: TQuicAddress; out AInfo: TQuicDatagramInfo): Boolean;
begin
  if FBatchSize > 0 then
    raise EQuicNotSupportedException.Create('read it with TryReceiveBatch');
  Result := inherited TryReceive(ABuffer, ALength, ARemote, AInfo);
end;

function TScriptedBatchSocket.BatchBufferSize: Int32;
begin
  Result := FBatchSize;
end;

function TScriptedBatchSocket.TryReceiveBatch(const ABuffer: TBytes;
  var ARuns: array of TQuicReceivedRun; out ACount: Int32): Boolean;
var
  LData: TBytes;
begin
  Inc(FBatchReads);
  FBufferLength := System.Length(ABuffer);
  SetLength(FAsked, System.Length(FAsked) + 1);
  FAsked[High(FAsked)] := System.Length(ARuns);
  ACount := 0;
  while (ACount < System.Length(ARuns)) and (ACount < FPerRead) and
    (FNext < System.Length(FRuns)) do
  begin
    ARuns[ACount] := FRuns[FNext];
    ARuns[ACount].Offset := 7 + ACount * RunRoom;
    LData := TQueuedDriver.Datagram(FNext, FRuns[FNext].Length);
    if System.Length(LData) > 0 then
      Move(LData[0], ABuffer[ARuns[ACount].Offset], System.Length(LData));
    Inc(FNext);
    Inc(ACount);
  end;
  Result := ACount > 0;
  case FFault of
    TScriptedFault.NoRuns:
      begin
        ACount := 0;
        Result := True;
      end;
    TScriptedFault.TooManyRuns:
      ACount := System.Length(ARuns) + 1;
    TScriptedFault.NegativeLength:
      ARuns[0].Length := -1;
    TScriptedFault.PastTheBuffer:
      ARuns[0].Offset := System.Length(ABuffer) - ARuns[0].Length + 1;
    TScriptedFault.NegativeSegment:
      ARuns[0].SegmentSize := -1;
  end;
end;

{ TTestQuicEventLoopBatches }

procedure TTestQuicEventLoopBatches.SetUp;
begin
  inherited SetUp;
  FSocket := TScriptedBatchSocket.Create(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1000)) as IQuicDatagramSocket;
  (FSocket as TScriptedBatchSocket).SetInstant(True);
  FDriver := TQueuedDriver.Create(nil, nil, nil, nil);
  FLoop := TQuicEventLoop.Create(FDriver,
    TQuicSingleSocketSet.Create(FSocket) as IQuicDatagramSocketSet);
end;

procedure TTestQuicEventLoopBatches.TearDown;
begin
  FreeAndNil(FLoop);
  FDriver := nil;
  FSocket := nil;
  inherited TearDown;
end;

procedure TTestQuicEventLoopBatches.Script(ALength, ASegmentSize, ACount: Int32);
var
  LI: Int32;
begin
  for LI := 1 to ACount do
    (FSocket as TScriptedBatchSocket).Script(ALength, ASegmentSize);
end;

procedure TTestQuicEventLoopBatches.CheckHandedOver(const ARunLengths,
  ASegmentSizes: array of Int32);
var
  LRun, LAt, LLength, LIndex: Int32;
  LData: TBytes;
  LDriver: TQueuedDriver;
begin
  LDriver := FDriver as TQueuedDriver;
  LIndex := 0;
  for LRun := 0 to High(ARunLengths) do
  begin
    LData := TQueuedDriver.Datagram(LRun, ARunLengths[LRun]);
    LAt := 0;
    repeat
      LLength := ARunLengths[LRun] - LAt;
      if (ASegmentSizes[LRun] > 0) and (LLength > ASegmentSizes[LRun]) then
        LLength := ASegmentSizes[LRun];
      CheckTrue(LIndex < System.Length(LDriver.Received), 'a datagram short');
      CheckEqualBytes('datagram ' + IntToStr(LIndex), System.Copy(LData, LAt, LLength),
        LDriver.Received[LIndex]);
      CheckEquals(ScriptedPort + LRun, LDriver.ReceivedInfos[LIndex].Remote.Port,
        'the source of its run');
      CheckEquals(Ord(TQuicEcn.Ect0), Ord(LDriver.ReceivedInfos[LIndex].Ecn),
        'the codepoint of its run');
      CheckEquals(1000, LDriver.ReceivedInfos[LIndex].Local.Port, 'the local of its run');
      Inc(LIndex);
      Inc(LAt, LLength);
    until LAt >= ARunLengths[LRun];
  end;
  CheckEquals(LIndex, System.Length(LDriver.Received), 'no datagram more');
end;

procedure TTestQuicEventLoopBatches.TestADrainReadsABatchedSocketInBatches;
var
  LSocket, LPeer: TSupportQuicMemorySocket;
  LPeerSocket: IQuicDatagramSocket;
  LData: TBytes;
begin
  // one datagram to send, which the socket has no room for, while others arrive
  FreeAndNil(FLoop);
  FDriver := TQueuedDriver.Create(TArray<Int32>.Create(1200),
    TArray<TQuicAddress>.Create(TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 4433)),
    TArray<TQuicAddress>.Create(TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1000)),
    TArray<TQuicEcn>.Create(TQuicEcn.Ect0));
  FLoop := TQuicEventLoop.Create(FDriver,
    TQuicSingleSocketSet.Create(FSocket) as IQuicDatagramSocketSet);
  LSocket := FSocket as TScriptedBatchSocket;
  LPeer := TSupportQuicMemorySocket.Create(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, ScriptedPort));
  LPeerSocket := LPeer;
  TSupportQuicMemorySocket.Join(LPeer, LSocket);
  LSocket.SetWritable(False);
  // what makes the wait report the socket readable
  SetLength(LData, 32);
  LPeer.TrySend(LData, 0, System.Length(LData), LSocket.LocalAddress, TQuicEcn.NotEct);
  Script(900, 900);
  FLoop.Drain(10000);
  CheckTrue((FSocket as TScriptedBatchSocket).BatchReads > 0, 'read in batches');
  CheckEquals(0, System.Length((FDriver as TQueuedDriver).Received), 'and dropped');
end;

procedure TTestQuicEventLoopBatches.TestARunIsHandedOverAsItsDatagrams;
begin
  Script(5 * 1200 + 300, 1200);
  Script(2 * 1000, 1000);
  FLoop.RunOnce(0);
  CheckEquals(8, System.Length((FDriver as TQueuedDriver).Received), 'six and two');
  CheckHandedOver([5 * 1200 + 300, 2 * 1000], [1200, 1000]);
  CheckEquals(8 * 65535, (FSocket as TScriptedBatchSocket).BufferLength,
    'a buffer of the size the socket asks for');
end;

procedure TTestQuicEventLoopBatches.TestARunOfOneDatagramAndAnEmptyOne;
begin
  Script(900, 900);
  Script(0, 0);
  Script(700, 0);
  FLoop.RunOnce(0);
  CheckHandedOver([900, 0, 700], [900, 0, 0]);
end;

procedure TTestQuicEventLoopBatches.TestARunThatPassesTheBatchIsHandedOverWhole;
const
  PerRun = 40;
var
  LDriver: TQueuedDriver;
begin
  (FSocket as TScriptedBatchSocket).PerRead := 1;
  Script(PerRun * 10, 10, 3);
  LDriver := FDriver as TQueuedDriver;
  FLoop.RunOnce(0);
  CheckTrue(2 * PerRun > TQuicEventLoop.ReceiveBatch, 'the two runs pass the batch');
  CheckEquals(2 * PerRun, System.Length(LDriver.Received), 'the second run whole');
  FLoop.RunOnce(0);
  CheckHandedOver([PerRun * 10, PerRun * 10, PerRun * 10], [10, 10, 10]);
end;

procedure TTestQuicEventLoopBatches.TestAPassAsksForNoMoreRunsThanItsBatchHasLeft;
var
  LAsked: TArray<Int32>;
  LI, LTaken: Int32;
begin
  (FSocket as TScriptedBatchSocket).PerRead := 5;
  Script(10, 10, TQuicEventLoop.ReceiveBatch + 10);
  FLoop.RunOnce(0);
  CheckEquals(TQuicEventLoop.ReceiveBatch,
    System.Length((FDriver as TQueuedDriver).Received), 'the batch and no more');
  LAsked := (FSocket as TScriptedBatchSocket).Asked;
  LTaken := 0;
  for LI := 0 to High(LAsked) do
  begin
    CheckTrue((LAsked[LI] >= 1) and (LAsked[LI] <= TQuicEventLoop.ReceiveBatch - LTaken),
      'room within what is left');
    Inc(LTaken, 5);
  end;
end;

procedure TTestQuicEventLoopBatches.TestASocketThatReadsOneAtATimeIsReadByTryReceive;
var
  LI: Int32;
begin
  (FSocket as TScriptedBatchSocket).BatchSize := 0;
  Script(10, 10);
  for LI := 0 to 2 do
    (FSocket as TScriptedBatchSocket).Deliver(TQueuedDriver.Datagram(LI, 100),
      TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, ScriptedPort));
  FLoop.RunOnce(0);
  CheckEquals(0, (FSocket as TScriptedBatchSocket).BatchReads, 'no batched read');
  CheckEquals(3, System.Length((FDriver as TQueuedDriver).Received), 'each by TryReceive');
end;

procedure TTestQuicEventLoopBatches.TestABatchedReadOfNoRunsEndsThePass;
begin
  (FSocket as TScriptedBatchSocket).Fault := TScriptedFault.NoRuns;
  (FSocket as TScriptedBatchSocket).Deliver(TQueuedDriver.Datagram(0, 10),
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, ScriptedPort));
  FLoop.RunOnce(0);
  CheckEquals(1, (FSocket as TScriptedBatchSocket).BatchReads, 'one read');
  CheckEquals(0, System.Length((FDriver as TQueuedDriver).Received), 'nothing handed over');
end;

procedure TTestQuicEventLoopBatches.TestARunThatIsNotInTheBufferIsRefused;
var
  LFault: TScriptedFault;
  LRaised: Boolean;
begin
  for LFault := TScriptedFault.TooManyRuns to High(TScriptedFault) do
  begin
    (FSocket as TScriptedBatchSocket).Fault := LFault;
    Script(10, 10);
    LRaised := False;
    try
      FLoop.RunOnce(0);
    except
      on E: EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, 'fault ' + IntToStr(Ord(LFault)));
  end;
  CheckEquals(0, System.Length((FDriver as TQueuedDriver).Received), 'nothing handed over');
end;

procedure TTestQuicEventLoopBatches.TestAFloodOnOneSocketDoesNotHoldBackAnother;
const
  Segments = 64;
  SecondPort = 1001;
var
  LFirst, LSecond: IQuicDatagramSocket;
  LLoop: TQuicEventLoop;
  LDriver: IQuicEndpointDriver;
  LInfos: TArray<TQuicDatagramInfo>;
  LI, LFromSecond: Int32;
begin
  LFirst := TScriptedBatchSocket.Create(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1000)) as IQuicDatagramSocket;
  LSecond := TScriptedBatchSocket.Create(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, SecondPort)) as IQuicDatagramSocket;
  (LFirst as TScriptedBatchSocket).PerRead := 1;
  for LI := 1 to 4 do
    (LFirst as TScriptedBatchSocket).Script(Segments * 10, 10);
  (LSecond as TScriptedBatchSocket).Script(10, 10);
  // what a memory set asks to call a socket readable
  (LFirst as TScriptedBatchSocket).Deliver(TQueuedDriver.Datagram(0, 10),
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, ScriptedPort));
  (LSecond as TScriptedBatchSocket).Deliver(TQueuedDriver.Datagram(0, 10),
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, ScriptedPort));
  LDriver := TQueuedDriver.Create(nil, nil, nil, nil) as IQuicEndpointDriver;
  LLoop := TQuicEventLoop.Create(LDriver,
    TSupportQuicMemorySocketSet.Create([LFirst, LSecond]) as IQuicDatagramSocketSet);
  try
    LLoop.RunOnce(0);
    LLoop.RunOnce(0);
    LInfos := (LDriver as TQueuedDriver).ReceivedInfos;
    LFromSecond := 0;
    for LI := 0 to High(LInfos) do
      if LInfos[LI].Local.Port = SecondPort then
        Inc(LFromSecond);
    CheckEquals(1, LFromSecond, 'the other socket was read by the second pass');
  finally
    LLoop.Free;
  end;
end;

{ TQueuedDriver }

constructor TQueuedDriver.Create(const ASizes: TArray<Int32>; const ARemotes,
  ALocals: TArray<TQuicAddress>; const AEcns: TArray<TQuicEcn>);
begin
  inherited Create;
  FSizes := ASizes;
  FRemotes := ARemotes;
  FLocals := ALocals;
  FEcns := AEcns;
end;

class function TQueuedDriver.Datagram(AIndex, ASize: Int32): TBytes;
begin
  Result := TSupportQuicNetStreams.Pattern(ASize, Byte(AIndex));
end;

procedure TQueuedDriver.HandleDatagram(ANow: TQuicInstant; const AInfo: TQuicDatagramInfo;
  const AData: TBytes; AOffset, ALength: Int32);
begin
  SetLength(FReceivedOn, System.Length(FReceivedOn) + 1);
  FReceivedOn[High(FReceivedOn)] := AInfo.Local;
  SetLength(FReceived, System.Length(FReceived) + 1);
  FReceived[High(FReceived)] := System.Copy(AData, AOffset, ALength);
  SetLength(FReceivedInfos, System.Length(FReceivedInfos) + 1);
  FReceivedInfos[High(FReceivedInfos)] := AInfo;
end;

procedure TQueuedDriver.HandleTimeout(ANow: TQuicInstant);
begin
end;

function TQueuedDriver.PollTransmit(ANow: TQuicInstant; const ABuffer: TBytes;
  ABufferOffset, ACapacity: Int32; out ATransmit: TQuicTransmit): Boolean;
var
  LData: TBytes;
begin
  // what the endpoint driver asks of a caller
  if (ABufferOffset < 0) or (ACapacity < 1200) or
    (ABufferOffset + ACapacity > System.Length(ABuffer)) then
    raise EQuicArgumentException.Create('no room for a datagram');
  ATransmit := Default(TQuicTransmit);
  Result := FNext < System.Length(FSizes);
  if not Result then
    Exit;
  LData := Datagram(FNext, FSizes[FNext]);
  Move(LData[0], ABuffer[ABufferOffset], System.Length(LData));
  ATransmit.Size := System.Length(LData);
  ATransmit.Remote := FRemotes[FNext];
  ATransmit.Local := FLocals[FNext];
  ATransmit.Ecn := FEcns[FNext];
  Inc(FNext);
end;

function TQueuedDriver.NextTimeout(out ADeadline: TQuicInstant): Boolean;
begin
  ADeadline := 0;
  Result := False;
end;

function TQueuedDriver.TryNextConnectionEvent(out AHandle: TQuicConnectionHandle;
  out AEvent: TQuicConnectionEvent): Boolean;
begin
  AHandle := Default(TQuicConnectionHandle);
  AEvent := Default(TQuicConnectionEvent);
  Result := False;
end;

function TQueuedDriver.Connect(ANow: TQuicInstant; const AConfig: IQuicClientConfig;
  const ALocal, ARemote: TQuicAddress; const AServerName: string;
  out AHandle: TQuicConnectionHandle): IQuicConnection;
begin
  AHandle := Default(TQuicConnectionHandle);
  Result := nil;
end;

function TQueuedDriver.TryGetConnection(AHandle: TQuicConnectionHandle;
  out AConnection: IQuicConnection): Boolean;
begin
  AConnection := nil;
  Result := False;
end;

{ TTestQuicEventLoopSegments }

procedure TTestQuicEventLoopSegments.Queue(ASize, ACount: Int32);
var
  LI, LAt: Int32;
begin
  for LI := 1 to ACount do
  begin
    LAt := System.Length(FSizes);
    SetLength(FSizes, LAt + 1);
    SetLength(FRemotes, LAt + 1);
    SetLength(FLocals, LAt + 1);
    SetLength(FEcns, LAt + 1);
    FSizes[LAt] := ASize;
    FRemotes[LAt] := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 4433);
    FLocals[LAt] := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1000);
    FEcns[LAt] := TQuicEcn.Ect0;
  end;
end;

procedure TTestQuicEventLoopSegments.Start(ALimit: Int32; APlain: Boolean);
var
  LSocket: IQuicDatagramSocket;
begin
  FSocket := TSupportQuicMemorySocket.Create(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1000));
  Memory.SetSegmentLimit(ALimit);
  Memory.SetInstant(True);
  FDriver := TQueuedDriver.Create(FSizes, FRemotes, FLocals, FEcns);
  LSocket := FSocket;
  if APlain then
    LSocket := TSupportQuicPlainSocket.Create(FSocket);
  FLoop := TQuicEventLoop.Create(FDriver,
    TQuicSingleSocketSet.Create(LSocket) as IQuicDatagramSocketSet);
end;

procedure TTestQuicEventLoopSegments.TearDown;
begin
  FreeAndNil(FLoop);
  FDriver := nil;
  FSocket := nil;
  FSizes := nil;
  FRemotes := nil;
  FLocals := nil;
  FEcns := nil;
  inherited TearDown;
end;

function TTestQuicEventLoopSegments.Memory: TSupportQuicMemorySocket;
begin
  Result := FSocket as TSupportQuicMemorySocket;
end;

procedure TTestQuicEventLoopSegments.CheckSent(AFirst: Int32);
var
  LI: Int32;
  LRemote: TQuicAddress;
begin
  CheckEquals(AFirst + System.Length(FSizes), Memory.SendCalls, 'each datagram once');
  for LI := 0 to High(FSizes) do
  begin
    CheckEqualBytes('datagram ' + IntToStr(LI), TQueuedDriver.Datagram(LI, FSizes[LI]),
      Memory.SendData(AFirst + LI));
    LRemote := Memory.SendRemote(AFirst + LI);
    CheckEquals(FRemotes[LI].Port, LRemote.Port, 'its port');
    CheckTrue(CompareMem(@FRemotes[LI].Octets[0], @LRemote.Octets[0], 16), 'its octets');
    CheckEquals(Int64(FRemotes[LI].ScopeId), Int64(LRemote.ScopeId), 'its scope');
    CheckEquals(Ord(FRemotes[LI].Family), Ord(LRemote.Family), 'its family');
    CheckEquals(Ord(FEcns[LI]), Ord(Memory.SentEcn(AFirst + LI)), 'its codepoint');
  end;
end;

procedure TTestQuicEventLoopSegments.CheckCalls(const AExpected: array of Int32);
var
  LI: Int32;
begin
  CheckEquals(System.Length(AExpected), Memory.Calls, 'the send calls');
  for LI := 0 to High(AExpected) do
    CheckEquals(AExpected[LI], Memory.CallSegments(LI), 'call ' + IntToStr(LI));
end;

procedure TTestQuicEventLoopSegments.TestEqualDatagramsGoInOneSend;
begin
  Queue(1200, 10);
  Start(4);
  FLoop.RunOnce(0);
  CheckCalls([4, 4, 2]);
  CheckSent;
  TearDown;
  // never more than MaxSegments, whatever the socket allows
  Queue(1200, TQuicEventLoop.MaxSegments + 3);
  Start(2 * TQuicEventLoop.MaxSegments);
  FLoop.RunOnce(0);
  CheckCalls([TQuicEventLoop.MaxSegments, 3]);
  CheckSent;
end;

procedure TTestQuicEventLoopSegments.TestAShorterDatagramEndsTheBatch;
begin
  Queue(1200, 2);
  Queue(300);
  Queue(300, 2);
  Queue(100);
  Start(32);
  FLoop.RunOnce(0);
  CheckCalls([3, 3]);
  CheckSent;
end;

procedure TTestQuicEventLoopSegments.TestADatagramThatCannotJoinGoesNext;
var
  LCase, LI: Int32;
begin
  // a larger one, another port, other octets, another scope, another local, another codepoint,
  // another family
  for LCase := 0 to 6 do
  begin
    Queue(1000, 5);
    case LCase of
      0:
        FSizes[2] := 1100;
      1:
        FRemotes[2].Port := 4434;
      2:
        FRemotes[2].Octets[3] := 2;
      3:
        begin
          // only an IPv6 address has a scope
          for LI := 0 to High(FRemotes) do
            FRemotes[LI].Family := TQuicAddressFamily.IPv6;
          FRemotes[2].ScopeId := 7;
        end;
      4:
        FLocals[2].Port := 1001;
      5:
        FEcns[2] := TQuicEcn.NotEct;
    else
      FRemotes[2].Family := TQuicAddressFamily.IPv6;
    end;
    Start(32);
    FLoop.RunOnce(0);
    // the one that cannot join starts the next batch, which the one after it joins only when it
    // matches: the shorter one after the larger does
    if LCase = 0 then
      CheckCalls([2, 2, 1])
    else
      CheckCalls([2, 1, 2]);
    CheckSent;
    TearDown;
  end;
end;

procedure TTestQuicEventLoopSegments.TestAHeldBatchGoesWhenTheSocketIsWritable;
begin
  Queue(1200, 3);
  Start(32);
  Memory.SetWritable(False);
  FLoop.RunOnce(0);
  CheckTrue(Memory.Calls >= 1, 'the batch was tried');
  CheckEquals(0, Memory.SendCalls, 'nothing went');
  Memory.SetWritableOnWriteWait;
  FLoop.RunOnce(0);
  CheckEquals(2, Memory.WriteWaitsAtFlip, 'both waits asked for room');
  CheckEquals(3, Memory.CallSegments(Memory.Calls - 1), 'the whole batch');
  CheckSent;
end;

procedure TTestQuicEventLoopSegments.TestADrainDoesNotSpinOnADatagramWaiting;
var
  LPeer: TSupportQuicMemorySocket;
  LPeerSocket: IQuicDatagramSocket;
  LData: TBytes;
  LPasses: Int32;
begin
  Queue(1200, 2);
  Start(32);
  LPeer := TSupportQuicMemorySocket.Create(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 4434));
  LPeerSocket := LPeer;
  TSupportQuicMemorySocket.Join(LPeer, Memory);
  Memory.SetWritable(False);
  // a wait that blocks as one on a real socket does
  Memory.SetInstant(False);
  SetLength(LData, 32);
  LPeer.TrySend(LData, 0, System.Length(LData), Memory.LocalAddress, TQuicEcn.NotEct);
  LPasses := Memory.Passes;
  FLoop.Drain(50000);
  CheckTrue(Memory.Passes - LPasses < 16, 'the datagram was read, not waited on');
  CheckEquals(0, Memory.Waiting, 'and none is left');
end;

procedure TTestQuicEventLoopSegments.TestACarriedDatagramGoesAfterTheBatchHeld;
begin
  Queue(1000, 4);
  FEcns[2] := TQuicEcn.NotEct;
  FEcns[3] := TQuicEcn.NotEct;
  Start(32);
  Memory.SetWritable(False);
  FLoop.RunOnce(0);
  CheckEquals(0, Memory.SendCalls, 'nothing went');
  Memory.SetWritable(True);
  FLoop.RunOnce(0);
  CheckEquals(2, Memory.CallSegments(Memory.Calls - 2), 'the held batch first');
  CheckEquals(2, Memory.CallSegments(Memory.Calls - 1), 'then from the carried one');
  CheckSent;
end;

procedure TTestQuicEventLoopSegments.TestALimitOfOneSendsEachDatagramAlone;
begin
  Queue(1200, 3);
  Queue(300);
  FEcns[1] := TQuicEcn.NotEct;
  Start(1);
  FLoop.RunOnce(0);
  CheckCalls([1, 1, 1, 1]);
  CheckEquals(0, Memory.SegmentedCalls, 'only TrySend');
  CheckSent;
end;

procedure TTestQuicEventLoopSegments.TestAHeldBatchGoesOneByOneOnceTheSocketStopsSegmenting;
var
  LTries: Int32;
begin
  Queue(1200, 2);
  Queue(300);
  Start(32);
  Memory.SetWritable(False);
  FLoop.RunOnce(0);
  LTries := Memory.Calls;
  Memory.SetSegmentLimit(1);
  Memory.SetWritable(True);
  FLoop.RunOnce(0);
  CheckEquals(LTries + 3, Memory.Calls, 'one call for each');
  CheckSent;
end;

procedure TTestQuicEventLoopSegments.TestASendBatchCountsDatagrams;
begin
  // a limit that does not divide the batch
  Queue(100, 200);
  Start(10);
  FLoop.PollInput(0);
  CheckEquals(TQuicEventLoop.SendBatch, Memory.SendCalls, 'one send takes a batch');
  CheckEqualsUInt64(0, Memory.LastWait, 'and comes back at once');
  FLoop.HandleTimeouts;
  CheckEquals(2 * TQuicEventLoop.SendBatch, Memory.SendCalls, 'the next another');
  FLoop.RunOnce(0);
  FLoop.RunOnce(0);
  CheckSent;
end;

procedure TTestQuicEventLoopSegments.TestABatchStaysWithinTheSegmentedBytes;
const
  // 65000 is not a multiple: 16 fit
  Size = 4000;
  Fit = TQuicEventLoop.MaxSegmentedBytes div Size;
begin
  Queue(Size, Fit + 2);
  Start(32);
  FLoop.RunOnce(0);
  CheckCalls([Fit, 2]);
  CheckSent;
end;

procedure TTestQuicEventLoopSegments.TestABatchFillsTheSegmentedBytes;
const
  // 65000 is a multiple: 13 fit, and the next one starts a batch
  Size = 5000;
  Fit = TQuicEventLoop.MaxSegmentedBytes div Size;
begin
  Queue(Size, Fit + 2);
  Start(32);
  FLoop.RunOnce(0);
  CheckCalls([Fit, 2]);
  CheckSent;
end;

procedure TTestQuicEventLoopSegments.TestASocketWithoutSegmentsGetsEachDatagramAlone;
begin
  Queue(1200, 3);
  Queue(300);
  FEcns[1] := TQuicEcn.NotEct;
  Start(32, True);
  FLoop.RunOnce(0);
  CheckCalls([1, 1, 1, 1]);
  CheckEquals(0, Memory.SegmentedCalls, 'only TrySend');
  CheckSent;
end;

procedure TTestQuicEventLoopSegments.TestTheMemorySocketChecksASegmentedSend;
var
  LData: TBytes;
  LRemote: TQuicAddress;

  procedure CheckRefused(AOffset, ALength, ASegmentSize: Int32; const AName: string);
  var
    LRaised: Boolean;
  begin
    LRaised := False;
    try
      Memory.TrySendSegments(LData, AOffset, ALength, ASegmentSize, LRemote, TQuicEcn.NotEct);
    except
      on E: EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, AName);
  end;

begin
  Start(32);
  LData := TSupportQuicNetStreams.Pattern(100, 1);
  LRemote := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 4433);
  CheckRefused(-1, 10, 5, 'a negative offset');
  CheckRefused(95, 10, 5, 'a span past the end');
  CheckRefused(0, 10, 0, 'a segment size of 0');
  CheckRefused(0, 0, 5, 'no bytes');
  CheckRefused(0, 100, 2, 'more segments than the limit');
  CheckEquals(0, Memory.Calls, 'no call counted');
  // a call after the close is noted, though the socket is not writable
  Memory.SetWritable(False);
  Memory.Close;
  CheckEquals(Ord(TQuicDatagramSendStatus.WouldBlock), Ord(Memory.TrySendSegments(LData, 0, 10,
    5, LRemote, TQuicEcn.NotEct)), 'nothing sent');
  CheckEquals(1, Memory.CallsAfterClose, 'the call after the close');
end;

{ TQuicUdpSocketTestBase: segments }

procedure TQuicUdpSocketTestBase.TestSegmentsArriveAsDatagrams;
const
  Segment = 1200;
  Total = 5 * Segment + 300;
var
  LFamily: TQuicAddressFamily;
  LFirst: IQuicSegmentedDatagramSocket;
  LSecond: IQuicDatagramSocket;
  LData, LGot: TBytes;
  LRemote: TQuicAddress;
  LInfo: TQuicDatagramInfo;
  LI, LSize: Int32;
  LMarks: Boolean;
begin
  LData := TSupportQuicNetStreams.Pattern(Total + 7, 5);
  for LFamily := TQuicAddressFamily.IPv4 to TQuicAddressFamily.IPv6 do
  begin
    if (LFamily = TQuicAddressFamily.IPv6) and not CanUseIPv6 then
      Exit;
    LFirst := TQuicUdpSocket.Open(TSupportQuicLoopback.Address(LFamily, 0))
    as IQuicSegmentedDatagramSocket;
    LSecond := Open(LFamily);
    if LFirst.SegmentLimit = 1 then
    begin
      NotRun('the system does not segment a send');
      Exit;
    end;
    LMarks := (TQuicDatagramSocketCapability.Ecn in LFirst.Capabilities) and
      (TQuicDatagramSocketCapability.Ecn in LSecond.Capabilities);
    CheckEquals(Ord(TQuicDatagramSendStatus.Sent), Ord(LFirst.TrySendSegments(LData, 7, Total,
      Segment, LSecond.LocalAddress, TQuicEcn.Ect0)), 'sent');
    for LI := 0 to 5 do
    begin
      CheckTrue(ReceiveInfo(LSecond, WaitUs, LGot, LRemote, LInfo), 'datagram ' + IntToStr(LI));
      LSize := Segment;
      if LI = 5 then
        LSize := 300;
      CheckEqualBytes('its bytes ' + IntToStr(LI),
        System.Copy(LData, 7 + LI * Segment, LSize), LGot);
      if LMarks then
        CheckEquals(Ord(TQuicEcn.Ect0), Ord(LInfo.Ecn), 'its codepoint');
    end;
    CheckTrue(LFirst.SegmentLimit > 1, 'the system took the segmented send');
    // without a mark, the segment size is the only message
    CheckEquals(Ord(TQuicDatagramSendStatus.Sent), Ord(LFirst.TrySendSegments(LData, 0,
      2 * Segment, Segment, LSecond.LocalAddress, TQuicEcn.NotEct)), 'sent unmarked');
    for LI := 0 to 1 do
    begin
      CheckTrue(ReceiveInfo(LSecond, WaitUs, LGot, LRemote, LInfo), 'unmarked arrives');
      CheckEqualBytes('unmarked bytes', System.Copy(LData, LI * Segment, Segment), LGot);
      CheckEquals(Ord(TQuicEcn.NotEct), Ord(LInfo.Ecn), 'not marked');
    end;
    CheckTrue(LFirst.SegmentLimit > 1, 'still segmenting');
  end;
end;

procedure TQuicUdpSocketTestBase.TestARunToPortZeroKeepsSegmentation;
const
  Segment = 1200;
var
  LSocket: IQuicSegmentedDatagramSocket;
  LRemote: TQuicAddress;
  LData: TBytes;
begin
  LSocket := TQuicUdpSocket.Open(TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0))
    as IQuicSegmentedDatagramSocket;
  if LSocket.SegmentLimit = 1 then
  begin
    NotRun('the system does not segment a send');
    Exit;
  end;
  // a peer that is nowhere to be sent to, as a spoofed source port of 0 is
  LRemote := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0);
  LData := TSupportQuicNetStreams.Pattern(3 * Segment, 3);
  if LSocket.TrySend(LData, 0, Segment, LRemote, TQuicEcn.NotEct) <>
    TQuicDatagramSendStatus.Dropped then
  begin
    NotRun('the system takes a datagram to port 0');
    Exit;
  end;
  CheckEquals(Ord(TQuicDatagramSendStatus.Dropped), Ord(LSocket.TrySendSegments(LData, 0,
    3 * Segment, Segment, LRemote, TQuicEcn.Ect0)), 'dropped');
  CheckTrue(LSocket.SegmentLimit > 1, 'the destination was the trouble, not the system');
end;

procedure TQuicUdpSocketTestBase.TestACeRunKeepsSegmentation;
const
  Segment = 1200;
var
  LFirst: IQuicSegmentedDatagramSocket;
  LSecond: IQuicDatagramSocket;
  LData, LGot: TBytes;
  LRemote: TQuicAddress;
  LInfo: TQuicDatagramInfo;
  LI: Int32;
begin
  LFirst := TQuicUdpSocket.Open(TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0))
    as IQuicSegmentedDatagramSocket;
  LSecond := Open(TQuicAddressFamily.IPv4);
  if LFirst.SegmentLimit = 1 then
  begin
    NotRun('the system does not segment a send');
    Exit;
  end;
  LData := TSupportQuicNetStreams.Pattern(3 * Segment, 9);
  // a system that refuses CE refuses the marked run, and takes it unmarked
  CheckEquals(Ord(TQuicDatagramSendStatus.Sent), Ord(LFirst.TrySendSegments(LData, 0,
    3 * Segment, Segment, LSecond.LocalAddress, TQuicEcn.Ce)), 'sent');
  for LI := 0 to 2 do
  begin
    CheckTrue(ReceiveInfo(LSecond, WaitUs, LGot, LRemote, LInfo), 'datagram ' + IntToStr(LI));
    CheckEqualBytes('its bytes ' + IntToStr(LI), System.Copy(LData, LI * Segment, Segment),
      LGot);
  end;
  CheckTrue(LFirst.SegmentLimit > 1, 'the mark was the trouble, not segmenting');
  // the codepoint that went through before is still marked
  CheckEquals(Ord(TQuicDatagramSendStatus.Sent), Ord(LFirst.TrySendSegments(LData, 0,
    2 * Segment, Segment, LSecond.LocalAddress, TQuicEcn.Ect0)), 'sent Ect0');
  for LI := 0 to 1 do
  begin
    CheckTrue(ReceiveInfo(LSecond, WaitUs, LGot, LRemote, LInfo), 'Ect0 arrives');
    if TQuicDatagramSocketCapability.Ecn in LSecond.Capabilities then
      CheckEquals(Ord(TQuicEcn.Ect0), Ord(LInfo.Ecn), 'its codepoint');
  end;
  CheckTrue(LFirst.SegmentLimit > 1, 'still segmenting');
end;

procedure TQuicUdpSocketTestBase.TestTheOptionsReadBackAsOpened;
var
  LOptions, LRead: TQuicUdpSocketOptions;
  LSocket: IQuicDatagramSocket;
begin
  LOptions := TQuicUdpSocketOptions.Default;
  CheckTrue(LOptions.DualStack, 'dual-stack by default');
  CheckTrue(LOptions.Segmentation, 'segmentation by default');
  CheckTrue(LOptions.ReceiveCoalescing, 'joining by default');
  CheckFalse(LOptions.MapIpv4Peers, 'no mapping by default');
  CheckEquals(0, LOptions.ReceiveBufferSize, 'the system''s receive buffer');
  CheckEquals(0, LOptions.SendBufferSize, 'the system''s send buffer');
  LOptions.DualStack := False;
  LOptions.Segmentation := False;
  LOptions.ReceiveCoalescing := False;
  LOptions.MapIpv4Peers := True;
  LOptions.ReceiveBufferSize := 100000;
  LOptions.SendBufferSize := 200000;
  LSocket := OpenWith(TQuicAddressFamily.IPv4, LOptions);
  LRead := (LSocket as TQuicUdpSocket).Options;
  CheckFalse(LRead.DualStack, 'DualStack');
  CheckFalse(LRead.Segmentation, 'Segmentation');
  CheckFalse(LRead.ReceiveCoalescing, 'ReceiveCoalescing');
  CheckTrue(LRead.MapIpv4Peers, 'MapIpv4Peers');
  CheckEquals(100000, LRead.ReceiveBufferSize, 'ReceiveBufferSize');
  CheckEquals(200000, LRead.SendBufferSize, 'SendBufferSize');
end;

procedure TQuicUdpSocketTestBase.TestTheOptionsOfASocketOfAnotherKindAreTheDefaults;
var
  LOptions, LRead: TQuicUdpSocketOptions;
  LOwn: IQuicDatagramSocket;
begin
  LRead := TQuicUdpSocket.OptionsOf(TSupportQuicMemorySocket.Create(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 7000)) as IQuicDatagramSocket);
  CheckTrue(LRead.DualStack and LRead.Segmentation and LRead.ReceiveCoalescing, 'defaults');
  LOptions := TQuicUdpSocketOptions.Default;
  LOptions.Segmentation := False;
  LOptions.SendBufferSize := 65536;
  LOwn := OpenWith(TQuicAddressFamily.IPv4, LOptions);
  LRead := TQuicUdpSocket.OptionsOf(LOwn);
  CheckFalse(LRead.Segmentation, 'its own');
  CheckEquals(65536, LRead.SendBufferSize, 'its own size');
end;

procedure TQuicUdpSocketTestBase.TestADualStackRequestOnASpecificIPv6AddressClaimsNone;
var
  LOptions: TQuicUdpSocketOptions;
  LSocket: IQuicDatagramSocket;
begin
  if not CanUseIPv6 then
    Exit;
  LOptions := TQuicUdpSocketOptions.Default;
  CheckTrue(LOptions.DualStack, 'asked for');
  LSocket := OpenWith(TQuicAddressFamily.IPv6, LOptions);
  CheckFalse(TQuicDatagramSocketCapability.DualStack in LSocket.Capabilities,
    'the loopback address is no wildcard');
end;

procedure TQuicUdpSocketTestBase.TestMappedIPv4PeersAreNamedAsAnIPv6SocketNamesThem;
var
  LOptions: TQuicUdpSocketOptions;
  LSocket, LPeer: IQuicDatagramSocket;
  LData, LGot: TBytes;
  LRemote: TQuicAddress;
  LInfo: TQuicDatagramInfo;
begin
  LOptions := TQuicUdpSocketOptions.Default;
  LOptions.MapIpv4Peers := True;
  LSocket := OpenWith(TQuicAddressFamily.IPv4, LOptions);
  LPeer := Open(TQuicAddressFamily.IPv4);
  LData := TSupportQuicNetStreams.Pattern(20, 6);
  CheckTrue(LPeer.TrySend(LData, 0, System.Length(LData), LSocket.LocalAddress,
    TQuicEcn.NotEct) = TQuicDatagramSendStatus.Sent, 'sent');
  CheckTrue(ReceiveInfo(LSocket, WaitUs, LGot, LRemote, LInfo), 'it arrives');
  CheckTrue(LRemote.IsIpv4Mapped, 'the peer is named ::ffff:a.b.c.d');
  CheckEquals(LPeer.LocalAddress.Port, LRemote.Port, 'the peer''s port');
  // and a datagram to a mapped address goes out as IPv4
  CheckTrue(LSocket.TrySend(LData, 0, System.Length(LData), LRemote, TQuicEcn.NotEct) =
    TQuicDatagramSendStatus.Sent, 'sent to the mapped address');
  CheckTrue(ReceiveInfo(LPeer, WaitUs, LGot, LRemote, LInfo), 'it arrives at the IPv4 socket');
  CheckEqualBytes('as sent', LData, LGot);
end;

procedure TQuicUdpSocketTestBase.TestSegmentationOffLeavesOneDatagramPerSend;
var
  LSocket: IQuicSegmentedDatagramSocket;
begin
  LSocket := TQuicUdpSocket.Open(TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0))
    as IQuicSegmentedDatagramSocket;
  CheckTrue(LSocket.SegmentLimit >= 1, 'a limit');
  LSocket := WithoutSegmentation as IQuicSegmentedDatagramSocket;
  CheckEquals(1, LSocket.SegmentLimit, 'one datagram');
end;

procedure TQuicUdpSocketTestBase.TestBadSegmentsAreRefused;
var
  LSocket: IQuicSegmentedDatagramSocket;
  LData: TBytes;

  procedure CheckRefused(AOffset, ALength, ASegmentSize: Int32; const AName: string);
  var
    LRaised: Boolean;
  begin
    LRaised := False;
    try
      LSocket.TrySendSegments(LData, AOffset, ALength, ASegmentSize, LSocket.LocalAddress,
        TQuicEcn.NotEct);
    except
      on E: EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, AName);
  end;

begin
  LSocket := TQuicUdpSocket.Open(TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0))
    as IQuicSegmentedDatagramSocket;
  LData := TSupportQuicNetStreams.Pattern(TQuicEventLoop.MaxSegmentedBytes + 1, 1);
  CheckRefused(0, 10, 0, 'a segment size of 0');
  CheckRefused(0, 0, 10, 'no bytes');
  CheckRefused(System.Length(LData) - 5, 10, 5, 'a span past the end');
  CheckRefused(0, System.Length(LData), 60000, 'more than the segmented bytes');
  CheckRefused(0, LSocket.SegmentLimit * 10 + 1, 10, 'more segments than the limit');
  LSocket := WithoutSegmentation as IQuicSegmentedDatagramSocket;
  CheckRefused(0, 11, 10, 'two segments without segmentation');
  CheckEquals(Ord(TQuicDatagramSendStatus.Sent), Ord(LSocket.TrySendSegments(LData, 0, 10, 10,
    LSocket.LocalAddress, TQuicEcn.NotEct)), 'one segment still goes');
end;

{ TScriptedDriver }

constructor TScriptedDriver.Create(const AEcns: TArray<TQuicEcn>);
begin
  inherited Create;
  FEcns := AEcns;
end;

procedure TScriptedDriver.HandleDatagram(ANow: TQuicInstant; const AInfo: TQuicDatagramInfo;
  const AData: TBytes; AOffset, ALength: Int32);
begin
  FReceivedEcn := AInfo.Ecn;
  Inc(FReceived);
end;

procedure TScriptedDriver.HandleTimeout(ANow: TQuicInstant);
begin
end;

function TScriptedDriver.PollTransmit(ANow: TQuicInstant; const ABuffer: TBytes;
  ABufferOffset, ACapacity: Int32; out ATransmit: TQuicTransmit): Boolean;
begin
  ATransmit := Default(TQuicTransmit);
  Result := FNext < System.Length(FEcns);
  if not Result then
    Exit;
  ABuffer[ABufferOffset] := Byte(FNext);
  ATransmit.Remote := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 4433);
  ATransmit.Ecn := FEcns[FNext];
  ATransmit.Size := 1;
  Inc(FNext);
end;

function TScriptedDriver.NextTimeout(out ADeadline: TQuicInstant): Boolean;
begin
  ADeadline := 0;
  Result := False;
end;

function TScriptedDriver.TryNextConnectionEvent(out AHandle: TQuicConnectionHandle;
  out AEvent: TQuicConnectionEvent): Boolean;
begin
  AHandle := Default(TQuicConnectionHandle);
  AEvent := Default(TQuicConnectionEvent);
  Result := False;
end;

function TScriptedDriver.Connect(ANow: TQuicInstant; const AConfig: IQuicClientConfig;
  const ALocal, ARemote: TQuicAddress; const AServerName: string;
  out AHandle: TQuicConnectionHandle): IQuicConnection;
begin
  AHandle := Default(TQuicConnectionHandle);
  Result := nil;
end;

function TScriptedDriver.TryGetConnection(AHandle: TQuicConnectionHandle;
  out AConnection: IQuicConnection): Boolean;
begin
  AConnection := nil;
  Result := False;
end;

{ TTestQuicEventLoop }

procedure TTestQuicEventLoop.TestTheLoopSendsTheTransmitCodepoint;
const
  Codepoints: array [0 .. 3] of TQuicEcn = (TQuicEcn.Ect0, TQuicEcn.Ect1, TQuicEcn.Ce,
    TQuicEcn.NotEct);
var
  LSocket: IQuicDatagramSocket;
  LMemory: TSupportQuicMemorySocket;
  LDriver: IQuicEndpointDriver;
  LLoop: TQuicEventLoop;
  LI: Int32;
begin
  LSocket := TSupportQuicMemorySocket.Create(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1000));
  LMemory := LSocket as TSupportQuicMemorySocket;
  LDriver := TScriptedDriver.Create(TArray<TQuicEcn>.Create(Codepoints[0], Codepoints[1],
    Codepoints[2], Codepoints[3]));
  LLoop := TQuicEventLoop.Create(LDriver,
    TQuicSingleSocketSet.Create(LSocket) as IQuicDatagramSocketSet);
  try
    LLoop.RunOnce(0);
    CheckEquals(4, LMemory.SendCalls, 'every transmit went');
    for LI := 0 to 3 do
      CheckEquals(Ord(Codepoints[LI]), Ord(LMemory.SentEcn(LI)), 'codepoint ' + IntToStr(LI));
  finally
    LLoop.Free;
  end;
end;

procedure TTestQuicEventLoop.TestAHeldDatagramKeepsItsCodepoint;
var
  LSocket: IQuicDatagramSocket;
  LMemory: TSupportQuicMemorySocket;
  LDriver: IQuicEndpointDriver;
  LLoop: TQuicEventLoop;
  LHeld, LI: Int32;
begin
  LSocket := TSupportQuicMemorySocket.Create(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1000));
  LMemory := LSocket as TSupportQuicMemorySocket;
  LMemory.SetInstant(True);
  LMemory.SetWritable(False);
  LDriver := TScriptedDriver.Create(TArray<TQuicEcn>.Create(TQuicEcn.Ect0, TQuicEcn.NotEct));
  LLoop := TQuicEventLoop.Create(LDriver,
    TQuicSingleSocketSet.Create(LSocket) as IQuicDatagramSocketSet);
  try
    LLoop.RunOnce(0);
    LHeld := LMemory.SendCalls;
    CheckTrue(LHeld >= 1, 'the first was tried and held');
    for LI := 0 to LHeld - 1 do
      CheckEquals(Ord(TQuicEcn.Ect0), Ord(LMemory.SentEcn(LI)), 'marked, each try');
    LMemory.SetWritable(True);
    LLoop.RunOnce(0);
    CheckEquals(LHeld + 2, LMemory.SendCalls, 'held tried again, then the next one');
    CheckEquals(Ord(TQuicEcn.Ect0), Ord(LMemory.SentEcn(LHeld)),
      'the held datagram, still marked');
    CheckEquals(Ord(TQuicEcn.NotEct), Ord(LMemory.SentEcn(LHeld + 1)),
      'the later one, as it was');
  finally
    LLoop.Free;
  end;
end;

procedure TTestQuicEventLoop.TestTheLoopHandsOverTheReceivedCodepoint;
var
  LSocket: IQuicDatagramSocket;
  LMemory: TSupportQuicMemorySocket;
  LDriver: IQuicEndpointDriver;
  LScripted: TScriptedDriver;
  LLoop: TQuicEventLoop;
  LJunk: TBytes;
  LSource: TQuicAddress;
begin
  LSocket := TSupportQuicMemorySocket.Create(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1000));
  LMemory := LSocket as TSupportQuicMemorySocket;
  LMemory.SetInstant(True);
  LDriver := TScriptedDriver.Create(nil);
  LScripted := LDriver as TScriptedDriver;
  LLoop := TQuicEventLoop.Create(LDriver,
    TQuicSingleSocketSet.Create(LSocket) as IQuicDatagramSocketSet);
  try
    LJunk := RepeatByte($40, 20);
    LSource := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 4433);
    LMemory.SetEcn(True);
    LMemory.Deliver(LJunk, LSource, TQuicEcn.Ce);
    LLoop.RunOnce(0);
    CheckEquals(1, LScripted.Received, 'handed over');
    CheckEquals(Ord(TQuicEcn.Ce), Ord(LScripted.ReceivedEcn), 'with its codepoint');
    LMemory.SetEcn(False);
    LMemory.Deliver(LJunk, LSource, TQuicEcn.Ce);
    LLoop.RunOnce(0);
    CheckEquals(2, LScripted.Received, 'the next');
    CheckEquals(Ord(TQuicEcn.NotEct), Ord(LScripted.ReceivedEcn),
      'a socket without the capability reports NotEct');
  finally
    LLoop.Free;
  end;
end;

procedure TTestQuicEventLoop.TestAMemorySocketCarriesACodepointOnlyBetweenCapableSockets;
var
  LFirst, LSecond: IQuicDatagramSocket;
  LSender, LReader: TSupportQuicMemorySocket;
  LData, LBuffer: TBytes;
  LLength: Int32;
  LRemote: TQuicAddress;
  LInfo: TQuicDatagramInfo;

  function Carried(AFirstEcn, ASecondEcn: Boolean): TQuicEcn;
  begin
    LSender.SetEcn(AFirstEcn);
    LReader.SetEcn(ASecondEcn);
    LFirst.TrySend(LData, 0, System.Length(LData), LSecond.LocalAddress, TQuicEcn.Ect0);
    CheckTrue(LSecond.TryReceive(LBuffer, LLength, LRemote, LInfo), 'arrives');
    Result := LInfo.Ecn;
  end;

begin
  LFirst := TSupportQuicMemorySocket.Create(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1000));
  LSender := LFirst as TSupportQuicMemorySocket;
  LSecond := TSupportQuicMemorySocket.Create(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1001));
  LReader := LSecond as TSupportQuicMemorySocket;
  TSupportQuicMemorySocket.Join(LSender, LReader);
  LData := RepeatByte($41, 8);
  LBuffer := RepeatByte(0, 64);
  CheckEquals(Ord(TQuicEcn.NotEct), Ord(Carried(True, False)), 'the reader cannot read it');
  CheckEquals(Ord(TQuicEcn.NotEct), Ord(Carried(False, True)), 'the sender cannot mark it');
  CheckEquals(Ord(TQuicEcn.Ect0), Ord(Carried(True, True)), 'both can');
  CheckTrue(LSender.SentEcn(0) = TQuicEcn.Ect0, 'the socket records what it was given');
  CheckTrue(LSender.SentEcn(1) = TQuicEcn.Ect0, 'also without the capability');
end;

function TTestQuicEventLoop.NewSetup: TSupportQuicEndpointSetup;
begin
  Result := TSupportQuicEndpointSetup.Create(
    TSupportQuicTls.ClientFactory(TSupportQuicTls.ClientBuilder(TSupportQuicTls.EcP256Chain)),
    TSupportQuicTls.ServerFactory(TSupportQuicTls.ServerBuilder(TSupportQuicTls.EcP256Chain)));
end;

function TTestQuicEventLoop.ClientDriver(
  ASetup: TSupportQuicEndpointSetup): IQuicEndpointDriver;
var
  LEndpoint: IQuicEndpoint;
begin
  LEndpoint := TQuicEndpoint.Open(ASetup.ClientEndpointConfig);
  Result := TQuicEndpointDriver.Open(LEndpoint);
end;

function TTestQuicEventLoop.ServerDriver(
  ASetup: TSupportQuicEndpointSetup): IQuicEndpointDriver;
var
  LEndpoint: IQuicEndpoint;
begin
  LEndpoint := TQuicEndpoint.Open(ASetup.ServerEndpointConfig, ASetup.ServerConfig);
  Result := TQuicEndpointDriver.Open(LEndpoint);
end;

procedure TTestQuicEventLoop.TestAHeldDatagramGoesWhenTheSocketIsWritable;
var
  LSetup: TSupportQuicEndpointSetup;
  LSocket: IQuicDatagramSocket;
  LMemory: TSupportQuicMemorySocket;
  LLoop: TQuicEventLoop;
  LHandle: TQuicConnectionHandle;
begin
  LSetup := NewSetup;
  try
    LSocket := TSupportQuicMemorySocket.Create(
      TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1000));
    LMemory := LSocket as TSupportQuicMemorySocket;
    LMemory.SetWritable(False);
    LLoop := TQuicEventLoop.Create(ClientDriver(LSetup),
      TQuicSingleSocketSet.Create(LSocket) as IQuicDatagramSocketSet);
    try
      LLoop.Driver.Connect(LLoop.Clock.Now, LSetup.ClientConfig,
        LSocket.LocalAddress, TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 4433),
        TSupportQuicTls.ServerName,
        LHandle);
      // the socket becomes writable inside the pass's wait for room, so the first try is the only
      // one without room and that wait the only one
      LMemory.SetWritableOnWriteWait;
      LLoop.RunOnce(WaitUs);
      CheckEquals(1, LMemory.SendCallsAtFlip, 'one try while there was no room');
      CheckEquals(1, LMemory.WriteWaitsAtFlip, 'one wait for room');
      CheckTrue(LMemory.SendCalls >= 2, 'the datagram was tried again in the same pass');
      CheckEqualBytes('the same datagram', LMemory.SendData(0), LMemory.SendData(1));
    finally
      LLoop.Free;
    end;
  finally
    LSetup.Free;
  end;
end;

procedure TTestQuicEventLoop.TestAPassTakesAtMostABatch;
var
  LSetup: TSupportQuicEndpointSetup;
  LSocket: IQuicDatagramSocket;
  LMemory: TSupportQuicMemorySocket;
  LLoop: TQuicEventLoop;
  LJunk: TBytes;
  LI: Int32;
begin
  LSetup := NewSetup;
  try
    LSocket := TSupportQuicMemorySocket.Create(
      TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1000));
    LMemory := LSocket as TSupportQuicMemorySocket;
    LLoop := TQuicEventLoop.Create(ClientDriver(LSetup),
      TQuicSingleSocketSet.Create(LSocket) as IQuicDatagramSocketSet);
    try
      LJunk := RepeatByte($40, 40);
      for LI := 1 to TQuicEventLoop.ReceiveBatch + 10 do
        LMemory.Deliver(LJunk, TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 4433));
      LLoop.RunOnce(0);
      CheckEquals(10, LMemory.Waiting, 'a batch was taken');
      LLoop.RunOnce(0);
      CheckEquals(0, LMemory.Waiting, 'the rest at the next pass');
    finally
      LLoop.Free;
    end;
  finally
    LSetup.Free;
  end;
end;

procedure TTestQuicEventLoop.TestAPassSendsAtMostTwoBatchesAndComesBackAtOnce;
const
  // each connection has a ClientHello to send, so more datagrams than a pass takes
  Connections = 3 * TQuicEventLoop.SendBatch;
var
  LSetup: TSupportQuicEndpointSetup;
  LSocket: IQuicDatagramSocket;
  LMemory: TSupportQuicMemorySocket;
  LLoop: TQuicEventLoop;
  LHandle: TQuicConnectionHandle;
  LClock: ISupportQuicManualClock;
  LI: Int32;
begin
  LSetup := NewSetup;
  try
    LSocket := TSupportQuicMemorySocket.Create(
      TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1000));
    LMemory := LSocket as TSupportQuicMemorySocket;
    // the clock stands still, so no timer comes due while the connections are made
    LClock := TSupportQuicManualClock.Create;
    LLoop := TQuicEventLoop.Create(ClientDriver(LSetup),
      TQuicSingleSocketSet.Create(LSocket) as IQuicDatagramSocketSet, LClock);
    try
      for LI := 1 to Connections do
        LLoop.Driver.Connect(LLoop.Clock.Now, LSetup.ClientConfig,
          LSocket.LocalAddress, TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 4433),
          TSupportQuicTls.ServerName, LHandle);
      LLoop.RunOnce(TQuicEventLoop.MaxWait);
      CheckEqualsUInt64(0, LMemory.LastWait, 'no wait with datagrams left to send');
      CheckEquals(2 * TQuicEventLoop.SendBatch, LMemory.SendCalls, 'a batch before and after');
      LLoop.RunOnce(0);
      CheckTrue(LMemory.SendCalls >= Connections, 'the rest at the next pass');
    finally
      LLoop.Free;
    end;
  finally
    LSetup.Free;
  end;
end;

procedure TTestQuicEventLoop.TestAPassWaitsNoLongerThanAsked;
var
  LSetup: TSupportQuicEndpointSetup;
  LSocket: IQuicDatagramSocket;
  LMemory: TSupportQuicMemorySocket;
  LLoop: TQuicEventLoop;
begin
  LSetup := NewSetup;
  try
    LSocket := TSupportQuicMemorySocket.Create(
      TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1000));
    LMemory := LSocket as TSupportQuicMemorySocket;
    // the socket never blocks, and tells how long it was asked to wait
    LMemory.SetInstant(True);
    LLoop := TQuicEventLoop.Create(ClientDriver(LSetup),
      TQuicSingleSocketSet.Create(LSocket) as IQuicDatagramSocketSet);
    try
      LLoop.RunOnce(0);
      CheckEqualsUInt64(0, LMemory.LastWait, 'no wait for none');
      LLoop.RunOnce(200000);
      CheckEqualsUInt64(200000, LMemory.LastWait, 'the time asked for');
      LLoop.RunOnce(High(UInt64));
      CheckEqualsUInt64(TQuicEventLoop.MaxWait, LMemory.LastWait, 'never longer than the cap');
    finally
      LLoop.Free;
    end;
  finally
    LSetup.Free;
  end;
end;

procedure TTestQuicEventLoop.TestAWakeEndsAPass;
var
  LSetup: TSupportQuicEndpointSetup;
  LSocket: IQuicDatagramSocket;
  LLoop: TQuicEventLoop;
begin
  LSetup := NewSetup;
  try
    LSocket := TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0);
    LLoop := TQuicEventLoop.Create(ClientDriver(LSetup),
      TQuicSingleSocketSet.Create(LSocket) as IQuicDatagramSocketSet);
    try
      LSocket.Wake;
      LLoop.RunOnce(TQuicEventLoop.MaxWait);
      // the wake is kept until a wait takes it; the one wait of the pass took it (that a wake
      // ends a wait is the case of the socket)
      CheckFalse(LSocket.Wait(0, False), 'the wait of the pass took the wake');
    finally
      LLoop.Free;
    end;
  finally
    LSetup.Free;
  end;
end;

procedure TTestQuicEventLoop.TestTheServerRoleIsThereOnlyOverAServer;
var
  LSetup: TSupportQuicEndpointSetup;
  LSocket: IQuicDatagramSocket;
  LClient, LServer: TQuicEventLoop;
begin
  LSetup := NewSetup;
  try
    LSocket := TSupportQuicMemorySocket.Create(
      TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1000));
    LClient := TQuicEventLoop.Create(ClientDriver(LSetup),
      TQuicSingleSocketSet.Create(LSocket) as IQuicDatagramSocketSet);
    try
      LServer := TQuicEventLoop.Create(ServerDriver(LSetup),
        TQuicSingleSocketSet.Create(LSocket) as IQuicDatagramSocketSet);
      try
        CheckTrue(LClient.ServerDriver = nil, 'a client has no server role');
        CheckTrue(LServer.ServerDriver <> nil, 'a server has one');
      finally
        LServer.Free;
      end;
    finally
      LClient.Free;
    end;
  finally
    LSetup.Free;
  end;
end;

procedure TTestQuicEventLoop.TestNilArgumentsAreRefused;
var
  LLoop: TQuicEventLoop;
  LRaised: Boolean;
begin
  LRaised := False;
  try
    LLoop := TQuicEventLoop.Create(nil, nil);
    LLoop.Free;
  except
    on E: EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'refused');
end;

procedure TTestQuicEventLoop.TestTheLoopHandlesTheTimersOfAConnection;
var
  LSetup: TSupportQuicEndpointSetup;
  LSocket: IQuicDatagramSocket;
  LMemory: TSupportQuicMemorySocket;
  LLoop: TQuicEventLoop;
  LHandle, LEventHandle: TQuicConnectionHandle;
  LEvent: TQuicConnectionEvent;
  LLost: Boolean;
  LClock: ISupportQuicManualClock;
  LDeadline: TQuicInstant;
  LSends: Int32;
begin
  LSetup := NewSetup;
  try
    LSetup.ClientTransport.WithMaxIdleTimeoutMs(300).WithInitialRttMs(10);
    LSocket := TSupportQuicMemorySocket.Create(
      TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1000));
    LMemory := LSocket as TSupportQuicMemorySocket;
    // the socket never blocks, and tells how long it was asked to wait
    LMemory.SetInstant(True);
    LClock := TSupportQuicManualClock.Create;
    LLoop := TQuicEventLoop.Create(ClientDriver(LSetup),
      TQuicSingleSocketSet.Create(LSocket) as IQuicDatagramSocketSet, LClock);
    try
      // nobody answers: the probes and then the idle timeout are all the loop has to do
      LLoop.Driver.Connect(LLoop.Clock.Now, LSetup.ClientConfig,
        LSocket.LocalAddress, TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 4433),
        TSupportQuicTls.ServerName,
        LHandle);
      LLoop.RunOnce(0);
      LSends := LMemory.SendCalls;
      CheckTrue(LSends > 0, 'the first flight went out');
      CheckTrue(LLoop.Driver.NextTimeout(LDeadline), 'a timer is set');
      CheckTrue(LDeadline > LClock.Now, 'and is not due');
      LLoop.RunOnce(TQuicEventLoop.MaxWait);
      CheckEqualsUInt64(Int64(LDeadline - LClock.Now), LMemory.LastWait,
        'the pass waits for the first timer');
      CheckEquals(LSends, LMemory.SendCalls, 'and sends nothing before it');
      LClock.AdvanceTo(LDeadline);
      LLoop.RunOnce(0);
      CheckTrue(LMemory.SendCalls > LSends, 'a probe went out');
      // past the idle timeout from any activity so far
      LClock.Advance(400 * MicrosPerMilli);
      LLost := False;
      // the clock stands still, so the one pass hands over every timer that is due
      LLoop.RunOnce(0);
      while LLoop.Driver.TryNextConnectionEvent(LEventHandle, LEvent) do
        if LEvent.Kind = TQuicConnectionEventKind.ConnectionLost then
        begin
          LLost := True;
          CheckEquals(Ord(TQuicConnectionErrorKind.IdleTimeout), Ord(LEvent.Error.Kind),
            'the idle timeout');
        end;
      CheckTrue(LLost, 'the connection ended');
    finally
      LLoop.Free;
    end;
  finally
    LSetup.Free;
  end;
end;

procedure TTestQuicEventLoop.TestAPassIsPollInputThenHandleTimeouts;
var
  LSetup: TSupportQuicEndpointSetup;
  LSocket: IQuicDatagramSocket;
  LMemory: TSupportQuicMemorySocket;
  LLoop: TQuicEventLoop;
  LConnection: IQuicConnection;
  LHandle, LEventHandle: TQuicConnectionHandle;
  LEvent: TQuicConnectionEvent;
  LClock: ISupportQuicManualClock;
  LSends, LI: Int32;
begin
  LSetup := NewSetup;
  try
    LSetup.ClientTransport.WithMaxIdleTimeoutMs(100).WithInitialRttMs(1);
    LSocket := TSupportQuicMemorySocket.Create(
      TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1000));
    LMemory := LSocket as TSupportQuicMemorySocket;
    LClock := TSupportQuicManualClock.Create;
    LLoop := TQuicEventLoop.Create(ClientDriver(LSetup),
      TQuicSingleSocketSet.Create(LSocket) as IQuicDatagramSocketSet, LClock);
    try
      LConnection := LLoop.Driver.Connect(LLoop.Clock.Now, LSetup.ClientConfig,
        LSocket.LocalAddress, TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 4433),
        TSupportQuicTls.ServerName,
        LHandle);
      LLoop.PollInput(0);
      LSends := LMemory.SendCalls;
      CheckTrue(LSends > 0, 'what was queued went out');
      // past the idle timeout, so that a timer is due
      LClock.Advance(300 * MicrosPerMilli);
      for LI := 1 to 3 do
        LLoop.PollInput(0);
      CheckTrue(LConnection.State = TQuicConnectionState.Handshaking,
        'the first part hands over no timer');
      // what a host does between the parts is ahead of the due timer
      LConnection.Close(LLoop.Clock.Now, 5, nil);
      LLoop.HandleTimeouts;
      CheckEquals(Ord(TQuicConnectionErrorKind.ApplicationLocal),
        Ord(LConnection.Error.Kind), 'the close came first');
      CheckTrue(LMemory.SendCalls > LSends, 'the second part sends');
      while LLoop.Driver.TryNextConnectionEvent(LEventHandle, LEvent) do
        CheckFalse(LEvent.Kind = TQuicConnectionEventKind.ConnectionLost, 'no idle loss');

      LConnection := LLoop.Driver.Connect(LLoop.Clock.Now, LSetup.ClientConfig,
        LSocket.LocalAddress, TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 4433),
        TSupportQuicTls.ServerName,
        LHandle);
      LLoop.PollInput(0);
      LClock.Advance(300 * MicrosPerMilli);
      LLoop.HandleTimeouts;
      CheckEquals(Ord(TQuicConnectionErrorKind.IdleTimeout), Ord(LConnection.Error.Kind),
        'the second part hands over the timers');
      LConnection := nil;
    finally
      LLoop.Free;
    end;
  finally
    LSetup.Free;
  end;
end;

procedure TTestQuicEventLoop.TestRunOnceIsAPass;
var
  LSetup: TSupportQuicEndpointSetup;
  LSocket: IQuicDatagramSocket;
  LMemory: TSupportQuicMemorySocket;
  LLoop: TQuicEventLoop;
  LConnection: IQuicConnection;
  LHandle: TQuicConnectionHandle;
  LClock: ISupportQuicManualClock;
begin
  LSetup := NewSetup;
  try
    LSetup.ClientTransport.WithMaxIdleTimeoutMs(100).WithInitialRttMs(1);
    LSocket := TSupportQuicMemorySocket.Create(
      TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1000));
    LMemory := LSocket as TSupportQuicMemorySocket;
    LClock := TSupportQuicManualClock.Create;
    LLoop := TQuicEventLoop.Create(ClientDriver(LSetup),
      TQuicSingleSocketSet.Create(LSocket) as IQuicDatagramSocketSet, LClock);
    try
      LConnection := LLoop.Driver.Connect(LLoop.Clock.Now, LSetup.ClientConfig,
        LSocket.LocalAddress, TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 4433),
        TSupportQuicTls.ServerName,
        LHandle);
      LLoop.RunOnce(0);
      CheckTrue(LMemory.SendCalls > 0, 'the first part sends what was queued');
      CheckTrue(LConnection.State = TQuicConnectionState.Handshaking, 'no timer yet');
      // past the idle timeout, so that a timer is due
      LClock.Advance(300 * MicrosPerMilli);
      LLoop.RunOnce(0);
      CheckEquals(Ord(TQuicConnectionErrorKind.IdleTimeout), Ord(LConnection.Error.Kind),
        'the second part hands over the due timer');
      LConnection := nil;
    finally
      LLoop.Free;
    end;
  finally
    LSetup.Free;
  end;
end;

procedure TTestQuicEventLoop.CheckEcho(AFamily: TQuicAddressFamily; ASecondSocket,
  AClientMoves: Boolean);
var
  LSetup: TSupportQuicEndpointSetup;
  LClientSocket, LServerSocket, LTarget, LMoveSocket: IQuicDatagramSocket;
  LClientSet, LServerSet: IQuicDatagramSocketSet;
  LPath: TQuicPathId;
  LProbed, LMoved: Boolean;
  LFirstPart: Int32;
  LClient, LServer: TQuicEventLoop;
  LClientHandle, LServerHandle, LEventHandle: TQuicConnectionHandle;
  LClientConnection, LServerConnection: IQuicConnection;
  LIncoming: IQuicIncoming;
  LEvent: TQuicConnectionEvent;
  LSent, LBack, LChunk: TBytes;
  LStream, LServerStream: UInt64;
  LWritten, LRead, LCount, LI: Int32;
  LOpened, LFinished, LServerFinished, LServerLost: Boolean;
  LEndsAt: Int64;
begin
  LSent := nil;
  SetLength(LSent, EchoSize);
  for LI := 0 to EchoSize - 1 do
    LSent[LI] := Byte(LI * 7 + LI div 251);
  LBack := nil;
  SetLength(LBack, EchoSize);
  LChunk := nil;
  SetLength(LChunk, 8192);
  LSetup := NewSetup;
  try
    LClientSocket := TSupportQuicLoopback.OpenSocket(AFamily, 0);
    LServerSocket := TSupportQuicLoopback.OpenSocket(AFamily, 0);
    LServerSet := TQuicUdpSocketSet.Create(LServerSocket);
    LTarget := LServerSocket;
    if ASecondSocket then
    begin
      LTarget := TSupportQuicLoopback.OpenSocket(AFamily, 0);
      LServerSet.Add(LTarget);
    end;
    LClientSet := TQuicUdpSocketSet.Create(LClientSocket);
    LMoveSocket := nil;
    LFirstPart := EchoSize;
    if AClientMoves then
    begin
      LMoveSocket := TSupportQuicLoopback.OpenSocket(AFamily, 0);
      LClientSet.Add(LMoveSocket);
      LFirstPart := EchoSize div 2;
    end;
    LPath := 0;
    LProbed := False;
    LMoved := False;
    LClient := TQuicEventLoop.Create(ClientDriver(LSetup), LClientSet);
    try
      LServer := TQuicEventLoop.Create(ServerDriver(LSetup), LServerSet);
      try
        LClientConnection := LClient.Driver.Connect(LClient.Clock.Now, LSetup.ClientConfig,
          LClientSocket.LocalAddress, LTarget.LocalAddress, TSupportQuicTls.ServerName,
          LClientHandle);
        LServerConnection := nil;
        LOpened := False;
        LFinished := False;
        LServerFinished := False;
        LServerLost := False;
        LStream := 0;
        LServerStream := 0;
        LRead := 0;
        LEndsAt := TQuicSystemTime.MonotonicMicros + EchoDeadlineUs;
        repeat
          LClient.RunOnce(MicrosPerMilli);
          LServer.RunOnce(MicrosPerMilli);
          while LServer.ServerDriver.TryNextIncoming(LIncoming) do
            LServerConnection := LServer.ServerDriver.Accept(LServer.Clock.Now, LIncoming,
              LServerHandle);
          LIncoming := nil;
          while LServer.Driver.TryNextConnectionEvent(LEventHandle, LEvent) do
            case LEvent.Kind of
              TQuicConnectionEventKind.StreamReadable:
                begin
                  LServerStream := LEvent.StreamId;
                  repeat
                    LCount := LServerConnection.Streams.Read(LServerStream, LChunk, 0,
                      System.Length(LChunk), LServerFinished);
                    if LCount > 0 then
                      CheckEquals(LCount, LServerConnection.Streams.Write(LServerStream, LChunk,
                        0, LCount), 'the server queues what it read');
                  until LCount = 0;
                  if LServerFinished then
                    LServerConnection.Streams.Finish(LServerStream);
                end;
              TQuicConnectionEventKind.ConnectionLost:
                begin
                  CheckEquals(Ord(TQuicConnectionErrorKind.ApplicationPeer),
                    Ord(LEvent.Error.Kind), 'the client closed');
                  LServerLost := True;
                end;
            end;
          while LClient.Driver.TryNextConnectionEvent(LEventHandle, LEvent) do
            case LEvent.Kind of
              TQuicConnectionEventKind.ConnectionLost:
                Fail('the client lost the connection');
              TQuicConnectionEventKind.StreamReadable:
                repeat
                  LCount := LClientConnection.Streams.Read(LStream, LChunk, 0,
                    System.Length(LChunk), LFinished);
                  if LCount > 0 then
                  begin
                    CheckTrue(LRead + LCount <= EchoSize, 'no more than was sent');
                    Move(LChunk[0], LBack[LRead], LCount);
                    Inc(LRead, LCount);
                  end;
                until LCount = 0;
              TQuicConnectionEventKind.PathValidated:
                if AClientMoves and (LEvent.PathId = LPath) then
                begin
                  CheckEquals(Ord(TQuicPathRequestResult.Started),
                    Ord(LClientConnection.Paths.Switch(LClient.Clock.Now, LPath)), 'it moves');
                  CheckEquals(EchoSize - LFirstPart, LClientConnection.Streams.Write(LStream,
                    LSent, LFirstPart, EchoSize - LFirstPart), 'the rest is queued');
                  LClientConnection.Streams.Finish(LStream);
                  LMoved := True;
                end;
            end;
          if AClientMoves and (not LProbed) and LOpened and (LRead = LFirstPart) then
          begin
            CheckEquals(Ord(TQuicPathRequestResult.Started),
              Ord(LClientConnection.Paths.Probe(LClient.Clock.Now, LMoveSocket.LocalAddress,
              LPath)), 'the other socket is probed');
            LProbed := True;
          end;
          if (not LOpened) and (LClientConnection.State = TQuicConnectionState.Established) and
            LClientConnection.Streams.TryOpen(TQuicStreamDirection.Bidirectional, LStream) then
          begin
            LOpened := True;
            LWritten := LClientConnection.Streams.Write(LStream, LSent, 0, LFirstPart);
            CheckEquals(LFirstPart, LWritten, 'all of it is queued');
            if not AClientMoves then
              LClientConnection.Streams.Finish(LStream);
          end;
        until LFinished or (TQuicSystemTime.MonotonicMicros > LEndsAt);
        CheckTrue(LFinished, 'the echo finished');
        CheckEquals(EchoSize, LRead, 'all of it came back');
        CheckTrue(CompareMem(@LSent[0], @LBack[0], EchoSize), 'as it was sent');
        if AClientMoves then
        begin
          CheckTrue(LMoved, 'on the second socket');
          CheckTrue(TConnectionPaths.SameAddress(LServerConnection.Info.Remote,
            LMoveSocket.LocalAddress), 'where the server followed');
        end;
        LClientConnection.Close(LClient.Clock.Now, 0, nil);
        repeat
          LClient.RunOnce(MicrosPerMilli);
          LServer.RunOnce(MicrosPerMilli);
          while LServer.Driver.TryNextConnectionEvent(LEventHandle, LEvent) do
            if LEvent.Kind = TQuicConnectionEventKind.ConnectionLost then
              LServerLost := True;
        until LServerLost or (TQuicSystemTime.MonotonicMicros > LEndsAt);
        CheckTrue(LServerLost, 'the close reaches the server');
        CheckTrue(LServer.UnroutedDatagrams = 0, 'every datagram had its socket');
      finally
        LServer.Free;
      end;
    finally
      LClient.Free;
    end;
  finally
    LSetup.Free;
  end;
end;

procedure TTestQuicEventLoop.TestAStreamGoesOnWhenTheClientMovesToAnotherSocket;
begin
  CheckEcho(TQuicAddressFamily.IPv4, False, True);
end;

procedure TTestQuicEventLoop.TestAStreamEchoesOverIPv4;
begin
  CheckEcho(TQuicAddressFamily.IPv4);
end;

procedure TTestQuicEventLoop.TestAStreamEchoesOverIPv6;
begin
  if CanUseIPv6 then
    CheckEcho(TQuicAddressFamily.IPv6);
end;

procedure TTestQuicEventLoop.TestAServerAnswersFromTheSocketADatagramCameTo;
begin
  CheckEcho(TQuicAddressFamily.IPv4, True);
end;

procedure TTestQuicEventLoop.TestASingleSocketSendsRepliesFromAnyLocalItReports;
var
  LSetup: TSupportQuicEndpointSetup;
  LClientSocket, LServerSocket: IQuicDatagramSocket;
  LClientMemory, LServerMemory: TSupportQuicMemorySocket;
  LClient, LServer: TQuicEventLoop;
  LClientHandle, LServerHandle: TQuicConnectionHandle;
  LClientConnection, LServerConnection: IQuicConnection;
  LIncoming: IQuicIncoming;
  LReported: TQuicAddress;
  LI: Int32;
begin
  LSetup := NewSetup;
  try
    LClientSocket := TSupportQuicMemorySocket.Create(
      TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1000));
    LClientMemory := LClientSocket as TSupportQuicMemorySocket;
    LServerSocket := TSupportQuicMemorySocket.Create(
      TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 4433));
    LServerMemory := LServerSocket as TSupportQuicMemorySocket;
    TSupportQuicMemorySocket.Join(LClientMemory, LServerMemory);
    LClientMemory.SetInstant(True);
    LServerMemory.SetInstant(True);
    // as a socket bound to a wildcard does that reports where a datagram was sent to
    LReported := LServerMemory.LocalAddress;
    LReported.Octets[3] := 2;
    LServerMemory.SetReceivedLocal(LReported);
    LClient := TQuicEventLoop.Create(ClientDriver(LSetup),
      TQuicSingleSocketSet.Create(LClientSocket) as IQuicDatagramSocketSet);
    try
      LServer := TQuicEventLoop.Create(ServerDriver(LSetup),
        TQuicSingleSocketSet.Create(LServerSocket) as IQuicDatagramSocketSet);
      try
        LClientConnection := LClient.Driver.Connect(LClient.Clock.Now, LSetup.ClientConfig,
          LClientSocket.LocalAddress, LServerMemory.LocalAddress, TSupportQuicTls.ServerName,
          LClientHandle);
        LServerConnection := nil;
        for LI := 1 to 100 do
        begin
          LClient.RunOnce(0);
          LServer.RunOnce(0);
          while LServer.ServerDriver.TryNextIncoming(LIncoming) do
            LServerConnection := LServer.ServerDriver.Accept(LServer.Clock.Now, LIncoming,
              LServerHandle);
          LIncoming := nil;
          if LClientConnection.State = TQuicConnectionState.Established then
            Break;
        end;
        CheckTrue(LClientConnection.State = TQuicConnectionState.Established,
          'the replies arrived');
        CheckTrue(LServer.UnroutedDatagrams = 0, 'none dropped');
      finally
        LServer.Free;
      end;
    finally
      LClient.Free;
    end;
  finally
    LSetup.Free;
  end;
end;

{ TTestQuicEventLoopSockets }

procedure TTestQuicEventLoopSockets.SetUp;
begin
  inherited SetUp;
  FFirst := TSupportQuicMemorySocket.Create(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1000));
  FSecond := TSupportQuicMemorySocket.Create(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1001));
end;

procedure TTestQuicEventLoopSockets.TearDown;
begin
  FreeAndNil(FLoop);
  FDriver := nil;
  FSet := nil;
  FFirst := nil;
  FSecond := nil;
  FSizes := nil;
  FRemotes := nil;
  FLocals := nil;
  FEcns := nil;
  inherited TearDown;
end;

function TTestQuicEventLoopSockets.First: TSupportQuicMemorySocket;
begin
  Result := FFirst as TSupportQuicMemorySocket;
end;

function TTestQuicEventLoopSockets.Second: TSupportQuicMemorySocket;
begin
  Result := FSecond as TSupportQuicMemorySocket;
end;

procedure TTestQuicEventLoopSockets.Queue(const ALocal: TQuicAddress; ACount: Int32);
var
  LI, LAt: Int32;
begin
  for LI := 1 to ACount do
  begin
    LAt := System.Length(FSizes);
    SetLength(FSizes, LAt + 1);
    SetLength(FRemotes, LAt + 1);
    SetLength(FLocals, LAt + 1);
    SetLength(FEcns, LAt + 1);
    FSizes[LAt] := 1000;
    FRemotes[LAt] := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 4433);
    FLocals[LAt] := ALocal;
    FEcns[LAt] := TQuicEcn.NotEct;
  end;
end;

procedure TTestQuicEventLoopSockets.Start(AFirstLimit, ASecondLimit: Int32);
begin
  First.SetSegmentLimit(AFirstLimit);
  Second.SetSegmentLimit(ASecondLimit);
  FSet := TSupportQuicMemorySocketSet.Create([FFirst, FSecond]);
  FDriver := TQueuedDriver.Create(FSizes, FRemotes, FLocals, FEcns);
  FLoop := TQuicEventLoop.Create(FDriver, FSet);
end;

procedure TTestQuicEventLoopSockets.CheckSent(ASocket: TSupportQuicMemorySocket;
  const AIndexes: array of Int32);
var
  LI: Int32;
begin
  CheckEquals(System.Length(AIndexes), ASocket.SendCalls, 'the datagrams of the socket');
  for LI := 0 to High(AIndexes) do
    CheckEqualBytes('the datagram', TQueuedDriver.Datagram(AIndexes[LI], FSizes[AIndexes[LI]]),
      ASocket.SendData(LI));
end;

procedure TTestQuicEventLoopSockets.CheckCalls(ASocket: TSupportQuicMemorySocket;
  const AExpected: array of Int32);
var
  LI: Int32;
begin
  CheckEquals(System.Length(AExpected), ASocket.Calls, 'the send calls');
  for LI := 0 to High(AExpected) do
    CheckEquals(AExpected[LI], ASocket.CallSegments(LI), 'call ' + IntToStr(LI));
end;

procedure TTestQuicEventLoopSockets.TestADatagramGoesThroughTheSocketOfItsLocal;
var
  LNone: TQuicAddress;
begin
  LNone := Default(TQuicAddress);
  Queue(Second.LocalAddress);
  Queue(First.LocalAddress);
  Queue(LNone);
  Queue(Second.LocalAddress);
  Start;
  FLoop.RunOnce(0);
  CheckSent(First, [1, 2]);
  CheckSent(Second, [0, 3]);
  CheckTrue(FLoop.UnroutedDatagrams = 0, 'none dropped');
end;

procedure TTestQuicEventLoopSockets.TestADatagramFromAnUnknownLocalIsDropped;
var
  LOtherIp, LOtherPort, LOtherFamily: TQuicAddress;
begin
  LOtherIp := First.LocalAddress;
  LOtherIp.Octets[3] := 2;
  LOtherPort := First.LocalAddress;
  LOtherPort.Port := 1002;
  LOtherFamily := First.LocalAddress;
  LOtherFamily.Family := TQuicAddressFamily.IPv6;
  Queue(LOtherIp);
  Queue(LOtherPort);
  Queue(LOtherFamily);
  Queue(Second.LocalAddress);
  Start(32, 32);
  FLoop.RunOnce(0);
  CheckSent(First, []);
  CheckSent(Second, [3]);
  CheckTrue(FLoop.UnroutedDatagrams = 3, 'each counted');
end;

procedure TTestQuicEventLoopSockets.TestAHeldBatchWhoseSocketIsRemovedIsDropped;
begin
  Queue(Second.LocalAddress, 3);
  Queue(First.LocalAddress);
  Start(32, 32);
  Second.SetWritable(False);
  FLoop.RunOnce(0);
  CheckSent(Second, []);
  CheckTrue(FLoop.UnroutedDatagrams = 0, 'held, not dropped');
  FSet.Remove(Second.LocalAddress);
  FLoop.RunOnce(0);
  CheckTrue(FLoop.UnroutedDatagrams = 3, 'every datagram of the batch');
  CheckSent(First, [3]);
end;

procedure TTestQuicEventLoopSockets.TestEachSocketSegmentsAsItCan;
begin
  Queue(First.LocalAddress, 3);
  Queue(Second.LocalAddress, 3);
  Queue(First.LocalAddress, 2);
  Start(32, 1);
  FLoop.RunOnce(0);
  CheckCalls(First, [3, 2]);
  CheckCalls(Second, [1, 1, 1]);
  CheckSent(First, [0, 1, 2, 6, 7]);
  CheckSent(Second, [3, 4, 5]);
end;

procedure TTestQuicEventLoopSockets.TestAHeldDatagramWaitsForRoomOnItsSocket;
var
  LSet: TSupportQuicMemorySocketSet;
begin
  Queue(Second.LocalAddress, 2);
  Queue(First.LocalAddress);
  Start(1, 32);
  LSet := FSet as TSupportQuicMemorySocketSet;
  Second.SetWritable(False);
  FLoop.RunOnce(0);
  CheckEquals(1, LSet.LastWriteIndex, 'room is asked of the socket of the held datagram');
  CheckSent(Second, []);
  CheckSent(First, []);
  Second.SetWritableOnWriteWait;
  FLoop.RunOnce(0);
  CheckSent(Second, [0, 1]);
  CheckSent(First, [2]);
  FLoop.RunOnce(0);
  CheckEquals(-1, LSet.LastWriteIndex, 'no room asked with nothing held');
end;

procedure TTestQuicEventLoopSockets.TestAPassReadsEverySocketInTurn;
var
  LDriver: TQueuedDriver;
  LData: TBytes;
  LSource: TQuicAddress;
  LI, LFromSecond: Int32;
begin
  Start;
  LDriver := FDriver as TQueuedDriver;
  LData := TQueuedDriver.Datagram(0, 10);
  LSource := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 4433);
  for LI := 1 to TQuicEventLoop.ReceiveBatch + 5 do
    First.Deliver(LData, LSource);
  for LI := 1 to 3 do
    Second.Deliver(LData, LSource);
  FLoop.RunOnce(0);
  CheckEquals(TQuicEventLoop.ReceiveBatch, System.Length(LDriver.ReceivedOn),
    'the sockets share the batch');
  LFromSecond := 0;
  for LI := 0 to 5 do
    if LDriver.ReceivedOn[LI].Port = 1001 then
      Inc(LFromSecond);
  CheckEquals(3, LFromSecond, 'one from each in turn');
  CheckEquals(8, First.Waiting, 'the rest wait');
  FLoop.RunOnce(0);
  CheckEquals(TQuicEventLoop.ReceiveBatch + 8, System.Length(LDriver.ReceivedOn),
    'the next pass takes them');
end;

{ TTestQuicSocketSets }

function TTestQuicSocketSets.OpenUdp: IQuicDatagramSocket;
begin
  Result := TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0);
end;

procedure TTestQuicSocketSets.Send(const AFrom, ATo: IQuicDatagramSocket);
var
  LData: TBytes;
begin
  LData := nil;
  SetLength(LData, 1);
  CheckEquals(Ord(TQuicDatagramSendStatus.Sent),
    Ord(AFrom.TrySend(LData, 0, 1, ATo.LocalAddress, TQuicEcn.NotEct)), 'sent');
end;

procedure TTestQuicSocketSets.Take(const ASocket: IQuicDatagramSocket);
var
  LData: TBytes;
  LLength: Int32;
  LRemote: TQuicAddress;
  LInfo: TQuicDatagramInfo;
begin
  LData := nil;
  SetLength(LData, 16);
  CheckTrue(ASocket.TryReceive(LData, LLength, LRemote, LInfo), 'the datagram is there');
end;

procedure TTestQuicSocketSets.CheckReadable(const AExpected: array of Boolean;
  const AReadable: TArray<Boolean>; const AMessage: string);
var
  LI: Int32;
begin
  CheckEquals(System.Length(AExpected), System.Length(AReadable), AMessage + ': entries');
  for LI := 0 to High(AExpected) do
    CheckEquals(AExpected[LI], AReadable[LI], AMessage + ': socket ' + IntToStr(LI));
end;

procedure TTestQuicSocketSets.TestASetNamesTheSocketsThatReadInBatches;
var
  LFirst, LSecond, LPlain: IQuicDatagramSocket;
  LSet: IQuicDatagramSocketSet;
  LRaised: Boolean;
begin
  LFirst := OpenUdp;
  LSecond := OpenUdp;
  LSet := TQuicUdpSocketSet.Create(LFirst) as IQuicDatagramSocketSet;
  LSet.Add(LSecond);
  CheckTrue(LSet.Batched(0) as TQuicUdpSocket = LFirst as TQuicUdpSocket, 'the first');
  CheckTrue(LSet.Batched(1) as TQuicUdpSocket = LSecond as TQuicUdpSocket, 'the second');
  LRaised := False;
  try
    LSet.Batched(2);
  except
    on E: EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'no third');
  LSet.Remove(LFirst.LocalAddress);
  CheckTrue(LSet.Batched(0) as TQuicUdpSocket = LSecond as TQuicUdpSocket,
    'the second moved up');
  LSet.Close;
  LSet := TQuicSingleSocketSet.Create(OpenUdp) as IQuicDatagramSocketSet;
  CheckTrue(LSet.Batched(0) <> nil, 'the single set names one');
  LSet.Close;
  LPlain := TSupportQuicPlainSocket.Create(OpenUdp);
  LSet := TQuicSingleSocketSet.Create(LPlain) as IQuicDatagramSocketSet;
  CheckTrue(LSet.Batched(0) = nil, 'none over a plain socket');
  LSet.Close;
end;

procedure TTestQuicSocketSets.TestTheSingleSetHoldsItsSocket;
var
  LSocket: IQuicDatagramSocket;
  LSet: IQuicDatagramSocketSet;
begin
  LSocket := TSupportQuicMemorySocket.Create(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1000));
  LSet := TQuicSingleSocketSet.Create(LSocket);
  CheckEquals(1, LSet.Count);
  CheckTrue(LSet.Socket(0) = LSocket, 'the socket');
  CheckEquals(0, LSet.IndexOf(TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1001)),
    'whatever the local, the one socket');
  CheckTrue(LSet.Segmented(0) <> nil, 'one that segments is told apart');
  LSet := TQuicSingleSocketSet.Create(
    TSupportQuicPlainSocket.Create(LSocket) as IQuicDatagramSocket);
  CheckTrue(LSet.Segmented(0) = nil, 'and one that does not');
  try
    LSet.Socket(1);
    Fail('expected an argument error for an index past the end');
  except
    on E: EQuicArgumentException do ;
  end;
  try
    LSet.Segmented(-1);
    Fail('expected an argument error for a negative index');
  except
    on E: EQuicArgumentException do ;
  end;
  try
    LSet := TQuicSingleSocketSet.Create(nil);
    Fail('expected an argument error for nil');
  except
    on E: EQuicArgumentException do ;
  end;
end;

procedure TTestQuicSocketSets.TestTheSingleSetTakesNoOtherSocket;
var
  LSet: IQuicDatagramSocketSet;
  LOther: IQuicDatagramSocket;
begin
  LSet := TQuicSingleSocketSet.Create(TSupportQuicMemorySocket.Create(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1000)) as IQuicDatagramSocket);
  LOther := TSupportQuicMemorySocket.Create(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1001));
  try
    LSet.Add(LOther);
    Fail('expected a second socket to be refused');
  except
    on E: EQuicNotSupportedException do ;
  end;
  try
    LSet.Add(nil);
    Fail('expected an argument error for nil');
  except
    on E: EQuicArgumentException do ;
  end;
  try
    LSet.Remove(LSet.Socket(0).LocalAddress);
    Fail('expected the only socket to stay');
  except
    on E: EQuicArgumentException do ;
  end;
  CheckEquals(1, LSet.Count);
end;

procedure TTestQuicSocketSets.TestTheSingleSetWaitsAndWakesWithItsSocket;
var
  LSocket: IQuicDatagramSocket;
  LMemory: TSupportQuicMemorySocket;
  LSet: IQuicDatagramSocketSet;
  LReadable: TArray<Boolean>;
begin
  LSocket := TSupportQuicMemorySocket.Create(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1000));
  LMemory := LSocket as TSupportQuicMemorySocket;
  LMemory.SetInstant(True);
  LMemory.SetWritable(False);
  LSet := TQuicSingleSocketSet.Create(LSocket);
  LReadable := nil;
  CheckFalse(LSet.Wait(7, -1, LReadable), 'nothing yet');
  CheckEqualsUInt64(7, LMemory.LastWait, 'the time asked');
  try
    LSet.Wait(0, 1, LReadable);
    Fail('expected an argument error for room of no socket');
  except
    on E: EQuicArgumentException do ;
  end;
  try
    LSet.Wait(0, -2, LReadable);
    Fail('expected an argument error for an index below none');
  except
    on E: EQuicArgumentException do ;
  end;
  CheckReadable([True], LReadable, 'listed, readable or not');
  LSet.Wake;
  CheckTrue(LSet.Wait(0, -1, LReadable), 'woken');
  LMemory.SetWritableOnWriteWait;
  CheckTrue(LSet.Wait(0, 0, LReadable), 'room asked and given');
  LSet.Close;
  CheckEquals(1, LMemory.CloseCalls, 'closed');
end;

procedure TTestQuicSocketSets.TestTheUdpSetRefusesWhatItCannotHold;
var
  LFirst, LMemory, LClosed: IQuicDatagramSocket;
  LSet: IQuicDatagramSocketSet;
begin
  LFirst := OpenUdp;
  LMemory := TSupportQuicMemorySocket.Create(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 1000));
  try
    LSet := TQuicUdpSocketSet.Create(LMemory);
    Fail('expected a socket of another kind to be refused');
  except
    on E: EQuicNotSupportedException do ;
  end;
  try
    LSet := TQuicUdpSocketSet.Create(nil);
    Fail('expected an argument error for nil');
  except
    on E: EQuicArgumentException do ;
  end;
  LSet := TQuicUdpSocketSet.Create(LFirst);
  CheckTrue(LSet.Segmented(0) <> nil, 'a UDP socket may segment');
  try
    LSet.Add(LMemory);
    Fail('expected a socket of another kind to be refused');
  except
    on E: EQuicNotSupportedException do ;
  end;
  try
    LSet.Add(nil);
    Fail('expected an argument error for nil');
  except
    on E: EQuicArgumentException do ;
  end;
  try
    LSet.Add(LFirst);
    Fail('expected a second socket on the address to be refused');
  except
    on E: EQuicArgumentException do ;
  end;
  LClosed := OpenUdp;
  LClosed.Close;
  try
    LSet.Add(LClosed);
    Fail('expected a closed socket to be refused');
  except
    on E: EQuicArgumentException do ;
  end;
  try
    LSet.Socket(1);
    Fail('expected an argument error for an index past the end');
  except
    on E: EQuicArgumentException do ;
  end;
  try
    LSet.Segmented(-1);
    Fail('expected an argument error for a negative index');
  except
    on E: EQuicArgumentException do ;
  end;
  CheckEquals(1, LSet.Count);
end;

procedure TTestQuicSocketSets.TestTheUdpSetHoldsAtMostMaxSockets;
var
  LSet: IQuicDatagramSocketSet;
  LLast, LSender: IQuicDatagramSocket;
  LReadable: TArray<Boolean>;
  LI: Int32;
begin
  LSet := TQuicUdpSocketSet.Create(OpenUdp);
  for LI := 2 to TQuicUdpSocketSet.MaxSockets do
  begin
    LLast := OpenUdp;
    LSet.Add(LLast);
  end;
  CheckEquals(TQuicUdpSocketSet.MaxSockets, LSet.Count);
  try
    LSet.Add(OpenUdp);
    Fail('expected the full set to refuse a socket');
  except
    on E: EQuicNotSupportedException do ;
  end;
  // the last of a full set is waited on as any other
  LSender := OpenUdp;
  Send(LSender, LLast);
  LReadable := nil;
  CheckTrue(LSet.Wait(WaitUs, -1, LReadable), 'it came');
  CheckTrue(LReadable[TQuicUdpSocketSet.MaxSockets - 1], 'to the last socket');
end;

procedure TTestQuicSocketSets.TestRemovingASocketClosesItAndKeepsTheRest;
var
  LFirst, LSecond, LThird, LSender: IQuicDatagramSocket;
  LSet: IQuicDatagramSocketSet;
  LReadable: TArray<Boolean>;
  LRemoved, LNone: TQuicAddress;
begin
  LNone := Default(TQuicAddress);
  LFirst := OpenUdp;
  LSecond := OpenUdp;
  LThird := OpenUdp;
  LSender := OpenUdp;
  LSet := TQuicUdpSocketSet.Create(LFirst);
  LSet.Add(LSecond);
  LSet.Add(LThird);
  LRemoved := LSecond.LocalAddress;
  LSet.Remove(LRemoved);
  CheckEquals(2, LSet.Count);
  CheckTrue(LSet.Socket(1) = LThird, 'the third moved up');
  // the port is free only once the socket is closed
  TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, LRemoved.Port).Close;
  Send(LSender, LThird);
  LReadable := nil;
  CheckTrue(LSet.Wait(WaitUs, -1, LReadable), 'it came');
  CheckReadable([False, True], LReadable, 'the third');
  try
    LSet.Remove(LRemoved);
    Fail('expected an argument error for an address of no socket');
  except
    on E: EQuicArgumentException do ;
  end;
  try
    LSet.Remove(LNone);
    Fail('expected an argument error for no address');
  except
    on E: EQuicArgumentException do ;
  end;
  CheckEquals(2, LSet.Count);
  LSet.Remove(LFirst.LocalAddress);
  CheckTrue(LSet.Socket(0) = LThird, 'the third is the first now');
  CheckEquals(0, LSet.IndexOf(LThird.LocalAddress), 'found where it is');
  CheckEquals(-1, LSet.IndexOf(LRemoved), 'no socket for a removed address');
  CheckEquals(0, LSet.IndexOf(LNone), 'none named: the first');
  try
    LSet.Remove(LThird.LocalAddress);
    Fail('expected the only socket to stay');
  except
    on E: EQuicArgumentException do ;
  end;
  CheckEquals(1, LSet.Count);
end;

procedure TTestQuicSocketSets.TestAWaitListsTheSocketsWithDatagrams;
var
  LFirst, LSecond, LSender: IQuicDatagramSocket;
  LSet: IQuicDatagramSocketSet;
  LReadable: TArray<Boolean>;
begin
  LFirst := OpenUdp;
  LSecond := OpenUdp;
  LSender := OpenUdp;
  LSet := TQuicUdpSocketSet.Create(LFirst);
  LSet.Add(LSecond);
  LReadable := nil;
  CheckFalse(LSet.Wait(ShortWaitUs, -1, LReadable), 'the time elapsed');
  CheckReadable([False, False], LReadable, 'neither');
  Send(LSender, LSecond);
  CheckTrue(LSet.Wait(WaitUs, -1, LReadable), 'readable');
  CheckReadable([False, True], LReadable, 'the second');
  Take(LSecond);
  Send(LSender, LFirst);
  CheckTrue(LSet.Wait(WaitUs, -1, LReadable), 'readable');
  CheckReadable([True, False], LReadable, 'the first');
  Take(LFirst);
  CheckFalse(LSet.Wait(ShortWaitUs, -1, LReadable), 'all taken');
end;

procedure TTestQuicSocketSets.TestAWakeEndsTheWaitOfTheUdpSet;
var
  LSet: IQuicDatagramSocketSet;
  LReadable: TArray<Boolean>;
  LStarted: Int64;
begin
  LSet := TQuicUdpSocketSet.Create(OpenUdp);
  LSet.Wake;
  LReadable := nil;
  LStarted := TQuicSystemTime.MonotonicMicros;
  CheckTrue(LSet.Wait(WaitUs, -1, LReadable), 'woken');
  CheckTrue(TQuicSystemTime.MonotonicMicros - LStarted < WaitUs, 'before the time');
  CheckReadable([False], LReadable, 'nothing to read');
  CheckFalse(LSet.Wait(ShortWaitUs, -1, LReadable), 'the wake is taken');
end;

procedure TTestQuicSocketSets.TestAWaitAsksRoomOfOneSocket;
var
  LSet: IQuicDatagramSocketSet;
  LReadable: TArray<Boolean>;
begin
  LSet := TQuicUdpSocketSet.Create(OpenUdp);
  LSet.Add(OpenUdp);
  LReadable := nil;
  CheckTrue(LSet.Wait(WaitUs, 1, LReadable), 'a UDP socket has room');
  CheckReadable([False, True], LReadable, 'ready, being the one asked for room');
  try
    LSet.Wait(0, 2, LReadable);
    Fail('expected an argument error for room of no socket');
  except
    on E: EQuicArgumentException do ;
  end;
end;

{ TQuicUdpSocketTestBase: batched reads }

procedure TQuicUdpSocketTestBase.ReceiveRuns(const ASocket: IQuicBatchReceiveDatagramSocket;
  ACount: Int32; out ADatagrams: TArray<TBytes>; out AEcns: TArray<TQuicEcn>;
  out AJoined: Boolean);
var
  LBuffer: TBytes;
  LRuns: array [0 .. 7] of TQuicReceivedRun;
  LCount, LI, LAt, LLength, LHeld: Int32;
  LEndsAt: Int64;
begin
  ADatagrams := nil;
  AEcns := nil;
  AJoined := False;
  LBuffer := nil;
  SetLength(LBuffer, ASocket.BatchBufferSize);
  LEndsAt := TQuicSystemTime.MonotonicMicros + WaitUs;
  repeat
    if not ASocket.TryReceiveBatch(LBuffer, LRuns, LCount) then
    begin
      ASocket.Wait(ShortWaitUs, False);
      Continue;
    end;
    for LI := 0 to LCount - 1 do
    begin
      CheckSameAddress(ASocket.LocalAddress, LRuns[LI].Info.Local, 'the run names the socket');
      AJoined := AJoined or (LRuns[LI].Length > LRuns[LI].SegmentSize);
      LAt := 0;
      repeat
        LLength := LRuns[LI].Length - LAt;
        if (LRuns[LI].SegmentSize > 0) and (LLength > LRuns[LI].SegmentSize) then
          LLength := LRuns[LI].SegmentSize;
        LHeld := System.Length(ADatagrams);
        SetLength(ADatagrams, LHeld + 1);
        SetLength(AEcns, LHeld + 1);
        ADatagrams[LHeld] := System.Copy(LBuffer, LRuns[LI].Offset + LAt, LLength);
        AEcns[LHeld] := LRuns[LI].Info.Ecn;
        Inc(LAt, LLength);
      until LAt >= LRuns[LI].Length;
    end;
  until (System.Length(ADatagrams) >= ACount) or (TQuicSystemTime.MonotonicMicros > LEndsAt);
  CheckEquals(ACount, System.Length(ADatagrams), 'the datagrams read');
end;

procedure TQuicUdpSocketTestBase.TestCoalescedReceiveSplitsIntoDatagrams;
const
  Segment = 1200;
  Total = 5 * Segment + 300;
var
  LFirst: IQuicSegmentedDatagramSocket;
  LSecond: IQuicDatagramSocket;
  LBatched: IQuicBatchReceiveDatagramSocket;
  LData, LBuffer: TBytes;
  LDatagrams: TArray<TBytes>;
  LEcns: TArray<TQuicEcn>;
  LRuns: array [0 .. 0] of TQuicReceivedRun;
  LCount, LI: Int32;
  LJoined, LMarks: Boolean;
begin
  LFirst := TQuicUdpSocket.Open(TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0))
    as IQuicSegmentedDatagramSocket;
  LSecond := Open(TQuicAddressFamily.IPv4);
  LBatched := LSecond as IQuicBatchReceiveDatagramSocket;
  if (LFirst.SegmentLimit = 1) or (LBatched.BatchBufferSize = 0) then
  begin
    NotRun('the system does not segment a send or join what it receives');
    Exit;
  end;
  // the first read is what turns joining on
  LBuffer := nil;
  SetLength(LBuffer, LBatched.BatchBufferSize);
  CheckFalse(LBatched.TryReceiveBatch(LBuffer, LRuns, LCount), 'nothing yet');
  CheckEquals(0, LCount, 'no run');
  LData := TSupportQuicNetStreams.Pattern(Total + 7, 13);
  LMarks := (TQuicDatagramSocketCapability.Ecn in LFirst.Capabilities) and
    (TQuicDatagramSocketCapability.Ecn in LSecond.Capabilities);
  CheckEquals(Ord(TQuicDatagramSendStatus.Sent), Ord(LFirst.TrySendSegments(LData, 7, Total,
    Segment, LSecond.LocalAddress, TQuicEcn.Ect0)), 'sent');
  ReceiveRuns(LBatched, 6, LDatagrams, LEcns, LJoined);
  for LI := 0 to 5 do
  begin
    CheckEqualBytes('its bytes ' + IntToStr(LI),
      System.Copy(LData, 7 + LI * Segment, Segment), LDatagrams[LI]);
    if LMarks then
      CheckEquals(Ord(TQuicEcn.Ect0), Ord(LEcns[LI]), 'its codepoint');
  end;
  if not LJoined then
    NotRun('the system did not join the datagrams');
end;

procedure TQuicUdpSocketTestBase.TestReceiveCoalescingOff;
const
  Segment = 1200;
var
  LFirst: IQuicSegmentedDatagramSocket;
  LSecond: IQuicDatagramSocket;
  LBatched: IQuicBatchReceiveDatagramSocket;
  LData, LGot: TBytes;
  LDatagrams: TArray<TBytes>;
  LEcns: TArray<TQuicEcn>;
  LRemote: TQuicAddress;
  LInfo: TQuicDatagramInfo;
  LI: Int32;
  LJoined: Boolean;
begin
  LFirst := TQuicUdpSocket.Open(TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0))
    as IQuicSegmentedDatagramSocket;
  LSecond := WithoutCoalescing;
  LBatched := LSecond as IQuicBatchReceiveDatagramSocket;
  CheckEquals(TQuicUdpOs.ReceiveMessages > 1, LBatched.BatchBufferSize > 0,
    'a batched read is left only where a call takes several messages');
  LData := TSupportQuicNetStreams.Pattern(3 * Segment, 17);
  if LFirst.SegmentLimit > 1 then
  begin
    CheckEquals(Ord(TQuicDatagramSendStatus.Sent), Ord(LFirst.TrySendSegments(LData, 0,
      3 * Segment, Segment, LSecond.LocalAddress, TQuicEcn.NotEct)), 'sent');
    if LBatched.BatchBufferSize > 0 then
    begin
      ReceiveRuns(LBatched, 3, LDatagrams, LEcns, LJoined);
      CheckFalse(LJoined, 'not joined');
    end
    else
      for LI := 0 to 2 do
      begin
        CheckTrue(ReceiveInfo(LSecond, WaitUs, LGot, LRemote, LInfo), 'one datagram');
        CheckEqualBytes('its bytes', System.Copy(LData, LI * Segment, Segment), LGot);
      end;
  end;
  // TryReceive serves a socket that joins nothing
  CheckEquals(Ord(TQuicDatagramSendStatus.Sent), Ord(LFirst.TrySend(LData, 0, Segment,
    LSecond.LocalAddress, TQuicEcn.NotEct)), 'sent');
  CheckTrue(ReceiveInfo(LSecond, WaitUs, LGot, LRemote, LInfo), 'by TryReceive');
  CheckEqualBytes('its bytes', System.Copy(LData, 0, Segment), LGot);
end;

procedure TQuicUdpSocketTestBase.TestASocketThatJoinsReceivesRefusesTryReceive;
var
  LSocket: IQuicDatagramSocket;
  LBatched: IQuicBatchReceiveDatagramSocket;
  LBuffer: TBytes;
  LRuns: array [0 .. 0] of TQuicReceivedRun;
  LCount, LLength: Int32;
  LRemote: TQuicAddress;
  LInfo: TQuicDatagramInfo;
  LRaised: Boolean;
begin
  LSocket := Open(TQuicAddressFamily.IPv4);
  if not TQuicUdpOs.CanCoalesce((LSocket as TQuicUdpSocket).Handle) then
  begin
    NotRun('the system does not join what it receives');
    Exit;
  end;
  LBatched := LSocket as IQuicBatchReceiveDatagramSocket;
  LBuffer := nil;
  SetLength(LBuffer, LBatched.BatchBufferSize);
  // before a batched read it is read either way
  CheckFalse(LSocket.TryReceive(LBuffer, LLength, LRemote, LInfo), 'nothing by TryReceive');
  CheckFalse(LBatched.TryReceiveBatch(LBuffer, LRuns, LCount), 'nothing by batch');
  LRaised := False;
  try
    LSocket.TryReceive(LBuffer, LLength, LRemote, LInfo);
  except
    on E: EQuicNotSupportedException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'TryReceive is refused');
  LSocket := WithoutCoalescing;
  CheckFalse(LSocket.TryReceive(LBuffer, LLength, LRemote, LInfo),
    'a socket that joins nothing is read by TryReceive');
end;

procedure TQuicUdpSocketTestBase.TestSeveralDatagramsComeInOneRead;
var
  LFirst, LSecond: IQuicDatagramSocket;
  LBatched: IQuicBatchReceiveDatagramSocket;
  LData, LBuffer: TBytes;
  LRuns: array [0 .. 7] of TQuicReceivedRun;
  LCount, LI, LSize, LTaken, LMost: Int32;
  LEndsAt: Int64;
begin
  LFirst := Open(TQuicAddressFamily.IPv4);
  LSecond := WithoutCoalescing;
  LBatched := LSecond as IQuicBatchReceiveDatagramSocket;
  if TQuicUdpOs.ReceiveMessages = 1 then
  begin
    NotRun('the system reads one message to a call');
    Exit;
  end;
  LData := TSupportQuicNetStreams.Pattern(3000, 19);
  for LI := 0 to 2 do
    CheckEquals(Ord(TQuicDatagramSendStatus.Sent), Ord(LFirst.TrySend(LData, LI,
      900 + 100 * LI, LSecond.LocalAddress, TQuicEcn.NotEct)), 'sent');
  LBuffer := nil;
  SetLength(LBuffer, LBatched.BatchBufferSize);
  // time for all three to be queued, so that one call can take them
  CheckTrue(LSecond.Wait(WaitUs, False), 'readable');
  Sleep(50);
  LTaken := 0;
  LMost := 0;
  LEndsAt := TQuicSystemTime.MonotonicMicros + WaitUs;
  repeat
    if not LBatched.TryReceiveBatch(LBuffer, LRuns, LCount) then
    begin
      LSecond.Wait(ShortWaitUs, False);
      Continue;
    end;
    if LCount > LMost then
      LMost := LCount;
    for LI := 0 to LCount - 1 do
    begin
      LSize := 900 + 100 * LTaken;
      CheckEquals(LSize, LRuns[LI].Length, 'its length');
      CheckEquals(LSize, LRuns[LI].SegmentSize, 'one datagram');
      CheckEqualBytes('its bytes', System.Copy(LData, LTaken, LSize),
        System.Copy(LBuffer, LRuns[LI].Offset, LRuns[LI].Length));
      CheckSameAddress(LFirst.LocalAddress, LRuns[LI].Info.Remote, 'its source');
      Inc(LTaken);
    end;
  until (LTaken >= 3) or (TQuicSystemTime.MonotonicMicros > LEndsAt);
  CheckEquals(3, LTaken, 'all three');
  CheckTrue(LMost > 1, 'one read took several');
end;

procedure TQuicUdpSocketTestBase.TestABatchedReadTakesNoMoreMessagesThanItsRoom;
var
  LFirst, LSecond: IQuicDatagramSocket;
  LBatched: IQuicBatchReceiveDatagramSocket;
  LData, LBuffer: TBytes;
  LRuns: array [0 .. 0] of TQuicReceivedRun;
  LCount, LI: Int32;
begin
  LFirst := Open(TQuicAddressFamily.IPv4);
  LSecond := Open(TQuicAddressFamily.IPv4);
  LBatched := LSecond as IQuicBatchReceiveDatagramSocket;
  LData := TSupportQuicNetStreams.Pattern(100, 23);
  for LI := 0 to 2 do
    CheckEquals(Ord(TQuicDatagramSendStatus.Sent), Ord(LFirst.TrySend(LData, 0, 100 - LI,
      LSecond.LocalAddress, TQuicEcn.NotEct)), 'sent');
  LBuffer := nil;
  SetLength(LBuffer, 8 * 65535);
  CheckTrue(LSecond.Wait(WaitUs, False), 'readable');
  Sleep(50);
  // one run of room: one message a call, the others stay queued
  for LI := 0 to 2 do
  begin
    CheckTrue(LSecond.Wait(WaitUs, False), 'still readable');
    CheckTrue(LBatched.TryReceiveBatch(LBuffer, LRuns, LCount), 'read');
    CheckEquals(1, LCount, 'one run');
    CheckEquals(100 - LI, LRuns[0].Length, 'the next datagram');
  end;
end;

procedure TQuicUdpSocketTestBase.CheckBatchedCodepoints(AFamily: TQuicAddressFamily);
var
  LFirst, LSecond: IQuicDatagramSocket;
  LData: TBytes;
  LSent: array [0 .. 2] of TQuicEcn;
  LDatagrams: TArray<TBytes>;
  LEcns: TArray<TQuicEcn>;
  LExpected: TQuicEcn;
  LJoined, LEcn: Boolean;
  LI: Int32;
begin
  LFirst := Open(AFamily);
  LSecond := Open(AFamily);
  if (LSecond as IQuicBatchReceiveDatagramSocket).BatchBufferSize = 0 then
  begin
    NotRun('the system reads one message to a call');
    Exit;
  end;
  LEcn := (TQuicDatagramSocketCapability.Ecn in LFirst.Capabilities) and
    (TQuicDatagramSocketCapability.Ecn in LSecond.Capabilities);
  LSent[0] := TQuicEcn.Ect0;
  LSent[1] := TQuicEcn.Ce;
  if not TQuicUdpOs.CanSendCe then
    LSent[1] := TQuicEcn.Ect1;
  LSent[2] := TQuicEcn.NotEct;
  LData := TSupportQuicNetStreams.Pattern(40, 29);
  for LI := 0 to 2 do
    CheckEquals(Ord(TQuicDatagramSendStatus.Sent), Ord(LFirst.TrySend(LData, 0, 40 - LI,
      LSecond.LocalAddress, LSent[LI])), 'sent');
  Sleep(50);
  ReceiveRuns(LSecond as IQuicBatchReceiveDatagramSocket, 3, LDatagrams, LEcns, LJoined);
  for LI := 0 to 2 do
  begin
    CheckEquals(40 - LI, System.Length(LDatagrams[LI]), 'in order');
    LExpected := TQuicEcn.NotEct;
    if LEcn then
      LExpected := LSent[LI];
    CheckEquals(Ord(LExpected), Ord(LEcns[LI]), Format('the codepoint of datagram %d', [LI]));
  end;
  if not LEcn then
    NotRun('the socket has no Ecn capability on this system; its datagrams stay unmarked');
end;

procedure TQuicUdpSocketTestBase.TestABatchedReadTakesEachIPv4Codepoint;
begin
  CheckBatchedCodepoints(TQuicAddressFamily.IPv4);
end;

procedure TQuicUdpSocketTestBase.TestABatchedReadTakesEachIPv6Codepoint;
begin
  if not CanUseIPv6 then
    Exit;
  CheckBatchedCodepoints(TQuicAddressFamily.IPv6);
end;

procedure TQuicUdpSocketTestBase.TestABatchedReadOfADualStackSocketTakesIPv4;
var
  LDual: IQuicDatagramSocket;
  LBatched: IQuicBatchReceiveDatagramSocket;
  LData: TBytes;
  LDatagrams: TArray<TBytes>;
  LEcns: TArray<TQuicEcn>;
  LJoined: Boolean;
begin
  if not CanUseIPv6 then
    Exit;
  if not SystemAllowsDualStack then
  begin
    NotRun('the IPv6 socket takes no IPv4 datagram here (it is IPv6-only)');
    Exit;
  end;
  if not TQuicUdpOs.CanMark(True) then
  begin
    NotRun('the system marks no IPv4 datagram');
    Exit;
  end;
  LDual := OpenAnyIPv6;
  LBatched := LDual as IQuicBatchReceiveDatagramSocket;
  if LBatched.BatchBufferSize = 0 then
  begin
    NotRun('the system neither joins nor reads several messages');
    Exit;
  end;
  LData := TSupportQuicNetStreams.Pattern(20, 5);
  if SendMarkedFromIPv4(LData, LDual.LocalAddress.Port) <> 0 then
  begin
    NotRun('the system refuses a marked IPv4 datagram');
    Exit;
  end;
  ReceiveRuns(LBatched, 1, LDatagrams, LEcns, LJoined);
  CheckEqualBytes('as sent', LData, LDatagrams[0]);
  if TQuicDatagramSocketCapability.Ecn in LDual.Capabilities then
    CheckEquals(Ord(TQuicEcn.Ect0), Ord(LEcns[0]), 'the IPv4 codepoint')
  else
    CheckEquals(Ord(TQuicEcn.NotEct), Ord(LEcns[0]), 'no capability, no codepoint');
end;

procedure TQuicUdpSocketTestBase.TestABadBatchedReadIsRefused;
var
  LBatched: IQuicBatchReceiveDatagramSocket;
  LBuffer: TBytes;
  LRuns: array [0 .. 0] of TQuicReceivedRun;
  LNoRuns: TArray<TQuicReceivedRun>;
  LCount: Int32;
  LRaised: Boolean;
begin
  LBatched := Open(TQuicAddressFamily.IPv4) as IQuicBatchReceiveDatagramSocket;
  LBuffer := nil;
  SetLength(LBuffer, 65534);
  LRaised := False;
  try
    LBatched.TryReceiveBatch(LBuffer, LRuns, LCount);
  except
    on E: EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'a buffer too small for one read');
  SetLength(LBuffer, 65535);
  LNoRuns := nil;
  LRaised := False;
  try
    LBatched.TryReceiveBatch(LBuffer, LNoRuns, LCount);
  except
    on E: EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'no room for a run');
end;

{$IFDEF QUICLIB_MSWINDOWS}
{ TTestWindowsQuicUdpSocket }

function TTestWindowsQuicUdpSocket.SetsDontFragmentOnADualStackSocket: Boolean;
begin
  Result := True;
end;

procedure TTestWindowsQuicUdpSocket.TestAnUnreachableReportDoesNotFailAReceive;
begin
  CheckTrue(TQuicWindowsUdpOs.IsTransientReceiveError(WSAENETUNREACH), 'network');
  CheckTrue(TQuicWindowsUdpOs.IsTransientReceiveError(WSAEHOSTUNREACH), 'host');
  CheckFalse(TQuicWindowsUdpOs.IsTransientReceiveError(WSAENOTSOCK), 'no socket');
end;

procedure TTestWindowsQuicUdpSocket.TestWindowsSocketsIgnoreAPathMtuTheSystemLearned;
var
  LSocket: IQuicDatagramSocket;
  LUdp: TQuicUdpSocket;
begin
  // else a forged ICMP error could make the system refuse datagrams of a size the path carries
  LSocket := TQuicUdpSocket.Open(TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0));
  LUdp := LSocket as TQuicUdpSocket;
  CheckTrue(TQuicUdpOs.IsDontFragment(LUdp.Handle, TQuicAddressFamily.IPv4),
    'IPv4 does not fragment');
  CheckTrue(TQuicUdpOs.IsPmtuProbe(LUdp.Handle, TQuicAddressFamily.IPv4), 'IPv4 probes');
  LSocket := nil;
  if not CanUseIPv6 then
    Exit;
  LSocket := TQuicUdpSocket.Open(TSupportQuicLoopback.Address(TQuicAddressFamily.IPv6, 0));
  LUdp := LSocket as TQuicUdpSocket;
  CheckTrue(TQuicUdpOs.IsDontFragment(LUdp.Handle, TQuicAddressFamily.IPv6),
    'IPv6 does not fragment');
  CheckTrue(TQuicUdpOs.IsPmtuProbe(LUdp.Handle, TQuicAddressFamily.IPv6), 'IPv6 probes');
end;

{$ELSE}

{ TTestPosixQuicUdpSocket }

function TTestPosixQuicUdpSocket.SetsDontFragmentOnADualStackSocket: Boolean;
begin
{$IF DEFINED(QUICLIB_LINUX) OR DEFINED(QUICLIB_ANDROID)}
  Result := True;
{$ELSE}
  // the IPv4 option of a dual-stack socket is not known to hold here
  Result := False;
{$IFEND}
end;

procedure TTestPosixQuicUdpSocket.TestAnUnreachableReportDoesNotFailAReceive;
begin
  CheckTrue(TQuicPosixUdpOs.IsTransientReceiveError(
    {$IFDEF FPC}ESysENETUNREACH{$ELSE}ENETUNREACH{$ENDIF}), 'network');
  CheckTrue(TQuicPosixUdpOs.IsTransientReceiveError(
    {$IFDEF FPC}ESysEHOSTUNREACH{$ELSE}EHOSTUNREACH{$ENDIF}), 'host');
  CheckFalse(TQuicPosixUdpOs.IsTransientReceiveError(
    {$IFDEF FPC}ESysEBADF{$ELSE}EBADF{$ENDIF}), 'no socket');
end;

procedure TTestPosixQuicUdpSocket.TestARefusedRunGoesOneByOne;
{$IF DEFINED(QUICLIB_LINUX) OR DEFINED(QUICLIB_ANDROID)}
const
  Segment = 1200;
  Total = 2 * Segment + 300;
  SolSocket = 1;
  SoNoCheck = 11;
var
  LFirst: IQuicSegmentedDatagramSocket;
  LSecond: IQuicDatagramSocket;
  LData, LGot: TBytes;
  LRemote: TQuicAddress;
  LInfo: TQuicDatagramInfo;
  LI, LSize: Int32;
  LMarks: Boolean;
begin
  LFirst := TQuicUdpSocket.Open(TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0))
    as IQuicSegmentedDatagramSocket;
  LSecond := Open(TQuicAddressFamily.IPv4);
  if LFirst.SegmentLimit = 1 then
  begin
    NotRun('the system does not segment a send');
    Exit;
  end;
  // a socket without UDP checksums: the system refuses to segment its sends, not to send them
  if TQuicUdpOs.SetIntOption((LFirst as TQuicUdpSocket).Handle, SolSocket, SoNoCheck, 1) <> 0 then
  begin
    NotRun('the system takes no SO_NO_CHECK');
    Exit;
  end;
  LData := TSupportQuicNetStreams.Pattern(7 + Total, 11);
  LMarks := (TQuicDatagramSocketCapability.Ecn in LFirst.Capabilities) and
    (TQuicDatagramSocketCapability.Ecn in LSecond.Capabilities);
  CheckEquals(Ord(TQuicDatagramSendStatus.Sent), Ord(LFirst.TrySendSegments(LData, 7, Total,
    Segment, LSecond.LocalAddress, TQuicEcn.Ect0)), 'sent');
  CheckEquals(1, LFirst.SegmentLimit, 'segmentation is off');
  for LI := 0 to 2 do
  begin
    CheckTrue(ReceiveInfo(LSecond, WaitUs, LGot, LRemote, LInfo), 'datagram ' + IntToStr(LI));
    LSize := Segment;
    if LI = 2 then
      LSize := 300;
    CheckEqualBytes('its bytes ' + IntToStr(LI), System.Copy(LData, 7 + LI * Segment, LSize),
      LGot);
    if LMarks then
      CheckEquals(Ord(TQuicEcn.Ect0), Ord(LInfo.Ecn), 'its codepoint');
  end;
  CheckFalse(ReceiveInfo(LSecond, ShortWaitUs, LGot, LRemote, LInfo), 'none twice');
end;
{$ELSE}
begin
  NotRun('only Linux and Android refuse a segmented send on a socket without checksums');
end;
{$IFEND}

{$ENDIF QUICLIB_MSWINDOWS}

initialization
{$IFDEF QUICLIB_MSWINDOWS}
  {$IFDEF FPC}
  RegisterTest(TTestWindowsQuicUdpSocket);
  {$ELSE}
  RegisterTest(TTestWindowsQuicUdpSocket.Suite);
  {$ENDIF FPC}
{$ELSE}
  {$IFDEF FPC}
  RegisterTest(TTestPosixQuicUdpSocket);
  {$ELSE}
  RegisterTest(TTestPosixQuicUdpSocket.Suite);
  {$ENDIF FPC}
{$ENDIF QUICLIB_MSWINDOWS}
{$IFDEF FPC}
  RegisterTest(TTestQuicEventLoop);
  RegisterTest(TTestQuicEventLoopSegments);
  RegisterTest(TTestQuicEventLoopSockets);
  RegisterTest(TTestQuicEventLoopBatches);
  RegisterTest(TTestQuicSocketSets);
{$ELSE}
  RegisterTest(TTestQuicEventLoop.Suite);
  RegisterTest(TTestQuicEventLoopSegments.Suite);
  RegisterTest(TTestQuicEventLoopSockets.Suite);
  RegisterTest(TTestQuicEventLoopBatches.Suite);
  RegisterTest(TTestQuicSocketSets.Suite);
{$ENDIF FPC}

end.
