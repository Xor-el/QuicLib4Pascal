{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicPathMtuTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}
{$SCOPEDENUMS ON}

uses
  QlpQuicNetTypes,
  QlpQuicCongestionTypes,
  SysUtils,
  Generics.Collections,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicCommonTypes,
  QlpQuicExceptions,
  QlpQuicTraceTypes,
  QlpQuicFrame,
  QlpIQuicCryptoProvider,
  QlpRecoveryTypes,
  QlpICongestionController,
  QlpCubicController,
  QlpPathMtu,
  QlpConnectionPaths,
  QlpIQuicConfig,
  QlpIQuicEndpoint,
  QlpQuicConfigBuilders,
  QlpQuicEndpointTypes,
  QlpQuicConnectionHandle,
  QlpQuicEndpoint,
  QlpQuicConnectionTypes,
  QlpIQuicStreams,
  QlpIQuicDatagrams,
  SupportQuicLinkSimulator,
  QlpIQuicNet,
  SupportQuicEndpoint,
  SupportQuicNet,
  SupportQuicPair,
  SupportQuicWire,
  MockQuicCrypto,
  QuicLibTestBase;

type
  /// <summary>What a controller was told, kept for a test, and the window it is to answer
  /// with.</summary>
  TMtuLog = class(TObject)
  public
  var
    Created, SizeChanges: TList<Int32>;
    CongestionEvents, LostPackets: Int32;
    /// <summary>The window the spies answer; 0 for that of the controller beneath.</summary>
    FixedWindow: Int64;
    /// <summary>The pacing rate the spies answer, in bytes a second; 0 for that of the controller
    /// beneath.</summary>
    FixedPacingRate: UInt64;
    constructor Create;
    destructor Destroy; override;
  end;

  /// <summary>A Cubic controller that tells a log the sizes it is created and told of, and its
  /// losses.</summary>
  TMtuSpy = class(TInterfacedObject, ICongestionController)
  strict private
  var
    FInner: ICongestionController;
    FLog: TMtuLog;
  public
    constructor Create(const AInner: ICongestionController; ALog: TMtuLog);
    procedure OnPacketSent(ANow: TQuicInstant; const APacket: TQuicSentPacketInfo);
    procedure OnPacketsAcked(ANow: TQuicInstant; const AAck: TQuicAckSummary;
      const ARtt: TQuicRttSnapshot; const ARate: TQuicRateSample);
    procedure OnPacketLost(ANow: TQuicInstant; const APacket: TQuicLostPacketInfo);
    procedure OnCongestionEvent(ANow: TQuicInstant; ASentTime: TQuicInstant;
      APersistent, AFromEcn: Boolean; ALostBytes: Int64);
    procedure OnMaxUdpPayloadSizeChanged(ASize: Int32);
    function SlowStartThreshold: Int64;
    function CongestionWindow: Int64;
    function PacingRate(const ARtt: TQuicRttSnapshot): UInt64;
    function Clone: ICongestionController;
    function HoldsAppLimited: Boolean;
  end;

  TMtuSpyFactory = class(TInterfacedObject, ICongestionControllerFactory)
  strict private
  var
    FLog: TMtuLog;
  public
    constructor Create(ALog: TMtuLog);
    function CreateController(AMaxUdpPayloadSize: Int32): ICongestionController;
    function RequiresPacing: Boolean;
  end;

  /// <summary>The search for the datagram size of a path (RFC 8899 5), alone.</summary>
  TTestQuicPathMtuState = class(TQuicLibTestCaseBase)
  strict private
  const
    Second = TQuicDuration(1000000);
    Ceiling = 1472;
  var
    FState: TPathMtu;
    // the ceiling and the time the search is asked at
    FCeil: Int32;
    FNow: TQuicInstant;
    function Probe(out ASize: Int32): Boolean; overload;
    function NextSize: Int32;
    procedure SendAndLose(ASize: Int32; ACount: Int32);
    procedure SendAndAck(ASize: Int32);
    // takes ASize, which is the ceiling, and moves past the raise interval
    procedure Settle(ASize: Int32);
    procedure LoseLarge(ACount: Int32; ASentAt: TQuicInstant);
    // a path at the ceiling with the signs of a black hole, now being confirmed
    procedure Suspect;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestAPathStartsAtTheFloorAndSearches;
    procedure TestADisabledPathNeverSearches;
    procedure TestTheFirstProbeIsAtTheCeiling;
    procedure TestAnAcknowledgedProbeAtTheCeilingEndsTheSearch;
    procedure TestOneProbeIsInFlightAtATime;
    procedure TestAnAnswerWithNoProbeInFlightDoesNothing;
    procedure TestAProbeIsRepeatedUntilMaxProbesAreLost;
    procedure TestTheSizeAfterAFailureIsTheMiddleOfWhatIsLeft;
    procedure TestTheMiddleRoundsDown;
    procedure TestTheSearchEndsWithinMinStepOfAFailure;
    procedure TestTheSearchContinuesAtMinStep;
    procedure TestACeilingBelowTheSizeEndsTheSearch;
    procedure TestACeilingNotAboveTheFloorSendsNoProbe;
    procedure TestASettledSizeSearchesAgainAfterTheRaiseInterval;
    procedure TestASettledSizeAtTheCeilingSearchesNoMore;
    procedure TestAbandonedProbeIsForgotten;
    procedure TestThreeLargeLossesAndASmallAcknowledgmentAreABlackHole;
    procedure TestTwoLargeLossesAreNone;
    procedure TestLargeLossesWithNoSmallAcknowledgmentAreNone;
    procedure TestASmallPacketSentBeforeTheFirstLossProvesNothing;
    procedure TestALargeAcknowledgmentClearsTheLosses;
    procedure TestALargeAcknowledgmentAfterTheSmallOneClearsTheSign;
    procedure TestABlackHoleFallsToTheFloorAndWaitsOutTheCoolOff;
    procedure TestLossesAtTheFloorCountForNothing;
    procedure TestASuspectPathIsProbedAtTheSizeInUse;
    procedure TestAProbeAtTheSizeInUseThatPassesClearsTheSuspicion;
    procedure TestALargeAcknowledgmentClearsTheSuspicion;
    procedure TestMaxProbesLostAtTheSizeInUseAreABlackHole;
    procedure TestAFrameThatAcknowledgesALargePacketLeavesNoBlackHole;
    procedure TestAConfirmationDuringASearchLeavesTheSearchAsItWas;
    procedure TestASettledSuspectPathIsProbedAtOnce;
    procedure TestAnAssignedSearchGoesOnAsItsSource;
    procedure TestAnAssignedStateHasTheSignsOfABlackHoleOfItsSource;
  end;

  /// <summary>Path MTU discovery of a connection (RFC 9000 14.3) over a link whose datagram
  /// size is limited.</summary>
  TTestQuicPathMtu = class(TQuicLibTestCaseBase)
  strict private
  const
    Idle = 3600000;
    Link1350 = 1350;
  var
    FPair: TSupportQuicPair;
    FLog: TMtuLog;
    FSetup: TSupportQuicSetup;
    procedure Prepare;
    procedure Establish;
    function LinkLimited(ALimit: Int32): Boolean;
    function Sizes(ASide: TQuicSide): Int32;
    // whether the datagram is a PING and padding alone, which is as large as the path may
    // carry
    function IsProbe(const ASent: TSupportQuicSent): Boolean;
    // the packets of a side that its trace names as probes for a larger datagram
    function ProbesTraced(ASide: TQuicSide): Int32;
    function ProbesLost(ASide: TQuicSide): Int32;
    // a stream of the server with ALength bytes written to it
    procedure StartWrite(ALength: Int32);
    procedure TraceChanges(ASide: TQuicSide; out AFrom, ATo: Int32; out ACount: Int32);
    procedure Settle(AAddresses: TSupportQuicAddressKind);
    procedure SettleBelowTheCeiling;
    procedure BlackHoleTransfer;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestDiscoveryReachesTheIpv4Ceiling;
    procedure TestDiscoveryReachesTheIpv6Ceiling;
    procedure TestAMappedPeerUsesTheIpv4Ceiling;
    procedure TestTheCeilingsAreConfigurable;
    procedure TestDiscoveryStopsBelowTheLinkMtu;
    procedure TestPeerLimitCapsDiscovery;
    procedure TestAPeerLimitOf1200SendsNoProbe;
    procedure TestCapacityCapsDatagrams;
    procedure TestACapacityBelowThePathSizeBoundsTheDatagram;
    procedure TestARoomBelowTheCeilingForOnePollDoesNotEndTheSearch;
    procedure TestDisabledSendsNoProbe;
    procedure TestCeiling1200SendsNoProbe;
    procedure TestNoProbeBeforeTheHandshakeIsConfirmed;
    procedure TestAProbeIsAPingPaddedAloneInItsDatagram;
    procedure TestProbesAreNotMarked;
    procedure TestProbeLossIsNotCongestion;
    procedure TestLossesOfFullPacketsWhileTheLinkCarriesThemAreNoBlackHole;
    procedure TestASearchThatEndsWithoutAChangeIsTraced;
    procedure TestAProbeThePacerHoldsBackIsSentWhenItIsReleased;
    procedure TestAPacedTransferDoesNotStarveTheProbe;
    procedure TestTheWindowIsNotRaisedByTheSize;
    procedure TestTheControllerLearnsTheSize;
    procedure TestControllerToldOfSizeChanges;
    procedure TestTheSizeIsTracedWhenItChanges;
    procedure TestTheWindowBoundsDatagramsOfThePathSize;
    procedure TestThePacerBurstFollowsThePathSize;
    procedure TestADatagramOfAnAnswerIsPaddedToTheMinimumAndNoMore;
    procedure TestTwoSidesDiscoverIndependently;
    procedure TestBlackHoleFallsBackTo1200;
    procedure TestTheSmallProbesStartWithTheSecondTimeout;
    procedure TestBlackHoleSearchesAgainAfterCoolOff;
    procedure TestRaiseTimerSearchesAgain;
    procedure TestNewIpPathStartsAt1200;
    procedure TestPortOnlyChangeKeepsTheSize;
    procedure TestLossesOnAPathLeftAreNoBlackHole;
    procedure TestAProbeInFlightWhenThePathChangesDoesNotEndTheSearch;
    procedure TestAFailedMoveBringsBackTheSizeOfThePathLeft;
  end;

  /// <summary>The datagrams of RFC 9221 against the size of the path.</summary>
  TTestQuicPathMtuDatagrams = class(TQuicLibTestCaseBase)
  strict private
  var
    FPair: TSupportQuicPair;
    FSetup: TSupportQuicSetup;
    procedure Establish(AMtu: Boolean);
    // a stream of the server with ALength bytes written to it
    procedure StartWrite(ALength: Int32);
    function Datagram(ALength: Int32; ASeed: Byte): TBytes;
  protected
    procedure TearDown; override;
  published
    procedure TestDatagramLimitFollowsDiscovery;
    procedure TestADatagramOfTheLimitIsDelivered;
    procedure TestGuaranteedSizeAlwaysFits;
    procedure TestTheSizeChangeIsToldOnce;
    procedure TestBlackHoleDropsQueuedLargeDatagrams;
    procedure TestAMoveToAnotherPathDropsQueuedLargeDatagrams;
    procedure TestADatagramOnAPathOf20000IsDelivered;
  end;

  /// <summary>What the host tells the endpoint of its socket, and what the configuration
  /// allows.</summary>
  TTestQuicPathMtuLimits = class(TQuicLibTestCaseBase)
  strict private
  var
    FWorld: TSupportQuicEndpointWorld;
    function SettledSize(AFamily: TQuicAddressFamily; ALimit: Int32): Int32;
  protected
    procedure TearDown; override;
  published
    procedure TestTheBuilderTakes1200To65527;
    procedure TestTheBuilderRefusesAnythingElse;
    procedure TestDefaultsAreEthernetAndEnabled;
    procedure TestAnEndpointLimitLowersTheCeiling;
    procedure TestAnEndpointLimitAppliesToItsServerConnectionsToo;
    procedure TestAnEndpointLimitNeverRaisesTheCeiling;
    procedure TestALimitOfAnotherFamilyLeavesThePathAlone;
    procedure TestALimitForNoFamilyIsRefused;
    procedure TestAnEndpointLimitOutsideTheRangeIsRefused;
    procedure TestTheMappedPeerOfTheSettingsIsIpv4;
  end;

  /// <summary>Path MTU discovery through QuicLib.Net, over sockets that do and do not
  /// fragment.</summary>
  TTestQuicNetPathMtu = class(TQuicLibTestCaseBase)
  strict private
  var
    FPair: TSupportQuicNetPair;
    FConnection, FPeer: IQuicNetConnection;
    procedure Open(AFragmenting: TQuicDatagramSocketCapabilities);
    function WaitForSizeChange: Boolean; overload;
    function WaitForSizeChange(ATimeoutMs: Int32): Boolean; overload;
  protected
    procedure TearDown; override;
  published
    procedure TestTheSizeChangeIsDeliveredAsAnEvent;
    procedure TestTheDatagramLimitFollowsTheSize;
    procedure TestASocketThatMayFragmentKeepsEveryDatagramAt1200;
    procedure TestASocketThatMayFragmentToIpv6OnlyLeavesIpv4Probing;
  end;

implementation

{ TMtuLog }

constructor TMtuLog.Create;
begin
  inherited Create;
  Created := TList<Int32>.Create;
  SizeChanges := TList<Int32>.Create;
end;

destructor TMtuLog.Destroy;
begin
  Created.Free;
  SizeChanges.Free;
  inherited Destroy;
end;

{ TMtuSpy }

constructor TMtuSpy.Create(const AInner: ICongestionController; ALog: TMtuLog);
begin
  inherited Create;
  FInner := AInner;
  FLog := ALog;
end;

procedure TMtuSpy.OnPacketSent(ANow: TQuicInstant; const APacket: TQuicSentPacketInfo);
begin
  FInner.OnPacketSent(ANow, APacket);
end;

procedure TMtuSpy.OnPacketsAcked(ANow: TQuicInstant; const AAck: TQuicAckSummary;
  const ARtt: TQuicRttSnapshot; const ARate: TQuicRateSample);
begin
  FInner.OnPacketsAcked(ANow, AAck, ARtt, ARate);
end;

procedure TMtuSpy.OnPacketLost(ANow: TQuicInstant; const APacket: TQuicLostPacketInfo);
begin
  Inc(FLog.LostPackets);
  FInner.OnPacketLost(ANow, APacket);
end;

procedure TMtuSpy.OnCongestionEvent(ANow: TQuicInstant; ASentTime: TQuicInstant;
  APersistent, AFromEcn: Boolean; ALostBytes: Int64);
begin
  Inc(FLog.CongestionEvents);
  FInner.OnCongestionEvent(ANow, ASentTime, APersistent, AFromEcn, ALostBytes);
end;

procedure TMtuSpy.OnMaxUdpPayloadSizeChanged(ASize: Int32);
begin
  FLog.SizeChanges.Add(ASize);
  FInner.OnMaxUdpPayloadSizeChanged(ASize);
end;

function TMtuSpy.SlowStartThreshold: Int64;
begin
  Result := FInner.SlowStartThreshold;
end;

function TMtuSpy.CongestionWindow: Int64;
begin
  if FLog.FixedWindow > 0 then
    Result := FLog.FixedWindow
  else
    Result := FInner.CongestionWindow;
end;

function TMtuSpy.PacingRate(const ARtt: TQuicRttSnapshot): UInt64;
begin
  if FLog.FixedPacingRate > 0 then
    Result := FLog.FixedPacingRate
  else
    Result := FInner.PacingRate(ARtt);
end;

function TMtuSpy.Clone: ICongestionController;
begin
  Result := TMtuSpy.Create(FInner.Clone, FLog);
end;

function TMtuSpy.HoldsAppLimited: Boolean;
begin
  Result := FInner.HoldsAppLimited;
end;

{ TMtuSpyFactory }

constructor TMtuSpyFactory.Create(ALog: TMtuLog);
begin
  inherited Create;
  FLog := ALog;
end;

function TMtuSpyFactory.CreateController(AMaxUdpPayloadSize: Int32): ICongestionController;
begin
  FLog.Created.Add(AMaxUdpPayloadSize);
  Result := TMtuSpy.Create(
    TCubicController.Create(AMaxUdpPayloadSize) as ICongestionController, FLog);
end;

function TMtuSpyFactory.RequiresPacing: Boolean;
begin
  Result := False;
end;

{ TTestQuicPathMtuState }

procedure TTestQuicPathMtuState.SetUp;
begin
  inherited SetUp;
  FState := TPathMtu.Create;
  FState.Start(True);
  FCeil := Ceiling;
  FNow := 10 * Second;
end;

procedure TTestQuicPathMtuState.TearDown;
begin
  FreeAndNil(FState);
  inherited TearDown;
end;

function TTestQuicPathMtuState.Probe(out ASize: Int32): Boolean;
begin
  Result := FState.TryNextProbe(FNow, FCeil, ASize);
  if Result then
    FState.OnProbeSent(ASize);
end;

function TTestQuicPathMtuState.NextSize: Int32;
begin
  CheckTrue(Probe(Result), 'a probe is due');
end;

procedure TTestQuicPathMtuState.SendAndLose(ASize: Int32; ACount: Int32);
var
  LI: Int32;
begin
  for LI := 1 to ACount do
  begin
    CheckEquals(ASize, NextSize, 'the size sent');
    FState.OnProbeLost(FNow, FCeil);
  end;
end;

procedure TTestQuicPathMtuState.SendAndAck(ASize: Int32);
begin
  CheckEquals(ASize, NextSize, 'the size sent');
  CheckTrue(FState.OnProbeAcked(FNow, FCeil), 'the size grew');
  CheckEquals(ASize, FState.Current, 'taken');
end;

procedure TTestQuicPathMtuState.Settle(ASize: Int32);
begin
  FCeil := ASize;
  SendAndAck(ASize);
  // a later search, as the raise timer starts one
  FNow := FNow + TPathMtu.RaiseInterval;
end;

procedure TTestQuicPathMtuState.LoseLarge(ACount: Int32; ASentAt: TQuicInstant);
var
  LI: Int32;
begin
  for LI := 1 to ACount do
    FState.OnLargeLost(ASentAt + TQuicInstant(LI));
end;

procedure TTestQuicPathMtuState.TestAPathStartsAtTheFloorAndSearches;
begin
  CheckEquals(1200, FState.Current, 'the floor');
  CheckEquals(1200, TPathMtu.Floor, 'RFC 9000 14');
  CheckTrue(FState.Phase = TPathMtuPhase.Base, 'base');
  CheckTrue(FState.CanSearch(0), 'due at once');
end;

procedure TTestQuicPathMtuState.TestADisabledPathNeverSearches;
var
  LSize: Int32;
begin
  FState.Start(False);
  CheckTrue(FState.Phase = TPathMtuPhase.Disabled, 'disabled');
  CheckFalse(FState.CanSearch(High(TQuicInstant)), 'not due');
  CheckFalse(FState.TryNextProbe(High(TQuicInstant), Ceiling, LSize), 'no probe');
  CheckEquals(1200, FState.Current, 'the floor');
end;

procedure TTestQuicPathMtuState.TestTheFirstProbeIsAtTheCeiling;
begin
  CheckEquals(Ceiling, NextSize, 'the ceiling');
  CheckTrue(FState.Phase = TPathMtuPhase.Searching, 'searching');
  CheckEquals(1200, FState.Current, 'nothing is carried yet');
end;

procedure TTestQuicPathMtuState.TestAnAcknowledgedProbeAtTheCeilingEndsTheSearch;
var
  LSize: Int32;
begin
  SendAndAck(Ceiling);
  CheckTrue(FState.SearchDone, 'done');
  CheckTrue(FState.Phase = TPathMtuPhase.SearchComplete, 'complete');
  CheckFalse(FState.CanSearch(10 * Second), 'settled');
  CheckFalse(Probe(LSize), 'no more probes');
end;

procedure TTestQuicPathMtuState.TestOneProbeIsInFlightAtATime;
var
  LSize: Int32;
begin
  NextSize;
  CheckFalse(FState.CanSearch(10 * Second), 'one is in flight');
  CheckFalse(Probe(LSize), 'no second probe');
end;

procedure TTestQuicPathMtuState.TestAnAnswerWithNoProbeInFlightDoesNothing;
begin
  CheckFalse(FState.OnProbeAcked(FNow, FCeil), 'an acknowledgment of none');
  CheckEquals(1200, FState.Current, 'unchanged');
  FState.OnProbeLost(FNow, FCeil);
  CheckEquals(Ceiling, NextSize, 'no loss was counted');
end;

procedure TTestQuicPathMtuState.TestAProbeIsRepeatedUntilMaxProbesAreLost;
var
  LSize: Int32;
begin
  CheckEquals(3, TPathMtu.MaxProbes, 'RFC 8899 5.1.2');
  CheckEquals(Ceiling, NextSize, 'first');
  FState.OnProbeLost(FNow, FCeil);
  CheckEquals(Ceiling, NextSize, 'second');
  FState.OnProbeLost(FNow, FCeil);
  CheckEquals(Ceiling, NextSize, 'third');
  FState.OnProbeLost(FNow, FCeil);
  LSize := NextSize;
  CheckTrue(LSize < Ceiling, 'the size is given up after three losses');
end;

procedure TTestQuicPathMtuState.TestTheSizeAfterAFailureIsTheMiddleOfWhatIsLeft;
begin
  SendAndLose(Ceiling, 3);
  // between 1200 and 1472
  CheckEquals(1336, NextSize, 'the middle');
  FState.OnProbeLost(FNow, FCeil);
  FState.OnProbeSent(1336);
  FState.OnProbeLost(FNow, FCeil);
  FState.OnProbeSent(1336);
  FState.OnProbeLost(FNow, FCeil);
  // between 1200 and 1336
  CheckEquals(1268, NextSize, 'the middle again');
  CheckTrue(FState.OnProbeAcked(FNow, FCeil), 'carried');
  CheckEquals(1268, FState.Current, 'raised');
  // between 1268 and 1336
  CheckEquals(1302, NextSize, 'the middle of the rest');
end;

procedure TTestQuicPathMtuState.TestTheMiddleRoundsDown;
begin
  FCeil := 1403;
  SendAndLose(1403, 3);
  // between 1200 and 1403, which holds 2603
  CheckEquals(1301, NextSize, 'down');
end;

procedure TTestQuicPathMtuState.TestTheSearchEndsWithinMinStepOfAFailure;
var
  LSize: Int32;
begin
  CheckEquals(20, TPathMtu.MinStep, 'the step');
  Settle(1250);
  // a failure at 1269 leaves 19 sizes: 1250 stays
  FCeil := 1269;
  SendAndLose(1269, 3);
  CheckEquals(1250, FState.Current, 'unchanged');
  CheckTrue(FState.SearchDone, 'done at 19');
  CheckFalse(FState.TryNextProbe(FNow, FCeil, LSize), 'no probe');
end;

procedure TTestQuicPathMtuState.TestTheSearchContinuesAtMinStep;
begin
  Settle(1250);
  // a failure at 1270 leaves 20 sizes: the search goes on
  FCeil := 1270;
  SendAndLose(1270, 3);
  CheckFalse(FState.SearchDone, 'not done at 20');
  CheckEquals(1260, NextSize, 'the middle');
end;

procedure TTestQuicPathMtuState.TestACeilingBelowTheSizeEndsTheSearch;
var
  LSize: Int32;
begin
  Settle(1300);
  CheckTrue(FState.SearchDone, 'the ceiling is the size');
  CheckFalse(FState.TryNextProbe(FNow, FCeil, LSize), 'no probe at the ceiling');
end;

procedure TTestQuicPathMtuState.TestACeilingNotAboveTheFloorSendsNoProbe;
var
  LSize: Int32;
begin
  CheckFalse(FState.TryNextProbe(10 * Second, 1200, LSize), 'a peer that takes 1200');
  CheckTrue(FState.SearchDone, 'nothing to look for');
end;

procedure TTestQuicPathMtuState.TestASettledSizeSearchesAgainAfterTheRaiseInterval;
var
  LSize: Int32;
begin
  SendAndLose(Ceiling, 3);
  SendAndLose(1336, 3);
  SendAndLose(1268, 3);
  // 1200 stays: 1268 - 1200 is more than the step, so go on until it ends
  while Probe(LSize) do
    FState.OnProbeLost(FNow, FCeil);
  CheckTrue(FState.SearchDone, 'settled');
  CheckEqualsUInt64(600 * Second, TPathMtu.RaiseInterval, 'RFC 8899 5.1.1');
  CheckFalse(FState.CanSearch(10 * Second + TPathMtu.RaiseInterval - 1), 'not yet');
  CheckTrue(FState.CanSearch(10 * Second + TPathMtu.RaiseInterval), 'due');
  CheckTrue(FState.TryNextProbe(10 * Second + TPathMtu.RaiseInterval, Ceiling, LSize),
    'a probe');
  CheckEquals(Ceiling, LSize, 'at the ceiling again: nothing is known to fail');
  CheckTrue(FState.Phase = TPathMtuPhase.Searching, 'searching');
end;

procedure TTestQuicPathMtuState.TestASettledSizeAtTheCeilingSearchesNoMore;
var
  LSize: Int32;
begin
  SendAndAck(Ceiling);
  CheckTrue(FState.CanSearch(10 * Second + TPathMtu.RaiseInterval), 'asked again');
  CheckFalse(FState.TryNextProbe(10 * Second + TPathMtu.RaiseInterval, Ceiling, LSize),
    'nothing to find');
  CheckFalse(FState.CanSearch(10 * Second + TPathMtu.RaiseInterval + 1),
    'for another interval');
end;

procedure TTestQuicPathMtuState.TestAbandonedProbeIsForgotten;
var
  LSize: Int32;
begin
  NextSize;
  FState.AbandonProbe;
  CheckFalse(FState.OnProbeAcked(FNow, FCeil), 'its answer is ignored');
  CheckEquals(1200, FState.Current, 'unchanged');
  CheckTrue(Probe(LSize), 'a new one may go');
end;

procedure TTestQuicPathMtuState.TestThreeLargeLossesAndASmallAcknowledgmentAreABlackHole;
begin
  SendAndAck(Ceiling);
  CheckEquals(3, TPathMtu.BlackHoleThreshold, 'RFC 8899 4.3');
  LoseLarge(3, 1000);
  CheckFalse(FState.IsSuspect, 'not before the acknowledgment');
  FState.OnAcked(1200, 5000);
  CheckTrue(FState.IsSuspect, 'suspect');
end;

procedure TTestQuicPathMtuState.TestTwoLargeLossesAreNone;
begin
  SendAndAck(Ceiling);
  LoseLarge(2, 1000);
  FState.OnAcked(1200, 5000);
  CheckFalse(FState.IsSuspect, 'two are no black hole');
end;

procedure TTestQuicPathMtuState.TestLargeLossesWithNoSmallAcknowledgmentAreNone;
begin
  SendAndAck(Ceiling);
  LoseLarge(10, 1000);
  CheckFalse(FState.IsSuspect, 'congestion that drops everything proves nothing');
end;

procedure TTestQuicPathMtuState.TestASmallPacketSentBeforeTheFirstLossProvesNothing;
begin
  SendAndAck(Ceiling);
  LoseLarge(3, 1000);
  // sent at 900, before the first loss at 1001
  FState.OnAcked(1200, 900);
  CheckFalse(FState.IsSuspect, 'it may have passed before the path changed');
  FState.OnAcked(1200, 1001);
  CheckFalse(FState.IsSuspect, 'sent with the first lost one');
  FState.OnAcked(1200, 1002);
  CheckTrue(FState.IsSuspect, 'sent after it');
end;

procedure TTestQuicPathMtuState.TestALargeAcknowledgmentClearsTheLosses;
begin
  SendAndAck(Ceiling);
  LoseLarge(3, 1000);
  FState.OnAcked(1300, 2000);
  FState.OnAcked(1200, 5000);
  CheckFalse(FState.IsSuspect, 'the path carries large packets');
  // and the count starts again
  LoseLarge(2, 6000);
  FState.OnAcked(1200, 7000);
  CheckFalse(FState.IsSuspect, 'two more are none');
end;

procedure TTestQuicPathMtuState.TestALargeAcknowledgmentAfterTheSmallOneClearsTheSign;
begin
  SendAndAck(Ceiling);
  LoseLarge(3, 1000);
  FState.OnAcked(1200, 5000);
  FState.OnAcked(1472, 4000);
  CheckFalse(FState.IsSuspect, 'one frame that acknowledges both shows no black hole');
end;

procedure TTestQuicPathMtuState.TestABlackHoleFallsToTheFloorAndWaitsOutTheCoolOff;
var
  LSize: Int32;
begin
  SendAndAck(Ceiling);
  LoseLarge(3, 1000);
  FState.OnAcked(1200, 5000);
  FState.OnBlackHole(20 * Second);
  CheckEquals(1200, FState.Current, 'the floor');
  CheckTrue(FState.Phase = TPathMtuPhase.Base, 'base');
  CheckFalse(FState.IsSuspect, 'dealt with');
  CheckEqualsUInt64(60 * Second, TPathMtu.BlackHoleCoolOff, 'the cool-off');
  CheckFalse(FState.CanSearch(20 * Second + TPathMtu.BlackHoleCoolOff - 1), 'cooling');
  CheckTrue(FState.TryNextProbe(20 * Second + TPathMtu.BlackHoleCoolOff, Ceiling,
    LSize), 'searching again');
  CheckEquals(Ceiling, LSize, 'from the ceiling');
end;

procedure TTestQuicPathMtuState.Suspect;
begin
  SendAndAck(Ceiling);
  LoseLarge(3, 1000);
  FState.OnAcked(1200, 5000);
  CheckTrue(FState.IsSuspect, 'suspect');
  FState.BeginConfirmation;
  CheckFalse(FState.IsSuspect, 'being confirmed');
end;

procedure TTestQuicPathMtuState.TestASuspectPathIsProbedAtTheSizeInUse;
begin
  Suspect;
  CheckEquals(Ceiling, NextSize, 'the size in use, not another');
  CheckEquals(Ceiling, FState.Current, 'which stays');
end;

procedure TTestQuicPathMtuState.TestAProbeAtTheSizeInUseThatPassesClearsTheSuspicion;
var
  LSize: Int32;
begin
  Suspect;
  NextSize;
  CheckFalse(FState.OnProbeAcked(FNow, FCeil), 'the size does not grow');
  CheckEquals(Ceiling, FState.Current, 'the size stands');
  CheckFalse(FState.TryNextProbe(FNow, FCeil, LSize), 'no more probes: the search was done');
end;

procedure TTestQuicPathMtuState.TestALargeAcknowledgmentClearsTheSuspicion;
var
  LSize: Int32;
begin
  Suspect;
  FState.OnAcked(1400, 6000);
  CheckFalse(FState.TryNextProbe(FNow, FCeil, LSize), 'a large packet got through');
end;

procedure TTestQuicPathMtuState.TestMaxProbesLostAtTheSizeInUseAreABlackHole;
begin
  Suspect;
  CheckEquals(Ceiling, NextSize, 'first');
  FState.OnProbeLost(FNow, FCeil);
  CheckFalse(FState.IsBlackHole, 'one lost');
  CheckEquals(Ceiling, NextSize, 'second');
  FState.OnProbeLost(FNow, FCeil);
  CheckFalse(FState.IsBlackHole, 'two lost');
  CheckEquals(Ceiling, NextSize, 'third');
  FState.OnProbeLost(FNow, FCeil);
  CheckTrue(FState.IsBlackHole, 'three lost: a black hole');
end;

procedure TTestQuicPathMtuState.TestAFrameThatAcknowledgesALargePacketLeavesNoBlackHole;
begin
  Suspect;
  SendAndLose(Ceiling, TPathMtu.MaxProbes);
  CheckTrue(FState.IsBlackHole, 'the third loss');
  // the frame that declares it also acknowledges a packet that is above the floor
  FState.OnAcked(Ceiling, 9000);
  CheckFalse(FState.IsBlackHole, 'the path carries the size');
end;

procedure TTestQuicPathMtuState.TestAConfirmationDuringASearchLeavesTheSearchAsItWas;
begin
  SendAndAck(Ceiling);
  FNow := FNow + TPathMtu.RaiseInterval;
  FCeil := 8972;
  CheckEquals(8972, NextSize, 'a search at the ceiling');
  FState.OnProbeLost(FNow, FCeil);
  LoseLarge(3, 1000);
  FState.OnAcked(1200, 5000);
  CheckTrue(FState.IsSuspect, 'suspect');
  FState.BeginConfirmation;
  CheckEquals(Ceiling, NextSize, 'the size in use');
  CheckFalse(FState.OnProbeAcked(FNow, FCeil), 'it passes');
  CheckEquals(8972, NextSize, 'the search goes on at its own size');
end;

procedure TTestQuicPathMtuState.TestASettledSuspectPathIsProbedAtOnce;
var
  LSize: Int32;
begin
  Suspect;
  CheckTrue(FState.SearchDone, 'settled at the ceiling');
  CheckTrue(FState.CanSearch(FNow), 'yet probed before the raise interval');
  CheckTrue(FState.TryNextProbe(FNow, FCeil, LSize), 'a probe');
  CheckEquals(Ceiling, LSize, 'at the size in use');
end;

procedure TTestQuicPathMtuState.TestAnAssignedSearchGoesOnAsItsSource;
var
  LCopy: TPathMtu;
  LSize: Int32;
begin
  SendAndLose(Ceiling, TPathMtu.MaxProbes);
  SendAndAck(1336);
  SendAndLose(1404, 1);
  // one probe of the size is lost, the next in flight
  CheckEquals(1404, NextSize, 'sent again');
  LCopy := TPathMtu.Create;
  try
    LCopy.Assign(FState);
    CheckEquals(1336, LCopy.Current, 'the size');
    CheckTrue(LCopy.Phase = TPathMtuPhase.Searching, 'the phase');
    CheckFalse(LCopy.CanSearch(FNow), 'the probe in flight');
    LCopy.OnProbeLost(FNow, FCeil);
    CheckTrue(LCopy.TryNextProbe(FNow, FCeil, LSize), 'a third probe');
    CheckEquals(1404, LSize, 'of the same size');
    LCopy.OnProbeSent(LSize);
    LCopy.OnProbeLost(FNow, FCeil);
    CheckTrue(LCopy.TryNextProbe(FNow, FCeil, LSize), 'the size is given up');
    CheckEquals(1370, LSize, 'between the size and the smallest that failed');
    CheckFalse(FState.CanSearch(FNow), 'the source keeps its own');
  finally
    LCopy.Free;
  end;
end;

procedure TTestQuicPathMtuState.TestAnAssignedStateHasTheSignsOfABlackHoleOfItsSource;
var
  LCopy: TPathMtu;
  LI: Int32;
begin
  SendAndAck(Ceiling);
  LoseLarge(3, 1000);
  LCopy := TPathMtu.Create;
  try
    LCopy.Assign(FState);
    LCopy.OnAcked(1200, 5000);
    CheckTrue(LCopy.IsSuspect, 'the losses of large packets');
    LCopy.BeginConfirmation;
    for LI := 1 to TPathMtu.MaxProbes do
    begin
      LCopy.OnProbeSent(Ceiling);
      LCopy.OnProbeLost(FNow, FCeil);
    end;
    FState.Assign(LCopy);
    CheckTrue(FState.IsBlackHole, 'the confirmation and its losses');
  finally
    LCopy.Free;
  end;
end;

procedure TTestQuicPathMtuState.TestLossesAtTheFloorCountForNothing;
begin
  LoseLarge(5, 1000);
  FState.OnAcked(1200, 5000);
  CheckFalse(FState.IsSuspect, 'a path at the floor has no black hole to leave');
  SendAndAck(Ceiling);
  FState.OnAcked(1200, 6000);
  CheckFalse(FState.IsSuspect, 'the losses before did not count');
end;

{ TTestQuicPathMtu }

procedure TTestQuicPathMtu.SetUp;
begin
  inherited SetUp;
  FLog := TMtuLog.Create;
  FSetup := nil;
end;

procedure TTestQuicPathMtu.TearDown;
begin
  FreeAndNil(FPair);
  FreeAndNil(FSetup);
  FreeAndNil(FLog);
  inherited TearDown;
end;

procedure TTestQuicPathMtu.Prepare;
begin
  FreeAndNil(FPair);
  FreeAndNil(FSetup);
  FSetup := TSupportQuicSetup.CreateMock;
  FSetup.ClientTransport.WithMaxIdleTimeoutMs(Idle);
  FSetup.ServerTransport.WithMaxIdleTimeoutMs(Idle);
  FSetup.ServerTransport.WithCongestion(TMtuSpyFactory.Create(FLog) as
    ICongestionControllerFactory);
  FSetup.ServerTransport.WithPacing(False);
end;

procedure TTestQuicPathMtu.Establish;
begin
  if FSetup = nil then
    Prepare;
  FPair := FSetup.NewPair;
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  FPair.RunFor(1000000);
end;

function TTestQuicPathMtu.LinkLimited(ALimit: Int32): Boolean;
begin
  FPair.Link.SetMaxDatagramBytes(TQuicSide.Client, ALimit);
  FPair.Link.SetMaxDatagramBytes(TQuicSide.Server, ALimit);
  Result := True;
end;

function TTestQuicPathMtu.Sizes(ASide: TQuicSide): Int32;
begin
  Result := FPair.Connection(ASide).Info.MaxUdpPayloadSize;
end;

function TTestQuicPathMtu.IsProbe(const ASent: TSupportQuicSent): Boolean;
var
  LPackets: TArray<TSupportQuicPacket>;
begin
  Result := False;
  if System.Length(ASent.Data) <= 1200 then
    Exit;
  LPackets := TSupportQuicWire.Parse(ASent.Data, ASent.Towards);
  Result := (System.Length(LPackets) = 1) and TSupportQuicWire.Has(LPackets[0],
    TQuicFrameKind.Ping) and TSupportQuicWire.Has(LPackets[0], TQuicFrameKind.Padding) and
    not TSupportQuicWire.Has(LPackets[0], TQuicFrameKind.Stream);
end;

function TTestQuicPathMtu.ProbesTraced(ASide: TQuicSide): Int32;
var
  LI: Int32;
begin
  Result := 0;
  for LI := 0 to FPair.Recorder(ASide).Count(TQuicTraceEventKind.PacketSent) - 1 do
    if FPair.Recorder(ASide).Event(TQuicTraceEventKind.PacketSent, LI).MtuProbe then
      Inc(Result);
end;

function TTestQuicPathMtu.ProbesLost(ASide: TQuicSide): Int32;
var
  LI: Int32;
begin
  Result := 0;
  for LI := 0 to FPair.Recorder(ASide).Count(TQuicTraceEventKind.PacketLost) - 1 do
    if FPair.Recorder(ASide).Event(TQuicTraceEventKind.PacketLost, LI).MtuProbe then
      Inc(Result);
end;

procedure TTestQuicPathMtu.StartWrite(ALength: Int32);
var
  LId: UInt64;
  LStreams: IQuicStreams;
begin
  LStreams := FPair.Server.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'a stream');
  CheckEquals(ALength, LStreams.Write(LId, TSupportQuicPair.Pattern(ALength, 1), 0, ALength),
    'taken');
  LStreams := nil;
end;

procedure TTestQuicPathMtu.TraceChanges(ASide: TQuicSide; out AFrom, ATo: Int32;
  out ACount: Int32);
var
  LEvent: TQuicTraceEvent;
begin
  ACount := FPair.Recorder(ASide).Count(TQuicTraceEventKind.MtuUpdated);
  AFrom := 0;
  ATo := 0;
  if ACount = 0 then
    Exit;
  LEvent := FPair.Recorder(ASide).Event(TQuicTraceEventKind.MtuUpdated, 0);
  AFrom := LEvent.OldMtu;
  LEvent := FPair.Recorder(ASide).Event(TQuicTraceEventKind.MtuUpdated, ACount - 1);
  ATo := LEvent.NewMtu;
end;

procedure TTestQuicPathMtu.Settle(AAddresses: TSupportQuicAddressKind);
begin
  Prepare;
  FPair := FSetup.NewPair;
  FPair.UseAddresses(AAddresses);
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  FPair.RunFor(1000000);
end;

procedure TTestQuicPathMtu.SettleBelowTheCeiling;
begin
  Prepare;
  FPair := FSetup.NewPair;
  LinkLimited(Link1350);
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  FPair.RunFor(60000000);
end;

procedure TTestQuicPathMtu.BlackHoleTransfer;
begin
  Establish;
  CheckEquals(1472, Sizes(TQuicSide.Server), 'discovery first');
  FPair.Link.SetMaxDatagramBytes(TQuicSide.Client, 1200);
  CheckTrue(FPair.Transfer(TQuicSide.Server, TSupportQuicPair.Pattern(300000, 7), 120000000),
    'the data gets through');
end;

procedure TTestQuicPathMtu.TestDiscoveryReachesTheIpv4Ceiling;
begin
  Settle(TSupportQuicAddressKind.Ipv4);
  CheckEquals(1472, Sizes(TQuicSide.Client), 'the client');
  CheckEquals(1472, Sizes(TQuicSide.Server), 'the server');
  CheckEquals(1, FPair.Link.CountLargerThan(TQuicSide.Server, 1200), 'one probe, the client');
  CheckEquals(1, FPair.Link.CountLargerThan(TQuicSide.Client, 1200), 'one probe, the server');
  CheckEquals(1472, FPair.Link.LargestSent(TQuicSide.Server), 'the size of the probe');
end;

procedure TTestQuicPathMtu.TestDiscoveryReachesTheIpv6Ceiling;
begin
  Settle(TSupportQuicAddressKind.Ipv6);
  CheckEquals(1452, Sizes(TQuicSide.Client), 'the client');
  CheckEquals(1452, Sizes(TQuicSide.Server), 'the server');
  CheckEquals(1452, FPair.Link.LargestSent(TQuicSide.Server), 'no more');
end;

procedure TTestQuicPathMtu.TestAMappedPeerUsesTheIpv4Ceiling;
begin
  Settle(TSupportQuicAddressKind.MappedIpv4);
  CheckEquals(1472, Sizes(TQuicSide.Client), 'the client');
  CheckEquals(1472, Sizes(TQuicSide.Server), 'the server');
end;

procedure TTestQuicPathMtu.TestTheCeilingsAreConfigurable;
var
  LSettings: TQuicPathMtuSettings;
begin
  Prepare;
  LSettings := TQuicPathMtuSettings.Default;
  LSettings.MaxPayloadIpv4 := 1300;
  LSettings.MaxPayloadIpv6 := 1250;
  FSetup.ClientEndpoint.WithPathMtu(LSettings);
  FSetup.ServerEndpoint.WithPathMtu(LSettings);
  Establish;
  CheckEquals(1300, Sizes(TQuicSide.Client), 'IPv4');
  FreeAndNil(FPair);
  FPair := FSetup.NewPair;
  FPair.UseAddresses(TSupportQuicAddressKind.Ipv6);
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  FPair.RunFor(1000000);
  CheckEquals(1250, Sizes(TQuicSide.Client), 'IPv6');
end;

procedure TTestQuicPathMtu.TestDiscoveryStopsBelowTheLinkMtu;
var
  LSide: TQuicSide;
begin
  SettleBelowTheCeiling;
  for LSide := Low(TQuicSide) to High(TQuicSide) do
  begin
    CheckTrue((Sizes(LSide) >= 1331) and (Sizes(LSide) <= Link1350),
      'within a step of the link: ' + IntToStr(Sizes(LSide)));
    CheckTrue(FPair.Link.CountLargerThan(LSide.Peer, Link1350) >= 3,
      'three probes failed at a size');
  end;
end;

procedure TTestQuicPathMtu.TestPeerLimitCapsDiscovery;
begin
  Prepare;
  FSetup.ServerEndpoint.WithMaxReceiveUdpPayloadSize(1300);
  Establish;
  CheckEquals(1300, Sizes(TQuicSide.Client), 'the client stops at what the server takes');
  CheckEquals(0, FPair.Link.CountLargerThan(TQuicSide.Server, 1300), 'nothing above it');
  CheckEquals(1472, Sizes(TQuicSide.Server), 'the server, whose peer takes more');
end;

procedure TTestQuicPathMtu.TestAPeerLimitOf1200SendsNoProbe;
begin
  Prepare;
  FSetup.ServerEndpoint.WithMaxReceiveUdpPayloadSize(1200);
  Establish;
  CheckEquals(1200, Sizes(TQuicSide.Client), 'the client');
  CheckEquals(0, FPair.Link.CountLargerThan(TQuicSide.Server, 1200), 'no probe at all');
end;

procedure TTestQuicPathMtu.TestCapacityCapsDatagrams;
begin
  Prepare;
  FPair := FSetup.NewPair;
  FPair.Capacity := 1250;
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  CheckTrue(FPair.Transfer(TQuicSide.Server, TSupportQuicPair.Pattern(100000, 3), 60000000),
    'a transfer');
  CheckEquals(0, FPair.Link.CountLargerThan(TQuicSide.Server, 1250), 'none to the server');
  CheckEquals(0, FPair.Link.CountLargerThan(TQuicSide.Client, 1250), 'none to the client');
  CheckEquals(1200, Sizes(TQuicSide.Server), 'no probe fits the room, so none is sent');
end;

procedure TTestQuicPathMtu.TestACapacityBelowThePathSizeBoundsTheDatagram;
var
  LI, LFrom: Int32;
begin
  Establish;
  CheckEquals(1472, Sizes(TQuicSide.Server), 'discovery first');
  // the room a host has left for a datagram may be less than the path takes
  FPair.Capacity := 1300;
  LFrom := FPair.SentCount;
  CheckTrue(FPair.Transfer(TQuicSide.Server, TSupportQuicPair.Pattern(60000, 3), 60000000),
    'a transfer');
  for LI := LFrom to FPair.SentCount - 1 do
    CheckTrue(System.Length(FPair.Sent(LI).Data) <= 1300, 'within the room');
  CheckEquals(1472, Sizes(TQuicSide.Server), 'the path is as it was');
end;

procedure TTestQuicPathMtu.TestARoomBelowTheCeilingForOnePollDoesNotEndTheSearch;
begin
  Prepare;
  FPair := FSetup.NewPair;
  // the room of a poll is a property of the call, and the path takes more
  FPair.Capacity := 1300;
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  FPair.RunFor(1000000);
  CheckEquals(1200, Sizes(TQuicSide.Server), 'no probe fits, and none is sent');
  FPair.Capacity := 1500;
  FPair.RunFor(1000000);
  CheckEquals(1472, Sizes(TQuicSide.Server), 'the search was not over');
end;

procedure TTestQuicPathMtu.TestDisabledSendsNoProbe;
begin
  Prepare;
  FSetup.WithoutPathMtu;
  Establish;
  CheckEquals(0, FPair.Link.CountLargerThan(TQuicSide.Server, 1200), 'to the server');
  CheckEquals(0, FPair.Link.CountLargerThan(TQuicSide.Client, 1200), 'to the client');
  CheckEquals(1200, Sizes(TQuicSide.Client), 'the client');
  CheckEquals(0, FPair.Recorder(TQuicSide.Client).Count(TQuicTraceEventKind.MtuUpdated),
    'no change');
end;

procedure TTestQuicPathMtu.TestCeiling1200SendsNoProbe;
var
  LSettings: TQuicPathMtuSettings;
begin
  Prepare;
  LSettings := TQuicPathMtuSettings.Default;
  LSettings.MaxPayloadIpv4 := 1200;
  LSettings.MaxPayloadIpv6 := 1200;
  FSetup.ClientEndpoint.WithPathMtu(LSettings);
  FSetup.ServerEndpoint.WithPathMtu(LSettings);
  Establish;
  CheckEquals(0, FPair.Link.CountLargerThan(TQuicSide.Server, 1200), 'to the server');
  CheckEquals(0, FPair.Link.CountLargerThan(TQuicSide.Client, 1200), 'to the client');
  CheckEquals(1200, Sizes(TQuicSide.Server), 'the server');
end;

procedure TTestQuicPathMtu.TestNoProbeBeforeTheHandshakeIsConfirmed;
begin
  Prepare;
  FPair := FSetup.NewPair;
  FPair.Connect;
  // the client is established a round trip before HANDSHAKE_DONE confirms its handshake
  while FPair.Client.State <> TQuicConnectionState.Established do
    FPair.RunFor(1000);
  CheckFalse(FPair.Saw(TQuicSide.Client, TQuicConnectionEventKind.HandshakeConfirmed),
    'not confirmed yet');
  CheckEquals(0, FPair.Link.CountLargerThan(TQuicSide.Server, 1200), 'no probe before');
  CheckTrue(FPair.Handshake(5000000), 'confirmed');
  FPair.RunFor(1000000);
  CheckEquals(1, FPair.Link.CountLargerThan(TQuicSide.Server, 1200), 'and one after');
end;

procedure TTestQuicPathMtu.TestAProbeIsAPingPaddedAloneInItsDatagram;
var
  LI, LCount, LFrame: Int32;
  LPackets: TArray<TSupportQuicPacket>;
begin
  Establish;
  LCount := 0;
  for LI := 0 to FPair.SentCount - 1 do
    if (FPair.Sent(LI).Towards = TQuicSide.Server) and
      (System.Length(FPair.Sent(LI).Data) > 1200) then
    begin
      Inc(LCount);
      CheckEquals(1472, System.Length(FPair.Sent(LI).Data), 'padded to the size probed');
      LPackets := TSupportQuicWire.Parse(FPair.Sent(LI).Data, TQuicSide.Server);
      CheckEquals(1, System.Length(LPackets), 'alone in its datagram');
      CheckTrue(TSupportQuicWire.Has(LPackets[0], TQuicFrameKind.Ping), 'a PING');
      CheckTrue(TSupportQuicWire.Has(LPackets[0], TQuicFrameKind.Padding), 'and padding');
      for LFrame := 0 to System.Length(LPackets[0].Frames) - 1 do
        CheckTrue(LPackets[0].Frames[LFrame].Kind in [TQuicFrameKind.Ping,
          TQuicFrameKind.Padding, TQuicFrameKind.Ack], 'nothing else');
    end;
  CheckEquals(1, LCount, 'one');
  CheckEquals(1, ProbesTraced(TQuicSide.Client), 'its packet is named in the trace');
end;

procedure TTestQuicPathMtu.TestProbesAreNotMarked;
var
  LI, LMarked, LProbes: Int32;
begin
  Prepare;
  FPair := FSetup.NewPair;
  FPair.Link.EcnMode := TSupportQuicEcnMode.Pass;
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  CheckTrue(FPair.Transfer(TQuicSide.Client, TSupportQuicPair.Pattern(20000, 2), 20000000),
    'traffic');
  FPair.RunFor(1000000);
  LMarked := 0;
  LProbes := 0;
  for LI := 0 to FPair.SentCount - 1 do
    if IsProbe(FPair.Sent(LI)) then
    begin
      Inc(LProbes);
      CheckTrue(FPair.Sent(LI).Ecn = TQuicEcn.NotEct, 'a probe is not marked');
    end
    else if FPair.Sent(LI).Ecn <> TQuicEcn.NotEct then
      Inc(LMarked);
  CheckTrue(LMarked > 0, 'the rest of the datagrams are marked');
  CheckEquals(2, LProbes, 'a probe for each side');
end;

procedure TTestQuicPathMtu.TestProbeLossIsNotCongestion;
var
  LWindow: Int64;
begin
  Prepare;
  FPair := FSetup.NewPair;
  LinkLimited(1300);
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  LWindow := FPair.Server.Info.CongestionWindow;
  FPair.RunFor(30000000);
  CheckTrue(FPair.Link.CountLargerThan(TQuicSide.Client, 1300) >= 3, 'probes were lost');
  CheckEquals(0, FLog.CongestionEvents, 'no congestion event');
  CheckEquals(0, FLog.LostPackets, 'no packet lost to the controller');
  CheckTrue(ProbesLost(TQuicSide.Server) >= 3, 'the trace names the probes it lost');
  CheckEqualsUInt64(0, FPair.Server.Info.Stats.PacketsLost, 'a lost probe is no loss');
  CheckEqualsUInt64(0, FPair.Server.Info.Stats.CongestionEvents, 'and no congestion event');
  CheckEqualsInt64(LWindow, FPair.Server.Info.CongestionWindow, 'the window is as it was');
end;

procedure TTestQuicPathMtu.TestLossesOfFullPacketsWhileTheLinkCarriesThemAreNoBlackHole;
var
  LI, LBase: Int32;
begin
  Establish;
  CheckEquals(1472, Sizes(TQuicSide.Server), 'discovery first');
  // a queue that drops the tail of a burst: three full packets are lost, and a small one that
  // follows them is acknowledged before any full one is
  LBase := FPair.Link.CountLargerThan(TQuicSide.Client, 0);
  for LI := 0 to 2 do
    FPair.Link.Drop(TQuicSide.Client, LBase + LI);
  StartWrite(4200);
  FPair.RunFor(100);
  // three packets are behind them by the time one of these is acknowledged
  for LI := 1 to 3 do
  begin
    FPair.Server.Ping;
    FPair.RunFor(100);
  end;
  FPair.RunFor(5000000);
  CheckEquals(2, ProbesTraced(TQuicSide.Server), 'one probe at the size in use says so');
  CheckEquals(1472, Sizes(TQuicSide.Server), 'the path still carries them');
  CheckEquals(0, FPair.Recorder(TQuicSide.Server).CountDetail(TQuicTraceEventKind.MtuUpdated,
    '1472 1200'), 'and no fall was traced');
end;

procedure TTestQuicPathMtu.TestASearchThatEndsWithoutAChangeIsTraced;
var
  LCount: Int32;
begin
  Prepare;
  FPair := FSetup.NewPair;
  LinkLimited(1200);
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  FPair.RunFor(60000000);
  CheckEquals(1200, Sizes(TQuicSide.Server), 'nothing larger passes');
  LCount := FPair.Recorder(TQuicSide.Server).Count(TQuicTraceEventKind.MtuUpdated);
  CheckEquals(1, LCount, 'the end of the search is told');
  CheckTrue(FPair.Recorder(TQuicSide.Server).Event(TQuicTraceEventKind.MtuUpdated,
    0).MtuSearchDone, 'as done');
  CheckEquals(1200, FPair.Recorder(TQuicSide.Server).Event(TQuicTraceEventKind.MtuUpdated,
    0).NewMtu, 'at the size it has');
end;

procedure TTestQuicPathMtu.TestAProbeThePacerHoldsBackIsSentWhenItIsReleased;
begin
  Prepare;
  FSetup.ServerTransport.WithPacing(True);
  // a rate so low that the probes soon outrun it
  FLog.FixedPacingRate := 5000;
  FPair := FSetup.NewPair;
  LinkLimited(Link1350);
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  FPair.RunFor(120000000);
  // three probes at each of the four sizes the link refuses, 1472, 1404, 1370 and 1353
  CheckEquals(12, FPair.Link.CountLargerThan(TQuicSide.Client, Link1350), 'every probe goes');
  CheckEquals(1336, Sizes(TQuicSide.Server), 'and the search ends');
end;

procedure TTestQuicPathMtu.TestAPacedTransferDoesNotStarveTheProbe;
begin
  Prepare;
  FSetup.ServerTransport.WithPacing(True);
  FLog.FixedPacingRate := 20000;
  FPair := FSetup.NewPair;
  LinkLimited(Link1350);
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  // data waits for the pacer all the while, and each probe is larger than the datagrams of the
  // data
  StartWrite(1000000);
  FPair.RunFor(100000000);
  CheckEquals(1336, Sizes(TQuicSide.Server), 'the probes were sent between the data');
end;

procedure TTestQuicPathMtu.TestTheWindowIsNotRaisedByTheSize;
var
  LBefore: Int64;
begin
  Prepare;
  FPair := FSetup.NewPair;
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  LBefore := FPair.Server.Info.CongestionWindow;
  FPair.RunFor(1000000);
  CheckEquals(1472, Sizes(TQuicSide.Server), 'discovered');
  // RFC 8899 3: the size may not raise the window (RFC 9002 7.2 bounds it from below)
  CheckEqualsInt64(LBefore, FPair.Server.Info.CongestionWindow, 'unchanged');
end;

procedure TTestQuicPathMtu.TestTheControllerLearnsTheSize;
begin
  Prepare;
  FSetup.WithoutPathMtu;
  Establish;
  CheckEquals(1, FLog.Created.Count, 'one controller');
  CheckEquals(1200, FLog.Created[0], 'for datagrams of 1200 bytes');
  CheckEquals(0, FLog.SizeChanges.Count, 'never told of another size');
end;

procedure TTestQuicPathMtu.TestControllerToldOfSizeChanges;
begin
  BlackHoleTransfer;
  CheckEquals(1200, FLog.Created[0], 'created for 1200');
  CheckTrue(FLog.SizeChanges.Count >= 2, 'told twice');
  CheckEquals(1472, FLog.SizeChanges[0], 'up');
  CheckEquals(1200, FLog.SizeChanges[FLog.SizeChanges.Count - 1], 'down');
end;

procedure TTestQuicPathMtu.TestTheSizeIsTracedWhenItChanges;
var
  LFrom, LTo, LCount: Int32;
  LEvent: TQuicTraceEvent;
begin
  Establish;
  TraceChanges(TQuicSide.Server, LFrom, LTo, LCount);
  CheckEquals(1, LCount, 'once');
  CheckEquals(1200, LFrom, 'from');
  CheckEquals(1472, LTo, 'to');
  LEvent := FPair.Recorder(TQuicSide.Server).Event(TQuicTraceEventKind.MtuUpdated, 0);
  CheckTrue(LEvent.MtuSearchDone, 'the search is over at the ceiling');
  CheckEquals(1, FPair.Recorder(TQuicSide.Server).CountDetail(TQuicTraceEventKind.MtuUpdated,
    '1200 1472'), 'named');
end;

procedure TTestQuicPathMtu.TestTheWindowBoundsDatagramsOfThePathSize;
var
  LInFlight: Int64;
begin
  Establish;
  CheckEquals(1472, Sizes(TQuicSide.Server), 'discovery first');
  // 5 datagrams of 1472 bytes and room for one of 1200: not for one of 1472
  FLog.FixedWindow := 5 * 1472 + 1300;
  FPair.Link.Block(TQuicSide.Client, True);
  StartWrite(65000);
  FPair.Flush;
  LInFlight := FPair.Server.Info.BytesInFlight;
  CheckTrue(LInFlight <= FLog.FixedWindow, 'within the window: ' + IntToStr(LInFlight));
  CheckTrue(LInFlight >= 5 * 1400, 'and it is used: ' + IntToStr(LInFlight));
end;

procedure TTestQuicPathMtu.TestThePacerBurstFollowsThePathSize;
begin
  Establish;
  CheckEquals(1472, Sizes(TQuicSide.Server), 'discovery first');
  // a window that bounds nothing, and acknowledgments that never come: the first flight is the
  // burst the pacer allows, 256 datagrams of the path's size (a bucket sized for 1200 holds
  // 208 of 1472)
  FLog.FixedWindow := 1000000000;
  // a flight that is acknowledged fills the bucket again, to what the path size allows
  StartWrite(1000000);
  FPair.RunFor(5000000);
  FPair.Link.Block(TQuicSide.Client, True);
  StartWrite(1000000);
  FPair.Flush;
  CheckTrue(FPair.Server.Info.BytesInFlight > 330000, 'a burst of 256 datagrams of 1472 bytes: ' +
    IntToStr(FPair.Server.Info.BytesInFlight));
end;

procedure TTestQuicPathMtu.TestADatagramOfAnAnswerIsPaddedToTheMinimumAndNoMore;
var
  LI, LFrom, LCount: Int32;
  LNew: TQuicAddress;
  LPackets: TArray<TSupportQuicPacket>;
  LStreams: IQuicStreams;
  LId: UInt64;
begin
  Prepare;
  FSetup.ServerMigration := True;
  Establish;
  CheckEquals(1472, Sizes(TQuicSide.Server), 'discovery first');
  LFrom := FPair.SentCount;
  // the client's port changes: the server challenges the new address in a datagram of the
  // current path
  LNew := FPair.ClientAddress;
  LNew.Port := LNew.Port + 1;
  FPair.RebindClient(LNew);
  // enough from the new address for the server to send it a datagram of 1200 bytes
  LStreams := FPair.Client.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'a stream');
  LStreams.Write(LId, TSupportQuicPair.Pattern(3000, 4), 0, 3000);
  LStreams := nil;
  FPair.RunFor(15000);
  LCount := 0;
  for LI := LFrom to FPair.SentCount - 1 do
    if FPair.Sent(LI).Towards = TQuicSide.Client then
    begin
      LPackets := TSupportQuicWire.Parse(FPair.Sent(LI).Data, TQuicSide.Client);
      if TSupportQuicWire.Has(LPackets[0], TQuicFrameKind.PathChallenge) then
      begin
        Inc(LCount);
        CheckEquals(1200, System.Length(FPair.Sent(LI).Data),
          'the challenge is padded to 1200 bytes, not to the size of the path');
      end;
    end;
  CheckTrue(LCount >= 1, 'the server sent one');
end;

procedure TTestQuicPathMtu.TestTwoSidesDiscoverIndependently;
begin
  Prepare;
  FPair := FSetup.NewPair;
  FPair.Link.SetMaxDatagramBytes(TQuicSide.Server, 1300);
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  FPair.RunFor(60000000);
  CheckTrue((Sizes(TQuicSide.Client) >= 1281) and (Sizes(TQuicSide.Client) <= 1300),
    'the client is held by the link it sends over: ' + IntToStr(Sizes(TQuicSide.Client)));
  CheckEquals(1472, Sizes(TQuicSide.Server), 'the server is not');
end;

procedure TTestQuicPathMtu.TestBlackHoleFallsBackTo1200;
begin
  BlackHoleTransfer;
  CheckEquals(1200, Sizes(TQuicSide.Server), 'the sender is at 1200 again');
  CheckEquals(1, FPair.Recorder(TQuicSide.Server).CountDetail(TQuicTraceEventKind.MtuUpdated,
    '1472 1200'), 'traced');
end;

procedure TTestQuicPathMtu.TestTheSmallProbesStartWithTheSecondTimeout;
var
  LI, LFrom, LLarge, LSmall, LLater: Int32;
  LSeenSmall: Boolean;
  LFirstAt: TQuicInstant;
begin
  Establish;
  LFrom := FPair.SentCount;
  FPair.Link.SetMaxDatagramBytes(TQuicSide.Client, 1200);
  CheckTrue(FPair.Transfer(TQuicSide.Server, TSupportQuicPair.Pattern(200000, 5), 120000000),
    'through');
  // after the first datagram that is lost for good, the probes of the second timeout are small
  LLarge := 0;
  LSmall := 0;
  LLater := 0;
  LSeenSmall := False;
  LFirstAt := 0;
  for LI := LFrom to FPair.SentCount - 1 do
    if FPair.Sent(LI).Towards = TQuicSide.Client then
      if System.Length(FPair.Sent(LI).Data) > 1200 then
      begin
        Inc(LLarge);
        if LLarge = 1 then
          LFirstAt := FPair.Sent(LI).SentAt
        else if (FPair.Sent(LI).SentAt > LFirstAt) and not LSeenSmall then
          Inc(LLater);
      end
      else
      begin
        Inc(LSmall);
        if LLarge > 0 then
          LSeenSmall := True;
      end;
  CheckTrue(LLarge > 0, 'the path was lost large');
  CheckTrue(LSmall > 0, 'then went on small');
  // the first timeout sends its two probes as large as the path was; the second does not
  CheckEquals(2, LLater, 'two large probes after the flight, and then small ones');
  CheckEquals(1200, Sizes(TQuicSide.Server), 'and the confirmation ends the size');
end;

procedure TTestQuicPathMtu.TestBlackHoleSearchesAgainAfterCoolOff;
begin
  BlackHoleTransfer;
  CheckEquals(1200, Sizes(TQuicSide.Server), 'at 1200');
  FPair.Link.SetMaxDatagramBytes(TQuicSide.Client, 0);
  FPair.RunFor(30000000);
  FPair.Flush;
  FPair.RunFor(1000000);
  CheckEquals(1200, Sizes(TQuicSide.Server), 'not within the cool-off');
  FPair.RunFor(31000000);
  FPair.Flush;
  FPair.RunFor(2000000);
  CheckEquals(1472, Sizes(TQuicSide.Server), 'probing again');
end;

procedure TTestQuicPathMtu.TestRaiseTimerSearchesAgain;
var
  LSettled: Int32;
begin
  SettleBelowTheCeiling;
  LSettled := Sizes(TQuicSide.Server);
  CheckTrue(LSettled < 1472, 'settled below the ceiling');
  LinkLimited(0);
  FPair.RunFor(500000000);
  FPair.Flush;
  FPair.RunFor(1000000);
  CheckEquals(LSettled, Sizes(TQuicSide.Server), 'not before 600 seconds');
  FPair.RunFor(120000000);
  FPair.Flush;
  FPair.RunFor(5000000);
  CheckEquals(1472, Sizes(TQuicSide.Server), 'grows to the ceiling');
end;

procedure TTestQuicPathMtu.TestNewIpPathStartsAt1200;
var
  LNew: TQuicAddress;
begin
  Prepare;
  FSetup.ServerMigration := True;
  Establish;
  CheckEquals(1472, Sizes(TQuicSide.Server), 'discovery first');
  LNew := FPair.ClientAddress;
  LNew.Octets[3] := LNew.Octets[3] + 7;
  FPair.RebindClient(LNew);
  FPair.Client.Ping;
  // the datagram reaches the server and the server has not heard back from the new address
  FPair.RunFor(15000);
  CheckEquals(1200, Sizes(TQuicSide.Server), 'a new IP address is a new path');
  CheckEquals(1, FPair.Link.CountLargerThan(TQuicSide.Client, 1200),
    'no probe goes to an address that is not validated');
  CheckEquals(2, FLog.Created.Count, 'a controller of its own');
  CheckEquals(1200, FLog.Created[1], 'for datagrams of 1200 bytes');
  FPair.RunFor(2000000);
  CheckEquals(1472, Sizes(TQuicSide.Server), 'and is searched once validated');
end;

procedure TTestQuicPathMtu.TestPortOnlyChangeKeepsTheSize;
var
  LNew: TQuicAddress;
begin
  Prepare;
  FSetup.ServerMigration := True;
  Establish;
  CheckEquals(1472, Sizes(TQuicSide.Server), 'discovery first');
  LNew := FPair.ClientAddress;
  LNew.Port := LNew.Port + 1;
  FPair.RebindClient(LNew);
  FPair.Client.Ping;
  FPair.RunFor(15000);
  CheckEquals(1472, Sizes(TQuicSide.Server), 'the size follows the IP address');
  CheckEquals(1, FLog.Created.Count, 'and so does the controller');
end;

procedure TTestQuicPathMtu.TestLossesOnAPathLeftAreNoBlackHole;
var
  LNew: TQuicAddress;
begin
  Prepare;
  FSetup.ServerMigration := True;
  Establish;
  CheckEquals(1472, Sizes(TQuicSide.Server), 'discovery first');
  // a flight of large datagrams goes to the address the client has left, and is lost there
  StartWrite(14000);
  LNew := FPair.ClientAddress;
  LNew.Port := LNew.Port + 1;
  FPair.RebindClient(LNew);
  FPair.Client.Ping;
  FPair.RunFor(15000);
  // a small packet acknowledged after them, on the new path, says nothing of the size
  FPair.Server.Ping;
  FPair.RunFor(200000);
  CheckEquals(1472, Sizes(TQuicSide.Server), 'what the path left lost is no black hole');
end;

procedure TTestQuicPathMtu.TestAProbeInFlightWhenThePathChangesDoesNotEndTheSearch;
var
  LNew: TQuicAddress;
  LSteps: Int32;
begin
  Prepare;
  FSetup.ServerMigration := True;
  FPair := FSetup.NewPair;
  LinkLimited(Link1350);
  FPair.Connect;
  LSteps := 0;
  while (FPair.Link.CountLargerThan(TQuicSide.Client, 1200) = 0) and (LSteps < 1000) do
  begin
    FPair.RunFor(1000);
    Inc(LSteps);
  end;
  CheckEquals(1, FPair.Link.CountLargerThan(TQuicSide.Client, 1200), 'the first probe is out');
  // the client's port changes while that probe is in flight
  LNew := FPair.ClientAddress;
  LNew.Port := LNew.Port + 1;
  FPair.RebindClient(LNew);
  FPair.Client.Ping;
  FPair.RunFor(60000000);
  CheckTrue((Sizes(TQuicSide.Server) >= 1331) and (Sizes(TQuicSide.Server) <= Link1350),
    'the search goes on to the link: ' + IntToStr(Sizes(TQuicSide.Server)));
  CheckEquals(13, FPair.Link.CountLargerThan(TQuicSide.Client, Link1350),
    'the probe of the path left is forgotten, and a lost one of its is not counted again');
end;

procedure TTestQuicPathMtu.TestAFailedMoveBringsBackTheSizeOfThePathLeft;
var
  LNew: TQuicAddress;
begin
  Prepare;
  FSetup.ServerMigration := True;
  Establish;
  CheckEquals(1472, Sizes(TQuicSide.Server), 'discovery first');
  LNew := FPair.ClientAddress;
  LNew.Octets[3] := LNew.Octets[3] + 7;
  // the new address is never reachable from the server's side
  FPair.RebindClient(LNew);
  FPair.Client.Ping;
  FPair.RunFor(15000);
  CheckEquals(1200, Sizes(TQuicSide.Server), 'moved');
  FPair.Link.Block(TQuicSide.Client, True);
  FPair.Link.Block(TQuicSide.Server, True);
  FPair.RunFor(30000000);
  CheckTrue(FPair.Saw(TQuicSide.Server, TQuicConnectionEventKind.PathValidationFailed),
    'the validation failed');
  CheckEquals(1472, Sizes(TQuicSide.Server), 'back on the path left, with its size');
end;

{ TTestQuicPathMtuDatagrams }

procedure TTestQuicPathMtuDatagrams.TearDown;
begin
  FreeAndNil(FPair);
  FreeAndNil(FSetup);
  inherited TearDown;
end;

procedure TTestQuicPathMtuDatagrams.Establish(AMtu: Boolean);
begin
  FreeAndNil(FPair);
  FreeAndNil(FSetup);
  FSetup := TSupportQuicSetup.CreateMock;
  FSetup.ClientTransport.WithMaxDatagramFrameSize(65535);
  FSetup.ServerTransport.WithMaxDatagramFrameSize(65535);
  FSetup.ClientTransport.WithMaxIdleTimeoutMs(600000);
  FSetup.ServerTransport.WithMaxIdleTimeoutMs(600000);
  if not AMtu then
    FSetup.WithoutPathMtu;
  FPair := FSetup.NewPair;
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
end;

procedure TTestQuicPathMtuDatagrams.StartWrite(ALength: Int32);
var
  LId: UInt64;
  LStreams: IQuicStreams;
begin
  LStreams := FPair.Server.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'a stream');
  CheckEquals(ALength, LStreams.Write(LId, TSupportQuicPair.Pattern(ALength, 3), 0, ALength),
    'taken');
  LStreams := nil;
end;

function TTestQuicPathMtuDatagrams.Datagram(ALength: Int32; ASeed: Byte): TBytes;
begin
  Result := TSupportQuicPair.Pattern(ALength, ASeed);
end;

procedure TTestQuicPathMtuDatagrams.TestDatagramLimitFollowsDiscovery;
begin
  Establish(True);
  CheckEquals(TQuicDatagramLimits.GuaranteedMaxSize, FPair.Server.Datagrams.MaxSize,
    'the floor before it is raised');
  FPair.RunFor(1000000);
  // 1472 bytes less the shortest header with the longest ID, the tag, and the frame head
  CheckEquals(1428, FPair.Server.Datagrams.MaxSize, 'the server');
  CheckEquals(1428, FPair.Client.Datagrams.MaxSize, 'the client');
  CheckTrue(FPair.Server.Info.MaxUdpPayloadSize > FPair.Server.Datagrams.MaxSize,
    'the payload of the path holds the datagram and its framing');
  CheckTrue(FPair.Server.Datagrams.TrySend(Datagram(1428, 1), 0, 1428) =
    TQuicDatagramSendResult.Queued, 'the largest');
  CheckTrue(FPair.Server.Datagrams.TrySend(Datagram(1429, 1), 0, 1429) =
    TQuicDatagramSendResult.TooLarge, 'one more');
end;

procedure TTestQuicPathMtuDatagrams.TestADatagramOfTheLimitIsDelivered;
var
  LGot: TBytes;
begin
  Establish(True);
  FPair.RunFor(1000000);
  CheckTrue(FPair.Server.Datagrams.TrySend(Datagram(1428, 4), 0, 1428) =
    TQuicDatagramSendResult.Queued, 'queued');
  FPair.RunFor(1000000);
  CheckTrue(FPair.Client.Datagrams.TryReceive(LGot), 'it arrives');
  CheckEqualBytes('whole', Datagram(1428, 4), LGot);
end;

procedure TTestQuicPathMtuDatagrams.TestGuaranteedSizeAlwaysFits;
var
  LGot: TBytes;
begin
  Establish(False);
  CheckEquals(1156, TQuicDatagramLimits.GuaranteedMaxSize, 'the constant');
  CheckEquals(TQuicDatagramLimits.GuaranteedMaxSize, FPair.Server.Datagrams.MaxSize,
    'what a path of 1200 holds');
  CheckTrue(FPair.Server.Datagrams.TrySend(Datagram(1156, 6), 0, 1156) =
    TQuicDatagramSendResult.Queued, 'queued');
  FPair.RunFor(1000000);
  CheckTrue(FPair.Client.Datagrams.TryReceive(LGot), 'it arrives');
  CheckEqualBytes('whole', Datagram(1156, 6), LGot);
end;

procedure TTestQuicPathMtuDatagrams.TestTheSizeChangeIsToldOnce;
begin
  Establish(True);
  CheckEquals(0, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.DatagramSizeChanged),
    'not before');
  FPair.RunFor(1000000);
  CheckEquals(1, FPair.EventCount(TQuicSide.Server,
    TQuicConnectionEventKind.DatagramSizeChanged), 'the server');
  CheckEquals(1, FPair.EventCount(TQuicSide.Client,
    TQuicConnectionEventKind.DatagramSizeChanged), 'the client');
end;

procedure TTestQuicPathMtuDatagrams.TestBlackHoleDropsQueuedLargeDatagrams;
var
  LI: Int32;
begin
  Establish(True);
  FPair.RunFor(1000000);
  CheckEquals(1428, FPair.Server.Datagrams.MaxSize, 'discovery first');
  // the window is full of data nobody acknowledges, so the datagrams wait
  FPair.Link.SetMaxDatagramBytes(TQuicSide.Client, 1200);
  CheckEquals(1, FPair.EventCount(TQuicSide.Server,
    TQuicConnectionEventKind.DatagramSizeChanged), 'one event so far');
  for LI := 1 to 3 do
    FPair.Server.Datagrams.TrySend(Datagram(1400, Byte(LI)), 0, 1400);
  FPair.Server.Datagrams.TrySend(Datagram(100, 9), 0, 100);
  CheckTrue(FPair.Transfer(TQuicSide.Server, TSupportQuicPair.Pattern(300000, 7), 120000000),
    'the data gets through');
  CheckEquals(1156, FPair.Server.Datagrams.MaxSize, 'the limit fell');
  CheckEquals(2, FPair.EventCount(TQuicSide.Server,
    TQuicConnectionEventKind.DatagramSizeChanged), 'and was told');
end;

procedure TTestQuicPathMtuDatagrams.TestADatagramOnAPathOf20000IsDelivered;
var
  LSettings: TQuicPathMtuSettings;
  LGot: TBytes;
  LSize: Int32;
begin
  FreeAndNil(FPair);
  FreeAndNil(FSetup);
  FSetup := TSupportQuicSetup.CreateMock;
  FSetup.ClientTransport.WithMaxDatagramFrameSize(65535);
  FSetup.ServerTransport.WithMaxDatagramFrameSize(65535);
  FSetup.ClientTransport.WithMaxIdleTimeoutMs(600000);
  FSetup.ServerTransport.WithMaxIdleTimeoutMs(600000);
  LSettings := TQuicPathMtuSettings.Default;
  LSettings.MaxPayloadIpv4 := 20000;
  FSetup.ClientEndpoint.WithPathMtu(LSettings);
  FSetup.ServerEndpoint.WithPathMtu(LSettings);
  FPair := FSetup.NewPair;
  FPair.Capacity := 20000;
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  // a probe waits for a window that holds it
  CheckTrue(FPair.Transfer(TQuicSide.Server, TSupportQuicPair.Pattern(300000, 7), 60000000),
    'the window grows');
  FPair.RunFor(1000000);
  CheckEquals(20000, FPair.Server.Info.MaxUdpPayloadSize, 'the path');
  // the length of a datagram this large takes four bytes
  LSize := FPair.Server.Datagrams.MaxSize;
  // 20000 bytes less the shortest header with the longest ID, the tag, the type and a length of
  // four bytes
  CheckEquals(19954, LSize, 'the limit of the path');
  CheckTrue(FPair.Server.Datagrams.TrySend(Datagram(LSize, 5), 0, LSize) =
    TQuicDatagramSendResult.Queued, 'the largest');
  CheckTrue(FPair.Server.Datagrams.TrySend(Datagram(100, 6), 0, 100) =
    TQuicDatagramSendResult.Queued, 'and one behind it');
  FPair.RunFor(1000000);
  CheckTrue(FPair.Client.Datagrams.TryReceive(LGot), 'the largest arrives');
  CheckEqualBytes('whole', Datagram(LSize, 5), LGot);
  CheckTrue(FPair.Client.Datagrams.TryReceive(LGot), 'and the one behind it');
  CheckEqualBytes('whole', Datagram(100, 6), LGot);
end;

procedure TTestQuicPathMtuDatagrams.TestAMoveToAnotherPathDropsQueuedLargeDatagrams;
var
  LI: Int32;
  LNew: TQuicAddress;
  LInfo: TQuicConnectionInfo;
begin
  Establish(True);
  FPair.RunFor(1000000);
  CheckEquals(1428, FPair.Server.Datagrams.MaxSize, 'discovery first');
  // nothing reaches the client, so the window fills and the datagrams wait
  FPair.Link.Block(TQuicSide.Client, True);
  StartWrite(100000);
  FPair.RunFor(200000);
  for LI := 1 to 3 do
    CheckTrue(FPair.Server.Datagrams.TrySend(Datagram(1400, Byte(LI)), 0, 1400) =
      TQuicDatagramSendResult.Queued, 'a large datagram');
  CheckTrue(FPair.Server.Datagrams.TrySend(Datagram(100, 9), 0, 100) =
    TQuicDatagramSendResult.Queued, 'a small one');
  LNew := FPair.ClientAddress;
  LNew.Octets[3] := LNew.Octets[3] + 7;
  FPair.RebindClient(LNew);
  FPair.Client.Ping;
  FPair.RunFor(15000);
  LInfo := FPair.Server.Info;
  CheckEquals(1200, LInfo.MaxUdpPayloadSize, 'the new path is at 1200');
  CheckEquals(1156, FPair.Server.Datagrams.MaxSize, 'the limit fell with it');
  CheckEqualsUInt64(3, LInfo.Stats.DroppedOversizeDatagrams, 'the large ones were dropped');
  CheckEquals(2, FPair.EventCount(TQuicSide.Server,
    TQuicConnectionEventKind.DatagramSizeChanged), 'and the application was told');
end;

{ TTestQuicPathMtuLimits }

procedure TTestQuicPathMtuLimits.TearDown;
begin
  FreeAndNil(FWorld);
  inherited TearDown;
end;

function TTestQuicPathMtuLimits.SettledSize(AFamily: TQuicAddressFamily;
  ALimit: Int32): Int32;
var
  LHandle: TQuicConnectionHandle;
begin
  FreeAndNil(FWorld);
  FWorld := TSupportQuicEndpointWorld.Create(TSupportQuicEndpointSetup.Create);
  FWorld.Client.Endpoint.LimitSendPayload(AFamily, ALimit);
  CheckTrue(FWorld.Establish(LHandle), 'established');
  FWorld.Network.RunFor(1000000);
  Result := FWorld.ClientConnection(LHandle).Info.MaxUdpPayloadSize;
end;

procedure TTestQuicPathMtuLimits.TestTheBuilderTakes1200To65527;
var
  LBuilder: IQuicEndpointConfigBuilder;
  LSettings: TQuicPathMtuSettings;
begin
  LBuilder := TQuicEndpointConfigBuilder.Create(
    TMockQuicCryptoProvider.Create as IQuicCryptoProvider)
    as IQuicEndpointConfigBuilder;
  LSettings := TQuicPathMtuSettings.Default;
  LSettings.MaxPayloadIpv4 := 1200;
  LSettings.MaxPayloadIpv6 := 65527;
  LBuilder.WithPathMtu(LSettings);
  CheckEquals(1200, LBuilder.Build.PathMtu.MaxPayloadIpv4, 'IPv4');
  CheckEquals(65527, LBuilder.Build.PathMtu.MaxPayloadIpv6, 'IPv6');
  LSettings.Enabled := False;
  LBuilder.WithPathMtu(LSettings);
  CheckFalse(LBuilder.Build.PathMtu.Enabled, 'off');
end;

procedure TTestQuicPathMtuLimits.TestTheBuilderRefusesAnythingElse;
var
  LBuilder: IQuicEndpointConfigBuilder;
  LSettings: TQuicPathMtuSettings;
  LRefused: Int32;

  procedure Attempt(AV4, AV6: Int32);
  begin
    LSettings := TQuicPathMtuSettings.Default;
    LSettings.MaxPayloadIpv4 := AV4;
    LSettings.MaxPayloadIpv6 := AV6;
    try
      LBuilder.WithPathMtu(LSettings);
    except
      on EQuicArgumentException do
        Inc(LRefused);
    end;
  end;

begin
  LBuilder := TQuicEndpointConfigBuilder.Create(
    TMockQuicCryptoProvider.Create as IQuicCryptoProvider)
    as IQuicEndpointConfigBuilder;
  LRefused := 0;
  Attempt(1199, 1452);
  Attempt(65528, 1452);
  Attempt(1472, 1199);
  Attempt(1472, 65528);
  CheckEquals(4, LRefused, 'each');
end;

procedure TTestQuicPathMtuLimits.TestDefaultsAreEthernetAndEnabled;
var
  LSettings: TQuicPathMtuSettings;
  LConfig: IQuicEndpointConfig;
begin
  LSettings := TQuicPathMtuSettings.Default;
  CheckTrue(LSettings.Enabled, 'on');
  CheckEquals(1472, LSettings.MaxPayloadIpv4, 'IPv4');
  CheckEquals(1452, LSettings.MaxPayloadIpv6, 'IPv6');
  LConfig := (TQuicEndpointConfigBuilder.Create(
    TMockQuicCryptoProvider.Create as IQuicCryptoProvider) as IQuicEndpointConfigBuilder).Build;
  CheckTrue(LConfig.PathMtu.Enabled, 'on by default');
  CheckEquals(1472, LConfig.PathMtu.MaxPayloadIpv4, 'IPv4 by default');
  CheckEquals(65527, LConfig.MaxReceiveUdpPayloadSize, 'the receive limit');
end;

procedure TTestQuicPathMtuLimits.TestAnEndpointLimitLowersTheCeiling;
begin
  CheckEquals(1300, SettledSize(TQuicAddressFamily.IPv4, 1300), 'the limit');
  CheckEquals(1200, SettledSize(TQuicAddressFamily.IPv4, 1200), 'a socket that fragments');
end;

procedure TTestQuicPathMtuLimits.TestAnEndpointLimitAppliesToItsServerConnectionsToo;
var
  LHandle: TQuicConnectionHandle;
begin
  FreeAndNil(FWorld);
  FWorld := TSupportQuicEndpointWorld.Create(TSupportQuicEndpointSetup.Create);
  FWorld.Server.Endpoint.LimitSendPayload(TQuicAddressFamily.IPv4, 1300);
  CheckTrue(FWorld.Establish(LHandle), 'established');
  FWorld.Network.RunFor(1000000);
  CheckEquals(1300, FWorld.ServerConnection(0).Info.MaxUdpPayloadSize, 'the server');
  CheckEquals(1472, FWorld.ClientConnection(LHandle).Info.MaxUdpPayloadSize, 'the client');
end;

procedure TTestQuicPathMtuLimits.TestAnEndpointLimitNeverRaisesTheCeiling;
begin
  CheckEquals(1472, SettledSize(TQuicAddressFamily.IPv4, 9000), 'the config');
end;

procedure TTestQuicPathMtuLimits.TestALimitOfAnotherFamilyLeavesThePathAlone;
begin
  // the world's paths are IPv4
  CheckEquals(1472, SettledSize(TQuicAddressFamily.IPv6, 1200), 'IPv6 only');
end;

procedure TTestQuicPathMtuLimits.TestALimitForNoFamilyIsRefused;
var
  LEndpoint: IQuicEndpoint;
  LSetup: TSupportQuicEndpointSetup;
  LRefused: Boolean;
begin
  LSetup := TSupportQuicEndpointSetup.Create;
  try
    LEndpoint := TQuicEndpoint.Open(LSetup.ClientEndpointConfig);
  finally
    LSetup.Free;
  end;
  LRefused := False;
  try
    LEndpoint.LimitSendPayload(TQuicAddressFamily.None, 1200);
  except
    on EQuicArgumentException do
      LRefused := True;
  end;
  CheckTrue(LRefused, 'no family');
end;

procedure TTestQuicPathMtuLimits.TestAnEndpointLimitOutsideTheRangeIsRefused;
var
  LEndpoint: IQuicEndpoint;
  LRefused: Int32;
  LSetup: TSupportQuicEndpointSetup;
begin
  LSetup := TSupportQuicEndpointSetup.Create;
  try
    LEndpoint := TQuicEndpoint.Open(LSetup.ClientEndpointConfig);
  finally
    LSetup.Free;
  end;
  LRefused := 0;
  try
    LEndpoint.LimitSendPayload(TQuicAddressFamily.IPv4, 1199);
  except
    on EQuicArgumentException do
      Inc(LRefused);
  end;
  try
    LEndpoint.LimitSendPayload(TQuicAddressFamily.IPv6, 65528);
  except
    on EQuicArgumentException do
      Inc(LRefused);
  end;
  LEndpoint.LimitSendPayload(TQuicAddressFamily.IPv4, 1200);
  LEndpoint.LimitSendPayload(TQuicAddressFamily.IPv6, 65527);
  CheckEquals(2, LRefused, 'both');
end;

procedure TTestQuicPathMtuLimits.TestTheMappedPeerOfTheSettingsIsIpv4;
var
  LSettings: TQuicPathMtuSettings;
  LAddress: TQuicAddress;
begin
  LSettings := TQuicPathMtuSettings.Default;
  LSettings.MaxPayloadIpv4 := 1400;
  LSettings.MaxPayloadIpv6 := 1300;
  LAddress := Default(TQuicAddress);
  LAddress.Family := TQuicAddressFamily.IPv4;
  CheckEquals(1400, LSettings.MaxPayloadFor(LAddress), 'IPv4');
  LAddress.Family := TQuicAddressFamily.IPv6;
  CheckEquals(1300, LSettings.MaxPayloadFor(LAddress), 'IPv6');
  LAddress.Octets[10] := $FF;
  LAddress.Octets[11] := $FF;
  CheckEquals(1400, LSettings.MaxPayloadFor(LAddress), 'IPv4-mapped');
  LAddress.Octets[9] := 1;
  CheckEquals(1300, LSettings.MaxPayloadFor(LAddress), 'not mapped');
  LAddress.Octets[9] := 0;
  LAddress.Octets[11] := 0;
  CheckEquals(1300, LSettings.MaxPayloadFor(LAddress), 'not mapped either');
end;

{ TTestQuicNetPathMtu }

procedure TTestQuicNetPathMtu.TearDown;
begin
  FConnection := nil;
  FPeer := nil;
  FreeAndNil(FPair);
  inherited TearDown;
end;

procedure TTestQuicNetPathMtu.Open(AFragmenting: TQuicDatagramSocketCapabilities);
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
begin
  TSupportQuicNetConfigs.ClientWithTransport(
    TSupportQuicNetConfigs.DatagramTransport(65535, 0), LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.ServerWithTransport(
    TSupportQuicNetConfigs.DatagramTransport(65535, 0), LServerEndpoint, LServerConfig);
  LClientEndpoint := TSupportQuicNetConfigs.WithPathMtu(LClientEndpoint, True);
  LServerEndpoint := TSupportQuicNetConfigs.WithPathMtu(LServerEndpoint, True);
  if AFragmenting <> [] then
    FPair := TSupportQuicNetPair.CreateFragmenting(AFragmenting, LClientEndpoint,
      LClientConfig, LServerEndpoint, LServerConfig)
  else
    FPair := TSupportQuicNetPair.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
      LServerConfig);
  FConnection := FPair.Connect;
  FPeer := FPair.Accept;
end;

function TTestQuicNetPathMtu.WaitForSizeChange: Boolean;
begin
  Result := WaitForSizeChange(TSupportQuicNetPair.TimeoutMs);
end;

function TTestQuicNetPathMtu.WaitForSizeChange(ATimeoutMs: Int32): Boolean;
var
  LEvent: TQuicConnectionEvent;
begin
  Result := False;
  while FConnection.TryNextEvent(ATimeoutMs, LEvent) do
    if LEvent.Kind = TQuicConnectionEventKind.DatagramSizeChanged then
      Exit(True);
end;

procedure TTestQuicNetPathMtu.TestTheSizeChangeIsDeliveredAsAnEvent;
begin
  Open([]);
  CheckTrue(WaitForSizeChange, 'the event comes');
  CheckEquals(1472, FConnection.Info.Connection.MaxUdpPayloadSize, 'with the size in Info');
  CheckTrue(FConnection.Info.Connection.MaxUdpPayloadSize > FConnection.MaxDatagramSize,
    'the UDP payload is larger than what an RFC 9221 datagram may hold');
end;

procedure TTestQuicNetPathMtu.TestTheDatagramLimitFollowsTheSize;
var
  LData, LGot: TBytes;
begin
  Open([]);
  CheckTrue(WaitForSizeChange, 'the event comes');
  CheckEquals(1428, FConnection.MaxDatagramSize, 'the limit is that of the path');
  LData := TSupportQuicPair.Pattern(1428, 5);
  CheckTrue(FConnection.TrySendDatagram(LData, 0, 1428) = TQuicDatagramSendResult.Queued,
    'the largest');
  CheckTrue(FPeer.TryReceiveDatagram(TSupportQuicNetPair.TimeoutMs, LGot), 'it arrives');
  CheckEqualBytes('whole', LData, LGot);
  LData := TSupportQuicPair.Pattern(1429, 5);
  CheckTrue(FConnection.TrySendDatagram(LData, 0, 1429) = TQuicDatagramSendResult.TooLarge,
    'one more');
end;

procedure TTestQuicNetPathMtu.TestASocketThatMayFragmentKeepsEveryDatagramAt1200;
var
  LData, LGot: TBytes;
begin
  Open([TQuicDatagramSocketCapability.MayFragmentIpv4]);
  // a datagram each way is a round trip that a probe would have been answered in
  LData := TSupportQuicPair.Pattern(100, 1);
  CheckTrue(FConnection.TrySendDatagram(LData, 0, 100) = TQuicDatagramSendResult.Queued,
    'queued');
  CheckTrue(FPeer.TryReceiveDatagram(TSupportQuicNetPair.TimeoutMs, LGot), 'it arrives');
  CheckTrue(FPeer.TrySendDatagram(LData, 0, 100) = TQuicDatagramSendResult.Queued, 'back');
  CheckTrue(FConnection.TryReceiveDatagram(TSupportQuicNetPair.TimeoutMs, LGot), 'it arrives');
  // a probe would have been answered long before
  CheckFalse(WaitForSizeChange(300), 'the size never changes');
  CheckEquals(1200, FConnection.Info.Connection.MaxUdpPayloadSize, 'the client');
  CheckEquals(1200, FPeer.Info.Connection.MaxUdpPayloadSize, 'the server');
  CheckEquals(1156, FConnection.MaxDatagramSize, 'the datagram limit');
end;

procedure TTestQuicNetPathMtu.TestASocketThatMayFragmentToIpv6OnlyLeavesIpv4Probing;
begin
  // the pair's paths are IPv4
  Open([TQuicDatagramSocketCapability.MayFragmentIpv6]);
  CheckTrue(WaitForSizeChange, 'discovery goes on');
  CheckTrue(FConnection.Info.Connection.MaxUdpPayloadSize > 1200, 'the client');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicPathMtuState);
  RegisterTest(TTestQuicPathMtu);
  RegisterTest(TTestQuicPathMtuDatagrams);
  RegisterTest(TTestQuicPathMtuLimits);
  RegisterTest(TTestQuicNetPathMtu);
{$ELSE}
  RegisterTest(TTestQuicPathMtuState.Suite);
  RegisterTest(TTestQuicPathMtu.Suite);
  RegisterTest(TTestQuicPathMtuDatagrams.Suite);
  RegisterTest(TTestQuicPathMtuLimits.Suite);
  RegisterTest(TTestQuicNetPathMtu.Suite);
{$ENDIF FPC}

end.
