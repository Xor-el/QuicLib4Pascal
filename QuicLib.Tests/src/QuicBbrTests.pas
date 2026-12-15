{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicBbrTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}
{$SCOPEDENUMS ON}

uses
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
  QlpQuicConnectionTypes,
  QlpRecoveryTypes,
  QlpICongestionController,
  QlpCubicController,
  QlpBbrController,
  QlpIQuicConfig,
  QlpQuicConfigBuilders,
  SupportQuicLinkSimulator,
  SupportQuicPair,
  QuicLibTestBase;

type
  /// <summary>
  /// The BBR controller on samples made by hand: each step advances the time, by a round trip
  /// unless set otherwise, and hands over one acknowledgment, which starts a new packet-timed
  /// round trip unless told otherwise. Datagrams are 1200 bytes and the initial window 12000.
  /// </summary>
  TTestQuicBbr = class(TQuicLibTestCaseBase)
  strict private
  var
    FController: ICongestionController;
    FNow: TQuicInstant;
    FRtt, FElapse: TQuicDuration;
    FDelivered, FLost: UInt64;
    // what the next sample says of the loss since its newest packet was sent
    FSampleLost: UInt64;
    FSampleTxInFlight: Int64;
    procedure Ack(ARate: UInt64; AInFlight: Int64; ANewlyAcked: Int64 = 12000;
      AAppLimited: Boolean = False; ANewRound: Boolean = True);
    /// <summary>Acknowledgments that carry Startup to Drain.</summary>
    procedure FillThePipe(ARate: UInt64 = 2000000);
    /// <summary>FillThePipe, then on to ProbeBW_CRUISE.</summary>
    procedure ReachCruise(ARate: UInt64 = 2000000);
    /// <summary>From ProbeBW_CRUISE to ProbeBW_UP.</summary>
    procedure ReachUp(ARate: UInt64 = 2000000);
    procedure Lose(ATxInFlight: Int64; ALostSince: UInt64; AAppLimited: Boolean = False);
    procedure Congestion(APersistent, AFromEcn: Boolean; ASentTime: TQuicInstant);
    procedure Sent(ABytesInFlight: Int64; AAppLimited: Boolean = False);
    function Rate: UInt64;
    procedure CheckPhase(AExpected: TBbrPhase; const AWhere: string);
    function Controller: TBbrController;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestANewFlowStartsInStartup;
    procedure TestTheFirstRttSampleSetsThePacingRate;
    procedure TestStartupEndsAfterThreeRoundsWithoutAQuarterMoreBandwidth;
    procedure TestApplicationLimitedRoundsDoNotEndStartup;
    procedure TestOnlyANewRoundCountsTowardsThePlateau;
    procedure TestThePacingRateIsNotLoweredBeforeThePipeIsFull;
    procedure TestStartupEndsOnLossWithSixLossEvents;
    procedure TestSixPacketsLostInOneAcknowledgmentAreSixLossEvents;
    procedure TestFiveLossEventsDoNotEndStartup;
    procedure TestLossOutsideRecoveryDoesNotEndStartup;
    procedure TestDrainEndsWhenTheFlightFallsToTheBdp;
    procedure TestDrainEndsAfterThreeRoundsWhateverIsInFlight;
    procedure TestProbeBwDownCruisesOnceTheQueueIsDrained;
    procedure TestCruiseRefillsAndProbesAfterTheWait;
    procedure TestAShallowPathProbesAsOftenAsRenoWould;
    procedure TestADeepPathProbesAfterAtMostSixtyThreeRounds;
    procedure TestProbeUpEndsWhenTheBandwidthPlateaus;
    procedure TestLossWhileProbingSetsTheLongTermBound;
    procedure TestTheLongTermBoundIsNotBelowBetaOfTheTarget;
    procedure TestLossUnderTheThresholdKeepsProbing;
    procedure TestApplicationLimitedLossDoesNotBoundTheFlight;
    procedure TestAProbeAfterATooHighOneStopsAtTheBoundAndProbesAgain;
    procedure TestTheLongTermBoundGrowsByTwiceAsMuchEachRound;
    procedure TestHeadroomIsLeftBelowTheLongTermBound;
    procedure TestLossWhileCruisingBoundsTheShortTermModelOncePerRound;
    procedure TestLossInStartupDoesNotBoundTheShortTermModel;
    procedure TestRefillForgetsTheShortTermModel;
    procedure TestTheBandwidthFilterSpansTwoCycles;
    procedure TestApplicationLimitedSamplesNeitherLowerNorAgeTheBandwidth;
    procedure TestProbeRttStartsAfterTenSecondsAndEndsAfterTwoHundredMilliseconds;
    procedure TestProbeRttWaitsForARound;
    procedure TestProbeRttIsSkippedAfterAnIdlePeriod;
    procedure TestARestartFromIdlePacesAtTheBandwidth;
    procedure TestPersistentCongestionCollapsesTheWindowForGood;
    procedure TestProbeRttDoesNotRestoreAWindowLostToPersistentCongestion;
    procedure TestAnEcnSignalBoundsTheShortTermFlightOncePerRound;
    procedure TestAnEcnSignalCutsNoLowerThanTheLastRoundDelivered;
    procedure TestAggregatedAcknowledgmentsAreRememberedForTenRounds;
    procedure TestStartupRemembersAggregationForOneRound;
    procedure TestTheSendQuantumFollowsThePacingRate;
    procedure TestTheWindowIsNeverBelowFourDatagrams;
    procedure TestADatagramSizeChange;
    procedure TestACloneKeepsTheState;
    procedure TestBbrRequiresPacing;
  end;

  /// <summary>A recorder of the round-trip times and of the phases of a controller.</summary>
  TBbrLog = class(TObject)
  public
  var
    Rtts: TList<TQuicDuration>;
    /// <summary>The phases entered, in order, and when.</summary>
    Phases: TList<TBbrPhase>;
    Times: TList<TQuicInstant>;
    /// <summary>The controller recorded; nil when it is not a BBR one.</summary>
    Controller: ICongestionController;
    constructor Create;
    destructor Destroy; override;
    function Bbr: TBbrController;
  end;

  TBbrRecorder = class(TInterfacedObject, ICongestionController)
  strict private
  var
    FInner: ICongestionController;
    FLog: TBbrLog;
  public
    constructor Create(const AInner: ICongestionController; ALog: TBbrLog);
    procedure OnPacketSent(ANow: TQuicInstant; const APacket: TQuicSentPacketInfo);
    procedure OnPacketsAcked(ANow: TQuicInstant; const AAck: TQuicAckSummary;
      const ARtt: TQuicRttSnapshot; const ARate: TQuicRateSample);
    procedure OnPacketLost(ANow: TQuicInstant; const APacket: TQuicLostPacketInfo);
    procedure OnCongestionEvent(ANow: TQuicInstant; ASentTime: TQuicInstant;
      APersistent, AFromEcn: Boolean; ALostBytes: Int64);
    procedure OnMaxUdpPayloadSizeChanged(ASize: Int32);
    function CongestionWindow: Int64;
    function SlowStartThreshold: Int64;
    function PacingRate(const ARtt: TQuicRttSnapshot): UInt64;
    function Clone: ICongestionController;
    function HoldsAppLimited: Boolean;
  end;

  TBbrRecorderFactory = class(TInterfacedObject, ICongestionControllerFactory)
  strict private
  var
    FBbr: Boolean;
    FLog: TBbrLog;
  public
    constructor Create(ABbr: Boolean; ALog: TBbrLog);
    function CreateController(AMaxUdpPayloadSize: Int32): ICongestionController;
    function RequiresPacing: Boolean;
  end;

  /// <summary>BBR, and CUBIC beside it, sending from the client over a simulated
  /// bottleneck.</summary>
  TTestQuicBbrLink = class(TQuicLibTestCaseBase)
  strict private const
    // 10 Mbit/s and a 40 ms round trip: a BDP of 50000 bytes
    LinkRate = 1250000;
    OneWayDelay = 20000;
    Bdp = 50000;
  strict private
  var
    FPair: TSupportQuicPair;
    FLog: TBbrLog;
    procedure Establish(ABbr: Boolean; ARate: UInt64; AQueueBytes: Int64;
      ALossPercent: Int32 = 0);
    /// <summary>Sends ALength bytes and returns the goodput in bytes per second.</summary>
    function Goodput(ALength: Int32): UInt64;
    function MedianRtt: TQuicDuration;
  protected
    procedure TearDown; override;
  published
    procedure TestBbrFillsTheBottleneck;
    procedure TestBbrKeepsTheQueueShort;
    procedure TestBbrUnderRandomLoss;
    procedure TestBbrEntersProbeRtt;
    procedure TestAnAppLimitedFlowKeepsTheBandwidthItMeasured;
  end;

implementation

const
  Datagram = 1200;
  RoundTrip = 40000;
  // when the first acknowledgment of a test arrives
  FirstAck = TQuicInstant(1000000 + RoundTrip);

{ TTestQuicBbr }

procedure TTestQuicBbr.SetUp;
begin
  inherited SetUp;
  FController := TBbrController.Create(Datagram);
  FNow := FirstAck - RoundTrip;
  FRtt := RoundTrip;
  FElapse := RoundTrip;
  FDelivered := 0;
  FLost := 0;
  FSampleLost := 0;
  FSampleTxInFlight := 0;
end;

procedure TTestQuicBbr.TearDown;
begin
  FController := nil;
  inherited TearDown;
end;

function TTestQuicBbr.Controller: TBbrController;
begin
  Result := FController as TBbrController;
end;

procedure TTestQuicBbr.Ack(ARate: UInt64; AInFlight, ANewlyAcked: Int64;
  AAppLimited, ANewRound: Boolean);
var
  LAck: TQuicAckSummary;
  LRtt: TQuicRttSnapshot;
  LRate: TQuicRateSample;
begin
  Inc(FNow, FElapse);
  LRtt := Default(TQuicRttSnapshot);
  LRtt.Latest := FRtt;
  LRtt.Smoothed := FRtt;
  LRtt.Min := FRtt;
  LRtt.HasSample := True;
  LRate := Default(TQuicRateSample);
  LRate.DeliveryRate := ARate;
  LRate.Delivered := UInt64(ANewlyAcked);
  // the newest packet was sent after the last acknowledgment, or long before it
  if ANewRound then
    LRate.PriorDelivered := FDelivered;
  Inc(FDelivered, UInt64(ANewlyAcked));
  LRate.IsAppLimited := AAppLimited;
  LRate.Rtt := FRtt;
  LRate.NewlyAcked := ANewlyAcked;
  LRate.TxInFlight := FSampleTxInFlight;
  LRate.Lost := FSampleLost;
  LRate.TotalDelivered := FDelivered;
  LRate.TotalLost := FLost;
  LAck := Default(TQuicAckSummary);
  LAck.NewlyAckedBytes := ANewlyAcked;
  LAck.LargestAckedSentAt := FNow - FRtt;
  LAck.AppLimited := AAppLimited;
  LAck.BytesInFlight := AInFlight;
  Controller.OnPacketsAcked(FNow, LAck, LRtt, LRate);
  FSampleLost := 0;
  FSampleTxInFlight := 0;
end;

procedure TTestQuicBbr.FillThePipe(ARate: UInt64);
var
  LI: Int32;
begin
  // the first sets the baseline and three more without growth fill the pipe; the flight stays
  // above the BDP so that Drain goes on
  for LI := 1 to 4 do
    Ack(ARate, 10000000);
  CheckPhase(TBbrPhase.Drain, 'the pipe is full');
end;

procedure TTestQuicBbr.ReachCruise(ARate: UInt64);
begin
  FillThePipe(ARate);
  Ack(ARate, 0);
  CheckPhase(TBbrPhase.ProbeBwCruise, 'drained');
end;

procedure TTestQuicBbr.ReachUp(ARate: UInt64);
begin
  // beyond the longest wait between probes
  FElapse := 3100000;
  Ack(ARate, 0);
  FElapse := RoundTrip;
  CheckPhase(TBbrPhase.ProbeBwRefill, 'time to probe');
  Ack(ARate, 0);
  CheckPhase(TBbrPhase.ProbeBwUp, 'refilled');
end;

procedure TTestQuicBbr.Lose(ATxInFlight: Int64; ALostSince: UInt64; AAppLimited: Boolean);
var
  LInfo: TQuicLostPacketInfo;
begin
  Inc(FLost, Datagram);
  LInfo := Default(TQuicLostPacketInfo);
  LInfo.Size := Datagram;
  LInfo.TimeSent := FNow;
  LInfo.TxInFlight := ATxInFlight;
  LInfo.DeliveredAtSend := FDelivered;
  // the bytes lost since it was sent, this packet among them
  LInfo.TotalLost := ALostSince;
  LInfo.LostAtSend := 0;
  LInfo.IsAppLimited := AAppLimited;
  LInfo.TotalDelivered := FDelivered;
  Controller.OnPacketLost(FNow, LInfo);
end;

procedure TTestQuicBbr.Congestion(APersistent, AFromEcn: Boolean; ASentTime: TQuicInstant);
begin
  Controller.OnCongestionEvent(FNow, ASentTime, APersistent, AFromEcn, Datagram);
end;

procedure TTestQuicBbr.Sent(ABytesInFlight: Int64; AAppLimited: Boolean);
var
  LInfo: TQuicSentPacketInfo;
begin
  LInfo.Size := Datagram;
  LInfo.BytesInFlight := ABytesInFlight;
  LInfo.IsAppLimited := AAppLimited;
  Controller.OnPacketSent(FNow, LInfo);
end;

function TTestQuicBbr.Rate: UInt64;
var
  LRtt: TQuicRttSnapshot;
begin
  LRtt := Default(TQuicRttSnapshot);
  Result := Controller.PacingRate(LRtt);
end;

procedure TTestQuicBbr.CheckPhase(AExpected: TBbrPhase; const AWhere: string);
begin
  CheckEquals(Ord(AExpected), Ord(Controller.Phase), AWhere);
end;

procedure TTestQuicBbr.TestANewFlowStartsInStartup;
begin
  CheckPhase(TBbrPhase.Startup, 'a new flow');
  CheckEquals(277, Controller.PacingGainPercent, 'pacing gain');
  CheckEquals(200, Controller.CwndGainPercent, 'window gain');
  CheckEquals(12000, Controller.CongestionWindow, 'the initial window');
  CheckTrue(Controller.SlowStartThreshold = High(Int64), 'no threshold');
  CheckFalse(Controller.HoldsAppLimited, 'not held');
  // 2.77 initial windows per millisecond
  CheckEqualsUInt64(33240000, Rate, 'the first pacing rate');
end;

procedure TTestQuicBbr.TestTheFirstRttSampleSetsThePacingRate;
begin
  // no bandwidth sample: only the round-trip time changes the rate
  Ack(0, 0);
  CheckEqualsUInt64(831000, Rate, '2.77 windows per 40 ms');
end;

procedure TTestQuicBbr.TestStartupEndsAfterThreeRoundsWithoutAQuarterMoreBandwidth;
begin
  Ack(1000000, 10000000);
  Ack(2000000, 10000000);
  // exactly a quarter more is growth
  Ack(2500000, 10000000);
  Ack(3124999, 10000000);
  Ack(3000000, 10000000);
  CheckFalse(Controller.FullBandwidthReached, 'two rounds without growth');
  CheckPhase(TBbrPhase.Startup, 'still Startup');
  Ack(3000000, 10000000);
  CheckTrue(Controller.FullBandwidthReached, 'the third');
  CheckPhase(TBbrPhase.Drain, 'Drain follows');
  CheckEquals(50, Controller.PacingGainPercent, 'drain gain');
  CheckEquals(200, Controller.CwndGainPercent, 'window gain');
end;

procedure TTestQuicBbr.TestApplicationLimitedRoundsDoNotEndStartup;
var
  LI: Int32;
begin
  Ack(1000000, 10000000);
  for LI := 1 to 10 do
    Ack(1000000, 10000000, 12000, True);
  CheckPhase(TBbrPhase.Startup, 'no sample of the path');
  CheckFalse(Controller.FullBandwidthReached, 'not full');
end;

procedure TTestQuicBbr.TestOnlyANewRoundCountsTowardsThePlateau;
var
  LI: Int32;
begin
  Ack(1000000, 10000000);
  for LI := 1 to 10 do
    Ack(1000000, 10000000, 12000, False, False);
  CheckPhase(TBbrPhase.Startup, 'one round trip is not three');
  CheckEqualsUInt64(1, Controller.RoundCount, 'one round');
end;

procedure TTestQuicBbr.TestThePacingRateIsNotLoweredBeforeThePipeIsFull;
begin
  Ack(100000, 0, 12000, True);
  CheckEqualsUInt64(831000, Rate, 'a low sample does not slow');
  Ack(1000000, 0);
  // 2.77 x 1 MB/s, one percent below
  CheckEqualsUInt64(2742300, Rate, 'a higher one speeds up');
end;

procedure TTestQuicBbr.TestStartupEndsOnLossWithSixLossEvents;
var
  LI: Int32;
begin
  Ack(1000000, 10000000);
  for LI := 1 to 6 do
  begin
    Lose(100000, UInt64(LI) * Datagram);
    Congestion(False, False, FNow);
  end;
  FSampleLost := 7200;
  FSampleTxInFlight := 100000;
  Ack(1000000, 10000000, 50000);
  CheckPhase(TBbrPhase.Drain, 'loss ends Startup');
  CheckTrue(Controller.FullBandwidthReached, 'the pipe is taken as full');
  // the delivered bytes of the round are above the BDP of 40000
  CheckEquals(50000, Controller.InflightLongterm, 'the bound');
end;

procedure TTestQuicBbr.TestSixPacketsLostInOneAcknowledgmentAreSixLossEvents;
var
  LI: Int32;
begin
  Ack(1000000, 10000000);
  // the loss event is each lost packet (draft 5.5.10.2), not each frame that declares losses
  for LI := 1 to 6 do
    Lose(100000, UInt64(LI) * Datagram);
  Congestion(False, False, FNow);
  FSampleLost := 7200;
  FSampleTxInFlight := 100000;
  Ack(1000000, 10000000, 50000);
  CheckPhase(TBbrPhase.Drain, 'six lost packets end Startup');
end;

procedure TTestQuicBbr.TestFiveLossEventsDoNotEndStartup;
var
  LI: Int32;
begin
  Ack(1000000, 10000000);
  // five lost packets, each a loss event
  for LI := 1 to 5 do
  begin
    Lose(100000, UInt64(LI) * Datagram);
    Congestion(False, False, FNow);
  end;
  FSampleLost := 7200;
  FSampleTxInFlight := 100000;
  Ack(2000000, 10000000);
  CheckPhase(TBbrPhase.Startup, 'too few');
end;

procedure TTestQuicBbr.TestLossOutsideRecoveryDoesNotEndStartup;
var
  LI: Int32;
begin
  Ack(1000000, 10000000);
  for LI := 1 to 6 do
  begin
    Lose(100000, UInt64(LI) * Datagram);
    Congestion(False, False, FNow);
  end;
  // within the round trip, packets sent after the losses are acknowledged: the recovery ends
  Ack(1000000, 10000000, 12000, False, False);
  Ack(1000000, 10000000, 12000, False, False);
  CheckFalse(Controller.InLossRecovery, 'recovered');
  FSampleLost := 7200;
  FSampleTxInFlight := 100000;
  Ack(2000000, 10000000);
  CheckPhase(TBbrPhase.Startup, 'no recovery');
end;

procedure TTestQuicBbr.TestDrainEndsWhenTheFlightFallsToTheBdp;
begin
  // 2 MB/s and 40 ms: a BDP of 80000 bytes
  FillThePipe;
  Ack(2000000, 80001);
  CheckPhase(TBbrPhase.Drain, 'one byte above the BDP');
  Ack(2000000, 80000);
  // a flight at the BDP is also where ProbeBW_DOWN hands over to CRUISE
  CheckPhase(TBbrPhase.ProbeBwCruise, 'drained');
end;

procedure TTestQuicBbr.TestDrainEndsAfterThreeRoundsWhateverIsInFlight;
var
  LI: Int32;
begin
  FillThePipe;
  for LI := 1 to 3 do
    Ack(2000000, 10000000);
  CheckPhase(TBbrPhase.Drain, 'three rounds');
  Ack(2000000, 10000000);
  CheckPhase(TBbrPhase.ProbeBwDown, 'long enough');
  CheckEquals(90, Controller.PacingGainPercent, 'down gain');
  CheckEquals(200, Controller.CwndGainPercent, 'window gain');
end;

procedure TTestQuicBbr.TestProbeBwDownCruisesOnceTheQueueIsDrained;
var
  LI: Int32;
begin
  FillThePipe;
  for LI := 1 to 4 do
    Ack(2000000, 10000000);
  CheckPhase(TBbrPhase.ProbeBwDown, 'down');
  Ack(2000000, 80001);
  CheckPhase(TBbrPhase.ProbeBwDown, 'above the BDP');
  Ack(2000000, 80000);
  CheckPhase(TBbrPhase.ProbeBwCruise, 'cruising');
  CheckEquals(100, Controller.PacingGainPercent, 'cruise gain');
  CheckEquals(200, Controller.CwndGainPercent, 'window gain');
end;

procedure TTestQuicBbr.TestCruiseRefillsAndProbesAfterTheWait;
begin
  ReachCruise;
  // 2 s at the least between probes, counted from the start of the cycle
  FElapse := 1900000;
  Ack(2000000, 0);
  CheckPhase(TBbrPhase.ProbeBwCruise, 'too soon');
  FElapse := 1200000;
  Ack(2000000, 0);
  CheckPhase(TBbrPhase.ProbeBwRefill, 'time to probe');
  CheckEquals(100, Controller.PacingGainPercent, 'refill gain');
  FElapse := RoundTrip;
  Ack(2000000, 0, 12000, False, False);
  CheckPhase(TBbrPhase.ProbeBwRefill, 'one round trip of refilling');
  Ack(2000000, 0);
  CheckPhase(TBbrPhase.ProbeBwUp, 'probe');
  CheckEquals(125, Controller.PacingGainPercent, 'up gain');
  CheckEquals(225, Controller.CwndGainPercent, 'window gain');
end;

procedure TTestQuicBbr.TestAShallowPathProbesAsOftenAsRenoWould;
var
  LRounds: Int32;
begin
  // a BDP of 10 datagrams
  ReachCruise(300000);
  LRounds := 0;
  while (Controller.Phase = TBbrPhase.ProbeBwCruise) and (LRounds < 100) do
  begin
    Ack(300000, 0);
    Inc(LRounds);
  end;
  CheckPhase(TBbrPhase.ProbeBwRefill, 'probe');
  // 10 round trips, of which 0 or 1 count as passed when the cycle begins
  CheckTrue((LRounds >= 8) and (LRounds <= 10), 'rounds ' + IntToStr(LRounds));
end;

procedure TTestQuicBbr.TestADeepPathProbesAfterAtMostSixtyThreeRounds;
var
  LRounds: Int32;
begin
  // 200 datagrams of BDP and round trips of 10 ms, so that the wall clock does not decide
  FRtt := 10000;
  FElapse := 10000;
  ReachCruise(24000000);
  LRounds := 0;
  while (Controller.Phase = TBbrPhase.ProbeBwCruise) and (LRounds < 190) do
  begin
    Ack(24000000, 0, 240000);
    Inc(LRounds);
  end;
  CheckPhase(TBbrPhase.ProbeBwRefill, 'probe');
  CheckTrue((LRounds >= 61) and (LRounds <= 63), 'rounds ' + IntToStr(LRounds));
end;

procedure TTestQuicBbr.TestProbeUpEndsWhenTheBandwidthPlateaus;
begin
  ReachCruise;
  ReachUp;
  Ack(2000000, 0);
  Ack(2000000, 0);
  CheckPhase(TBbrPhase.ProbeBwUp, 'two rounds');
  Ack(2000000, 0);
  CheckPhase(TBbrPhase.ProbeBwDown, 'no more bandwidth');
end;

procedure TTestQuicBbr.TestLossWhileProbingSetsTheLongTermBound;
begin
  ReachCruise(1000000);
  ReachUp(1000000);
  // 2400 of 100000 is above 2%
  Lose(100000, 2400);
  CheckPhase(TBbrPhase.ProbeBwDown, 'the probe stops');
  // the threshold was passed 791 bytes into this packet: 98800 + (1976 - 1200) / 0.98
  CheckEquals(99591, Controller.InflightLongterm, 'the bound');
end;

procedure TTestQuicBbr.TestTheLongTermBoundIsNotBelowBetaOfTheTarget;
begin
  ReachCruise(1000000);
  ReachUp(1000000);
  Lose(10000, 3600);
  // the BDP is 40000, and Beta of it is above the flight at which the packet was lost
  CheckEquals(28000, Controller.InflightLongterm, 'the bound');
end;

procedure TTestQuicBbr.TestLossUnderTheThresholdKeepsProbing;
begin
  ReachCruise(1000000);
  ReachUp(1000000);
  // exactly 2% is not above the threshold
  Lose(60000, 1200);
  CheckPhase(TBbrPhase.ProbeBwUp, 'still probing');
  CheckTrue(Controller.InflightLongterm = High(Int64), 'no bound');
end;

procedure TTestQuicBbr.TestApplicationLimitedLossDoesNotBoundTheFlight;
begin
  ReachCruise(1000000);
  ReachUp(1000000);
  Lose(100000, 2400, True);
  CheckPhase(TBbrPhase.ProbeBwDown, 'the probe stops');
  CheckTrue(Controller.InflightLongterm = High(Int64), 'no bound');
end;

procedure TTestQuicBbr.TestAProbeAfterATooHighOneStopsAtTheBoundAndProbesAgain;
var
  LBound: Int64;
begin
  ReachCruise(1000000);
  ReachUp(1000000);
  Lose(100000, 2400);
  LBound := Controller.InflightLongterm;
  // the round trip of the probe ends, then on to cruising
  Ack(1000000, 0);
  CheckPhase(TBbrPhase.ProbeBwCruise, 'cruising');
  ReachUp(1000000);
  Ack(1000000, LBound - 1);
  CheckPhase(TBbrPhase.ProbeBwUp, 'below the bound');
  Ack(1000000, LBound);
  CheckPhase(TBbrPhase.ProbeBwDown, 'precaution');
  // nothing went wrong: once the probe's feedback is in, straight back to refilling
  Ack(1000000, LBound);
  CheckPhase(TBbrPhase.ProbeBwRefill, 'probe again');
end;

procedure TTestQuicBbr.TestTheLongTermBoundGrowsByTwiceAsMuchEachRound;
var
  LI: Int32;
  LWindow, LBound, LGrowth: Int64;
begin
  // much more bandwidth than the bound allows for, so that the bound holds the window
  ReachCruise(10000000);
  ReachUp(10000000);
  Lose(100000, 2400);
  Ack(10000000, 0);
  ReachUp(10000000);
  for LI := 0 to 3 do
  begin
    LWindow := Controller.CongestionWindow;
    LBound := Controller.InflightLongterm;
    // a full window in flight, acknowledged in one round trip: most of it at once, and then
    // a datagram that finds the window at the bound
    Sent(LWindow);
    Ack(10000000, 0, LWindow);
    Sent(Controller.CongestionWindow);
    Ack(10000000, 0, Datagram, False, False);
    LGrowth := (Controller.InflightLongterm - LBound) div Datagram;
    CheckTrue((LGrowth >= 1 shl LI) and (LGrowth <= (1 shl LI) + 1),
      'round ' + IntToStr(LI) + ' grew by ' + IntToStr(LGrowth));
  end;
  // the bandwidth is flat, but the bound limits it, not the path
  CheckPhase(TBbrPhase.ProbeBwUp, 'still probing');
  CheckEquals(Controller.InflightLongterm, Controller.CongestionWindow,
    'the window follows the bound');
end;

procedure TTestQuicBbr.TestHeadroomIsLeftBelowTheLongTermBound;
var
  LBound, LFree: Int64;
begin
  // much more bandwidth than the bound allows for, so that the bound holds the window
  ReachCruise(10000000);
  ReachUp(10000000);
  Lose(100000, 2400);
  LBound := Controller.InflightLongterm;
  LFree := LBound - LBound * 15 div 100;
  Ack(10000000, LFree + 1);
  CheckPhase(TBbrPhase.ProbeBwDown, 'no headroom yet');
  Ack(10000000, LFree);
  CheckPhase(TBbrPhase.ProbeBwCruise, 'headroom');
  CheckEquals(LFree, Controller.CongestionWindow, 'the window leaves it');
end;

procedure TTestQuicBbr.TestLossWhileCruisingBoundsTheShortTermModelOncePerRound;
var
  LWindow: Int64;
begin
  ReachCruise;
  CheckTrue(Controller.ShorttermBandwidth = High(UInt64), 'unbounded');
  // a round trip at half the rate, so that the next ones deliver no more
  Ack(1000000, 0);
  Lose(100000, 1200);
  Ack(1000000, 0, 12000, False, False);
  CheckTrue(Controller.ShorttermBandwidth = High(UInt64), 'the round is not over');
  LWindow := Controller.CongestionWindow;
  Ack(1000000, 0);
  CheckEqualsUInt64(1400000, Controller.ShorttermBandwidth, 'Beta of the maximum');
  CheckEqualsUInt64(1400000, Controller.Bandwidth, 'which bounds the bandwidth');
  CheckEquals(LWindow * 7 div 10, Controller.InflightShortterm, 'Beta of the window');
  CheckTrue(Controller.CongestionWindow <= Controller.InflightShortterm, 'bounded');
  Ack(1000000, 0);
  CheckEqualsUInt64(1400000, Controller.ShorttermBandwidth, 'no more loss, no more cut');
end;

procedure TTestQuicBbr.TestLossInStartupDoesNotBoundTheShortTermModel;
begin
  Ack(1000000, 10000000);
  Lose(100000, 1200);
  Ack(1000000, 10000000);
  CheckTrue(Controller.ShorttermBandwidth = High(UInt64), 'bandwidth unbounded');
  CheckTrue(Controller.InflightShortterm = High(Int64), 'flight unbounded');
end;

procedure TTestQuicBbr.TestRefillForgetsTheShortTermModel;
begin
  ReachCruise;
  Lose(100000, 1200);
  Ack(1000000, 0);
  CheckTrue(Controller.ShorttermBandwidth < High(UInt64), 'bounded');
  FElapse := 3100000;
  Ack(1000000, 0);
  CheckPhase(TBbrPhase.ProbeBwRefill, 'refill');
  CheckTrue(Controller.ShorttermBandwidth = High(UInt64), 'forgotten');
  CheckTrue(Controller.InflightShortterm = High(Int64), 'the flight too');
end;

procedure TTestQuicBbr.TestTheBandwidthFilterSpansTwoCycles;
var
  LI: Int32;
begin
  ReachCruise;
  ReachUp(1000000);
  for LI := 1 to 3 do
    Ack(1000000, 0);
  CheckPhase(TBbrPhase.ProbeBwDown, 'the next cycle');
  CheckEqualsUInt64(2000000, Controller.MaxBandwidth, 'the previous cycle counts');
  Ack(1000000, 0);
  CheckEqualsUInt64(1000000, Controller.MaxBandwidth, 'the one before it does not');
end;

procedure TTestQuicBbr.TestApplicationLimitedSamplesNeitherLowerNorAgeTheBandwidth;
var
  LI: Int32;
begin
  ReachCruise;
  for LI := 1 to 3 do
  begin
    FElapse := 3100000;
    Ack(100000, 0, 12000, True);
    FElapse := RoundTrip;
    Ack(100000, 0, 12000, True);
    CheckPhase(TBbrPhase.ProbeBwUp, 'probing');
    // loss ends the probe, and the round trip after it the cycle
    Lose(100000, 2400, True);
    Ack(100000, 0, 12000, True);
  end;
  CheckEqualsUInt64(2000000, Controller.MaxBandwidth, 'kept');
  Ack(3000000, 0, 12000, True);
  CheckEqualsUInt64(3000000, Controller.MaxBandwidth, 'a higher one counts all the same');
end;

procedure TTestQuicBbr.TestProbeRttStartsAfterTenSecondsAndEndsAfterTwoHundredMilliseconds;
var
  LWindow: Int64;
begin
  ReachCruise;
  // the first sample, the smallest, stands for ten seconds; the later ones are larger
  FRtt := 50000;
  FElapse := FirstAck + 10000000 - FNow;
  Ack(2000000, 100000);
  CheckTrue(Controller.Phase <> TBbrPhase.ProbeRtt, 'ten seconds exactly');
  LWindow := Controller.CongestionWindow;
  FElapse := 1;
  Ack(2000000, 100000);
  CheckPhase(TBbrPhase.ProbeRtt, 'ProbeRTT');
  CheckEquals(50, Controller.CwndGainPercent, 'half the window');
  CheckEquals(100, Controller.PacingGainPercent, 'at the bandwidth');
  CheckTrue(Controller.HoldsAppLimited, 'the samples do not count');
  CheckEqualsUInt64(50000, Controller.MinRtt, 'the expired minimum is replaced');
  // half of the BDP of the old minimum, not of the new one
  CheckEquals(40000, Controller.CongestionWindow, 'the window');
  FElapse := 100000;
  Ack(2000000, 40001);
  CheckPhase(TBbrPhase.ProbeRtt, 'too much in flight to start the clock');
  Ack(2000000, 40000);
  FElapse := 200000;
  Ack(2000000, 40000);
  CheckPhase(TBbrPhase.ProbeRtt, 'two hundred milliseconds exactly');
  FElapse := 1;
  Ack(2000000, 40000);
  CheckPhase(TBbrPhase.ProbeBwCruise, 'left');
  CheckEquals(200, Controller.CwndGainPercent, 'window gain');
  CheckTrue(Controller.CongestionWindow >= LWindow, 'the window is restored');
  CheckFalse(Controller.HoldsAppLimited, 'released');
end;

procedure TTestQuicBbr.TestProbeRttWaitsForARound;
begin
  ReachCruise;
  FElapse := 11000000;
  Ack(2000000, 100000);
  CheckPhase(TBbrPhase.ProbeRtt, 'ProbeRTT');
  FElapse := 100000;
  Ack(2000000, 4800);
  FElapse := 300000;
  Ack(2000000, 4800, 1200, False, False);
  CheckPhase(TBbrPhase.ProbeRtt, 'no round trip yet');
  Ack(2000000, 4800);
  CheckPhase(TBbrPhase.ProbeBwCruise, 'a round trip and the time');
end;

procedure TTestQuicBbr.TestProbeRttIsSkippedAfterAnIdlePeriod;
begin
  ReachCruise;
  FElapse := 11000000;
  Sent(Datagram, True);
  Ack(2000000, 0, 1200, True);
  CheckTrue(Controller.Phase <> TBbrPhase.ProbeRtt, 'the idle time drained the queue');
end;

procedure TTestQuicBbr.TestARestartFromIdlePacesAtTheBandwidth;
var
  LI: Int32;
begin
  FillThePipe;
  for LI := 1 to 4 do
    Ack(2000000, 10000000);
  CheckPhase(TBbrPhase.ProbeBwDown, 'down');
  CheckEqualsUInt64(1782000, Rate, '0.9 x bandwidth');
  Sent(2400, True);
  CheckEqualsUInt64(1782000, Rate, 'something is in flight');
  Sent(Datagram, False);
  CheckEqualsUInt64(1782000, Rate, 'not out of data');
  Sent(Datagram, True);
  CheckEqualsUInt64(1980000, Rate, 'the bandwidth');
end;

procedure TTestQuicBbr.TestPersistentCongestionCollapsesTheWindowForGood;
var
  LWindow: Int64;
begin
  ReachCruise;
  LWindow := Controller.CongestionWindow;
  Congestion(True, False, FNow);
  CheckFalse(Controller.InLossRecovery, 'no recovery to restore from');
  Ack(2000000, 6000);
  CheckEquals(6000 + Datagram, Controller.CongestionWindow, 'one datagram more');
  Ack(2000000, 6000);
  CheckEquals(6000 + Datagram + 12000, Controller.CongestionWindow,
    'it grows by what is acknowledged');
  CheckTrue(Controller.CongestionWindow < LWindow, 'the old one is not restored');
end;

procedure TTestQuicBbr.TestProbeRttDoesNotRestoreAWindowLostToPersistentCongestion;
var
  LWindow: Int64;
begin
  ReachCruise;
  LWindow := Controller.CongestionWindow;
  FElapse := 11000000;
  Ack(2000000, 100000);
  CheckPhase(TBbrPhase.ProbeRtt, 'ProbeRTT');
  FElapse := 100000;
  Congestion(True, False, FNow);
  Ack(2000000, 4800);
  FElapse := 300000;
  Ack(2000000, 4800);
  CheckPhase(TBbrPhase.ProbeBwCruise, 'left');
  CheckTrue(Controller.CongestionWindow < LWindow, 'the old one is not restored');
end;

procedure TTestQuicBbr.TestAnEcnSignalBoundsTheShortTermFlightOncePerRound;
var
  LWindow, LBound: Int64;
  LFirst: TQuicInstant;
begin
  ReachCruise;
  LWindow := Controller.CongestionWindow;
  LFirst := FNow;
  Congestion(False, True, FNow - RoundTrip);
  CheckFalse(Controller.InLossRecovery, 'no loss');
  Ack(2000000, 0);
  LBound := LWindow * 7 div 10;
  CheckEquals(LBound, Controller.InflightShortterm, 'Beta of the window');
  CheckEquals(LBound, Controller.CongestionWindow, 'the window');
  Congestion(False, True, LFirst);
  Ack(2000000, 0);
  CheckEquals(LBound, Controller.InflightShortterm, 'a packet sent before the signal');
  Congestion(False, True, LFirst + 1);
  Ack(2000000, 0);
  CheckTrue(Controller.InflightShortterm < LBound, 'one sent after it');
end;

procedure TTestQuicBbr.TestAnEcnSignalCutsNoLowerThanTheLastRoundDelivered;
var
  LDelivered: Int64;
  LFirst: TQuicInstant;
begin
  ReachCruise;
  LDelivered := Controller.CongestionWindow * 9 div 10;
  LFirst := FNow;
  Congestion(False, True, FNow - RoundTrip);
  Ack(2000000, 0, LDelivered);
  CheckEquals(LDelivered, Controller.InflightShortterm, 'what was delivered');
  Congestion(False, True, LFirst + 1);
  Ack(2000000, 0, LDelivered);
  CheckEquals(LDelivered, Controller.InflightShortterm, 'repeated marks do not compound');
end;

procedure TTestQuicBbr.TestAggregatedAcknowledgmentsAreRememberedForTenRounds;
var
  LI: Int32;
  LExtra: Int64;
begin
  ReachCruise;
  FElapse := 1;
  Ack(2000000, 0, 30000);
  Ack(2000000, 0, 30000);
  LExtra := Controller.ExtraAcked;
  CheckTrue(LExtra >= 30000, 'a burst: ' + IntToStr(LExtra));
  FElapse := RoundTrip;
  for LI := 1 to 9 do
    Ack(2000000, 0, 1200);
  CheckEquals(LExtra, Controller.ExtraAcked, 'nine rounds on');
  Ack(2000000, 0, 1200);
  CheckTrue(Controller.ExtraAcked < LExtra, 'the tenth');
end;

procedure TTestQuicBbr.TestStartupRemembersAggregationForOneRound;
var
  LExtra: Int64;
begin
  Ack(1000000, 0);
  FElapse := 1;
  Ack(1000000, 0, 30000);
  LExtra := Controller.ExtraAcked;
  CheckTrue(LExtra >= 10000, 'a burst: ' + IntToStr(LExtra));
  FElapse := RoundTrip;
  Ack(1000000, 0, 1200);
  CheckTrue(Controller.ExtraAcked < LExtra, 'the next round');
end;

procedure TTestQuicBbr.TestTheSendQuantumFollowsThePacingRate;
begin
  CheckEquals(33240, Controller.SendQuantum, 'a millisecond of the first rate');
  Ack(0, 0);
  CheckEquals(2400, Controller.SendQuantum, 'two datagrams at the least');
  Ack(100000000, 0);
  CheckEquals(65536, Controller.SendQuantum, '64 KiB at the most');
end;

procedure TTestQuicBbr.TestTheWindowIsNeverBelowFourDatagrams;
var
  LI: Int32;
begin
  for LI := 1 to 5 do
    Ack(10000, 0, 100);
  CheckPhase(TBbrPhase.ProbeBwCruise, 'a slow path, filled and drained');
  CheckEquals(4 * Datagram, Controller.CongestionWindow, 'the floor');
  Congestion(True, False, FNow);
  Ack(10000, 0, 100);
  CheckEquals(4 * Datagram, Controller.CongestionWindow, 'in persistent congestion too');
end;

procedure TTestQuicBbr.TestADatagramSizeChange;
var
  LController: ICongestionController;
begin
  LController := TBbrController.Create(1452);
  CheckEquals(14520, LController.CongestionWindow, 'the initial window');
  // a size lowered before any congestion restarts the window
  LController.OnMaxUdpPayloadSizeChanged(1200);
  CheckEquals(12000, LController.CongestionWindow, 'restarted');
  LController.OnMaxUdpPayloadSizeChanged(9000);
  CheckEquals(36000, LController.CongestionWindow, 'four of the new datagrams');
  LController.OnCongestionEvent(1000, 500, False, False, 1200);
  LController.OnMaxUdpPayloadSizeChanged(1200);
  CheckEquals(36000, LController.CongestionWindow, 'kept after congestion');
  try
    LController.OnMaxUdpPayloadSizeChanged(1199);
    Fail('a size below the smallest');
  except
    on EQuicArgumentException do
      ;
  end;
end;

procedure TTestQuicBbr.TestACloneKeepsTheState;
var
  LCopy: ICongestionController;
  LRtt: TQuicRttSnapshot;
  LWindow: Int64;
begin
  LRtt := Default(TQuicRttSnapshot);
  ReachCruise;
  LCopy := Controller.Clone;
  LWindow := Controller.CongestionWindow;
  CheckEquals(LWindow, LCopy.CongestionWindow, 'the window');
  CheckEqualsUInt64(Rate, LCopy.PacingRate(LRtt), 'the rate');
  // and goes its own way
  Congestion(True, False, FNow);
  Ack(2000000, 0);
  CheckEquals(LWindow, LCopy.CongestionWindow, 'the copy is not touched');
end;

procedure TTestQuicBbr.TestBbrRequiresPacing;
var
  LBuilder: IQuicTransportConfigBuilder;
  LFactory: ICongestionControllerFactory;
begin
  LFactory := TBbrControllerFactory.Create;
  CheckTrue(LFactory.RequiresPacing, 'paced');
  LBuilder := TQuicTransportConfigBuilder.Create;
  LBuilder.WithCongestion(LFactory).WithPacing(False);
  try
    LBuilder.Build;
    Fail('pacing is off');
  except
    on EQuicArgumentException do
      ;
  end;
  LBuilder.WithPacing(True);
  CheckTrue(LBuilder.Build <> nil, 'with pacing');
end;

{ TBbrLog }

constructor TBbrLog.Create;
begin
  inherited Create;
  Rtts := TList<TQuicDuration>.Create;
  Phases := TList<TBbrPhase>.Create;
  Times := TList<TQuicInstant>.Create;
end;

destructor TBbrLog.Destroy;
begin
  Times.Free;
  Phases.Free;
  Rtts.Free;
  inherited Destroy;
end;

function TBbrLog.Bbr: TBbrController;
begin
  Result := Controller as TBbrController;
end;

{ TBbrRecorder }

constructor TBbrRecorder.Create(const AInner: ICongestionController; ALog: TBbrLog);
begin
  inherited Create;
  FInner := AInner;
  FLog := ALog;
end;

procedure TBbrRecorder.OnPacketSent(ANow: TQuicInstant; const APacket: TQuicSentPacketInfo);
begin
  FInner.OnPacketSent(ANow, APacket);
end;

procedure TBbrRecorder.OnPacketsAcked(ANow: TQuicInstant; const AAck: TQuicAckSummary;
  const ARtt: TQuicRttSnapshot; const ARate: TQuicRateSample);
begin
  FInner.OnPacketsAcked(ANow, AAck, ARtt, ARate);
  if ARate.NewlyAcked > 0 then
    FLog.Rtts.Add(ARate.Rtt);
  if (FLog.Controller <> nil) and ((FLog.Phases.Count = 0) or
    (FLog.Phases[FLog.Phases.Count - 1] <> FLog.Bbr.Phase)) then
  begin
    FLog.Phases.Add(FLog.Bbr.Phase);
    FLog.Times.Add(ANow);
  end;
end;

procedure TBbrRecorder.OnPacketLost(ANow: TQuicInstant; const APacket: TQuicLostPacketInfo);
begin
  FInner.OnPacketLost(ANow, APacket);
end;

procedure TBbrRecorder.OnCongestionEvent(ANow: TQuicInstant; ASentTime: TQuicInstant;
  APersistent, AFromEcn: Boolean; ALostBytes: Int64);
begin
  FInner.OnCongestionEvent(ANow, ASentTime, APersistent, AFromEcn, ALostBytes);
end;

procedure TBbrRecorder.OnMaxUdpPayloadSizeChanged(ASize: Int32);
begin
  FInner.OnMaxUdpPayloadSizeChanged(ASize);
end;

function TBbrRecorder.CongestionWindow: Int64;
begin
  Result := FInner.CongestionWindow;
end;

function TBbrRecorder.SlowStartThreshold: Int64;
begin
  Result := FInner.SlowStartThreshold;
end;

function TBbrRecorder.PacingRate(const ARtt: TQuicRttSnapshot): UInt64;
begin
  Result := FInner.PacingRate(ARtt);
end;

function TBbrRecorder.Clone: ICongestionController;
begin
  Result := TBbrRecorder.Create(FInner.Clone, FLog);
end;

function TBbrRecorder.HoldsAppLimited: Boolean;
begin
  Result := FInner.HoldsAppLimited;
end;

{ TBbrRecorderFactory }

constructor TBbrRecorderFactory.Create(ABbr: Boolean; ALog: TBbrLog);
begin
  inherited Create;
  FBbr := ABbr;
  FLog := ALog;
end;

function TBbrRecorderFactory.CreateController(
  AMaxUdpPayloadSize: Int32): ICongestionController;
var
  LInner: ICongestionController;
begin
  if FBbr then
  begin
    LInner := TBbrController.Create(AMaxUdpPayloadSize);
    FLog.Controller := LInner;
  end
  else
    LInner := TCubicController.Create(AMaxUdpPayloadSize);
  Result := TBbrRecorder.Create(LInner, FLog);
end;

function TBbrRecorderFactory.RequiresPacing: Boolean;
begin
  Result := FBbr;
end;

{ TTestQuicBbrLink }

procedure TTestQuicBbrLink.TearDown;
begin
  FreeAndNil(FPair);
  FreeAndNil(FLog);
  inherited TearDown;
end;

procedure TTestQuicBbrLink.Establish(ABbr: Boolean; ARate: UInt64; AQueueBytes: Int64;
  ALossPercent: Int32);
var
  LSetup: TSupportQuicSetup;
begin
  FreeAndNil(FPair);
  FreeAndNil(FLog);
  FLog := TBbrLog.Create;
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LSetup.ClientTransport.WithMaxIdleTimeoutMs(600000);
    LSetup.ServerTransport.WithMaxIdleTimeoutMs(600000);
    LSetup.ClientTransport.WithCongestion(TBbrRecorderFactory.Create(ABbr, FLog) as
      ICongestionControllerFactory);
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Link.Delay := OneWayDelay;
  FPair.Link.SetBottleneck(TQuicSide.Server, ARate, AQueueBytes);
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  // the handshake goes over a clean link, so that every run starts the same way
  FPair.Link.LossPercent := ALossPercent;
end;

function TTestQuicBbrLink.Goodput(ALength: Int32): UInt64;
var
  LStart: TQuicInstant;
begin
  LStart := FPair.Clock.Now;
  CheckTrue(FPair.Transfer(TQuicSide.Client, TSupportQuicPair.Pattern(ALength, 7),
    600000000), 'the data arrives');
  Result := UInt64(ALength) * 1000000 div (FPair.Clock.Now - LStart);
end;

function TTestQuicBbrLink.MedianRtt: TQuicDuration;
begin
  CheckTrue(FLog.Rtts.Count > 0, 'sampled');
  FLog.Rtts.Sort;
  Result := FLog.Rtts[FLog.Rtts.Count div 2];
end;

procedure TTestQuicBbrLink.TestBbrFillsTheBottleneck;
var
  LGoodput: UInt64;
begin
  Establish(True, LinkRate, Bdp);
  LGoodput := Goodput(5000000);
  CheckTrue(LGoodput >= UInt64(LinkRate) * 9 div 10, 'goodput ' + IntToStr(LGoodput));
end;

procedure TTestQuicBbrLink.TestBbrKeepsTheQueueShort;
var
  LBbr, LCubic: TQuicDuration;
begin
  // a queue of 8 BDP: the round trip is 40 ms with it empty
  Establish(True, LinkRate, 8 * Bdp);
  Goodput(5000000);
  LBbr := MedianRtt;
  Establish(False, LinkRate, 8 * Bdp);
  Goodput(5000000);
  LCubic := MedianRtt;
  CheckTrue(LBbr < 3 * OneWayDelay, 'BBR ' + IntToStr(LBbr));
  CheckTrue(LCubic > 6 * OneWayDelay, 'CUBIC ' + IntToStr(LCubic));
end;

procedure TTestQuicBbrLink.TestBbrUnderRandomLoss;
var
  LBbr, LCubic: UInt64;
begin
  Establish(True, LinkRate, Bdp, 1);
  LBbr := Goodput(3000000);
  Establish(False, LinkRate, Bdp, 1);
  LCubic := Goodput(3000000);
  CheckTrue(2 * LBbr >= 3 * LCubic, 'BBR ' + IntToStr(LBbr) + ' CUBIC ' + IntToStr(LCubic));
end;

procedure TTestQuicBbrLink.TestBbrEntersProbeRtt;
var
  LI, LEntries: Int32;
  LEntered, LPrevious: TQuicInstant;
begin
  // 2 Mbit/s, so that half a minute of transfer is not too many datagrams
  Establish(True, 250000, 20000);
  LPrevious := FPair.Clock.Now;
  // more than the link carries in the time
  FPair.Transfer(TQuicSide.Client, TSupportQuicPair.Pattern(9000000, 3), 32000000);
  LEntries := 0;
  for LI := 0 to FLog.Phases.Count - 2 do
    if FLog.Phases[LI] = TBbrPhase.ProbeRtt then
    begin
      LEntered := FLog.Times[LI];
      Inc(LEntries);
      CheckTrue(LEntered - LPrevious <= 11000000, 'every ten seconds or so');
      // the first counts from a minimum the handshake took
      if LEntries > 1 then
        CheckTrue(LEntered - LPrevious >= 10000000, 'and no sooner');
      // the phase recorded next is the one after it
      CheckTrue(FLog.Times[LI + 1] - LEntered >= 200000, 'held for 200 ms');
      CheckTrue(FLog.Times[LI + 1] - LEntered < 600000, 'and left');
      LPrevious := LEntered;
    end;
  CheckTrue((LEntries >= 2) and (LEntries <= 4), 'entries ' + IntToStr(LEntries));
end;

procedure TTestQuicBbrLink.TestAnAppLimitedFlowKeepsTheBandwidthItMeasured;
var
  LData, LRead: TBytes;
  LId, LAccepted, LMeasured: UInt64;
  LI: Int32;
  LKnown, LFinished: Boolean;
begin
  Establish(True, LinkRate, Bdp);
  Goodput(3000000);
  LMeasured := FLog.Bbr.MaxBandwidth;
  CheckTrue(LMeasured >= UInt64(LinkRate) * 9 div 10, 'measured ' + IntToStr(LMeasured));
  CheckTrue(FPair.Client.Streams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'open');
  LData := TSupportQuicPair.Pattern(2000, 5);
  LRead := nil;
  SetLength(LRead, 2000);
  LKnown := False;
  // then 2000 bytes every 10 ms, 200000 bytes a second, for longer than several probe cycles
  for LI := 1 to 1500 do
  begin
    CheckEquals(2000, FPair.Client.Streams.Write(LId, LData, 0, 2000), 'written');
    FPair.RunFor(10000);
    while (not LKnown) and
      FPair.Server.Streams.TryAccept(TQuicStreamDirection.Unidirectional, LAccepted) do
      LKnown := LAccepted = LId;
    if LKnown then
      while FPair.Server.Streams.Read(LId, LRead, 0, 2000, LFinished) > 0 do
        ;
  end;
  CheckTrue(FLog.Bbr.MaxBandwidth >= LMeasured,
    'bandwidth ' + IntToStr(FLog.Bbr.MaxBandwidth));
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicBbr);
  RegisterTest(TTestQuicBbrLink);
{$ELSE}
  RegisterTest(TTestQuicBbr.Suite);
  RegisterTest(TTestQuicBbrLink.Suite);
{$ENDIF FPC}

end.
