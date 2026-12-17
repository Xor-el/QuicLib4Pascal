{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicCubicTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

uses
  QlpQuicCongestionTypes,
  SysUtils,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpRecoveryTypes,
  QlpICongestionController,
  QlpNewRenoController,
  QlpCubicController,
  SupportQuicPair,
  QuicLibTestBase;

type
  /// <summary>
  /// The CUBIC transitions of RFC 9438, with datagrams of 1200 bytes: the window starts at
  /// 12000. The expected numbers are worked by hand from the integer formulas, the time in
  /// units of 1/1024 s: after a loss at 120000 bytes, K is the cube root of 75 * 2^30, which is
  /// 4318.
  /// </summary>
  TTestQuicCubic = class(TQuicLibTestCaseBase)
  strict private
  const
    // a loss at 120000 bytes leaves W_max 120000, ssthresh 84000, K 4318
    LossAt = TQuicInstant(1000000);
    // K = 4318 units is about 4.217 s
    AtK = TQuicDuration(4217000);
  var
    FController: ICongestionController;
    procedure Acknowledge(ANow, ASentAt: TQuicInstant; ABytes: Int64; AAppLimited: Boolean = False;
      ASmoothed: TQuicDuration = 0);
    procedure AcknowledgeOn(const AController: ICongestionController; ANow, ASentAt: TQuicInstant;
      ABytes: Int64; AAppLimited: Boolean; ASmoothed: TQuicDuration);
    procedure Lose(ANow, ASentAt: TQuicInstant);
    procedure CheckWindow(AExpected: Int64; const AName: string);
    function Cubic: TCubicController;
    /// <summary>Slow start to 120000 bytes, then a loss at LossAt.</summary>
    procedure LoseAtOneHundredDatagrams;
    function AvoidanceRun(AAppLimitedGap: Boolean; AMarkLimited: Boolean): Int64;
    function IdleRun(ARestart: Boolean): Int64;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestInitialWindow;
    procedure TestDatagramSizeOutOfRangeIsRefused;
    procedure TestCubeRoot;
    procedure TestSlowStartGrowsByTheBytesAcknowledged;
    procedure TestApplicationLimitedDoesNotGrowInSlowStart;
    procedure TestLossTakesSevenTenths;
    procedure TestFastConvergence;
    procedure TestWindowStopsAtTwoDatagrams;
    procedure TestOneReductionPerRecoveryPeriod;
    procedure TestNoGrowthForPacketsSentBeforeRecovery;
    procedure TestTheCubicFunctionReachesTheWindowBeforeTheLossAtK;
    procedure TestTheTargetIsAtMostOneAndAHalfWindows;
    procedure TestTheRenoEstimateTakesOverNearTheEpochStart;
    procedure TestTheEstimateGrowsByOneDatagramOncePastThePriorWindow;
    procedure TestApplicationLimitedTimeIsLeftOutOfTheCurve;
    procedure TestTheIdleTimeBeforeARestartIsLeftOutOfTheCurve;
    procedure TestEcnSignalCountsAsALoss;
    procedure TestPersistentCongestionTakesTheMinimumWindow;
    procedure TestSlowStartAgainAfterPersistentCongestionUpToTheThreshold;
    procedure TestAvoidanceAfterPersistentCongestionStartsACurveAtTheWindow;
    procedure TestTheTargetTwoHoursOnIsTheClampAtTheLargestDatagram;
    procedure TestTheCubicTermIsExactAndBoundedAtTheHourCap;
    procedure TestSmallerDatagramSizeRestartsTheWindow;
    procedure TestCloneIsIndependent;
    procedure TestRateIsLeftToThePacer;
    procedure TestSentAndLostNotificationsLeaveTheStateAlone;
    procedure TestAFrameThatOnlyDeclaresLossesAfterPersistentCongestionStartsNoCurve;
    procedure TestFactory;
    procedure TestRandomSequencesKeepTheWindowInBounds;
    procedure TestCubicIsNotMuchSlowerThanNewRenoOverALossyLink;
  end;

implementation

{ TTestQuicCubic }

function TTestQuicCubic.Cubic: TCubicController;
begin
  Result := FController as TCubicController;
end;

procedure TTestQuicCubic.SetUp;
begin
  inherited SetUp;
  FController := TCubicController.Create(1200);
end;

procedure TTestQuicCubic.TearDown;
begin
  FController := nil;
  inherited TearDown;
end;

procedure TTestQuicCubic.AcknowledgeOn(const AController: ICongestionController;
  ANow, ASentAt: TQuicInstant; ABytes: Int64; AAppLimited: Boolean; ASmoothed: TQuicDuration);
var
  LSummary: TQuicAckSummary;
  LRtt: TQuicRttSnapshot;
  LNoRate: TQuicRateSample;
begin
  FillChar(LSummary, SizeOf(LSummary), 0);
  FillChar(LRtt, SizeOf(LRtt), 0);
  LNoRate := Default(TQuicRateSample);
  LSummary.NewlyAckedBytes := ABytes;
  LSummary.LargestAckedSentAt := ASentAt;
  LSummary.AppLimited := AAppLimited;
  LRtt.Smoothed := ASmoothed;
  AController.OnPacketsAcked(ANow, LSummary, LRtt, LNoRate);
end;

procedure TTestQuicCubic.Acknowledge(ANow, ASentAt: TQuicInstant; ABytes: Int64;
  AAppLimited: Boolean; ASmoothed: TQuicDuration);
begin
  AcknowledgeOn(FController, ANow, ASentAt, ABytes, AAppLimited, ASmoothed);
end;

procedure TTestQuicCubic.Lose(ANow, ASentAt: TQuicInstant);
begin
  FController.OnCongestionEvent(ANow, ASentAt, False, False, 1200);
end;

procedure TTestQuicCubic.CheckWindow(AExpected: Int64; const AName: string);
begin
  CheckEqualsUInt64(UInt64(AExpected), UInt64(FController.CongestionWindow), AName);
end;

procedure TTestQuicCubic.LoseAtOneHundredDatagrams;
begin
  Acknowledge(1, 1, 108000);
  CheckWindow(120000, 'slow start to 100 datagrams');
  Lose(LossAt, LossAt - 1);
end;

procedure TTestQuicCubic.TestInitialWindow;
begin
  // min(10 * datagram, max(14720, 2 * datagram)) (RFC 9002 7.2)
  CheckWindow(12000, '1200');
  CheckEqualsUInt64(14720,
    UInt64((TCubicController.Create(1472) as ICongestionController).CongestionWindow), '1472');
end;

procedure TTestQuicCubic.TestDatagramSizeOutOfRangeIsRefused;
var
  LRaised: Boolean;
begin
  LRaised := False;
  try
    TCubicController.Create(1199);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, '1199');
  LRaised := False;
  try
    TCubicController.Create(65528);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, '65528');
end;

procedure TTestQuicCubic.TestCubeRoot;
begin
  CheckEqualsUInt64(0, TCubicController.CubeRoot(0), '0');
  CheckEqualsUInt64(1, TCubicController.CubeRoot(1), '1');
  CheckEqualsUInt64(1, TCubicController.CubeRoot(7), '7');
  CheckEqualsUInt64(2, TCubicController.CubeRoot(8), '8');
  CheckEqualsUInt64(2, TCubicController.CubeRoot(26), '26');
  CheckEqualsUInt64(3, TCubicController.CubeRoot(27), '27');
  CheckEqualsUInt64(1000000, TCubicController.CubeRoot(UInt64(1000000000000000000)), '10^18');
  CheckEqualsUInt64(999999, TCubicController.CubeRoot(UInt64(999999999999999999)),
    '10^18 - 1');
  CheckEqualsUInt64(2097152, TCubicController.CubeRoot(UInt64(1) shl 63), '2^63');
  CheckEqualsUInt64(2642245, TCubicController.CubeRoot(High(UInt64)), 'the largest');
  CheckEqualsUInt64(4318, TCubicController.CubeRoot(UInt64(75) shl 30), '75 * 2^30');
end;

procedure TTestQuicCubic.TestSlowStartGrowsByTheBytesAcknowledged;
begin
  Acknowledge(1, 1, 1200);
  CheckWindow(13200, 'one datagram');
  Acknowledge(2, 2, 6000);
  CheckWindow(19200, 'five more');
end;

procedure TTestQuicCubic.TestApplicationLimitedDoesNotGrowInSlowStart;
begin
  Acknowledge(1, 1, 1200, True);
  CheckWindow(12000, 'unused window');
  Acknowledge(2, 2, 0);
  CheckWindow(12000, 'nothing acknowledged');
end;

procedure TTestQuicCubic.TestLossTakesSevenTenths;
begin
  LoseAtOneHundredDatagrams;
  CheckWindow(84000, 'beta 0.7');
  CheckEqualsUInt64(84000, UInt64(Cubic.SlowStartThreshold), 'ssthresh');
  CheckEqualsUInt64(120000, UInt64(Cubic.WindowMax), 'W_max is the window before');
  // K = cbrt((120000 - 84000) / (0.4 * 1200)) seconds = cbrt(75) = 4.217 s
  CheckEqualsUInt64(4318, Cubic.KUnits, 'K');
end;

procedure TTestQuicCubic.TestFastConvergence;
begin
  LoseAtOneHundredDatagrams;
  // the second loss comes at 84000, below W_max: W_max = 84000 * 17 / 20
  Lose(2000000, 1500000);
  CheckWindow(58800, 'beta again');
  CheckEqualsUInt64(71400, UInt64(Cubic.WindowMax), 'W_max 71400');
  CheckEqualsUInt64(3043, Cubic.KUnits, 'K = cbrt(12600 / 480) s');
end;

procedure TTestQuicCubic.TestWindowStopsAtTwoDatagrams;
var
  LExpected: array[0..6] of Int64;
  LI: Int32;
begin
  LExpected[0] := 8400;
  LExpected[1] := 5880;
  LExpected[2] := 4116;
  LExpected[3] := 2881;
  LExpected[4] := 2400;
  LExpected[5] := 2400;
  LExpected[6] := 2400;
  for LI := 0 to 6 do
  begin
    Lose(UInt64(LI + 1) * 1000000, UInt64(LI) * 1000000 + 500000);
    CheckWindow(LExpected[LI], 'loss ' + IntToStr(LI + 1));
  end;
end;

procedure TTestQuicCubic.TestOneReductionPerRecoveryPeriod;
begin
  LoseAtOneHundredDatagrams;
  // sent before the reduction: the same period
  Lose(LossAt + 10, LossAt);
  CheckWindow(84000, 'same period');
  Lose(LossAt + 20, LossAt + 1);
  CheckWindow(58800, 'sent after it began');
end;

procedure TTestQuicCubic.TestNoGrowthForPacketsSentBeforeRecovery;
begin
  LoseAtOneHundredDatagrams;
  Acknowledge(LossAt + 100, LossAt, 84000);
  CheckWindow(84000, 'sent before recovery began');
  Acknowledge(LossAt + 100, LossAt + 1, 0);
  CheckWindow(84000, 'nothing newly acknowledged');
end;

procedure TTestQuicCubic.TestTheCubicFunctionReachesTheWindowBeforeTheLossAtK;
begin
  LoseAtOneHundredDatagrams;
  // at t = K, W_cubic = W_max = 120000, and the Reno estimate is still below it, so the window
  // grows by (120000 - 84000) / 84000 of the 8400 bytes acknowledged: 3600
  Acknowledge(LossAt + AtK, LossAt + 1, 8400);
  CheckWindow(87600, 'toward W_max');
end;

procedure TTestQuicCubic.TestTheTargetIsAtMostOneAndAHalfWindows;
begin
  LoseAtOneHundredDatagrams;
  // twenty seconds on, the curve is far above 1.5 * 84000 = 126000: half the bytes acknowledged
  Acknowledge(LossAt + 20000000, LossAt + 1, 12000);
  CheckWindow(90000, 'half of 12000');
end;

procedure TTestQuicCubic.TestTheRenoEstimateTakesOverNearTheEpochStart;
begin
  LoseAtOneHundredDatagrams;
  // right after the loss the curve is at 84010; a window acknowledged lifts the estimate by
  // 9/17 of a datagram, 635 bytes, over it
  Acknowledge(LossAt + 1, LossAt + 1, 84000);
  CheckWindow(84635, 'Reno friendly');
end;

procedure TTestQuicCubic.TestTheEstimateGrowsByOneDatagramOncePastThePriorWindow;
begin
  LoseAtOneHundredDatagrams;
  // 10000000 bytes at 9/17 of a datagram per window: 84000 + 75630 = 159630, past 120000
  Acknowledge(LossAt + 1, LossAt + 1, 10000000);
  CheckWindow(159630, 'many windows at alpha');
  // a window acknowledged now adds a whole datagram
  Acknowledge(LossAt + 2, LossAt + 1, 159630);
  CheckWindow(160830, 'alpha 1');
end;

function TTestQuicCubic.AvoidanceRun(AAppLimitedGap: Boolean; AMarkLimited: Boolean): Int64;
var
  LController: ICongestionController;
  LNow: TQuicInstant;
begin
  LController := TCubicController.Create(1200) as ICongestionController;
  AcknowledgeOn(LController, 1, 1, 108000, False, 0);
  LController.OnCongestionEvent(LossAt, LossAt - 1, False, False, 1200);
  LNow := LossAt + 1000000;
  AcknowledgeOn(LController, LNow, LossAt + 1, 8400, False, 0);
  if AAppLimitedGap then
  begin
    // one second of the window going unused
    AcknowledgeOn(LController, LNow + 1000000, LossAt + 1, 8400, AMarkLimited, 0);
    LNow := LNow + 1000000;
  end;
  AcknowledgeOn(LController, LNow + 1000000, LossAt + 1, 8400, False, 0);
  Result := LController.CongestionWindow;
end;

function TTestQuicCubic.IdleRun(ARestart: Boolean): Int64;
var
  LController: ICongestionController;
  LNow: TQuicInstant;
  LSent: TQuicSentPacketInfo;
begin
  LController := TCubicController.Create(1200) as ICongestionController;
  AcknowledgeOn(LController, 1, 1, 108000, False, 0);
  LController.OnCongestionEvent(LossAt, LossAt - 1, False, False, 1200);
  LNow := LossAt + 1000000;
  AcknowledgeOn(LController, LNow, LossAt + 1, 8400, False, 0);
  // the whole flight was acknowledged, and a second passes with nothing sent
  LNow := LNow + 1000000;
  if ARestart then
  begin
    LSent := Default(TQuicSentPacketInfo);
    LSent.Size := 1200;
    LSent.BytesInFlight := 1200;
    LController.OnPacketSent(LNow, LSent);
  end;
  AcknowledgeOn(LController, LNow + 1000000, LNow, 8400, False, 0);
  Result := LController.CongestionWindow;
end;

procedure TTestQuicCubic.TestTheIdleTimeBeforeARestartIsLeftOutOfTheCurve;
var
  LBusy, LIdle, LCounted: Int64;
begin
  // the same acknowledgments, one second apart in the busy run
  LBusy := AvoidanceRun(False, False);
  LIdle := IdleRun(True);
  LCounted := IdleRun(False);
  CheckEqualsUInt64(UInt64(LBusy), UInt64(LIdle), 'the idle second does not count');
  CheckTrue(LCounted <> LBusy, 'the control run counts it');
end;

procedure TTestQuicCubic.TestApplicationLimitedTimeIsLeftOutOfTheCurve;
var
  LPlain, LGap, LGapUnmarked: Int64;
begin
  LPlain := AvoidanceRun(False, False);
  // the middle acknowledgment arrives while application limited: it grows nothing, and the
  // second it spans does not count
  LGap := AvoidanceRun(True, True);
  LGapUnmarked := AvoidanceRun(True, False);
  CheckEqualsUInt64(UInt64(LPlain), UInt64(LGap), 'the same window at the same working time');
  CheckTrue(LGapUnmarked <> LPlain, 'the control run differs');
end;

procedure TTestQuicCubic.TestEcnSignalCountsAsALoss;
begin
  Acknowledge(1, 1, 108000);
  FController.OnCongestionEvent(LossAt, LossAt - 1, False, True, 0);
  CheckWindow(84000, 'ECN-CE');
  FController.OnCongestionEvent(LossAt + 5, LossAt, False, True, 0);
  CheckWindow(84000, 'once per recovery period');
  FController.OnCongestionEvent(LossAt + 9, LossAt + 6, False, True, 0);
  CheckWindow(58800, 'a later period');
end;

procedure TTestQuicCubic.TestPersistentCongestionTakesTheMinimumWindow;
begin
  LoseAtOneHundredDatagrams;
  FController.OnCongestionEvent(LossAt + 10, LossAt + 5, True, False, 0);
  CheckWindow(2400, 'two datagrams');
  CheckEqualsUInt64(0, UInt64(Cubic.WindowMax), 'the curve is forgotten');
end;

procedure TTestQuicCubic.TestSlowStartAgainAfterPersistentCongestionUpToTheThreshold;
begin
  LoseAtOneHundredDatagrams;
  // the loss of a later packet reduces again, to 58800, and persistent congestion keeps that
  // threshold (RFC 9002 B.8)
  FController.OnCongestionEvent(LossAt + 10, LossAt + 5, True, False, 0);
  Acknowledge(LossAt + 20, LossAt + 15, 1200);
  CheckWindow(3600, 'slow start');
  CheckEqualsUInt64(58800, UInt64(Cubic.SlowStartThreshold), 'the threshold stays');
end;

procedure TTestQuicCubic.TestAvoidanceAfterPersistentCongestionStartsACurveAtTheWindow;
begin
  LoseAtOneHundredDatagrams;
  FController.OnCongestionEvent(LossAt + 10, LossAt + 5, True, False, 0);
  Acknowledge(LossAt + 20, LossAt + 15, 1200);
  // below the threshold the window grows by what is acknowledged, and passes it
  Acknowledge(LossAt + 30, LossAt + 15, 60000);
  CheckWindow(63600, 'past the threshold');
  // the first acknowledgment of avoidance begins a curve at the window, which is W_max with K 0;
  // the Reno estimate adds 1200 * 1200 / 63600 = 22 bytes and no more
  Acknowledge(LossAt + 1000000, LossAt + 15, 1200);
  CheckWindow(63622, 'no jump');
  CheckEqualsUInt64(63600, UInt64(Cubic.WindowMax), 'W_max is the window');
  CheckEqualsUInt64(0, Cubic.KUnits, 'K');
end;

procedure TTestQuicCubic.TestTheCubicTermIsExactAndBoundedAtTheHourCap;
begin
  // C * 1 s^3 of a datagram of 1200 bytes: 0.4 * 1200
  CheckEqualsUInt64(480, TCubicController.CubicTerm(1024, 1200), 'one second');
  // at the cap, an hour, with the largest datagram: the largest product, 1.25e19, stays below
  // 2^64, and later times give the same
  CheckEqualsUInt64(UInt64(1222891084800000), TCubicController.CubicTerm(3686400, 65527),
    'at the cap');
  CheckEqualsUInt64(UInt64(1222891084800000), TCubicController.CubicTerm(100000000, 65527),
    'beyond the cap');
end;

procedure TTestQuicCubic.TestTheTargetTwoHoursOnIsTheClampAtTheLargestDatagram;
var
  LWindow: Int64;
begin
  FController := TCubicController.Create(65527) as ICongestionController;
  Acknowledge(1, 1, 400000);
  LWindow := FController.CongestionWindow;
  Lose(LossAt, LossAt - 1);
  CheckEqualsUInt64(UInt64(LWindow * 7 div 10), UInt64(FController.CongestionWindow), 'beta');
  LWindow := FController.CongestionWindow;
  // two hours on, far beyond the hour the cubic term is bounded at: the target is the clamp of
  // one and a half windows (the product is checked by the CubicTerm test)
  Acknowledge(LossAt + 7200000000, LossAt + 1, LWindow);
  CheckEqualsUInt64(UInt64(LWindow + LWindow div 2), UInt64(FController.CongestionWindow),
    'one and a half windows');
end;

procedure TTestQuicCubic.TestSmallerDatagramSizeRestartsTheWindow;
begin
  FController.OnMaxUdpPayloadSizeChanged(1200);
  CheckWindow(12000, 'the same');
  FController := TCubicController.Create(1472) as ICongestionController;
  CheckWindow(14720, '1472');
  FController.OnMaxUdpPayloadSizeChanged(1200);
  CheckWindow(12000, 'before any loss, back to the initial window');
  Acknowledge(1, 1, 108000);
  Lose(LossAt, LossAt - 1);
  CheckWindow(84000, 'a loss');
  FController.OnMaxUdpPayloadSizeChanged(1250);
  CheckWindow(84000, 'kept after a loss');
end;

procedure TTestQuicCubic.TestCloneIsIndependent;
var
  LCopy: ICongestionController;
begin
  LoseAtOneHundredDatagrams;
  LCopy := FController.Clone;
  CheckEqualsUInt64(UInt64(FController.CongestionWindow), UInt64(LCopy.CongestionWindow),
    'same window');
  AcknowledgeOn(LCopy, LossAt + AtK, LossAt + 1, 8400, False, 0);
  CheckWindow(84000, 'the original is unchanged');
  CheckEqualsUInt64(87600, UInt64(LCopy.CongestionWindow), 'the copy kept the curve');
  Lose(LossAt + 50, LossAt + 10);
  CheckEqualsUInt64(87600, UInt64(LCopy.CongestionWindow), 'a loss on the original');
end;

procedure TTestQuicCubic.TestRateIsLeftToThePacer;
var
  LRtt: TQuicRttSnapshot;
begin
  FillChar(LRtt, SizeOf(LRtt), 0);
  LRtt.Smoothed := 50000;
  CheckEqualsUInt64(0, FController.PacingRate(LRtt), 'derived from the window');
end;

procedure TTestQuicCubic.TestSentAndLostNotificationsLeaveTheStateAlone;
var
  LTwin: ICongestionController;
  LInfo: TQuicLostPacketInfo;
  LSent: TQuicSentPacketInfo;
  LNothing: TQuicAckSummary;
  LNoRtt: TQuicRttSnapshot;
  LNoRate: TQuicRateSample;
  LI: Int32;
begin
  LTwin := TCubicController.Create(1200) as ICongestionController;
  LNoRtt := Default(TQuicRttSnapshot);
  LNoRate := Default(TQuicRateSample);
  LInfo := Default(TQuicLostPacketInfo);
  LInfo.Size := 1200;
  LInfo.TxInFlight := 12000;
  LSent := Default(TQuicSentPacketInfo);
  LSent.Size := 1200;
  // a frame that only declares losses acknowledges nothing
  LNothing := Default(TQuicAckSummary);
  for LI := 1 to 3 do
  begin
    LSent.BytesInFlight := 1200 * LI;
    FController.OnPacketSent(100, LSent);
    FController.OnPacketLost(150, LInfo);
    FController.OnPacketsAcked(160, LNothing, LNoRtt, LNoRate);
    CheckWindow(12000, 'unchanged by what was sent and lost');
  end;
  CheckFalse(FController.HoldsAppLimited, 'it never holds the connection application limited');
  // the same history of acknowledgments and losses then gives the same windows
  for LI := 1 to 20 do
  begin
    AcknowledgeOn(FController, 1000 + LI, 500, 1200, False, 40000);
    AcknowledgeOn(LTwin, 1000 + LI, 500, 1200, False, 40000);
  end;
  FController.OnCongestionEvent(5000, 900, False, False, 1200);
  LTwin.OnCongestionEvent(5000, 900, False, False, 1200);
  AcknowledgeOn(FController, 90000, 6000, 1200, False, 40000);
  AcknowledgeOn(LTwin, 90000, 6000, 1200, False, 40000);
  CheckEqualsUInt64(UInt64(LTwin.CongestionWindow), UInt64(FController.CongestionWindow),
    'the same window');
  CheckEqualsUInt64(UInt64(LTwin.SlowStartThreshold), UInt64(FController.SlowStartThreshold),
    'the same threshold');
end;

procedure TTestQuicCubic.TestAFrameThatOnlyDeclaresLossesAfterPersistentCongestionStartsNoCurve;
var
  LTwin: ICongestionController;
  LNothing: TQuicAckSummary;
  LNoRtt: TQuicRttSnapshot;
  LNoRate: TQuicRateSample;
  LI: Int32;
begin
  LTwin := TCubicController.Create(1200) as ICongestionController;
  LNoRtt := Default(TQuicRttSnapshot);
  LNoRate := Default(TQuicRateSample);
  // losses down to the smallest window, where the threshold is the window
  for LI := 1 to 8 do
  begin
    FController.OnCongestionEvent(LI * 1000, LI * 1000 - 500, False, False, 1200);
    LTwin.OnCongestionEvent(LI * 1000, LI * 1000 - 500, False, False, 1200);
  end;
  CheckWindow(2400, 'the smallest window');
  CheckEqualsUInt64(2400, UInt64(FController.SlowStartThreshold), 'the threshold');
  // persistent congestion ends the recovery and the curve; the frame that finds it acknowledges
  // nothing, and its sent time is 0 as the connection tells it
  FController.OnCongestionEvent(9000, 8500, True, False, 2400);
  LTwin.OnCongestionEvent(9000, 8500, True, False, 2400);
  LNothing := Default(TQuicAckSummary);
  FController.OnPacketsAcked(9100, LNothing, LNoRtt, LNoRate);
  // the curve of each starts with the first acknowledgment after, twenty seconds on
  for LI := 0 to 40 do
  begin
    AcknowledgeOn(FController, 20009000 + LI * 10000, 9500, 1200, False, 40000);
    AcknowledgeOn(LTwin, 20009000 + LI * 10000, 9500, 1200, False, 40000);
  end;
  CheckEqualsUInt64(UInt64(LTwin.CongestionWindow), UInt64(FController.CongestionWindow),
    'the same window');
end;

procedure TTestQuicCubic.TestFactory;
var
  LFactory: ICongestionControllerFactory;
  LRaised: Boolean;
begin
  LFactory := TCubicControllerFactory.Create;
  CheckFalse(LFactory.RequiresPacing, 'it works without pacing');
  CheckEqualsUInt64(14720, UInt64(LFactory.CreateController(1472).CongestionWindow), 'size');
  LRaised := False;
  try
    LFactory.CreateController(100);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'a size out of range');
end;

procedure TTestQuicCubic.TestRandomSequencesKeepTheWindowInBounds;
const
  Runs = 8;
  Steps = 3000;
var
  LRun, LStep: Int32;
  LState: UInt64;
  LNow, LSent: TQuicInstant;
  LController: ICongestionController;
  LWindow: Int64;
  LKind, LBytes: Int32;

  function Roll(ABound: Int32): Int32;
  begin
    LState := LState * UInt64(6364136223846793005) + UInt64(1442695040888963407);
    Result := Int32((LState shr 33) mod UInt64(ABound));
  end;

begin
  for LRun := 1 to Runs do
  begin
    LState := UInt64(LRun) * UInt64($2545F4914F6CDD1D) + 1;
    LController := TCubicController.Create(1200) as ICongestionController;
    LNow := 1000;
    for LStep := 1 to Steps do
    begin
      Inc(LNow, UInt64(Roll(300000)));
      LSent := LNow - UInt64(Roll(200000));
      if LSent > LNow then
        LSent := 0;
      LKind := Roll(20);
      case LKind of
        0..11:
          begin
            LBytes := Roll(60000);
            if Roll(50) = 0 then
              LBytes := 1000000000;
            AcknowledgeOn(LController, LNow, LSent, LBytes, Roll(4) = 0, UInt64(Roll(400000)));
          end;
        12..16:
          LController.OnCongestionEvent(LNow, LSent, False, Roll(2) = 0, Roll(20000));
        17:
          LController.OnCongestionEvent(LNow, LSent, True, False, Roll(20000));
        18:
          LController := LController.Clone;
      else
        LController.OnMaxUdpPayloadSizeChanged(1200 + Roll(300));
      end;
      LWindow := LController.CongestionWindow;
      CheckTrue((LWindow >= 2400) and (LWindow <= TCubicController.MaxWindow),
        Format('run %d step %d window %d', [LRun, LStep, LWindow]));
    end;
  end;
end;

procedure TTestQuicCubic.TestCubicIsNotMuchSlowerThanNewRenoOverALossyLink;
const
  Seeds = 10;
  Size = 4 * 1024 * 1024;
var
  LCubicTotal, LRenoTotal: UInt64;
  LCubic, LNewReno: ICongestionControllerFactory;
  LSeed: Int32;

  function Completion(const AFactory: ICongestionControllerFactory; ASeed: Int32): UInt64;
  var
    LSetup: TSupportQuicSetup;
    LPair: TSupportQuicPair;
    LStart: TQuicInstant;
  begin
    LSetup := TSupportQuicSetup.CreateMock;
    try
      LSetup.Seed := UInt64(ASeed);
      LSetup.ClientTransport.WithCongestion(AFactory).WithMaxIdleTimeoutMs(600000);
      LSetup.ServerTransport.WithMaxIdleTimeoutMs(600000).WithConnectionWindow(Size * 2)
        .WithStreamWindow(Size * 2);
      LPair := LSetup.NewPair;
    finally
      LSetup.Free;
    end;
    try
      LPair.Link.Delay := 50000;
      LPair.Connect;
      CheckTrue(LPair.Handshake(60000000), 'handshake');
      LPair.Link.LossPercent := 1;
      LStart := LPair.Clock.Now;
      CheckTrue(LPair.Transfer(TQuicSide.Client, TSupportQuicPair.Pattern(Size, 7), 3000000000),
        'the transfer completes');
      Result := LPair.Clock.Now - LStart;
    finally
      LPair.Free;
    end;
  end;

begin
  LCubic := TCubicControllerFactory.Create as ICongestionControllerFactory;
  LNewReno := TNewRenoControllerFactory.Create as ICongestionControllerFactory;
  LCubicTotal := 0;
  LRenoTotal := 0;
  for LSeed := 1 to Seeds do
  begin
    Inc(LCubicTotal, Completion(LCubic, LSeed));
    Inc(LRenoTotal, Completion(LNewReno, LSeed));
  end;
  // the two have the same rate by design at these window sizes (alpha follows from beta), so
  // the guard is against a controller that is much slower, not for an edge
  CheckTrue(LCubicTotal <= LRenoTotal + LRenoTotal div 10,
    Format('Cubic %d us against NewReno %d us over %d runs', [LCubicTotal, LRenoTotal, Seeds]));
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicCubic);
{$ELSE}
  RegisterTest(TTestQuicCubic.Suite);
{$ENDIF FPC}

end.
