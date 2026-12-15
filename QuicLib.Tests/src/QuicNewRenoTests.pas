{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicNewRenoTests;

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
  QuicLibTestBase;

type
  /// <summary>The NewReno transitions of RFC 9002 7.3 and Appendix B, with datagrams of 1200
  /// bytes: the window starts at 12000.</summary>
  TTestQuicNewReno = class(TQuicLibTestCaseBase)
  strict private
  var
    FController: ICongestionController;
    procedure Acknowledge(ASentAt: TQuicInstant; ABytes: Int64);
    procedure Lose(ANow, ASentAt: TQuicInstant);
    procedure CheckWindow(AExpected: Int64; const AName: string);
    function WindowOf(ADatagramSize: Int32): Int64;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestInitialWindow;
    procedure TestDatagramSizeOutOfRangeIsRefused;
    procedure TestSlowStartGrowsByTheBytesAcknowledged;
    procedure TestApplicationLimitedDoesNotGrow;
    procedure TestLossHalvesTheWindow;
    procedure TestSentAndLostNotificationsLeaveTheWindowAlone;
    procedure TestWindowStopsAtTwoDatagrams;
    procedure TestOneReductionPerRecoveryPeriod;
    procedure TestLossAfterRecoveryBeganReducesAgain;
    procedure TestNoGrowthForPacketsSentBeforeRecovery;
    procedure TestCongestionAvoidanceAddsOneDatagramPerWindow;
    procedure TestCongestionAvoidanceKeepsTheRemainder;
    procedure TestEcnSignalCountsAsALoss;
    procedure TestPersistentCongestionTakesTheMinimumWindow;
    procedure TestSlowStartAgainAfterPersistentCongestion;
    procedure TestPersistentCongestionEvenWithinRecovery;
    procedure TestSmallerDatagramSizeRestartsTheWindow;
    procedure TestDatagramSizeChangeAfterLossKeepsTheWindow;
    procedure TestCloneIsIndependent;
    procedure TestRateIsLeftToThePacer;
    procedure TestFactory;
  end;

implementation

{ TTestQuicNewReno }

procedure TTestQuicNewReno.SetUp;
begin
  inherited SetUp;
  FController := TNewRenoController.Create(1200) as ICongestionController;
end;

procedure TTestQuicNewReno.TearDown;
begin
  FController := nil;
  inherited TearDown;
end;

procedure TTestQuicNewReno.Acknowledge(ASentAt: TQuicInstant; ABytes: Int64);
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
  FController.OnPacketsAcked(ASentAt + 1, LSummary, LRtt, LNoRate);
end;

procedure TTestQuicNewReno.Lose(ANow, ASentAt: TQuicInstant);
begin
  FController.OnCongestionEvent(ANow, ASentAt, False, False, 1200);
end;

procedure TTestQuicNewReno.CheckWindow(AExpected: Int64; const AName: string);
begin
  CheckEqualsUInt64(UInt64(AExpected), UInt64(FController.CongestionWindow), AName);
end;

function TTestQuicNewReno.WindowOf(ADatagramSize: Int32): Int64;
var
  LController: ICongestionController;
begin
  LController := TNewRenoController.Create(ADatagramSize) as ICongestionController;
  Result := LController.CongestionWindow;
end;

procedure TTestQuicNewReno.TestInitialWindow;
begin
  // min(10 * datagram, max(14720, 2 * datagram)) (RFC 9002 7.2)
  CheckEqualsUInt64(12000, UInt64(WindowOf(1200)), '1200');
  CheckEqualsUInt64(14720, UInt64(WindowOf(1500)), '1500');
  CheckEqualsUInt64(18000, UInt64(WindowOf(9000)), '9000');
  CheckEqualsUInt64(131054, UInt64(WindowOf(65527)), 'the largest datagram');
end;

procedure TTestQuicNewReno.TestDatagramSizeOutOfRangeIsRefused;
var
  LI: Int32;
  LRaised: Boolean;
begin
  for LI := 0 to 3 do
  begin
    LRaised := False;
    try
      case LI of
        0:
          WindowOf(1199);
        1:
          WindowOf(65528);
        2:
          FController.OnMaxUdpPayloadSizeChanged(1199);
        3:
          WindowOf(-1);
      end;
    except
      on EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, Format('case %d refused', [LI]));
  end;
end;

procedure TTestQuicNewReno.TestSlowStartGrowsByTheBytesAcknowledged;
begin
  Acknowledge(100, 1200);
  CheckWindow(13200, 'one packet');
  Acknowledge(200, 12000);
  CheckWindow(25200, 'a window of them');
end;

procedure TTestQuicNewReno.TestApplicationLimitedDoesNotGrow;
var
  LSummary: TQuicAckSummary;
  LRtt: TQuicRttSnapshot;
  LNoRate: TQuicRateSample;
begin
  FillChar(LSummary, SizeOf(LSummary), 0);
  FillChar(LRtt, SizeOf(LRtt), 0);
  LNoRate := Default(TQuicRateSample);
  LSummary.NewlyAckedBytes := 1200;
  LSummary.LargestAckedSentAt := 100;
  LSummary.AppLimited := True;
  FController.OnPacketsAcked(200, LSummary, LRtt, LNoRate);
  CheckWindow(12000, 'unchanged');
end;

procedure TTestQuicNewReno.TestLossHalvesTheWindow;
begin
  Lose(1000, 500);
  CheckWindow(6000, 'halved');
end;

procedure TTestQuicNewReno.TestWindowStopsAtTwoDatagrams;
var
  LI: Int32;
begin
  for LI := 1 to 5 do
    Lose(1000 * LI, 1000 * LI - 1);
  CheckWindow(2400, 'minimum');
end;

procedure TTestQuicNewReno.TestOneReductionPerRecoveryPeriod;
begin
  Lose(1000, 500);
  // sent before the recovery period began, or at its start
  Lose(1100, 900);
  Lose(1200, 1000);
  CheckWindow(6000, 'once');
end;

procedure TTestQuicNewReno.TestLossAfterRecoveryBeganReducesAgain;
begin
  Lose(1000, 500);
  Lose(2000, 1001);
  CheckWindow(3000, 'again');
end;

procedure TTestQuicNewReno.TestNoGrowthForPacketsSentBeforeRecovery;
begin
  Lose(1000, 500);
  Acknowledge(900, 1200);
  Acknowledge(1000, 1200);
  CheckWindow(6000, 'in recovery');
  Acknowledge(1001, 1200);
  // out of recovery, and at the threshold: congestion avoidance, 1200 * 1200 / 6000
  CheckWindow(6240, 'recovery over');
end;

procedure TTestQuicNewReno.TestCongestionAvoidanceAddsOneDatagramPerWindow;
var
  LI: Int32;
begin
  Lose(1000, 500);
  // five packets are one window of 6000
  for LI := 1 to 5 do
    Acknowledge(2000 + LI, 1200);
  CheckTrue((FController.CongestionWindow > 7000) and (FController.CongestionWindow <= 7200),
    Format('about one datagram more: %d', [FController.CongestionWindow]));
end;

procedure TTestQuicNewReno.TestCongestionAvoidanceKeepsTheRemainder;
begin
  Lose(1000, 500);
  // 4 * 1200 / 6000 truncates to nothing, twice makes one
  Acknowledge(2000, 4);
  CheckWindow(6000, 'not yet');
  Acknowledge(2001, 4);
  CheckWindow(6001, 'carried');
end;

procedure TTestQuicNewReno.TestEcnSignalCountsAsALoss;
begin
  FController.OnCongestionEvent(1000, 500, False, True, 0);
  CheckWindow(6000, 'halved');
end;

procedure TTestQuicNewReno.TestPersistentCongestionTakesTheMinimumWindow;
begin
  Acknowledge(100, 12000);
  FController.OnCongestionEvent(1000, 500, True, False, 1200);
  CheckWindow(2400, 'minimum');
end;

procedure TTestQuicNewReno.TestSlowStartAgainAfterPersistentCongestion;
begin
  Acknowledge(100, 12000);
  FController.OnCongestionEvent(1000, 500, True, False, 1200);
  // the threshold is 12000: slow start, and no recovery period holds an old packet back
  Acknowledge(900, 1200);
  CheckWindow(3600, 'slow start');
end;

procedure TTestQuicNewReno.TestPersistentCongestionEvenWithinRecovery;
begin
  Lose(1000, 500);
  FController.OnCongestionEvent(1100, 600, True, False, 1200);
  CheckWindow(2400, 'minimum');
end;

procedure TTestQuicNewReno.TestSmallerDatagramSizeRestartsTheWindow;
begin
  FController := nil;
  FController := TNewRenoController.Create(1500) as ICongestionController;
  Acknowledge(100, 1000);
  FController.OnMaxUdpPayloadSizeChanged(1200);
  CheckWindow(12000, 'the new initial window');
end;

procedure TTestQuicNewReno.TestDatagramSizeChangeAfterLossKeepsTheWindow;
var
  LI: Int32;
begin
  for LI := 1 to 5 do
    Lose(1000 * LI, 1000 * LI - 1);
  FController.OnMaxUdpPayloadSizeChanged(1500);
  CheckWindow(3000, 'raised to the new minimum only');
  FController.OnMaxUdpPayloadSizeChanged(1200);
  CheckWindow(3000, 'kept');
end;

procedure TTestQuicNewReno.TestCloneIsIndependent;
var
  LClone: ICongestionController;
begin
  Lose(1000, 500);
  LClone := FController.Clone;
  CheckEqualsUInt64(6000, UInt64(LClone.CongestionWindow), 'the same state');
  // still in the same recovery period
  LClone.OnCongestionEvent(1100, 900, False, False, 1200);
  CheckEqualsUInt64(6000, UInt64(LClone.CongestionWindow), 'recovery copied');
  LClone.OnCongestionEvent(2000, 1500, False, False, 1200);
  CheckEqualsUInt64(3000, UInt64(LClone.CongestionWindow), 'its own');
  CheckWindow(6000, 'the original is untouched');
end;

procedure TTestQuicNewReno.TestRateIsLeftToThePacer;
var
  LRtt: TQuicRttSnapshot;
begin
  FillChar(LRtt, SizeOf(LRtt), 0);
  CheckEqualsUInt64(0, FController.PacingRate(LRtt), 'derived');
end;

procedure TTestQuicNewReno.TestSentAndLostNotificationsLeaveTheWindowAlone;
var
  LTwin: ICongestionController;
  LInfo: TQuicLostPacketInfo;
  LSent: TQuicSentPacketInfo;
  LNothing, LSummary: TQuicAckSummary;
  LRtt: TQuicRttSnapshot;
  LNoRate: TQuicRateSample;
  LI: Int32;
begin
  LTwin := TNewRenoController.Create(1200) as ICongestionController;
  LNoRate := Default(TQuicRateSample);
  LSent := Default(TQuicSentPacketInfo);
  LSent.Size := 1200;
  // a frame that only declares losses acknowledges nothing
  LNothing := Default(TQuicAckSummary);
  LInfo := Default(TQuicLostPacketInfo);
  LInfo.Size := 1200;
  LInfo.TxInFlight := 12000;
  LSummary := Default(TQuicAckSummary);
  LSummary.NewlyAckedBytes := 1200;
  LSummary.LargestAckedSentAt := 100;
  LRtt := Default(TQuicRttSnapshot);
  for LI := 1 to 3 do
  begin
    LSent.BytesInFlight := 1200 * LI;
    FController.OnPacketSent(100, LSent);
    FController.OnPacketLost(150, LInfo);
    FController.OnPacketsAcked(160, LNothing, LRtt, LNoRate);
    CheckWindow(12000, 'unchanged by what was sent and lost');
    CheckEqualsInt64(High(Int64), FController.SlowStartThreshold, 'no threshold');
  end;
  CheckFalse(FController.HoldsAppLimited, 'it never holds the connection application limited');
  // and what comes after is what it is without them
  FController.OnPacketsAcked(200, LSummary, LRtt, LNoRate);
  LTwin.OnPacketsAcked(200, LSummary, LRtt, LNoRate);
  FController.OnCongestionEvent(300, 250, False, False, 1200);
  LTwin.OnCongestionEvent(300, 250, False, False, 1200);
  CheckEqualsUInt64(UInt64(LTwin.CongestionWindow), UInt64(FController.CongestionWindow),
    'the same window');
  CheckEqualsUInt64(UInt64(LTwin.SlowStartThreshold), UInt64(FController.SlowStartThreshold),
    'the same threshold');
end;

procedure TTestQuicNewReno.TestFactory;
var
  LFactory: ICongestionControllerFactory;
  LFirst, LSecond: ICongestionController;
begin
  LFactory := TNewRenoControllerFactory.Create as ICongestionControllerFactory;
  CheckFalse(LFactory.RequiresPacing, 'it works without pacing');
  LFirst := LFactory.CreateController(1200);
  LSecond := LFactory.CreateController(1500);
  CheckEqualsUInt64(12000, UInt64(LFirst.CongestionWindow), 'first');
  CheckEqualsUInt64(14720, UInt64(LSecond.CongestionWindow), 'second');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicNewReno);
{$ELSE}
  RegisterTest(TTestQuicNewReno.Suite);
{$ENDIF FPC}

end.
