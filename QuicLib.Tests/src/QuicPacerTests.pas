{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicPacerTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

uses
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
  QlpSentPackets,
  QlpPacer,
  SupportQuicRecovery,
  QuicLibTestBase;

type
  /// <summary>
  /// The pacing intervals of RFC 9002 7.7: a window of 12000 bytes over a round-trip time of
  /// 100 ms, at 5/4 of it, is 150000 bytes per second, 8000 microseconds per datagram of 1200.
  /// </summary>
  TTestQuicPacer = class(TQuicLibTestCaseBase)
  strict private
  const
    Window = Int64(12000);
    Rtt = TQuicDuration(100000);
    Datagram = 1200;
    Start = TQuicInstant(1000000);
  var
    FPacer: TPacer;
    // the detector of the cases that drive both together
    FRecovery: TSupportQuicRecovery;
    function Release(ANow: TQuicInstant): TQuicInstant;
    function SendAll(ANow: TQuicInstant; AWindow: Int64; ASmoothedRtt: TQuicDuration): Int32;
    procedure UseUnpaced;
    procedure UseUnpacedWithDetector;
    procedure SendInFlight(ASpace: TQuicPacketSpace; ASize: Int32);
    procedure ReportFlight(ABytesLeft: Int64);
    procedure CheckHeld;
    procedure CheckReleasedWithNothingInFlight;
    procedure Drain;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestBurstIsTheInitialWindow;
    procedure TestIntervalAfterTheBurst;
    procedure TestSteadyStateIntervals;
    procedure TestIdleTimeRefillsNoMoreThanTheBurst;
    procedure TestPartialRefillShortensTheWait;
    procedure TestControllerRateOverridesTheDerivedOne;
    procedure TestIntervalIsRoundedUp;
    procedure TestNoRoundTripTimeIsNotPaced;
    procedure TestHugeWindowIsNotPaced;
    procedure TestHugeControllerRateIsNotPaced;
    procedure TestClockGoingBackDoesNotRefill;
    procedure TestReleaseSaturates;
    procedure TestPacketLargerThanTheBurstWaitsForAFullOne;
    procedure TestDatagramSizeChangesTheBurst;
    procedure TestDatagramSizeOutOfRangeIsRefused;
    procedure TestLargeWindowKeepsItsRateOverCoarseWakeUps;
    procedure TestBurstGrowsWithTheWindow;
    procedure TestBurstIsAtMost256Datagrams;
    procedure TestSmallerWindowShrinksTheBurst;
    procedure TestPacedIgnoresAcknowledgments;
    procedure TestUnpacedStopsAtTheBurstUntilAnAcknowledgment;
    procedure TestUnpacedAcknowledgmentFillsTheCurrentBurst;
    procedure TestUnpacedRefillsWhenAnAckOfOtherPacketsLosesTheBurst;
    procedure TestUnpacedRefillsWhenTheLossTimerEmptiesFlight;
    procedure TestUnpacedRefillsWhenDiscardingKeysEmptiesFlight;
  end;

implementation

{ TTestQuicPacer }

procedure TTestQuicPacer.SetUp;
begin
  inherited SetUp;
  FPacer := TPacer.Create(Datagram, True);
end;

procedure TTestQuicPacer.TearDown;
begin
  FreeAndNil(FRecovery);
  FreeAndNil(FPacer);
  inherited TearDown;
end;

function TTestQuicPacer.Release(ANow: TQuicInstant): TQuicInstant;
begin
  Result := FPacer.ReleaseTime(ANow, Datagram, Window, Rtt, 0);
end;

function TTestQuicPacer.SendAll(ANow: TQuicInstant; AWindow: Int64;
  ASmoothedRtt: TQuicDuration): Int32;
begin
  // bounded: a pacer that never says wait must fail, not hang
  Result := 0;
  while (Result < 10000) and
    (FPacer.ReleaseTime(ANow, Datagram, AWindow, ASmoothedRtt, 0) = ANow) do
  begin
    FPacer.OnPacketSent(Datagram);
    Inc(Result);
  end;
end;

procedure TTestQuicPacer.UseUnpaced;
begin
  FreeAndNil(FPacer);
  FPacer := TPacer.Create(Datagram, False);
end;

procedure TTestQuicPacer.Drain;
var
  LI: Int32;
begin
  for LI := 1 to 10 do
  begin
    CheckEqualsUInt64(Start, Release(Start), 'part of the burst');
    FPacer.OnPacketSent(Datagram);
  end;
end;

procedure TTestQuicPacer.TestBurstIsTheInitialWindow;
begin
  Drain;
  CheckTrue(Release(Start) > Start, 'the eleventh waits');
end;

procedure TTestQuicPacer.TestIntervalAfterTheBurst;
begin
  Drain;
  // (smoothed_rtt * datagram / window) / 1.25
  CheckEqualsUInt64(Start + 8000, Release(Start), 'interval');
end;

procedure TTestQuicPacer.TestSteadyStateIntervals;
var
  LNow: TQuicInstant;
  LI: Int32;
begin
  Drain;
  LNow := Start;
  for LI := 1 to 100 do
  begin
    CheckEqualsUInt64(LNow + 8000, Release(LNow), 'interval');
    LNow := LNow + 8000;
    CheckEqualsUInt64(LNow, Release(LNow), 'due');
    FPacer.OnPacketSent(Datagram);
  end;
end;

procedure TTestQuicPacer.TestIdleTimeRefillsNoMoreThanTheBurst;
var
  LI: Int32;
  LLater: TQuicInstant;
begin
  Drain;
  Release(Start);
  LLater := Start + 3600000000;
  for LI := 1 to 10 do
  begin
    CheckEqualsUInt64(LLater, Release(LLater), 'burst');
    FPacer.OnPacketSent(Datagram);
  end;
  CheckEqualsUInt64(LLater + 8000, Release(LLater), 'no more');
end;

procedure TTestQuicPacer.TestPartialRefillShortensTheWait;
begin
  Drain;
  Release(Start);
  CheckEqualsUInt64(Start + 8000, Release(Start + 4000), 'half is earned');
end;

procedure TTestQuicPacer.TestControllerRateOverridesTheDerivedOne;
begin
  Drain;
  // 1200000 bytes per second is 1000 microseconds a datagram
  CheckEqualsUInt64(Start + 1000,
    FPacer.ReleaseTime(Start, Datagram, Window, Rtt, 1200000), 'interval');
end;

procedure TTestQuicPacer.TestIntervalIsRoundedUp;
begin
  Drain;
  CheckEqualsUInt64(Start + 1715,
    FPacer.ReleaseTime(Start, Datagram, Window, Rtt, 700000), 'interval');
end;

procedure TTestQuicPacer.TestNoRoundTripTimeIsNotPaced;
begin
  Drain;
  CheckEqualsUInt64(Start, FPacer.ReleaseTime(Start, Datagram, Window, 0, 0), 'at once');
end;

procedure TTestQuicPacer.TestHugeWindowIsNotPaced;
begin
  Drain;
  CheckEqualsUInt64(Start,
    FPacer.ReleaseTime(Start, Datagram, High(Int64), Rtt, 0), 'at once');
end;

procedure TTestQuicPacer.TestHugeControllerRateIsNotPaced;
begin
  Drain;
  CheckEqualsUInt64(Start,
    FPacer.ReleaseTime(Start, Datagram, Window, Rtt, High(UInt64)), 'at once');
end;

procedure TTestQuicPacer.TestClockGoingBackDoesNotRefill;
begin
  Drain;
  Release(Start);
  CheckEqualsUInt64(Start - 500000 + 8000, Release(Start - 500000), 'nothing earned');
  CheckEqualsUInt64(Start + 8000, Release(Start), 'and nothing from going forth again');
end;

procedure TTestQuicPacer.TestReleaseSaturates;
var
  LI: Int32;
  LNow: TQuicInstant;
begin
  LNow := High(UInt64) - 10;
  for LI := 1 to 10 do
  begin
    Release(LNow);
    FPacer.OnPacketSent(Datagram);
  end;
  CheckEqualsUInt64(High(UInt64), Release(LNow), 'no wrap');
end;

procedure TTestQuicPacer.TestPacketLargerThanTheBurstWaitsForAFullOne;
begin
  CheckEqualsUInt64(Start, FPacer.ReleaseTime(Start, 20000, Window, Rtt, 0), 'full');
  FPacer.OnPacketSent(20000);
  // 12000 bytes at 150000 per second
  CheckEqualsUInt64(Start + 80000, FPacer.ReleaseTime(Start, 20000, Window, Rtt, 0), 'wait');
end;

procedure TTestQuicPacer.TestDatagramSizeChangesTheBurst;
var
  LI: Int32;
begin
  FPacer.OnMaxUdpPayloadSizeChanged(1500);
  // a burst of 14720 bytes holds 12 datagrams of 1200 once refilled
  Release(Start);
  for LI := 1 to 12 do
  begin
    CheckEqualsUInt64(Start + 3600000000, Release(Start + 3600000000), 'burst');
    FPacer.OnPacketSent(Datagram);
  end;
  CheckTrue(Release(Start + 3600000000) > Start + 3600000000, 'no more');
end;

procedure TTestQuicPacer.TestDatagramSizeOutOfRangeIsRefused;
var
  LPacer: TPacer;
  LRaised: Boolean;
begin
  LRaised := False;
  try
    LPacer := TPacer.Create(1199, True);
    LPacer.Free;
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'refused');
end;

procedure TTestQuicPacer.TestLargeWindowKeepsItsRateOverCoarseWakeUps;
var
  LWake, LSent: Int32;
begin
  // 1000000 bytes over 20 ms is 62500 bytes a millisecond
  LSent := 0;
  for LWake := 0 to 100 do
    Inc(LSent, SendAll(Start + TQuicInstant(LWake) * 1000, 1000000, 20000));
  // the first burst of 12000 bytes and 100 milliseconds at the rate
  CheckEquals((12000 + 100 * 62500) div Datagram, LSent, 'datagrams');
end;

procedure TTestQuicPacer.TestBurstGrowsWithTheWindow;
begin
  SendAll(Start, 1000000, 20000);
  // 2 ms of the window is 100000 bytes
  CheckEquals(100000 div Datagram, SendAll(Start + 3600000000, 1000000, 20000), 'burst');
end;

procedure TTestQuicPacer.TestBurstIsAtMost256Datagrams;
begin
  SendAll(Start, 1000000000, 20000);
  CheckEquals(TPacer.MaxBurstDatagrams, SendAll(Start + 3600000000, 1000000000, 20000),
    'burst');
end;

procedure TTestQuicPacer.TestSmallerWindowShrinksTheBurst;
begin
  SendAll(Start, 1000000, 20000);
  // the bucket is full again, and the window then falls
  FPacer.ReleaseTime(Start + 3600000000, Datagram, 1000000, 20000, 0);
  CheckEquals(10, SendAll(Start + 3600000000, Window, Rtt), 'the initial window');
end;

procedure TTestQuicPacer.TestPacedIgnoresAcknowledgments;
begin
  Drain;
  FPacer.OnFlightReduced;
  CheckEqualsUInt64(Start + 8000, Release(Start), 'still the interval');
end;

procedure TTestQuicPacer.TestUnpacedStopsAtTheBurstUntilAnAcknowledgment;
begin
  UseUnpaced;
  CheckEquals(10, SendAll(Start, Window, Rtt), 'the bucket starts full');
  CheckEqualsUInt64(High(TQuicInstant), Release(Start), 'never');
  CheckEqualsUInt64(High(TQuicInstant), Release(Start + 3600000000), 'time earns nothing');
  FPacer.OnFlightReduced;
  CheckEqualsUInt64(Start, Release(Start), 'at once');
  CheckEquals(10, SendAll(Start, Window, Rtt), 'a bucket again');
  CheckEqualsUInt64(High(TQuicInstant), Release(Start), 'and no more');
end;

procedure TTestQuicPacer.TestUnpacedAcknowledgmentFillsTheCurrentBurst;
begin
  UseUnpaced;
  FPacer.ReleaseTime(Start, Datagram, 1000000, 20000, 0);
  FPacer.OnFlightReduced;
  CheckEquals(100000 div Datagram, SendAll(Start, 1000000, 20000), 'burst');
end;

procedure TTestQuicPacer.UseUnpacedWithDetector;
begin
  UseUnpaced;
  FreeAndNil(FRecovery);
  FRecovery := TSupportQuicRecovery.Create(TQuicSide.Server, 333000);
  FRecovery.Detector.ConfirmHandshake;
end;

procedure TTestQuicPacer.SendInFlight(ASpace: TQuicPacketSpace; ASize: Int32);
var
  LPacket: TSentPacket;
begin
  FillChar(LPacket, SizeOf(LPacket), 0);
  LPacket.Number := FRecovery.Detector.NextPacketNumber[ASpace];
  LPacket.TimeSent := Start;
  LPacket.Size := ASize;
  LPacket.AckEliciting := True;
  LPacket.InFlight := True;
  FRecovery.Detector.OnPacketSent(ASpace, LPacket);
  FPacer.OnPacketSent(ASize);
end;

procedure TTestQuicPacer.ReportFlight(ABytesLeft: Int64);
begin
  if ABytesLeft > 0 then
    FPacer.OnFlightReduced;
end;

procedure TTestQuicPacer.CheckHeld;
begin
  CheckEqualsUInt64(High(TQuicInstant), Release(Start), 'the bucket is empty');
end;

procedure TTestQuicPacer.CheckReleasedWithNothingInFlight;
var
  LDeadline: TQuicInstant;
begin
  CheckEqualsUInt64(0, UInt64(FRecovery.Detector.BytesInFlight), 'nothing in flight');
  // so no probe timeout would end a wait
  CheckFalse(FRecovery.TryArm(Start + 1000000, LDeadline), 'no timer');
  CheckEqualsUInt64(Start, Release(Start), 'released');
end;

procedure TTestQuicPacer.TestUnpacedRefillsWhenAnAckOfOtherPacketsLosesTheBurst;
var
  LOutcome: TAckOutcome;
  LI: Int32;
begin
  UseUnpacedWithDetector;
  for LI := 1 to 10 do
    SendInFlight(TQuicPacketSpace.ApplicationData, Datagram);
  for LI := 1 to 4 do
    FRecovery.Send(TQuicPacketSpace.ApplicationData, Start, False, False);
  CheckHeld;
  // only the packets not in flight are acknowledged, and the ten before them are lost
  LOutcome := FRecovery.Ack(TQuicPacketSpace.ApplicationData, Start + 1000, 10, 13);
  CheckEqualsUInt64(0, UInt64(LOutcome.Ack.NewlyAckedBytes), 'nothing in flight acknowledged');
  ReportFlight(LOutcome.Ack.NewlyAckedBytes);
  ReportFlight(FRecovery.Detector.LostBytes);
  CheckReleasedWithNothingInFlight;
end;

procedure TTestQuicPacer.TestUnpacedRefillsWhenTheLossTimerEmptiesFlight;
var
  LOutcome: TAckOutcome;
  LDeadline: TQuicInstant;
begin
  UseUnpacedWithDetector;
  SendInFlight(TQuicPacketSpace.ApplicationData, 6000);
  SendInFlight(TQuicPacketSpace.ApplicationData, 6000);
  FRecovery.Send(TQuicPacketSpace.ApplicationData, Start, False, False);
  // within both thresholds: the acknowledgment takes nothing out of flight
  LOutcome := FRecovery.Ack(TQuicPacketSpace.ApplicationData, Start + 1000, 2, 2);
  ReportFlight(LOutcome.Ack.NewlyAckedBytes);
  ReportFlight(FRecovery.Detector.LostBytes);
  CheckHeld;
  CheckTrue(FRecovery.TryArm(Start + 1000, LDeadline), 'loss time');
  FRecovery.Detector.OnTimeout(LDeadline);
  ReportFlight(FRecovery.Detector.LostBytes);
  CheckReleasedWithNothingInFlight;
end;

procedure TTestQuicPacer.TestUnpacedRefillsWhenDiscardingKeysEmptiesFlight;
var
  LI: Int32;
begin
  UseUnpacedWithDetector;
  for LI := 1 to 10 do
    SendInFlight(TQuicPacketSpace.Handshake, Datagram);
  CheckHeld;
  ReportFlight(FRecovery.Detector.DiscardSpace(TQuicPacketSpace.Handshake));
  CheckReleasedWithNothingInFlight;
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicPacer);
{$ELSE}
  RegisterTest(TTestQuicPacer.Suite);
{$ENDIF FPC}

end.
