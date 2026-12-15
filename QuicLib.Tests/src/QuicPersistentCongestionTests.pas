{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicPersistentCongestionTests;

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
  QlpQuicCommonTypes,
  QlpRecoveryTypes,
  QlpRttEstimator,
  SupportQuicRecovery,
  QuicLibTestBase;

type
  /// <summary>
  /// Persistent congestion (RFC 9002 7.6) over the example of 7.6.3: one unit of its time is a
  /// second here, and the chosen max_ack_delay makes the sum it calls 2 exactly 2 seconds when
  /// the last acknowledgment is processed, for a threshold of 6.
  /// </summary>
  TTestQuicPersistentCongestion = class(TQuicLibTestCaseBase)
  strict private
  const
    App = TQuicPacketSpace.ApplicationData;
    Second = TQuicInstant(1000000);
    // the example's t = 0
    Origin = TQuicInstant(10000000);
    // the first sample, taken before t = 0
    EarlySample = TQuicDuration(300000);
  var
    FRecovery: TSupportQuicRecovery;
    function At(ATenths: Int32): TQuicInstant;
    procedure SetThresholdAfter(const ASamples: array of TQuicDuration);
    procedure SendAt(ATenths: Int32);
    procedure SendPaddingAt(ATenths: Int32);
    procedure TakeEarlySample;
    procedure SendUntilThePenultimate(AEighthTenths: Int32);
    procedure RunExample(AEighthTenths: Int32; var AOutcome: TAckOutcome);
    function LoseAfterFirstSample(ASentBeforeIt: Boolean; ASpace: TQuicPacketSpace): Boolean;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestDurationFormula;
    procedure TestExample;
    procedure TestExactlyTheDurationIsNotPersistent;
    procedure TestOneMicrosecondBeyondTheDurationIsPersistent;
    procedure TestPacketSentBeforeTheFirstSampleDoesNotCount;
    procedure TestPacketSentAfterTheFirstSampleCounts;
    procedure TestAHandshakeSpaceRunIsPersistentToo;
    procedure TestAHandshakeSpaceRunBeforeTheSampleIsNot;
    procedure TestAcknowledgedPacketBetweenBreaksTheRun;
    procedure TestPacketAcknowledgedEarlierStillBreaksTheRun;
    procedure TestPacketsThatAreNotAckElicitingDoNotBoundTheRun;
    procedure TestMinimumRttRestartsAtTheLatestSample;
    procedure TestLostProbesAreNoCongestionAndNoRun;
    procedure TestLostProbesBetweenLostPacketsNeitherBreakNorExtendTheRun;
  end;

implementation

{ TTestQuicPersistentCongestion }

procedure TTestQuicPersistentCongestion.SetUp;
begin
  inherited SetUp;
  FRecovery := TSupportQuicRecovery.Create(TQuicSide.Server, 333000);
  FRecovery.Detector.ConfirmHandshake;
end;

procedure TTestQuicPersistentCongestion.TearDown;
begin
  FreeAndNil(FRecovery);
  inherited TearDown;
end;

function TTestQuicPersistentCongestion.At(ATenths: Int32): TQuicInstant;
begin
  Result := Origin + TQuicInstant(ATenths) * (Second div 10);
end;

procedure TTestQuicPersistentCongestion.SetThresholdAfter(
  const ASamples: array of TQuicDuration);
var
  LRtt: TRttEstimator;
  LI: Int32;
begin
  LRtt := TRttEstimator.Create(333000);
  try
    for LI := 0 to System.Length(ASamples) - 1 do
      LRtt.Update(1, ASamples[LI], 0, True);
    FRecovery.Detector.Rtt.MaxAckDelay := 2 * Second - LRtt.PtoBase;
  finally
    LRtt.Free;
  end;
end;

procedure TTestQuicPersistentCongestion.SendAt(ATenths: Int32);
begin
  FRecovery.Send(App, At(ATenths));
end;

procedure TTestQuicPersistentCongestion.SendPaddingAt(ATenths: Int32);
begin
  FRecovery.Send(App, At(ATenths), False, True);
end;

procedure TTestQuicPersistentCongestion.TakeEarlySample;
begin
  // packet 0 is sent before the example and gives it the prior sample it assumes
  FRecovery.Send(App, Origin - Second);
  FRecovery.Ack(App, Origin - Second + EarlySample, 0, 0);
end;

procedure TTestQuicPersistentCongestion.SendUntilThePenultimate(AEighthTenths: Int32);
var
  LNumber: Int32;
begin
  TakeEarlySample;
  SendAt(0);
  SendAt(10);
  FRecovery.Ack(App, At(12), 1, 1);
  for LNumber := 3 to 7 do
    SendAt(10 * (LNumber - 1));
  // the first probe of the example
  SendAt(AEighthTenths);
end;

procedure TTestQuicPersistentCongestion.RunExample(AEighthTenths: Int32;
  var AOutcome: TAckOutcome);
begin
  SendUntilThePenultimate(AEighthTenths);
  SendAt(120);
  AOutcome := FRecovery.Ack(App, At(122), 9, 9);
end;

procedure TTestQuicPersistentCongestion.TestDurationFormula;
begin
  FRecovery.Send(App, 0);
  FRecovery.Ack(App, 100000, 0, 0);
  // (100000 + max(4 * 50000, 1000) + 25000) * 3
  CheckEqualsUInt64(975000, FRecovery.Detector.PersistentCongestionDuration, 'duration');
end;

procedure TTestQuicPersistentCongestion.TestExample;
var
  LOutcome: TAckOutcome;
  LI: Int32;
begin
  // samples of 0.3 s, then of 1.2 s from packet 1 and 0.2 s from packet 9
  SetThresholdAfter([EarlySample, 1200000, 200000]);
  RunExample(80, LOutcome);
  CheckEqualsUInt64(6 * Second, FRecovery.Detector.PersistentCongestionDuration,
    'the duration of the example');
  CheckEquals(7, FRecovery.Detector.RemovedCount, 'packets 2 to 8 are lost');
  for LI := 0 to 6 do
    CheckEqualsUInt64(UInt64(LI + 2), FRecovery.Detector.Removed(LI).Number, 'lost');
  CheckTrue(LOutcome.PersistentCongestion, 'persistent: 7 s exceeds 6 s');
end;

procedure TTestQuicPersistentCongestion.TestExactlyTheDurationIsNotPersistent;
var
  LOutcome: TAckOutcome;
begin
  SetThresholdAfter([EarlySample, 1200000, 200000]);
  // the eighth packet at t = 7: 6 s after the second
  RunExample(70, LOutcome);
  CheckEquals(7, FRecovery.Detector.RemovedCount, 'lost');
  CheckFalse(LOutcome.PersistentCongestion, 'not beyond the duration');
end;

procedure TTestQuicPersistentCongestion.TestOneMicrosecondBeyondTheDurationIsPersistent;
var
  LOutcome: TAckOutcome;
begin
  SetThresholdAfter([EarlySample, 1200000, 200000]);
  TakeEarlySample;
  SendAt(0);
  SendAt(10);
  FRecovery.Ack(App, At(12), 1, 1);
  FRecovery.Send(App, At(70) + 1);
  SendAt(120);
  LOutcome := FRecovery.Ack(App, At(122), 4, 4);
  CheckTrue(LOutcome.PersistentCongestion, 'persistent');
end;

function TTestQuicPersistentCongestion.LoseAfterFirstSample(ASentBeforeIt: Boolean;
  ASpace: TQuicPacketSpace): Boolean;
var
  LOutcome: TAckOutcome;
begin
  FRecovery.Send(ASpace, Origin);
  if ASentBeforeIt then
    FRecovery.Send(ASpace, Origin + 50000);
  // the first sample, 100 ms, is taken here
  FRecovery.Ack(ASpace, Origin + 100000, 0, 0);
  if not ASentBeforeIt then
    FRecovery.Send(ASpace, Origin + 100001);
  FRecovery.Send(ASpace, At(100));
  FRecovery.Send(ASpace, At(101));
  LOutcome := FRecovery.Ack(ASpace, At(102), 3, 3);
  CheckEquals(2, FRecovery.Detector.RemovedCount, 'lost');
  Result := LOutcome.PersistentCongestion;
end;

procedure TTestQuicPersistentCongestion.TestPacketSentBeforeTheFirstSampleDoesNotCount;
begin
  CheckFalse(LoseAfterFirstSample(True, App), 'sent before there was a sample');
end;

procedure TTestQuicPersistentCongestion.TestAHandshakeSpaceRunIsPersistentToo;
begin
  // the period is measured among the packets of the space the acknowledgment is for (RFC 9002
  // 7.6.2), and every space has the rule
  CheckTrue(LoseAfterFirstSample(False, TQuicPacketSpace.Handshake), 'sent after the sample');
end;

procedure TTestQuicPersistentCongestion.TestAHandshakeSpaceRunBeforeTheSampleIsNot;
begin
  CheckFalse(LoseAfterFirstSample(True, TQuicPacketSpace.Handshake), 'sent before the sample');
end;

procedure TTestQuicPersistentCongestion.TestPacketSentAfterTheFirstSampleCounts;
begin
  CheckTrue(LoseAfterFirstSample(False, App), 'sent after the sample');
end;

procedure TTestQuicPersistentCongestion.TestLostProbesAreNoCongestionAndNoRun;
var
  LOutcome: TAckOutcome;
begin
  FRecovery.Send(App, Origin);
  FRecovery.Ack(App, Origin + 100000, 0, 0);
  // two probes far apart, sent after the first sample: lost, they span more than the duration
  FRecovery.SendProbe(App, At(100));
  FRecovery.SendProbe(App, At(120));
  FRecovery.Send(App, At(122));
  LOutcome := FRecovery.Ack(App, At(123), 3, 3);
  CheckEquals(2, FRecovery.Detector.RemovedCount, 'lost');
  CheckFalse(LOutcome.PersistentCongestion, 'no persistent congestion');
  CheckEqualsInt64(0, FRecovery.Detector.LostBytes, 'no bytes of congestion');
  CheckEqualsUInt64(0, FRecovery.Detector.LostSentAt, 'no time of congestion');
end;

procedure TTestQuicPersistentCongestion.
  TestLostProbesBetweenLostPacketsNeitherBreakNorExtendTheRun;
var
  LOutcome: TAckOutcome;
begin
  FRecovery.Send(App, Origin);
  FRecovery.Ack(App, Origin + 100000, 0, 0);
  // the two packets that are lost span the duration, with a lost probe between them
  FRecovery.Send(App, At(100));
  FRecovery.SendProbe(App, At(101));
  FRecovery.Send(App, At(200));
  FRecovery.Send(App, At(201));
  LOutcome := FRecovery.Ack(App, At(202), 4, 4);
  CheckEquals(3, FRecovery.Detector.RemovedCount, 'lost');
  CheckTrue(LOutcome.PersistentCongestion, 'the probe does not break the run');
  CheckEqualsInt64(2 * TSupportQuicRecovery.PacketSize, FRecovery.Detector.LostBytes,
    'the probe is not counted');
end;

procedure TTestQuicPersistentCongestion.TestAcknowledgedPacketBetweenBreaksTheRun;
var
  LOutcome: TAckOutcome;
begin
  SetThresholdAfter([EarlySample, 1200000, 200000]);
  SendUntilThePenultimate(80);
  SendAt(120);
  // packet 5 is acknowledged with the ninth: neither side of it spans 6 s
  LOutcome := FRecovery.Ack(App, At(122), [9, 9, 5, 5], 0);
  CheckEquals(6, FRecovery.Detector.RemovedCount, 'lost');
  CheckFalse(LOutcome.PersistentCongestion, 'broken by packet 5');
end;

procedure TTestQuicPersistentCongestion.TestPacketAcknowledgedEarlierStillBreaksTheRun;
var
  LOutcome: TAckOutcome;
begin
  SetThresholdAfter([EarlySample, 200, 200000]);
  TakeEarlySample;
  // 1 stays unresolved, 2 right after it is acknowledged alone
  SendAt(0);
  FRecovery.Send(App, At(0) + 100);
  FRecovery.Ack(App, At(0) + 300, 2, 2);
  SendAt(100);
  SendAt(103);
  // 1 and 3 are lost: 10 s apart, with 2 acknowledged between them
  LOutcome := FRecovery.Ack(App, At(105), 4, 4);
  CheckEquals(2, FRecovery.Detector.RemovedCount, 'lost');
  CheckFalse(LOutcome.PersistentCongestion, 'broken by packet 2');
end;

procedure TTestQuicPersistentCongestion.TestPacketsThatAreNotAckElicitingDoNotBoundTheRun;
var
  LOutcome: TAckOutcome;
begin
  SetThresholdAfter([EarlySample, 1200000, 200000]);
  TakeEarlySample;
  SendAt(0);
  // packet 2 carries only padding, so the run starts at 3
  SendPaddingAt(10);
  FRecovery.Ack(App, At(12), 1, 1);
  SendAt(20);
  SendAt(80);
  SendAt(120);
  LOutcome := FRecovery.Ack(App, At(122), 5, 5);
  CheckEquals(3, FRecovery.Detector.RemovedCount, 'lost');
  CheckFalse(LOutcome.PersistentCongestion, '3 to 4 spans 6 s');
end;

procedure TTestQuicPersistentCongestion.TestMinimumRttRestartsAtTheLatestSample;
var
  LOutcome: TAckOutcome;
begin
  TakeEarlySample;
  SendAt(0);
  SendAt(60);
  SendAt(100);
  // the latest sample, 1 s, is above the 0.3 s minimum
  LOutcome := FRecovery.Ack(App, At(110), 3, 3);
  CheckTrue(LOutcome.PersistentCongestion, 'persistent');
  CheckEqualsUInt64(Second, FRecovery.Detector.Rtt.Min, 'min');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicPersistentCongestion);
{$ELSE}
  RegisterTest(TTestQuicPersistentCongestion.Suite);
{$ENDIF FPC}

end.
