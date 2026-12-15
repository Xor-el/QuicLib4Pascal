{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicLossDetectionTests;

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
  QlpQuicVarInt,
  QlpQuicTransportErrorCodes,
  QlpQuicFrame,
  QlpIQuicCryptoProvider,
  QlpRecoveryTypes,
  QlpSentPackets,
  QlpLossDetector,
  MockQuicCrypto,
  SupportQuicRecovery,
  QuicLibTestBase;

type
  /// <summary>ACK processing, the RTT samples it gives and loss by packet and time threshold
  /// (RFC 9002 5, 6.1), with what a hostile ACK frame may do. Times are in
  /// microseconds.</summary>
  TTestQuicLossDetection = class(TQuicLibTestCaseBase)
  strict private
  const
    App = TQuicPacketSpace.ApplicationData;
    Init = TQuicPacketSpace.Initial;
  var
    FRecovery: TSupportQuicRecovery;
    procedure SendMany(ASpace: TQuicPacketSpace; ACount: Int32; ATime: TQuicInstant);
    procedure CheckAcked(const AExpected: array of UInt64; const AName: string);
    procedure CheckRemoved(const AExpected: array of UInt64; const AName: string);
    procedure CheckLossTime(ANow: TQuicInstant; AExpected: UInt64; const AName: string);
    procedure CheckViolation(const AOutcome: TAckOutcome; const AName: string);
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestAcknowledgedPacketsAreReportedAscending;
    procedure TestRepeatedAcknowledgmentReportsNothing;
    procedure TestPacketThresholdLosesTheOlderPacket;
    procedure TestTimeThresholdArmsAndFiresTheTimer;
    procedure TestTimerDoesNothingBeforeItsDeadline;
    procedure TestPacketOldByTimeThresholdIsLostAtOnce;
    procedure TestTimeThresholdIsAtLeastTheGranularity;
    procedure TestSpacesAreSeparate;
    procedure TestLargestAcknowledgedDoesNotDecrease;
    procedure TestRttSampleNeedsAnAckElicitingPacket;
    procedure TestRttSampleNeedsTheLargestNewlyAcknowledged;
    procedure TestAckDelayCountsInApplicationData;
    procedure TestAckDelayIsIgnoredInInitial;
    procedure TestHugeAckDelayIsHarmless;
    procedure TestAcknowledgmentSummary;
    procedure TestResolvedPacketsCarryTheirRecords;
    procedure TestLostBytesAreThoseInFlight;
    procedure TestUnsentNumberIsAProtocolViolation;
    procedure TestSkippedNumberIsAProtocolViolation;
    procedure TestSkippedNumberInAnOlderRangeIsAProtocolViolation;
    procedure TestRangesAroundASkippedNumberAreFine;
    procedure TestMalformedRangesAreAFrameEncodingError;
    procedure TestHugeRangeCostsOnlyThePacketsKept;
    procedure TestManyRangesAreHandled;
    procedure TestDiscardingASpaceRemovesItsFlight;
    procedure TestDiscardingASpaceForgetsItsLossTime;
    procedure TestOutOfRangeResolvedIndexRaises;
    procedure TestNilRandomIsRefused;
  end;

implementation

{ TTestQuicLossDetection }

procedure TTestQuicLossDetection.SetUp;
begin
  inherited SetUp;
  FRecovery := TSupportQuicRecovery.Create(TQuicSide.Server, 333000);
end;

procedure TTestQuicLossDetection.TearDown;
begin
  FreeAndNil(FRecovery);
  inherited TearDown;
end;

procedure TTestQuicLossDetection.SendMany(ASpace: TQuicPacketSpace; ACount: Int32;
  ATime: TQuicInstant);
var
  LI: Int32;
begin
  for LI := 1 to ACount do
    FRecovery.Send(ASpace, ATime);
end;

procedure TTestQuicLossDetection.CheckAcked(const AExpected: array of UInt64;
  const AName: string);
var
  LI: Int32;
begin
  CheckEquals(System.Length(AExpected), FRecovery.Detector.AckedCount, AName + ': count');
  for LI := 0 to System.Length(AExpected) - 1 do
    CheckEqualsUInt64(AExpected[LI], FRecovery.Detector.Acked(LI).Number, AName + ': number');
end;

procedure TTestQuicLossDetection.CheckRemoved(const AExpected: array of UInt64;
  const AName: string);
var
  LI: Int32;
begin
  CheckEquals(System.Length(AExpected), FRecovery.Detector.RemovedCount, AName + ': count');
  for LI := 0 to System.Length(AExpected) - 1 do
    CheckEqualsUInt64(AExpected[LI], FRecovery.Detector.Removed(LI).Number,
      AName + ': number');
end;

procedure TTestQuicLossDetection.CheckLossTime(ANow: TQuicInstant; AExpected: UInt64;
  const AName: string);
var
  LDeadline: TQuicInstant;
begin
  // a pending loss time is what the timer is set to
  CheckTrue(FRecovery.TryArm(ANow, LDeadline), AName + ': armed');
  CheckEqualsUInt64(AExpected, LDeadline, AName);
end;

procedure TTestQuicLossDetection.CheckViolation(const AOutcome: TAckOutcome;
  const AName: string);
begin
  CheckEqualsUInt64(TQuicTransportErrorCodes.ProtocolViolation, AOutcome.Error, AName);
  CheckEquals(0, FRecovery.Detector.AckedCount, AName + ': nothing acknowledged');
  CheckEquals(0, FRecovery.Detector.RemovedCount, AName + ': nothing lost');
end;

procedure TTestQuicLossDetection.TestAcknowledgedPacketsAreReportedAscending;
var
  LOutcome: TAckOutcome;
begin
  SendMany(App, 6, 0);
  LOutcome := FRecovery.Ack(App, 100, [4, 5, 0, 2], 0);
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, LOutcome.Error, 'no error');
  CheckAcked([0, 1, 2, 4, 5], 'acknowledged');
end;

procedure TTestQuicLossDetection.TestRepeatedAcknowledgmentReportsNothing;
var
  LOutcome: TAckOutcome;
begin
  SendMany(App, 3, 0);
  FRecovery.Ack(App, 100, 0, 2);
  LOutcome := FRecovery.Ack(App, 200, 0, 2);
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, LOutcome.Error, 'no error');
  CheckEquals(0, FRecovery.Detector.AckedCount, 'nothing new');
  CheckFalse(LOutcome.RttSampled, 'no sample');
  CheckEqualsUInt64(0, UInt64(FRecovery.Detector.BytesInFlight), 'nothing in flight');
end;

procedure TTestQuicLossDetection.TestPacketThresholdLosesTheOlderPacket;
var
  LI: Int32;
begin
  for LI := 0 to 4 do
    FRecovery.Send(App, TQuicInstant(LI) * 1000);
  // 3 is three above 0 only; 1 and 2 are young
  FRecovery.Ack(App, 50000, 3, 3);
  CheckRemoved([0], 'lost');
  // 1 becomes lost 9/8 of the 47000 sample after it was sent
  CheckLossTime(50000, 1000 + 52875, 'a time threshold is running');
end;

procedure TTestQuicLossDetection.TestTimeThresholdArmsAndFiresTheTimer;
var
  LLoss: TLossOutcome;
  LDeadline: TQuicInstant;
begin
  FRecovery.Send(Init, 0);
  FRecovery.Send(Init, 10000);
  FRecovery.Ack(Init, 110000, 1, 1);
  CheckEquals(0, FRecovery.Detector.RemovedCount, 'not yet lost');
  // 9/8 of the 100000 sample from when packet 0 was sent (RFC 9002 6.1.2)
  CheckLossTime(110000, 112500, 'loss time');
  LLoss := FRecovery.Detector.OnTimeout(112500);
  CheckRemoved([0], 'lost');
  CheckEquals(0, LLoss.ProbeCount, 'no probe');
  CheckTrue(LLoss.ProbeSpace = Init, 'space');
  CheckEquals(0, FRecovery.Detector.PtoCount, 'no backoff');
  CheckFalse(FRecovery.TryArm(112500, LDeadline), 'no loss time left');
end;

procedure TTestQuicLossDetection.TestTimerDoesNothingBeforeItsDeadline;
var
  LDeadline: TQuicInstant;
begin
  FRecovery.Send(Init, 0);
  FRecovery.Send(Init, 10000);
  FRecovery.Ack(Init, 110000, 1, 1);
  FRecovery.TryArm(110000, LDeadline);
  FRecovery.Detector.OnTimeout(LDeadline - 1);
  CheckEquals(0, FRecovery.Detector.RemovedCount, 'nothing lost');
  CheckTrue(FRecovery.Detector.TryGetTimer(LDeadline), 'still armed');
  CheckEqualsUInt64(112500, LDeadline, 'unchanged');
end;

procedure TTestQuicLossDetection.TestPacketOldByTimeThresholdIsLostAtOnce;
begin
  FRecovery.Send(Init, 0);
  FRecovery.Send(Init, 10000);
  FRecovery.Ack(Init, 112500, 1, 1);
  // the sample is 102500, 9/8 of it 115312: 0 is not yet old
  CheckEquals(0, FRecovery.Detector.RemovedCount, 'young');
  CheckLossTime(112500, 115312, 'loss time');
  FRecovery.Send(Init, 120000);
  FRecovery.Ack(Init, 130000, 2, 2);
  CheckRemoved([0], 'old now');
end;

procedure TTestQuicLossDetection.TestTimeThresholdIsAtLeastTheGranularity;
begin
  FRecovery.Send(Init, 0);
  FRecovery.Send(Init, 10);
  FRecovery.Ack(Init, 20, 1, 1);
  CheckEquals(0, FRecovery.Detector.RemovedCount, 'young');
  // 1 ms and not 9/8 of the 10 microsecond sample
  CheckLossTime(20, 1000, 'loss time');
end;

procedure TTestQuicLossDetection.TestSpacesAreSeparate;
begin
  SendMany(Init, 5, 0);
  SendMany(TQuicPacketSpace.Handshake, 5, 0);
  FRecovery.Ack(TQuicPacketSpace.Handshake, 1000, 4, 4);
  CheckAcked([4], 'its own space');
  CheckRemoved([0, 1], 'its own losses');
  CheckFalse(FRecovery.Detector.HasLargestAcked[Init], 'nothing acknowledged there');
  CheckEqualsUInt64(UInt64(5 * TSupportQuicRecovery.PacketSize) +
    UInt64(2 * TSupportQuicRecovery.PacketSize), UInt64(FRecovery.Detector.BytesInFlight),
    'the other space stays in flight');
end;

procedure TTestQuicLossDetection.TestLargestAcknowledgedDoesNotDecrease;
begin
  SendMany(App, 10, 0);
  FRecovery.Ack(App, 100, 9, 9);
  FRecovery.Ack(App, 200, 2, 2);
  CheckTrue(FRecovery.Detector.HasLargestAcked[App], 'known');
  CheckEqualsUInt64(9, FRecovery.Detector.LargestAcked[App], 'largest');
end;

procedure TTestQuicLossDetection.TestRttSampleNeedsAnAckElicitingPacket;
var
  LOutcome: TAckOutcome;
begin
  FRecovery.Send(App, 0, False, False);
  LOutcome := FRecovery.Ack(App, 5000, 0, 0);
  CheckAcked([0], 'acknowledged');
  CheckFalse(LOutcome.RttSampled, 'no sample from an ACK-only packet');
  CheckFalse(FRecovery.Detector.Rtt.HasSample, 'none');
end;

procedure TTestQuicLossDetection.TestRttSampleNeedsTheLargestNewlyAcknowledged;
var
  LOutcome: TAckOutcome;
begin
  SendMany(App, 2, 0);
  LOutcome := FRecovery.Ack(App, 5000, 1, 1);
  CheckTrue(LOutcome.RttSampled, 'sampled');
  LOutcome := FRecovery.Ack(App, 9000, 0, 1);
  CheckAcked([0], 'one more');
  CheckFalse(LOutcome.RttSampled, 'the largest was already acknowledged');
  CheckEqualsUInt64(5000, FRecovery.Detector.Rtt.Latest, 'unchanged');
end;

procedure TTestQuicLossDetection.TestAckDelayCountsInApplicationData;
begin
  FRecovery.Send(App, 0);
  FRecovery.Ack(App, 100000, 0, 0);
  FRecovery.Send(App, 100000);
  FRecovery.Ack(App, 300000, [1, 1], 20000);
  CheckEqualsUInt64(110000, FRecovery.Detector.Rtt.Smoothed, 'delay subtracted');
end;

procedure TTestQuicLossDetection.TestAckDelayIsIgnoredInInitial;
begin
  FRecovery.Send(Init, 0);
  FRecovery.Ack(Init, 100000, 0, 0);
  FRecovery.Send(Init, 100000);
  FRecovery.Ack(Init, 300000, [1, 1], 20000);
  CheckEqualsUInt64(112500, FRecovery.Detector.Rtt.Smoothed, 'delay ignored');
end;

procedure TTestQuicLossDetection.TestHugeAckDelayIsHarmless;
begin
  FRecovery.Detector.ConfirmHandshake;
  FRecovery.Send(App, 0);
  FRecovery.Ack(App, 100000, 0, 0);
  FRecovery.Send(App, 100000);
  // the largest value a frame can carry, limited to max_ack_delay once confirmed
  FRecovery.Ack(App, 300000, [1, 1], TQuicVarInt.MaxValue);
  CheckEqualsUInt64(109375, FRecovery.Detector.Rtt.Smoothed, 'limited');
  CheckEqualsUInt64(100000, FRecovery.Detector.Rtt.Min, 'min');
end;

procedure TTestQuicLossDetection.TestAcknowledgmentSummary;
var
  LOutcome: TAckOutcome;
begin
  FRecovery.Send(App, 100);
  FRecovery.Send(App, 200);
  FRecovery.Send(App, 300, False, False);
  LOutcome := FRecovery.Ack(App, 5000, 0, 2);
  CheckEqualsUInt64(2, LOutcome.Ack.LargestAcked, 'largest');
  CheckEqualsUInt64(UInt64(2 * TSupportQuicRecovery.PacketSize),
    UInt64(LOutcome.Ack.NewlyAckedBytes), 'bytes in flight only');
  CheckEqualsUInt64(200, LOutcome.Ack.LargestAckedSentAt, 'the latest sent in flight');
  CheckFalse(LOutcome.Ack.AppLimited, 'the caller says');
end;

procedure TTestQuicLossDetection.TestResolvedPacketsCarryTheirRecords;
begin
  SendMany(App, 5, 7);
  FRecovery.Ack(App, 100, 4, 4);
  CheckEquals(1, FRecovery.Detector.AckedCount, 'acknowledged');
  CheckEquals(2, FRecovery.Detector.RemovedCount, 'lost');
  CheckEqualsUInt64(104, FRecovery.Detector.Acked(0).FramesHandle, 'handle');
  CheckEqualsUInt64(100, FRecovery.Detector.Removed(0).FramesHandle, 'first lost');
  CheckEqualsUInt64(101, FRecovery.Detector.Removed(1).FramesHandle, 'second lost');
  CheckEqualsUInt64(7, FRecovery.Detector.Removed(1).TimeSent, 'time');
end;

procedure TTestQuicLossDetection.TestLostBytesAreThoseInFlight;
begin
  FRecovery.Send(App, 10, False, False);
  FRecovery.Send(App, 20);
  FRecovery.Send(App, 30, False, False);
  SendMany(App, 3, 40);
  FRecovery.Ack(App, 100, 5, 5);
  // 0 to 2 are lost; only 1 was in flight
  CheckEquals(3, FRecovery.Detector.RemovedCount, 'lost');
  CheckEqualsUInt64(UInt64(TSupportQuicRecovery.PacketSize),
    UInt64(FRecovery.Detector.LostBytes), 'bytes');
  CheckEqualsUInt64(20, FRecovery.Detector.LostSentAt, 'sent at');
  FRecovery.Ack(App, 101, 5, 5);
  CheckEqualsUInt64(0, UInt64(FRecovery.Detector.LostBytes), 'reset by the next call');
end;

procedure TTestQuicLossDetection.TestUnsentNumberIsAProtocolViolation;
begin
  SendMany(App, 3, 0);
  CheckViolation(FRecovery.Ack(App, 100, 0, 3), 'the next number');
  CheckViolation(FRecovery.Ack(App, 100, 0, TQuicVarInt.MaxValue), 'a huge number');
  CheckViolation(FRecovery.Ack(Init, 100, 0, 0), 'nothing sent in the space');
  CheckFalse(FRecovery.Detector.HasLargestAcked[App], 'nothing changed');
  CheckEqualsUInt64(UInt64(3 * TSupportQuicRecovery.PacketSize),
    UInt64(FRecovery.Detector.BytesInFlight), 'nothing resolved');
end;

procedure TTestQuicLossDetection.TestSkippedNumberIsAProtocolViolation;
begin
  SendMany(App, 70, 0);
  CheckViolation(FRecovery.Ack(App, 100, 63, 63), 'the skipped number');
  CheckViolation(FRecovery.Ack(App, 100, 0, 70), 'a range over it');
  CheckEqualsUInt64(UInt64(70 * TSupportQuicRecovery.PacketSize),
    UInt64(FRecovery.Detector.BytesInFlight), 'nothing resolved');
end;

procedure TTestQuicLossDetection.TestSkippedNumberInAnOlderRangeIsAProtocolViolation;
begin
  SendMany(App, 70, 0);
  CheckViolation(FRecovery.Ack(App, 100, [65, 70, 60, 63], 0), 'in the second range');
  CheckFalse(FRecovery.Detector.HasLargestAcked[App], 'nothing changed');
end;

procedure TTestQuicLossDetection.TestRangesAroundASkippedNumberAreFine;
var
  LOutcome: TAckOutcome;
begin
  SendMany(App, 70, 0);
  LOutcome := FRecovery.Ack(App, 100, [64, 70, 0, 62], 0);
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, LOutcome.Error, 'no error');
  CheckEquals(70, FRecovery.Detector.AckedCount, 'all');
end;

procedure TTestQuicLossDetection.TestMalformedRangesAreAFrameEncodingError;
var
  LData: TBytes;
  LFrame: TQuicFrame;
  LView: TQuicAckFrameView;
  LOutcome: TAckOutcome;
begin
  FRecovery.Send(App, 0);
  // a view not built by the frame reader: first range 0, then a gap below zero
  LData := TBytes.Create(0, 5, 0);
  FillChar(LFrame, SizeOf(LFrame), 0);
  LFrame.Kind := TQuicFrameKind.Ack;
  LFrame.AckRangeCount := 1;
  LView := TQuicAckFrameView.FromFrame(LData, LFrame, App, 0);
  LOutcome := FRecovery.Detector.OnAckReceived(10, LView);
  CheckEqualsUInt64(TQuicTransportErrorCodes.FrameEncodingError, LOutcome.Error, 'error');
  CheckEqualsUInt64(UInt64(TSupportQuicRecovery.PacketSize),
    UInt64(FRecovery.Detector.BytesInFlight), 'nothing resolved');
end;

procedure TTestQuicLossDetection.TestHugeRangeCostsOnlyThePacketsKept;
var
  LI: Int32;
begin
  SendMany(Init, 20000, 0);
  FRecovery.Ack(Init, 100, 0, 19999);
  CheckEquals(20000, FRecovery.Detector.AckedCount, 'all');
  CheckEqualsUInt64(0, UInt64(FRecovery.Detector.BytesInFlight), 'none left');
  // the same frame again finds nothing, however often it comes
  for LI := 1 to 2000 do
    FRecovery.Ack(Init, 100, 0, 19999);
  CheckEquals(0, FRecovery.Detector.AckedCount, 'nothing');
end;

procedure TTestQuicLossDetection.TestManyRangesAreHandled;
var
  LValues: TArray<UInt64>;
  LI: Int32;
const
  Ranges = 5000;
begin
  SendMany(Init, 2 * Ranges, 0);
  // every odd number, highest first
  LValues := nil;
  SetLength(LValues, 2 * Ranges);
  for LI := 0 to Ranges - 1 do
  begin
    LValues[2 * LI] := UInt64(2 * (Ranges - 1 - LI) + 1);
    LValues[2 * LI + 1] := LValues[2 * LI];
  end;
  FRecovery.Ack(Init, 100, LValues, 0);
  CheckEquals(Ranges, FRecovery.Detector.AckedCount, 'the odd ones');
  CheckEqualsUInt64(1, FRecovery.Detector.Acked(0).Number, 'ascending');
  // the even ones three below the largest are lost
  CheckEquals(Ranges - 1, FRecovery.Detector.RemovedCount, 'lost');
  CheckEqualsUInt64(UInt64(TSupportQuicRecovery.PacketSize),
    UInt64(FRecovery.Detector.BytesInFlight), 'one even left');
end;

procedure TTestQuicLossDetection.TestDiscardingASpaceRemovesItsFlight;
var
  LBytes: Int64;
  LDeadline: TQuicInstant;
begin
  SendMany(Init, 3, 0);
  SendMany(App, 2, 0);
  FRecovery.TryArm(0, LDeadline);
  FRecovery.Detector.OnTimeout(LDeadline);
  CheckEquals(1, FRecovery.Detector.PtoCount, 'backed off');
  LBytes := FRecovery.Detector.DiscardSpace(Init);
  CheckEqualsUInt64(UInt64(3 * TSupportQuicRecovery.PacketSize), UInt64(LBytes), 'bytes');
  CheckEquals(3, FRecovery.Detector.RemovedCount, 'discarded packets are readable');
  CheckEqualsUInt64(UInt64(2 * TSupportQuicRecovery.PacketSize),
    UInt64(FRecovery.Detector.BytesInFlight), 'the other space');
  CheckEquals(0, FRecovery.Detector.PtoCount, 'backoff reset');
  CheckFalse(FRecovery.Detector.TryGetTimer(LDeadline), 'disarmed until set again');
  CheckEqualsUInt64(3, FRecovery.Detector.NextPacketNumber[Init], 'numbering goes on');
end;

procedure TTestQuicLossDetection.TestDiscardingASpaceForgetsItsLossTime;
var
  LDeadline: TQuicInstant;
begin
  FRecovery.Send(Init, 0);
  FRecovery.Send(Init, 10000);
  FRecovery.Ack(Init, 110000, 1, 1);
  CheckLossTime(110000, 112500, 'loss time');
  FRecovery.Detector.DiscardSpace(Init);
  CheckFalse(FRecovery.TryArm(110000, LDeadline), 'gone with the space');
  CheckEqualsUInt64(1, FRecovery.Detector.LargestAcked[Init], 'the largest is kept');
end;

procedure TTestQuicLossDetection.TestOutOfRangeResolvedIndexRaises;
var
  LRaised: Boolean;
begin
  FRecovery.Send(App, 0);
  FRecovery.Ack(App, 100, 0, 0);
  LRaised := False;
  try
    FRecovery.Detector.Acked(1);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'acknowledged');
  LRaised := False;
  try
    FRecovery.Detector.Removed(0);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'removed');
end;

procedure TTestQuicLossDetection.TestNilRandomIsRefused;
var
  LDetector: TLossDetector;
  LRaised: Boolean;
begin
  LRaised := False;
  try
    LDetector := TLossDetector.Create(TQuicSide.Client, 333000, nil);
    LDetector.Free;
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'refused');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicLossDetection);
{$ELSE}
  RegisterTest(TTestQuicLossDetection.Suite);
{$ENDIF FPC}

end.
