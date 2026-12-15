{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicAckManagerTests;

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
  QlpQuicWriter,
  QlpQuicFrameWriter,
  QlpAckManager,
  QuicLibTestBase;

type
  /// <summary>When a space acknowledges and what it lists (RFC 9000 13.2), with a
  /// max_ack_delay of 25 ms.</summary>
  TTestQuicAckManager = class(TQuicLibTestCaseBase)
  strict private
  const
    Delay = TQuicDuration(25000);
  var
    FAcks: TAckManager;
    procedure UseSpace(ASpace: TQuicPacketSpace);
    procedure Take(ATime: TQuicInstant; ANumber: UInt64);
    procedure CheckRanges(const AValues: array of UInt64; const AName: string);
    procedure CheckDelayed(AExpected: UInt64; const AName: string);
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestHandshakeSpacesAcknowledgeAtOnce;
    procedure TestFirstApplicationPacketWaitsForTheDelay;
    procedure TestSecondAckElicitingPacketIsAcknowledgedAtOnce;
    procedure TestReorderedPacketIsAcknowledgedAtOnce;
    procedure TestGapIsAcknowledgedAtOnce;
    procedure TestNextPacketAfterAnAckWaits;
    procedure TestForgottenNumbersAreNotAGap;
    procedure TestPacketsThatAreNotAckElicitingNeverForceAnAck;
    procedure TestSendingClearsTheDebt;
    procedure TestAckDelayIsSinceTheLargestArrived;
    procedure TestRangesMergeHighestFirst;
    procedure TestRangesAreAcceptedByTheFrameWriter;
    procedure TestDuplicatesAreRecognised;
    procedure TestOnlySoManyRangesAreKept;
    procedure TestAcknowledgedAckForgetsItsNumbers;
    procedure TestAcknowledgedAckTrimsARange;
    procedure TestAcknowledgedAckKeepsNumbersNeverAcknowledged;
    procedure TestAcknowledgedAckWithNumberZeroOwed;
    procedure TestNothingIsDueWithoutRanges;
  end;

implementation

{ TTestQuicAckManager }

procedure TTestQuicAckManager.SetUp;
begin
  inherited SetUp;
  FAcks := TAckManager.Create(TQuicPacketSpace.ApplicationData, Delay);
end;

procedure TTestQuicAckManager.TearDown;
begin
  FreeAndNil(FAcks);
  inherited TearDown;
end;

procedure TTestQuicAckManager.UseSpace(ASpace: TQuicPacketSpace);
begin
  FreeAndNil(FAcks);
  FAcks := TAckManager.Create(ASpace, Delay);
end;

procedure TTestQuicAckManager.Take(ATime: TQuicInstant; ANumber: UInt64);
begin
  FAcks.OnPacketReceived(ATime, ANumber, True);
end;

procedure TTestQuicAckManager.CheckRanges(const AValues: array of UInt64;
  const AName: string);
var
  LI: Int32;
begin
  CheckEquals(System.Length(AValues) div 2, FAcks.RangeCount, AName + ': count');
  for LI := 0 to FAcks.RangeCount - 1 do
  begin
    CheckEqualsUInt64(AValues[2 * LI], FAcks.Ranges[LI].Smallest, AName + ': smallest');
    CheckEqualsUInt64(AValues[2 * LI + 1], FAcks.Ranges[LI].Largest, AName + ': largest');
  end;
end;

procedure TTestQuicAckManager.CheckDelayed(AExpected: UInt64; const AName: string);
var
  LDeadline: TQuicInstant;
begin
  CheckTrue(FAcks.TryGetAckDeadline(LDeadline), AName + ': a deadline');
  CheckEqualsUInt64(AExpected, LDeadline, AName);
  CheckFalse(FAcks.IsAckDue(AExpected - 1), AName + ': not before');
  CheckTrue(FAcks.IsAckDue(AExpected), AName + ': then');
end;

procedure TTestQuicAckManager.TestHandshakeSpacesAcknowledgeAtOnce;
var
  LSpace: TQuicPacketSpace;
  LDeadline: TQuicInstant;
begin
  for LSpace := TQuicPacketSpace.Initial to TQuicPacketSpace.Handshake do
  begin
    UseSpace(LSpace);
    Take(100, 0);
    CheckTrue(FAcks.IsAckDue(100), 'at once');
    CheckFalse(FAcks.TryGetAckDeadline(LDeadline), 'nothing waits on time');
  end;
end;

procedure TTestQuicAckManager.TestFirstApplicationPacketWaitsForTheDelay;
begin
  Take(100, 0);
  CheckEquals(1, FAcks.PendingCount, 'owed');
  CheckDelayed(100 + Delay, 'delayed');
end;

procedure TTestQuicAckManager.TestSecondAckElicitingPacketIsAcknowledgedAtOnce;
begin
  Take(100, 0);
  Take(200, 1);
  CheckTrue(FAcks.IsAckDue(200), 'RFC 9000 13.2.2');
end;

procedure TTestQuicAckManager.TestReorderedPacketIsAcknowledgedAtOnce;
begin
  Take(100, 5);
  FAcks.OnAckSent(0);
  Take(200, 3);
  CheckTrue(FAcks.IsAckDue(200), 'below an earlier one');
end;

procedure TTestQuicAckManager.TestGapIsAcknowledgedAtOnce;
begin
  Take(100, 0);
  FAcks.OnAckSent(0);
  Take(200, 2);
  CheckTrue(FAcks.IsAckDue(200), 'packet 1 is missing');
end;

procedure TTestQuicAckManager.TestNextPacketAfterAnAckWaits;
begin
  Take(100, 0);
  // not ack-eliciting, so no gap follows it
  FAcks.OnPacketReceived(110, 1, False);
  FAcks.OnAckSent(0);
  Take(200, 2);
  CheckDelayed(200 + Delay, 'delayed');
end;

procedure TTestQuicAckManager.TestForgottenNumbersAreNotAGap;
begin
  Take(100, 0);
  FAcks.OnPacketReceived(110, 1, False);
  FAcks.OnAckSent(0);
  FAcks.OnAckAcknowledged(1);
  Take(200, 2);
  CheckDelayed(200 + Delay, 'delayed');
end;

procedure TTestQuicAckManager.TestPacketsThatAreNotAckElicitingNeverForceAnAck;
var
  LDeadline: TQuicInstant;
  LI: Int32;
begin
  for LI := 0 to 9 do
    FAcks.OnPacketReceived(100, UInt64(2 * LI), False);
  CheckFalse(FAcks.IsAckDue(1000000000), 'never due');
  CheckFalse(FAcks.TryGetAckDeadline(LDeadline), 'no deadline');
  CheckEquals(0, FAcks.PendingCount, 'nothing owed');
  CheckEquals(10, FAcks.RangeCount, 'but listed');
end;

procedure TTestQuicAckManager.TestSendingClearsTheDebt;
var
  LDeadline: TQuicInstant;
begin
  Take(100, 0);
  Take(200, 1);
  FAcks.OnAckSent(0);
  CheckFalse(FAcks.IsAckDue(100000000), 'not due');
  CheckFalse(FAcks.TryGetAckDeadline(LDeadline), 'no deadline');
  CheckEquals(0, FAcks.PendingCount, 'nothing owed');
  CheckRanges([0, 1], 'still listed');
end;

procedure TTestQuicAckManager.TestAckDelayIsSinceTheLargestArrived;
begin
  Take(1000, 5);
  Take(4000, 3);
  CheckEqualsUInt64(8000, FAcks.AckDelay(9000), 'since packet 5');
  CheckEqualsUInt64(0, FAcks.AckDelay(500), 'never negative');
  CheckTrue(FAcks.HasLargest, 'known');
  CheckEqualsUInt64(5, FAcks.Largest, 'largest');
end;

procedure TTestQuicAckManager.TestRangesMergeHighestFirst;
begin
  Take(1, 5);
  Take(1, 1);
  Take(1, 3);
  CheckRanges([5, 5, 3, 3, 1, 1], 'apart');
  Take(1, 2);
  CheckRanges([5, 5, 1, 3], 'joined from below and above');
  Take(1, 4);
  CheckRanges([1, 5], 'one');
  Take(1, 6);
  Take(1, 0);
  CheckRanges([0, 6], 'extended at both ends');
end;

procedure TTestQuicAckManager.TestRangesAreAcceptedByTheFrameWriter;
var
  LData: TBytes;
  LWriter: TQuicWriter;
begin
  Take(1, 9);
  Take(1, 7);
  Take(1, 2);
  LData := nil;
  SetLength(LData, 100);
  LWriter := TQuicWriter.Create(LData, 0, 100);
  CheckTrue(TQuicFrameWriter.TryWriteAck(LWriter, FAcks.Ranges, FAcks.RangeCount, 0, False,
    0, 0, 0), 'written');
  // type, largest 9, delay 0, two pairs, first range, (0, 0), (3, 0)
  CheckEqualBytes('frame', DecodeHex('020900020000000300'), CopySpan(LData, 0,
    LWriter.Position));
end;

procedure TTestQuicAckManager.TestDuplicatesAreRecognised;
begin
  CheckFalse(FAcks.IsDuplicate(0), 'nothing yet');
  Take(1, 2);
  CheckTrue(FAcks.IsDuplicate(2), 'taken');
  CheckFalse(FAcks.IsDuplicate(1), 'below');
  CheckFalse(FAcks.IsDuplicate(3), 'above');
  Take(1000, 2);
  CheckEquals(1, FAcks.PendingCount, 'a duplicate is not counted');
end;

procedure TTestQuicAckManager.TestOnlySoManyRangesAreKept;
var
  LI: Int32;
begin
  for LI := 0 to TAckManager.MaxRanges do
    Take(1, UInt64(10 + 2 * LI));
  CheckEquals(TAckManager.MaxRanges, FAcks.RangeCount, 'capped');
  CheckEqualsUInt64(12, FAcks.Ranges[FAcks.RangeCount - 1].Smallest, 'the lowest dropped');
  CheckTrue(FAcks.IsDuplicate(10), 'the dropped number stays refused');
  CheckTrue(FAcks.IsDuplicate(5), 'and all below it');
  CheckFalse(FAcks.IsDuplicate(11), 'not the gap above');
  Take(1, 4);
  CheckEquals(TAckManager.MaxRanges, FAcks.RangeCount, 'ignored');
  CheckEqualsUInt64(12, FAcks.Ranges[FAcks.RangeCount - 1].Smallest, 'unchanged');
  CheckEqualsUInt64(UInt64(10 + 2 * TAckManager.MaxRanges), FAcks.Largest, 'largest');
end;

procedure TTestQuicAckManager.TestAcknowledgedAckForgetsItsNumbers;
var
  LNumber: Int32;
begin
  for LNumber := 0 to 3 do
    Take(1, UInt64(LNumber));
  FAcks.OnAckSent(0);
  Take(1, 6);
  FAcks.OnAckSent(0);
  FAcks.OnAckAcknowledged(3);
  CheckRanges([6, 6], 'forgotten');
  CheckTrue(FAcks.IsDuplicate(2), 'still refused');
  CheckTrue(FAcks.IsDuplicate(3), 'still refused');
  CheckFalse(FAcks.IsDuplicate(4), 'never received');
  CheckEqualsUInt64(6, FAcks.Largest, 'largest kept');
  FAcks.OnAckAcknowledged(6);
  CheckEquals(0, FAcks.RangeCount, 'all forgotten');
  CheckEqualsUInt64(6, FAcks.Largest, 'largest kept still');
end;

procedure TTestQuicAckManager.TestAcknowledgedAckTrimsARange;
var
  LNumber: Int32;
begin
  for LNumber := 0 to 9 do
    Take(1, UInt64(LNumber));
  FAcks.OnAckSent(0);
  FAcks.OnAckAcknowledged(4);
  CheckRanges([5, 9], 'trimmed');
end;

procedure TTestQuicAckManager.TestAcknowledgedAckKeepsNumbersNeverAcknowledged;
begin
  Take(1, 0);
  Take(1, 5);
  FAcks.OnAckSent(0);
  // a late packet arrives before the acknowledgment of that ACK
  Take(2, 3);
  FAcks.OnAckAcknowledged(5);
  CheckRanges([5, 5, 3, 3], 'from the late one up');
  CheckTrue(FAcks.IsAckDue(2), 'still owed');
end;

procedure TTestQuicAckManager.TestAcknowledgedAckWithNumberZeroOwed;
begin
  Take(1, 5);
  FAcks.OnAckSent(0);
  Take(2, 0);
  FAcks.OnAckAcknowledged(5);
  CheckRanges([5, 5, 0, 0], 'untouched');
end;

procedure TTestQuicAckManager.TestNothingIsDueWithoutRanges;
begin
  CheckFalse(FAcks.IsAckDue(High(UInt64)), 'nothing received');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicAckManager);
{$ELSE}
  RegisterTest(TTestQuicAckManager.Suite);
{$ENDIF FPC}

end.
