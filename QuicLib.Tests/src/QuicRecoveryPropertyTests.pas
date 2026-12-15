{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicRecoveryPropertyTests;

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
  QlpQuicCommonTypes,
  QlpQuicTransportErrorCodes,
  QlpQuicFrame,
  QlpRecoveryTypes,
  QlpSentPackets,
  QlpLossDetector,
  QlpICongestionController,
  QlpNewRenoController,
  SupportQuicRecovery,
  QuicLibTestBase;

type
  /// <summary>What the test remembers of one packet it sent.</summary>
  TModelPacket = record
    Sent, Outstanding, InFlight, AckEliciting: Boolean;
    Size: Int32;
    TimeSent: TQuicInstant;
  end;

  /// <summary>
  /// Random sends, acknowledgments, timeouts and key discards against a plain model. The bytes
  /// in flight must always equal the model's, a packet is resolved once at most, the timer is
  /// armed exactly when the model says, and nothing outlives the time threshold of a loss
  /// detection. The seeds are fixed and named in every failure.
  /// </summary>
  TTestQuicRecoveryProperties = class(TQuicLibTestCaseBase)
  strict private
  const
    BaseSeed = UInt64($2545F4914F6CDD1D);
    Runs = 8;
    Steps = 4000;
    MaxModelNumbers = Steps + 64;
    AckSpan = 80;
  var
    FRecovery: TSupportQuicRecovery;
    FController: ICongestionController;
    FModel: array[TQuicPacketSpace] of TArray<TModelPacket>;
    FClosed: array[TQuicPacketSpace] of Boolean;
    // a space where the last loss detection left a packet under the largest acknowledged
    FLossPending: array[TQuicPacketSpace] of Boolean;
    FSide: TQuicSide;
    FConfirmed, FHandshakeAcked, FBlocked: Boolean;
    FState, FSeed: UInt64;
    FStep: Int32;
    FNow: TQuicInstant;
    // what a seed reached: a run that exercises nothing fails
    FAcked, FLostByAck, FLostByTimer, FProbes, FDiscarded, FArmed, FDisarmed: Int32;
    // a timer found rightly disarmed is rare for one seed, so it is required over all
    FDisarmedInAll: Int32;
    function Roll(ABound: Int32): Int32;
    function Where: string;
    function ModelBytes: Int64;
    function HasAckEliciting(ASpace: TQuicPacketSpace): Boolean;
    function TimerExpected: Boolean;
    procedure Send;
    procedure Acknowledge;
    procedure Expire;
    procedure Discard;
    procedure ResolveAcked(ASpace: TQuicPacketSpace);
    procedure ResolveRemoved(ASpace: TQuicPacketSpace);
    procedure ReportLosses(APersistent: Boolean);
    procedure CheckLossDetection(ASpace: TQuicPacketSpace);
    procedure CheckInvariants;
    procedure RunSeed(ASide: TQuicSide; ASeed: UInt64);
  published
    procedure TestServerKeepsBytesInFlightConsistent;
    procedure TestClientKeepsBytesInFlightConsistent;
  end;

implementation

{ TTestQuicRecoveryProperties }

function TTestQuicRecoveryProperties.Roll(ABound: Int32): Int32;
begin
  // xorshift
  FState := FState xor (FState shl 13);
  FState := FState xor (FState shr 7);
  FState := FState xor (FState shl 17);
  Result := Int32(FState mod UInt64(ABound));
end;

function TTestQuicRecoveryProperties.Where: string;
begin
  Result := Format(' (seed $%s, step %d)', [IntToHex(Int64(FSeed), 16), FStep]);
end;

function TTestQuicRecoveryProperties.ModelBytes: Int64;
var
  LSpace: TQuicPacketSpace;
  LI: Int32;
begin
  Result := 0;
  for LSpace := Low(TQuicPacketSpace) to High(TQuicPacketSpace) do
    for LI := 0 to System.Length(FModel[LSpace]) - 1 do
      if FModel[LSpace][LI].Outstanding and FModel[LSpace][LI].InFlight then
        Inc(Result, FModel[LSpace][LI].Size);
end;

procedure TTestQuicRecoveryProperties.Send;
var
  LSpace: TQuicPacketSpace;
  LPacket: TSentPacket;
  LKind: Int32;
begin
  LSpace := TQuicPacketSpace(Roll(3));
  if FClosed[LSpace] then
    Exit;
  FillChar(LPacket, SizeOf(LPacket), 0);
  LPacket.Number := FRecovery.Detector.NextPacketNumber[LSpace];
  LPacket.TimeSent := FNow;
  LPacket.Size := 40 + Roll(1460);
  LKind := Roll(100);
  LPacket.InFlight := LKind < 85;
  LPacket.AckEliciting := LKind < 70;
  LPacket.FramesHandle := LPacket.Number;
  FRecovery.Detector.OnPacketSent(LSpace, LPacket);
  FModel[LSpace][Int32(LPacket.Number)].Sent := True;
  FModel[LSpace][Int32(LPacket.Number)].Outstanding := True;
  FModel[LSpace][Int32(LPacket.Number)].InFlight := LPacket.InFlight;
  FModel[LSpace][Int32(LPacket.Number)].AckEliciting := LPacket.AckEliciting;
  FModel[LSpace][Int32(LPacket.Number)].Size := LPacket.Size;
  FModel[LSpace][Int32(LPacket.Number)].TimeSent := FNow;
end;

function TTestQuicRecoveryProperties.HasAckEliciting(ASpace: TQuicPacketSpace): Boolean;
var
  LI: Int32;
begin
  for LI := 0 to System.Length(FModel[ASpace]) - 1 do
    if FModel[ASpace][LI].Outstanding and FModel[ASpace][LI].AckEliciting then
      Exit(True);
  Result := False;
end;

function TTestQuicRecoveryProperties.TimerExpected: Boolean;
begin
  // a loss time first, then a probe timeout unless a server is blocked (RFC 9002 A.8)
  if FLossPending[TQuicPacketSpace.Initial] or FLossPending[TQuicPacketSpace.Handshake] or
    FLossPending[TQuicPacketSpace.ApplicationData] then
    Exit(True);
  if (FSide = TQuicSide.Server) and FBlocked then
    Exit(False);
  // an unvalidated client probes whatever is in flight (RFC 9002 6.2.2.1)
  Result := ((FSide = TQuicSide.Client) and not (FConfirmed or FHandshakeAcked)) or
    HasAckEliciting(TQuicPacketSpace.Initial) or HasAckEliciting(TQuicPacketSpace.Handshake) or
    (FConfirmed and HasAckEliciting(TQuicPacketSpace.ApplicationData));
end;

procedure TTestQuicRecoveryProperties.CheckLossDetection(ASpace: TQuicPacketSpace);
var
  LDelay: TQuicDuration;
  LNumber: Int32;
begin
  FLossPending[ASpace] := False;
  LDelay := FRecovery.Detector.Rtt.Smoothed;
  if FRecovery.Detector.Rtt.Latest > LDelay then
    LDelay := FRecovery.Detector.Rtt.Latest;
  LDelay := LDelay * 9 div 8;
  if LDelay < 1000 then
    LDelay := 1000;
  for LNumber := 0 to Int32(FRecovery.Detector.LargestAcked[ASpace]) do
  begin
    if not FModel[ASpace][LNumber].Outstanding then
      Continue;
    FLossPending[ASpace] := True;
    CheckTrue((not FModel[ASpace][LNumber].InFlight) or
      (FModel[ASpace][LNumber].TimeSent + LDelay > FNow), 'past the time threshold' + Where);
    CheckTrue((not FModel[ASpace][LNumber].InFlight) or
      (Int32(FRecovery.Detector.LargestAcked[ASpace]) - LNumber <
      TLossDetector.PacketThreshold), 'past the packet threshold' + Where);
  end;
end;

procedure TTestQuicRecoveryProperties.ResolveAcked(ASpace: TQuicPacketSpace);
var
  LI, LNumber: Int32;
  LPacket: TSentPacket;
begin
  for LI := 0 to FRecovery.Detector.AckedCount - 1 do
  begin
    LPacket := FRecovery.Detector.Acked(LI);
    LNumber := Int32(LPacket.Number);
    CheckTrue(FModel[ASpace][LNumber].Outstanding, 'acknowledged once' + Where);
    CheckEquals(FModel[ASpace][LNumber].Size, LPacket.Size, 'record' + Where);
    FModel[ASpace][LNumber].Outstanding := False;
  end;
end;

procedure TTestQuicRecoveryProperties.ResolveRemoved(ASpace: TQuicPacketSpace);
var
  LI, LNumber: Int32;
  LPacket: TSentPacket;
begin
  for LI := 0 to FRecovery.Detector.RemovedCount - 1 do
  begin
    LPacket := FRecovery.Detector.Removed(LI);
    LNumber := Int32(LPacket.Number);
    CheckTrue(FModel[ASpace][LNumber].Outstanding, 'removed once' + Where);
    CheckEquals(FModel[ASpace][LNumber].Size, LPacket.Size, 'record' + Where);
    FModel[ASpace][LNumber].Outstanding := False;
  end;
end;

procedure TTestQuicRecoveryProperties.ReportLosses(APersistent: Boolean);
begin
  if FRecovery.Detector.LostBytes > 0 then
    FController.OnCongestionEvent(FNow, FRecovery.Detector.LostSentAt, APersistent, False,
      FRecovery.Detector.LostBytes);
end;

procedure TTestQuicRecoveryProperties.Acknowledge;
var
  LSpace: TQuicPacketSpace;
  LValues: TArray<UInt64>;
  LView: TQuicAckFrameView;
  LOutcome: TAckOutcome;
  LNoRate: TQuicRateSample;
  LCount, LHigh, LNumber, LChance, LI: Int32;
  LChosen: Boolean;
begin
  LNoRate := Default(TQuicRateSample);
  LSpace := TQuicPacketSpace(Roll(3));
  LHigh := Int32(FRecovery.Detector.NextPacketNumber[LSpace]) - 1;
  if FClosed[LSpace] or (LHigh < 0) then
    Exit;
  // mostly near the newest, sometimes older
  if Roll(4) = 0 then
    LHigh := Roll(LHigh + 1)
  else if LHigh > 5 then
    Dec(LHigh, Roll(5));
  LChance := 30 + Roll(71);
  LValues := nil;
  SetLength(LValues, 2 * AckSpan);
  LCount := 0;
  LChosen := False;
  for LNumber := LHigh downto LHigh - AckSpan + 1 do
  begin
    if LNumber < 0 then
      Break;
    if FModel[LSpace][LNumber].Sent and (Roll(100) < LChance) then
    begin
      if LChosen then
        LValues[2 * LCount - 2] := UInt64(LNumber)
      else
      begin
        LValues[2 * LCount] := UInt64(LNumber);
        LValues[2 * LCount + 1] := UInt64(LNumber);
        Inc(LCount);
      end;
      LChosen := True;
    end
    else
      LChosen := False;
  end;
  if LCount = 0 then
    Exit;
  SetLength(LValues, 2 * LCount);
  LView := TSupportQuicRecovery.AckView(LSpace, LValues, UInt64(Roll(30000)));
  LOutcome := FRecovery.Detector.OnAckReceived(FNow, LView);
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, LOutcome.Error, 'no error' + Where);
  FHandshakeAcked := FHandshakeAcked or (LSpace = TQuicPacketSpace.Handshake);
  ResolveAcked(LSpace);
  ResolveRemoved(LSpace);
  Inc(FAcked, FRecovery.Detector.AckedCount);
  Inc(FLostByAck, FRecovery.Detector.RemovedCount);
  // every packet in flight the frame named is resolved
  for LI := 0 to LCount - 1 do
    for LNumber := Int32(LValues[2 * LI]) to Int32(LValues[2 * LI + 1]) do
      CheckFalse(FModel[LSpace][LNumber].Outstanding and FModel[LSpace][LNumber].InFlight,
        'named and still in flight' + Where);
  // detection runs when something is newly acknowledged (RFC 9002 A.7)
  if FRecovery.Detector.AckedCount > 0 then
    CheckLossDetection(LSpace);
  ReportLosses(LOutcome.PersistentCongestion);
  FController.OnPacketsAcked(FNow, LOutcome.Ack, FRecovery.Detector.Rtt.Snapshot,
    LNoRate);
end;

procedure TTestQuicRecoveryProperties.Expire;
var
  LDeadline: TQuicInstant;
  LOutcome: TLossOutcome;
  LArmed: Boolean;
begin
  FRecovery.Detector.SetTimer(FNow);
  LArmed := FRecovery.Detector.TryGetTimer(LDeadline);
  CheckEquals(TimerExpected, LArmed, 'timer armed' + Where);
  if not LArmed then
  begin
    Inc(FDisarmed);
    Exit;
  end;
  Inc(FArmed);
  if LDeadline > FNow then
  begin
    if Roll(2) = 0 then
      Exit;
    FNow := LDeadline;
  end;
  LOutcome := FRecovery.Detector.OnTimeout(FNow);
  CheckTrue((FRecovery.Detector.RemovedCount = 0) or (LOutcome.ProbeCount = 0),
    'losses or probes' + Where);
  ResolveRemoved(LOutcome.ProbeSpace);
  if LOutcome.ProbeCount = 0 then
    CheckLossDetection(LOutcome.ProbeSpace);
  ReportLosses(False);
  Inc(FLostByTimer, FRecovery.Detector.RemovedCount);
  Inc(FProbes, LOutcome.ProbeCount);
end;

procedure TTestQuicRecoveryProperties.Discard;
var
  LSpace: TQuicPacketSpace;
begin
  LSpace := TQuicPacketSpace(Roll(2));
  if FClosed[LSpace] then
    Exit;
  FClosed[LSpace] := True;
  FRecovery.Detector.DiscardSpace(LSpace);
  ResolveRemoved(LSpace);
  FLossPending[LSpace] := False;
  Inc(FDiscarded);
end;

procedure TTestQuicRecoveryProperties.CheckInvariants;
var
  LBytes: Int64;
begin
  LBytes := FRecovery.Detector.BytesInFlight;
  CheckTrue(LBytes >= 0, 'negative bytes in flight' + Where);
  CheckEqualsUInt64(UInt64(ModelBytes), UInt64(LBytes), 'bytes in flight' + Where);
  CheckTrue(FController.CongestionWindow >= 2400, 'below the minimum window' + Where);
end;

procedure TTestQuicRecoveryProperties.RunSeed(ASide: TQuicSide; ASeed: UInt64);
var
  LSpace: TQuicPacketSpace;
  LAction, LStep: Int32;
begin
  FSeed := ASeed;
  FState := ASeed;
  FNow := 1000000;
  FAcked := 0;
  FLostByAck := 0;
  FLostByTimer := 0;
  FProbes := 0;
  FDiscarded := 0;
  FArmed := 0;
  FDisarmed := 0;
  FSide := ASide;
  FConfirmed := False;
  FHandshakeAcked := False;
  FBlocked := False;
  FreeAndNil(FRecovery);
  FRecovery := TSupportQuicRecovery.Create(ASide, 333000);
  FController := TNewRenoController.Create(1200) as ICongestionController;
  for LSpace := Low(TQuicPacketSpace) to High(TQuicPacketSpace) do
  begin
    FModel[LSpace] := nil;
    SetLength(FModel[LSpace], MaxModelNumbers);
    FClosed[LSpace] := False;
    FLossPending[LSpace] := False;
  end;
  for LStep := 1 to Steps do
  begin
    FStep := LStep;
    LAction := Roll(1000);
    if LAction < 450 then
      Send
    else if LAction < 700 then
      Acknowledge
    else if LAction < 850 then
      FNow := FNow + UInt64(Roll(50000))
    else if LAction < 990 then
      Expire
    else if LAction < 995 then
    begin
      FRecovery.Detector.ConfirmHandshake;
      FConfirmed := True;
    end
    else if LAction < 996 then
      Discard
    else
    begin
      FBlocked := Roll(2) = 0;
      FRecovery.Detector.AmplificationBlocked := FBlocked;
    end;
    // the model walk is the costly part
    if (FStep mod 7 = 0) or (LAction >= 450) and (LAction < 700) then
      CheckInvariants;
  end;
  for LSpace := Low(TQuicPacketSpace) to High(TQuicPacketSpace) do
  begin
    FRecovery.Detector.DiscardSpace(LSpace);
    ResolveRemoved(LSpace);
  end;
  CheckInvariants;
  CheckEqualsUInt64(0, UInt64(FRecovery.Detector.BytesInFlight), 'all discarded' + Where);
  CheckTrue((FAcked > 100) and (FLostByAck > 100) and (FLostByTimer > 0) and (FProbes > 0) and
    (FDiscarded > 0) and (FArmed > 0), Format('too little reached: %d %d %d %d %d %d %d%s',
    [FAcked, FLostByAck, FLostByTimer, FProbes, FDiscarded, FArmed, FDisarmed, Where]));
  Inc(FDisarmedInAll, FDisarmed);
  FreeAndNil(FRecovery);
  FController := nil;
end;

procedure TTestQuicRecoveryProperties.TestServerKeepsBytesInFlightConsistent;
var
  LRun: Int32;
begin
  FDisarmedInAll := 0;
  for LRun := 1 to Runs do
    RunSeed(TQuicSide.Server, BaseSeed + UInt64(LRun));
  CheckTrue(FDisarmedInAll > 0, 'no timer was ever found disarmed');
end;

procedure TTestQuicRecoveryProperties.TestClientKeepsBytesInFlightConsistent;
var
  LRun: Int32;
begin
  FDisarmedInAll := 0;
  for LRun := 1 to Runs do
    RunSeed(TQuicSide.Client, BaseSeed + UInt64(100 + LRun));
  CheckTrue(FDisarmedInAll > 0, 'no timer was ever found disarmed');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicRecoveryProperties);
{$ELSE}
  RegisterTest(TTestQuicRecoveryProperties.Suite);
{$ENDIF FPC}

end.
