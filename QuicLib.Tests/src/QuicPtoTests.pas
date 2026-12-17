{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicPtoTests;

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
  SupportQuicRecovery,
  QuicLibTestBase;

type
  /// <summary>The probe timeout and the loss detection timer (RFC 9002 6.2, A.8, A.9). With
  /// the default initial RTT the probe timeout before a sample is 999000
  /// microseconds.</summary>
  TTestQuicPto = class(TQuicLibTestCaseBase)
  strict private
  const
    Init = TQuicPacketSpace.Initial;
    Hs = TQuicPacketSpace.Handshake;
    App = TQuicPacketSpace.ApplicationData;
    FirstPto = TQuicInstant(999000);
  var
    FRecovery: TSupportQuicRecovery;
    procedure UseClient;
    procedure CheckDeadline(ANow: TQuicInstant; AExpected: UInt64; const AName: string);
    procedure CheckNoTimer(ANow: TQuicInstant; const AName: string);
    function Expire(ANow: TQuicInstant): TLossOutcome;
    procedure SampleRtt(ASpace: TQuicPacketSpace);
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestFirstProbeTimeout;
    procedure TestExpiryAsksForTwoProbesAndBacksOff;
    procedure TestBackoffDoublesAgain;
    procedure TestMaxAckDelayCountsInApplicationDataOnly;
    procedure TestMaxAckDelayIsBackedOffToo;
    procedure TestNoApplicationTimeoutBeforeConfirmation;
    procedure TestEarlierOfInitialAndHandshake;
    procedure TestNoTimerWithNothingInFlight;
    procedure TestClientProbesWithNothingInFlight;
    procedure TestClientProbesInHandshakeOnceItHasKeys;
    procedure TestHandshakeAcknowledgmentEndsClientProbing;
    procedure TestConfirmationEndsClientProbing;
    procedure TestClientWithOnlyEarlyDataStillProbes;
    procedure TestAmplificationLimitStopsTheServerTimer;
    procedure TestUnblockedServerTimerIsAlreadyDue;
    procedure TestAmplificationLimitKeepsTheLossTimer;
    procedure TestAcknowledgmentResetsTheBackoff;
    procedure TestClientKeepsBackoffOnInitialAcknowledgment;
    procedure TestLossTimeComesBeforeProbeTimeout;
    procedure TestInstantsAndBackoffSaturate;
  end;

implementation

{ TTestQuicPto }

procedure TTestQuicPto.SetUp;
begin
  inherited SetUp;
  FRecovery := TSupportQuicRecovery.Create(TQuicSide.Server, 333000);
end;

procedure TTestQuicPto.TearDown;
begin
  FreeAndNil(FRecovery);
  inherited TearDown;
end;

procedure TTestQuicPto.UseClient;
begin
  FreeAndNil(FRecovery);
  FRecovery := TSupportQuicRecovery.Create(TQuicSide.Client, 333000);
end;

procedure TTestQuicPto.CheckDeadline(ANow: TQuicInstant; AExpected: UInt64;
  const AName: string);
var
  LDeadline: TQuicInstant;
begin
  CheckTrue(FRecovery.TryArm(ANow, LDeadline), AName + ': armed');
  CheckEqualsUInt64(AExpected, LDeadline, AName + ': deadline');
end;

procedure TTestQuicPto.CheckNoTimer(ANow: TQuicInstant; const AName: string);
var
  LDeadline: TQuicInstant;
begin
  CheckFalse(FRecovery.TryArm(ANow, LDeadline), AName);
end;

function TTestQuicPto.Expire(ANow: TQuicInstant): TLossOutcome;
var
  LDeadline: TQuicInstant;
begin
  CheckTrue(FRecovery.TryArm(ANow, LDeadline), 'a timer to expire');
  Result := FRecovery.Detector.OnTimeout(LDeadline);
end;

procedure TTestQuicPto.SampleRtt(ASpace: TQuicPacketSpace);
var
  LNumber: UInt64;
begin
  // one sample of 100000: smoothed 100000, variation 50000, so 300000 before backoff
  LNumber := FRecovery.Send(ASpace, 0);
  FRecovery.Ack(ASpace, 100000, LNumber, LNumber);
end;

procedure TTestQuicPto.TestFirstProbeTimeout;
begin
  FRecovery.Send(Init, 5000);
  CheckDeadline(5000, 5000 + FirstPto, 'RFC 9002 6.2.2');
end;

procedure TTestQuicPto.TestExpiryAsksForTwoProbesAndBacksOff;
var
  LOutcome: TLossOutcome;
begin
  FRecovery.Send(Init, 0);
  LOutcome := Expire(0);
  CheckEquals(2, LOutcome.ProbeCount, 'probes');
  CheckTrue(LOutcome.ProbeSpace = Init, 'space');
  CheckEquals(0, FRecovery.Detector.RemovedCount, 'a timeout loses nothing');
  CheckEquals(1, FRecovery.Detector.PtoCount, 'backoff');
  CheckDeadline(FirstPto, 2 * FirstPto, 'doubled');
end;

procedure TTestQuicPto.TestBackoffDoublesAgain;
begin
  FRecovery.Send(Init, 0);
  Expire(0);
  Expire(FirstPto);
  CheckDeadline(2 * FirstPto, 4 * FirstPto, 'doubled twice');
end;

procedure TTestQuicPto.TestMaxAckDelayCountsInApplicationDataOnly;
begin
  FRecovery.Detector.ConfirmHandshake;
  SampleRtt(App);
  FRecovery.Send(App, 200000);
  CheckDeadline(200000, 200000 + 300000 + 25000, 'application data');
  FreeAndNil(FRecovery);
  FRecovery := TSupportQuicRecovery.Create(TQuicSide.Server, 333000);
  SampleRtt(Hs);
  FRecovery.Send(Hs, 200000);
  CheckDeadline(200000, 200000 + 300000, 'handshake');
end;

procedure TTestQuicPto.TestMaxAckDelayIsBackedOffToo;
begin
  FRecovery.Detector.ConfirmHandshake;
  SampleRtt(App);
  FRecovery.Send(App, 200000);
  Expire(200000);
  CheckDeadline(600000, 200000 + 2 * (300000 + 25000), 'both doubled');
end;

procedure TTestQuicPto.TestNoApplicationTimeoutBeforeConfirmation;
begin
  FRecovery.Send(App, 0);
  CheckNoTimer(0, 'not before confirmation');
  FRecovery.Detector.ConfirmHandshake;
  CheckDeadline(0, FirstPto + 25000, 'after');
end;

procedure TTestQuicPto.TestEarlierOfInitialAndHandshake;
var
  LOutcome: TLossOutcome;
begin
  FRecovery.Send(Init, 50000);
  FRecovery.Send(Hs, 10000);
  CheckDeadline(50000, 10000 + FirstPto, 'handshake first');
  LOutcome := Expire(50000);
  CheckTrue(LOutcome.ProbeSpace = Hs, 'space');
end;

procedure TTestQuicPto.TestNoTimerWithNothingInFlight;
begin
  CheckNoTimer(0, 'server');
  FRecovery.Send(Init, 0, False, False);
  CheckNoTimer(0, 'an ACK-only packet');
  FRecovery.Send(Init, 0, False, True);
  CheckNoTimer(0, 'padding is not ack-eliciting');
end;

procedure TTestQuicPto.TestClientProbesWithNothingInFlight;
var
  LOutcome: TLossOutcome;
begin
  UseClient;
  FRecovery.Send(Init, 0);
  FRecovery.Ack(Init, 100000, 0, 0);
  // smoothed 100000, variation 50000; the probe counts from now (RFC 9002 6.2.2.1)
  CheckDeadline(150000, 150000 + 300000, 'anti-deadlock');
  LOutcome := Expire(150000);
  CheckEquals(1, LOutcome.ProbeCount, 'one probe');
  CheckTrue(LOutcome.ProbeSpace = Init, 'Initial without Handshake keys');
  CheckEquals(1, FRecovery.Detector.PtoCount, 'backoff');
  CheckDeadline(450000, 450000 + 600000, 'doubled');
end;

procedure TTestQuicPto.TestClientProbesInHandshakeOnceItHasKeys;
var
  LOutcome: TLossOutcome;
begin
  UseClient;
  FRecovery.Detector.HasHandshakeKeys := True;
  LOutcome := Expire(0);
  CheckTrue(LOutcome.ProbeSpace = Hs, 'space');
  CheckEquals(1, LOutcome.ProbeCount, 'one probe');
end;

procedure TTestQuicPto.TestHandshakeAcknowledgmentEndsClientProbing;
begin
  UseClient;
  FRecovery.Send(Hs, 0);
  FRecovery.Ack(Hs, 100000, 0, 0);
  CheckNoTimer(100000, 'validated');
end;

procedure TTestQuicPto.TestConfirmationEndsClientProbing;
var
  LDeadline: TQuicInstant;
begin
  UseClient;
  CheckTrue(FRecovery.TryArm(0, LDeadline), 'probing');
  FRecovery.Detector.ConfirmHandshake;
  CheckNoTimer(0, 'confirmed');
end;

procedure TTestQuicPto.TestClientWithOnlyEarlyDataStillProbes;
var
  LOutcome: TLossOutcome;
begin
  UseClient;
  FRecovery.Send(App, 1000);
  CheckDeadline(2000, 2000 + FirstPto, 'the server may still be blocked');
  LOutcome := Expire(2000);
  CheckEquals(1, LOutcome.ProbeCount, 'one probe');
  CheckTrue(LOutcome.ProbeSpace = Init, 'space');
end;

procedure TTestQuicPto.TestAmplificationLimitStopsTheServerTimer;
begin
  FRecovery.Send(Init, 0);
  FRecovery.Detector.AmplificationBlocked := True;
  CheckNoTimer(0, 'nothing could be sent');
end;

procedure TTestQuicPto.TestUnblockedServerTimerIsAlreadyDue;
var
  LDeadline: TQuicInstant;
  LOutcome: TLossOutcome;
begin
  FRecovery.Send(Init, 0);
  FRecovery.Detector.AmplificationBlocked := True;
  CheckNoTimer(0, 'blocked');
  // a datagram arrives long after the probe timeout passed (RFC 9002 A.6)
  FRecovery.Detector.AmplificationBlocked := False;
  CheckTrue(FRecovery.TryArm(5000000, LDeadline), 'armed');
  CheckEqualsUInt64(FirstPto, LDeadline, 'in the past');
  LOutcome := FRecovery.Detector.OnTimeout(5000000);
  CheckEquals(2, LOutcome.ProbeCount, 'fires at once');
end;

procedure TTestQuicPto.TestAmplificationLimitKeepsTheLossTimer;
begin
  FRecovery.Send(Init, 0);
  FRecovery.Send(Init, 10000);
  FRecovery.Ack(Init, 110000, 1, 1);
  FRecovery.Detector.AmplificationBlocked := True;
  CheckDeadline(110000, 112500, 'loss time');
end;

procedure TTestQuicPto.TestAcknowledgmentResetsTheBackoff;
begin
  FRecovery.Send(Init, 0);
  Expire(0);
  FRecovery.Send(Init, FirstPto);
  FRecovery.Ack(Init, FirstPto + 1000, 1, 1);
  CheckEquals(0, FRecovery.Detector.PtoCount, 'reset');
end;

procedure TTestQuicPto.TestClientKeepsBackoffOnInitialAcknowledgment;
begin
  UseClient;
  FRecovery.Send(Init, 0);
  Expire(0);
  FRecovery.Send(Init, FirstPto);
  FRecovery.Ack(Init, FirstPto + 1000, 1, 1);
  // not sure the server validated the address (RFC 9002 6.2.1)
  CheckEquals(1, FRecovery.Detector.PtoCount, 'kept');
  FRecovery.Send(Hs, FirstPto + 2000);
  FRecovery.Ack(Hs, FirstPto + 3000, 0, 0);
  CheckEquals(0, FRecovery.Detector.PtoCount, 'reset by a Handshake acknowledgment');
end;

procedure TTestQuicPto.TestLossTimeComesBeforeProbeTimeout;
begin
  FRecovery.Send(Init, 0);
  FRecovery.Send(Init, 10000);
  FRecovery.Send(Init, 20000);
  FRecovery.Ack(Init, 110000, 1, 1);
  // packet 2 is ack-eliciting and in flight, yet the loss time of 0 wins
  CheckDeadline(110000, 112500, 'loss time');
end;

procedure TTestQuicPto.TestInstantsAndBackoffSaturate;
var
  LDeadline, LLast: TQuicInstant;
  LI: Int32;
begin
  FRecovery.Send(Init, High(UInt64) - 10);
  CheckDeadline(High(UInt64) - 10, High(UInt64), 'no wrap');
  FreeAndNil(FRecovery);
  FRecovery := TSupportQuicRecovery.Create(TQuicSide.Server, High(UInt64));
  FRecovery.Send(Init, 1);
  CheckTrue(FRecovery.TryArm(1, LLast), 'armed');
  for LI := 0 to 99 do
  begin
    FRecovery.Detector.OnTimeout(High(UInt64));
    CheckTrue(FRecovery.TryArm(1, LDeadline), 'armed again');
    CheckTrue(LDeadline >= LLast, 'never earlier');
    LLast := LDeadline;
  end;
  CheckEquals(100, FRecovery.Detector.PtoCount, 'count');
  CheckEqualsUInt64(High(UInt64), LLast, 'saturated');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicPto);
{$ELSE}
  RegisterTest(TTestQuicPto.Suite);
{$ENDIF FPC}

end.
