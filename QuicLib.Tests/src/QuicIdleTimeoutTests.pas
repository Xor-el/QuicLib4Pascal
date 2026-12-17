{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicIdleTimeoutTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}
{$SCOPEDENUMS ON}

uses
  SysUtils,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicCommonTypes,
  QlpQuicTraceTypes,
  QlpQuicConnectionTypes,
  SupportQuicPair,
  SupportQuicTls,
  QuicLibTestBase;

type
  /// <summary>The idle timeout and keep-alive (RFC 9000 10.1).</summary>
  TTestQuicIdleTimeout = class(TQuicLibTestCaseBase)
  strict private
  var
    FPair: TSupportQuicPair;
    procedure NewPair(AClientMs, AServerMs, AKeepAliveMs: UInt64);
    // the time from the last packet to the side's silent close, with the link cut
    function SilenceUntilDrained(ASide: TQuicSide): TQuicDuration;
    procedure CheckSilenceLasted(ADuration: TQuicDuration; AMs: UInt64);
  protected
    procedure TearDown; override;
  published
    procedure TestTheSmallerTimeoutApplies;
    procedure TestAZeroTimeoutMeansTheOther;
    procedure TestNoTimeoutWhenBothAreZero;
    procedure TestAtLeastThreeProbeTimeouts;
    procedure TestAClosedByTimeoutIsSilent;
    procedure TestTrafficRestartsTheTimer;
    procedure TestKeepAliveOutlastsTheTimeout;
    procedure TestRepeatedSendsToADeadPeerDoNotHoldTheConnection;
    procedure TestKeepAliveDoesNotHoldADeadPeersConnection;
    procedure TestRealIdleTimeout;
    procedure TestTheFloorIsExactlyThreeProbeTimeouts;
    procedure TestTheProbeTimeoutFollowsTheInitialRtt;
    procedure TestAnIdleTimeoutWritesOneConnectionClosed;
  end;

implementation

{ TTestQuicIdleTimeout }

procedure TTestQuicIdleTimeout.TearDown;
begin
  FreeAndNil(FPair);
  inherited TearDown;
end;

procedure TTestQuicIdleTimeout.NewPair(AClientMs, AServerMs, AKeepAliveMs: UInt64);
var
  LSetup: TSupportQuicSetup;
begin
  FreeAndNil(FPair);
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LSetup.ClientTransport.WithMaxIdleTimeoutMs(AClientMs).WithKeepAliveIntervalMs(AKeepAliveMs);
    LSetup.ServerTransport.WithMaxIdleTimeoutMs(AServerMs);
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  FPair.RunFor(1000000);
end;

function TTestQuicIdleTimeout.SilenceUntilDrained(ASide: TQuicSide): TQuicDuration;
var
  LDeadline, LStart: TQuicInstant;
begin
  FPair.Link.Block(TQuicSide.Client, True);
  FPair.Link.Block(TQuicSide.Server, True);
  LStart := FPair.Clock.Now;
  FPair.RunFor(200000000);
  CheckTrue(FPair.Connection(ASide).State = TQuicConnectionState.Drained, 'drained');
  CheckEquals(Ord(TQuicConnectionErrorKind.IdleTimeout),
    Ord(FPair.Connection(ASide).Error.Kind), 'idle');
  CheckFalse(FPair.Connection(ASide).NextTimeout(LDeadline), 'no timer');
  // the time of the close, not of the end of the run
  Result := FPair.Recorder(ASide).Event(TQuicTraceEventKind.ConnectionClosed, 0).Time - LStart;
end;

procedure TTestQuicIdleTimeout.CheckSilenceLasted(ADuration: TQuicDuration; AMs: UInt64);
begin
  // the timer was last restarted by the traffic just before the silence began
  CheckTrue((ADuration <= AMs * 1000 + 100000) and (ADuration + 1500000 >= AMs * 1000),
    'the connection ends after the timeout of ' + IntToStr(AMs) + ' ms, not before or long after');
end;

procedure TTestQuicIdleTimeout.TestTheSmallerTimeoutApplies;
var
  LDeadline: TQuicInstant;
begin
  NewPair(20000, 7000, 0);
  FPair.Client.Ping;
  FPair.RunFor(100000);
  CheckTrue(FPair.Client.NextTimeout(LDeadline), 'armed');
  // restarted by the acknowledgment, 100 ms ago at most
  CheckTrue((LDeadline > FPair.Clock.Now + 6500000) and
    (LDeadline <= FPair.Clock.Now + 7000000), 'the smaller of 20 s and 7 s');
  CheckTrue(FPair.Server.NextTimeout(LDeadline), 'armed');
  CheckTrue(LDeadline <= FPair.Clock.Now + 7000000, 'on both sides');
end;

procedure TTestQuicIdleTimeout.TestAZeroTimeoutMeansTheOther;
var
  LDeadline: TQuicInstant;
begin
  NewPair(0, 9000, 0);
  CheckTrue(FPair.Client.NextTimeout(LDeadline), 'armed');
  CheckTrue((LDeadline > FPair.Clock.Now + 7000000) and
    (LDeadline <= FPair.Clock.Now + 9000000), 'the peer''s 9 s');
  CheckTrue(FPair.Server.NextTimeout(LDeadline), 'armed');
  CheckTrue(LDeadline <= FPair.Clock.Now + 9000000, 'its own');
end;

procedure TTestQuicIdleTimeout.TestNoTimeoutWhenBothAreZero;
var
  LDeadline: TQuicInstant;
begin
  NewPair(0, 0, 0);
  CheckFalse(FPair.Client.NextTimeout(LDeadline), 'the client waits for nothing');
  CheckFalse(FPair.Server.NextTimeout(LDeadline), 'the server too');
end;

procedure TTestQuicIdleTimeout.TestAtLeastThreeProbeTimeouts;
var
  LSetup: TSupportQuicSetup;
begin
  // 1 ms is far below the round trip: without the floor of three probe timeouts the
  // handshake could not complete
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LSetup.ClientTransport.WithMaxIdleTimeoutMs(1);
    LSetup.ServerTransport.WithMaxIdleTimeoutMs(1);
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
end;

procedure TTestQuicIdleTimeout.TestAClosedByTimeoutIsSilent;
var
  LSent: Int32;
begin
  NewPair(5000, 5000, 0);
  LSent := FPair.SentCount;
  CheckSilenceLasted(SilenceUntilDrained(TQuicSide.Client), 5000);
  CheckEquals(LSent, FPair.SentCount, 'no CONNECTION_CLOSE');
  CheckEquals(1, FPair.DrainedCount(TQuicSide.Client), 'drained event');
  CheckEquals(1, FPair.EventCount(TQuicSide.Client,
    TQuicConnectionEventKind.ConnectionLost), 'ConnectionLost');
end;

procedure TTestQuicIdleTimeout.TestTrafficRestartsTheTimer;
var
  LI: Int32;
begin
  NewPair(5000, 5000, 0);
  for LI := 1 to 10 do
  begin
    FPair.Client.Ping;
    FPair.RunFor(2000000);
  end;
  CheckTrue(FPair.Client.State = TQuicConnectionState.Established, '20 s of pings');
  CheckTrue(FPair.Server.State = TQuicConnectionState.Established, 'on both sides');
end;

procedure TTestQuicIdleTimeout.TestKeepAliveOutlastsTheTimeout;
begin
  NewPair(5000, 5000, 2000);
  FPair.RunFor(60000000);
  CheckTrue(FPair.Client.State = TQuicConnectionState.Established, 'the client is open');
  CheckTrue(FPair.Server.State = TQuicConnectionState.Established, 'and the server');
end;

procedure TTestQuicIdleTimeout.TestRepeatedSendsToADeadPeerDoNotHoldTheConnection;
var
  LI: Int32;
  LStart, LClosed: TQuicInstant;
begin
  NewPair(5000, 5000, 0);
  FPair.Link.Block(TQuicSide.Client, True);
  FPair.Link.Block(TQuicSide.Server, True);
  LStart := FPair.Clock.Now;
  // only the first ack-eliciting packet since one was received restarts the timer (RFC 9000
  // 10.1)
  for LI := 1 to 10 do
  begin
    FPair.Client.Ping;
    FPair.RunFor(1000000);
  end;
  CheckTrue(FPair.Client.State = TQuicConnectionState.Drained, 'drained');
  LClosed := FPair.Recorder(TQuicSide.Client).Event(TQuicTraceEventKind.ConnectionClosed, 0).Time;
  CheckSilenceLasted(LClosed - LStart, 5000);
end;

procedure TTestQuicIdleTimeout.TestKeepAliveDoesNotHoldADeadPeersConnection;
begin
  NewPair(5000, 5000, 2000);
  FPair.Link.Block(TQuicSide.Client, True);
  FPair.Link.Block(TQuicSide.Server, True);
  // the timeout runs from the first keep-alive that goes unanswered, at most 2 s from here
  FPair.RunFor(7500000);
  CheckTrue(FPair.Client.State = TQuicConnectionState.Drained, 'drained');
end;

procedure TTestQuicIdleTimeout.TestRealIdleTimeout;
var
  LSetup: TSupportQuicSetup;
begin
  LSetup := TSupportQuicTls.NewSetup;
  try
    LSetup.ClientTransport.WithMaxIdleTimeoutMs(5000);
    LSetup.ServerTransport.WithMaxIdleTimeoutMs(5000);
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  CheckSilenceLasted(SilenceUntilDrained(TQuicSide.Server), 5000);
  CheckTrue(FPair.Client.State = TQuicConnectionState.Drained, 'the client too');
end;

procedure TTestQuicIdleTimeout.TestTheFloorIsExactlyThreeProbeTimeouts;
const
  // with no sample: 333 ms, four times half of it, and 25 ms of ack delay
  ThreePto = TQuicDuration(3 * (333000 + 4 * 166500 + 25000));
var
  LSetup: TSupportQuicSetup;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LSetup.ClientTransport.WithMaxIdleTimeoutMs(1);
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Connect;
  FPair.Client.HandleTimeout(TSupportQuicPair.StartTime + ThreePto - 1);
  CheckTrue(FPair.Client.State = TQuicConnectionState.Handshaking, 'not early');
  FPair.Client.HandleTimeout(TSupportQuicPair.StartTime + ThreePto);
  CheckTrue(FPair.Client.State = TQuicConnectionState.Drained, 'at three probe timeouts');
end;

procedure TTestQuicIdleTimeout.TestTheProbeTimeoutFollowsTheInitialRtt;
const
  // with no sample: 100 ms, four times half of it, and 25 ms of ack delay
  ThreePto = TQuicDuration(3 * (100000 + 4 * 50000 + 25000));
var
  LSetup: TSupportQuicSetup;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LSetup.ClientTransport.WithMaxIdleTimeoutMs(1).WithInitialRttMs(100);
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Connect;
  FPair.Client.HandleTimeout(TSupportQuicPair.StartTime + ThreePto - 1);
  CheckTrue(FPair.Client.State = TQuicConnectionState.Handshaking, 'not early');
  FPair.Client.HandleTimeout(TSupportQuicPair.StartTime + ThreePto);
  CheckTrue(FPair.Client.State = TQuicConnectionState.Drained, 'at three probe timeouts');
end;

procedure TTestQuicIdleTimeout.TestAnIdleTimeoutWritesOneConnectionClosed;
var
  LDeadline: TQuicInstant;
begin
  NewPair(5000, 5000, 0);
  CheckSilenceLasted(SilenceUntilDrained(TQuicSide.Client), 5000);
  CheckEquals(1, FPair.Recorder(TQuicSide.Client).Count(
    TQuicTraceEventKind.ConnectionClosed), 'once');
  CheckEquals(1, FPair.Recorder(TQuicSide.Client).CountDetail(
    TQuicTraceEventKind.StateChanged, 'drained'), 'straight to Drained');
  CheckFalse(FPair.Client.NextTimeout(LDeadline), 'nothing armed');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicIdleTimeout);
{$ELSE}
  RegisterTest(TTestQuicIdleTimeout.Suite);
{$ENDIF FPC}

end.
