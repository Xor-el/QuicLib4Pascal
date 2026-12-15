{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicHandshakeLossTests;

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
  SupportQuicLinkSimulator,
  QuicLibTestBase;

type
  /// <summary>Handshakes and PINGs over a link that loses, reorders and doubles
  /// datagrams.</summary>
  TTestQuicHandshakeLoss = class(TQuicLibTestCaseBase)
  strict private
    function NewPair(AReal, APaced: Boolean; ASeed: UInt64): TSupportQuicPair;
    // a PING from each side, both acknowledged
    procedure CheckPings(APair: TSupportQuicPair; const AName: string);
    procedure CheckRandom(AReal, APaced: Boolean; ALoss, ASeeds: Int32);
    // the handshake and PINGs complete although one flight is lost
    procedure CheckLostFlight(AReal: Boolean; ATowards: TQuicSide; AIndex: Int32);
    procedure CheckLostPing(AReal: Boolean; ATowards: TQuicSide);
  published
    procedure TestNullWithoutLoss;
    procedure TestNullWithTenPercentLoss;
    procedure TestNullWithThirtyPercentLoss;
    procedure TestNullUnpacedWithThirtyPercentLoss;
    procedure TestRealWithoutLoss;
    procedure TestRealWithTenPercentLoss;
    procedure TestRealWithThirtyPercentLoss;
    procedure TestRealUnpacedWithThirtyPercentLoss;
    procedure TestLostClientHello;
    procedure TestLostServerFlight;
    procedure TestLostClientFinished;
    procedure TestLostHandshakeDone;
    procedure TestRealLostClientHello;
    procedure TestRealLostServerFlight;
    procedure TestRealLostClientFinished;
    procedure TestRealLostHandshakeDone;
    procedure TestLostPing;
    procedure TestLostPingAcknowledgment;
    procedure TestNullUnpacedWithoutLoss;
    procedure TestNullUnpacedWithTenPercentLoss;
    procedure TestLostConnectionClose;
    procedure TestLossAndRecoveryAreTraced;
    procedure TestTheCountersAgreeAcrossALosslessLink;
    procedure TestALostPingIsCountedAsALossAndAProbeTimeout;
    procedure TestALostServerHelloPartGoesAgainWhileTheWindowIsFull;
  end;

implementation

const
  // enough virtual time for the probe backoff under heavy loss
  Limit = 120000000;

{ TTestQuicHandshakeLoss }

procedure TTestQuicHandshakeLoss.TestTheCountersAgreeAcrossALosslessLink;
var
  LPair: TSupportQuicPair;
  LClient, LServer: TQuicConnectionStats;
begin
  LPair := NewPair(False, True, 1);
  try
    LPair.Connect;
    CheckTrue(LPair.Handshake(Limit), 'completes');
    CheckPings(LPair, 'pings');
    LClient := LPair.Client.Info.Stats;
    LServer := LPair.Server.Info.Stats;
    CheckTrue(LClient.DatagramsSent > 0, 'the client sent');
    CheckEqualsUInt64(LClient.DatagramsSent, LServer.DatagramsReceived, 'client to server');
    CheckEqualsUInt64(LServer.DatagramsSent, LClient.DatagramsReceived, 'server to client');
    CheckEqualsUInt64(LClient.BytesSent, LServer.BytesReceived, 'bytes to the server');
    CheckEqualsUInt64(LServer.BytesSent, LClient.BytesReceived, 'bytes to the client');
    CheckEqualsUInt64(LClient.PacketsSent, LServer.PacketsReceived, 'packets to the server');
    CheckEqualsUInt64(LServer.PacketsSent, LClient.PacketsReceived, 'packets to the client');
    CheckTrue(LClient.PacketsSent >= LClient.DatagramsSent, 'a datagram holds a packet at least');
    CheckEqualsUInt64(0, LClient.PacketsLost + LServer.PacketsLost, 'nothing lost');
    CheckEqualsUInt64(0, LClient.CongestionEvents + LServer.CongestionEvents, 'no event');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshakeLoss.TestALostPingIsCountedAsALossAndAProbeTimeout;
var
  LPair: TSupportQuicPair;
  LBefore, LAfter: TQuicConnectionStats;
begin
  LPair := NewPair(False, True, 1);
  try
    LPair.Connect;
    CheckTrue(LPair.Handshake(Limit), 'completes');
    LPair.RunFor(2000000);
    LBefore := LPair.Client.Info.Stats;
    LPair.LoseBurst(TQuicSide.Server, LPair.Bursts(TQuicSide.Server));
    LPair.Client.Ping;
    LPair.RunFor(5000000);
    LAfter := LPair.Client.Info.Stats;
    CheckEqualsUInt64(LBefore.ProbeTimeouts + 1, LAfter.ProbeTimeouts, 'one probe timeout');
    CheckEqualsUInt64(LBefore.PacketsLost + 1, LAfter.PacketsLost, 'the PING');
    CheckEqualsUInt64(LBefore.CongestionEvents + 1, LAfter.CongestionEvents, 'one event');
    CheckTrue(LAfter.BytesLost > LBefore.BytesLost, 'its bytes');
  finally
    LPair.Free;
  end;
end;

function TTestQuicHandshakeLoss.NewPair(AReal, APaced: Boolean;
  ASeed: UInt64): TSupportQuicPair;
var
  LSetup: TSupportQuicSetup;
begin
  if AReal then
    LSetup := TSupportQuicTls.NewSetup
  else
    LSetup := TSupportQuicSetup.CreateMock;
  try
    LSetup.Seed := ASeed;
    LSetup.ClientTransport.WithPacing(APaced).WithMaxIdleTimeoutMs(600000);
    LSetup.ServerTransport.WithPacing(APaced).WithMaxIdleTimeoutMs(600000);
    Result := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
end;

procedure TTestQuicHandshakeLoss.CheckPings(APair: TSupportQuicPair; const AName: string);
var
  LSide: TQuicSide;
  LI: Int32;
begin
  for LSide := Low(TQuicSide) to High(TQuicSide) do
    APair.Connection(LSide).Ping;
  for LI := 1 to 600 do
  begin
    APair.RunFor(200000);
    if (APair.Client.Info.BytesInFlight = 0) and (APair.Server.Info.BytesInFlight = 0) then
      Break;
  end;
  CheckEquals(0, APair.Client.Info.BytesInFlight, AName + ': client acknowledged');
  CheckEquals(0, APair.Server.Info.BytesInFlight, AName + ': server acknowledged');
  CheckTrue(APair.Client.State = TQuicConnectionState.Established, AName + ': client open');
  CheckTrue(APair.Server.State = TQuicConnectionState.Established, AName + ': server open');
end;

procedure TTestQuicHandshakeLoss.CheckRandom(AReal, APaced: Boolean; ALoss, ASeeds: Int32);
var
  LPair: TSupportQuicPair;
  LRuns: TSupportQuicLossySeeds;
  LSeed: Int32;
  LName: string;
begin
  LRuns := TSupportQuicLossySeeds.Create(ASeeds);
  while LRuns.Next(LSeed) do
  begin
    LName := Format('seed %d', [LSeed]);
    LPair := NewPair(AReal, APaced, UInt64(LSeed));
    try
      LPair.Link.LossPercent := ALoss;
      if ALoss > 0 then
      begin
        LPair.Link.ReorderPercent := 20;
        LPair.Link.DuplicatePercent := 10;
      end;
      LPair.Connect;
      CheckTrue(LPair.Handshake(Limit), LName + ': completes');
      CheckPings(LPair, LName);
      // a run asked to lose nothing counts as it is
      LRuns.Ran((ALoss = 0) or (LPair.Link.LostCount > 0));
    finally
      LPair.Free;
    end;
  end;
end;

procedure TTestQuicHandshakeLoss.CheckLostFlight(AReal: Boolean; ATowards: TQuicSide;
  AIndex: Int32);
var
  LPair: TSupportQuicPair;
begin
  LPair := NewPair(AReal, True, 1);
  try
    LPair.LoseBurst(ATowards, AIndex);
    LPair.Connect;
    CheckTrue(LPair.Handshake(Limit), 'completes');
    CheckTrue(LPair.Bursts(ATowards) > AIndex, 'the flight was sent and lost');
    CheckPings(LPair, 'pings');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshakeLoss.CheckLostPing(AReal: Boolean; ATowards: TQuicSide);
var
  LPair: TSupportQuicPair;
  LSender: TQuicSide;
  LReceived: Int32;
begin
  LPair := NewPair(AReal, True, 1);
  try
    LPair.Connect;
    CheckTrue(LPair.Handshake(Limit), 'completes');
    LPair.RunFor(2000000);
    // the client pings; ATowards says which of the exchange is lost
    LSender := TQuicSide.Client;
    LReceived := LPair.Recorder(TQuicSide.Server).CountOf(TQuicTraceEventKind.PacketReceived,
      TQuicPacketSpace.ApplicationData);
    LPair.LoseBurst(ATowards, LPair.Bursts(ATowards));
    LPair.Connection(LSender).Ping;
    LPair.RunFor(5000000);
    CheckTrue(LPair.Recorder(TQuicSide.Server).CountOf(TQuicTraceEventKind.PacketReceived,
      TQuicPacketSpace.ApplicationData) > LReceived, 'the server received a PING');
    CheckEquals(0, LPair.Client.Info.BytesInFlight, 'acknowledged in the end');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshakeLoss.TestNullWithoutLoss;
begin
  CheckRandom(False, True, 0, 1);
end;

procedure TTestQuicHandshakeLoss.TestNullWithTenPercentLoss;
begin
  CheckRandom(False, True, 10, 40);
end;

procedure TTestQuicHandshakeLoss.TestNullWithThirtyPercentLoss;
begin
  CheckRandom(False, True, 30, 40);
end;

procedure TTestQuicHandshakeLoss.TestNullUnpacedWithThirtyPercentLoss;
begin
  CheckRandom(False, False, 30, 40);
end;

procedure TTestQuicHandshakeLoss.TestRealWithoutLoss;
begin
  CheckRandom(True, True, 0, 1);
end;

procedure TTestQuicHandshakeLoss.TestRealWithTenPercentLoss;
begin
  CheckRandom(True, True, 10, 8);
end;

procedure TTestQuicHandshakeLoss.TestRealWithThirtyPercentLoss;
begin
  CheckRandom(True, True, 30, 8);
end;

procedure TTestQuicHandshakeLoss.TestRealUnpacedWithThirtyPercentLoss;
begin
  CheckRandom(True, False, 30, 8);
end;

procedure TTestQuicHandshakeLoss.TestLostClientHello;
begin
  CheckLostFlight(False, TQuicSide.Server, 0);
end;

procedure TTestQuicHandshakeLoss.TestLostServerFlight;
begin
  CheckLostFlight(False, TQuicSide.Client, 0);
end;

procedure TTestQuicHandshakeLoss.TestLostClientFinished;
begin
  CheckLostFlight(False, TQuicSide.Server, 1);
end;

procedure TTestQuicHandshakeLoss.TestLostHandshakeDone;
begin
  CheckLostFlight(False, TQuicSide.Client, 1);
end;

procedure TTestQuicHandshakeLoss.TestRealLostClientHello;
begin
  CheckLostFlight(True, TQuicSide.Server, 0);
end;

procedure TTestQuicHandshakeLoss.TestRealLostServerFlight;
begin
  CheckLostFlight(True, TQuicSide.Client, 0);
end;

procedure TTestQuicHandshakeLoss.TestRealLostClientFinished;
begin
  CheckLostFlight(True, TQuicSide.Server, 1);
end;

procedure TTestQuicHandshakeLoss.TestRealLostHandshakeDone;
begin
  CheckLostFlight(True, TQuicSide.Client, 1);
end;

procedure TTestQuicHandshakeLoss.TestLostPing;
begin
  CheckLostPing(False, TQuicSide.Server);
end;

procedure TTestQuicHandshakeLoss.TestLostPingAcknowledgment;
begin
  CheckLostPing(False, TQuicSide.Client);
end;

procedure TTestQuicHandshakeLoss.TestNullUnpacedWithoutLoss;
begin
  CheckRandom(False, False, 0, 1);
end;

procedure TTestQuicHandshakeLoss.TestNullUnpacedWithTenPercentLoss;
begin
  CheckRandom(False, False, 10, 20);
end;

procedure TTestQuicHandshakeLoss.TestLostConnectionClose;
var
  LPair: TSupportQuicPair;
  LI: Int32;
begin
  LPair := NewPair(False, True, 1);
  try
    LPair.Connect;
    CheckTrue(LPair.Handshake(Limit), 'completes');
    LPair.RunFor(1000000);
    LPair.LoseBurst(TQuicSide.Server, LPair.Bursts(TQuicSide.Server));
    LPair.Client.Close(LPair.Clock.Now, 4, nil);
    LPair.RunFor(100000);
    CheckTrue(LPair.Server.State = TQuicConnectionState.Established, 'the close was lost');
    // the server's next packets draw the close again
    for LI := 1 to 4 do
    begin
      LPair.Server.Ping;
      LPair.RunFor(100000);
    end;
    CheckTrue(LPair.Server.State >= TQuicConnectionState.Draining, 'learnt in the end');
    CheckEqualsUInt64(4, LPair.Server.Error.Code, 'the code');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshakeLoss.TestLossAndRecoveryAreTraced;
var
  LPair: TSupportQuicPair;
  LSide: TQuicSide;
begin
  LPair := NewPair(False, True, 3);
  try
    LPair.Link.LossPercent := 30;
    LPair.Connect;
    CheckTrue(LPair.Handshake(Limit), 'completes');
    CheckPings(LPair, 'pings');
    CheckTrue(LPair.Link.LostCount > 0, 'something was lost');
    CheckTrue(LPair.Recorder(TQuicSide.Client).Count(TQuicTraceEventKind.PacketLost) +
      LPair.Recorder(TQuicSide.Server).Count(TQuicTraceEventKind.PacketLost) > 0,
      'losses are traced');
    for LSide := Low(TQuicSide) to High(TQuicSide) do
    begin
      CheckEquals(2, LPair.Recorder(LSide).Count(TQuicTraceEventKind.ParametersSet),
        'the peer''s parameters once');
      CheckTrue(LPair.Recorder(LSide).Count(TQuicTraceEventKind.MetricsUpdated) > 0,
        'metrics');
      CheckTrue(LPair.Recorder(LSide).CountDetail(TQuicTraceEventKind.StateChanged,
        'established') = 1, 'the state change');
      CheckEquals(0, LPair.Recorder(LSide).Count(TQuicTraceEventKind.ConnectionClosed),
        'open');
    end;
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshakeLoss.TestALostServerHelloPartGoesAgainWhileTheWindowIsFull;
var
  LSetup: TSupportQuicSetup;
  LPair: TSupportQuicPair;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    // three datagrams of ClientHello let the server send nine
    LSetup.MockClient.Options.HelloPadding := 3000;
    // two datagrams of ServerHello, then more Handshake data than half the first window
    LSetup.MockServer.Options.HelloPadding := 1500;
    LSetup.MockServer.Options.CertificatePadding := 7000;
    LPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  try
    // the first part of the ServerHello: without it the client reads no Handshake packet, so
    // none is acknowledged and the window stays full once that loss has halved it
    LPair.Link.Drop(TQuicSide.Client, 0);
    LPair.Connect;
    CheckTrue(LPair.Handshake(10000000), 'the handshake completes');
  finally
    LPair.Free;
  end;
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicHandshakeLoss);
{$ELSE}
  RegisterTest(TTestQuicHandshakeLoss.Suite);
{$ENDIF FPC}

end.
