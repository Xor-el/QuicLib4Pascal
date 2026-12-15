{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicPeerVerdictTests;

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
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicPacketHeader,
  QlpQuicFrame,
  QlpQuicTraceTypes,
  QlpQuicTlsTypes,
  QlpQuicConnectionTypes,
  QlpIQuicConnection,
  QlpIQuicPeerVerdict,
  QlpQuicPeerVerdicts,
  SupportQuicPair,
  SupportQuicWire,
  SupportQuicTls,
  QuicLibTestBase;

type
  /// <summary>A resolver with a fixed answer.</summary>
  TQuicFixedResolver = class(TInterfacedObject, IQuicPeerVerdictResolver)
  public
  var
    Accept, SetsAlert, Raises: Boolean;
    Alert: Byte;
    Calls, SeenDeadlineMs: Int32;
    function Resolve(const AContext: TQuicPeerVerdictContext; out AAlert: Byte): Boolean;
  end;

  /// <summary>The park for a peer certificate verdict: the facet, the answer, the wire while
  /// parked, the deadline and the host helper.</summary>
  TTestQuicPeerVerdict = class(TQuicLibTestCaseBase)
  strict private
  var
    FPair: TSupportQuicPair;
    FParkedAt: TQuicInstant;
    // a pair parked on ASide; the setup is freed
    procedure Park(ASetup: TSupportQuicSetup; ASide: TQuicSide);
    procedure ParkNull(ASide: TQuicSide);
    function ParkedNull(ASide: TQuicSide): TSupportQuicSetup;
    function Verdict(ASide: TQuicSide): IQuicPeerVerdict;
    procedure Answer(ASide: TQuicSide; AAccept: Boolean; AAlert: Byte);
    procedure CheckCompletes;
    procedure CheckRejected(ASide: TQuicSide; AAlert: Byte; ACode: UInt64);
    procedure CheckAcceptCompletes(ASetup: TSupportQuicSetup; ASide: TQuicSide);
    // a client parked under null TLS with these settings
    procedure ParkClientWith(AClientIdle, AServerIdle: UInt64; ADeadlineMs,
      ATlsDeadlineMs: Int32);
    procedure CheckBudget(AExpectedBudgetMs, AExpectedWindowMs: Int64);
    class function Bounded(ABudgetEnd, ADeadline: TQuicInstant): TQuicPeerVerdictBudget; static;
    class function Unbounded: TQuicPeerVerdictBudget; static;
    procedure CheckRaisesNotParked(AIndex: Int32);
    function HandshakeDataSentToClient: UInt64;
    function ClientPacketsAfter(AFrom: Int32): TArray<TSupportQuicPacket>;
  protected
    procedure TearDown; override;
  published
    procedure TestRealClientAcceptCompletesWithoutFurtherInput;
    procedure TestRealServerAcceptCompletesWithoutFurtherInput;
    procedure TestRealLiveRevocationParkAcceptCompletes;
    procedure TestNullClientAcceptCompletes;
    procedure TestNullServerAcceptCompletes;
    procedure TestRealClientRejectClosesAtOnce;
    procedure TestRealServerRejectClosesAtOnce;
    procedure TestUnknownAlertByteIsBadCertificate;
    procedure TestCloseNotifyRejectsAsCertificateUnknown;
    procedure TestUserCanceledRejectsAsCertificateUnknown;
    procedure TestALateVerdictAfterTheVerdictIsIgnored;
    procedure TestALateVerdictAfterAPeerCloseIsIgnored;
    procedure TestALateWakeRejectsTheParkInsteadOfIdling;
    procedure TestAVerdictWithoutAParkRaisesWhileHandshaking;
    procedure TestAVerdictWithoutAParkRaisesOnceEstablished;
    procedure TestTheGettersRaiseWithoutAPark;
    procedure TestRealParkExposesThePeer;
    procedure TestAChangedPathLeavesTheConnectionsOwn;
    procedure TestAChangedInfoChainLeavesThePeers;
    procedure TestAnUnansweredParkEndsAtTheDeadline;
    procedure TestAParkedClientAcknowledgesAndProbesOnce;
    procedure TestAParkedClientProbesWithBackoffUnderLoss;
    procedure TestAParkedServerReadsNoOneRttPacket;
    procedure TestARejectUsesThePacketTypesOfTheHandshake;
    procedure TestBudgetWithTheDefaults;
    procedure TestBudgetOfADeadlineOnly;
    procedure TestBudgetNeverExceedsASmallDeadline;
    procedure TestBudgetOfALargeDeadline;
    procedure TestBudgetInsideAShortIdleTimeout;
    procedure TestTheTlsDeadlineWins;
    procedure TestAPeerWithoutAnIdleTimeout;
    procedure TestAnUnboundedPark;
    procedure TestAVeryLongPeerIdleTimeoutSaturates;
    procedure TestRealTlsDeadlineAboveTheIntegerRangeIsClamped;
    procedure TestRealSoftResolverAcceptsWithinAShortIdleTimeout;
    procedure TestRealSoftResolverStartedAfterTheBudgetAccepts;
    procedure TestBudgetFormula;
    procedure TestBudgetOfAnEarlierClockIsClamped;
    procedure TestDecideWithoutAnAlertSendsCertificateUnknown;
    procedure TestDecideWithoutAResolver;
    procedure TestDecideAfterTheDeadlineDoesNotAsk;
    procedure TestDecideWithARaisingResolver;
    procedure TestDecidePassesTheBudget;
    procedure TestCaptureContext;
    procedure TestCaptureContextWithoutAParkRaises;
    procedure TestAParkedServerAcknowledgesTheHandshakeAtOnce;
    procedure TestDataBufferedWhileParkedIsBounded;
  end;

implementation

const
  // the handshake probe timeout the client has measured when it parks: a 20 ms round trip
  // gives 20 + 4 * 10 ms
  HandshakePtoMs = 60;

{ TQuicFixedResolver }

function TQuicFixedResolver.Resolve(const AContext: TQuicPeerVerdictContext;
  out AAlert: Byte): Boolean;
begin
  Inc(Calls);
  SeenDeadlineMs := AContext.DeadlineMs;
  if SetsAlert then
    AAlert := Alert;
  if Raises then
    raise Exception.Create('the resolver');
  Result := Accept;
end;

{ TTestQuicPeerVerdict }

procedure TTestQuicPeerVerdict.TearDown;
begin
  FreeAndNil(FPair);
  inherited TearDown;
end;

procedure TTestQuicPeerVerdict.Park(ASetup: TSupportQuicSetup; ASide: TQuicSide);
var
  LI: Int32;
begin
  FreeAndNil(FPair);
  try
    FPair := ASetup.NewPair;
  finally
    ASetup.Free;
  end;
  FPair.Connect;
  for LI := 1 to 100 do
  begin
    if FPair.Saw(ASide, TQuicConnectionEventKind.PeerCertificateReceived) then
      Break;
    if not FPair.Step then
      Break;
  end;
  CheckTrue(FPair.Saw(ASide, TQuicConnectionEventKind.PeerCertificateReceived), 'parked');
  FParkedAt := FPair.Clock.Now;
end;

function TTestQuicPeerVerdict.ParkedNull(ASide: TQuicSide): TSupportQuicSetup;
begin
  Result := TSupportQuicSetup.CreateMock;
  if ASide = TQuicSide.Client then
    Result.MockClient.Options.Park := True
  else
    Result.MockServer.Options.Park := True;
end;

procedure TTestQuicPeerVerdict.ParkNull(ASide: TQuicSide);
begin
  Park(ParkedNull(ASide), ASide);
end;

function TTestQuicPeerVerdict.Verdict(ASide: TQuicSide): IQuicPeerVerdict;
begin
  Result := FPair.Connection(ASide).PeerVerdict;
end;

procedure TTestQuicPeerVerdict.Answer(ASide: TQuicSide; AAccept: Boolean; AAlert: Byte);
var
  LVerdict: IQuicPeerVerdict;
begin
  LVerdict := Verdict(ASide);
  if AAccept then
    LVerdict.Accept(FPair.Clock.Now)
  else
    LVerdict.Reject(FPair.Clock.Now, AAlert);
end;

procedure TTestQuicPeerVerdict.CheckCompletes;
begin
  CheckTrue(FPair.Handshake(10000000), 'completes');
end;

procedure TTestQuicPeerVerdict.CheckAcceptCompletes(ASetup: TSupportQuicSetup;
  ASide: TQuicSide);
var
  LFrom: Int32;
begin
  Park(ASetup, ASide);
  // let everything else settle: nothing more arrives from the peer after that
  FPair.RunFor(1000000);
  CheckTrue(Verdict(ASide).Awaiting, 'still parked');
  LFrom := FPair.SentCount;
  Answer(ASide, True, 0);
  CheckFalse(Verdict(ASide).Awaiting, 'resolved');
  FPair.Flush;
  CheckTrue(FPair.SentCount > LFrom, 'the flight goes out with no further input');
  CheckCompletes;
end;

procedure TTestQuicPeerVerdict.CheckRejected(ASide: TQuicSide; AAlert: Byte; ACode: UInt64);
begin
  Answer(ASide, False, AAlert);
  CheckTrue(FPair.Connection(ASide).State = TQuicConnectionState.Closing, 'at once');
  CheckEqualsUInt64(ACode, FPair.Connection(ASide).Error.Code, 'the code');
  FPair.RunFor(100000);
  CheckEqualsUInt64(ACode, FPair.Connection(ASide.Peer).Error.Code, 'the peer learns it');
  CheckEquals(1, FPair.Recorder(ASide).Count(TQuicTraceEventKind.ConnectionClosed),
    'one ConnectionClosed');
  CheckTrue(FPair.Saw(ASide, TQuicConnectionEventKind.ConnectionLost), 'ConnectionLost');
end;

procedure TTestQuicPeerVerdict.TestRealClientAcceptCompletesWithoutFurtherInput;
begin
  CheckAcceptCompletes(TSupportQuicTls.ParkingClientSetup(0, False), TQuicSide.Client);
end;

procedure TTestQuicPeerVerdict.TestRealServerAcceptCompletesWithoutFurtherInput;
begin
  CheckAcceptCompletes(TSupportQuicTls.ParkingServerSetup(0), TQuicSide.Server);
end;

procedure TTestQuicPeerVerdict.TestRealLiveRevocationParkAcceptCompletes;
begin
  CheckAcceptCompletes(TSupportQuicTls.ParkingClientSetup(0, True), TQuicSide.Client);
end;

procedure TTestQuicPeerVerdict.TestNullClientAcceptCompletes;
begin
  CheckAcceptCompletes(ParkedNull(TQuicSide.Client), TQuicSide.Client);
end;

procedure TTestQuicPeerVerdict.TestNullServerAcceptCompletes;
begin
  CheckAcceptCompletes(ParkedNull(TQuicSide.Server), TQuicSide.Server);
end;

procedure TTestQuicPeerVerdict.TestRealClientRejectClosesAtOnce;
begin
  Park(TSupportQuicTls.ParkingClientSetup(0, False), TQuicSide.Client);
  // certificate_revoked
  CheckRejected(TQuicSide.Client, 44, $012C);
end;

procedure TTestQuicPeerVerdict.TestRealServerRejectClosesAtOnce;
begin
  Park(TSupportQuicTls.ParkingServerSetup(0), TQuicSide.Server);
  // access_denied
  CheckRejected(TQuicSide.Server, 49, $0131);
end;

procedure TTestQuicPeerVerdict.TestUnknownAlertByteIsBadCertificate;
begin
  // null TLS sends whatever byte it is handed, so the code is the connection's
  ParkNull(TQuicSide.Client);
  CheckRejected(TQuicSide.Client, 200, $012A);
end;

procedure TTestQuicPeerVerdict.TestCloseNotifyRejectsAsCertificateUnknown;
begin
  ParkNull(TQuicSide.Client);
  CheckRejected(TQuicSide.Client, 0, $012E);
end;

procedure TTestQuicPeerVerdict.TestUserCanceledRejectsAsCertificateUnknown;
begin
  ParkNull(TQuicSide.Client);
  CheckRejected(TQuicSide.Client, 90, $012E);
end;

procedure TTestQuicPeerVerdict.TestALateVerdictAfterTheVerdictIsIgnored;
begin
  ParkNull(TQuicSide.Client);
  Answer(TQuicSide.Client, True, 0);
  Answer(TQuicSide.Client, False, 44);
  CheckCompletes;
  Answer(TQuicSide.Client, False, 44);
  CheckTrue(FPair.Client.State = TQuicConnectionState.Established, 'unchanged');
end;

procedure TTestQuicPeerVerdict.TestALateVerdictAfterAPeerCloseIsIgnored;
begin
  ParkNull(TQuicSide.Client);
  // before confirmation the client reads the server's close from the Handshake packet
  FPair.Server.Close(FPair.Clock.Now, 5, nil);
  FPair.RunFor(100000);
  CheckTrue(FPair.Client.State = TQuicConnectionState.Draining, 'closed by the peer');
  Answer(TQuicSide.Client, True, 0);
  CheckTrue(FPair.Client.State = TQuicConnectionState.Draining, 'ignored');
  CheckEqualsUInt64($0C, FPair.Client.Error.Code, 'APPLICATION_ERROR');
end;

procedure TTestQuicPeerVerdict.TestALateWakeRejectsTheParkInsteadOfIdling;
begin
  ParkClientWith(1500, 1500, 0, 0);
  FPair.Link.Block(TQuicSide.Client, True);
  FPair.Link.Block(TQuicSide.Server, True);
  // one call past the verdict deadline and the idle timeout, with no HandleTimeout before it:
  // the park is rejected and the connection closes with the alert, never silently
  FPair.Client.HandleTimeout(FParkedAt + 100000000);
  CheckTrue(FPair.Client.State = TQuicConnectionState.Closing, 'closing');
  CheckTrue(FPair.Client.Error.Kind = TQuicConnectionErrorKind.TransportLocal, 'the alert');
  CheckEqualsUInt64($012E, FPair.Client.Error.Code, 'certificate_unknown');
  CheckFalse(Verdict(TQuicSide.Client).Awaiting, 'ended');
  // the closing period ends, and a verdict after it is ignored
  FPair.Client.HandleTimeout(FParkedAt + 200000000);
  CheckTrue(FPair.Client.State = TQuicConnectionState.Drained, 'drained');
  Answer(TQuicSide.Client, True, 0);
  CheckTrue(FPair.Client.State = TQuicConnectionState.Drained, 'ignored');
end;

procedure TTestQuicPeerVerdict.TestAVerdictWithoutAParkRaisesWhileHandshaking;
var
  LSetup: TSupportQuicSetup;
  LRaised: Boolean;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Connect;
  LRaised := False;
  try
    Answer(TQuicSide.Client, True, 0);
  except
    on EQuicInvalidOperationException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'misuse');
end;

procedure TTestQuicPeerVerdict.TestAVerdictWithoutAParkRaisesOnceEstablished;
var
  LSetup: TSupportQuicSetup;
  LRaised: Boolean;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Connect;
  CheckCompletes;
  LRaised := False;
  try
    Answer(TQuicSide.Client, True, 0);
  except
    on EQuicInvalidOperationException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'misuse');
end;

procedure TTestQuicPeerVerdict.CheckRaisesNotParked(AIndex: Int32);
var
  LVerdict: IQuicPeerVerdict;
  LRaised: Boolean;
begin
  LVerdict := Verdict(TQuicSide.Client);
  LRaised := False;
  try
    case AIndex of
      0:
        LVerdict.ValidatedPath;
      1:
        LVerdict.RevocationPosture;
      2:
        LVerdict.HostName;
      3:
        LVerdict.Budget;
    end;
  except
    on EQuicInvalidOperationException do
      LRaised := True;
  end;
  CheckTrue(LRaised, Format('getter %d', [AIndex]));
end;

procedure TTestQuicPeerVerdict.TestTheGettersRaiseWithoutAPark;
var
  LSetup: TSupportQuicSetup;
  LI: Int32;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Connect;
  CheckFalse(Verdict(TQuicSide.Client).Awaiting, 'never nil, not parked');
  for LI := 0 to 3 do
    CheckRaisesNotParked(LI);
end;

procedure TTestQuicPeerVerdict.TestRealParkExposesThePeer;
var
  LVerdict: IQuicPeerVerdict;
  LPath: TArray<TBytes>;
  LInfo: TQuicConnectionInfo;
begin
  Park(TSupportQuicTls.ParkingClientSetup(5000, True), TQuicSide.Client);
  LVerdict := Verdict(TQuicSide.Client);
  LInfo := FPair.Client.Info;
  CheckEquals(1, System.Length(LInfo.PeerCertificates), 'the chain is already there');
  CheckEqualBytes('the leaf', TSupportQuicTls.Field(TSupportQuicTls.EcP256Chain, 'leaf_cert'),
    LInfo.PeerCertificates[0]);
  LPath := LVerdict.ValidatedPath;
  CheckEqualBytes('the issuer of the validated path',
    TSupportQuicTls.RootCertificate(TSupportQuicTls.EcP256Chain), LPath[1]);
  CheckTrue(LVerdict.RevocationPosture = TQuicRevocationPosture.Hard, 'the posture');
  CheckEquals(TSupportQuicPair.ServerName, LVerdict.HostName, 'the connect name');
end;

procedure TTestQuicPeerVerdict.TestAnUnansweredParkEndsAtTheDeadline;
var
  LDeadline, LIdle: TQuicInstant;
begin
  ParkClientWith(1500, 1500, 10000, 0);
  LDeadline := Verdict(TQuicSide.Client).Budget.Deadline;
  // the idle timeout of 1.5 s, less one probe timeout
  CheckEqualsUInt64(FParkedAt + (1500 - HandshakePtoMs) * 1000, LDeadline, 'E');
  CheckTrue(FPair.Client.NextTimeout(LIdle), 'timers run');
  FPair.RunFor(LDeadline - FPair.Clock.Now - 1);
  CheckTrue(Verdict(TQuicSide.Client).Awaiting, 'not a microsecond early');
  FPair.RunFor(1);
  CheckFalse(Verdict(TQuicSide.Client).Awaiting, 'ended');
  CheckEqualsUInt64($012E, FPair.Client.Error.Code, 'certificate_unknown');
  FPair.RunFor(100000);
  CheckEqualsUInt64($012E, FPair.Server.Error.Code, 'sent to the peer');
end;

function TTestQuicPeerVerdict.ClientPacketsAfter(
  AFrom: Int32): TArray<TSupportQuicPacket>;
var
  LI, LJ: Int32;
  LPackets: TArray<TSupportQuicPacket>;
begin
  Result := nil;
  for LI := AFrom to FPair.SentCount - 1 do
  begin
    if FPair.Sent(LI).Towards <> TQuicSide.Server then
      Continue;
    LPackets := TSupportQuicWire.Parse(FPair.Sent(LI).Data, TQuicSide.Server);
    for LJ := 0 to System.Length(LPackets) - 1 do
    begin
      SetLength(Result, System.Length(Result) + 1);
      Result[High(Result)] := LPackets[LJ];
    end;
  end;
end;

procedure TTestQuicPeerVerdict.TestAParkedClientAcknowledgesAndProbesOnce;
var
  LFrom: Int32;
  LPackets: TArray<TSupportQuicPacket>;
  LFrame: TQuicFrame;
begin
  ParkClientWith(30000, 30000, 0, 0);
  // the acknowledgment of the server's flight went out in the step that parked
  CheckTrue(TSupportQuicWire.TryFind(ClientPacketsAfter(1), TQuicPacketType.Handshake,
    TQuicFrameKind.Ack, LFrame), 'acknowledged at once');
  LFrom := FPair.SentCount;
  FPair.RunFor(5000000);
  LPackets := ClientPacketsAfter(LFrom);
  CheckEquals(1, System.Length(LPackets), 'one probe on a lossless link, then silence');
  CheckTrue(LPackets[0].PacketType = TQuicPacketType.Handshake, 'a Handshake packet');
  CheckTrue(TSupportQuicWire.Has(LPackets[0], TQuicFrameKind.Ping), 'a PING');
  CheckEquals(0, FPair.Recorder(TQuicSide.Client).CountOf(TQuicTraceEventKind.PacketSent,
    TQuicPacketSpace.ApplicationData), 'nothing in the application space');
  // the client acknowledged the server's flight at once
  CheckTrue(FPair.Recorder(TQuicSide.Server).CountOf(TQuicTraceEventKind.PacketReceived,
    TQuicPacketSpace.Handshake) >= 2, 'the ACK and the probe');
end;

procedure TTestQuicPeerVerdict.TestAParkedClientProbesWithBackoffUnderLoss;
var
  LFrom, LI, LCount: Int32;
  // the distinct instants at which probes went
  LTimes: TArray<TQuicInstant>;
begin
  ParkClientWith(30000, 30000, 0, 0);
  LFrom := FPair.SentCount;
  FPair.Link.Block(TQuicSide.Server, True);
  FPair.RunFor(2000000);
  LCount := 0;
  LTimes := nil;
  for LI := LFrom to FPair.SentCount - 1 do
    if (FPair.Sent(LI).Towards = TQuicSide.Server) and ((LCount = 0) or
      (FPair.Sent(LI).SentAt <> LTimes[LCount - 1])) then
    begin
      SetLength(LTimes, LCount + 1);
      LTimes[LCount] := FPair.Sent(LI).SentAt;
      Inc(LCount);
    end;
  CheckTrue(LCount >= 3, 'the probes go on');
  CheckTrue(LTimes[2] - LTimes[1] >= 2 * (LTimes[1] - LTimes[0]) - 1000, 'backing off');
  FPair.Link.Block(TQuicSide.Server, False);
  FPair.RunFor(2000000);
  LFrom := FPair.SentCount;
  FPair.RunFor(3000000);
  CheckEquals(0, System.Length(ClientPacketsAfter(LFrom)),
    'quiet once a Handshake packet is acknowledged');
end;

procedure TTestQuicPeerVerdict.TestAParkedServerReadsNoOneRttPacket;
var
  LI: Int32;
  LPackets: TArray<TSupportQuicPacket>;
  LJ: Int32;
  LAppReceived: Int32;
begin
  ParkNull(TQuicSide.Server);
  FPair.RunFor(1000000);
  CheckTrue(FPair.Client.State = TQuicConnectionState.Established,
    'the client believes it is done');
  FPair.Client.Ping;
  FPair.RunFor(1000000);
  LAppReceived := FPair.Recorder(TQuicSide.Server).CountOf(TQuicTraceEventKind.PacketReceived,
    TQuicPacketSpace.ApplicationData);
  CheckEquals(0, LAppReceived, 'not processed');
  for LI := 0 to FPair.SentCount - 1 do
  begin
    if FPair.Sent(LI).Towards <> TQuicSide.Client then
      Continue;
    LPackets := TSupportQuicWire.Parse(FPair.Sent(LI).Data, TQuicSide.Client);
    for LJ := 0 to System.Length(LPackets) - 1 do
      CheckTrue(LPackets[LJ].PacketType <> TQuicPacketType.OneRtt, 'nor acknowledged');
  end;
  Answer(TQuicSide.Server, True, 0);
  CheckCompletes;
  CheckTrue(FPair.Recorder(TQuicSide.Server).CountOf(TQuicTraceEventKind.PacketReceived,
    TQuicPacketSpace.ApplicationData) > 0, 'read after the verdict');
end;

procedure TTestQuicPeerVerdict.TestARejectUsesThePacketTypesOfTheHandshake;
var
  LFrom, LI: Int32;
  LPackets: TArray<TSupportQuicPacket>;
  LFrame: TQuicFrame;
begin
  ParkNull(TQuicSide.Server);
  LFrom := FPair.SentCount;
  Answer(TQuicSide.Server, False, 44);
  FPair.Flush;
  LPackets := nil;
  for LI := LFrom to FPair.SentCount - 1 do
    LPackets := TSupportQuicWire.Parse(FPair.Sent(LI).Data, TQuicSide.Client);
  // the server has Handshake and 1-RTT keys and no longer Initial keys (RFC 9000 10.2.3)
  CheckEquals(2, System.Length(LPackets), 'two packets');
  CheckTrue(TSupportQuicWire.TryFind(LPackets, TQuicPacketType.Handshake,
    TQuicFrameKind.ConnectionClose, LFrame), 'in Handshake');
  CheckEqualsUInt64($012C, LFrame.ErrorCode, 'the alert');
  CheckTrue(TSupportQuicWire.TryFind(LPackets, TQuicPacketType.OneRtt,
    TQuicFrameKind.ConnectionClose, LFrame), 'and 1-RTT');
end;

procedure TTestQuicPeerVerdict.ParkClientWith(AClientIdle, AServerIdle: UInt64;
  ADeadlineMs, ATlsDeadlineMs: Int32);
var
  LSetup: TSupportQuicSetup;
begin
  LSetup := ParkedNull(TQuicSide.Client);
  LSetup.MockClient.Options.VerdictDeadlineMs := ATlsDeadlineMs;
  LSetup.ClientTransport.WithMaxIdleTimeoutMs(AClientIdle).WithVerdictDeadlineMs(ADeadlineMs);
  LSetup.ServerTransport.WithMaxIdleTimeoutMs(AServerIdle);
  Park(LSetup, TQuicSide.Client);
end;

class function TTestQuicPeerVerdict.Bounded(ABudgetEnd,
  ADeadline: TQuicInstant): TQuicPeerVerdictBudget;
begin
  Result.Bounded := True;
  Result.BudgetEnd := ABudgetEnd;
  Result.Deadline := ADeadline;
end;

class function TTestQuicPeerVerdict.Unbounded: TQuicPeerVerdictBudget;
begin
  Result.Bounded := False;
  Result.BudgetEnd := 0;
  Result.Deadline := 0;
end;

procedure TTestQuicPeerVerdict.CheckBudget(AExpectedBudgetMs, AExpectedWindowMs: Int64);
var
  LVerdict: IQuicPeerVerdict;
begin
  LVerdict := Verdict(TQuicSide.Client);
  CheckEqualsUInt64(FParkedAt + UInt64(AExpectedBudgetMs) * 1000,
    LVerdict.Budget.BudgetEnd, 'B');
  CheckEqualsUInt64(FParkedAt + UInt64(AExpectedWindowMs) * 1000,
    LVerdict.Budget.Deadline, 'E');
  CheckEquals(Int32(AExpectedBudgetMs), LVerdict.Budget.RemainingMs(FParkedAt),
    'the budget at the park');
end;

procedure TTestQuicPeerVerdict.TestBudgetWithTheDefaults;
begin
  // idle 30 s, D = 10 s: the window is D plus a grace of a second
  ParkClientWith(30000, 30000, 10000, 0);
  CheckBudget(10000, 11000);
end;

procedure TTestQuicPeerVerdict.TestBudgetOfADeadlineOnly;
begin
  ParkClientWith(0, 0, 4000, 0);
  CheckBudget(4000, 5000);
end;

procedure TTestQuicPeerVerdict.TestBudgetNeverExceedsASmallDeadline;
begin
  ParkClientWith(0, 0, 500, 0);
  CheckBudget(500, 1500);
end;

procedure TTestQuicPeerVerdict.TestBudgetOfALargeDeadline;
begin
  // the grace is a tenth of D
  ParkClientWith(0, 0, 20000, 0);
  CheckBudget(20000, 22000);
end;

procedure TTestQuicPeerVerdict.TestBudgetInsideAShortIdleTimeout;
begin
  // H = 1500 - 60, and the grace half of it
  ParkClientWith(1500, 1500, 10000, 0);
  CheckBudget(720, 1440);
end;

procedure TTestQuicPeerVerdict.TestTheTlsDeadlineWins;
begin
  ParkClientWith(30000, 30000, 10000, 3000);
  CheckBudget(3000, 4000);
end;

procedure TTestQuicPeerVerdict.TestAPeerWithoutAnIdleTimeout;
begin
  // the server advertises none, so the client's 30 s apply: H = 30000 - 60, and the grace of
  // a tenth of D comes out of it
  ParkClientWith(30000, 0, 40000, 0);
  CheckBudget(25940, 29940);
  Answer(TQuicSide.Client, True, 0);
  CheckCompletes;
end;

procedure TTestQuicPeerVerdict.TestAnUnboundedPark;
var
  LVerdict: IQuicPeerVerdict;
  LDeadline: TQuicInstant;
  LResolver: IQuicPeerVerdictResolver;
  LFixed: TQuicFixedResolver;
  LContext: TQuicPeerVerdictContext;
  LBudget: TQuicPeerVerdictBudget;
  LAlert: Byte;
begin
  ParkClientWith(0, 0, 0, 0);
  LVerdict := Verdict(TQuicSide.Client);
  CheckFalse(LVerdict.Budget.Bounded, 'no bound');
  CheckEqualsUInt64(0, LVerdict.Budget.Deadline, 'no E');
  CheckEqualsUInt64(0, LVerdict.Budget.BudgetEnd, 'no B');
  CheckEquals(0, LVerdict.Budget.RemainingMs(FParkedAt + 1000000000), 'no bound');
  FPair.RunFor(60000000);
  CheckTrue(LVerdict.Awaiting, 'waits');
  CheckFalse(FPair.Client.NextTimeout(LDeadline), 'no timer once the probe is acknowledged');
  // a resolver is asked, not refused
  LResolver := TQuicFixedResolver.Create;
  LFixed := LResolver as TQuicFixedResolver;
  LFixed.Accept := True;
  LContext := TQuicPeerVerdicts.CaptureContext(FPair.Client, LBudget);
  CheckTrue(TQuicPeerVerdicts.Decide(LResolver, LContext, LBudget,
    FPair.Clock.Now, LAlert), 'accepted');
  CheckEquals(0, LFixed.SeenDeadlineMs, 'no bound passed on');
  Answer(TQuicSide.Client, True, 0);
  CheckCompletes;
end;

procedure TTestQuicPeerVerdict.TestAVeryLongPeerIdleTimeoutSaturates;
begin
  ParkClientWith(0, UInt64(4611686018427387903), 0, 0);
  // T = H = High(Int32) - PTO, and the grace of a second
  CheckBudget(Int64(High(Int32)) - HandshakePtoMs - 1000,
    Int64(High(Int32)) - HandshakePtoMs);
end;

procedure TTestQuicPeerVerdict.TestRealTlsDeadlineAboveTheIntegerRangeIsClamped;
var
  LSetup: TSupportQuicSetup;
  LVerdict: IQuicPeerVerdict;
begin
  LSetup := TSupportQuicTls.ParkingClientSetup(High(Cardinal), False);
  LSetup.ClientTransport.WithMaxIdleTimeoutMs(0);
  LSetup.ServerTransport.WithMaxIdleTimeoutMs(0);
  Park(LSetup, TQuicSide.Client);
  LVerdict := Verdict(TQuicSide.Client);
  // D = High(Int32), whose tenth is the grace
  CheckEquals(High(Int32) - High(Int32) div 10, LVerdict.Budget.RemainingMs(FParkedAt),
    'a budget within range');
end;

procedure TTestQuicPeerVerdict.TestRealSoftResolverAcceptsWithinAShortIdleTimeout;
var
  LSetup: TSupportQuicSetup;
  LResolver: IQuicPeerVerdictResolver;
  LContext: TQuicPeerVerdictContext;
  LBudget: TQuicPeerVerdictBudget;
  LAlert: Byte;
  LAccept: Boolean;
begin
  LSetup := TSupportQuicTls.ParkingClientSetup(0, False);
  LSetup.ClientTransport.WithMaxIdleTimeoutMs(1500);
  LSetup.ServerTransport.WithMaxIdleTimeoutMs(1500);
  Park(LSetup, TQuicSide.Client);
  LResolver := TSupportQuicTls.UnreachableSoftResolver;
  LContext := TQuicPeerVerdicts.CaptureContext(FPair.Client, LBudget);
  LAccept := TQuicPeerVerdicts.Decide(LResolver, LContext, LBudget,
    FPair.Clock.Now, LAlert);
  CheckTrue(LContext.DeadlineMs > 0, 'a budget is left');
  CheckTrue(LAccept, 'a soft checker accepts what it cannot learn');
  Answer(TQuicSide.Client, LAccept, LAlert);
  CheckCompletes;
end;

procedure TTestQuicPeerVerdict.TestRealSoftResolverStartedAfterTheBudgetAccepts;
var
  LSetup: TSupportQuicSetup;
  LResolver: IQuicPeerVerdictResolver;
  LContext: TQuicPeerVerdictContext;
  LBudget: TQuicPeerVerdictBudget;
  LAlert: Byte;
begin
  LSetup := TSupportQuicTls.ParkingClientSetup(0, False);
  Park(LSetup, TQuicSide.Client);
  LResolver := TSupportQuicTls.UnreachableSoftResolver;
  LContext := TQuicPeerVerdicts.CaptureContext(FPair.Client, LBudget);
  CheckTrue(TQuicPeerVerdicts.Decide(LResolver, LContext, LBudget, LBudget.BudgetEnd,
    LAlert), 'accepted between B and E');
  CheckEquals(1, LContext.DeadlineMs, 'one millisecond');
end;

procedure TTestQuicPeerVerdict.TestBudgetFormula;
const
  P = TQuicInstant(1000000);
  B = TQuicInstant(1500000);
  E = TQuicInstant(2500000);
begin
  CheckEquals(0, Unbounded.RemainingMs(P), 'unbounded');
  CheckEquals(0, Unbounded.RemainingMs(High(UInt64)), 'unbounded, any time');
  CheckEquals(500, Bounded(B, E).RemainingMs(P), 'at the park');
  CheckEquals(499, Bounded(B, E).RemainingMs(P + 500), 'rounded down');
  CheckEquals(1, Bounded(B, E).RemainingMs(B - 1), 'never 0 before B');
  CheckEquals(1, Bounded(B, E).RemainingMs(B), 'from B');
  CheckEquals(1, Bounded(B, E).RemainingMs(E - 1), 'until E');
  CheckEquals(-1, Bounded(B, E).RemainingMs(E), 'from E');
  CheckEquals(-1, Bounded(B, E).RemainingMs(High(UInt64)), 'no wrap past E');
end;

procedure TTestQuicPeerVerdict.TestBudgetOfAnEarlierClockIsClamped;
const
  // above High(Int32) milliseconds
  P = TQuicInstant(High(Int32)) * 2000;
begin
  CheckTrue(Bounded(P + 500000, P + 1500000).RemainingMs(P - 1000000) > 500,
    'more than the budget for an earlier clock');
  CheckEquals(High(Int32), Bounded(P + 500000, P + 1500000).RemainingMs(0),
    'clamped, never 0 or negative');
end;

procedure TTestQuicPeerVerdict.TestDecideWithoutAnAlertSendsCertificateUnknown;
var
  LResolver: IQuicPeerVerdictResolver;
  LContext: TQuicPeerVerdictContext;
  LBudget: TQuicPeerVerdictBudget;
  LAlert: Byte;
begin
  ParkNull(TQuicSide.Client);
  LResolver := TQuicFixedResolver.Create;
  LContext := TQuicPeerVerdicts.CaptureContext(FPair.Client, LBudget);
  CheckFalse(TQuicPeerVerdicts.Decide(LResolver, LContext, LBudget,
    FPair.Clock.Now, LAlert), 'rejected');
  CheckEquals(46, Integer(LAlert), 'preset');
  Answer(TQuicSide.Client, False, LAlert);
  CheckEqualsUInt64($012E, FPair.Client.Error.Code, 'the close');
end;

procedure TTestQuicPeerVerdict.TestDecideWithoutAResolver;
var
  LContext: TQuicPeerVerdictContext;
  LAlert: Byte;
begin
  LContext := Default(TQuicPeerVerdictContext);
  CheckFalse(TQuicPeerVerdicts.Decide(nil, LContext, Unbounded, 0, LAlert), 'rejected');
  CheckEquals(46, Integer(LAlert), 'certificate_unknown');
end;

procedure TTestQuicPeerVerdict.TestDecideAfterTheDeadlineDoesNotAsk;
var
  LResolver: IQuicPeerVerdictResolver;
  LFixed: TQuicFixedResolver;
  LContext: TQuicPeerVerdictContext;
  LAlert: Byte;
begin
  LResolver := TQuicFixedResolver.Create;
  LFixed := LResolver as TQuicFixedResolver;
  LFixed.Accept := True;
  LContext := Default(TQuicPeerVerdictContext);
  CheckFalse(TQuicPeerVerdicts.Decide(LResolver, LContext, Bounded(100, 200), 200, LAlert),
    'rejected');
  CheckEquals(0, LFixed.Calls, 'not asked');
  CheckEquals(46, Integer(LAlert), 'certificate_unknown');
end;

procedure TTestQuicPeerVerdict.TestDecideWithARaisingResolver;
var
  LResolver: IQuicPeerVerdictResolver;
  LFixed: TQuicFixedResolver;
  LContext: TQuicPeerVerdictContext;
  LAlert: Byte;
begin
  LResolver := TQuicFixedResolver.Create;
  LFixed := LResolver as TQuicFixedResolver;
  LFixed.Accept := True;
  LFixed.Raises := True;
  LContext := Default(TQuicPeerVerdictContext);
  CheckFalse(TQuicPeerVerdicts.Decide(LResolver, LContext, Unbounded, 0, LAlert), 'rejected');
  CheckEquals(80, Integer(LAlert), 'internal_error');
end;

procedure TTestQuicPeerVerdict.TestDecidePassesTheBudget;
var
  LResolver: IQuicPeerVerdictResolver;
  LFixed: TQuicFixedResolver;
  LContext: TQuicPeerVerdictContext;
  LAlert: Byte;
begin
  LResolver := TQuicFixedResolver.Create;
  LFixed := LResolver as TQuicFixedResolver;
  LFixed.Accept := True;
  LContext := Default(TQuicPeerVerdictContext);
  CheckTrue(TQuicPeerVerdicts.Decide(LResolver, LContext, Bounded(3000000, 4000000), 1000000,
    LAlert), 'accepted');
  CheckEquals(2000, LFixed.SeenDeadlineMs, 'the time left');
end;

procedure TTestQuicPeerVerdict.TestCaptureContext;
var
  LContext: TQuicPeerVerdictContext;
  LBudget: TQuicPeerVerdictBudget;
begin
  Park(TSupportQuicTls.ParkingServerSetup(0), TQuicSide.Server);
  LContext := TQuicPeerVerdicts.CaptureContext(FPair.Server, LBudget);
  CheckTrue(LContext.VerifyingClient, 'a server verifies a client');
  CheckEqualBytes('the client leaf',
    TSupportQuicTls.Field(TSupportQuicTls.ClientAuthChain, 'leaf_cert'), LContext.Chain[0]);
  CheckTrue(System.Length(LContext.ValidatedPath) >= 2, 'a path');
  CheckEquals('', LContext.HostName, 'no host name on a server');
  CheckEqualsUInt64(Verdict(TQuicSide.Server).Budget.Deadline, LBudget.Deadline, 'E');
  CheckEqualsUInt64(Verdict(TQuicSide.Server).Budget.BudgetEnd, LBudget.BudgetEnd, 'B');
  CheckTrue(LBudget.Bounded, 'bounded');
end;

procedure TTestQuicPeerVerdict.TestAChangedPathLeavesTheConnectionsOwn;
var
  LPath: TArray<TBytes>;
begin
  ParkNull(TQuicSide.Client);
  LPath := Verdict(TQuicSide.Client).ValidatedPath;
  CheckEqualBytes('the path', TBytes.Create($30), LPath[0]);
  LPath[0][0] := $FF;
  CheckEqualBytes('unchanged', TBytes.Create($30),
    Verdict(TQuicSide.Client).ValidatedPath[0]);
end;

procedure TTestQuicPeerVerdict.TestAChangedInfoChainLeavesThePeers;
var
  LChain: TArray<TBytes>;
begin
  ParkNull(TQuicSide.Client);
  LChain := FPair.Client.Info.PeerCertificates;
  CheckEqualBytes('the chain', TBytes.Create($30), LChain[0]);
  LChain[0][0] := $FF;
  CheckEqualBytes('unchanged', TBytes.Create($30), FPair.Client.Info.PeerCertificates[0]);
end;

procedure TTestQuicPeerVerdict.TestCaptureContextWithoutAParkRaises;
var
  LSetup: TSupportQuicSetup;
  LBudget: TQuicPeerVerdictBudget;
  LRaised: Boolean;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Connect;
  LRaised := False;
  try
    TQuicPeerVerdicts.CaptureContext(FPair.Client, LBudget);
  except
    on EQuicInvalidOperationException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'no park');
end;

procedure TTestQuicPeerVerdict.TestAParkedServerAcknowledgesTheHandshakeAtOnce;
var
  LFrame: TQuicFrame;
  LI: Int32;
  LFound: Boolean;
begin
  ParkNull(TQuicSide.Server);
  LFound := False;
  for LI := 0 to FPair.SentCount - 1 do
    if (FPair.Sent(LI).Towards = TQuicSide.Client) and (FPair.Sent(LI).SentAt = FParkedAt) then
      LFound := LFound or TSupportQuicWire.TryFind(TSupportQuicWire.Parse(FPair.Sent(LI).Data,
        TQuicSide.Client), TQuicPacketType.Handshake, TQuicFrameKind.Ack, LFrame);
  CheckTrue(LFound, 'in the instant it parked');
end;

function TTestQuicPeerVerdict.HandshakeDataSentToClient: UInt64;
var
  LI, LJ, LK: Int32;
  LPackets: TArray<TSupportQuicPacket>;
  LFrame: TQuicFrame;
begin
  Result := 0;
  for LI := 0 to FPair.SentCount - 1 do
  begin
    if FPair.Sent(LI).Towards <> TQuicSide.Client then
      Continue;
    LPackets := TSupportQuicWire.Parse(FPair.Sent(LI).Data, TQuicSide.Client);
    for LJ := 0 to System.Length(LPackets) - 1 do
      for LK := 0 to System.Length(LPackets[LJ].Frames) - 1 do
      begin
        LFrame := LPackets[LJ].Frames[LK];
        if (LPackets[LJ].PacketType = TQuicPacketType.Handshake) and
          (LFrame.Kind = TQuicFrameKind.Crypto) and
          (LFrame.Offset + UInt64(LFrame.DataLength) > Result) then
          Result := LFrame.Offset + UInt64(LFrame.DataLength);
      end;
  end;
end;

procedure TTestQuicPeerVerdict.TestDataBufferedWhileParkedIsBounded;
var
  LSetup: TSupportQuicSetup;
  LI: Int32;
  LEnd: UInt64;
  LFrames: TArray<TQuicFrame>;
begin
  LSetup := ParkedNull(TQuicSide.Client);
  LSetup.ClientTransport.WithCryptoBufferLimit(4096);
  Park(LSetup, TQuicSide.Client);
  // where the server's Handshake data ends
  LEnd := HandshakeDataSentToClient;
  CheckTrue(LEnd > 0, 'data was sent');
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Crypto);
  LFrames[0].DataLength := 1000;
  for LI := 0 to 4 do
  begin
    LFrames[0].Offset := LEnd + UInt64(1000 * LI);
    FPair.Deliver(TQuicSide.Client, TSupportQuicWire.Forge(TQuicSide.Client,
      TQuicPacketType.Handshake, UInt64(100 + LI), LFrames, RepeatByte(0, 1000), 0));
    if LI < 3 then
      CheckTrue(FPair.Client.State < TQuicConnectionState.Closing, 'within the buffer');
  end;
  // CRYPTO_BUFFER_EXCEEDED
  CheckEqualsUInt64($0D, FPair.Client.Error.Code, 'past the buffer');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicPeerVerdict);
{$ELSE}
  RegisterTest(TTestQuicPeerVerdict.Suite);
{$ENDIF FPC}

end.
