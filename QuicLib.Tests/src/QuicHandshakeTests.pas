{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicHandshakeTests;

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
  QlpQuicVersions,
  QlpQuicWriter,
  QlpQuicPacketHeader,
  QlpCoalescedDatagram,
  QlpQuicRetryPacket,
  QlpQuicTransportErrorCodes,
  QlpRetryIntegrity,
  QlpQuicFrame,
  QlpQuicTransportParameters,
  QlpIQuicCryptoProvider,
  QlpIQuicTls,
  QlpQuicTraceTypes,
  QlpQuicConnectionTypes,
  QlpIQuicDatagrams,
  MockQuicCrypto,
  MockQuicTls,
  SupportQuicCrypto,
  SupportQuicPair,
  SupportQuicWire,
  SupportQuicTls,
  QuicLibTestBase;

type
  /// <summary>Handshakes between two connections over the simulated link, with null TLS and
  /// crypto and with the default backends.</summary>
  TTestQuicHandshake = class(TQuicLibTestCaseBase)
  strict private
    function NewPair(AReal: Boolean): TSupportQuicPair;
    procedure CheckEstablished(APair: TSupportQuicPair; const AName: string);
    procedure CheckCompletes(AReal: Boolean; const AAlpn: TBytes);
    procedure CheckPingIsAcknowledged(AReal: Boolean);
    // established and quiet, the client's last packet an ACK frame alone
    function NewPairOwingNothing(out AAckOnly: UInt64): TSupportQuicPair;
    // the first ACK frame of the server's datagram AIndex
    function TryServerAck(APair: TSupportQuicPair; AIndex: Int32;
      out AAck: TQuicFrame): Boolean;
    // the handshake fails: ASide closes with ACode, and the other side learns it
    procedure CheckFails(ASetup: TSupportQuicSetup; ASide: TQuicSide; ACode: UInt64);
    function NewSetup(AReal: Boolean): TSupportQuicSetup;
    // a handshake with these version lists, which must end in AExpected on both sides
    procedure CheckVersion(AReal: Boolean; AClientVersion: UInt32;
      const AClientVersions, AServerVersions: TArray<UInt32>; AExpected: UInt32;
      ALoseServerFlight: Boolean);
    function ClientParameters(AChosenVersion: UInt32; const ACid: TBytes): TBytes;
    function RetryPacket(const AProvider: IQuicCryptoProvider; const AOriginalDcid,
      AScid, AToken: TBytes): TBytes;
    function RetryPacketTo(const AProvider: IQuicCryptoProvider; const AOriginalDcid, ADcid,
      AScid, AToken: TBytes): TBytes;
    // a client whose first Initial the test holds; AOriginalDcid is the id it sent it to
    procedure StartARetriedConnection(out ASetup: TSupportQuicSetup; out APair: TSupportQuicPair;
      out AOriginalDcid: TBytes);
    procedure CheckARetryIsDropped(APair: TSupportQuicPair; const ARetry: TBytes;
      const AName: string);
  published
    procedure TestNullHandshakeCompletes;
    procedure TestRealHandshakeCompletes;
    procedure TestARealServerKnowsTheNameTheClientOffered;
    procedure TestANullServerKnowsTheNameTheClientOffered;
    procedure TestTheCipherSuiteIsKnownOnceTheHandshakeCompletes;
    procedure TestNullPingIsAcknowledged;
    procedure TestRealPingIsAcknowledged;
    procedure TestManyAcknowledgmentOnlyPacketsEndInAPing;
    procedure TestAPingAlsoAcknowledgesAnAckOnlyPacket;
    procedure TestDataAlsoAcknowledgesAnAckOnlyPacket;
    procedure TestAnUnowedAckGoesOnceARoundTripAndOnlyForNewPackets;
    procedure TestEveryProbeTakesTheAck;
    procedure TestFullDatagramPacketsKeepRoomForTheAck;
    procedure TestTheKeepAlivePingsAcknowledgeTheClientsAckOnlyPackets;
    procedure TestRealSelectionFailureAtTheContinueClosesAtOnce;
    procedure TestNullSelectionFailureAtTheContinueClosesAtOnce;
    procedure TestRealServerWithoutAProtocolCloses;
    procedure TestAHandshakeThroughAHelloRetryRequestCompletes;
    procedure TestAServerWithoutAProtocolBehindAHelloRetryRequestCloses;
    procedure TestNullClientWithoutAProtocolCloses;
    procedure TestRealClientWithoutTransportParameters;
    procedure TestRealServerWithoutTransportParameters;
    procedure TestNullClientWithoutTransportParameters;
    procedure TestNullServerWithoutTransportParameters;
    procedure TestWrongSourceConnectionIdIsAParameterError;
    procedure TestForeignChosenVersionIsAVersionError;
    procedure TestRealUpgradeFromVersionOneToTwo;
    procedure TestRealUpgradeFromVersionTwoToOne;
    procedure TestNullUpgradeWithTheServerFlightLost;
    procedure TestNoUpgradeWhenTheClientOffersOneVersion;
    procedure TestRetryRestartsTheInitialSpace;
    procedure TestARetryIsTakenOnlyOnce;
    procedure TestTheLargestRetryTokenAnInitialTakesIsSent;
    procedure TestARetryTokenThatLeavesNoRoomEndsTheAttempt;
    procedure TestARetryWithAWrongTagIsDropped;
    procedure TestARetryNamingTheOriginalIdAsItsSourceIsDropped;
    procedure TestARetryAfterAServerInitialIsDropped;
    procedure TestARetryToAnotherConnectionIdIsDropped;
  end;

implementation

{ TTestQuicHandshake }

function TTestQuicHandshake.NewPair(AReal: Boolean): TSupportQuicPair;
var
  LSetup: TSupportQuicSetup;
begin
  if AReal then
    LSetup := TSupportQuicTls.NewSetup
  else
    LSetup := TSupportQuicSetup.CreateMock;
  try
    Result := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
end;

procedure TTestQuicHandshake.CheckEstablished(APair: TSupportQuicPair; const AName: string);
begin
  CheckTrue(APair.Handshake(5000000), AName + ': completes');
  CheckTrue(APair.Saw(TQuicSide.Client, TQuicConnectionEventKind.HandshakeComplete),
    AName + ': client completed');
  CheckTrue(APair.Saw(TQuicSide.Server, TQuicConnectionEventKind.HandshakeComplete),
    AName + ': server completed');
  CheckTrue(APair.Saw(TQuicSide.Server, TQuicConnectionEventKind.HandshakeDataReady),
    AName + ': server continued');
  CheckTrue(APair.Saw(TQuicSide.Server, TQuicConnectionEventKind.HandshakeConfirmed),
    AName + ': server confirmed');
  CheckFalse(APair.Saw(TQuicSide.Client, TQuicConnectionEventKind.ConnectionLost),
    AName + ': client open');
end;

procedure TTestQuicHandshake.CheckCompletes(AReal: Boolean; const AAlpn: TBytes);
var
  LPair: TSupportQuicPair;
begin
  LPair := NewPair(AReal);
  try
    LPair.Connect;
    CheckEstablished(LPair, 'handshake');
    CheckEqualBytes('client protocol', AAlpn, LPair.Client.Info.Alpn);
    CheckEqualBytes('server protocol', AAlpn, LPair.Server.Info.Alpn);
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshake.CheckPingIsAcknowledged(AReal: Boolean);
var
  LPair: TSupportQuicPair;
  LBefore: Int32;
begin
  LPair := NewPair(AReal);
  try
    LPair.Connect;
    CheckEstablished(LPair, 'handshake');
    LPair.RunFor(1000000);
    CheckEquals(0, LPair.Client.Info.BytesInFlight, 'nothing in flight before');
    LBefore := LPair.Recorder(TQuicSide.Server).CountOf(TQuicTraceEventKind.PacketReceived,
      TQuicPacketSpace.ApplicationData);
    LPair.Client.Ping;
    LPair.Flush;
    CheckTrue(LPair.Client.Info.BytesInFlight > 0, 'a packet is in flight');
    LPair.RunFor(1000000);
    CheckTrue(LPair.Recorder(TQuicSide.Server).CountOf(TQuicTraceEventKind.PacketReceived,
      TQuicPacketSpace.ApplicationData) > LBefore, 'the server received it');
    CheckEquals(0, LPair.Client.Info.BytesInFlight, 'acknowledged');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshake.TestNullHandshakeCompletes;
begin
  // "mock"
  CheckCompletes(False, DecodeHex('6d6f636b'));
end;

procedure TTestQuicHandshake.TestRealHandshakeCompletes;
begin
  CheckCompletes(True, TSupportQuicTls.Alpn[0]);
end;

procedure TTestQuicHandshake.TestARealServerKnowsTheNameTheClientOffered;
var
  LPair: TSupportQuicPair;
begin
  LPair := NewPair(True);
  try
    LPair.Connect;
    CheckEquals(TSupportQuicPair.ServerName, LPair.Client.Info.ServerName, 'the client''s own');
    CheckEstablished(LPair, 'handshake');
    CheckEquals(TSupportQuicPair.ServerName, LPair.Server.Info.ServerName, 'what was offered');
    CheckEquals(TSupportQuicPair.ServerName, LPair.Client.Info.ServerName, 'the client''s own');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshake.TestANullServerKnowsTheNameTheClientOffered;
var
  LSetup: TSupportQuicSetup;
  LPair: TSupportQuicPair;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LSetup.MockClient.Options.OfferServerName := True;
    LPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  try
    LPair.Connect;
    CheckEstablished(LPair, 'handshake');
    CheckEquals(TSupportQuicPair.ServerName, LPair.Server.Info.ServerName, 'what was offered');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshake.TestTheCipherSuiteIsKnownOnceTheHandshakeCompletes;
var
  LPair: TSupportQuicPair;
  LSuite: UInt16;
begin
  LPair := NewPair(True);
  try
    LPair.Connect;
    CheckEquals(0, LPair.Client.Info.CipherSuite, 'none yet');
    CheckEstablished(LPair, 'handshake');
    LSuite := LPair.Client.Info.CipherSuite;
    // the three TLS 1.3 suites QUIC uses (RFC 8446 B.4)
    CheckTrue((LSuite >= $1301) and (LSuite <= $1303), 'a TLS 1.3 suite');
    CheckEquals(LSuite, LPair.Server.Info.CipherSuite, 'both ends name it');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshake.TestNullPingIsAcknowledged;
begin
  CheckPingIsAcknowledged(False);
end;

procedure TTestQuicHandshake.TestRealPingIsAcknowledged;
begin
  CheckPingIsAcknowledged(True);
end;

procedure TTestQuicHandshake.TestManyAcknowledgmentOnlyPacketsEndInAPing;
var
  LPair: TSupportQuicPair;
  LPackets: TArray<TSupportQuicPacket>;
  LI, LJ, LFrom, LAckOnly, LWithPing: Int32;
begin
  LPair := NewPair(False);
  try
    LPair.Connect;
    CheckEstablished(LPair, 'handshake');
    LPair.RunFor(1000000);
    LFrom := LPair.SentCount;
    for LI := 1 to 12 do
    begin
      LPair.Client.Ping;
      LPair.RunFor(100000);
    end;
    LAckOnly := 0;
    LWithPing := 0;
    for LI := LFrom to LPair.SentCount - 1 do
    begin
      if (LPair.Sent(LI).Towards <> TQuicSide.Client) or (LWithPing > 0) then
        Continue;
      LPackets := TSupportQuicWire.Parse(LPair.Sent(LI).Data, TQuicSide.Client);
      for LJ := 0 to System.Length(LPackets) - 1 do
        if TSupportQuicWire.Has(LPackets[LJ], TQuicFrameKind.Ping) then
          Inc(LWithPing)
        else if TSupportQuicWire.Has(LPackets[LJ], TQuicFrameKind.Ack) then
          Inc(LAckOnly);
    end;
    CheckEquals(1, LWithPing, 'the server asks for an acknowledgment (RFC 9000 13.2.4)');
    CheckTrue((LAckOnly >= 6) and (LAckOnly <= 8), 'after its run of ACK-only packets');
  finally
    LPair.Free;
  end;
end;

function TTestQuicHandshake.NewPairOwingNothing(out AAckOnly: UInt64): TSupportQuicPair;
var
  LPackets: TArray<TSupportQuicPacket>;
  LSetup: TSupportQuicSetup;
  LI: Int32;
begin
  LSetup := NewSetup(False);
  try
    LSetup.ClientTransport.WithMaxDatagramFrameSize(65535);
    LSetup.WithoutPathMtu;
    Result := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  Result.Link.Delay := 15000;
  Result.Connect;
  CheckEstablished(Result, 'handshake');
  Result.RunFor(1000000);
  Result.Server.Ping;
  Result.RunFor(1000000);
  LI := Result.SentCount - 1;
  CheckTrue(Result.Sent(LI).Towards = TQuicSide.Server, 'the client sent last');
  LPackets := TSupportQuicWire.Parse(Result.Sent(LI).Data, TQuicSide.Server);
  CheckTrue(TSupportQuicWire.Has(LPackets[0], TQuicFrameKind.Ack) and
    not TSupportQuicWire.Has(LPackets[0], TQuicFrameKind.Ping), 'an acknowledgment alone');
  AAckOnly := LPackets[0].PacketNumber;
end;

function TTestQuicHandshake.TryServerAck(APair: TSupportQuicPair; AIndex: Int32;
  out AAck: TQuicFrame): Boolean;
begin
  Result := TSupportQuicWire.TryFind(TSupportQuicWire.Parse(APair.Sent(AIndex).Data,
    TQuicSide.Client), TQuicPacketType.OneRtt, TQuicFrameKind.Ack, AAck);
end;

procedure TTestQuicHandshake.TestAPingAlsoAcknowledgesAnAckOnlyPacket;
var
  LPair: TSupportQuicPair;
  LAck: TQuicFrame;
  LAckOnly: UInt64;
  LFrom: Int32;
begin
  LPair := NewPairOwingNothing(LAckOnly);
  try
    LFrom := LPair.SentCount;
    LPair.Server.Ping;
    LPair.Flush;
    CheckEquals(LFrom + 1, LPair.SentCount, 'one datagram');
    CheckTrue(TryServerAck(LPair, LFrom, LAck), 'with an ACK (RFC 9000 13.2)');
    CheckEqualsUInt64(LAckOnly, LAck.LargestAcknowledged, 'of the ACK-only packet');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshake.TestDataAlsoAcknowledgesAnAckOnlyPacket;
var
  LPair: TSupportQuicPair;
  LPackets: TArray<TSupportQuicPacket>;
  LAck: TQuicFrame;
  LAckOnly: UInt64;
  LFrom: Int32;
begin
  LPair := NewPairOwingNothing(LAckOnly);
  try
    LFrom := LPair.SentCount;
    CheckTrue(LPair.Transfer(TQuicSide.Server, TSupportQuicPair.Pattern(20000, 1), 5000000),
      'arrives');
    LPackets := TSupportQuicWire.Parse(LPair.Sent(LFrom).Data, TQuicSide.Client);
    CheckTrue(TSupportQuicWire.Has(LPackets[0], TQuicFrameKind.Stream), 'data first');
    // the data fills the packet, which keeps room for the ACK
    CheckTrue(TryServerAck(LPair, LFrom, LAck), 'with an ACK');
    CheckEqualsUInt64(LAckOnly, LAck.LargestAcknowledged, 'of the ACK-only packet');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshake.TestAnUnowedAckGoesOnceARoundTripAndOnlyForNewPackets;
var
  LPair: TSupportQuicPair;
  LAck: TQuicFrame;
  LAckOnly: UInt64;
  LFrom: Int32;

  // a packet of PADDING alone, which calls for no acknowledgment
  procedure Inject(ANumber: UInt64);
  begin
    LPair.InjectFrom(TQuicSide.Server, LPair.ClientAddress, TSupportQuicWire.Forge(
      TQuicSide.Server, TQuicPacketType.OneRtt, ANumber, nil, nil, 100));
  end;

begin
  LPair := NewPairOwingNothing(LAckOnly);
  try
    // the client never hears of the numbers it did not send
    LPair.Link.Block(TQuicSide.Client, True);
    Inject(LAckOnly + 1);
    LFrom := LPair.SentCount;
    LPair.Flush;
    CheckEquals(LFrom, LPair.SentCount, 'no packet of its own (RFC 9000 13.2.1)');
    LPair.Server.Ping;
    LPair.Flush;
    CheckTrue(TryServerAck(LPair, LFrom, LAck), 'the first PING acknowledges it');

    Inject(LAckOnly + 2);
    LFrom := LPair.SentCount;
    LPair.Server.Ping;
    LPair.Flush;
    CheckEquals(LFrom + 1, LPair.SentCount, 'a PING at once');
    CheckFalse(TryServerAck(LPair, LFrom, LAck), 'an ACK went within the round trip');

    // a round trip later, and before a probe timeout
    LPair.RunFor(40000);
    LFrom := LPair.SentCount;
    LPair.Server.Ping;
    LPair.Flush;
    CheckTrue(TryServerAck(LPair, LFrom, LAck), 'a round trip later');
    CheckEqualsUInt64(LAckOnly + 2, LAck.LargestAcknowledged, 'of the later packet');
    // nothing has arrived since; no probe timeout is due this soon
    LPair.RunFor(40000);
    LFrom := LPair.SentCount;
    LPair.Server.Ping;
    LPair.Flush;
    CheckEquals(LFrom + 1, LPair.SentCount, 'a PING');
    CheckFalse(TryServerAck(LPair, LFrom, LAck), 'nothing new has arrived since');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshake.TestEveryProbeTakesTheAck;
var
  LPair: TSupportQuicPair;
  LAck: TQuicFrame;
  LAckOnly: UInt64;
  LFrom, LI: Int32;
begin
  LPair := NewPairOwingNothing(LAckOnly);
  try
    LPair.Link.Block(TQuicSide.Client, True);
    LFrom := LPair.SentCount;
    LPair.Server.Ping;
    LPair.RunFor(2000000);
    CheckTrue(LPair.SentCount - LFrom >= 5, 'the PING and two pairs of probes');
    // the first PING reports it; the probes repeat it, any of which may be the one to arrive
    for LI := LFrom to LPair.SentCount - 1 do
      CheckTrue(TryServerAck(LPair, LI, LAck), 'an ACK in every one');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshake.TestFullDatagramPacketsKeepRoomForTheAck;
const
  // two of these fill a packet to within the size of an ACK frame
  Length = 583;
var
  LPair: TSupportQuicPair;
  LPackets: TArray<TSupportQuicPacket>;
  LDatagrams: IQuicDatagrams;
  LAck: TQuicFrame;
  LAckOnly: UInt64;
  LFrom, LI, LCount: Int32;
begin
  LPair := NewPairOwingNothing(LAckOnly);
  try
    LDatagrams := LPair.Server.Datagrams;
    for LI := 1 to 4 do
      CheckTrue(LDatagrams.TrySend(TSupportQuicPair.Pattern(Length, 1), 0, Length) =
        TQuicDatagramSendResult.Queued, 'queued');
    LDatagrams := nil;
    LFrom := LPair.SentCount;
    LPair.Flush;
    LPackets := TSupportQuicWire.Parse(LPair.Sent(LFrom).Data, TQuicSide.Client);
    LCount := 0;
    for LI := 0 to System.Length(LPackets[0].Frames) - 1 do
      if LPackets[0].Frames[LI].Kind = TQuicFrameKind.Datagram then
        Inc(LCount);
    CheckEquals(1, LCount, 'the second waits');
    CheckTrue(TryServerAck(LPair, LFrom, LAck), 'with an ACK');
    CheckEqualsUInt64(LAckOnly, LAck.LargestAcknowledged, 'of the ACK-only packet');
    // the ACK has gone: the next packet takes two
    LPackets := TSupportQuicWire.Parse(LPair.Sent(LFrom + 1).Data, TQuicSide.Client);
    LCount := 0;
    for LI := 0 to System.Length(LPackets[0].Frames) - 1 do
      if LPackets[0].Frames[LI].Kind = TQuicFrameKind.Datagram then
        Inc(LCount);
    CheckEquals(2, LCount, 'nothing kept free then');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshake.TestTheKeepAlivePingsAcknowledgeTheClientsAckOnlyPackets;
var
  LSetup: TSupportQuicSetup;
  LPair: TSupportQuicPair;
  LPackets: TArray<TSupportQuicPacket>;
  LI, LFrom, LUnacked, LPings, LMissed: Int32;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LSetup.ServerTransport.WithKeepAliveIntervalMs(250);
    LPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  try
    LPair.Link.Delay := 15000;
    LPair.Connect;
    CheckEstablished(LPair, 'handshake');
    LPair.RunFor(1000000);
    LFrom := LPair.SentCount;
    LPair.RunFor(3000000);
    LUnacked := 0;
    LPings := 0;
    LMissed := 0;
    for LI := LFrom to LPair.SentCount - 1 do
    begin
      LPackets := TSupportQuicWire.Parse(LPair.Sent(LI).Data, LPair.Sent(LI).Towards);
      if LPair.Sent(LI).Towards = TQuicSide.Server then
      begin
        if not TSupportQuicWire.Has(LPackets[0], TQuicFrameKind.Ping) then
          Inc(LUnacked);
      end
      else
      begin
        if TSupportQuicWire.Has(LPackets[0], TQuicFrameKind.Ping) then
          Inc(LPings);
        if TSupportQuicWire.Has(LPackets[0], TQuicFrameKind.Ack) then
          LUnacked := 0
        else if LUnacked > 0 then
          Inc(LMissed);
      end;
    end;
    CheckTrue(LPings >= 10, 'keep-alive PINGs');
    CheckEquals(0, LMissed, 'none leaves the client''s ACK-only packets unacknowledged');
  finally
    LPair.Free;
  end;
end;

function TTestQuicHandshake.NewSetup(AReal: Boolean): TSupportQuicSetup;
begin
  if AReal then
    Result := TSupportQuicTls.NewSetup
  else
    Result := TSupportQuicSetup.CreateMock;
end;

procedure TTestQuicHandshake.CheckFails(ASetup: TSupportQuicSetup; ASide: TQuicSide;
  ACode: UInt64);
var
  LPair: TSupportQuicPair;
  LError: TQuicConnectionError;
begin
  try
    LPair := ASetup.NewPair;
  finally
    ASetup.Free;
  end;
  try
    LPair.Connect;
    CheckFalse(LPair.Handshake(5000000), 'it does not complete');
    LPair.RunFor(100000);
    LError := LPair.Connection(ASide).Error;
    CheckEquals(Ord(TQuicConnectionErrorKind.TransportLocal), Ord(LError.Kind), 'closed');
    CheckEqualsUInt64(ACode, LError.Code, 'the code');
    CheckEquals(1, LPair.Recorder(ASide).Count(TQuicTraceEventKind.ConnectionClosed),
      'one ConnectionClosed');
    CheckTrue(LPair.Connection(ASide.Peer) <> nil, 'the other side exists');
    CheckEqualsUInt64(ACode, LPair.Connection(ASide.Peer).Error.Code, 'and it learns the code');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshake.TestRealSelectionFailureAtTheContinueClosesAtOnce;
var
  LPair: TSupportQuicPair;
  LSetup: TSupportQuicSetup;
begin
  LSetup := TSupportQuicTls.NoCommonSignatureSetup;
  try
    LPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  try
    LPair.Connect;
    // one step brings the ClientHello to the server
    LPair.Step;
    CheckTrue(LPair.Server.State = TQuicConnectionState.Closing, 'at once');
    // handshake_failure
    CheckEqualsUInt64($0128, LPair.Server.Error.Code, 'CRYPTO_ERROR');
    LPair.RunFor(100000);
    CheckEqualsUInt64($0128, LPair.Client.Error.Code, 'the client learns it');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshake.TestNullSelectionFailureAtTheContinueClosesAtOnce;
var
  LSetup: TSupportQuicSetup;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  // bad_certificate
  LSetup.MockServer.Options.FailAtContinue := 42;
  CheckFails(LSetup, TQuicSide.Server, $012A);
end;

procedure TTestQuicHandshake.TestRealServerWithoutAProtocolCloses;
begin
  CheckFails(TSupportQuicTls.NoProtocolSetup, TQuicSide.Server, $0178);
end;

procedure TTestQuicHandshake.TestAHandshakeThroughAHelloRetryRequestCompletes;
var
  LSetup: TSupportQuicSetup;
  LPair: TSupportQuicPair;
  LSide: TQuicSide;
begin
  LSetup := TSupportQuicTls.HelloRetrySetup(True);
  try
    LPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  try
    LPair.Connect;
    while LPair.Server = nil do
      CheckTrue(LPair.Step, 'the ClientHello arrives');
    CheckFalse(LPair.Saw(TQuicSide.Server, TQuicConnectionEventKind.HandshakeDataReady),
      'the retry comes first');
    CheckEstablished(LPair, 'retried');
    CheckEquals(1, LPair.EventCount(TQuicSide.Server,
      TQuicConnectionEventKind.HandshakeDataReady), 'once');
    CheckEqualBytes('client protocol', TSupportQuicTls.Alpn[0], LPair.Client.Info.Alpn);
    CheckEqualBytes('server protocol', TSupportQuicTls.Alpn[0], LPair.Server.Info.Alpn);
    for LSide := Low(TQuicSide) to High(TQuicSide) do
      CheckTrue(LPair.Transfer(LSide, TSupportQuicPair.Pattern(20000, 5), 5000000),
        'data arrives');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshake.TestAServerWithoutAProtocolBehindAHelloRetryRequestCloses;
var
  LSetup: TSupportQuicSetup;
  LPair: TSupportQuicPair;
  LSide: TQuicSide;
begin
  LSetup := TSupportQuicTls.HelloRetrySetup(False);
  try
    LPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  try
    LPair.Connect;
    while LPair.Server = nil do
      CheckTrue(LPair.Step, 'the ClientHello arrives');
    CheckTrue(LPair.Server.State = TQuicConnectionState.Handshaking, 'the retry comes first');
    CheckFalse(LPair.Handshake(5000000), 'it does not complete');
    LPair.RunFor(100000);
    for LSide := Low(TQuicSide) to High(TQuicSide) do
      CheckEqualsUInt64($0178, LPair.Connection(LSide).Error.Code, 'both sides');
    CheckEquals(Ord(TQuicConnectionErrorKind.TransportLocal),
      Ord(LPair.Server.Error.Kind), 'refused by the server');
    CheckFalse(LPair.Saw(TQuicSide.Server, TQuicConnectionEventKind.HandshakeDataReady),
      'nothing to report');
    CheckEquals(0, LPair.Recorder(TQuicSide.Server).CountOf(TQuicTraceEventKind.PacketSent,
      TQuicPacketSpace.Handshake), 'no handshake data sent');
    CheckEquals(0, LPair.Recorder(TQuicSide.Server).CountOf(TQuicTraceEventKind.PacketSent,
      TQuicPacketSpace.ApplicationData), 'no application data sent');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshake.TestNullClientWithoutAProtocolCloses;
var
  LSetup: TSupportQuicSetup;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  LSetup.MockClient.Options.NoAlpn := True;
  CheckFails(LSetup, TQuicSide.Client, $0178);
end;

procedure TTestQuicHandshake.TestRealClientWithoutTransportParameters;
begin
  CheckFails(TSupportQuicTls.NewSetup(TSupportQuicBareTls.Create as IQuicTlsClientFactory,
    TSupportQuicTls.ServerFactory(TSupportQuicTls.ServerBuilder(
    TSupportQuicTls.EcP256Chain))), TQuicSide.Server, $016D);
end;

procedure TTestQuicHandshake.TestRealServerWithoutTransportParameters;
begin
  CheckFails(TSupportQuicTls.NewSetup(TSupportQuicTls.ClientFactory(
    TSupportQuicTls.ClientBuilder(TSupportQuicTls.EcP256Chain)),
    TSupportQuicBareTls.Create as IQuicTlsServerFactory), TQuicSide.Client, $016D);
end;

procedure TTestQuicHandshake.TestNullClientWithoutTransportParameters;
var
  LSetup: TSupportQuicSetup;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  LSetup.MockClient.Options.OmitParameters := True;
  CheckFails(LSetup, TQuicSide.Server, $016D);
end;

procedure TTestQuicHandshake.TestNullServerWithoutTransportParameters;
var
  LSetup: TSupportQuicSetup;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  LSetup.MockServer.Options.OmitParameters := True;
  CheckFails(LSetup, TQuicSide.Client, $016D);
end;

function TTestQuicHandshake.ClientParameters(AChosenVersion: UInt32;
  const ACid: TBytes): TBytes;
var
  LParameters: TQuicTransportParameters;
begin
  LParameters := TQuicTransportParameters.CreateDefault;
  LParameters.HasInitialSourceConnectionId := True;
  LParameters.InitialSourceConnectionId := ACid;
  LParameters.HasVersionInformation := True;
  LParameters.VersionInformation.ChosenVersion := AChosenVersion;
  LParameters.VersionInformation.AvailableVersions := TArray<UInt32>.Create(AChosenVersion);
  Result := LParameters.Encode(TQuicSide.Client);
end;

procedure TTestQuicHandshake.TestWrongSourceConnectionIdIsAParameterError;
var
  LSetup: TSupportQuicSetup;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  LSetup.MockClient.Options.Parameters := ClientParameters(TQuicVersions.V1,
    TBytes.Create(1, 2, 3, 4, 5, 6, 7, 8));
  CheckFails(LSetup, TQuicSide.Server, $08);
end;

procedure TTestQuicHandshake.TestForeignChosenVersionIsAVersionError;
var
  LSetup: TSupportQuicSetup;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  // the client's first flight is in version 1
  LSetup.MockClient.Options.Parameters := ClientParameters(TQuicVersions.V2,
    TSupportQuicWire.Cid(TQuicSide.Client));
  CheckFails(LSetup, TQuicSide.Server, $11);
end;

procedure TTestQuicHandshake.CheckVersion(AReal: Boolean; AClientVersion: UInt32;
  const AClientVersions, AServerVersions: TArray<UInt32>; AExpected: UInt32;
  ALoseServerFlight: Boolean);
var
  LSetup: TSupportQuicSetup;
  LPair: TSupportQuicPair;
begin
  LSetup := NewSetup(AReal);
  try
    LSetup.ClientVersion := AClientVersion;
    LSetup.ClientEndpoint.WithSupportedVersions(AClientVersions);
    LSetup.ServerEndpoint.WithSupportedVersions(AServerVersions);
    LPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  try
    if ALoseServerFlight then
      LPair.LoseBurst(TQuicSide.Client, 0);
    LPair.Connect;
    CheckTrue(LPair.Handshake(30000000), 'completes');
    CheckTrue(LPair.Client.Info.Version = AExpected, 'the client''s version');
    CheckTrue(LPair.Server.Info.Version = AExpected, 'the server''s version');
    LPair.Client.Ping;
    LPair.RunFor(1000000);
    CheckEquals(0, LPair.Client.Info.BytesInFlight, 'a PING is acknowledged');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshake.TestRealUpgradeFromVersionOneToTwo;
begin
  CheckVersion(True, TQuicVersions.V1,
    TArray<UInt32>.Create(TQuicVersions.V1, TQuicVersions.V2),
    TArray<UInt32>.Create(TQuicVersions.V2, TQuicVersions.V1), TQuicVersions.V2, False);
end;

procedure TTestQuicHandshake.TestRealUpgradeFromVersionTwoToOne;
begin
  CheckVersion(True, TQuicVersions.V2,
    TArray<UInt32>.Create(TQuicVersions.V2, TQuicVersions.V1),
    TArray<UInt32>.Create(TQuicVersions.V1, TQuicVersions.V2), TQuicVersions.V1, False);
end;

procedure TTestQuicHandshake.TestNullUpgradeWithTheServerFlightLost;
begin
  CheckVersion(False, TQuicVersions.V1,
    TArray<UInt32>.Create(TQuicVersions.V1, TQuicVersions.V2),
    TArray<UInt32>.Create(TQuicVersions.V2, TQuicVersions.V1), TQuicVersions.V2, True);
end;

procedure TTestQuicHandshake.TestNoUpgradeWhenTheClientOffersOneVersion;
begin
  CheckVersion(True, TQuicVersions.V1, TArray<UInt32>.Create(TQuicVersions.V1),
    TArray<UInt32>.Create(TQuicVersions.V2, TQuicVersions.V1), TQuicVersions.V1, False);
end;

function TTestQuicHandshake.RetryPacket(const AProvider: IQuicCryptoProvider;
  const AOriginalDcid, AScid, AToken: TBytes): TBytes;
begin
  Result := RetryPacketTo(AProvider, AOriginalDcid, TSupportQuicWire.Cid(TQuicSide.Client),
    AScid, AToken);
end;

function TTestQuicHandshake.RetryPacketTo(const AProvider: IQuicCryptoProvider;
  const AOriginalDcid, ADcid, AScid, AToken: TBytes): TBytes;
var
  LBuffer, LTag: TBytes;
  LWriter: TQuicWriter;
begin
  LBuffer := nil;
  SetLength(LBuffer, 200 + System.Length(AToken));
  LWriter := TQuicWriter.Create(LBuffer, 0, System.Length(LBuffer));
  CheckTrue(TQuicRetryPacket.TryWriteWithoutTag(LWriter, TQuicVersions.V1, 0, ADcid, AScid,
    AToken), 'written');
  Result := System.Copy(LBuffer, 0, LWriter.Position);
  LTag := TRetryIntegrity.ComputeTag(AProvider, TQuicVersions.V1, AOriginalDcid, Result);
  Result := ConcatBytes(Result, LTag);
end;

procedure TTestQuicHandshake.TestRetryRestartsTheInitialSpace;
var
  LSetup: TSupportQuicSetup;
  LPair: TSupportQuicPair;
  LFirst, LSecond: TArray<TSupportQuicPacket>;
  LScid, LToken: TBytes;
  LFrame: TQuicFrame;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  try
    LPair.Link.Block(TQuicSide.Server, True);
    LPair.Connect;
    LPair.Flush;
    LFirst := TSupportQuicWire.Parse(LPair.Sent(0).Data, TQuicSide.Server);
    LScid := RepeatByte($77, 8);
    LToken := TBytes.Create(9, 8, 7, 6);
    LPair.Deliver(TQuicSide.Client, RetryPacket(TMockQuicCryptoProvider.Create
      as IQuicCryptoProvider, LFirst[0].Dcid, LScid, LToken));
    LPair.Flush;
    CheckEquals(2, LPair.SentCount, 'one more datagram');
    CheckTrue(System.Length(LPair.Sent(1).Data) >= 1200, 'padded');
    LSecond := TSupportQuicWire.Parse(LPair.Sent(1).Data, TQuicSide.Server);
    CheckEqualBytes('the Retry''s source ID', LScid, LSecond[0].Dcid);
    CheckEqualBytes('the token', LToken, LSecond[0].Token);
    CheckEqualsUInt64(LFirst[0].PacketNumber + 1, LSecond[0].PacketNumber,
      'the numbering goes on (RFC 9000 17.2.5.3)');
    CheckTrue(TSupportQuicWire.TryFind(LSecond, TQuicPacketType.Initial,
      TQuicFrameKind.Crypto, LFrame), 'the ClientHello');
    CheckEqualsUInt64(0, LFrame.Offset, 'from the start');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshake.TestARetryIsTakenOnlyOnce;
var
  LSetup: TSupportQuicSetup;
  LPair: TSupportQuicPair;
  LFirst: TArray<TSupportQuicPacket>;
  LProvider: IQuicCryptoProvider;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  try
    LPair.Link.Block(TQuicSide.Server, True);
    LPair.Connect;
    LPair.Flush;
    LFirst := TSupportQuicWire.Parse(LPair.Sent(0).Data, TQuicSide.Server);
    LProvider := TMockQuicCryptoProvider.Create as IQuicCryptoProvider;
    LPair.Deliver(TQuicSide.Client, RetryPacket(LProvider, LFirst[0].Dcid, RepeatByte($77, 8),
      TBytes.Create(1)));
    LPair.Deliver(TQuicSide.Client, RetryPacket(LProvider, LFirst[0].Dcid, RepeatByte($66, 8),
      TBytes.Create(2)));
    CheckEquals(1, LPair.Recorder(TQuicSide.Client).CountDetail(
      TQuicTraceEventKind.PacketDropped, 'retry'), 'the second is dropped');
    // the Initial that follows goes to the source id of the first Retry, not the second
    LPair.Flush;
    LFirst := TSupportQuicWire.Parse(LPair.Sent(LPair.SentCount - 1).Data, TQuicSide.Server);
    CheckEqualBytes('the id of the first Retry', RepeatByte($77, 8), LFirst[0].Dcid);
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshake.TestTheLargestRetryTokenAnInitialTakesIsSent;
var
  LSetup: TSupportQuicSetup;
  LPair: TSupportQuicPair;
  LOriginal, LToken: TBytes;
  LSecond: TArray<TSupportQuicPacket>;
begin
  StartARetriedConnection(LSetup, LPair, LOriginal);
  try
    // 1200 bytes less the header with two IDs of 8 bytes and the longest packet number, the
    // token's own length, 32 bytes of payload and the tag
    LToken := RepeatByte(7, 1121);
    LPair.Deliver(TQuicSide.Client, RetryPacket(TMockQuicCryptoProvider.Create
      as IQuicCryptoProvider, LOriginal, RepeatByte($77, 8), LToken));
    LPair.Flush;
    LSecond := TSupportQuicWire.Parse(LPair.Sent(LPair.SentCount - 1).Data, TQuicSide.Server);
    CheckEqualBytes('the token', LToken, LSecond[0].Token);
    CheckTrue(LPair.Client.State = TQuicConnectionState.Handshaking, 'the attempt goes on');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshake.TestARetryTokenThatLeavesNoRoomEndsTheAttempt;
var
  LSetup: TSupportQuicSetup;
  LPair: TSupportQuicPair;
  LOriginal: TBytes;
  LSent: Int32;
begin
  StartARetriedConnection(LSetup, LPair, LOriginal);
  try
    LSent := LPair.SentCount;
    LPair.Deliver(TQuicSide.Client, RetryPacket(TMockQuicCryptoProvider.Create
      as IQuicCryptoProvider, LOriginal, RepeatByte($77, 8), RepeatByte(7, 1122)));
    CheckTrue(LPair.Client.State = TQuicConnectionState.Drained, 'over at once');
    CheckEquals(Ord(TQuicConnectionErrorKind.TransportLocal),
      Ord(LPair.Client.Error.Kind), 'ended by this side');
    CheckEqualsUInt64(TQuicTransportErrorCodes.ProtocolViolation, LPair.Client.Error.Code);
    CheckTrue(System.Length(LPair.Client.Error.Reason) > 0, 'with the reason');
    LPair.Flush;
    CheckEquals(1, LPair.EventCount(TQuicSide.Client,
      TQuicConnectionEventKind.ConnectionLost), 'the host is told');
    CheckEquals(LSent, LPair.SentCount, 'nothing is sent');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshake.StartARetriedConnection(out ASetup: TSupportQuicSetup;
  out APair: TSupportQuicPair; out AOriginalDcid: TBytes);
var
  LFirst: TArray<TSupportQuicPacket>;
begin
  ASetup := TSupportQuicSetup.CreateMock;
  try
    APair := ASetup.NewPair;
  finally
    ASetup.Free;
  end;
  APair.Link.Block(TQuicSide.Server, True);
  APair.Connect;
  APair.Flush;
  LFirst := TSupportQuicWire.Parse(APair.Sent(0).Data, TQuicSide.Server);
  AOriginalDcid := LFirst[0].Dcid;
end;

procedure TTestQuicHandshake.CheckARetryIsDropped(APair: TSupportQuicPair;
  const ARetry: TBytes; const AName: string);
begin
  APair.Deliver(TQuicSide.Client, ARetry);
  CheckEquals(1, APair.Recorder(TQuicSide.Client).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'retry'), AName + ': dropped');
  CheckEquals(0, APair.Recorder(TQuicSide.Client).CountDetail(
    TQuicTraceEventKind.PacketReceived, 'retry'), AName + ': not taken');
end;

procedure TTestQuicHandshake.TestARetryNamingTheOriginalIdAsItsSourceIsDropped;
var
  LSetup: TSupportQuicSetup;
  LPair: TSupportQuicPair;
  LOriginal: TBytes;
  LProvider: IQuicCryptoProvider;
begin
  StartARetriedConnection(LSetup, LPair, LOriginal);
  try
    LProvider := TMockQuicCryptoProvider.Create as IQuicCryptoProvider;
    // RFC 9000 17.2.5.1: a Retry whose Source Connection ID is the one the client sent to
    CheckARetryIsDropped(LPair, RetryPacket(LProvider, LOriginal, LOriginal, TBytes.Create(1)),
      'the original id');
    // another source id is taken
    LPair.Deliver(TQuicSide.Client, RetryPacket(LProvider, LOriginal, RepeatByte($77, 8),
      TBytes.Create(1)));
    CheckEquals(1, LPair.Recorder(TQuicSide.Client).CountDetail(
      TQuicTraceEventKind.PacketReceived, 'retry'), 'a proper Retry is taken');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshake.TestARetryToAnotherConnectionIdIsDropped;
var
  LSetup: TSupportQuicSetup;
  LPair: TSupportQuicPair;
  LOriginal: TBytes;
  LProvider: IQuicCryptoProvider;
begin
  StartARetriedConnection(LSetup, LPair, LOriginal);
  try
    LProvider := TMockQuicCryptoProvider.Create as IQuicCryptoProvider;
    // the Destination Connection ID is the client's own, whatever the tag says
    CheckARetryIsDropped(LPair, RetryPacketTo(LProvider, LOriginal, RepeatByte($33, 8),
      RepeatByte($77, 8), TBytes.Create(1)), 'another destination');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshake.TestARetryAfterAServerInitialIsDropped;
var
  LSetup: TSupportQuicSetup;
  LPair: TSupportQuicPair;
  LOriginal: TBytes;
  LProvider: IQuicCryptoProvider;
  LFrom, LI: Int32;
  LWalk: TCoalescedDatagram;
  LHeader: TQuicPacketHeader;
  LInitial: TBytes;
begin
  StartARetriedConnection(LSetup, LPair, LOriginal);
  try
    LProvider := TMockQuicCryptoProvider.Create as IQuicCryptoProvider;
    // the server takes the Initial and answers; its Initial reaches the client
    LPair.Link.Block(TQuicSide.Server, False);
    LPair.Link.Block(TQuicSide.Client, True);
    LFrom := LPair.SentCount;
    LPair.Deliver(TQuicSide.Server, LPair.Sent(0).Data);
    LPair.Flush;
    CheckTrue(LPair.SentCount > LFrom, 'the server answers');
    // only the Initial packet of its answer: the Handshake one that follows it would make the
    // client discard its Initial space, which drops a Retry as well
    LInitial := nil;
    for LI := LFrom to LPair.SentCount - 1 do
      if (LPair.Sent(LI).Towards = TQuicSide.Client) and (LInitial = nil) then
      begin
        LWalk := TCoalescedDatagram.Create(LPair.Sent(LI).Data, 0,
          System.Length(LPair.Sent(LI).Data),
          System.Length(TSupportQuicWire.Cid(TQuicSide.Client)));
        CheckTrue(LWalk.TryNext(LHeader), 'the first packet');
        CheckEquals(Ord(TQuicPacketType.Initial), Ord(LHeader.PacketType), 'an Initial');
        LInitial := CopySpan(LPair.Sent(LI).Data, LHeader.PacketOffset, LHeader.PacketLength);
      end;
    LPair.Deliver(TQuicSide.Client, LInitial);
    CheckTrue(LPair.Recorder(TQuicSide.Client).CountDetail(TQuicTraceEventKind.PacketReceived,
      'initial') > 0, 'the client took the Initial of the server');
    // RFC 9000 17.2.5.2: a Retry after an Initial of the server is discarded
    // from an ID other than the one the server's Initial named, so that only its being late
    // can drop it
    CheckARetryIsDropped(LPair, RetryPacket(LProvider, LOriginal, RepeatByte($66, 8),
      TBytes.Create(1)), 'late');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicHandshake.TestARetryWithAWrongTagIsDropped;
var
  LSetup: TSupportQuicSetup;
  LPair: TSupportQuicPair;
  LRetry: TBytes;
  LProvider: IQuicCryptoProvider;
begin
  // real crypto, which can tell a wrong tag
  LSetup := TSupportQuicSetup.Create(TSupportQuicCrypto.Provider,
    TMockQuicTlsClientFactory.Create as IQuicTlsClientFactory,
    TMockQuicTlsServerFactory.Create as IQuicTlsServerFactory);
  try
    LPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  try
    LPair.Link.Block(TQuicSide.Server, True);
    LPair.Connect;
    LPair.Flush;
    LProvider := TSupportQuicCrypto.Provider;
    LRetry := RetryPacket(LProvider, RepeatByte($55, 8), RepeatByte($77, 8),
      TBytes.Create(1));
    LPair.Deliver(TQuicSide.Client, LRetry);
    CheckEquals(1, LPair.Recorder(TQuicSide.Client).CountDetail(
      TQuicTraceEventKind.PacketDropped, 'retry'), 'dropped: made for another connection ID');
    LPair.Flush;
    CheckEquals(1, LPair.SentCount, 'nothing new is sent');
  finally
    LPair.Free;
  end;
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicHandshake);
{$ELSE}
  RegisterTest(TTestQuicHandshake.Suite);
{$ENDIF FPC}

end.
