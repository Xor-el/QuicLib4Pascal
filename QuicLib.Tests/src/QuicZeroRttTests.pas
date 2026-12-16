{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicZeroRttTests;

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
  QlpQuicConnectionHandle,
  QlpQuicVersions,
  QlpQuicPacketHeader,
  QlpCoalescedDatagram,
  QlpQuicFrame,
  QlpQuicTransportErrorCodes,
  QlpQuicTransportParameters,
  QlpQuicTraceTypes,
  QlpQuicConnectionTypes,
  QlpIQuicConnection,
  QlpIQuicStreams,
  QlpQuicConnection,
  QlpQuicEndpointTypes,
  QlpEarlyDataContext,
  SupportQuicCrypto,
  SupportQuicPair,
  SupportQuicWire,
  SupportQuicTls,
  SupportQuicEndpoint,
  SupportQuicLinkSimulator,
  QuicLibTestBase;

type
  /// <summary>0-RTT sent and received (RFC 9001 4.6, RFC 9000 7.4.1).</summary>
  TTestQuicZeroRtt = class(TQuicLibTestCaseBase)
  strict private
  var
    FSetup: TSupportQuicSetup;
    FPair: TSupportQuicPair;
    FWorld: TSupportQuicEndpointWorld;
    // a first connection of FSetup, whose ticket the client keeps
    procedure Earn;
    // a second connection with a delay on the link, whose ClientHello has not been sent
    procedure Resume;
    // opens a unidirectional stream of the client and writes AData and the end of it
    function SendEarly(const AData: TBytes): UInt64;
    function Count(ASide: TQuicSide; AKind: TQuicTraceEventKind;
      const ADetail: string): Int32;
    // a pair of null TLS whose first connection earned a ticket
    procedure NewMockPair(APadding: Int32);
    // the client's datagrams of its first flight, which are not delivered
    function FirstFlight(const AData: TBytes; out AId: UInt64): TArray<TBytes>;
    procedure CheckBuffering(ARejected: Boolean);
    // a resumed client that holds the server's parameters but not yet its Finished
    procedure ResumeWithASplitServerFlight;
    // the same over a lossy link, with one of the 0-RTT datagrams missing
    procedure CheckLossyBuffering(ARejected: Boolean; ASeed: Int32);
    // a server without an application protocol refuses a client whose 0-RTT it would take
    procedure CheckNoProtocol(APadding: Int32);
    // a forged 0-RTT packet to a server that has no keys for it
    procedure CheckNoKeys(ANumber: UInt64; const AName: string);
    procedure CheckForbiddenFrame(AKind: TQuicFrameKind; const AName: string);
  protected
    procedure TearDown; override;
  published
    procedure TestZeroRttDataArrivesBeforeTheHandshakeCompletes;
    procedure TestAnInitialAcknowledgmentWaitsForTheWindow;
    procedure TestZeroRttComesRightAfterTheInitialPacketOfADatagram;
    procedure TestZeroRttOverALossyLink;
    procedure TestAZeroRttPacketLostAfterTheHandshakeIsTracedAsOne;
    procedure TestTheServerMarksTheEarlyRangeOfAStream;
    procedure TestZeroRttThatOvertakesTheClientHelloIsBuffered;
    procedure TestBufferedZeroRttIsDiscardedWhenRejected;
    procedure TestTheEarlyPacketBufferBoundsZeroRtt;
    procedure TestBufferedZeroRttOverALossyLink;
    procedure TestNoZeroRttIsReadWithoutAProtocol;
    procedure TestZeroRttInAnotherVersionIsDropped;
    procedure TestZeroRttWithoutKeysIsDroppedOnceTheServerDecided;
    procedure TestCryptoInZeroRttIsAProtocolViolation;
    procedure TestAnAcknowledgmentInZeroRttIsAProtocolViolation;
    procedure TestAForgedZeroRttPacketIsCounted;
    procedure TestZeroRttIsAcceptedAfterARetry;
    procedure TestAnUpgradedClientUsesZeroRttOnItsNextConnection;
    procedure TestResumptionDataIsKeptWithTheTicket;
    procedure TestAServerKeepsNoResumptionData;
    procedure TestTheEarlyDataContextEncodingRoundTrips;
    procedure TestZeroRttKeepsTheRememberedLimitsUntilTheHandshakeCompletes;
    procedure TestEveryLimitReducedIsReported;
  end;

implementation

{ TTestQuicZeroRtt }

procedure TTestQuicZeroRtt.TearDown;
begin
  FreeAndNil(FWorld);
  FreeAndNil(FPair);
  FreeAndNil(FSetup);
  inherited TearDown;
end;

procedure TTestQuicZeroRtt.Earn;
begin
  FPair := FSetup.NewPair;
  try
    FPair.Connect;
    CheckTrue(FPair.Handshake(5000000), 'the first connection');
    FPair.RunFor(500000);
    CheckEquals(Ord(TQuicEarlyDataState.NotAttempted), Ord(FPair.Client.Info.EarlyData),
      'nothing to offer yet');
  finally
    FreeAndNil(FPair);
  end;
end;

procedure TTestQuicZeroRtt.Resume;
begin
  FPair := FSetup.NewPair;
  FPair.Link.Delay := 10000;
  FPair.Connect;
end;

function TTestQuicZeroRtt.SendEarly(const AData: TBytes): UInt64;
var
  LStreams: IQuicStreams;
begin
  LStreams := FPair.Client.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, Result),
    'a stream before the handshake');
  CheckEquals(System.Length(AData), LStreams.Write(Result, AData, 0, System.Length(AData)),
    'all taken');
  LStreams.Finish(Result);
  LStreams := nil;
end;

function TTestQuicZeroRtt.Count(ASide: TQuicSide; AKind: TQuicTraceEventKind;
  const ADetail: string): Int32;
begin
  Result := FPair.Recorder(ASide).CountDetail(AKind, ADetail);
end;

procedure TTestQuicZeroRtt.TestZeroRttDataArrivesBeforeTheHandshakeCompletes;
var
  LData, LReceived: TBytes;
  LId, LAccepted: UInt64;
  LStreams: IQuicStreams;
  LFinished: Boolean;
  LCount: Int32;
begin
  FSetup := TSupportQuicTls.EarlyDataSetup;
  Earn;
  Resume;
  LData := TSupportQuicPair.Pattern(3000, 7);
  CheckEquals(Ord(TQuicEarlyDataState.Pending), Ord(FPair.Client.Info.EarlyData), 'pending');
  LId := SendEarly(LData);
  // the first flight reaches the server, and nothing of its answer the client yet
  while (FPair.Server = nil) or (Count(TQuicSide.Server, TQuicTraceEventKind.PacketReceived,
    '0rtt') < 3) do
    CheckTrue(FPair.Step, 'the 0-RTT packets arrive');
  CheckTrue(FPair.Server.State = TQuicConnectionState.Handshaking, 'not complete yet');
  CheckEquals(Ord(TQuicEarlyDataState.Accepted), Ord(FPair.Server.Info.EarlyData),
    'accepted');
  LStreams := FPair.Server.Streams;
  CheckTrue(LStreams.TryAccept(TQuicStreamDirection.Unidirectional, LAccepted), 'a stream');
  CheckEqualsUInt64(LId, LAccepted, 'the client''s');
  LReceived := nil;
  SetLength(LReceived, 4000);
  LCount := LStreams.Read(LId, LReceived, 0, System.Length(LReceived), LFinished);
  CheckTrue(LFinished, 'all of it');
  SetLength(LReceived, LCount);
  CheckEqualBytes('the data', LData, LReceived);
  LStreams := nil;

  CheckTrue(FPair.Handshake(5000000), 'completes');
  FPair.RunFor(500000);
  CheckEquals(Ord(TQuicEarlyDataState.Accepted), Ord(FPair.Client.Info.EarlyData),
    'the client knows');
  CheckTrue(FPair.Client.Info.Resumed, 'resumed');
  CheckFalse(FPair.Saw(TQuicSide.Client, TQuicConnectionEventKind.EarlyDataRejected),
    'no rejection');
  CheckEquals(1, Count(TQuicSide.Client, TQuicTraceEventKind.KeyDiscarded, '0rtt'),
    'the client discards its 0-RTT keys');
  CheckEquals(1, Count(TQuicSide.Server, TQuicTraceEventKind.KeyDiscarded, '0rtt'),
    'and the server');
  CheckEqualsUInt64(0, UInt64(FPair.Client.Info.BytesInFlight), 'all acknowledged');
  CheckTrue(FPair.Transfer(TQuicSide.Client, TSupportQuicPair.Pattern(20000, 1), 5000000),
    'then 1-RTT data');
end;

procedure TTestQuicZeroRtt.TestAnInitialAcknowledgmentWaitsForTheWindow;
var
  LFrames: TArray<TQuicFrame>;
  LFrame: TQuicFrame;
  LI, LSent: Int32;
  LAcknowledged: Boolean;
begin
  NewMockPair(0);
  Resume;
  SendEarly(TSupportQuicPair.Pattern(100000, 9));
  FPair.Link.Block(TQuicSide.Server, True);
  FPair.RunFor(100000);
  CheckTrue(FPair.Client.Info.BytesInFlight + 1200 > FPair.Client.Info.CongestionWindow,
    'the window is full');
  LSent := FPair.SentCount;
  // an Initial packet of the server that elicits an acknowledgment and frees no room
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  FPair.Deliver(TQuicSide.Client, TSupportQuicWire.Forge(TQuicSide.Client,
    TQuicPacketType.Initial, 0, LFrames, nil, 1200));
  FPair.Flush;
  CheckEquals(LSent, FPair.SentCount, 'no acknowledgment beyond the window');
  // the probe timeout stays armed, and its probe carries the acknowledgment
  FPair.RunFor(2000000);
  LAcknowledged := False;
  for LI := LSent to FPair.SentCount - 1 do
    LAcknowledged := LAcknowledged or TSupportQuicWire.TryFind(TSupportQuicWire.Parse(
      FPair.Sent(LI).Data, TQuicSide.Server), TQuicPacketType.Initial, TQuicFrameKind.Ack,
      LFrame);
  CheckTrue(LAcknowledged, 'sent with a probe');
end;

procedure TTestQuicZeroRtt.TestZeroRttOverALossyLink;
var
  LData, LReceived: TBytes;
  LId: UInt64;
  LSeeds: TSupportQuicLossySeeds;
  LSeed, LRuns, LAccepted: Int32;
begin
  LRuns := 0;
  LAccepted := 0;
  LSeeds := TSupportQuicLossySeeds.Create(12);
  while LSeeds.Next(LSeed) do
  begin
    Inc(LRuns);
    FreeAndNil(FPair);
    FreeAndNil(FSetup);
    FSetup := TSupportQuicTls.EarlyDataSetup;
    // every other time with an application context larger than TLS takes
    if Odd(LSeed) then
      FSetup.EarlyDataContext := TSupportQuicPair.Pattern(1000, 5);
    Earn;
    FSetup.Seed := UInt64(LSeed);
    Resume;
    FPair.Link.LossPercent := 15;
    FPair.Link.ReorderPercent := 20;
    FPair.Link.DuplicatePercent := 10;
    LData := TSupportQuicPair.Pattern(8000, Byte(LSeed));
    LId := SendEarly(LData);
    CheckTrue(FPair.Receive(TQuicSide.Server, LId, System.Length(LData), 60000000, LReceived),
      Format('seed %d: arrives', [LSeed]));
    CheckEqualBytes(Format('seed %d: unchanged', [LSeed]), LData, LReceived);
    CheckTrue(FPair.Handshake(60000000), Format('seed %d: completes', [LSeed]));
    CheckTrue(FPair.Client.State = TQuicConnectionState.Established, 'open');
    if FPair.Client.Info.EarlyData = TQuicEarlyDataState.Accepted then
      Inc(LAccepted);
    LSeeds.Ran(FPair.Link.LostCount > 0);
  end;
  CheckEquals(LRuns, LAccepted, 'a lossy link does not reject 0-RTT');
end;

procedure TTestQuicZeroRtt.TestAZeroRttPacketLostAfterTheHandshakeIsTracedAsOne;
var
  LFlight: TArray<TBytes>;
  LEvent: TQuicTraceEvent;
  LData, LReceived: TBytes;
  LId: UInt64;
  LI, LEarly: Int32;
begin
  // the two Initial datagrams arrive and no 0-RTT one after them
  NewMockPair(1500);
  LData := TSupportQuicPair.Pattern(3000, 3);
  LFlight := FirstFlight(LData, LId);
  FPair.Deliver(TQuicSide.Server, LFlight[0]);
  FPair.Deliver(TQuicSide.Server, LFlight[1]);
  CheckTrue(FPair.Handshake(5000000), 'completes');
  CheckEquals(0, FPair.Recorder(TQuicSide.Client).Count(TQuicTraceEventKind.PacketLost),
    'nothing lost before completion');
  CheckTrue(FPair.Receive(TQuicSide.Server, LId, System.Length(LData), 5000000, LReceived),
    'the data');
  FPair.RunFor(1000000);
  LEarly := 0;
  for LI := 0 to FPair.Recorder(TQuicSide.Client).Count(TQuicTraceEventKind.PacketLost) - 1 do
  begin
    LEvent := FPair.Recorder(TQuicSide.Client).Event(TQuicTraceEventKind.PacketLost, LI);
    if LEvent.PacketType = TQuicPacketType.ZeroRtt then
      Inc(LEarly);
    CheckTrue(LEvent.Reason in [TQuicTraceReason.ReorderingThreshold,
      TQuicTraceReason.TimeThreshold], 'a threshold');
  end;
  CheckTrue(LEarly > 0, '0-RTT packets lost');
end;

procedure TTestQuicZeroRtt.TestTheServerMarksTheEarlyRangeOfAStream;
var
  LStreams, LSender: IQuicStreams;
  LEarly, LLate: TBytes;
  LId, LAccepted: UInt64;
begin
  FSetup := TSupportQuicTls.EarlyDataSetup;
  Earn;
  Resume;
  LEarly := TSupportQuicPair.Pattern(500, 1);
  LLate := TSupportQuicPair.Pattern(700, 2);
  LSender := FPair.Client.Streams;
  CheckTrue(LSender.TryOpen(TQuicStreamDirection.Bidirectional, LId), 'a stream');
  CheckEquals(500, LSender.Write(LId, LEarly, 0, 500), 'early');
  CheckTrue(FPair.Handshake(5000000), 'completes');
  CheckEquals(700, LSender.Write(LId, LLate, 0, 700), 'late');
  LSender.Finish(LId);
  LSender := nil;
  FPair.RunFor(500000);
  LStreams := FPair.Server.Streams;
  CheckTrue(LStreams.TryAccept(TQuicStreamDirection.Bidirectional, LAccepted), 'accepted');
  CheckEqualsUInt64(500, LStreams.EarlyDataEnd(LId), 'only what came in 0-RTT');
  LStreams := nil;
  // a client receives no 0-RTT
  CheckEqualsUInt64(0, FPair.Client.Streams.EarlyDataEnd(LId), 'the client');
end;

procedure TTestQuicZeroRtt.NewMockPair(APadding: Int32);
begin
  FreeAndNil(FPair);
  FreeAndNil(FSetup);
  FSetup := TSupportQuicSetup.CreateMock;
  FSetup.EarlyData := True;
  FSetup.MockServer.Options.IssueTickets := True;
  FSetup.MockClient.Options.OfferEarlyData := True;
  Earn;
  FSetup.MockClient.Options.HelloPadding := APadding;
end;

function TTestQuicZeroRtt.FirstFlight(const AData: TBytes; out AId: UInt64): TArray<TBytes>;
var
  LI: Int32;
begin
  Resume;
  AId := SendEarly(AData);
  FPair.Link.Block(TQuicSide.Server, True);
  FPair.Flush;
  Result := nil;
  SetLength(Result, FPair.SentCount);
  for LI := 0 to FPair.SentCount - 1 do
    Result[LI] := FPair.Sent(LI).Data;
  FPair.Link.Block(TQuicSide.Server, False);
end;

procedure TTestQuicZeroRtt.CheckBuffering(ARejected: Boolean);
var
  LFlight: TArray<TBytes>;
  LData, LReceived: TBytes;
  LId: UInt64;
  LI: Int32;
begin
  // a ClientHello over two datagrams, the second one arriving after the 0-RTT packets
  NewMockPair(1500);
  FSetup.MockServer.Options.RejectEarlyData := ARejected;
  LData := TSupportQuicPair.Pattern(3000, 3);
  LFlight := FirstFlight(LData, LId);
  CheckTrue(System.Length(LFlight) >= 4, 'two Initial datagrams and more of 0-RTT');
  FPair.Deliver(TQuicSide.Server, LFlight[0]);
  for LI := 2 to System.Length(LFlight) - 1 do
    FPair.Deliver(TQuicSide.Server, LFlight[LI]);
  CheckEquals(0, Count(TQuicSide.Server, TQuicTraceEventKind.PacketReceived, '0rtt'),
    'held while the ClientHello is incomplete');
  FPair.Deliver(TQuicSide.Server, LFlight[1]);
  if ARejected then
  begin
    CheckEquals(0, Count(TQuicSide.Server, TQuicTraceEventKind.PacketReceived, '0rtt'),
      'never processed');
    CheckEquals(System.Length(LFlight) - 1,
      Count(TQuicSide.Server, TQuicTraceEventKind.PacketDropped, 'no keys'), 'discarded');
    CheckTrue(FPair.Handshake(5000000), 'completes');
    CheckTrue(FPair.Saw(TQuicSide.Client, TQuicConnectionEventKind.EarlyDataRejected),
      'the client learns');
    Exit;
  end;
  CheckEquals(System.Length(LFlight) - 1,
    Count(TQuicSide.Server, TQuicTraceEventKind.PacketReceived, '0rtt'), 'then processed');
  CheckTrue(FPair.Receive(TQuicSide.Server, LId, System.Length(LData), 5000000, LReceived),
    'the data');
  CheckEqualBytes('unchanged', LData, LReceived);
end;

procedure TTestQuicZeroRtt.TestZeroRttThatOvertakesTheClientHelloIsBuffered;
begin
  CheckBuffering(False);
end;

procedure TTestQuicZeroRtt.TestBufferedZeroRttIsDiscardedWhenRejected;
begin
  CheckBuffering(True);
end;

procedure TTestQuicZeroRtt.TestTheEarlyPacketBufferBoundsZeroRtt;
var
  LFlight: TArray<TBytes>;
  LId: UInt64;
  LI: Int32;
begin
  NewMockPair(1500);
  FSetup.ServerTransport.WithMaxBufferedEarlyPackets(2);
  LFlight := FirstFlight(TSupportQuicPair.Pattern(5000, 3), LId);
  CheckTrue(System.Length(LFlight) >= 5, 'enough 0-RTT datagrams');
  FPair.Deliver(TQuicSide.Server, LFlight[0]);
  for LI := 2 to System.Length(LFlight) - 1 do
    FPair.Deliver(TQuicSide.Server, LFlight[LI]);
  CheckEquals(System.Length(LFlight) - 4,
    Count(TQuicSide.Server, TQuicTraceEventKind.PacketDropped, 'early buffer full'),
    'only two are held');
end;

procedure TTestQuicZeroRtt.CheckLossyBuffering(ARejected: Boolean; ASeed: Int32);
var
  LFlight: TArray<TBytes>;
  LData, LReceived: TBytes;
  LStreams: IQuicStreams;
  LName: string;
  LId: UInt64;
  LI, LMissing: Int32;
begin
  LName := Format('seed %d, rejected %d', [ASeed, Ord(ARejected)]);
  NewMockPair(1500);
  FSetup.MockServer.Options.RejectEarlyData := ARejected;
  FSetup.Seed := UInt64(ASeed);
  LData := TSupportQuicPair.Pattern(5000, Byte(ASeed));
  LFlight := FirstFlight(LData, LId);
  CheckTrue(System.Length(LFlight) >= 5, LName + ': enough datagrams');
  FPair.Link.LossPercent := 15;
  FPair.Link.ReorderPercent := 20;
  FPair.Link.DuplicatePercent := 10;
  LMissing := 2 + ASeed mod (System.Length(LFlight) - 2);
  FPair.Deliver(TQuicSide.Server, LFlight[0]);
  for LI := 2 to System.Length(LFlight) - 1 do
    if LI <> LMissing then
      FPair.Deliver(TQuicSide.Server, LFlight[LI]);
  CheckEquals(0, Count(TQuicSide.Server, TQuicTraceEventKind.PacketReceived, '0rtt'),
    LName + ': held');
  FPair.Deliver(TQuicSide.Server, LFlight[1]);
  if ARejected then
  begin
    CheckTrue(FPair.Handshake(60000000), LName + ': completes');
    CheckEquals(1, FPair.EventCount(TQuicSide.Client,
      TQuicConnectionEventKind.EarlyDataRejected), LName + ': rejected');
    CheckEquals(0, Count(TQuicSide.Server, TQuicTraceEventKind.PacketReceived, '0rtt'),
      LName + ': never processed');
    LStreams := FPair.Client.Streams;
    CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'opened again');
    CheckEquals(5000, LStreams.Write(LId, LData, 0, 5000), 'written');
    LStreams.Finish(LId);
    LStreams := nil;
  end
  else
    CheckTrue(Count(TQuicSide.Server, TQuicTraceEventKind.PacketReceived, '0rtt') > 0,
      LName + ': then processed');
  CheckTrue(FPair.Receive(TQuicSide.Server, LId, 5000, 60000000, LReceived),
    LName + ': the data');
  CheckEqualBytes(LName + ': unchanged', LData, LReceived);
  CheckTrue(FPair.Handshake(60000000), LName + ': completes');
  CheckEquals(not ARejected, FPair.Client.Info.EarlyData = TQuicEarlyDataState.Accepted,
    LName + ': outcome');
end;

procedure TTestQuicZeroRtt.TestBufferedZeroRttOverALossyLink;
var
  LSeeds: TSupportQuicLossySeeds;
  LSeed: Int32;
  LRejected: Boolean;
begin
  for LRejected := False to True do
  begin
    LSeeds := TSupportQuicLossySeeds.Create(8);
    while LSeeds.Next(LSeed) do
    begin
      CheckLossyBuffering(LRejected, LSeed);
      LSeeds.Ran(FPair.Link.LostCount > 0);
    end;
  end;
end;

procedure TTestQuicZeroRtt.CheckNoProtocol(APadding: Int32);
var
  LFlight: TArray<TBytes>;
  LStreams: IQuicStreams;
  LId, LAccepted: UInt64;
  LI: Int32;
begin
  NewMockPair(APadding);
  FSetup.MockServer.Options.NoAlpn := True;
  LFlight := FirstFlight(TSupportQuicPair.Pattern(3000, 3), LId);
  // with a padded ClientHello its second part comes last, after the 0-RTT packets
  FPair.Deliver(TQuicSide.Server, LFlight[0]);
  if APadding > 0 then
  begin
    for LI := 2 to System.Length(LFlight) - 1 do
      FPair.Deliver(TQuicSide.Server, LFlight[LI]);
    FPair.Deliver(TQuicSide.Server, LFlight[1]);
  end
  else
    for LI := 1 to System.Length(LFlight) - 1 do
      FPair.Deliver(TQuicSide.Server, LFlight[LI]);
  FPair.RunFor(100000);
  CheckEqualsUInt64($0178, FPair.Server.Error.Code, 'the server refuses');
  CheckEqualsUInt64($0178, FPair.Client.Error.Code, 'the client learns it');
  CheckEquals(0, Count(TQuicSide.Server, TQuicTraceEventKind.PacketReceived, '0rtt'),
    'no 0-RTT read');
  LStreams := FPair.Server.Streams;
  CheckFalse(LStreams.TryAccept(TQuicStreamDirection.Unidirectional, LAccepted), 'no stream');
  LStreams := nil;
  CheckEquals(0, FPair.Recorder(TQuicSide.Server).CountOf(TQuicTraceEventKind.PacketSent,
    TQuicPacketSpace.Handshake), 'no handshake data sent');
  CheckEquals(0, FPair.Recorder(TQuicSide.Server).CountOf(TQuicTraceEventKind.PacketSent,
    TQuicPacketSpace.ApplicationData), 'no application data sent');
  CheckFalse(FPair.Saw(TQuicSide.Server, TQuicConnectionEventKind.HandshakeDataReady),
    'nothing to report');
end;

procedure TTestQuicZeroRtt.TestNoZeroRttIsReadWithoutAProtocol;
begin
  CheckNoProtocol(0);
  CheckNoProtocol(1500);
end;

procedure TTestQuicZeroRtt.TestZeroRttInAnotherVersionIsDropped;
var
  LFrames: TArray<TQuicFrame>;
  LReceived: Int32;
begin
  NewMockPair(0);
  Resume;
  SendEarly(TSupportQuicPair.Pattern(10, 1));
  while FPair.Server = nil do
    CheckTrue(FPair.Step, 'the first flight');
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  LReceived := Count(TQuicSide.Server, TQuicTraceEventKind.PacketReceived, '0rtt');
  FPair.Deliver(TQuicSide.Server, TSupportQuicWire.Forge(TQuicSide.Server,
    TQuicPacketType.ZeroRtt, 900, LFrames, nil, 100, nil, TQuicVersions.V2));
  CheckEquals(1, Count(TQuicSide.Server, TQuicTraceEventKind.PacketDropped, 'version'),
    'dropped');
  CheckEquals(LReceived, Count(TQuicSide.Server, TQuicTraceEventKind.PacketReceived, '0rtt'),
    'not processed');
  // the same in the first version is read
  FPair.Deliver(TQuicSide.Server, TSupportQuicWire.Forge(TQuicSide.Server,
    TQuicPacketType.ZeroRtt, 901, LFrames, nil, 100));
  CheckEquals(LReceived + 1,
    Count(TQuicSide.Server, TQuicTraceEventKind.PacketReceived, '0rtt'), 'processed');
end;

procedure TTestQuicZeroRtt.CheckNoKeys(ANumber: UInt64; const AName: string);
var
  LFrames: TArray<TQuicFrame>;
  LDropped, LReceived, LFull: Int32;
begin
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  LDropped := Count(TQuicSide.Server, TQuicTraceEventKind.PacketDropped, 'no keys');
  LFull := Count(TQuicSide.Server, TQuicTraceEventKind.PacketDropped, 'early buffer full');
  LReceived := Count(TQuicSide.Server, TQuicTraceEventKind.PacketReceived, '0rtt');
  FPair.Deliver(TQuicSide.Server, TSupportQuicWire.Forge(TQuicSide.Server,
    TQuicPacketType.ZeroRtt, ANumber, LFrames, nil, 100));
  CheckEquals(LDropped + 1,
    Count(TQuicSide.Server, TQuicTraceEventKind.PacketDropped, 'no keys'), AName);
  // it was not offered to the buffer
  CheckEquals(LFull,
    Count(TQuicSide.Server, TQuicTraceEventKind.PacketDropped, 'early buffer full'), AName);
  CheckEquals(LReceived, Count(TQuicSide.Server, TQuicTraceEventKind.PacketReceived, '0rtt'),
    AName);
end;

procedure TTestQuicZeroRtt.TestZeroRttWithoutKeysIsDroppedOnceTheServerDecided;
var
  LRejected: Boolean;
begin
  for LRejected := False to True do
  begin
    NewMockPair(0);
    FSetup.MockServer.Options.RejectEarlyData := LRejected;
    // a packet held back would show as the buffer being full
    FSetup.ServerTransport.WithMaxBufferedEarlyPackets(0);
    Resume;
    SendEarly(TSupportQuicPair.Pattern(10, 1));
    while FPair.Server = nil do
      CheckTrue(FPair.Step, 'the first flight');
    if LRejected then
      CheckNoKeys(900, 'rejected, before completion');
    CheckTrue(FPair.Handshake(5000000), 'completes');
    FPair.RunFor(500000);
    CheckNoKeys(901, 'after completion');
    CheckTrue(FPair.Server.State = TQuicConnectionState.Established, 'open');
  end;
end;

procedure TTestQuicZeroRtt.CheckForbiddenFrame(AKind: TQuicFrameKind; const AName: string);
var
  LFrames: TArray<TQuicFrame>;
begin
  NewMockPair(0);
  Resume;
  SendEarly(TSupportQuicPair.Pattern(10, 1));
  while FPair.Server = nil do
    CheckTrue(FPair.Step, 'the first flight');
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(AKind);
  LFrames[0].DataLength := 1;
  LFrames[0].AckRangeOffset := 0;
  FPair.Deliver(TQuicSide.Server, TSupportQuicWire.Forge(TQuicSide.Server,
    TQuicPacketType.ZeroRtt, 900, LFrames, TBytes.Create(0), 100));
  CheckTrue(FPair.Server.State = TQuicConnectionState.Closing, AName + ': closing');
  CheckEqualsUInt64(TQuicTransportErrorCodes.ProtocolViolation, FPair.Server.Error.Code,
    AName);
end;

procedure TTestQuicZeroRtt.TestCryptoInZeroRttIsAProtocolViolation;
begin
  CheckForbiddenFrame(TQuicFrameKind.Crypto, 'CRYPTO');
end;

procedure TTestQuicZeroRtt.TestAnAcknowledgmentInZeroRttIsAProtocolViolation;
begin
  CheckForbiddenFrame(TQuicFrameKind.Ack, 'ACK');
end;

procedure TTestQuicZeroRtt.TestAForgedZeroRttPacketIsCounted;
var
  LFrames: TArray<TQuicFrame>;
  LServer: TQuicConnection;
begin
  FSetup := TSupportQuicTls.EarlyDataSetup;
  Earn;
  Resume;
  SendEarly(TSupportQuicPair.Pattern(10, 1));
  while (FPair.Server = nil) or
    (Count(TQuicSide.Server, TQuicTraceEventKind.PacketReceived, '0rtt') = 0) do
    CheckTrue(FPair.Step, '0-RTT arrives');
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  // protected with other keys
  FPair.Deliver(TQuicSide.Server, TSupportQuicWire.Forge(TQuicSide.Server,
    TQuicPacketType.ZeroRtt, 900, LFrames, nil, 100));
  LServer := FPair.Server as TQuicConnection;
  CheckEqualsUInt64(1, LServer.ForgedPackets, 'counted with the others');
  CheckTrue(FPair.Handshake(5000000), 'completes');
end;

procedure TTestQuicZeroRtt.TestZeroRttIsAcceptedAfterARetry;
var
  LSetup: TSupportQuicEndpointSetup;
  LHandle: TQuicConnectionHandle;
  LStreams: IQuicStreams;
  LServer: IQuicConnectionIo;
  LData, LReceived: TBytes;
  LId, LAccepted: UInt64;
  LFinished: Boolean;
  LCount: Int32;
begin
  LSetup := TSupportQuicEndpointSetup.Create(TSupportQuicTls.EarlyDataClientFactory,
    TSupportQuicTls.EarlyDataServerFactory);
  LSetup.Server.WithRetryRequired(True).WithEarlyData(True);
  FWorld := TSupportQuicEndpointWorld.Create(LSetup);
  // without the first connection's NEW_TOKEN the second one is asked to retry as well
  FWorld.Client.ForwardStoreEvents := False;
  CheckTrue(FWorld.Establish(LHandle), 'the first connection');
  FWorld.Network.RunFor(100000);

  LHandle := FWorld.Connect;
  LStreams := FWorld.ClientConnection(LHandle).Streams;
  LData := TSupportQuicPair.Pattern(3000, 5);
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'a stream');
  CheckEquals(3000, LStreams.Write(LId, LData, 0, 3000), 'written');
  LStreams.Finish(LId);
  LStreams := nil;
  CheckTrue(FWorld.Network.Establish(FWorld.Client, LHandle), 'established');
  FWorld.Network.RunFor(500000);
  CheckEquals(1, LSetup.ClientTraces.Recorder(1).CountDetail(
    TQuicTraceEventKind.PacketReceived, 'retry'), 'a Retry came between');
  CheckEquals(Ord(TQuicEarlyDataState.Accepted),
    Ord(FWorld.ClientConnection(LHandle).Info.EarlyData), 'accepted');
  LServer := FWorld.ServerConnection(FWorld.Server.Accepted.Count - 1);
  CheckEquals(Ord(TQuicEarlyDataState.Accepted), Ord(LServer.Info.EarlyData), 'by the server');
  LStreams := LServer.Streams;
  CheckTrue(LStreams.TryAccept(TQuicStreamDirection.Unidirectional, LAccepted), 'a stream');
  CheckEqualsUInt64(3000, LStreams.EarlyDataEnd(LId), 'sent again as 0-RTT');
  LReceived := nil;
  SetLength(LReceived, 4000);
  LCount := LStreams.Read(LId, LReceived, 0, System.Length(LReceived), LFinished);
  CheckTrue(LFinished, 'all of it');
  SetLength(LReceived, LCount);
  CheckEqualBytes('the data', LData, LReceived);
  LStreams := nil;
  LServer := nil;
end;

procedure TTestQuicZeroRtt.TestAnUpgradedClientUsesZeroRttOnItsNextConnection;
var
  LSetup: TSupportQuicEndpointSetup;
  LHandle: TQuicConnectionHandle;
  LStreams: IQuicStreams;
  LName: string;
  LId: UInt64;
  LLost: Int32;
begin
  // then with the first datagrams of the second connection lost
  for LLost := 0 to 3 do
  begin
    LName := Format('%d lost', [LLost]);
    FreeAndNil(FWorld);
    LSetup := TSupportQuicEndpointSetup.Create(TSupportQuicTls.EarlyDataClientFactory,
      TSupportQuicTls.EarlyDataServerFactory);
    LSetup.ClientEndpoint.WithSupportedVersions(
      TArray<UInt32>.Create(TQuicVersions.V1, TQuicVersions.V2));
    LSetup.ServerEndpoint.WithSupportedVersions(
      TArray<UInt32>.Create(TQuicVersions.V2, TQuicVersions.V1));
    LSetup.Client.WithVersion(TQuicVersions.V1);
    LSetup.Server.WithEarlyData(True);
    FWorld := TSupportQuicEndpointWorld.Create(LSetup);
    CheckTrue(FWorld.Establish(LHandle), LName + ': upgraded');
    CheckEqualsUInt64(TQuicVersions.V2, FWorld.ClientConnection(LHandle).Info.Version);
    FWorld.Network.RunFor(100000);

    FWorld.Network.DropCount := LLost;
    LHandle := FWorld.Connect;
    LStreams := FWorld.ClientConnection(LHandle).Streams;
    CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), LName + ': 0-RTT');
    CheckEquals(100, LStreams.Write(LId, TSupportQuicPair.Pattern(100, 1), 0, 100),
      LName + ': written');
    LStreams := nil;
    CheckTrue(FWorld.Network.Establish(FWorld.Client, LHandle), LName + ': established');
    CheckEqualsUInt64(TQuicVersions.V2, FWorld.ClientConnection(LHandle).Info.Version,
      LName + ': in the remembered version');
    CheckEquals(Ord(TQuicEarlyDataState.Accepted),
      Ord(FWorld.ClientConnection(LHandle).Info.EarlyData), LName + ': 0-RTT accepted');
  end;
end;

procedure TTestQuicZeroRtt.TestResumptionDataIsKeptWithTheTicket;
var
  LSettings: TBytes;
begin
  FSetup := TSupportQuicTls.EarlyDataSetup;
  FPair := FSetup.NewPair;
  FPair.Connect;
  CheckEquals(0, System.Length(FPair.Client.OfferedResumptionData), 'none offered');
  while not FPair.Saw(TQuicSide.Client, TQuicConnectionEventKind.ResumptionDataWanted) do
    CheckTrue(FPair.Step, 'the server''s parameters');
  LSettings := TSupportQuicPair.Pattern(40, 9);
  FPair.Client.SetResumptionData(LSettings);
  CheckTrue(FPair.Handshake(5000000), 'completes');
  FPair.RunFor(500000);
  FreeAndNil(FPair);
  Resume;
  CheckEqualBytes('the settings of the ticket offered', LSettings,
    FPair.Client.OfferedResumptionData);
  CheckTrue(FPair.Handshake(5000000), 'completes');
  CheckEquals(Ord(TQuicEarlyDataState.Accepted), Ord(FPair.Client.Info.EarlyData),
    'and 0-RTT');
end;

procedure TTestQuicZeroRtt.TestAServerKeepsNoResumptionData;
begin
  FSetup := TSupportQuicSetup.CreateMock;
  FPair := FSetup.NewPair;
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  try
    FPair.Server.SetResumptionData(nil);
    Fail('a server takes none');
  except
    on E: EQuicInvalidOperationException do
      CheckTrue(True);
  end;
  CheckEquals(0, System.Length(FPair.Server.OfferedResumptionData), 'and offers none');
end;

procedure TTestQuicZeroRtt.TestTheEarlyDataContextEncodingRoundTrips;
var
  LParameters, LDecoded: TQuicTransportParameters;
  LSettings, LEncoded, LApplication, LContext, LOther: TBytes;
begin
  LParameters := TQuicTransportParameters.CreateDefault;
  LParameters.InitialMaxData := 100000;
  LParameters.InitialMaxStreamsUni := 7;
  LParameters.MaxDatagramFrameSize := 1200;
  LParameters.HasDisableActiveMigration := True;
  LSettings := TSupportQuicPair.Pattern(600, 4);
  LEncoded := TEarlyDataContext.Encode(LParameters, LSettings);
  CheckTrue(TEarlyDataContext.TryDecode(LEncoded, LDecoded, LApplication), 'decoded');
  CheckEqualsUInt64(100000, LDecoded.InitialMaxData);
  CheckEqualsUInt64(7, LDecoded.InitialMaxStreamsUni);
  CheckEqualsUInt64(1200, LDecoded.MaxDatagramFrameSize);
  CheckTrue(LDecoded.HasDisableActiveMigration);
  CheckEqualsUInt64(65527, LDecoded.MaxUdpPayloadSize, 'the default');
  CheckEqualBytes('the settings', LSettings, LApplication);
  CheckFalse(TEarlyDataContext.TryDecode(nil, LDecoded, LApplication), 'empty');
  CheckFalse(TEarlyDataContext.TryDecode(System.Copy(LEncoded, 0, System.Length(LEncoded) - 1),
    LDecoded, LApplication), 'cut short');
  SetLength(LEncoded, System.Length(LEncoded) + 1);
  CheckFalse(TEarlyDataContext.TryDecode(LEncoded, LDecoded, LApplication), 'trailing');

  LContext := TEarlyDataContext.Build(TSupportQuicCrypto.Provider, LParameters, LSettings);
  CheckEquals(32, System.Length(LContext), 'a SHA-256 digest');
  LSettings[599] := LSettings[599] xor 1;
  LOther := TEarlyDataContext.Build(TSupportQuicCrypto.Provider, LParameters, LSettings);
  CheckFalse(CompareMem(@LContext[0], @LOther[0], 32), 'one byte changes it');
end;

procedure TTestQuicZeroRtt.ResumeWithASplitServerFlight;
var
  LSteps, LI: Int32;
begin
  FSetup := TSupportQuicSetup.CreateMock;
  FSetup.EarlyData := True;
  FSetup.MockServer.Options.IssueTickets := True;
  FSetup.MockClient.Options.OfferEarlyData := True;
  FSetup.ServerTransport.WithMaxStreamsUni(2);
  Earn;
  // the server now allows more than the ticket remembers, which it may (RFC 9000 7.4.1), and
  // its flight is long enough to need several datagrams
  FSetup.ServerTransport.WithMaxStreamsUni(50);
  FSetup.MockServer.Options.CertificatePadding := 3000;
  Resume;
  // only the first datagram of the server's flight reaches the client: it holds
  // EncryptedExtensions, with the server's parameters, and not the Finished
  for LI := 1 to 4 do
    FPair.Link.Drop(TQuicSide.Client, LI);
  LSteps := 0;
  while not FPair.Saw(TQuicSide.Client, TQuicConnectionEventKind.ResumptionDataWanted) do
  begin
    CheckTrue(FPair.Step, 'the flight goes on');
    Inc(LSteps);
    CheckTrue(LSteps < 100, 'the parameters arrive');
  end;
  CheckTrue(FPair.Client.State = TQuicConnectionState.Handshaking,
    'the handshake is not complete: the server''s Finished is yet to be read');
  CheckEquals(Ord(TQuicEarlyDataState.Accepted), Ord(FPair.Client.Info.EarlyData),
    'the server took 0-RTT');
end;

procedure TTestQuicZeroRtt.TestZeroRttKeepsTheRememberedLimitsUntilTheHandshakeCompletes;
var
  LStreams: IQuicStreams;
  LId: UInt64;
begin
  ResumeWithASplitServerFlight;
  LStreams := FPair.Client.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'the first');
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'the second');
  CheckFalse(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId),
    'no third stream: 0-RTT keeps to the limit it remembered');
  CheckTrue(FPair.Handshake(5000000), 'completes');
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId),
    'the limit of the server counts once the handshake is complete');
end;

procedure TTestQuicZeroRtt.TestZeroRttComesRightAfterTheInitialPacketOfADatagram;
var
  LFlight: TArray<TBytes>;
  LWalk: TCoalescedDatagram;
  LHeader: TQuicPacketHeader;
  LId: UInt64;
  LFrom, LI: Int32;
  LReply: TBytes;
  LKinds: string;
begin
  FSetup := TSupportQuicSetup.CreateMock;
  FSetup.EarlyData := True;
  FSetup.MockServer.Options.IssueTickets := True;
  FSetup.MockClient.Options.OfferEarlyData := True;
  Earn;
  FSetup.MockServer.Options.CertificatePadding := 3000;
  LFlight := FirstFlight(TBytes.Create(1, 2, 3), LId);
  // what the server answers is taken by hand, so that the client has more early data to send
  // when it acknowledges the Initial and Handshake packets of it
  FPair.Link.Block(TQuicSide.Client, True);
  LFrom := FPair.SentCount;
  for LI := 0 to System.Length(LFlight) - 1 do
    FPair.Deliver(TQuicSide.Server, LFlight[LI]);
  FPair.Flush;
  LReply := nil;
  for LI := LFrom to FPair.SentCount - 1 do
    if (FPair.Sent(LI).Towards = TQuicSide.Client) and (LReply = nil) then
      LReply := FPair.Sent(LI).Data;
  CheckTrue(LReply <> nil, 'the server answers');
  LFrom := FPair.SentCount;
  FPair.Deliver(TQuicSide.Client, LReply);
  SendEarly(TBytes.Create(4, 5, 6));
  FPair.Flush;
  LWalk := TCoalescedDatagram.Create(FPair.Sent(LFrom).Data, 0,
    System.Length(FPair.Sent(LFrom).Data), 0);
  LKinds := '';
  while LWalk.TryNext(LHeader) do
    LKinds := LKinds + IntToStr(Ord(LHeader.PacketType)) + ' ';
  CheckEquals(IntToStr(Ord(TQuicPacketType.Initial)) + ' ' +
    IntToStr(Ord(TQuicPacketType.ZeroRtt)) + ' ' + IntToStr(Ord(TQuicPacketType.Handshake)) +
    ' ', LKinds, 'Initial, 0-RTT, Handshake (RFC 9000 12.2)');
end;

procedure TTestQuicZeroRtt.TestEveryLimitReducedIsReported;
var
  LRemembered, LCurrent: TQuicTransportParameters;
  LI: Int32;
begin
  LRemembered := TQuicTransportParameters.CreateDefault;
  LRemembered.InitialMaxData := 10;
  LRemembered.InitialMaxStreamDataBidiLocal := 10;
  LRemembered.InitialMaxStreamDataBidiRemote := 10;
  LRemembered.InitialMaxStreamDataUni := 10;
  LRemembered.InitialMaxStreamsBidi := 10;
  LRemembered.InitialMaxStreamsUni := 10;
  LRemembered.ActiveConnectionIdLimit := 10;
  LRemembered.MaxDatagramFrameSize := 10;
  LRemembered.MaxUdpPayloadSize := 1300;
  CheckFalse(TEarlyDataContext.ReducesLimit(LRemembered, LRemembered), 'the same');
  for LI := 0 to 7 do
  begin
    LCurrent := LRemembered;
    case LI of
      0: LCurrent.InitialMaxData := 9;
      1: LCurrent.InitialMaxStreamDataBidiLocal := 9;
      2: LCurrent.InitialMaxStreamDataBidiRemote := 9;
      3: LCurrent.InitialMaxStreamDataUni := 9;
      4: LCurrent.InitialMaxStreamsBidi := 9;
      5: LCurrent.InitialMaxStreamsUni := 9;
      6: LCurrent.ActiveConnectionIdLimit := 9;
    else
      LCurrent.MaxDatagramFrameSize := 9;
    end;
    CheckTrue(TEarlyDataContext.ReducesLimit(LRemembered, LCurrent),
      Format('limit %d', [LI]));
  end;
  // not among the limits (RFC 9000 7.4.1)
  LCurrent := LRemembered;
  LCurrent.MaxUdpPayloadSize := 1299;
  CheckFalse(TEarlyDataContext.ReducesLimit(LRemembered, LCurrent), 'the UDP payload size');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicZeroRtt);
{$ELSE}
  RegisterTest(TTestQuicZeroRtt.Suite);
{$ENDIF FPC}

end.
