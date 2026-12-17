{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicZeroRttRejectTests;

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
  QlpQuicConnectionHandle,
  QlpQuicVersions,
  QlpQuicPacketHeader,
  QlpCoalescedDatagram,
  QlpQuicFrame,
  QlpQuicTransportErrorCodes,
  QlpQuicTraceTypes,
  QlpQuicConnectionTypes,
  QlpIQuicConfig,
  QlpIQuicTls,
  QlpIQuicConnection,
  QlpIQuicStreams,
  QlpIQuicEndpoint,
  QlpQuicEndpoint,
  SupportQuicPair,
  SupportQuicWire,
  SupportQuicTls,
  SupportQuicEndpoint,
  SupportQuicLinkSimulator,
  QuicLibTestBase;

type
  /// <summary>Rejected 0-RTT (RFC 9001 4.6.2) and the limits an accepting server keeps (RFC
  /// 9000 7.4.1).</summary>
  TTestQuicZeroRttReject = class(TQuicLibTestCaseBase)
  strict private
  var
    FSetup: TSupportQuicSetup;
    FPair: TSupportQuicPair;
    FWorld: TSupportQuicEndpointWorld;
    // a first connection of FSetup, whose ticket the client keeps
    procedure Earn;
    // a second one, which writes AData in 0-RTT on a new stream
    function Resume(const AData: TBytes): UInt64;
    function LargeContext(AByte: Byte): TBytes;
    // that 0-RTT was rejected while the session resumed, and everything sent again arrives
    // once
    procedure CheckRejected(AId: UInt64; AResumed: Boolean);
    procedure CheckAccepted(AId: UInt64; const AData: TBytes);
    procedure NewMockPair;
    // a first connection of AFirst, then one with ASecond that accepts whatever it remembers,
    // over a lossy link when ASeed is above 0
    procedure CheckReduced(AFirst, ASecond: Int32; AWhat: Int32; ASeed: Int32 = 0);
    procedure Limit(AWhat, AValue: Int32);
    procedure MakeLossy;
    // a pair whose second connection will reject 0-RTT: the server takes none, its context
    // changed, or it asks for a retry
    procedure EarnToBeRejected(AHow: Int32);
    procedure CheckLossyRejection(AHow: Int32);
  protected
    procedure TearDown; override;
  published
    procedure TestAnUnchangedLargeContextIsAccepted;
    procedure TestOneChangedByteOfALargeContextRejects;
    procedure TestAChangedTransportParameterRejects;
    procedure TestAServerThatTakesNoEarlyDataRejects;
    procedure TestTheStreamsOfRejectedZeroRttAreGoneAndTheirIdsReused;
    procedure TestAnAcknowledgmentOfRejectedZeroRttIsAViolation;
    procedure TestAVersionNegotiationGivesUpZeroRtt;
    procedure TestAReducedLimitEndsTheConnection;
    procedure TestARaisedStreamLimitReachesTheStreamsOfZeroRtt;
    procedure TestALoweredUdpPayloadSizeIsTaken;
    procedure TestAReducedLimitOverALossyLinkEndsTheConnection;
    procedure TestZeroRttIsRejectedAfterAHelloRetryRequest;
    procedure TestARejectionOverALossyLink;
    procedure TestAContextRejectionOverALossyLink;
    procedure TestAHelloRetryRequestRejectionOverALossyLink;
    procedure TestAnUpgradeRejectsZeroRttSentInTheFirstVersion;
    procedure TestARejectionTakesTheServersLimitsBeforeTheHandshakeCompletes;
    procedure TestALateRejectionTakesTheServersLimitsBeforeTheHandshakeCompletes;
  end;

implementation

{ TTestQuicZeroRttReject }

procedure TTestQuicZeroRttReject.TearDown;
begin
  FreeAndNil(FWorld);
  FreeAndNil(FPair);
  FreeAndNil(FSetup);
  inherited TearDown;
end;

procedure TTestQuicZeroRttReject.Earn;
begin
  FPair := FSetup.NewPair;
  try
    FPair.Connect;
    CheckTrue(FPair.Handshake(5000000), 'the first connection');
    FPair.RunFor(500000);
  finally
    FreeAndNil(FPair);
  end;
end;

function TTestQuicZeroRttReject.Resume(const AData: TBytes): UInt64;
var
  LStreams: IQuicStreams;
begin
  FPair := FSetup.NewPair;
  FPair.Link.Delay := 10000;
  FPair.Connect;
  LStreams := FPair.Client.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, Result), '0-RTT');
  CheckEquals(System.Length(AData), LStreams.Write(Result, AData, 0, System.Length(AData)),
    'written');
  LStreams := nil;
  CheckEquals(Ord(TQuicEarlyDataState.Pending), Ord(FPair.Client.Info.EarlyData), 'pending');
end;

procedure TTestQuicZeroRttReject.MakeLossy;
begin
  FPair.Link.LossPercent := 15;
  FPair.Link.ReorderPercent := 20;
  FPair.Link.DuplicatePercent := 10;
end;

function TTestQuicZeroRttReject.LargeContext(AByte: Byte): TBytes;
begin
  Result := TSupportQuicPair.Pattern(1000, 5);
  Result[999] := AByte;
end;

procedure TTestQuicZeroRttReject.CheckRejected(AId: UInt64; AResumed: Boolean);
var
  LStreams: IQuicStreams;
  LData, LReceived: TBytes;
  LId, LNext: UInt64;
begin
  CheckTrue(FPair.Handshake(5000000), 'completes');
  FPair.RunFor(500000);
  CheckTrue(FPair.Client.State = TQuicConnectionState.Established, 'open');
  CheckEquals(1, FPair.EventCount(TQuicSide.Client,
    TQuicConnectionEventKind.EarlyDataRejected), 'rejected, once');
  CheckEquals(Ord(TQuicEarlyDataState.Rejected), Ord(FPair.Client.Info.EarlyData),
    'the client''s state');
  CheckEquals(Ord(TQuicEarlyDataState.NotAttempted), Ord(FPair.Server.Info.EarlyData),
    'the server''s');
  CheckEquals(AResumed, FPair.Client.Info.Resumed, 'resumption');
  CheckEquals(0, FPair.Recorder(TQuicSide.Server).CountDetail(
    TQuicTraceEventKind.PacketReceived, '0rtt'), 'no 0-RTT processed');
  CheckEquals(1, FPair.Recorder(TQuicSide.Client).CountDetail(
    TQuicTraceEventKind.KeyDiscarded, '0rtt'), 'the keys are gone');
  CheckEqualsUInt64(0, UInt64(FPair.Client.Info.BytesInFlight), 'nothing left in flight');

  // the stream is gone, and what it held is not sent again
  LStreams := FPair.Client.Streams;
  CheckEquals(0, LStreams.Write(AId, TBytes.Create(1), 0, 1), 'takes nothing');
  CheckEqualsUInt64(0, UInt64(LStreams.WritableBytes(AId)), 'nothing writable');
  LStreams.Finish(AId);
  LStreams.Reset(AId, 1);
  LStreams.SetPriority(AId, 0, False);
  LData := TSupportQuicPair.Pattern(900, 11);
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'opened again');
  CheckEqualsUInt64(AId, LId, 'with the same ID');
  CheckEquals(900, LStreams.Write(LId, LData, 0, 900), 'written');
  LStreams.Finish(LId);
  LStreams := nil;
  CheckTrue(FPair.Receive(TQuicSide.Server, LId, 900, 5000000, LReceived), 'arrives');
  CheckEqualBytes('once, and only what was written again', LData, LReceived);
  LStreams := FPair.Server.Streams;
  CheckFalse(LStreams.TryAccept(TQuicStreamDirection.Unidirectional, LNext),
    'no other stream');
  LStreams := nil;
end;

procedure TTestQuicZeroRttReject.CheckAccepted(AId: UInt64; const AData: TBytes);
var
  LReceived: TBytes;
begin
  FPair.Client.Streams.Finish(AId);
  CheckTrue(FPair.Receive(TQuicSide.Server, AId, System.Length(AData), 5000000, LReceived),
    'arrives');
  CheckEqualBytes('the data', AData, LReceived);
  CheckTrue(FPair.Handshake(5000000), 'completes');
  CheckEquals(Ord(TQuicEarlyDataState.Accepted), Ord(FPair.Client.Info.EarlyData),
    'accepted');
  CheckTrue(FPair.Client.Info.Resumed, 'resumed');
end;

procedure TTestQuicZeroRttReject.TestAnUnchangedLargeContextIsAccepted;
var
  LData: TBytes;
  LId: UInt64;
begin
  FSetup := TSupportQuicTls.EarlyDataSetup;
  FSetup.EarlyDataContext := LargeContext(1);
  Earn;
  LData := TSupportQuicPair.Pattern(400, 2);
  LId := Resume(LData);
  CheckAccepted(LId, LData);
end;

procedure TTestQuicZeroRttReject.TestOneChangedByteOfALargeContextRejects;
var
  LId: UInt64;
begin
  FSetup := TSupportQuicTls.EarlyDataSetup;
  FSetup.EarlyDataContext := LargeContext(1);
  Earn;
  FSetup.EarlyDataContext := LargeContext(2);
  LId := Resume(TSupportQuicPair.Pattern(400, 2));
  CheckRejected(LId, True);
end;

procedure TTestQuicZeroRttReject.TestAChangedTransportParameterRejects;
var
  LId: UInt64;
begin
  FSetup := TSupportQuicTls.EarlyDataSetup;
  Earn;
  // even a raised limit changes what 0-RTT was bound to
  FSetup.ServerTransport.WithStreamWindow(5000000);
  LId := Resume(TSupportQuicPair.Pattern(400, 2));
  CheckRejected(LId, True);
end;

procedure TTestQuicZeroRttReject.TestAServerThatTakesNoEarlyDataRejects;
var
  LId: UInt64;
begin
  FSetup := TSupportQuicTls.EarlyDataSetup;
  Earn;
  FSetup.EarlyData := False;
  LId := Resume(TSupportQuicPair.Pattern(400, 2));
  CheckRejected(LId, True);
end;

procedure TTestQuicZeroRttReject.NewMockPair;
begin
  FreeAndNil(FPair);
  FreeAndNil(FSetup);
  FSetup := TSupportQuicSetup.CreateMock;
  FSetup.EarlyData := True;
  FSetup.MockServer.Options.IssueTickets := True;
  FSetup.MockClient.Options.OfferEarlyData := True;
end;

procedure TTestQuicZeroRttReject.TestTheStreamsOfRejectedZeroRttAreGoneAndTheirIdsReused;
var
  LStreams: IQuicStreams;
  LFirst, LSecond, LBidi, LId: UInt64;
  LData: TBytes;
  LFinished: Boolean;
begin
  NewMockPair;
  Earn;
  FSetup.MockServer.Options.RejectEarlyData := True;
  LFirst := Resume(TBytes.Create(1, 2, 3));
  LStreams := FPair.Client.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LSecond), 'a second');
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Bidirectional, LBidi), 'and a third');
  LStreams := nil;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  CheckTrue(FPair.Saw(TQuicSide.Client, TQuicConnectionEventKind.EarlyDataRejected),
    'rejected');
  LStreams := FPair.Client.Streams;
  // calls on the streams taken away do nothing, and none raises
  LData := nil;
  SetLength(LData, 10);
  CheckEquals(0, LStreams.Write(LSecond, LData, 0, 10), 'write');
  CheckEquals(0, LStreams.Read(LBidi, LData, 0, 10, LFinished), 'read');
  CheckFalse(LFinished, 'not finished');
  LStreams.StopSending(LBidi, 1);
  CheckEqualsUInt64(0, LStreams.EarlyDataEnd(LBidi), 'no early data');
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'opened');
  CheckEqualsUInt64(LFirst, LId, 'the first ID again');
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'opened');
  CheckEqualsUInt64(LSecond, LId, 'and the second');
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Bidirectional, LId), 'opened');
  CheckEqualsUInt64(LBidi, LId, 'of each direction');
  LStreams := nil;
end;

procedure TTestQuicZeroRttReject.TestAnAcknowledgmentOfRejectedZeroRttIsAViolation;
var
  LFrames: TArray<TQuicFrame>;
begin
  NewMockPair;
  Earn;
  FSetup.MockServer.Options.RejectEarlyData := True;
  Resume(TBytes.Create(1, 2, 3));
  CheckTrue(FPair.Handshake(5000000), 'completes');
  FPair.RunFor(500000);
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ack);
  // the number of the first 0-RTT packet
  LFrames[0].LargestAcknowledged := 0;
  LFrames[0].AckRangeOffset := 0;
  FPair.Deliver(TQuicSide.Client, TSupportQuicWire.Forge(TQuicSide.Client,
    TQuicPacketType.OneRtt, 900, LFrames, TBytes.Create(0), 0));
  CheckTrue(FPair.Client.State = TQuicConnectionState.Closing, 'closing');
  CheckEqualsUInt64(TQuicTransportErrorCodes.ProtocolViolation, FPair.Client.Error.Code);
end;

procedure TTestQuicZeroRttReject.TestAVersionNegotiationGivesUpZeroRtt;
var
  LSetup: TSupportQuicEndpointSetup;
  LHandle: TQuicConnectionHandle;
  LStreams: IQuicStreams;
  LConfig: IQuicEndpointConfig;
  LId, LAgain: UInt64;
begin
  LSetup := TSupportQuicEndpointSetup.Create(TSupportQuicTls.EarlyDataClientFactory,
    TSupportQuicTls.EarlyDataServerFactory);
  LSetup.ClientEndpoint.WithSupportedVersions(
    TArray<UInt32>.Create(TQuicVersions.V1, TQuicVersions.V2));
  LSetup.ServerEndpoint.WithSupportedVersions(TArray<UInt32>.Create(TQuicVersions.V1));
  LSetup.Client.WithVersion(TQuicVersions.V1);
  LSetup.Server.WithEarlyData(True);
  FWorld := TSupportQuicEndpointWorld.Create(LSetup);
  CheckTrue(FWorld.Establish(LHandle), 'version 1, with a ticket');
  FWorld.Network.RunFor(100000);
  // the server now speaks version 2 only
  LSetup.ServerEndpoint.WithSupportedVersions(TArray<UInt32>.Create(TQuicVersions.V2));
  LConfig := LSetup.ServerEndpointConfig;
  FWorld.Server.Restart(TQuicEndpoint.Open(LConfig, LSetup.ServerConfig));

  LHandle := FWorld.Connect;
  LStreams := FWorld.ClientConnection(LHandle).Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), '0-RTT');
  CheckEquals(3, LStreams.Write(LId, TBytes.Create(1, 2, 3), 0, 3), 'written');
  LStreams := nil;
  CheckTrue(FWorld.Network.Establish(FWorld.Client, LHandle), 'established in version 2');
  CheckTrue(FWorld.Client.Saw(LHandle, TQuicConnectionEventKind.EarlyDataRejected),
    'what was sent is given up');
  CheckFalse(FWorld.ClientConnection(LHandle).Info.Resumed, 'a full handshake');
  CheckEquals(Ord(TQuicEarlyDataState.Rejected),
    Ord(FWorld.ClientConnection(LHandle).Info.EarlyData), 'the state stays');
  LStreams := FWorld.ClientConnection(LHandle).Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LAgain), 'opened again');
  CheckEqualsUInt64(LId, LAgain, 'the same ID');
  LStreams := nil;
end;

procedure TTestQuicZeroRttReject.Limit(AWhat, AValue: Int32);
begin
  case AWhat of
    0: FSetup.ServerTransport.WithMaxDatagramFrameSize(UInt64(AValue));
    1: FSetup.ServerTransport.WithConnectionWindow(UInt64(AValue));
    2: FSetup.ServerTransport.WithStreamWindow(UInt64(AValue));
    3: FSetup.ServerTransport.WithMaxStreamsBidi(UInt64(AValue));
    4: FSetup.ServerTransport.WithMaxStreamsUni(UInt64(AValue));
  else
    FSetup.ServerTransport.WithActiveConnectionIdLimit(UInt64(AValue));
  end;
end;

procedure TTestQuicZeroRttReject.CheckReduced(AFirst, ASecond, AWhat, ASeed: Int32);
var
  LName: string;
begin
  LName := Format('limit %d seed %d', [AWhat, ASeed]);
  NewMockPair;
  FSetup.MockServer.Options.AnyEarlyDataContext := True;
  Limit(AWhat, AFirst);
  Earn;
  Limit(AWhat, ASecond);
  if ASeed > 0 then
    FSetup.Seed := UInt64(ASeed);
  Resume(TBytes.Create(1));
  if ASeed > 0 then
    MakeLossy;
  FPair.Handshake(60000000);
  CheckTrue(FPair.Client.State in [TQuicConnectionState.Closing,
    TQuicConnectionState.Draining], LName + ': closed');
  CheckEqualsUInt64(TQuicTransportErrorCodes.ProtocolViolation, FPair.Client.Error.Code, LName);
  CheckEquals(Ord(TQuicConnectionErrorKind.TransportLocal), Ord(FPair.Client.Error.Kind),
    LName + ': by the client');
end;

procedure TTestQuicZeroRttReject.TestAReducedLimitEndsTheConnection;
begin
  CheckReduced(100, 50, 0);
  CheckReduced(100, 0, 0);
  CheckReduced(100000, 50000, 1);
  CheckReduced(100000, 50000, 2);
  CheckReduced(8, 4, 3);
  CheckReduced(8, 4, 4);
  CheckReduced(8, 4, 5);
end;

procedure TTestQuicZeroRttReject.TestAReducedLimitOverALossyLinkEndsTheConnection;
var
  LSeeds: TSupportQuicLossySeeds;
  LSeed: Int32;
begin
  LSeeds := TSupportQuicLossySeeds.Create(6);
  while LSeeds.Next(LSeed) do
  begin
    CheckReduced(100, 50, 0, LSeed);
    LSeeds.Ran(FPair.Link.LostCount > 0);
  end;
end;

procedure TTestQuicZeroRttReject.TestALoweredUdpPayloadSizeIsTaken;
var
  LData: TBytes;
  LId: UInt64;
begin
  // max_udp_payload_size is not among the limits an accepting server keeps
  NewMockPair;
  FSetup.MockServer.Options.AnyEarlyDataContext := True;
  FSetup.ServerEndpoint.WithMaxReceiveUdpPayloadSize(1472);
  Earn;
  FSetup.ServerEndpoint.WithMaxReceiveUdpPayloadSize(1300);
  LData := TSupportQuicPair.Pattern(400, 2);
  LId := Resume(LData);
  CheckAccepted(LId, LData);
  CheckTrue(FPair.Client.State = TQuicConnectionState.Established, 'open');
end;

procedure TTestQuicZeroRttReject.EarnToBeRejected(AHow: Int32);
var
  LRetry: IQuicTlsServerFactory;
begin
  FreeAndNil(FPair);
  FreeAndNil(FSetup);
  LRetry := nil;
  if AHow = 2 then
    FSetup := TSupportQuicTls.HelloRetryEarlyDataSetup(LRetry)
  else
    FSetup := TSupportQuicTls.EarlyDataSetup;
  if AHow = 1 then
    FSetup.EarlyDataContext := LargeContext(1);
  Earn;
  case AHow of
    0: FSetup.EarlyData := False;
    1: FSetup.EarlyDataContext := LargeContext(2);
  else
    FSetup.ServerTls := LRetry;
  end;
end;

procedure TTestQuicZeroRttReject.TestZeroRttIsRejectedAfterAHelloRetryRequest;
var
  LId: UInt64;
begin
  EarnToBeRejected(2);
  LId := Resume(TSupportQuicPair.Pattern(3000, 2));
  while FPair.Server = nil do
    CheckTrue(FPair.Step, 'the first flight');
  CheckFalse(FPair.Saw(TQuicSide.Server, TQuicConnectionEventKind.HandshakeDataReady),
    'the retry comes first');
  CheckRejected(LId, True);
end;

procedure TTestQuicZeroRttReject.TestARaisedStreamLimitReachesTheStreamsOfZeroRtt;
var
  LStreams: IQuicStreams;
  LData, LReceived: TBytes;
  LId: UInt64;
  LWritten: Int32;
begin
  NewMockPair;
  FSetup.MockServer.Options.AnyEarlyDataContext := True;
  FSetup.ServerTransport.WithStreamWindow(1000);
  Earn;
  FSetup.ServerTransport.WithStreamWindow(10000);
  FPair := FSetup.NewPair;
  FPair.Link.Delay := 10000;
  FPair.Connect;
  LData := TSupportQuicPair.Pattern(5000, 8);
  LStreams := FPair.Client.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), '0-RTT');
  LWritten := LStreams.Write(LId, LData, 0, 5000);
  CheckEquals(1000, LWritten, 'the remembered limit');
  LStreams := nil;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  CheckTrue(FPair.Saw(TQuicSide.Client, TQuicConnectionEventKind.StreamWritable), 'writable');
  LStreams := FPair.Client.Streams;
  CheckEquals(4000, LStreams.Write(LId, LData, LWritten, 5000 - LWritten), 'the new limit');
  LStreams.Finish(LId);
  LStreams := nil;
  CheckTrue(FPair.Receive(TQuicSide.Server, LId, 5000, 5000000, LReceived), 'arrives');
  CheckEqualBytes('the data', LData, LReceived);
end;

procedure TTestQuicZeroRttReject.CheckLossyRejection(AHow: Int32);
var
  LStreams: IQuicStreams;
  LData, LReceived: TBytes;
  LSeeds: TSupportQuicLossySeeds;
  LSeed: Int32;
  LId: UInt64;
begin
  LSeeds := TSupportQuicLossySeeds.Create(12);
  while LSeeds.Next(LSeed) do
  begin
    EarnToBeRejected(AHow);
    FSetup.Seed := UInt64(LSeed);
    Resume(TSupportQuicPair.Pattern(5000, 1));
    MakeLossy;
    CheckTrue(FPair.Handshake(60000000), Format('seed %d: completes', [LSeed]));
    CheckTrue(FPair.Client.Info.Resumed, Format('seed %d: resumed', [LSeed]));
    CheckEquals(0, FPair.Recorder(TQuicSide.Server).CountDetail(
      TQuicTraceEventKind.PacketReceived, '0rtt'), Format('seed %d: no 0-RTT', [LSeed]));
    CheckEquals(1, FPair.EventCount(TQuicSide.Client,
      TQuicConnectionEventKind.EarlyDataRejected), Format('seed %d: rejected', [LSeed]));
    LData := TSupportQuicPair.Pattern(5000, Byte(LSeed));
    LStreams := FPair.Client.Streams;
    CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'opened again');
    CheckEquals(5000, LStreams.Write(LId, LData, 0, 5000), 'written');
    LStreams.Finish(LId);
    LStreams := nil;
    CheckTrue(FPair.Receive(TQuicSide.Server, LId, 5000, 60000000, LReceived),
      Format('seed %d: arrives', [LSeed]));
    CheckEqualBytes(Format('seed %d: unchanged', [LSeed]), LData, LReceived);
    CheckTrue(FPair.Client.State = TQuicConnectionState.Established, 'open');
    LSeeds.Ran(FPair.Link.LostCount > 0);
  end;
end;

procedure TTestQuicZeroRttReject.TestARejectionOverALossyLink;
begin
  CheckLossyRejection(0);
end;

procedure TTestQuicZeroRttReject.TestAContextRejectionOverALossyLink;
begin
  CheckLossyRejection(1);
end;

procedure TTestQuicZeroRttReject.TestAHelloRetryRequestRejectionOverALossyLink;
begin
  CheckLossyRejection(2);
end;

procedure TTestQuicZeroRttReject.TestAnUpgradeRejectsZeroRttSentInTheFirstVersion;
var
  LSetup: TSupportQuicEndpointSetup;
  LHandle: TQuicConnectionHandle;
  LStreams: IQuicStreams;
  LConfig: IQuicEndpointConfig;
  LWalk: TCoalescedDatagram;
  LHeader: TQuicPacketHeader;
  LData: TBytes;
  LId: UInt64;
  LFrom, LI, LZeroRtt: Int32;
begin
  LSetup := TSupportQuicEndpointSetup.Create(TSupportQuicTls.EarlyDataClientFactory,
    TSupportQuicTls.EarlyDataServerFactory);
  LSetup.ClientEndpoint.WithSupportedVersions(
    TArray<UInt32>.Create(TQuicVersions.V1, TQuicVersions.V2));
  LSetup.ServerEndpoint.WithSupportedVersions(TArray<UInt32>.Create(TQuicVersions.V1));
  LSetup.Client.WithVersion(TQuicVersions.V1);
  LSetup.Server.WithEarlyData(True);
  FWorld := TSupportQuicEndpointWorld.Create(LSetup);
  CheckTrue(FWorld.Establish(LHandle), 'version 1, with a ticket');
  FWorld.Network.RunFor(100000);
  // the server now prefers version 2
  LSetup.ServerEndpoint.WithSupportedVersions(
    TArray<UInt32>.Create(TQuicVersions.V2, TQuicVersions.V1));
  LConfig := LSetup.ServerEndpointConfig;
  FWorld.Server.Restart(TQuicEndpoint.Open(LConfig, LSetup.ServerConfig));

  LFrom := FWorld.Network.Log.Count;
  LHandle := FWorld.Connect;
  LStreams := FWorld.ClientConnection(LHandle).Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), '0-RTT');
  CheckEquals(3000, LStreams.Write(LId, TSupportQuicPair.Pattern(3000, 1), 0, 3000), 'written');
  LStreams := nil;
  CheckTrue(FWorld.Network.Establish(FWorld.Client, LHandle), 'established');
  CheckEqualsUInt64(TQuicVersions.V2, FWorld.ClientConnection(LHandle).Info.Version,
    'upgraded');
  CheckTrue(FWorld.Client.Saw(LHandle, TQuicConnectionEventKind.EarlyDataRejected),
    'rejected');

  LZeroRtt := 0;
  for LI := LFrom to FWorld.Network.Log.Count - 1 do
  begin
    LData := FWorld.Network.Log[LI].Data;
    LWalk := TCoalescedDatagram.Create(LData, 0, System.Length(LData), 8);
    while LWalk.TryNext(LHeader) do
      if (LHeader.Form = TQuicHeaderForm.Long) and
        (LHeader.PacketType = TQuicPacketType.ZeroRtt) then
      begin
        CheckEqualsUInt64(TQuicVersions.V1, LHeader.Version, '0-RTT in the first version');
        Inc(LZeroRtt);
      end;
  end;
  CheckTrue(LZeroRtt > 0, '0-RTT was sent');
  // the server, now in version 2, takes none of it
  for LI := 0 to LSetup.ServerTraces.Count - 1 do
  begin
    CheckEquals(0, LSetup.ServerTraces.Recorder(LI).CountDetail(
      TQuicTraceEventKind.PacketReceived, '0rtt'), 'the server processed no 0-RTT packet');
  end;
end;

procedure TTestQuicZeroRttReject.TestARejectionTakesTheServersLimitsBeforeTheHandshakeCompletes;
var
  LStreams: IQuicStreams;
  LId: UInt64;
  LSteps, LI: Int32;
begin
  FSetup := TSupportQuicSetup.CreateMock;
  FSetup.EarlyData := True;
  FSetup.MockServer.Options.IssueTickets := True;
  FSetup.MockClient.Options.OfferEarlyData := True;
  FSetup.ServerTransport.WithMaxStreamsUni(2);
  Earn;
  // the server now takes no early data, allows more streams than the ticket remembers, and its
  // flight needs several datagrams
  FSetup.EarlyData := False;
  FSetup.ServerTransport.WithMaxStreamsUni(50);
  FSetup.MockServer.Options.CertificatePadding := 3000;
  FPair := FSetup.NewPair;
  FPair.Link.Delay := 10000;
  FPair.Connect;
  // only the first datagram of the flight reaches the client: it holds EncryptedExtensions
  // and no Finished
  for LI := 1 to 4 do
    FPair.Link.Drop(TQuicSide.Client, LI);
  LSteps := 0;
  while not FPair.Saw(TQuicSide.Client, TQuicConnectionEventKind.EarlyDataRejected) do
  begin
    CheckTrue(FPair.Step, 'the flight goes on');
    Inc(LSteps);
    CheckTrue(LSteps < 100, 'the rejection arrives');
  end;
  CheckTrue(FPair.Client.State = TQuicConnectionState.Handshaking, 'the handshake goes on');
  // 0-RTT is over, so the limits that came with the rejection are the ones to use (RFC 9001
  // 4.6.2)
  LStreams := FPair.Client.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'the first');
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'the second');
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'a third, above 2');
end;

procedure TTestQuicZeroRttReject.TestALateRejectionTakesTheServersLimitsBeforeTheHandshakeCompletes;
var
  LRecording: TSupportQuicRecordingTls;
  LStreams: IQuicStreams;
  LId: UInt64;
  LSteps, LI: Int32;
begin
  FSetup := TSupportQuicSetup.CreateMock;
  FSetup.EarlyData := True;
  FSetup.MockServer.Options.IssueTickets := True;
  FSetup.MockClient.Options.OfferEarlyData := True;
  FSetup.ServerTransport.WithMaxStreamsUni(2);
  Earn;
  FSetup.EarlyData := False;
  FSetup.ServerTransport.WithMaxStreamsUni(50);
  FSetup.MockServer.Options.CertificatePadding := 3000;
  // the TLS backend reports the rejection after the server's parameters, as a backend does that
  // learns of it from a later message
  LRecording := TSupportQuicRecordingTls.Create(FSetup.ClientTls, FSetup.ServerTls);
  LRecording.HoldEarlyDataRejection := True;
  FSetup.ClientTls := LRecording as IQuicTlsClientFactory;
  FSetup.ServerTls := LRecording as IQuicTlsServerFactory;
  FPair := FSetup.NewPair;
  FPair.Link.Delay := 10000;
  FPair.Connect;
  for LI := 1 to 4 do
    FPair.Link.Drop(TQuicSide.Client, LI);
  LSteps := 0;
  while not FPair.Saw(TQuicSide.Client, TQuicConnectionEventKind.EarlyDataRejected) do
  begin
    CheckTrue(FPair.Step, 'the flight goes on');
    Inc(LSteps);
    CheckTrue(LSteps < 100, 'the rejection arrives');
  end;
  CheckTrue(FPair.Client.State = TQuicConnectionState.Handshaking, 'the handshake goes on');
  // the rejection came after the parameters, so it is what puts the new limits in force
  LStreams := FPair.Client.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'the first');
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'the second');
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'a third, above 2');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicZeroRttReject);
{$ELSE}
  RegisterTest(TTestQuicZeroRttReject.Suite);
{$ENDIF FPC}

end.
