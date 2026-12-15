{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicCompatibleUpgradeTests;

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
  QlpQuicTransportErrorCodes,
  QlpQuicTraceTypes,
  QlpQuicWriter,
  QlpQuicRetryPacket,
  QlpRetryIntegrity,
  QlpIQuicConfig,
  QlpQuicEndpointTypes,
  QlpQuicConnectionTypes,
  QlpIQuicConnection,
  QlpIQuicEndpoint,
  QlpQuicEndpoint,
  SupportQuicPair,
  SupportQuicTls,
  SupportQuicEndpoint,
  QuicLibTestBase;

type
  /// <summary>Compatible version negotiation (RFC 9368 2.3, RFC 9369 4.1) through
  /// endpoints.</summary>
  TTestQuicCompatibleUpgrade = class(TQuicLibTestCaseBase)
  strict private
  var
    FWorld: TSupportQuicEndpointWorld;
    function Versions(const AVersions: array of UInt32): TArray<UInt32>;
    function RealSetup(const AClientVersions, AServerVersions: array of UInt32;
      AClientVersion: UInt32): TSupportQuicEndpointSetup;
    function MockSetup: TSupportQuicEndpointSetup;
    procedure NewWorld(ASetup: TSupportQuicEndpointSetup);
    procedure CheckVersion(AExpected: UInt32; AHandle: TQuicConnectionHandle);
    function VersionOf(const ADatagram: TBytes): UInt32;
    // the client's first flight, which is not delivered
    function FirstFlight(out AHandle: TQuicConnectionHandle): TArray<TBytes>;
    procedure CheckMockRefusal(AChosen: UInt32);
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestVersion1UpgradesToVersion2;
    procedure TestVersion2MovesToVersion1;
    procedure TestWithoutACompatibleVersionTheOriginalStays;
    procedure TestAnUpgradeAfterARetry;
    procedure TestAClientHelloOverTwoDatagramsIsAcknowledgedBeforeTheChoice;
    procedure TestARetransmittedOriginalInitialIsStillRead;
    procedure TestAForgedInitialOfAnUnofferedVersionIsDropped;
    procedure TestARetryOfAnotherVersionIsIgnored;
    procedure TestAChosenVersionThatIsNotThePacketsIsRefused;
    procedure TestAChosenVersionNotOfferedIsRefused;
    procedure TestAServerListMayBeEmptyOrOmitTheChosen;
    procedure TestAnUpgradedClientResumesInTheRememberedVersion;
    procedure TestAfterVersionNegotiationNoTicketOfTheOldVersionIsOffered;
  end;

implementation

{ TTestQuicCompatibleUpgrade }

procedure TTestQuicCompatibleUpgrade.SetUp;
begin
  inherited SetUp;
  FWorld := nil;
end;

procedure TTestQuicCompatibleUpgrade.TearDown;
begin
  FreeAndNil(FWorld);
  inherited TearDown;
end;

function TTestQuicCompatibleUpgrade.Versions(
  const AVersions: array of UInt32): TArray<UInt32>;
var
  LI: Int32;
begin
  Result := nil;
  SetLength(Result, System.Length(AVersions));
  for LI := 0 to High(AVersions) do
    Result[LI] := AVersions[LI];
end;

function TTestQuicCompatibleUpgrade.RealSetup(
  const AClientVersions, AServerVersions: array of UInt32;
  AClientVersion: UInt32): TSupportQuicEndpointSetup;
begin
  Result := TSupportQuicEndpointSetup.Create(TSupportQuicTls.ResumingClientFactory,
    TSupportQuicTls.ServerFactory(TSupportQuicTls.ServerBuilder(TSupportQuicTls.EcP256Chain)));
  Result.ClientEndpoint.WithSupportedVersions(Versions(AClientVersions));
  Result.ServerEndpoint.WithSupportedVersions(Versions(AServerVersions));
  Result.Client.WithVersion(AClientVersion);
end;

function TTestQuicCompatibleUpgrade.MockSetup: TSupportQuicEndpointSetup;
begin
  Result := TSupportQuicEndpointSetup.Create;
  // the server keeps version 1
  Result.ServerEndpoint.WithSupportedVersions(Versions([TQuicVersions.V1]));
end;

procedure TTestQuicCompatibleUpgrade.NewWorld(ASetup: TSupportQuicEndpointSetup);
begin
  FreeAndNil(FWorld);
  FWorld := TSupportQuicEndpointWorld.Create(ASetup);
end;

procedure TTestQuicCompatibleUpgrade.CheckVersion(AExpected: UInt32;
  AHandle: TQuicConnectionHandle);
var
  LServer: IQuicConnectionIo;
begin
  LServer := FWorld.ServerConnection(FWorld.Server.Accepted.Count - 1);
  CheckEqualsUInt64(AExpected, FWorld.ClientConnection(AHandle).Info.Version, 'the client');
  CheckEqualsUInt64(AExpected, LServer.Info.Version, 'the server');
end;

function TTestQuicCompatibleUpgrade.VersionOf(const ADatagram: TBytes): UInt32;
begin
  CheckTrue((ADatagram[0] and $80) <> 0, 'a long header');
  Result := (UInt32(ADatagram[1]) shl 24) or (UInt32(ADatagram[2]) shl 16) or
    (UInt32(ADatagram[3]) shl 8) or UInt32(ADatagram[4]);
end;

function TTestQuicCompatibleUpgrade.FirstFlight(
  out AHandle: TQuicConnectionHandle): TArray<TBytes>;
var
  LCount, LI: Int32;
begin
  LCount := FWorld.Network.Log.Count;
  FWorld.Network.DropCount := 100;
  AHandle := FWorld.Connect;
  FWorld.Client.Flush;
  FWorld.Network.DropCount := 0;
  Result := nil;
  SetLength(Result, FWorld.Network.Log.Count - LCount);
  for LI := 0 to System.Length(Result) - 1 do
    Result[LI] := FWorld.Network.Log[LCount + LI].Data;
end;

procedure TTestQuicCompatibleUpgrade.TestVersion1UpgradesToVersion2;
var
  LHandle: TQuicConnectionHandle;
  LId, LAccepted: UInt64;
  LRead: TBytes;
  LFinished: Boolean;
begin
  NewWorld(RealSetup([TQuicVersions.V1, TQuicVersions.V2],
    [TQuicVersions.V2, TQuicVersions.V1], TQuicVersions.V1));
  CheckTrue(FWorld.Establish(LHandle), 'established');
  CheckVersion(TQuicVersions.V2, LHandle);
  CheckTrue(FWorld.ClientConnection(LHandle).Streams.TryOpen(
    TQuicStreamDirection.Bidirectional, LId));
  FWorld.ClientConnection(LHandle).Streams.Write(LId, RepeatByte(3, 100), 0, 100);
  FWorld.Network.RunFor(10000);
  CheckTrue(FWorld.ServerConnection(0).Streams.TryAccept(
    TQuicStreamDirection.Bidirectional, LAccepted));
  SetLength(LRead, 200);
  CheckEquals(100, FWorld.ServerConnection(0).Streams.Read(LAccepted, LRead, 0, 200,
    LFinished));
end;

procedure TTestQuicCompatibleUpgrade.TestVersion2MovesToVersion1;
var
  LHandle: TQuicConnectionHandle;
begin
  NewWorld(RealSetup([TQuicVersions.V1, TQuicVersions.V2],
    [TQuicVersions.V1, TQuicVersions.V2], TQuicVersions.V2));
  CheckTrue(FWorld.Establish(LHandle), 'established');
  CheckVersion(TQuicVersions.V1, LHandle);
end;

procedure TTestQuicCompatibleUpgrade.TestWithoutACompatibleVersionTheOriginalStays;
var
  LHandle: TQuicConnectionHandle;
begin
  NewWorld(RealSetup([TQuicVersions.V1], [TQuicVersions.V2, TQuicVersions.V1],
    TQuicVersions.V1));
  CheckTrue(FWorld.Establish(LHandle), 'established');
  CheckVersion(TQuicVersions.V1, LHandle);
end;

procedure TTestQuicCompatibleUpgrade.TestAnUpgradeAfterARetry;
var
  LHandle: TQuicConnectionHandle;
  LSetup: TSupportQuicEndpointSetup;
begin
  LSetup := RealSetup([TQuicVersions.V1, TQuicVersions.V2],
    [TQuicVersions.V2, TQuicVersions.V1], TQuicVersions.V1);
  LSetup.Server.WithRetryRequired(True);
  NewWorld(LSetup);
  CheckTrue(FWorld.Establish(LHandle), 'established');
  CheckVersion(TQuicVersions.V2, LHandle);
  CheckEquals(1, FWorld.Setup.ClientTraces.Recorder(0).CountDetail(
    TQuicTraceEventKind.PacketReceived, 'retry'), 'through a Retry');
end;

procedure TTestQuicCompatibleUpgrade.TestAClientHelloOverTwoDatagramsIsAcknowledgedBeforeTheChoice;
var
  LHandle: TQuicConnectionHandle;
  LFlight: TArray<TBytes>;
  LCount, LI: Int32;
begin
  NewWorld(RealSetup([TQuicVersions.V1, TQuicVersions.V2],
    [TQuicVersions.V2, TQuicVersions.V1], TQuicVersions.V1));
  LFlight := FirstFlight(LHandle);
  CheckTrue(System.Length(LFlight) >= 2, 'the ClientHello takes more than one datagram');
  LCount := FWorld.Network.Log.Count;
  FWorld.Server.Receive(LFlight[0], FWorld.Client.Address);
  FWorld.Server.Flush;
  CheckTrue(FWorld.Network.Log.Count > LCount, 'an acknowledgment');
  for LI := LCount to FWorld.Network.Log.Count - 1 do
  begin
    CheckEqualsUInt64(TQuicVersions.V1, VersionOf(FWorld.Network.Log[LI].Data),
      'in the original version');
    FWorld.Client.Receive(FWorld.Network.Log[LI].Data, FWorld.Server.Address);
  end;
  CheckEquals(0, FWorld.Setup.ServerTraces.Recorder(0).CountOf(
    TQuicTraceEventKind.PacketSent, TQuicPacketSpace.Handshake), 'and nothing more');
  CheckEqualsUInt64(TQuicVersions.V1,
    FWorld.ClientConnection(LHandle).Info.Version, 'the acknowledgment fixes nothing');
  LCount := FWorld.Network.Log.Count;
  for LI := 1 to System.Length(LFlight) - 1 do
    FWorld.Server.Receive(LFlight[LI], FWorld.Client.Address);
  FWorld.Server.Flush;
  CheckEqualsUInt64(TQuicVersions.V2, VersionOf(FWorld.Network.Log[LCount].Data),
    'then in the negotiated version');
  CheckTrue(FWorld.Network.Establish(FWorld.Client, LHandle), 'established');
  CheckVersion(TQuicVersions.V2, LHandle);
end;

procedure TTestQuicCompatibleUpgrade.TestARetransmittedOriginalInitialIsStillRead;
var
  LHandle: TQuicConnectionHandle;
  LFlight: TArray<TBytes>;
  LRecorder: TSupportQuicTraceRecorder;
  LI, LBefore: Int32;
begin
  NewWorld(RealSetup([TQuicVersions.V1, TQuicVersions.V2],
    [TQuicVersions.V2, TQuicVersions.V1], TQuicVersions.V1));
  LFlight := FirstFlight(LHandle);
  FWorld.Network.DropCount := 100;
  for LI := 0 to System.Length(LFlight) - 1 do
    FWorld.Server.Receive(LFlight[LI], FWorld.Client.Address);
  FWorld.Server.Flush;
  FWorld.Network.DropCount := 0;
  LRecorder := FWorld.Setup.ServerTraces.Recorder(0);
  CheckEqualsUInt64(TQuicVersions.V2,
    FWorld.ServerConnection(0).Info.Version, 'the server has chosen');
  LBefore := LRecorder.CountOf(TQuicTraceEventKind.PacketReceived, TQuicPacketSpace.Initial);
  // the client saw nothing, and repeats its original version Initials
  CheckTrue(FWorld.Network.Establish(FWorld.Client, LHandle), 'established');
  CheckTrue(LRecorder.CountOf(TQuicTraceEventKind.PacketReceived, TQuicPacketSpace.Initial) >
    LBefore, 'read again');
  CheckVersion(TQuicVersions.V2, LHandle);
end;

procedure TTestQuicCompatibleUpgrade.TestAForgedInitialOfAnUnofferedVersionIsDropped;
var
  LHandle: TQuicConnectionHandle;
  LFlight: TArray<TBytes>;
  LScid, LForged: TBytes;
  LI: Int32;
begin
  NewWorld(RealSetup([TQuicVersions.V1], [TQuicVersions.V1], TQuicVersions.V1));
  LFlight := FirstFlight(LHandle);
  LScid := CopySpan(LFlight[0], 7 + LFlight[0][5], LFlight[0][6 + LFlight[0][5]]);
  LForged := TSupportQuicDatagrams.LongPacket(TQuicVersions.V2, 1, LScid,
    TSupportQuicDatagrams.Cid(5), nil, 1200);
  FWorld.Client.Receive(LForged, FWorld.Server.Address);
  CheckEquals(1, FWorld.Setup.ClientTraces.Recorder(0).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'version'), 'dropped');
  CheckEqualsUInt64(TQuicVersions.V1, FWorld.ClientConnection(LHandle).Info.Version);
  for LI := 0 to System.Length(LFlight) - 1 do
    FWorld.Server.Receive(LFlight[LI], FWorld.Client.Address);
  CheckTrue(FWorld.Network.Establish(FWorld.Client, LHandle), 'established');
end;

procedure TTestQuicCompatibleUpgrade.TestARetryOfAnotherVersionIsIgnored;
var
  LHandle: TQuicConnectionHandle;
  LFlight: TArray<TBytes>;
  LDcid, LScid, LRetry, LTag: TBytes;
  LWriter: TQuicWriter;
  LI: Int32;
begin
  NewWorld(RealSetup([TQuicVersions.V1, TQuicVersions.V2], [TQuicVersions.V1],
    TQuicVersions.V1));
  LFlight := FirstFlight(LHandle);
  LDcid := CopySpan(LFlight[0], 6, LFlight[0][5]);
  LScid := CopySpan(LFlight[0], 7 + LFlight[0][5], LFlight[0][6 + LFlight[0][5]]);
  SetLength(LRetry, 100);
  LWriter := TQuicWriter.Create(LRetry, 0, 84);
  CheckTrue(TQuicRetryPacket.TryWriteWithoutTag(LWriter, TQuicVersions.V2, 0, LScid,
    TSupportQuicDatagrams.Cid(5), DecodeHex('deadbeef')));
  SetLength(LRetry, LWriter.Position);
  LTag := TRetryIntegrity.ComputeTag(FWorld.Setup.Crypto, TQuicVersions.V2, LDcid, LRetry);
  FWorld.Client.Receive(ConcatBytes(LRetry, LTag), FWorld.Server.Address);
  CheckEquals(1, FWorld.Setup.ClientTraces.Recorder(0).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'retry'), 'ignored');
  CheckEqualsUInt64(TQuicVersions.V1, FWorld.ClientConnection(LHandle).Info.Version);
  for LI := 0 to System.Length(LFlight) - 1 do
    FWorld.Server.Receive(LFlight[LI], FWorld.Client.Address);
  CheckTrue(FWorld.Network.Establish(FWorld.Client, LHandle), 'established');
end;

procedure TTestQuicCompatibleUpgrade.CheckMockRefusal(AChosen: UInt32);
var
  LHandle: TQuicConnectionHandle;
  LSetup: TSupportQuicEndpointSetup;
  LError: TQuicConnectionError;
begin
  LSetup := MockSetup;
  LSetup.MockServer.Options.ChosenVersion := AChosen;
  NewWorld(LSetup);
  LHandle := FWorld.Connect;
  FWorld.Network.RunFor(20000);
  LError := FWorld.Client.LostError(LHandle);
  CheckEquals(Ord(TQuicConnectionErrorKind.TransportLocal), Ord(LError.Kind));
  CheckEqualsUInt64(TQuicTransportErrorCodes.VersionNegotiationError, LError.Code);
end;

procedure TTestQuicCompatibleUpgrade.TestAChosenVersionThatIsNotThePacketsIsRefused;
begin
  // offered by the client, but the packets are version 1
  CheckMockRefusal(TQuicVersions.V2);
end;

procedure TTestQuicCompatibleUpgrade.TestAChosenVersionNotOfferedIsRefused;
begin
  CheckMockRefusal(UInt32($1A2A3A4A));
end;

procedure TTestQuicCompatibleUpgrade.TestAServerListMayBeEmptyOrOmitTheChosen;
var
  LHandle: TQuicConnectionHandle;
  LSetup: TSupportQuicEndpointSetup;
  LI: Int32;
begin
  for LI := 0 to 1 do
  begin
    LSetup := MockSetup;
    LSetup.MockServer.Options.ReplaceAvailable := True;
    if LI = 1 then
      LSetup.MockServer.Options.AvailableVersions := Versions([TQuicVersions.V2]);
    NewWorld(LSetup);
    CheckTrue(FWorld.Establish(LHandle), Format('list %d accepted', [LI]));
  end;
end;

procedure TTestQuicCompatibleUpgrade.TestAnUpgradedClientResumesInTheRememberedVersion;
var
  LHandle: TQuicConnectionHandle;
  LFlight: TArray<TBytes>;
  LEvent: TQuicEndpointEvent;
  LI: Int32;
begin
  NewWorld(RealSetup([TQuicVersions.V1, TQuicVersions.V2],
    [TQuicVersions.V2, TQuicVersions.V1], TQuicVersions.V1));
  CheckTrue(FWorld.Establish(LHandle), 'established');
  CheckFalse(FWorld.ClientConnection(LHandle).Info.Resumed);
  CheckTrue(FWorld.Client.EndpointEventCount(
    TQuicEndpointEventKind.TicketVersionLearned) > 0, 'a ticket');
  LEvent := FWorld.Client.EndpointEvent(TQuicEndpointEventKind.TicketVersionLearned, 0);
  CheckEqualsUInt64(TQuicVersions.V2, LEvent.Version, 'of the negotiated version');
  CheckEquals(TSupportQuicTls.ServerName, LEvent.ServerName);

  LFlight := FirstFlight(LHandle);
  CheckEqualsUInt64(TQuicVersions.V2, VersionOf(LFlight[0]), 'starts in the remembered one');
  for LI := 0 to System.Length(LFlight) - 1 do
    FWorld.Server.Receive(LFlight[LI], FWorld.Client.Address);
  CheckTrue(FWorld.Network.Establish(FWorld.Client, LHandle), 'established again');
  CheckTrue(FWorld.ClientConnection(LHandle).Info.Resumed, 'resumed');
end;

procedure TTestQuicCompatibleUpgrade.TestAfterVersionNegotiationNoTicketOfTheOldVersionIsOffered;
var
  LHandle: TQuicConnectionHandle;
  LSetup: TSupportQuicEndpointSetup;
  LConfig: IQuicEndpointConfig;
begin
  LSetup := RealSetup([TQuicVersions.V1, TQuicVersions.V2], [TQuicVersions.V1],
    TQuicVersions.V1);
  NewWorld(LSetup);
  CheckTrue(FWorld.Establish(LHandle), 'established in version 1, with a ticket');
  // the server now speaks version 2 only
  LSetup.ServerEndpoint.WithSupportedVersions(Versions([TQuicVersions.V2]));
  LConfig := LSetup.ServerEndpointConfig;
  FWorld.Server.Restart(TQuicEndpoint.Open(LConfig, LSetup.ServerConfig));
  CheckTrue(FWorld.Establish(LHandle), 'established in version 2');
  CheckEqualsUInt64(TQuicVersions.V2, FWorld.ClientConnection(LHandle).Info.Version);
  CheckFalse(FWorld.ClientConnection(LHandle).Info.Resumed, 'a full handshake');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicCompatibleUpgrade);
{$ELSE}
  RegisterTest(TTestQuicCompatibleUpgrade.Suite);
{$ENDIF FPC}

end.
