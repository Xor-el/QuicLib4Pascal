{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicVersionNegotiationTests;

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
  QlpQuicVersionNegotiationPacket,
  QlpIQuicConfig,
  QlpQuicEndpointTypes,
  QlpQuicConnectionTypes,
  QlpIQuicConnection,
  QlpIQuicEndpoint,
  QlpQuicEndpoint,
  SupportQuicPair,
  SupportQuicEndpoint,
  QuicLibTestBase;

type
  /// <summary>Incompatible version negotiation (RFC 9000 6, RFC 9368 2.1) and the downgrade
  /// checks after it (RFC 9368 4).</summary>
  TTestQuicVersionNegotiation = class(TQuicLibTestCaseBase)
  strict private
  const
    Unknown = UInt32($1A2A3A4A);
  var
    FWorld: TSupportQuicEndpointWorld;
    procedure NewWorld(const AClientVersions, AServerVersions: array of UInt32);
    function Probe(AVersion: UInt32; ASize: Int32): TBytes;
    // a Version Negotiation packet answering the client's first datagram
    function Forged(const AFirst: TBytes; const AVersions: array of UInt32): TBytes;
    // connects without delivering, giving the client's first datagram
    function ConnectUndelivered(out AFirst: TBytes): TQuicConnectionHandle;
    function Versions(const AVersions: array of UInt32): TArray<UInt32>;
    procedure CheckVersionsTraced(ARecorder: TSupportQuicTraceRecorder; AChosen: UInt32);
    procedure CheckStillWaiting(AHandle: TQuicConnectionHandle; ASessions: Int32;
      const AName: string);
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestAServerListsItsVersionsAndAReservedOne;
    procedure TestWhatCannotBeAnsweredIsDropped;
    procedure TestAVersionOneServerAnswersVersionTwo;
    procedure TestTheClientStartsAgainInAListedVersion;
    procedure TestWithoutACommonVersionTheAttemptIsAbandoned;
    procedure TestAPacketListingTheVersionInUseIsIgnored;
    procedure TestAPacketWithOtherConnectionIdsIsIgnored;
    procedure TestAConnectionIgnoresAnotherDestinationConnectionId;
    procedure TestASecondVersionNegotiationIsIgnored;
    procedure TestVersionNegotiationAfterAPacketIsIgnored;
    procedure TestAForgedDowngradeIsDetected;
  end;

implementation

{ TTestQuicVersionNegotiation }

procedure TTestQuicVersionNegotiation.SetUp;
begin
  inherited SetUp;
  FWorld := nil;
end;

procedure TTestQuicVersionNegotiation.TearDown;
begin
  FreeAndNil(FWorld);
  inherited TearDown;
end;

function TTestQuicVersionNegotiation.Versions(
  const AVersions: array of UInt32): TArray<UInt32>;
var
  LI: Int32;
begin
  Result := nil;
  SetLength(Result, System.Length(AVersions));
  for LI := 0 to High(AVersions) do
    Result[LI] := AVersions[LI];
end;

procedure TTestQuicVersionNegotiation.NewWorld(
  const AClientVersions, AServerVersions: array of UInt32);
var
  LSetup: TSupportQuicEndpointSetup;
begin
  FreeAndNil(FWorld);
  LSetup := TSupportQuicEndpointSetup.Create;
  LSetup.ClientEndpoint.WithSupportedVersions(Versions(AClientVersions));
  LSetup.ServerEndpoint.WithSupportedVersions(Versions(AServerVersions));
  FWorld := TSupportQuicEndpointWorld.Create(LSetup);
end;

function TTestQuicVersionNegotiation.Probe(AVersion: UInt32; ASize: Int32): TBytes;
begin
  Result := TSupportQuicDatagrams.LongPacket(AVersion, 1, TSupportQuicDatagrams.Cid(1),
    DecodeHex('c1c2c3'), nil, ASize);
end;

function TTestQuicVersionNegotiation.Forged(const AFirst: TBytes;
  const AVersions: array of UInt32): TBytes;
var
  LDcidLength, LScidLength: Int32;
  LDcid, LScid: TBytes;
  LWriter: TQuicWriter;
begin
  LDcidLength := AFirst[5];
  LScidLength := AFirst[6 + LDcidLength];
  LDcid := CopySpan(AFirst, 6, LDcidLength);
  LScid := CopySpan(AFirst, 7 + LDcidLength, LScidLength);
  Result := nil;
  SetLength(Result, 200);
  LWriter := TQuicWriter.Create(Result, 0, 200);
  CheckTrue(TQuicVersionNegotiationPacket.TryWrite(LWriter, 0, LScid, LDcid,
    Versions(AVersions)));
  SetLength(Result, LWriter.Position);
end;

function TTestQuicVersionNegotiation.ConnectUndelivered(
  out AFirst: TBytes): TQuicConnectionHandle;
var
  LCount: Int32;
begin
  LCount := FWorld.Network.Log.Count;
  FWorld.Network.DropCount := 1;
  Result := FWorld.Connect;
  FWorld.Client.Flush;
  AFirst := FWorld.Network.Log[LCount].Data;
end;

procedure TTestQuicVersionNegotiation.CheckStillWaiting(AHandle: TQuicConnectionHandle;
  ASessions: Int32; const AName: string);
begin
  CheckNotNull(FWorld.ClientConnection(AHandle), AName);
  CheckEquals(Ord(TQuicConnectionState.Handshaking),
    Ord(FWorld.ClientConnection(AHandle).State), AName);
  CheckEquals(ASessions, FWorld.Setup.MockClient.Sessions, AName + ': no new session');
end;

procedure TTestQuicVersionNegotiation.TestAServerListsItsVersionsAndAReservedOne;
var
  LResponse: TBytes;
  LPacket: TQuicVersionNegotiationPacket;
  LI, LReserved: Int32;
begin
  NewWorld([TQuicVersions.V1], [TQuicVersions.V1, TQuicVersions.V2]);
  FWorld.Server.Receive(Probe(Unknown, 1200), FWorld.Client.Address);
  CheckEquals(1, FWorld.Network.Log.Count, 'one response');
  LResponse := FWorld.Network.Log[0].Data;
  CheckTrue(TQuicVersionNegotiationPacket.TryParse(LResponse, 0, System.Length(LResponse),
    LPacket));
  CheckEqualBytes('their SCID', DecodeHex('c1c2c3'),
    CopySpan(LResponse, LPacket.DcidOffset, LPacket.DcidLength));
  CheckEqualBytes('their DCID', TSupportQuicDatagrams.Cid(1),
    CopySpan(LResponse, LPacket.ScidOffset, LPacket.ScidLength));
  CheckEquals(3, LPacket.VersionCount);
  CheckEqualsUInt64(TQuicVersions.V1, LPacket.Versions[0]);
  CheckEqualsUInt64(TQuicVersions.V2, LPacket.Versions[1]);
  LReserved := 0;
  for LI := 0 to LPacket.VersionCount - 1 do
  begin
    CheckTrue(LPacket.Versions[LI] <> Unknown, 'the version of the probe is not listed');
    if TQuicVersions.IsReserved(LPacket.Versions[LI]) then
      Inc(LReserved);
  end;
  CheckEquals(1, LReserved, 'one greased version');
end;

procedure TTestQuicVersionNegotiation.TestWhatCannotBeAnsweredIsDropped;
var
  LInfo: TQuicDatagramInfo;
  LRoute: TQuicDatagramRoute;
  LResponse, LData: TBytes;
begin
  NewWorld([TQuicVersions.V1], [TQuicVersions.V1]);
  FWorld.Server.Receive(Probe(Unknown, 1199), FWorld.Client.Address);
  CheckEquals(0, FWorld.Network.Log.Count, 'too small a datagram');
  FWorld.Client.Receive(Probe(Unknown, 1200), FWorld.Server.Address);
  CheckEquals(0, FWorld.Network.Log.Count, 'a client answers none');
  // a Version Negotiation packet is not answered with another (RFC 9000 6.1)
  FWorld.Server.Receive(Probe(0, 1200), FWorld.Client.Address);
  CheckEquals(0, FWorld.Network.Log.Count, 'version 0 is answered with nothing');
  LInfo := Default(TQuicDatagramInfo);
  LInfo.Remote := FWorld.Client.Address;
  LData := Probe(Unknown, 1200);
  // 1 + 4 + (1 + 3) + (1 + 8) + two versions of four bytes
  SetLength(LResponse, 25);
  CheckFalse(FWorld.Server.Endpoint.HandleDatagram(0, LInfo, LData, 0, 1200, LResponse,
    LRoute), 'a buffer one byte short');
  SetLength(LResponse, 26);
  CheckTrue(FWorld.Server.Endpoint.HandleDatagram(0, LInfo, LData, 0, 1200, LResponse,
    LRoute), 'the exact size');
  CheckEquals(26, LRoute.Response.Size);
end;

procedure TTestQuicVersionNegotiation.TestAVersionOneServerAnswersVersionTwo;
var
  LResponse: TBytes;
  LPacket: TQuicVersionNegotiationPacket;
begin
  NewWorld([TQuicVersions.V1], [TQuicVersions.V1]);
  // a version 2 Initial, whose type bits are 1
  FWorld.Server.Receive(TSupportQuicDatagrams.LongPacket(TQuicVersions.V2, 1,
    TSupportQuicDatagrams.Cid(1), nil, nil, 1200), FWorld.Client.Address);
  LResponse := FWorld.Network.Log[0].Data;
  CheckTrue(TQuicVersionNegotiationPacket.TryParse(LResponse, 0, System.Length(LResponse),
    LPacket), 'a version this endpoint does not speak');
end;

procedure TTestQuicVersionNegotiation.TestTheClientStartsAgainInAListedVersion;
var
  LHandle: TQuicConnectionHandle;
begin
  NewWorld([TQuicVersions.V1, TQuicVersions.V2], [TQuicVersions.V2]);
  CheckTrue(FWorld.Establish(LHandle), 'established');
  CheckEqualsUInt64(TQuicVersions.V2, FWorld.ClientConnection(LHandle).Info.Version);
  CheckEqualsUInt64(TQuicVersions.V2, FWorld.ServerConnection(0).Info.Version);
  CheckEquals(2, FWorld.Setup.MockClient.Sessions, 'a new TLS session');
  CheckEqualsUInt64(TQuicVersions.V2, FWorld.Setup.MockClient.LastVersion);
  CheckVersionsTraced(FWorld.Setup.ClientTraces.Recorder(0), TQuicVersions.V2);
end;

procedure TTestQuicVersionNegotiation.CheckVersionsTraced(
  ARecorder: TSupportQuicTraceRecorder; AChosen: UInt32);
var
  LEvent: TQuicTraceEvent;
begin
  // at the start, at the Version Negotiation and at the choice
  CheckEquals(3, ARecorder.Count(TQuicTraceEventKind.VersionChosen), 'version events');
  LEvent := ARecorder.Event(TQuicTraceEventKind.VersionChosen, 0);
  CheckEqualsUInt64(0, LEvent.Version, 'none chosen at the start');
  CheckEquals(0, System.Length(LEvent.PeerOffered), 'nothing heard');
  LEvent := ARecorder.Event(TQuicTraceEventKind.VersionChosen, 1);
  CheckEqualsUInt64(0, LEvent.Version, 'none chosen yet');
  CheckTrue(System.Length(LEvent.PeerOffered) > 0, 'the server''s versions');
  CheckEqualsUInt64(AChosen, LEvent.PeerOffered[0], 'the one listed');
  LEvent := ARecorder.Event(TQuicTraceEventKind.VersionChosen, 2);
  CheckEqualsUInt64(AChosen, LEvent.Version, 'chosen');
end;

procedure TTestQuicVersionNegotiation.TestWithoutACommonVersionTheAttemptIsAbandoned;
var
  LHandle: TQuicConnectionHandle;
  LRecorder: TSupportQuicTraceRecorder;
  LCount: Int32;
begin
  NewWorld([TQuicVersions.V1], [TQuicVersions.V2]);
  LHandle := FWorld.Connect;
  FWorld.Network.Step;
  LCount := FWorld.Network.Log.Count;
  FWorld.Network.Step;
  LRecorder := FWorld.Setup.ClientTraces.Recorder(0);
  CheckEquals(Ord(TQuicConnectionErrorKind.VersionNegotiationFailed),
    Ord(FWorld.Client.LostError(LHandle).Kind));
  CheckEquals(1, LRecorder.Count(TQuicTraceEventKind.ConnectionClosed));
  CheckEquals(1, FWorld.Client.EndpointEventCount(TQuicEndpointEventKind.Drained),
    'drained at once');
  CheckFalse(FWorld.Client.Holds(LHandle));
  CheckEquals(2, LCount, 'the Initial and the Version Negotiation');
  CheckEquals(LCount, FWorld.Network.Log.Count, 'no CONNECTION_CLOSE');
end;

procedure TTestQuicVersionNegotiation.TestAPacketListingTheVersionInUseIsIgnored;
var
  LHandle: TQuicConnectionHandle;
  LFirst: TBytes;
begin
  NewWorld([TQuicVersions.V1, TQuicVersions.V2], [TQuicVersions.V1, TQuicVersions.V2]);
  LHandle := ConnectUndelivered(LFirst);
  FWorld.Client.Receive(Forged(LFirst, [TQuicVersions.V2, TQuicVersions.V1]),
    FWorld.Server.Address);
  CheckStillWaiting(LHandle, 1, 'listing version 1');
end;

procedure TTestQuicVersionNegotiation.TestAPacketWithOtherConnectionIdsIsIgnored;
var
  LHandle: TQuicConnectionHandle;
  LFirst, LForged: TBytes;
begin
  NewWorld([TQuicVersions.V1, TQuicVersions.V2], [TQuicVersions.V1, TQuicVersions.V2]);
  LHandle := ConnectUndelivered(LFirst);
  LForged := Forged(LFirst, [TQuicVersions.V2]);
  // the Source Connection ID must echo the one the client sent to
  LForged[LForged[5] + 7] := LForged[LForged[5] + 7] xor 1;
  FWorld.Client.Receive(LForged, FWorld.Server.Address);
  CheckStillWaiting(LHandle, 1, 'another source connection ID');
  // and the Destination Connection ID must be the one the client sent from
  LForged := Forged(LFirst, [TQuicVersions.V2]);
  LForged[6] := LForged[6] xor 1;
  FWorld.Client.Receive(LForged, FWorld.Server.Address);
  CheckStillWaiting(LHandle, 1, 'another destination connection ID');
end;

procedure TTestQuicVersionNegotiation.TestAConnectionIgnoresAnotherDestinationConnectionId;
var
  LSetup: TSupportQuicSetup;
  LPair: TSupportQuicPair;
  LFirst, LForged: TBytes;
begin
  // the connection itself, with no endpoint to route by the destination ID first
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LPair := LSetup.NewPair;
    try
      LPair.Link.Block(TQuicSide.Server, True);
      LPair.Connect;
      LPair.Flush;
      CheckTrue(LPair.SentCount > 0, 'the first datagram');
      LFirst := LPair.Sent(0).Data;
      // the Destination Connection ID must be the one the client sent from (RFC 9000 6.2)
      LForged := Forged(LFirst, [TQuicVersions.V2]);
      LForged[6] := LForged[6] xor 1;
      LPair.Deliver(TQuicSide.Client, LForged);
      CheckEquals(1, LSetup.MockClient.Sessions, 'another destination connection ID');
      LPair.Deliver(TQuicSide.Client, Forged(LFirst, [TQuicVersions.V2]));
      CheckEquals(2, LSetup.MockClient.Sessions, 'the right one is acted on');
    finally
      LPair.Free;
    end;
  finally
    LSetup.Free;
  end;
end;

procedure TTestQuicVersionNegotiation.TestASecondVersionNegotiationIsIgnored;
var
  LHandle: TQuicConnectionHandle;
  LFirst, LRestarted: TBytes;
  LCount: Int32;
begin
  NewWorld([TQuicVersions.V1, TQuicVersions.V2], [TQuicVersions.V1, TQuicVersions.V2]);
  LHandle := ConnectUndelivered(LFirst);
  LCount := FWorld.Network.Log.Count;
  FWorld.Network.DropCount := 1;
  FWorld.Client.Receive(Forged(LFirst, [TQuicVersions.V2]), FWorld.Server.Address);
  FWorld.Client.Flush;
  CheckEquals(2, FWorld.Setup.MockClient.Sessions, 'the first acted on');
  LRestarted := FWorld.Network.Log[LCount].Data;
  FWorld.Client.Receive(Forged(LRestarted, [TQuicVersions.V1]), FWorld.Server.Address);
  CheckStillWaiting(LHandle, 2, 'the second');
end;

procedure TTestQuicVersionNegotiation.TestVersionNegotiationAfterAPacketIsIgnored;
var
  LHandle: TQuicConnectionHandle;
  LFirst: TBytes;
  LCount: Int32;
begin
  NewWorld([TQuicVersions.V1, TQuicVersions.V2], [TQuicVersions.V1]);
  LCount := FWorld.Network.Log.Count;
  CheckTrue(FWorld.Establish(LHandle), 'established');
  LFirst := FWorld.Network.Log[LCount].Data;
  FWorld.Client.Receive(Forged(LFirst, [TQuicVersions.V2]), FWorld.Server.Address);
  CheckEquals(Ord(TQuicConnectionState.Established),
    Ord(FWorld.ClientConnection(LHandle).State));
  CheckEquals(1, FWorld.Setup.MockClient.Sessions);
end;

procedure TTestQuicVersionNegotiation.TestAForgedDowngradeIsDetected;
var
  LHandle: TQuicConnectionHandle;
  LFirst: TBytes;
  LError: TQuicConnectionError;
begin
  // the server would take version 1; the forged packet pushes the client to version 2
  NewWorld([TQuicVersions.V1, TQuicVersions.V2], [TQuicVersions.V2, TQuicVersions.V1]);
  LHandle := ConnectUndelivered(LFirst);
  FWorld.Client.Receive(Forged(LFirst, [TQuicVersions.V2]), FWorld.Server.Address);
  FWorld.Network.RunFor(50000);
  LError := FWorld.Client.LostError(LHandle);
  CheckEquals(Ord(TQuicConnectionErrorKind.TransportLocal), Ord(LError.Kind));
  CheckEqualsUInt64(TQuicTransportErrorCodes.VersionNegotiationError, LError.Code);
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicVersionNegotiation);
{$ELSE}
  RegisterTest(TTestQuicVersionNegotiation.Suite);
{$ENDIF FPC}

end.
