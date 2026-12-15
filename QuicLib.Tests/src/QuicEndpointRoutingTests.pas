{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicEndpointRoutingTests;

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
  QlpQuicTraceTypes,
  QlpQuicVersions,
  QlpIQuicCryptoProvider,
  QlpIQuicConfig,
  QlpQuicConfigBuilders,
  QlpQuicEndpointTypes,
  QlpQuicConnectionTypes,
  QlpIQuicIncoming,
  QlpIQuicConnection,
  QlpIQuicEndpoint,
  QlpQuicEndpoint,
  MockQuicRandom,
  SupportQuicCrypto,
  SupportQuicPair,
  SupportQuicEndpoint,
  QuicLibTestBase;

type
  /// <summary>An incoming no endpoint issued.</summary>
  TTestHostIncoming = class(TInterfacedObject, IQuicIncoming)
  public
    function Remote: TQuicAddress;
    function Local: TQuicAddress;
    function Version: UInt32;
    function HasValidatedAddress: Boolean;
    function MayRetry: Boolean;
  end;

  /// <summary>Routing, the two roles, incoming decisions and incoming limits.</summary>
  TTestQuicEndpointRouting = class(TQuicLibTestCaseBase)
  strict private
  type
    TDecision = (Accept, Refuse, Retry, Ignore);
  var
    FWorld: TSupportQuicEndpointWorld;
    FDcid: UInt32;
    procedure NewWorld(ASetup: TSupportQuicEndpointSetup);
    // a new server host with the given limits, which keeps its incomings
    function NewServer(AMaxIncoming: Int32; APerIncoming, ATotal: Int64;
      APort: UInt16): TSupportQuicHost;
    function NextDcid: TBytes;
    function SendInitial(AHost: TSupportQuicHost; const ADcid: TBytes): TQuicDatagramRouteKind;
    function Verdict(AHost: TSupportQuicHost; const AData: TBytes): TQuicDatagramRouteKind;
    procedure CheckVerdict(AExpected, AActual: TQuicDatagramRouteKind; const AName: string);
    // the client's first datagram, which is not delivered
    function ClientFirstDatagram: TBytes;
    function DcidOf(const AInitial: TBytes): TBytes;
    procedure Decide(AHost: TSupportQuicHost; AIndex: Int32; ADecision: TDecision);
    function Raises(AEndpoint: IQuicServerEndpoint; const AIncoming: IQuicIncoming;
      ADecision: TDecision): Boolean;
    procedure CheckAllRaise(AEndpoint: IQuicServerEndpoint; const AIncoming: IQuicIncoming;
      const AName: string);
    procedure DoForeignCheck(AFirst, ASecond: TSupportQuicHost; const AName: string);
    // two undecided incomings and the facet of a server endpoint, whose own reference is gone
    // when this returns
    procedure TakeFacet(out AFacet: IQuicServerEndpoint; out AFirst, ASecond: IQuicIncoming);
    // an undecided incoming of a server endpoint that is freed when this returns
    function TakeIncoming: IQuicIncoming;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestAHandshakeAndDataThroughEndpoints;
    procedure TestIssuedConnectionIdsAreRouted;
    procedure TestDrainedConnectionsAreForgotten;
    procedure TestTheServerRoleIsAFacet;
    procedure TestTheFacetAloneKeepsTheEndpoint;
    procedure TestAClientOnlyEndpointDropsAnInitial;
    procedure TestOneEndpointTakesBothRoles;
    procedure TestANilServerConfigIsRefused;
    procedure TestAForeignIncomingRaises;
    procedure TestAForeignIncomingRaisesWithTheSameSeed;
    procedure TestAnIncomingOfAFreedEndpointRaises;
    procedure TestAnIncomingOutlivesItsEndpoint;
    procedure TestAnIncomingNamesTheLocalAddressItCameTo;
    procedure TestAHostMadeIncomingRaises;
    procedure TestASecondDecisionRaises;
    procedure TestRetryOnARetriedIncomingIsNoDecision;
    procedure TestAResponseThatDoesNotFitIsNoDecision;
    procedure TestRefuseClosesTheClient;
    procedure TestIgnoreSendsNothing;
    procedure TestAnInitialThatCannotOpenAConnectionIsDropped;
    procedure TestAtMaxIncomingAnInitialIsDropped;
    procedure TestTheTotalBytesLimitTheIncomings;
    procedure TestAnIncomingKeepsWhatFitsItsOwnLimit;
    procedure TestAHeldDatagramIsAtMostTheUdpPayload;
    procedure TestAFloodOfSmallDatagramsStaysBounded;
    procedure TestADecisionGivesBackExactlyItsCharge;
    procedure TestAReleasedIncomingIsDroppedOnce;
    procedure TestAReleasedIncomingFreesItsSlotAtOnce;
    procedure TestIncomingsAreDecidedInAnyOrder;
    procedure TestAnAcceptedConnectionKeepsTheRouteOfItsFirstInitial;
    procedure TestBadArgumentsAreRefused;
    procedure TestTheConnectionIdOfAPreferredAddressIsRouted;
    procedure TestNoPreferredAddressForALocalThatCannotBeToldApart;
  end;

implementation

{ TTestHostIncoming }

function TTestHostIncoming.Remote: TQuicAddress;
begin
  Result := Default(TQuicAddress);
end;

function TTestHostIncoming.Local: TQuicAddress;
begin
  Result := Default(TQuicAddress);
end;

function TTestHostIncoming.Version: UInt32;
begin
  Result := 1;
end;

function TTestHostIncoming.HasValidatedAddress: Boolean;
begin
  Result := False;
end;

function TTestHostIncoming.MayRetry: Boolean;
begin
  Result := False;
end;

{ TTestQuicEndpointRouting }

procedure TTestQuicEndpointRouting.SetUp;
begin
  inherited SetUp;
  FDcid := 0;
end;

procedure TTestQuicEndpointRouting.TearDown;
begin
  FreeAndNil(FWorld);
  inherited TearDown;
end;

procedure TTestQuicEndpointRouting.NewWorld(ASetup: TSupportQuicEndpointSetup);
begin
  FreeAndNil(FWorld);
  FWorld := TSupportQuicEndpointWorld.Create(ASetup);
end;

function TTestQuicEndpointRouting.NewServer(AMaxIncoming: Int32;
  APerIncoming, ATotal: Int64; APort: UInt16): TSupportQuicHost;
var
  LLimits: TQuicIncomingBufferLimits;
begin
  FWorld.Setup.Server.WithMaxIncoming(AMaxIncoming);
  LLimits.PerIncoming := APerIncoming;
  LLimits.Total := ATotal;
  FWorld.Setup.Server.WithIncomingBufferLimits(LLimits);
  Result := FWorld.Network.AddHost(TQuicEndpoint.Open(FWorld.Setup.ServerEndpointConfig,
    FWorld.Setup.ServerConfig), APort);
  Result.AutoAccept := False;
end;

function TTestQuicEndpointRouting.NextDcid: TBytes;
begin
  Inc(FDcid);
  Result := TSupportQuicDatagrams.Cid(FDcid);
end;

function TTestQuicEndpointRouting.Verdict(AHost: TSupportQuicHost;
  const AData: TBytes): TQuicDatagramRouteKind;
var
  LKind: TQuicDatagramRouteKind;
  LBefore: array[TQuicDatagramRouteKind] of Int32;
begin
  for LKind := Low(TQuicDatagramRouteKind) to High(TQuicDatagramRouteKind) do
    LBefore[LKind] := AHost.Verdicts(LKind);
  AHost.Receive(AData, TSupportQuicNetwork.Address(50000));
  Result := TQuicDatagramRouteKind.Dropped;
  for LKind := Low(TQuicDatagramRouteKind) to High(TQuicDatagramRouteKind) do
    if AHost.Verdicts(LKind) > LBefore[LKind] then
      Result := LKind;
end;

function TTestQuicEndpointRouting.SendInitial(AHost: TSupportQuicHost;
  const ADcid: TBytes): TQuicDatagramRouteKind;
begin
  Result := Verdict(AHost, TSupportQuicDatagrams.Initial(ADcid, 1200));
end;

procedure TTestQuicEndpointRouting.CheckVerdict(AExpected, AActual: TQuicDatagramRouteKind;
  const AName: string);
begin
  CheckEquals(Ord(AExpected), Ord(AActual), AName);
end;

function TTestQuicEndpointRouting.ClientFirstDatagram: TBytes;
var
  LCount: Int32;
begin
  LCount := FWorld.Network.Log.Count;
  FWorld.Network.DropCount := 1;
  FWorld.Connect;
  FWorld.Client.Flush;
  CheckEquals(LCount + 1, FWorld.Network.Log.Count, 'one datagram');
  Result := FWorld.Network.Log[LCount].Data;
  CheckEquals(1200, System.Length(Result), 'a padded Initial');
end;

function TTestQuicEndpointRouting.DcidOf(const AInitial: TBytes): TBytes;
begin
  Result := CopySpan(AInitial, 6, AInitial[5]);
end;

procedure TTestQuicEndpointRouting.Decide(AHost: TSupportQuicHost; AIndex: Int32;
  ADecision: TDecision);
var
  LIncoming: IQuicIncoming;
  LBuffer: TBytes;
  LTransmit: TQuicTransmit;
begin
  LIncoming := AHost.Incomings[AIndex];
  AHost.Incomings.Delete(AIndex);
  SetLength(LBuffer, 1500);
  case ADecision of
    TDecision.Accept:
      AHost.Accept(LIncoming);
    TDecision.Refuse:
      CheckTrue(AHost.Server.Refuse(FWorld.Network.Clock.Now, LIncoming, LBuffer, LTransmit),
        'refused');
    TDecision.Retry:
      CheckTrue(AHost.Server.Retry(FWorld.Network.Clock.Now, LIncoming, LBuffer, LTransmit),
        'retried');
    TDecision.Ignore:
      AHost.Server.Ignore(LIncoming);
  end;
end;

function TTestQuicEndpointRouting.Raises(AEndpoint: IQuicServerEndpoint;
  const AIncoming: IQuicIncoming; ADecision: TDecision): Boolean;
var
  LBuffer: TBytes;
  LTransmit: TQuicTransmit;
  LHandle: TQuicConnectionHandle;
begin
  SetLength(LBuffer, 1500);
  Result := False;
  try
    case ADecision of
      TDecision.Accept:
        AEndpoint.Accept(0, AIncoming, LHandle);
      TDecision.Refuse:
        AEndpoint.Refuse(0, AIncoming, LBuffer, LTransmit);
      TDecision.Retry:
        AEndpoint.Retry(0, AIncoming, LBuffer, LTransmit);
      TDecision.Ignore:
        AEndpoint.Ignore(AIncoming);
    end;
  except
    on EQuicInvalidOperationException do
      Result := True;
  end;
end;

procedure TTestQuicEndpointRouting.CheckAllRaise(AEndpoint: IQuicServerEndpoint;
  const AIncoming: IQuicIncoming; const AName: string);
var
  LDecision: TDecision;
begin
  for LDecision := Low(TDecision) to High(TDecision) do
    CheckTrue(Raises(AEndpoint, AIncoming, LDecision),
      Format('%s: decision %d raises', [AName, Ord(LDecision)]));
end;

procedure TTestQuicEndpointRouting.DoForeignCheck(AFirst, ASecond: TSupportQuicHost;
  const AName: string);
begin
  CheckVerdict(TQuicDatagramRouteKind.NewConnection, SendInitial(AFirst, NextDcid), AName);
  CheckAllRaise(ASecond.Server, AFirst.Incomings[0], AName);
  // again with one of its own held at the same place
  CheckVerdict(TQuicDatagramRouteKind.NewConnection, SendInitial(ASecond, NextDcid), AName);
  CheckAllRaise(ASecond.Server, AFirst.Incomings[0], AName + ', holding one');
  CheckEquals(0, ASecond.ConnectionCount, AName);
  // each still decides its own
  Decide(AFirst, 0, TDecision.Accept);
  CheckEquals(1, AFirst.ConnectionCount, AName);
  Decide(ASecond, 0, TDecision.Accept);
  CheckEquals(1, ASecond.ConnectionCount, AName);
end;

procedure TTestQuicEndpointRouting.TakeFacet(out AFacet: IQuicServerEndpoint;
  out AFirst, ASecond: IQuicIncoming);
var
  LEndpoint: IQuicEndpoint;
  LInfo: TQuicDatagramInfo;
  LRoute: TQuicDatagramRoute;
  LResponse: TBytes;
begin
  LEndpoint := TQuicEndpoint.Open(FWorld.Setup.ServerEndpointConfig,
    FWorld.Setup.ServerConfig);
  LInfo := Default(TQuicDatagramInfo);
  LInfo.Remote := TSupportQuicNetwork.Address(50000);
  SetLength(LResponse, 1500);
  CheckTrue(LEndpoint.HandleDatagram(0, LInfo, TSupportQuicDatagrams.Initial(NextDcid, 1200), 0,
    1200, LResponse, LRoute), 'the first');
  AFirst := LRoute.Incoming;
  CheckTrue(LEndpoint.HandleDatagram(0, LInfo, TSupportQuicDatagrams.Initial(NextDcid, 1200), 0,
    1200, LResponse, LRoute), 'the second');
  ASecond := LRoute.Incoming;
  CheckTrue(Supports(LEndpoint, IQuicServerEndpoint, AFacet), 'a server');
end;

function TTestQuicEndpointRouting.TakeIncoming: IQuicIncoming;
var
  LEndpoint: IQuicEndpoint;
  LInfo: TQuicDatagramInfo;
  LRoute: TQuicDatagramRoute;
  LResponse: TBytes;
begin
  LEndpoint := TQuicEndpoint.Open(FWorld.Setup.ServerEndpointConfig,
    FWorld.Setup.ServerConfig);
  LInfo := Default(TQuicDatagramInfo);
  LInfo.Remote := TSupportQuicNetwork.Address(50000);
  SetLength(LResponse, 1500);
  CheckTrue(LEndpoint.HandleDatagram(0, LInfo, TSupportQuicDatagrams.Initial(NextDcid, 1200), 0,
    1200, LResponse, LRoute), 'an incoming');
  Result := LRoute.Incoming;
end;

procedure TTestQuicEndpointRouting.TestTheFacetAloneKeepsTheEndpoint;
var
  LFacet: IQuicServerEndpoint;
  LFirst, LSecond: IQuicIncoming;
  LConnection: IQuicConnectionIo;
  LHandle: TQuicConnectionHandle;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  TakeFacet(LFacet, LFirst, LSecond);
  // the endpoint reference is released; the facet does not answer it, and does not need it
  CheckFalse(Supports(LFacet, IQuicEndpoint), 'the facet is not the endpoint');
  LConnection := LFacet.Accept(0, LFirst, LHandle);
  CheckTrue(LConnection <> nil, 'it accepts');
  CheckEquals(50000, Int32(LSecond.Remote.Port), 'the other incoming answers');
  CheckTrue(LSecond.Version = TQuicVersions.V1, 'its version');
  LFacet.Ignore(LSecond);
  CheckFalse(Supports(LFacet, IQuicEndpoint), 'still not the endpoint');
end;

procedure TTestQuicEndpointRouting.TestAHandshakeAndDataThroughEndpoints;
var
  LHandle: TQuicConnectionHandle;
  LClient, LServer: IQuicConnectionIo;
  LId, LAccepted: UInt64;
  LData, LRead: TBytes;
  LFinished: Boolean;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  CheckTrue(FWorld.Establish(LHandle), 'established');
  LClient := FWorld.ClientConnection(LHandle);
  LServer := FWorld.ServerConnection(0);
  LData := RepeatByte($5A, 5000);
  CheckTrue(LClient.Streams.TryOpen(TQuicStreamDirection.Bidirectional, LId));
  CheckEquals(5000, LClient.Streams.Write(LId, LData, 0, 5000));
  LClient.Streams.Finish(LId);
  FWorld.Network.RunFor(100000);
  CheckTrue(LServer.Streams.TryAccept(TQuicStreamDirection.Bidirectional, LAccepted));
  SetLength(LRead, 6000);
  CheckEquals(5000, LServer.Streams.Read(LAccepted, LRead, 0, 6000, LFinished));
  CheckTrue(LFinished);
  CheckEqualBytes('the data', LData, CopySpan(LRead, 0, 5000));
end;

procedure TTestQuicEndpointRouting.TestIssuedConnectionIdsAreRouted;
var
  LHandle: TQuicConnectionHandle;
  LI: Int32;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  CheckTrue(FWorld.Establish(LHandle), 'established');
  // the client's limit is 5: four more than the first
  CheckEquals(4, FWorld.Server.Issued.Count, 'the server issued');
  CheckEquals(4, FWorld.Client.Issued.Count, 'the client issued');
  for LI := 0 to FWorld.Server.Issued.Count - 1 do
  begin
    CheckVerdict(TQuicDatagramRouteKind.ToConnection,
      Verdict(FWorld.Server, TSupportQuicDatagrams.Short(FWorld.Server.Issued[LI].Cid, 60)),
      Format('connection ID %d', [LI]));
    CheckEquals(16, System.Length(FWorld.Server.Issued[LI].ResetToken));
  end;
  // each peer took the token of the connection ID it sends to
  CheckEquals(1, FWorld.Client.EndpointEventCount(TQuicEndpointEventKind.ResetTokenIssued),
    'the client routes the server''s reset token');
end;

procedure TTestQuicEndpointRouting.TestDrainedConnectionsAreForgotten;
var
  LHandle: TQuicConnectionHandle;
  LCid: TBytes;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  CheckTrue(FWorld.Establish(LHandle), 'established');
  LCid := System.Copy(FWorld.Server.Issued[0].Cid);
  FWorld.ClientConnection(LHandle).Close(FWorld.Network.Clock.Now, 7, nil);
  FWorld.Network.RunFor(60000000);
  CheckEquals(0, FWorld.Client.ConnectionCount, 'the client drained');
  CheckEquals(0, FWorld.Server.ConnectionCount, 'the server drained');
  CheckVerdict(TQuicDatagramRouteKind.Respond,
    Verdict(FWorld.Server, TSupportQuicDatagrams.Short(LCid, 60)),
    'an unknown connection ID now draws a stateless reset');
  // the freed handle is taken again
  CheckTrue(FWorld.Establish(LHandle), 'established again');
  CheckEquals(0, LHandle);
end;

procedure TTestQuicEndpointRouting.TestTheServerRoleIsAFacet;
var
  LServer: IQuicServerEndpoint;
  LEndpoint: IQuicEndpoint;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  CheckFalse(Supports(FWorld.Client.Endpoint, IQuicServerEndpoint), 'client only');
  CheckTrue(Supports(FWorld.Server.Endpoint, IQuicServerEndpoint, LServer), 'a server');
  CheckFalse(Supports(LServer, IQuicEndpoint, LEndpoint), 'the facet is the role');
end;

procedure TTestQuicEndpointRouting.TestAClientOnlyEndpointDropsAnInitial;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  CheckVerdict(TQuicDatagramRouteKind.Dropped, SendInitial(FWorld.Client, NextDcid),
    'dropped');
  CheckEquals(0, FWorld.Network.Log.Count, 'nothing sent');
end;

procedure TTestQuicEndpointRouting.TestOneEndpointTakesBothRoles;
var
  LSecond: TSupportQuicHost;
  LHandle, LOut: TQuicConnectionHandle;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  LSecond := FWorld.Network.AddHost(TQuicEndpoint.Open(FWorld.Setup.ServerEndpointConfig,
    FWorld.Setup.ServerConfig), 4434);
  CheckTrue(FWorld.Establish(LHandle), 'it takes a connection');
  LOut := LSecond.Connect(FWorld.Server, FWorld.ClientConfig, 'localhost');
  CheckTrue(FWorld.Network.Establish(LSecond, LOut), 'it opens one');
  LOut := FWorld.Server.Connect(LSecond, FWorld.ClientConfig, 'localhost');
  CheckTrue(FWorld.Network.Establish(FWorld.Server, LOut), 'the server opens one');
end;

procedure TTestQuicEndpointRouting.TestANilServerConfigIsRefused;
var
  LRaised: Boolean;
  LEndpoint: IQuicEndpoint;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  LRaised := False;
  try
    LEndpoint := TQuicEndpoint.Open(FWorld.Setup.ServerEndpointConfig, nil);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised);
end;

procedure TTestQuicEndpointRouting.TestAForeignIncomingRaises;
var
  LFirst, LSecond: TSupportQuicHost;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  LFirst := NewServer(8, 65536, 1048576, 5001);
  LSecond := NewServer(8, 65536, 1048576, 5002);
  DoForeignCheck(LFirst, LSecond, 'another server');
end;

procedure TTestQuicEndpointRouting.TestAForeignIncomingRaisesWithTheSameSeed;
var
  LSetup: TSupportQuicEndpointSetup;
  LHosts: array[0..1] of TSupportQuicHost;
  LBuilder: IQuicEndpointConfigBuilder;
  LCrypto: IQuicCryptoProvider;
  LI: Int32;
begin
  LSetup := TSupportQuicEndpointSetup.Create;
  NewWorld(LSetup);
  for LI := 0 to 1 do
  begin
    LCrypto := TMockQuicSeededCrypto.Create(TSupportQuicCrypto.Provider, 99);
    LBuilder := TQuicEndpointConfigBuilder.Create(LCrypto) as IQuicEndpointConfigBuilder;
    LHosts[LI] := FWorld.Network.AddHost(TQuicEndpoint.Open(LBuilder.Build,
      LSetup.ServerConfig), 5001 + LI);
    LHosts[LI].AutoAccept := False;
  end;
  DoForeignCheck(LHosts[0], LHosts[1], 'the same seed');
end;

procedure TTestQuicEndpointRouting.TestAnIncomingOfAFreedEndpointRaises;
var
  LEndpointConfig: IQuicEndpointConfig;
  LServerConfig: IQuicServerConfig;
  LEndpoint: IQuicEndpoint;
  LSecond: IQuicServerEndpoint;
  LInfo: TQuicDatagramInfo;
  LRoute: TQuicDatagramRoute;
  LResponse: TBytes;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  LEndpointConfig := FWorld.Setup.ServerEndpointConfig;
  LServerConfig := FWorld.Setup.ServerConfig;
  LInfo := Default(TQuicDatagramInfo);
  LInfo.Remote := TSupportQuicNetwork.Address(50000);
  SetLength(LResponse, 1500);
  LEndpoint := TQuicEndpoint.Open(LEndpointConfig, LServerConfig);
  CheckTrue(LEndpoint.HandleDatagram(0, LInfo, TSupportQuicDatagrams.Initial(NextDcid, 1200), 0,
    1200, LResponse, LRoute));
  LEndpoint := nil;
  LEndpoint := TQuicEndpoint.Open(LEndpointConfig, LServerConfig);
  CheckTrue(Supports(LEndpoint, IQuicServerEndpoint, LSecond));
  CheckAllRaise(LSecond, LRoute.Incoming, 'of a freed endpoint');
end;

procedure TTestQuicEndpointRouting.TestAnIncomingOutlivesItsEndpoint;
var
  LIncoming: IQuicIncoming;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  LIncoming := TakeIncoming;
  // the endpoint is gone; what the host was told stays true, and releasing it touches nothing
  CheckEquals(50000, Int32(LIncoming.Remote.Port), 'its peer');
  CheckTrue(LIncoming.Version = TQuicVersions.V1, 'its version');
  CheckFalse(LIncoming.HasValidatedAddress, 'not validated');
  CheckTrue(LIncoming.MayRetry, 'may retry');
  LIncoming := nil;
end;

procedure TTestQuicEndpointRouting.TestAnIncomingNamesTheLocalAddressItCameTo;
var
  LEndpoint: IQuicEndpoint;
  LInfo: TQuicDatagramInfo;
  LRoute: TQuicDatagramRoute;
  LResponse: TBytes;
  LLocal: TQuicAddress;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  LEndpoint := TQuicEndpoint.Open(FWorld.Setup.ServerEndpointConfig,
    FWorld.Setup.ServerConfig);
  SetLength(LResponse, 1500);
  LInfo := Default(TQuicDatagramInfo);
  LInfo.Remote := TSupportQuicNetwork.Address(50000);
  CheckTrue(LEndpoint.HandleDatagram(0, LInfo, TSupportQuicDatagrams.Initial(NextDcid, 1200), 0,
    1200, LResponse, LRoute), 'without a local address');
  CheckEquals(Ord(TQuicAddressFamily.None), Ord(LRoute.Incoming.Local.Family), 'none named');
  LLocal := TSupportQuicNetwork.Address(4433);
  LInfo.Local := LLocal;
  CheckTrue(LEndpoint.HandleDatagram(0, LInfo, TSupportQuicDatagrams.Initial(NextDcid, 1200), 0,
    1200, LResponse, LRoute), 'with one');
  CheckTrue(LRoute.Incoming.Local = LLocal, 'the address of the datagram');
end;

procedure TTestQuicEndpointRouting.TestAHostMadeIncomingRaises;
var
  LHost: TSupportQuicHost;
  LIncoming: IQuicIncoming;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  LHost := NewServer(8, 65536, 1048576, 5001);
  CheckVerdict(TQuicDatagramRouteKind.NewConnection, SendInitial(LHost, NextDcid), 'new');
  LIncoming := TTestHostIncoming.Create;
  CheckAllRaise(LHost.Server, LIncoming, 'host made');
  CheckAllRaise(LHost.Server, nil, 'nil');
  CheckEquals(0, LHost.ConnectionCount, 'nothing accepted');
  Decide(LHost, 0, TDecision.Accept);
  CheckEquals(1, LHost.ConnectionCount, 'the held one is untouched');
end;

procedure TTestQuicEndpointRouting.TestASecondDecisionRaises;
var
  LHost: TSupportQuicHost;
  LIncoming: IQuicIncoming;
  LDecision: TDecision;
  LConnections: Int32;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  LHost := NewServer(8, 65536, 1048576, 5001);
  for LDecision := Low(TDecision) to High(TDecision) do
  begin
    CheckVerdict(TQuicDatagramRouteKind.NewConnection, SendInitial(LHost, NextDcid), 'new');
    LIncoming := LHost.Incomings[0];
    Decide(LHost, 0, LDecision);
    LConnections := LHost.ConnectionCount;
    CheckAllRaise(LHost.Server, LIncoming, Format('after decision %d', [Ord(LDecision)]));
    CheckEquals(LConnections, LHost.ConnectionCount, 'nothing changed');
  end;
end;

procedure TTestQuicEndpointRouting.TestRetryOnARetriedIncomingIsNoDecision;
var
  LHost, LOther: TSupportQuicHost;
  LHandle: TQuicConnectionHandle;
  LBuffer: TBytes;
  LTransmit: TQuicTransmit;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  FWorld.Setup.Server.WithRetryRequired(True);
  LHost := NewServer(8, 65536, 1048576, 5001);
  LOther := NewServer(8, 65536, 1048576, 5002);
  LHandle := FWorld.Client.Connect(LHost, FWorld.ClientConfig, 'localhost');
  FWorld.Network.RunFor(10000);
  CheckEquals(1, LHost.Incomings.Count, 'the retried Initial');
  CheckFalse(LHost.Incomings[0].MayRetry);
  CheckTrue(LHost.Incomings[0].HasValidatedAddress);
  SetLength(LBuffer, 1500);
  // foreign first, even where the answer would be False
  CheckTrue(Raises(LOther.Server, LHost.Incomings[0], TDecision.Retry), 'foreign raises');
  CheckFalse(LHost.Server.Retry(0, LHost.Incomings[0], LBuffer, LTransmit), 'no second Retry');
  Decide(LHost, 0, TDecision.Accept);
  CheckTrue(FWorld.Network.Establish(FWorld.Client, LHandle), 'then accepted');
end;

procedure TTestQuicEndpointRouting.TestAResponseThatDoesNotFitIsNoDecision;
var
  LHost: TSupportQuicHost;
  LBuffer: TBytes;
  LTransmit: TQuicTransmit;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  LHost := NewServer(8, 65536, 1048576, 5001);
  CheckVerdict(TQuicDatagramRouteKind.NewConnection, SendInitial(LHost, NextDcid), 'new');
  SetLength(LBuffer, 40);
  CheckFalse(LHost.Server.Refuse(0, LHost.Incomings[0], LBuffer, LTransmit), 'refuse');
  CheckFalse(LHost.Server.Retry(0, LHost.Incomings[0], LBuffer, LTransmit), 'retry');
  CheckEquals(0, LTransmit.Size);
  Decide(LHost, 0, TDecision.Accept);
end;

procedure TTestQuicEndpointRouting.TestRefuseClosesTheClient;
var
  LHandle: TQuicConnectionHandle;
  LBuffer: TBytes;
  LTransmit: TQuicTransmit;
  LError: TQuicConnectionError;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  FWorld.Server.AutoAccept := False;
  LHandle := FWorld.Connect;
  FWorld.Network.RunFor(2000);
  CheckEquals(1, FWorld.Server.Incomings.Count);
  SetLength(LBuffer, 1500);
  CheckTrue(FWorld.Server.Server.Refuse(FWorld.Network.Clock.Now, FWorld.Server.Incomings[0],
    LBuffer, LTransmit));
  CheckTrue(LTransmit.Size < 1200, 'smaller than what it answers');
  FWorld.Network.Send(FWorld.Server.Address, LTransmit.Remote,
    CopySpan(LBuffer, 0, LTransmit.Size));
  FWorld.Network.RunFor(2000);
  LError := FWorld.Client.LostError(LHandle);
  CheckEquals(Ord(TQuicConnectionErrorKind.TransportPeer), Ord(LError.Kind));
  CheckEqualsUInt64(2, LError.Code, 'CONNECTION_REFUSED');
end;

procedure TTestQuicEndpointRouting.TestIgnoreSendsNothing;
var
  LCount: Int32;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  FWorld.Server.AutoAccept := False;
  FWorld.Connect;
  FWorld.Network.RunFor(2000);
  LCount := FWorld.Network.Log.Count;
  Decide(FWorld.Server, 0, TDecision.Ignore);
  FWorld.Server.Flush;
  CheckEquals(LCount, FWorld.Network.Log.Count);
end;

procedure TTestQuicEndpointRouting.TestAnInitialThatCannotOpenAConnectionIsDropped;
var
  LHost: TSupportQuicHost;
  LDcid: TBytes;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  LHost := NewServer(3, 65536, 1048576, 5001);
  // RFC 9000 14.1 and 7.2
  CheckVerdict(TQuicDatagramRouteKind.Dropped,
    Verdict(LHost, TSupportQuicDatagrams.Initial(NextDcid, 1199)), 'a datagram too small');
  LDcid := NextDcid;
  SetLength(LDcid, 7);
  CheckVerdict(TQuicDatagramRouteKind.Dropped, SendInitial(LHost, LDcid),
    'a destination connection ID too short');
  CheckEquals(0, FWorld.Network.Log.Count, 'nothing sent');
  LDcid := NextDcid;
  SetLength(LDcid, 8);
  CheckVerdict(TQuicDatagramRouteKind.NewConnection, SendInitial(LHost, LDcid),
    'the shortest that opens one');
end;

procedure TTestQuicEndpointRouting.TestAtMaxIncomingAnInitialIsDropped;
var
  LHost: TSupportQuicHost;
  LI: Int32;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  LHost := NewServer(3, 65536, 1048576, 5001);
  for LI := 1 to 3 do
    CheckVerdict(TQuicDatagramRouteKind.NewConnection, SendInitial(LHost, NextDcid),
      Format('incoming %d', [LI]));
  CheckVerdict(TQuicDatagramRouteKind.Dropped, SendInitial(LHost, NextDcid), 'the fourth');
  CheckEquals(0, FWorld.Network.Log.Count, 'nothing sent');
end;

procedure TTestQuicEndpointRouting.TestTheTotalBytesLimitTheIncomings;
var
  LHost: TSupportQuicHost;
  LI: Int32;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  LHost := NewServer(100, 1456, 4 * 1456, 5001);
  for LI := 1 to 4 do
    CheckVerdict(TQuicDatagramRouteKind.NewConnection, SendInitial(LHost, NextDcid),
      Format('incoming %d', [LI]));
  CheckVerdict(TQuicDatagramRouteKind.Dropped, SendInitial(LHost, NextDcid), 'over');
  Decide(LHost, 0, TDecision.Ignore);
  CheckVerdict(TQuicDatagramRouteKind.NewConnection, SendInitial(LHost, NextDcid),
    'one more');
  CheckVerdict(TQuicDatagramRouteKind.Dropped, SendInitial(LHost, NextDcid), 'and no more');
end;

procedure TTestQuicEndpointRouting.TestAnIncomingKeepsWhatFitsItsOwnLimit;
var
  LHost: TSupportQuicHost;
  LDatagram: TBytes;
  LI: Int32;
  LRecorder: TSupportQuicTraceRecorder;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  LHost := NewServer(8, 3 * 1456, 1048576, 5001);
  LDatagram := ClientFirstDatagram;
  CheckVerdict(TQuicDatagramRouteKind.NewConnection, Verdict(LHost, LDatagram), 'first');
  for LI := 1 to 3 do
    Verdict(LHost, LDatagram);
  Decide(LHost, 0, TDecision.Accept);
  LRecorder := FWorld.Setup.ServerTraces.Recorder(0);
  CheckEquals(1, LRecorder.Count(TQuicTraceEventKind.PacketReceived), 'the first Initial');
  CheckEquals(2, LRecorder.Count(TQuicTraceEventKind.PacketDropped),
    'the two kept copies, not the third');
end;

procedure TTestQuicEndpointRouting.TestAHeldDatagramIsAtMostTheUdpPayload;
var
  LSetup: TSupportQuicEndpointSetup;
  LHost: TSupportQuicHost;
  LDatagram, LDcid: TBytes;
  LRecorder: TSupportQuicTraceRecorder;
begin
  LSetup := TSupportQuicEndpointSetup.Create;
  LSetup.ServerEndpoint.WithMaxReceiveUdpPayloadSize(1472);
  NewWorld(LSetup);
  LHost := NewServer(8, 65536, 1048576, 5001);
  CheckVerdict(TQuicDatagramRouteKind.Dropped,
    Verdict(LHost, TSupportQuicDatagrams.Initial(NextDcid, 1473)), 'a large first Initial');
  LDatagram := ClientFirstDatagram;
  LDcid := DcidOf(LDatagram);
  CheckVerdict(TQuicDatagramRouteKind.NewConnection, Verdict(LHost, LDatagram), 'first');
  Verdict(LHost, TSupportQuicDatagrams.ZeroRtt(LDcid, 1473));
  Verdict(LHost, TSupportQuicDatagrams.ZeroRtt(LDcid, 1472));
  Decide(LHost, 0, TDecision.Accept);
  LRecorder := FWorld.Setup.ServerTraces.Recorder(0);
  CheckEquals(1, LRecorder.Count(TQuicTraceEventKind.PacketReceived));
  CheckEquals(1, LRecorder.Count(TQuicTraceEventKind.PacketDropped), 'the 1472 byte one');
end;

procedure TTestQuicEndpointRouting.TestAFloodOfSmallDatagramsStaysBounded;
var
  LHost: TSupportQuicHost;
  LDatagram, LSmall: TBytes;
  LI: Int32;
  LRecorder: TSupportQuicTraceRecorder;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  LHost := NewServer(8, 65536, 16777216, 5001);
  LDatagram := ClientFirstDatagram;
  CheckVerdict(TQuicDatagramRouteKind.NewConnection, Verdict(LHost, LDatagram), 'first');
  LSmall := TSupportQuicDatagrams.ZeroRtt(DcidOf(LDatagram), 40);
  for LI := 1 to 300 do
    Verdict(LHost, LSmall);
  Decide(LHost, 0, TDecision.Accept);
  LRecorder := FWorld.Setup.ServerTraces.Recorder(0);
  CheckEquals(1, LRecorder.Count(TQuicTraceEventKind.PacketReceived));
  // 1456 + 216 x 296 = 65392, and one more would be 65688
  CheckEquals(216, LRecorder.Count(TQuicTraceEventKind.PacketDropped));
end;

procedure TTestQuicEndpointRouting.TestADecisionGivesBackExactlyItsCharge;
var
  LHost: TSupportQuicHost;
  LDcid: TBytes;
  LRound: Int32;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  LHost := NewServer(4096, 1456 + 296, 2 * (1456 + 296), 5001);
  for LRound := 0 to 299 do
  begin
    LDcid := NextDcid;
    CheckVerdict(TQuicDatagramRouteKind.NewConnection, SendInitial(LHost, LDcid),
      Format('round %d', [LRound]));
    Verdict(LHost, TSupportQuicDatagrams.ZeroRtt(LDcid, 40));
    case LRound mod 4 of
      0:
        Decide(LHost, 0, TDecision.Accept);
      1:
        Decide(LHost, 0, TDecision.Ignore);
      2:
        Decide(LHost, 0, TDecision.Refuse);
    else
      // released undecided: its slot and its bytes come back
      LHost.Incomings.Delete(0);
    end;
  end;
end;

procedure TTestQuicEndpointRouting.TestAReleasedIncomingIsDroppedOnce;
var
  LHost: TSupportQuicHost;
  LDcidB: TBytes;
  LIncomingA: IQuicIncoming;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  LHost := NewServer(2, 65536, 1048576, 5001);
  CheckVerdict(TQuicDatagramRouteKind.NewConnection, SendInitial(LHost, NextDcid), 'A0');
  LDcidB := NextDcid;
  CheckVerdict(TQuicDatagramRouteKind.NewConnection, SendInitial(LHost, LDcidB), 'B0');
  LHost.Incomings.Delete(1);
  CheckVerdict(TQuicDatagramRouteKind.NewConnection, SendInitial(LHost, LDcidB),
    'the retransmission after the release');

  // A is decided and kept, B2 takes its slot
  LIncomingA := LHost.Incomings[0];
  Decide(LHost, 0, TDecision.Accept);
  CheckVerdict(TQuicDatagramRouteKind.NewConnection, SendInitial(LHost, NextDcid), 'C');
  LIncomingA := nil;
  LHost.Incomings.Delete(0);
  CheckVerdict(TQuicDatagramRouteKind.NewConnection, SendInitial(LHost, NextDcid), 'D');
  CheckVerdict(TQuicDatagramRouteKind.Dropped, SendInitial(LHost, NextDcid), 'E');
end;

procedure TTestQuicEndpointRouting.TestAReleasedIncomingFreesItsSlotAtOnce;
var
  LHost: TSupportQuicHost;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  // room for one incoming, in number and in bytes
  LHost := NewServer(1, 1456, 1456, 5001);
  CheckVerdict(TQuicDatagramRouteKind.NewConnection, SendInitial(LHost, NextDcid), 'first');
  CheckVerdict(TQuicDatagramRouteKind.Dropped, SendInitial(LHost, NextDcid), 'full');
  LHost.Incomings.Delete(0);
  CheckVerdict(TQuicDatagramRouteKind.NewConnection, SendInitial(LHost, NextDcid),
    'the slot and the bytes are free');
  CheckVerdict(TQuicDatagramRouteKind.Dropped, SendInitial(LHost, NextDcid), 'full again');
end;

procedure TTestQuicEndpointRouting.TestIncomingsAreDecidedInAnyOrder;
var
  LHost: TSupportQuicHost;
  LThird: TBytes;
  LRecorder: TSupportQuicTraceRecorder;
  LI: Int32;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  LHost := NewServer(3, 65536, 1048576, 5001);
  CheckVerdict(TQuicDatagramRouteKind.NewConnection, SendInitial(LHost, NextDcid), 'A');
  CheckVerdict(TQuicDatagramRouteKind.NewConnection, SendInitial(LHost, NextDcid), 'B');
  LThird := ClientFirstDatagram;
  CheckVerdict(TQuicDatagramRouteKind.NewConnection, Verdict(LHost, LThird), 'C');
  // the last takes the place of the first, and still holds what comes for it
  Decide(LHost, 0, TDecision.Ignore);
  Verdict(LHost, TSupportQuicDatagrams.ZeroRtt(DcidOf(LThird), 40));
  Decide(LHost, 1, TDecision.Accept);
  LRecorder := FWorld.Setup.ServerTraces.Recorder(0);
  CheckEquals(1, LRecorder.Count(TQuicTraceEventKind.PacketReceived), 'its first Initial');
  CheckEquals(1, LRecorder.Count(TQuicTraceEventKind.PacketDropped), 'and the one held');
  Decide(LHost, 0, TDecision.Ignore);
  for LI := 1 to 3 do
    CheckVerdict(TQuicDatagramRouteKind.NewConnection, SendInitial(LHost, NextDcid),
      Format('free again %d', [LI]));
  CheckVerdict(TQuicDatagramRouteKind.Dropped, SendInitial(LHost, NextDcid), 'full');
end;

procedure TTestQuicEndpointRouting.TestAnAcceptedConnectionKeepsTheRouteOfItsFirstInitial;
var
  LHost: TSupportQuicHost;
  LDcid: TBytes;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  LHost := NewServer(4, 65536, 1048576, 5001);
  LDcid := NextDcid;
  CheckVerdict(TQuicDatagramRouteKind.NewConnection, SendInitial(LHost, LDcid), 'first');
  CheckVerdict(TQuicDatagramRouteKind.Dropped, SendInitial(LHost, LDcid),
    'held by the incoming');
  Decide(LHost, 0, TDecision.Accept);
  CheckVerdict(TQuicDatagramRouteKind.ToConnection, SendInitial(LHost, LDcid),
    'the connection takes it, and the incoming is gone');
end;

procedure TTestQuicEndpointRouting.TestBadArgumentsAreRefused;
var
  LNoAddress: TQuicAddress;
  LSetup: TSupportQuicEndpointSetup;
  LEndpoint: IQuicEndpoint;
  LVersions: TArray<UInt32>;
  LClientConfig: IQuicClientConfig;
  LHandle: TQuicConnectionHandle;
  LInfo: TQuicDatagramInfo;
  LRoute: TQuicDatagramRoute;
  LData: TBytes;
  LI: Int32;
  LRaised: Boolean;
begin
  LSetup := TSupportQuicEndpointSetup.Create;
  NewWorld(LSetup);
  SetLength(LVersions, 1);
  LVersions[0] := TQuicVersions.V1;
  LSetup.ClientEndpoint.WithSupportedVersions(LVersions);
  LEndpoint := TQuicEndpoint.Open(LSetup.ClientEndpointConfig);
  LSetup.Client.WithVersion(TQuicVersions.V2);
  LClientConfig := LSetup.ClientConfig;
  LNoAddress := Default(TQuicAddress);
  LInfo := Default(TQuicDatagramInfo);
  SetLength(LData, 10);
  for LI := 0 to 3 do
  begin
    LRaised := False;
    try
      case LI of
        0:
          LEndpoint.Connect(0, nil, LNoAddress, TSupportQuicNetwork.Address(1), 'localhost',
            LHandle);
        1:
          LEndpoint.Connect(0, FWorld.ClientConfig, LNoAddress, LNoAddress, 'localhost',
            LHandle);
        2:
          LEndpoint.Connect(0, LClientConfig, LNoAddress, TSupportQuicNetwork.Address(1),
            'localhost', LHandle);
        3:
          LEndpoint.HandleDatagram(0, LInfo, LData, 5, 6, nil, LRoute);
      end;
    except
      on EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, Format('case %d refused', [LI]));
  end;
  CheckFalse(LEndpoint.HandleDatagram(0, LInfo, LData, 0, 0, nil, LRoute), 'empty');
end;

procedure TTestQuicEndpointRouting.TestTheConnectionIdOfAPreferredAddressIsRouted;
var
  LSetup: TSupportQuicEndpointSetup;
  LHandle: TQuicConnectionHandle;
  LPreferred, LNone: TQuicAddress;
  LCid: TBytes;
  LI: Int32;
begin
  LPreferred := TSupportQuicNetwork.Address(4500);
  LNone := Default(TQuicAddress);
  LSetup := TSupportQuicEndpointSetup.Create;
  LSetup.Server.WithPreferredAddress(LPreferred, LNone);
  NewWorld(LSetup);
  CheckTrue(FWorld.Establish(LHandle), 'established');
  FWorld.Network.RunFor(100000);
  // the client's limit is 5: the first, the preferred one and three more
  CheckEquals(3, FWorld.Server.Issued.Count, 'the server issued');
  CheckEqualsUInt64(2, FWorld.Server.Issued[0].Sequence,
    'the first issued is sequence 2, after the preferred one');
  // the client's probe of the preferred address is sent to its connection ID
  LCid := nil;
  for LI := 0 to FWorld.Network.Log.Count - 1 do
    if TSupportQuicNetwork.SameAddress(FWorld.Network.Log[LI].Target, LPreferred) and
      (FWorld.Network.Log[LI].Data[0] and $80 = 0) then
      LCid := CopySpan(FWorld.Network.Log[LI].Data, 1, 8);
  CheckEquals(8, System.Length(LCid), 'the client probed the preferred address');
  CheckVerdict(TQuicDatagramRouteKind.ToConnection,
    Verdict(FWorld.Server, TSupportQuicDatagrams.Short(LCid, 60)), 'routed');
  // nothing answers at the preferred address, so the client gives the probe up and retires it
  FWorld.Network.RunFor(10000000);
  CheckVerdict(TQuicDatagramRouteKind.Respond,
    Verdict(FWorld.Server, TSupportQuicDatagrams.Short(LCid, 60)), 'routed no more');
end;

procedure TTestQuicEndpointRouting.TestNoPreferredAddressForALocalThatCannotBeToldApart;
var
  LSetup: TSupportQuicEndpointSetup;
  LHandle: TQuicConnectionHandle;
  LWildcard, LPreferred, LNone: TQuicAddress;
  LI, LJ, LExpected: Int32;
  LProbed: Boolean;
begin
  LPreferred := TSupportQuicNetwork.Address(4500);
  LNone := Default(TQuicAddress);
  // no name, a wildcard of the preferred port, and a wildcard of another port
  for LI := 0 to 2 do
  begin
    LSetup := TSupportQuicEndpointSetup.Create;
    LSetup.Server.WithPreferredAddress(LPreferred, LNone);
    NewWorld(LSetup);
    LWildcard := LNone;
    if LI > 0 then
    begin
      LWildcard.Family := TQuicAddressFamily.IPv4;
      LWildcard.Port := 4500;
      if LI = 2 then
        LWildcard.Port := FWorld.Server.Address.Port;
    end;
    FWorld.Server.Local := LWildcard;
    CheckTrue(FWorld.Establish(LHandle), 'established');
    FWorld.Network.RunFor(100000);
    LExpected := 4;
    if LI = 2 then
      LExpected := 3;
    CheckEquals(LExpected, FWorld.Server.Issued.Count, Format('case %d', [LI]));
    LProbed := False;
    for LJ := 0 to FWorld.Network.Log.Count - 1 do
      LProbed := LProbed or
        TSupportQuicNetwork.SameAddress(FWorld.Network.Log[LJ].Target, LPreferred);
    CheckTrue(LProbed = (LI = 2), Format('case %d: probed when offered alone', [LI]));
  end;
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicEndpointRouting);
{$ELSE}
  RegisterTest(TTestQuicEndpointRouting.Suite);
{$ENDIF FPC}

end.
