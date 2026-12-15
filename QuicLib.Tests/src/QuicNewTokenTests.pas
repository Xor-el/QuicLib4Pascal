{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicNewTokenTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}
{$SCOPEDENUMS ON}

uses
  SysUtils,
  Generics.Collections,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicCommonTypes,
  QlpQuicConnectionHandle,
  QlpQuicVersions,
  QlpIQuicConfig,
  QlpITokenCodec,
  QlpITokenLog,
  QlpTokenLog,
  QlpITokenStore,
  QlpTokenStore,
  QlpQuicEndpointTypes,
  QlpIQuicEndpoint,
  QlpQuicEndpoint,
  SupportQuicEndpoint,
  QuicLibTestBase;

type
  /// <summary>A token log factory that counts the logs it makes.</summary>
  TTestCountingLogs = class(TInterfacedObject, ITokenLogFactory)
  public
  var
    Created: Int32;
    function CreateLog: ITokenLog;
  end;

  /// <summary>A token store that notes what is stored in it, shared with its factory.</summary>
  TTestRecordingStore = class(TInterfacedObject, ITokenStore, ITokenStoreFactory)
  strict private
  var
    FInner: ITokenStore;
  public
  var
    Created, Stored, TicketVersions: Int32;
    LastServerName: string;
    LastVersion: UInt32;
    constructor Create;
    function CreateStore: ITokenStore;
    procedure Store(const AServerName: string; ANegotiatedVersion: UInt32; const AToken: TBytes);
    function TryTake(const AServerName: string; AVersion: UInt32; out AToken: TBytes): Boolean;
    procedure RememberTicketVersion(const AServerName: string; AVersion: UInt32);
    function TryGetTicketVersion(const AServerName: string; out AVersion: UInt32): Boolean;
  end;

  /// <summary>NEW_TOKEN tokens, the token store and the token log (RFC 9000 8.1.3,
  /// 8.1.4).</summary>
  TTestQuicNewToken = class(TQuicLibTestCaseBase)
  strict private
  var
    FWorld: TSupportQuicEndpointWorld;
    FServerConfig: IQuicServerConfig;
    FHost: TSupportQuicHost;
    FStore: ITokenStoreFactory;
    procedure NewWorld(ASetup: TSupportQuicEndpointSetup);
    function Receive(const AData: TBytes; APort: UInt16): TQuicDatagramRouteKind;
    function Token(AAddress: TQuicAddress; AVersion: UInt32): TBytes;
    // the bytes the server sends once it has the client's first datagram and nothing else
    function ServerFlightAfterOneDatagram: Int64;
    function Store: TTestRecordingStore;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestAClientKeepsTheTokensAndUsesThemOnce;
    procedure TestAReusedTokenLiftsTheAmplificationLimit;
    procedure TestTheStoreHearsOnlyFromTheEndpointEvents;
    procedure TestAReplayedTokenIsNotValidated;
    procedure TestATokenIsBoundToTheIpOnly;
    procedure TestAnExpiredTokenIsOnlyUnvalidated;
    procedure TestATokenOfAnotherVersionIsIgnored;
    procedure TestAnUnreadableTokenIsOnlyUnvalidated;
    procedure TestEachEndpointHasItsOwnLogAndStore;
  end;

implementation

{ TTestCountingLogs }

function TTestCountingLogs.CreateLog: ITokenLog;
begin
  Inc(Created);
  Result := TTokenLog.Create(TTokenLog.MinMaxBytes, 100);
end;

{ TTestRecordingStore }

constructor TTestRecordingStore.Create;
begin
  inherited Create;
  FInner := TTokenStore.Create(8, 2) as ITokenStore;
end;

function TTestRecordingStore.CreateStore: ITokenStore;
begin
  Inc(Created);
  Result := Self;
end;

procedure TTestRecordingStore.Store(const AServerName: string; ANegotiatedVersion: UInt32;
  const AToken: TBytes);
begin
  Inc(Stored);
  LastServerName := AServerName;
  LastVersion := ANegotiatedVersion;
  FInner.Store(AServerName, ANegotiatedVersion, AToken);
end;

function TTestRecordingStore.TryTake(const AServerName: string; AVersion: UInt32;
  out AToken: TBytes): Boolean;
begin
  Result := FInner.TryTake(AServerName, AVersion, AToken);
end;

procedure TTestRecordingStore.RememberTicketVersion(const AServerName: string;
  AVersion: UInt32);
begin
  Inc(TicketVersions);
  FInner.RememberTicketVersion(AServerName, AVersion);
end;

function TTestRecordingStore.TryGetTicketVersion(const AServerName: string;
  out AVersion: UInt32): Boolean;
begin
  Result := FInner.TryGetTicketVersion(AServerName, AVersion);
end;

{ TTestQuicNewToken }

function TTestQuicNewToken.Store: TTestRecordingStore;
begin
  Result := FStore as TTestRecordingStore;
end;

procedure TTestQuicNewToken.SetUp;
begin
  inherited SetUp;
  FStore := TTestRecordingStore.Create;
end;

procedure TTestQuicNewToken.TearDown;
begin
  FServerConfig := nil;
  FreeAndNil(FWorld);
  FStore := nil;
  inherited TearDown;
end;

procedure TTestQuicNewToken.NewWorld(ASetup: TSupportQuicEndpointSetup);
begin
  FreeAndNil(FWorld);
  ASetup.ClientEndpoint.WithTokenStore(FStore);
  FServerConfig := ASetup.ServerConfig;
  FWorld := TSupportQuicEndpointWorld.Create(ASetup);
  FHost := FWorld.Network.AddHost(TQuicEndpoint.Open(ASetup.ServerEndpointConfig,
    FServerConfig), 4500);
  FHost.AutoAccept := False;
end;

function TTestQuicNewToken.Receive(const AData: TBytes;
  APort: UInt16): TQuicDatagramRouteKind;
var
  LKind: TQuicDatagramRouteKind;
  LBefore: array[TQuicDatagramRouteKind] of Int32;
begin
  for LKind := Low(TQuicDatagramRouteKind) to High(TQuicDatagramRouteKind) do
    LBefore[LKind] := FHost.Verdicts(LKind);
  FHost.Receive(AData, TSupportQuicNetwork.Address(APort));
  Result := TQuicDatagramRouteKind.Dropped;
  for LKind := Low(TQuicDatagramRouteKind) to High(TQuicDatagramRouteKind) do
    if FHost.Verdicts(LKind) > LBefore[LKind] then
      Result := LKind;
end;

function TTestQuicNewToken.Token(AAddress: TQuicAddress; AVersion: UInt32): TBytes;
var
  LCodec: ITokenCodec;
begin
  LCodec := FWorld.Setup.TokenCodec;
  Result := LCodec.SealNewToken(FWorld.Setup.Crypto.CreateRandom, AAddress, AVersion,
    FWorld.Setup.WallClock.UnixMillis);
end;

function TTestQuicNewToken.ServerFlightAfterOneDatagram: Int64;
var
  LHandle: TQuicConnectionHandle;
  LCount, LI: Int32;
  LFirst: TBytes;
begin
  LCount := FWorld.Network.Log.Count;
  FWorld.Network.DropCount := 1;
  LHandle := FWorld.Connect;
  FWorld.Client.Flush;
  LFirst := FWorld.Network.Log[LCount].Data;
  LCount := FWorld.Network.Log.Count;
  FWorld.Server.Receive(LFirst, FWorld.Client.Address);
  FWorld.Server.Flush;
  Result := 0;
  for LI := LCount to FWorld.Network.Log.Count - 1 do
    Inc(Result, System.Length(FWorld.Network.Log[LI].Data));
  CheckNotNull(FWorld.ClientConnection(LHandle), 'connecting');
end;

procedure TTestQuicNewToken.TestAClientKeepsTheTokensAndUsesThemOnce;
var
  LHandle: TQuicConnectionHandle;
  LEvent: TQuicEndpointEvent;
  LSetup: TSupportQuicEndpointSetup;
begin
  LSetup := TSupportQuicEndpointSetup.Create;
  NewWorld(LSetup);
  CheckTrue(FWorld.Establish(LHandle), 'established');
  CheckEquals(2, FWorld.Client.EndpointEventCount(TQuicEndpointEventKind.NewTokenReceived),
    'two tokens');
  LEvent := FWorld.Client.EndpointEvent(TQuicEndpointEventKind.NewTokenReceived, 0);
  CheckEquals('localhost', LEvent.ServerName);
  CheckEqualsUInt64(TQuicVersions.V1, LEvent.Version);
  CheckTrue(System.Length(LEvent.Token) > 0);
  CheckEquals(2, Store.Stored);
  // the next connection carries a token the server takes
  FWorld.Server.AutoAccept := False;
  FWorld.Connect;
  FWorld.Network.RunFor(2000);
  CheckEquals(1, FWorld.Server.Incomings.Count);
  CheckTrue(FWorld.Server.Incomings[0].HasValidatedAddress, 'validated');
  CheckTrue(FWorld.Server.Incomings[0].MayRetry, 'a Retry remains possible');
  // each token goes with one connection and is then gone (RFC 9000 8.1.3), so the second
  // connection takes the other token and the third has none
  FWorld.Connect;
  FWorld.Network.RunFor(2000);
  CheckEquals(2, FWorld.Server.Incomings.Count);
  CheckTrue(FWorld.Server.Incomings[1].HasValidatedAddress, 'the second token');
  FWorld.Connect;
  FWorld.Network.RunFor(2000);
  CheckEquals(3, FWorld.Server.Incomings.Count);
  CheckFalse(FWorld.Server.Incomings[2].HasValidatedAddress, 'none is left for the third');
end;

procedure TTestQuicNewToken.TestAReusedTokenLiftsTheAmplificationLimit;
var
  LHandle: TQuicConnectionHandle;
  LSetup: TSupportQuicEndpointSetup;
  LWithout, LWith: Int64;
begin
  LSetup := TSupportQuicEndpointSetup.Create;
  LSetup.MockServer.Options.CertificatePadding := 8000;
  NewWorld(LSetup);
  LWithout := ServerFlightAfterOneDatagram;
  CheckEquals(3600, LWithout, 'three times what arrived');
  CheckTrue(FWorld.Establish(LHandle), 'established');
  LWith := ServerFlightAfterOneDatagram;
  CheckTrue(LWith > 8000, Format('the whole flight: %d', [LWith]));
end;

procedure TTestQuicNewToken.TestTheStoreHearsOnlyFromTheEndpointEvents;
var
  LHandle: TQuicConnectionHandle;
  LEvent: TQuicEndpointEvent;
  LReply: TQuicEndpointReply;
  LI: Int32;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  FWorld.Client.ForwardStoreEvents := False;
  CheckTrue(FWorld.Establish(LHandle), 'established');
  CheckEquals(2, FWorld.Client.EndpointEventCount(TQuicEndpointEventKind.NewTokenReceived));
  CheckEquals(0, Store.Stored, 'nothing until the endpoint takes the events');
  for LI := 0 to 1 do
  begin
    LEvent := FWorld.Client.EndpointEvent(TQuicEndpointEventKind.NewTokenReceived, LI);
    FWorld.Client.Endpoint.HandleConnectionEvent(LHandle, LEvent, LReply);
  end;
  CheckEquals(2, Store.Stored);
  CheckEquals('localhost', Store.LastServerName);
  CheckEqualsUInt64(TQuicVersions.V1, Store.LastVersion);
end;

procedure TTestQuicNewToken.TestAReplayedTokenIsNotValidated;
var
  LToken: TBytes;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  LToken := Token(TSupportQuicNetwork.Address(50000), TQuicVersions.V1);
  Receive(TSupportQuicDatagrams.Initial(TSupportQuicDatagrams.Cid(1), LToken, 1200), 50000);
  CheckTrue(FHost.Incomings[0].HasValidatedAddress, 'the first use');
  Receive(TSupportQuicDatagrams.Initial(TSupportQuicDatagrams.Cid(2), LToken, 1200), 50000);
  CheckFalse(FHost.Incomings[1].HasValidatedAddress, 'the second');
  CheckTrue(FHost.Incomings[1].MayRetry);
end;

procedure TTestQuicNewToken.TestATokenIsBoundToTheIpOnly;
var
  LOther: TQuicAddress;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  Receive(TSupportQuicDatagrams.Initial(TSupportQuicDatagrams.Cid(1),
    Token(TSupportQuicNetwork.Address(50000), TQuicVersions.V1), 1200), 50123);
  CheckTrue(FHost.Incomings[0].HasValidatedAddress, 'another port of the same IP');
  LOther := TSupportQuicNetwork.Address(50000);
  LOther.Octets[3] := 2;
  Receive(TSupportQuicDatagrams.Initial(TSupportQuicDatagrams.Cid(2),
    Token(LOther, TQuicVersions.V1), 1200), 50000);
  CheckFalse(FHost.Incomings[1].HasValidatedAddress, 'another IP');
  LOther := TSupportQuicNetwork.Address(50000);
  LOther.Octets[0] := LOther.Octets[0] xor 1;
  Receive(TSupportQuicDatagrams.Initial(TSupportQuicDatagrams.Cid(3),
    Token(LOther, TQuicVersions.V1), 1200), 50000);
  CheckFalse(FHost.Incomings[2].HasValidatedAddress, 'another network');
end;

procedure TTestQuicNewToken.TestAnExpiredTokenIsOnlyUnvalidated;
var
  LToken: TBytes;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  LToken := Token(TSupportQuicNetwork.Address(50000), TQuicVersions.V1);
  Inc(FWorld.Setup.WallClock.UnixMillis, UInt64(1209600001));
  CheckEquals(Ord(TQuicDatagramRouteKind.NewConnection), Ord(Receive(
    TSupportQuicDatagrams.Initial(TSupportQuicDatagrams.Cid(1), LToken, 1200), 50000)));
  CheckFalse(FHost.Incomings[0].HasValidatedAddress);
end;

procedure TTestQuicNewToken.TestATokenOfAnotherVersionIsIgnored;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  CheckEquals(Ord(TQuicDatagramRouteKind.NewConnection), Ord(Receive(
    TSupportQuicDatagrams.Initial(TSupportQuicDatagrams.Cid(1),
    Token(TSupportQuicNetwork.Address(50000), TQuicVersions.V2), 1200), 50000)),
    'no INVALID_TOKEN');
  CheckFalse(FHost.Incomings[0].HasValidatedAddress);
end;

procedure TTestQuicNewToken.TestAnUnreadableTokenIsOnlyUnvalidated;
var
  LToken: TBytes;
begin
  NewWorld(TSupportQuicEndpointSetup.Create);
  LToken := Token(TSupportQuicNetwork.Address(50000), TQuicVersions.V1);
  LToken[0] := LToken[0] xor 1;
  CheckEquals(Ord(TQuicDatagramRouteKind.NewConnection), Ord(Receive(
    TSupportQuicDatagrams.Initial(TSupportQuicDatagrams.Cid(1), LToken, 1200), 50000)));
  CheckFalse(FHost.Incomings[0].HasValidatedAddress);
  CheckTrue(FHost.Incomings[0].MayRetry);
end;

procedure TTestQuicNewToken.TestEachEndpointHasItsOwnLogAndStore;
var
  LLogs: ITokenLogFactory;
  LCounting: TTestCountingLogs;
  LSetup: TSupportQuicEndpointSetup;
  LEndpointConfig: IQuicEndpointConfig;
  LServerConfig: IQuicServerConfig;
  LFirst, LSecond: IQuicEndpoint;
begin
  LLogs := TTestCountingLogs.Create;
  LCounting := LLogs as TTestCountingLogs;
  LSetup := TSupportQuicEndpointSetup.Create;
  try
    LSetup.Server.WithTokenLog(LLogs);
    LSetup.ServerEndpoint.WithTokenStore(FStore);
    LEndpointConfig := LSetup.ServerEndpointConfig;
    LServerConfig := LSetup.ServerConfig;
    LFirst := TQuicEndpoint.Open(LEndpointConfig, LServerConfig);
    CheckEquals(1, LCounting.Created, 'the first log');
    CheckEquals(1, Store.Created, 'the first store');
    LSecond := TQuicEndpoint.Open(LEndpointConfig, LServerConfig);
    CheckEquals(2, LCounting.Created, 'a log of its own');
    CheckEquals(2, Store.Created, 'a store of its own');
  finally
    LSetup.Free;
  end;
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicNewToken);
{$ELSE}
  RegisterTest(TTestQuicNewToken.Suite);
{$ENDIF FPC}

end.
