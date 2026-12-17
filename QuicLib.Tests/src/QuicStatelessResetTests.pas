{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicStatelessResetTests;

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
  QlpQuicTraceTypes,
  QlpIQuicCryptoProvider,
  QlpQuicSecretBuffer,
  QlpIQuicConfig,
  QlpQuicConfigBuilders,
  QlpStatelessReset,
  QlpQuicEndpointTypes,
  QlpQuicConnectionTypes,
  QlpIQuicConnection,
  QlpIQuicEndpoint,
  QlpQuicEndpoint,
  MockQuicRandom,
  SupportQuicCrypto,
  SupportQuicPair,
  SupportQuicEndpoint,
  QuicLibTestBase;

type
  /// <summary>Stateless reset sent and received (RFC 9000 10.3).</summary>
  TTestQuicStatelessReset = class(TQuicLibTestCaseBase)
  strict private
  var
    FWorld: TSupportQuicEndpointWorld;
    FEndpoint: IQuicEndpoint;
    FEndpointConfig: IQuicEndpointConfig;
    FResponse: TBytes;
    FSize: Int32;
    // the time of the next trigger, and how far each moves it
    FNow, FStep: TQuicInstant;
    // an endpoint of its own, whose random is AScript when given
    procedure NewResetEndpoint(const AScript: IQuicRandom);
    function Reset(ATrigger: TBytes; ABufferSize: Int32): TQuicDatagramRouteKind;
    procedure CheckVerdict(AExpected, AActual: TQuicDatagramRouteKind; const AName: string);
    function ExpectedToken(const ADcid: TBytes): TBytes;
    // a connection whose server then loses its state
    function EstablishAndLoseTheServer: TQuicConnectionHandle;
    // the DCID the client sends to
    function ServerCid: TBytes;
    // the connection of AHandle is told of a reset token for ARemote, or that it has none
    function ClientVerdict(const ARemote: TQuicAddress;
      const AToken: TBytes): TQuicDatagramRouteKind;
    procedure TellToken(AHandle: TQuicConnectionHandle; AKind: TQuicEndpointEventKind;
      const ARemote: TQuicAddress; const AToken: TBytes);
    procedure CheckReset(const ARecorder: TSupportQuicTraceRecorder;
      const AConnection: IQuicConnectionIo; AHandle: TQuicConnectionHandle);
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestAResetRoundTrip;
    procedure TestAResetFromAnotherAddressIsNotRouted;
    procedure TestAResetWhoseFirstHeaderDoesNotParseIsStillTaken;
    procedure TestAnotherTokenResetsNothing;
    procedure TestAResetFromTheAddressOfAnotherPathIsRoutedByItsToken;
    procedure TestTheTokenOfAnAddressDoesNotReplaceTheOneOfAnother;
    procedure TestAnAddressHasATokenForEachIdItIsSentTo;
    procedure TestARetiredTokenResetsNothing;
    procedure TestAResetAfterAFailedOpenIsTaken;
    procedure TestAClosingConnectionDrainsOnAReset;
    procedure TestResetSizesThroughTheEndpoint;
    procedure TestTheResetDrawsAsSpecified;
    procedure TestTheLargestDrawOfAPowerOfTwo;
    procedure TestOneResetInAnInterval;
    procedure TestEachEndpointDrawsItsOwnKey;
  end;

implementation

{ TTestQuicStatelessReset }

procedure TTestQuicStatelessReset.SetUp;
begin
  inherited SetUp;
  FWorld := nil;
  FNow := 0;
  // past the interval between resets
  FStep := 20000;
end;

procedure TTestQuicStatelessReset.TearDown;
begin
  FEndpoint := nil;
  FEndpointConfig := nil;
  FreeAndNil(FWorld);
  inherited TearDown;
end;

procedure TTestQuicStatelessReset.NewResetEndpoint(const AScript: IQuicRandom);
var
  LCrypto: IQuicCryptoProvider;
  LBuilder: IQuicEndpointConfigBuilder;
  LServer: IQuicServerConfigBuilder;
  LSetup: TSupportQuicEndpointSetup;
  LServerConfig: IQuicServerConfig;
begin
  LCrypto := TMockQuicSeededCrypto.Create(TSupportQuicCrypto.Provider, 5);
  LBuilder := TQuicEndpointConfigBuilder.Create(LCrypto) as IQuicEndpointConfigBuilder;
  LBuilder.WithStatelessResetKey(TQuicSecretBuffer.From(RepeatByte($42, 32)));
  LSetup := TSupportQuicEndpointSetup.Create;
  try
    LServer := TQuicServerConfigBuilder.Create(LSetup.ServerTls)
      as IQuicServerConfigBuilder;
    LServerConfig := LServer.Build;
  finally
    LSetup.Free;
  end;
  FEndpointConfig := LBuilder.Build;
  // the endpoint's first source is its own
  if AScript <> nil then
    (LCrypto as TMockQuicSeededCrypto).Arm(AScript);
  FEndpoint := TQuicEndpoint.Open(FEndpointConfig, LServerConfig);
end;

function TTestQuicStatelessReset.Reset(ATrigger: TBytes;
  ABufferSize: Int32): TQuicDatagramRouteKind;
var
  LInfo: TQuicDatagramInfo;
  LRoute: TQuicDatagramRoute;
begin
  LInfo := Default(TQuicDatagramInfo);
  LInfo.Remote := TSupportQuicNetwork.Address(50000);
  FResponse := nil;
  SetLength(FResponse, ABufferSize);
  FEndpoint.HandleDatagram(FNow, LInfo, ATrigger, 0, System.Length(ATrigger), FResponse,
    LRoute);
  Inc(FNow, FStep);
  FSize := 0;
  if LRoute.Kind = TQuicDatagramRouteKind.Respond then
    FSize := LRoute.Response.Size;
  Result := LRoute.Kind;
end;

procedure TTestQuicStatelessReset.CheckVerdict(AExpected, AActual: TQuicDatagramRouteKind;
  const AName: string);
begin
  CheckEquals(Ord(AExpected), Ord(AActual), AName);
end;

function TTestQuicStatelessReset.ExpectedToken(const ADcid: TBytes): TBytes;
var
  LReset: TStatelessReset;
begin
  LReset := TStatelessReset.Create(TSupportQuicCrypto.Provider,
    FEndpointConfig.StatelessResetKey);
  try
    Result := LReset.Token(ADcid, 0, System.Length(ADcid));
  finally
    LReset.Free;
  end;
end;

function TTestQuicStatelessReset.EstablishAndLoseTheServer: TQuicConnectionHandle;
var
  LSetup: TSupportQuicEndpointSetup;
  LConfig: IQuicEndpointConfig;
  LServerConfig: IQuicServerConfig;
  LHost: TSupportQuicHost;
begin
  LSetup := TSupportQuicEndpointSetup.Create;
  // a key of the host's own outlives the endpoint that used it
  LSetup.ServerEndpoint.WithStatelessResetKey(TQuicSecretBuffer.From(RepeatByte($24, 32)));
  FreeAndNil(FWorld);
  FWorld := TSupportQuicEndpointWorld.Create(LSetup);
  LConfig := LSetup.ServerEndpointConfig;
  LServerConfig := LSetup.ServerConfig;
  FWorld.Server.Restart(TQuicEndpoint.Open(LConfig, LServerConfig));
  CheckTrue(FWorld.Establish(Result), 'established');
  LHost := FWorld.Server;
  LHost.Restart(TQuicEndpoint.Open(LConfig, LServerConfig));
end;

function TTestQuicStatelessReset.ServerCid: TBytes;
var
  LI: Int32;
begin
  Result := nil;
  for LI := FWorld.Network.Log.Count - 1 downto 0 do
    if (FWorld.Network.Log[LI].Target.Port = FWorld.Server.Address.Port) and
      ((FWorld.Network.Log[LI].Data[0] and $80) = 0) then
      Exit(CopySpan(FWorld.Network.Log[LI].Data, 1, 8));
  Fail('no short header datagram to the server');
end;

procedure TTestQuicStatelessReset.CheckReset(const ARecorder: TSupportQuicTraceRecorder;
  const AConnection: IQuicConnectionIo; AHandle: TQuicConnectionHandle);
var
  LCount: Int32;
begin
  CheckEquals(Ord(TQuicConnectionState.Draining), Ord(AConnection.State), 'draining');
  CheckEquals(Ord(TQuicConnectionErrorKind.StatelessReset), Ord(AConnection.Error.Kind));
  CheckEquals(1, ARecorder.Count(TQuicTraceEventKind.ConnectionClosed), 'closed once');
  LCount := FWorld.Network.Log.Count;
  AConnection.Ping;
  FWorld.Client.Flush;
  CheckEquals(LCount, FWorld.Network.Log.Count, 'nothing more is sent');
  FWorld.Network.RunFor(30000000);
  CheckFalse(FWorld.Client.Holds(AHandle), 'drained after three probe timeouts');
  CheckEquals(Ord(TQuicConnectionState.Drained), Ord(AConnection.State));
  CheckEquals(1, ARecorder.Count(TQuicTraceEventKind.ConnectionClosed), 'still once');
end;

procedure TTestQuicStatelessReset.TestAResetRoundTrip;
var
  LHandle: TQuicConnectionHandle;
  LConnection: IQuicConnectionIo;
  LId: UInt64;
  LRecorder: TSupportQuicTraceRecorder;
begin
  LHandle := EstablishAndLoseTheServer;
  LConnection := FWorld.ClientConnection(LHandle);
  LRecorder := FWorld.Setup.ClientTraces.Recorder(0);
  CheckTrue(LConnection.Streams.TryOpen(TQuicStreamDirection.Unidirectional, LId));
  LConnection.Streams.Write(LId, RepeatByte(1, 200), 0, 200);
  FWorld.Network.RunFor(5000);
  CheckEquals(1, FWorld.Server.Verdicts(TQuicDatagramRouteKind.Respond), 'a reset');
  CheckEquals(Ord(TQuicConnectionErrorKind.StatelessReset),
    Ord(FWorld.Client.LostError(LHandle).Kind), 'ConnectionLost');
  CheckReset(LRecorder, LConnection, LHandle);
end;

procedure TTestQuicStatelessReset.TestAResetFromAnotherAddressIsNotRouted;
var
  LHandle: TQuicConnectionHandle;
  LReset, LToken: TBytes;
begin
  LHandle := EstablishAndLoseTheServer;
  FEndpointConfig := FWorld.Setup.ServerEndpointConfig;
  LToken := ExpectedToken(ServerCid);
  LReset := TSupportQuicDatagrams.Short(TSupportQuicDatagrams.Cid(77), 60);
  Move(LToken[0], LReset[44], 16);
  FWorld.Client.Receive(LReset, TSupportQuicNetwork.Address(9999));
  CheckEquals(Ord(TQuicConnectionState.Established),
    Ord(FWorld.ClientConnection(LHandle).State), 'not from the server''s address');
  FWorld.Client.Receive(LReset, FWorld.Server.Address);
  CheckEquals(Ord(TQuicConnectionState.Draining),
    Ord(FWorld.ClientConnection(LHandle).State), 'from it');
end;

procedure TTestQuicStatelessReset.TestAResetWhoseFirstHeaderDoesNotParseIsStillTaken;
var
  LHandle: TQuicConnectionHandle;
  LReset, LToken, LResponse: TBytes;
  LInfo: TQuicDatagramInfo;
  LRoute: TQuicDatagramRoute;
begin
  LHandle := EstablishAndLoseTheServer;
  FEndpointConfig := FWorld.Setup.ServerEndpointConfig;
  LToken := ExpectedToken(ServerCid);
  // the long header form with a connection ID length above 20: no header reads (RFC 9000
  // 17.2), yet the datagram ends in the token (RFC 9000 10.3)
  LReset := RepeatByte($55, 60);
  LReset[0] := $C0;
  LReset[1] := 0;
  LReset[2] := 0;
  LReset[3] := 0;
  LReset[4] := 1;
  LReset[5] := 200;
  LInfo := Default(TQuicDatagramInfo);
  LInfo.Remote := FWorld.Server.Address;
  SetLength(LResponse, 1500);
  FWorld.Client.Endpoint.HandleDatagram(FWorld.Network.Clock.Now, LInfo, LReset, 0,
    System.Length(LReset), LResponse, LRoute);
  CheckVerdict(TQuicDatagramRouteKind.Dropped, LRoute.Kind, 'no token');
  Move(LToken[0], LReset[44], 16);
  FWorld.Client.Receive(LReset, FWorld.Server.Address);
  CheckEquals(Ord(TQuicConnectionState.Draining),
    Ord(FWorld.ClientConnection(LHandle).State), 'the token ends the connection');
end;

procedure TTestQuicStatelessReset.TellToken(AHandle: TQuicConnectionHandle;
  AKind: TQuicEndpointEventKind; const ARemote: TQuicAddress; const AToken: TBytes);
var
  LEvent: TQuicEndpointEvent;
  LReply: TQuicEndpointReply;
begin
  LEvent := Default(TQuicEndpointEvent);
  LEvent.Kind := AKind;
  LEvent.Remote := ARemote;
  LEvent.ResetToken := AToken;
  FWorld.Client.Endpoint.HandleConnectionEvent(AHandle, LEvent, LReply);
end;

function TTestQuicStatelessReset.ClientVerdict(const ARemote: TQuicAddress;
  const AToken: TBytes): TQuicDatagramRouteKind;
var
  LInfo: TQuicDatagramInfo;
  LRoute: TQuicDatagramRoute;
  LReset, LResponse: TBytes;
begin
  // a datagram to an ID nobody knows, ending in AToken
  LReset := TSupportQuicDatagrams.Short(TSupportQuicDatagrams.Cid(77), 60);
  Move(AToken[0], LReset[44], 16);
  LInfo := Default(TQuicDatagramInfo);
  LInfo.Remote := ARemote;
  SetLength(LResponse, 1500);
  FWorld.Client.Endpoint.HandleDatagram(FWorld.Network.Clock.Now, LInfo, LReset, 0,
    System.Length(LReset), LResponse, LRoute);
  Result := LRoute.Kind;
end;

procedure TTestQuicStatelessReset.TestAResetFromTheAddressOfAnotherPathIsRoutedByItsToken;
var
  LHandle: TQuicConnectionHandle;
begin
  LHandle := EstablishAndLoseTheServer;
  // a path to another address sends to an ID of its own
  TellToken(LHandle, TQuicEndpointEventKind.ResetTokenIssued, TSupportQuicNetwork.Address(9999),
    RepeatByte(7, 16));
  CheckVerdict(TQuicDatagramRouteKind.Respond, ClientVerdict(FWorld.Server.Address,
    RepeatByte(7, 16)), 'not the token of that address from another');
  CheckVerdict(TQuicDatagramRouteKind.ToConnection, ClientVerdict(
    TSupportQuicNetwork.Address(9999), RepeatByte(7, 16)), 'from the address it was given for');
end;

procedure TTestQuicStatelessReset.TestTheTokenOfAnAddressDoesNotReplaceTheOneOfAnother;
var
  LHandle: TQuicConnectionHandle;
begin
  LHandle := EstablishAndLoseTheServer;
  FEndpointConfig := FWorld.Setup.ServerEndpointConfig;
  TellToken(LHandle, TQuicEndpointEventKind.ResetTokenIssued, TSupportQuicNetwork.Address(9999),
    RepeatByte(7, 16));
  CheckVerdict(TQuicDatagramRouteKind.ToConnection, ClientVerdict(FWorld.Server.Address,
    ExpectedToken(ServerCid)), 'the first address still has its token');
end;

procedure TTestQuicStatelessReset.TestAnAddressHasATokenForEachIdItIsSentTo;
var
  LHandle: TQuicConnectionHandle;
begin
  LHandle := EstablishAndLoseTheServer;
  FEndpointConfig := FWorld.Setup.ServerEndpointConfig;
  // a second ID is sent to at the address of the first
  TellToken(LHandle, TQuicEndpointEventKind.ResetTokenIssued, FWorld.Server.Address,
    RepeatByte(7, 16));
  CheckVerdict(TQuicDatagramRouteKind.ToConnection, ClientVerdict(FWorld.Server.Address,
    RepeatByte(7, 16)), 'the second');
  CheckVerdict(TQuicDatagramRouteKind.ToConnection, ClientVerdict(FWorld.Server.Address,
    ExpectedToken(ServerCid)), 'and the first');
  TellToken(LHandle, TQuicEndpointEventKind.ResetTokenRetired, FWorld.Server.Address,
    RepeatByte(7, 16));
  CheckVerdict(TQuicDatagramRouteKind.Respond, ClientVerdict(FWorld.Server.Address,
    RepeatByte(7, 16)), 'the second is retired');
  CheckVerdict(TQuicDatagramRouteKind.ToConnection, ClientVerdict(FWorld.Server.Address,
    ExpectedToken(ServerCid)), 'the first is not');
end;

procedure TTestQuicStatelessReset.TestARetiredTokenResetsNothing;
var
  LHandle: TQuicConnectionHandle;
begin
  LHandle := EstablishAndLoseTheServer;
  TellToken(LHandle, TQuicEndpointEventKind.ResetTokenIssued, TSupportQuicNetwork.Address(9999),
    RepeatByte(7, 16));
  TellToken(LHandle, TQuicEndpointEventKind.ResetTokenRetired, TSupportQuicNetwork.Address(9999),
    RepeatByte(7, 16));
  CheckVerdict(TQuicDatagramRouteKind.Respond, ClientVerdict(
    TSupportQuicNetwork.Address(9999), RepeatByte(7, 16)), 'the token is gone');
end;

procedure TTestQuicStatelessReset.TestAnotherTokenResetsNothing;
var
  LHandle: TQuicConnectionHandle;
  LReset: TBytes;
  LI: Int32;
begin
  LHandle := EstablishAndLoseTheServer;
  LReset := TSupportQuicDatagrams.Short(TSupportQuicDatagrams.Cid(77), 60);
  // the token of a connection ID the client has not used
  Move(FWorld.Server.Issued[0].ResetToken[0], LReset[44], 16);
  FWorld.Client.Receive(LReset, FWorld.Server.Address);
  for LI := 44 to 59 do
    LReset[LI] := 0;
  FWorld.Client.Receive(LReset, FWorld.Server.Address);
  CheckEquals(Ord(TQuicConnectionState.Established),
    Ord(FWorld.ClientConnection(LHandle).State));
end;

procedure TTestQuicStatelessReset.TestAResetAfterAFailedOpenIsTaken;
var
  LHandle: TQuicConnectionHandle;
  LConnection: IQuicConnectionIo;
  LReset, LClientCid, LToken: TBytes;
  LI: Int32;
  LRecorder: TSupportQuicTraceRecorder;
begin
  LHandle := EstablishAndLoseTheServer;
  LConnection := FWorld.ClientConnection(LHandle);
  LRecorder := FWorld.Setup.ClientTraces.Recorder(0);
  // addressed to the client's own connection ID, it reaches the connection and fails to open
  LClientCid := nil;
  for LI := FWorld.Network.Log.Count - 1 downto 0 do
    if (LClientCid = nil) and
      (FWorld.Network.Log[LI].Target.Port = FWorld.Client.Address.Port) and
      ((FWorld.Network.Log[LI].Data[0] and $80) = 0) then
      LClientCid := CopySpan(FWorld.Network.Log[LI].Data, 1, 8);
  FEndpointConfig := FWorld.Setup.ServerEndpointConfig;
  LToken := ExpectedToken(ServerCid);
  LReset := TSupportQuicDatagrams.Short(LClientCid, 60);
  Move(LToken[0], LReset[44], 16);
  FWorld.Client.Receive(LReset, FWorld.Server.Address);
  CheckTrue(LRecorder.CountDetail(TQuicTraceEventKind.PacketDropped, 'undecryptable') > 0,
    'it was tried as a packet');
  CheckReset(LRecorder, LConnection, LHandle);
end;

procedure TTestQuicStatelessReset.TestAClosingConnectionDrainsOnAReset;
var
  LHandle: TQuicConnectionHandle;
  LConnection: IQuicConnectionIo;
begin
  LHandle := EstablishAndLoseTheServer;
  LConnection := FWorld.ClientConnection(LHandle);
  LConnection.Close(FWorld.Network.Clock.Now, 1, nil);
  FWorld.Network.RunFor(5000);
  CheckEquals(Ord(TQuicConnectionState.Draining), Ord(LConnection.State));
  CheckEquals(Ord(TQuicConnectionErrorKind.ApplicationLocal), Ord(LConnection.Error.Kind),
    'the first reason stays');
end;

procedure TTestQuicStatelessReset.TestResetSizesThroughTheEndpoint;
var
  LDcid: TBytes;
begin
  NewResetEndpoint(nil);
  LDcid := TSupportQuicDatagrams.Cid(1);
  CheckVerdict(TQuicDatagramRouteKind.Respond,
    Reset(TSupportQuicDatagrams.Short(LDcid, 1200), 40), 'a 40 byte buffer');
  CheckEquals(40, FSize);
  CheckEqualBytes('the token of the connection ID', ExpectedToken(LDcid),
    CopySpan(FResponse, 24, 16));
  CheckVerdict(TQuicDatagramRouteKind.Respond,
    Reset(TSupportQuicDatagrams.Short(LDcid, 22), 1500), 'a 22 byte trigger');
  CheckEquals(21, FSize);
  CheckVerdict(TQuicDatagramRouteKind.Dropped,
    Reset(TSupportQuicDatagrams.Short(LDcid, 21), 1500), 'a 21 byte trigger');
  CheckVerdict(TQuicDatagramRouteKind.Dropped,
    Reset(TSupportQuicDatagrams.Short(LDcid, 1200), 20), 'a 20 byte buffer');
  CheckVerdict(TQuicDatagramRouteKind.Respond,
    Reset(TSupportQuicDatagrams.Short(LDcid, 43), 1500), 'a 43 byte trigger');
  CheckEquals(42, FSize);
end;

procedure TTestQuicStatelessReset.TestTheResetDrawsAsSpecified;
var
  LScript: TBytes;
  LRandom: IQuicRandom;
  LDraws: TMockQuicRandom;
  LDcid: TBytes;
  LI: Int32;
begin
  LScript := RepeatByte($FF, 33);
  for LI := 0 to 7 do
    LScript[LI] := 0;
  LRandom := TMockQuicRandom.CreateScripted(LScript);
  LDraws := LRandom as TMockQuicRandom;
  NewResetEndpoint(LRandom);
  CheckEquals(0, LDraws.Used, 'building the endpoint draws nothing');
  LDcid := TSupportQuicDatagrams.Cid(1);
  Reset(TSupportQuicDatagrams.Short(LDcid, 1200), 1500);
  CheckEquals(41, FSize, '41 + (0 mod 1159)');
  CheckEquals($7F, FResponse[0]);
  CheckEqualBytes('random', RepeatByte($FF, 24), CopySpan(FResponse, 1, 24));
  CheckEqualBytes('token', ExpectedToken(LDcid), CopySpan(FResponse, 25, 16));
  CheckEquals(33, LDraws.Used);
end;

procedure TTestQuicStatelessReset.TestTheLargestDrawOfAPowerOfTwo;
var
  LRandom: IQuicRandom;
begin
  LRandom := TMockQuicRandom.CreateScripted(RepeatByte($FF, 8 + 1048));
  NewResetEndpoint(LRandom);
  Reset(TSupportQuicDatagrams.Short(TSupportQuicDatagrams.Cid(1), 1065), 1500);
  CheckEquals(1064, FSize, '41 + 1023');
  CheckEquals(8 + 1048, (LRandom as TMockQuicRandom).Used, 'no more is drawn');
end;

procedure TTestQuicStatelessReset.TestOneResetInAnInterval;
var
  LTrigger: TBytes;
begin
  NewResetEndpoint(nil);
  FStep := 0;
  LTrigger := TSupportQuicDatagrams.Short(TSupportQuicDatagrams.Cid(1), 1200);
  FNow := 1000000;
  CheckVerdict(TQuicDatagramRouteKind.Respond, Reset(LTrigger, 1500), 'the first');
  FNow := 1019999;
  CheckVerdict(TQuicDatagramRouteKind.Dropped, Reset(LTrigger, 1500), 'within 20 ms');
  CheckVerdict(TQuicDatagramRouteKind.Dropped,
    Reset(TSupportQuicDatagrams.Short(TSupportQuicDatagrams.Cid(2), 1200), 1500),
    'whatever the connection ID');
  FNow := 1020000;
  CheckVerdict(TQuicDatagramRouteKind.Respond, Reset(LTrigger, 1500), 'after it');
  // a trigger too small for a reset does not count
  FNow := 1040000;
  CheckVerdict(TQuicDatagramRouteKind.Dropped,
    Reset(TSupportQuicDatagrams.Short(TSupportQuicDatagrams.Cid(1), 21), 1500), 'too small');
  CheckVerdict(TQuicDatagramRouteKind.Respond, Reset(LTrigger, 1500), 'still allowed');
end;

procedure TTestQuicStatelessReset.TestEachEndpointDrawsItsOwnKey;
var
  LBuilder: IQuicEndpointConfigBuilder;
  LSetup: TSupportQuicEndpointSetup;
  LTokens: array[0..1] of TBytes;
  LTrigger: TBytes;
  LI: Int32;
begin
  LBuilder := TQuicEndpointConfigBuilder.Create(TSupportQuicCrypto.Provider)
    as IQuicEndpointConfigBuilder;
  FEndpointConfig := LBuilder.Build;
  LTrigger := TSupportQuicDatagrams.Short(TSupportQuicDatagrams.Cid(1), 60);
  for LI := 0 to 1 do
  begin
    LSetup := TSupportQuicEndpointSetup.Create;
    try
      FEndpoint := TQuicEndpoint.Open(FEndpointConfig, LSetup.ServerConfig);
    finally
      LSetup.Free;
    end;
    CheckVerdict(TQuicDatagramRouteKind.Respond, Reset(LTrigger, 1500), 'a reset');
    LTokens[LI] := CopySpan(FResponse, FSize - 16, 16);
  end;
  CheckFalse(CompareMem(@LTokens[0][0], @LTokens[1][0], 16),
    'two endpoints of one configuration have different tokens');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicStatelessReset);
{$ELSE}
  RegisterTest(TTestQuicStatelessReset.Suite);
{$ENDIF FPC}

end.
