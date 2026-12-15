{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicRetryTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}
{$SCOPEDENUMS ON}

uses
  QlpQuicConfigBuilders,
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
  QlpQuicRetryPacket,
  QlpQuicPacketHeader,
  QlpRetryIntegrity,
  QlpIQuicConfig,
  QlpITokenCodec,
  QlpQuicEndpointTypes,
  QlpQuicConnectionTypes,
  QlpIQuicEndpoint,
  QlpQuicEndpoint,
  SupportQuicPair,
  SupportQuicEndpoint,
  QuicLibTestBase;

type
  /// <summary>Retry and the validation of Retry tokens (RFC 9000 8.1.2).</summary>
  TTestQuicRetry = class(TQuicLibTestCaseBase)
  strict private
  var
    FWorld: TSupportQuicEndpointWorld;
    FServerConfig: IQuicServerConfig;
    FHost: TSupportQuicHost;
    FResponse: TBytes;
    procedure NewServer(ARetryRequired: Boolean; AMaxIncoming: Int32); overload;
    procedure NewServer(ARetryRequired: Boolean; AMaxIncoming: Int32; AKeyed: Boolean);
      overload;
    // a Retry of the first server, taken to a second endpoint of the same config
    function RetryAcrossEndpoints: TQuicDatagramRouteKind;
    function Receive(const AData: TBytes; APort: UInt16): TQuicDatagramRouteKind;
    procedure CheckVerdict(AExpected, AActual: TQuicDatagramRouteKind; const AName: string);
    // the token and Source Connection ID of the Retry in FResponse
    procedure ReadRetry(const AOriginalDcid: TBytes; out AScid, AToken: TBytes);
    function RetryToken(const AOriginal, AScid: TBytes; AVersion: UInt32;
      APort: UInt16): TBytes;
    function LastResponse: TBytes;
    procedure CheckInvalidToken(const ADcid: TBytes; const AName: string);
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestWithoutRetryRequiredNoRetryIsSent;
    procedure TestARequiredRetryComesBeforeAnyIncoming;
    procedure TestANewTokenPassesARequiredRetryOnce;
    procedure TestAResponseThatDoesNotFitIsDropped;
    procedure TestARetryTokenOfAnotherVersionIsInvalid;
    procedure TestARetryTokenFromAnotherPortIsInvalid;
    procedure TestAnExpiredRetryTokenIsInvalid;
    procedure TestARetryTokenForAnotherConnectionIdIsInvalid;
    procedure TestAnInvalidTokenWithoutAConnectionIdIsAnswered;
    procedure TestAnUnreadableTokenIsOnlyUnvalidated;
    procedure TestAReplayedRetryTokenValidatesAgain;
    procedure TestAClientCompletesThroughARequiredRetry;
    procedure TestAClientCompletesThroughTheHostsRetry;
    procedure TestARetryTokenPassesToAnEndpointOfTheSameKey;
    procedure TestARetryTokenFailsAtAnEndpointWithAnotherRandomKey;
    procedure TestARetryWithABadTagIsIgnored;
  end;

implementation

{ TTestQuicRetry }

procedure TTestQuicRetry.SetUp;
begin
  inherited SetUp;
  FWorld := nil;
end;

procedure TTestQuicRetry.TearDown;
begin
  FServerConfig := nil;
  FreeAndNil(FWorld);
  inherited TearDown;
end;

procedure TTestQuicRetry.NewServer(ARetryRequired: Boolean; AMaxIncoming: Int32);
begin
  NewServer(ARetryRequired, AMaxIncoming, True);
end;

procedure TTestQuicRetry.NewServer(ARetryRequired: Boolean; AMaxIncoming: Int32;
  AKeyed: Boolean);
var
  LSetup: TSupportQuicEndpointSetup;
begin
  FreeAndNil(FWorld);
  LSetup := TSupportQuicEndpointSetup.Create;
  if not AKeyed then
    LSetup.Server := TQuicServerConfigBuilder.Create(LSetup.ServerTls)
      as IQuicServerConfigBuilder;
  LSetup.Server.WithRetryRequired(ARetryRequired).WithMaxIncoming(AMaxIncoming);
  FServerConfig := LSetup.ServerConfig;
  FWorld := TSupportQuicEndpointWorld.Create(LSetup);
  FHost := FWorld.Network.AddHost(TQuicEndpoint.Open(LSetup.ServerEndpointConfig,
    FServerConfig), 4500);
  FHost.AutoAccept := False;
end;

function TTestQuicRetry.Receive(const AData: TBytes;
  APort: UInt16): TQuicDatagramRouteKind;
var
  LKind: TQuicDatagramRouteKind;
  LBefore: array[TQuicDatagramRouteKind] of Int32;
  LCount: Int32;
begin
  for LKind := Low(TQuicDatagramRouteKind) to High(TQuicDatagramRouteKind) do
    LBefore[LKind] := FHost.Verdicts(LKind);
  LCount := FWorld.Network.Log.Count;
  FHost.Receive(AData, TSupportQuicNetwork.Address(APort));
  Result := TQuicDatagramRouteKind.Dropped;
  for LKind := Low(TQuicDatagramRouteKind) to High(TQuicDatagramRouteKind) do
    if FHost.Verdicts(LKind) > LBefore[LKind] then
      Result := LKind;
  FResponse := nil;
  if FWorld.Network.Log.Count > LCount then
    FResponse := FWorld.Network.Log[LCount].Data;
end;

procedure TTestQuicRetry.CheckVerdict(AExpected, AActual: TQuicDatagramRouteKind;
  const AName: string);
begin
  CheckEquals(Ord(AExpected), Ord(AActual), AName);
end;

function TTestQuicRetry.LastResponse: TBytes;
begin
  Result := FResponse;
  CheckTrue(System.Length(Result) > 0, 'a response was sent');
end;

procedure TTestQuicRetry.ReadRetry(const AOriginalDcid: TBytes; out AScid, AToken: TBytes);
var
  LRetry: TQuicRetryPacket;
  LResponse: TBytes;
begin
  LResponse := LastResponse;
  CheckTrue(TQuicRetryPacket.TryParse(LResponse, 0, System.Length(LResponse), LRetry),
    'a Retry');
  CheckEqualsUInt64(TQuicVersions.V1, LRetry.Version, 'in the version of the Initial');
  CheckTrue(TRetryIntegrity.Verify(FWorld.Setup.Crypto, TQuicVersions.V1, AOriginalDcid,
    LResponse), 'the integrity tag');
  AScid := CopySpan(LResponse, LRetry.ScidOffset, LRetry.ScidLength);
  AToken := CopySpan(LResponse, LRetry.TokenOffset, LRetry.TokenLength);
end;

function TTestQuicRetry.RetryToken(const AOriginal, AScid: TBytes; AVersion: UInt32;
  APort: UInt16): TBytes;
var
  LCodec: ITokenCodec;
begin
  LCodec := FWorld.Setup.TokenCodec;
  Result := LCodec.SealRetryToken(FWorld.Setup.Crypto.CreateRandom,
    TSupportQuicNetwork.Address(APort), AOriginal, AScid, AVersion,
    FWorld.Setup.WallClock.UnixMillis);
end;

procedure TTestQuicRetry.CheckInvalidToken(const ADcid: TBytes; const AName: string);
begin
  CheckEqualsUInt64(TQuicTransportErrorCodes.InvalidToken,
    TSupportQuicDatagrams.CloseCode(FWorld.Setup.Crypto, LastResponse, ADcid), AName);
  CheckEquals(0, FHost.Incomings.Count, AName + ': no incoming');
end;

procedure TTestQuicRetry.TestWithoutRetryRequiredNoRetryIsSent;
begin
  NewServer(False, 8);
  CheckVerdict(TQuicDatagramRouteKind.NewConnection,
    Receive(TSupportQuicDatagrams.Initial(TSupportQuicDatagrams.Cid(1), 1200), 50000), 'new');
  CheckFalse(FHost.Incomings[0].HasValidatedAddress);
  CheckTrue(FHost.Incomings[0].MayRetry);
end;

procedure TTestQuicRetry.TestARequiredRetryComesBeforeAnyIncoming;
var
  LScid, LToken: TBytes;
  LCount: Int32;
begin
  NewServer(True, 1);
  CheckVerdict(TQuicDatagramRouteKind.Respond,
    Receive(TSupportQuicDatagrams.Initial(TSupportQuicDatagrams.Cid(1), 1200), 50000),
    'a Retry');
  ReadRetry(TSupportQuicDatagrams.Cid(1), LScid, LToken);
  CheckEquals(0, FHost.Incomings.Count, 'no incoming');
  CheckVerdict(TQuicDatagramRouteKind.NewConnection,
    Receive(TSupportQuicDatagrams.Initial(LScid, LToken, 1200), 50000), 'the retried one');
  CheckTrue(FHost.Incomings[0].HasValidatedAddress);
  CheckFalse(FHost.Incomings[0].MayRetry);
  LCount := FWorld.Network.Log.Count;
  CheckVerdict(TQuicDatagramRouteKind.Dropped,
    Receive(TSupportQuicDatagrams.Initial(TSupportQuicDatagrams.Cid(2), 1200), 50001),
    'saturated: dropped before any Retry');
  CheckEquals(LCount, FWorld.Network.Log.Count, 'nothing sent');
end;

procedure TTestQuicRetry.TestANewTokenPassesARequiredRetryOnce;
var
  LCodec: ITokenCodec;
  LToken, LOther: TBytes;
  LAddress: TQuicAddress;
begin
  NewServer(True, 4096);
  LCodec := FWorld.Setup.TokenCodec;
  LToken := LCodec.SealNewToken(FWorld.Setup.Crypto.CreateRandom,
    TSupportQuicNetwork.Address(50000), TQuicVersions.V1, FWorld.Setup.WallClock.UnixMillis);
  CheckVerdict(TQuicDatagramRouteKind.NewConnection,
    Receive(TSupportQuicDatagrams.Initial(TSupportQuicDatagrams.Cid(1), LToken, 1200), 50000),
    'the token');
  CheckTrue(FHost.Incomings[0].HasValidatedAddress);
  CheckTrue(FHost.Incomings[0].MayRetry);
  FHost.Accept(FHost.Incomings[0]);
  FHost.Incomings.Delete(0);
  CheckVerdict(TQuicDatagramRouteKind.Respond,
    Receive(TSupportQuicDatagrams.Initial(TSupportQuicDatagrams.Cid(2), LToken, 1200), 50000),
    'replayed: a Retry');
  LAddress := TSupportQuicNetwork.Address(50000);
  LAddress.Octets[3] := 9;
  LOther := LCodec.SealNewToken(FWorld.Setup.Crypto.CreateRandom, LAddress, TQuicVersions.V1,
    FWorld.Setup.WallClock.UnixMillis);
  CheckVerdict(TQuicDatagramRouteKind.Respond,
    Receive(TSupportQuicDatagrams.Initial(TSupportQuicDatagrams.Cid(3), LOther, 1200), 50000),
    'another IP: a Retry');
  LAddress := TSupportQuicNetwork.Address(50000);
  LAddress.Octets[0] := LAddress.Octets[0] xor 1;
  LOther := LCodec.SealNewToken(FWorld.Setup.Crypto.CreateRandom, LAddress, TQuicVersions.V1,
    FWorld.Setup.WallClock.UnixMillis);
  CheckVerdict(TQuicDatagramRouteKind.Respond,
    Receive(TSupportQuicDatagrams.Initial(TSupportQuicDatagrams.Cid(4), LOther, 1200), 50000),
    'another network: a Retry');
end;

procedure TTestQuicRetry.TestAResponseThatDoesNotFitIsDropped;
var
  LEndpoint: IQuicEndpoint;
  LInfo: TQuicDatagramInfo;
  LRoute: TQuicDatagramRoute;
  LResponse, LData: TBytes;
begin
  NewServer(True, 8);
  LEndpoint := FHost.Endpoint;
  LInfo := Default(TQuicDatagramInfo);
  LInfo.Remote := TSupportQuicNetwork.Address(50000);
  SetLength(LResponse, 60);
  LData := TSupportQuicDatagrams.Initial(TSupportQuicDatagrams.Cid(1), 1200);
  CheckFalse(LEndpoint.HandleDatagram(0, LInfo, LData, 0, 1200, LResponse, LRoute), 'Retry');
  CheckVerdict(TQuicDatagramRouteKind.Dropped, LRoute.Kind, 'Retry');
  // an INVALID_TOKEN close needs more still
  LData := TSupportQuicDatagrams.Initial(TSupportQuicDatagrams.Cid(2),
    RetryToken(TSupportQuicDatagrams.Cid(9), TSupportQuicDatagrams.Cid(3), TQuicVersions.V1,
    50000), 1200);
  CheckFalse(LEndpoint.HandleDatagram(0, LInfo, LData, 0, 1200, LResponse, LRoute),
    'INVALID_TOKEN');
  CheckVerdict(TQuicDatagramRouteKind.Dropped, LRoute.Kind, 'INVALID_TOKEN');
end;

procedure TTestQuicRetry.TestARetryTokenOfAnotherVersionIsInvalid;
var
  LScid: TBytes;
begin
  NewServer(True, 8);
  LScid := TSupportQuicDatagrams.Cid(3);
  CheckVerdict(TQuicDatagramRouteKind.Respond, Receive(TSupportQuicDatagrams.Initial(LScid,
    RetryToken(TSupportQuicDatagrams.Cid(9), LScid, TQuicVersions.V2, 50000), 1200), 50000),
    'a response');
  CheckInvalidToken(LScid, 'version 2 token on a version 1 Initial');
end;

procedure TTestQuicRetry.TestARetryTokenFromAnotherPortIsInvalid;
var
  LScid: TBytes;
begin
  NewServer(False, 8);
  LScid := TSupportQuicDatagrams.Cid(3);
  CheckVerdict(TQuicDatagramRouteKind.Respond, Receive(TSupportQuicDatagrams.Initial(LScid,
    RetryToken(TSupportQuicDatagrams.Cid(9), LScid, TQuicVersions.V1, 50000), 1200), 50001),
    'a response');
  CheckInvalidToken(LScid, 'another port');
end;

procedure TTestQuicRetry.TestAnExpiredRetryTokenIsInvalid;
var
  LScid, LToken: TBytes;
begin
  NewServer(True, 8);
  LScid := TSupportQuicDatagrams.Cid(3);
  LToken := RetryToken(TSupportQuicDatagrams.Cid(9), LScid, TQuicVersions.V1, 50000);
  Inc(FWorld.Setup.WallClock.UnixMillis, 15001);
  Receive(TSupportQuicDatagrams.Initial(LScid, LToken, 1200), 50000);
  CheckInvalidToken(LScid, 'past 15 seconds');
end;

procedure TTestQuicRetry.TestARetryTokenForAnotherConnectionIdIsInvalid;
var
  LDcid: TBytes;
begin
  NewServer(True, 8);
  LDcid := TSupportQuicDatagrams.Cid(4);
  Receive(TSupportQuicDatagrams.Initial(LDcid, RetryToken(TSupportQuicDatagrams.Cid(9),
    TSupportQuicDatagrams.Cid(3), TQuicVersions.V1, 50000), 1200), 50000);
  CheckInvalidToken(LDcid, 'not the Retry''s connection ID');
end;

procedure TTestQuicRetry.TestAnInvalidTokenWithoutAConnectionIdIsAnswered;
begin
  NewServer(True, 8);
  // a token passes the length rule, so the keys of the close come from an empty ID
  CheckVerdict(TQuicDatagramRouteKind.Respond, Receive(TSupportQuicDatagrams.Initial(nil,
    RetryToken(TSupportQuicDatagrams.Cid(9), TSupportQuicDatagrams.Cid(3), TQuicVersions.V1,
    50000), 1200), 50000), 'a response');
  CheckInvalidToken(nil, 'an empty connection ID');
end;

procedure TTestQuicRetry.TestAnUnreadableTokenIsOnlyUnvalidated;
var
  LToken: TBytes;
begin
  NewServer(False, 8);
  LToken := RetryToken(TSupportQuicDatagrams.Cid(9), TSupportQuicDatagrams.Cid(3),
    TQuicVersions.V1, 50000);
  LToken[20] := LToken[20] xor 1;
  CheckVerdict(TQuicDatagramRouteKind.NewConnection, Receive(TSupportQuicDatagrams.Initial(
    TSupportQuicDatagrams.Cid(3), LToken, 1200), 50000), 'no INVALID_TOKEN');
  CheckFalse(FHost.Incomings[0].HasValidatedAddress);
  CheckTrue(FHost.Incomings[0].MayRetry);
end;

procedure TTestQuicRetry.TestAReplayedRetryTokenValidatesAgain;
var
  LScid, LToken: TBytes;
begin
  // a Retry token has no log: the same one validates again while it lives
  NewServer(True, 8);
  LScid := TSupportQuicDatagrams.Cid(3);
  LToken := RetryToken(TSupportQuicDatagrams.Cid(9), LScid, TQuicVersions.V1, 50000);
  Receive(TSupportQuicDatagrams.Initial(LScid, LToken, 1200), 50000);
  FHost.Server.Ignore(FHost.Incomings[0]);
  FHost.Incomings.Delete(0);
  CheckVerdict(TQuicDatagramRouteKind.NewConnection,
    Receive(TSupportQuicDatagrams.Initial(LScid, LToken, 1200), 50000), 'again');
  CheckTrue(FHost.Incomings[0].HasValidatedAddress);
end;

procedure TTestQuicRetry.TestAClientCompletesThroughARequiredRetry;
var
  LHandle: TQuicConnectionHandle;
  LRecorder: TSupportQuicTraceRecorder;
  LEvent: TQuicTraceEvent;
  LI, LInitials, LWithToken: Int32;
begin
  NewServer(True, 8);
  FHost.AutoAccept := True;
  LHandle := FWorld.Client.Connect(FHost, FWorld.ClientConfig, 'localhost');
  CheckTrue(FWorld.Network.Establish(FWorld.Client, LHandle), 'established');
  LRecorder := FWorld.Setup.ClientTraces.Recorder(0);
  CheckEquals(1, LRecorder.CountDetail(TQuicTraceEventKind.PacketReceived, 'retry'),
    'through a Retry');
  // the first Initial carries no token, and the ones after the Retry carry its token
  LInitials := 0;
  LWithToken := 0;
  for LI := 0 to LRecorder.Count(TQuicTraceEventKind.PacketSent) - 1 do
  begin
    LEvent := LRecorder.Event(TQuicTraceEventKind.PacketSent, LI);
    if not (LEvent.HasPacketType and (LEvent.PacketType = TQuicPacketType.Initial)) then
      Continue;
    if LInitials = 0 then
      CheckEquals(0, LEvent.TokenLength, 'no token in the first Initial');
    Inc(LInitials);
    if LEvent.TokenLength > 0 then
      Inc(LWithToken);
  end;
  CheckTrue(LWithToken > 0, 'the token of the Retry is in an Initial');
end;

procedure TTestQuicRetry.TestAClientCompletesThroughTheHostsRetry;
var
  LHandle: TQuicConnectionHandle;
  LBuffer: TBytes;
  LTransmit: TQuicTransmit;
begin
  NewServer(False, 8);
  LHandle := FWorld.Client.Connect(FHost, FWorld.ClientConfig, 'localhost');
  FWorld.Network.RunFor(2000);
  SetLength(LBuffer, 1500);
  CheckTrue(FHost.Server.Retry(FWorld.Network.Clock.Now, FHost.Incomings[0], LBuffer,
    LTransmit), 'the host retries');
  FHost.Incomings.Delete(0);
  FHost.AutoAccept := True;
  FWorld.Network.Send(FHost.Address, LTransmit.Remote, CopySpan(LBuffer, 0, LTransmit.Size));
  CheckTrue(FWorld.Network.Establish(FWorld.Client, LHandle), 'established');
  // through the Retry of the host, not by the client resending its Initial after a timeout
  CheckEquals(1, FWorld.Setup.ClientTraces.Recorder(0).CountDetail(
    TQuicTraceEventKind.PacketReceived, 'retry'), 'the client took the Retry');
  CheckEquals(0, FWorld.Setup.ClientTraces.Recorder(0).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'retry'), 'and dropped none');
end;

function TTestQuicRetry.RetryAcrossEndpoints: TQuicDatagramRouteKind;
var
  LFirst, LSecond: TSupportQuicHost;
  LScid, LToken: TBytes;
begin
  LFirst := FHost;
  LSecond := FWorld.Network.AddHost(TQuicEndpoint.Open(FWorld.Setup.ServerEndpointConfig,
    FServerConfig), 4501);
  LSecond.AutoAccept := False;
  CheckVerdict(TQuicDatagramRouteKind.Respond,
    Receive(TSupportQuicDatagrams.Initial(TSupportQuicDatagrams.Cid(1), 1200), 50000),
    'a Retry');
  ReadRetry(TSupportQuicDatagrams.Cid(1), LScid, LToken);
  FHost := LSecond;
  Result := Receive(TSupportQuicDatagrams.Initial(LScid, LToken, 1200), 50000);
  FHost := LFirst;
end;

procedure TTestQuicRetry.TestARetryTokenPassesToAnEndpointOfTheSameKey;
begin
  NewServer(True, 8, True);
  CheckVerdict(TQuicDatagramRouteKind.NewConnection, RetryAcrossEndpoints,
    'the second endpoint takes the token');
end;

procedure TTestQuicRetry.TestARetryTokenFailsAtAnEndpointWithAnotherRandomKey;
begin
  NewServer(True, 8, False);
  CheckVerdict(TQuicDatagramRouteKind.Respond, RetryAcrossEndpoints,
    'the second endpoint cannot read it and closes');
end;

procedure TTestQuicRetry.TestARetryWithABadTagIsIgnored;
var
  LHandle: TQuicConnectionHandle;
  LCount: Int32;
  LRetry: TBytes;
begin
  NewServer(True, 8);
  LCount := FWorld.Network.Log.Count;
  LHandle := FWorld.Client.Connect(FHost, FWorld.ClientConfig, 'localhost');
  FWorld.Client.Flush;
  // the server answers with a Retry, which is altered on the way
  FWorld.Network.DropCount := 1;
  FHost.Receive(FWorld.Network.Log[LCount].Data, FWorld.Client.Address);
  LRetry := System.Copy(FWorld.Network.Log[LCount + 1].Data);
  LRetry[High(LRetry)] := LRetry[High(LRetry)] xor 1;
  FWorld.Client.Receive(LRetry, FHost.Address);
  CheckEquals(1, FWorld.Setup.ClientTraces.Recorder(0).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'retry'), 'ignored');
  CheckEquals(Ord(TQuicConnectionState.Handshaking),
    Ord(FWorld.ClientConnection(LHandle).State));
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicRetry);
{$ELSE}
  RegisterTest(TTestQuicRetry.Suite);
{$ENDIF FPC}

end.
