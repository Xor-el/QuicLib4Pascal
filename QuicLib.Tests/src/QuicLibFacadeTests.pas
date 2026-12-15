{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicLibFacadeTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

uses
  SysUtils,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  TlpDefaultCryptoProvider,
  TlpDefaultPkixProvider,
  TlpTlsPresets,
  TlpTlsCredential,
  TlpITlsConfig,
  TlpITlsConfigBuilder,
  TlpICertificateVerifierSource,
  TlpCertificateVerifierSource,
  TlpISession,
  TlpInMemorySessionCache,
  TlpTrustPolicy,
  TlpTlsAlert,
  TlpLiveRevocation,
  TlpDataEncoding,
  QlpQuicExceptions,
  QlpIQuicCryptoProvider,
  QlpDefaultQuicCryptoProvider,
  QlpQuicTlsTypes,
  QlpIQuicTls,
  QlpDefaultQuicTls,
  QlpIQuicPeerVerdict,
  QlpIQuicConfig,
  QlpQuicConfigBuilders,
  QlpQuicConfigTypes,
  QlpQuicLib,
  QlpIQuicTraceSink,
  QlpQuicTraceTypes,
  QlpQuicConnectionTypes,
  QlpIQuicStreams,
  SupportQuicTls,
  SupportQuicPair,
  SupportQuicNet,
  SupportQuicEndpoint,
  QuicLibTestBase;

type
  /// <summary>A resolver on a plain object that records what it was given.</summary>
  TFacadeRecordingResolver = class(TObject)
  strict private
  var
    FFreed: ISupportQuicCounter;
  public
    var
      Seen: TCertificateVerdictContext;
      Calls: Int32;
      Accept: Boolean;
      Alert: TTlsAlertDescription;
    /// <summary>The destructor counts one on AFreed, when not nil.</summary>
    constructor Create(const AFreed: ISupportQuicCounter);
    destructor Destroy; override;
    function Resolve(const AContext: TCertificateVerdictContext;
      out ARejectAlert: TTlsAlertDescription): Boolean;
  end;

  /// <summary>The facade's configurations, against the ones built by hand.</summary>
  TTestQuicLibFacade = class(TQuicLibTestCaseBase)
  strict private
  var
    FFacadeEndpoint, FFacadeServerEndpoint: IQuicEndpointConfig;
    FFacadeClient: IQuicClientConfig;
    FFacadeServer: IQuicServerConfig;
    FManualEndpoint: IQuicEndpointConfig;
    FManualClient: IQuicClientConfig;
    FManualServer: IQuicServerConfig;
    // the message of the last refusal RefusedClient or RefusedServer saw
    FRefusal: string;
    // the key is imported through the provider the facade and the manual path sign with
    function Credential: TTlsCredential;
    function Root: TBytes;
    function Pem(const ALabel: string; const ADer: TBytes): TBytes;
    // the facade's client or server over the test certificates
    procedure FacadeClient(const AOptions: TQuicLibOptions;
      out AEndpoint: IQuicEndpointConfig; out AConfig: IQuicClientConfig);
    procedure FacadeServer(const AOptions: TQuicLibOptions;
      out AEndpoint: IQuicEndpointConfig; out AConfig: IQuicServerConfig);
    function RefusedClient(const ATrust: TBytes; const AAlpn: TArray<string>): Boolean;
    function RefusedServer(const AChain, AKey: TBytes;
      const AAlpn: TArray<string>): Boolean;
    // the last refusal blamed the protocol names, not what was given with them
    procedure CheckRefusalNamesTheProtocols;
    procedure BuildManualClient;
    procedure BuildManualServer;
    function Handshake(const AClient: IQuicClientConfig; const AServer: IQuicServerConfig;
      const AContext: TBytes): TSupportQuicTlsPair;
    procedure CheckSameTransport(const AExpected, AActual: IQuicTransportConfig);
    procedure CheckZeroRtt(const AClient: IQuicClientConfig; const AServer: IQuicServerConfig;
      const AName: string);
    // resumption without 0-RTT
    procedure CheckNoZeroRtt(const AClient: IQuicClientConfig; const AServer: IQuicServerConfig;
      const AName: string);
    // what a connection can do between Connect and its handshake, on a resumed connection of
    // the facade's configurations
    procedure CheckBeforeTheHandshake(AEarlyData: Boolean);
    function VerdictContext(AVerifyingClient: Boolean;
      APosture: TQuicRevocationPosture): TQuicPeerVerdictContext;
  protected
    procedure SetUp; override;
  published
    procedure TestFacadeAndManualConfigsHaveTheSameValues;
    procedure TestFacadeClientAgreesWithTheManualServer;
    procedure TestManualClientAgreesWithTheFacadeServer;
    procedure TestZeroRttThroughTheFacade;
    procedure TestTheFacadeTakesNoEarlyDataUnlessAsked;
    procedure TestNothingGoesEarlyThroughTheFacadeByDefault;
    procedure TestEarlyDataGoesThroughTheFacadeWhenAsked;
    procedure TestTransportSettingsReachTheConnectionsAndKeepEarlyData;
    procedure TestAServerRebuiltWithoutEarlyDataIssuesNoEarlyDataTickets;
    procedure TestZeroRttByHand;
    procedure TestClientWithoutProtocolsIsRefused;
    procedure TestServerWithoutProtocolsIsRefused;
    procedure TestBadProtocolNamesAreRefused;
    procedure TestRepeatedAndOverlongProtocolListsAreRefused;
    procedure TestSeveralProtocolsNegotiate;
    procedure TestPemTrustChainAndKeyAreTaken;
    procedure TestUnreadableTrustAnchorsAreRefused;
    procedure TestAnUnusableChainOrKeyIsRefused;
    procedure TestTheDefaultOptionsAreAllOff;
    procedure TestTheTraceOptionReachesTheEndpoint;
    procedure TestVerdictResolverMapsTheContext;
    procedure TestVerdictResolverKeepsAHardConfigurationHard;
    procedure TestOwningVerdictResolverFreesItsOwnerWithTheLastReference;
    procedure TestNonOwningVerdictResolverLeavesTheObject;
    procedure TestVerdictResolverRefusesNilArguments;
  end;

implementation

{ TFacadeRecordingResolver }

constructor TFacadeRecordingResolver.Create(const AFreed: ISupportQuicCounter);
begin
  inherited Create;
  FFreed := AFreed;
  Accept := True;
  Alert := TTlsAlertDescription.CertificateRevoked;
end;

destructor TFacadeRecordingResolver.Destroy;
begin
  if FFreed <> nil then
    FFreed.Increment;
  inherited Destroy;
end;

function TFacadeRecordingResolver.Resolve(const AContext: TCertificateVerdictContext;
  out ARejectAlert: TTlsAlertDescription): Boolean;
begin
  Inc(Calls);
  Seen := AContext;
  ARejectAlert := Alert;
  Result := Accept;
end;

{ TTestQuicLibFacade }

function TTestQuicLibFacade.VerdictContext(AVerifyingClient: Boolean;
  APosture: TQuicRevocationPosture): TQuicPeerVerdictContext;
begin
  Result.VerifyingClient := AVerifyingClient;
  Result.Chain := TArray<TBytes>.Create(
    TSupportQuicTls.Field(TSupportQuicTls.OcspStapling, 'leaf_cert'),
    TSupportQuicTls.Field(TSupportQuicTls.OcspStapling, 'issuer_cert'));
  Result.ValidatedPath := System.Copy(Result.Chain);
  Result.HostName := 'peer.example';
  Result.OcspStaple := nil;
  Result.RevocationPosture := APosture;
  Result.DeadlineMs := 1234;
end;

procedure TTestQuicLibFacade.TestVerdictResolverMapsTheContext;
var
  LOwner: TFacadeRecordingResolver;
  LResolver: IQuicPeerVerdictResolver;
  LContext: TQuicPeerVerdictContext;
  LAlert: Byte;
begin
  LOwner := TFacadeRecordingResolver.Create(nil);
  try
    LOwner.Accept := False;
    LResolver := TQuicLib.VerdictResolver(LOwner.Resolve);
    LContext := VerdictContext(True, TQuicRevocationPosture.Off);
    LContext.OcspStaple := TBytes.Create(1, 2, 3);
    CheckFalse(LResolver.Resolve(LContext, LAlert), 'the verdict');
    CheckEquals(44, Integer(LAlert), 'the alert of the resolver');
    CheckEquals(Ord(TPeerRole.Client), Ord(LOwner.Seen.PeerRole), 'verifying a client');
    CheckEquals(2, System.Length(LOwner.Seen.Chain), 'the chain');
    CheckEqualBytes('the leaf', LContext.Chain[0], LOwner.Seen.Chain[0]);
    CheckEqualBytes('the path', LContext.ValidatedPath[1], LOwner.Seen.ValidatedPath[1]);
    CheckEquals('peer.example', LOwner.Seen.HostName, 'the host');
    CheckEqualBytes('the staple', TBytes.Create(1, 2, 3), LOwner.Seen.OcspStaple);
    CheckEquals(Ord(TRevocationPosture.Off), Ord(LOwner.Seen.RevocationPosture), 'the posture');
    CheckEquals(1234, Integer(LOwner.Seen.DeadlineMs), 'the budget');
    LContext := VerdictContext(False, TQuicRevocationPosture.Hard);
    LResolver.Resolve(LContext, LAlert);
    CheckEquals(Ord(TPeerRole.Server), Ord(LOwner.Seen.PeerRole), 'verifying a server');
    CheckEquals(Ord(TRevocationPosture.Hard), Ord(LOwner.Seen.RevocationPosture), 'hard');
  finally
    LResolver := nil;
    LOwner.Free;
  end;
end;

procedure TTestQuicLibFacade.TestVerdictResolverKeepsAHardConfigurationHard;
var
  LLive: TLiveRevocationChecker;
  LResolver: IQuicPeerVerdictResolver;
  LContext: TQuicPeerVerdictContext;
  LAlert: Byte;
begin
  // the checker is built Soft and can obtain no status
  LLive := TSupportQuicTls.UnreachableLiveRevocation(TRevocationPosture.Soft);
  LResolver := TQuicLib.VerdictResolver(LLive.ResolveVerdict, LLive);
  LContext := VerdictContext(False, TQuicRevocationPosture.Soft);
  CheckTrue(LResolver.Resolve(LContext, LAlert), 'a soft configuration accepts');
  LContext := VerdictContext(False, TQuicRevocationPosture.Hard);
  CheckFalse(LResolver.Resolve(LContext, LAlert), 'a hard configuration stays hard');
  CheckEquals(113, Integer(LAlert), 'bad_certificate_status_response for a server');
  LContext := VerdictContext(True, TQuicRevocationPosture.Hard);
  CheckFalse(LResolver.Resolve(LContext, LAlert), 'and for a client chain');
  CheckEquals(46, Integer(LAlert), 'certificate_unknown for a client');
end;

procedure TTestQuicLibFacade.TestOwningVerdictResolverFreesItsOwnerWithTheLastReference;
var
  LFreed: ISupportQuicCounter;
  LOwner: TFacadeRecordingResolver;
  LFirst, LSecond: IQuicPeerVerdictResolver;
begin
  LFreed := TSupportQuicCounter.Create;
  LOwner := TFacadeRecordingResolver.Create(LFreed);
  LFirst := TQuicLib.VerdictResolver(LOwner.Resolve, LOwner);
  LSecond := LFirst;
  LFirst := nil;
  CheckEquals(0, LFreed.Value, 'a reference remains');
  LSecond := nil;
  CheckEquals(1, LFreed.Value, 'the last reference frees the owner');
end;

procedure TTestQuicLibFacade.TestNonOwningVerdictResolverLeavesTheObject;
var
  LFreed: ISupportQuicCounter;
  LOwner: TFacadeRecordingResolver;
  LResolver: IQuicPeerVerdictResolver;
begin
  LFreed := TSupportQuicCounter.Create;
  LOwner := TFacadeRecordingResolver.Create(LFreed);
  try
    LResolver := TQuicLib.VerdictResolver(LOwner.Resolve);
    LResolver := nil;
    CheckEquals(0, LFreed.Value, 'the object is the host''s');
  finally
    LOwner.Free;
  end;
end;

procedure TTestQuicLibFacade.TestVerdictResolverRefusesNilArguments;
var
  LOwner: TFacadeRecordingResolver;
  LMethod: TCertificateVerdictResolver;
  LRaised: Int32;
begin
  LRaised := 0;
  LMethod := nil;
  try
    TQuicLib.VerdictResolver(LMethod);
  except
    on EQuicArgumentException do
      Inc(LRaised);
  end;
  LOwner := TFacadeRecordingResolver.Create(nil);
  try
    try
      TQuicLib.VerdictResolver(LOwner.Resolve, nil);
    except
      on EQuicArgumentException do
        Inc(LRaised);
    end;
  finally
    LOwner.Free;
  end;
  CheckEquals(2, LRaised, 'both refused');
end;

function TTestQuicLibFacade.Credential: TTlsCredential;
begin
  Result.CertificateChain := TArray<TBytes>.Create(
    TSupportQuicTls.Field(TSupportQuicTls.EcP256Chain, 'leaf_cert'));
  Result.PrivateKey := TDefaultCryptoProvider.Shared.Signing.ImportSigningKey(
    TSupportQuicTls.Field(TSupportQuicTls.EcP256Chain, 'leaf_key'), nil);
end;

function TTestQuicLibFacade.Root: TBytes;
begin
  Result := TSupportQuicTls.Field(TSupportQuicTls.EcP256Chain, 'root_cert');
end;

function TTestQuicLibFacade.Pem(const ALabel: string; const ADer: TBytes): TBytes;
var
  LBase64, LText: string;
  LI: Int32;
begin
  LBase64 := TlpDataEncoding.TDataEncoding.Base64Encode(ADer);
  LText := '-----BEGIN ' + ALabel + '-----'#10;
  LI := 1;
  while LI <= System.Length(LBase64) do
  begin
    LText := LText + System.Copy(LBase64, LI, 64) + #10;
    Inc(LI, 64);
  end;
  Result := TEncoding.ASCII.GetBytes(LText + '-----END ' + ALabel + '-----'#10);
end;

procedure TTestQuicLibFacade.FacadeClient(const AOptions: TQuicLibOptions;
  out AEndpoint: IQuicEndpointConfig; out AConfig: IQuicClientConfig);
var
  LSetup: TQuicClientSetup;
begin
  LSetup := TSupportQuicNetConfigs.FacadeClient(AOptions);
  AEndpoint := LSetup.Endpoint;
  AConfig := LSetup.Client;
end;

procedure TTestQuicLibFacade.FacadeServer(const AOptions: TQuicLibOptions;
  out AEndpoint: IQuicEndpointConfig; out AConfig: IQuicServerConfig);
var
  LSetup: TQuicServerSetup;
begin
  LSetup := TSupportQuicNetConfigs.FacadeServer([TSupportQuicNetConfigs.Protocol], AOptions);
  AEndpoint := LSetup.Endpoint;
  AConfig := LSetup.Server;
end;

procedure TTestQuicLibFacade.SetUp;
begin
  inherited SetUp;
  // with 0-RTT, as the configurations built by hand ask for it
  FacadeClient(TSupportQuicNetConfigs.Options(True, nil, nil), FFacadeEndpoint,
    FFacadeClient);
  FacadeServer(TSupportQuicNetConfigs.Options(True, nil, nil), FFacadeServerEndpoint,
    FFacadeServer);
  BuildManualClient;
  BuildManualServer;
end;

procedure TTestQuicLibFacade.BuildManualClient;
var
  LPreset: ITlsConfigBuilder;
  LTlsBuilder: ITlsClientConfigBuilder;
  LVerification: IServerVerificationBuilder;
  LTlsConfig: ITlsClientConfig;
  LTls: IQuicTlsClientFactory;
  LQuicCrypto: IQuicCryptoProvider;
  LEndpointBuilder: IQuicEndpointConfigBuilder;
  LBuilder: IQuicClientConfigBuilder;
begin
  LPreset := TTlsPresets.Hardened(TDefaultCryptoProvider.Shared, TDefaultPkixProvider.Shared);
  LTlsBuilder := LPreset.Client;
  LVerification := TServerVerification.WebPki(
    TSupportQuicTls.Field(TSupportQuicTls.EcP256Chain, 'root_cert'));
  LTlsBuilder.WithAlpnProtocols(TSupportQuicTls.Alpn);
  LTlsBuilder.WithServerVerification(LVerification.Build);
  LTlsBuilder.WithSessionCache(TInMemorySessionCache.Create(256) as ISessionCache);
  LTlsBuilder.Tls13.WithEarlyData(True);
  LTlsConfig := LTlsBuilder.Build;
  LTls := TDefaultQuicTlsClientFactory.Create(LTlsConfig) as IQuicTlsClientFactory;
  LQuicCrypto := TDefaultQuicCryptoProvider.Create(LTlsConfig.Crypto) as IQuicCryptoProvider;
  LEndpointBuilder := TQuicEndpointConfigBuilder.Create(LQuicCrypto)
    as IQuicEndpointConfigBuilder;
  FManualEndpoint := LEndpointBuilder.Build;
  LBuilder := TQuicClientConfigBuilder.Create(LTls) as IQuicClientConfigBuilder;
  FManualClient := LBuilder.Build;
end;

procedure TTestQuicLibFacade.BuildManualServer;
var
  LPreset: ITlsConfigBuilder;
  LTlsBuilder: ITlsServerConfigBuilder;
  LTlsConfig: ITlsServerConfig;
  LTls: IQuicTlsServerFactory;
  LQuicCrypto: IQuicCryptoProvider;
  LBuilder: IQuicServerConfigBuilder;
begin
  LPreset := TTlsPresets.Hardened(TDefaultCryptoProvider.Shared, TDefaultPkixProvider.Shared);
  LTlsBuilder := LPreset.Server;
  LTlsBuilder.WithCredential(Credential);
  LTlsBuilder.WithAlpnProtocols(TSupportQuicTls.Alpn);
  LTlsBuilder.Tls13.WithEarlyData($FFFF);
  LTlsConfig := LTlsBuilder.Build;
  LTls := TDefaultQuicTlsServerFactory.Create(LTlsConfig) as IQuicTlsServerFactory;
  LQuicCrypto := TDefaultQuicCryptoProvider.Create(LTlsConfig.Crypto) as IQuicCryptoProvider;
  LBuilder := TQuicServerConfigBuilder.Create(LTls) as IQuicServerConfigBuilder;
  LBuilder.WithEarlyData(True);
  FManualServer := LBuilder.Build;
end;

function TTestQuicLibFacade.Handshake(const AClient: IQuicClientConfig;
  const AServer: IQuicServerConfig; const AContext: TBytes): TSupportQuicTlsPair;
var
  LClientSession: IQuicTlsClientSession;
  LServerSession: IQuicTlsServerSession;
begin
  LClientSession := AClient.Tls.CreateSession(AClient.Version, TSupportQuicTls.ServerName,
    DecodeHex('01024e20'));
  LServerSession := AServer.Tls.CreateSession(AContext);
  Result := TSupportQuicTlsPair.Create(LClientSession, LServerSession);
  try
    Result.Run;
    CheckTrue(Result.ClientSession.IsHandshakeComplete,
      'the client completed ' + Result.ClientSession.Failure.Reason);
    CheckTrue(Result.ServerSession.IsHandshakeComplete,
      'the server completed ' + Result.ServerSession.Failure.Reason);
    CheckEqualBytes('the protocol', TSupportQuicTls.Alpn[0],
      Result.ClientSession.NegotiatedApplicationProtocol);
  except
    Result.Free;
    raise;
  end;
end;

procedure TTestQuicLibFacade.CheckSameTransport(const AExpected, AActual: IQuicTransportConfig);
begin
  CheckEqualsUInt64(AExpected.ConnectionWindow, AActual.ConnectionWindow, 'connection window');
  CheckEqualsUInt64(AExpected.StreamWindow, AActual.StreamWindow, 'stream window');
  CheckEqualsUInt64(AExpected.MaxStreamsBidi, AActual.MaxStreamsBidi, 'bidi');
  CheckEqualsUInt64(AExpected.MaxStreamsUni, AActual.MaxStreamsUni, 'uni');
  CheckEqualsUInt64(AExpected.SendBufferLimit, AActual.SendBufferLimit, 'send buffer');
  CheckEqualsUInt64(AExpected.MaxIdleTimeoutMs, AActual.MaxIdleTimeoutMs, 'idle');
  CheckEqualsUInt64(AExpected.InitialRttMs, AActual.InitialRttMs, 'initial rtt');
  CheckEqualsUInt64(AExpected.AckDelayExponent, AActual.AckDelayExponent, 'exponent');
  CheckEqualsUInt64(AExpected.MaxAckDelayMs, AActual.MaxAckDelayMs, 'ack delay');
  CheckEqualsUInt64(AExpected.ActiveConnectionIdLimit, AActual.ActiveConnectionIdLimit,
    'connection IDs');
  CheckEquals(AExpected.CryptoBufferLimit, AActual.CryptoBufferLimit, 'crypto buffer');
  CheckEquals(AExpected.Pacing, AActual.Pacing, 'pacing');
  CheckEqualsUInt64(AExpected.MaxDatagramFrameSize, AActual.MaxDatagramFrameSize, 'datagrams');
  CheckTrue((AExpected.Congestion <> nil) and (AActual.Congestion <> nil),
    'a congestion controller');
end;

procedure TTestQuicLibFacade.TestFacadeAndManualConfigsHaveTheSameValues;
var
  LExpected, LActual: TArray<UInt32>;
  LI: Int32;
begin
  LExpected := FManualEndpoint.SupportedVersions;
  LActual := FFacadeEndpoint.SupportedVersions;
  CheckEquals(System.Length(LExpected), System.Length(LActual), 'versions');
  for LI := 0 to System.Length(LExpected) - 1 do
    CheckTrue(LExpected[LI] = LActual[LI], 'version');
  CheckEquals(System.Length(LExpected),
    System.Length(FFacadeServerEndpoint.SupportedVersions), 'server versions');
  CheckTrue(FFacadeClient.Version = FManualClient.Version, 'client version');
  CheckSameTransport(FManualClient.Transport, FFacadeClient.Transport);
  CheckSameTransport(FManualServer.Transport, FFacadeServer.Transport);
  CheckEquals(FManualServer.EarlyData, FFacadeServer.EarlyData, '0-RTT');
  CheckEquals(System.Length(FManualServer.ApplicationEarlyDataContext),
    System.Length(FFacadeServer.ApplicationEarlyDataContext), 'context');
end;

procedure TTestQuicLibFacade.TestFacadeClientAgreesWithTheManualServer;
var
  LPair: TSupportQuicTlsPair;
begin
  LPair := Handshake(FFacadeClient, FManualServer, nil);
  LPair.Free;
end;

procedure TTestQuicLibFacade.TestManualClientAgreesWithTheFacadeServer;
var
  LPair: TSupportQuicTlsPair;
begin
  LPair := Handshake(FManualClient, FFacadeServer, nil);
  LPair.Free;
end;

procedure TTestQuicLibFacade.CheckZeroRtt(const AClient: IQuicClientConfig;
  const AServer: IQuicServerConfig; const AName: string);
var
  LPair: TSupportQuicTlsPair;
  LContext: TBytes;
begin
  LContext := RepeatByte($42, 32);
  LPair := Handshake(AClient, AServer, LContext);
  try
    CheckFalse(LPair.ClientSession.IsEarlyDataOffered, AName + ': nothing to resume yet');
  finally
    LPair.Free;
  end;
  LPair := Handshake(AClient, AServer, LContext);
  try
    CheckTrue(LPair.ClientSession.IsResumed, AName + ': resumed');
    // a client refuses a ticket carrying any value but the QUIC one
    CheckTrue(LPair.ClientSession.IsEarlyDataOffered, AName + ': offered');
    CheckTrue(LPair.Client.Saw(TQuicTlsEventKind.EarlyDataAccepted), AName + ': accepted');
    CheckTrue(LPair.ClientSession.Failure.Kind = TQuicTlsFailureKind.None,
      AName + ': the new ticket carried the QUIC value too');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicLibFacade.TestZeroRttThroughTheFacade;
begin
  CheckZeroRtt(FFacadeClient, FFacadeServer, 'facade');
end;

procedure TTestQuicLibFacade.CheckNoZeroRtt(const AClient: IQuicClientConfig;
  const AServer: IQuicServerConfig; const AName: string);
var
  LPair: TSupportQuicTlsPair;
  LContext: TBytes;
begin
  LContext := RepeatByte($42, 32);
  LPair := Handshake(AClient, AServer, LContext);
  LPair.Free;
  LPair := Handshake(AClient, AServer, LContext);
  try
    CheckTrue(LPair.ClientSession.IsResumed, AName + ': resumed');
    CheckFalse(LPair.ClientSession.IsEarlyDataOffered, AName + ': not offered');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicLibFacade.TestTheFacadeTakesNoEarlyDataUnlessAsked;
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClient: IQuicClientConfig;
  LServer: IQuicServerConfig;
begin
  FacadeClient(TQuicLibOptions.Default, LClientEndpoint, LClient);
  FacadeServer(TQuicLibOptions.Default, LServerEndpoint, LServer);
  CheckFalse(LServer.EarlyData, 'the connection takes none');
  // each side's TLS configuration holds it back on its own
  CheckNoZeroRtt(LClient, FFacadeServer, 'the client');
  CheckNoZeroRtt(FFacadeClient, LServer, 'the server');
  CheckNoZeroRtt(LClient, LServer, 'both');
end;

procedure TTestQuicLibFacade.CheckBeforeTheHandshake(AEarlyData: Boolean);
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClient: IQuicClientConfig;
  LServer: IQuicServerConfig;
  LPair: TSupportQuicPair;
  LStreams: IQuicStreams;
  LId: UInt64;
begin
  if AEarlyData then
  begin
    LClientEndpoint := FFacadeEndpoint;
    LServerEndpoint := FFacadeServerEndpoint;
    LClient := FFacadeClient;
    LServer := FFacadeServer;
  end
  else
  begin
    FacadeClient(TQuicLibOptions.Default, LClientEndpoint, LClient);
    FacadeServer(TQuicLibOptions.Default, LServerEndpoint, LServer);
  end;
  LPair := TSupportQuicPair.Create(LClientEndpoint, LServerEndpoint, LClient, LServer, 1);
  try
    LPair.Connect;
    CheckTrue(LPair.Handshake(5000000), 'the first connection');
    LPair.RunFor(500000);
  finally
    LPair.Free;
  end;
  LPair := TSupportQuicPair.Create(LClientEndpoint, LServerEndpoint, LClient, LServer, 1);
  try
    LPair.Connect;
    LStreams := LPair.Client.Streams;
    CheckEquals(AEarlyData,
      LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'a stream at once');
    LStreams := nil;
    if AEarlyData then
      CheckEquals(Ord(TQuicEarlyDataState.Pending), Ord(LPair.Client.Info.EarlyData), 'pending')
    else
      CheckEquals(Ord(TQuicEarlyDataState.NotAttempted), Ord(LPair.Client.Info.EarlyData),
        'not attempted');
    CheckTrue(LPair.Handshake(5000000), 'completes');
    CheckTrue(LPair.Client.Info.Resumed, 'resumed');
    CheckEquals(AEarlyData, LPair.Client.Info.EarlyData = TQuicEarlyDataState.Accepted,
      'the client');
    CheckEquals(AEarlyData, LPair.Server.Info.EarlyData = TQuicEarlyDataState.Accepted,
      'the server');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicLibFacade.TestNothingGoesEarlyThroughTheFacadeByDefault;
begin
  CheckBeforeTheHandshake(False);
end;

procedure TTestQuicLibFacade.TestEarlyDataGoesThroughTheFacadeWhenAsked;
begin
  CheckBeforeTheHandshake(True);
end;

procedure TTestQuicLibFacade.TestTransportSettingsReachTheConnectionsAndKeepEarlyData;
var
  LBuilder: IQuicTransportConfigBuilder;
  LClientTransport, LServerTransport: IQuicTransportConfig;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClient: IQuicClientConfig;
  LServer: IQuicServerConfig;
  LPair: TSupportQuicPair;

  function OpenCount(const AStreams: IQuicStreams): Int32;
  var
    LId: UInt64;
  begin
    Result := 0;
    while (Result < 10) and AStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId) do
      Inc(Result);
  end;

begin
  LBuilder := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LBuilder.WithMaxStreamsUni(2);
  LClientTransport := LBuilder.Build;
  LBuilder := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LBuilder.WithMaxStreamsUni(3);
  LServerTransport := LBuilder.Build;
  FacadeClient(TSupportQuicNetConfigs.Options(True, LClientTransport, nil), LClientEndpoint,
    LClient);
  FacadeServer(TSupportQuicNetConfigs.Options(True, LServerTransport, nil), LServerEndpoint,
    LServer);
  CheckTrue(LServer.EarlyData, 'the 0-RTT choice stays');
  LPair := TSupportQuicPair.Create(LClientEndpoint, LServerEndpoint, LClient, LServer, 1);
  try
    LPair.Connect;
    CheckTrue(LPair.Handshake(5000000), 'the first connection');
    CheckEquals(3, OpenCount(LPair.Client.Streams), 'the server''s limit');
    CheckEquals(2, OpenCount(LPair.Server.Streams), 'the client''s limit');
    LPair.RunFor(500000);
  finally
    LPair.Free;
  end;
  LPair := TSupportQuicPair.Create(LClientEndpoint, LServerEndpoint, LClient, LServer, 1);
  try
    LPair.Connect;
    CheckEquals(3, OpenCount(LPair.Client.Streams), 'the remembered limit, in 0-RTT');
    CheckTrue(LPair.Handshake(5000000), 'completes');
    CheckTrue(LPair.Client.Info.Resumed, 'resumed');
    CheckEquals(Ord(TQuicEarlyDataState.Accepted), Ord(LPair.Client.Info.EarlyData),
      'the client');
    CheckEquals(Ord(TQuicEarlyDataState.Accepted), Ord(LPair.Server.Info.EarlyData),
      'the server');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicLibFacade.TestAServerRebuiltWithoutEarlyDataIssuesNoEarlyDataTickets;
var
  LBuilder: IQuicServerConfigBuilder;
  LServer: IQuicServerConfig;
  LPair: TSupportQuicPair;
begin
  // the TLS side of the facade server has 0-RTT on; the connection's choice is off
  LBuilder := TQuicServerConfigBuilder.Create(FFacadeServer.Tls)
    as IQuicServerConfigBuilder;
  LServer := LBuilder.Build;
  LPair := TSupportQuicPair.Create(FFacadeEndpoint, FFacadeServerEndpoint, FFacadeClient,
    LServer, 1);
  try
    LPair.Connect;
    CheckTrue(LPair.Handshake(5000000), 'the first connection');
    LPair.RunFor(500000);
  finally
    LPair.Free;
  end;
  LPair := TSupportQuicPair.Create(FFacadeEndpoint, FFacadeServerEndpoint, FFacadeClient,
    LServer, 1);
  try
    LPair.Connect;
    CheckEquals(Ord(TQuicEarlyDataState.NotAttempted), Ord(LPair.Client.Info.EarlyData),
      'not attempted');
    CheckTrue(LPair.Handshake(5000000), 'completes');
    CheckTrue(LPair.Client.Info.Resumed, 'resumed');
    CheckEquals(Ord(TQuicEarlyDataState.NotAttempted), Ord(LPair.Server.Info.EarlyData),
      'none at the server');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicLibFacade.TestZeroRttByHand;
begin
  CheckZeroRtt(FManualClient, FManualServer, 'by hand');
end;

function TTestQuicLibFacade.RefusedClient(const ATrust: TBytes;
  const AAlpn: TArray<string>): Boolean;
begin
  Result := False;
  try
    TQuicLib.NewClient(ATrust, AAlpn);
  except
    on E: EQuicArgumentException do
    begin
      FRefusal := E.Message;
      Result := True;
    end;
  end;
end;

function TTestQuicLibFacade.RefusedServer(const AChain, AKey: TBytes;
  const AAlpn: TArray<string>): Boolean;
begin
  Result := False;
  try
    TQuicLib.NewServer(AChain, AKey, AAlpn);
  except
    on E: EQuicArgumentException do
    begin
      FRefusal := E.Message;
      Result := True;
    end;
  end;
end;

procedure TTestQuicLibFacade.CheckRefusalNamesTheProtocols;
begin
  CheckTrue(Pos('application protocol', FRefusal) > 0, FRefusal);
end;

procedure TTestQuicLibFacade.TestClientWithoutProtocolsIsRefused;
begin
  CheckTrue(RefusedClient(Root, []), 'no application protocol');
end;

procedure TTestQuicLibFacade.TestServerWithoutProtocolsIsRefused;
begin
  CheckTrue(RefusedServer(TSupportQuicTls.Field(TSupportQuicTls.EcP256Chain, 'leaf_cert'),
    TSupportQuicTls.Field(TSupportQuicTls.EcP256Chain, 'leaf_key'), []),
    'no application protocol');
end;

procedure TTestQuicLibFacade.TestBadProtocolNamesAreRefused;
begin
  CheckTrue(RefusedClient(Root, ['']), 'an empty name');
  CheckTrue(RefusedClient(Root, ['h3', '']), 'an empty name after a good one');
  CheckTrue(RefusedClient(Root, [StringOfChar('a', 256)]), 'a name over 255');
  CheckTrue(RefusedClient(Root, ['h' + Char($E9)]), 'a name that is not ASCII');
  CheckFalse(RefusedClient(Root, [StringOfChar('a', 255)]), 'a name of 255');
  CheckTrue(RefusedServer(TSupportQuicTls.Field(TSupportQuicTls.EcP256Chain, 'leaf_cert'),
    TSupportQuicTls.Field(TSupportQuicTls.EcP256Chain, 'leaf_key'), ['']), 'on a server');
end;

procedure TTestQuicLibFacade.TestRepeatedAndOverlongProtocolListsAreRefused;
var
  LNames: TArray<string>;
  LI: Int32;
begin
  CheckTrue(RefusedClient(Root, ['h3', 'hq-interop', 'h3']), 'a name given twice');
  CheckRefusalNamesTheProtocols;
  CheckTrue(RefusedServer(TSupportQuicTls.Field(TSupportQuicTls.EcP256Chain, 'leaf_cert'),
    TSupportQuicTls.Field(TSupportQuicTls.EcP256Chain, 'leaf_key'), ['h3', 'h3']),
    'on a server');
  CheckRefusalNamesTheProtocols;
  CheckFalse(RefusedClient(Root, ['h3', 'H3']), 'names differ by case');
  // 64 names of 255 and their length bytes are 16384 bytes
  LNames := nil;
  SetLength(LNames, 64);
  for LI := 0 to High(LNames) do
    LNames[LI] := StringOfChar('a', 253) + IntToStr(10 + LI);
  CheckFalse(RefusedClient(Root, LNames), 'a list of 16384 bytes');
  SetLength(LNames, 65);
  LNames[64] := 'b';
  CheckTrue(RefusedClient(Root, LNames), 'a longer list');
end;

procedure TTestQuicLibFacade.TestSeveralProtocolsNegotiate;
var
  LClient: TQuicClientSetup;
  LServer: TQuicServerSetup;
  LPair: TSupportQuicTlsPair;
begin
  LClient := TQuicLib.NewClient(Root, ['h3', 'hq-interop']);
  LServer := TSupportQuicNetConfigs.FacadeServer(['hq-interop'], TQuicLibOptions.Default);
  LPair := TSupportQuicTlsPair.Create(
    LClient.Client.Tls.CreateSession(LClient.Client.Version, TSupportQuicTls.ServerName,
    DecodeHex('01024e20')), LServer.Server.Tls.CreateSession(nil));
  try
    LPair.Run;
    CheckTrue(LPair.ClientSession.IsHandshakeComplete, 'completes');
    CheckEqualBytes('the common one', TEncoding.ASCII.GetBytes('hq-interop'),
      LPair.ClientSession.NegotiatedApplicationProtocol);
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicLibFacade.TestPemTrustChainAndKeyAreTaken;
var
  LClient: TQuicClientSetup;
  LServer: TQuicServerSetup;
  LPair: TSupportQuicTlsPair;
begin
  LClient := TQuicLib.NewClient(Pem('CERTIFICATE', Root), [TSupportQuicNetConfigs.Protocol]);
  LServer := TQuicLib.NewServer(
    Pem('CERTIFICATE', TSupportQuicTls.Field(TSupportQuicTls.EcP256Chain, 'leaf_cert')),
    Pem('PRIVATE KEY', TSupportQuicTls.Field(TSupportQuicTls.EcP256Chain, 'leaf_key')),
    [TSupportQuicNetConfigs.Protocol]);
  LPair := Handshake(LClient.Client, LServer.Server, nil);
  LPair.Free;
end;

procedure TTestQuicLibFacade.TestUnreadableTrustAnchorsAreRefused;
begin
  CheckTrue(RefusedClient(nil, ['h3']), 'none');
  CheckTrue(RefusedClient(TEncoding.ASCII.GetBytes('hello'), ['h3']), 'text');
  CheckTrue(RefusedClient(TBytes.Create($30, $82, $FF, $FF, 1), ['h3']), 'broken DER');
end;

procedure TTestQuicLibFacade.TestAnUnusableChainOrKeyIsRefused;
var
  LLeaf, LKey, LHello: TBytes;
begin
  LLeaf := TSupportQuicTls.Field(TSupportQuicTls.EcP256Chain, 'leaf_cert');
  LKey := TSupportQuicTls.Field(TSupportQuicTls.EcP256Chain, 'leaf_key');
  LHello := TEncoding.ASCII.GetBytes('hello');
  CheckTrue(RefusedServer(nil, LKey, ['h3']), 'no chain');
  CheckTrue(RefusedServer(LHello, LKey, ['h3']), 'a chain that is none');
  CheckTrue(RefusedServer(LLeaf, nil, ['h3']), 'no key');
  CheckTrue(RefusedServer(LLeaf, LHello, ['h3']), 'a key that is none');
  CheckTrue(RefusedServer(LLeaf,
    TSupportQuicTls.Field(TSupportQuicTls.ClientAuthChain, 'leaf_key'), ['h3']),
    'the key of another certificate');
end;

procedure TTestQuicLibFacade.TestTheDefaultOptionsAreAllOff;
var
  LOptions: TQuicLibOptions;
  LClient: TQuicClientSetup;
begin
  LOptions := TQuicLibOptions.Default;
  CheckFalse(LOptions.EarlyData, 'no 0-RTT');
  CheckTrue(LOptions.Transport = nil, 'the default transport');
  CheckTrue(LOptions.Trace = nil, 'no trace');
  LClient := TSupportQuicNetConfigs.FacadeClient(LOptions);
  CheckTrue(LClient.Endpoint.Trace = nil, 'the endpoint traces nothing');
end;

procedure TTestQuicLibFacade.TestTheTraceOptionReachesTheEndpoint;
var
  LTraces: IQuicTraceSinkFactory;
  LRecorded: TSupportQuicTraces;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClient: IQuicClientConfig;
  LServer: IQuicServerConfig;
  LPair: TSupportQuicNetPair;
begin
  LTraces := TSupportQuicTraces.Create;
  LRecorded := LTraces as TSupportQuicTraces;
  FacadeClient(TSupportQuicNetConfigs.Options(False, nil, LTraces), LClientEndpoint,
    LClient);
  FacadeServer(TQuicLibOptions.Default, LServerEndpoint, LServer);
  LPair := TSupportQuicNetPair.CreateWith(LClientEndpoint, LClient, LServerEndpoint, LServer);
  try
    LPair.Client.Connect(LPair.ServerAddress, TSupportQuicNetConfigs.ServerName,
      TSupportQuicNetPair.TimeoutMs);
    LPair.Client.Close;
  finally
    LPair.Free;
  end;
  CheckEquals(1, LRecorded.Count, 'a sink for the connection');
  CheckTrue(LRecorded.Recorder(0).Count(TQuicTraceEventKind.ConnectionClosed) > 0, 'with events');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicLibFacade);
{$ELSE}
  RegisterTest(TTestQuicLibFacade.Suite);
{$ENDIF FPC}

end.
