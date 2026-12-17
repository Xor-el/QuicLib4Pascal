{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit DefaultQuicTlsTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

uses
  SysUtils,
  Classes,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  TlpTlsLibExceptions,
  TlpNegotiationTypes,
  TlpCryptoDomainTypes,
  TlpSignatureSchemeRegistry,
  TlpDefaultPkixProvider,
  TlpIKeySchedule,
  TlpITlsConfig,
  TlpITlsConfigBuilder,
  TlpTlsPresets,
  TlpTlsEngineFactory,
  TlpITlsEngine,
  TlpITls13HandshakeEngine,
  TlpTls13HandshakeOutput,
  TlpITlsHostExtension,
  TlpHostExtensions,
  TlpExtensionContext,
  TlpTlsCredential,
  TlpTrustPolicy,
  TlpICertificateVerifierSource,
  TlpCertificateVerifierSource,
  TlpISession,
  TlpInMemorySessionCache,
  TlpSessionTicketKeys,
  TlpAntiReplay,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicVersions,
  QlpQuicTransportErrorCodes,
  QlpQuicReader,
  QlpIQuicCryptoProvider,
  QlpPacketKeyDerivation,
  QlpCipherSuiteFacts,
  QlpQuicTlsTypes,
  QlpIQuicTls,
  QlpDefaultQuicTls,
  SupportQuicCrypto,
  SupportQuicTls,
  QuicLibTestBase;

type
  /// <summary>The default TLS backend: QuicLib client and server sessions completing TLS 1.3 by
  /// exchanging CRYPTO data per level in memory, and TlsLib engines as faulty peers.</summary>
  TTestDefaultQuicTls = class(TQuicLibTestCaseBase)
  strict private
  var
    // the transport parameter body the client sessions send
    FClientParameters: TBytes;
    function ClientFactory(const ABuilder: ITlsClientConfigBuilder): IQuicTlsClientFactory;
    function ServerFactory(const ABuilder: ITlsServerConfigBuilder): IQuicTlsServerFactory;
    function PlainClient: IQuicTlsClientFactory;
    function PlainServer: IQuicTlsServerFactory;
    function ResumingClient(const ACache: ISessionCache;
      AEarlyData: Boolean): IQuicTlsClientFactory;
    function EarlyDataServer: IQuicTlsServerFactory;
    function MutualClientBuilder: ITlsClientConfigBuilder;
    function MutualServerBuilder(APosture: TRevocationPosture): ITlsServerConfigBuilder;
    function Verification(const AFile: string; APosture: TRevocationPosture): IServerVerification;
    function NewPair(const AClient: IQuicTlsClientFactory; const AServer: IQuicTlsServerFactory;
      AVersion: UInt32; const AContext: TBytes): TSupportQuicTlsPair;
    procedure CheckCompleted(APair: TSupportQuicTlsPair; const AName: string);
    procedure CheckAgreeingSecrets(APair: TSupportQuicTlsPair; ALevel: TQuicEncryptionLevel);
    procedure CheckFailure(const ASession: IQuicTlsSession; AKind: TQuicTlsFailureKind;
      AAlert: Byte; const AName: string);
    /// <summary>Resumes into a cache with a first connection that issues a ticket.</summary>
    procedure Seed(const AClient: IQuicTlsClientFactory; const AServer: IQuicTlsServerFactory;
      const AContext: TBytes);
    function Verdict(const ASession: IQuicTlsSession): IQuicTlsPeerVerdict;
    procedure PumpAgainstEngine(ASide: TSupportQuicTlsSide; const AEngine: ITls13HandshakeEngine);
    function TransportExtension(const ABody: TBytes; AServer: Boolean): ITlsHostExtension;
    function TicketEarlyDataLimit(const ATicket: TBytes): UInt64;
    function RefusalOfEngine(const AConfig: ITlsClientConfig): string;
    function NewSessionTicket(const AEarlyDataLimit: string): TBytes;
    /// <summary>Delivers the ClientHello and returns what the server answers with.</summary>
    function ServerFlight(APair: TSupportQuicTlsPair): TArray<TSupportQuicTlsDelivery>;
  protected
    procedure SetUp; override;
  published
    procedure TestFullHandshakeAgreesOnEverySecretPerLevel;
    procedure TestFullHandshakeOutputOrder;
    procedure TestHandshakeInSmallReversedPieces;
    procedure TestSessionSecretsProtectAPacket;
    procedure TestTransportParametersAndProtocolGoBothWays;
    procedure TestReadLevelFollowsEveryStep;
    procedure TestHelloRetryRequestParksOnceBeforeTheRetry;
    procedure TestMutualAuthentication;
    procedure TestResumption;
    procedure TestResumptionWithMutualAuthenticationKeepsTheChains;

    procedure TestClientParksForAnAsyncVerdict;
    procedure TestClientParksForALiveRevocationVerdict;
    procedure TestServerParksForAnAsyncVerdict;
    procedure TestServerParksForALiveRevocationVerdict;
    procedure TestVerdictDeadlineIsKept;
    procedure TestVerdictDeadlineIsZeroWithoutAVerdict;
    procedure TestUnknownVerdictAlertBecomesBadCertificate;
    procedure TestAbortEndsAParkedSession;
    procedure TestEarlyDataWithReverifyAndADeferredVerdictIsRefusedAtBuild;

    procedure TestZeroRttIsAccepted;
    procedure TestZeroRttIsRejectedForAnotherContext;
    procedure TestEmptyContextTurnsZeroRttOff;
    procedure TestTicketsCarryTheQuicEarlyDataLimit;
    procedure TestOversizedContextIsRefused;

    procedure TestTicketWithAnotherEarlyDataValueFailsWithACache;
    procedure TestTicketWithAnotherEarlyDataValueFailsWithoutACache;
    procedure TestNoCommonProtocolFailsAtTheContinue;
    procedure TestNoUsableCredentialFailsAtTheContinue;
    procedure TestNoUsableSignatureSchemeFailsAtTheContinue;
    procedure TestServerWithoutProtocolsNegotiatesNone;
    procedure TestClientHelloWithoutTransportParametersFails;
    procedure TestServerWithoutTransportParametersFails;
    procedure TestSessionIdIsAProtocolViolation;
    procedure TestDataAfterTheServerHelloIsAProtocolViolation;
    procedure TestDataAfterTheClientFinishedIsAProtocolViolation;
    procedure TestCryptoDataOfAnEarlierLevelIsAProtocolViolation;
    procedure TestOutOfOrderDataLeftAtALevelChangeIsAProtocolViolation;
    procedure TestPostHandshakeCertificateRequestIsAProtocolViolation;
    procedure TestKeyUpdateIsACryptoError;

    procedure TestTls12ClientConfigIsRefused;
    procedure TestTls12ServerConfigIsRefused;
    procedure TestNilConfigsAreRefused;
    procedure TestClientWithoutACacheNeverResumes;

    procedure TestServerParksAtTheClientHelloWithNoOutput;
    procedure TestVersionOneNeverOffersAVersionTwoTicket;
    procedure TestTicketAfterSetNegotiatedVersionBelongsToThatVersion;
    procedure TestServerDeclinesATicketOfAnotherVersion;
    procedure TestExplicitTicketKeysWithoutAntiReplayAreRefusedAtBuild;

    procedure TestOversizedParametersAtTheContinueLeaveTheServerParked;
    procedure TestUnusableServerNameIsRefused;
    procedure TestTheServerSessionNamesTheServerTheClientOffered;
    procedure TestAnEventStillQueuedIsNotQueuedAgain;
  end;

implementation

const
  // CRYPTO_ERROR alerts
  AlertUnexpectedMessage = 10;
  AlertHandshakeFailure = 40;
  AlertBadCertificate = 42;
  AlertCertificateRevoked = 44;
  AlertMissingExtension = 109;
  AlertUnrecognizedName = 112;
  AlertNoApplicationProtocol = 120;
  TransportParametersType = UInt16($39);

{ TTestDefaultQuicTls }

procedure TTestDefaultQuicTls.SetUp;
begin
  inherited SetUp;
  // max_idle_timeout 10000
  FClientParameters := DecodeHex('01024e20');
end;

function TTestDefaultQuicTls.ClientFactory(
  const ABuilder: ITlsClientConfigBuilder): IQuicTlsClientFactory;
begin
  Result := TDefaultQuicTlsClientFactory.Create(ABuilder.Build) as IQuicTlsClientFactory;
end;

function TTestDefaultQuicTls.ServerFactory(
  const ABuilder: ITlsServerConfigBuilder): IQuicTlsServerFactory;
begin
  Result := TDefaultQuicTlsServerFactory.Create(ABuilder.Build) as IQuicTlsServerFactory;
end;

function TTestDefaultQuicTls.PlainClient: IQuicTlsClientFactory;
begin
  Result := ClientFactory(TSupportQuicTls.ClientBuilder(TSupportQuicTls.EcP256Chain));
end;

function TTestDefaultQuicTls.PlainServer: IQuicTlsServerFactory;
begin
  Result := ServerFactory(TSupportQuicTls.ServerBuilder(TSupportQuicTls.EcP256Chain));
end;

function TTestDefaultQuicTls.ResumingClient(const ACache: ISessionCache;
  AEarlyData: Boolean): IQuicTlsClientFactory;
var
  LBuilder: ITlsClientConfigBuilder;
begin
  LBuilder := TSupportQuicTls.ClientBuilder(TSupportQuicTls.EcP256Chain);
  LBuilder.WithSessionCache(ACache);
  LBuilder.Tls13.WithEarlyData(AEarlyData);
  Result := ClientFactory(LBuilder);
end;

function TTestDefaultQuicTls.EarlyDataServer: IQuicTlsServerFactory;
var
  LBuilder: ITlsServerConfigBuilder;
begin
  LBuilder := TSupportQuicTls.ServerBuilder(TSupportQuicTls.EcP256Chain);
  LBuilder.Tls13.WithEarlyData($FFFF);
  Result := ServerFactory(LBuilder);
end;

function TTestDefaultQuicTls.MutualClientBuilder: ITlsClientConfigBuilder;
begin
  Result := TSupportQuicTls.ClientBuilder(TSupportQuicTls.EcP256Chain);
  Result.WithCredential(TSupportQuicTls.Credential(TSupportQuicTls.ClientAuthChain));
end;

function TTestDefaultQuicTls.MutualServerBuilder(
  APosture: TRevocationPosture): ITlsServerConfigBuilder;
var
  LVerification: IClientVerificationBuilder;
begin
  Result := TSupportQuicTls.ServerBuilder(TSupportQuicTls.EcP256Chain);
  LVerification := TClientVerification.WebPki(
    TSupportQuicTls.Field(TSupportQuicTls.ClientAuthChain, 'root_cert'));
  LVerification.WithRevocation(APosture);
  Result.WithClientVerification(LVerification.Build);
  Result.WithPeerAuth(TClientAuthMode.Required);
end;

function TTestDefaultQuicTls.Verification(const AFile: string;
  APosture: TRevocationPosture): IServerVerification;
var
  LVerification: IServerVerificationBuilder;
begin
  LVerification := TServerVerification.WebPki(TSupportQuicTls.Field(AFile, 'root_cert'));
  LVerification.WithRevocation(APosture);
  Result := LVerification.Build;
end;

function TTestDefaultQuicTls.NewPair(const AClient: IQuicTlsClientFactory;
  const AServer: IQuicTlsServerFactory; AVersion: UInt32;
  const AContext: TBytes): TSupportQuicTlsPair;
var
  LClient: IQuicTlsClientSession;
  LServer: IQuicTlsServerSession;
begin
  LClient := AClient.CreateSession(AVersion, TSupportQuicTls.ServerName, FClientParameters);
  LServer := AServer.CreateSession(AContext);
  Result := TSupportQuicTlsPair.Create(LClient, LServer);
  Result.ServerVersion := AVersion;
end;

procedure TTestDefaultQuicTls.CheckCompleted(APair: TSupportQuicTlsPair; const AName: string);
begin
  CheckTrue(APair.ClientSession.Failure.Kind = TQuicTlsFailureKind.None,
    AName + ': the client did not fail ' + APair.ClientSession.Failure.Reason);
  CheckTrue(APair.ServerSession.Failure.Kind = TQuicTlsFailureKind.None,
    AName + ': the server did not fail ' + APair.ServerSession.Failure.Reason);
  CheckTrue(APair.ClientSession.IsHandshakeComplete, AName + ': the client completed');
  CheckTrue(APair.ServerSession.IsHandshakeComplete, AName + ': the server completed');
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, APair.Client.Violation,
    AName + ': client CRYPTO streams');
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, APair.Server.Violation,
    AName + ': server CRYPTO streams');
end;

procedure TTestDefaultQuicTls.CheckAgreeingSecrets(APair: TSupportQuicTlsPair;
  ALevel: TQuicEncryptionLevel);
begin
  CheckEqualBytes('client write is the server read',
    APair.Client.SecretBytes(TQuicTlsOutputKind.WriteSecret, ALevel),
    APair.Server.SecretBytes(TQuicTlsOutputKind.ReadSecret, ALevel));
  CheckEqualBytes('server write is the client read',
    APair.Server.SecretBytes(TQuicTlsOutputKind.WriteSecret, ALevel),
    APair.Client.SecretBytes(TQuicTlsOutputKind.ReadSecret, ALevel));
end;

procedure TTestDefaultQuicTls.CheckFailure(const ASession: IQuicTlsSession;
  AKind: TQuicTlsFailureKind; AAlert: Byte; const AName: string);
var
  LFailure: TQuicTlsFailure;
begin
  LFailure := ASession.Failure;
  CheckEquals(Ord(AKind), Ord(LFailure.Kind), AName + ': kind ' + LFailure.Reason);
  CheckEquals(Integer(AAlert), Integer(LFailure.Alert), AName + ': alert');
end;

procedure TTestDefaultQuicTls.Seed(const AClient: IQuicTlsClientFactory;
  const AServer: IQuicTlsServerFactory; const AContext: TBytes);
var
  LPair: TSupportQuicTlsPair;
begin
  LPair := NewPair(AClient, AServer, TQuicVersions.V1, AContext);
  try
    LPair.Run;
    CheckCompleted(LPair, 'seeding');
    CheckTrue(LPair.Client.Saw(TQuicTlsEventKind.SessionTicketReceived), 'a ticket arrived');
  finally
    LPair.Free;
  end;
end;

function TTestDefaultQuicTls.Verdict(const ASession: IQuicTlsSession): IQuicTlsPeerVerdict;
begin
  CheckTrue(Supports(ASession, IQuicTlsPeerVerdict, Result), 'the session parks');
end;

procedure TTestDefaultQuicTls.PumpAgainstEngine(ASide: TSupportQuicTlsSide;
  const AEngine: ITls13HandshakeEngine);
var
  LDeliveries: TArray<TSupportQuicTlsDelivery>;
  LBack: TSupportQuicTlsDelivery;
  LOutput: TTls13HandshakeOutput;
  LOffsets: array[TQuicEncryptionLevel] of UInt64;
  LRound, LI: Int32;
  LMoved: Boolean;
begin
  FillChar(LOffsets, SizeOf(LOffsets), 0);
  for LRound := 1 to 16 do
  begin
    LDeliveries := ASide.TakeOutbox;
    for LI := 0 to System.Length(LDeliveries) - 1 do
      AEngine.ProvideHandshakeData(TTlsEpoch(Ord(LDeliveries[LI].Level)), LDeliveries[LI].Data,
        0, System.Length(LDeliveries[LI].Data));
    LMoved := System.Length(LDeliveries) > 0;
    while AEngine.NextOutput(LOutput) do
      if LOutput.Kind = TTls13HandshakeOutputKind.HandshakeData then
      begin
        LBack.Level := TQuicEncryptionLevel(Ord(LOutput.Level));
        LBack.Offset := LOffsets[LBack.Level];
        LBack.Data := LOutput.Data;
        Inc(LOffsets[LBack.Level], UInt64(System.Length(LBack.Data)));
        ASide.Receive(LBack);
        ASide.Drain;
        LMoved := True;
      end;
    if not LMoved then
      Break;
  end;
end;

function TTestDefaultQuicTls.TransportExtension(const ABody: TBytes;
  AServer: Boolean): ITlsHostExtension;
begin
  if AServer then
    Result := TTlsHostExtensions.Make(TransportParametersType,
      [TTlsExtensionContextKind.EncryptedExtensions], ABody,
      [TTlsExtensionContextKind.ClientHello])
  else
    Result := TTlsHostExtensions.Make(TransportParametersType,
      [TTlsExtensionContextKind.ClientHello], ABody,
      [TTlsExtensionContextKind.EncryptedExtensions]);
end;

function TTestDefaultQuicTls.TicketEarlyDataLimit(const ATicket: TBytes): UInt64;
var
  LReader: TQuicReader;
  LType: Byte;
  LNonceLength: Byte;
  LExtensionType, LExtensionLength, LIdentityLength, LExtensionsLength: UInt16;
  LSkip, LLimit: UInt32;
  LOffset, LCount: Int32;
begin
  // NewSessionTicket (RFC 8446 4.6.1): the early_data extension is type 42
  Result := 0;
  LReader := TQuicReader.Create(ATicket);
  CheckTrue(LReader.TryReadUInt8(LType) and (LType = 4), 'a NewSessionTicket');
  CheckTrue(LReader.TryReadUInt24(LSkip) and LReader.TryReadUInt32(LSkip) and
    LReader.TryReadUInt32(LSkip) and LReader.TryReadUInt8(LNonceLength) and
    LReader.TryReadSpan(LNonceLength, LOffset, LCount) and
    LReader.TryReadUInt16(LIdentityLength) and
    LReader.TryReadSpan(LIdentityLength, LOffset, LCount) and
    LReader.TryReadUInt16(LExtensionsLength), 'the fixed fields');
  while LReader.TryReadUInt16(LExtensionType) do
  begin
    CheckTrue(LReader.TryReadUInt16(LExtensionLength), 'an extension length');
    if LExtensionType = 42 then
    begin
      CheckTrue(LReader.TryReadUInt32(LLimit), 'the limit');
      Exit(LLimit);
    end;
    CheckTrue(LReader.TryReadSpan(LExtensionLength, LOffset, LCount), 'an extension');
  end;
  Fail('the ticket carries no early_data extension');
end;

function TTestDefaultQuicTls.RefusalOfEngine(const AConfig: ITlsClientConfig): string;
begin
  Result := '';
  try
    TTlsEngineFactory.CreateTls13HandshakeClientEngine(AConfig, TSupportQuicTls.ServerName, nil,
      0);
  except
    on E: EArgumentTlsLibException do
      Result := E.Message;
  end;
end;

function TTestDefaultQuicTls.ServerFlight(
  APair: TSupportQuicTlsPair): TArray<TSupportQuicTlsDelivery>;
var
  LHello: TArray<TSupportQuicTlsDelivery>;
begin
  APair.Start;
  LHello := APair.Client.TakeOutbox;
  CheckEquals(1, System.Length(LHello), 'one ClientHello');
  APair.Deliver(APair.Server, LHello[0]);
  Result := APair.Server.TakeOutbox;
  CheckTrue(System.Length(Result) > 1, 'a server flight');
end;

procedure TTestDefaultQuicTls.TestFullHandshakeAgreesOnEverySecretPerLevel;
var
  LPair: TSupportQuicTlsPair;
  LOutput: TQuicTlsOutput;
  LFacts: TCipherSuiteFacts;
begin
  LPair := NewPair(PlainClient, PlainServer, TQuicVersions.V1, nil);
  try
    LPair.Run;
    CheckCompleted(LPair, 'full');
    CheckAgreeingSecrets(LPair, TQuicEncryptionLevel.Handshake);
    CheckAgreeingSecrets(LPair, TQuicEncryptionLevel.Application);
    LOutput := LPair.Client.Output(TQuicTlsOutputKind.WriteSecret,
      TQuicEncryptionLevel.Application);
    CheckTrue(TCipherSuiteSupport.TryGet(LOutput.CipherSuite, LFacts), 'a supported suite');
    CheckFalse(LPair.ClientSession.IsResumed, 'not resumed');
    CheckEquals(2, System.Length(LPair.ClientSession.PeerCertificates) +
      System.Length(LPair.ServerSession.PeerCertificates) + 1, 'one chain, the server''s');
    CheckEqualBytes('the server leaf', TSupportQuicTls.Field(TSupportQuicTls.EcP256Chain,
      'leaf_cert'), LPair.ClientSession.PeerCertificates[0]);
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestFullHandshakeOutputOrder;
var
  LPair: TSupportQuicTlsPair;
begin
  LPair := NewPair(PlainClient, PlainServer, TQuicVersions.V1, nil);
  try
    LPair.Run;
    CheckEquals('D0 R2 W2 D2 W3 R3 C', LPair.Client.Describe, 'the client''s order');
    CheckEquals('D0 W2 R2 D2 W3 R3 C', LPair.Server.Describe, 'the server''s order');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestHandshakeInSmallReversedPieces;
var
  LPair: TSupportQuicTlsPair;
begin
  LPair := NewPair(PlainClient, PlainServer, TQuicVersions.V1, nil);
  try
    LPair.ChunkSize := 37;
    LPair.Reversed := True;
    LPair.Run;
    CheckCompleted(LPair, 'pieces');
    CheckAgreeingSecrets(LPair, TQuicEncryptionLevel.Application);
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestSessionSecretsProtectAPacket;
var
  LPair: TSupportQuicTlsPair;
  LOutput, LPeer: TQuicTlsOutput;
  LProvider: IQuicCryptoProvider;
  LSealKey, LOpenKey: IQuicPacketKey;
  LSealHeader, LOpenHeader: IQuicHeaderKey;
  LPacket, LPlain: TBytes;
  LLength: Int32;
begin
  LPair := NewPair(PlainClient, PlainServer, TQuicVersions.V1, nil);
  try
    LPair.Run;
    LOutput := LPair.Client.Output(TQuicTlsOutputKind.WriteSecret,
      TQuicEncryptionLevel.Application);
    LPeer := LPair.Server.Output(TQuicTlsOutputKind.ReadSecret,
      TQuicEncryptionLevel.Application);
    LProvider := TSupportQuicCrypto.Provider;
    CheckTrue(TPacketKeyDerivation.FromTrafficSecret(LProvider, TQuicVersions.V1,
      LOutput.CipherSuite, LOutput.Secret, LSealKey, LSealHeader), 'write keys');
    CheckTrue(TPacketKeyDerivation.FromTrafficSecret(LProvider, TQuicVersions.V1,
      LPeer.CipherSuite, LPeer.Secret, LOpenKey, LOpenHeader), 'read keys');
    LPacket := ConcatBytes(DecodeHex('40010203'), RepeatByte($5A, 20));
    LPlain := Copy(LPacket);
    SetLength(LPacket, System.Length(LPacket) + LSealKey.TagSize);
    LSealKey.Seal(7, LPacket, 0, 4, 20);
    CheckTrue(LOpenKey.TryOpen(7, LPacket, 0, 4, 20 + LSealKey.TagSize, LLength), 'opens');
    CheckEqualBytes('the payload', LPlain, Copy(LPacket, 0, 4 + LLength));
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestTransportParametersAndProtocolGoBothWays;
var
  LPair: TSupportQuicTlsPair;
  LBody: TBytes;
begin
  LPair := NewPair(PlainClient, PlainServer, TQuicVersions.V1, nil);
  try
    LPair.Run;
    CheckTrue(LPair.ServerSession.TryGetPeerTransportParameters(LBody), 'at the server');
    CheckEqualBytes('the client''s', FClientParameters, LBody);
    CheckTrue(LPair.ClientSession.TryGetPeerTransportParameters(LBody), 'at the client');
    CheckEqualBytes('the server''s, given at the pause', LPair.ServerParameters, LBody);
    CheckEqualBytes('client protocol', TSupportQuicTls.Alpn[0],
      LPair.ClientSession.NegotiatedApplicationProtocol);
    CheckEqualBytes('server protocol', TSupportQuicTls.Alpn[0],
      LPair.ServerSession.NegotiatedApplicationProtocol);
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestReadLevelFollowsEveryStep;
var
  LPair: TSupportQuicTlsPair;
  LFlight: TArray<TSupportQuicTlsDelivery>;
  LFinished: TArray<TSupportQuicTlsDelivery>;
begin
  LPair := NewPair(PlainClient, PlainServer, TQuicVersions.V1, nil);
  try
    LPair.ContinuePause := False;
    LPair.Start;
    CheckTrue(LPair.ClientSession.ReadLevel = TQuicEncryptionLevel.Initial, 'client start');
    CheckTrue(LPair.ServerSession.ReadLevel = TQuicEncryptionLevel.Initial, 'server start');
    LFlight := LPair.Client.TakeOutbox;
    LPair.Deliver(LPair.Server, LFlight[0]);
    CheckTrue(LPair.ServerSession.ReadLevel = TQuicEncryptionLevel.Initial, 'server parked');
    LPair.ServerSession.ContinueAfterClientHello(TQuicVersions.V1, LPair.ServerParameters);
    // moved before the secret is taken
    CheckTrue(LPair.ServerSession.ReadLevel = TQuicEncryptionLevel.Handshake,
      'server continued');
    LPair.Server.Drain;
    LFlight := LPair.Server.TakeOutbox;
    LPair.ClientSession.ProvideData(TQuicEncryptionLevel.Initial, LFlight[0].Data, 0,
      System.Length(LFlight[0].Data));
    CheckTrue(LPair.ClientSession.ReadLevel = TQuicEncryptionLevel.Handshake,
      'client after the ServerHello, before its secrets are taken');
    LPair.Client.Drain;
    LPair.Deliver(LPair.Client, LFlight[1]);
    CheckTrue(LPair.ClientSession.ReadLevel = TQuicEncryptionLevel.Application,
      'client after the server Finished');
    CheckTrue(LPair.ServerSession.ReadLevel = TQuicEncryptionLevel.Handshake,
      'server before the client Finished');
    LFinished := LPair.Client.TakeOutbox;
    LPair.Deliver(LPair.Server, LFinished[0]);
    CheckTrue(LPair.ServerSession.ReadLevel = TQuicEncryptionLevel.Application,
      'server after the client Finished');
    CheckTrue(LPair.Client.ReadLevelsFollowed and LPair.Server.ReadLevelsFollowed,
      'the level was never behind a read secret');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestHelloRetryRequestParksOnceBeforeTheRetry;
var
  LClientBuilder: ITlsClientConfigBuilder;
  LServerBuilder: ITlsServerConfigBuilder;
  LPair: TSupportQuicTlsPair;
begin
  LClientBuilder := TSupportQuicTls.ClientBuilder(TSupportQuicTls.EcP256Chain);
  LClientBuilder.WithPreferredGroups(TArray<UInt16>.Create(TNamedGroupCatalog.X25519,
    TNamedGroupCatalog.Secp256r1));
  LServerBuilder := TSupportQuicTls.ServerBuilder(TSupportQuicTls.EcP256Chain);
  LServerBuilder.WithPreferredGroups(TArray<UInt16>.Create(TNamedGroupCatalog.Secp256r1));
  LPair := NewPair(ClientFactory(LClientBuilder), ServerFactory(LServerBuilder),
    TQuicVersions.V1, nil);
  try
    LPair.ContinuePause := False;
    LPair.Start;
    LPair.Exchange;
    CheckTrue(LPair.ServerSession.AwaitingClientHello, 'parked on the first ClientHello');
    CheckEquals('', LPair.Server.Describe, 'before the retry');
    LPair.ServerSession.ContinueAfterClientHello(TQuicVersions.V1, LPair.ServerParameters);
    LPair.Server.Drain;
    CheckEquals('D0', LPair.Server.Describe, 'the retry');
    LPair.Exchange;
    LPair.Exchange;
    CheckFalse(LPair.ServerSession.AwaitingClientHello, 'no second pause');
    LPair.Settle;
    CheckCompleted(LPair, 'retry');
    CheckEquals('D0 D0 R2 W2 D2 W3 R3 C', LPair.Client.Describe, 'two hellos');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestMutualAuthentication;
var
  LPair: TSupportQuicTlsPair;
begin
  LPair := NewPair(ClientFactory(MutualClientBuilder),
    ServerFactory(MutualServerBuilder(TRevocationPosture.Soft)), TQuicVersions.V1, nil);
  try
    LPair.Run;
    CheckCompleted(LPair, 'mutual');
    CheckEquals(1, System.Length(LPair.ServerSession.PeerCertificates), 'a client chain');
    CheckEqualBytes('the client leaf', TSupportQuicTls.Field(TSupportQuicTls.ClientAuthChain,
      'leaf_cert'), LPair.ServerSession.PeerCertificates[0]);
    CheckEqualBytes('the server leaf', TSupportQuicTls.Field(TSupportQuicTls.EcP256Chain,
      'leaf_cert'), LPair.ClientSession.PeerCertificates[0]);
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestResumption;
var
  LClient: IQuicTlsClientFactory;
  LServer: IQuicTlsServerFactory;
  LPair: TSupportQuicTlsPair;
begin
  LClient := ResumingClient(TInMemorySessionCache.Create as ISessionCache, False);
  LServer := PlainServer;
  Seed(LClient, LServer, nil);
  LPair := NewPair(LClient, LServer, TQuicVersions.V1, nil);
  try
    LPair.Run;
    CheckCompleted(LPair, 'resumed');
    CheckTrue(LPair.ClientSession.IsResumed, 'the client resumed');
    CheckTrue(LPair.ServerSession.IsResumed, 'the server resumed');
    CheckEqualBytes('the chain stored with the session',
      TSupportQuicTls.Field(TSupportQuicTls.EcP256Chain, 'leaf_cert'),
      LPair.ClientSession.PeerCertificates[0]);
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestResumptionWithMutualAuthenticationKeepsTheChains;
var
  LClientBuilder: ITlsClientConfigBuilder;
  LClient: IQuicTlsClientFactory;
  LServer: IQuicTlsServerFactory;
  LPair: TSupportQuicTlsPair;
begin
  LClientBuilder := MutualClientBuilder;
  LClientBuilder.WithSessionCache(TInMemorySessionCache.Create as ISessionCache);
  LClient := ClientFactory(LClientBuilder);
  LServer := ServerFactory(MutualServerBuilder(TRevocationPosture.Soft));
  Seed(LClient, LServer, nil);
  LPair := NewPair(LClient, LServer, TQuicVersions.V1, nil);
  try
    LPair.Run;
    CheckCompleted(LPair, 'resumed mutual');
    CheckTrue(LPair.ServerSession.IsResumed, 'resumed');
    CheckEqualBytes('the client chain from the ticket',
      TSupportQuicTls.Field(TSupportQuicTls.ClientAuthChain, 'leaf_cert'),
      LPair.ServerSession.PeerCertificates[0]);
    CheckEqualBytes('the server chain', TSupportQuicTls.Field(TSupportQuicTls.EcP256Chain,
      'leaf_cert'), LPair.ClientSession.PeerCertificates[0]);
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestClientParksForAnAsyncVerdict;
var
  LBuilder: ITlsClientConfigBuilder;
  LPair: TSupportQuicTlsPair;
  LVerdict: IQuicTlsPeerVerdict;
  LPath: TArray<TBytes>;
begin
  LBuilder := TSupportQuicTls.ClientBuilder(TSupportQuicTls.OcspStapling);
  LBuilder.WithServerVerification(Verification(TSupportQuicTls.OcspStapling,
    TRevocationPosture.Off));
  LBuilder.WithAsyncCertificateVerdict(5000);
  LPair := NewPair(ClientFactory(LBuilder),
    ServerFactory(TSupportQuicTls.ServerBuilder(TSupportQuicTls.OcspStapling)),
    TQuicVersions.V1, nil);
  try
    LPair.Run;
    LVerdict := Verdict(LPair.ClientSession);
    CheckTrue(LVerdict.Awaiting, 'parked');
    CheckTrue(LPair.Client.Saw(TQuicTlsEventKind.PeerCertificateReceived), 'and said so');
    CheckFalse(LPair.ClientSession.IsHandshakeComplete, 'nothing completed');
    CheckEquals('D0 R2 W2', LPair.Client.Describe, 'no Finished while parked');
    LPath := LVerdict.ValidatedPath;
    CheckTrue(System.Length(LPath) >= 2, 'a path');
    CheckEqualBytes('leaf first', TSupportQuicTls.Field(TSupportQuicTls.OcspStapling,
      'leaf_cert'), LPath[0]);
    CheckEqualBytes('then its issuer', TSupportQuicTls.Field(TSupportQuicTls.OcspStapling,
      'issuer_cert'), LPath[1]);
    CheckEquals(Ord(TQuicRevocationPosture.Off), Ord(LVerdict.RevocationPosture),
      'the configured posture');
    CheckEquals(5000, LVerdict.DeadlineMs, 'the configured deadline');
    CheckEquals(TSupportQuicTls.ServerName, LVerdict.HostName, 'the connect name');
    CheckEquals(2, System.Length(LPair.ClientSession.PeerCertificates), 'the chain answers');
    CheckEqualBytes('the staple answers', TSupportQuicTls.Field(TSupportQuicTls.OcspStapling,
      'ocsp_good'), LPair.ClientSession.PeerOcspStaple);
    LVerdict.Accept;
    CheckFalse(LVerdict.Awaiting, 'resolved');
    LPair.Client.Drain;
    LPair.Settle;
    CheckCompleted(LPair, 'accepted');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestClientParksForALiveRevocationVerdict;
var
  LBuilder: ITlsClientConfigBuilder;
  LPair: TSupportQuicTlsPair;
  LVerdict: IQuicTlsPeerVerdict;
begin
  LBuilder := TSupportQuicTls.ClientBuilder(TSupportQuicTls.EcP256Chain);
  LBuilder.WithServerVerification(Verification(TSupportQuicTls.EcP256Chain,
    TRevocationPosture.Hard));
  LBuilder.WithLiveRevocationVerdict(7000);
  LPair := NewPair(ClientFactory(LBuilder), PlainServer, TQuicVersions.V1, nil);
  try
    LPair.Run;
    LVerdict := Verdict(LPair.ClientSession);
    CheckTrue(LVerdict.Awaiting, 'parked with no staple under Hard');
    CheckEquals(Ord(TQuicRevocationPosture.Hard), Ord(LVerdict.RevocationPosture),
      'the configured posture');
    CheckEquals(7000, LVerdict.DeadlineMs, 'the configured deadline');
    CheckEquals(TSupportQuicTls.ServerName, LVerdict.HostName, 'the connect name');
    CheckEqualBytes('the issuer at index 1', TSupportQuicTls.Field(TSupportQuicTls.EcP256Chain,
      'root_cert'), LVerdict.ValidatedPath[1]);
    LVerdict.Reject(AlertCertificateRevoked);
    CheckFalse(LVerdict.Awaiting, 'resolved');
    CheckFailure(LPair.ClientSession, TQuicTlsFailureKind.Alert, AlertCertificateRevoked,
      'rejected');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestServerParksForAnAsyncVerdict;
var
  LBuilder: ITlsServerConfigBuilder;
  LPair: TSupportQuicTlsPair;
  LVerdict: IQuicTlsPeerVerdict;
begin
  LBuilder := MutualServerBuilder(TRevocationPosture.Off);
  LBuilder.WithAsyncCertificateVerdict(3000);
  LPair := NewPair(ClientFactory(MutualClientBuilder), ServerFactory(LBuilder),
    TQuicVersions.V1, nil);
  try
    LPair.Run;
    LVerdict := Verdict(LPair.ServerSession);
    CheckTrue(LVerdict.Awaiting, 'parked on the client chain');
    CheckTrue(LPair.Server.Saw(TQuicTlsEventKind.PeerCertificateReceived), 'and said so');
    CheckFalse(LPair.ServerSession.IsHandshakeComplete, 'nothing completed');
    CheckFalse(LPair.Server.HasOutput(TQuicTlsOutputKind.ReadSecret,
      TQuicEncryptionLevel.Application), 'no 1-RTT read key while parked');
    CheckEquals(Ord(TQuicRevocationPosture.Off), Ord(LVerdict.RevocationPosture),
      'the configured posture');
    CheckEquals(3000, LVerdict.DeadlineMs, 'the configured deadline');
    CheckEquals('', LVerdict.HostName, 'no host on a server');
    CheckEqualBytes('the issuer at index 1', TSupportQuicTls.Field(
      TSupportQuicTls.ClientAuthChain, 'root_cert'), LVerdict.ValidatedPath[1]);
    CheckEqualBytes('the client chain answers', TSupportQuicTls.Field(
      TSupportQuicTls.ClientAuthChain, 'leaf_cert'), LPair.ServerSession.PeerCertificates[0]);
    CheckEquals(0, System.Length(LPair.ServerSession.PeerOcspStaple), 'no staple');
    LVerdict.Accept;
    LPair.Server.Drain;
    LPair.Settle;
    CheckCompleted(LPair, 'accepted');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestServerParksForALiveRevocationVerdict;
var
  LBuilder: ITlsServerConfigBuilder;
  LPair: TSupportQuicTlsPair;
  LVerdict: IQuicTlsPeerVerdict;
begin
  LBuilder := MutualServerBuilder(TRevocationPosture.Hard);
  LBuilder.WithLiveRevocationVerdict(9000);
  LPair := NewPair(ClientFactory(MutualClientBuilder), ServerFactory(LBuilder),
    TQuicVersions.V1, nil);
  try
    LPair.Run;
    LVerdict := Verdict(LPair.ServerSession);
    CheckTrue(LVerdict.Awaiting, 'parked');
    CheckEquals(Ord(TQuicRevocationPosture.Hard), Ord(LVerdict.RevocationPosture),
      'the configured posture');
    CheckEquals(9000, LVerdict.DeadlineMs, 'the configured deadline');
    CheckEquals('', LVerdict.HostName, 'no host on a server');
    LVerdict.Reject(AlertCertificateRevoked);
    CheckFailure(LPair.ServerSession, TQuicTlsFailureKind.Alert, AlertCertificateRevoked,
      'rejected');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestVerdictDeadlineIsKept;
var
  LBuilder: ITlsClientConfigBuilder;
  LPair: TSupportQuicTlsPair;
begin
  LBuilder := TSupportQuicTls.ClientBuilder(TSupportQuicTls.EcP256Chain);
  LBuilder.WithAsyncCertificateVerdict(High(Cardinal));
  LPair := NewPair(ClientFactory(LBuilder), PlainServer, TQuicVersions.V1, nil);
  try
    CheckEqualsUInt64(High(Cardinal), Verdict(LPair.ClientSession).DeadlineMs,
      'the whole range of the TLS configuration');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestVerdictDeadlineIsZeroWithoutAVerdict;
var
  LPair: TSupportQuicTlsPair;
begin
  LPair := NewPair(PlainClient, PlainServer, TQuicVersions.V1, nil);
  try
    LPair.Run;
    CheckEqualsUInt64(0, Verdict(LPair.ClientSession).DeadlineMs, 'none');
    CheckFalse(Verdict(LPair.ClientSession).Awaiting, 'never parked');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestUnknownVerdictAlertBecomesBadCertificate;
var
  LBuilder: ITlsClientConfigBuilder;
  LPair: TSupportQuicTlsPair;
begin
  LBuilder := TSupportQuicTls.ClientBuilder(TSupportQuicTls.EcP256Chain);
  LBuilder.WithAsyncCertificateVerdict(0);
  LPair := NewPair(ClientFactory(LBuilder), PlainServer, TQuicVersions.V1, nil);
  try
    LPair.Run;
    Verdict(LPair.ClientSession).Reject(99);
    CheckFailure(LPair.ClientSession, TQuicTlsFailureKind.Alert, AlertBadCertificate,
      'an unknown byte');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestAbortEndsAParkedSession;
var
  LBuilder: ITlsClientConfigBuilder;
  LPair: TSupportQuicTlsPair;
  LVerdict: IQuicTlsPeerVerdict;
begin
  LBuilder := TSupportQuicTls.ClientBuilder(TSupportQuicTls.EcP256Chain);
  LBuilder.WithAsyncCertificateVerdict(0);
  LPair := NewPair(ClientFactory(LBuilder), PlainServer, TQuicVersions.V1, nil);
  try
    LPair.Run;
    LVerdict := Verdict(LPair.ClientSession);
    LPair.ClientSession.Abort('gone');
    CheckFalse(LVerdict.Awaiting, 'nothing awaited');
    LVerdict.Accept;
    CheckFailure(LPair.ClientSession, TQuicTlsFailureKind.Internal, 0, 'aborted');
    CheckEquals('gone', LPair.ClientSession.Failure.Reason, 'the reason');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestEarlyDataWithReverifyAndADeferredVerdictIsRefusedAtBuild;
var
  LBuilder: ITlsClientConfigBuilder;
  LRaised: Boolean;
begin
  LBuilder := TSupportQuicTls.ClientBuilder(TSupportQuicTls.EcP256Chain);
  LBuilder.WithSessionCache(TInMemorySessionCache.Create as ISessionCache);
  LBuilder.WithResumeVerification(TResumeVerification.Reverify);
  LBuilder.WithAsyncCertificateVerdict(0);
  LBuilder.Tls13.WithEarlyData(True);
  LRaised := False;
  try
    LBuilder.Build;
  except
    on EInvalidOperationTlsLibException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'refused');
end;

procedure TTestDefaultQuicTls.TestZeroRttIsAccepted;
var
  LClient: IQuicTlsClientFactory;
  LServer: IQuicTlsServerFactory;
  LPair: TSupportQuicTlsPair;
begin
  LClient := ResumingClient(TInMemorySessionCache.Create as ISessionCache, True);
  LServer := EarlyDataServer;
  Seed(LClient, LServer, RepeatByte($11, 32));
  LPair := NewPair(LClient, LServer, TQuicVersions.V1, RepeatByte($11, 32));
  try
    LPair.Start;
    CheckTrue(LPair.ClientSession.IsEarlyDataOffered, 'offered');
    LPair.Settle;
    CheckCompleted(LPair, '0-RTT');
    CheckTrue(LPair.Client.Saw(TQuicTlsEventKind.EarlyDataAccepted), 'accepted');
    CheckEqualBytes('the 0-RTT secret',
      LPair.Client.SecretBytes(TQuicTlsOutputKind.WriteSecret, TQuicEncryptionLevel.EarlyData),
      LPair.Server.SecretBytes(TQuicTlsOutputKind.ReadSecret, TQuicEncryptionLevel.EarlyData));
    CheckEquals('D0 W1 R2 W2 D2 W3 R3 C', LPair.Client.Describe, 'the client''s order');
    CheckEquals('D0 W2 R1 R2 D2 W3 R3 D3 C', LPair.Server.Describe, 'the server''s order');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestZeroRttIsRejectedForAnotherContext;
var
  LClient: IQuicTlsClientFactory;
  LServer: IQuicTlsServerFactory;
  LPair: TSupportQuicTlsPair;
begin
  LClient := ResumingClient(TInMemorySessionCache.Create as ISessionCache, True);
  LServer := EarlyDataServer;
  Seed(LClient, LServer, RepeatByte($11, 32));
  LPair := NewPair(LClient, LServer, TQuicVersions.V1, RepeatByte($22, 32));
  try
    LPair.Run;
    CheckCompleted(LPair, 'rejected');
    CheckTrue(LPair.Client.Saw(TQuicTlsEventKind.EarlyDataRejected), 'rejected');
    CheckFalse(LPair.Server.HasOutput(TQuicTlsOutputKind.ReadSecret,
      TQuicEncryptionLevel.EarlyData), 'no 0-RTT read key');
    CheckTrue(LPair.ServerSession.IsResumed, 'resumption still goes ahead');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestEmptyContextTurnsZeroRttOff;
var
  LClient: IQuicTlsClientFactory;
  LServer: IQuicTlsServerFactory;
  LPair: TSupportQuicTlsPair;
begin
  LClient := ResumingClient(TInMemorySessionCache.Create as ISessionCache, True);
  LServer := EarlyDataServer;
  Seed(LClient, LServer, nil);
  LPair := NewPair(LClient, LServer, TQuicVersions.V1, nil);
  try
    LPair.Run;
    CheckCompleted(LPair, 'no 0-RTT');
    CheckTrue(LPair.ClientSession.IsResumed, 'resumed');
    CheckFalse(LPair.ClientSession.IsEarlyDataOffered, 'the ticket allows none');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestTicketsCarryTheQuicEarlyDataLimit;
var
  LPair: TSupportQuicTlsPair;
begin
  LPair := NewPair(ResumingClient(TInMemorySessionCache.Create as ISessionCache, False),
    EarlyDataServer, TQuicVersions.V1, RepeatByte($11, 32));
  try
    LPair.Run;
    CheckEqualsUInt64(UInt64($FFFFFFFF), TicketEarlyDataLimit(LPair.Server.Output(
      TQuicTlsOutputKind.HandshakeData, TQuicEncryptionLevel.Application).Data), 'the limit');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestOversizedContextIsRefused;
var
  LServer: IQuicTlsServerFactory;
  LRaised: Boolean;
begin
  LServer := EarlyDataServer;
  LRaised := False;
  try
    LServer.CreateSession(RepeatByte(1, 256));
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'above 255 bytes');
end;

procedure TTestDefaultQuicTls.TestTicketWithAnotherEarlyDataValueFailsWithACache;
var
  LBuilder: ITlsServerConfigBuilder;
  LSide: TSupportQuicTlsSide;
  LSession: IQuicTlsClientSession;
  LEngine: ITls13HandshakeEngine;
begin
  LBuilder := TSupportQuicTls.ServerBuilder(TSupportQuicTls.EcP256Chain);
  LBuilder.Tls13.WithEarlyData($4000);
  LEngine := TTlsEngineFactory.CreateTls13HandshakeServerEngine(LBuilder.Build,
    TArray<ITlsHostExtension>.Create(TransportExtension(FClientParameters, True)), $4000, nil);
  LSession := ResumingClient(TInMemorySessionCache.Create as ISessionCache, False)
    .CreateSession(TQuicVersions.V1, TSupportQuicTls.ServerName, FClientParameters);
  LSide := TSupportQuicTlsSide.Create(LSession);
  try
    LSession.Start;
    LSide.Drain;
    PumpAgainstEngine(LSide, LEngine);
    CheckTrue(LSession.IsHandshakeComplete, 'the handshake itself completed');
    CheckFailure(LSession, TQuicTlsFailureKind.ProtocolViolation, 0, 'the ticket');
  finally
    LSide.Free;
  end;
end;

function TTestDefaultQuicTls.NewSessionTicket(const AEarlyDataLimit: string): TBytes;
begin
  // lifetime, age_add, an empty nonce, a four-byte ticket and early_data (RFC 8446 4.6.1)
  Result := DecodeHex('0400001900000e1000000000000004aabbccdd0008002a0004' + AEarlyDataLimit);
end;

procedure TTestDefaultQuicTls.TestTicketWithAnotherEarlyDataValueFailsWithoutACache;
var
  LPair: TSupportQuicTlsPair;
  LTicket: TBytes;
begin
  // a client with no cache offers no resumption and a server sends it no ticket: one is crafted
  LPair := NewPair(PlainClient, PlainServer, TQuicVersions.V1, nil);
  try
    LPair.Run;
    LTicket := NewSessionTicket('ffffffff');
    LPair.ClientSession.ProvideData(TQuicEncryptionLevel.Application, LTicket, 0,
      System.Length(LTicket));
    CheckFailure(LPair.ClientSession, TQuicTlsFailureKind.None, 0, 'the QUIC value');
    LTicket := NewSessionTicket('000004d2');
    LPair.ClientSession.ProvideData(TQuicEncryptionLevel.Application, LTicket, 0,
      System.Length(LTicket));
    CheckFailure(LPair.ClientSession, TQuicTlsFailureKind.ProtocolViolation, 0,
      'another value');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestNoCommonProtocolFailsAtTheContinue;
var
  LBuilder: ITlsServerConfigBuilder;
  LPair: TSupportQuicTlsPair;
begin
  LBuilder := TSupportQuicTls.ServerBuilder(TSupportQuicTls.EcP256Chain);
  LBuilder.WithAlpnProtocols(TArray<TBytes>.Create(DecodeHex('6f74686572')));
  LPair := NewPair(PlainClient, ServerFactory(LBuilder), TQuicVersions.V1, nil);
  try
    LPair.ContinuePause := False;
    LPair.Start;
    LPair.Exchange;
    CheckTrue(LPair.ServerSession.AwaitingClientHello, 'parked');
    CheckFailure(LPair.ServerSession, TQuicTlsFailureKind.None, 0, 'before the continue');
    LPair.ServerSession.ContinueAfterClientHello(TQuicVersions.V1, LPair.ServerParameters);
    CheckFailure(LPair.ServerSession, TQuicTlsFailureKind.Alert, AlertNoApplicationProtocol,
      'right after the continue');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestNoUsableCredentialFailsAtTheContinue;
var
  LPreset: ITlsConfigBuilder;
  LBuilder: ITlsServerConfigBuilder;
  LCredential: TTlsCredential;
  LPair: TSupportQuicTlsPair;
begin
  // the only credential is for another name
  LCredential.CertificateChain := TArray<TBytes>.Create(
    TSupportQuicTls.Field(TSupportQuicTls.EcP256Chain, 'otherhost_cert'));
  LCredential.PrivateKey := TSupportQuicCrypto.Crypto.Signing.ImportSigningKey(
    TSupportQuicTls.Field(TSupportQuicTls.EcP256Chain, 'otherhost_key'), nil);
  LPreset := TTlsPresets.Hardened(TSupportQuicCrypto.Crypto, TDefaultPkixProvider.Shared);
  LBuilder := LPreset.Server;
  LBuilder.WithSniCredential('other.example', LCredential);
  LBuilder.WithAlpnProtocols(TSupportQuicTls.Alpn);
  LPair := NewPair(PlainClient, ServerFactory(LBuilder), TQuicVersions.V1, nil);
  try
    LPair.ContinuePause := False;
    LPair.Start;
    LPair.Exchange;
    CheckTrue(LPair.ServerSession.AwaitingClientHello, 'parked');
    LPair.ServerSession.ContinueAfterClientHello(TQuicVersions.V1, LPair.ServerParameters);
    CheckFailure(LPair.ServerSession, TQuicTlsFailureKind.Alert, AlertUnrecognizedName,
      'right after the continue');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestNoUsableSignatureSchemeFailsAtTheContinue;
var
  LBuilder: ITlsClientConfigBuilder;
  LPair: TSupportQuicTlsPair;
begin
  // the server's key is ECDSA and the client verifies only RSA signatures
  LBuilder := TSupportQuicTls.ClientBuilder(TSupportQuicTls.EcP256Chain);
  LBuilder.WithSignatureSchemes(TSignatureSchemeRegistry.CreateDefaultRestricted(
    TArray<TSignatureScheme>.Create(TSignatureScheme.RSA_PSS_RSAE_SHA256)));
  LPair := NewPair(ClientFactory(LBuilder), PlainServer, TQuicVersions.V1, nil);
  try
    LPair.ContinuePause := False;
    LPair.Start;
    LPair.Exchange;
    CheckTrue(LPair.ServerSession.AwaitingClientHello, 'parked');
    LPair.ServerSession.ContinueAfterClientHello(TQuicVersions.V1, LPair.ServerParameters);
    CheckFailure(LPair.ServerSession, TQuicTlsFailureKind.Alert, AlertHandshakeFailure,
      'right after the continue');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestServerWithoutProtocolsNegotiatesNone;
var
  LPreset: ITlsConfigBuilder;
  LBuilder: ITlsServerConfigBuilder;
  LPair: TSupportQuicTlsPair;
begin
  LPreset := TTlsPresets.Hardened(TSupportQuicCrypto.Crypto, TDefaultPkixProvider.Shared);
  LBuilder := LPreset.Server;
  LBuilder.WithCredential(TSupportQuicTls.Credential(TSupportQuicTls.EcP256Chain));
  LPair := NewPair(PlainClient, ServerFactory(LBuilder), TQuicVersions.V1, nil);
  try
    LPair.Run;
    CheckEquals(0, System.Length(LPair.ClientSession.NegotiatedApplicationProtocol), 'client');
    CheckEquals(0, System.Length(LPair.ServerSession.NegotiatedApplicationProtocol), 'server');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestClientHelloWithoutTransportParametersFails;
var
  LEngine: ITls13HandshakeEngine;
  LServer: IQuicTlsServerSession;
  LOutput: TTls13HandshakeOutput;
begin
  LEngine := TTlsEngineFactory.CreateTls13HandshakeClientEngine(
    TSupportQuicTls.ClientBuilder(TSupportQuicTls.EcP256Chain).Build,
    TSupportQuicTls.ServerName, nil, 0);
  LEngine.StartHandshake;
  CheckTrue(LEngine.NextOutput(LOutput), 'a ClientHello');
  LServer := PlainServer.CreateSession(nil);
  LServer.Start;
  CheckTrue(LServer.ProvideData(TQuicEncryptionLevel.Initial, LOutput.Data, 0,
    System.Length(LOutput.Data)) = TQuicTlsStatus.Failed, 'refused');
  CheckFalse(LServer.AwaitingClientHello, 'without pausing');
  CheckFailure(LServer, TQuicTlsFailureKind.Alert, AlertMissingExtension, 'CRYPTO_ERROR 0x016d');
end;

procedure TTestDefaultQuicTls.TestServerWithoutTransportParametersFails;
var
  LEngine: ITls13HandshakeEngine;
  LSession: IQuicTlsClientSession;
  LSide: TSupportQuicTlsSide;
begin
  LEngine := TTlsEngineFactory.CreateTls13HandshakeServerEngine(
    TSupportQuicTls.ServerBuilder(TSupportQuicTls.EcP256Chain).Build, nil, 0, nil);
  LSession := PlainClient.CreateSession(TQuicVersions.V1, TSupportQuicTls.ServerName,
    FClientParameters);
  LSide := TSupportQuicTlsSide.Create(LSession);
  try
    LSession.Start;
    LSide.Drain;
    PumpAgainstEngine(LSide, LEngine);
    CheckFailure(LSession, TQuicTlsFailureKind.Alert, AlertMissingExtension,
      'CRYPTO_ERROR 0x016d');
  finally
    LSide.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestSessionIdIsAProtocolViolation;
var
  LRecordClient: ITlsEngine;
  LServer: IQuicTlsServerSession;
  LWire, LChunk, LHello: TBytes;
  LGot: Int32;
begin
  // a record engine's ClientHello carries the compatibility session id
  LRecordClient := TTlsEngineFactory.CreateClientEngine(
    TSupportQuicTls.ClientBuilder(TSupportQuicTls.EcP256Chain).Build,
    TSupportQuicTls.ServerName,
    TArray<ITlsHostExtension>.Create(TransportExtension(FClientParameters, False)));
  LRecordClient.StartHandshake;
  LWire := nil;
  SetLength(LChunk, 65536);
  repeat
    LGot := LRecordClient.TakeOutgoing(LChunk, 0);
    if LGot > 0 then
      LWire := ConcatBytes(LWire, Copy(LChunk, 0, LGot));
  until LGot = 0;
  // past the record header
  LHello := Copy(LWire, 5, System.Length(LWire) - 5);
  LServer := PlainServer.CreateSession(nil);
  LServer.Start;
  LServer.ProvideData(TQuicEncryptionLevel.Initial, LHello, 0, System.Length(LHello));
  CheckFailure(LServer, TQuicTlsFailureKind.ProtocolViolation, 0, 'a session id');
end;

procedure TTestDefaultQuicTls.TestDataAfterTheServerHelloIsAProtocolViolation;
var
  LPair: TSupportQuicTlsPair;
  LFlight: TArray<TSupportQuicTlsDelivery>;
  LData: TBytes;
begin
  LPair := NewPair(PlainClient, PlainServer, TQuicVersions.V1, nil);
  try
    LFlight := ServerFlight(LPair);
    // the ServerHello moves the read level: a byte behind it is excess
    LData := ConcatBytes(LFlight[0].Data, DecodeHex('08'));
    LPair.ClientSession.ProvideData(TQuicEncryptionLevel.Initial, LData, 0,
      System.Length(LData));
    CheckFailure(LPair.ClientSession, TQuicTlsFailureKind.ProtocolViolation, 0, 'excess');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestDataAfterTheClientFinishedIsAProtocolViolation;
var
  LPair: TSupportQuicTlsPair;
  LFlight: TArray<TSupportQuicTlsDelivery>;
  LData: TBytes;
begin
  LPair := NewPair(PlainClient, PlainServer, TQuicVersions.V1, nil);
  try
    LPair.Start;
    LPair.Exchange;
    LFlight := LPair.Client.TakeOutbox;
    CheckEquals(1, System.Length(LFlight), 'the client Finished');
    LData := ConcatBytes(LFlight[0].Data, DecodeHex('08'));
    LPair.ServerSession.ProvideData(TQuicEncryptionLevel.Handshake, LData, 0,
      System.Length(LData));
    CheckFailure(LPair.ServerSession, TQuicTlsFailureKind.ProtocolViolation, 0, 'excess');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestCryptoDataOfAnEarlierLevelIsAProtocolViolation;
var
  LPair: TSupportQuicTlsPair;
  LLate: TSupportQuicTlsDelivery;
  LFlight: TArray<TSupportQuicTlsDelivery>;
begin
  LPair := NewPair(PlainClient, PlainServer, TQuicVersions.V1, nil);
  try
    LFlight := ServerFlight(LPair);
    LPair.Deliver(LPair.Client, LFlight[0]);
    CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, LPair.Client.Violation, 'so far');
    CheckTrue(LPair.ClientSession.ReadLevel = TQuicEncryptionLevel.Handshake, 'moved on');
    LLate.Level := TQuicEncryptionLevel.Initial;
    LLate.Offset := UInt64(System.Length(LFlight[0].Data));
    LLate.Data := DecodeHex('00');
    LPair.Deliver(LPair.Client, LLate);
    CheckEqualsUInt64(TQuicTransportErrorCodes.ProtocolViolation, LPair.Client.Violation,
      'past the end of the Initial stream');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestOutOfOrderDataLeftAtALevelChangeIsAProtocolViolation;
var
  LPair: TSupportQuicTlsPair;
  LGapped: TSupportQuicTlsDelivery;
  LFlight: TArray<TSupportQuicTlsDelivery>;
begin
  LPair := NewPair(PlainClient, PlainServer, TQuicVersions.V1, nil);
  try
    LFlight := ServerFlight(LPair);
    LGapped.Level := TQuicEncryptionLevel.Initial;
    LGapped.Offset := UInt64(System.Length(LFlight[0].Data)) + 10;
    LGapped.Data := DecodeHex('00');
    LPair.Deliver(LPair.Client, LGapped);
    CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, LPair.Client.Violation, 'held');
    LPair.Deliver(LPair.Client, LFlight[0]);
    CheckEqualsUInt64(TQuicTransportErrorCodes.ProtocolViolation, LPair.Client.Violation,
      'still held when the Handshake read secret appeared');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestPostHandshakeCertificateRequestIsAProtocolViolation;
var
  LPair: TSupportQuicTlsPair;
  LRequest: TBytes;
begin
  LPair := NewPair(PlainClient, PlainServer, TQuicVersions.V1, nil);
  try
    LPair.Run;
    LRequest := DecodeHex('0d000000');
    LPair.ClientSession.ProvideData(TQuicEncryptionLevel.Application, LRequest, 0, 4);
    CheckFailure(LPair.ClientSession, TQuicTlsFailureKind.ProtocolViolation, 0, 'unrequested');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestKeyUpdateIsACryptoError;
var
  LPair: TSupportQuicTlsPair;
  LKeyUpdate: TBytes;
begin
  LPair := NewPair(PlainClient, PlainServer, TQuicVersions.V1, nil);
  try
    LPair.Run;
    LKeyUpdate := DecodeHex('1800000100');
    LPair.ClientSession.ProvideData(TQuicEncryptionLevel.Application, LKeyUpdate, 0, 5);
    CheckFailure(LPair.ClientSession, TQuicTlsFailureKind.Alert, AlertUnexpectedMessage,
      'at the client');
    LPair.ServerSession.ProvideData(TQuicEncryptionLevel.Application, LKeyUpdate, 0, 5);
    CheckFailure(LPair.ServerSession, TQuicTlsFailureKind.Alert, AlertUnexpectedMessage,
      'at the server');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestTls12ClientConfigIsRefused;
var
  LPreset: ITlsConfigBuilder;
  LBuilder: ITlsClientConfigBuilder;
  LConfig: ITlsClientConfig;
  LVerification: IServerVerificationBuilder;
  LFactory: IQuicTlsClientFactory;
  LReason, LMessage: string;
begin
  LPreset := TTlsPresets.Compatible(TSupportQuicCrypto.Crypto, TDefaultPkixProvider.Shared);
  LBuilder := LPreset.Client;
  LVerification := TServerVerification.WebPki(
    TSupportQuicTls.Field(TSupportQuicTls.EcP256Chain, 'root_cert'));
  LBuilder.WithServerVerification(LVerification.Build);
  LConfig := LBuilder.Build;
  LReason := RefusalOfEngine(LConfig);
  CheckTrue(LReason <> '', 'the engine refuses it');
  LMessage := '';
  try
    LFactory := TDefaultQuicTlsClientFactory.Create(LConfig) as IQuicTlsClientFactory;
  except
    on E: EQuicArgumentException do
      LMessage := E.Message;
  end;
  CheckEquals(LReason, LMessage, 'refused with the same reason');
end;

procedure TTestDefaultQuicTls.TestTls12ServerConfigIsRefused;
var
  LPreset: ITlsConfigBuilder;
  LBuilder: ITlsServerConfigBuilder;
  LFactory: IQuicTlsServerFactory;
  LMessage: string;
begin
  LPreset := TTlsPresets.Compatible(TSupportQuicCrypto.Crypto, TDefaultPkixProvider.Shared);
  LBuilder := LPreset.Server;
  LBuilder.WithCredential(TSupportQuicTls.Credential(TSupportQuicTls.EcP256Chain));
  LMessage := '';
  try
    LFactory := TDefaultQuicTlsServerFactory.Create(LBuilder.Build) as IQuicTlsServerFactory;
  except
    on E: EQuicArgumentException do
      LMessage := E.Message;
  end;
  CheckTrue(Pos('TLS 1.3', LMessage) > 0, 'refused with the reason: ' + LMessage);
end;

procedure TTestDefaultQuicTls.TestNilConfigsAreRefused;
var
  LClient: IQuicTlsClientFactory;
  LServer: IQuicTlsServerFactory;
  LClientRaised, LServerRaised: Boolean;
begin
  LClientRaised := False;
  try
    LClient := TDefaultQuicTlsClientFactory.Create(nil) as IQuicTlsClientFactory;
  except
    on EQuicArgumentException do
      LClientRaised := True;
  end;
  LServerRaised := False;
  try
    LServer := TDefaultQuicTlsServerFactory.Create(nil) as IQuicTlsServerFactory;
  except
    on EQuicArgumentException do
      LServerRaised := True;
  end;
  CheckTrue(LClientRaised and LServerRaised, 'refused');
end;

procedure TTestDefaultQuicTls.TestClientWithoutACacheNeverResumes;
var
  LClient: IQuicTlsClientFactory;
  LServer: IQuicTlsServerFactory;
  LPair: TSupportQuicTlsPair;
  LI: Int32;
begin
  LClient := PlainClient;
  LServer := PlainServer;
  for LI := 1 to 2 do
  begin
    LPair := NewPair(LClient, LServer, TQuicVersions.V1, nil);
    try
      LPair.ClientSession.SetResumptionData(DecodeHex('01'));
      LPair.Run;
      CheckCompleted(LPair, 'no cache');
      CheckFalse(LPair.ClientSession.IsResumed, 'never resumes');
      CheckEquals(0, System.Length(LPair.ClientSession.OfferedResumptionData), 'offers none');
    finally
      LPair.Free;
    end;
  end;
end;

procedure TTestDefaultQuicTls.TestServerParksAtTheClientHelloWithNoOutput;
var
  LPair: TSupportQuicTlsPair;
  LFlight: TArray<TSupportQuicTlsDelivery>;
  LBody: TBytes;
begin
  LPair := NewPair(PlainClient, PlainServer, TQuicVersions.V1, nil);
  try
    LPair.Start;
    LFlight := LPair.Client.TakeOutbox;
    CheckTrue(LPair.ServerSession.ProvideData(TQuicEncryptionLevel.Initial, LFlight[0].Data, 0,
      System.Length(LFlight[0].Data)) = TQuicTlsStatus.Progress, 'the parking call');
    CheckTrue(LPair.ServerSession.AwaitingClientHello, 'parked');
    LPair.Server.Drain;
    CheckEquals('', LPair.Server.Describe, 'no output before the continue');
    CheckTrue(LPair.ServerSession.TryGetPeerTransportParameters(LBody), 'parameters');
    CheckEqualBytes('readable at the pause', FClientParameters, LBody);
    LPair.ServerSession.ContinueAfterClientHello(TQuicVersions.V1, DecodeHex('010101'));
    CheckFalse(LPair.ServerSession.AwaitingClientHello, 'continued');
    LPair.Server.Drain;
    LPair.Settle;
    CheckCompleted(LPair, 'continued');
    CheckTrue(LPair.ClientSession.TryGetPeerTransportParameters(LBody), 'at the client');
    CheckEqualBytes('the ones supplied at the continue', DecodeHex('010101'), LBody);
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestVersionOneNeverOffersAVersionTwoTicket;
var
  LClient: IQuicTlsClientFactory;
  LServer: IQuicTlsServerFactory;
  LPair: TSupportQuicTlsPair;
begin
  LClient := ResumingClient(TInMemorySessionCache.Create as ISessionCache, False);
  LServer := PlainServer;
  LPair := NewPair(LClient, LServer, TQuicVersions.V2, nil);
  try
    LPair.ClientSession.SetResumptionData(DecodeHex('02'));
    LPair.Run;
    CheckCompleted(LPair, 'v2');
  finally
    LPair.Free;
  end;
  LPair := NewPair(LClient, LServer, TQuicVersions.V1, nil);
  try
    // a server that resumes v2 tickets: only a client offering none gets a full handshake
    LPair.ServerVersion := TQuicVersions.V2;
    LPair.Run;
    CheckCompleted(LPair, 'v1');
    CheckEquals(0, System.Length(LPair.ClientSession.OfferedResumptionData), 'offers none');
    CheckFalse(LPair.ServerSession.IsResumed, 'a full handshake');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestTicketAfterSetNegotiatedVersionBelongsToThatVersion;
var
  LClient: IQuicTlsClientFactory;
  LServer: IQuicTlsServerFactory;
  LPair: TSupportQuicTlsPair;
begin
  LClient := ResumingClient(TInMemorySessionCache.Create as ISessionCache, False);
  LServer := PlainServer;
  LPair := NewPair(LClient, LServer, TQuicVersions.V1, nil);
  try
    // upgraded to v2 by compatible negotiation
    LPair.ServerVersion := TQuicVersions.V2;
    LPair.ClientSession.SetResumptionData(DecodeHex('02'));
    LPair.Start;
    LPair.Exchange;
    LPair.ClientSession.SetNegotiatedVersion(TQuicVersions.V2);
    LPair.Settle;
    CheckCompleted(LPair, 'upgraded');
  finally
    LPair.Free;
  end;
  LPair := NewPair(LClient, LServer, TQuicVersions.V1, nil);
  try
    LPair.Start;
    CheckEquals(0, System.Length(LPair.ClientSession.OfferedResumptionData), 'not by v1');
  finally
    LPair.Free;
  end;
  LPair := NewPair(LClient, LServer, TQuicVersions.V2, nil);
  try
    LPair.Run;
    CheckCompleted(LPair, 'v2');
    CheckEqualBytes('offered by v2', DecodeHex('02'), LPair.ClientSession.OfferedResumptionData);
    CheckTrue(LPair.ServerSession.IsResumed, 'resumed');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestServerDeclinesATicketOfAnotherVersion;
var
  LClient: IQuicTlsClientFactory;
  LServer: IQuicTlsServerFactory;
  LPair: TSupportQuicTlsPair;
begin
  LClient := ResumingClient(TInMemorySessionCache.Create as ISessionCache, False);
  LServer := PlainServer;
  LPair := NewPair(LClient, LServer, TQuicVersions.V1, nil);
  try
    LPair.ClientSession.SetResumptionData(DecodeHex('01'));
    LPair.Run;
    CheckCompleted(LPair, 'v1');
  finally
    LPair.Free;
  end;
  LPair := NewPair(LClient, LServer, TQuicVersions.V1, nil);
  try
    LPair.ServerVersion := TQuicVersions.V2;
    LPair.Run;
    CheckCompleted(LPair, 'continued with v2');
    CheckEqualBytes('the v1 ticket was offered', DecodeHex('01'),
      LPair.ClientSession.OfferedResumptionData);
    CheckFalse(LPair.ServerSession.IsResumed, 'declined');
    CheckFalse(LPair.ClientSession.IsResumed, 'a full handshake');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestExplicitTicketKeysWithoutAntiReplayAreRefusedAtBuild;
var
  LBuilder: ITlsServerConfigBuilder;
  LRaised: Boolean;
begin
  LBuilder := TSupportQuicTls.ServerBuilder(TSupportQuicTls.EcP256Chain);
  LBuilder.WithSessionTicketKeys(TStekTicketKeyManager.Create(
    TSupportQuicCrypto.Crypto.Primitives.GetRandom) as ISessionTicketKeyManager);
  LBuilder.Tls13.WithEarlyData($FFFF);
  LRaised := False;
  try
    LBuilder.Build;
  except
    on EInvalidOperationTlsLibException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'refused');
  LBuilder := TSupportQuicTls.ServerBuilder(TSupportQuicTls.EcP256Chain);
  LBuilder.WithSessionTicketKeys(TStekTicketKeyManager.Create(
    TSupportQuicCrypto.Crypto.Primitives.GetRandom) as ISessionTicketKeyManager);
  LBuilder.Tls13.WithEarlyData($FFFF).WithAntiReplay(
    TStrikeRegisterAntiReplay.Create as IAntiReplayStrategy);
  CheckTrue(LBuilder.Build <> nil, 'accepted with anti-replay');
end;

procedure TTestDefaultQuicTls.TestOversizedParametersAtTheContinueLeaveTheServerParked;
var
  LPair: TSupportQuicTlsPair;
  LRaised: Boolean;
begin
  LPair := NewPair(PlainClient, PlainServer, TQuicVersions.V1, nil);
  try
    LPair.ContinuePause := False;
    LPair.Start;
    LPair.Exchange;
    LRaised := False;
    try
      LPair.ServerSession.ContinueAfterClientHello(TQuicVersions.V1, RepeatByte(0, 65536));
    except
      on EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, 'refused');
    CheckTrue(LPair.ServerSession.AwaitingClientHello, 'still parked');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestTheServerSessionNamesTheServerTheClientOffered;
var
  LPair: TSupportQuicTlsPair;
begin
  LPair := NewPair(PlainClient, PlainServer, TQuicVersions.V1, nil);
  try
    LPair.ContinuePause := False;
    LPair.Start;
    LPair.Exchange;
    CheckTrue(LPair.ServerSession.AwaitingClientHello, 'parked');
    CheckEquals(TSupportQuicTls.ServerName, LPair.ServerSession.ServerName, 'at the pause');
    LPair.ServerSession.ContinueAfterClientHello(TQuicVersions.V1, LPair.ServerParameters);
    CheckEquals(TSupportQuicTls.ServerName, LPair.ServerSession.ServerName, 'after it');
  finally
    LPair.Free;
  end;
end;

procedure TTestDefaultQuicTls.TestUnusableServerNameIsRefused;
var
  LClient: IQuicTlsClientFactory;
  LRaised: Boolean;
begin
  LClient := PlainClient;
  LRaised := False;
  try
    LClient.CreateSession(TQuicVersions.V1, '', FClientParameters);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'no name to verify the certificate against');
end;

procedure TTestDefaultQuicTls.TestAnEventStillQueuedIsNotQueuedAgain;
var
  LPair: TSupportQuicTlsPair;
  LTickets: TBytes;
  LKind: TQuicTlsEventKind;
  LCount: Int32;
begin
  LPair := NewPair(ResumingClient(TInMemorySessionCache.Create as ISessionCache, False),
    PlainServer, TQuicVersions.V1, nil);
  try
    LPair.Run;
    LTickets := NewSessionTicket('ffffffff');
    LTickets := ConcatBytes(LTickets, LTickets);
    LPair.ClientSession.ProvideData(TQuicEncryptionLevel.Application, LTickets, 0,
      System.Length(LTickets));
    LCount := 0;
    while LPair.ClientSession.TryNextEvent(LKind) do
    begin
      CheckEquals(Ord(TQuicTlsEventKind.SessionTicketReceived), Ord(LKind), 'a ticket');
      Inc(LCount);
    end;
    CheckEquals(1, LCount, 'once for two tickets');
  finally
    LPair.Free;
  end;
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestDefaultQuicTls);
{$ELSE}
  RegisterTest(TTestDefaultQuicTls.Suite);
{$ENDIF FPC}

end.
