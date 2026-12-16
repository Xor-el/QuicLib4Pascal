{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit SupportQuicTls;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}
{$SCOPEDENUMS ON}

uses
  SysUtils,
  Classes,
  Generics.Collections,
  TlpDefaultPkixProvider,
  TlpTlsPresets,
  TlpITlsConfig,
  TlpITlsConfigBuilder,
  TlpTlsCredential,
  TlpICertificateVerifierSource,
  TlpCertificateVerifierSource,
  TlpNegotiationTypes,
  TlpCryptoDomainTypes,
  TlpSignatureSchemeRegistry,
  TlpTlsEngineFactory,
  TlpITls13HandshakeEngine,
  TlpIClock,
  TlpClock,
  TlpTrustPolicy,
  TlpIHttpFetcher,
  TlpLiveRevocation,
  TlpISession,
  TlpInMemorySessionCache,
  TlpSessionTicketKeys,
  TlpAntiReplay,
  QlpDataEncoding,
  QlpQuicTransportErrorCodes,
  QlpQuicVersions,
  QlpQuicCommonTypes,
  QlpIQuicSecretBuffer,
  QlpQuicTlsTypes,
  QlpIQuicTls,
  QlpCryptoStreams,
  QlpIQuicCryptoProvider,
  QlpDefaultQuicTls,
  QlpIQuicPeerVerdict,
  QlpQuicLib,
  SupportQuicCrypto,
  SupportQuicPair,
  SupportQuicResourceLoader;

type
  /// <summary>TLS 1.3 configurations and credentials from Data/Certs for the suites that run
  /// the default TLS backend.</summary>
  TSupportQuicTls = class sealed(TObject)
  public
    const
      ServerName = 'localhost';
      EcP256Chain = 'Certs/EcP256Chain.txt';
      ClientAuthChain = 'Certs/ClientAuthChain.txt';
      OcspStapling = 'Certs/OcspStapling.txt';
    /// <summary>The named field of a vector file.</summary>
    class function Field(const AFile, AName: string): TBytes; static;
    /// <summary>The one application protocol the configurations offer.</summary>
    class function Alpn: TArray<TBytes>; static;
    /// <summary>The leaf and key of AFile; the staple chain also carries its issuer.</summary>
    class function Credential(const AFile: string): TTlsCredential; static;
    /// <summary>A client trusting the root of AFile and offering Alpn.</summary>
    class function ClientBuilder(const AFile: string): ITlsClientConfigBuilder; static;
    /// <summary>A server presenting the credential of AFile and offering Alpn.</summary>
    class function ServerBuilder(const AFile: string): ITlsServerConfigBuilder; static;
    /// <summary>The default TLS backend over ABuilder's configuration.</summary>
    class function ClientFactory(
      const ABuilder: ITlsClientConfigBuilder): IQuicTlsClientFactory; static;
    class function ServerFactory(
      const ABuilder: ITlsServerConfigBuilder): IQuicTlsServerFactory; static;
    /// <summary>The factories of a client and a server of EcP256Chain that offer only ASuites,
    /// or the suites of the default configuration when ASuites is empty.</summary>
    class procedure Factories(const ASuites: TArray<UInt16>;
      out AClient: IQuicTlsClientFactory; out AServer: IQuicTlsServerFactory); static;
    /// <summary>A client of EcP256Chain that resumes from a session cache of its
    /// own.</summary>
    class function ResumingClientFactory: IQuicTlsClientFactory; static;
    /// <summary>The same, which offers 0-RTT, and a server that takes it.</summary>
    class function EarlyDataClientFactory: IQuicTlsClientFactory; static;
    class function EarlyDataServerFactory: IQuicTlsServerFactory; static;
    /// <summary>A pair setup of the two above whose server takes 0-RTT data.</summary>
    class function EarlyDataSetup: TSupportQuicSetup; static;
    /// <summary>A pair setup over the selected crypto provider with the default backends,
    /// built from ClientBuilder and ServerBuilder of EcP256Chain.</summary>
    class function NewSetup: TSupportQuicSetup; overload; static;
    class function NewSetup(const AClient: IQuicTlsClientFactory;
      const AServer: IQuicTlsServerFactory): TSupportQuicSetup; overload; static;
    /// <summary>A client that parks on the server chain, with ADeadlineMs as the configured
    /// verdict deadline; ALive parks for a live revocation check instead.</summary>
    class function ParkingClientSetup(ADeadlineMs: Cardinal;
      ALive: Boolean): TSupportQuicSetup; static;
    /// <summary>A client with a certificate and a server that asks for it and parks on
    /// it.</summary>
    class function ParkingServerSetup(ADeadlineMs: Cardinal): TSupportQuicSetup; static;
    /// <summary>A live revocation resolver that obtains no status, built with a Soft posture,
    /// through the facade.</summary>
    class function UnreachableSoftResolver: IQuicPeerVerdictResolver; static;
    /// <summary>The root certificate of AFile.</summary>
    class function RootCertificate(const AFile: string): TBytes; static;
    /// <summary>A client that verifies only RSA signatures against an ECDSA server: the
    /// server's selection fails at the ClientHello continue.</summary>
    class function NoCommonSignatureSetup: TSupportQuicSetup; static;
    /// <summary>A server that negotiates no application protocol.</summary>
    class function NoProtocolSetup: TSupportQuicSetup; static;
    /// <summary>A pair setup whose server answers the first ClientHello with a
    /// HelloRetryRequest, and negotiates an application protocol when AWithProtocol.</summary>
    class function HelloRetrySetup(AWithProtocol: Boolean): TSupportQuicSetup; static;
    /// <summary>
    /// EarlyDataSetup, with ARetryServer a second server that shares its ticket keys and
    /// anti-replay and takes another group, so that it answers a client resuming with the first
    /// one by a HelloRetryRequest.
    /// </summary>
    class function HelloRetryEarlyDataSetup(
      out ARetryServer: IQuicTlsServerFactory): TSupportQuicSetup; static;
    /// <summary>A live revocation checker whose every fetch fails, so it never obtains a
    /// status. The caller frees it.</summary>
    class function UnreachableLiveRevocation(
      APosture: TRevocationPosture): TLiveRevocationChecker; static;
  end;

  /// <summary>TlsLib handshake engines without the transport parameters extension: a client
  /// that sends none, and a server that answers none (and does not pause).</summary>
  TSupportQuicBareTls = class(TInterfacedObject, IQuicTlsClientFactory, IQuicTlsServerFactory)
  public
    function CreateSession(AOriginalVersion: UInt32; const AServerName: string;
      const ALocalTransportParameters: TBytes): IQuicTlsClientSession; overload;
    function CreateSession(const AEarlyDataContext: TBytes): IQuicTlsServerSession; overload;
  end;

  /// <summary>The default TLS backend, keeping the 1-RTT secrets of its sessions so that a
  /// test can protect packets of its own.</summary>
  TSupportQuicRecordingTls = class(TInterfacedObject, IQuicTlsClientFactory,
    IQuicTlsServerFactory)
  strict private
  var
    FClient: IQuicTlsClientFactory;
    FServer: IQuicTlsServerFactory;
  public
  var
    /// <summary>The 1-RTT secret each side writes with, and their suite.</summary>
    WriteSecrets: array[TQuicSide] of IQuicSecretBuffer;
    Suite: UInt16;
    /// <summary>The sessions report a rejection of early data one poll after the TLS backend
    /// has it, as a backend does that learns of it after the peer's parameters.</summary>
    HoldEarlyDataRejection: Boolean;
    constructor Create(const AClient: IQuicTlsClientFactory;
      const AServer: IQuicTlsServerFactory);
    procedure Note(ASide: TQuicSide; const AOutput: TQuicTlsOutput);
    function CreateSession(AOriginalVersion: UInt32; const AServerName: string;
      const ALocalTransportParameters: TBytes): IQuicTlsClientSession; overload;
    function CreateSession(const AEarlyDataContext: TBytes): IQuicTlsServerSession; overload;
  end;

  /// <summary>An HTTP fetcher that reaches nothing.</summary>
  TSupportQuicUnreachableFetcher = class(TInterfacedObject, IHttpFetcher)
  public
    function Get(const AUrl: string; ATimeoutMs: Cardinal; AMaxBytes: Int32;
      out AResponse: TBytes): Boolean;
    function Post(const AUrl, AContentType: string; const ABody: TBytes; ATimeoutMs: Cardinal;
      AMaxBytes: Int32; out AResponse: TBytes): Boolean;
  end;

  /// <summary>CRYPTO data one side has to deliver to the other.</summary>
  TSupportQuicTlsDelivery = record
    Level: TQuicEncryptionLevel;
    Offset: UInt64;
    Data: TBytes;
  end;

  /// <summary>One side of a handshake over a TLS session, as a connection drives it: CRYPTO
  /// streams in, outputs and events out.</summary>
  TSupportQuicTlsSide = class(TObject)
  strict private
  var
    FSession: IQuicTlsSession;
    FStreams: TCryptoStreams;
    FOutputs: TList<TQuicTlsOutput>;
    FOutbox: TList<TSupportQuicTlsDelivery>;
    FSendOffsets: array[TQuicEncryptionLevel] of UInt64;
    FEvents: TList<TQuicTlsEventKind>;
    FViolation: UInt64;
    FReadLevelsFollowed: Boolean;
    FHighestReadSecret: TQuicEncryptionLevel;
  public
    constructor Create(const ASession: IQuicTlsSession);
    destructor Destroy; override;
    /// <summary>Takes every output and event the session has.</summary>
    procedure Drain;
    /// <summary>Passes the received data through the CRYPTO streams into the session.</summary>
    procedure Receive(const ADelivery: TSupportQuicTlsDelivery);
    /// <summary>The pending data, oldest first; the caller delivers it.</summary>
    function TakeOutbox: TArray<TSupportQuicTlsDelivery>;
    /// <summary>The outputs so far as D, R or W and the level's ordinal, and C.</summary>
    function Describe: string;
    function HasOutput(AKind: TQuicTlsOutputKind; ALevel: TQuicEncryptionLevel): Boolean;
    function Output(AKind: TQuicTlsOutputKind; ALevel: TQuicEncryptionLevel): TQuicTlsOutput;
    function SecretBytes(AKind: TQuicTlsOutputKind; ALevel: TQuicEncryptionLevel): TBytes;
    function Saw(AKind: TQuicTlsEventKind): Boolean;

    property Session: IQuicTlsSession read FSession;
    /// <summary>The first verdict of the CRYPTO streams that was not NoError.</summary>
    property Violation: UInt64 read FViolation;
    /// <summary>False once the read level fell behind a read secret already handed
    /// out.</summary>
    property ReadLevelsFollowed: Boolean read FReadLevelsFollowed;
  end;

  /// <summary>A client and a server session exchanging CRYPTO data in memory, with no
  /// packets.</summary>
  TSupportQuicTlsPair = class(TObject)
  strict private
  var
    FClientSession: IQuicTlsClientSession;
    FServerSession: IQuicTlsServerSession;
    FClient, FServer: TSupportQuicTlsSide;
    procedure ContinueIfParked;
  public
  var
    /// <summary>The version and transport parameters the server answers the ClientHello pause
    /// with.</summary>
    ServerVersion: UInt32;
    ServerParameters: TBytes;
    /// <summary>False leaves the server parked at the ClientHello.</summary>
    ContinuePause: Boolean;
    /// <summary>When above zero, data is delivered in pieces of this size.</summary>
    ChunkSize: Int32;
    /// <summary>The pieces of one delivery arrive last first.</summary>
    Reversed: Boolean;

    constructor Create(const AClient: IQuicTlsClientSession;
      const AServer: IQuicTlsServerSession);
    destructor Destroy; override;
    procedure Start;
    /// <summary>Delivers what each side has pending; False when neither had anything.</summary>
    function Exchange: Boolean;
    /// <summary>Starts, then exchanges until nothing moves.</summary>
    procedure Run;
    /// <summary>Exchanges until nothing moves.</summary>
    procedure Settle;
    /// <summary>Delivers ADelivery to ASide, then continues a parked server.</summary>
    procedure Deliver(ASide: TSupportQuicTlsSide; const ADelivery: TSupportQuicTlsDelivery);

    property Client: TSupportQuicTlsSide read FClient;
    property Server: TSupportQuicTlsSide read FServer;
    property ClientSession: IQuicTlsClientSession read FClientSession;
    property ServerSession: IQuicTlsServerSession read FServerSession;
  end;

implementation

resourcestring
  SNoSuchOutput = 'no such TLS output';

const
  CryptoBufferLimit = 16384;
  MaxRounds = 32;

type
  TRecordingSession = class(TInterfacedObject, IQuicTlsSession)
  strict private
  var
    FInner: IQuicTlsSession;
    FOwner: IQuicTlsClientFactory;
    FSide: TQuicSide;
    FKept: Boolean;
  public
    constructor Create(AOwner: TSupportQuicRecordingTls; const AInner: IQuicTlsSession;
      ASide: TQuicSide);
    procedure Start;
    function ProvideData(ALevel: TQuicEncryptionLevel; const AData: TBytes;
      AOffset, ALength: Int32): TQuicTlsStatus;
    function TryNextOutput(out AOutput: TQuicTlsOutput): Boolean;
    function TryNextEvent(out AKind: TQuicTlsEventKind): Boolean;
    function ReadLevel: TQuicEncryptionLevel;
    function IsHandshakeComplete: Boolean;
    function TryGetPeerTransportParameters(out ABody: TBytes): Boolean;
    function NegotiatedApplicationProtocol: TBytes;
    function IsResumed: Boolean;
    function Failure: TQuicTlsFailure;
    function PeerCertificates: TArray<TBytes>;
    function PeerOcspStaple: TBytes;
    procedure Abort(const AReason: string);
  end;

  TRecordingClientSession = class(TRecordingSession, IQuicTlsClientSession)
  strict private
  var
    FClient: IQuicTlsClientSession;
  public
    constructor Create(AOwner: TSupportQuicRecordingTls; const AInner: IQuicTlsClientSession);
    function OfferedResumptionData: TBytes;
    procedure SetResumptionData(const AData: TBytes);
    function IsEarlyDataOffered: Boolean;
    procedure SetNegotiatedVersion(AVersion: UInt32);
  end;

  TRecordingServerSession = class(TRecordingSession, IQuicTlsServerSession)
  strict private
  var
    FServer: IQuicTlsServerSession;
  public
    constructor Create(AOwner: TSupportQuicRecordingTls; const AInner: IQuicTlsServerSession);
    function AwaitingClientHello: Boolean;
    function ServerName: string;
    procedure ContinueAfterClientHello(ANegotiatedVersion: UInt32;
      const ALocalTransportParameters: TBytes);
  end;

{ TRecordingSession }

constructor TRecordingSession.Create(AOwner: TSupportQuicRecordingTls;
  const AInner: IQuicTlsSession; ASide: TQuicSide);
begin
  inherited Create;
  FOwner := AOwner;
  FInner := AInner;
  FSide := ASide;
end;

procedure TRecordingSession.Start;
begin
  FInner.Start;
end;

function TRecordingSession.ProvideData(ALevel: TQuicEncryptionLevel; const AData: TBytes;
  AOffset, ALength: Int32): TQuicTlsStatus;
begin
  Result := FInner.ProvideData(ALevel, AData, AOffset, ALength);
end;

function TRecordingSession.TryNextOutput(out AOutput: TQuicTlsOutput): Boolean;
begin
  Result := FInner.TryNextOutput(AOutput);
  if Result then
    (FOwner as TSupportQuicRecordingTls).Note(FSide, AOutput);
end;

function TRecordingSession.TryNextEvent(out AKind: TQuicTlsEventKind): Boolean;
begin
  if FKept then
  begin
    FKept := False;
    AKind := TQuicTlsEventKind.EarlyDataRejected;
    Exit(True);
  end;
  Result := FInner.TryNextEvent(AKind);
  if Result and (AKind = TQuicTlsEventKind.EarlyDataRejected) and
    (FOwner as TSupportQuicRecordingTls).HoldEarlyDataRejection then
  begin
    FKept := True;
    Result := False;
  end;
end;

function TRecordingSession.ReadLevel: TQuicEncryptionLevel;
begin
  Result := FInner.ReadLevel;
end;

function TRecordingSession.IsHandshakeComplete: Boolean;
begin
  Result := FInner.IsHandshakeComplete;
end;

function TRecordingSession.TryGetPeerTransportParameters(out ABody: TBytes): Boolean;
begin
  Result := FInner.TryGetPeerTransportParameters(ABody);
end;

function TRecordingSession.NegotiatedApplicationProtocol: TBytes;
begin
  Result := FInner.NegotiatedApplicationProtocol;
end;

function TRecordingSession.IsResumed: Boolean;
begin
  Result := FInner.IsResumed;
end;

function TRecordingSession.Failure: TQuicTlsFailure;
begin
  Result := FInner.Failure;
end;

function TRecordingSession.PeerCertificates: TArray<TBytes>;
begin
  Result := FInner.PeerCertificates;
end;

function TRecordingSession.PeerOcspStaple: TBytes;
begin
  Result := FInner.PeerOcspStaple;
end;

procedure TRecordingSession.Abort(const AReason: string);
begin
  FInner.Abort(AReason);
end;

{ TRecordingClientSession }

constructor TRecordingClientSession.Create(AOwner: TSupportQuicRecordingTls;
  const AInner: IQuicTlsClientSession);
begin
  inherited Create(AOwner, AInner, TQuicSide.Client);
  FClient := AInner;
end;

function TRecordingClientSession.OfferedResumptionData: TBytes;
begin
  Result := FClient.OfferedResumptionData;
end;

procedure TRecordingClientSession.SetResumptionData(const AData: TBytes);
begin
  FClient.SetResumptionData(AData);
end;

function TRecordingClientSession.IsEarlyDataOffered: Boolean;
begin
  Result := FClient.IsEarlyDataOffered;
end;

procedure TRecordingClientSession.SetNegotiatedVersion(AVersion: UInt32);
begin
  FClient.SetNegotiatedVersion(AVersion);
end;

{ TRecordingServerSession }

constructor TRecordingServerSession.Create(AOwner: TSupportQuicRecordingTls;
  const AInner: IQuicTlsServerSession);
begin
  inherited Create(AOwner, AInner, TQuicSide.Server);
  FServer := AInner;
end;

function TRecordingServerSession.ServerName: string;
begin
  Result := FServer.ServerName;
end;

function TRecordingServerSession.AwaitingClientHello: Boolean;
begin
  Result := FServer.AwaitingClientHello;
end;

procedure TRecordingServerSession.ContinueAfterClientHello(ANegotiatedVersion: UInt32;
  const ALocalTransportParameters: TBytes);
begin
  FServer.ContinueAfterClientHello(ANegotiatedVersion, ALocalTransportParameters);
end;

{ TSupportQuicRecordingTls }

constructor TSupportQuicRecordingTls.Create(const AClient: IQuicTlsClientFactory;
  const AServer: IQuicTlsServerFactory);
begin
  inherited Create;
  FClient := AClient;
  FServer := AServer;
end;

procedure TSupportQuicRecordingTls.Note(ASide: TQuicSide; const AOutput: TQuicTlsOutput);
begin
  if (AOutput.Kind <> TQuicTlsOutputKind.WriteSecret) or
    (AOutput.Level <> TQuicEncryptionLevel.Application) then
    Exit;
  WriteSecrets[ASide] := AOutput.Secret;
  Suite := AOutput.CipherSuite;
end;

function TSupportQuicRecordingTls.CreateSession(AOriginalVersion: UInt32;
  const AServerName: string;
  const ALocalTransportParameters: TBytes): IQuicTlsClientSession;
var
  LInner: IQuicTlsClientSession;
begin
  LInner := FClient.CreateSession(AOriginalVersion, AServerName, ALocalTransportParameters);
  Result := TRecordingClientSession.Create(Self, LInner) as IQuicTlsClientSession;
end;

function TSupportQuicRecordingTls.CreateSession(
  const AEarlyDataContext: TBytes): IQuicTlsServerSession;
var
  LInner: IQuicTlsServerSession;
begin
  LInner := FServer.CreateSession(AEarlyDataContext);
  Result := TRecordingServerSession.Create(Self, LInner) as IQuicTlsServerSession;
end;

{ TSupportQuicTls }

class function TSupportQuicTls.Field(const AFile, AName: string): TBytes;
var
  LFields: TStringList;
begin
  LFields := TStringList.Create;
  try
    LFields.LoadFromFile(TSupportQuicResourceLoader.ResourcePath(AFile));
    Result := TDataEncoding.HexDecode(LFields.Values[AName]);
  finally
    LFields.Free;
  end;
end;

class function TSupportQuicTls.Alpn: TArray<TBytes>;
begin
  // "hq-test"
  Result := TArray<TBytes>.Create(TBytes.Create($68, $71, $2D, $74, $65, $73, $74));
end;

class function TSupportQuicTls.Credential(const AFile: string): TTlsCredential;
begin
  if AFile = OcspStapling then
  begin
    Result.CertificateChain := TArray<TBytes>.Create(Field(AFile, 'leaf_cert'),
      Field(AFile, 'issuer_cert'));
    Result.OcspStaple := Field(AFile, 'ocsp_good');
  end
  else
    Result.CertificateChain := TArray<TBytes>.Create(Field(AFile, 'leaf_cert'));
  Result.PrivateKey := TSupportQuicCrypto.Crypto.Signing.ImportSigningKey(
    Field(AFile, 'leaf_key'), nil);
end;

class function TSupportQuicTls.ClientBuilder(const AFile: string): ITlsClientConfigBuilder;
var
  LPreset: ITlsConfigBuilder;
  LVerification: IServerVerificationBuilder;
begin
  LPreset := TTlsPresets.Hardened(TSupportQuicCrypto.Crypto, TDefaultPkixProvider.Shared);
  Result := LPreset.Client;
  LVerification := TServerVerification.WebPki(Field(AFile, 'root_cert'));
  Result.WithServerVerification(LVerification.Build);
  Result.WithAlpnProtocols(Alpn);
end;

class function TSupportQuicTls.ServerBuilder(const AFile: string): ITlsServerConfigBuilder;
var
  LPreset: ITlsConfigBuilder;
begin
  LPreset := TTlsPresets.Hardened(TSupportQuicCrypto.Crypto, TDefaultPkixProvider.Shared);
  Result := LPreset.Server;
  Result.WithCredential(Credential(AFile));
  Result.WithAlpnProtocols(Alpn);
end;

class function TSupportQuicTls.ResumingClientFactory: IQuicTlsClientFactory;
var
  LBuilder: ITlsClientConfigBuilder;
begin
  LBuilder := ClientBuilder(EcP256Chain);
  LBuilder.WithSessionCache(TInMemorySessionCache.Create as ISessionCache);
  Result := ClientFactory(LBuilder);
end;

class function TSupportQuicTls.EarlyDataClientFactory: IQuicTlsClientFactory;
var
  LBuilder: ITlsClientConfigBuilder;
begin
  LBuilder := ClientBuilder(EcP256Chain);
  LBuilder.WithSessionCache(TInMemorySessionCache.Create as ISessionCache);
  LBuilder.Tls13.WithEarlyData(True);
  Result := ClientFactory(LBuilder);
end;

class function TSupportQuicTls.EarlyDataServerFactory: IQuicTlsServerFactory;
var
  LBuilder: ITlsServerConfigBuilder;
begin
  LBuilder := ServerBuilder(EcP256Chain);
  // any value below 1 MiB turns 0-RTT on; the tickets carry the QUIC value
  LBuilder.Tls13.WithEarlyData($FFFF);
  Result := ServerFactory(LBuilder);
end;

class function TSupportQuicTls.EarlyDataSetup: TSupportQuicSetup;
begin
  Result := NewSetup(EarlyDataClientFactory, EarlyDataServerFactory);
  Result.EarlyData := True;
end;

class function TSupportQuicTls.UnreachableLiveRevocation(
  APosture: TRevocationPosture): TLiveRevocationChecker;
begin
  Result := TLiveRevocationChecker.Create(TDefaultPkixProvider.Shared,
    TSystemClock.Create as ITlsClock, TSystemMonotonicClock.Create as ITlsMonotonicClock,
    TSupportQuicUnreachableFetcher.Create as IHttpFetcher, APosture, TLiveRevocationMethod.Ocsp,
    0);
end;

class function TSupportQuicTls.NoCommonSignatureSetup: TSupportQuicSetup;
var
  LClient: ITlsClientConfigBuilder;
begin
  LClient := ClientBuilder(EcP256Chain);
  LClient.WithSignatureSchemes(TSignatureSchemeRegistry.CreateDefaultRestricted(
    TArray<TSignatureScheme>.Create(TSignatureScheme.RSA_PSS_RSAE_SHA256)));
  Result := NewSetup(ClientFactory(LClient), ServerFactory(ServerBuilder(EcP256Chain)));
end;

class function TSupportQuicTls.NoProtocolSetup: TSupportQuicSetup;
var
  LPreset: ITlsConfigBuilder;
  LServer: ITlsServerConfigBuilder;
begin
  LPreset := TTlsPresets.Hardened(TSupportQuicCrypto.Crypto, TDefaultPkixProvider.Shared);
  LServer := LPreset.Server;
  LServer.WithCredential(Credential(EcP256Chain));
  Result := NewSetup(ClientFactory(ClientBuilder(EcP256Chain)), ServerFactory(LServer));
end;

class function TSupportQuicTls.HelloRetrySetup(AWithProtocol: Boolean): TSupportQuicSetup;
var
  LPreset: ITlsConfigBuilder;
  LClient: ITlsClientConfigBuilder;
  LServer: ITlsServerConfigBuilder;
begin
  // the client sends a key share for the first group alone
  LClient := ClientBuilder(EcP256Chain);
  LClient.WithPreferredGroups(TArray<UInt16>.Create(TNamedGroupCatalog.X25519,
    TNamedGroupCatalog.Secp256r1));
  LPreset := TTlsPresets.Hardened(TSupportQuicCrypto.Crypto, TDefaultPkixProvider.Shared);
  LServer := LPreset.Server;
  LServer.WithCredential(Credential(EcP256Chain));
  if AWithProtocol then
    LServer.WithAlpnProtocols(Alpn);
  LServer.WithPreferredGroups(TArray<UInt16>.Create(TNamedGroupCatalog.Secp256r1));
  Result := NewSetup(ClientFactory(LClient), ServerFactory(LServer));
end;

class function TSupportQuicTls.HelloRetryEarlyDataSetup(
  out ARetryServer: IQuicTlsServerFactory): TSupportQuicSetup;
var
  LKeys: ISessionTicketKeyManager;
  LReplay: IAntiReplayStrategy;
  LClient: ITlsClientConfigBuilder;
  LFirst, LRetry: ITlsServerConfigBuilder;
begin
  LKeys := TStekTicketKeyManager.Create(TSupportQuicCrypto.Crypto.Primitives.GetRandom)
    as ISessionTicketKeyManager;
  LReplay := TStrikeRegisterAntiReplay.Create as IAntiReplayStrategy;
  LClient := ClientBuilder(EcP256Chain);
  LClient.WithPreferredGroups(TArray<UInt16>.Create(TNamedGroupCatalog.X25519,
    TNamedGroupCatalog.Secp256r1));
  LClient.WithSessionCache(TInMemorySessionCache.Create as ISessionCache);
  LClient.Tls13.WithEarlyData(True);
  LFirst := ServerBuilder(EcP256Chain);
  LFirst.WithSessionTicketKeys(LKeys);
  LFirst.Tls13.WithEarlyData($FFFF).WithAntiReplay(LReplay);
  LRetry := ServerBuilder(EcP256Chain);
  LRetry.WithPreferredGroups(TArray<UInt16>.Create(TNamedGroupCatalog.Secp256r1));
  LRetry.WithSessionTicketKeys(LKeys);
  LRetry.Tls13.WithEarlyData($FFFF).WithAntiReplay(LReplay);
  ARetryServer := ServerFactory(LRetry);
  Result := NewSetup(ClientFactory(LClient), ServerFactory(LFirst));
  Result.EarlyData := True;
end;

{ TSupportQuicBareTls }

function TSupportQuicBareTls.CreateSession(AOriginalVersion: UInt32;
  const AServerName: string; const ALocalTransportParameters: TBytes): IQuicTlsClientSession;
var
  LEngine: ITls13HandshakeEngine;
begin
  LEngine := TTlsEngineFactory.CreateTls13HandshakeClientEngine(
    TSupportQuicTls.ClientBuilder(TSupportQuicTls.EcP256Chain).Build, AServerName, nil, 0);
  Result := TDefaultQuicTlsClientSession.Create(LEngine, 0) as IQuicTlsClientSession;
end;

function TSupportQuicBareTls.CreateSession(
  const AEarlyDataContext: TBytes): IQuicTlsServerSession;
var
  LEngine: ITls13HandshakeEngine;
begin
  LEngine := TTlsEngineFactory.CreateTls13HandshakeServerEngine(
    TSupportQuicTls.ServerBuilder(TSupportQuicTls.EcP256Chain).Build, nil, 0, nil);
  Result := TDefaultQuicTlsServerSession.Create(LEngine, 0) as IQuicTlsServerSession;
end;

class function TSupportQuicTls.RootCertificate(const AFile: string): TBytes;
begin
  Result := Field(AFile, 'root_cert');
end;

class function TSupportQuicTls.ParkingClientSetup(ADeadlineMs: Cardinal;
  ALive: Boolean): TSupportQuicSetup;
var
  LClient: ITlsClientConfigBuilder;
  LVerification: IServerVerificationBuilder;
begin
  LClient := ClientBuilder(EcP256Chain);
  if ALive then
  begin
    LVerification := TServerVerification.WebPki(RootCertificate(EcP256Chain));
    LVerification.WithRevocation(TRevocationPosture.Hard);
    LClient.WithServerVerification(LVerification.Build);
    LClient.WithLiveRevocationVerdict(ADeadlineMs);
  end
  else
    LClient.WithAsyncCertificateVerdict(ADeadlineMs);
  Result := NewSetup(ClientFactory(LClient), ServerFactory(ServerBuilder(EcP256Chain)));
end;

class function TSupportQuicTls.ParkingServerSetup(
  ADeadlineMs: Cardinal): TSupportQuicSetup;
var
  LClient: ITlsClientConfigBuilder;
  LServer: ITlsServerConfigBuilder;
  LVerification: IClientVerificationBuilder;
begin
  LClient := ClientBuilder(EcP256Chain);
  LClient.WithCredential(Credential(ClientAuthChain));
  LServer := ServerBuilder(EcP256Chain);
  LVerification := TClientVerification.WebPki(RootCertificate(ClientAuthChain));
  LServer.WithClientVerification(LVerification.Build);
  LServer.WithPeerAuth(TClientAuthMode.Required);
  LServer.WithAsyncCertificateVerdict(ADeadlineMs);
  Result := NewSetup(ClientFactory(LClient), ServerFactory(LServer));
end;

class function TSupportQuicTls.UnreachableSoftResolver: IQuicPeerVerdictResolver;
var
  LChecker: TLiveRevocationChecker;
begin
  LChecker := UnreachableLiveRevocation(TRevocationPosture.Soft);
  Result := TQuicLib.VerdictResolver(LChecker.ResolveVerdict, LChecker);
end;

class function TSupportQuicTls.ClientFactory(
  const ABuilder: ITlsClientConfigBuilder): IQuicTlsClientFactory;
begin
  Result := TDefaultQuicTlsClientFactory.Create(ABuilder.Build) as IQuicTlsClientFactory;
end;

class function TSupportQuicTls.ServerFactory(
  const ABuilder: ITlsServerConfigBuilder): IQuicTlsServerFactory;
begin
  Result := TDefaultQuicTlsServerFactory.Create(ABuilder.Build) as IQuicTlsServerFactory;
end;

class procedure TSupportQuicTls.Factories(const ASuites: TArray<UInt16>;
  out AClient: IQuicTlsClientFactory; out AServer: IQuicTlsServerFactory);
var
  LClient: ITlsClientConfigBuilder;
  LServer: ITlsServerConfigBuilder;
begin
  LClient := ClientBuilder(EcP256Chain);
  LServer := ServerBuilder(EcP256Chain);
  if System.Length(ASuites) > 0 then
  begin
    LClient.WithCipherSuiteList(ASuites);
    LServer.WithCipherSuiteList(ASuites);
  end;
  AClient := ClientFactory(LClient);
  AServer := ServerFactory(LServer);
end;

class function TSupportQuicTls.NewSetup: TSupportQuicSetup;
begin
  Result := NewSetup(ClientFactory(ClientBuilder(EcP256Chain)),
    ServerFactory(ServerBuilder(EcP256Chain)));
end;

class function TSupportQuicTls.NewSetup(const AClient: IQuicTlsClientFactory;
  const AServer: IQuicTlsServerFactory): TSupportQuicSetup;
begin
  Result := TSupportQuicSetup.Create(TSupportQuicCrypto.Provider, AClient, AServer);
end;

{ TSupportQuicUnreachableFetcher }

function TSupportQuicUnreachableFetcher.Get(const AUrl: string; ATimeoutMs: Cardinal;
  AMaxBytes: Int32; out AResponse: TBytes): Boolean;
begin
  AResponse := nil;
  Result := False;
end;

function TSupportQuicUnreachableFetcher.Post(const AUrl, AContentType: string;
  const ABody: TBytes; ATimeoutMs: Cardinal; AMaxBytes: Int32; out AResponse: TBytes): Boolean;
begin
  AResponse := nil;
  Result := False;
end;

{ TSupportQuicTlsSide }

constructor TSupportQuicTlsSide.Create(const ASession: IQuicTlsSession);
begin
  inherited Create;
  FSession := ASession;
  FStreams := TCryptoStreams.Create(CryptoBufferLimit);
  FOutputs := TList<TQuicTlsOutput>.Create;
  FOutbox := TList<TSupportQuicTlsDelivery>.Create;
  FEvents := TList<TQuicTlsEventKind>.Create;
  FReadLevelsFollowed := True;
  FHighestReadSecret := TQuicEncryptionLevel.Initial;
end;

destructor TSupportQuicTlsSide.Destroy;
begin
  FEvents.Free;
  FOutbox.Free;
  FOutputs.Free;
  FStreams.Free;
  inherited Destroy;
end;

procedure TSupportQuicTlsSide.Drain;
var
  LOutput: TQuicTlsOutput;
  LDelivery: TSupportQuicTlsDelivery;
  LKind: TQuicTlsEventKind;
  LVerdict: UInt64;
  LReadLevel: TQuicEncryptionLevel;
begin
  // the read level moves as a read secret is queued, before the host takes it
  LReadLevel := FSession.ReadLevel;
  while FSession.TryNextOutput(LOutput) do
  begin
    FOutputs.Add(LOutput);
    case LOutput.Kind of
      TQuicTlsOutputKind.HandshakeData:
        begin
          LDelivery.Level := LOutput.Level;
          LDelivery.Offset := FSendOffsets[LOutput.Level];
          LDelivery.Data := LOutput.Data;
          Inc(FSendOffsets[LOutput.Level], UInt64(System.Length(LOutput.Data)));
          FOutbox.Add(LDelivery);
        end;
      TQuicTlsOutputKind.ReadSecret:
        begin
          LVerdict := FStreams.CheckReadSecret(LOutput.Level);
          if FViolation = TQuicTransportErrorCodes.NoError then
            FViolation := LVerdict;
          if (LOutput.Level <> TQuicEncryptionLevel.EarlyData) and
            (LOutput.Level > FHighestReadSecret) then
            FHighestReadSecret := LOutput.Level;
        end;
    end;
  end;
  if (FHighestReadSecret > TQuicEncryptionLevel.Initial) and (LReadLevel <> FHighestReadSecret) then
    FReadLevelsFollowed := False;
  while FSession.TryNextEvent(LKind) do
    FEvents.Add(LKind);
end;

procedure TSupportQuicTlsSide.Receive(const ADelivery: TSupportQuicTlsDelivery);
var
  LVerdict: UInt64;
  LRun: TBytes;
  LLevel: TQuicEncryptionLevel;
begin
  LVerdict := FStreams.Receive(ADelivery.Level, FSession.ReadLevel, ADelivery.Offset,
    ADelivery.Data, 0, System.Length(ADelivery.Data));
  if LVerdict <> TQuicTransportErrorCodes.NoError then
  begin
    if FViolation = TQuicTransportErrorCodes.NoError then
      FViolation := LVerdict;
    Exit;
  end;
  LLevel := FSession.ReadLevel;
  while FStreams.TryTake(LLevel, LRun) do
  begin
    FSession.ProvideData(LLevel, LRun, 0, System.Length(LRun));
    LLevel := FSession.ReadLevel;
  end;
end;

function TSupportQuicTlsSide.TakeOutbox: TArray<TSupportQuicTlsDelivery>;
var
  LI: Int32;
begin
  Result := nil;
  SetLength(Result, FOutbox.Count);
  for LI := 0 to FOutbox.Count - 1 do
    Result[LI] := FOutbox[LI];
  FOutbox.Clear;
end;

function TSupportQuicTlsSide.Describe: string;
var
  LI: Int32;
  LOutput: TQuicTlsOutput;
  LItem: string;
begin
  Result := '';
  for LI := 0 to FOutputs.Count - 1 do
  begin
    LOutput := FOutputs[LI];
    case LOutput.Kind of
      TQuicTlsOutputKind.HandshakeData:
        LItem := 'D' + IntToStr(Ord(LOutput.Level));
      TQuicTlsOutputKind.ReadSecret:
        LItem := 'R' + IntToStr(Ord(LOutput.Level));
      TQuicTlsOutputKind.WriteSecret:
        LItem := 'W' + IntToStr(Ord(LOutput.Level));
    else
      LItem := 'C';
    end;
    if Result <> '' then
      Result := Result + ' ';
    Result := Result + LItem;
  end;
end;

function TSupportQuicTlsSide.HasOutput(AKind: TQuicTlsOutputKind;
  ALevel: TQuicEncryptionLevel): Boolean;
var
  LI: Int32;
begin
  Result := False;
  for LI := 0 to FOutputs.Count - 1 do
    if (FOutputs[LI].Kind = AKind) and (FOutputs[LI].Level = ALevel) then
      Exit(True);
end;

function TSupportQuicTlsSide.Output(AKind: TQuicTlsOutputKind;
  ALevel: TQuicEncryptionLevel): TQuicTlsOutput;
var
  LI: Int32;
begin
  for LI := 0 to FOutputs.Count - 1 do
    if (FOutputs[LI].Kind = AKind) and (FOutputs[LI].Level = ALevel) then
      Exit(FOutputs[LI]);
  raise Exception.CreateRes(@SNoSuchOutput);
end;

function TSupportQuicTlsSide.SecretBytes(AKind: TQuicTlsOutputKind;
  ALevel: TQuicEncryptionLevel): TBytes;
var
  LOutput: TQuicTlsOutput;
begin
  LOutput := Output(AKind, ALevel);
  Result := LOutput.Secret.ToBytes;
end;

function TSupportQuicTlsSide.Saw(AKind: TQuicTlsEventKind): Boolean;
begin
  Result := FEvents.IndexOf(AKind) >= 0;
end;

{ TSupportQuicTlsPair }

constructor TSupportQuicTlsPair.Create(const AClient: IQuicTlsClientSession;
  const AServer: IQuicTlsServerSession);
begin
  inherited Create;
  FClientSession := AClient;
  FServerSession := AServer;
  FClient := TSupportQuicTlsSide.Create(AClient);
  FServer := TSupportQuicTlsSide.Create(AServer);
  ServerVersion := TQuicVersions.V1;
  // max_idle_timeout 30000
  ServerParameters := TBytes.Create($01, $04, $80, $00, $75, $30);
  ContinuePause := True;
end;

destructor TSupportQuicTlsPair.Destroy;
begin
  FClient.Free;
  FServer.Free;
  inherited Destroy;
end;

procedure TSupportQuicTlsPair.ContinueIfParked;
begin
  if ContinuePause and FServerSession.AwaitingClientHello then
    FServerSession.ContinueAfterClientHello(ServerVersion, ServerParameters);
end;

procedure TSupportQuicTlsPair.Start;
begin
  FServerSession.Start;
  FClientSession.Start;
  FServer.Drain;
  FClient.Drain;
end;

procedure TSupportQuicTlsPair.Deliver(ASide: TSupportQuicTlsSide;
  const ADelivery: TSupportQuicTlsDelivery);
var
  LPiece: TSupportQuicTlsDelivery;
  LCount, LIndex, LI, LAt, LLength: Int32;
begin
  LLength := System.Length(ADelivery.Data);
  if (ChunkSize <= 0) or (LLength <= ChunkSize) then
  begin
    ASide.Receive(ADelivery);
    ContinueIfParked;
    ASide.Drain;
    Exit;
  end;
  LCount := (LLength + ChunkSize - 1) div ChunkSize;
  for LI := 0 to LCount - 1 do
  begin
    if Reversed then
      LIndex := LCount - 1 - LI
    else
      LIndex := LI;
    LAt := LIndex * ChunkSize;
    LPiece.Level := ADelivery.Level;
    LPiece.Offset := ADelivery.Offset + UInt64(LAt);
    LPiece.Data := Copy(ADelivery.Data, LAt, ChunkSize);
    ASide.Receive(LPiece);
    ContinueIfParked;
    ASide.Drain;
  end;
end;

function TSupportQuicTlsPair.Exchange: Boolean;
var
  LDeliveries: TArray<TSupportQuicTlsDelivery>;
  LI: Int32;
begin
  LDeliveries := FClient.TakeOutbox;
  Result := System.Length(LDeliveries) > 0;
  for LI := 0 to System.Length(LDeliveries) - 1 do
    Deliver(FServer, LDeliveries[LI]);
  LDeliveries := FServer.TakeOutbox;
  Result := Result or (System.Length(LDeliveries) > 0);
  for LI := 0 to System.Length(LDeliveries) - 1 do
    Deliver(FClient, LDeliveries[LI]);
end;

procedure TSupportQuicTlsPair.Settle;
var
  LI: Int32;
begin
  for LI := 1 to MaxRounds do
    if not Exchange then
      Break;
end;

procedure TSupportQuicTlsPair.Run;
begin
  Start;
  Settle;
end;

end.
