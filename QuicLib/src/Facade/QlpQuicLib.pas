{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicLib;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  TlpTlsLibExceptions,
  TlpAlpnProtocols,
  TlpDefaultCryptoProvider,
  TlpDefaultPkixProvider,
  TlpTlsPresets,
  TlpITlsConfig,
  TlpITlsConfigBuilder,
  TlpICertificateVerifierSource,
  TlpCertificateVerifierSource,
  TlpTlsCredential,
  TlpISession,
  TlpInMemorySessionCache,
  TlpTrustPolicy,
  TlpTlsAlert,
  QlpQuicExceptions,
  QlpIQuicCryptoProvider,
  QlpDefaultQuicCryptoProvider,
  QlpQuicTlsTypes,
  QlpIQuicTls,
  QlpDefaultQuicTls,
  QlpIQuicPeerVerdict,
  QlpIQuicTraceSink,
  QlpIQuicConfig,
  QlpQuicConfigTypes,
  QlpQuicConfigBuilders;

type
  /// <summary>The optional parts of TQuicLib's configurations. Start from Default.</summary>
  TQuicLibOptions = record
    /// <summary>0-RTT: a client attempts it on a resumed connection, a server accepts it. What
    /// is sent before the handshake completes can be replayed (RFC 9001 9.2), under TlsLib's
    /// default anti-replay. The core's IQuicStreams.Read returns it like any other, marked only
    /// by EarlyDataEnd; a QuicLib.Net server's IQuicNetStream.Read waits for the handshake, and
    /// ReadEarlyData sets it apart. Off.</summary>
    EarlyData: Boolean;
    /// <summary>The transport settings; nil for the defaults.</summary>
    Transport: IQuicTransportConfig;
    /// <summary>The trace sink factory of the endpoint, TQlog.Directory for qlog files; nil for
    /// none.</summary>
    Trace: IQuicTraceSinkFactory;
    class function Default: TQuicLibOptions; static;
  end;

  /// <summary>
  /// QuicLib configurations over TlsLib's default providers and the default backends: TLS 1.3
  /// only, with resumption, and with 0-RTT only when asked for. One crypto provider serves the
  /// TLS configuration and packet protection. TQuicLibOptions holds what can be chosen; for
  /// anything else, build the configurations by hand.
  /// </summary>
  TQuicLib = class sealed(TObject)
  strict private
    class function NewEndpointConfig(const ACrypto: IQuicCryptoProvider;
      const ATrace: IQuicTraceSinkFactory): IQuicEndpointConfig; static;
    class function AlpnBytes(const AAlpn: TArray<string>): TArray<TBytes>; static;
  public
    /// <summary>
    /// A client that verifies servers against ATrustAnchors (a PEM bundle, or one DER
    /// certificate) and the name it connects to, offers AAlpn, and resumes from an in-memory
    /// session cache of its own, so reuse the setup for every connection that should resume.
    /// Raises EQuicArgumentException for no protocol, a protocol name that is empty, not ASCII,
    /// over 255 bytes or given twice, for names that with one length byte each take over
    /// 16384 bytes, and for trust anchors TlsLib cannot read.
    /// </summary>
    class function NewClient(const ATrustAnchors: TBytes;
      const AAlpn: TArray<string>): TQuicClientSetup; overload; static;
    class function NewClient(const ATrustAnchors: TBytes; const AAlpn: TArray<string>;
      const AOptions: TQuicLibOptions): TQuicClientSetup; overload; static;
    /// <summary>
    /// A server that presents ACertificateChain (leaf first) with APrivateKey (unencrypted),
    /// each PEM or DER, selects from AAlpn, and issues tickets under TlsLib's default keys. For
    /// an encrypted key or a PKCS#12 file, build the configuration by hand. Raises as NewClient
    /// does for AAlpn, and EQuicArgumentException for a chain or key TlsLib cannot use.
    /// </summary>
    class function NewServer(const ACertificateChain, APrivateKey: TBytes;
      const AAlpn: TArray<string>): TQuicServerSetup; overload; static;
    class function NewServer(const ACertificateChain, APrivateKey: TBytes;
      const AAlpn: TArray<string>; const AOptions: TQuicLibOptions): TQuicServerSetup;
      overload; static;
    /// <summary>A TlsLib resolver as a QuicLib one, which frees AOwner, the object behind the
    /// method, with its last reference. Raises EQuicArgumentException for a nil argument; AOwner
    /// is then not freed.</summary>
    class function VerdictResolver(const AResolver: TCertificateVerdictResolver;
      const AOwner: TObject): IQuicPeerVerdictResolver; overload; static;
    /// <summary>The same without an owner: the object behind the method must outlive every
    /// thread that resolves.</summary>
    class function VerdictResolver(
      const AResolver: TCertificateVerdictResolver): IQuicPeerVerdictResolver; overload; static;
  end;

implementation

const
  // any value below 1 MiB turns 0-RTT on; the tickets carry the QUIC value
  ServerEarlyDataEnabled = $FFFF;

resourcestring
  SNoApplicationProtocol = 'at least one application protocol is required (RFC 9001 8.1)';
  SBadProtocols = 'the application protocol names could not be used: %s';
  SBadTrustAnchors = 'the trust anchors could not be used: %s';
  SBadClientTls = 'the client TLS settings could not be used: %s';
  SBadServerTls = 'the server TLS settings could not be used: %s';
  SBadCredential = 'the certificate chain or private key could not be used: %s';
  SNilResolver = 'a resolver and, for the owning form, its owner are required';

type
  TQuicTlsLibVerdictResolver = class sealed(TInterfacedObject, IQuicPeerVerdictResolver)
  strict private
  var
    FResolver: TCertificateVerdictResolver;
    FOwner: TObject;
  public
    constructor Create(const AResolver: TCertificateVerdictResolver; const AOwner: TObject);
    destructor Destroy; override;
    function Resolve(const AContext: TQuicPeerVerdictContext; out AAlert: Byte): Boolean;
  end;

{ TQuicLibOptions }

class function TQuicLibOptions.Default: TQuicLibOptions;
begin
  Result := System.Default(TQuicLibOptions);
end;

{ TQuicTlsLibVerdictResolver }

constructor TQuicTlsLibVerdictResolver.Create(const AResolver: TCertificateVerdictResolver;
  const AOwner: TObject);
begin
  inherited Create;
  FResolver := AResolver;
  FOwner := AOwner;
end;

destructor TQuicTlsLibVerdictResolver.Destroy;
begin
  FOwner.Free;
  inherited Destroy;
end;

function TQuicTlsLibVerdictResolver.Resolve(const AContext: TQuicPeerVerdictContext;
  out AAlert: Byte): Boolean;
var
  LContext: TCertificateVerdictContext;
  LDescription: TTlsAlertDescription;
begin
  if AContext.VerifyingClient then
    LContext.PeerRole := TPeerRole.Client
  else
    LContext.PeerRole := TPeerRole.Server;
  LContext.Chain := AContext.Chain;
  LContext.ValidatedPath := AContext.ValidatedPath;
  LContext.HostName := AContext.HostName;
  LContext.OcspStaple := AContext.OcspStaple;
  LContext.DeadlineMs := Cardinal(AContext.DeadlineMs);
  case AContext.RevocationPosture of
    TQuicRevocationPosture.Hard:
      LContext.RevocationPosture := TRevocationPosture.Hard;
    TQuicRevocationPosture.Off:
      LContext.RevocationPosture := TRevocationPosture.Off;
  else
    LContext.RevocationPosture := TRevocationPosture.Soft;
  end;
  LDescription := TTlsAlertDescription.CertificateUnknown;
  Result := FResolver(LContext, LDescription);
  AAlert := LDescription.ToByte;
end;

{ TQuicLib }

class function TQuicLib.VerdictResolver(const AResolver: TCertificateVerdictResolver;
  const AOwner: TObject): IQuicPeerVerdictResolver;
begin
  if (not Assigned(AResolver)) or (AOwner = nil) then
    raise EQuicArgumentException.CreateRes(@SNilResolver);
  Result := TQuicTlsLibVerdictResolver.Create(AResolver, AOwner);
end;

class function TQuicLib.VerdictResolver(
  const AResolver: TCertificateVerdictResolver): IQuicPeerVerdictResolver;
begin
  if not Assigned(AResolver) then
    raise EQuicArgumentException.CreateRes(@SNilResolver);
  Result := TQuicTlsLibVerdictResolver.Create(AResolver, nil);
end;

class function TQuicLib.NewEndpointConfig(const ACrypto: IQuicCryptoProvider;
  const ATrace: IQuicTraceSinkFactory): IQuicEndpointConfig;
var
  LBuilder: IQuicEndpointConfigBuilder;
begin
  LBuilder := TQuicEndpointConfigBuilder.Create(ACrypto) as IQuicEndpointConfigBuilder;
  if ATrace <> nil then
    LBuilder.WithTrace(ATrace);
  Result := LBuilder.Build;
end;

class function TQuicLib.AlpnBytes(const AAlpn: TArray<string>): TArray<TBytes>;
begin
  if System.Length(AAlpn) = 0 then
    raise EQuicArgumentException.CreateRes(@SNoApplicationProtocol);
  try
    Result := TAlpnProtocols.FromText(AAlpn);
  except
    on E: EBaseTlsLibException do
      raise EQuicArgumentException.CreateResFmt(@SBadProtocols, [E.Message]);
  end;
end;

class function TQuicLib.NewClient(const ATrustAnchors: TBytes;
  const AAlpn: TArray<string>): TQuicClientSetup;
begin
  Result := NewClient(ATrustAnchors, AAlpn, TQuicLibOptions.Default);
end;

class function TQuicLib.NewClient(const ATrustAnchors: TBytes; const AAlpn: TArray<string>;
  const AOptions: TQuicLibOptions): TQuicClientSetup;
var
  LProtocols: TArray<TBytes>;
  LPreset: ITlsConfigBuilder;
  LTlsBuilder: ITlsClientConfigBuilder;
  LVerification: IServerVerificationBuilder;
  LTlsConfig: ITlsClientConfig;
  LTls: IQuicTlsClientFactory;
  LQuicCrypto: IQuicCryptoProvider;
  LBuilder: IQuicClientConfigBuilder;
begin
  LProtocols := AlpnBytes(AAlpn);
  LPreset := TTlsPresets.Hardened(TDefaultCryptoProvider.Shared, TDefaultPkixProvider.Shared);
  LTlsBuilder := LPreset.Client;
  try
    LTlsBuilder.WithAlpnProtocols(LProtocols);
  except
    on E: EBaseTlsLibException do
      raise EQuicArgumentException.CreateResFmt(@SBadProtocols, [E.Message]);
  end;
  try
    LVerification := TServerVerification.WebPki(ATrustAnchors);
    LTlsBuilder.WithServerVerification(LVerification.Build);
  except
    on E: EBaseTlsLibException do
      raise EQuicArgumentException.CreateResFmt(@SBadTrustAnchors, [E.Message]);
  end;
  try
    LTlsBuilder.WithSessionCache(TInMemorySessionCache.Create as ISessionCache);
    LTlsBuilder.Tls13.WithEarlyData(AOptions.EarlyData);
    LTlsConfig := LTlsBuilder.Build;
  except
    on E: EBaseTlsLibException do
      raise EQuicArgumentException.CreateResFmt(@SBadClientTls, [E.Message]);
  end;
  LTls := TDefaultQuicTlsClientFactory.Create(LTlsConfig) as IQuicTlsClientFactory;
  LQuicCrypto := TDefaultQuicCryptoProvider.Create(LTlsConfig.Crypto) as IQuicCryptoProvider;
  LBuilder := TQuicClientConfigBuilder.Create(LTls) as IQuicClientConfigBuilder;
  if AOptions.Transport <> nil then
    LBuilder.WithTransport(AOptions.Transport);
  Result := TQuicClientSetup.Create(NewEndpointConfig(LQuicCrypto, AOptions.Trace),
    LBuilder.Build);
end;

class function TQuicLib.NewServer(const ACertificateChain, APrivateKey: TBytes;
  const AAlpn: TArray<string>): TQuicServerSetup;
begin
  Result := NewServer(ACertificateChain, APrivateKey, AAlpn, TQuicLibOptions.Default);
end;

class function TQuicLib.NewServer(const ACertificateChain, APrivateKey: TBytes;
  const AAlpn: TArray<string>; const AOptions: TQuicLibOptions): TQuicServerSetup;
var
  LProtocols: TArray<TBytes>;
  LPreset: ITlsConfigBuilder;
  LTlsBuilder: ITlsServerConfigBuilder;
  LTlsConfig: ITlsServerConfig;
  LTls: IQuicTlsServerFactory;
  LQuicCrypto: IQuicCryptoProvider;
  LBuilder: IQuicServerConfigBuilder;
begin
  LProtocols := AlpnBytes(AAlpn);
  LPreset := TTlsPresets.Hardened(TDefaultCryptoProvider.Shared, TDefaultPkixProvider.Shared);
  LTlsBuilder := LPreset.Server;
  try
    LTlsBuilder.WithAlpnProtocols(LProtocols);
  except
    on E: EBaseTlsLibException do
      raise EQuicArgumentException.CreateResFmt(@SBadProtocols, [E.Message]);
  end;
  try
    LTlsBuilder.WithCredential(TTlsCredential.Load(TDefaultCryptoProvider.Shared,
      TDefaultPkixProvider.Shared, ACertificateChain, APrivateKey));
  except
    on E: EBaseTlsLibException do
      raise EQuicArgumentException.CreateResFmt(@SBadCredential, [E.Message]);
  end;
  try
    if AOptions.EarlyData then
      LTlsBuilder.Tls13.WithEarlyData(ServerEarlyDataEnabled);
    LTlsConfig := LTlsBuilder.Build;
  except
    on E: EBaseTlsLibException do
      raise EQuicArgumentException.CreateResFmt(@SBadServerTls, [E.Message]);
  end;
  LTls := TDefaultQuicTlsServerFactory.Create(LTlsConfig) as IQuicTlsServerFactory;
  LQuicCrypto := TDefaultQuicCryptoProvider.Create(LTlsConfig.Crypto) as IQuicCryptoProvider;
  LBuilder := TQuicServerConfigBuilder.Create(LTls) as IQuicServerConfigBuilder;
  LBuilder.WithEarlyData(AOptions.EarlyData);
  if AOptions.Transport <> nil then
    LBuilder.WithTransport(AOptions.Transport);
  Result := TQuicServerSetup.Create(NewEndpointConfig(LQuicCrypto, AOptions.Trace),
    LBuilder.Build);
end;

end.
