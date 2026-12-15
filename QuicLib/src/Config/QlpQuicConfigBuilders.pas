{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicConfigBuilders;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicVarInt,
  QlpQuicVersions,
  QlpVersionCrypto,
  QlpQuicFrameTypes,
  QlpQuicFrame,
  QlpCryptoStreams,
  QlpIQuicCryptoProvider,
  QlpIQuicTls,
  QlpICongestionController,
  QlpCubicController,
  QlpRttEstimator,
  QlpIQuicTraceSink,
  QlpQuicPacketHeader,
  QlpIQuicSecretBuffer,
  QlpQuicSecretBuffer,
  QlpQuicSecureMemory,
  QlpIQuicWallClock,
  QlpQuicSystemWallClock,
  QlpIConnectionIdGenerator,
  QlpRandomConnectionIdGenerator,
  QlpITokenCodec,
  QlpTokenCodec,
  QlpITokenLog,
  QlpTokenLog,
  QlpITokenStore,
  QlpTokenStore,
  QlpStatelessReset,
  QlpQuicTransportParameters,
  QlpQuicEndpointTypes,
  QlpIQuicConfig;

type
  TQuicTransportConfigBuilder = class sealed(TInterfacedObject, IQuicTransportConfigBuilder)
  strict private
  var
    FConnectionWindow, FStreamWindow, FMaxStreamsBidi, FMaxStreamsUni: UInt64;
    FMaxIdleTimeoutMs, FAckDelayExponent, FMaxAckDelayMs, FActiveConnectionIdLimit: UInt64;
    FInitialRttMs, FKeepAliveIntervalMs, FVerdictDeadlineMs: UInt64;
    FSendBufferLimit, FMaxDatagramFrameSize: UInt64;
    FCryptoBufferLimit, FMaxBufferedEarlyPackets: Int32;
    FDatagramSendBufferSize, FDatagramReceiveBufferSize: Int32;
    FCongestion: ICongestionControllerFactory;
    FPacing: Boolean;
    class procedure CheckRange(AValue, ALow, AHigh: UInt64; const AName: string); static;
  public
    constructor Create;
    function WithConnectionWindow(AValue: UInt64): IQuicTransportConfigBuilder;
    function WithStreamWindow(AValue: UInt64): IQuicTransportConfigBuilder;
    function WithMaxStreamsBidi(AValue: UInt64): IQuicTransportConfigBuilder;
    function WithMaxStreamsUni(AValue: UInt64): IQuicTransportConfigBuilder;
    function WithSendBufferLimit(AValue: UInt64): IQuicTransportConfigBuilder;
    function WithMaxIdleTimeoutMs(AValue: UInt64): IQuicTransportConfigBuilder;
    function WithInitialRttMs(AValue: UInt64): IQuicTransportConfigBuilder;
    function WithAckDelayExponent(AValue: UInt64): IQuicTransportConfigBuilder;
    function WithMaxAckDelayMs(AValue: UInt64): IQuicTransportConfigBuilder;
    function WithActiveConnectionIdLimit(AValue: UInt64): IQuicTransportConfigBuilder;
    function WithCryptoBufferLimit(AValue: Int32): IQuicTransportConfigBuilder;
    function WithCongestion(
      const AFactory: ICongestionControllerFactory): IQuicTransportConfigBuilder;
    function WithPacing(AEnabled: Boolean): IQuicTransportConfigBuilder;
    function WithVerdictDeadlineMs(AValue: UInt64): IQuicTransportConfigBuilder;
    function WithMaxBufferedEarlyPackets(AValue: Int32): IQuicTransportConfigBuilder;
    function WithKeepAliveIntervalMs(AValue: UInt64): IQuicTransportConfigBuilder;
    function WithMaxDatagramFrameSize(AValue: UInt64): IQuicTransportConfigBuilder;
    function WithDatagramSendBufferSize(AValue: Int32): IQuicTransportConfigBuilder;
    function WithDatagramReceiveBufferSize(AValue: Int32): IQuicTransportConfigBuilder;
    function Build: IQuicTransportConfig;
  end;

  TQuicEndpointConfigBuilder = class sealed(TInterfacedObject, IQuicEndpointConfigBuilder)
  strict private
  var
    FCrypto: IQuicCryptoProvider;
    FVersions: TArray<UInt32>;
    FTrace: IQuicTraceSinkFactory;
    FMaxReceiveUdpPayloadSize: Int32;
    FPathMtu: TQuicPathMtuSettings;
    FGreaseQuicBit: Boolean;
    FGenerator: IConnectionIdGeneratorFactory;
    FResetKey: IQuicSecretBuffer;
    FWallClock: IQuicWallClock;
    FTokenStore: ITokenStoreFactory;
  public
    /// <summary>Raises EQuicArgumentException for a nil provider.</summary>
    constructor Create(const ACrypto: IQuicCryptoProvider);
    function WithSupportedVersions(const AVersions: TArray<UInt32>): IQuicEndpointConfigBuilder;
    function WithTrace(const AFactory: IQuicTraceSinkFactory): IQuicEndpointConfigBuilder;
    function WithMaxReceiveUdpPayloadSize(AValue: Int32): IQuicEndpointConfigBuilder;
    function WithPathMtu(
      const ASettings: TQuicPathMtuSettings): IQuicEndpointConfigBuilder;
    function WithGreaseQuicBit(AEnabled: Boolean): IQuicEndpointConfigBuilder;
    function WithConnectionIdGenerator(
      const AFactory: IConnectionIdGeneratorFactory): IQuicEndpointConfigBuilder;
    function WithStatelessResetKey(const AKey: IQuicSecretBuffer): IQuicEndpointConfigBuilder;
    function WithWallClock(const AClock: IQuicWallClock): IQuicEndpointConfigBuilder;
    function WithTokenStore(const AFactory: ITokenStoreFactory): IQuicEndpointConfigBuilder;
    function Build: IQuicEndpointConfig;
  end;

  TQuicClientConfigBuilder = class sealed(TInterfacedObject, IQuicClientConfigBuilder)
  strict private
  var
    FTls: IQuicTlsClientFactory;
    FTransport: IQuicTransportConfig;
    FVersion: UInt32;
    FInitialDcidLength: Int32;
    FPreferredAddressMigration: Boolean;
  public
    /// <summary>Raises EQuicArgumentException for a nil factory.</summary>
    constructor Create(const ATls: IQuicTlsClientFactory);
    function WithTransport(const ATransport: IQuicTransportConfig): IQuicClientConfigBuilder;
    function WithVersion(AVersion: UInt32): IQuicClientConfigBuilder;
    function WithInitialDcidLength(AValue: Int32): IQuicClientConfigBuilder;
    function WithPreferredAddressMigration(AEnabled: Boolean): IQuicClientConfigBuilder;
    function Build: IQuicClientConfig;
  end;

  TQuicServerConfigBuilder = class sealed(TInterfacedObject, IQuicServerConfigBuilder)
  strict private
  var
    FTls: IQuicTlsServerFactory;
    FTransport: IQuicTransportConfig;
    FEarlyData: Boolean;
    FEarlyDataContext: TBytes;
    FTokenKey: IQuicSecretBuffer;
    FTokenCodec: ITokenCodec;
    FTokenLog: ITokenLogFactory;
    FRetryTokenLifetimeMs, FNewTokenLifetimeMs: UInt64;
    FRetryRequired, FMigration: Boolean;
    FPreferredAddressIpv4, FPreferredAddressIpv6: TQuicAddress;
    FMaxIncoming: Int32;
    FLimits: TQuicIncomingBufferLimits;
  public
    class procedure CheckLifetime(AValue: UInt64; const AName: string); static;
  public
    /// <summary>Raises EQuicArgumentException for a nil factory.</summary>
    constructor Create(const ATls: IQuicTlsServerFactory);
    function WithTransport(const ATransport: IQuicTransportConfig): IQuicServerConfigBuilder;
    function WithEarlyData(AEnabled: Boolean): IQuicServerConfigBuilder;
    function WithApplicationEarlyDataContext(const AContext: TBytes): IQuicServerConfigBuilder;
    function WithTokenCodec(const ACodec: ITokenCodec): IQuicServerConfigBuilder;
    function WithTokenKey(const AKey: IQuicSecretBuffer): IQuicServerConfigBuilder;
    function WithTokenLog(const AFactory: ITokenLogFactory): IQuicServerConfigBuilder;
    function WithRetryTokenLifetimeMs(AValue: UInt64): IQuicServerConfigBuilder;
    function WithNewTokenLifetimeMs(AValue: UInt64): IQuicServerConfigBuilder;
    function WithRetryRequired(AEnabled: Boolean): IQuicServerConfigBuilder;
    function WithMigration(AEnabled: Boolean): IQuicServerConfigBuilder;
    function WithPreferredAddress(const AIpv4,
      AIpv6: TQuicAddress): IQuicServerConfigBuilder;
    function WithMaxIncoming(AValue: Int32): IQuicServerConfigBuilder;
    function WithIncomingBufferLimits(
      const ALimits: TQuicIncomingBufferLimits): IQuicServerConfigBuilder;
    function Build: IQuicServerConfig;
  end;

implementation

const
  DefaultStreamWindow = UInt64(1250000);
  DefaultConnectionWindow = DefaultStreamWindow * 8;
  DefaultMaxStreams = UInt64(100);
  DefaultSendBufferLimit = DefaultConnectionWindow;
  DefaultMaxIdleTimeoutMs = UInt64(30000);
  // 333 ms (RFC 9002 6.2.2)
  DefaultInitialRttMs = UInt64(333);
  // the largest time in milliseconds that is a time in microseconds below 2^62
  MaxDurationMs = TQuicVarInt.MaxValue div 1000;
  // the estimator's largest round-trip time, which also keeps the probe timeouts in range
  MaxInitialRttMs = TRttEstimator.MaxRtt div 1000;
  DefaultAckDelayExponent = UInt64(3);
  DefaultMaxAckDelayMs = UInt64(25);
  DefaultActiveConnectionIdLimit = UInt64(5);
  DefaultCryptoBufferLimit = 16384;
  DefaultVerdictDeadlineMs = UInt64(10000);
  DefaultMaxBufferedEarlyPackets = 16;
  // the charged bytes of each datagram queue (RFC 9221), and the least that holds a datagram
  DefaultDatagramBufferSize = 1048576;
  MinDatagramBufferSize = 4096;
  // the space RFC 9000 18.2 expects an endpoint to dedicate to incoming packets
  DefaultMaxReceiveUdpPayloadSize = 65527;
  // the shortest first datagram (RFC 9000 14.1) and the largest UDP payload
  MinUdpPayloadSize = UInt64(1200);
  MaxUdpPayloadSizeLimit = UInt64(65527);
  // the shortest first Destination Connection ID (RFC 9000 7.2)
  MinInitialDcidLength = 8;
  DefaultInitialDcidLength = MinInitialDcidLength;
  // the limits of RFC 9000 18.2
  MaxAckDelayMsLimit = UInt64((1 shl 14) - 1);
  MinActiveConnectionIdLimit = UInt64(2);
  DefaultRetryTokenLifetimeMs = UInt64(15000);
  // 14 days
  DefaultNewTokenLifetimeMs = UInt64(14) * 24 * 60 * 60 * 1000;
  DefaultMaxIncoming = 4096;

resourcestring
  SNilArgument = 'a nil argument';
  STokenSetters = 'set one of WithTokenKey and WithTokenCodec, not both';
  SShortTokenKey = 'the token key is shorter than the minimum';
  SOutOfRange = '%s is out of range';
  SPreferredNone = 'a preferred address needs an address of at least one family';
  SPreferredFamily = 'a preferred address is of the wrong family';
  SPreferredUnusable =
    'a preferred address needs a port other than 0 and an address that is not unspecified';
  SNoVersions = 'at least one version is required';
  SUnsupportedVersion = 'unsupported QUIC version $%.8x';
  SDuplicateVersion = 'a version is listed twice';
  SPacingRequired = 'the congestion controller requires pacing';

type
  TQuicTransportConfig = class sealed(TInterfacedObject, IQuicTransportConfig)
  strict private
  var
    FConnectionWindow, FStreamWindow, FMaxStreamsBidi, FMaxStreamsUni: UInt64;
    FMaxIdleTimeoutMs, FAckDelayExponent, FMaxAckDelayMs, FActiveConnectionIdLimit: UInt64;
    FInitialRttMs, FKeepAliveIntervalMs, FVerdictDeadlineMs: UInt64;
    FSendBufferLimit, FMaxDatagramFrameSize: UInt64;
    FCryptoBufferLimit, FMaxBufferedEarlyPackets: Int32;
    FDatagramSendBufferSize, FDatagramReceiveBufferSize: Int32;
    FCongestion: ICongestionControllerFactory;
    FPacing: Boolean;
  public
    constructor Create(AConnectionWindow, AStreamWindow, AMaxStreamsBidi, AMaxStreamsUni,
      ASendBufferLimit, AMaxIdleTimeoutMs: UInt64; AInitialRttMs: UInt64;
      AAckDelayExponent, AMaxAckDelayMs, AActiveConnectionIdLimit: UInt64;
      ACryptoBufferLimit: Int32; const ACongestion: ICongestionControllerFactory;
      APacing: Boolean; AVerdictDeadlineMs: UInt64;
      AMaxBufferedEarlyPackets: Int32;
      AKeepAliveIntervalMs: UInt64; AMaxDatagramFrameSize: UInt64;
      ADatagramSendBufferSize, ADatagramReceiveBufferSize: Int32);
    function ConnectionWindow: UInt64;
    function StreamWindow: UInt64;
    function MaxStreamsBidi: UInt64;
    function MaxStreamsUni: UInt64;
    function SendBufferLimit: UInt64;
    function MaxIdleTimeoutMs: UInt64;
    function InitialRttMs: UInt64;
    function AckDelayExponent: UInt64;
    function MaxAckDelayMs: UInt64;
    function ActiveConnectionIdLimit: UInt64;
    function CryptoBufferLimit: Int32;
    function Congestion: ICongestionControllerFactory;
    function Pacing: Boolean;
    function VerdictDeadlineMs: UInt64;
    function MaxBufferedEarlyPackets: Int32;
    function KeepAliveIntervalMs: UInt64;
    function MaxDatagramFrameSize: UInt64;
    function DatagramSendBufferSize: Int32;
    function DatagramReceiveBufferSize: Int32;
  end;

  TQuicEndpointConfig = class sealed(TInterfacedObject, IQuicEndpointConfig)
  strict private
  var
    FCrypto: IQuicCryptoProvider;
    FVersions: TArray<UInt32>;
    FTrace: IQuicTraceSinkFactory;
    FMaxReceiveUdpPayloadSize: Int32;
    FPathMtu: TQuicPathMtuSettings;
    FGreaseQuicBit: Boolean;
    FGenerator: IConnectionIdGeneratorFactory;
    FResetKey: IQuicSecretBuffer;
    FWallClock: IQuicWallClock;
    FTokenStore: ITokenStoreFactory;
  public
    constructor Create(const ACrypto: IQuicCryptoProvider; const AVersions: TArray<UInt32>;
      const ATrace: IQuicTraceSinkFactory; AMaxReceiveUdpPayloadSize: Int32;
      const APathMtu: TQuicPathMtuSettings; AGreaseQuicBit: Boolean;
      const AGenerator: IConnectionIdGeneratorFactory; const AResetKey: IQuicSecretBuffer;
      const AWallClock: IQuicWallClock; const ATokenStore: ITokenStoreFactory);
    function Crypto: IQuicCryptoProvider;
    function SupportedVersions: TArray<UInt32>;
    function Trace: IQuicTraceSinkFactory;
    function MaxReceiveUdpPayloadSize: Int32;
    function PathMtu: TQuicPathMtuSettings;
    function GreaseQuicBit: Boolean;
    function ConnectionIdGenerator: IConnectionIdGeneratorFactory;
    function StatelessResetKey: IQuicSecretBuffer;
    function WallClock: IQuicWallClock;
    function TokenStore: ITokenStoreFactory;
  end;

  TQuicClientConfig = class sealed(TInterfacedObject, IQuicClientConfig)
  strict private
  var
    FTls: IQuicTlsClientFactory;
    FTransport: IQuicTransportConfig;
    FVersion: UInt32;
    FInitialDcidLength: Int32;
    FPreferredAddressMigration: Boolean;
  public
    constructor Create(const ATls: IQuicTlsClientFactory;
      const ATransport: IQuicTransportConfig; AVersion: UInt32; AInitialDcidLength: Int32;
      APreferredAddressMigration: Boolean);
    function Transport: IQuicTransportConfig;
    function Tls: IQuicTlsClientFactory;
    function Version: UInt32;
    function InitialDcidLength: Int32;
    function PreferredAddressMigration: Boolean;
  end;

  TQuicServerConfig = class sealed(TInterfacedObject, IQuicServerConfig)
  strict private
  var
    FTls: IQuicTlsServerFactory;
    FTransport: IQuicTransportConfig;
    FEarlyData: Boolean;
    FEarlyDataContext: TBytes;
    FTokenKey: IQuicSecretBuffer;
    FTokenCodec: ITokenCodec;
    FTokenLog: ITokenLogFactory;
    FRetryTokenLifetimeMs, FNewTokenLifetimeMs: UInt64;
    FRetryRequired, FMigration: Boolean;
    FPreferredAddressIpv4, FPreferredAddressIpv6: TQuicAddress;
    FMaxIncoming: Int32;
    FLimits: TQuicIncomingBufferLimits;
  public
    constructor Create(const ATls: IQuicTlsServerFactory;
      const ATransport: IQuicTransportConfig; AEarlyData: Boolean;
      const AEarlyDataContext: TBytes; const ATokenKey: IQuicSecretBuffer;
      const ATokenCodec: ITokenCodec;
      const ATokenLog: ITokenLogFactory; ARetryTokenLifetimeMs, ANewTokenLifetimeMs: UInt64;
      ARetryRequired, AMigration: Boolean;
      const APreferredAddressIpv4, APreferredAddressIpv6: TQuicAddress;
      AMaxIncoming: Int32; const ALimits: TQuicIncomingBufferLimits);
    function Transport: IQuicTransportConfig;
    function Tls: IQuicTlsServerFactory;
    function EarlyData: Boolean;
    function ApplicationEarlyDataContext: TBytes;
    function TokenKey: IQuicSecretBuffer;
    function TokenCodec: ITokenCodec;
    function TokenLog: ITokenLogFactory;
    function RetryTokenLifetimeMs: UInt64;
    function NewTokenLifetimeMs: UInt64;
    function RetryRequired: Boolean;
    function Migration: Boolean;
    function PreferredAddressIpv4: TQuicAddress;
    function PreferredAddressIpv6: TQuicAddress;
    function MaxIncoming: Int32;
    function IncomingBufferLimits: TQuicIncomingBufferLimits;
  end;

{ TQuicTransportConfig }

constructor TQuicTransportConfig.Create(AConnectionWindow, AStreamWindow, AMaxStreamsBidi,
  AMaxStreamsUni, ASendBufferLimit, AMaxIdleTimeoutMs: UInt64; AInitialRttMs: UInt64;
  AAckDelayExponent, AMaxAckDelayMs, AActiveConnectionIdLimit: UInt64;
  ACryptoBufferLimit: Int32; const ACongestion: ICongestionControllerFactory;
  APacing: Boolean; AVerdictDeadlineMs: UInt64;
      AMaxBufferedEarlyPackets: Int32;
  AKeepAliveIntervalMs: UInt64; AMaxDatagramFrameSize: UInt64;
  ADatagramSendBufferSize, ADatagramReceiveBufferSize: Int32);
begin
  inherited Create;
  FMaxDatagramFrameSize := AMaxDatagramFrameSize;
  FDatagramSendBufferSize := ADatagramSendBufferSize;
  FDatagramReceiveBufferSize := ADatagramReceiveBufferSize;
  FSendBufferLimit := ASendBufferLimit;
  FCongestion := ACongestion;
  FPacing := APacing;
  FVerdictDeadlineMs := AVerdictDeadlineMs;
  FMaxBufferedEarlyPackets := AMaxBufferedEarlyPackets;
  FKeepAliveIntervalMs := AKeepAliveIntervalMs;
  FConnectionWindow := AConnectionWindow;
  FStreamWindow := AStreamWindow;
  FMaxStreamsBidi := AMaxStreamsBidi;
  FMaxStreamsUni := AMaxStreamsUni;
  FMaxIdleTimeoutMs := AMaxIdleTimeoutMs;
  FInitialRttMs := AInitialRttMs;
  FAckDelayExponent := AAckDelayExponent;
  FMaxAckDelayMs := AMaxAckDelayMs;
  FActiveConnectionIdLimit := AActiveConnectionIdLimit;
  FCryptoBufferLimit := ACryptoBufferLimit;
end;

function TQuicTransportConfig.ConnectionWindow: UInt64;
begin
  Result := FConnectionWindow;
end;

function TQuicTransportConfig.StreamWindow: UInt64;
begin
  Result := FStreamWindow;
end;

function TQuicTransportConfig.MaxStreamsBidi: UInt64;
begin
  Result := FMaxStreamsBidi;
end;

function TQuicTransportConfig.MaxStreamsUni: UInt64;
begin
  Result := FMaxStreamsUni;
end;

function TQuicTransportConfig.SendBufferLimit: UInt64;
begin
  Result := FSendBufferLimit;
end;

function TQuicTransportConfig.MaxIdleTimeoutMs: UInt64;
begin
  Result := FMaxIdleTimeoutMs;
end;

function TQuicTransportConfig.InitialRttMs: UInt64;
begin
  Result := FInitialRttMs;
end;

function TQuicTransportConfig.AckDelayExponent: UInt64;
begin
  Result := FAckDelayExponent;
end;

function TQuicTransportConfig.MaxAckDelayMs: UInt64;
begin
  Result := FMaxAckDelayMs;
end;

function TQuicTransportConfig.ActiveConnectionIdLimit: UInt64;
begin
  Result := FActiveConnectionIdLimit;
end;

function TQuicTransportConfig.CryptoBufferLimit: Int32;
begin
  Result := FCryptoBufferLimit;
end;

function TQuicTransportConfig.Congestion: ICongestionControllerFactory;
begin
  Result := FCongestion;
end;

function TQuicTransportConfig.Pacing: Boolean;
begin
  Result := FPacing;
end;

function TQuicTransportConfig.VerdictDeadlineMs: UInt64;
begin
  Result := FVerdictDeadlineMs;
end;

function TQuicTransportConfig.MaxBufferedEarlyPackets: Int32;
begin
  Result := FMaxBufferedEarlyPackets;
end;

function TQuicTransportConfig.KeepAliveIntervalMs: UInt64;
begin
  Result := FKeepAliveIntervalMs;
end;

function TQuicTransportConfig.MaxDatagramFrameSize: UInt64;
begin
  Result := FMaxDatagramFrameSize;
end;

function TQuicTransportConfig.DatagramSendBufferSize: Int32;
begin
  Result := FDatagramSendBufferSize;
end;

function TQuicTransportConfig.DatagramReceiveBufferSize: Int32;
begin
  Result := FDatagramReceiveBufferSize;
end;

{ TQuicTransportConfigBuilder }

constructor TQuicTransportConfigBuilder.Create;
begin
  inherited Create;
  FConnectionWindow := DefaultConnectionWindow;
  FStreamWindow := DefaultStreamWindow;
  FMaxStreamsBidi := DefaultMaxStreams;
  FMaxStreamsUni := DefaultMaxStreams;
  FSendBufferLimit := DefaultSendBufferLimit;
  FMaxIdleTimeoutMs := DefaultMaxIdleTimeoutMs;
  FInitialRttMs := DefaultInitialRttMs;
  FAckDelayExponent := DefaultAckDelayExponent;
  FMaxAckDelayMs := DefaultMaxAckDelayMs;
  FActiveConnectionIdLimit := DefaultActiveConnectionIdLimit;
  FCryptoBufferLimit := DefaultCryptoBufferLimit;
  FCongestion := TCubicControllerFactory.Create as ICongestionControllerFactory;
  FPacing := True;
  FVerdictDeadlineMs := DefaultVerdictDeadlineMs;
  FMaxBufferedEarlyPackets := DefaultMaxBufferedEarlyPackets;
  FKeepAliveIntervalMs := 0;
  FMaxDatagramFrameSize := 0;
  FDatagramSendBufferSize := DefaultDatagramBufferSize;
  FDatagramReceiveBufferSize := DefaultDatagramBufferSize;
end;

function TQuicTransportConfigBuilder.WithMaxDatagramFrameSize(
  AValue: UInt64): IQuicTransportConfigBuilder;
begin
  CheckRange(AValue, 0, TQuicVarInt.MaxValue, 'the DATAGRAM frame size');
  FMaxDatagramFrameSize := AValue;
  Result := Self;
end;

function TQuicTransportConfigBuilder.WithDatagramSendBufferSize(
  AValue: Int32): IQuicTransportConfigBuilder;
begin
  // a negative value widens above the range
  CheckRange(UInt64(AValue), MinDatagramBufferSize, High(Int32),
    'the datagram send buffer size');
  FDatagramSendBufferSize := AValue;
  Result := Self;
end;

function TQuicTransportConfigBuilder.WithDatagramReceiveBufferSize(
  AValue: Int32): IQuicTransportConfigBuilder;
begin
  CheckRange(UInt64(AValue), MinDatagramBufferSize, High(Int32),
    'the datagram receive buffer size');
  FDatagramReceiveBufferSize := AValue;
  Result := Self;
end;

function TQuicTransportConfigBuilder.WithVerdictDeadlineMs(
  AValue: UInt64): IQuicTransportConfigBuilder;
begin
  CheckRange(AValue, 0, MaxDurationMs, 'the verdict deadline');
  FVerdictDeadlineMs := AValue;
  Result := Self;
end;

function TQuicTransportConfigBuilder.WithMaxBufferedEarlyPackets(
  AValue: Int32): IQuicTransportConfigBuilder;
begin
  // a negative value widens above the range
  CheckRange(UInt64(AValue), 0, High(Int32), 'the early packet count');
  FMaxBufferedEarlyPackets := AValue;
  Result := Self;
end;

function TQuicTransportConfigBuilder.WithKeepAliveIntervalMs(
  AValue: UInt64): IQuicTransportConfigBuilder;
begin
  CheckRange(AValue, 0, MaxDurationMs, 'the keep-alive interval');
  FKeepAliveIntervalMs := AValue;
  Result := Self;
end;

class procedure TQuicTransportConfigBuilder.CheckRange(AValue, ALow, AHigh: UInt64;
  const AName: string);
begin
  if (AValue < ALow) or (AValue > AHigh) then
    raise EQuicArgumentException.CreateResFmt(@SOutOfRange, [AName]);
end;

function TQuicTransportConfigBuilder.WithConnectionWindow(
  AValue: UInt64): IQuicTransportConfigBuilder;
begin
  CheckRange(AValue, 0, TQuicVarInt.MaxValue, 'the connection window');
  FConnectionWindow := AValue;
  Result := Self;
end;

function TQuicTransportConfigBuilder.WithStreamWindow(
  AValue: UInt64): IQuicTransportConfigBuilder;
begin
  CheckRange(AValue, 0, TQuicVarInt.MaxValue, 'the stream window');
  FStreamWindow := AValue;
  Result := Self;
end;

function TQuicTransportConfigBuilder.WithMaxStreamsBidi(
  AValue: UInt64): IQuicTransportConfigBuilder;
begin
  CheckRange(AValue, 0, TQuicFrameTypes.MaxStreamCount, 'the bidirectional stream count');
  FMaxStreamsBidi := AValue;
  Result := Self;
end;

function TQuicTransportConfigBuilder.WithMaxStreamsUni(
  AValue: UInt64): IQuicTransportConfigBuilder;
begin
  CheckRange(AValue, 0, TQuicFrameTypes.MaxStreamCount, 'the unidirectional stream count');
  FMaxStreamsUni := AValue;
  Result := Self;
end;

function TQuicTransportConfigBuilder.WithSendBufferLimit(
  AValue: UInt64): IQuicTransportConfigBuilder;
begin
  CheckRange(AValue, 0, TQuicVarInt.MaxValue, 'the send buffer limit');
  FSendBufferLimit := AValue;
  Result := Self;
end;

function TQuicTransportConfigBuilder.WithMaxIdleTimeoutMs(
  AValue: UInt64): IQuicTransportConfigBuilder;
begin
  CheckRange(AValue, 0, TQuicVarInt.MaxValue, 'the idle timeout');
  FMaxIdleTimeoutMs := AValue;
  Result := Self;
end;

function TQuicTransportConfigBuilder.WithInitialRttMs(
  AValue: UInt64): IQuicTransportConfigBuilder;
begin
  CheckRange(AValue, 1, MaxInitialRttMs, 'the initial round-trip time');
  FInitialRttMs := AValue;
  Result := Self;
end;

function TQuicTransportConfigBuilder.WithAckDelayExponent(
  AValue: UInt64): IQuicTransportConfigBuilder;
begin
  CheckRange(AValue, 0, TQuicAckFrameView.MaxAckDelayExponent, 'the ack delay exponent');
  FAckDelayExponent := AValue;
  Result := Self;
end;

function TQuicTransportConfigBuilder.WithMaxAckDelayMs(
  AValue: UInt64): IQuicTransportConfigBuilder;
begin
  CheckRange(AValue, 0, MaxAckDelayMsLimit, 'the maximum ack delay');
  FMaxAckDelayMs := AValue;
  Result := Self;
end;

function TQuicTransportConfigBuilder.WithActiveConnectionIdLimit(
  AValue: UInt64): IQuicTransportConfigBuilder;
begin
  CheckRange(AValue, MinActiveConnectionIdLimit,
    TQuicTransportParameters.MaxActiveConnectionIdLimit, 'the active connection ID limit');
  FActiveConnectionIdLimit := AValue;
  Result := Self;
end;

function TQuicTransportConfigBuilder.WithCryptoBufferLimit(
  AValue: Int32): IQuicTransportConfigBuilder;
begin
  // a negative value widens above the range
  CheckRange(UInt64(AValue), TCryptoStreams.MinBufferLimit, TCryptoStreams.MaxBufferLimit,
    'the CRYPTO buffer limit');
  FCryptoBufferLimit := AValue;
  Result := Self;
end;

function TQuicTransportConfigBuilder.WithCongestion(
  const AFactory: ICongestionControllerFactory): IQuicTransportConfigBuilder;
begin
  if AFactory = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  FCongestion := AFactory;
  Result := Self;
end;

function TQuicTransportConfigBuilder.WithPacing(
  AEnabled: Boolean): IQuicTransportConfigBuilder;
begin
  FPacing := AEnabled;
  Result := Self;
end;

function TQuicTransportConfigBuilder.Build: IQuicTransportConfig;
begin
  if (not FPacing) and FCongestion.RequiresPacing then
    raise EQuicArgumentException.CreateRes(@SPacingRequired);
  Result := TQuicTransportConfig.Create(FConnectionWindow, FStreamWindow, FMaxStreamsBidi,
    FMaxStreamsUni, FSendBufferLimit, FMaxIdleTimeoutMs, FInitialRttMs, FAckDelayExponent,
    FMaxAckDelayMs, FActiveConnectionIdLimit, FCryptoBufferLimit, FCongestion, FPacing,
    FVerdictDeadlineMs, FMaxBufferedEarlyPackets, FKeepAliveIntervalMs, FMaxDatagramFrameSize,
    FDatagramSendBufferSize, FDatagramReceiveBufferSize);
end;

{ TQuicEndpointConfig }

constructor TQuicEndpointConfig.Create(const ACrypto: IQuicCryptoProvider;
  const AVersions: TArray<UInt32>; const ATrace: IQuicTraceSinkFactory;
  AMaxReceiveUdpPayloadSize: Int32; const APathMtu: TQuicPathMtuSettings;
  AGreaseQuicBit: Boolean; const AGenerator: IConnectionIdGeneratorFactory;
  const AResetKey: IQuicSecretBuffer; const AWallClock: IQuicWallClock;
  const ATokenStore: ITokenStoreFactory);
begin
  inherited Create;
  FCrypto := ACrypto;
  FVersions := System.Copy(AVersions);
  FTrace := ATrace;
  FMaxReceiveUdpPayloadSize := AMaxReceiveUdpPayloadSize;
  FPathMtu := APathMtu;
  FGreaseQuicBit := AGreaseQuicBit;
  FGenerator := AGenerator;
  FResetKey := AResetKey;
  FWallClock := AWallClock;
  FTokenStore := ATokenStore;
end;

function TQuicEndpointConfig.ConnectionIdGenerator: IConnectionIdGeneratorFactory;
begin
  Result := FGenerator;
end;

function TQuicEndpointConfig.StatelessResetKey: IQuicSecretBuffer;
begin
  Result := FResetKey;
end;

function TQuicEndpointConfig.WallClock: IQuicWallClock;
begin
  Result := FWallClock;
end;

function TQuicEndpointConfig.TokenStore: ITokenStoreFactory;
begin
  Result := FTokenStore;
end;

function TQuicEndpointConfig.Trace: IQuicTraceSinkFactory;
begin
  Result := FTrace;
end;

function TQuicEndpointConfig.MaxReceiveUdpPayloadSize: Int32;
begin
  Result := FMaxReceiveUdpPayloadSize;
end;

function TQuicEndpointConfig.PathMtu: TQuicPathMtuSettings;
begin
  Result := FPathMtu;
end;

function TQuicEndpointConfig.GreaseQuicBit: Boolean;
begin
  Result := FGreaseQuicBit;
end;

function TQuicEndpointConfig.Crypto: IQuicCryptoProvider;
begin
  Result := FCrypto;
end;

function TQuicEndpointConfig.SupportedVersions: TArray<UInt32>;
begin
  Result := System.Copy(FVersions);
end;

{ TQuicEndpointConfigBuilder }

constructor TQuicEndpointConfigBuilder.Create(const ACrypto: IQuicCryptoProvider);
begin
  inherited Create;
  if ACrypto = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  FCrypto := ACrypto;
  FVersions := TArray<UInt32>.Create(TQuicVersions.V1, TQuicVersions.V2);
  FMaxReceiveUdpPayloadSize := DefaultMaxReceiveUdpPayloadSize;
  FPathMtu := TQuicPathMtuSettings.Default;
  FGreaseQuicBit := True;
  FGenerator := TRandomConnectionIdGeneratorFactory.Create(ACrypto)
    as IConnectionIdGeneratorFactory;
  FWallClock := TQuicSystemWallClock.Create as IQuicWallClock;
  FTokenStore := TTokenStoreFactory.Create as ITokenStoreFactory;
end;

function TQuicEndpointConfigBuilder.WithConnectionIdGenerator(
  const AFactory: IConnectionIdGeneratorFactory): IQuicEndpointConfigBuilder;
begin
  if AFactory = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  FGenerator := AFactory;
  Result := Self;
end;

function TQuicEndpointConfigBuilder.WithStatelessResetKey(
  const AKey: IQuicSecretBuffer): IQuicEndpointConfigBuilder;
begin
  if AKey = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  if AKey.Len < TStatelessReset.MinKeyLength then
    raise EQuicArgumentException.CreateResFmt(@SOutOfRange, ['the stateless reset key']);
  FResetKey := AKey;
  Result := Self;
end;

function TQuicEndpointConfigBuilder.WithWallClock(
  const AClock: IQuicWallClock): IQuicEndpointConfigBuilder;
begin
  if AClock = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  FWallClock := AClock;
  Result := Self;
end;

function TQuicEndpointConfigBuilder.WithTokenStore(
  const AFactory: ITokenStoreFactory): IQuicEndpointConfigBuilder;
begin
  if AFactory = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  FTokenStore := AFactory;
  Result := Self;
end;

function TQuicEndpointConfigBuilder.WithTrace(
  const AFactory: IQuicTraceSinkFactory): IQuicEndpointConfigBuilder;
begin
  FTrace := AFactory;
  Result := Self;
end;

function TQuicEndpointConfigBuilder.WithMaxReceiveUdpPayloadSize(
  AValue: Int32): IQuicEndpointConfigBuilder;
begin
  if (AValue < Int32(MinUdpPayloadSize)) or (AValue > Int32(MaxUdpPayloadSizeLimit)) then
    raise EQuicArgumentException.CreateResFmt(@SOutOfRange, ['the UDP payload size']);
  FMaxReceiveUdpPayloadSize := AValue;
  Result := Self;
end;

function TQuicEndpointConfigBuilder.WithPathMtu(
  const ASettings: TQuicPathMtuSettings): IQuicEndpointConfigBuilder;
begin
  if (ASettings.MaxPayloadIpv4 < TQuicPathMtuSettings.MinPayload) or
    (ASettings.MaxPayloadIpv4 > TQuicPathMtuSettings.MaxPayload) or
    (ASettings.MaxPayloadIpv6 < TQuicPathMtuSettings.MinPayload) or
    (ASettings.MaxPayloadIpv6 > TQuicPathMtuSettings.MaxPayload) then
    raise EQuicArgumentException.CreateResFmt(@SOutOfRange, ['the UDP payload to probe for']);
  FPathMtu := ASettings;
  Result := Self;
end;

function TQuicEndpointConfigBuilder.WithGreaseQuicBit(
  AEnabled: Boolean): IQuicEndpointConfigBuilder;
begin
  FGreaseQuicBit := AEnabled;
  Result := Self;
end;

function TQuicEndpointConfigBuilder.WithSupportedVersions(
  const AVersions: TArray<UInt32>): IQuicEndpointConfigBuilder;
var
  LI, LJ: Int32;
begin
  if System.Length(AVersions) = 0 then
    raise EQuicArgumentException.CreateRes(@SNoVersions);
  for LI := 0 to System.Length(AVersions) - 1 do
  begin
    if not TVersionCrypto.IsSupported(AVersions[LI]) then
      raise EQuicArgumentException.CreateResFmt(@SUnsupportedVersion, [AVersions[LI]]);
    for LJ := 0 to LI - 1 do
      if AVersions[LJ] = AVersions[LI] then
        raise EQuicArgumentException.CreateRes(@SDuplicateVersion);
  end;
  FVersions := System.Copy(AVersions);
  Result := Self;
end;

function TQuicEndpointConfigBuilder.Build: IQuicEndpointConfig;
begin
  Result := TQuicEndpointConfig.Create(FCrypto, FVersions, FTrace, FMaxReceiveUdpPayloadSize,
    FPathMtu, FGreaseQuicBit, FGenerator, FResetKey, FWallClock, FTokenStore);
end;

{ TQuicClientConfig }

constructor TQuicClientConfig.Create(const ATls: IQuicTlsClientFactory;
  const ATransport: IQuicTransportConfig; AVersion: UInt32; AInitialDcidLength: Int32;
  APreferredAddressMigration: Boolean);
begin
  inherited Create;
  FTls := ATls;
  FTransport := ATransport;
  FVersion := AVersion;
  FInitialDcidLength := AInitialDcidLength;
  FPreferredAddressMigration := APreferredAddressMigration;
end;

function TQuicClientConfig.InitialDcidLength: Int32;
begin
  Result := FInitialDcidLength;
end;

function TQuicClientConfig.PreferredAddressMigration: Boolean;
begin
  Result := FPreferredAddressMigration;
end;

function TQuicClientConfig.Transport: IQuicTransportConfig;
begin
  Result := FTransport;
end;

function TQuicClientConfig.Tls: IQuicTlsClientFactory;
begin
  Result := FTls;
end;

function TQuicClientConfig.Version: UInt32;
begin
  Result := FVersion;
end;

{ TQuicClientConfigBuilder }

constructor TQuicClientConfigBuilder.Create(const ATls: IQuicTlsClientFactory);
var
  LTransport: IQuicTransportConfigBuilder;
begin
  inherited Create;
  if ATls = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  FTls := ATls;
  LTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  FTransport := LTransport.Build;
  FVersion := TQuicVersions.V1;
  FInitialDcidLength := DefaultInitialDcidLength;
  FPreferredAddressMigration := True;
end;

function TQuicClientConfigBuilder.WithInitialDcidLength(
  AValue: Int32): IQuicClientConfigBuilder;
begin
  if (AValue < MinInitialDcidLength) or (AValue > TQuicPacketHeader.MaxCidLength) then
    raise EQuicArgumentException.CreateResFmt(@SOutOfRange, ['the connection ID length']);
  FInitialDcidLength := AValue;
  Result := Self;
end;

function TQuicClientConfigBuilder.WithPreferredAddressMigration(
  AEnabled: Boolean): IQuicClientConfigBuilder;
begin
  FPreferredAddressMigration := AEnabled;
  Result := Self;
end;

function TQuicClientConfigBuilder.WithTransport(
  const ATransport: IQuicTransportConfig): IQuicClientConfigBuilder;
begin
  if ATransport = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  FTransport := ATransport;
  Result := Self;
end;

function TQuicClientConfigBuilder.WithVersion(AVersion: UInt32): IQuicClientConfigBuilder;
begin
  if not TVersionCrypto.IsSupported(AVersion) then
    raise EQuicArgumentException.CreateResFmt(@SUnsupportedVersion, [AVersion]);
  FVersion := AVersion;
  Result := Self;
end;

function TQuicClientConfigBuilder.Build: IQuicClientConfig;
begin
  Result := TQuicClientConfig.Create(FTls, FTransport, FVersion, FInitialDcidLength,
    FPreferredAddressMigration);
end;

{ TQuicServerConfig }

constructor TQuicServerConfig.Create(const ATls: IQuicTlsServerFactory;
  const ATransport: IQuicTransportConfig; AEarlyData: Boolean;
  const AEarlyDataContext: TBytes; const ATokenKey: IQuicSecretBuffer;
  const ATokenCodec: ITokenCodec;
  const ATokenLog: ITokenLogFactory; ARetryTokenLifetimeMs, ANewTokenLifetimeMs: UInt64;
  ARetryRequired, AMigration: Boolean;
  const APreferredAddressIpv4, APreferredAddressIpv6: TQuicAddress;
  AMaxIncoming: Int32; const ALimits: TQuicIncomingBufferLimits);
begin
  inherited Create;
  FTls := ATls;
  FTransport := ATransport;
  FEarlyData := AEarlyData;
  FEarlyDataContext := System.Copy(AEarlyDataContext);
  FTokenKey := ATokenKey;
  FTokenCodec := ATokenCodec;
  FTokenLog := ATokenLog;
  FRetryTokenLifetimeMs := ARetryTokenLifetimeMs;
  FNewTokenLifetimeMs := ANewTokenLifetimeMs;
  FRetryRequired := ARetryRequired;
  FMigration := AMigration;
  FPreferredAddressIpv4 := APreferredAddressIpv4;
  FPreferredAddressIpv6 := APreferredAddressIpv6;
  FMaxIncoming := AMaxIncoming;
  FLimits := ALimits;
end;

function TQuicServerConfig.TokenKey: IQuicSecretBuffer;
begin
  Result := FTokenKey;
end;

function TQuicServerConfig.TokenCodec: ITokenCodec;
begin
  Result := FTokenCodec;
end;

function TQuicServerConfig.TokenLog: ITokenLogFactory;
begin
  Result := FTokenLog;
end;

function TQuicServerConfig.RetryTokenLifetimeMs: UInt64;
begin
  Result := FRetryTokenLifetimeMs;
end;

function TQuicServerConfig.NewTokenLifetimeMs: UInt64;
begin
  Result := FNewTokenLifetimeMs;
end;

function TQuicServerConfig.RetryRequired: Boolean;
begin
  Result := FRetryRequired;
end;

function TQuicServerConfig.Migration: Boolean;
begin
  Result := FMigration;
end;

function TQuicServerConfig.PreferredAddressIpv4: TQuicAddress;
begin
  Result := FPreferredAddressIpv4;
end;

function TQuicServerConfig.PreferredAddressIpv6: TQuicAddress;
begin
  Result := FPreferredAddressIpv6;
end;

function TQuicServerConfig.MaxIncoming: Int32;
begin
  Result := FMaxIncoming;
end;

function TQuicServerConfig.IncomingBufferLimits: TQuicIncomingBufferLimits;
begin
  Result := FLimits;
end;

function TQuicServerConfig.Transport: IQuicTransportConfig;
begin
  Result := FTransport;
end;

function TQuicServerConfig.Tls: IQuicTlsServerFactory;
begin
  Result := FTls;
end;

function TQuicServerConfig.EarlyData: Boolean;
begin
  Result := FEarlyData;
end;

function TQuicServerConfig.ApplicationEarlyDataContext: TBytes;
begin
  Result := System.Copy(FEarlyDataContext);
end;

{ TQuicServerConfigBuilder }

constructor TQuicServerConfigBuilder.Create(const ATls: IQuicTlsServerFactory);
var
  LTransport: IQuicTransportConfigBuilder;
begin
  inherited Create;
  if ATls = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  FTls := ATls;
  LTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  FTransport := LTransport.Build;
  FTokenLog := TTokenLogFactory.Create as ITokenLogFactory;
  FRetryTokenLifetimeMs := DefaultRetryTokenLifetimeMs;
  FNewTokenLifetimeMs := DefaultNewTokenLifetimeMs;
  FMigration := True;
  FMaxIncoming := DefaultMaxIncoming;
  FLimits := TQuicIncomingBufferLimits.Default;
end;

function TQuicServerConfigBuilder.WithTransport(
  const ATransport: IQuicTransportConfig): IQuicServerConfigBuilder;
begin
  if ATransport = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  FTransport := ATransport;
  Result := Self;
end;

function TQuicServerConfigBuilder.WithEarlyData(
  AEnabled: Boolean): IQuicServerConfigBuilder;
begin
  FEarlyData := AEnabled;
  Result := Self;
end;

function TQuicServerConfigBuilder.WithApplicationEarlyDataContext(
  const AContext: TBytes): IQuicServerConfigBuilder;
begin
  FEarlyDataContext := System.Copy(AContext);
  Result := Self;
end;

class procedure TQuicServerConfigBuilder.CheckLifetime(AValue: UInt64;
  const AName: string);
begin
  if (AValue < 1) or (AValue > MaxDurationMs) then
    raise EQuicArgumentException.CreateResFmt(@SOutOfRange, [AName]);
end;

function TQuicServerConfigBuilder.Build: IQuicServerConfig;
begin
  if (FTokenKey <> nil) and (FTokenCodec <> nil) then
    raise EQuicArgumentException.CreateRes(@STokenSetters);
  Result := TQuicServerConfig.Create(FTls, FTransport, FEarlyData, FEarlyDataContext,
    FTokenKey, FTokenCodec, FTokenLog, FRetryTokenLifetimeMs, FNewTokenLifetimeMs, FRetryRequired,
    FMigration, FPreferredAddressIpv4, FPreferredAddressIpv6, FMaxIncoming, FLimits);
end;

function TQuicServerConfigBuilder.WithTokenCodec(
  const ACodec: ITokenCodec): IQuicServerConfigBuilder;
begin
  if ACodec = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  FTokenCodec := ACodec;
  Result := Self;
end;

function TQuicServerConfigBuilder.WithTokenKey(
  const AKey: IQuicSecretBuffer): IQuicServerConfigBuilder;
begin
  if AKey = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  if AKey.Len < TTokenCodec.MinKeyLength then
    raise EQuicArgumentException.CreateRes(@SShortTokenKey);
  FTokenKey := AKey;
  Result := Self;
end;

function TQuicServerConfigBuilder.WithTokenLog(
  const AFactory: ITokenLogFactory): IQuicServerConfigBuilder;
begin
  if AFactory = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  FTokenLog := AFactory;
  Result := Self;
end;

function TQuicServerConfigBuilder.WithRetryTokenLifetimeMs(
  AValue: UInt64): IQuicServerConfigBuilder;
begin
  CheckLifetime(AValue, 'the Retry token lifetime');
  FRetryTokenLifetimeMs := AValue;
  Result := Self;
end;

function TQuicServerConfigBuilder.WithNewTokenLifetimeMs(
  AValue: UInt64): IQuicServerConfigBuilder;
begin
  CheckLifetime(AValue, 'the NEW_TOKEN lifetime');
  FNewTokenLifetimeMs := AValue;
  Result := Self;
end;

function TQuicServerConfigBuilder.WithMigration(
  AEnabled: Boolean): IQuicServerConfigBuilder;
begin
  FMigration := AEnabled;
  Result := Self;
end;

function TQuicServerConfigBuilder.WithPreferredAddress(const AIpv4,
  AIpv6: TQuicAddress): IQuicServerConfigBuilder;
var
  LZero: array[0..15] of Byte;

  procedure Check(const AAddress: TQuicAddress; AFamily: TQuicAddressFamily; ALength: Int32);
  begin
    if AAddress.Family = TQuicAddressFamily.None then
      Exit;
    if (AAddress.Family <> AFamily) or
      ((AFamily = TQuicAddressFamily.IPv6) and AAddress.IsIpv4) then
      raise EQuicArgumentException.CreateRes(@SPreferredFamily);
    if (AAddress.Port = 0) or CompareMem(@AAddress.Octets[0], @LZero[0], ALength) then
      raise EQuicArgumentException.CreateRes(@SPreferredUnusable);
  end;

begin
  if (AIpv4.Family = TQuicAddressFamily.None) and (AIpv6.Family = TQuicAddressFamily.None) then
    raise EQuicArgumentException.CreateRes(@SPreferredNone);
  FillChar(LZero, SizeOf(LZero), 0);
  Check(AIpv4, TQuicAddressFamily.IPv4, 4);
  Check(AIpv6, TQuicAddressFamily.IPv6, 16);
  FPreferredAddressIpv4 := AIpv4;
  FPreferredAddressIpv6 := AIpv6;
  Result := Self;
end;

function TQuicServerConfigBuilder.WithRetryRequired(
  AEnabled: Boolean): IQuicServerConfigBuilder;
begin
  FRetryRequired := AEnabled;
  Result := Self;
end;

function TQuicServerConfigBuilder.WithMaxIncoming(AValue: Int32): IQuicServerConfigBuilder;
begin
  if AValue < 1 then
    raise EQuicArgumentException.CreateResFmt(@SOutOfRange, ['the incoming count']);
  FMaxIncoming := AValue;
  Result := Self;
end;

function TQuicServerConfigBuilder.WithIncomingBufferLimits(
  const ALimits: TQuicIncomingBufferLimits): IQuicServerConfigBuilder;
begin
  if (ALimits.PerIncoming < TQuicIncomingBufferLimits.MinPerIncoming) or
    (ALimits.Total < ALimits.PerIncoming) then
    raise EQuicArgumentException.CreateResFmt(@SOutOfRange, ['the incoming buffer limit']);
  FLimits := ALimits;
  Result := Self;
end;

end.
