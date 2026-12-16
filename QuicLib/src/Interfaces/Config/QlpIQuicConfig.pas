{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpIQuicConfig;

{$I ..\..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicCommonTypes,
  QlpIQuicSecretBuffer,
  QlpIQuicCryptoProvider,
  QlpIQuicTls,
  QlpICongestionController,
  QlpIQuicTraceSink,
  QlpIQuicWallClock,
  QlpIConnectionIdGenerator,
  QlpITokenCodec,
  QlpITokenLog,
  QlpITokenStore,
  QlpQuicEndpointTypes;

type
  /// <summary>The limits and timers of a connection. Immutable.</summary>
  IQuicTransportConfig = interface(IInterface)
    ['{6027D5E8-698A-4D2D-8AB8-AB79C6A9FE01}']
    /// <summary>The bytes the peer may send on the whole connection before more
    /// credit.</summary>
    function ConnectionWindow: UInt64;
    /// <summary>The same for one stream.</summary>
    function StreamWindow: UInt64;
    /// <summary>The streams of each direction the peer may have open at once.</summary>
    function MaxStreamsBidi: UInt64;
    function MaxStreamsUni: UInt64;
    /// <summary>The bytes of stream data held for sending until acknowledged; with 0, Write
    /// takes nothing.</summary>
    function SendBufferLimit: UInt64;
    /// <summary>In milliseconds; 0 for none (RFC 9000 10.1).</summary>
    function MaxIdleTimeoutMs: UInt64;
    /// <summary>The round-trip time assumed before a sample, in milliseconds (RFC 9002
    /// 6.2.2).</summary>
    function InitialRttMs: UInt64;
    function AckDelayExponent: UInt64;
    function MaxAckDelayMs: UInt64;
    function ActiveConnectionIdLimit: UInt64;
    /// <summary>The CRYPTO bytes buffered out of order per level (RFC 9000 7.5).</summary>
    function CryptoBufferLimit: Int32;
    function Congestion: ICongestionControllerFactory;
    /// <summary>Whether packets in flight are spaced out; when not, their bursts are still
    /// limited (RFC 9002 7.7).</summary>
    function Pacing: Boolean;
    /// <summary>The bound on a peer certificate park in milliseconds when the TLS configuration
    /// sets none; 0 leaves only the idle bound.</summary>
    function VerdictDeadlineMs: UInt64;
    /// <summary>The early packets buffered until their keys exist.</summary>
    function MaxBufferedEarlyPackets: Int32;
    /// <summary>The silence in milliseconds after which a PING is sent; 0 for never, when a
    /// sender long blocked by the peer's flow control can reach the idle timeout.</summary>
    function KeepAliveIntervalMs: UInt64;
    /// <summary>The largest DATAGRAM frame taken, advertised as max_datagram_frame_size (RFC
    /// 9221 3); 0 advertises none. 65535 is the value the RFC recommends.</summary>
    function MaxDatagramFrameSize: UInt64;
    /// <summary>The bytes the datagrams waiting to be sent may take, each charged its length
    /// and 64 more; TrySend answers QueueFull beyond it.</summary>
    function DatagramSendBufferSize: Int32;
    /// <summary>The same for the datagrams received and not yet taken; the oldest are dropped
    /// to make room.</summary>
    function DatagramReceiveBufferSize: Int32;
  end;

  IQuicTransportConfigBuilder = interface(IInterface)
    ['{A1CFB44B-94B6-4AC5-ABC3-E83C348551B1}']
    /// <summary>10000000 unless set; raises EQuicArgumentException above 2^62-1.</summary>
    function WithConnectionWindow(AValue: UInt64): IQuicTransportConfigBuilder;
    /// <summary>1250000 unless set; raises EQuicArgumentException above 2^62-1.</summary>
    function WithStreamWindow(AValue: UInt64): IQuicTransportConfigBuilder;
    /// <summary>100 unless set; raises EQuicArgumentException above 2^60 (RFC 9000
    /// 4.6).</summary>
    function WithMaxStreamsBidi(AValue: UInt64): IQuicTransportConfigBuilder;
    /// <summary>100 unless set; raises EQuicArgumentException above 2^60.</summary>
    function WithMaxStreamsUni(AValue: UInt64): IQuicTransportConfigBuilder;
    /// <summary>10000000 unless set; raises EQuicArgumentException above 2^62-1.</summary>
    function WithSendBufferLimit(AValue: UInt64): IQuicTransportConfigBuilder;
    /// <summary>30000 unless set; 0 is none. Raises EQuicArgumentException above
    /// 2^62-1.</summary>
    function WithMaxIdleTimeoutMs(AValue: UInt64): IQuicTransportConfigBuilder;
    /// <summary>333 unless set; 1 to 1099511627, else EQuicArgumentException.</summary>
    function WithInitialRttMs(AValue: UInt64): IQuicTransportConfigBuilder;
    /// <summary>3 unless set; raises EQuicArgumentException above 20 (RFC 9000
    /// 18.2).</summary>
    function WithAckDelayExponent(AValue: UInt64): IQuicTransportConfigBuilder;
    /// <summary>25 unless set; raises EQuicArgumentException above 16383 (RFC 9000
    /// 18.2).</summary>
    function WithMaxAckDelayMs(AValue: UInt64): IQuicTransportConfigBuilder;
    /// <summary>5 unless set; 2 to TQuicTransportParameters.MaxActiveConnectionIdLimit, else
    /// EQuicArgumentException.</summary>
    function WithActiveConnectionIdLimit(AValue: UInt64): IQuicTransportConfigBuilder;
    /// <summary>4096 bytes to 1 MiB; raises EQuicArgumentException outside that.</summary>
    function WithCryptoBufferLimit(AValue: Int32): IQuicTransportConfigBuilder;
    /// <summary>Cubic unless set (NewReno is TNewRenoControllerFactory); nil raises
    /// EQuicArgumentException.</summary>
    function WithCongestion(
      const AFactory: ICongestionControllerFactory): IQuicTransportConfigBuilder;
    /// <summary>On unless set. A controller that requires pacing cannot be built without
    /// it.</summary>
    function WithPacing(AEnabled: Boolean): IQuicTransportConfigBuilder;
    /// <summary>10000 unless set; 0 is no bound. Raises EQuicArgumentException above (2^62-1)
    /// div 1000.</summary>
    function WithVerdictDeadlineMs(AValue: UInt64): IQuicTransportConfigBuilder;
    /// <summary>16 unless set; 0 buffers none. Raises EQuicArgumentException below 0.</summary>
    function WithMaxBufferedEarlyPackets(AValue: Int32): IQuicTransportConfigBuilder;
    /// <summary>0, never, unless set; raises EQuicArgumentException above
    /// (2^62-1) div 1000.</summary>
    function WithKeepAliveIntervalMs(AValue: UInt64): IQuicTransportConfigBuilder;
    /// <summary>0, none, unless set; raises EQuicArgumentException above 2^62-1.</summary>
    function WithMaxDatagramFrameSize(AValue: UInt64): IQuicTransportConfigBuilder;
    /// <summary>1 MiB unless set; 4096 bytes and more, else EQuicArgumentException.</summary>
    function WithDatagramSendBufferSize(AValue: Int32): IQuicTransportConfigBuilder;
    /// <summary>1 MiB unless set; 4096 bytes and more, else EQuicArgumentException.</summary>
    function WithDatagramReceiveBufferSize(AValue: Int32): IQuicTransportConfigBuilder;
    /// <summary>Raises EQuicArgumentException when pacing is off and the congestion controller
    /// factory requires it.</summary>
    function Build: IQuicTransportConfig;
  end;

  /// <summary>What an endpoint needs. Immutable.</summary>
  IQuicEndpointConfig = interface(IInterface)
    ['{3B7D90C4-1E6A-4F58-9A2D-C84E0F61B7A3}']
    function Crypto: IQuicCryptoProvider;
    /// <summary>The versions spoken, by preference.</summary>
    function SupportedVersions: TArray<UInt32>;
    /// <summary>nil for no tracing.</summary>
    function Trace: IQuicTraceSinkFactory;
    /// <summary>The largest UDP payload accepted, advertised as max_udp_payload_size (RFC 9000
    /// 18.2).</summary>
    function MaxReceiveUdpPayloadSize: Int32;
    /// <summary>Path MTU discovery and the largest UDP payload sent on each IP
    /// family.</summary>
    function PathMtu: TQuicPathMtuSettings;
    /// <summary>Whether the QUIC bit is accepted with either value and, once the peer accepts
    /// it, sent with an unpredictable one (RFC 9287).</summary>
    function GreaseQuicBit: Boolean;
    /// <summary>Makes the connection IDs of each endpoint.</summary>
    function ConnectionIdGenerator: IConnectionIdGeneratorFactory;
    /// <summary>The key stateless reset tokens come from (RFC 9000 10.3.2); nil when each
    /// endpoint draws its own.</summary>
    function StatelessResetKey: IQuicSecretBuffer;
    /// <summary>Read only for the issue and expiry times of tokens.</summary>
    function WallClock: IQuicWallClock;
    /// <summary>Makes the one token store of each endpoint, which only the client role
    /// uses.</summary>
    function TokenStore: ITokenStoreFactory;
  end;

  IQuicEndpointConfigBuilder = interface(IInterface)
    ['{D1F4A6B8-5C27-4E93-8B0A-72E6C1D9F345}']
    /// <summary>QUIC v1 and v2 unless set, by preference. Raises EQuicArgumentException for an
    /// empty list, a version not supported or one listed twice.</summary>
    function WithSupportedVersions(const AVersions: TArray<UInt32>): IQuicEndpointConfigBuilder;
    /// <summary>No tracing unless set, or set to nil.</summary>
    function WithTrace(const AFactory: IQuicTraceSinkFactory): IQuicEndpointConfigBuilder;
    /// <summary>65527, the space RFC 9000 18.2 expects an endpoint to hold, unless set; 1200 to
    /// 65527, else EQuicArgumentException. A host whose receive buffers are smaller sets its
    /// buffer size.</summary>
    function WithMaxReceiveUdpPayloadSize(AValue: Int32): IQuicEndpointConfigBuilder;
    /// <summary>Path MTU discovery on, with the payloads of an Ethernet link, unless set.
    /// Raises EQuicArgumentException for a payload outside 1200 to 65527.</summary>
    function WithPathMtu(
      const ASettings: TQuicPathMtuSettings): IQuicEndpointConfigBuilder;
    /// <summary>On unless set.</summary>
    function WithGreaseQuicBit(AEnabled: Boolean): IQuicEndpointConfigBuilder;
    /// <summary>Random IDs of 8 bytes unless set; nil raises EQuicArgumentException.</summary>
    function WithConnectionIdGenerator(
      const AFactory: IConnectionIdGeneratorFactory): IQuicEndpointConfigBuilder;
    /// <summary>Each endpoint draws 32 random bytes of its own unless a key is set, which lets
    /// it still reset connections after a restart. Endpoints that share a key must give every
    /// connection ID only to the one that holds it: a reset from another ends the connection
    /// (RFC 9000 21.11). Raises EQuicArgumentException for nil or fewer than 16
    /// bytes.</summary>
    function WithStatelessResetKey(const AKey: IQuicSecretBuffer): IQuicEndpointConfigBuilder;
    /// <summary>The system clock unless set; nil raises EQuicArgumentException.</summary>
    function WithWallClock(const AClock: IQuicWallClock): IQuicEndpointConfigBuilder;
    /// <summary>An in-memory store of 256 servers with 2 tokens each unless set; nil raises
    /// EQuicArgumentException.</summary>
    function WithTokenStore(const AFactory: ITokenStoreFactory): IQuicEndpointConfigBuilder;
    function Build: IQuicEndpointConfig;
  end;

  /// <summary>What a client connection needs. Immutable.</summary>
  IQuicClientConfig = interface(IInterface)
    ['{9B0D5C2E-6F41-4B7A-9C38-1E6A4D2F8B57}']
    function Transport: IQuicTransportConfig;
    function Tls: IQuicTlsClientFactory;
    /// <summary>The version a connection starts in when none is remembered for the
    /// server.</summary>
    function Version: UInt32;
    /// <summary>The length of the first Destination Connection ID.</summary>
    function InitialDcidLength: Int32;
    /// <summary>Whether the client moves to the server's preferred address (RFC 9000
    /// 9.6).</summary>
    function PreferredAddressMigration: Boolean;
  end;

  IQuicClientConfigBuilder = interface(IInterface)
    ['{3E7A91C4-0D2B-4F66-A8D5-72C9B10E4A93}']
    /// <summary>The defaults of the transport builder unless set; nil raises
    /// EQuicArgumentException.</summary>
    function WithTransport(const ATransport: IQuicTransportConfig): IQuicClientConfigBuilder;
    /// <summary>QUIC v1 unless set; raises EQuicArgumentException for a version not
    /// supported.</summary>
    function WithVersion(AVersion: UInt32): IQuicClientConfigBuilder;
    /// <summary>8 unless set; 8 to 20 (RFC 9000 7.2), else EQuicArgumentException.</summary>
    function WithInitialDcidLength(AValue: Int32): IQuicClientConfigBuilder;
    /// <summary>
    /// On unless set. Once the handshake is confirmed, a client whose server sent a
    /// preferred_address probes the address of the family of the server's current one, and
    /// moves to it when the probe is answered (RFC 9000 9.6). It stays where it is when the
    /// server offers no address of that family, or one that is not a unicast address, or a
    /// loopback one for a server that is not on loopback (RFC 9000 21.5.6). PathValidated and
    /// PathSwitched report the move, on a path of its own; PathValidationFailed reports a probe
    /// that failed.
    /// </summary>
    function WithPreferredAddressMigration(AEnabled: Boolean): IQuicClientConfigBuilder;
    function Build: IQuicClientConfig;
  end;

  /// <summary>What a server connection needs. Immutable.</summary>
  IQuicServerConfig = interface(IInterface)
    ['{6A24E8F1-53B9-4C0D-BE17-9F48D3A06C25}']
    function Transport: IQuicTransportConfig;
    function Tls: IQuicTlsServerFactory;
    /// <summary>Whether the application takes 0-RTT data, which can be replayed (RFC 9001
    /// 9.2).</summary>
    function EarlyData: Boolean;
    /// <summary>The application's settings 0-RTT data depends on, of any size.</summary>
    function ApplicationEarlyDataContext: TBytes;
    /// <summary>The key set by WithTokenKey; nil when none was set.</summary>
    function TokenKey: IQuicSecretBuffer;
    /// <summary>The codec set by WithTokenCodec; nil when none was set. The endpoint then
    /// builds the default codec from its config's Crypto, under TokenKey or, without one, a
    /// random key of its own.</summary>
    function TokenCodec: ITokenCodec;
    /// <summary>Makes the one token log of each server endpoint.</summary>
    function TokenLog: ITokenLogFactory;
    /// <summary>In milliseconds.</summary>
    function RetryTokenLifetimeMs: UInt64;
    /// <summary>In milliseconds.</summary>
    function NewTokenLifetimeMs: UInt64;
    /// <summary>Whether the endpoint answers an Initial without a valid token by a Retry (RFC
    /// 9000 8.1.2).</summary>
    function RetryRequired: Boolean;
    /// <summary>Whether the server follows a client that moves to another address (RFC 9000
    /// 9.3, 9.4). When not, it sends disable_active_migration and drops packets from any other
    /// address; a client that moves to the preferred address is followed there even so, and
    /// wherever it moves after that (RFC 9000 18.2).</summary>
    function Migration: Boolean;
    /// <summary>The IPv4 preferred address (RFC 9000 9.6); of family None for none.</summary>
    function PreferredAddressIpv4: TQuicAddress;
    /// <summary>The same for IPv6.</summary>
    function PreferredAddressIpv6: TQuicAddress;
    /// <summary>The undecided incomings an endpoint keeps at most.</summary>
    function MaxIncoming: Int32;
    function IncomingBufferLimits: TQuicIncomingBufferLimits;
  end;

  IQuicServerConfigBuilder = interface(IInterface)
    ['{C8F03B5D-7E12-4A9C-84B6-2D51A6E9037F}']
    /// <summary>The defaults of the transport builder unless set; nil raises
    /// EQuicArgumentException.</summary>
    function WithTransport(const ATransport: IQuicTransportConfig): IQuicServerConfigBuilder;
    /// <summary>Off unless set.</summary>
    function WithEarlyData(AEnabled: Boolean): IQuicServerConfigBuilder;
    /// <summary>An empty context for none.</summary>
    function WithApplicationEarlyDataContext(const AContext: TBytes): IQuicServerConfigBuilder;
    /// <summary>The default codec, under a random key of each endpoint, unless set; nil raises
    /// EQuicArgumentException. Set one of WithTokenKey and WithTokenCodec, not both: Build
    /// raises EQuicArgumentException.</summary>
    function WithTokenCodec(const ACodec: ITokenCodec): IQuicServerConfigBuilder;
    /// <summary>The default codec under AKey, as servers sharing a deployment need; nil or a
    /// key shorter than 32 bytes raises EQuicArgumentException. Set one of WithTokenKey and
    /// WithTokenCodec, not both.</summary>
    function WithTokenKey(const AKey: IQuicSecretBuffer): IQuicServerConfigBuilder;
    /// <summary>A 10 MiB log of 1,000,000 redemptions a period unless set; nil raises
    /// EQuicArgumentException.</summary>
    function WithTokenLog(const AFactory: ITokenLogFactory): IQuicServerConfigBuilder;
    /// <summary>In milliseconds, 15000 unless set; raises EQuicArgumentException below 1 and
    /// above (2^62-1) div 1000.</summary>
    function WithRetryTokenLifetimeMs(AValue: UInt64): IQuicServerConfigBuilder;
    /// <summary>In milliseconds, 14 days unless set; the same range as the Retry
    /// token's.</summary>
    function WithNewTokenLifetimeMs(AValue: UInt64): IQuicServerConfigBuilder;
    /// <summary>Off unless set.</summary>
    function WithRetryRequired(AEnabled: Boolean): IQuicServerConfigBuilder;
    /// <summary>On unless set.</summary>
    function WithMigration(AEnabled: Boolean): IQuicServerConfigBuilder;
    /// <summary>
    /// Addresses the client is asked to move to once the handshake is confirmed (RFC 9000 9.6),
    /// one per family; an address of family None leaves that family out. None unless set. The
    /// host must receive on them, naming the one a datagram came to in TQuicDatagramInfo.Local,
    /// and send each transmit from its Local. The parameter is sent only to a client whose
    /// first datagram the host names a local address for, other than a wildcard one of the port
    /// of a preferred address: a host that cannot tell the two apart would answer from the
    /// wrong one. Raises EQuicArgumentException when both are None, and for an address of the
    /// wrong family, an unspecified one or a port of 0.
    /// </summary>
    function WithPreferredAddress(const AIpv4,
      AIpv6: TQuicAddress): IQuicServerConfigBuilder;
    /// <summary>4096 unless set; raises EQuicArgumentException below 1.</summary>
    function WithMaxIncoming(AValue: Int32): IQuicServerConfigBuilder;
    /// <summary>64 KiB each and 16 MiB in all unless set. Raises EQuicArgumentException for a
    /// PerIncoming below 1456, which holds one Initial, or a Total below it.</summary>
    function WithIncomingBufferLimits(
      const ALimits: TQuicIncomingBufferLimits): IQuicServerConfigBuilder;
    function Build: IQuicServerConfig;
  end;

implementation

end.
