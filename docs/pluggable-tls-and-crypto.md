# Pluggable parts

**QuicLib4Pascal docs** · [Home](README.md) · [Getting started](getting-started.md) · [Cookbook](cookbook.md) · Pluggable parts · [Driving the core](sans-io-driving.md) · [Security model](security-model.md)

QuicLib4Pascal reaches TLS, cryptography, the network and time only through interfaces of its own, so each can be replaced. The defaults are built on TlsLib4Pascal; how to configure TLS itself — trust, certificates, sessions — is in [its documentation](https://github.com/Xor-el/TlsLib4Pascal/tree/master/docs).

## 1. The seams

| Interface | Does | Default | Installed with |
|---|---|---|---|
| `IQuicTlsClientFactory`, `IQuicTlsServerFactory` | One TLS 1.3 handshake per connection | `TDefaultQuicTlsClientFactory`, `TDefaultQuicTlsServerFactory`, over a TlsLib configuration | `TQuicClientConfigBuilder.Create`, `TQuicServerConfigBuilder.Create` |
| `IQuicCryptoProvider` | HKDF, packet and header protection keys, random bytes | `TDefaultQuicCryptoProvider` | `TQuicEndpointConfigBuilder.Create` |
| `ICongestionControllerFactory` | The congestion controller of each connection | CUBIC; `TNewRenoControllerFactory` and `TBbrControllerFactory` are the others supplied | `WithCongestion` on the transport builder |
| `IQuicTraceSinkFactory` | The trace sink of each connection | none (no tracing); `TQlog.Directory` for qlog files | `WithTrace` on the endpoint builder, or `TQuicLibOptions.Trace` |
| `IConnectionIdGeneratorFactory` | Connection IDs | Random, 8 bytes | `WithConnectionIdGenerator` |
| `ITokenCodec`, `ITokenLogFactory`, `ITokenStoreFactory` | Address validation tokens, the record of used ones, a client's stored tokens | AES-GCM tokens under a random key; a bounded in-memory log and store | `WithTokenCodec` or `WithTokenKey`, `WithTokenLog`, `WithTokenStore` |
| `IQuicWallClock` | The time that tokens are issued and expire at | The system clock | `WithWallClock` |
| `IQuicDatagramSocket`, `IQuicMonotonicClock` | The UDP socket and the clock of a client or server | `TQuicUdpSocket`, `TQuicSystemMonotonicClock` | The socket overloads of `TQuicClient.Open` and `TQuicServer.Open` |
| `IQuicPeerVerdictResolver` | A certificate decision that the TLS configuration defers | None: a deferred certificate is rejected | The last parameter of `Open` |
| `IQuicHostResolver` | Name lookup for `Connect` by host name | The system resolver | `SetHostResolver` on a client |

## 2. Plug in a TLS configuration of your own

`TQuicLib` builds the TLS configuration for you. For anything else — an encrypted key or a PKCS#12 credential, a binary ALPN name, a trust source or a posture of your choice — build a TlsLib4Pascal configuration as [its documentation](https://github.com/Xor-el/TlsLib4Pascal/tree/master/docs) describes, and give it to QuicLib4Pascal's factory. One crypto provider serves the handshake and the packets, so take it from the configuration:

```pascal
uses TlpITlsConfig, QlpIQuicTls, QlpDefaultQuicTls, QlpIQuicCryptoProvider,
  QlpDefaultQuicCryptoProvider, QlpIQuicConfig, QlpQuicConfigBuilders, QlpQuicConfigTypes,
  QlpQuicCommonTypes, QlpIQuicNet, QlpQuicClient;

var
  LTlsConfig: ITlsClientConfig;   // built as TlsLib4Pascal's documentation describes: TLS 1.3 only, with ALPN
  LCrypto: IQuicCryptoProvider;
  LEndpointBuilder: IQuicEndpointConfigBuilder;
  LClientBuilder: IQuicClientConfigBuilder;
  LSetup: TQuicClientSetup;
  LClient: IQuicClient;
begin
  LCrypto := TDefaultQuicCryptoProvider.Create(LTlsConfig.Crypto) as IQuicCryptoProvider;
  LEndpointBuilder := TQuicEndpointConfigBuilder.Create(LCrypto)
    as IQuicEndpointConfigBuilder;                // one provider for the handshake and the packets
  LClientBuilder := TQuicClientConfigBuilder.Create(
    TDefaultQuicTlsClientFactory.Create(LTlsConfig) as IQuicTlsClientFactory)
    as IQuicClientConfigBuilder;
  // further With... calls on the builders go here (§5, §6)
  LSetup := TQuicClientSetup.Create(LEndpointBuilder.Build, LClientBuilder.Build);
  LClient := TQuicClient.Open(LSetup, TQuicAddress.Parse('0.0.0.0', 0));
end;
```

The server is the same with a server configuration, written out:

```pascal
uses TlpITlsConfig, QlpIQuicTls, QlpDefaultQuicTls, QlpIQuicCryptoProvider,
  QlpDefaultQuicCryptoProvider, QlpIQuicConfig, QlpQuicConfigBuilders, QlpQuicConfigTypes,
  QlpQuicCommonTypes, QlpIQuicNet, QlpQuicServer;

var
  LTlsConfig: ITlsServerConfig;   // built as TlsLib4Pascal's documentation describes: TLS 1.3 only, with ALPN
  LCrypto: IQuicCryptoProvider;
  LEndpointBuilder: IQuicEndpointConfigBuilder;
  LServerBuilder: IQuicServerConfigBuilder;
  LSetup: TQuicServerSetup;
  LServer: IQuicServer;
begin
  LCrypto := TDefaultQuicCryptoProvider.Create(LTlsConfig.Crypto) as IQuicCryptoProvider;
  LEndpointBuilder := TQuicEndpointConfigBuilder.Create(LCrypto)
    as IQuicEndpointConfigBuilder;
  LServerBuilder := TQuicServerConfigBuilder.Create(
    TDefaultQuicTlsServerFactory.Create(LTlsConfig) as IQuicTlsServerFactory)
    as IQuicServerConfigBuilder;
  // further With... calls on the builders go here (§5, §6)
  LSetup := TQuicServerSetup.Create(LEndpointBuilder.Build, LServerBuilder.Build);
  LServer := TQuicServer.Open(LSetup, TQuicAddress.Parse('0.0.0.0', 4433));
end;
```

What QUIC asks of the TLS configuration:

- It offers **TLS 1.3 only**. The default factories refuse a configuration that does not.
- It names **at least one ALPN protocol** (RFC 9001 8.1).
- A server's credential is loaded through the same crypto provider as the rest of the configuration.
- For **0-RTT**, the TLS configuration must allow early data (see [TlsLib4Pascal's 0-RTT recipe](https://github.com/Xor-el/TlsLib4Pascal/blob/master/docs/cookbook.md#0-rtt-early-data)); a client configuration also needs a session cache, and the QUIC server configuration needs `WithEarlyData(True)`. If the data depends on application settings, give them to `WithApplicationEarlyDataContext`. First read [0-RTT can be replayed](security-model.md#0-rtt-can-be-replayed).

What `TQuicLib` builds for you is TlsLib4Pascal's Hardened preset with these rules.

## 3. Write your own TLS or crypto backend

Implement the interfaces in `QlpIQuicTls` (`IQuicTlsClientFactory`, `IQuicTlsServerFactory` and the sessions they create) or `QlpIQuicCryptoProvider`, and pass your factory or provider to the builders. The shape of a crypto provider:

```pascal
uses QlpIQuicSecretBuffer, QlpQuicCryptoTypes, QlpIQuicCryptoProvider;

type
  TMyQuicCrypto = class(TInterfacedObject, IQuicCryptoProvider)
  public
    function CreateHkdf(AHash: TQuicHashAlgorithm): IQuicHkdf;
    function CreatePacketKey(AAead: TQuicAeadAlgorithm;
      const AKey, AIv: IQuicSecretBuffer): IQuicPacketKey;
    function CreateHeaderKey(AAlgorithm: TQuicHeaderProtectionAlgorithm;
      const AKey: IQuicSecretBuffer): IQuicHeaderKey;
    function CreateRandom: IQuicRandom;
  end;
```

The contract, in short:

- **Factories and the crypto provider are called from several threads; what they create is single-threaded.** Make the factory thread-safe, and give each product its own state.
- **A TLS session has no record layer.** It takes and returns handshake bytes per encryption level, hands out the traffic secrets, and pauses on a server after the ClientHello. From that pause on, a server session names the server_name the client offered in `ServerName` (empty when none), which the connection reports as `TQuicConnectionInfo.ServerName`.
- **`IQuicPacketKey.TryOpen` returns `False` on an authentication failure and leaves no plaintext.**
- **A provider that cannot build an algorithm raises `EQuicNotSupportedException` when asked to**, not later.

QuicLib4Pascal derives the QUIC keys and protects the packets itself (RFC 9001, RFC 9369) over `IQuicCryptoProvider`.

## 4. Decide certificates on your own threads

When the TLS configuration defers its decision about a peer's certificate, the connection parks and asks an `IQuicPeerVerdictResolver`. It runs off the thread that drives the connection — on at most `MaxConcurrentVerdicts` threads, with `MaxPendingVerdicts` more waiting (see [Bound a server](cookbook.md#bound-a-server)) — so it must be thread-safe, and it must return in the end. **A deferred certificate is rejected** when no resolver is given, when the resolver raises, or when none answers by the deadline (`WithVerdictDeadlineMs`, 10 s unless the TLS configuration sets one).

```pascal
uses QlpQuicConfigTypes, QlpQuicCommonTypes, QlpQuicTlsTypes, QlpIQuicPeerVerdict, QlpIQuicNet,
  QlpQuicClient;

type
  TMyResolver = class(TInterfacedObject, IQuicPeerVerdictResolver)
  public
    function Resolve(const AContext: TQuicPeerVerdictContext; out AAlert: Byte): Boolean;
  end;

function TMyResolver.Resolve(const AContext: TQuicPeerVerdictContext; out AAlert: Byte): Boolean;
begin
  // reject until a check of your own, over AContext.Chain, HostName, OcspStaple ..., passes:
  // what the TLS configuration deferred (revocation, say) is checked here or not at all
  Result := False;
  AAlert := 42;                            // the TLS alert sent on a rejection: 42 = bad_certificate
end;

var
  LSetup: TQuicClientSetup;          // as in §2
  LClient: IQuicClient;
begin
  LClient := TQuicClient.Open(LSetup, TQuicAddress.Parse('0.0.0.0', 0),
    TMyResolver.Create as IQuicPeerVerdictResolver);
end;
```

`TQuicLib.VerdictResolver` adapts a TlsLib4Pascal resolver to this interface; the form that takes an owner frees that object with the resolver's last reference. What a TlsLib4Pascal resolver can check, such as live revocation, is in [its documentation](https://github.com/Xor-el/TlsLib4Pascal/tree/master/docs).

## 5. Congestion control, tracing and connection IDs

Each of these is one line on a builder. `LEndpointBuilder` and `LCrypto` are those of §2; `LTransport` is a transport builder as in [Tune streams, windows and timeouts](cookbook.md#tune-streams-windows-and-timeouts), whose `Build` goes to `WithTransport` on the client or server builder of §2. A congestion controller of your own implements `ICongestionController` and its factory:

```pascal
uses QlpIQuicConfig, QlpICongestionController, QlpNewRenoController, QlpQlogFileOutput,
  QlpIConnectionIdGenerator, QlpRandomConnectionIdGenerator;

begin
  LTransport.WithCongestion(TNewRenoControllerFactory.Create as ICongestionControllerFactory);
  LEndpointBuilder.WithTrace(TQlog.Directory('qlogs'));     // or an IQuicTraceSinkFactory of your own
  LEndpointBuilder.WithConnectionIdGenerator(
    TRandomConnectionIdGeneratorFactory.Create(LCrypto, 16) as IConnectionIdGeneratorFactory);  // 16-byte IDs
end;
```

A controller is told of each packet in flight it sends (`OnPacketSent`, with the bytes in flight and whether the sender had run out of data when the packet was sent), of each one declared lost (`OnPacketLost`, before the `OnCongestionEvent` for the losses together) and of each ACK frame that newly acknowledges packets in flight or declares some lost (`OnPacketsAcked`, whose `NewlyAckedBytes` and `LargestAckedSentAt` are 0 for a frame that only declares losses). The frame comes with the bytes in flight once it is handled and a `TQuicRateSample`: the delivery rate of the newest packet it newly acknowledged, the time and bytes the rate is over, whether the sender had run out of data when that packet was sent, the bytes in flight when it was sent and the bytes declared lost since, and the bytes delivered and lost over the connection's life, as draft-ietf-ccwg-bbr 4.1 defines them. A packet that leaves the flight at a change of path or the discard of keys is neither acknowledged nor lost to the controller. `HoldsAppLimited` lets a controller keep the connection marked application limited, as BBR does in ProbeRTT. A sender whose write was cut short by the credit of the peer is not marked application limited (draft 4.1.1.3.1) until it writes that stream again, finishes it or resets it, while `TQuicAckSummary.AppLimited`, which CUBIC and NewReno read, counts a window left unused for lack of data or credit (RFC 9002 7.8). The signal fails for an application that sizes its writes by `WritableBytes`, which is never cut short, and for one that leaves a stream short-written for good, which keeps the connection from ever being marked; a stream held back for good by its own `MAX_STREAM_DATA` has the same effect on the connection as a whole. A controller that works only at the rate it asks for, as BBR does, says so with `RequiresPacing` on its factory, and `Build` refuses it together with `WithPacing(False)`. The BBR supplied, `TBbrControllerFactory`, comes with a [patent notice](cookbook.md#bbr).

A trace sink takes the events of a connection on the thread that drives it; it must not call into the connection and must not raise. See [Driving the core: Tracing](sans-io-driving.md#tracing-and-qlog).

## 6. Tokens and stateless reset across servers

Several servers behind one address need shared keys, `WithTokenKey` for address validation tokens and `WithStatelessResetKey` for stateless resets. Servers that share a reset key must route every connection ID only to the server that holds it: a stateless reset from another server ends the connection (RFC 9000 21.11). The recipe, with the code, is [Run several servers behind one address](cookbook.md#run-several-servers-behind-one-address).

## 7. Your own socket and clock

`TQuicClient.Open` and `TQuicServer.Open` take your own `IQuicDatagramSocket`, which the client or server alone uses from then on and closes, an optional `IQuicMonotonicClock`, and an optional resolver:

```pascal
uses QlpQuicConfigTypes, QlpIQuicNetSocket, QlpIQuicMonotonicClock, QlpIQuicNet, QlpQuicServer;

var
  LSetup: TQuicServerSetup;           // as in §2
  LSocket: IQuicDatagramSocket;       // yours
  LClock: IQuicMonotonicClock;        // yours; nil is the system's monotonic clock
  LServer: IQuicServer;
begin
  LServer := TQuicServer.Open(LSetup, LSocket, LClock);
end;
```

The contract of a socket:

- **It is non-blocking.** `TrySend` and `TryReceive` answer at once (`WouldBlock` when nothing could be sent), and `Wait` blocks for readability or, when asked, writability.
- **One thread uses it, except `Wake`**, which ends the current or next `Wait` from any thread and never raises.
- **It may take sends in runs.** A socket that also implements `IQuicSegmentedDatagramSocket` sends datagrams of one size (the last may be shorter) to one peer in one call through `TrySendSegments`, at most `SegmentLimit` of them and `TQuicEventLoop.MaxSegmentedBytes` bytes; the event loop uses it while `SegmentLimit` is above 1, and sends one datagram per `TrySend` otherwise.
- **It may receive in runs.** A socket that also implements `IQuicBatchReceiveDatagramSocket` hands over several datagrams in one `TryReceiveBatch`; the event loop uses it while `BatchBufferSize` is above 0, with a buffer of that size, and takes one datagram per `TryReceive` otherwise.
- **A clock does not step**; its instants are in microseconds.

To tune the UDP socket the library supplies, see [Tune the socket](cookbook.md#tune-the-socket).

## Endpoint settings

`IQuicEndpointConfigBuilder`, for both roles:

| Method | Default | What it is for |
|---|---|---|
| `WithSupportedVersions` | v1, v2 | The QUIC versions spoken, by preference |
| `WithTrace` | none | The trace sink factory of the endpoint's connections |
| `WithMaxReceiveUdpPayloadSize` | 65527 (1200 to 65527) | The largest UDP payload accepted, advertised to the peer; a host with smaller receive buffers sets its buffer size |
| `WithPathMtu` | on, 1472 for IPv4, 1452 for IPv6 | Whether larger datagrams are probed for once the handshake is confirmed, and the largest payload to probe for on each address family (`TQuicPathMtuSettings`; 1200 to 65527) |
| `WithGreaseQuicBit` | on | Accept the QUIC bit with either value and send it unpredictably (RFC 9287) |
| `WithConnectionIdGenerator` | random, 8 bytes | The connection IDs the endpoint issues |
| `WithStatelessResetKey` | random for each endpoint | The key stateless reset tokens come from (16 bytes or more); set it to reset connections after a restart |
| `WithWallClock` | the system clock | The time token lifetimes are measured on |
| `WithTokenStore` | in memory, 256 servers with 2 tokens each | A client's stored NEW_TOKEN tokens |

## Server settings

`IQuicServerConfigBuilder`:

| Method | Default | What it is for |
|---|---|---|
| `WithTransport` | the transport defaults | Streams, windows, timeouts and congestion control (see [Tune streams, windows and timeouts](cookbook.md#tune-streams-windows-and-timeouts)) |
| `WithRetryRequired` | off | Answer every Initial without a valid token with a Retry, at one round trip each |
| `WithMigration` | on | Follow a client that moves to another address, after validating the path; off sends `disable_active_migration` |
| `WithPreferredAddress` | none | Addresses, one per family, that clients are asked to move to once the handshake is confirmed (RFC 9000 9.6); see [Driving the core: Your own loop](sans-io-driving.md#your-own-loop) |
| `WithMaxIncoming` | 4096 | The undecided connection attempts the endpoint keeps |
| `WithIncomingBufferLimits` | 64 KiB each, 16 MiB in all | The datagrams held for each undecided attempt, and for all of them |
| `WithRetryTokenLifetimeMs` | 15000 ms | How long a Retry token is valid |
| `WithNewTokenLifetimeMs` | 14 days | How long a NEW_TOKEN token is valid; each is single use |
| `WithTokenKey` | random for each endpoint | The key address validation tokens are made under (32 bytes or more); the endpoint builds the default codec from its own crypto provider. Set one of `WithTokenKey` and `WithTokenCodec`, not both |
| `WithTokenCodec`, `WithTokenLog` | AES-GCM codec; a log of 1,000,000 redemptions in 10 MiB | Your own token format, and the record of used tokens |
| `WithEarlyData` | off | Take 0-RTT data; it can be replayed |
| `WithApplicationEarlyDataContext` | empty | The application settings that 0-RTT data depends on |

## Client settings

`IQuicClientConfigBuilder`:

| Method | Default | What it is for |
|---|---|---|
| `WithTransport` | the transport defaults | Streams, windows, timeouts and congestion control |
| `WithVersion` | v1 | The version a connection starts in |
| `WithInitialDcidLength` | 8 (8 to 20) | The length of the first destination connection ID |
| `WithPreferredAddressMigration` | on | Move to the server's preferred address when it offers one |
