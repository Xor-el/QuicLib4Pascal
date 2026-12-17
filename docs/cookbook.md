# Cookbook

**QuicLib4Pascal docs** · [Home](README.md) · [Getting started](getting-started.md) · Cookbook · [Pluggable parts](pluggable-tls-and-crypto.md) · [Driving the core](sans-io-driving.md) · [Security model](security-model.md)

Task-oriented recipes. Each is self-contained — copy one without reading the rest. Throughout, `LSetup` is the `TQuicClientSetup` or `TQuicServerSetup` from `TQuicLib.NewClient` or `NewServer`, `LClient` and `LServer` are the `IQuicClient` and `IQuicServer` that `TQuicClient.Open` and `TQuicServer.Open` return, `LConnection` is an `IQuicNetConnection` from `Connect` or `TryAccept`, `LStream` is an `IQuicNetStream` from `TryOpenStream` or `TryAcceptStream`, `LEndpointBuilder`, `LServerBuilder` and `LClientBuilder` are the builders of a hand-built configuration and `LCrypto` is its crypto provider ([Pluggable parts §2](pluggable-tls-and-crypto.md#2-plug-in-a-tls-configuration-of-your-own)), and `LoadFile` is the small helper from [Getting started §2](getting-started.md#2-a-certificate-to-test-with). A timeout is in milliseconds; zero or less waits without bound. New to the library? Read [Getting started](getting-started.md) first.

**Recipes**

- [Connect a client](#connect-a-client)
- [Stand up a server](#stand-up-a-server)
- [Serve many connections](#serve-many-connections)
- [Connect by host name](#connect-by-host-name)
- [Serve IPv4 and IPv6](#serve-ipv4-and-ipv6)
- [Use a TLS configuration of your own](#use-a-tls-configuration-of-your-own)
- [Choose the application protocol (ALPN)](#choose-the-application-protocol-alpn)
- [Serve several names on one port](#serve-several-names-on-one-port)
- [Inspect the connection](#inspect-the-connection)
- [Open several streams](#open-several-streams)
- [Read and write a whole message](#read-and-write-a-whole-message)
- [Use a stream as a `TStream`](#use-a-stream-as-a-tstream)
- [Tune streams, windows and timeouts](#tune-streams-windows-and-timeouts)
- [Bound a server](#bound-a-server)
- [Send datagrams](#send-datagrams)
- [Tune path MTU discovery](#tune-path-mtu-discovery)
- [Resume sessions](#resume-sessions)
- [Send 0-RTT early data](#send-0-rtt-early-data)
- [Survive a network change](#survive-a-network-change)
- [Move clients to a preferred address](#move-clients-to-a-preferred-address)
- [Handle a lost connection](#handle-a-lost-connection)
- [Close cleanly](#close-cleanly)
- [Tune the socket](#tune-the-socket)
- [Turn off UDP segmentation](#turn-off-udp-segmentation)
- [Receive several datagrams in one call](#receive-several-datagrams-in-one-call)
- [Run several servers behind one address](#run-several-servers-behind-one-address)
- [Choose QUIC versions](#choose-quic-versions)
- [Choose a congestion controller](#choose-a-congestion-controller)
- [Trace a connection (qlog)](#trace-a-connection-qlog)
- [Drive the core yourself](#drive-the-core-yourself)

---

## Connect a client

A client that verifies the server against your CA bundle and the name it connects to. `TQuicLib.NewClient` builds the setup; `TQuicClient.Open` binds a UDP socket to a local address (`0.0.0.0:0` is any IPv4 address and port):

```pascal
uses QlpQuicLib, QlpQuicConfigTypes, QlpQuicCommonTypes, QlpIQuicNet, QlpQuicClient;

var
  LSetup: TQuicClientSetup;
  LClient: IQuicClient;
  LConnection: IQuicNetConnection;
begin
  LSetup := TQuicLib.NewClient(LoadFile('ca.pem'), ['demo']);   // trust anchors (PEM or one DER), ALPN names
  LClient := TQuicClient.Open(LSetup, TQuicAddress.Parse('0.0.0.0', 0));
  LConnection := LClient.Connect('localhost', 4433, 10000);     // completes or raises -- fail-closed
end;
```

`TQuicAddress.Parse` raises `EQuicArgumentException` for text that is not an IP address; `TryParse` returns `False` instead. Keep `LSetup`: every connection opened from it can resume the sessions of the others.

## Stand up a server

`TQuicLib.NewServer` takes the certificate chain (leaf first) and the unencrypted private key, each PEM or DER, and the application protocols the server speaks:

```pascal
uses QlpQuicLib, QlpQuicConfigTypes, QlpQuicCommonTypes, QlpIQuicNet, QlpQuicServer;

var
  LSetup: TQuicServerSetup;
  LServer: IQuicServer;
begin
  LSetup := TQuicLib.NewServer(LoadFile('server.pem'), LoadFile('server.key'), ['demo']);
  LServer := TQuicServer.Open(LSetup, TQuicAddress.Parse('0.0.0.0', 4433));  // 0 asks for any port
  // LServer.LocalAddress is the address it listens on
end;
```

`NewServer` raises `EQuicArgumentException` for a chain or key it cannot use. For an encrypted key or a PKCS#12 file, build the configuration by hand: see [Use a TLS configuration of your own](#use-a-tls-configuration-of-your-own).

## Serve many connections

`TryAccept` hands out each connection once its handshake has completed (with 0-RTT on, at its first early stream). Give every connection its own thread, and end the accept loop on `EQuicNetClosed`, which a waiting `TryAccept` raises after `LServer.Close`:

```pascal
uses Classes, SysUtils, QlpQuicNetExceptions, QlpIQuicNet;

type
  TConnectionThread = class(TThread)
  strict private
    FConnection: IQuicNetConnection;
  protected
    procedure Execute; override;
  public
    constructor Create(const AConnection: IQuicNetConnection);
  end;

constructor TConnectionThread.Create(const AConnection: IQuicNetConnection);
begin
  FreeOnTerminate := True;
  FConnection := AConnection;
  inherited Create(False);   // it runs once the constructor has returned
end;

procedure TConnectionThread.Execute;
var
  LStream: IQuicNetStream;
begin
  try
    while FConnection.TryAcceptStream(30000, LStream) do
    begin
      // serve the stream: read, write, Finish
    end;
  except
    on EQuicNetException do
      ;   // this connection ended; the others go on
  end;
  FConnection.Close;
end;

procedure AcceptLoop(const AServer: IQuicServer);
var
  LConnection: IQuicNetConnection;
begin
  try
    while AServer.TryAccept(0, LConnection) do      // 0 waits until a connection arrives or the server closes
      TConnectionThread.Create(LConnection);
  except
    on EQuicNetClosed do
      ;   // AServer.Close was called: the loop is over
  end;
end;
```

Cap what you accept: each connection can hold its windows of unread data. See [Bound a server](#bound-a-server) and the [security model](security-model.md#left-to-the-application).

## Connect by host name

`Connect(host, port, timeout)` takes an IP literal, a `localhost` name or an ASCII host name. A client reaches only the address families its socket does; open it on `[::]` to reach both, where the system allows a dual-stack socket:

```pascal
uses QlpQuicConfigTypes, QlpQuicCommonTypes, QlpQuicNetTypes, QlpIQuicNet, QlpQuicClient;

var
  LPolicy: TQuicConnectPolicy;
begin
  LClient := TQuicClient.Open(LSetup, TQuicAddress.Parse('::', 0));

  LPolicy := TQuicConnectPolicy.Default;
  LPolicy.Mode := TQuicConnectMode.Race;                      // the default; also First and Serial
  LPolicy.AttemptDelayMs := 250;
  LClient.SetConnectPolicy(LPolicy);

  LConnection := LClient.Connect('localhost', 4433, 10000);
end;
```

The timeout covers the lookup and every attempt. `Race` starts a new attempt after each delay and keeps the first handshake that completes; `Serial` tries one address after another; `First` tries the first address alone. For your own lookup, give `SetHostResolver` an `IQuicHostResolver`, or pass the addresses to `Connect`. A name with no usable address raises `EQuicNetResolveFailed`.

## Serve IPv4 and IPv6

A server opened on `[::]` also takes IPv4 peers where the system carries IPv4 on an IPv6 socket. To know which you got, open the socket yourself:

```pascal
uses QlpQuicConfigTypes, QlpQuicCommonTypes, QlpQuicNetTypes, QlpIQuicNetSocket, QlpQuicUdpSocket,
  QlpIQuicNet, QlpQuicServer;

var
  LSocket: IQuicDatagramSocket;
begin
  LSocket := TQuicUdpSocket.Open(TQuicAddress.Parse('::', 4433));
  if not (TQuicDatagramSocketCapability.DualStack in LSocket.Capabilities) then
    WriteLn('IPv6 only: open a second server on 0.0.0.0 for IPv4');
  LServer := TQuicServer.Open(LSetup, LSocket);
end;
```

For an IPv6-only server, open with `TQuicUdpSocketOptions.Default` and `DualStack` set to `False` (see "Tune the socket" below). On a dual-stack socket an IPv4 peer's address reads as `::ffff:a.b.c.d`; `TryUnmapIpv4` of the address gives the IPv4 form.

## Use a TLS configuration of your own

`TQuicLib` builds one safe configuration. Anything else -- a private CA that is not a bundle you can load, the operating system's root store, a pinned key -- is a TlsLib4Pascal configuration that you build as its documentation describes. Build the setup from it as in [Pluggable parts §2](pluggable-tls-and-crypto.md#2-plug-in-a-tls-configuration-of-your-own), which writes out the client and the server.

| You want | In TlsLib4Pascal's documentation |
|---|---|
| Trust a private CA | [Certificate verification, §1](https://github.com/Xor-el/TlsLib4Pascal/blob/master/docs/certificate-verification.md#1-trust-a-private-or-self-signed-ca) |
| Trust the operating system's root store | [OS system trust](https://github.com/Xor-el/TlsLib4Pascal/blob/master/docs/system-trust.md) |
| Pin a public key | [Certificate verification, §2](https://github.com/Xor-el/TlsLib4Pascal/blob/master/docs/certificate-verification.md#2-pin-a-public-key) |
| Client certificates (mutual TLS) | [Cookbook: Mutual TLS](https://github.com/Xor-el/TlsLib4Pascal/blob/master/docs/cookbook.md#mutual-tls-client-certificates) |
| Live revocation checks | [Cookbook: Set a revocation posture](https://github.com/Xor-el/TlsLib4Pascal/blob/master/docs/cookbook.md#set-a-revocation-posture) |
| A key log for Wireshark | [Cookbook: The dangerous surface](https://github.com/Xor-el/TlsLib4Pascal/blob/master/docs/cookbook.md#the-dangerous-surface-dev-only) |

The library's tests exercise mutual TLS in the TLS layer only, not through `TQuicServer` and `TQuicClient`. Three rules come from QUIC itself: the configuration offers TLS 1.3 only, it names at least one ALPN protocol (RFC 9001 8.1), and a client configuration needs a session cache to resume.

## Choose the application protocol (ALPN)

The client offers names, the server picks one both speak, and a connection with no name in common fails. Both facade calls take the names as text, each 1 to 255 ASCII characters:

```pascal
uses QlpQuicLib, QlpQuicConfigTypes;

var
  LSetup: TQuicServerSetup;
begin
  LSetup := TQuicLib.NewServer(LoadFile('server.pem'), LoadFile('server.key'),
    ['myproto/2', 'myproto/1']);
end;
```

`NewClient` and `NewServer` raise `EQuicArgumentException` for no name at all, an empty or non-ASCII name, one over 255 bytes, a name given twice, or names that, with one length byte each, take more than 16384 bytes. After the handshake, `Info.Connection.Alpn` holds the name that was chosen.

## Serve several names on one port

On a server, `Info.Connection.ServerName` is the name the client offered in its server_name extension (RFC 6066 section 3), empty when it offered none. It is known once the connection is accepted and is not authenticated: the client chose it. After `TryAccept`, choose what to serve from it, and close a connection for a name that is not yours:

```pascal
if LServer.TryAccept(0, LConnection) and
  (LConnection.Info.Connection.ServerName <> 'www.example.test') then
  LConnection.Close;     // not a name this server serves
```

## Inspect the connection

`Info` reports what the handshake and the connection have settled, as of its last event:

```pascal
uses SysUtils, QlpQuicNetTypes, QlpQuicConnectionTypes, QlpIQuicNet;

var
  LInfo: TQuicNetConnectionInfo;
begin
  LInfo := LConnection.Info;
  WriteLn(IntToHex(LInfo.Connection.Version, 8));          // 00000001 = QUIC v1; 6B3343CF = v2
  WriteLn(TEncoding.ASCII.GetString(LInfo.Connection.Alpn));  // the chosen application protocol
  WriteLn(IntToHex(LInfo.Connection.CipherSuite, 4));      // the TLS 1.3 cipher suite, e.g. 1301 = TLS_AES_128_GCM_SHA256
  WriteLn(BoolToStr(LInfo.Connection.Resumed, True));      // came from a resumed session
  WriteLn(Length(LInfo.Connection.PeerCertificates));      // the peer's chain, as DER certificates
  WriteLn(LInfo.Connection.SmoothedRtt, ' us');            // smoothed round-trip time, in microseconds
  WriteLn(LInfo.Connection.Stats.PacketsLost);             // counters since the connection began
  WriteLn(LInfo.Connection.CongestionWindow, ' bytes');    // how much may be in flight
  WriteLn(LInfo.Retried);                                  // on a server: the client came back with a Retry token
end;
```

`Info.Connection.Stats` counts the datagrams, bytes and packets sent and received, the packets and bytes declared lost, the congestion events, the probe timeouts and the queued datagrams dropped as too large. `Info.Connection.EarlyData` says how a 0-RTT attempt stands: `NotAttempted`, `Pending`, `Accepted` or `Rejected`. `Info.State` and `Info.Error` say whether the connection is open and, if not, why.

## Open several streams

Each stream is independent. Open as many as the peer allows and use them from your own threads:

```pascal
uses SysUtils, QlpQuicConnectionTypes, QlpQuicNetExceptions, QlpIQuicNet;

var
  LStreams: TArray<IQuicNetStream>;
  LData: TBytes;
  LI: Int32;
begin
  if LConnection.TryOpenStreams(TQuicStreamDirection.Unidirectional, 4, 10000, LStreams) then
    for LI := 0 to Length(LStreams) - 1 do
      try
        LStreams[LI].Write(LData, 0, Length(LData), 10000);
        LStreams[LI].Finish;
      except
        on EQuicNetWriteTimeout do
          LStreams[LI].Reset(1);     // an application error code: the message was cut short
      end;
end;
```

`TryOpenStreams` opens up to the count you ask for, as many as the peer's limit allows, so check `Length(LStreams)`. On the receiving side, `TryAcceptStream` gives the streams the peer opened, and `Direction` says whether one can be written back. Accept every one, also a stream the peer has already reset: the peer gets the place of a stream back only once you have accepted it. `Reset` abandons what a side sends and `StopSending` what it receives. After `Reset` the peer's `Read` raises `EQuicNetStreamReset`; after `StopSending` the peer's `Write` and `WaitAcknowledged` raise `EQuicNetStreamStopped`.

## Read and write a whole message

`Write` queues every byte or raises `EQuicNetWriteTimeout`, and `ReadToEnd` returns the stream's bytes up to its end, within a total time and a size limit:

```pascal
uses SysUtils, QlpQuicNetExceptions, QlpIQuicNet;

var
  LRequest, LReply: TBytes;
begin
  try
    LStream.Write(LRequest, 0, Length(LRequest), 10000);
    LStream.Finish;
    LReply := LStream.ReadToEnd(1048576, 30000);        // at most 1 MiB, the end within 30 s
  except
    on E: EQuicNetWriteTimeout do
      LStream.Reset(1);                                 // E.BytesWritten of the request were queued
    on EQuicNetReadTimeout do
      LStream.StopSending(1);                           // the end did not come in time
    on EQuicNetStreamTooLong do
      LStream.StopSending(1);                           // more than 1 MiB arrived
  end;
end;
```

After either read failure the bytes taken are gone and what is left is not a whole message, so give the stream up. For a message you read in pieces, call `Read` until it returns 0, the end of the stream.

## Use a stream as a `TStream`

`TQuicNetStreamAdapter` presents a stream as a sequential `TStream`, with a read and a write timeout of your choice:

```pascal
uses SysUtils, Classes, QlpIQuicNet, QlpQuicNetStreamAdapter;

var
  LAdapter: TQuicNetStreamAdapter;
  LFile: TFileStream;
begin
  LAdapter := TQuicNetStreamAdapter.Create(LStream, 10000, 10000);   // read and write timeouts, in ms
  try
    LFile := TFileStream.Create('upload.bin', fmOpenRead or fmShareDenyWrite);
    try
      LAdapter.CopyFrom(LFile, 0);        // 0 copies the whole file
    finally
      LFile.Free;
    end;
    LStream.Finish;                       // freeing the adapter does not finish the stream
  finally
    LAdapter.Free;
  end;
end;
```

A timeout raises `EQuicNetReadTimeout` or `EQuicNetWriteTimeout` and leaves the stream usable. The adapter cannot seek.

## Tune streams, windows and timeouts

Transport settings are built once and passed in `TQuicLibOptions.Transport`; without them the defaults apply. `TQuicLibOptions.Default` is everything off or nil, and the same options go to `NewClient` and `NewServer`:

```pascal
uses QlpQuicLib, QlpQuicConfigTypes, QlpIQuicConfig, QlpQuicConfigBuilders;

var
  LTransport: IQuicTransportConfigBuilder;
  LOptions: TQuicLibOptions;
begin
  LTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LTransport.WithMaxStreamsBidi(16);
  LTransport.WithMaxIdleTimeoutMs(60000);
  LTransport.WithKeepAliveIntervalMs(15000);
  LOptions := TQuicLibOptions.Default;
  LOptions.Transport := LTransport.Build;
  LSetup := TQuicLib.NewServer(LoadFile('server.pem'), LoadFile('server.key'), ['demo'], LOptions);
end;
```

| Setting | Method | Default | Unit |
|---|---|---|---|
| Streams of each direction the peer may open | `WithMaxStreamsBidi`, `WithMaxStreamsUni` | 100 | streams |
| Window per stream | `WithStreamWindow` | 1250000 | bytes |
| Window per connection | `WithConnectionWindow` | 10000000 | bytes |
| Send buffer | `WithSendBufferLimit` | 10000000 | bytes |
| Idle timeout | `WithMaxIdleTimeoutMs` | 30000 | ms |
| Keep-alive interval | `WithKeepAliveIntervalMs` | 0 (off) | ms |
| Initial round-trip estimate | `WithInitialRttMs` | 333 | ms |

With keep-alive off, a sender long blocked by the peer's flow control (a reader that is slow to read) can reach the idle timeout. `LOptions.EarlyData := True` turns 0-RTT on (see [Send 0-RTT early data](#send-0-rtt-early-data)) and `LOptions.Trace` takes a qlog factory (see [Trace a connection](#trace-a-connection-qlog)).

## Bound a server

`TQuicNetLimits` bounds a client or server. Start from `Default`:

```pascal
uses QlpQuicNetTypes, QlpIQuicNet;

var
  LLimits: TQuicNetLimits;
begin
  LLimits := TQuicNetLimits.Default;
  LLimits.AcceptBacklog := 512;
  LLimits.HandshakeTimeoutMs := 20000;
  LServer.SetLimits(LLimits);
end;
```

| Field | Default | What it bounds — raise it when |
|---|---|---|
| `AcceptBacklog` | 128 | Connections handshaking or waiting for `TryAccept`. Raise it when you expect many connections at once and accept them promptly. |
| `HandshakeTimeoutMs` | 10000 | The time for a server handshake; 0 leaves only the idle timeout. Raise it for paths with heavy loss. |
| `MaxPendingEvents` | 1024 | Events kept per connection; the oldest are dropped. Raise it if you read events rarely. |
| `MaxUnsentPerStream` | 1048576 | Bytes `Write` holds in memory per stream before it waits. Lower it when you write many streams at once and memory is tight. |
| `MaxUnsentDatagramBytes` | 65536 | Datagrams queued to send, per connection. |
| `MaxReceivedDatagramBytes` | 1048576 | Datagrams not yet taken, per connection. |
| `MaxConcurrentVerdicts` | 4 | Threads that decide peer certificates. |
| `MaxPendingVerdicts` | 32 | Decisions waiting for such a thread. |

Call `SetLimits` right after `Open`: the server listens from `Open`, so a connection that arrives first gets the defaults. Take connections promptly: one that waits for `TryAccept` holds a place.

## Send datagrams

Datagrams are never resent and may be lost. They are off until the transport settings set a frame size, on both sides:

```pascal
uses QlpQuicLib, QlpQuicConfigTypes, QlpIQuicConfig, QlpQuicConfigBuilders;

var
  LTransport: IQuicTransportConfigBuilder;
  LOptions: TQuicLibOptions;
begin
  LTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LTransport.WithMaxDatagramFrameSize(65535);
  LOptions := TQuicLibOptions.Default;
  LOptions.Transport := LTransport.Build;
  LSetup := TQuicLib.NewClient(LoadFile('ca.pem'), ['demo'], LOptions);   // the server passes the same
end;
```

Then send and receive on the connection:

```pascal
uses SysUtils, QlpQuicConnectionTypes, QlpIQuicNet;

var
  LData, LReceived: TBytes;
begin
  if LConnection.MaxDatagramSize >= Length(LData) then
    if LConnection.TrySendDatagram(LData, 0, Length(LData)) <> TQuicDatagramSendResult.Queued then
      WriteLn('not queued');
  if LConnection.TryReceiveDatagram(1000, LReceived) then
    WriteLn(Length(LReceived), ' bytes');
end;
```

`MaxDatagramSize` is -1 until the peer enables datagrams. Then it is what a packet of the path holds: 1156 bytes at least (`TQuicDatagramLimits.GuaranteedMaxSize`), more once path MTU discovery finds a larger size, and it changes with the path. A `DatagramSizeChanged` event from `TryNextEvent` says when; the queued datagrams that no longer fit are dropped and counted in `Info.Connection.Stats.DroppedOversizeDatagrams` (those the I/O thread had not yet handed to the core when the size fell, in `Info.DroppedSentDatagrams`). Size datagrams to `GuaranteedMaxSize` for one that never changes. `SendDatagram` with a timeout waits for room, and answers `QueueFull` only when the timeout passes.

## Tune path MTU discovery

Larger datagrams cost fewer packets for the same bytes. Discovery is on, probing up to 1472 bytes on IPv4 and 1452 on IPv6, the payloads of a link of 1500 bytes; it needs no setting for that. Build the endpoint configuration by hand to change it, here for a link of 9000 bytes, or to turn it off:

```pascal
uses QlpIQuicConfig, QlpQuicConfigBuilders, QlpQuicEndpointTypes;

var
  LEndpoint: IQuicEndpointConfigBuilder;
  LPath: TQuicPathMtuSettings;
begin
  LEndpoint := TQuicEndpointConfigBuilder.Create(LCrypto) as IQuicEndpointConfigBuilder;
  LPath := TQuicPathMtuSettings.Default;
  LPath.MaxPayloadIpv4 := 8972;
  LPath.MaxPayloadIpv6 := 8952;
  // LPath.Enabled := False;   // every datagram stays at 1200 bytes
  LEndpoint.WithPathMtu(LPath);
end;
```

The peer's `max_udp_payload_size` lowers the ceiling, and so does the buffer a host passes to the core. A probe the system refuses for its size counts as lost, so a ceiling above the interface's MTU only costs a few round trips of probes. `TQuicConnectionInfo.MaxUdpPayloadSize` is the size in use, and a qlog file records each change as `mtu_updated`.

## Resume sessions

Resumption is on in the facade, and it needs nothing from you except the same setup: a client keeps its session tickets in the TLS configuration that `NewClient` built, so connections opened from the same `LSetup` can resume each other's sessions.

```pascal
uses SysUtils, QlpIQuicNet;

begin
  LConnection := LClient.Connect('localhost', 4433, 10000);
  // use the connection until a reply arrives: the server sends its ticket after the handshake
  LConnection.Close;
  LConnection := LClient.Connect('localhost', 4433, 10000);
  WriteLn(BoolToStr(LConnection.Info.Connection.Resumed, True));   // True: resumed
end;
```

The tickets live in memory, so a restart starts without them.

## Send 0-RTT early data

0-RTT is **off by default** and a deliberate opt-in, because early data can be replayed — send in it only requests that are safe to repeat. Read [0-RTT can be replayed](security-model.md#0-rtt-can-be-replayed) first. Both sides must ask:

```pascal
uses QlpQuicLib, QlpQuicConfigTypes;

var
  LOptions: TQuicLibOptions;
begin
  LOptions := TQuicLibOptions.Default;
  LOptions.EarlyData := True;
  LSetup := TQuicLib.NewClient(LoadFile('ca.pem'), ['demo'], LOptions);     // and NewServer, likewise
end;
```

A returning client needs a ticket: a client that connected to this server before, from the same setup, and stayed until a reply arrived. `ConnectEarly` then sends the request with its first datagram and returns at once:

```pascal
uses SysUtils, QlpQuicNetTypes, QlpQuicNetExceptions, QlpIQuicNet;

var
  LStreams: TArray<IQuicNetStream>;
  LRequest, LReply: TBytes;     // LRequest must be safe to replay
begin
  LConnection := LClient.ConnectEarly('localhost', 4433,
    [TQuicNetEarlyStream.Request(LRequest)], 10000, LStreams);
  try
    if Length(LStreams) = 1 then                              // the peer may allow fewer streams
      LReply := LStreams[0].ReadToEnd(65536, 10000);
  except
    on EQuicNetEarlyDataRejected do
      LStreams := nil;                                        // nothing was resent: ask again below
  end;
end;
```

Without a usable ticket `ConnectEarly` waits for the handshake and sends the same data normally. If the server rejects 0-RTT, the library drops every byte queued in it and never sends it again: the next `Read` of those streams raises `EQuicNetEarlyDataRejected`. Once the handshake completes, send the request again as usual:

```pascal
uses SysUtils, QlpQuicConnectionTypes, QlpIQuicNet;

begin
  if Length(LStreams) = 0 then
  begin
    if not LConnection.WaitHandshake(10000) then
      raise Exception.Create('no handshake in time');
    if not LConnection.TryOpenStream(TQuicStreamDirection.Bidirectional, 10000, LStream) then
      raise Exception.Create('the server allowed no stream');
    LStream.Write(LRequest, 0, Length(LRequest), 10000);
    LStream.Finish;
    LReply := LStream.ReadToEnd(65536, 10000);
  end;
end;
```

On the server, `Read` returns nothing until the handshake has completed, so what it gives is not a replay. To act earlier on requests that are safe to repeat, read them with `ReadEarlyData`:

```pascal
uses SysUtils, QlpIQuicNet;

var
  LBuffer: TBytes;
  LCount: Int32;
begin
  SetLength(LBuffer, 4096);
  LCount := LStream.ReadEarlyData(LBuffer, 0, Length(LBuffer), 10000);
  while LCount > 0 do
  begin
    // these bytes may be a replay
    LCount := LStream.ReadEarlyData(LBuffer, 0, Length(LBuffer), 10000);
  end;
  // the rest, once the handshake has completed
  repeat
    LCount := LStream.Read(LBuffer, 0, Length(LBuffer), 10000);
  until LCount = 0;
end;
```

## Survive a network change

A QUIC connection outlives the address it started from (RFC 9000 9). When the machine gets a new network, `Rebind` moves the client to a new socket: new connections start from it, and every open connection follows.

```pascal
uses QlpQuicCommonTypes, QlpIQuicNet;

// a new socket on any port; True when the old network is already gone
LClient.Rebind(TQuicAddress.Parse('0.0.0.0', 0), True);
```

With `False` each connection first validates the new path and then moves to it, so nothing is lost while the old network still works; with `True` it moves at once and the old socket is closed first. `Rebind` does not wait for the server: `PathSwitched` and `PathValidationFailed` arrive by `TryNextEvent`, and `LConnection.Info.Connection.Local` is the address in use.

To try a path before you move to it, open one:

```pascal
var
  LPath: IQuicNetPath;
begin
  // after the HandshakeConfirmed event; ALocal is an address of the other interface
  LPath := LConnection.OpenPath(ALocal);
  if LPath.WaitValidated(3000) then
    LPath.Switch;
end;
```

Rebinding a dual-stack client to `0.0.0.0` limits its new connections to IPv4 hosts; rebind to `::` to keep reaching IPv6 hosts.

Keep the `IQuicNetPath` while you want the path: releasing it gives the path up, unless the connection is on it. The server must allow migration (`WithMigration`, on by default) and give the client spare connection IDs, else `OpenPath` raises `EQuicNetMigrationRefused` and `Rebind` leaves the connection where it is. Both need the library's UDP socket: a client opened on a socket of another kind has only that one.

## Move clients to a preferred address

A server behind an anycast address or a load balancer can ask each client to move to an address of its own once the handshake is confirmed (RFC 9000 9.6). Name one address for each family you serve on a hand-built server configuration ([Pluggable parts](pluggable-tls-and-crypto.md#2-plug-in-a-tls-configuration-of-your-own)):

```pascal
uses QlpQuicCommonTypes, QlpIQuicConfig;

var
  LIpv4, LNoIpv6: TQuicAddress;
begin
  LIpv4 := TQuicAddress.Parse('203.0.113.7', 4433);  // an address of this host
  LNoIpv6 := Default(TQuicAddress);                      // none for IPv6
  LServerBuilder.WithPreferredAddress(LIpv4, LNoIpv6);
end;
```

`TQuicServer.Open` binds a socket to each preferred address besides the one it listens on, and raises `EQuicNetException` for one it cannot bind. Listen on another port than the preferred one, or on a specific address: a server on a wildcard address of the same port cannot tell the two apart, and `Open` raises `EQuicArgumentException`.

A client moves by itself: it probes the address and moves when it answers (`PathValidated`, then `PathSwitched`), and stays where it is when it does not. `WithPreferredAddressMigration(False)` on the client configuration turns that off.

## Handle a lost connection

A connection that is lost or closed raises `EQuicNetConnectionLost` from the calls that wait on it, and `Error` says why:

```pascal
uses SysUtils, QlpQuicConnectionTypes, QlpQuicNetExceptions, QlpIQuicNet;

var
  LReply: TBytes;
begin
  try
    LReply := LStream.ReadToEnd(65536, 10000);
  except
    on E: EQuicNetConnectionLost do
      if E.Error.Kind = TQuicConnectionErrorKind.IdleTimeout then
        WriteLn('the peer went silent')
      else
        WriteLn('lost: kind ', Ord(E.Error.Kind), ', code ', E.Error.Code, ', ',
          TEncoding.UTF8.GetString(E.Error.Reason));
  end;
end;
```

| `Error.Kind` | Meaning |
|---|---|
| `TransportLocal`, `TransportPeer` | A transport error (RFC 9000 20.1), raised by this side or the peer; `Code` is the code, and a TLS alert shows as `$0100` plus the alert. |
| `ApplicationLocal`, `ApplicationPeer` | One side called `Close`; `Code` and `Reason` are the ones it gave. |
| `IdleTimeout` | No packet arrived within the idle timeout. |
| `StatelessReset` | The peer no longer holds the connection. |
| `VersionNegotiationFailed` | The two sides share no QUIC version. |
| `NoViablePath` | Every path to the peer failed. |

## Close cleanly

```pascal
uses SysUtils, QlpIQuicNet;

begin
  // pick one: the first Close of a connection is the one that is sent; neither is waited for
  LConnection.Close;                                          // application error 0
  // LConnection.Close(42, TEncoding.UTF8.GetBytes('bye'));   // or a code and a reason
  LConnection.WaitClosed(10000);                              // optional: until the closing period is over
  LServer.Close;                                              // closes every connection, within 5 s
end;
```

`LServer.Abort` instead of `Close` ends everything at once, and `Close(AGraceMs)` sets the time it may take; a socket with no room can add up to 100 ms. A client has the same calls. `Close` does nothing on a connection that is already closed or lost, so it needs no guard. Releasing a connection closes it at once, so a sender that must know its data arrived calls `WaitAcknowledged` on the stream after `Finish`, before it lets go.

## Tune the socket

`TQuicClient.Open` and `TQuicServer.Open` open their UDP socket with `TQuicUdpSocketOptions.Default`: dual-stack on the IPv6 wildcard, segmented sends and joined receives where the system has them, and the system's buffer sizes. Start from `Default` and change what you need; the sockets the client or server opens later (a rebind, a path, a preferred address) take the options of the first:

```pascal
uses QlpQuicConfigTypes, QlpQuicCommonTypes, QlpQuicNetTypes, QlpIQuicNet, QlpQuicServer;

var
  LOptions: TQuicUdpSocketOptions;
begin
  LOptions := TQuicUdpSocketOptions.Default;
  LOptions.ReceiveBufferSize := 4 * 1024 * 1024;
  LOptions.SendBufferSize := 4 * 1024 * 1024;
  LServer := TQuicServer.Open(LSetup, TQuicAddress.Parse('0.0.0.0', 4433), LOptions);
end;
```

To read what the system granted, open the socket yourself with `TQuicUdpSocket.Open(LAddress, LOptions)`, read `(LSocket as TQuicUdpSocket).ReceiveBufferSize` and `SendBufferSize`, and hand it over with `TQuicServer.Open(LSetup, LSocket)`. The system may reduce a size silently or refuse it and keep its own, so read the sizes back: Linux doubles the size it grants (to allow for its bookkeeping) and reports the doubled value. Raising the system's limit is an administrator's task, for example `net.core.rmem_max` and `net.core.wmem_max` on Linux, or `kern.ipc.maxsockbuf` on FreeBSD and macOS. A size of 0 keeps the system's, and a size below 0 raises `EQuicArgumentException`.

## Turn off UDP segmentation

Where the system can segment a send (Linux and Android `UDP_SEGMENT`, Windows `UDP_SEND_MSG_SIZE`), `TQuicUdpSocket` sends datagrams that follow one another to one peer in a single system call, and `TQuicClient` and `TQuicServer` use that without being asked. On a system or network card that mishandles it, set `Segmentation` to `False` in the options before opening:

```pascal
LOptions := TQuicUdpSocketOptions.Default;
LOptions.Segmentation := False;            // SegmentLimit is 1: one datagram per send
LServer := TQuicServer.Open(LSetup, TQuicAddress.Parse('0.0.0.0', 4433), LOptions);
```

Datagrams go out together only when they go to the same remote address from the same local address with the same ECN mark, when all of them but the last are exactly the size of the first and the last is no larger, and in runs of at most 32 datagrams and 65000 bytes. A datagram that does not fit the run starts the next one. A system that refuses a segmented send but takes the first of its datagrams sent alone turns segmentation off for that socket by itself, and sends the rest one at a time. A send refused only because of its destination (for example port 0) does not turn it off. A socket of your own takes part by implementing `IQuicSegmentedDatagramSocket` (see [Pluggable parts](pluggable-tls-and-crypto.md#7-your-own-socket-and-clock)).

## Receive several datagrams in one call

`TQuicUdpSocket` reads what the system joined (Linux and Android `UDP_GRO`, Windows `UDP_RECV_MAX_COALESCED_SIZE`) and, on Linux, Android, NetBSD, OpenBSD and Oracle Solaris, several messages at once with `recvmmsg`; `TQuicClient` and `TQuicServer` use that without being asked, with a receive buffer of up to 512 KiB for each event loop. On a system or network driver that joins datagrams badly, set `ReceiveCoalescing` to `False` in the options, as `Segmentation` above.

A loop of your own reads a socket one way. `TryReceive` takes one datagram and the system joins nothing for it. `TryReceiveBatch` (`IQuicBatchReceiveDatagramSocket`) starts the joining with its first call and returns runs: `Length` bytes at `Offset` of your buffer, to be cut into datagrams of `SegmentSize` bytes, the last possibly shorter, all with the same `Info`. From then on `TryReceive` raises on that socket.

A Linux kernel from 5.0 without commit `5babae777c61` ("net: gro: add flush check in udp_gro_receive_segment", in 6.9, and in the long-term series where backported) can join datagrams of different ECN codepoints and report the first of them; on such a system `ReceiveCoalescing` set to `False` keeps the counts exact.

## Run several servers behind one address

Servers that share an address must share the keys that make their tokens and stateless resets valid, and they must route every connection ID only to the server that holds it, or a reset from the wrong server ends a connection (RFC 9000 21.11). With a hand-built configuration ([Pluggable parts](pluggable-tls-and-crypto.md#2-plug-in-a-tls-configuration-of-your-own)), give every server the same two keys:

```pascal
uses SysUtils, QlpIQuicConfig, QlpQuicSecretBuffer;

var
  LResetKey, LTokenKey: TBytes;      // random bytes, the same on every server
begin
  LEndpointBuilder.WithStatelessResetKey(TQuicSecretBuffer.From(LResetKey));   // 16 bytes or more
  LServerBuilder.WithTokenKey(TQuicSecretBuffer.From(LTokenKey));              // 32 bytes or more: Retry and NEW_TOKEN tokens
end;
```

The record of used tokens and, for 0-RTT, TlsLib4Pascal's anti-replay record are kept per server, so a replay sent to another instance is not caught: see [0-RTT can be replayed](security-model.md#0-rtt-can-be-replayed).

## Choose QUIC versions

An endpoint speaks QUIC v1 and v2, in that order of preference, and a client starts in v1. Change either on the builders:

```pascal
uses QlpIQuicConfig, QlpQuicVersions;

begin
  LEndpointBuilder.WithSupportedVersions(TArray<UInt32>.Create(TQuicVersions.V2, TQuicVersions.V1));
  LClientBuilder.WithVersion(TQuicVersions.V2);        // the version a new connection starts in
end;
```

## Choose a congestion controller

CUBIC is the default; NewReno and BBR are the others supplied. A controller of your own implements `ICongestionController` (see [Pluggable parts](pluggable-tls-and-crypto.md#5-congestion-control-tracing-and-connection-ids)):

```pascal
uses QlpQuicLib, QlpQuicConfigTypes, QlpIQuicConfig, QlpQuicConfigBuilders, QlpICongestionController,
  QlpNewRenoController;

var
  LTransport: IQuicTransportConfigBuilder;
  LOptions: TQuicLibOptions;
begin
  LTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LTransport.WithCongestion(TNewRenoControllerFactory.Create as ICongestionControllerFactory);
  LOptions := TQuicLibOptions.Default;
  LOptions.Transport := LTransport.Build;
  LSetup := TQuicLib.NewClient(LoadFile('ca.pem'), ['demo'], LOptions);
end;
```

The setting is for what a side sends, so a download is changed on the server. `TBbrControllerFactory` in `QlpBbrController` selects BBR the same way:

```pascal
LTransport.WithCongestion(TBbrControllerFactory.Create as ICongestionControllerFactory);
```

### BBR

`TBbrControllerFactory` is BBRv3 as [draft-ietf-ccwg-bbr-07](https://datatracker.ietf.org/doc/draft-ietf-ccwg-bbr/07/) specifies it, an Experimental-track draft. It paces at the bandwidth it measures and keeps a window of a small multiple of the bandwidth-delay product, where CUBIC grows until packets are lost.

- **When to choose it.** Paths that lose packets for reasons other than congestion (Wi-Fi, cellular), long-delay paths, and deep buffers that CUBIC would fill. On a clean, short path CUBIC does as well.
- **Pacing is required.** `Build` refuses the factory together with `WithPacing(False)`. The pacer sends in bursts of up to 2 ms of the window (about 4 ms of the rate with BBR), and never less than the initial window after a quiet moment; where the timers of the system are coarse, as with `select` on Windows, a fast flow bursts more.
- **Sharing a bottleneck.** BBR answers loss less sharply than CUBIC, so the share each gets of a bottleneck they have in common depends on its queue. Measure before you move a service that shares links with other traffic.
- **ECN.** The draft defines no specific response to ECN marks (3.7); a mark bounds the data in flight to 0.7 of the window, and no lower than what the last round trip delivered, until the next bandwidth probe.

**Patent notice.** An IPR disclosure on BBR is filed with the IETF, [#4860](https://datatracker.ietf.org/ipr/4860/) by Koninklijke KPN N.V. (patent EP3100413, "Reliable Network Probing Session", filed against draft-cardwell-iccrg-bbr-congestion-control), with the licensing declaration "Reasonable and Non-Discriminatory License to All Implementers with Possible Royalty/Fee". BBR is offered without patent warranty.

## Trace a connection (qlog)

`TQlog.Directory` writes one qlog file for each connection into a directory that exists, named by the connection's original destination connection ID and its side, such as `0a1b2c3d4e5f6071_client.sqlog`. Open the files in a qlog viewer such as qvis:

```pascal
uses QlpQuicLib, QlpQuicConfigTypes, QlpQlogFileOutput;

var
  LOptions: TQuicLibOptions;
begin
  LOptions := TQuicLibOptions.Default;
  LOptions.Trace := TQlog.Directory('qlogs');     // raises EQuicArgumentException if the directory is missing
  LSetup := TQuicLib.NewClient(LoadFile('ca.pem'), ['demo'], LOptions);
end;
```

A qlog file names the connection IDs and the peer's address and lists every packet and frame the connection sent and received (but no payload, token or key): keep it as you would a packet capture. It is for debugging, not for an exposed server under load, since every connection, its handshake too, holds an open file. The library never reads an environment variable for this. To send the events anywhere else, or to hand-built configurations, see [Driving the core: Tracing](sans-io-driving.md#tracing-and-qlog).

## Drive the core yourself

For an event loop or transport of your own, drive the endpoint and its connections directly. See [Driving the core](sans-io-driving.md).

---

*Didn't find your task? [Pluggable parts](pluggable-tls-and-crypto.md) and [Driving the core](sans-io-driving.md) go deeper, and every TLS setting is in [TlsLib4Pascal's documentation](https://github.com/Xor-el/TlsLib4Pascal/tree/master/docs).*
