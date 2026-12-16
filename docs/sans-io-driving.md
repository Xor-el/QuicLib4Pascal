# Driving the core

**QuicLib4Pascal docs** · [Home](README.md) · [Getting started](getting-started.md) · [Cookbook](cookbook.md) · [Pluggable parts](pluggable-tls-and-crypto.md) · Driving the core · [Security model](security-model.md)

For an event loop or transport of your own, drive the core directly — it owns no socket, thread or clock. You pump datagrams and time in; it hands datagrams, a deadline and events out. `TQuicClient` and `TQuicServer` are one way to run it; this page covers the rest.

## The parts

| Type | Role |
|---|---|
| `IQuicEndpoint` (`TQuicEndpoint`) | Routes the datagrams of one socket to connections |
| `IQuicEndpointDriver` (`TQuicEndpointDriver`) | An endpoint and its connections together |
| `IQuicConnection` | One connection as its application sees it: streams, datagrams, state |
| `IQuicConnectionIo` | The pump of a connection, for a host that dispatches datagrams itself: `IQuicEndpoint.Connect` and `Accept` return it |

Use the driver unless you need to dispatch connections yourself. The driver returns the connections it holds as `IQuicConnection` and pumps them alone: only an endpoint hands out `IQuicConnectionIo`, whose calls take a connection's events and datagrams away from any driver. An instant (`TQuicInstant`) is in microseconds from a clock that does not step; `TQuicSystemMonotonicClock` is one.

## The contract

- **`HandleDatagram(now, info, data, offset, length)`** takes a datagram that arrived; it decrypts in place.
- **`PollTransmit(now, buffer, offset, capacity, transmit)`** writes the next datagram to send, at least 1200 bytes of capacity; `False` when there is nothing to send now. A datagram never exceeds `capacity`, and the connection probes for a larger size than it sends (see below), so pass at least the largest payload the endpoint is set to probe for (1472 unless set). A probe larger than the room of a call waits for a call with more, and a host that never has that room sends no probe.
- **`NextTimeout(deadline)`** is the earliest deadline of the connections; **`HandleTimeout(now)`** does nothing before it.
- **`TryNextConnectionEvent(handle, event)`** takes the next event of any connection. Drain them: a removed connection's handle is kept until its events are taken.
- **Everything is single-threaded**, connections included: one thread calls them. What your calls on a connection queue goes out at the next `PollTransmit`.

## With `TQuicEventLoop`

`TQuicEventLoop` (in `QuicLib.Net`) runs a driver over a set of datagram sockets (`IQuicDatagramSocketSet`), on your thread. `TQuicUdpSocketSet` waits on several `TQuicUdpSocket`s at once and sends each datagram from the socket bound to its local address; `TQuicSingleSocketSet` holds any one `IQuicDatagramSocket`. Call `RunOnce`, then take the events and make your calls on the connections. This one connects, sends a message on a stream once the handshake completes and the peer allows a stream, prints what comes back, and closes; `SendRest` writes what flow control allows and finishes the stream once all was taken, and `OpenAndSend` opens the stream when the peer allows one:

```pascal
uses SysUtils, QlpQuicCommonTypes, QlpQuicConfigTypes, QlpQuicConnectionHandle,
  QlpQuicConnectionTypes, QlpIQuicConnection, QlpIQuicEndpoint, QlpIQuicEndpointDriver,
  QlpQuicEndpoint, QlpQuicEndpointDriver, QlpIQuicNetSocket, QlpQuicUdpSocket,
  QlpQuicEventLoop;

procedure Echo(const ASetup: TQuicClientSetup; const ASocket: IQuicDatagramSocket;
  const ARemote: TQuicAddress; const AServerName: string; const AMessage: TBytes);
var
  LDriver: IQuicEndpointDriver;
  LLoop: TQuicEventLoop;
  LConnection: IQuicConnection;
  LHandle: TQuicConnectionHandle;
  LEvent: TQuicConnectionEvent;
  LReply: TBytes;
  LId: UInt64;
  LSent, LCount: Int32;
  LOpen, LSendDone, LFinished: Boolean;

  procedure SendRest;
  begin
    if not LOpen or LSendDone then
      Exit;
    if LSent < Length(AMessage) then
      Inc(LSent, LConnection.Streams.Write(LId, AMessage, LSent, Length(AMessage) - LSent));
    LSendDone := LSent = Length(AMessage);
    if LSendDone then
      LConnection.Streams.Finish(LId);      // an empty message is just the end of the stream
  end;

  // the peer may allow no stream yet, and says so later with StreamsAvailable
  procedure OpenAndSend;
  begin
    if not LOpen then
      LOpen := LConnection.Streams.TryOpen(TQuicStreamDirection.Bidirectional, LId);
    SendRest;
  end;

begin
  LDriver := TQuicEndpointDriver.Open(TQuicEndpoint.Open(ASetup.Endpoint));
  LLoop := TQuicEventLoop.Create(LDriver,
    TQuicSingleSocketSet.Create(ASocket) as IQuicDatagramSocketSet);
  try
    LConnection := LDriver.Connect(LLoop.Clock.Now, ASetup.Client, ASocket.LocalAddress,
      ARemote, AServerName, LHandle);
    SetLength(LReply, 4096);
    LSent := 0;
    LOpen := False;
    LSendDone := False;
    repeat
      LLoop.RunOnce(TQuicEventLoop.MaxWait);  // the longest wait, a TQuicDuration
      while LDriver.TryNextConnectionEvent(LHandle, LEvent) do
        case LEvent.Kind of
          TQuicConnectionEventKind.HandshakeComplete, TQuicConnectionEventKind.StreamsAvailable:
            OpenAndSend;
          TQuicConnectionEventKind.StreamWritable:
            SendRest;
          TQuicConnectionEventKind.StreamReadable:
            repeat
              LCount := LConnection.Streams.Read(LEvent.StreamId, LReply, 0, Length(LReply),
                LFinished);
              if LCount > 0 then
                WriteLn(TEncoding.UTF8.GetString(LReply, 0, LCount));
              if LFinished then
                LConnection.Close(LLoop.Clock.Now, 0, nil);
            until (LCount = 0) or LFinished;
        end;
    until LConnection.State >= TQuicConnectionState.Closing;
    LLoop.RunOnce(0);  // sends the close
  finally
    LLoop.Free;
  end;
end;
```

Over a socket that implements `IQuicSegmentedDatagramSocket`, such as `TQuicUdpSocket` where the system can segment a send, the loop sends datagrams that follow one another to one peer in one call. Over one that implements `IQuicBatchReceiveDatagramSocket` it receives in runs (see [Receive several datagrams in one call](cookbook.md#receive-several-datagrams-in-one-call)).

## Path MTU discovery

Connections send datagrams of 1200 bytes until the handshake is confirmed, then probe for the size the path carries (RFC 9000 14.3, RFC 8899): one probe at the largest payload the endpoint is set to (1472 on IPv4, 1452 on IPv6), then smaller ones when three of a size are lost. Nothing reads ICMP. The size is kept for each pair of addresses and falls back to 1200 where packets of the larger size stop arriving. Probing relies on the datagrams not being fragmented, which a socket must see to: one that may fragment to a family (`MayFragmentIpv4`, `MayFragmentIpv6` of `TQuicDatagramSocketCapability`) makes every probe to that family look as if it passed. Call `LimitSendPayload(TQuicAddressFamily.IPv4, 1200)` (IPv4 includes IPv4-mapped IPv6 peers) or the IPv6 form on the endpoint before it is used over such a socket; `TQuicClient` and `TQuicServer` do. A dual-stack `TQuicUdpSocket` reports `MayFragmentIpv4` where the system gives it no way to keep IPv4 datagrams whole: IPv4 peers then stay at 1200 bytes and IPv6 peers probe as usual. Settings are in `WithPathMtu`, and `TQuicConnectionInfo.MaxUdpPayloadSize` is the size in use.

## Your own loop

With a transport or event system of your own, one pass does what `RunOnce` does. Keep a datagram the socket cannot take yet, and bound both batches so that a flood cannot hold back the timers. `AHeld` (0 at first), `ATransmit` and the buffers are kept from pass to pass; the send buffer must be at least 1472 bytes (1200 where discovery is off) and the receive buffer at least the endpoint's `MaxReceiveUdpPayloadSize` (65527 unless set; set it to the size of your buffer).

```pascal
uses SysUtils, QlpQuicCommonTypes, QlpQuicNetTypes, QlpIQuicEndpointDriver,
  QlpIQuicMonotonicClock, QlpIQuicNetSocket;

procedure Pass(const ADriver: IQuicEndpointDriver; const ASocket: IQuicDatagramSocket;
  const AClock: IQuicMonotonicClock; const ASend, AReceive: TBytes; var AHeld: Int32;
  var ATransmit: TQuicTransmit);
const
  Batch = 64;
var
  LMore: Boolean;

  procedure Send;
  var
    LI: Int32;
  begin
    LMore := False;
    for LI := 1 to Batch do
    begin
      if AHeld = 0 then
      begin
        if not ADriver.PollTransmit(AClock.Now, ASend, 0, Length(ASend), ATransmit) then
          Exit;
        AHeld := ATransmit.Size;
      end;
      if ASocket.TrySend(ASend, 0, AHeld, ATransmit.Remote, ATransmit.Ecn) =
        TQuicDatagramSendStatus.WouldBlock then
        Exit;
      AHeld := 0;
    end;
    LMore := True;
  end;

var
  LDeadline, LNow: TQuicInstant;
  LWait: TQuicDuration;
  LFrom: TQuicAddress;
  LInfo: TQuicDatagramInfo;
  LI, LLength: Int32;
begin
  Send;
  LWait := 1000000;
  if LMore then
    LWait := 0;
  if ADriver.NextTimeout(LDeadline) then
  begin
    LNow := AClock.Now;
    if LDeadline <= LNow then
      LWait := 0
    else if LDeadline - LNow < LWait then
      LWait := LDeadline - LNow;
  end;
  // wait for room to send only while a datagram is held, or the wait would spin
  ASocket.Wait(LWait, AHeld > 0);
  for LI := 1 to Batch do
  begin
    if not ASocket.TryReceive(AReceive, LLength, LFrom, LInfo) then
      Break;
    ADriver.HandleDatagram(AClock.Now, LInfo, AReceive, 0, LLength);  // decrypts in place
  end;
  ADriver.HandleTimeout(AClock.Now);  // does nothing before the deadline
  Send;
end;
```

A connection tells its paths apart by the pair of addresses (RFC 9000 9). A host that serves more than one local address names the one each datagram came to in `TQuicDatagramInfo.Local`, on every datagram, and sends each transmit from `ATransmit.Local`; a host that names none leaves `Local` empty on every datagram. A client names its own at `Connect`, or passes an address of family None when it cannot say: because it names none, or because it binds a wildcard address and learns the destination of each datagram only as it arrives. It then takes it from the first packet of the server that opens (not an Initial one), and until it has one, `Probe` answers `LocalAddressUnknown`. A server takes it from the first packet of the peer that opens (not from an Initial packet, which anyone who saw the first packet of the client can make). Once a path has its local address, a datagram with another local, or with none, is on another path. Until then a datagram from the peer's address is on the current path, whatever local it names. A client drops a datagram on a path it has not opened. `IQuicConnection.Paths` opens one from another local address (`Probe`) and moves to it (`Switch`); the host then delivers what arrives there with that address in `Local`, and sends the transmits that name it from there. A server that follows its peer answers a probing packet there without moving, and moves on a non-probing packet at once, within three times what the address has sent, validating meanwhile (RFC 9000 9.3). Both need a connection ID of the peer that no other path uses (RFC 9000 9.5), except toward a peer whose connection ID is empty, which has it on every path (RFC 9000 5.1.1): until the peer has given one, a probe is not answered and a move to another local address or onto another of the server's IDs is not taken, and a refused move retires the ID of an idle probed path, so that the peer gives another. No connection ID is sent from a second local address, or to a second remote one, but for the ID a server keeps when its client's address changes and the client goes on with the same Destination Connection ID, as a NAT rebinding does. So a current path whose ID the peer retired, with no spare to take, sends nothing, and the connection ends with `NoViablePath` unless it gets an ID within three probe timeouts; after a failed move back to such a path it ends at once. Without the migration option, or before the handshake is confirmed, a server drops the datagram.

A server with `WithPreferredAddress` (RFC 9000 9.6) receives on those addresses as well as on the one its clients connect to, names the one each datagram came to, and sends each transmit from its `Local`; with a socket bound to a wildcard address it cannot do that for a second address of the same port, and the parameter is not sent. A client probes the address once the handshake is confirmed and moves when the probe is answered, which its one socket carries: the datagrams differ only in the remote address. The server takes the datagrams on its preferred address even without the migration option, so it also follows where the client moves after that (RFC 9000 18.2). It moves when the client has sent data there and the path is validated, and drops newer data that still arrives on the old address.

After each pass take every `TryNextConnectionEvent`. This loop sends one datagram per `TrySend`; to send runs of datagrams in one call, use a socket that implements `IQuicSegmentedDatagramSocket` and gather as `TQuicEventLoop` does: the next datagrams to the same remote, from the same local address, with the same ECN mark, all but the last the size of the first and the last no larger, at most `SegmentLimit` of them (and `TQuicEventLoop.MaxSegments`, 32) and `TQuicEventLoop.MaxSegmentedBytes` (65000) bytes in all; `TrySendSegments` raises `EQuicArgumentException` beyond either.

## Serving

Build the endpoint with a server configuration (`TQuicEndpoint.Open(ASetup.Endpoint, ASetup.Server)`) and ask the driver for `IQuicServerEndpointDriver`. Decide every incoming with `Accept`, `Refuse`, `Retry` or `Ignore`:

```pascal
uses QlpIQuicEndpointDriver, QlpIQuicMonotonicClock, QlpIQuicIncoming,
  QlpQuicConnectionHandle, QlpIQuicConnection;

// APending: the accepted connections still handshaking; ALimit: the most of them
procedure Decide(const AServer: IQuicServerEndpointDriver; const AClock: IQuicMonotonicClock;
  var APending: Int32; ALimit: Int32);
var
  LIncoming: IQuicIncoming;
  LConnection: IQuicConnection;
  LHandle: TQuicConnectionHandle;
begin
  while AServer.TryNextIncoming(LIncoming) do
    if APending >= ALimit then
      AServer.Refuse(AClock.Now, LIncoming)
    else if (APending >= ALimit div 2) and LIncoming.MayRetry and
      not LIncoming.HasValidatedAddress then
      AServer.Retry(AClock.Now, LIncoming)
    else
    begin
      LConnection := AServer.Accept(AClock.Now, LIncoming, LHandle);
      // decrease it at this connection's HandshakeComplete, or at ConnectionLost before that
      Inc(APending);
    end;
end;
```

`LIncoming.Local` is the local address the Initial came to (of family None when the host named none in `TQuicDatagramInfo.Local`): a host with several local addresses can refuse or retry by it.

### Bound handshakes yourself

Senders that spoof their address can open connections that never finish. `TQuicServer` bounds them (see the [security model](security-model.md#handshake-floods)); the endpoint, the driver and the connection do not. A host that serves has to:

- Count the accepted connections whose handshake has not completed. From a count of its choice on, `Retry` instead of `Accept` when `MayRetry` is True and `HasValidatedAddress` is False; at its limit, `Refuse`. `WithRetryRequired` on the server configuration sends every such client a Retry instead, at one round trip each.
- Keep a deadline for each accepted connection and forget it at its `HandshakeComplete` event. At the deadline, `Close` a connection still handshaking; the idle timeout alone does not end one whose peer keeps sending.
- Count the running handshakes of each source among the incomings with `HasValidatedAddress`, from `Accept` to completion or loss, and `Refuse` one above a share per source. `TQuicAddress.SourceKey` names a source. Leave unvalidated ones out, or a spoofed address uses up the share of the host it names.

## Streams, datagrams and 0-RTT

- `Write` copies the data and takes only what flow control and the send buffer allow.
- `WriteAdopted` may send from your array instead of copying it: leave the array unchanged after the call, whatever it returns.
- Read after `StreamReadable` until `Read` returns 0. Credit returns to the peer as you read.
- Take the peer's streams with `TryAccept` after `StreamOpened`. Take every one, a stream already closed too: the connection gives the peer the place of a stream back only once the stream is closed and taken, so streams left untaken stop the peer at the limit.
- `Connection.Datagrams` sends and receives datagrams. A `DatagramReceived` event means one arrived while none waited: call `TryReceive` until it is False. The connection advertises them only when the transport configuration sets a frame size.
- A client with a suitable ticket may open streams and write before the handshake completes; `Info.EarlyData` is `Pending`, then `Accepted` or `Rejected`.
- On `EarlyDataRejected` every stream is gone: open and write again. A version negotiation also gives up 0-RTT and reports `EarlyDataRejected`.
- **On a server, `Streams.Read` returns early bytes like any others.** `Streams.EarlyDataEnd` says how far a stream arrived in 0-RTT and is the only mark they carry: ask it before acting on data that must not be replayed ([why](security-model.md#0-rtt-can-be-replayed)). Datagrams received in 0-RTT carry no mark.
- `SetResumptionData` keeps the application's settings with the tickets, and `OfferedResumptionData` returns those of the ticket offered.

## Certificate verdicts, key update and tracing

- **Peer certificate verdicts.** If the TLS configuration defers the decision, a `PeerCertificateReceived` event follows; answer with `PeerVerdict.Accept` or `PeerVerdict.Reject`. `TQuicPeerVerdicts` builds the context and applies the time budget for an `IQuicPeerVerdictResolver`. The connection itself rejects a certificate decision left pending too long.
- **Key update.** `InitiateKeyUpdate` updates the 1-RTT keys; the connection also does so before the keys reach their usage limit.

### Tracing and qlog

Each connection writes to the `IQuicTraceSink` that the endpoint configuration's `IQuicTraceSinkFactory` gives it, on the thread that calls into the connection; without a factory nothing is traced. `TQlog.Directory` is the factory that writes one qlog file per connection:

```pascal
uses QlpIQuicConfig, QlpQuicConfigBuilders, QlpIQuicCryptoProvider, QlpQlogFileOutput;

var
  LCrypto: IQuicCryptoProvider;     // the provider of your endpoint configuration
  LEndpointBuilder: IQuicEndpointConfigBuilder;
  LEndpointConfig: IQuicEndpointConfig;
begin
  LEndpointBuilder := TQuicEndpointConfigBuilder.Create(LCrypto) as IQuicEndpointConfigBuilder;
  LEndpointBuilder.WithTrace(TQlog.Directory('qlogs'));   // the directory must exist
  LEndpointConfig := LEndpointBuilder.Build;
end;
```

With `TQuicLib`, set `TQuicLibOptions.Trace` instead. For another destination — memory, a network, a compressor — give `TQlogTraceFactory` an `IQlogOutputFactory` of your own, or implement `IQuicTraceSinkFactory` and `IQuicTraceSink` to take the events themselves. A sink must not call into the connection and must not raise, and the packet view in an event is valid only during `Write`; copy what you keep. The events carry the connection's metrics, among them the congestion window, the bytes in flight, the round-trip figures and `SlowStartThreshold` (`High(Int64)` while there is none), which a congestion controller of your own reports through `ICongestionController.SlowStartThreshold`.

A qlog file names the connection IDs and the peer's address and lists every packet and frame the connection sent and received (but no payload, token or key): keep it as you would a packet capture.
