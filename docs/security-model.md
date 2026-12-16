# Security model

**QuicLib4Pascal docs** · [Home](README.md) · [Getting started](getting-started.md) · [Cookbook](cookbook.md) · [Pluggable parts](pluggable-tls-and-crypto.md) · [Driving the core](sans-io-driving.md) · Security model

This is the map of what QuicLib4Pascal defends against, **where each defense is enforced**, and what is left to the application. It serves users deciding how much to trust the library, and reviewers who want the invariant to enforcement chain without reconstructing it from the source.

> See [SECURITY.md](../SECURITY.md) for how to report a vulnerability.

## Design philosophy

Three principles shape everything below.

1. **Fail-closed by default.** The insecure path is never the default and never silent. Authentication fails closed ([below](#authentication----the-fail-closed-core)), and 0-RTT is off until both sides ask.
2. **Bounded by construction.** Every per-peer buffer and count has a cap, and an address that has not been validated gets at most three times what it sent.
3. **TLS and cryptography stay in their libraries.** QuicLib4Pascal derives the QUIC keys and protects packets over its own crypto interface; the handshake and the primitives are TlsLib4Pascal's, and the side channels of a primitive belong to the crypto provider.

## Threat model

QuicLib4Pascal defends the confidentiality, integrity and authenticity of a QUIC connection against a **network attacker**: one who can read, drop, inject, reorder and replay UDP datagrams, spoof their source addresses, and drive the handshake with malformed input.

Explicitly **out of the threat model**: a hostile process on the same host; a malicious TLS or crypto backend swapped in through the library's interfaces, which owns its own correctness and side-channel posture; and volumetric floods, which are the network's to absorb (see [Left to the application](#left-to-the-application)).

## The invariants

Each row is a contract. "Enforced by" names where in the design it lives.

| # | Invariant | Attack closed | Enforced by |
|---|---|---|---|
| 1 | **Parsing never reads past the datagram.** One bounds-checked reader mediates all wire parsing; varints and lengths are checked before use; an ill-formed or trailing frame closes the connection with `FRAME_ENCODING_ERROR` or `PROTOCOL_VIOLATION`. | Buffer over-read | `QlpQuicReader`, `QlpQuicFrameReader` |
| 2 | **Authentication is fail-closed.** The facade's client verifies chain and name; neither side reads 1-RTT packets before the handshake completes (RFC 9001 5.7); a deferred verdict that is not given in time rejects. | Fail-open trust | `TQuicLib`, `QlpQuicPeerVerdicts`, `TQuicNetLimits.MaxConcurrentVerdicts` and `MaxPendingVerdicts`; how TlsLib4Pascal verifies is [its own page](https://github.com/Xor-el/TlsLib4Pascal/blob/master/docs/security-model.md) |
| 3 | **Anti-amplification.** Before an address is validated, a server sends at most three times what it received (RFC 9000 8.1). | Reflection and amplification | `QlpQuicPath` (`Allowance`), `QlpQuicConnection` |
| 4 | **Address validation.** Retry and NEW_TOKEN tokens are bound to the client's address: a Retry token lives 15 s, a NEW_TOKEN token 14 days and is single use. | Address spoofing | `QlpTokenCodec`, `QlpTokenLog` |
| 5 | **Handshake budget.** `TQuicServer` bounds the handshakes in progress: a backlog, Retry from half of it, a share per source, and a handshake timeout. | Handshake floods | `TQuicServer`, `TQuicNetLimits` |
| 6 | **Bounded buffering.** Stream and connection windows, 16 KiB of out-of-order handshake data per level, 16 packets ahead of their keys, bounded datagram queues, and at most 4096 undecided connection attempts holding 16 MiB. | Memory exhaustion | flow control, the crypto streams, `QlpQuicEndpoint` |
| 7 | **Packet-number integrity.** Packet numbers are skipped, and acknowledging a packet that was never sent closes the connection. | Optimistic ACK | `QlpLossDetector` (`CheckAck`), `QlpSentPackets` |
| 8 | **AEAD usage limits.** Keys are updated, or the connection closed, at the limits of RFC 9001 6.6; a failed open leaves no plaintext. | Key and nonce exhaustion | `QlpKeyPhaseState`, `QlpCipherSuiteFacts`, the crypto provider |
| 9 | **Stateless reset safety.** A reset is smaller than the datagram that caused it, is sent at most once per 20 ms, and its token comes from a key. | Reset loops, forged resets | `QlpQuicEndpoint`, `QlpStatelessReset` |
| 10 | **Version downgrade is detected** through the version information both sides exchange (RFC 9368). | Downgrade | `QlpQuicVersionInformation`, `QlpQuicConnection` |
| 11 | **0-RTT replay containment.** 0-RTT is off by default; a `TQuicServer` stream's `Read` returns nothing before the handshake completes; replayable bytes come only through `ReadEarlyData` (on the core, marked by `EarlyDataEnd`). | Replay | `QlpQuicNetStream` (`Read` waits for the handshake), `QlpStreamManager` (`EarlyDataEnd`), TlsLib4Pascal's anti-replay |
| 12 | **Secret hygiene.** Key material lives in buffers that are wiped when their last reference is released. | Key material in freed memory | `QlpQuicSecretBuffer`, `QlpQuicSecureMemory` |
| 13 | **Threading.** `TQuicClient` and `TQuicServer` objects are thread-safe, with one reader and one writer per stream at a time; the core is single-threaded; configurations are immutable and shareable. | Data races on connection state | `QuicLib.Net`, the immutable configuration interfaces |

## Authentication -- the fail-closed core

A client built with `TQuicLib` verifies the server's certificate chain against the trust anchors it was given, and the name passed to `Connect`. A `TQuicLib` server asks for no client certificate. TLS is 1.3 only. Other policies, revocation and a client certificate are set in a TlsLib4Pascal configuration of your own ([Use a TLS configuration of your own](cookbook.md#use-a-tls-configuration-of-your-own)); the library's tests exercise mutual TLS at the TLS layer only, not through `TQuicServer`. A certificate decision deferred to the application **fails closed**: with no resolver, or no answer in time, the certificate is rejected.

## 0-RTT can be replayed

Data sent in 0-RTT can be recorded and sent again by an attacker (RFC 9001 9.2). It is therefore **off unless both sides turn it on** (`TQuicLibOptions.EarlyData`). Resumption works either way.

- With `TQuicServer`, `Read` and `TryReceiveDatagram` give nothing before the handshake has completed, which a replayed first flight cannot do. Only `ReadEarlyData` hands out data early, and what it returns may be a replay.
- With the core driven directly there is no such wait: see how early bytes are marked in [driving the core](sans-io-driving.md#streams-datagrams-and-0-rtt).
- A server offers a connection to `TryAccept` at its first 0-RTT stream, so possibly before the handshake has completed and from an address never validated. If the handshake does not complete in `HandshakeTimeoutMs` the connection is closed (its `Info.Error.Kind` is `ApplicationLocal`) and keeps its backlog place until it is taken.
- When a client has 0-RTT keys, what it writes or sends as datagrams before the handshake completes goes out in 0-RTT.
- A rejected 0-RTT attempt is never resent for the application.

TlsLib4Pascal's anti-replay record, used by `TQuicLib` servers, is held in memory by one server configuration. Servers behind one address keep separate records, so a replay sent to another instance is not caught. Accept in 0-RTT only requests that are safe to repeat.

## Handshake floods

`TQuicServer` bounds the connections that are handshaking or waiting for `TryAccept` (`TQuicNetLimits`, defaults shown):

| Bound | Effect |
|---|---|
| `AcceptBacklog` = 128 | Further connections are refused |
| Half of it | From here on, a client whose address is not validated is sent a Retry first |
| An eighth of it (16), at least 1 | The running handshakes one validated source may hold: an IPv4 address, or the first 64 bits of an IPv6 one |
| `HandshakeTimeoutMs` = 10000 | A handshake not complete by then is closed |

A handshake that fails or is closed before it is offered, by either side, keeps its places in both bounds until its closing or draining period is over, about three probe timeouts (RFC 9000 10.2), so closing at once frees nothing.

In every case, an unvalidated address is sent at most three times what it sent (RFC 9000 8.1). Spoofed senders can hold at most half the backlog, and one source at most an eighth of it.

Plan for:

- A sender with many addresses, or one holding several IPv6 /64s, can still fill the backlog with handshakes it leaves unfinished.
- Retry does not stop a sender that can receive at its address.
- Clients behind one translated address share its places and are refused beyond them. A translator other than `64:ff9b::/96` that maps IPv4 clients into one IPv6 /64 puts them all into one source.
- Under heavy loss a genuine handshake can need more than 10 s; raise `HandshakeTimeoutMs` where you expect such paths.

A host that drives the endpoint itself gets none of these bounds except the amplification limit and those of the endpoint below; see [driving the core](sans-io-driving.md#bound-handshakes-yourself).

## Other bounds

| Concern | Bound (default) | Configurable by |
|---|---|---|
| Connection attempts not yet decided | 4096, holding 64 KiB each and 16 MiB in all | `WithMaxIncoming`, `WithIncomingBufferLimits` |
| First datagram | Dropped below 1200 bytes or above `MaxReceiveUdpPayloadSize`, and with a destination connection ID below 8 bytes unless it carries a valid Retry token | fixed |
| Data a peer may send unread | 1250000 bytes per stream, 10000000 per connection | `WithStreamWindow`, `WithConnectionWindow` |
| Streams the peer may have open | 100 of each direction | `WithMaxStreamsBidi`, `WithMaxStreamsUni` |
| Handshake data buffered out of order | 16 KiB per level | `WithCryptoBufferLimit` |
| Packets ahead of their keys | 16 packets and 16 × 1472 bytes (23552) in all; both scale with the count | `WithMaxBufferedEarlyPackets` |
| Connection IDs, path challenges | Limited counts; excess is refused or dropped | `WithActiveConnectionIdLimit` for the IDs |
| Acknowledging packets never sent | Packet numbers are skipped; the connection is closed | fixed |
| Address validation tokens | Bound to the address; Retry 15 s; NEW_TOKEN 14 days, single use | `WithRetryTokenLifetimeMs`, `WithNewTokenLifetimeMs` |
| Stateless resets | Smaller than the datagram that caused them, one per 20 ms | fixed |
| Key usage | Keys are updated, or the connection closed, at the limits of RFC 9001 6.6 | fixed |
| Datagrams queued | 1 MiB each way in the core, plus the limits of `TQuicNetLimits` | `WithDatagramSendBufferSize`, `WithDatagramReceiveBufferSize` |
| Datagram size | 1200 bytes, raised by discovery to the smaller of the endpoint's ceiling for the address family (1472 IPv4, 1452 IPv6) and the peer's `max_udp_payload_size`; the core reads no ICMP, but on a system that is neither Linux nor Windows 10 (1703 and later), which probe without the system's own path MTU, the system may refuse a datagram larger than a forged ICMP says the path holds, which the black-hole rule then treats as a loss of the larger size (a fall to 1200 for 60 s) | `WithPathMtu` |

## Cryptographic posture

QUIC-side only. TLS is 1.3 only. Packets are protected with an AEAD and header protection (RFC 9001 5), with the version 2 keys and labels where it is spoken (RFC 9369), and the keys are derived by QuicLib4Pascal over `IQuicCryptoProvider`. The handshake and the primitives are TlsLib4Pascal's, and side-channel behaviour is the crypto provider's responsibility.

## Left to the application

- **The number of established connections.** The library does not cap it. Each can hold up to its connection window of unread data, the send buffer (`WithSendBufferLimit`) of data not yet acknowledged and, where datagrams are enabled, its datagram queues; with `TQuicServer` add up to `MaxUnsentPerStream` for every stream being written. Cap what you accept.
- **Idle and slow peers.** The idle timeout (30 s) ends a silent peer, not one that keeps sending a little. Set your own deadlines.
- **Rate limiting and packet floods.** Use the network in front of the server.
- **Reading and accepting.** Untaken connections hold backlog places; unread streams hold memory.
- **Traffic analysis.** There is no padding beyond what the protocol requires.
- **Keys across servers.** Token and stateless reset keys are random unless set, and the log of used tokens is per server; see [Run several servers behind one address](cookbook.md#run-several-servers-behind-one-address).
- **qlog files.** They name connection IDs and peers and list every packet and frame; protect them as you protect a packet capture.

## Deliberate design decisions

- **No HTTP/3.** The library is the transport.
- **The core reads no clock and opens no socket.** The host passes time and datagrams in.
- **A client moves only when the application says so, or to its server's preferred address.** `IQuicClient.Rebind` moves its connections to another local address and `IQuicNetConnection.OpenPath` probes one (on the core, `IQuicConnection.Paths`). The preferred address is taken only once the handshake is confirmed and it answers a probe (RFC 9000 9.6), and `WithPreferredAddressMigration(False)` turns that off; a client follows its server to no other path. Each path has a connection ID of its own. A server follows a client whose address changes, after validating the new path.
- **No IPv6 flow label is set on outgoing datagrams.** RFC 9000 section 9.7 says an endpoint SHOULD set a flow label unless its API cannot, and that labels must not link paths; quinn-udp and msquic do not set one either. Windows has no per-datagram label, and Linux needs a flow-label lease for each label. A host that labels flows itself (Linux, FreeBSD and macOS do by default) changes the label with the address pair, which a path change brings. Setting one would add a field to `TQuicTransmit` and a path in each socket unit.
- **A `TQuicServer` stream's `Read` withholds data that arrived before the handshake completed.** Only `ReadEarlyData` returns it.

## Reporting

Found something? See **[SECURITY.md](../SECURITY.md)** -- report privately, never in a public issue.
