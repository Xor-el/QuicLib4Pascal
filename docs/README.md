# QuicLib4Pascal — documentation

**QuicLib4Pascal docs** · Home · [Getting started](getting-started.md) · [Cookbook](cookbook.md) · [Pluggable parts](pluggable-tls-and-crypto.md) · [Driving the core](sans-io-driving.md) · [Security model](security-model.md)

QuicLib4Pascal is a QUIC v1 and v2 client and server for **Delphi** and **FPC / Lazarus**. The TLS 1.3 handshake, certificate verification and the cryptographic primitives come from TlsLib4Pascal; QuicLib4Pascal owns the transport: packets and their protection, streams, recovery, congestion control and address validation.

This folder is the **usage** documentation. Start with *Getting started*, reach for the *Cookbook* by task, and drop into a guide when you need the detail.

## Reading map

| Read this | When |
|---|---|
| **[Getting started](getting-started.md)** | First time here — install, a working server and client, and how to verify the connection. |
| **[Cookbook](cookbook.md)** | You know roughly what you want and need the recipe ("how do I serve many connections / use 0-RTT / bound a server / write qlog"). |
| **[Pluggable parts](pluggable-tls-and-crypto.md)** | A TLS configuration of your own, your own TLS or crypto backend, congestion control, sockets and clocks, and the endpoint and server settings. |
| **[Driving the core](sans-io-driving.md)** | You have an event loop or transport of your own and want the sans-IO endpoint, with tracing. |
| **[Security model](security-model.md)** | The invariants, where each is enforced, and what is left to your application. |
| **[SECURITY.md](../SECURITY.md)** | Reporting a vulnerability and the coordinated-disclosure policy. |
| **[TlsLib4Pascal docs](https://github.com/Xor-el/TlsLib4Pascal/tree/master/docs)** | Trust, the operating system's root store, mutual TLS and every other TLS setting. |

## Three ways to integrate

Pick the tier that matches how much of the I/O you want to own. All three run the same core.

| Tier | Use it when | Entry point |
|---|---|---|
| **1 — Facade and endpoints** | You want a safe configuration and blocking calls with timeouts. | `TQuicLib.NewClient` / `NewServer`, then `TQuicClient.Open` / `TQuicServer.Open` |
| **2 — Event loop** | You own the thread and the datagram socket. | `TQuicEventLoop` (unit `QlpQuicEventLoop`) |
| **3 — Sans-IO core** | You drive an event framework and want no I/O assumptions at all. | `IQuicEndpointDriver` via `TQuicEndpointDriver` |

Most applications want Tier 1.

## Conventions of the API

- **Time.** A duration measured inside the core (round-trip time, probe timeout, a wait on a socket or the loop) is a `TQuicDuration`, in microseconds, with no suffix. A duration you configure is a `UInt64` with the suffix `Ms`, and 0 means none. The timeouts of the Net API are `Int32` named `*Ms`, where zero or less waits without bound. A wall-clock instant is a `UInt64` named `*UnixMillis`, as in TlsLib4Pascal, so `Millis` names an instant and `Ms` a duration. A monotonic instant is a `TQuicInstant`. "None" is never an instant of 0: a flag says so.
- **Sizes.** *Datagram* means an RFC 9221 datagram only. *MaxUdpPayloadSize* is the UDP payload of a path (RFC 9000 14 and 18.2).
- **Pulls.** A function that takes the next item from a queue, returns a Boolean and has an out parameter is named `Try*`: `TryNextEvent`, `TryAccept`. `PollTransmit` and `NextTimeout` produce an item instead of dequeuing one.
- **Addresses.** Records pair the fields `Local` and `Remote`. Objects have a getter, `LocalAddress`.
- **Configuration.** Each getter `X` pairs with the builder method `WithX`.

## Defaults that keep you safe

- **Verified and fail-closed.** The facade's client verifies the server's chain and name; `Connect` raises rather than finish a handshake it cannot verify.
- **0-RTT is off** unless both sides ask, and a `TQuicServer` stream's `Read` never returns replayable bytes.
- **A server bounds** its handshakes, backlog, buffers and what it sends to an unvalidated address.

## What you depend on

QuicLib4Pascal's only direct dependency is **TlsLib4Pascal**.

| Package | Adds |
|---|---|
| `QuicLib4PascalPackage` | The protocol core and the `TQuicLib` facade. Opens no socket, starts no thread. |
| `QuicLib.Net` | UDP sockets, `TQuicClient`, `TQuicServer` and `TQuicEventLoop`. |

---

*Compiler floor: Delphi 10.4 Sydney+ and FPC 3.2.2+. Every call of `TQuicClient`, `TQuicServer` and their connections and streams is safe from any thread, and one thread may read a stream while another writes it; the core is single-threaded; configuration objects are immutable once built and freely shareable across threads.*
