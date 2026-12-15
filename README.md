<p align="center">
  <img src="assets/branding/logo.svg" width="160" alt="QuicLib4Pascal logo" />
  <h1 align="center">QuicLib4Pascal</h1>
  <p align="center">
    <strong>Secure-by-Default QUIC for Modern Object Pascal</strong>
  </p>
  <p align="center">
    <a href="https://github.com/Xor-el/QuicLib4Pascal/actions/workflows/make.yml"><img src="https://github.com/Xor-el/QuicLib4Pascal/actions/workflows/make.yml/badge.svg" alt="Build Status"></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
    <a href="https://www.embarcadero.com/products/delphi"><img src="https://img.shields.io/badge/Delphi-Sydney%2B-red.svg" alt="Delphi Sydney+"></a>
    <a href="https://www.freepascal.org/"><img src="https://img.shields.io/badge/FreePascal-3.2.2%2B-blue.svg" alt="FreePascal 3.2.2+"></a>
  </p>
</p>

---

**QuicLib4Pascal** is a fully managed, from-scratch QUIC ([RFC 9000](https://www.rfc-editor.org/rfc/rfc9000)) client and server for modern Object Pascal (Delphi and FreePascal), with TLS 1.3 from [TlsLib4Pascal](https://github.com/Xor-el/TlsLib4Pascal), released under the permissive [MIT License](LICENSE).

## Table of Contents

- [Features](#features)
- [What's Inside](#whats-inside)
- [Getting Started](#getting-started)
- [Quick Examples](#quick-examples)
- [Documentation](#documentation)
- [Security](#security)
- [Running Tests](#running-tests)
- [Dependencies](#dependencies)
- [Contributing](#contributing)
- [Tip Jar](#tip-jar)
- [License](#license)
- [Branding](assets/branding/README.md)

## Features

- **Fully managed, from-scratch** -- one pure Object Pascal QUIC engine, no native QUIC library to ship
- **QUIC v1 and v2** -- RFC 9000, 9001 and 9002 and RFC 9369, with compatible version negotiation (RFC 9368)
- **TLS 1.3 by TlsLib4Pascal** -- the server's chain and name verified by default, fail-closed; the post-quantum hybrid key exchange offered
- **Streams and datagrams** -- flow-controlled bidirectional and unidirectional streams, and unreliable datagrams (RFC 9221)
- **Resumption and 0-RTT** -- resumption is on; 0-RTT stays off unless both sides ask, and a `TQuicServer` stream's `Read` never returns replayable bytes
- **Loss recovery and congestion control** -- CUBIC (default), BBRv3 (opt-in, see the [patent notice](docs/cookbook.md#bbr)) or NewReno, pacing and ECN
- **Built to face the Internet** -- Retry and address-validation tokens, stateless reset, key update, a server that follows a client whose address changes, and bounded handshakes and buffers
- **Connect by name** -- address racing (RFC 8305) and dual-stack IPv6 sockets
- **Fast sends** -- datagrams to one peer leave in one system call where the system can segment them, and path MTU discovery sends larger datagrams where the path carries them
- **qlog** -- one qlog file per connection, for qvis and other qlog tools
- **Two ways to integrate** -- blocking `TQuicClient` and `TQuicServer` with a thread behind them, or the sans-IO core inside your own event loop
- **Pluggable** -- TLS, cryptography, congestion control, sockets and clocks sit behind interfaces of the library's own
- **Cross-compiler** -- Delphi and FreePascal / Lazarus

## What's Inside

<details>
<summary><strong>Protocol</strong></summary>

- **QUIC version 1** ([RFC 9000](https://www.rfc-editor.org/rfc/rfc9000)) and **version 2** ([RFC 9369](https://www.rfc-editor.org/rfc/rfc9369)), with compatible version negotiation ([RFC 9368](https://www.rfc-editor.org/rfc/rfc9368)).
- **QUIC bit greasing** ([RFC 9287](https://www.rfc-editor.org/rfc/rfc9287)).
- Idle timeout, optional keep-alive, and application-defined close codes.

</details>

<details>
<summary><strong>TLS &amp; cryptography</strong></summary>

The TLS 1.3 handshake, certificate verification and the cryptographic primitives come from TlsLib4Pascal; QuicLib4Pascal derives the QUIC keys and protects every packet itself ([RFC 9001](https://www.rfc-editor.org/rfc/rfc9001), [RFC 9369](https://www.rfc-editor.org/rfc/rfc9369)). Any TLS 1.3 configuration TlsLib4Pascal can build, with an application protocol -- a private CA, the operating system's root store, a pinned key -- can drive a QUIC connection.

</details>

<details>
<summary><strong>Streams, datagrams &amp; flow control</strong></summary>

- **Streams** -- open as many as the peer allows, read and write them from separate threads, reset or stop them, or use one as a `TStream`.
- **Datagrams** -- queued, never resent, with the largest size the peer allows.
- **Flow control** -- per-stream and per-connection windows that you size, with credit returned as you read.
- **Whole messages** -- `ReadToEnd` takes a stream to its end within a size limit; `Write` raises `EQuicNetWriteTimeout` when the send buffer stays full.

</details>

<details>
<summary><strong>Recovery &amp; congestion control</strong></summary>

- **Loss detection** ([RFC 9002](https://www.rfc-editor.org/rfc/rfc9002)) -- packet and time thresholds, probe timeouts, and persistent congestion.
- **Congestion control** -- CUBIC by default; BBRv3 ([draft-ietf-ccwg-bbr](https://datatracker.ietf.org/doc/draft-ietf-ccwg-bbr/)) and NewReno supplied, or your own controller. BBR is offered without patent warranty: see the [patent notice](docs/cookbook.md#bbr).
- **Pacing** of outgoing packets.
- **ECN** -- marked and validated where the socket supports it.

</details>

<details>
<summary><strong>Paths &amp; connection management</strong></summary>

- **Address validation** -- the three-times anti-amplification limit, Retry, and NEW_TOKEN tokens.
- **Address changes** -- a server follows a client whose address changes, after validating the new path.
- **Connection migration** -- a client rebinds after a network change, or opens a path, validates it and switches to it.
- **Preferred address** -- a server asks its clients to move to another of its addresses once the handshake is confirmed.
- **Connection IDs** -- issued and retired as the connection runs, with a pluggable generator.
- **Stateless reset** for connections a server no longer holds.
- **Connect by host name** -- race, serial or first-address policies; dual-stack IPv6 where the system allows it.

</details>

<details>
<summary><strong>Tracing &amp; qlog</strong></summary>

- **qlog** -- `TQlog.Directory` writes one `.sqlog` file per connection, with its packets, frames, transport parameters, loss and congestion figures; any other destination takes an `IQlogOutputFactory` (through `TQlogTraceFactory`) or an `IQuicTraceSinkFactory` of your own.

</details>

<details>
<summary><strong>Security invariants</strong></summary>

Bounds-checked packet and frame parsing · fail-closed authentication · anti-amplification limit · address validation tokens · bounded handshake, stream, datagram and reassembly buffers · AEAD usage limits per key · packet-number integrity · stateless reset safety · version downgrade detection · 0-RTT replay containment · wiping of key material. Each is a stated contract -- see the [security model](docs/security-model.md).

</details>

<details>
<summary><strong>Integration tiers</strong></summary>

- **Tier 1 -- facade and endpoints**: `TQuicLib` builds a safe configuration in one call; `TQuicClient` and `TQuicServer` run it over UDP, with blocking calls that take timeouts and are safe from any thread.
- **Tier 2 -- event loop**: `TQuicEventLoop` runs the core on your thread over the datagram sockets you give it.
- **Tier 3 -- sans-IO core**: pass in datagrams and the time, take out datagrams, the next deadline and events (see [driving the core](docs/sans-io-driving.md)).

</details>

## Getting Started

### Prerequisites

| Compiler | Minimum Version |
|---|---|
| Delphi | Sydney (10.4) or later |
| FreePascal | 3.2.2 or later |

Install **[TlsLib4Pascal](https://github.com/Xor-el/TlsLib4Pascal)** first -- it is the only companion dependency (see [Dependencies](#dependencies)).

### Installation

**1. Clone the repository:**

```bash
git clone https://github.com/Xor-el/QuicLib4Pascal.git
```

**2a. Delphi**

- Install [TlsLib4Pascal](https://github.com/Xor-el/TlsLib4Pascal).
- Open and build `QuicLib/src/Packages/Delphi/QuicLib4PascalPackage.dpk`, then `QuicLib.Net/Packages/Delphi/QuicLib.Net.dpk`.
- Add the `QuicLib/src` subdirectories and `QuicLib.Net/src` to your project's search path.

**2b. FreePascal / Lazarus**

- Install [TlsLib4Pascal](https://github.com/Xor-el/TlsLib4Pascal).
- Open and compile `QuicLib/src/Packages/FPC/QuicLib4PascalPackage.lpk`, then `QuicLib.Net/Packages/FPC/QuicLib.Net.lpk`.
- Add `QuicLib.Net` to your project's required packages.

### Packages

| Package | Adds |
|---|---|
| `QuicLib4PascalPackage` | The protocol core and the `TQuicLib` facade. Opens no socket, starts no thread. |
| `QuicLib.Net` | UDP sockets, `TQuicClient`, `TQuicServer` and `TQuicEventLoop` |

## Quick Examples

### A verified QUIC client

```pascal
uses SysUtils, QlpQuicLib, QlpQuicCommonTypes, QlpQuicConnectionTypes, QlpIQuicNet,
  QlpQuicClient;

var
  LClient: IQuicClient;
  LConnection: IQuicNetConnection;
  LStream: IQuicNetStream;
  LRequest, LReply: TBytes;     // your request, and the reply
begin
  // TLS 1.3, verified against your CA bundle, offering the application protocol 'demo'
  LClient := TQuicClient.Open(TQuicLib.NewClient(LoadFile('my-ca.pem'), ['demo']),
    TQuicAddress.Parse('0.0.0.0', 0));                      // any local port
  LConnection := LClient.Connect('example.com', 4433, 10000);   // verified, or raises -- fail-closed
  if LConnection.TryOpenStream(TQuicStreamDirection.Bidirectional, 10000, LStream) then
  begin
    LStream.Write(LRequest, 0, Length(LRequest), 10000);
    LStream.Finish;                                             // the request is complete
    LReply := LStream.ReadToEnd(65536, 10000);                   // up to 64 KiB, within 10 s
  end;
  LConnection.Close;
  LClient.Close;                                                // sends the close before returning
end;
```

Every call that waits takes a timeout in milliseconds, zero or less for no bound: `Connect` raises `EQuicNetHandshakeTimeout` when it passes, `Write` and `ReadToEnd` raise `EQuicNetWriteTimeout` and `EQuicNetReadTimeout`, and the `Try` calls return `False`. `LoadFile` returns a file's bytes (see [getting started](docs/getting-started.md#2-a-certificate-to-test-with)).

### A QUIC server

```pascal
uses QlpQuicLib, QlpQuicCommonTypes, QlpIQuicNet, QlpQuicServer;

var
  LServer: IQuicServer;
  LConnection: IQuicNetConnection;
  LStream: IQuicNetStream;
begin
  // build the configuration once, from your certificate chain and private key
  LServer := TQuicServer.Open(
    TQuicLib.NewServer(LoadFile('server-chain.pem'), LoadFile('server-key.pem'), ['demo']),
    TQuicAddress.Parse('::', 4433));                        // IPv4 too where the system allows
  // per connection:
  while LServer.TryAccept(0, LConnection) do                    // ends with EQuicNetClosed after Close
    if LConnection.TryAcceptStream(10000, LStream) then
    begin
      // read, write and Finish exactly as the client does
    end;
end;
```

This takes one connection at a time; for many, give each its own thread (see [Serve many connections](docs/cookbook.md#serve-many-connections)).

### Driving it from your own event loop

```pascal
// LDriver: an IQuicEndpointDriver over TQuicEndpoint.Open(LSetup.Endpoint)
// LLoop: a TQuicEventLoop over it and a TQuicUdpSocketSet of LSocket, a TQuicUdpSocket
LConnection := LDriver.Connect(LLoop.Clock.Now, LSetup.Client, LSocket.LocalAddress,
  TQuicAddress.Parse('192.0.2.1', 4433), 'example.com', LHandle);
while LConnection.State < TQuicConnectionState.Closing do
begin
  LLoop.RunOnce(TQuicEventLoop.MaxWait);                    // the longest wait, a TQuicDuration
  while LDriver.TryNextConnectionEvent(LHandle, LEvent) do
    case LEvent.Kind of
      TQuicConnectionEventKind.HandshakeComplete: ;         // open a stream and write
      TQuicConnectionEventKind.StreamReadable: ;            // read it
    end;
end;
```

The core is single-threaded and reads no clock; a complete loop, with writing, reading and closing, is in [Driving the core](docs/sans-io-driving.md).

## Documentation

Full usage docs live in [`docs/`](docs/README.md):

- **[Getting started](docs/getting-started.md)** -- install, a first server and client, and how to verify it worked.
- **[Cookbook](docs/cookbook.md)** -- task recipes: serving many connections, connecting by name, dual-stack, limits, transport settings, streams, 0-RTT, datagrams, closing, qlog.
- **[Pluggable parts](docs/pluggable-tls-and-crypto.md)** -- a TLS configuration of your own, your own TLS or crypto backend, congestion control, sockets and clocks, and the endpoint and server settings.
- **[Driving the core](docs/sans-io-driving.md)** -- the sans-IO endpoint and connections under your own event loop, with tracing.
- **[Security model](docs/security-model.md)** -- the invariants and where each is enforced, 0-RTT replay, handshake floods, and what is left to the application.
- **[TlsLib4Pascal docs](https://github.com/Xor-el/TlsLib4Pascal/tree/master/docs)** -- trust, the operating system's root store, mutual TLS and every other TLS setting.

## Security

QuicLib4Pascal is **verified and fail-closed by default**: a client checks the server's chain and name through TlsLib4Pascal and will not finish a handshake it cannot verify; 0-RTT is **off** unless both sides ask; and a server bounds its handshakes and the data a peer can leave buffered. The guarantees and where each is enforced are in the **[security model](docs/security-model.md)**.

Found a vulnerability? Please report it **privately** -- see **[SECURITY.md](SECURITY.md)**.

## Running Tests

Tests use **DUnit** (Delphi) and **FPCUnit** (FreePascal).

**Delphi:** Open `QuicLib.Tests/Delphi.Tests/QuicLib.Tests.dpr` in the IDE and run.

**FreePascal / Lazarus:** Open `QuicLib.Tests/FreePascal.Tests/QuicLib.Tests.lpi` (or `QuicLibConsole.lpi`) and run.

## Dependencies

QuicLib4Pascal's only direct dependency is **TlsLib4Pascal**.

| Dependency | Purpose |
|---|---|
| [TlsLib4Pascal](https://github.com/Xor-el/TlsLib4Pascal) | TLS 1.3 handshake, certificate verification and trust, cryptographic primitives |

## Contributing

Contributions are welcome. Please open an [issue](https://github.com/Xor-el/QuicLib4Pascal/issues) for bug reports or feature requests, and submit pull requests. For anything security-sensitive, use private reporting (see [SECURITY.md](SECURITY.md)) rather than a public issue.

## Tip Jar

If you find this library useful and would like to support its continued development, tips are greatly appreciated! 🙏

| Cryptocurrency | Wallet Address |
|---|---|
| <img src="https://raw.githubusercontent.com/spothq/cryptocurrency-icons/master/32/icon/btc.png" width="20" alt="Bitcoin" /> **Bitcoin (BTC)** | `bc1quqhe342vw4ml909g334w9ygade64szqupqulmu` |
| <img src="https://raw.githubusercontent.com/spothq/cryptocurrency-icons/master/32/icon/eth.png" width="20" alt="Ethereum" /> **Ethereum (ETH)** | `0x53651185b7467c27facab542da5868bfebe2bb69` |
| <img src="https://raw.githubusercontent.com/spothq/cryptocurrency-icons/master/32/icon/sol.png" width="20" alt="Solana" /> **Solana (SOL)** | `BPZHjY1eYCdQjLecumvrTJRi5TXj3Yz1vAWcmyEB9Miu` |

## License

QuicLib4Pascal is released under the [MIT License](LICENSE).
