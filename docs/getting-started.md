# Getting started

**QuicLib4Pascal docs** · [Home](README.md) · Getting started · [Cookbook](cookbook.md) · [Pluggable parts](pluggable-tls-and-crypto.md) · [Driving the core](sans-io-driving.md) · [Security model](security-model.md)

This gets you from an empty project to a working QUIC connection — a server that echoes a stream and a client that verifies it — in a few minutes, on Delphi or FPC/Lazarus.

## 1. Install the packages

QuicLib4Pascal's only direct dependency is [TlsLib4Pascal](https://github.com/Xor-el/TlsLib4Pascal). Install it first (with its own dependency, as its README describes), then add QuicLib4Pascal.

**FPC / Lazarus.** Open and install (or add as a project requirement) these package files, and add `QuicLib.Net` to your project:

```
QuicLib4Pascal/QuicLib/src/Packages/FPC/QuicLib4PascalPackage.lpk
QuicLib4Pascal/QuicLib.Net/Packages/FPC/QuicLib.Net.lpk
```

**Delphi.** Build the matching `.dpk` files and put the source folders on the search path:

```
QuicLib4Pascal/QuicLib/src/Packages/Delphi/QuicLib4PascalPackage.dpk
QuicLib4Pascal/QuicLib.Net/Packages/Delphi/QuicLib.Net.dpk
```

`QuicLib4PascalPackage` is the protocol core and the `TQuicLib` facade; it opens no socket and starts no thread. `QuicLib.Net` adds UDP sockets, `TQuicClient`, `TQuicServer` and `TQuicEventLoop`. On Unix with FPC, list `cthreads` first in your program's `uses`: `TQuicClient` and `TQuicServer` run threads. The snippets are written for Delphi mode: put `{$mode delphi}` in the FPC units and programs that use them.

## 2. A certificate to test with

QUIC always runs TLS, so the server needs a certificate and the client a root that signed it. With OpenSSL 3, for the name `localhost`:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
  -subj "/CN=Test Root" -keyout ca.key -out ca.pem
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost" -keyout server.key -out server.csr
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 \
  -copy_extensions copy -out server.pem
```

`ca.pem` is what the client trusts; `server.pem` and `server.key` are the server's identity. To trust public CAs through the operating system's root store instead, see [Use a TLS configuration of your own](cookbook.md#use-a-tls-configuration-of-your-own).

Every snippet reads its files with this helper:

```pascal
uses SysUtils, Classes;

function LoadFile(const APath: string): TBytes;
var LS: TFileStream;
begin
  LS := TFileStream.Create(APath, fmOpenRead or fmShareDenyWrite);
  try
    SetLength(Result, LS.Size);
    if LS.Size > 0 then LS.ReadBuffer(Result[0], LS.Size);
  finally
    LS.Free;
  end;
end;
```

## 3. Your first server

`TQuicLib.NewServer` takes the certificate chain (leaf first) and the unencrypted private key as PEM or DER bytes, plus the application protocols the server speaks, and returns a setup that `TQuicServer.Open` runs. This one echoes the first stream of each connection, one connection at a time:

```pascal
uses SysUtils, QlpQuicLib, QlpQuicCommonTypes, QlpQuicConnectionTypes, QlpIQuicNet,
  QlpQuicServer;

var
  LServer: IQuicServer;
  LConnection: IQuicNetConnection;
  LStream: IQuicNetStream;
  LBuffer: TBytes;
  LCount: Int32;
begin
  LServer := TQuicServer.Open(
    TQuicLib.NewServer(LoadFile('server.pem'), LoadFile('server.key'), ['demo']),
    TQuicAddress.Parse('127.0.0.1', 4433));
  WriteLn('listening on ', LServer.LocalAddress.ToEndpointString);

  SetLength(LBuffer, 4096);
  while LServer.TryAccept(60000, LConnection) do              // one connection at a time
  begin
    if LConnection.TryAcceptStream(10000, LStream) and
      (LStream.Direction = TQuicStreamDirection.Bidirectional) then
    begin
      repeat
        LCount := LStream.Read(LBuffer, 0, Length(LBuffer), 10000);  // 0 at the end of the stream
        if LCount > 0 then
          LStream.Write(LBuffer, 0, LCount, 10000);           // echo it back
      until LCount = 0;
      LStream.Finish;
    end;
    LConnection.WaitClosed(10000);                            // let the client close first
  end;
  LServer.Close;
end;
```

`Open` binds the address and starts listening; the port in `LocalAddress` is the one the system chose when you asked for 0. `TryAccept` returns `False` after a minute with no client. A stream the client opened one-way takes nothing back, hence the `Direction` check. Releasing a connection closes it at once, so the server waits for the client's close before moving on. Errors propagate: nothing here swallows them.

For a server that handles many connections at once, see [Serve many connections](cookbook.md#serve-many-connections).

## 4. Your first client (fully verified)

`TQuicLib.NewClient` takes the CA certificates the client trusts (a PEM bundle, or one DER certificate) and the application protocols it offers. Keep the setup it returns: connections opened from the same setup resume each other's sessions.

```pascal
uses SysUtils, QlpQuicLib, QlpQuicConfigTypes, QlpQuicCommonTypes, QlpQuicConnectionTypes,
  QlpIQuicNet, QlpQuicClient;

var
  LSetup: TQuicClientSetup;
  LClient: IQuicClient;
  LConnection: IQuicNetConnection;
  LStream: IQuicNetStream;
  LRequest, LReply: TBytes;
begin
  LSetup := TQuicLib.NewClient(LoadFile('ca.pem'), ['demo']);
  LClient := TQuicClient.Open(LSetup, TQuicAddress.Parse('0.0.0.0', 0));  // any local IPv4 address and port
  LConnection := LClient.Connect('localhost', 4433, 10000);   // verified, or raises -- fail-closed

  if not LConnection.TryOpenStream(TQuicStreamDirection.Bidirectional, 10000, LStream) then
    raise Exception.Create('the server allowed no stream');
  LRequest := TEncoding.UTF8.GetBytes('hello over QUIC');
  LStream.Write(LRequest, 0, Length(LRequest), 10000);
  LStream.Finish;                                             // the request is complete
  LReply := LStream.ReadToEnd(4096, 10000);                   // the whole echo, at most 4 KiB
  WriteLn('echoed: ', TEncoding.UTF8.GetString(LReply));

  LConnection.Close;                                          // application error 0
  LClient.Close;                                              // sends the close before returning
end;
```

`Connect` returns once the handshake has completed and the server's certificate has been verified against `ca.pem` for the name `localhost`; it raises otherwise — **fail-closed**. `Write` takes all of what you give it or raises `EQuicNetWriteTimeout`; `ReadToEnd` takes the stream to its end or raises `EQuicNetReadTimeout`, or `EQuicNetStreamTooLong` past its size limit.

## 5. Run them

Start the server in the folder with the certificate files, then the client:

```
listening on 127.0.0.1:4433
```

```
echoed: hello over QUIC
```

If nothing answers (the server is not running, or the port is wrong), `Connect` raises `EQuicNetHandshakeTimeout` once its 10 s pass. If the server answers and refuses, it raises `EQuicNetConnectionLost`, and `Error` says why: the two sides share no application protocol (here `demo`; `Error.Code` is `$0178`), or the name given to `Connect` is not in the server's certificate (`Error.Kind` is `TransportLocal`).

## 6. Verify it actually worked

`Info` tells you what was negotiated — a good smoke test that the connection is the one you meant:

```pascal
uses SysUtils, QlpQuicCommonTypes, QlpIQuicNet, QlpQuicNetTypes;

var
  LConnection: IQuicNetConnection;    // from step 4
  LInfo: TQuicNetConnectionInfo;
begin
  LInfo := LConnection.Info;
  WriteLn('version : ', IntToHex(LInfo.Connection.Version, 8));  // 00000001 = QUIC v1; 6B3343CF = v2
  WriteLn('alpn    : ', TEncoding.ASCII.GetString(LInfo.Connection.Alpn));            // demo
  WriteLn('cipher  : ', IntToHex(LInfo.Connection.CipherSuite, 4));  // 1301 = TLS_AES_128_GCM_SHA256; 1303 = ChaCha20-Poly1305 without hardware AES
  WriteLn('resumed : ', BoolToStr(LInfo.Connection.Resumed, True));  // False on the first connection
  WriteLn('peer    : ', LInfo.Connection.Remote.ToEndpointString);
  WriteLn('rtt     : ', LInfo.Connection.SmoothedRtt div 1000, ' ms');  // microseconds in the record
end;
```

Connect a second time from the same `LSetup`, after the first connection lasted until a reply arrived, and it reports `resumed : True`.

## 7. Things to know early

- **Hold the objects through their interfaces.** Releasing the last reference to a client, server or connection closes it at once, even right after `Finish`; a sender that must know its data arrived calls `WaitAcknowledged` on the stream after `Finish`, before it lets go.
- **A timeout is in milliseconds; zero or less waits without bound.**
- **`Write` raises `EQuicNetWriteTimeout` when its timeout passes**; `BytesWritten` says how much of the call was queued, and a retry resumes there.
- **Every call is safe from any thread**; one thread may read a stream while another writes it.
- **A stream that nobody reads stops its sender**, because flow control gives credit back only as you read.
- **The library's exceptions descend from `EBaseQuicException`** (unit `QlpQuicExceptions`); network failures from `EQuicNetException` (unit `QlpQuicNetExceptions`).
- **Closing a server ends a waiting `TryAccept`** by raising `EQuicNetClosed`: that is how an accept loop without a timeout stops.

## Where to go next

- **[Cookbook](cookbook.md)** — serving many connections, connecting by name, limits, 0-RTT, datagrams, closing and tracing, each as a self-contained recipe.
- **[Pluggable parts](pluggable-tls-and-crypto.md)** — a TLS configuration of your own, your own backends, congestion control, sockets and clocks.
- **[Security model](security-model.md)** — the invariants, the bounds on a server, and what is left to your application.

TLS settings — trust, the operating system's root store, mutual TLS — are TlsLib4Pascal's; see [its documentation](https://github.com/Xor-el/TlsLib4Pascal/tree/master/docs).

## A note on safety-by-default

Three defaults are worth internalising up front, because they shape everything else:

1. **Verified and fail-closed.** The facade's client always verifies the server's chain and name, and `Connect` raises rather than finish a handshake it cannot verify. There is no silent-insecure mode.
2. **0-RTT is off unless both sides ask.** Early data can be replayed. When you do turn it on, a server's `Read` still never returns replayable bytes; only `ReadEarlyData` does.
3. **A server bounds what unverified clients can make it hold** — handshakes, backlog, and what it sends to an address it has not validated.
