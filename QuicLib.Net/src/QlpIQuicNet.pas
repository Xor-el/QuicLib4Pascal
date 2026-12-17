{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpIQuicNet;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicCommonTypes,
  QlpQuicConnectionTypes,
  QlpQuicNetTypes,
  QlpIQuicHostResolver;

// The calls of all five interfaces are safe from any thread. A timeout is in milliseconds: zero
// or less waits without bound. A call without a timeout parameter never waits for the peer. A
// call that would wait raises EQuicInvalidOperationException when made on the I/O thread of the
// client or server, as from a trace sink. Once the owner was closed the calls raise
// EQuicNetClosed, and after a failure of the owner EQuicNetConnectionLost, but for those that
// only answer and those that only give something up (Close, Reset, StopSending, Abandon), which
// then do nothing.

type
  /// <summary>
  /// One stream of a connection. One thread may read and one may write at once. Write takes
  /// bytes into the stream's send buffer and returns without waiting while the bytes the client
  /// or server holds for the stream that the core has not taken, at most
  /// TQuicNetLimits.MaxUnsentPerStream, leave room. Releasing the last reference resets the
  /// send part with code 0 when neither Finish nor Reset was called, so that a message cut
  /// short never looks complete, and stops the receive part with code 0 when its end was not
  /// read.
  /// </summary>
  IQuicNetStream = interface(IInterface)
    ['{E259C610-472F-418A-8906-075532B92A6A}']
    function Id: TQuicStreamId;
    /// <summary>Whether the stream carries data both ways or one way only; of a one-way stream
    /// the side that opened it writes and the other reads.</summary>
    function Direction: TQuicStreamDirection;
    /// <summary>
    /// Takes at least one byte, or 0 at the end of the stream; ACount must be at least 1. On a
    /// server it takes none before the connection's handshake has completed, so that what it
    /// returns cannot come from a replay of the connection (RFC 9001 9.2): it waits for the
    /// handshake within its timeout, returns 0 at once when ReadEarlyData took the stream to
    /// its end, and raises EQuicNetConnectionLost when the connection is lost before the
    /// handshake completes. From then on it returns every byte, those that came in 0-RTT
    /// included. Raises EQuicNetReadTimeout, EQuicNetStreamReset, EQuicNetConnectionLost once
    /// what arrived was read, and EQuicInvalidOperationException for a second reader, after
    /// StopSending, which also releases a read that waits, and for a stream with nothing to
    /// receive. The bytes are put straight into ADest from AOffset on, which the caller leaves
    /// alone until the call is over; nothing is written there once it has returned or raised.
    /// </summary>
    function Read(const ADest: TBytes; AOffset, ACount, ATimeoutMs: Int32): Int32;
    /// <summary>
    /// On a server, the bytes not yet read that came in 0-RTT and so may have been replayed
    /// (RFC 9001 9.2). It takes at least one of them, waiting as Read does for bytes that are
    /// missing below the end of those that arrived, and may return them before the handshake
    /// completes: acting on them then is exposed to replay, and a caller that wants to defer
    /// calls IQuicNetConnection.WaitHandshake first. It returns 0 once no such byte can still
    /// come through it: every one that arrived was read and either the handshake has completed
    /// or the stream ended. Before that it waits, as 0-RTT bytes may still arrive. Its 0 is
    /// final for the stream, and bytes that come in 0-RTT after it are returned by Read. It
    /// raises EQuicNetConnectionLost, not 0, for a connection lost before its handshake
    /// completed, unless the stream ended inside its early data. Always 0 on a client. Raises
    /// otherwise as Read does.
    /// </summary>
    function ReadEarlyData(const ADest: TBytes; AOffset, ACount, ATimeoutMs: Int32): Int32;
    /// <summary>
    /// Every byte up to the end of the stream, at most AMaxBytes, within ATimeoutMs in all
    /// (zero or less waits without bound). It reads as Read does, so on a server it waits for
    /// the handshake and early data is not set apart. Raises EQuicNetReadTimeout when the end
    /// has not come in time and EQuicNetStreamTooLong when more than AMaxBytes arrive; after
    /// either, the bytes it took are gone and what is left is not a whole message: give the
    /// stream up with StopSending. Raises otherwise as Read does, and EQuicArgumentException
    /// for an AMaxBytes below 1.
    /// </summary>
    function ReadToEnd(AMaxBytes, ATimeoutMs: Int32): TBytes;
    /// <summary>
    /// Takes all ACount bytes into the stream's send buffer, in order, waiting while the buffer
    /// is full, never for the bytes to be sent. Raises EQuicNetWriteTimeout when the buffer
    /// stayed full until the timeout: its BytesWritten bytes of this call were taken and will
    /// be sent, and a retry resumes at AOffset + BytesWritten. Zero or less waits without bound
    /// and never raises it. Bytes taken are sent after those written before them, and are
    /// discarded with the stream when it is reset, when the peer asks it to stop, and when the
    /// connection closes or is lost; the next Write then raises. Raises EQuicNetStreamStopped
    /// once the peer asked to stop, EQuicNetConnectionLost, EQuicNetEarlyDataRejected, and
    /// EQuicInvalidOperationException after Finish or Reset, for a second writer and for a
    /// stream with nothing to send. A Write ended by Finish from another thread raises without
    /// saying how many bytes it took; those are still sent.
    /// </summary>
    procedure Write(const AData: TBytes; AOffset, ACount, ATimeoutMs: Int32);
    /// <summary>No more data follows the bytes written so far, which go first. Not waited for:
    /// see IQuicNetConnection on releasing a connection. Releasing the stream after it still
    /// delivers what was written while the connection is open.</summary>
    procedure Finish;
    /// <summary>After Finish: True once the peer has acknowledged every byte written and the
    /// end (RFC 9000 3.1, Data Recvd); False when the time ran out. A sender that must know its
    /// data arrived calls it before it releases the stream. Raises
    /// EQuicInvalidOperationException before Finish, after a Reset that came before the
    /// acknowledgment (also one that comes while it waits), on a stream with nothing to send
    /// and on the I/O thread, EQuicNetStreamStopped when the peer asked to stop,
    /// EQuicNetEarlyDataRejected when a rejection of 0-RTT took the stream (also while it
    /// waits), and EQuicNetConnectionLost.</summary>
    function WaitAcknowledged(ATimeoutMs: Int32): Boolean;
    /// <summary>Abandons the send part and the bytes not yet sent. Not waited for. Nothing is
    /// sent, and nothing raised, once the connection is closed or lost, its owner closed or the
    /// stream taken by a rejection of 0-RTT. Raises EQuicArgumentException for an error code
    /// above 2^62 - 1 and EQuicInvalidOperationException for a stream with nothing to
    /// send.</summary>
    procedure Reset(AErrorCode: UInt64);
    /// <summary>Gives up the receive part and asks the peer to stop. Not waited for. As Reset,
    /// it raises only for the error code and for a stream with nothing to receive.</summary>
    procedure StopSending(AErrorCode: UInt64);
    /// <summary>As IQuicStreams.SetPriority: urgency 0 (most urgent) to 7, 3 unless set;
    /// incremental unless set. Not waited for. Raises EQuicArgumentException for an urgency
    /// outside 0 to 7 (checked at the call) and EQuicInvalidOperationException for a stream
    /// with nothing to send.</summary>
    procedure SetPriority(AUrgency: Int32; AIncremental: Boolean);
  end;

  /// <summary>
  /// One path of a client connection (RFC 9000 9), opened by IQuicNetConnection.OpenPath. It
  /// keeps the connection open as a stream does. Releasing the last reference to it gives the
  /// path up, as Abandon does, unless it is current.
  /// </summary>
  IQuicNetPath = interface(IInterface)
    ['{53076F89-3D70-4245-A98B-C17B79C41F1A}']
    /// <summary>True once the peer was shown to receive on the path (RFC 9000 8.2); False when
    /// validation failed, the path was given up, or the time ran out. Raises
    /// EQuicNetConnectionLost for a connection lost before the path was validated, and
    /// EQuicInvalidOperationException on the I/O thread.</summary>
    function WaitValidated(ATimeoutMs: Int32): Boolean;
    /// <summary>Moves the connection to this path (RFC 9000 9.2): at once, validated or not
    /// (see IQuicPaths.Switch). It waits for the I/O thread alone, never for the peer:
    /// PathSwitched or PathValidationFailed arrive by TryNextEvent. Raises
    /// EQuicNetMigrationRefused when the connection cannot move, as once the path was given
    /// up, and EQuicNetConnectionLost for a connection that is lost.</summary>
    procedure Switch;
    /// <summary>Gives the path up and retires its connection ID. Not waited for. Nothing
    /// happens for the current path, or once the connection is closed or lost or its owner
    /// closed.</summary>
    procedure Abandon;
    /// <summary>The path as of the last pass of the I/O thread.</summary>
    function Info: TQuicNetPathInfo;
  end;

  /// <summary>
  /// One connection of a client or server. Releasing the last reference to it and to every
  /// stream of it closes it with application error 0 when it is still open. It closes at once,
  /// also right after a Finish, so data written and not yet sent or acknowledged can be lost: a
  /// sender that must know it arrived calls WaitAcknowledged on the stream before it releases
  /// it.
  /// </summary>
  IQuicNetConnection = interface(IInterface)
    ['{C4D0AA77-1478-4160-A0F4-3AB646F0B672}']
    /// <summary>False when the peer's limit allowed no stream within the timeout.</summary>
    function TryOpenStream(ADirection: TQuicStreamDirection; ATimeoutMs: Int32;
      out AStream: IQuicNetStream): Boolean;
    /// <summary>Opens up to ACount streams of ADirection at once, as the peer's limit allows,
    /// waiting within the timeout only for the first; False when it allowed none in time. The
    /// streams are in ID order. ACount must be at least 1, and is bounded only by the peer's
    /// limit.</summary>
    function TryOpenStreams(ADirection: TQuicStreamDirection; ACount, ATimeoutMs: Int32;
      out AStreams: TArray<IQuicNetStream>): Boolean;
    /// <summary>The next stream the peer opened; False when there is none. Raises
    /// EQuicNetConnectionLost once those of a closed connection were taken.</summary>
    function TryAcceptStream(out AStream: IQuicNetStream): Boolean; overload;
    function TryAcceptStream(ATimeoutMs: Int32; out AStream: IQuicNetStream): Boolean;
      overload;
    /// <summary>The next event, also after the connection was lost; equal events not yet taken
    /// are kept once. With a timeout it is False at once when the connection is closed and no
    /// event is left, also for a call already waiting. DatagramSizeChanged is delivered; the
    /// events DatagramReceived and DatagramsUnblocked are not: TryReceiveDatagram and
    /// SendDatagram are their readiness signals.</summary>
    function TryNextEvent(out AEvent: TQuicConnectionEvent): Boolean; overload;
    function TryNextEvent(ATimeoutMs: Int32; out AEvent: TQuicConnectionEvent): Boolean;
      overload;
    /// <summary>False when the handshake did not complete within the timeout.</summary>
    function WaitHandshake(ATimeoutMs: Int32): Boolean;
    /// <summary>
    /// Opens a path from ALocal, on a socket the client binds for that local address (a port of
    /// 0 takes one the system chooses), and starts its validation without moving to it (RFC
    /// 9000 9.1). It waits for the I/O thread alone, never for the peer. A connection probes
    /// only once its handshake is confirmed, which the HandshakeConfirmed event says. A socket
    /// is closed when no path of the client's connections uses it, and the client has 8 at
    /// most. Raises EQuicNetMigrationRefused with the TQuicPathRequestResult when the
    /// connection cannot probe (see IQuicPaths.Probe), as on a server; EQuicArgumentException
    /// for an address of no family, or of a family the server cannot be reached from;
    /// EQuicNetException when the socket cannot be opened or bound;
    /// EQuicNotSupportedException when no further socket can be held, as by a client opened on
    /// a socket that is no TQuicUdpSocket, or when the system fragments datagrams from that
    /// address to a family the first socket does not; and EQuicNetConnectionLost for a
    /// connection that is lost.
    /// </summary>
    function OpenPath(const ALocal: TQuicAddress): IQuicNetPath;
    /// <summary>Updates the 1-RTT keys and sends a PING. False, with no effect, when the update
    /// may not be made yet (RFC 9001 6.1).</summary>
    function InitiateKeyUpdate: Boolean;
    function Info: TQuicNetConnectionInfo;
    /// <summary>Closes with an application error code, 0 when none is given, and a reason. Not
    /// waited for. Does nothing, and raises nothing, when the connection is already closed or
    /// lost or its owner was closed. Raises EQuicArgumentException for an error code above
    /// 2^62 - 1.</summary>
    procedure Close(AErrorCode: UInt64 = 0; const AReason: TBytes = nil);
    /// <summary>True once the closing or draining period is over, also after the owner was
    /// closed.</summary>
    function WaitClosed(ATimeoutMs: Int32): Boolean;
    /// <summary>The largest payload a datagram may have (RFC 9221), as of the last pass of the
    /// I/O thread that touched the connection: -1 while the peer has not enabled datagrams or
    /// its value is not known, and once the connection is closed or lost, else what the peer's
    /// limit and a packet of the current path's size hold: 1156 at least
    /// (TQuicDatagramLimits.GuaranteedMaxSize), more where path MTU discovery found a larger
    /// size, and 1128 for a client in 0-RTT. It changes with the path; the DatagramSizeChanged
    /// event says when, and a datagram that waits and no longer fits is dropped, as below.
    /// Never waits, and does not raise.</summary>
    function MaxDatagramSize: Int32;
    /// <summary>
    /// Takes a copy of the datagram for the I/O thread and returns without waiting. Queued;
    /// NotSupportedByPeer when MaxDatagramSize is -1; TooLarge; QueueFull while the datagrams
    /// this connection has taken and the core has not, each charged its length and 64 bytes,
    /// would exceed TQuicNetLimits.MaxUnsentDatagramBytes. Datagrams are never sent again and
    /// may be lost anywhere, and Queued promises no more than that the datagram is on its way
    /// to the core: one the core cannot take when the I/O thread applies it, because the limit
    /// fell after a rejection of 0-RTT or on a smaller path, is dropped and counted in
    /// Info.DroppedSentDatagrams,
    /// and one the connection closed on is lost with it. Closed is never returned: a connection
    /// that is closed or lost raises EQuicNetConnectionLost, as every call of a stream does.
    /// Raises EQuicArgumentException for a span outside AData, and EQuicNetClosed once the
    /// owner was closed. Allowed on the I/O thread. A client's datagrams sent before its
    /// handshake completes go out in 0-RTT and can be replayed (RFC 9001 9.2).
    /// </summary>
    function TrySendDatagram(const AData: TBytes; AOffset, ACount: Int32):
      TQuicDatagramSendResult;
    /// <summary>As TrySendDatagram, but while the answer would be QueueFull it waits for room
    /// within the timeout, and answers QueueFull only when the time ran out. Raises
    /// EQuicInvalidOperationException on the I/O thread.</summary>
    function SendDatagram(const AData: TBytes; AOffset, ACount, ATimeoutMs: Int32):
      TQuicDatagramSendResult;
    /// <summary>
    /// The oldest datagram received, handed over; False when there is none. Beyond
    /// TQuicNetLimits.MaxReceivedDatagramBytes, each datagram charged its length and 64 bytes,
    /// the oldest are dropped and counted in Info.DroppedReceivedDatagrams. On a server none is
    /// returned before the connection's handshake has completed, as Read takes no byte (RFC
    /// 9001 9.2), and the ones that came before are returned once it has. Datagrams received
    /// before the connection was lost stay readable; once they are taken, and at once after a
    /// Close by this side, it raises EQuicNetConnectionLost, as TryAcceptStream does.
    /// </summary>
    function TryReceiveDatagram(out AData: TBytes): Boolean; overload;
    /// <summary>As the first, but waits for a datagram within the timeout; False when the time
    /// ran out. Raises EQuicInvalidOperationException on the I/O thread.</summary>
    function TryReceiveDatagram(ATimeoutMs: Int32; out AData: TBytes): Boolean; overload;
  end;

  /// <summary>
  /// A client over a UDP socket, and further ones for the paths it opens, with its own I/O
  /// thread. Releasing it closes it as Close
  /// does; handles that outlive it answer closed.
  /// </summary>
  IQuicClient = interface(IInterface)
    ['{114CE83B-CF15-4C98-8705-F0395219735D}']
    /// <summary>The address new connections start from: that of the socket of Open, or of the
    /// last Rebind.</summary>
    function LocalAddress: TQuicAddress;
    /// <summary>
    /// Moves the client to a socket on ALocal, bound as Open binds one, and returns the address
    /// it got: new connections start from it, and each open connection probes a path from it
    /// and moves once that is validated (RFC 9000 9). With AImmediate each moves at once, and
    /// the socket of Open or of the last Rebind is closed first, as when its network is gone;
    /// any other socket a connection still uses stays open. Without AImmediate, a connection
    /// whose handshake is not confirmed moves once it is; with AImmediate it cannot move (RFC
    /// 9000 9) and is lost, by its handshake or idle timeout. One that cannot move (the server
    /// disabled active migration, uses no connection ID or has none to spare, or cannot be
    /// reached from ALocal's family) stays where it is, and with AImmediate ends by its idle
    /// timeout. A socket is closed when no connection uses it. A dual-stack client on an IPv4
    /// address reaches IPv4 hosts alone, and one on a specific IPv6 address IPv6 hosts alone.
    /// The sockets the client opens itself take the options of the first one. It waits for the
    /// I/O thread alone, never for the peer: follow each connection by its events and Info.
    /// Raises as OpenPath does for ALocal, with nothing changed.
    /// </summary>
    function Rebind(const ALocal: TQuicAddress; AImmediate: Boolean): TQuicAddress;
    /// <summary>A connection to ARemote once its handshake has completed. Raises
    /// EQuicNetHandshakeTimeout and EQuicNetConnectionLost, and EQuicArgumentException for an
    /// address without a family, one the socket cannot reach (an IPv6 address from an
    /// IPv4-only socket) or a server name the connection refuses.</summary>
    function Connect(const ARemote: TQuicAddress; const AServerName: string;
      ATimeoutMs: Int32): IQuicNetConnection; overload;
    /// <summary>
    /// A connection to AHost:APort once its handshake has completed. AHost is an IP literal (a
    /// numeric zone allowed: "fe80::1%3"), a localhost name, answered with ::1 and then
    /// 127.0.0.1 without asking anyone (RFC 6761 6.3), or an ASCII host name, which goes to the
    /// host resolver (SetHostResolver). The addresses, without duplicates and with the families
    /// alternating (RFC 8305 4), are fitted to the socket (an IPv4 client drops IPv6; an IPv6
    /// client reaches IPv4 only when its socket is dual-stack, which a client opened on [::] is
    /// where the system allows it) and tried as the connect policy says (SetConnectPolicy; Race
    /// by default). The server name is AHost without a trailing dot or a zone. ATimeoutMs is
    /// the whole budget, the lookup's time included, though the system resolver cannot be cut
    /// short. Raises EQuicNetResolveFailed when there is no address to try (nothing was
    /// sent), whatever the host resolver raises (passed on), EQuicNetHandshakeTimeout or
    /// EQuicNetConnectionLost (when every attempt failed, the first failure; at once for a
    /// certificate this side refused), EQuicArgumentException for a server name the connection
    /// refuses, EQuicNotSupportedException when the crypto provider lacks an algorithm the
    /// connection needs, and EQuicNetClosed.
    /// </summary>
    function Connect(const AHost: string; APort: UInt16;
      ATimeoutMs: Int32): IQuicNetConnection; overload;
    /// <summary>The same over addresses the caller found (its own resolver, a cache): no
    /// lookup and no reordering; duplicates are dropped and the list is fitted to the socket.
    /// Raises EQuicArgumentException for an empty list or an address of no family, and
    /// EQuicNetResolveFailed (NotFound) when none fits the socket.</summary>
    function Connect(const ACandidates: TArray<TQuicAddress>; const AServerName: string;
      ATimeoutMs: Int32): IQuicNetConnection; overload;
    /// <summary>
    /// As Connect, but attempts 0-RTT, and opens AEarly's streams in order with the connection,
    /// as many as the peer's limit allows, each with its Data and, when set, its Finish. With
    /// 0-RTT keys (Info.Connection.EarlyData is Pending) this happens before the first datagram
    /// leaves, under the remembered limits, and the call returns at once: the ClientHello and
    /// the early data leave together as far as the remembered flow control credit and the
    /// congestion window allow, and the rest follows in 0-RTT or in 1-RTT. Without them the
    /// call waits for the handshake as Connect does, and the streams open then, under the
    /// server's limits, and send in 1-RTT. AStreams holds the streams opened, in AEarly's
    /// order, and may hold fewer than AEarly; the rest were not opened and none of their data
    /// was taken. AEarly may be empty. Data is copied and taken whole, outside
    /// TQuicNetLimits.MaxUnsentPerStream; what the core has not yet taken still counts against
    /// it for a later Write. If the server rejects 0-RTT, the library drops every byte queued
    /// here or written before the handshake completed, and never sends it again: the next Read
    /// of each of these streams raises EQuicNetEarlyDataRejected, as do WaitAcknowledged and a
    /// Write, unless the stream was finished, whose Write raises
    /// EQuicInvalidOperationException as after any Finish. The caller asks again after
    /// WaitHandshake. What is sent before the handshake
    /// completes can be replayed (RFC 9001 9.2). Raises EQuicArgumentException for an address
    /// without a family, one the socket cannot reach (an IPv6 address from an IPv4-only
    /// socket) or a server name the connection refuses, EQuicNotSupportedException
    /// when the crypto provider lacks an algorithm the connection needs, and
    /// EQuicNetHandshakeTimeout, EQuicNetConnectionLost and EQuicNetClosed.
    /// </summary>
    function ConnectEarly(const ARemote: TQuicAddress; const AServerName: string;
      const AEarly: TArray<TQuicNetEarlyStream>; ATimeoutMs: Int32;
      out AStreams: TArray<IQuicNetStream>): IQuicNetConnection; overload;
    /// <summary>
    /// ConnectEarly to AHost, as Connect by name finds the addresses, whatever the connect
    /// policy: racing would send the same early data on several connections. Only the first
    /// address gets the early data in 0-RTT. When the call waits for the handshake and that
    /// attempt fails or uses up its share of ATimeoutMs, the other addresses are tried one
    /// after the other (as the Serial mode of the connect policy does), without 0-RTT: AEarly's
    /// streams open when the handshake of the address that answers completes. With a ticket
    /// the call returns before any handshake, and a first address that never answers shows
    /// as EQuicNetHandshakeTimeout from WaitHandshake. Raises as Connect by name does.
    /// </summary>
    function ConnectEarly(const AHost: string; APort: UInt16;
      const AEarly: TArray<TQuicNetEarlyStream>; ATimeoutMs: Int32;
      out AStreams: TArray<IQuicNetStream>): IQuicNetConnection; overload;
    /// <summary>Applies to the decisions made after it. Raises EQuicArgumentException for a
    /// value below its minimum, before any change. Raising a bound does not wake a call that
    /// waits for room under the old one, as for MaxUnsentPerStream: it looks again at its next
    /// wake.</summary>
    procedure SetLimits(const ALimits: TQuicNetLimits);
    /// <summary>Applies to the connects begun after it. Raises EQuicArgumentException for a
    /// mode out of range or an AttemptDelayMs outside MinAttemptDelayMs to
    /// MaxAttemptDelayMs, before any change.</summary>
    procedure SetConnectPolicy(const APolicy: TQuicConnectPolicy);
    /// <summary>The resolver of the connects begun after it; TQuicSystemHostResolver until set.
    /// Raises EQuicArgumentException for nil.</summary>
    procedure SetHostResolver(const AResolver: IQuicHostResolver);
    /// <summary>Closes every connection and then the socket, within the default grace, which
    /// also bounds the wait for the certificate decision threads. A thread still in the
    /// resolver then is left to end when the call returns. Once the grace has passed, a socket
    /// with no room is waited for as in Abort, so the call can return up to 100 ms after
    /// it.</summary>
    procedure Close; overload;
    /// <summary>The same within AGraceMs; zero or less waits for the closing periods and,
    /// without a bound, for the certificate decision threads. It can return up to 100 ms after
    /// AGraceMs, as Close can.</summary>
    procedure Close(AGraceMs: Int32); overload;
    /// <summary>Closes at once, sending one close per connection and waiting for no decision
    /// thread. A socket with no room is waited for at most 100 ms in all; the closes it has not
    /// taken by then are not sent.</summary>
    procedure Abort;
    /// <summary>True once no certificate decision thread is left after a close, and so none
    /// holds the resolver or the clock; False before a close, when the time runs out, and on
    /// such a thread itself.</summary>
    function WaitVerdictsDone(ATimeoutMs: Int32): Boolean;
    /// <summary>The decision threads with a certificate to decide.</summary>
    function ActiveVerdicts: Int32;
    /// <summary>The certificates waiting for a decision thread.</summary>
    function PendingVerdicts: Int32;
  end;

  /// <summary>
  /// A server over one UDP socket, which listens from when it is opened, with its own I/O
  /// thread. Releasing it closes it as Close does; handles that outlive it answer closed.
  /// </summary>
  IQuicServer = interface(IInterface)
    ['{B95C07E3-1F68-4D2A-8B4E-6C30A7D914F5}']
    function LocalAddress: TQuicAddress;
    /// <summary>The next connection, handed out when its handshake completed, or earlier at its
    /// first 0-RTT stream; False when there is none.</summary>
    function TryAccept(out AConnection: IQuicNetConnection): Boolean; overload;
    function TryAccept(ATimeoutMs: Int32; out AConnection: IQuicNetConnection): Boolean;
      overload;
    /// <summary>As on a client.</summary>
    procedure SetLimits(const ALimits: TQuicNetLimits);
    procedure Close; overload;
    procedure Close(AGraceMs: Int32); overload;
    procedure Abort;
    function WaitVerdictsDone(ATimeoutMs: Int32): Boolean;
    function ActiveVerdicts: Int32;
    function PendingVerdicts: Int32;
  end;

implementation

end.
