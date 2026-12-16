{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicNetTypes;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicCommonTypes,
  QlpQuicConnectionHandle,
  QlpQuicConnectionTypes;

type
  /// <summary>What became of a datagram given to a socket. WouldBlock: nothing was sent, and the
  /// same datagram may go once the socket is writable. Dropped: the send failed and the datagram
  /// is lost, as it may be anywhere on the path.</summary>
  TQuicDatagramSendStatus = (Sent, WouldBlock, Dropped);

  /// <summary>MayFragmentIpv4: the IPv4 don't-fragment option could not be set, on an IPv4
  /// socket or for the IPv4 peers of a dual-stack one; datagrams to IPv4 hosts may be
  /// fragmented. MayFragmentIpv6: the same for IPv6 hosts. Ecn: the receive option took, so the
  /// socket reports the codepoint received and sends the one TrySend is given where the system
  /// allows it (a send it refuses goes unmarked; the capability does not say which do); without
  /// it, it sends and reports NotEct. DualStack: an IPv6 socket that also sends to and receives
  /// from IPv4 hosts as ::ffff:a.b.c.d (the system took IPV6_V6ONLY = 0).</summary>
  TQuicDatagramSocketCapability = (MayFragmentIpv4, MayFragmentIpv6, Ecn, DualStack);
  TQuicDatagramSocketCapabilities = set of TQuicDatagramSocketCapability;

  /// <summary>How the library opens a UDP socket. Start from Default and change what is needed.
  /// Pass by const.</summary>
  TQuicUdpSocketOptions = record
    /// <summary>On the IPv6 wildcard address, take IPv4 peers too, as ::ffff:a.b.c.d, where the
    /// system carries IPv4 on an IPv6 socket (the DualStack capability). Any other address
    /// ignores it: a socket on a specific IPv6 address is IPv6-only.</summary>
    DualStack: Boolean;
    /// <summary>The receive and send buffer sizes asked of the system, best effort; 0 keeps the
    /// system's.</summary>
    ReceiveBufferSize, SendBufferSize: Int32;
    /// <summary>Send a run of datagrams in one call where the system allows (GSO). Off for a
    /// system or driver that accepts a segmented send and then loses it.</summary>
    Segmentation: Boolean;
    /// <summary>Let the system join received datagrams (GRO, URO). Off for a system or driver
    /// that joins them badly.</summary>
    ReceiveCoalescing: Boolean;
    /// <summary>Name the peers of an IPv4 socket ::ffff:a.b.c.d, as a dual-stack socket does:
    /// for a socket used in one set beside a dual-stack IPv6 one. Ignored on an IPv6
    /// socket.</summary>
    MapIpv4Peers: Boolean;
    /// <summary>DualStack, Segmentation and ReceiveCoalescing on; the system's buffer
    /// sizes.</summary>
    class function Default: TQuicUdpSocketOptions; static;
  end;

  /// <summary>Datagrams that one receive read: Length bytes at Offset of the buffer, cut into
  /// datagrams of SegmentSize bytes (the last possibly shorter), all from Info. A SegmentSize
  /// of 0, as for an empty datagram, is one datagram of Length bytes. Pass by const or
  /// var.</summary>
  TQuicReceivedRun = record
    Offset, Length, SegmentSize: Int32;
    Info: TQuicDatagramInfo;
  end;

  /// <summary>A stream to open with a connection and what to send on it. Pass it by
  /// const.</summary>
  TQuicNetEarlyStream = record
    Direction: TQuicStreamDirection;
    /// <summary>All of it is taken, outside TQuicNetLimits.MaxUnsentPerStream; what the core has
    /// not taken counts against it for a later Write.</summary>
    Data: TBytes;
    /// <summary>Whether the send part ends after Data.</summary>
    Finish: Boolean;
    /// <summary>A bidirectional stream that carries AData and finishes: one request.</summary>
    class function Request(const AData: TBytes): TQuicNetEarlyStream; static;
  end;

  /// <summary>The bounds of a client or server. Start from Default, change what is needed and
  /// pass it to SetLimits.</summary>
  TQuicNetLimits = record
  public const
    DefaultMaxPendingEvents = 1024;
    DefaultAcceptBacklog = 128;
    DefaultHandshakeTimeoutMs = 10000;
    DefaultMaxUnsentPerStream = 1048576;
    DefaultMaxConcurrentVerdicts = 4;
    DefaultMaxPendingVerdicts = 32;
    DefaultMaxUnsentDatagramBytes = 65536;
    DefaultMaxReceivedDatagramBytes = 1048576;
    /// <summary>The least either datagram bound may be: for sending, one datagram of the largest
    /// size and its charge, rounded up. A datagram received may be larger than a bound, which then
    /// drops it and counts it.</summary>
    MinDatagramBytes = 4096;
  public var
    /// <summary>The events kept for TryNextEvent per connection, at least 1; beyond it the
    /// oldest is dropped.</summary>
    MaxPendingEvents: Int32;
    /// <summary>The server connections that are still handshaking or wait for TryAccept, at
    /// least 1; further ones are refused. While half of it (rounded down) or more is taken, a
    /// client whose address is not validated is sent a Retry first (RFC 9000 8.1.2), so that
    /// senders that spoof their address cannot take the rest. Of those still handshaking, at
    /// most an eighth of it (rounded down, at least 1) may come from one validated source: an
    /// IPv4 address, or the first 64 bits of an IPv6 one; further ones are refused. A
    /// handshake closed or failed before TryAccept could offer it keeps its place, and its
    /// source's, until its closing or draining period is over, about three probe timeouts
    /// (RFC 9000 10.2), so closing at once frees neither. This makes it costlier to take every
    /// place, not impossible: a sender with enough addresses still can, and clients behind one
    /// translated address share its places.</summary>
    AcceptBacklog: Int32;
    /// <summary>The time in milliseconds, from when a server takes a connection, in which its
    /// handshake must complete, a peer certificate verdict included; else the server closes it
    /// as Close with error code 0 does (before the handshake is confirmed the peer sees
    /// APPLICATION_ERROR), and its place in AcceptBacklog is free once its closing period is
    /// over. A connection already offered by TryAccept keeps its place until it is taken. At
    /// least 0; 0 leaves only the idle timeout. A connection keeps the value it was taken with.
    /// A client does not use it: Connect has a timeout of its own. Under heavy loss the probe
    /// backoff of a handshake can outlast the default; a server that expects such paths raises
    /// it.</summary>
    HandshakeTimeoutMs: Int32;
    /// <summary>The bytes of one stream that Write has taken and the core has not yet taken,
    /// whether still on their way to the I/O thread or refused for lack of the peer's credit; at
    /// least 1. Write waits only while they are this many. So much is held in memory for every
    /// stream whose writer runs ahead, DefaultMaxUnsentPerStream (1 MiB) unless changed, beside
    /// what the core keeps of all streams until the peer acknowledges it
    /// (IQuicTransportConfig.SendBufferLimit); the array a Write handed over is kept whole until
    /// its last byte is acknowledged. A process that writes many streams at once and cannot
    /// spare that lowers it; a small value keeps a writer from running far ahead of the I/O
    /// thread, which lowers the rate of a fast transfer.</summary>
    MaxUnsentPerStream: Int32;
    /// <summary>The threads that decide peer certificates at once, at least 1.</summary>
    MaxConcurrentVerdicts: Int32;
    /// <summary>The certificate decisions that wait for a free thread, at least 0.</summary>
    MaxPendingVerdicts: Int32;
    /// <summary>Per connection, the datagrams TrySendDatagram and SendDatagram took that the
    /// core has not yet taken, whether still on their way to the I/O thread or refused for lack
    /// of room, each charged its length and 64 bytes; at least
    /// MinDatagramBytes. SendDatagram waits only while they are this many.</summary>
    MaxUnsentDatagramBytes: Int32;
    /// <summary>Per connection, the datagrams received that the application did not take, each
    /// charged likewise; at least MinDatagramBytes. Beyond it the oldest are dropped.</summary>
    MaxReceivedDatagramBytes: Int32;
    class function Default: TQuicNetLimits; static;
  end;

  /// <summary>Why a host has no address. InvalidHost: the text is neither a strict literal nor
  /// a name the library passes on (nothing was looked up). NotFound: the name has no address,
  /// or none this client's socket can reach. TryAgain: the resolver may answer later.
  /// Failed: any other failure of the resolver.</summary>
  TQuicResolveError = (None, InvalidHost, NotFound, TryAgain, Failed);

  /// <summary>What a host text is to the library.</summary>
  TQuicHostKind = (Invalid, Literal, Localhost, Name);

  /// <summary>How a client tries the addresses of a name. First: the first address alone, with
  /// the whole budget. Serial: one at a time, in order, each with an even share of the time
  /// left but at least SerialFloorMs. Race: a new attempt every AttemptDelayMs, or at once
  /// when the newest one fails (RFC 8305 5), each its own connection with its own Initial;
  /// the first whose handshake completes wins and the others are closed.</summary>
  TQuicConnectMode = (First, Serial, Race);

  /// <summary>Start from Default, change what is needed and pass it to
  /// IQuicClient.SetConnectPolicy.</summary>
  TQuicConnectPolicy = record
  public const
    /// <summary>RFC 8305 5: the time between the starts of two attempts.</summary>
    DefaultAttemptDelayMs = 250;
    MinAttemptDelayMs = 100;
    MaxAttemptDelayMs = 2000;
    /// <summary>Serial: the least time an attempt gets while that much is left.</summary>
    SerialFloorMs = 2000;
  public var
    Mode: TQuicConnectMode;
    /// <summary>Race: the time between the starts of two attempts, MinAttemptDelayMs to
    /// MaxAttemptDelayMs. Ignored by First and Serial.</summary>
    AttemptDelayMs: Int32;
    /// <summary>Race with DefaultAttemptDelayMs.</summary>
    class function Default: TQuicConnectPolicy; static;
  end;

  /// <summary>One path of a client connection (RFC 9000 9), as of the last pass of the I/O
  /// thread. Pass by const or var.</summary>
  TQuicNetPathInfo = record
    /// <summary>The path as the core reports it, as of the last pass of the I/O
    /// thread.</summary>
    Path: TQuicPathInfo;
    /// <summary>False once the connection has given the path up; Path is then the last
    /// known.</summary>
    Held: Boolean;
  end;

  /// <summary>What a client or server knows of one connection. Pass by const or var.</summary>
  TQuicNetConnectionInfo = record
    /// <summary>The connection's own figures, EarlyData among them, as of its last
    /// event.</summary>
    Connection: TQuicConnectionInfo;
    State: TQuicConnectionState;
    /// <summary>Kind None while open; ApplicationLocal after Close by this side.</summary>
    Error: TQuicConnectionError;
    /// <summary>The handle the trace sink factory was given.</summary>
    Handle: TQuicConnectionHandle;
    /// <summary>On a server, whether the client came back with a Retry token.</summary>
    Retried: Boolean;
    /// <summary>The events dropped because the application did not take them in time.</summary>
    DroppedEvents: Int64;
    /// <summary>The datagrams received that were dropped because the application did not take
    /// them in time. Those a server's core drops from its own queue before the handshake
    /// completes (IQuicTransportConfig.DatagramReceiveBufferSize) are not counted.</summary>
    DroppedReceivedDatagrams: Int64;
    /// <summary>The datagrams taken by TrySendDatagram or SendDatagram that the core could not
    /// take when the I/O thread applied them, because its limit fell after a rejection of 0-RTT
    /// or a smaller path. Those the core drops from its own queue are in
    /// Connection.Stats.DroppedOversizeDatagrams.</summary>
    DroppedSentDatagrams: Int64;
  end;

implementation

{ TQuicUdpSocketOptions }

class function TQuicUdpSocketOptions.Default: TQuicUdpSocketOptions;
begin
  Result.DualStack := True;
  Result.ReceiveBufferSize := 0;
  Result.SendBufferSize := 0;
  Result.Segmentation := True;
  Result.ReceiveCoalescing := True;
  Result.MapIpv4Peers := False;
end;

{ TQuicNetEarlyStream }

class function TQuicNetEarlyStream.Request(const AData: TBytes): TQuicNetEarlyStream;
begin
  Result.Direction := TQuicStreamDirection.Bidirectional;
  Result.Data := AData;
  Result.Finish := True;
end;

{ TQuicNetLimits }

class function TQuicNetLimits.Default: TQuicNetLimits;
begin
  Result.MaxPendingEvents := DefaultMaxPendingEvents;
  Result.AcceptBacklog := DefaultAcceptBacklog;
  Result.HandshakeTimeoutMs := DefaultHandshakeTimeoutMs;
  Result.MaxUnsentPerStream := DefaultMaxUnsentPerStream;
  Result.MaxConcurrentVerdicts := DefaultMaxConcurrentVerdicts;
  Result.MaxPendingVerdicts := DefaultMaxPendingVerdicts;
  Result.MaxUnsentDatagramBytes := DefaultMaxUnsentDatagramBytes;
  Result.MaxReceivedDatagramBytes := DefaultMaxReceivedDatagramBytes;
end;

{ TQuicConnectPolicy }

class function TQuicConnectPolicy.Default: TQuicConnectPolicy;
begin
  Result.Mode := TQuicConnectMode.Race;
  Result.AttemptDelayMs := DefaultAttemptDelayMs;
end;

end.
