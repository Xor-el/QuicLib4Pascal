{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicConnectionTypes;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicCommonTypes;

type
  TQuicConnectionState = (Handshaking, Established, Closing, Draining, Drained);

  TQuicConnectionErrorKind = (None, TransportLocal, TransportPeer, ApplicationLocal,
    ApplicationPeer, IdleTimeout, StatelessReset, VersionNegotiationFailed, NoViablePath);

  /// <summary>Why a connection ended. Pass by const or var.</summary>
  TQuicConnectionError = record
    Kind: TQuicConnectionErrorKind;
    /// <summary>A transport error code (RFC 9000 20.1) or an application error code.</summary>
    Code: UInt64;
    /// <summary>For transport errors only.</summary>
    FrameType: UInt64;
    Reason: TBytes;
  end;

  /// <summary>What happened to a connection. StreamAcknowledged: the peer acknowledged every
  /// byte written to the stream and its end (RFC 9000 3.1, Data Recvd), so the send part is
  /// done; a FIN received is StreamReadable, and Read then gives AFinished.
  /// DatagramSizeChanged: the largest payload IQuicDatagrams.MaxSize allows changed from one
  /// size to another, as the size of the path did or the 0-RTT limit ended; queued datagrams
  /// that no longer fit were dropped (RFC 9221 5). DatagramReceived: a datagram arrived while
  /// none waited; call IQuicDatagrams.TryReceive until it is False.</summary>
  TQuicConnectionEventKind = (HandshakeDataReady, HandshakeComplete, HandshakeConfirmed,
    EarlyDataRejected, PeerCertificateReceived, ResumptionDataWanted, StreamOpened,
    StreamReadable, StreamWritable, StreamAcknowledged, StreamResetByPeer, StreamStoppedByPeer,
    StreamsAvailable, DatagramReceived, DatagramsUnblocked, PathValidated,
    PathValidationFailed, PeerMigrated, PathSwitched, DatagramSizeChanged, ConnectionLost);

  TQuicStreamDirection = (Bidirectional, Unidirectional);

  /// <summary>Names one path of a connection (RFC 9000 9) from the moment the connection opens
  /// it. An id is never reused for another path of the connection, whatever its addresses
  /// are.</summary>
  TQuicPathId = UInt64;

  /// <summary>A stream ID (RFC 9000 2.1): TQuicStreamIds reads its parts.</summary>
  TQuicStreamId = UInt64;

  /// <summary>
  /// What a request to probe, switch to or abandon a path (IQuicPaths) came to; Started when it
  /// was taken. Each other value leaves the connection as it was. NotClient: only a client
  /// moves (RFC 9000 9). HandshakeNotConfirmed: not before then (RFC 9000 9).
  /// MigrationDisabledByPeer: the server sent disable_active_migration, and the connection has
  /// not moved to its preferred address, which the parameter does not cover (RFC 9000 18.2).
  /// ServerAddressLeft: the path goes to the address the connection left for the server's
  /// preferred one, which it sends to no more (RFC 9000 9.6.1). PeerUsesZeroLengthCid: its
  /// traffic on two paths could be linked (RFC 9000 9.5). LocalAddressUnknown: the current path
  /// has no local address, neither given at Connect nor named by a datagram, so no other can be
  /// told from it. NoConnectionId: the server has given no connection ID that is unused; its
  /// next NEW_CONNECTION_ID gives one. TooManyPaths: four paths are held besides the current
  /// one and the one the connection last left. AlreadyCurrent: the path is the current one, or
  /// the one the connection returns to while the move away from it is not validated.
  /// UnknownPath: no such path, which includes one given up.
  /// </summary>
  TQuicPathRequestResult = (Started, AlreadyCurrent, NotClient, HandshakeNotConfirmed,
    MigrationDisabledByPeer, PeerUsesZeroLengthCid, LocalAddressUnknown, NoConnectionId,
    TooManyPaths, UnknownPath, Closed, ServerAddressLeft);

  /// <summary>Where a path stands: Current is the one data goes on, validated or not;
  /// Validated, another the peer was shown to receive on; Probing, another that is
  /// not.</summary>
  TQuicPathPhase = (Probing, Validated, Current);

  /// <summary>One path of a connection (RFC 9000 9). Pass by const or var.</summary>
  TQuicPathInfo = record
    /// <summary>Names the path in the path events and the IQuicPaths calls.</summary>
    Id: TQuicPathId;
    Local, Remote: TQuicAddress;
    Phase: TQuicPathPhase;
    /// <summary>Whether the peer was shown to receive on the path; False for a current path
    /// still being validated after a Switch.</summary>
    Validated: Boolean;
    /// <summary>The largest UDP payload sent on the path: 1200 until path MTU discovery finds a
    /// larger one (RFC 9000 14.3).</summary>
    MaxUdpPayloadSize: Int32;
  end;

  /// <summary>One thing that happened to a connection. Pass by const or var.</summary>
  TQuicConnectionEvent = record
    Kind: TQuicConnectionEventKind;
    /// <summary>The stream events of one stream; StreamOpened and StreamsAvailable give the
    /// Direction alone.</summary>
    StreamId: TQuicStreamId;
    Direction: TQuicStreamDirection;
    ErrorCode: UInt64;
    /// <summary>PathValidated, PathValidationFailed, PathSwitched and PeerMigrated: the path
    /// and its addresses. PeerMigrated is a server's, when it follows its client to the path.
    /// PathSwitched: data goes on the path from now on otherwise, after a client's
    /// IQuicPaths.Switch, and on either side when the connection returns to a path because the
    /// one moved to failed to validate (it follows the PathValidationFailed of that one). 0 for
    /// every other kind, though 0 also names the first path: read it for these kinds
    /// only.</summary>
    PathId: TQuicPathId;
    Local, Remote: TQuicAddress;
    /// <summary>ConnectionLost.</summary>
    Error: TQuicConnectionError;
  end;

  TQuicDatagramSendResult = (Queued, NotSupportedByPeer, TooLarge, QueueFull, Closed);

  /// <summary>What an application may rely on about the size of the datagrams of RFC
  /// 9221.</summary>
  TQuicDatagramLimits = record
  public const
    /// <summary>The largest datagram payload that fits a 1-RTT packet on any path: the one of
    /// the 1200 bytes every path carries (RFC 9000 14). IQuicDatagrams.MaxSize is at least this
    /// once the peer takes datagrams of it, and larger on a path that carries more.</summary>
    GuaranteedMaxSize = 1156;
  end;

  /// <summary>
  /// What became of 0-RTT (RFC 9001 4.6). A client is Pending while it has 0-RTT keys and no
  /// answer: what it writes then goes in 0-RTT, which can be replayed (RFC 9001 9.2). Then
  /// Accepted or Rejected. NotAttempted without 0-RTT; a server is Accepted or NotAttempted.
  /// </summary>
  TQuicEarlyDataState = (NotAttempted, Pending, Accepted, Rejected);

  /// <summary>
  /// Counters of one connection since it began, kept for as long as it exists; none is reset.
  /// Datagram and byte counts are of UDP payloads; the packet counts are of QUIC packets, of
  /// every packet number space.
  /// </summary>
  TQuicConnectionStats = record
    /// <summary>The datagrams handed to the connection, and their bytes.</summary>
    DatagramsReceived, BytesReceived: UInt64;
    /// <summary>The datagrams PollTransmit returned, and their bytes.</summary>
    DatagramsSent, BytesSent: UInt64;
    /// <summary>The packets that opened, and those sent.</summary>
    PacketsReceived, PacketsSent: UInt64;
    /// <summary>The packets declared lost (RFC 9002 6), and their bytes. A probe for a larger
    /// datagram size that did not pass is not a loss.</summary>
    PacketsLost, BytesLost: UInt64;
    /// <summary>The times the congestion controller was told of a loss or of an ECN-CE mark of
    /// the path (RFC 9002 7.3.2).</summary>
    CongestionEvents: UInt64;
    /// <summary>The probe timeouts that fired (RFC 9002 6.2).</summary>
    ProbeTimeouts: UInt64;
    /// <summary>The queued datagrams (RFC 9221) dropped because a smaller path size, or a limit
    /// of the peer that came later, left no room for them.</summary>
    DroppedOversizeDatagrams: UInt64;
  end;

  /// <summary>What a connection knows at the moment. Pass by const or var.</summary>
  TQuicConnectionInfo = record
    Side: TQuicSide;
    Version: UInt32;
    Alpn: TBytes;
    Resumed: Boolean;
    /// <summary>On a server, the server_name the client offered, from HandshakeDataReady on and
    /// empty when none (an IP literal is never sent: RFC 6066 3); it is not authenticated. On a
    /// client, the name the connection was opened for.</summary>
    ServerName: string;
    /// <summary>The TLS 1.3 cipher suite of the handshake; 0 until it completes.</summary>
    CipherSuite: UInt16;
    EarlyData: TQuicEarlyDataState;
    /// <summary>The peer's chain, from its acceptance on; a server that asked for one sees the
    /// client's.</summary>
    PeerCertificates: TArray<TBytes>;
    /// <summary>Empty when the peer stapled no OCSP response.</summary>
    PeerOcspStaple: TBytes;
    /// <summary>The peer's address on the current path. An IPv4 peer reached over a dual-stack
    /// IPv6 socket is ::ffff:a.b.c.d.</summary>
    Remote: TQuicAddress;
    /// <summary>The local address of the current path, of family None while it is not
    /// known.</summary>
    Local: TQuicAddress;
    SmoothedRtt, MinRtt: TQuicDuration;
    CongestionWindow, BytesInFlight: Int64;
    /// <summary>The largest UDP payload sent on the current path: 1200 until path MTU discovery
    /// finds a larger one (RFC 9000 14.3), and again after a path that carries no
    /// more.</summary>
    MaxUdpPayloadSize: Int32;
    Stats: TQuicConnectionStats;
  end;

implementation

end.
