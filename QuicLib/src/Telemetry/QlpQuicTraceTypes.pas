{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicTraceTypes;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicCommonTypes,
  QlpQuicPacketHeader,
  QlpQuicConnectionTypes,
  QlpEcnValidator;

type
  TQuicTraceEventKind = (ConnectionStarted, VersionChosen, ParametersSet, PacketSent,
    PacketReceived, PacketDropped, PacketLost, MetricsUpdated, KeyUpdated, KeyDiscarded,
    StateChanged, EcnStateChanged, MtuUpdated, ConnectionClosed);

  /// <summary>Why a packet was dropped, why keys changed (LocalKeyUpdate, RemoteKeyUpdate),
  /// which keys went (PreviousKeyPhase) or what declared a packet lost (ReorderingThreshold,
  /// TimeThreshold).</summary>
  TQuicTraceReason = (None, UnknownPath, Unreadable, Closed, Unsupported,
    UnknownConnectionId, SourceConnectionId, ShortInitialDatagram, UnexpectedToken, FixedBit,
    KeysDiscarded, WrongVersion, NoKeys, TooShort, Undecryptable, ReservedBits, Duplicate,
    KeyUpdateViolation, InvalidRetry, InvalidVersionNegotiation, EarlyBufferFull,
    LocalKeyUpdate, RemoteKeyUpdate, PreviousKeyPhase, ReorderingThreshold, TimeThreshold);

  /// <summary>What recovery and congestion control know of the path. Pass by const or
  /// var.</summary>
  TQuicTraceMetrics = record
    CongestionWindow, BytesInFlight: Int64;
    /// <summary>High(Int64) while there is none.</summary>
    SlowStartThreshold: Int64;
    /// <summary>Whether a round trip was measured; MinRtt and LatestRtt are 0 until
    /// then.</summary>
    HasRttSample: Boolean;
    SmoothedRtt, MinRtt, LatestRtt, RttVariance: TQuicDuration;
    PtoCount: Int32;
  end;

  /// <summary>
  /// One thing a connection did, for logging. Which fields mean something depends on Kind; the
  /// others are zero. Pass by const or var.
  /// </summary>
  TQuicTraceEvent = record
    Kind: TQuicTraceEventKind;
    Time: TQuicInstant;
    Space: TQuicPacketSpace;
    /// <summary>The packet events; for KeyUpdated and KeyDiscarded the keys concerned. Only
    /// meaningful when HasPacketType.</summary>
    PacketType: TQuicPacketType;
    HasPacketType: Boolean;
    PacketNumber: UInt64;
    /// <summary>The bytes of the packet, or of what was dropped.</summary>
    Size: Int32;
    Reason: TQuicTraceReason;
    /// <summary>KeyUpdated and KeyDiscarded of 1-RTT keys: how many updates came before the
    /// keys concerned.</summary>
    KeyGeneration: UInt64;
    /// <summary>StateChanged.</summary>
    State: TQuicConnectionState;
    /// <summary>EcnStateChanged.</summary>
    EcnPhase: TQuicEcnPhase;
    /// <summary>PacketSent and PacketLost: whether the packet is a probe for a larger datagram
    /// size.</summary>
    MtuProbe: Boolean;
    /// <summary>MtuUpdated: the datagram size of the current path before and after, and whether
    /// the search for a larger one is over.</summary>
    OldMtu, NewMtu: Int32;
    MtuSearchDone: Boolean;
    /// <summary>ConnectionStarted.</summary>
    Side: TQuicSide;
    /// <summary>ConnectionStarted: the peer's address.</summary>
    Remote: TQuicAddress;
    /// <summary>VersionChosen (0 while none is chosen), ConnectionStarted and the packet
    /// events.</summary>
    Version: UInt32;
    /// <summary>VersionChosen: the versions this endpoint speaks.</summary>
    Offered: TArray<UInt32>;
    /// <summary>VersionChosen of a client after Version Negotiation: the versions the server
    /// listed.</summary>
    PeerOffered: TArray<UInt32>;
    /// <summary>ParametersSet: whether they are this endpoint's.</summary>
    Local: Boolean;
    /// <summary>ConnectionClosed.</summary>
    ErrorKind: TQuicConnectionErrorKind;
    ErrorCode, FrameType: UInt64;
    /// <summary>
    /// A view, valid only during the Write call, which a sink must not change and copies what
    /// it keeps of. PacketSent and PacketReceived: the packet with header and packet protection
    /// removed, HeaderLength bytes of header at PacketOffset and then PayloadLength bytes of
    /// frames. Retry and Version Negotiation received: HeaderLength bytes of packet and no
    /// payload. ParametersSet: PayloadLength bytes of transport parameters at PacketOffset.
    /// ConnectionStarted: the original Destination Connection ID at PacketOffset, of
    /// PayloadLength bytes. ConnectionClosed: the reason phrase, likewise.
    /// </summary>
    Packet: TBytes;
    PacketOffset, HeaderLength, PayloadLength: Int32;
    /// <summary>The connection IDs in Packet: of a packet header, or for ConnectionStarted the
    /// peer's (Dcid) and this endpoint's (Scid).</summary>
    DcidOffset, DcidLength, ScidOffset, ScidLength: Int32;
    /// <summary>The token of an Initial packet.</summary>
    TokenLength: Int32;
    /// <summary>MetricsUpdated.</summary>
    Metrics: TQuicTraceMetrics;
  end;

implementation

end.
