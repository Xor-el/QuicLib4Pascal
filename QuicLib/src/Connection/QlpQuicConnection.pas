{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicConnection;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicCongestionTypes,
  SysUtils,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicConnectionHandle,
  QlpQuicVarInt,
  QlpQuicReader,
  QlpQuicTransportErrorCodes,
  QlpQuicTimeMath,
  QlpBinaryPrimitives,
  QlpIQuicCryptoProvider,
  QlpCipherSuiteFacts,
  QlpPacketKeyDerivation,
  QlpKeyPhaseState,
  QlpHeaderProtection,
  QlpPacketNumber,
  QlpQuicPacketHeader,
  QlpCoalescedDatagram,
  QlpQuicRetryPacket,
  QlpQuicVersionNegotiationPacket,
  QlpRetryIntegrity,
  QlpStatelessReset,
  QlpIQuicWallClock,
  QlpITokenCodec,
  QlpAckRanges,
  QlpQuicFrame,
  QlpQuicFrameReader,
  QlpQuicFrameWriter,
  QlpQuicTransportParameters,
  QlpQuicTlsTypes,
  QlpIQuicTls,
  QlpCryptoStreams,
  QlpIQuicTraceSink,
  QlpQuicTraceTypes,
  QlpIQuicConfig,
  QlpICongestionController,
  QlpRecoveryTypes,
  QlpRttEstimator,
  QlpSentPackets,
  QlpLossDetector,
  QlpDeliveryRate,
  QlpEcnValidator,
  QlpAckManager,
  QlpPacer,
  QlpQuicEndpointTypes,
  QlpQuicConnectionTypes,
  QlpStreamTypes,
  QlpStreamManager,
  QlpIQuicStreams,
  QlpIQuicDatagrams,
  QlpIQuicPaths,
  QlpIQuicPeerVerdict,
  QlpIQuicConnection,
  QlpIQuicDriverDirtyList,
  QlpEarlyDataContext,
  QlpPacketSpaceState,
  QlpConnectionTimers,
  QlpCloseState,
  QlpPacketizer,
  QlpConnectionIds,
  QlpQuicPath,
  QlpConnectionPaths,
  QlpPathValidator,
  QlpPathMtu,
  QlpDatagramQueue,
  QlpArrayUtilities;

type
  /// <summary>What an endpoint knows of a client it accepts. Pass by const or var.</summary>
  TQuicServerAdmission = record
    /// <summary>The Source Connection ID of the Retry the client answered; empty without
    /// one.</summary>
    RetrySourceCid: TBytes;
    /// <summary>The reset token of the connection's own ID, 16 bytes, or empty.</summary>
    StatelessResetToken: TBytes;
    /// <summary>Whether a token proved the client's address (RFC 9000 8.1).</summary>
    AddressValidated: Boolean;
    /// <summary>Seals the NEW_TOKEN tokens sent; nil sends none.</summary>
    TokenCodec: ITokenCodec;
    /// <summary>The time of those tokens; needed with a codec.</summary>
    WallClock: IQuicWallClock;
    /// <summary>The local address the first datagram came to, of family None when the host
    /// names none. It is the local address of the connection's first path.</summary>
    Local: TQuicAddress;
    /// <summary>The connection ID of sequence 1, which the endpoint routes to the connection
    /// and sends in preferred_address with the configuration's addresses (RFC 9000 5.1.1), and
    /// its reset token of 16 bytes; empty for a connection that advertises no preferred
    /// address.</summary>
    PreferredCid, PreferredResetToken: TBytes;
  end;

  /// <summary>
  /// One QUIC connection (RFC 9000, RFC 9001) without I/O, for a client or a server. It owns
  /// its packet number spaces, TLS session, streams, recovery and congestion state. Hold it as
  /// IQuicConnection, or as IQuicConnectionIo to pump it. Single-threaded; reads no clock.
  /// </summary>
  TQuicConnection = class sealed(TInterfacedObject, IQuicConnection, IQuicConnectionIo,
    IQuicStreams, IQuicPeerVerdict, IQuicDatagrams, IQuicPaths, IQuicDriverAttach)
  public const
    /// <summary>The least datagram a path carries (RFC 9000 14): what every path sends until a
    /// larger size is found for it, and what an Initial packet, a path challenge and a path
    /// response are padded to.</summary>
    MinUdpPayloadSize = TCongestionLimits.MinUdpPayloadSize;
  strict private const
    // the ACK-only packets after which one elicits an acknowledgment (RFC 9000 13.2.4)
    AckOnlyRunLimit = 8;
    // the room data must have beside an ACK frame that is not owed, more than the head of a
    // STREAM frame takes
    MinDataRoom = 32;
    // CRYPTO_ERROR alerts (RFC 9001 4.8)
    AlertHandshakeFailure = 40;
    AlertBadCertificate = 42;
    AlertCertificateUnknown = 46;
    AlertMissingExtension = 109;
    AlertNoApplicationProtocol = 120;
    // what a 1-RTT packet takes besides its frames: the shortest header form with the longest
    // connection ID and a 4 byte packet number (RFC 9000 17.3), and the 16 byte tag
    OneRttOverhead = (1 + TQuicPacketHeader.MaxCidLength + 4) + 16;
    // the probe timeout from which a probe is no larger than MinUdpPayloadSize, so that one that
    // a black hole would drop is not the only thing sent
    SmallProbePto = 2;
    // the same in a 0-RTT packet, whose long header has flags, version, both connection IDs of
    // the longest length with their length bytes, a 2 byte length and a 4 byte packet number
    MaxZeroRttDatagramFrameBytes = MinUdpPayloadSize -
      (1 + 4 + 1 + TQuicPacketHeader.MaxCidLength + 1 + TQuicPacketHeader.MaxCidLength + 2 + 4) -
      16;
    // the least datagram in which a path owed a frame is sent to: a short header with the
    // longest connection ID, the 9 byte frame, the tag and the padding for the sample
    MinPathDatagram = 80;
    // the bytes a buffered early packet may take on average: the packets a bound of packets holds
    // are those of a datagram of an Ethernet link at most
    EarlyPacketBytes = 1472;
    // the NEW_TOKEN tokens a server sends, one for each of two later connections
    NewTokenCount = 2;
    // the random bytes drawn at once for the QUIC bit of the packets that follow, a bit each
    GreaseBitBytes = 32;
    // the received NEW_TOKEN tokens the endpoint has not taken yet at most
    MaxPendingTokens = 4;
    // the longest token kept: a longer one could leave an Initial no room for its ClientHello
    MaxNewTokenLength = 512;
    // close_notify and user_canceled
    AlertCloseNotify = 0;
    AlertUserCanceled = 90;
    // the alert codes the TLS registry names
    KnownAlerts: set of Byte = [0, 10, 20, 22, 40, 42..51, 70, 71, 80, 86, 90, 100, 109, 110, 112,
      113, 115, 116, 117, 120, 121];
  strict private
  type
    TCandidateKeys = record
      Version: UInt32;
      PacketKey: IQuicPacketKey;
      HeaderKey: IQuicHeaderKey;
    end;
    // a reset token the endpoint knows for the address of a path (RFC 9000 10.3.1)
    TAnnouncedToken = record
      Remote: TQuicAddress;
      Token: TBytes;
    end;
    TEarlyPacket = record
      Data: TBytes;
      ReceivedAt: TQuicInstant;
      ZeroRtt: Boolean;
      // the codepoint of the datagram it came in (RFC 9000 13.4.1)
      Ecn: TQuicEcn;
      // the addresses it came between, which name its path again when it is read
      Local, Remote: TQuicAddress;
      // the sequence of this side's connection ID it was sent to
      CidSequence: UInt64;
    end;
    // what one packet being built carries
    TPendingPacket = record
      Space: TQuicPacketSpace;
      Number: UInt64;
      AckEliciting, HasAck, HasPathResponse, ZeroRtt: Boolean;
      // a PATH_CHALLENGE of the current path, whose data is ChallengeData, which the validation
      // is told of once the size of the datagram is known
      HasChallenge: Boolean;
      ChallengeData: UInt64;
      // sent to an address that is not the current path: not in flight, no sample (RFC 9000 9.4)
      OffPath: Boolean;
      // a probe for a larger datagram size (RFC 9000 14.4)
      MtuProbe: Boolean;
      AckedUpTo: UInt64;
      // borrowed from the store of the space, which keeps them when the packet elicits an
      // acknowledgment
      Frames: TSentFrames;
    end;
  var
    FSide: TQuicSide;
    FEndpointConfig: IQuicEndpointConfig;
    FTransport: IQuicTransportConfig;
    // the transport's InitialRttMs and KeepAliveIntervalMs, in the timers' unit
    FInitialRtt, FKeepAliveInterval: TQuicDuration;
    FCrypto: IQuicCryptoProvider;
    FRandom: IQuicRandom;
    // random bits for the QUIC bit of the packets sent, and how many of them are left
    FGreaseBits: TBytes;
    FGreaseBitsLeft: Int32;
    FSink: IQuicTraceSink;
    FState: TQuicConnectionState;
    FError: TQuicConnectionError;
    FClosedLatch, FGuardTrace, FDeaf: Boolean;

    // versions and connection IDs
    FOriginalVersion, FVersion: UInt32;
    FVersionFixed: Boolean;
    FLocalCid, FOriginalDcid, FInitialKeyDcid, FRetryScid, FToken: TBytes;
    // the destination connection ID before the peer has given a connection ID of its own: the
    // first path sends to it until then (RFC 9000 7.2)
    FHandshakeDcid: TBytes;
    // the peer's Source Connection ID of the handshake
    FPeerScid: TBytes;
    FRemoteCidLocked, FReceivedRetry, FReceivedPacket, FActedOnVn: Boolean;
    FIds: TConnectionIds;
    // the sequence of this side's ID the packet being read came to
    FPacketSequence: UInt64;

    // a client's configuration, for a restart after Version Negotiation, and the server name: a
    // client's own, or the one a server was offered
    FClientConfig: IQuicClientConfig;
    FServerName: string;

    // stateless reset: the peer's token in use, ours for the transport parameters, and the end
    // of the datagram being read
    FOwnResetToken, FResetTail: TBytes;
    // the reset tokens the endpoint has been told of, one for each path remote that sends to an
    // ID, and whether the IDs of the paths changed since
    FAnnounced: TArray<TAnnouncedToken>;
    FAnnouncedCount: Int32;
    FIdsChanged: Boolean;
    FOpenedPacket: Boolean;

    // NEW_TOKEN, on a server
    FTokenCodec: ITokenCodec;
    FWallClock: IQuicWallClock;
    FNewTokens: array[0..NewTokenCount - 1] of TBytes;
    FNewTokensPending: Byte;

    // TLS
    FTls: IQuicTlsSession;
    FTlsClient: IQuicTlsClientSession;
    FTlsServer: IQuicTlsServerSession;
    FTlsVerdict: IQuicTlsPeerVerdict;
    FCryptoStreams: TCryptoStreams;
    FPeer: TQuicTransportParameters;
    FHasPeer: Boolean;
    // the credit and datagram limits of the peer's parameters are in force
    FPeerLimitsApplied: Boolean;
    FHandshakeComplete, FHandshakeConfirmed: Boolean;
    FSuite: UInt16;
    // the 1-RTT keys and their updates; the application data space holds the current ones
    FKeyPhase: TKeyPhaseState;

    // spaces and recovery
    FSpaces: array[TQuicPacketSpace] of TPacketSpaceState;
    FCandidate: TCandidateKeys;
    FOriginalInitial: TCandidateKeys;
    FLoss: TLossDetector;
    FRate: TDeliveryRateEstimator;
    // ECN (RFC 9000 13.4): the validation, whether it had failed on the path left behind, the
    // codepoint of the datagram being built and of the one being read, and the state last
    // traced
    FEcn: TEcnValidator;
    FPreviousEcnFailed: Boolean;
    FOutEcn, FDatagramEcn: TQuicEcn;
    FEcnTraced: TQuicEcnPhase;
    // the metrics last traced, and the 1-RTT key updates made
    FTracedMetrics: TQuicTraceMetrics;
    FKeyGeneration: UInt64;
    FController: ICongestionController;
    FPacer: TPacer;
    FPacketizer: TPacketizer;
    // what the packet being built is addressed and protected with; every prepare sets all of it
    FPacketParameters: TPacketParameters;
    FStreams: TStreamManager;
    FTimers: TConnectionTimers;
    FClose: TCloseState;
    FForgedPackets: UInt64;

    // the paths, each a pair of addresses with its validation (RFC 9000 8.2), amplification
    // count (RFC 9000 8.1), the response owed on it (RFC 9000 8.2.2), connection ID of the peer
    // and datagram size. No path is held in a field here: what is kept across calls is its id.
    // A path is not given up while the frames of a packet are read, so that the path of the
    // packet is there until its end: paths are given up as a datagram adds its own, in
    // ApplyMigration, on timers and on calls of the application
    FPaths: TConnectionPaths;
    // path MTU discovery: the endpoint's settings, lowered by what the host cannot send
    FPathMtu: TQuicPathMtuSettings;
    // the largest datagram the application could send when last looked at, -1 for none, and the
    // queued datagrams dropped because they no longer fit
    FDatagramLimit: Int32;
    FStats: TQuicConnectionStats;
    // whether a server follows a client to another address (RFC 9000 9.3)
    FMigration: Boolean;
    // what a server sends in preferred_address, the connection ID empty when it sends none; the
    // addresses are of family None then
    FPreferredCid, FPreferredResetToken: TBytes;
    FPreferredAddressIpv4, FPreferredAddressIpv6: TQuicAddress;
    // the preferred path on which the client's newest non-probing packet came, before the path
    // was validated (RFC 9000 9.6.2); 0, the id of the first path, for none
    FPreferredAsked: TQuicPathId;
    // the preferred address a client moves to; of family None when it moves to none
    FPreferredRemote: TQuicAddress;
    // the path the datagram being read came on, and the path a packet in it asks to move to,
    // each only while its flag is set
    FPacketPathId, FMigrateToId: TQuicPathId;
    FPacketPathKnown, FMigrateToKnown: Boolean;
    // the addresses and the size of the datagram being read, for the path that is added only
    // when a packet in it has opened (a server in the handshake, RFC 9000 9.3)
    FDatagramLocal, FDatagramRemote: TQuicAddress;
    FDatagramLength: Int32;
    // the stateless reset token of the connection ID that the path of the datagram being read
    // sends to (RFC 9000 10.3.1)
    FDatagramResetToken: TBytes;
    // what the path left behind is kept for: the controller it had (RFC 9000 9.3.2)
    FPreviousController: ICongestionController;
    FPreviousRtt: TRttState;
    // the probe timeouts in a row that go with FPreviousRtt
    FPreviousPtoCount: Int32;
    // until when the address left may be returned to without validation, counted from the
    // move that left it and not extended by the moves that follow (RFC 9000 9.3)
    FReturnUntil: TQuicInstant;
    // whether the move in progress changed the IP address, for a new token once validated
    FMovedIp: Boolean;

    // what waits to be sent
    FHandshakeDonePending, FPingPending: Boolean;
    FAppLimited: Boolean;
    // the datagrams (RFC 9221) waiting to be sent and those received; whether TrySend answered
    // QueueFull since one was last sent
    FDatagramsOut, FDatagramsIn: TDatagramQueue;
    FDatagramsBlocked: Boolean;
    FAckOnlyRun: Int32;
    FLastAckElicitingSentAt: TQuicInstant;

    // idle and keep-alive
    FIdleFrom: TQuicInstant;
    FSentSinceReceive: Boolean;

    FEarly: TArray<TEarlyPacket>;
    FEarlyCount: Int32;

    // 0-RTT (RFC 9001 4.6): its keys, which a client writes with and a server reads with
    FZeroRttKey: IQuicPacketKey;
    FZeroRttHeaderKey: IQuicHeaderKey;
    FEarlyData: TQuicEarlyDataState;
    // the server's parameters a client remembered, and the application's settings it keeps
    FRemembered: TQuicTransportParameters;
    FResumptionSettings: TBytes;
    // a client's packet numbers below this one went in rejected 0-RTT packets
    FRejectedEnd: UInt64;
    // whether a server answered the ClientHello, which settles 0-RTT
    FEarlyDecided: Boolean;
    // whether a server checked the protocol its ServerHello chose
    FProtocolChecked: Boolean;
    // whether the packet being read is a 0-RTT one
    FPacketEarly: Boolean;

    // the peer certificate park
    FParked, FEverParked: Boolean;
    FParkBudget: TQuicPeerVerdictBudget;

    FEvents: TArray<TQuicConnectionEvent>;
    FEventCount: Int32;
    FEndpointEvents: TArray<TQuicEndpointEvent>;
    FEndpointEventCount: Int32;

    FDirty: IQuicDriverDirtyList;
    FDirtyHandle: TQuicConnectionHandle;

    class function SpaceOfLevel(ALevel: TQuicEncryptionLevel): TQuicPacketSpace; static;
    class function LevelOfSpace(ASpace: TQuicPacketSpace): TQuicEncryptionLevel; static;
    class function TypeOfSpace(ASpace: TQuicPacketSpace): TQuicPacketType; static;

    procedure Initialize(const AEndpointConfig: IQuicEndpointConfig;
      const APathMtu: TQuicPathMtuSettings; const ATransport: IQuicTransportConfig;
      const ATraceSink: IQuicTraceSink;
      const ALocalCid: TBytes; const ALocal, ARemote: TQuicAddress);
    procedure Start(ANow: TQuicInstant);
    function RandomBytes(ACount: Int32): TBytes;
    function BuildLocalParameters(AChosenVersion: UInt32): TQuicTransportParameters;
    procedure DeriveInitialKeys(AVersion: UInt32; ADirection: TQuicKeyDirection;
      out APacketKey: IQuicPacketKey; out AHeaderKey: IQuicHeaderKey);
    procedure InstallInitialKeys(AVersion: UInt32);
    function IsOfferedVersion(AVersion: UInt32): Boolean;

    // each Trace method does nothing without a sink. Those that run for a packet are also
    // called only with one, so that an untraced connection sets up no event record for them
    procedure Trace(const AEvent: TQuicTraceEvent);
    class function NewEvent(AKind: TQuicTraceEventKind; ANow: TQuicInstant;
      ASpace: TQuicPacketSpace): TQuicTraceEvent; static;
    procedure TraceStarted(ANow: TQuicInstant);
    // AChosen is 0 while no version is chosen; APeer, the versions the peer listed
    procedure TraceVersion(ANow: TQuicInstant; AChosen: UInt32; const APeer: TArray<UInt32>);
    procedure TraceParameters(ANow: TQuicInstant; ALocal: Boolean; const ABody: TBytes);
    // a datagram, or the rest of one, of which no header is given
    procedure TraceDiscarded(ANow: TQuicInstant; ASize: Int32; AReason: TQuicTraceReason);
    procedure TraceDropped(ANow: TQuicInstant; ASpace: TQuicPacketSpace; ANumber: UInt64;
      const AHeader: TQuicPacketHeader; AReason: TQuicTraceReason);
    // a packet read: its header, and APayloadLength bytes of frames after AHeaderLength
    procedure TraceReceived(ANow: TQuicInstant; ASpace: TQuicPacketSpace; ANumber: UInt64;
      const AData: TBytes; const AHeader: TQuicPacketHeader; AHeaderLength,
      APayloadLength: Int32);
    // the packet the packetizer has padded and not sealed
    procedure TraceSent(ANow: TQuicInstant; const APending: TPendingPacket;
      const ABuffer: TBytes; ASize: Int32);
    procedure TraceState(ANow: TQuicInstant; AState: TQuicConnectionState);
    procedure TraceKeys(AKind: TQuicTraceEventKind; ANow: TQuicInstant; ASpace: TQuicPacketSpace;
      AType: TQuicPacketType; AReason: TQuicTraceReason; AGeneration: UInt64);
    procedure TraceMetrics(ANow: TQuicInstant; ASpace: TQuicPacketSpace);
    procedure TraceClosed(ANow: TQuicInstant);
    procedure AddEvent(AKind: TQuicConnectionEventKind);
    procedure MarkDirty;
    procedure AddEndpointEvent(const AEvent: TQuicEndpointEvent);
    procedure RequestConnectionIds;
    procedure AnnounceResetTokens;
    // the announcing itself, once the IDs or the paths changed
    procedure AnnounceChangedResetTokens;
    function ZeroLengthPeer: Boolean;
    function CurrentPathMute: Boolean;
    procedure EndWithoutViablePath(ANow: TQuicInstant);
    procedure RetireIdleProbedCid;
    function ValidationSpan(APto: TQuicDuration): TQuicDuration;
    procedure SetRemoteInitialCid(const ACid: TBytes);
    function DestinationCid(APath: TQuicPath): TBytes;
    function EnsurePathCid(APath: TQuicPath): Boolean;
    function ResetTokenOf(APath: TQuicPath): TBytes;
    // the path of the datagram being read, nil while it has none
    function PacketPath: TQuicPath;
    procedure SetPacketPath(APath: TQuicPath);
    procedure ReplaceRetiredRemoteCids(ANow: TQuicInstant);
    procedure ReleaseGivenUpCids;
    procedure OnStatelessReset(ANow: TQuicInstant);
    procedure HandleVersionNegotiation(ANow: TQuicInstant; const AData: TBytes;
      const AHeader: TQuicPacketHeader);
    procedure RestartAttempt(ANow: TQuicInstant; AVersion: UInt32);
    procedure CreateClientSession(ANow: TQuicInstant);
    procedure HandleNewConnectionId(ANow: TQuicInstant; const AData: TBytes;
      const AFrame: TQuicFrame);
    procedure HandleRetireConnectionId(ANow: TQuicInstant; const AFrame: TQuicFrame);
    procedure HandleNewToken(const AData: TBytes; const AFrame: TQuicFrame);
    procedure SealNewTokens;
    procedure WriteControlFrames(var APending: TPendingPacket);
    procedure MigratePath(ANow: TQuicInstant; APath: TQuicPath);
    // what refuses every request about paths: only a client moves, while the connection lasts
    function RefusesPaths(out AResult: TQuicPathRequestResult): Boolean;
    // a path that is not current is given up, with its connection ID
    procedure GiveUpPath(APath: TQuicPath);
    // the same, with PathValidationFailed when it was being validated
    procedure AbandonPath(APath: TQuicPath);
    procedure FailExpiredProbes(ANow: TQuicInstant);
    // gives up the path left once the path moved to is not in validation and the time in which
    // the one left is returned to has passed (FReturnUntil): until then a packet from there
    // returns to it, and what it asked is answered there (RFC 9000 8.2.2, 9.3, 9.3.3)
    procedure DropLeftPath(ANow: TQuicInstant);
    // whether the current path is at the preferred address: the client's remote one, or the
    // server's local one
    function AtPreferred: Boolean;
    function IsPreferredLocal(const ALocal: TQuicAddress): Boolean;
    // a client's handshake is confirmed: the preferred address to move to is chosen and probed
    procedure ChoosePreferred(ANow: TQuicInstant);
    // probes the preferred address from the local address the client is on, and gives up the
    // probes of it from any other (RFC 9000 9.6.3)
    procedure ProbePreferred(ANow: TQuicInstant);
    // moves to the preferred address once the path there may be moved to
    procedure MoveToPreferred(ANow: TQuicInstant);
    // starts, or starts afresh, the validation of a probed path
    procedure ValidateProbe(ANow: TQuicInstant; APath: TQuicPath);
    // the new tokens of a client that is validated at another IP address (RFC 9000 9.3)
    procedure SealMovedToken;
    // whether a packet has a frame that is not a probing one (RFC 9000 9.1)
    class function HasNonProbingFrame(const AData: TBytes; AOffset, ALength: Int32;
      AType: TQuicPacketType): Boolean; static;
    class function IsProbingFrame(AKind: TQuicFrameKind): Boolean; static;
    procedure AddPathEvent(AKind: TQuicConnectionEventKind; const APath: TQuicPathIdentity);
    procedure StartPathValidation(ANow: TQuicInstant; APto: TQuicDuration);
    procedure StartPreviousValidation(ANow: TQuicInstant; APto: TQuicDuration);
    procedure FailPathValidation(ANow: TQuicInstant);
    procedure ArmPathTimer(ANow: TQuicInstant);
    function InitialPto: TQuicDuration;
    procedure BeginPathGeneration(ANow: TQuicInstant; AResetRtt: Boolean);
    procedure RepeatFrames(AState: TPacketSpaceState; AHandle: UInt64);
    // whether a datagram of the path still takes an Initial packet with the token held
    function FitsAnInitial: Boolean;
    procedure EndForOversizeToken(ANow: TQuicInstant);
    function GetHeldSentPackets: Int32;
    function GetSentFrameRoom: Int32;
    function OffPathOwed(ANow: TQuicInstant): Boolean; inline;
    function BuildPathDatagram(ANow: TQuicInstant; const ABuffer: TBytes; AOffset: Int32;
      out ASize: Int32; out ALocal, ARemote: TQuicAddress): Boolean;
    /// <summary>The peer's max_datagram_frame_size, as remembered by a client in 0-RTT; 0 when
    /// there is none.</summary>
    function PeerDatagramFrameSize: UInt64;
    /// <summary>The largest DATAGRAM frame the peer takes and a packet holds: a 0-RTT packet
    /// holds less than a 1-RTT one.</summary>
    function DatagramFrameLimit: UInt64;
    procedure WriteDatagramFrames(AKeepFree: Int32; var APending: TPendingPacket);
    procedure ReceiveDatagram(const AData: TBytes; const AFrame: TQuicFrame);
    procedure DropOversizedDatagrams;
    // the size of the datagrams the application may send changed, or may have: the queued ones
    // that no longer fit go, and the application is told
    procedure RefreshDatagramLimit;
    // the largest UDP payload to probe for on a path to ARemote: the setting of its address
    // family, and the limit the peer advertised (RFC 9000 14)
    function PathCeiling(const ARemote: TQuicAddress): Int32;
    function MtuProbeDue(ANow: TQuicInstant): Boolean; inline;
    // a probe for the next larger datagram size; ADeferred is when the pacer would release it,
    // or High(TQuicInstant) when nothing is to be waited for
    function BuildMtuProbe(ANow: TQuicInstant; const ABuffer: TBytes; AOffset, ACapacity: Int32;
      out ASize: Int32; out ADeferred: TQuicInstant): Boolean;
    // the current path's datagram size changed from AOld: the congestion controller too when
    // ATellController, the pacer, the application and the trace are told
    procedure ApplyDatagramSize(ANow: TQuicInstant; AOld: Int32; ATellController: Boolean);
    procedure TrackMtuLosses(ANow: TQuicInstant);
    procedure TrackMtuAcked(ANow: TQuicInstant; const APacket: TSentPacket);
    procedure CheckBlackHole(ANow: TQuicInstant);
    procedure EnterBlackHole(ANow: TQuicInstant);
    procedure TraceMtu(ANow: TQuicInstant; AOld, ANew: Int32; ADone: Boolean);

    procedure CloseTransport(ANow: TQuicInstant; ACode, AFrameType: UInt64);
    procedure EnterClosing(ANow: TQuicInstant; const AError: TQuicConnectionError;
      AApplication: Boolean);
    procedure EnterDraining(ANow: TQuicInstant; const AError: TQuicConnectionError);
    procedure EnterDrained(ANow: TQuicInstant);
    procedure FinishTransition(ANow: TQuicInstant);
    procedure ArmCloseTimer(ANow: TQuicInstant);
    procedure ConvertFault(ANow: TQuicInstant);

    procedure ProcessDatagram(ANow: TQuicInstant; const ADatagram: TQuicConnectionDatagram);
    procedure ProcessPacket(ANow, AReceivedAt: TQuicInstant;
      const ADatagram: TQuicConnectionDatagram; const AHeader: TQuicPacketHeader);
    procedure OpenPacket(ANow, AReceivedAt: TQuicInstant; const AData: TBytes;
      const AHeader: TQuicPacketHeader; const APacketKey: IQuicPacketKey;
      const AHeaderKey: IQuicHeaderKey; ASpace: TQuicPacketSpace);
    /// <summary>Opens a 1-RTT packet with the keys of its phase; False when it is not to be
    /// processed.</summary>
    function OpenOneRtt(ANow: TQuicInstant; ANumber: UInt64; const AData: TBytes;
      const AHeader: TQuicPacketHeader; AHeaderLength: Int32;
      out APlainLength: Int32): Boolean;
    procedure UseKeyPhase(ANow: TQuicInstant; AReplaced: Boolean; AReason: TQuicTraceReason);
    procedure CheckKeyUsage(ANow: TQuicInstant);
    procedure ProcessFrames(ANow, AReceivedAt: TQuicInstant; const AData: TBytes;
      AOffset, ALength: Int32; ASpace: TQuicPacketSpace; AType: TQuicPacketType;
      out AAckEliciting, ANonProbing: Boolean);
    procedure ProcessClosingFrames(ANow: TQuicInstant; const AData: TBytes;
      AOffset, ALength: Int32; AType: TQuicPacketType);
    procedure HandleFrame(ANow, AReceivedAt: TQuicInstant; const AData: TBytes;
      const AFrame: TQuicFrame; ASpace: TQuicPacketSpace);
    procedure HandleAck(ANow, AReceivedAt: TQuicInstant; const AData: TBytes;
      const AFrame: TQuicFrame; ASpace: TQuicPacketSpace);
    procedure HandleCrypto(ANow: TQuicInstant; const AData: TBytes; const AFrame: TQuicFrame;
      ASpace: TQuicPacketSpace);
    procedure HandleStreamFrame(ANow: TQuicInstant; const AData: TBytes;
      const AFrame: TQuicFrame);
    procedure HandlePeerClose(ANow: TQuicInstant; const AData: TBytes;
      const AFrame: TQuicFrame);
    procedure HandleRetry(ANow: TQuicInstant; const AData: TBytes;
      const AHeader: TQuicPacketHeader);
    procedure SwitchClientVersion(ANow: TQuicInstant; AVersion: UInt32);
    procedure CountForgery(ANow: TQuicInstant);
    procedure BufferEarly(ANow, AReceivedAt: TQuicInstant; const AData: TBytes;
      const AHeader: TQuicPacketHeader);
    procedure ReplayEarly(ANow: TQuicInstant);
    /// <summary>Whether a server reads Handshake packets from an address it does not know yet,
    /// which it adds as a path once one of them has opened.</summary>
    function AdmitsUnknownHandshake: Boolean;
    /// <summary>Moves to the path a packet asked for, once the datagram, or the packets
    /// replayed, are read.</summary>
    procedure ApplyMigration(ANow: TQuicInstant);
    procedure InstallZeroRttSecret(ANow: TQuicInstant; const AOutput: TQuicTlsOutput);
    procedure DiscardZeroRttKeys(ANow: TQuicInstant);
    /// <summary>Takes the packets sent out of flight, their data to be sent again when
    /// ASendAgain.</summary>
    procedure ForgetZeroRttPackets(ASendAgain: Boolean);
    // takes the packets of a space out of flight with no acknowledgment or loss, and ends an
    // application limited phase that counted on them
    procedure ReleaseSpace(ASpace: TQuicPacketSpace);
    procedure RejectEarlyData(ANow: TQuicInstant);
    function ClientSendsZeroRtt: Boolean;
    function AcknowledgesRejected(const AData: TBytes; const AFrame: TQuicFrame): Boolean;
    procedure TakeTlsEvents(ANow: TQuicInstant);

    procedure DriveTls(ANow: TQuicInstant);
    procedure AfterTls(ANow: TQuicInstant);
    function CheckTlsFailure(ANow: TQuicInstant): Boolean;
    procedure HandleClientHello(ANow: TQuicInstant);
    procedure AcceptServerParameters(ANow: TQuicInstant; const ABody: TBytes);
    procedure RefuseTls(ANow: TQuicInstant; ACode: UInt64);
    procedure ApplyPeerLimits;
    procedure ApplyPeerParameters(ANow: TQuicInstant;
      const AParameters: TQuicTransportParameters; const ABody: TBytes);
    procedure DrainOutputs(ANow: TQuicInstant);
    procedure InstallSecret(ANow: TQuicInstant; const AOutput: TQuicTlsOutput);
    procedure OnHandshakeComplete(ANow: TQuicInstant);
    procedure ConfirmHandshake(ANow: TQuicInstant);
    procedure CheckPark(ANow: TQuicInstant);
    procedure ComputeParkDeadline(ANow: TQuicInstant);
    procedure ResolvePark(ANow: TQuicInstant; AAccept: Boolean; AAlert: Byte);
    procedure CheckParked;
    function CanResolve: Boolean;

    procedure DiscardSpace(ANow: TQuicInstant; ASpace: TQuicPacketSpace);
    procedure ApplyRemoved(ANow: TQuicInstant; ASpace: TQuicPacketSpace);
    // tells the controller of each packet in flight the loss detector declared lost
    procedure NotifyLosses(ANow: TQuicInstant);
    // a change of the ECN validation, for the trace
    procedure TraceEcn(ANow: TQuicInstant);
    procedure TraceLost(ANow: TQuicInstant; ASpace: TQuicPacketSpace; const APacket: TSentPacket);
    procedure RequeueOutstanding(ASpace: TQuicPacketSpace);
    procedure RequeueOldestStreams;
    procedure WriteStreamFrames(AKeepFree: Int32; var APending: TPendingPacket);
    procedure RunLossTimeout(ANow: TQuicInstant);
    procedure AssignProbes(ASpace: TQuicPacketSpace; ACount: Int32);
    procedure UpdateLossTimer(ANow: TQuicInstant);
    procedure UpdateAmplification(ANow: TQuicInstant);
    procedure UpdateAckTimer;
    /// <summary>Draining, drained or past the integrity limit: nothing more is read.</summary>
    function IgnoresPeer: Boolean;
    function IdleTimeoutMs: UInt64;
    function PtoDuration: TQuicDuration;
    procedure ArmIdleTimer;
    procedure ArmKeepAlive(ANow: TQuicInstant);
    procedure ProcessTimeout(ANow: TQuicInstant);

    function BuildDatagram(ANow: TQuicInstant; const ABuffer: TBytes; AOffset, ACapacity: Int32;
      out ASize: Int32): Boolean;
    function BuildClose(ANow: TQuicInstant; const ABuffer: TBytes; AOffset, ALimit: Int32;
      out ASize: Int32): Boolean;
    function NextGreaseBit: Boolean;
    procedure PreparePacketParameters(ASpace: TQuicPacketSpace; APath: TQuicPath);
    procedure WriteFrames(ANow: TQuicInstant; ASpace: TQuicPacketSpace; ASendData, ASendAck,
      AProbe, AResponse, AChallenge, AWindowOpen: Boolean; var APending: TPendingPacket);
    procedure AckFields(ANow: TQuicInstant; ASpace: TQuicPacketSpace; out ADelay: UInt64;
      out ACounts: TQuicEcnCounts; out AHasCounts: Boolean);
    // the bytes the data frames leave free for an ACK frame written after them; 0 where the
    // packet could then take little data, which comes first
    function AckRoomToKeep(ANow: TQuicInstant; ASpace: TQuicPacketSpace): Int32;
    procedure WriteAckFrame(ANow: TQuicInstant; ASpace: TQuicPacketSpace;
      var APending: TPendingPacket);
    // starts what the packet of FPacketParameters carries
    procedure BeginPending(ASpace: TQuicPacketSpace; out APending: TPendingPacket);
    // pads, traces, seals and commits the open packet; APaddingInFlight counts its padding
    // as in flight
    procedure SendPacket(ANow: TQuicInstant; const APending: TPendingPacket;
      const ABuffer: TBytes; APadDatagramTo: Int32; APaddingInFlight: Boolean);
    procedure Commit(ANow: TQuicInstant; const APending: TPendingPacket; ASize: Int32;
      APadded: Boolean);
  public
    /// <summary>
    /// A client connection, whose ClientHello waits to be sent. ALocalCid is the connection ID
    /// the endpoint routes to it. It starts in AVersion, with AToken, which may be empty, in
    /// its Initial packets. Raises EQuicArgumentException for a nil argument, a connection ID
    /// above 20 bytes or a version the endpoint does not speak. ALocal is the local address the
    /// host names for the datagrams of the connection, of family None when it names none.
    /// </summary>
    constructor CreateClient(const AEndpointConfig: IQuicEndpointConfig;
      const APathMtu: TQuicPathMtuSettings; const AConfig: IQuicClientConfig;
      const ATraceSink: IQuicTraceSink; const ALocalCid: TBytes;
      const ALocal, ARemote: TQuicAddress; const AServerName: string; AVersion: UInt32;
      const AToken: TBytes; ANow: TQuicInstant);
    /// <summary>
    /// A server connection for the client whose first Initial had AOriginalDcid, of at least 8
    /// bytes, before any Retry, and the source connection ID AClientCid, in AVersion. The
    /// datagrams are handed to it after. Raises EQuicArgumentException as CreateClient does.
    /// </summary>
    constructor CreateServer(const AEndpointConfig: IQuicEndpointConfig;
      const APathMtu: TQuicPathMtuSettings; const AConfig: IQuicServerConfig;
      const ATraceSink: IQuicTraceSink; const ALocalCid, AClientCid, AOriginalDcid: TBytes;
      AVersion: UInt32; const ARemote: TQuicAddress; ANow: TQuicInstant;
      const AAdmission: TQuicServerAdmission);
    destructor Destroy; override;

    procedure HandleDatagram(ANow: TQuicInstant; const ADatagram: TQuicConnectionDatagram);
    procedure HandleEndpointReply(var AReply: TQuicEndpointReply);
    procedure HandleTimeout(ANow: TQuicInstant);
    function NextTimeout(out ADeadline: TQuicInstant): Boolean;
    function PollTransmit(ANow: TQuicInstant; AMaxDatagrams: Int32; const ABuffer: TBytes;
      ABufferOffset, ACapacity: Int32; out ATransmit: TQuicTransmit): Boolean;
    function TryNextEvent(out AEvent: TQuicConnectionEvent): Boolean;
    function TryNextEndpointEvent(out AEvent: TQuicEndpointEvent): Boolean;
    function HasEndpointEvents: Boolean;
    procedure Close(ANow: TQuicInstant; AErrorCode: UInt64; const AReason: TBytes);
    procedure Ping;
    function InitiateKeyUpdate(ANow: TQuicInstant): Boolean;
    procedure SetResumptionData(const AData: TBytes);
    function OfferedResumptionData: TBytes;
    function State: TQuicConnectionState;
    function Error: TQuicConnectionError;
    function Info: TQuicConnectionInfo;
    function Streams: IQuicStreams;
    function Datagrams: IQuicDatagrams;
    function Paths: IQuicPaths;
    function PeerVerdict: IQuicPeerVerdict;

    // IQuicPaths
    function Probe(ANow: TQuicInstant; const ALocal: TQuicAddress;
      out APath: TQuicPathId): TQuicPathRequestResult;
    function Switch(ANow: TQuicInstant; APath: TQuicPathId): TQuicPathRequestResult;
    function Abandon(ANow: TQuicInstant; APath: TQuicPathId): TQuicPathRequestResult;
    function Current: TQuicPathId;
    function TryGetInfo(APath: TQuicPathId; out AInfo: TQuicPathInfo): Boolean;
    function Count: Int32;
    function IdAt(AIndex: Int32): TQuicPathId;

    function TryOpen(ADirection: TQuicStreamDirection; out AId: TQuicStreamId): Boolean;
    function TryAccept(ADirection: TQuicStreamDirection; out AId: TQuicStreamId): Boolean;
    function Write(AId: TQuicStreamId; const AData: TBytes; AOffset, ALength: Int32): Int32;
    function WriteAdopted(AId: TQuicStreamId; const AData: TBytes; AOffset, ALength: Int32): Int32;
    procedure Finish(AId: TQuicStreamId);
    procedure Reset(AId: TQuicStreamId; AErrorCode: UInt64);
    function Read(AId: TQuicStreamId; const ADest: TBytes; ADestOffset, AMaxLength: Int32;
      out AFinished: Boolean): Int32;
    procedure StopSending(AId: TQuicStreamId; AErrorCode: UInt64);
    procedure SetPriority(AId: TQuicStreamId; AUrgency: Int32; AIncremental: Boolean);
    function WritableBytes(AId: TQuicStreamId): Int64;
    procedure SetMaxConcurrent(ADirection: TQuicStreamDirection; ACount: UInt64);
    function MaxConcurrent(ADirection: TQuicStreamDirection): UInt64;
    function EarlyDataEnd(AId: TQuicStreamId): UInt64;

    function Awaiting: Boolean;
    function ValidatedPath: TArray<TBytes>;
    function RevocationPosture: TQuicRevocationPosture;
    function HostName: string;
    function Budget: TQuicPeerVerdictBudget;
    procedure Accept(ANow: TQuicInstant);
    procedure Reject(ANow: TQuicInstant; AAlert: Byte);

    function MaxSize: Int32;
    function TrySend(const AData: TBytes; AOffset, ALength: Int32): TQuicDatagramSendResult;
    function TryReceive(out AData: TBytes): Boolean;

    procedure AttachDriver(const AList: IQuicDriverDirtyList; AHandle: TQuicConnectionHandle);
    procedure DetachDriver;

    /// <summary>For tests only, which cannot reach the limit with packets; a host has no use
    /// for it. Counts ACount more packets as failed authentication, which only brings the
    /// integrity limit nearer.</summary>
    procedure AddForgedPackets(ACount: UInt64);
    /// <summary>For tests only, which cannot reach the limit with packets; a host has no use
    /// for it. Counts ACount more packets as sealed with the current 1-RTT keys, which only
    /// brings the confidentiality limit nearer; nothing before there are such keys.</summary>
    procedure AddSealedPackets(ACount: UInt64);

    /// <summary>The received packets that failed authentication, across every key (RFC 9001
    /// 6.6).</summary>
    property ForgedPackets: UInt64 read FForgedPackets;
    /// <summary>The sent packets still remembered, over every space.</summary>
    property HeldSentPackets: Int32 read GetHeldSentPackets;
    /// <summary>The room the records of sent frames take, over every space.</summary>
    property SentFrameRoom: Int32 read GetSentFrameRoom;
  end;

implementation

resourcestring
  SNilArgument = 'a nil argument';
  SBadConnectionId = 'a connection ID is at most 20 bytes';
  SNoDestinationCid = 'a path that sends has no connection ID of the peer';
  SShortOriginalDcid = 'the first Destination Connection ID is at least 8 bytes';
  SUnsupportedVersion = 'the endpoint does not speak version $%.8x';
  SBadSpan = 'the datagram span is out of range';
  SSmallBuffer = 'the buffer must take %d bytes and at least one datagram';
  SBadErrorCode = 'an error code is at most 2^62-1';
  SOversizeRetryToken = 'the Retry token leaves no room for an Initial packet';
  SServerKeepsNoResumption = 'only a client keeps resumption data';
  SNotParked = 'no peer certificate verdict is awaited';
  SNeverParked = 'the connection never parked for a peer certificate verdict';
  SAlreadyAttached = 'the connection already belongs to a driver';
  SRefusedByConnection = 'refused by the connection';
  SBadAdmission = 'a reset token is 16 bytes and a token codec needs a wall clock';
  SNoLocalAddress = 'a path is probed from a local address';
  SLocalAddressFamily = 'an IPv4 local address does not reach an IPv6 server';

{ TQuicConnection }

class function TQuicConnection.SpaceOfLevel(ALevel: TQuicEncryptionLevel): TQuicPacketSpace;
begin
  case ALevel of
    TQuicEncryptionLevel.Initial:
      Result := TQuicPacketSpace.Initial;
    TQuicEncryptionLevel.Handshake:
      Result := TQuicPacketSpace.Handshake;
  else
    Result := TQuicPacketSpace.ApplicationData;
  end;
end;

class function TQuicConnection.LevelOfSpace(ASpace: TQuicPacketSpace): TQuicEncryptionLevel;
begin
  case ASpace of
    TQuicPacketSpace.Initial:
      Result := TQuicEncryptionLevel.Initial;
    TQuicPacketSpace.Handshake:
      Result := TQuicEncryptionLevel.Handshake;
  else
    Result := TQuicEncryptionLevel.Application;
  end;
end;

class function TQuicConnection.TypeOfSpace(ASpace: TQuicPacketSpace): TQuicPacketType;
begin
  case ASpace of
    TQuicPacketSpace.Initial:
      Result := TQuicPacketType.Initial;
    TQuicPacketSpace.Handshake:
      Result := TQuicPacketType.Handshake;
  else
    Result := TQuicPacketType.OneRtt;
  end;
end;

procedure TQuicConnection.Initialize(const AEndpointConfig: IQuicEndpointConfig;
  const APathMtu: TQuicPathMtuSettings; const ATransport: IQuicTransportConfig;
  const ATraceSink: IQuicTraceSink; const ALocalCid: TBytes;
  const ALocal, ARemote: TQuicAddress);
var
  LMaxAckDelay: TQuicDuration;
  LSpace: TQuicPacketSpace;
  LFactory: ICongestionControllerFactory;
  LSalt: TBytes;
begin
  if AEndpointConfig = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  if System.Length(ALocalCid) > TQuicPacketHeader.MaxCidLength then
    raise EQuicArgumentException.CreateRes(@SBadConnectionId);
  FEndpointConfig := AEndpointConfig;
  FTransport := ATransport;
  FInitialRtt := ATransport.InitialRttMs * 1000;
  FKeepAliveInterval := ATransport.KeepAliveIntervalMs * 1000;
  FSink := ATraceSink;
  FCrypto := AEndpointConfig.Crypto;
  FRandom := FCrypto.CreateRandom;
  SetLength(FGreaseBits, GreaseBitBytes);
  FLocalCid := System.Copy(ALocalCid);
  FPathMtu := APathMtu;
  FDatagramLimit := -1;
  FPaths := TConnectionPaths.Create(ALocal, ARemote, False, APathMtu.Enabled);
  FState := TQuicConnectionState.Handshaking;
  FSuite := TCipherSuiteCodes.Aes128GcmSha256;
  LMaxAckDelay := ATransport.MaxAckDelayMs * 1000;
  for LSpace := Low(TQuicPacketSpace) to High(TQuicPacketSpace) do
    FSpaces[LSpace] := TPacketSpaceState.Create(LSpace, LMaxAckDelay);
  FLoss := TLossDetector.Create(FSide, FInitialRtt, FRandom);
  FRate := TDeliveryRateEstimator.Create;
  FEcn := TEcnValidator.Create;
  LFactory := ATransport.Congestion;
  FController := LFactory.CreateController(FPaths.Current.Mtu.Current);
  FPacer := TPacer.Create(FPaths.Current.Mtu.Current, ATransport.Pacing);
  FPacketizer := TPacketizer.Create;
  SetLength(LSalt, 8);
  FRandom.Fill(LSalt, 0, 8);
  FStreams := TStreamManager.Create(FSide, ATransport,
    TBinaryPrimitives.ReadUInt64BigEndian(LSalt, 0));
  FClose := TCloseState.Create;
  FCryptoStreams := TCryptoStreams.Create(ATransport.CryptoBufferLimit);
  FDatagramsOut := TDatagramQueue.Create(ATransport.DatagramSendBufferSize);
  FDatagramsIn := TDatagramQueue.Create(ATransport.DatagramReceiveBufferSize);
  FIds := TConnectionIds.Create(FLocalCid, ATransport.ActiveConnectionIdLimit);
  SetLength(FResetTail, TQuicPacketHeader.StatelessResetTokenLength);
end;

constructor TQuicConnection.CreateClient(const AEndpointConfig: IQuicEndpointConfig;
  const APathMtu: TQuicPathMtuSettings; const AConfig: IQuicClientConfig;
  const ATraceSink: IQuicTraceSink; const ALocalCid: TBytes;
  const ALocal, ARemote: TQuicAddress; const AServerName: string; AVersion: UInt32;
  const AToken: TBytes; ANow: TQuicInstant);
begin
  inherited Create;
  if AConfig = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  FSide := TQuicSide.Client;
  Initialize(AEndpointConfig, APathMtu, AConfig.Transport, ATraceSink, ALocalCid, ALocal,
    ARemote);
  FOriginalVersion := AVersion;
  if not IsOfferedVersion(FOriginalVersion) then
    raise EQuicArgumentException.CreateResFmt(@SUnsupportedVersion, [FOriginalVersion]);
  FVersion := FOriginalVersion;
  FClientConfig := AConfig;
  FServerName := AServerName;
  FToken := System.Copy(AToken);
  FPaths.Current.MarkValidated;
  FOriginalDcid := RandomBytes(AConfig.InitialDcidLength);
  FHandshakeDcid := System.Copy(FOriginalDcid);
  FInitialKeyDcid := System.Copy(FOriginalDcid);
  TraceStarted(ANow);
  InstallInitialKeys(FVersion);
  CreateClientSession(ANow);
  Start(ANow);
end;

procedure TQuicConnection.CreateClientSession(ANow: TQuicInstant);
var
  LFactory: IQuicTlsClientFactory;
  LParameters: TBytes;
begin
  LFactory := FClientConfig.Tls;
  LParameters := BuildLocalParameters(FOriginalVersion).Encode(TQuicSide.Client);
  TraceParameters(ANow, True, LParameters);
  FTlsClient := LFactory.CreateSession(FOriginalVersion, FServerName, LParameters);
  FTls := FTlsClient;
end;

constructor TQuicConnection.CreateServer(const AEndpointConfig: IQuicEndpointConfig;
  const APathMtu: TQuicPathMtuSettings; const AConfig: IQuicServerConfig;
  const ATraceSink: IQuicTraceSink; const ALocalCid, AClientCid, AOriginalDcid: TBytes;
  AVersion: UInt32; const ARemote: TQuicAddress; ANow: TQuicInstant;
  const AAdmission: TQuicServerAdmission);
var
  LFactory: IQuicTlsServerFactory;
  LContext: TBytes;
begin
  inherited Create;
  if AConfig = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  FMigration := AConfig.Migration;
  if (System.Length(AClientCid) > TQuicPacketHeader.MaxCidLength) or
    (System.Length(AOriginalDcid) > TQuicPacketHeader.MaxCidLength) or
    (System.Length(AAdmission.RetrySourceCid) > TQuicPacketHeader.MaxCidLength) then
    raise EQuicArgumentException.CreateRes(@SBadConnectionId);
  if System.Length(AOriginalDcid) < 8 then
    raise EQuicArgumentException.CreateRes(@SShortOriginalDcid);
  if ((System.Length(AAdmission.StatelessResetToken) <> 0) and
    (System.Length(AAdmission.StatelessResetToken) <>
    TQuicPacketHeader.StatelessResetTokenLength)) or
    ((System.Length(AAdmission.PreferredCid) <> 0) and
    ((System.Length(AAdmission.PreferredCid) > TQuicPacketHeader.MaxCidLength) or
    (System.Length(AAdmission.PreferredResetToken) <>
    TQuicPacketHeader.StatelessResetTokenLength))) or
    ((System.Length(AAdmission.PreferredCid) <> 0) and
    (AConfig.PreferredAddressIpv4.Family = TQuicAddressFamily.None) and
    (AConfig.PreferredAddressIpv6.Family = TQuicAddressFamily.None)) or
    ((AAdmission.TokenCodec <> nil) and (AAdmission.WallClock = nil)) then
    raise EQuicArgumentException.CreateRes(@SBadAdmission);
  FSide := TQuicSide.Server;
  Initialize(AEndpointConfig, APathMtu, AConfig.Transport, ATraceSink, ALocalCid,
    AAdmission.Local, ARemote);
  if not IsOfferedVersion(AVersion) then
    raise EQuicArgumentException.CreateResFmt(@SUnsupportedVersion, [AVersion]);
  FOriginalVersion := AVersion;
  FVersion := AVersion;
  FOriginalDcid := System.Copy(AOriginalDcid);
  FHandshakeDcid := System.Copy(AClientCid);
  FPeerScid := System.Copy(AClientCid);
  FRemoteCidLocked := True;
  SetRemoteInitialCid(AClientCid);
  FRetryScid := System.Copy(AAdmission.RetrySourceCid);
  // after a Retry the client's Initial keys come from the Retry's connection ID (RFC 9000
  // 17.2.5.2)
  if System.Length(FRetryScid) > 0 then
    FInitialKeyDcid := System.Copy(FRetryScid)
  else
    FInitialKeyDcid := System.Copy(AOriginalDcid);
  FOwnResetToken := System.Copy(AAdmission.StatelessResetToken);
  if System.Length(AAdmission.PreferredCid) > 0 then
  begin
    FPreferredCid := System.Copy(AAdmission.PreferredCid);
    FPreferredResetToken := System.Copy(AAdmission.PreferredResetToken);
    FPreferredAddressIpv4 := AConfig.PreferredAddressIpv4;
    FPreferredAddressIpv6 := AConfig.PreferredAddressIpv6;
    FIds.AddLocalPreferred(FPreferredCid);
  end;
  if AAdmission.AddressValidated then
    FPaths.Current.MarkValidated;
  FTokenCodec := AAdmission.TokenCodec;
  FWallClock := AAdmission.WallClock;
  TraceStarted(ANow);
  InstallInitialKeys(FVersion);
  LFactory := AConfig.Tls;
  // 0-RTT is bound to what the server would have it rely on (RFC 9001 4.6.3); an empty context
  // turns it off
  LContext := nil;
  if AConfig.EarlyData then
    LContext := TEarlyDataContext.Build(FCrypto, BuildLocalParameters(AVersion),
      AConfig.ApplicationEarlyDataContext);
  FTlsServer := LFactory.CreateSession(LContext);
  FTls := FTlsServer;
  Start(ANow);
end;

destructor TQuicConnection.Destroy;
var
  LSpace: TQuicPacketSpace;
begin
  for LSpace := Low(TQuicPacketSpace) to High(TQuicPacketSpace) do
    FSpaces[LSpace].Free;
  FKeyPhase.Free;
  FCryptoStreams.Free;
  FPaths.Free;
  FDatagramsOut.Free;
  FDatagramsIn.Free;
  FIds.Free;
  FClose.Free;
  FStreams.Free;
  FPacketizer.Free;
  FPacer.Free;
  FLoss.Free;
  FRate.Free;
  FEcn.Free;
  inherited Destroy;
end;

procedure TQuicConnection.Start(ANow: TQuicInstant);
begin
  Supports(FTls, IQuicTlsPeerVerdict, FTlsVerdict);
  FIdleFrom := ANow;
  ArmIdleTimer;
  FTls.Start;
  AfterTls(ANow);
  UpdateAmplification(ANow);
  UpdateLossTimer(ANow);
end;

function TQuicConnection.RandomBytes(ACount: Int32): TBytes;
begin
  Result := nil;
  SetLength(Result, ACount);
  FRandom.Fill(Result, 0, ACount);
end;

function TQuicConnection.BuildLocalParameters(
  AChosenVersion: UInt32): TQuicTransportParameters;
begin
  Result := TQuicTransportParameters.CreateDefault;
  Result.HasInitialSourceConnectionId := True;
  Result.InitialSourceConnectionId := FLocalCid;
  if FSide = TQuicSide.Server then
  begin
    Result.HasOriginalDestinationConnectionId := True;
    Result.OriginalDestinationConnectionId := FOriginalDcid;
    Result.HasRetrySourceConnectionId := System.Length(FRetryScid) > 0;
    Result.RetrySourceConnectionId := FRetryScid;
    Result.HasStatelessResetToken := System.Length(FOwnResetToken) > 0;
    Result.StatelessResetToken := FOwnResetToken;
    Result.HasPreferredAddress := System.Length(FPreferredCid) > 0;
    Result.PreferredAddress.Ipv4 := FPreferredAddressIpv4;
    Result.PreferredAddress.Ipv6 := FPreferredAddressIpv6;
    Result.PreferredAddress.ConnectionId := FPreferredCid;
    Result.PreferredAddress.StatelessResetToken := FPreferredResetToken;
  end;
  Result.HasInitialMaxData := True;
  Result.InitialMaxData := FTransport.ConnectionWindow;
  Result.HasInitialMaxStreamDataBidiLocal := True;
  Result.InitialMaxStreamDataBidiLocal := FTransport.StreamWindow;
  Result.HasInitialMaxStreamDataBidiRemote := True;
  Result.InitialMaxStreamDataBidiRemote := FTransport.StreamWindow;
  Result.HasInitialMaxStreamDataUni := True;
  Result.InitialMaxStreamDataUni := FTransport.StreamWindow;
  Result.HasInitialMaxStreamsBidi := True;
  Result.InitialMaxStreamsBidi := FTransport.MaxStreamsBidi;
  Result.HasInitialMaxStreamsUni := True;
  Result.InitialMaxStreamsUni := FTransport.MaxStreamsUni;
  Result.HasMaxIdleTimeout := FTransport.MaxIdleTimeoutMs > 0;
  Result.MaxIdleTimeout := FTransport.MaxIdleTimeoutMs;
  Result.HasMaxUdpPayloadSize := True;
  Result.MaxUdpPayloadSize := UInt64(FEndpointConfig.MaxReceiveUdpPayloadSize);
  Result.HasAckDelayExponent := True;
  Result.AckDelayExponent := FTransport.AckDelayExponent;
  Result.HasMaxAckDelay := True;
  Result.MaxAckDelay := FTransport.MaxAckDelayMs;
  Result.HasActiveConnectionIdLimit := True;
  Result.ActiveConnectionIdLimit := FTransport.ActiveConnectionIdLimit;
  // no more than the connection counts against, whatever a configuration of the host's own holds
  if Result.ActiveConnectionIdLimit > TQuicTransportParameters.MaxActiveConnectionIdLimit then
    Result.ActiveConnectionIdLimit := TQuicTransportParameters.MaxActiveConnectionIdLimit;
  Result.HasMaxDatagramFrameSize := FTransport.MaxDatagramFrameSize > 0;
  Result.MaxDatagramFrameSize := FTransport.MaxDatagramFrameSize;
  // only a server answers for the peer's moves, and a client has no use for the parameter (RFC
  // 9000 18.2)
  Result.HasDisableActiveMigration := (FSide = TQuicSide.Server) and not FMigration;
  Result.HasGreaseQuicBit := FEndpointConfig.GreaseQuicBit;
  Result.HasVersionInformation := True;
  Result.VersionInformation.ChosenVersion := AChosenVersion;
  Result.VersionInformation.AvailableVersions := FEndpointConfig.SupportedVersions;
end;

procedure TQuicConnection.DeriveInitialKeys(AVersion: UInt32; ADirection: TQuicKeyDirection;
  out APacketKey: IQuicPacketKey; out AHeaderKey: IQuicHeaderKey);
begin
  if not TPacketKeyDerivation.InitialKeys(FCrypto, AVersion, FInitialKeyDcid, FSide, ADirection,
    APacketKey, AHeaderKey) then
    raise EQuicArgumentException.CreateResFmt(@SUnsupportedVersion, [AVersion]);
end;

procedure TQuicConnection.InstallInitialKeys(AVersion: UInt32);
var
  LPacketKey: IQuicPacketKey;
  LHeaderKey: IQuicHeaderKey;
begin
  DeriveInitialKeys(AVersion, TQuicKeyDirection.Read, LPacketKey, LHeaderKey);
  FSpaces[TQuicPacketSpace.Initial].SetReadKeys(LPacketKey, LHeaderKey);
  DeriveInitialKeys(AVersion, TQuicKeyDirection.Write, LPacketKey, LHeaderKey);
  FSpaces[TQuicPacketSpace.Initial].SetWriteKeys(LPacketKey, LHeaderKey);
end;

function TQuicConnection.IsOfferedVersion(AVersion: UInt32): Boolean;
var
  LVersions: TArray<UInt32>;
begin
  LVersions := FEndpointConfig.SupportedVersions;
  Result := TArrayUtilities.Contains<UInt32>(LVersions, AVersion);
end;

procedure TQuicConnection.Trace(const AEvent: TQuicTraceEvent);
begin
  if FSink = nil then
    Exit;
  if not FGuardTrace then
    FSink.Write(AEvent)
  else
    try
      FSink.Write(AEvent);
    except
      // a sink fault while converting a fault is dropped
    end;
end;

class function TQuicConnection.NewEvent(AKind: TQuicTraceEventKind; ANow: TQuicInstant;
  ASpace: TQuicPacketSpace): TQuicTraceEvent;
begin
  Result := Default(TQuicTraceEvent);
  Result.Kind := AKind;
  Result.Time := ANow;
  Result.Space := ASpace;
end;

procedure TQuicConnection.TraceStarted(ANow: TQuicInstant);
var
  LEvent: TQuicTraceEvent;
begin
  if FSink = nil then
    Exit;
  LEvent := NewEvent(TQuicTraceEventKind.ConnectionStarted, ANow, TQuicPacketSpace.Initial);
  LEvent.Side := FSide;
  LEvent.Version := FVersion;
  LEvent.Remote := FPaths.Current.Remote;
  LEvent.Packet := TArrayUtilities.Concat(TArrayUtilities.Concat(FOriginalDcid, FHandshakeDcid),
    FLocalCid);
  LEvent.PayloadLength := System.Length(FOriginalDcid);
  LEvent.DcidOffset := LEvent.PayloadLength;
  LEvent.DcidLength := System.Length(FHandshakeDcid);
  LEvent.ScidOffset := LEvent.DcidOffset + LEvent.DcidLength;
  LEvent.ScidLength := System.Length(FLocalCid);
  Trace(LEvent);
  TraceState(ANow, TQuicConnectionState.Handshaking);
  TraceVersion(ANow, 0, nil);
end;

procedure TQuicConnection.TraceVersion(ANow: TQuicInstant; AChosen: UInt32;
  const APeer: TArray<UInt32>);
var
  LEvent: TQuicTraceEvent;
begin
  if FSink = nil then
    Exit;
  LEvent := NewEvent(TQuicTraceEventKind.VersionChosen, ANow, TQuicPacketSpace.Initial);
  LEvent.Version := AChosen;
  LEvent.Offered := FEndpointConfig.SupportedVersions;
  LEvent.PeerOffered := APeer;
  Trace(LEvent);
end;

procedure TQuicConnection.TraceParameters(ANow: TQuicInstant; ALocal: Boolean;
  const ABody: TBytes);
var
  LEvent: TQuicTraceEvent;
begin
  if FSink = nil then
    Exit;
  LEvent := NewEvent(TQuicTraceEventKind.ParametersSet, ANow, TQuicPacketSpace.ApplicationData);
  LEvent.Local := ALocal;
  LEvent.Packet := ABody;
  LEvent.PayloadLength := System.Length(ABody);
  Trace(LEvent);
end;

procedure TQuicConnection.TraceDiscarded(ANow: TQuicInstant; ASize: Int32;
  AReason: TQuicTraceReason);
var
  LEvent: TQuicTraceEvent;
begin
  if FSink = nil then
    Exit;
  LEvent := NewEvent(TQuicTraceEventKind.PacketDropped, ANow, TQuicPacketSpace.ApplicationData);
  LEvent.Size := ASize;
  LEvent.Reason := AReason;
  Trace(LEvent);
end;

procedure TQuicConnection.TraceDropped(ANow: TQuicInstant; ASpace: TQuicPacketSpace;
  ANumber: UInt64; const AHeader: TQuicPacketHeader; AReason: TQuicTraceReason);
var
  LEvent: TQuicTraceEvent;
begin
  if FSink = nil then
    Exit;
  LEvent := NewEvent(TQuicTraceEventKind.PacketDropped, ANow, ASpace);
  LEvent.PacketType := AHeader.PacketType;
  LEvent.HasPacketType := True;
  LEvent.PacketNumber := ANumber;
  LEvent.Size := AHeader.PacketLength;
  LEvent.Reason := AReason;
  Trace(LEvent);
end;

procedure TQuicConnection.TraceReceived(ANow: TQuicInstant; ASpace: TQuicPacketSpace;
  ANumber: UInt64; const AData: TBytes; const AHeader: TQuicPacketHeader; AHeaderLength,
  APayloadLength: Int32);
var
  LEvent: TQuicTraceEvent;
begin
  if FSink = nil then
    Exit;
  LEvent := NewEvent(TQuicTraceEventKind.PacketReceived, ANow, ASpace);
  LEvent.PacketType := AHeader.PacketType;
  LEvent.HasPacketType := True;
  LEvent.PacketNumber := ANumber;
  LEvent.Size := AHeader.PacketLength;
  if AHeader.Form = TQuicHeaderForm.Long then
    LEvent.Version := AHeader.Version
  else
    LEvent.Version := FVersion;
  LEvent.Packet := AData;
  LEvent.PacketOffset := AHeader.PacketOffset;
  LEvent.HeaderLength := AHeaderLength;
  LEvent.PayloadLength := APayloadLength;
  LEvent.DcidOffset := AHeader.DcidOffset;
  LEvent.DcidLength := AHeader.DcidLength;
  LEvent.ScidOffset := AHeader.ScidOffset;
  LEvent.ScidLength := AHeader.ScidLength;
  LEvent.TokenLength := AHeader.TokenLength;
  Trace(LEvent);
end;

procedure TQuicConnection.TraceSent(ANow: TQuicInstant; const APending: TPendingPacket;
  const ABuffer: TBytes; ASize: Int32);
var
  LEvent: TQuicTraceEvent;
begin
  if FSink = nil then
    Exit;
  LEvent := NewEvent(TQuicTraceEventKind.PacketSent, ANow, APending.Space);
  LEvent.PacketType := FPacketizer.PacketType;
  LEvent.HasPacketType := True;
  LEvent.PacketNumber := APending.Number;
  LEvent.Size := ASize;
  LEvent.MtuProbe := APending.MtuProbe;
  LEvent.Packet := ABuffer;
  LEvent.PacketOffset := FPacketizer.PacketOffset;
  LEvent.HeaderLength := FPacketizer.HeaderLength;
  LEvent.PayloadLength := FPacketizer.PayloadLength;
  LEvent.DcidLength := FPacketizer.DcidLength;
  if FPacketizer.PacketType = TQuicPacketType.OneRtt then
  begin
    LEvent.Version := FVersion;
    // after the first byte
    LEvent.DcidOffset := LEvent.PacketOffset + 1;
  end
  else
  begin
    LEvent.Version := FPacketizer.Version;
    // after the first byte, the version and the length of the connection ID
    LEvent.DcidOffset := LEvent.PacketOffset + 6;
    LEvent.ScidOffset := LEvent.DcidOffset + LEvent.DcidLength + 1;
    LEvent.ScidLength := FPacketizer.ScidLength;
    if FPacketizer.PacketType = TQuicPacketType.Initial then
      LEvent.TokenLength := FPacketizer.TokenLength;
  end;
  Trace(LEvent);
end;

procedure TQuicConnection.TraceState(ANow: TQuicInstant; AState: TQuicConnectionState);
var
  LEvent: TQuicTraceEvent;
begin
  if FSink = nil then
    Exit;
  LEvent := NewEvent(TQuicTraceEventKind.StateChanged, ANow, TQuicPacketSpace.ApplicationData);
  LEvent.State := AState;
  Trace(LEvent);
end;

procedure TQuicConnection.TraceKeys(AKind: TQuicTraceEventKind; ANow: TQuicInstant;
  ASpace: TQuicPacketSpace; AType: TQuicPacketType; AReason: TQuicTraceReason;
  AGeneration: UInt64);
var
  LEvent: TQuicTraceEvent;
begin
  if FSink = nil then
    Exit;
  LEvent := NewEvent(AKind, ANow, ASpace);
  LEvent.PacketType := AType;
  LEvent.HasPacketType := True;
  LEvent.Reason := AReason;
  LEvent.KeyGeneration := AGeneration;
  Trace(LEvent);
end;

procedure TQuicConnection.TraceMetrics(ANow: TQuicInstant; ASpace: TQuicPacketSpace);
var
  LEvent: TQuicTraceEvent;
  LMetrics: TQuicTraceMetrics;
begin
  if FSink = nil then
    Exit;
  LMetrics := Default(TQuicTraceMetrics);
  LMetrics.CongestionWindow := FController.CongestionWindow;
  LMetrics.BytesInFlight := FLoss.BytesInFlight;
  LMetrics.SlowStartThreshold := FController.SlowStartThreshold;
  LMetrics.HasRttSample := FLoss.Rtt.HasSample;
  LMetrics.SmoothedRtt := FLoss.Rtt.Smoothed;
  LMetrics.MinRtt := FLoss.Rtt.Min;
  LMetrics.LatestRtt := FLoss.Rtt.Latest;
  LMetrics.RttVariance := FLoss.Rtt.Variance;
  LMetrics.PtoCount := FLoss.PtoCount;
  if (LMetrics.CongestionWindow = FTracedMetrics.CongestionWindow) and
    (LMetrics.BytesInFlight = FTracedMetrics.BytesInFlight) and
    (LMetrics.SlowStartThreshold = FTracedMetrics.SlowStartThreshold) and
    (LMetrics.HasRttSample = FTracedMetrics.HasRttSample) and
    (LMetrics.SmoothedRtt = FTracedMetrics.SmoothedRtt) and
    (LMetrics.MinRtt = FTracedMetrics.MinRtt) and
    (LMetrics.LatestRtt = FTracedMetrics.LatestRtt) and
    (LMetrics.RttVariance = FTracedMetrics.RttVariance) and
    (LMetrics.PtoCount = FTracedMetrics.PtoCount) then
    Exit;
  FTracedMetrics := LMetrics;
  LEvent := NewEvent(TQuicTraceEventKind.MetricsUpdated, ANow, ASpace);
  LEvent.Metrics := LMetrics;
  Trace(LEvent);
end;

procedure TQuicConnection.TraceClosed(ANow: TQuicInstant);
var
  LEvent: TQuicTraceEvent;
begin
  if FSink = nil then
    Exit;
  LEvent := NewEvent(TQuicTraceEventKind.ConnectionClosed, ANow, TQuicPacketSpace.ApplicationData);
  LEvent.ErrorKind := FError.Kind;
  LEvent.ErrorCode := FError.Code;
  LEvent.FrameType := FError.FrameType;
  LEvent.Packet := FError.Reason;
  LEvent.PayloadLength := System.Length(FError.Reason);
  Trace(LEvent);
end;

procedure TQuicConnection.AddEvent(AKind: TQuicConnectionEventKind);
begin
  if FEventCount = System.Length(FEvents) then
    SetLength(FEvents, 2 * FEventCount + 4);
  FEvents[FEventCount].Kind := AKind;
  FEvents[FEventCount].StreamId := 0;
  FEvents[FEventCount].Direction := TQuicStreamDirection.Bidirectional;
  FEvents[FEventCount].ErrorCode := 0;
  FEvents[FEventCount].Error := Default(TQuicConnectionError);
  FEvents[FEventCount].PathId := 0;
  FEvents[FEventCount].Local := Default(TQuicAddress);
  FEvents[FEventCount].Remote := Default(TQuicAddress);
  if AKind = TQuicConnectionEventKind.ConnectionLost then
  begin
    FEvents[FEventCount].Error := FError;
    // the host may write into what it is handed
    FEvents[FEventCount].Error.Reason := System.Copy(FError.Reason);
    FEvents[FEventCount].ErrorCode := FError.Code;
  end;
  Inc(FEventCount);
end;

procedure TQuicConnection.AddPathEvent(AKind: TQuicConnectionEventKind;
  const APath: TQuicPathIdentity);
begin
  AddEvent(AKind);
  FEvents[FEventCount - 1].PathId := APath.Id;
  FEvents[FEventCount - 1].Local := APath.Local;
  FEvents[FEventCount - 1].Remote := APath.Remote;
end;

procedure TQuicConnection.MarkDirty;
begin
  if FDirty <> nil then
    FDirty.MarkDirty(FDirtyHandle);
end;

procedure TQuicConnection.AddEndpointEvent(const AEvent: TQuicEndpointEvent);
var
  LI, LJ, LTokens: Int32;
begin
  // what the endpoint has not taken yet stays bounded. Requests for connection IDs are not
  // merged, so that each is answered after the retirements queued before it; what they ask for
  // together is bounded. A reset token is not merged either, for each pair of an address and
  // a token is its own: a retirement cancels the announcement of the same pair if that still
  // waits, so that at most two events for each pair wait
  if AEvent.Kind = TQuicEndpointEventKind.ResetTokenRetired then
    for LI := 0 to FEndpointEventCount - 1 do
      if (FEndpointEvents[LI].Kind = TQuicEndpointEventKind.ResetTokenIssued) and
        TConnectionPaths.SameAddress(FEndpointEvents[LI].Remote, AEvent.Remote) and
        TStatelessReset.Matches(AEvent.ResetToken, 0, FEndpointEvents[LI].ResetToken) then
      begin
        Dec(FEndpointEventCount);
        for LJ := LI to FEndpointEventCount - 1 do
          FEndpointEvents[LJ] := FEndpointEvents[LJ + 1];
        FEndpointEvents[FEndpointEventCount] := Default(TQuicEndpointEvent);
        Exit;
      end;
  LTokens := 0;
  for LI := 0 to FEndpointEventCount - 1 do
    if FEndpointEvents[LI].Kind = AEvent.Kind then
      case AEvent.Kind of
        TQuicEndpointEventKind.TicketVersionLearned:
          begin
            FEndpointEvents[LI] := AEvent;
            Exit;
          end;
        TQuicEndpointEventKind.NewTokenReceived:
          Inc(LTokens);
      end;
  if LTokens >= MaxPendingTokens then
    Exit;
  if FEndpointEventCount = System.Length(FEndpointEvents) then
    SetLength(FEndpointEvents, 2 * FEndpointEventCount + 4);
  FEndpointEvents[FEndpointEventCount] := AEvent;
  Inc(FEndpointEventCount);
end;

procedure TQuicConnection.RequestConnectionIds;
var
  LEvent: TQuicEndpointEvent;
begin
  LEvent := Default(TQuicEndpointEvent);
  LEvent.Kind := TQuicEndpointEventKind.NeedConnectionIds;
  LEvent.Count := FIds.Request(FPeer.ActiveConnectionIdLimit);
  if LEvent.Count > 0 then
    AddEndpointEvent(LEvent);
end;

procedure TQuicConnection.AnnounceResetTokens;
begin
  // called for every packet: the work holds managed locals, and there is rarely any
  if FIdsChanged then
    AnnounceChangedResetTokens;
end;

procedure TQuicConnection.AnnounceChangedResetTokens;
var
  LEvent: TQuicEndpointEvent;
  LPath: TQuicPath;
  LIndex, LI: Int32;
  LWanted: Boolean;

  procedure Announce(APath: TQuicPath);
  var
    LToken: TBytes;
    LFound: Boolean;
    LJ: Int32;
  begin
    LToken := nil;
    if APath.HasRemoteCid then
      LToken := FIds.RemoteResetTokenOf(APath.RemoteCidSequence);
    if System.Length(LToken) = 0 then
      Exit;
    LFound := False;
    for LJ := 0 to FAnnouncedCount - 1 do
      if TConnectionPaths.SameAddress(FAnnounced[LJ].Remote, APath.Remote) and
        TStatelessReset.Matches(LToken, 0, FAnnounced[LJ].Token) then
        LFound := True;
    if LFound then
      Exit;
    if FAnnouncedCount = System.Length(FAnnounced) then
      SetLength(FAnnounced, FAnnouncedCount + 4);
    FAnnounced[FAnnouncedCount].Remote := APath.Remote;
    FAnnounced[FAnnouncedCount].Token := System.Copy(LToken);
    Inc(FAnnouncedCount);
    LEvent := Default(TQuicEndpointEvent);
    LEvent.Kind := TQuicEndpointEventKind.ResetTokenIssued;
    LEvent.ResetToken := System.Copy(LToken);
    LEvent.Remote := APath.Remote;
    AddEndpointEvent(LEvent);
  end;

begin
  FIdsChanged := False;
  // The endpoint recognises a reset from the address of a path by the token of an ID that path
  // sends to (RFC 9000 10.3.1), so it knows a token for each pair of an address and an ID in
  // use. What is new is announced, that of the previous path first, which orders the events, and
  // what is no longer in use is retired.
  if FPaths.Previous <> nil then
    Announce(FPaths.Previous);
  for LIndex := 0 to FPaths.Count - 1 do
    Announce(FPaths.Path(LIndex));
  LI := 0;
  while LI < FAnnouncedCount do
  begin
    LWanted := False;
    for LIndex := 0 to FPaths.HeldCount - 1 do
    begin
      LPath := FPaths.Held(LIndex);
      if LPath.HasRemoteCid and
        TConnectionPaths.SameAddress(LPath.Remote, FAnnounced[LI].Remote) and
        TStatelessReset.Matches(FAnnounced[LI].Token, 0,
        FIds.RemoteResetTokenOf(LPath.RemoteCidSequence)) then
        LWanted := True;
    end;
    if LWanted then
      Inc(LI)
    else
    begin
      LEvent := Default(TQuicEndpointEvent);
      LEvent.Kind := TQuicEndpointEventKind.ResetTokenRetired;
      LEvent.ResetToken := System.Copy(FAnnounced[LI].Token);
      LEvent.Remote := FAnnounced[LI].Remote;
      AddEndpointEvent(LEvent);
      FAnnounced[LI] := FAnnounced[FAnnouncedCount - 1];
      FAnnounced[FAnnouncedCount - 1] := Default(TAnnouncedToken);
      Dec(FAnnouncedCount);
    end;
  end;
end;

function TQuicConnection.ZeroLengthPeer: Boolean;
begin
  // the peer's one ID is empty, and is the destination of every path (RFC 9000 5.1.1)
  Result := FRemoteCidLocked and (System.Length(FPeerScid) = 0);
end;

procedure TQuicConnection.SetRemoteInitialCid(const ACid: TBytes);
begin
  // sequence 0 is the ID of the first path (RFC 9000 5.1.1)
  FIds.SetRemoteInitial(ACid);
  FPaths.Current.SetRemoteCid(0);
  FIdsChanged := True;
end;

function TQuicConnection.DestinationCid(APath: TQuicPath): TBytes;
var
  LSequence: UInt64;
begin
  // the ID of the path itself; only before the peer has given one, in the handshake, the
  // destination is the one the handshake began with
  if APath.TryGetRemoteCid(LSequence) then
    Result := FIds.RemoteCidOf(LSequence)
  else if not FRemoteCidLocked then
    Result := FHandshakeDcid
  else
    raise EQuicInvalidOperationException.CreateRes(@SNoDestinationCid);
end;

function TQuicConnection.EnsurePathCid(APath: TQuicPath): Boolean;
var
  LSequence, LCurrent: UInt64;
begin
  // a path that sends has a connection ID of its own: the next the peer has not given to a
  // path (RFC 9000 9.5). With none, a path other than the current one sends nothing until the
  // peer gives one (RFC 9000 9.3). The path a rebinding left shares the ID the peer kept with
  // the current path, which alone sends on it. A peer whose ID is empty has it on every path
  // (RFC 9000 5.1.1).
  if ZeroLengthPeer then
  begin
    APath.SetRemoteCid(0);
    FIdsChanged := True;
    Exit(True);
  end;
  Result := APath.TryGetRemoteCid(LSequence);
  if Result and (APath <> FPaths.Current) and FPaths.Current.TryGetRemoteCid(LCurrent) and
    (LCurrent = LSequence) then
    Result := False;
  if (not Result) and FIds.TryReserveRemote(LSequence) then
  begin
    APath.SetRemoteCid(LSequence);
    FIdsChanged := True;
    Result := True;
  end;
end;

procedure TQuicConnection.RetireIdleProbedCid;
var
  LPath: TQuicPath;
  LIndex: Int32;
  LSequence: UInt64;
  LDone: Boolean;
begin
  // the oldest probed path that is not validated and owes no response gives up its ID, which is
  // retired, so that the peer gives another: the ID has been sent on from the address of the
  // probe, and a path must not send to it (RFC 9000 9.5)
  LDone := False;
  for LIndex := 1 to FPaths.Count - 1 do
  begin
    LPath := FPaths.Path(LIndex);
    if (not LDone) and LPath.TryGetRemoteCid(LSequence) and (not LPath.Validated) and
      not LPath.HasResponse then
    begin
      FPaths.GiveUpRemoteCid(LPath);
      LDone := True;
    end;
  end;
  ReleaseGivenUpCids;
end;

function TQuicConnection.ResetTokenOf(APath: TQuicPath): TBytes;
var
  LSequence: UInt64;
begin
  // the token of the ID that the path of the datagram sends to (RFC 9000 10.3.1); a datagram
  // on no path yet has none
  Result := nil;
  if (APath <> nil) and APath.TryGetRemoteCid(LSequence) then
    Result := FIds.RemoteResetTokenOf(LSequence);
end;

function TQuicConnection.PacketPath: TQuicPath;
begin
  Result := nil;
  if FPacketPathKnown then
    Result := FPaths.Require(FPacketPathId);
end;

procedure TQuicConnection.SetPacketPath(APath: TQuicPath);
begin
  FPacketPathKnown := APath <> nil;
  if FPacketPathKnown then
    FPacketPathId := APath.Id;
end;

procedure TQuicConnection.ReplaceRetiredRemoteCids(ANow: TQuicInstant);
var
  LPath: TQuicPath;
  LIndex: Int32;
  LSequence: UInt64;
  LWasMute: Boolean;
begin
  LWasMute := CurrentPathMute;
  // the peer retired IDs: a path that used one stops using it, and the current path takes a
  // spare one (RFC 9000 5.1.2); the others take one when they send. It takes none from another
  // path, whose ID has gone to another address (RFC 9000 9.5): with no spare it sends nothing,
  // and waits three probe timeouts for a NEW_CONNECTION_ID to give one
  FIdsChanged := True;
  for LIndex := 0 to FPaths.HeldCount - 1 do
  begin
    LPath := FPaths.Held(LIndex);
    if LPath.TryGetRemoteCid(LSequence) and not FIds.HasRemote(LSequence) then
      LPath.ClearRemoteCid;
  end;
  EnsurePathCid(FPaths.Current);
  if not CurrentPathMute then
    FTimers.Disarm(TQuicTimer.MutePath)
  else if not LWasMute then
    // a frame that comes again does not put the end off
    FTimers.Arm(TQuicTimer.MutePath, TQuicTimeMath.Add(ANow, ValidationSpan(PtoDuration)));
  ReleaseGivenUpCids;
  MarkDirty;
end;

procedure TQuicConnection.ReleaseGivenUpCids;
var
  LSequence: UInt64;
begin
  // the ID of a path that is gone is retired once no path uses it (RFC 9000 5.1.2)
  while FPaths.TryTakeGivenUpCid(LSequence) do
  begin
    FIdsChanged := True;
    if FPaths.UsesRemoteCid(LSequence) then
      Continue;
    FIds.ReleaseRemote(LSequence);
    MarkDirty;
  end;
end;

function TQuicConnection.CurrentPathMute: Boolean;
var
  LSequence: UInt64;
begin
  // the current path has no ID it may send on, once the peer has given one
  Result := FRemoteCidLocked and (not ZeroLengthPeer) and
    not FPaths.Current.TryGetRemoteCid(LSequence);
end;

procedure TQuicConnection.OnStatelessReset(ANow: TQuicInstant);
var
  LError: TQuicConnectionError;
begin
  LError := Default(TQuicConnectionError);
  LError.Kind := TQuicConnectionErrorKind.StatelessReset;
  // no further packet is sent (RFC 9000 10.3.1)
  EnterDraining(ANow, LError);
end;

procedure TQuicConnection.CloseTransport(ANow: TQuicInstant; ACode, AFrameType: UInt64);
var
  LError: TQuicConnectionError;
begin
  LError := Default(TQuicConnectionError);
  LError.Kind := TQuicConnectionErrorKind.TransportLocal;
  LError.Code := ACode;
  LError.FrameType := AFrameType;
  EnterClosing(ANow, LError, False);
end;

procedure TQuicConnection.ArmCloseTimer(ANow: TQuicInstant);
begin
  FTimers.DisarmAll;
  // the closing and draining periods (RFC 9000 10.2)
  FTimers.Arm(TQuicTimer.Close, TQuicTimeMath.Add(ANow, 3 * PtoDuration));
end;

procedure TQuicConnection.EnterClosing(ANow: TQuicInstant; const AError: TQuicConnectionError;
  AApplication: Boolean);
begin
  if not (FState in [TQuicConnectionState.Handshaking, TQuicConnectionState.Established]) then
    Exit;
  FState := TQuicConnectionState.Closing;
  FError := AError;
  FClose.Start(AApplication, AError.Code, AError.FrameType, AError.Reason);
  ArmCloseTimer(ANow);
  // the application knows of its own close
  if AError.Kind <> TQuicConnectionErrorKind.ApplicationLocal then
    AddEvent(TQuicConnectionEventKind.ConnectionLost);
  FinishTransition(ANow);
end;

procedure TQuicConnection.EnterDraining(ANow: TQuicInstant; const AError: TQuicConnectionError);
begin
  case FState of
    TQuicConnectionState.Handshaking, TQuicConnectionState.Established:
      begin
        FState := TQuicConnectionState.Draining;
        FError := AError;
        ArmCloseTimer(ANow);
        AddEvent(TQuicConnectionEventKind.ConnectionLost);
        FinishTransition(ANow);
      end;
    TQuicConnectionState.Closing:
      begin
        // the draining period ends when the closing one would have (RFC 9000 10.2.2)
        FState := TQuicConnectionState.Draining;
        FClose.Cancel;
        MarkDirty;
        TraceState(ANow, FState);
      end;
  end;
end;

procedure TQuicConnection.EnterDrained(ANow: TQuicInstant);
var
  LFirst: Boolean;
  LDrained: TQuicEndpointEvent;
begin
  if FState = TQuicConnectionState.Drained then
    Exit;
  LFirst := not FClosedLatch;
  FState := TQuicConnectionState.Drained;
  FTimers.DisarmAll;
  FClose.Cancel;
  LDrained := Default(TQuicEndpointEvent);
  LDrained.Kind := TQuicEndpointEventKind.Drained;
  AddEndpointEvent(LDrained);
  if LFirst then
  begin
    AddEvent(TQuicConnectionEventKind.ConnectionLost);
    FinishTransition(ANow);
  end
  else
  begin
    MarkDirty;
    TraceState(ANow, FState);
  end;
end;

procedure TQuicConnection.FinishTransition(ANow: TQuicInstant);
begin
  MarkDirty;
  FClosedLatch := True;
  FStreams.Terminate;
  FDatagramsOut.Clear;
  // the transition is complete before the sink runs, so a fault here leaves it whole
  TraceClosed(ANow);
  TraceState(ANow, FState);
end;

procedure TQuicConnection.ConvertFault(ANow: TQuicInstant);
begin
  // a closed connection keeps its state and error
  if not (FState in [TQuicConnectionState.Handshaking, TQuicConnectionState.Established]) then
    Exit;
  FGuardTrace := True;
  try
    CloseTransport(ANow, TQuicTransportErrorCodes.InternalError, 0);
  finally
    FGuardTrace := False;
  end;
end;

procedure TQuicConnection.HandleDatagram(ANow: TQuicInstant;
  const ADatagram: TQuicConnectionDatagram);
begin
  if (ADatagram.Offset < 0) or (ADatagram.Length < 0) or
    (Int64(ADatagram.Offset) + ADatagram.Length > System.Length(ADatagram.Data)) then
    raise EQuicArgumentException.CreateRes(@SBadSpan);
  try
    ProcessDatagram(ANow, ADatagram);
  except
    ConvertFault(ANow);
  end;
end;

procedure TQuicConnection.HandleEndpointReply(var AReply: TQuicEndpointReply);
begin
  if not (FState in [TQuicConnectionState.Handshaking, TQuicConnectionState.Established]) then
    Exit;
  FIds.Issue(AReply.ConnectionIds);
  MarkDirty;
end;

procedure TQuicConnection.ProcessDatagram(ANow: TQuicInstant;
  const ADatagram: TQuicConnectionDatagram);
var
  LWalk: TCoalescedDatagram;
  LHeader: TQuicPacketHeader;
  LRest, LTokenOffset: Int32;
  LResettable: Boolean;
begin
  Inc(FStats.DatagramsReceived);
  Inc(FStats.BytesReceived, UInt64(ADatagram.Length));
  FDatagramEcn := ADatagram.Info.Ecn;
  if ANow > FReturnUntil then
    FPaths.CloseReturn;
  FDatagramLocal := ADatagram.Info.Local;
  FDatagramRemote := ADatagram.Info.Remote;
  FDatagramLength := ADatagram.Length;
  // a client discards packets from an unknown server address (RFC 9000 9), and from a local
  // address it never used for the connection. A server, when it may follow a peer, notes the
  // path of a peer that moves once the handshake is confirmed (RFC 9000 9), whatever the
  // datagram holds; on its preferred address it does so even when it follows no peer (RFC 9000
  // 18.2). Before confirmation it adds the address only when a
  // Handshake packet in the datagram opens (OpenPacket), which a peer that is rebound by its NAT
  // in the handshake sends. Nothing else from an unknown address is read, and nothing of it is
  // kept before a packet has opened.
  SetPacketPath(FPaths.Lookup(FDatagramLocal, FDatagramRemote, False));
  if (not FPacketPathKnown) and (FSide = TQuicSide.Server) and
    (FMigration or IsPreferredLocal(FDatagramLocal)) and
    FHandshakeConfirmed and (FState = TQuicConnectionState.Established) then
    SetPacketPath(FPaths.Lookup(FDatagramLocal, FDatagramRemote, True));
  if (not FPacketPathKnown) and not AdmitsUnknownHandshake then
  begin
    if FSink <> nil then
      TraceDiscarded(ANow, ADatagram.Length, TQuicTraceReason.UnknownPath);
    Exit;
  end;
  FMigrateToKnown := False;
  if not IgnoresPeer then
  begin
    // every byte of a datagram counts, whatever its packets turn out to be (RFC 9000 8.1); one
    // from an address not added yet counts when it is
    if FPacketPathKnown then
      PacketPath.OnDatagramReceived(ADatagram.Length);
    if FState = TQuicConnectionState.Closing then
      FClose.OnDatagramReceived;
  end;
  // the end of the datagram, kept before decryption writes over it
  FDatagramResetToken := ResetTokenOf(PacketPath);
  LResettable := (not IgnoresPeer) and (System.Length(FDatagramResetToken) > 0) and
    TQuicPacketHeader.TryGetStatelessResetToken(ADatagram.Data, ADatagram.Offset,
    ADatagram.Length, LTokenOffset);
  if LResettable then
    Move(ADatagram.Data[LTokenOffset], FResetTail[0], System.Length(FResetTail));
  FOpenedPacket := False;
  LWalk := TCoalescedDatagram.Create(ADatagram.Data, ADatagram.Offset, ADatagram.Length,
    System.Length(FLocalCid));
  LRest := ADatagram.Length;
  while LWalk.TryNext(LHeader) do
  begin
    Dec(LRest, LHeader.PacketLength);
    ProcessPacket(ANow, ADatagram.ReceivedAt, ADatagram, LHeader);
  end;
  // what cannot be parsed, or names another connection ID than the first packet (RFC 9000 12.2)
  if (LRest > 0) and (FSink <> nil) then
    TraceDiscarded(ANow, LRest, TQuicTraceReason.Unreadable);
  // a datagram of which nothing opened may be a stateless reset (RFC 9000 10.3.1)
  if LResettable and (not FOpenedPacket) and
    TStatelessReset.Matches(FResetTail, 0, FDatagramResetToken) then
    OnStatelessReset(ANow);
  if not (FState in [TQuicConnectionState.Handshaking, TQuicConnectionState.Established]) then
    Exit;
  ApplyMigration(ANow);
  ReplayEarly(ANow);
  ReleaseGivenUpCids;
  AnnounceResetTokens;
  UpdateAmplification(ANow);
  UpdateAckTimer;
end;

function TQuicConnection.AdmitsUnknownHandshake: Boolean;
begin
  // The one departure from "Initial and Handshake packets from another address are dropped
  // until the handshake is confirmed". A client's NAT may rebind it in the handshake, whatever
  // the client does, and the Finished the handshake waits for then comes from the new address;
  // dropped, the server never completes and its probes go to an address nobody answers from.
  // What a server does now, before confirmation, with a datagram from an address it has no path
  // for, when it follows its client (Migration):
  // - nothing is kept, credited or sent for the address until a Handshake packet in the
  //   datagram has opened and is not a copy of one received (OpenPacket). Only the two
  //   endpoints have Handshake keys, so a path comes from a packet of the client or from a copy
  //   of one that is read first. Such a copy makes one path that is not validated, is sent
  //   nothing until a 1-RTT move, and shares the MaxProbedPaths slots; a copy read after the
  //   original is a duplicate and makes nothing. A packet that does not open still counts
  //   toward the forgery limit (RFC 9001 6.6), as it does from the current address;
  // - Initial packets, which anyone can make, 0-RTT packets, 1-RTT packets, which cannot be
  //   read yet, and every other long header packet are dropped, as before;
  // - the path has the allowance of three times its own bytes, and no more (RFC 9000 8.1);
  // - the current path is validated by any Handshake packet that opens, from whatever address:
  //   it shows that the client read the Initial of the server, which went to the current path
  //   alone, and a copy cannot take that from the client (RFC 9000 8.1). The path of the
  //   address it came from is not validated by it;
  // - the current path does not change: only the 1-RTT rule of ApplyMigration moves it, and
  //   then the new path is validated by PATH_CHALLENGE as any other (RFC 9000 9.3). Until
  //   then the server writes to the current path, which a client that moved answers from its
  //   new address with the first 1-RTT packet it sends after its Finished.
  Result := (FSide = TQuicSide.Server) and FMigration and (not FHandshakeConfirmed) and
    (FState = TQuicConnectionState.Handshaking);
end;

procedure TQuicConnection.ApplyMigration(ANow: TQuicInstant);
var
  LPath: TQuicPath;
begin
  // the highest-numbered packet that is non-probing decides (RFC 9000 9.3): OpenPacket asks for
  // a move with one from another path, and a higher one from the current path cancels it
  if FMigrateToKnown then
  begin
    LPath := FPaths.Require(FMigrateToId);
    // a server does not leave its address for the preferred one until the path there is
    // validated (RFC 9000 9.6.2); the request waits for that
    FPreferredAsked := 0;
    if IsPreferredLocal(LPath.Local) and (not AtPreferred) and (not LPath.Validated) then
      FPreferredAsked := LPath.Id
    else
      MigratePath(ANow, LPath);
  end;
  FMigrateToKnown := False;
  SetPacketPath(FPaths.Current);
  MoveToPreferred(ANow);
end;

function TQuicConnection.IsPreferredLocal(const ALocal: TQuicAddress): Boolean;
begin
  Result := TConnectionPaths.IsPreferredLocal(ALocal, FPreferredAddressIpv4, FPreferredAddressIpv6);
end;

function TQuicConnection.AtPreferred: Boolean;
begin
  if FSide = TQuicSide.Server then
    Result := IsPreferredLocal(FPaths.Current.Local)
  else
    Result := (FPreferredRemote.Family <> TQuicAddressFamily.None) and
      TConnectionPaths.SameAddress(FPaths.Current.Remote, FPreferredRemote);
end;

procedure TQuicConnection.ChoosePreferred(ANow: TQuicInstant);
var
  LRemote: TQuicAddress;
begin
  if (not FClientConfig.PreferredAddressMigration) or (not FPeer.HasPreferredAddress) then
    Exit;
  if TConnectionPaths.TryChoosePreferred(FPaths.Current.Remote, FPeer.PreferredAddress.Ipv4,
    FPeer.PreferredAddress.Ipv6, LRemote) then
    FPreferredRemote := LRemote;
  ProbePreferred(ANow);
end;

procedure TQuicConnection.ProbePreferred(ANow: TQuicInstant);
var
  LCurrent, LPath: TQuicPath;
  LIndex: Int32;
  LSequence: UInt64;
begin
  if (FPreferredRemote.Family = TQuicAddressFamily.None) or AtPreferred then
    Exit;
  LCurrent := FPaths.Current;
  for LIndex := FPaths.Count - 1 downto 1 do
  begin
    LPath := FPaths.Path(LIndex);
    if TConnectionPaths.SameAddress(LPath.Remote, FPreferredRemote) and
      not TConnectionPaths.SameAddress(LPath.Local, LCurrent.Local) then
      AbandonPath(LPath);
  end;
  // the client's choice (RFC 9000 9.6.1 SHOULD): with no room or no unused ID it stays
  if (FPaths.Find(LCurrent.Local, FPreferredRemote) <> nil) or
    (FPaths.Count > TConnectionPaths.MaxProbedPaths) or
    not FIds.TryReserveRemote(LSequence) then
    Exit;
  LPath := FPaths.Open(LCurrent.Local, FPreferredRemote);
  LPath.SetRemoteCid(LSequence);
  FIdsChanged := True;
  ValidateProbe(ANow, LPath);
end;

procedure TQuicConnection.MoveToPreferred(ANow: TQuicInstant);
var
  LPath: TQuicPath;
  LIndex: Int32;
begin
  if not (FState in [TQuicConnectionState.Handshaking, TQuicConnectionState.Established]) then
    Exit;
  if FSide = TQuicSide.Server then
  begin
    if FPreferredAsked = 0 then
      Exit;
    LPath := FPaths.ById(FPreferredAsked);
  end
  else
  begin
    if (FPreferredRemote.Family = TQuicAddressFamily.None) or AtPreferred then
      Exit;
    LPath := FPaths.Find(FPaths.Current.Local, FPreferredRemote);
  end;
  if not FPaths.IsProbed(LPath) then
    Exit;
  if (not LPath.Validated) or LPath.Validation.Active or (not EnsurePathCid(LPath)) then
    Exit;
  FPreferredAsked := 0;
  if FSide = TQuicSide.Server then
  begin
    MigratePath(ANow, LPath);
    Exit;
  end;
  // the server moves on a packet that is not a probe (RFC 9000 9.6.2), so one goes at once
  FPingPending := True;
  MigratePath(ANow, LPath);
  // validation of the address left is given up (RFC 9000 9.6.3)
  for LIndex := FPaths.Count - 1 downto 1 do
  begin
    LPath := FPaths.Path(LIndex);
    if not TConnectionPaths.SameAddress(LPath.Remote, FPreferredRemote) then
      AbandonPath(LPath);
  end;
  ArmPathTimer(ANow);
end;

procedure TQuicConnection.ValidateProbe(ANow: TQuicInstant; APath: TQuicPath);
var
  LPto: TQuicDuration;
begin
  // a path of a probe has no estimate: its challenges are spaced as the Initial packets of a new
  // connection are (RFC 9000 8.2.1)
  LPto := PtoDuration;
  if LPto < InitialPto then
    LPto := InitialPto;
  APath.Validation.Start(ANow, TQuicTimeMath.Add(ANow, ValidationSpan(LPto)), LPto);
  ArmPathTimer(ANow);
  MarkDirty;
end;

procedure TQuicConnection.SealMovedToken;
begin
  if FMovedIp and (FTokenCodec <> nil) then
  begin
    FNewTokens[0] := FTokenCodec.SealNewToken(FRandom, FPaths.Current.Remote, FVersion,
      FWallClock.NowUnixMillis);
    FNewTokensPending := FNewTokensPending or 1;
  end;
  FMovedIp := False;
end;

class function TQuicConnection.IsProbingFrame(AKind: TQuicFrameKind): Boolean;
begin
  Result := AKind in [TQuicFrameKind.Padding, TQuicFrameKind.PathChallenge,
    TQuicFrameKind.PathResponse, TQuicFrameKind.NewConnectionId];
end;

class function TQuicConnection.HasNonProbingFrame(const AData: TBytes;
  AOffset, ALength: Int32; AType: TQuicPacketType): Boolean;
var
  LReader: TQuicFrameReader;
  LFrame: TQuicFrame;
  LError: UInt64;
begin
  LReader.Init(AData, AOffset, ALength, AType);
  while LReader.TryNext(LFrame, LError) do
    if not IsProbingFrame(LFrame.Kind) then
      Exit(True);
  Result := False;
end;

procedure TQuicConnection.ProcessPacket(ANow, AReceivedAt: TQuicInstant;
  const ADatagram: TQuicConnectionDatagram; const AHeader: TQuicPacketHeader);
var
  LSpace: TQuicPacketSpace;
  LState: TPacketSpaceState;
  LPacketKey: IQuicPacketKey;
  LHeaderKey: IQuicHeaderKey;
  LData: TBytes;
  LLong, LLocalCid, LZeroRtt: Boolean;
begin
  LData := ADatagram.Data;
  LLong := AHeader.Form = TQuicHeaderForm.Long;
  LSpace := TQuicPacketSpace.ApplicationData;
  // only a server reads 0-RTT packets (RFC 9001 5.6)
  LZeroRtt := LLong and (AHeader.PacketType = TQuicPacketType.ZeroRtt) and
    (FSide = TQuicSide.Server);
  if IgnoresPeer then
  begin
    if FSink <> nil then
      TraceDropped(ANow, LSpace, 0, AHeader, TQuicTraceReason.Closed);
    Exit;
  end;
  // only 1-RTT packets come from an address other than the current one (RFC 9000 9), and a
  // server's Handshake packets from one that moved in the handshake (AdmitsUnknownHandshake);
  // the address of a datagram that is not added yet gets no other packet
  if (PacketPath <> FPaths.Current) and ((not FPacketPathKnown) or LLong) and
    not (LLong and (AHeader.PacketType = TQuicPacketType.Handshake) and
    AdmitsUnknownHandshake) then
  begin
    if FSink <> nil then
      TraceDropped(ANow, LSpace, 0, AHeader, TQuicTraceReason.UnknownPath);
    Exit;
  end;
  if LLong then
    case AHeader.PacketType of
      TQuicPacketType.Initial:
        LSpace := TQuicPacketSpace.Initial;
      TQuicPacketType.Handshake:
        LSpace := TQuicPacketSpace.Handshake;
      TQuicPacketType.ZeroRtt:
        if not LZeroRtt then
        begin
          if FSink <> nil then
            TraceDropped(ANow, LSpace, 0, AHeader, TQuicTraceReason.Unsupported);
          Exit;
        end;
      TQuicPacketType.Retry:
        begin
          HandleRetry(ANow, LData, AHeader);
          Exit;
        end;
      TQuicPacketType.VersionNegotiation:
        begin
          HandleVersionNegotiation(ANow, LData, AHeader);
          Exit;
        end;
    else
      if FSink <> nil then
        TraceDropped(ANow, LSpace, 0, AHeader, TQuicTraceReason.Unsupported);
      Exit;
    end;

  LLocalCid := FIds.TryMatchLocal(LData, AHeader.DcidOffset, AHeader.DcidLength,
    FPacketSequence);
  // a server also takes Initial and 0-RTT packets to the connection ID the client's Initial
  // keys come from
  if not (LLocalCid or ((FSide = TQuicSide.Server) and ((LSpace = TQuicPacketSpace.Initial) or
    LZeroRtt) and TArrayUtilities.AreEqual(LData, AHeader.DcidOffset, AHeader.DcidLength,
    FInitialKeyDcid))) then
  begin
    if FSink <> nil then
      TraceDropped(ANow, LSpace, 0, AHeader, TQuicTraceReason.UnknownConnectionId);
    Exit;
  end;
  // the peer keeps its source connection ID (RFC 9000 7.2)
  if LLong and FRemoteCidLocked and
    not TArrayUtilities.AreEqual(LData, AHeader.ScidOffset, AHeader.ScidLength,
    FPeerScid) then
  begin
    if FSink <> nil then
      TraceDropped(ANow, LSpace, 0, AHeader, TQuicTraceReason.SourceConnectionId);
    Exit;
  end;
  // RFC 9000 14.1
  if (FSide = TQuicSide.Server) and (LSpace = TQuicPacketSpace.Initial) and
    (ADatagram.Length < MinUdpPayloadSize) then
  begin
    if FSink <> nil then
      TraceDropped(ANow, LSpace, 0, AHeader, TQuicTraceReason.ShortInitialDatagram);
    Exit;
  end;
  // a server sends no token; dropped before any key use (RFC 9000 17.2.2)
  if (FSide = TQuicSide.Client) and (LSpace = TQuicPacketSpace.Initial) and
    (AHeader.TokenLength > 0) then
  begin
    if FSink <> nil then
      TraceDropped(ANow, LSpace, 0, AHeader, TQuicTraceReason.UnexpectedToken);
    Exit;
  end;
  if (not AHeader.FixedBit) and not FEndpointConfig.GreaseQuicBit then
  begin
    if FSink <> nil then
      TraceDropped(ANow, LSpace, 0, AHeader, TQuicTraceReason.FixedBit);
    Exit;
  end;
  LState := FSpaces[LSpace];
  if LState = nil then
  begin
    if FSink <> nil then
      TraceDropped(ANow, LSpace, 0, AHeader, TQuicTraceReason.KeysDiscarded);
    Exit;
  end;

  if LZeroRtt then
  begin
    // 0-RTT packets stay in the first version (RFC 9369 4.1); those that arrive before the
    // ClientHello is answered wait for their keys (RFC 9001 5.7)
    if AHeader.Version <> FOriginalVersion then
    begin
      if FSink <> nil then
        TraceDropped(ANow, LSpace, 0, AHeader, TQuicTraceReason.WrongVersion);
    end
    else if FZeroRttKey <> nil then
      OpenPacket(ANow, AReceivedAt, LData, AHeader, FZeroRttKey, FZeroRttHeaderKey, LSpace)
    else if (not FEarlyDecided) and (FState = TQuicConnectionState.Handshaking) then
      BufferEarly(ANow, AReceivedAt, LData, AHeader)
    else if FSink <> nil then
      TraceDropped(ANow, LSpace, 0, AHeader, TQuicTraceReason.NoKeys);
    Exit;
  end;

  LPacketKey := LState.ReadKey;
  LHeaderKey := LState.ReadHeaderKey;
  if LLong and (AHeader.Version <> FVersion) then
  begin
    LPacketKey := nil;
    if (LSpace = TQuicPacketSpace.Initial) and (FSide = TQuicSide.Server) and
      (AHeader.Version = FOriginalVersion) and (FOriginalInitial.PacketKey <> nil) then
    begin
      // the first version's Initial keys stay until a Handshake packet (RFC 9369 4.1)
      LPacketKey := FOriginalInitial.PacketKey;
      LHeaderKey := FOriginalInitial.HeaderKey;
    end
    else if (LSpace = TQuicPacketSpace.Initial) and (FSide = TQuicSide.Client) and
      (not FVersionFixed) and IsOfferedVersion(AHeader.Version) then
    begin
      if FCandidate.Version <> AHeader.Version then
      begin
        DeriveInitialKeys(AHeader.Version, TQuicKeyDirection.Read, FCandidate.PacketKey,
          FCandidate.HeaderKey);
        FCandidate.Version := AHeader.Version;
      end;
      LPacketKey := FCandidate.PacketKey;
      LHeaderKey := FCandidate.HeaderKey;
    end;
    if LPacketKey = nil then
    begin
      if FSink <> nil then
        TraceDropped(ANow, LSpace, 0, AHeader, TQuicTraceReason.WrongVersion);
      Exit;
    end;
  end;

  // neither side reads 1-RTT packets before the handshake completes (RFC 9001 5.7)
  if (LSpace = TQuicPacketSpace.ApplicationData) and
    ((LPacketKey = nil) or not FHandshakeComplete) then
  begin
    if FState = TQuicConnectionState.Handshaking then
      BufferEarly(ANow, AReceivedAt, LData, AHeader)
    else if FSink <> nil then
      TraceDropped(ANow, LSpace, 0, AHeader, TQuicTraceReason.NoKeys);
    Exit;
  end;
  if LPacketKey = nil then
  begin
    if FSink <> nil then
      TraceDropped(ANow, LSpace, 0, AHeader, TQuicTraceReason.NoKeys);
    Exit;
  end;
  OpenPacket(ANow, AReceivedAt, LData, AHeader, LPacketKey, LHeaderKey, LSpace);
end;

procedure TQuicConnection.OpenPacket(ANow, AReceivedAt: TQuicInstant; const AData: TBytes;
  const AHeader: TQuicPacketHeader; const APacketKey: IQuicPacketKey;
  const AHeaderKey: IQuicHeaderKey; ASpace: TQuicPacketSpace);
var
  LReader: TQuicReader;
  LState: TPacketSpaceState;
  LFirst: Byte;
  LPnLength, LHeaderLength, LPlainLength: Int32;
  LTruncated: UInt32;
  LNumber: UInt64;
  LAckEliciting, LNonProbing, LHighest: Boolean;
  LPath: TQuicPath;
begin
  if not THeaderProtection.Unprotect(AHeaderKey, AData, AHeader.PacketOffset,
    AHeader.PacketLength, AHeader.PnOffset, LPnLength) then
  begin
    if FSink <> nil then
      TraceDropped(ANow, ASpace, 0, AHeader, TQuicTraceReason.TooShort);
    Exit;
  end;
  LFirst := AData[AHeader.PacketOffset];
  LReader.Init(AData, AHeader.PnOffset, LPnLength);
  TPacketNumber.TryRead(LReader, LPnLength, LTruncated);
  LState := FSpaces[ASpace];
  LNumber := TPacketNumber.Decode(LState.Ack.Largest, LState.Ack.HasLargest, LTruncated,
    LPnLength);
  LHeaderLength := AHeader.PnOffset + LPnLength - AHeader.PacketOffset;
  if AHeader.Form = TQuicHeaderForm.Short then
  begin
    if not OpenOneRtt(ANow, LNumber, AData, AHeader, LHeaderLength, LPlainLength) then
      Exit;
  end
  else if not APacketKey.TryOpen(LNumber, AData, AHeader.PacketOffset, LHeaderLength,
    AHeader.PacketLength - LHeaderLength, LPlainLength) then
  begin
    if FSink <> nil then
      TraceDropped(ANow, ASpace, LNumber, AHeader, TQuicTraceReason.Undecryptable);
    CountForgery(ANow);
    Exit;
  end;
  FOpenedPacket := True;
  Inc(FStats.PacketsReceived);
  FPacketEarly := AHeader.PacketType = TQuicPacketType.ZeroRtt;
  if FState = TQuicConnectionState.Closing then
  begin
    if FSink <> nil then
      TraceReceived(ANow, ASpace, LNumber, AData, AHeader, LHeaderLength, LPlainLength);
    ProcessClosingFrames(ANow, AData, AHeader.PacketOffset + LHeaderLength, LPlainLength,
      AHeader.PacketType);
    Exit;
  end;
  if TQuicPacketHeader.CheckReservedBits(LFirst) <> TQuicTransportErrorCodes.NoError then
  begin
    CloseTransport(ANow, TQuicTransportErrorCodes.ProtocolViolation, 0);
    if FSink <> nil then
      TraceDropped(ANow, ASpace, LNumber, AHeader, TQuicTraceReason.ReservedBits);
    Exit;
  end;
  if LState.Ack.IsDuplicate(LNumber) then
  begin
    if FSink <> nil then
      TraceDropped(ANow, ASpace, LNumber, AHeader, TQuicTraceReason.Duplicate);
    Exit;
  end;
  // a server that has moved to its preferred address drops the newer packets of the client on
  // its old one (RFC 9000 9.6.2); delayed ones are read, and probing ones still answered
  if (FSide = TQuicSide.Server) and (AHeader.Form = TQuicHeaderForm.Short) and AtPreferred and
    (not IsPreferredLocal(PacketPath.Local)) and
    ((not LState.Ack.HasLargest) or (LNumber > LState.Ack.Largest)) and
    HasNonProbingFrame(AData, AHeader.PacketOffset + LHeaderLength, LPlainLength,
    AHeader.PacketType) then
  begin
    if FSink <> nil then
      TraceDropped(ANow, ASpace, LNumber, AHeader, TQuicTraceReason.UnknownPath);
    Exit;
  end;
  // a Handshake packet has opened, and is not a copy of one received: its address is a path
  // now, and the datagram it came in counts toward that path alone (RFC 9000 8.1). The path is
  // not validated by it, and the current path is given none of its bytes.
  if not FPacketPathKnown then
  begin
    SetPacketPath(FPaths.Lookup(FDatagramLocal, FDatagramRemote, True));
    PacketPath.OnDatagramReceived(FDatagramLength);
  end;
  // the packet is the peer's: the current path takes its local address if it has none, and it
  // came on that path. A datagram that opened nothing is not trusted for it, nor is an Initial,
  // which anyone who saw the first packet of the client can make
  if (ASpace <> TQuicPacketSpace.Initial) and (PacketPath = FPaths.Current) then
    FPaths.AdoptLocal(FDatagramLocal, FDatagramRemote);
  // before the frames, so that what they cause comes after the packet
  if FSink <> nil then
    TraceReceived(ANow, ASpace, LNumber, AData, AHeader, LHeaderLength, LPlainLength);
  FReceivedPacket := True;
  // above every number received so far, from any address (RFC 9000 9.3)
  LHighest := (not LState.Ack.HasLargest) or (LNumber > LState.Ack.Largest);
  // which of this side's IDs the peer sends to is that of its newest packet: a reordered one
  // does not say it changed it
  if LHighest then
    PacketPath.SetLocalCid(FPacketSequence);
  if (FSide = TQuicSide.Client) and (AHeader.Form = TQuicHeaderForm.Long) then
  begin
    if not FRemoteCidLocked then
    begin
      FHandshakeDcid := System.Copy(AData, AHeader.ScidOffset, AHeader.ScidLength);
      FPeerScid := System.Copy(FHandshakeDcid);
      FRemoteCidLocked := True;
      SetRemoteInitialCid(FHandshakeDcid);
    end;
    // only a packet that opens fixes another version (RFC 9369 4.1)
    if AHeader.Version <> FVersion then
      SwitchClientVersion(ANow, AHeader.Version);
  end;

  ProcessFrames(ANow, AReceivedAt, AData, AHeader.PacketOffset + LHeaderLength, LPlainLength,
    ASpace, AHeader.PacketType, LAckEliciting, LNonProbing);
  if not (FState in [TQuicConnectionState.Handshaking, TQuicConnectionState.Established]) then
    Exit;
  // The highest-numbered non-probing 1-RTT packet decides where the peer is (RFC 9000 9.3): one
  // from another path asks to move there, and one from the current path, if higher, cancels
  // the request of a lower one. Only packets that are read late come from several paths in one
  // go (ReplayEarly). A server reads 1-RTT packets only once the handshake is complete, which
  // confirms it, so nothing here waits for confirmation. A client moves only when its
  // application says so (RFC 9000 9), whatever path the server's packets come on.
  if (FSide = TQuicSide.Server) and LNonProbing and LHighest and
    (AHeader.Form = TQuicHeaderForm.Short) then
    if PacketPath <> FPaths.Current then
    begin
      FMigrateToId := FPacketPathId;
      FMigrateToKnown := True;
    end
    else
    begin
      FMigrateToKnown := False;
      FPreferredAsked := 0;
    end;
  // a server challenges the client from the preferred address as soon as it hears from it there
  // (RFC 9000 9.6.2)
  if (FSide = TQuicSide.Server) and (AHeader.Form = TQuicHeaderForm.Short) then
  begin
    LPath := PacketPath;
    if FPaths.IsProbed(LPath) and IsPreferredLocal(LPath.Local) and (not AtPreferred) and
      (not LPath.Validated) and (not LPath.Validation.Active) then
      ValidateProbe(ANow, LPath);
  end;
  // the frames may have discarded the space
  if FSpaces[ASpace] <> nil then
  begin
    FSpaces[ASpace].Ack.OnPacketReceived(AReceivedAt, LNumber, LAckEliciting);
    FSpaces[ASpace].Ack.CountEcn(FDatagramEcn, LAckEliciting);
  end;
  FIdleFrom := ANow;
  FSentSinceReceive := False;
  ArmIdleTimer;
  ArmKeepAlive(ANow);
  // a Handshake packet shows that the client read the Initial the server sent, which went to
  // the current path alone before the handshake is confirmed, so it validates the current
  // path, whatever address it came from (RFC 9000 8.1); the path of that address it does not
  // validate, for a copy of the packet can be sent from anywhere. It also ends the Initial
  // keys (RFC 9001 4.9.1).
  if (FSide = TQuicSide.Server) and (ASpace = TQuicPacketSpace.Handshake) then
  begin
    FPaths.Current.MarkValidated;
    DiscardSpace(ANow, TQuicPacketSpace.Initial);
  end;
  // a client sends no 0-RTT after 1-RTT packets (RFC 9001 4.9.3)
  if (FSide = TQuicSide.Server) and (AHeader.Form = TQuicHeaderForm.Short) then
    DiscardZeroRttKeys(ANow);
end;

function TQuicConnection.OpenOneRtt(ANow: TQuicInstant; ANumber: UInt64; const AData: TBytes;
  const AHeader: TQuicPacketHeader; AHeaderLength: Int32; out APlainLength: Int32): Boolean;
var
  LReplaces: Boolean;
  LVerdict: TKeyPhaseVerdict;
begin
  Result := False;
  LReplaces := FKeyPhase.HasPrevious;
  // the first byte is clear of header protection by now
  LVerdict := FKeyPhase.Open(ANumber, (AData[AHeader.PacketOffset] and
    TQuicPacketHeader.KeyPhaseBit) <> 0, AData, AHeader.PacketOffset, AHeaderLength,
    AHeader.PacketLength - AHeaderLength, APlainLength);
  case LVerdict of
    TKeyPhaseVerdict.Failed:
      begin
        if FSink <> nil then
          TraceDropped(ANow, TQuicPacketSpace.ApplicationData, ANumber, AHeader,
            TQuicTraceReason.Undecryptable);
        CountForgery(ANow);
        Exit;
      end;
    TKeyPhaseVerdict.Violation:
      begin
        FOpenedPacket := True;
        CloseTransport(ANow, TQuicTransportErrorCodes.KeyUpdateError, 0);
        if FSink <> nil then
          TraceDropped(ANow, TQuicPacketSpace.ApplicationData, ANumber, AHeader,
            TQuicTraceReason.KeyUpdateViolation);
        Exit;
      end;
    TKeyPhaseVerdict.Updated:
      // the packets sent from now on, the acknowledgment included, use the new keys (RFC 9001
      // 6.2)
      UseKeyPhase(ANow, LReplaces, TQuicTraceReason.RemoteKeyUpdate);
  end;
  // the keys of the phase before are kept three probe timeouts (RFC 9001 6.5)
  if FKeyPhase.TakeRetirement then
    FTimers.Arm(TQuicTimer.KeyDiscard, TQuicTimeMath.Add(ANow, 3 * PtoDuration));
  Result := True;
end;

procedure TQuicConnection.UseKeyPhase(ANow: TQuicInstant; AReplaced: Boolean;
  AReason: TQuicTraceReason);
var
  LState: TPacketSpaceState;
begin
  LState := FSpaces[TQuicPacketSpace.ApplicationData];
  LState.SetReadKeys(FKeyPhase.ReadKey, FKeyPhase.ReadHeaderKey);
  LState.SetWriteKeys(FKeyPhase.WriteKey, FKeyPhase.WriteHeaderKey);
  // the timer of the keys given up goes with them
  FTimers.Disarm(TQuicTimer.KeyDiscard);
  if AReplaced then
    TraceKeys(TQuicTraceEventKind.KeyDiscarded, ANow, TQuicPacketSpace.ApplicationData,
      TQuicPacketType.OneRtt, TQuicTraceReason.PreviousKeyPhase, FKeyGeneration - 1);
  Inc(FKeyGeneration);
  TraceKeys(TQuicTraceEventKind.KeyUpdated, ANow, TQuicPacketSpace.ApplicationData,
    TQuicPacketType.OneRtt, AReason, FKeyGeneration);
end;

function TQuicConnection.InitiateKeyUpdate(ANow: TQuicInstant): Boolean;
var
  LReplaces: Boolean;
begin
  Result := (FState = TQuicConnectionState.Established) and FHandshakeConfirmed and
    (FKeyPhase <> nil) and FKeyPhase.CanInitiate(ANow);
  if not Result then
    Exit;
  LReplaces := FKeyPhase.HasPrevious;
  FKeyPhase.Advance;
  MarkDirty;
  UseKeyPhase(ANow, LReplaces, TQuicTraceReason.LocalKeyUpdate);
end;

procedure TQuicConnection.CheckKeyUsage(ANow: TQuicInstant);
begin
  // the keys change well before the confidentiality limit, and the connection ends when they
  // cannot (RFC 9001 6.6)
  if (FState <> TQuicConnectionState.Established) or (FKeyPhase = nil) or
    (not FKeyPhase.UpdateDue) or InitiateKeyUpdate(ANow) then
    Exit;
  if FKeyPhase.Exhausted then
    CloseTransport(ANow, TQuicTransportErrorCodes.AeadLimitReached, 0);
end;

procedure TQuicConnection.AddForgedPackets(ACount: UInt64);
begin
  if ACount > High(UInt64) - FForgedPackets then
    FForgedPackets := High(UInt64)
  else
    Inc(FForgedPackets, ACount);
end;

procedure TQuicConnection.AddSealedPackets(ACount: UInt64);
begin
  if FKeyPhase <> nil then
    FKeyPhase.AddSealed(ACount);
end;

procedure TQuicConnection.ProcessFrames(ANow, AReceivedAt: TQuicInstant; const AData: TBytes;
  AOffset, ALength: Int32; ASpace: TQuicPacketSpace; AType: TQuicPacketType;
  out AAckEliciting, ANonProbing: Boolean);
var
  LReader: TQuicFrameReader;
  LFrame: TQuicFrame;
  LError: UInt64;
begin
  AAckEliciting := False;
  ANonProbing := False;
  LReader.Init(AData, AOffset, ALength, AType);
  while LReader.TryNext(LFrame, LError) do
  begin
    if not (LFrame.Kind in [TQuicFrameKind.Padding, TQuicFrameKind.Ack,
      TQuicFrameKind.ConnectionClose]) then
      AAckEliciting := True;
    if not IsProbingFrame(LFrame.Kind) then
      ANonProbing := True;
    HandleFrame(ANow, AReceivedAt, AData, LFrame, ASpace);
    if not (FState in [TQuicConnectionState.Handshaking, TQuicConnectionState.Established]) then
      Exit;
  end;
  if LError <> TQuicTransportErrorCodes.NoError then
    CloseTransport(ANow, LError, LFrame.FrameType);
end;

procedure TQuicConnection.ProcessClosingFrames(ANow: TQuicInstant; const AData: TBytes;
  AOffset, ALength: Int32; AType: TQuicPacketType);
var
  LReader: TQuicFrameReader;
  LFrame: TQuicFrame;
  LError: UInt64;
begin
  LReader.Init(AData, AOffset, ALength, AType);
  while LReader.TryNext(LFrame, LError) do
    if LFrame.Kind = TQuicFrameKind.ConnectionClose then
    begin
      HandlePeerClose(ANow, AData, LFrame);
      Exit;
    end;
end;

procedure TQuicConnection.HandleFrame(ANow, AReceivedAt: TQuicInstant; const AData: TBytes;
  const AFrame: TQuicFrame; ASpace: TQuicPacketSpace);
var
  LPath: TQuicPath;
begin
  case AFrame.Kind of
    TQuicFrameKind.Ack:
      HandleAck(ANow, AReceivedAt, AData, AFrame, ASpace);
    TQuicFrameKind.Crypto:
      HandleCrypto(ANow, AData, AFrame, ASpace);
    TQuicFrameKind.NewToken:
      if FSide = TQuicSide.Server then
        CloseTransport(ANow, TQuicTransportErrorCodes.ProtocolViolation, AFrame.FrameType)
      else
        HandleNewToken(AData, AFrame);
    TQuicFrameKind.HandshakeDone:
      if FSide = TQuicSide.Server then
        CloseTransport(ANow, TQuicTransportErrorCodes.ProtocolViolation, AFrame.FrameType)
      else if not FHandshakeConfirmed then
        ConfirmHandshake(ANow);
    TQuicFrameKind.ConnectionClose:
      HandlePeerClose(ANow, AData, AFrame);
    // none unless advertised, and none above the advertised size (RFC 9221 3)
    TQuicFrameKind.Datagram:
      if UInt64(AFrame.Size) > FTransport.MaxDatagramFrameSize then
        CloseTransport(ANow, TQuicTransportErrorCodes.ProtocolViolation, AFrame.FrameType)
      else
        ReceiveDatagram(AData, AFrame);
    // answered on the path it came on, whatever else is held back (RFC 9000 8.2.2), and a
    // non-probing packet follows on the current path (RFC 9000 9.3.3)
    TQuicFrameKind.PathChallenge:
      begin
        LPath := PacketPath;
        LPath.OnChallenge(TBinaryPrimitives.ReadUInt64BigEndian(AData, AFrame.DataOffset));
        if LPath = FPaths.Current then
          FPingPending := True;
      end;
    // one that answers no challenge sent is ignored (RFC 9000 19.18)
    TQuicFrameKind.PathResponse:
      begin
        if not FPaths.OnResponse(TBinaryPrimitives.ReadUInt64BigEndian(AData, AFrame.DataOffset),
          LPath) then
          Exit;
        if LPath = FPaths.Current then
        begin
          // the new path is good (RFC 9000 8.2.3), and the path left is asked no more; it is
          // held for a return until DropLeftPath gives it up (RFC 9000 9.3)
          if FPaths.Previous <> nil then
            FPaths.Previous.Validation.Stop;
          if LPath.CarriesMinimum then
          begin
            AddPathEvent(TQuicConnectionEventKind.PathValidated, FPaths.Current.Identity);
            // a client at a new address gets new tokens for it (RFC 9000 9.3)
            SealMovedToken;
          end
          else
            // the challenge the amplification limit kept small did not show that the path
            // carries 1200 bytes: a second one does, or the validation fails and the connection
            // goes back (RFC 9000 8.2.1, 9.3.2)
            StartPathValidation(ANow, PtoDuration);
        end
        else if FPaths.IsProbed(LPath) then
          // a probed path of a client, or one at the preferred address of a server; a server
          // validates the path it left as well, and says nothing of it
          AddPathEvent(TQuicConnectionEventKind.PathValidated, LPath.Identity);
        ArmPathTimer(ANow);
      end;
    TQuicFrameKind.ResetStream, TQuicFrameKind.StopSending, TQuicFrameKind.Stream,
    TQuicFrameKind.MaxData, TQuicFrameKind.MaxStreamData, TQuicFrameKind.MaxStreams,
    TQuicFrameKind.DataBlocked, TQuicFrameKind.StreamDataBlocked,
    TQuicFrameKind.StreamsBlocked:
      HandleStreamFrame(ANow, AData, AFrame);
    TQuicFrameKind.NewConnectionId:
      HandleNewConnectionId(ANow, AData, AFrame);
    TQuicFrameKind.RetireConnectionId:
      HandleRetireConnectionId(ANow, AFrame);
  end;
end;

procedure TQuicConnection.HandleNewConnectionId(ANow: TQuicInstant; const AData: TBytes;
  const AFrame: TQuicFrame);
var
  LError: UInt64;
begin
  // a peer without a connection ID cannot offer more (RFC 9000 19.15)
  if System.Length(FPeerScid) = 0 then
  begin
    CloseTransport(ANow, TQuicTransportErrorCodes.ProtocolViolation, AFrame.FrameType);
    Exit;
  end;
  LError := FIds.AddRemote(AFrame.SequenceNumber, AFrame.RetirePriorTo,
    System.Copy(AData, AFrame.ConnectionIdOffset, AFrame.ConnectionIdLength),
    System.Copy(AData, AFrame.ResetTokenOffset, TQuicPacketHeader.StatelessResetTokenLength));
  if LError <> TQuicTransportErrorCodes.NoError then
  begin
    CloseTransport(ANow, LError, AFrame.FrameType);
    Exit;
  end;
  ReplaceRetiredRemoteCids(ANow);
  AnnounceResetTokens;
end;

procedure TQuicConnection.HandleRetireConnectionId(ANow: TQuicInstant;
  const AFrame: TQuicFrame);
var
  LError: UInt64;
  LRetired: Boolean;
  LEvent: TQuicEndpointEvent;
begin
  LError := FIds.PeerRetired(AFrame.SequenceNumber, FPacketSequence, LRetired);
  if LError <> TQuicTransportErrorCodes.NoError then
  begin
    CloseTransport(ANow, LError, AFrame.FrameType);
    Exit;
  end;
  if not LRetired then
    Exit;
  LEvent := Default(TQuicEndpointEvent);
  LEvent.Kind := TQuicEndpointEventKind.RetireConnectionId;
  LEvent.Sequence := AFrame.SequenceNumber;
  AddEndpointEvent(LEvent);
  // the peer asks for another (RFC 9000 5.1.1)
  RequestConnectionIds;
end;

procedure TQuicConnection.HandleNewToken(const AData: TBytes; const AFrame: TQuicFrame);
var
  LEvent: TQuicEndpointEvent;
begin
  if AFrame.DataLength > MaxNewTokenLength then
    Exit;
  LEvent := Default(TQuicEndpointEvent);
  LEvent.Kind := TQuicEndpointEventKind.NewTokenReceived;
  LEvent.ServerName := FServerName;
  LEvent.Version := FVersion;
  LEvent.Token := System.Copy(AData, AFrame.DataOffset, AFrame.DataLength);
  AddEndpointEvent(LEvent);
end;

procedure TQuicConnection.HandleAck(ANow, AReceivedAt: TQuicInstant; const AData: TBytes;
  const AFrame: TQuicFrame; ASpace: TQuicPacketSpace);
var
  LState: TPacketSpaceState;
  LOutcome: TAckOutcome;
  LSummary: TQuicAckSummary;
  LRate: TQuicRateSample;
  LRtt: TQuicRttSnapshot;
  LPacket: TSentPacket;
  LFrames: TSentFrames;
  LCounts: TQuicEcnCounts;
  LExponent: Int32;
  LI, LJ: Int32;
begin
  LState := FSpaces[ASpace];
  if LState = nil then
    Exit;
  // the server never processes the packets of 0-RTT it rejected (RFC 9001 4.6.2)
  if (ASpace = TQuicPacketSpace.ApplicationData) and AcknowledgesRejected(AData, AFrame) then
  begin
    CloseTransport(ANow, TQuicTransportErrorCodes.ProtocolViolation, AFrame.FrameType);
    Exit;
  end;
  LExponent := TQuicTransportParameters.DefaultAckDelayExponent;
  if FHasPeer then
    LExponent := Int32(FPeer.AckDelayExponent);
  // an acknowledgment that waited for keys counts from its arrival (RFC 9002 5.3)
  LOutcome := FLoss.OnAckReceived(AReceivedAt,
    TQuicAckFrameView.FromFrame(AData, AFrame, ASpace, LExponent));
  if LOutcome.Error <> TQuicTransportErrorCodes.NoError then
  begin
    CloseTransport(ANow, LOutcome.Error, AFrame.FrameType);
    Exit;
  end;
  // the counts of the peer, before the losses (RFC 9002 A.7): a rise of the CE count is a
  // congestion event of the path the packet went on
  LCounts.Ect0 := AFrame.Ect0;
  LCounts.Ect1 := AFrame.Ect1;
  LCounts.Ce := AFrame.Ce;
  // a rise that comes with no packet newly acknowledged, or one of a path left, is not a
  // congestion event of this one: the packet it is about is gone, or is not the path's
  for LI := 0 to FLoss.AckedCount - 1 do
  begin
    LPacket := FLoss.Acked(LI);
    if LPacket.EcnMark > 0 then
      FEcn.OnMarkedAcked(LPacket.EcnMark);
  end;
  if FEcn.OnAck(ASpace, AFrame.HasEcnCounts, LCounts, LOutcome.LargestIncreased) and
    LOutcome.LargestOnPath then
  begin
    Inc(FStats.CongestionEvents);
    FController.OnCongestionEvent(AReceivedAt, LOutcome.LargestSentAt, False, True, 0);
  end;
  if FSink <> nil then
    TraceEcn(ANow);
  // an acknowledgment of a packet of the current keys allows the next update (RFC 9001 6.1)
  if (ASpace = TQuicPacketSpace.ApplicationData) and (FKeyPhase <> nil) then
    FKeyPhase.OnAcked(AReceivedAt, AFrame.LargestAcknowledged, PtoDuration);
  // what the frame delivers is counted before the losses it finds are reported, so that they
  // see the bytes delivered by now (draft-ietf-ccwg-bbr 5.5.10.2)
  FRate.BeginAck;
  for LI := 0 to FLoss.AckedCount - 1 do
    FRate.OnPacketAcked(AReceivedAt, FLoss.Acked(LI));
  NotifyLosses(AReceivedAt);
  // the losses are counted before the acknowledgments: a small packet that is acknowledged in
  // the frame that declares the large ones lost is what shows a black hole
  TrackMtuLosses(AReceivedAt);
  // the controller learns of losses before acknowledgments (RFC 9002 A.7)
  if FLoss.LostBytes > 0 then
  begin
    Inc(FStats.CongestionEvents);
    FController.OnCongestionEvent(AReceivedAt, FLoss.LostSentAt, LOutcome.PersistentCongestion,
      False, FLoss.LostBytes);
  end;
  LSummary := LOutcome.Ack;
  LSummary.AppLimited := FAppLimited;
  LSummary.BytesInFlight := FLoss.BytesInFlight;
  LRtt := FLoss.Rtt.Snapshot;
  LRate := FRate.EndAck(LRtt);
  // a frame that only declares losses is a step of the controller too (draft-ietf-ccwg-bbr
  // 5.2.3)
  if (LSummary.NewlyAckedBytes > 0) or (FLoss.LostBytes > 0) then
    FController.OnPacketsAcked(AReceivedAt, LSummary, LRtt, LRate);
  for LI := 0 to FLoss.AckedCount - 1 do
  begin
    LPacket := FLoss.Acked(LI);
    TrackMtuAcked(AReceivedAt, LPacket);
    if LPacket.HasAckedUpTo then
      LState.Ack.OnAckAcknowledged(LPacket.AckedUpTo);
    if LState.Sent.TryGet(LPacket.FramesHandle, LFrames) then
    begin
      for LJ := 0 to LFrames.StreamCount - 1 do
        FStreams.OnAcked(LFrames.Stream(LJ));
      for LJ := 0 to LFrames.RetiredConnectionIdCount - 1 do
        FIds.OnRetirementAcked(LFrames.RetiredConnectionId(LJ));
      LState.Sent.Release(LPacket.FramesHandle);
    end;
  end;
  CheckBlackHole(AReceivedAt);
  if (LSummary.NewlyAckedBytes > 0) or (FLoss.LostBytes > 0) then
    FPacer.OnFlightReduced;
  if (FLoss.AckedCount > 0) or (FLoss.RemovedCount > 0) then
  begin
    ApplyRemoved(AReceivedAt, ASpace);
    if FSink <> nil then
      TraceMetrics(ANow, ASpace);
  end;
  UpdateLossTimer(ANow);
end;

procedure TQuicConnection.NotifyLosses(ANow: TQuicInstant);
var
  LInfo: TQuicLostPacketInfo;
  LPacket: TSentPacket;
  LI: Int32;
begin
  for LI := 0 to FLoss.RemovedCount - 1 do
  begin
    LPacket := FLoss.Removed(LI);
    // a probe for a larger datagram that did not pass is no loss of the network's
    if LPacket.MtuProbe then
      Continue;
    Inc(FStats.PacketsLost);
    Inc(FStats.BytesLost, UInt64(LPacket.Size));
    if FRate.OnPacketLost(LPacket, LInfo) then
      FController.OnPacketLost(ANow, LInfo);
  end;
end;

procedure TQuicConnection.TraceEcn(ANow: TQuicInstant);
var
  LEvent: TQuicTraceEvent;
begin
  if (FSink = nil) or (FEcn.Phase = FEcnTraced) then
    Exit;
  FEcnTraced := FEcn.Phase;
  LEvent := NewEvent(TQuicTraceEventKind.EcnStateChanged, ANow, TQuicPacketSpace.ApplicationData);
  LEvent.EcnPhase := FEcnTraced;
  Trace(LEvent);
end;

procedure TQuicConnection.TraceLost(ANow: TQuicInstant; ASpace: TQuicPacketSpace;
  const APacket: TSentPacket);
var
  LEvent: TQuicTraceEvent;
begin
  if FSink = nil then
    Exit;
  LEvent := NewEvent(TQuicTraceEventKind.PacketLost, ANow, ASpace);
  if APacket.ZeroRtt then
    LEvent.PacketType := TQuicPacketType.ZeroRtt
  else
    LEvent.PacketType := TypeOfSpace(ASpace);
  LEvent.HasPacketType := True;
  LEvent.PacketNumber := APacket.Number;
  LEvent.Size := APacket.Size;
  // a loss is declared by one of the two thresholds (RFC 9002 6.1)
  LEvent.MtuProbe := APacket.MtuProbe;
  if FLoss.LargestAcked[ASpace] - APacket.Number >= TLossDetector.PacketThreshold then
    LEvent.Reason := TQuicTraceReason.ReorderingThreshold
  else
    LEvent.Reason := TQuicTraceReason.TimeThreshold;
  Trace(LEvent);
end;

procedure TQuicConnection.ApplyRemoved(ANow: TQuicInstant; ASpace: TQuicPacketSpace);
var
  LState: TPacketSpaceState;
  LPacket: TSentPacket;
  LI: Int32;
begin
  LState := FSpaces[ASpace];
  if LState = nil then
    Exit;
  for LI := 0 to FLoss.RemovedCount - 1 do
  begin
    LPacket := FLoss.Removed(LI);
    // the mark says which validation the packet belongs to
    if LPacket.EcnMark > 0 then
      FEcn.OnMarkedLost(LPacket.EcnMark);
    RepeatFrames(LState, LPacket.FramesHandle);
    if FSink <> nil then
      TraceLost(ANow, ASpace, LPacket);
  end;
  if FSink <> nil then
    TraceEcn(ANow);
end;

function TQuicConnection.GetHeldSentPackets: Int32;
begin
  Result := FLoss.HeldPackets;
end;

function TQuicConnection.GetSentFrameRoom: Int32;
var
  LSpace: TQuicPacketSpace;
begin
  Result := 0;
  for LSpace := Low(TQuicPacketSpace) to High(TQuicPacketSpace) do
    if FSpaces[LSpace] <> nil then
      Inc(Result, FSpaces[LSpace].Sent.Capacity);
end;

procedure TQuicConnection.RepeatFrames(AState: TPacketSpaceState; AHandle: UInt64);
var
  LFrames: TSentFrames;
  LI: Int32;
begin
  if not AState.Sent.TryGet(AHandle, LFrames) then
    Exit;
  if LFrames.CryptoLength > 0 then
    AState.Crypto.Requeue(LFrames.CryptoOffset, LFrames.CryptoLength);
  FHandshakeDonePending := FHandshakeDonePending or LFrames.HandshakeDone;
  FPingPending := FPingPending or LFrames.Ping;
  for LI := 0 to LFrames.StreamCount - 1 do
    FStreams.OnLost(LFrames.Stream(LI));
  for LI := 0 to LFrames.NewConnectionIdCount - 1 do
    FIds.OnIssueLost(LFrames.NewConnectionId(LI));
  for LI := 0 to LFrames.RetiredConnectionIdCount - 1 do
    FIds.OnRetirementLost(LFrames.RetiredConnectionId(LI));
  FNewTokensPending := FNewTokensPending or LFrames.NewTokens;
  AState.Sent.Release(AHandle);
end;

procedure TQuicConnection.HandleCrypto(ANow: TQuicInstant; const AData: TBytes;
  const AFrame: TQuicFrame; ASpace: TQuicPacketSpace);
var
  LVerdict: UInt64;
begin
  // CRYPTO data in the first version fixes it (RFC 9369 4.1)
  if (FSide = TQuicSide.Client) and (not FVersionFixed) and (AFrame.DataLength > 0) then
  begin
    FVersionFixed := True;
    FTlsClient.SetNegotiatedVersion(FVersion);
    TraceVersion(ANow, FVersion, nil);
  end;
  LVerdict := FCryptoStreams.Receive(LevelOfSpace(ASpace), FTls.ReadLevel, AFrame.Offset, AData,
    AFrame.DataOffset, AFrame.DataLength);
  if LVerdict <> TQuicTransportErrorCodes.NoError then
  begin
    CloseTransport(ANow, LVerdict, AFrame.FrameType);
    Exit;
  end;
  DriveTls(ANow);
end;

procedure TQuicConnection.HandleStreamFrame(ANow: TQuicInstant; const AData: TBytes;
  const AFrame: TQuicFrame);
var
  LVerdict: UInt64;
begin
  LVerdict := FStreams.Receive(AData, AFrame);
  if LVerdict <> TQuicTransportErrorCodes.NoError then
    CloseTransport(ANow, LVerdict, AFrame.FrameType)
  else if FPacketEarly and (AFrame.Kind = TQuicFrameKind.Stream) then
    FStreams.NoteEarlyData(AFrame.StreamId, AFrame.Offset + UInt64(AFrame.DataLength));
end;

procedure TQuicConnection.HandlePeerClose(ANow: TQuicInstant; const AData: TBytes;
  const AFrame: TQuicFrame);
var
  LError: TQuicConnectionError;
begin
  LError := Default(TQuicConnectionError);
  if AFrame.IsApplication then
    LError.Kind := TQuicConnectionErrorKind.ApplicationPeer
  else
  begin
    LError.Kind := TQuicConnectionErrorKind.TransportPeer;
    LError.FrameType := AFrame.CausingFrameType;
  end;
  LError.Code := AFrame.ErrorCode;
  LError.Reason := System.Copy(AData, AFrame.DataOffset, AFrame.DataLength);
  EnterDraining(ANow, LError);
end;

procedure TQuicConnection.HandleRetry(ANow: TQuicInstant; const AData: TBytes;
  const AHeader: TQuicPacketHeader);
var
  LRetry: TQuicRetryPacket;
  LState: TPacketSpaceState;
  LFactory: ICongestionControllerFactory;
  LAccepted: Boolean;
begin
  LState := FSpaces[TQuicPacketSpace.Initial];
  // one Retry, before anything else from the server (RFC 9000 17.2.5.2)
  LAccepted := (FSide = TQuicSide.Client) and (FState = TQuicConnectionState.Handshaking) and
    (not FReceivedPacket) and (not FReceivedRetry) and (LState <> nil) and
    TQuicRetryPacket.TryParse(AData, AHeader.PacketOffset, AHeader.PacketLength, LRetry) and
    (LRetry.Version = FOriginalVersion) and
    (LRetry.FixedBit or FEndpointConfig.GreaseQuicBit) and
    TArrayUtilities.AreEqual(AData, LRetry.DcidOffset, LRetry.DcidLength, FLocalCid) and
    not TArrayUtilities.AreEqual(AData, LRetry.ScidOffset, LRetry.ScidLength,
    FHandshakeDcid);
  if LAccepted then
    LAccepted := TRetryIntegrity.Verify(FCrypto, FOriginalVersion, FOriginalDcid,
      System.Copy(AData, AHeader.PacketOffset, AHeader.PacketLength));
  if not LAccepted then
  begin
    if FSink <> nil then
      TraceDropped(ANow, TQuicPacketSpace.Initial, 0, AHeader, TQuicTraceReason.InvalidRetry);
    Exit;
  end;
  FReceivedRetry := True;
  FRetryScid := System.Copy(AData, LRetry.ScidOffset, LRetry.ScidLength);
  FHandshakeDcid := System.Copy(FRetryScid);
  FInitialKeyDcid := System.Copy(FRetryScid);
  FToken := System.Copy(AData, LRetry.TokenOffset, LRetry.TokenLength);
  InstallInitialKeys(FVersion);
  FCandidate.Version := 0;
  // the server dropped the 0-RTT packets with the first flight, so they are sent again (RFC
  // 9000 17.2.5.3)
  if FZeroRttKey <> nil then
    ForgetZeroRttPackets(True);
  // the Initial space starts over, keeping its packet numbers (RFC 9002 6.3)
  ReleaseSpace(TQuicPacketSpace.Initial);
  LState.Sent.Clear;
  LState.Crypto.Rewind;
  LState.Probes := 0;
  if FSink <> nil then
    TraceReceived(ANow, TQuicPacketSpace.Initial, 0, AData, AHeader, AHeader.PacketLength, 0);
  if not FitsAnInitial then
  begin
    EndForOversizeToken(ANow);
    Exit;
  end;
  LFactory := FTransport.Congestion;
  FController := LFactory.CreateController(FPaths.Current.Mtu.Current);
  UpdateLossTimer(ANow);
end;

function TQuicConnection.FitsAnInitial: Boolean;
begin
  PreparePacketParameters(TQuicPacketSpace.Initial, FPaths.Current);
  // the number grows longer while nothing is acknowledged (RFC 9000 17.1)
  FPacketParameters.PacketNumberLength := TPacketNumber.MaxEncodedLength;
  Result := TPacketizer.SmallestSize(FPacketParameters) <= FPaths.Current.Mtu.Current;
end;

procedure TQuicConnection.EndForOversizeToken(ANow: TQuicInstant);
var
  LError: TQuicConnectionError;
begin
  // every Initial packet now carries the token (RFC 9000 17.2.5.3): with no room for one the
  // attempt cannot go on, and nothing can be said to the server
  LError := Default(TQuicConnectionError);
  LError.Kind := TQuicConnectionErrorKind.TransportLocal;
  LError.Code := TQuicTransportErrorCodes.ProtocolViolation;
  LError.Reason := TEncoding.UTF8.GetBytes(UnicodeString(SOversizeRetryToken));
  FError := LError;
  EnterDrained(ANow);
end;

procedure TQuicConnection.HandleVersionNegotiation(ANow: TQuicInstant; const AData: TBytes;
  const AHeader: TQuicPacketHeader);
var
  LPacket: TQuicVersionNegotiationPacket;
  LVersions, LListed: TArray<UInt32>;
  LI, LJ: Int32;
  LAccepted: Boolean;
  LChosen: UInt32;
  LError: TQuicConnectionError;
begin
  // once, before anything else from the server, and only echoing the connection IDs sent (RFC
  // 9000 6.2, RFC 8999 6)
  LAccepted := (FSide = TQuicSide.Client) and (FState = TQuicConnectionState.Handshaking) and
    (not FReceivedPacket) and (not FReceivedRetry) and (not FActedOnVn) and
    TQuicVersionNegotiationPacket.TryParse(AData, AHeader.PacketOffset, AHeader.PacketLength,
    LPacket) and
    TArrayUtilities.AreEqual(AData, LPacket.DcidOffset, LPacket.DcidLength, FLocalCid) and
    TArrayUtilities.AreEqual(AData, LPacket.ScidOffset, LPacket.ScidLength,
    FOriginalDcid);
  // one listing the version in use is ignored (RFC 9368 4)
  if LAccepted then
    for LI := 0 to LPacket.VersionCount - 1 do
      LAccepted := LAccepted and (LPacket.Versions[LI] <> FOriginalVersion);
  if not LAccepted then
  begin
    if FSink <> nil then
      TraceDropped(ANow, TQuicPacketSpace.Initial, 0, AHeader,
        TQuicTraceReason.InvalidVersionNegotiation);
    Exit;
  end;
  if FSink <> nil then
    TraceReceived(ANow, TQuicPacketSpace.Initial, 0, AData, AHeader, AHeader.PacketLength, 0);
  if FSink <> nil then
  begin
    SetLength(LListed, LPacket.VersionCount);
    for LI := 0 to LPacket.VersionCount - 1 do
      LListed[LI] := LPacket.Versions[LI];
    TraceVersion(ANow, 0, LListed);
  end;

  // the most preferred version the server lists; a reserved one is never chosen
  LChosen := 0;
  LVersions := FEndpointConfig.SupportedVersions;
  for LI := 0 to System.Length(LVersions) - 1 do
  begin
    for LJ := 0 to LPacket.VersionCount - 1 do
      if LPacket.Versions[LJ] = LVersions[LI] then
        LChosen := LVersions[LI];
    if LChosen <> 0 then
      Break;
  end;
  if LChosen = 0 then
  begin
    // the attempt is abandoned, and the server holds nothing to drain
    LError := Default(TQuicConnectionError);
    LError.Kind := TQuicConnectionErrorKind.VersionNegotiationFailed;
    FError := LError;
    EnterDrained(ANow);
    Exit;
  end;
  RestartAttempt(ANow, LChosen);
end;

procedure TQuicConnection.RestartAttempt(ANow: TQuicInstant; AVersion: UInt32);
var
  LFactory: ICongestionControllerFactory;
  LSpace: TQuicPacketSpace;
  LMaxAckDelay: TQuicDuration;
  LCryptoLimit: Int32;
begin
  // a new connection attempt in the same connection (RFC 9368 2.1, 2.4): a new first flight with
  // a new TLS session, which offers no ticket of the old version (RFC 9369 5); what 0-RTT sent
  // is given up with it, for the application to send again
  RejectEarlyData(ANow);
  FRejectedEnd := 0;
  FActedOnVn := True;
  FOriginalVersion := AVersion;
  FVersion := AVersion;
  FVersionFixed := False;
  FOriginalDcid := RandomBytes(FClientConfig.InitialDcidLength);
  FHandshakeDcid := System.Copy(FOriginalDcid);
  FInitialKeyDcid := System.Copy(FOriginalDcid);
  FRemoteCidLocked := False;
  FPaths.Current.ClearRemoteCid;
  // a token belongs to its version
  FToken := nil;
  LMaxAckDelay := FTransport.MaxAckDelayMs * 1000;
  for LSpace := Low(TQuicPacketSpace) to High(TQuicPacketSpace) do
  begin
    FreeAndNil(FSpaces[LSpace]);
    FSpaces[LSpace] := TPacketSpaceState.Create(LSpace, LMaxAckDelay);
  end;
  FOriginalInitial := Default(TCandidateKeys);
  FCandidate := Default(TCandidateKeys);
  FreeAndNil(FKeyPhase);
  FKeyGeneration := 0;
  FEarly := nil;
  FEarlyCount := 0;
  FreeAndNil(FLoss);
  FLoss := TLossDetector.Create(FSide, FInitialRtt, FRandom);
  FreeAndNil(FRate);
  FRate := TDeliveryRateEstimator.Create;
  FreeAndNil(FEcn);
  FEcn := TEcnValidator.Create;
  if FSink <> nil then
    TraceEcn(ANow);
  LFactory := FTransport.Congestion;
  FController := LFactory.CreateController(FPaths.Current.Mtu.Current);
  FreeAndNil(FPacer);
  FPacer := TPacer.Create(FPaths.Current.Mtu.Current,
    FTransport.Pacing);
  LCryptoLimit := FTransport.CryptoBufferLimit;
  FreeAndNil(FCryptoStreams);
  FCryptoStreams := TCryptoStreams.Create(LCryptoLimit);
  FSentSinceReceive := False;
  FAckOnlyRun := 0;
  FTimers.DisarmAll;
  InstallInitialKeys(FVersion);
  CreateClientSession(ANow);
  Start(ANow);
end;

procedure TQuicConnection.SwitchClientVersion(ANow: TQuicInstant; AVersion: UInt32);
begin
  FVersion := AVersion;
  InstallInitialKeys(AVersion);
  FVersionFixed := True;
  FTlsClient.SetNegotiatedVersion(AVersion);
  TraceVersion(ANow, AVersion, nil);
end;

procedure TQuicConnection.CountForgery(ANow: TQuicInstant);
var
  LFacts: TCipherSuiteFacts;
begin
  Inc(FForgedPackets);
  TCipherSuiteSupport.TryGet(FSuite, LFacts);
  // RFC 9001 6.6: past the limit nothing more is processed
  if FForgedPackets <= LFacts.IntegrityLimit then
    Exit;
  CloseTransport(ANow, TQuicTransportErrorCodes.AeadLimitReached, 0);
  FClose.Silence;
  FDeaf := True;
end;

procedure TQuicConnection.BufferEarly(ANow, AReceivedAt: TQuicInstant; const AData: TBytes;
  const AHeader: TQuicPacketHeader);
var
  LBytes: Int64;
  LI: Int32;
begin
  // 0-RTT and early 1-RTT packets share the one bound, in packets and in bytes: what a peer may
  // send before the handshake is confirmed is seldom more than 1472 bytes a datagram, so the
  // receive limit, which is far larger, gives no reason to hold more
  LBytes := 0;
  for LI := 0 to FEarlyCount - 1 do
    Inc(LBytes, System.Length(FEarly[LI].Data));
  if (FEarlyCount >= FTransport.MaxBufferedEarlyPackets) or
    (LBytes + AHeader.PacketLength >
    Int64(FTransport.MaxBufferedEarlyPackets) * EarlyPacketBytes) or
    (AHeader.PacketLength > FEndpointConfig.MaxReceiveUdpPayloadSize) then
  begin
    if FSink <> nil then
      TraceDropped(ANow, TQuicPacketSpace.ApplicationData, 0, AHeader,
        TQuicTraceReason.EarlyBufferFull);
    Exit;
  end;
  if FEarlyCount = System.Length(FEarly) then
    SetLength(FEarly, FEarlyCount + 4);
  FEarly[FEarlyCount].Data := System.Copy(AData, AHeader.PacketOffset, AHeader.PacketLength);
  FEarly[FEarlyCount].ReceivedAt := AReceivedAt;
  FEarly[FEarlyCount].ZeroRtt := AHeader.PacketType = TQuicPacketType.ZeroRtt;
  FEarly[FEarlyCount].Ecn := FDatagramEcn;
  FEarly[FEarlyCount].CidSequence := FPacketSequence;
  FEarly[FEarlyCount].Local := FDatagramLocal;
  FEarly[FEarlyCount].Remote := FDatagramRemote;
  Inc(FEarlyCount);
end;

procedure TQuicConnection.ReplayEarly(ANow: TQuicInstant);
var
  LPackets: TArray<TEarlyPacket>;
  LHeader: TQuicPacketHeader;
  LState: TPacketSpaceState;
  LPacketKey: IQuicPacketKey;
  LHeaderKey: IQuicHeaderKey;
  LCount, LI: Int32;
begin
  if FEarlyCount = 0 then
    Exit;
  LState := FSpaces[TQuicPacketSpace.ApplicationData];
  LPackets := FEarly;
  LCount := FEarlyCount;
  FEarly := nil;
  FEarlyCount := 0;
  for LI := 0 to LCount - 1 do
  begin
    if not (FState in [TQuicConnectionState.Handshaking, TQuicConnectionState.Established]) then
      Break;
    if LPackets[LI].ZeroRtt then
    begin
      LPacketKey := FZeroRttKey;
      LHeaderKey := FZeroRttHeaderKey;
    end
    else if FHandshakeComplete then
    begin
      LPacketKey := LState.ReadKey;
      LHeaderKey := LState.ReadHeaderKey;
    end
    else
      LPacketKey := nil;
    if LPacketKey <> nil then
    begin
      if TQuicPacketHeader.TryParse(LPackets[LI].Data, 0, System.Length(LPackets[LI].Data),
        System.Length(FLocalCid), LHeader) then
      begin
        FDatagramEcn := LPackets[LI].Ecn;
        // the path it came on, which may not be the current one (RFC 9000 9.3); gone when
        // others took its place
        FPacketSequence := LPackets[LI].CidSequence;
        SetPacketPath(FPaths.Lookup(LPackets[LI].Local, LPackets[LI].Remote, False));
        if not FPacketPathKnown then
        begin
          if FSink <> nil then
            TraceDiscarded(ANow, System.Length(LPackets[LI].Data),
              TQuicTraceReason.UnknownPath);
        end
        else
          OpenPacket(ANow, LPackets[LI].ReceivedAt, LPackets[LI].Data, LHeader, LPacketKey,
            LHeaderKey, TQuicPacketSpace.ApplicationData);
      end;
    end
    // 0-RTT that was rejected or not offered is discarded
    else if LPackets[LI].ZeroRtt and FEarlyDecided then
    begin
      if FSink <> nil then
        TraceDiscarded(ANow, System.Length(LPackets[LI].Data), TQuicTraceReason.NoKeys);
    end
    else
    begin
      if FEarlyCount = System.Length(FEarly) then
        SetLength(FEarly, FEarlyCount + 4);
      FEarly[FEarlyCount] := LPackets[LI];
      Inc(FEarlyCount);
    end;
  end;
  // a packet read late may be the one that moves the path
  if FState in [TQuicConnectionState.Handshaking, TQuicConnectionState.Established] then
    ApplyMigration(ANow);
end;

procedure TQuicConnection.InstallZeroRttSecret(ANow: TQuicInstant;
  const AOutput: TQuicTlsOutput);
var
  LPacketKey: IQuicPacketKey;
  LHeaderKey: IQuicHeaderKey;
  LSettings: TBytes;
begin
  // 0-RTT is written by the client and read by the server
  if (AOutput.Kind = TQuicTlsOutputKind.WriteSecret) <> (FSide = TQuicSide.Client) then
    Exit;
  // in the first version, whatever is negotiated (RFC 9369 4.1)
  if not TPacketKeyDerivation.FromTrafficSecret(FCrypto, FOriginalVersion, AOutput.CipherSuite,
    AOutput.Secret, LPacketKey, LHeaderKey) then
  begin
    CloseTransport(ANow, TQuicTransportErrorCodes.CryptoErrorBase + AlertHandshakeFailure, 0);
    Exit;
  end;
  if FSide = TQuicSide.Client then
  begin
    // a client relies only on what its ticket remembers (RFC 9000 7.4.1)
    if not TEarlyDataContext.TryDecode(FTlsClient.OfferedResumptionData, FRemembered,
      LSettings) then
      Exit;
    FStreams.SetPeerLimits(FRemembered);
    FEarlyData := TQuicEarlyDataState.Pending;
  end
  else
    FEarlyData := TQuicEarlyDataState.Accepted;
  FZeroRttKey := LPacketKey;
  FZeroRttHeaderKey := LHeaderKey;
  RefreshDatagramLimit;
end;

procedure TQuicConnection.DiscardZeroRttKeys(ANow: TQuicInstant);
begin
  if FZeroRttKey = nil then
    Exit;
  FZeroRttKey := nil;
  FZeroRttHeaderKey := nil;
  RefreshDatagramLimit;
  TraceKeys(TQuicTraceEventKind.KeyDiscarded, ANow, TQuicPacketSpace.ApplicationData,
    TQuicPacketType.ZeroRtt, TQuicTraceReason.None, 0);
end;

procedure TQuicConnection.ReleaseSpace(ASpace: TQuicPacketSpace);
begin
  if FLoss.DiscardSpace(ASpace) > 0 then
    FPacer.OnFlightReduced;
  FRate.OnFlightReleased(FLoss.BytesInFlight);
end;

procedure TQuicConnection.ForgetZeroRttPackets(ASendAgain: Boolean);
var
  LState: TPacketSpaceState;
  LFrames: TSentFrames;
  LI, LJ: Int32;
begin
  // before 1-RTT keys every application data packet sent is a 0-RTT one; the numbering goes on,
  // and the window does not count them as lost (RFC 9002 6.4)
  LState := FSpaces[TQuicPacketSpace.ApplicationData];
  ReleaseSpace(TQuicPacketSpace.ApplicationData);
  for LI := 1 to LState.Sent.Capacity do
    if LState.Sent.TryGet(UInt64(LI), LFrames) then
    begin
      // a PING the application asked for still goes out
      FPingPending := FPingPending or LFrames.Ping;
      if ASendAgain then
        for LJ := 0 to LFrames.StreamCount - 1 do
          FStreams.OnLost(LFrames.Stream(LJ));
    end;
  LState.Sent.Clear;
end;

procedure TQuicConnection.RejectEarlyData(ANow: TQuicInstant);
begin
  if FEarlyData <> TQuicEarlyDataState.Pending then
    Exit;
  FEarlyData := TQuicEarlyDataState.Rejected;
  FRejectedEnd := FLoss.NextPacketNumber[TQuicPacketSpace.ApplicationData];
  ForgetZeroRttPackets(False);
  // every stream is gone, with the limits it relied on (RFC 9001 4.6.2)
  FStreams.RejectEarlyData;
  AddEvent(TQuicConnectionEventKind.EarlyDataRejected);
  DiscardZeroRttKeys(ANow);
  // the parameters that came with the rejection are in force from now on
  if FHasPeer and not FPeerLimitsApplied then
    ApplyPeerLimits;
  UpdateLossTimer(ANow);
end;

function TQuicConnection.ClientSendsZeroRtt: Boolean;
begin
  // never in another version than the first (RFC 9369 4.1)
  Result := (FSide = TQuicSide.Client) and (not FHandshakeComplete) and (FZeroRttKey <> nil)
    and (FVersion = FOriginalVersion);
end;

function TQuicConnection.AcknowledgesRejected(const AData: TBytes;
  const AFrame: TQuicFrame): Boolean;
var
  LRanges: TAckRanges;
  LSmallest, LLargest: UInt64;
begin
  Result := False;
  if FRejectedEnd = 0 then
    Exit;
  LRanges := TAckRanges.Create(AData, AFrame.AckRangeOffset, System.Length(AData),
    AFrame.LargestAcknowledged, UInt64(AFrame.AckRangeCount));
  while LRanges.TryNext(LSmallest, LLargest) do
    if LSmallest < FRejectedEnd then
      Exit(True);
end;

procedure TQuicConnection.DriveTls(ANow: TQuicInstant);
var
  LLevel: TQuicEncryptionLevel;
  LRun: TBytes;
begin
  while FState in [TQuicConnectionState.Handshaking, TQuicConnectionState.Established] do
  begin
    LLevel := FTls.ReadLevel;
    if FParked then
    begin
      // what arrives during a park waits, within the CRYPTO buffer (RFC 9000 7.5)
      if FCryptoStreams.ReadyLength(LLevel) > FTransport.CryptoBufferLimit then
        CloseTransport(ANow, TQuicTransportErrorCodes.CryptoBufferExceeded, 0);
      Exit;
    end;
    if not FCryptoStreams.TryTake(LLevel, LRun) then
      Exit;
    FTls.ProvideData(LLevel, LRun, 0, System.Length(LRun));
    AfterTls(ANow);
  end;
end;

procedure TQuicConnection.AfterTls(ANow: TQuicInstant);
var
  LBody: TBytes;
begin
  // failure, notices, the server's pause, outputs, then notices again
  if CheckTlsFailure(ANow) then
    Exit;
  // what became of 0-RTT comes before the parameters that replace the remembered ones
  TakeTlsEvents(ANow);
  if (FSide = TQuicSide.Server) and FTlsServer.AwaitingClientHello then
    HandleClientHello(ANow);
  if (FSide = TQuicSide.Client) and (not FHasPeer) and
    FTls.TryGetPeerTransportParameters(LBody) then
    AcceptServerParameters(ANow, LBody);
  if not (FState in [TQuicConnectionState.Handshaking, TQuicConnectionState.Established]) then
    Exit;
  CheckPark(ANow);
  DrainOutputs(ANow);
  TakeTlsEvents(ANow);
end;

procedure TQuicConnection.TakeTlsEvents(ANow: TQuicInstant);
var
  LKind: TQuicTlsEventKind;
  LLearned: TQuicEndpointEvent;
begin
  while FTls.TryNextEvent(LKind) do
    case LKind of
      TQuicTlsEventKind.EarlyDataAccepted:
        if FEarlyData = TQuicEarlyDataState.Pending then
          FEarlyData := TQuicEarlyDataState.Accepted;
      TQuicTlsEventKind.EarlyDataRejected:
        RejectEarlyData(ANow);
      // the session keeps the ticket, and the endpoint remembers its version
      TQuicTlsEventKind.SessionTicketReceived:
        if FSide = TQuicSide.Client then
        begin
          LLearned := Default(TQuicEndpointEvent);
          LLearned.Kind := TQuicEndpointEventKind.TicketVersionLearned;
          LLearned.ServerName := FServerName;
          LLearned.Version := FVersion;
          AddEndpointEvent(LLearned);
        end;
    end;
end;

function TQuicConnection.CheckTlsFailure(ANow: TQuicInstant): Boolean;
var
  LFailure: TQuicTlsFailure;
  LCode: UInt64;
begin
  LFailure := FTls.Failure;
  Result := LFailure.Kind <> TQuicTlsFailureKind.None;
  if not Result then
    Exit;
  case LFailure.Kind of
    TQuicTlsFailureKind.Alert:
      LCode := TQuicTransportErrorCodes.CryptoErrorBase + LFailure.Alert;
    TQuicTlsFailureKind.ProtocolViolation:
      LCode := TQuicTransportErrorCodes.ProtocolViolation;
  else
    LCode := TQuicTransportErrorCodes.InternalError;
  end;
  CloseTransport(ANow, LCode, 0);
end;

procedure TQuicConnection.RefuseTls(ANow: TQuicInstant; ACode: UInt64);
begin
  // the connection's own code stands; the session is not asked why it ended
  CloseTransport(ANow, ACode, 0);
  FTls.Abort(SRefusedByConnection);
end;

procedure TQuicConnection.HandleClientHello(ANow: TQuicInstant);
var
  LBody, LLocal: TBytes;
  LParameters: TQuicTransportParameters;
  LVersions: TArray<UInt32>;
  LError: UInt64;
  LNegotiated: UInt32;
  LI: Int32;
begin
  if not FTls.TryGetPeerTransportParameters(LBody) then
  begin
    RefuseTls(ANow, TQuicTransportErrorCodes.CryptoErrorBase + AlertMissingExtension);
    Exit;
  end;
  if not TQuicTransportParameters.TryDecode(LBody, 0, System.Length(LBody), TQuicSide.Client,
    LParameters, LError) then
  begin
    RefuseTls(ANow, LError);
    Exit;
  end;
  LError := LParameters.CheckClientConnectionIds(FPeerScid);
  if LError = TQuicTransportErrorCodes.NoError then
    LError := LParameters.CheckClientVersionInformation(FOriginalVersion);
  if LError <> TQuicTransportErrorCodes.NoError then
  begin
    RefuseTls(ANow, LError);
    Exit;
  end;

  // the most preferred version the client also offers (RFC 9368 2.3)
  LNegotiated := FOriginalVersion;
  if LParameters.HasVersionInformation then
  begin
    LVersions := FEndpointConfig.SupportedVersions;
    for LI := 0 to System.Length(LVersions) - 1 do
      if LParameters.VersionInformation.Offers(LVersions[LI]) then
      begin
        LNegotiated := LVersions[LI];
        Break;
      end;
  end;
  if LNegotiated <> FVersion then
  begin
    FOriginalInitial.Version := FOriginalVersion;
    FOriginalInitial.PacketKey := FSpaces[TQuicPacketSpace.Initial].ReadKey;
    FOriginalInitial.HeaderKey := FSpaces[TQuicPacketSpace.Initial].ReadHeaderKey;
    FVersion := LNegotiated;
    InstallInitialKeys(LNegotiated);
  end;
  TraceVersion(ANow, LNegotiated, nil);
  LLocal := BuildLocalParameters(LNegotiated).Encode(TQuicSide.Server);
  TraceParameters(ANow, True, LLocal);
  FServerName := FTlsServer.ServerName;
  FTlsServer.ContinueAfterClientHello(LNegotiated, LLocal);
  // a selection failure happens inside the continue
  if CheckTlsFailure(ANow) then
    Exit;
  // the keys of accepted 0-RTT are among the outputs drained next
  FEarlyDecided := True;
  ApplyPeerParameters(ANow, LParameters, LBody);
end;

procedure TQuicConnection.AcceptServerParameters(ANow: TQuicInstant; const ABody: TBytes);
var
  LParameters: TQuicTransportParameters;
  LError: UInt64;
begin
  if not TQuicTransportParameters.TryDecode(ABody, 0, System.Length(ABody), TQuicSide.Server,
    LParameters, LError) then
  begin
    RefuseTls(ANow, LError);
    Exit;
  end;
  LError := LParameters.CheckServerConnectionIds(FOriginalDcid, FPeerScid, FRetryScid,
    FReceivedRetry);
  if LError = TQuicTransportErrorCodes.NoError then
    // after Version Negotiation the downgrade checks apply (RFC 9368 4)
    if FActedOnVn then
      LError := LParameters.CheckAfterVersionNegotiation(FEndpointConfig.SupportedVersions,
        FEndpointConfig.SupportedVersions, FOriginalVersion, FVersion)
    else
      LError := LParameters.CheckServerVersionInformation(FEndpointConfig.SupportedVersions,
        FOriginalVersion, FVersion);
  if LError <> TQuicTransportErrorCodes.NoError then
  begin
    RefuseTls(ANow, LError);
    Exit;
  end;
  if System.Length(FTls.NegotiatedApplicationProtocol) = 0 then
  begin
    RefuseTls(ANow, TQuicTransportErrorCodes.CryptoErrorBase + AlertNoApplicationProtocol);
    Exit;
  end;
  // a server that accepted 0-RTT keeps every limit it relied on (RFC 9000 7.4.1, RFC 9221 3)
  if (FEarlyData = TQuicEarlyDataState.Accepted) and
    TEarlyDataContext.ReducesLimit(FRemembered, LParameters) then
  begin
    RefuseTls(ANow, TQuicTransportErrorCodes.ProtocolViolation);
    Exit;
  end;
  ApplyPeerParameters(ANow, LParameters, ABody);
  // tickets received from now on keep the parameters, with the application's settings
  FTlsClient.SetResumptionData(TEarlyDataContext.Encode(FPeer, FResumptionSettings));
  AddEvent(TQuicConnectionEventKind.ResumptionDataWanted);
end;

procedure TQuicConnection.SetResumptionData(const AData: TBytes);
begin
  if FSide = TQuicSide.Server then
    raise EQuicInvalidOperationException.CreateRes(@SServerKeepsNoResumption);
  FResumptionSettings := System.Copy(AData);
  if FHasPeer then
    FTlsClient.SetResumptionData(TEarlyDataContext.Encode(FPeer, FResumptionSettings));
  MarkDirty;
end;

function TQuicConnection.OfferedResumptionData: TBytes;
var
  LParameters: TQuicTransportParameters;
  LSettings: TBytes;
begin
  Result := nil;
  if (FSide = TQuicSide.Client) and
    TEarlyDataContext.TryDecode(FTlsClient.OfferedResumptionData, LParameters, LSettings) then
    Result := LSettings;
end;

procedure TQuicConnection.ApplyPeerParameters(ANow: TQuicInstant;
  const AParameters: TQuicTransportParameters; const ABody: TBytes);
begin
  FPeer := AParameters;
  FHasPeer := True;
  if AParameters.HasStatelessResetToken then
  begin
    FIds.SetRemoteInitialToken(AParameters.StatelessResetToken);
    FIdsChanged := True;
  end;
  if AParameters.HasPreferredAddress then
    FIds.AddPreferred(AParameters.PreferredAddress.ConnectionId,
      AParameters.PreferredAddress.StatelessResetToken);
  AnnounceResetTokens;
  // a client whose 0-RTT goes on keeps the limits its ticket remembered until the handshake
  // completes (RFC 9000 7.4.1)
  if not ClientSendsZeroRtt then
    ApplyPeerLimits;
  FLoss.Rtt.MaxAckDelay := AParameters.MaxAckDelay * 1000;
  ArmIdleTimer;
  TraceParameters(ANow, False, ABody);
end;

procedure TQuicConnection.ApplyPeerLimits;
begin
  FPeerLimitsApplied := True;
  FStreams.SetPeerLimits(FPeer);
  RefreshDatagramLimit;
end;

procedure TQuicConnection.DrainOutputs(ANow: TQuicInstant);
var
  LOutput: TQuicTlsOutput;
  LState: TPacketSpaceState;
begin
  while (FState in [TQuicConnectionState.Handshaking, TQuicConnectionState.Established]) and
    FTls.TryNextOutput(LOutput) do
    case LOutput.Kind of
      TQuicTlsOutputKind.HandshakeData:
        begin
          LState := FSpaces[SpaceOfLevel(LOutput.Level)];
          if LState <> nil then
            LState.Crypto.Append(LOutput.Data);
        end;
      TQuicTlsOutputKind.ReadSecret, TQuicTlsOutputKind.WriteSecret:
        InstallSecret(ANow, LOutput);
      TQuicTlsOutputKind.HandshakeComplete:
        OnHandshakeComplete(ANow);
    end;
end;

procedure TQuicConnection.InstallSecret(ANow: TQuicInstant; const AOutput: TQuicTlsOutput);
var
  LState: TPacketSpaceState;
  LPacketKey: IQuicPacketKey;
  LHeaderKey: IQuicHeaderKey;
  LError: UInt64;
  LDerived: Boolean;
begin
  // a server's protocol is chosen with its ServerHello, which every key from TLS follows, after
  // a HelloRetryRequest too; without one no handshake or application data is sent and no 0-RTT
  // is read (RFC 9001 8.1)
  if (FSide = TQuicSide.Server) and not FProtocolChecked then
  begin
    FProtocolChecked := True;
    if System.Length(FTls.NegotiatedApplicationProtocol) = 0 then
    begin
      RefuseTls(ANow, TQuicTransportErrorCodes.CryptoErrorBase + AlertNoApplicationProtocol);
      Exit;
    end;
    AddEvent(TQuicConnectionEventKind.HandshakeDataReady);
  end;
  if AOutput.Level = TQuicEncryptionLevel.EarlyData then
  begin
    InstallZeroRttSecret(ANow, AOutput);
    Exit;
  end;
  if AOutput.Kind = TQuicTlsOutputKind.ReadSecret then
  begin
    LError := FCryptoStreams.CheckReadSecret(AOutput.Level);
    if LError <> TQuicTransportErrorCodes.NoError then
    begin
      CloseTransport(ANow, LError, 0);
      Exit;
    end;
  end;
  // the 1-RTT keys are updated later, so they are kept with their secrets
  if AOutput.Level = TQuicEncryptionLevel.Application then
  begin
    if FKeyPhase = nil then
      FKeyPhase := TKeyPhaseState.Create(FCrypto, FVersion, AOutput.CipherSuite);
    if AOutput.Kind = TQuicTlsOutputKind.ReadSecret then
      LDerived := FKeyPhase.SetReadSecret(AOutput.Secret)
    else
      LDerived := FKeyPhase.SetWriteSecret(AOutput.Secret);
    LPacketKey := nil;
    LHeaderKey := nil;
  end
  else
    LDerived := TPacketKeyDerivation.FromTrafficSecret(FCrypto, FVersion, AOutput.CipherSuite,
      AOutput.Secret, LPacketKey, LHeaderKey);
  if not LDerived then
  begin
    CloseTransport(ANow, TQuicTransportErrorCodes.CryptoErrorBase + AlertHandshakeFailure, 0);
    Exit;
  end;
  FSuite := AOutput.CipherSuite;
  LState := FSpaces[SpaceOfLevel(AOutput.Level)];
  if LState = nil then
    Exit;
  if AOutput.Level = TQuicEncryptionLevel.Application then
  begin
    LState.SetReadKeys(FKeyPhase.ReadKey, FKeyPhase.ReadHeaderKey);
    LState.SetWriteKeys(FKeyPhase.WriteKey, FKeyPhase.WriteHeaderKey);
    // a client with 1-RTT keys sends no more 0-RTT (RFC 9001 4.9.3)
    if (FSide = TQuicSide.Client) and (AOutput.Kind = TQuicTlsOutputKind.WriteSecret) then
      DiscardZeroRttKeys(ANow);
  end
  else if AOutput.Kind = TQuicTlsOutputKind.ReadSecret then
    LState.SetReadKeys(LPacketKey, LHeaderKey)
  else
  begin
    LState.SetWriteKeys(LPacketKey, LHeaderKey);
    if (FSide = TQuicSide.Client) and (AOutput.Level = TQuicEncryptionLevel.Handshake) then
    begin
      FLoss.HasHandshakeKeys := True;
      UpdateLossTimer(ANow);
    end;
  end;
end;

procedure TQuicConnection.OnHandshakeComplete(ANow: TQuicInstant);
begin
  // RFC 9001 8.2
  if not FHasPeer then
  begin
    CloseTransport(ANow, TQuicTransportErrorCodes.CryptoErrorBase + AlertMissingExtension, 0);
    Exit;
  end;
  FHandshakeComplete := True;
  FState := TQuicConnectionState.Established;
  // the limits of the peer's parameters replace the remembered ones (RFC 9000 7.4.1)
  if not FPeerLimitsApplied then
    ApplyPeerLimits;
  RefreshDatagramLimit;
  AddEvent(TQuicConnectionEventKind.HandshakeComplete);
  ArmKeepAlive(ANow);
  // the server's handshake is confirmed at once (RFC 9001 4.1.2)
  if FSide = TQuicSide.Server then
  begin
    FHandshakeDonePending := True;
    ConfirmHandshake(ANow);
  end;
  TraceState(ANow, FState);
end;

procedure TQuicConnection.ConfirmHandshake(ANow: TQuicInstant);
begin
  FHandshakeConfirmed := True;
  FLoss.ConfirmHandshake;
  AddEvent(TQuicConnectionEventKind.HandshakeConfirmed);
  // RFC 9001 4.9.2
  DiscardSpace(ANow, TQuicPacketSpace.Handshake);
  RequestConnectionIds;
  SealNewTokens;
  if FSide = TQuicSide.Client then
    ChoosePreferred(ANow);
  UpdateLossTimer(ANow);
end;

procedure TQuicConnection.SealNewTokens;
var
  LI: Int32;
begin
  if FTokenCodec = nil then
    Exit;
  // only the client's address and the negotiated version go into a token (RFC 9000 8.1.3, RFC
  // 9369 5)
  for LI := 0 to NewTokenCount - 1 do
  begin
    FNewTokens[LI] := FTokenCodec.SealNewToken(FRandom, FPaths.Current.Remote, FVersion,
      FWallClock.NowUnixMillis);
    FNewTokensPending := FNewTokensPending or Byte(1 shl LI);
  end;
end;

procedure TQuicConnection.DiscardSpace(ANow: TQuicInstant; ASpace: TQuicPacketSpace);
begin
  if FSpaces[ASpace] = nil then
    Exit;
  ReleaseSpace(ASpace);
  FreeAndNil(FSpaces[ASpace]);
  if ASpace = TQuicPacketSpace.Initial then
  begin
    FOriginalInitial.PacketKey := nil;
    FOriginalInitial.HeaderKey := nil;
    FCandidate.PacketKey := nil;
    FCandidate.HeaderKey := nil;
  end;
  UpdateLossTimer(ANow);
  TraceKeys(TQuicTraceEventKind.KeyDiscarded, ANow, ASpace, TypeOfSpace(ASpace),
    TQuicTraceReason.None, 0);
end;

procedure TQuicConnection.CheckPark(ANow: TQuicInstant);
begin
  if FParked or (FTlsVerdict = nil) or not FTlsVerdict.Awaiting then
    Exit;
  FParked := True;
  FEverParked := True;
  ComputeParkDeadline(ANow);
  if FParkBudget.Bounded then
    FTimers.Arm(TQuicTimer.VerdictDeadline, FParkBudget.Deadline);
  AddEvent(TQuicConnectionEventKind.PeerCertificateReceived);
end;

procedure TQuicConnection.ComputeParkDeadline(ANow: TQuicInstant);
var
  LPto, LIdle, LConfigured, LGraceFloor, LWindow, LGrace, LBudget, LHeadroom: Int64;
  LIdleMs: UInt64;
begin
  // whole milliseconds, saturated at High(Int32); the handshake PTO without backoff
  LPto := Int64((FLoss.Rtt.PtoBase + 999) div 1000);
  LHeadroom := -1;
  LIdleMs := IdleTimeoutMs;
  if LIdleMs > 0 then
  begin
    if LIdleMs > UInt64(High(Int32)) then
      LIdle := High(Int32)
    else
      LIdle := Int64(LIdleMs);
    if LIdle < 3 * LPto then
      LIdle := 3 * LPto;
    LHeadroom := LIdle - LPto;
  end;
  LConfigured := Int64(FTlsVerdict.DeadlineMs);
  if LConfigured = 0 then
    LConfigured := Int64(FTransport.VerdictDeadlineMs);
  if LConfigured > High(Int32) then
    LConfigured := High(Int32);

  LGraceFloor := 1000;
  if (LConfigured > 0) and (LConfigured div 10 > LGraceFloor) then
    LGraceFloor := LConfigured div 10;
  if LConfigured > 0 then
  begin
    LWindow := LConfigured + LGraceFloor;
    if (LHeadroom >= 0) and (LHeadroom < LWindow) then
      LWindow := LHeadroom;
  end
  else
    LWindow := LHeadroom;
  if LWindow < 0 then
  begin
    FParkBudget := Default(TQuicPeerVerdictBudget);
    Exit;
  end;
  if LWindow > High(Int32) then
    LWindow := High(Int32);
  LGrace := LWindow div 2;
  if LGraceFloor < LGrace then
    LGrace := LGraceFloor;
  LBudget := LWindow - LGrace;
  if (LConfigured > 0) and (LConfigured < LBudget) then
    LBudget := LConfigured;
  FParkBudget.Bounded := True;
  FParkBudget.BudgetEnd := TQuicTimeMath.Add(ANow, UInt64(LBudget) * 1000);
  FParkBudget.Deadline := TQuicTimeMath.Add(ANow, UInt64(LWindow) * 1000);
end;

procedure TQuicConnection.ResolvePark(ANow: TQuicInstant; AAccept: Boolean; AAlert: Byte);
begin
  FParked := False;
  FTimers.Disarm(TQuicTimer.VerdictDeadline);
  if AAccept then
    FTlsVerdict.Accept
  else
    FTlsVerdict.Reject(AAlert);
  AfterTls(ANow);
  DriveTls(ANow);
  if not (FState in [TQuicConnectionState.Handshaking, TQuicConnectionState.Established]) then
    Exit;
  ReplayEarly(ANow);
  UpdateAmplification(ANow);
  UpdateAckTimer;
  UpdateLossTimer(ANow);
end;

function TQuicConnection.IgnoresPeer: Boolean;
begin
  Result := FDeaf or
    (FState in [TQuicConnectionState.Draining, TQuicConnectionState.Drained]);
end;

function TQuicConnection.IdleTimeoutMs: UInt64;
var
  LPeer: UInt64;
begin
  // the smaller of the two, where 0 means the other one (RFC 9000 10.1, 18.2)
  Result := FTransport.MaxIdleTimeoutMs;
  LPeer := 0;
  if FHasPeer and FPeer.HasMaxIdleTimeout then
    LPeer := FPeer.MaxIdleTimeout;
  if (Result = 0) or ((LPeer > 0) and (LPeer < Result)) then
    Result := LPeer;
end;

function TQuicConnection.PtoDuration: TQuicDuration;
begin
  Result := FLoss.Rtt.PtoBase + FLoss.Rtt.MaxAckDelay;
end;

procedure TQuicConnection.ArmIdleTimer;
var
  LMilliseconds: UInt64;
  LDuration: TQuicDuration;
begin
  LMilliseconds := IdleTimeoutMs;
  if LMilliseconds = 0 then
  begin
    FTimers.Disarm(TQuicTimer.Idle);
    Exit;
  end;
  if LMilliseconds > High(UInt64) div 1000 then
    LDuration := High(UInt64)
  else
    LDuration := LMilliseconds * 1000;
  // at least three probe timeouts (RFC 9000 10.1)
  if LDuration < 3 * PtoDuration then
    LDuration := 3 * PtoDuration;
  FTimers.Arm(TQuicTimer.Idle, TQuicTimeMath.Add(FIdleFrom, LDuration));
end;

procedure TQuicConnection.ArmKeepAlive(ANow: TQuicInstant);
begin
  if (FState = TQuicConnectionState.Established) and (FKeepAliveInterval > 0) then
    FTimers.Arm(TQuicTimer.KeepAlive,
      TQuicTimeMath.Add(ANow, FKeepAliveInterval));
end;

procedure TQuicConnection.UpdateLossTimer(ANow: TQuicInstant);
var
  LDeadline: TQuicInstant;
begin
  if not (FState in [TQuicConnectionState.Handshaking, TQuicConnectionState.Established]) then
    Exit;
  FLoss.SetTimer(ANow);
  if FLoss.TryGetTimer(LDeadline) then
    FTimers.Arm(TQuicTimer.LossDetection, LDeadline)
  else
    FTimers.Disarm(TQuicTimer.LossDetection);
end;

procedure TQuicConnection.UpdateAmplification(ANow: TQuicInstant);
var
  LBlocked: Boolean;
  LDeadline: TQuicInstant;
begin
  LBlocked := FPaths.Current.Allowance <= 0;
  if LBlocked = FLoss.AmplificationBlocked then
    Exit;
  FLoss.AmplificationBlocked := LBlocked;
  UpdateLossTimer(ANow);
  // a probe that came due while blocked runs now (RFC 9002 A.6)
  if (not LBlocked) and FLoss.TryGetTimer(LDeadline) and (LDeadline <= ANow) then
    RunLossTimeout(ANow);
end;

procedure TQuicConnection.UpdateAckTimer;
var
  LSpace: TQuicPacketSpace;
  LDeadline, LEarliest: TQuicInstant;
  LFound: Boolean;
begin
  LFound := False;
  LEarliest := 0;
  for LSpace := Low(TQuicPacketSpace) to High(TQuicPacketSpace) do
    // before the handshake completes only accepted 0-RTT is acknowledged in 1-RTT packets
    if (FSpaces[LSpace] <> nil) and ((LSpace <> TQuicPacketSpace.ApplicationData) or
      FHandshakeComplete or ((FSide = TQuicSide.Server) and (FZeroRttKey <> nil))) and
      FSpaces[LSpace].Ack.TryGetAckDeadline(LDeadline) and
      ((not LFound) or (LDeadline < LEarliest)) then
    begin
      LFound := True;
      LEarliest := LDeadline;
    end;
  if LFound then
    FTimers.Arm(TQuicTimer.Ack, LEarliest)
  else
    FTimers.Disarm(TQuicTimer.Ack);
end;

procedure TQuicConnection.RunLossTimeout(ANow: TQuicInstant);
var
  LOutcome: TLossOutcome;
begin
  LOutcome := FLoss.OnTimeout(ANow);
  if FLoss.LostBytes > 0 then
  begin
    NotifyLosses(ANow);
    Inc(FStats.CongestionEvents);
    FController.OnCongestionEvent(ANow, FLoss.LostSentAt, False, False, FLoss.LostBytes);
    FPacer.OnFlightReduced;
  end;
  if FLoss.RemovedCount > 0 then
  begin
    TrackMtuLosses(ANow);
    CheckBlackHole(ANow);
    ApplyRemoved(ANow, LOutcome.ProbeSpace);
  end;
  if LOutcome.ProbeCount > 0 then
  begin
    Inc(FStats.ProbeTimeouts);
    // a path that drops what is marked loses the probes too: the timeout event decides, and
    // the validator counts them in a row itself, since a client keeps the backoff of the loss
    // detector until the server has validated its address (RFC 9002 6.2.1)
    FEcn.OnProbeTimeout;
    if FSink <> nil then
      TraceEcn(ANow);
    if FSpaces[LOutcome.ProbeSpace] <> nil then
      AssignProbes(LOutcome.ProbeSpace, LOutcome.ProbeCount);
  end;
  if (FSink <> nil) and ((FLoss.RemovedCount > 0) or (LOutcome.ProbeCount > 0)) then
    TraceMetrics(ANow, LOutcome.ProbeSpace);
  UpdateLossTimer(ANow);
end;

procedure TQuicConnection.AssignProbes(ASpace: TQuicPacketSpace; ACount: Int32);
var
  LOther: TQuicPacketSpace;
begin
  // lost handshake data of the other space goes in one of the probes (RFC 9002 6.2.4): the
  // window may never open for it, since the peer acknowledges nothing here before it has it
  for LOther := TQuicPacketSpace.Initial to TQuicPacketSpace.Handshake do
    if (LOther <> ASpace) and (ACount > 1) and (FSpaces[LOther] <> nil) and
      FSpaces[LOther].Crypto.HasPending then
    begin
      FSpaces[LOther].Probes := 1;
      Dec(ACount);
    end;
  FSpaces[ASpace].Probes := ACount;
end;

procedure TQuicConnection.RequeueOutstanding(ASpace: TQuicPacketSpace);
var
  LState: TPacketSpaceState;
  LFrames: TSentFrames;
  LI: Int32;
begin
  // a probe carries what is still unacknowledged (RFC 9002 6.2.4)
  LState := FSpaces[ASpace];
  for LI := 1 to LState.Sent.Capacity do
    if LState.Sent.TryGet(UInt64(LI), LFrames) then
    begin
      if LFrames.CryptoLength > 0 then
        LState.Crypto.Requeue(LFrames.CryptoOffset, LFrames.CryptoLength);
      FHandshakeDonePending := FHandshakeDonePending or LFrames.HandshakeDone;
    end;
end;

procedure TQuicConnection.RequeueOldestStreams;
var
  LState: TPacketSpaceState;
  LFrames, LOldest: TSentFrames;
  LI: Int32;
begin
  // a probe without new data repeats the oldest stream frames (RFC 9002 6.2.4)
  LState := FSpaces[TQuicPacketSpace.ApplicationData];
  LOldest := nil;
  for LI := 1 to LState.Sent.Capacity do
    if LState.Sent.TryGet(UInt64(LI), LFrames) and (LFrames.StreamCount > 0) and
      ((LOldest = nil) or (LFrames.PacketNumber < LOldest.PacketNumber)) then
      LOldest := LFrames;
  if LOldest <> nil then
    for LI := 0 to LOldest.StreamCount - 1 do
      FStreams.OnLost(LOldest.Stream(LI));
end;

procedure TQuicConnection.HandleTimeout(ANow: TQuicInstant);
begin
  if FState = TQuicConnectionState.Drained then
    Exit;
  try
    ProcessTimeout(ANow);
  except
    ConvertFault(ANow);
  end;
end;

procedure TQuicConnection.ProcessTimeout(ANow: TQuicInstant);
var
  LError: TQuicConnectionError;
begin
  if FTimers.IsExpired(TQuicTimer.Close, ANow) then
  begin
    EnterDrained(ANow);
    Exit;
  end;
  if not (FState in [TQuicConnectionState.Handshaking, TQuicConnectionState.Established]) then
    Exit;
  // a call that finds both the verdict deadline and the idle timeout expired rejects the park
  // and closes with its alert, never silently
  if FTimers.IsExpired(TQuicTimer.VerdictDeadline, ANow) then
  begin
    FTimers.Disarm(TQuicTimer.VerdictDeadline);
    if FParked then
      ResolvePark(ANow, False, AlertCertificateUnknown);
    if not (FState in [TQuicConnectionState.Handshaking,
      TQuicConnectionState.Established]) then
      Exit;
  end;
  // the idle timeout closes silently (RFC 9000 10.1)
  if FTimers.IsExpired(TQuicTimer.Idle, ANow) then
  begin
    LError := Default(TQuicConnectionError);
    LError.Kind := TQuicConnectionErrorKind.IdleTimeout;
    FError := LError;
    EnterDrained(ANow);
    Exit;
  end;
  if FTimers.IsExpired(TQuicTimer.KeyDiscard, ANow) then
  begin
    FTimers.Disarm(TQuicTimer.KeyDiscard);
    FKeyPhase.DiscardPrevious;
    TraceKeys(TQuicTraceEventKind.KeyDiscarded, ANow, TQuicPacketSpace.ApplicationData,
      TQuicPacketType.OneRtt, TQuicTraceReason.PreviousKeyPhase, FKeyGeneration - 1);
  end;
  if FTimers.IsExpired(TQuicTimer.LossDetection, ANow) then
    RunLossTimeout(ANow);
  if FTimers.IsExpired(TQuicTimer.PathValidation, ANow) then
  begin
    FTimers.Disarm(TQuicTimer.PathValidation);
    // the challenge of the path left times out and fails (RFC 9000 9.3.3)
    FPaths.StopExpiredPrevious(ANow);
    FailExpiredProbes(ANow);
    if FPaths.Current.Validation.IsExpired(ANow) then
      FailPathValidation(ANow);
    if not (FState in [TQuicConnectionState.Handshaking, TQuicConnectionState.Established]) then
      Exit;
    DropLeftPath(ANow);
    // a retry that came due is sent by the next poll, which sets the timer again
    ArmPathTimer(ANow);
  end;
  if FTimers.IsExpired(TQuicTimer.MutePath, ANow) then
  begin
    FTimers.Disarm(TQuicTimer.MutePath);
    // nothing can be sent on the current path, a CONNECTION_CLOSE included (RFC 9000 9)
    if CurrentPathMute then
    begin
      EndWithoutViablePath(ANow);
      Exit;
    end;
  end;
  if FTimers.IsExpired(TQuicTimer.KeepAlive, ANow) then
  begin
    FPingPending := True;
    ArmKeepAlive(ANow);
  end;
  // PollTransmit finds the acknowledgment or the pacing release due
  if FTimers.IsExpired(TQuicTimer.Ack, ANow) then
    FTimers.Disarm(TQuicTimer.Ack);
  if FTimers.IsExpired(TQuicTimer.Pacing, ANow) then
    FTimers.Disarm(TQuicTimer.Pacing);
end;

function TQuicConnection.NextTimeout(out ADeadline: TQuicInstant): Boolean;
begin
  Result := FTimers.TryGetNext(ADeadline);
end;

function TQuicConnection.OffPathOwed(ANow: TQuicInstant): Boolean;
begin
  // whether a path that is not the current one may be owed a datagram, for BuildPathDatagram
  // to decide: a response on a path of its own, or on the previous, or its challenge
  Result := (FPaths.Count > 1) or
    ((FPaths.Previous <> nil) and
    (FPaths.Previous.Validation.WantsChallenge(ANow) or FPaths.Previous.HasResponse));
end;

function TQuicConnection.PollTransmit(ANow: TQuicInstant; AMaxDatagrams: Int32;
  const ABuffer: TBytes; ABufferOffset, ACapacity: Int32;
  out ATransmit: TQuicTransmit): Boolean;
var
  LSize: Int32;
  LLocal, LRemote: TQuicAddress;
  LCurrent: TQuicPath;
  LDeferred: TQuicInstant;
begin
  if (AMaxDatagrams < 1) or (ABufferOffset < 0) or (ACapacity < MinUdpPayloadSize) or
    (Int64(ABufferOffset) + ACapacity > System.Length(ABuffer)) then
    raise EQuicArgumentException.CreateResFmt(@SSmallBuffer, [MinUdpPayloadSize]);
  ATransmit := Default(TQuicTransmit);
  FOutEcn := TQuicEcn.NotEct;
  try
    // what another path is owed goes first, in a datagram of its own (RFC 9000 8.2.2)
    Result := OffPathOwed(ANow) and
      BuildPathDatagram(ANow, ABuffer, ABufferOffset, LSize, LLocal, LRemote);
    if not Result then
    begin
      LCurrent := FPaths.Current;
      LLocal := LCurrent.Local;
      LRemote := LCurrent.Remote;
      // a probe for a larger datagram size takes its turn before the data
      LDeferred := High(TQuicInstant);
      Result := MtuProbeDue(ANow) and
        BuildMtuProbe(ANow, ABuffer, ABufferOffset, ACapacity, LSize, LDeferred);
      if not Result then
      begin
        Result := BuildDatagram(ANow, ABuffer, ABufferOffset, ACapacity, LSize);
        // building a datagram disarms the pacing timer, so a probe that is still
        // held is waited for from here
        if (not Result) and (LDeferred <> High(TQuicInstant)) then
          FTimers.Arm(TQuicTimer.Pacing, LDeferred);
      end;
    end;
    if Result then
    begin
      ATransmit.Remote := LRemote;
      ATransmit.Local := LLocal;
      ATransmit.Ecn := FOutEcn;
      ATransmit.Size := LSize;
      Inc(FStats.DatagramsSent);
      Inc(FStats.BytesSent, UInt64(LSize));
    end;
  except
    Result := False;
    ConvertFault(ANow);
  end;
end;

function TQuicConnection.NextGreaseBit: Boolean;
var
  LIndex: Int32;
begin
  if FGreaseBitsLeft = 0 then
  begin
    FRandom.Fill(FGreaseBits, 0, GreaseBitBytes);
    FGreaseBitsLeft := GreaseBitBytes * 8;
  end;
  // the bits of a byte are used from the lowest
  LIndex := GreaseBitBytes * 8 - FGreaseBitsLeft;
  Dec(FGreaseBitsLeft);
  Result := ((FGreaseBits[LIndex shr 3] shr (LIndex and 7)) and 1) = 1;
end;

procedure TQuicConnection.PreparePacketParameters(ASpace: TQuicPacketSpace; APath: TQuicPath);
var
  LState: TPacketSpaceState;
begin
  LState := FSpaces[ASpace];
  FPacketParameters.PacketType := TypeOfSpace(ASpace);
  FPacketParameters.Version := FVersion;
  FPacketParameters.Dcid := DestinationCid(APath);
  FPacketParameters.Scid := FLocalCid;
  if ASpace = TQuicPacketSpace.Initial then
    FPacketParameters.Token := FToken
  else
    FPacketParameters.Token := nil;
  FPacketParameters.PacketKey := LState.WriteKey;
  FPacketParameters.HeaderKey := LState.WriteHeaderKey;
  FPacketParameters.PacketNumber := FLoss.NextPacketNumber[ASpace];
  FPacketParameters.PacketNumberLength := TPacketNumber.EncodedLength(
    FPacketParameters.PacketNumber, FLoss.LargestAcked[ASpace], FLoss.HasLargestAcked[ASpace]);
  FPacketParameters.KeyPhase := (ASpace = TQuicPacketSpace.ApplicationData) and
    (FKeyPhase <> nil) and FKeyPhase.KeyPhase;
  // before the handshake completes a client's application data goes in 0-RTT packets, in the
  // first version (RFC 9369 4.1)
  if (ASpace = TQuicPacketSpace.ApplicationData) and ClientSendsZeroRtt then
  begin
    FPacketParameters.PacketType := TQuicPacketType.ZeroRtt;
    FPacketParameters.Version := FOriginalVersion;
    FPacketParameters.PacketKey := FZeroRttKey;
    FPacketParameters.HeaderKey := FZeroRttHeaderKey;
  end;
  FPacketParameters.QuicBit := True;
  // an unpredictable bit once the peer accepts either value (RFC 9287 3.1)
  if FEndpointConfig.GreaseQuicBit and FHasPeer and FPeer.HasGreaseQuicBit then
    FPacketParameters.QuicBit := NextGreaseBit;
end;

function TQuicConnection.BuildDatagram(ANow: TQuicInstant; const ABuffer: TBytes;
  AOffset, ACapacity: Int32; out ASize: Int32): Boolean;
var
  LSendAck, LWantData, LSendData, LProbe, LResponse, LChallenge: array[TQuicPacketSpace] of Boolean;
  LSpace: TQuicPacketSpace;
  LTurn: Int32;
  LState: TPacketSpaceState;
  LPending: TPendingPacket;
  LMaxSize, LLimit, LPadTo: Int32;
  LAllowance, LWindow: Int64;
  LAnyData, LCwndBlocked, LPaced, LInitial, LInitialEliciting, LHandshake,
    LAckEliciting, LMarkable, LAnyProbe, LHasChallenge: Boolean;
  LChallengeData: UInt64;
  LRelease: TQuicInstant;
  LRtt: TQuicRttSnapshot;
begin
  ASize := 0;
  CheckKeyUsage(ANow);
  if (FState in [TQuicConnectionState.Draining, TQuicConnectionState.Drained]) or
    CurrentPathMute then
    Exit(False);
  // the size of the path, and no more than the host has room for
  LMaxSize := FPaths.Current.Mtu.Current;
  if LMaxSize > ACapacity then
    LMaxSize := ACapacity;
  LLimit := LMaxSize;
  // never more than three times what the unvalidated address sent (RFC 9000 8.1)
  LAllowance := FPaths.Current.Allowance;
  if LAllowance <= 0 then
    Exit(False);
  if LAllowance < LLimit then
    LLimit := Int32(LAllowance);
  if FState = TQuicConnectionState.Closing then
    Exit(BuildClose(ANow, ABuffer, AOffset, LLimit, ASize));
  LAnyData := False;
  for LSpace := Low(TQuicPacketSpace) to High(TQuicPacketSpace) do
  begin
    LState := FSpaces[LSpace];
    LSendAck[LSpace] := False;
    LWantData[LSpace] := False;
    LProbe[LSpace] := False;
    LSendData[LSpace] := False;
    LResponse[LSpace] := False;
    LChallenge[LSpace] := False;
    if LState = nil then
      Continue;
    if (LSpace = TQuicPacketSpace.ApplicationData) and not FHandshakeComplete then
    begin
      // a client sends 0-RTT; a server acknowledges it in 1-RTT packets (RFC 9000 12.3)
      if ClientSendsZeroRtt then
        LWantData[LSpace] := FPingPending or FStreams.HasPending or (FDatagramsOut.Count > 0)
      else if (FSide = TQuicSide.Server) and (FZeroRttKey <> nil) and
        (LState.WriteKey <> nil) then
        LSendAck[LSpace] := LState.Ack.IsAckDue(ANow);
      LAnyData := LAnyData or LWantData[LSpace];
      Continue;
    end;
    if LState.WriteKey = nil then
      Continue;
    LSendAck[LSpace] := LState.Ack.IsAckDue(ANow);
    LWantData[LSpace] := LState.Crypto.HasPending or
      ((LSpace = TQuicPacketSpace.ApplicationData) and
      (FHandshakeDonePending or FPingPending or FStreams.HasPending or
      FIds.HasPending or (FNewTokensPending <> 0) or (FDatagramsOut.Count > 0)));
    LProbe[LSpace] := LState.Probes > 0;
    // a response is never paced, and waits only for room in the window, as computed below, and
    // for the allowance of its path (RFC 9000 8.2.2)
    LResponse[LSpace] := (LSpace = TQuicPacketSpace.ApplicationData) and
      FPaths.Current.HasResponse;
    // a challenge of the path in validation is no more held than a probe (RFC 9000 9.4)
    LChallenge[LSpace] := (LSpace = TQuicPacketSpace.ApplicationData) and
      FPaths.Current.Validation.WantsChallenge(ANow);
    // a server cannot pad an Initial packet it has no allowance for (RFC 9000 14.1)
    if (LSpace = TQuicPacketSpace.Initial) and (LLimit < MinUdpPayloadSize) then
    begin
      LWantData[LSpace] := False;
      LProbe[LSpace] := False;
    end;
    LAnyData := LAnyData or LWantData[LSpace];
  end;
  // the probes of a timeout that repeats go in the smallest datagram: a path that drops the
  // larger ones would otherwise be sent nothing it can acknowledge (RFC 8899 4.3)
  LAnyProbe := LProbe[TQuicPacketSpace.Initial] or LProbe[TQuicPacketSpace.Handshake] or
    LProbe[TQuicPacketSpace.ApplicationData];
  if LAnyProbe and (FLoss.PtoCount >= SmallProbePto) and (LMaxSize > MinUdpPayloadSize) then
  begin
    LMaxSize := MinUdpPayloadSize;
    if LLimit > MinUdpPayloadSize then
      LLimit := MinUdpPayloadSize;
  end;

  // only packets in flight are held by the window and the pacer; probes by neither
  // (RFC 9002 7.5, 7.7)
  LWindow := FController.CongestionWindow;
  LCwndBlocked := FLoss.BytesInFlight + LMaxSize > LWindow;
  // a response is in flight as any packet is, and only a probe may exceed the window (RFC 9002
  // 7)
  LResponse[TQuicPacketSpace.ApplicationData] := LResponse[TQuicPacketSpace.ApplicationData] and
    ((not LCwndBlocked) or LProbe[TQuicPacketSpace.ApplicationData]);
  // a client pads a datagram with an Initial packet, which then counts in flight, so its
  // acknowledgment alone waits for room in the window too (RFC 9002 2, 7)
  if (FSide = TQuicSide.Client) and LCwndBlocked and not LAnyProbe then
    LSendAck[TQuicPacketSpace.Initial] := False;
  LPaced := False;
  FTimers.Disarm(TQuicTimer.Pacing);
  if LAnyData and not LCwndBlocked then
  begin
    LRtt := FLoss.Rtt.Snapshot;
    LRelease := FPacer.ReleaseTime(ANow, LMaxSize, LWindow, LRtt.Smoothed,
      FController.PacingRate(LRtt));
    if LRelease > ANow then
    begin
      LPaced := True;
      if LRelease <> High(TQuicInstant) then
        FTimers.Arm(TQuicTimer.Pacing, LRelease);
    end;
  end;
  // the window was left unused for lack of data (RFC 9002 7.8)
  FAppLimited := (not LAnyData) and (not LCwndBlocked);
  // the estimator marks the phase unless the data the application could not write is held back
  // by the credit of the peer, which is a limit of the network, not of the application
  // (draft-ietf-ccwg-bbr 4.1.1.3.1), or the controller asks for it (5.3.4.3)
  if (FAppLimited and not FStreams.HasShortWrite) or FController.HoldsAppLimited then
    FRate.OnAppLimited(FLoss.BytesInFlight);

  LMarkable := False;
  for LSpace := Low(TQuicPacketSpace) to High(TQuicPacketSpace) do
  begin
    LSendData[LSpace] := LProbe[LSpace] or
      (LWantData[LSpace] and (not LCwndBlocked) and (not LPaced));
    LMarkable := LMarkable or LSendData[LSpace];
  end;
  // nothing is marked while a path is being validated, nor in a datagram that answers a
  // challenge: they must get through a path that drops what is marked. A datagram that
  // elicits no acknowledgment is not marked either. Acknowledgments never start a probe
  // timeout, so a receive-only endpoint that is Capable behind a path that drops what is
  // marked could never suspend, its marked acknowledgments would be lost, and its peer would
  // stay suspended for good; one acknowledged long after proves nothing of the path either.
  // RFC 9000 13.4 requires no packet type to be marked, so this is stricter than it needs to
  // be. The decision is from what the spaces want (LSendData), not from what is written: a
  // datagram that ends up with nothing ack-eliciting can be marked, which is harmless, since
  // one that follows elicits. The three probe timeouts carry max_ack_delay
  // as RFC 9002 6.2.1 has it (RFC 9000 13.4.2)
  if LMarkable and (not FPaths.Current.Validation.Active) and
    not LResponse[TQuicPacketSpace.ApplicationData] then
  begin
    FOutEcn := FEcn.Codepoint(ANow, PtoDuration);
    if FSink <> nil then
      TraceEcn(ANow);
  end;

  FPacketizer.BeginDatagram(ABuffer, AOffset, LLimit);
  LInitial := False;
  LInitialEliciting := False;
  LHandshake := False;
  LAckEliciting := False;
  LHasChallenge := False;
  LChallengeData := 0;
  LPending := Default(TPendingPacket);
  for LTurn := 0 to Ord(High(TQuicPacketSpace)) do
  begin
    // 0-RTT follows the Initial packet and comes before Handshake (RFC 9000 12.2)
    LSpace := TQuicPacketSpace(LTurn);
    if ClientSendsZeroRtt and (LTurn > 0) then
      if LTurn = 1 then
        LSpace := TQuicPacketSpace.ApplicationData
      else
        LSpace := TQuicPacketSpace.Handshake;
    if not (LSendData[LSpace] or LSendAck[LSpace] or LResponse[LSpace] or
      LChallenge[LSpace]) then
      Continue;
    PreparePacketParameters(LSpace, FPaths.Current);
    if not FPacketizer.CanBegin(FPacketParameters) then
      Break;
    if FPacketizer.Open then
      SendPacket(ANow, LPending, ABuffer, 0, True);
    FPacketizer.BeginPacket(FPacketParameters);
    BeginPending(LSpace, LPending);
    LPending.ZeroRtt := FPacketParameters.PacketType = TQuicPacketType.ZeroRtt;
    WriteFrames(ANow, LSpace, LSendData[LSpace], LSendAck[LSpace], LProbe[LSpace],
      LResponse[LSpace], LChallenge[LSpace], not LCwndBlocked, LPending);
    LAckEliciting := LAckEliciting or LPending.AckEliciting;
    // the challenge may ride in any packet of the datagram
    if LPending.HasChallenge then
    begin
      LHasChallenge := True;
      LChallengeData := LPending.ChallengeData;
    end;
    if LSpace = TQuicPacketSpace.Initial then
    begin
      LInitial := True;
      LInitialEliciting := LPending.AckEliciting;
    end;
    LHandshake := LHandshake or (LSpace = TQuicPacketSpace.Handshake);
  end;
  if not FPacketizer.Open then
    Exit(False);

  // client datagrams with an Initial packet, and a server's with an ack-eliciting one, are
  // padded to 1200 bytes (RFC 9000 14.1), as are those with a PATH_RESPONSE (RFC 9000 8.2.2)
  // unless the allowance of the path is smaller, which they may not exceed
  LPadTo := 0;
  if (LPending.HasPathResponse and (LLimit >= MinUdpPayloadSize)) or
    (LInitial and ((FSide = TQuicSide.Client) or LInitialEliciting)) then
  begin
    // 1200 bytes, whatever size the path found (RFC 9000 14.1)
    LPadTo := LLimit;
    if LPadTo > MinUdpPayloadSize then
      LPadTo := MinUdpPayloadSize;
  end;
  SendPacket(ANow, LPending, ABuffer, LPadTo, True);
  ASize := FPacketizer.DatagramLength;
  FPaths.Current.OnDatagramSent(ASize);
  // an expanded challenge, once answered, shows that the path carries 1200 bytes (RFC 9000 8.2.1)
  if LHasChallenge then
  begin
    FPaths.Current.Validation.OnChallengeSent(ANow, LChallengeData,
      ASize >= MinUdpPayloadSize);
    ArmPathTimer(ANow);
  end;
  // the client's first Handshake packet ends the Initial keys (RFC 9001 4.9.1)
  if LHandshake and (FSide = TQuicSide.Client) then
    DiscardSpace(ANow, TQuicPacketSpace.Initial);
  UpdateAmplification(ANow);
  if LAckEliciting then
  begin
    UpdateLossTimer(ANow);
    // the first ack-eliciting packet since the last one received (RFC 9000 10.1)
    if not FSentSinceReceive then
    begin
      FSentSinceReceive := True;
      FIdleFrom := ANow;
      ArmIdleTimer;
    end;
    ArmKeepAlive(ANow);
  end;
  UpdateAckTimer;
  Result := True;
end;

procedure TQuicConnection.AckFields(ANow: TQuicInstant; ASpace: TQuicPacketSpace;
  out ADelay: UInt64; out ACounts: TQuicEcnCounts; out AHasCounts: Boolean);
begin
  ADelay := FSpaces[ASpace].Ack.AckDelay(ANow) shr FTransport.AckDelayExponent;
  // the counts are reported once any packet came marked (RFC 9000 13.4.1)
  ACounts := FSpaces[ASpace].Ack.EcnCounts;
  AHasCounts := (ACounts.Ect0 > 0) or (ACounts.Ect1 > 0) or (ACounts.Ce > 0);
end;

function TQuicConnection.AckRoomToKeep(ANow: TQuicInstant; ASpace: TQuicPacketSpace): Int32;
var
  LAck: TAckManager;
  LCounts: TQuicEcnCounts;
  LDelay: UInt64;
  LHasCounts: Boolean;
begin
  LAck := FSpaces[ASpace].Ack;
  AckFields(ANow, ASpace, LDelay, LCounts, LHasCounts);
  Result := TQuicFrameWriter.AckSize(LAck.Ranges, LAck.RangeCount, LDelay, LHasCounts,
    LCounts.Ect0, LCounts.Ect1, LCounts.Ce);
  if FPacketizer.Room - Result < MinDataRoom then
    Result := 0;
end;

procedure TQuicConnection.WriteAckFrame(ANow: TQuicInstant; ASpace: TQuicPacketSpace;
  var APending: TPendingPacket);
var
  LAck: TAckManager;
  LCounts: TQuicEcnCounts;
  LCount: Int32;
  LDelay: UInt64;
  LHasCounts: Boolean;
begin
  LAck := FSpaces[ASpace].Ack;
  LCount := LAck.RangeCount;
  AckFields(ANow, ASpace, LDelay, LCounts, LHasCounts);
  // the oldest ranges give way when they do not fit
  while (LCount > 0) and not FPacketizer.TryWriteAck(LAck.Ranges, LCount, LDelay, LHasCounts,
    LCounts.Ect0, LCounts.Ect1, LCounts.Ce) do
    Dec(LCount);
  if LCount = 0 then
    Exit;
  APending.HasAck := True;
  APending.AckedUpTo := LAck.Ranges[0].Largest;
  LAck.OnAckSent(ANow);
end;

procedure TQuicConnection.WriteStreamFrames(AKeepFree: Int32; var APending: TPendingPacket);
var
  LFrame: TQuicFrame;
  LData: TBytes;
  LSent: TStreamSent;
begin
  while FStreams.TryNextFrame(FPacketizer.Room - AKeepFree, LFrame, LData, LSent) do
  begin
    if not FPacketizer.TryWriteFrame(LData, LFrame) then
    begin
      FStreams.OnLost(LSent);
      Break;
    end;
    APending.Frames.AddStream(LSent);
    APending.AckEliciting := True;
  end;
end;

function TQuicConnection.PeerDatagramFrameSize: UInt64;
begin
  Result := 0;
  if FPeerLimitsApplied then
  begin
    if FPeer.HasMaxDatagramFrameSize then
      Result := FPeer.MaxDatagramFrameSize;
  end
  else if (FEarlyData in [TQuicEarlyDataState.Pending, TQuicEarlyDataState.Accepted]) and
    FRemembered.HasMaxDatagramFrameSize then
    Result := FRemembered.MaxDatagramFrameSize;
end;

function TQuicConnection.DatagramFrameLimit: UInt64;
begin
  // a client writes 0-RTT packets until its handshake completes, whatever it knows of the
  // peer; the limit only rises from there, and rejecting 0-RTT ends it at once
  if ClientSendsZeroRtt then
    Result := MaxZeroRttDatagramFrameBytes
  else
    Result := UInt64(FPaths.Current.Mtu.Current - OneRttOverhead);
end;

procedure TQuicConnection.WriteDatagramFrames(AKeepFree: Int32;
  var APending: TPendingPacket);
var
  LFrame: TQuicFrame;
  LData: TBytes;
  LTaken: Boolean;
begin
  LTaken := False;
  while FDatagramsOut.TryPeek(LData) do
  begin
    LFrame := Default(TQuicFrame);
    LFrame.Kind := TQuicFrameKind.Datagram;
    LFrame.HasLength := True;
    LFrame.DataLength := System.Length(LData);
    // one that does not fit stays for the next packet, and a packet behind another in its
    // datagram, whose room is already used, may then carry only padding; a lost one is not sent
    // again (RFC 9221 5.2)
    // the first of the packet may take the room kept free: data comes first
    if LTaken and
      (TQuicFrameWriter.EncodedSize(LData, LFrame) > FPacketizer.Room - AKeepFree) then
      Break;
    if not FPacketizer.TryWriteFrame(LData, LFrame) then
      Break;
    FDatagramsOut.TryPop(LData);
    APending.AckEliciting := True;
    LTaken := True;
  end;
  if LTaken and FDatagramsBlocked then
  begin
    FDatagramsBlocked := False;
    AddEvent(TQuicConnectionEventKind.DatagramsUnblocked);
  end;
end;

procedure TQuicConnection.ReceiveDatagram(const AData: TBytes; const AFrame: TQuicFrame);
var
  LCopy: TBytes;
  LWasEmpty: Boolean;
  LDropped: Int32;
begin
  LCopy := System.Copy(AData, AFrame.DataOffset, AFrame.DataLength);
  LWasEmpty := FDatagramsIn.Count = 0;
  // the oldest give way (RFC 9221 5.3); one larger than the whole queue is acknowledged and
  // dropped
  if FDatagramsIn.PushDroppingOldest(LCopy, LDropped) and LWasEmpty then
    AddEvent(TQuicConnectionEventKind.DatagramReceived);
end;

procedure TQuicConnection.DropOversizedDatagrams;
var
  LMax, LCount: Int32;
begin
  LCount := FDatagramsOut.Count;
  LMax := MaxSize;
  if LMax < 0 then
    FDatagramsOut.Clear
  else
    FDatagramsOut.DropLongerThan(LMax);
  Inc(FStats.DroppedOversizeDatagrams, UInt64(LCount - FDatagramsOut.Count));
  // room again, which the application waits to hear of when it was refused
  if FDatagramsBlocked and (FDatagramsOut.Count < LCount) then
  begin
    FDatagramsBlocked := False;
    AddEvent(TQuicConnectionEventKind.DatagramsUnblocked);
  end;
end;

procedure TQuicConnection.RefreshDatagramLimit;
var
  LOld, LNew: Int32;
begin
  LNew := MaxSize;
  if LNew = FDatagramLimit then
    Exit;
  LOld := FDatagramLimit;
  FDatagramLimit := LNew;
  // DATAGRAM frames cannot be fragmented (RFC 9221 5): what no longer fits is dropped for good
  DropOversizedDatagrams;
  // a limit that comes or goes is told by the events of what changed it
  if (LOld >= 0) and (LNew >= 0) then
    AddEvent(TQuicConnectionEventKind.DatagramSizeChanged);
end;

function TQuicConnection.PathCeiling(const ARemote: TQuicAddress): Int32;
begin
  Result := FPathMtu.MaxPayloadFor(ARemote);
  // RFC 9000 14: the peer's max_udp_payload_size may be an additional limit; it is at least 1200
  if FHasPeer and (FPeer.MaxUdpPayloadSize < UInt64(Result)) then
    Result := Int32(FPeer.MaxUdpPayloadSize);
end;

function TQuicConnection.MtuProbeDue(ANow: TQuicInstant): Boolean;
begin
  // DPLPMTUD may begin once the handshake is complete (RFC 9000 14.3.1); confirmation is
  // stricter, so that no probe competes with the retransmission of handshake data
  Result := FHandshakeConfirmed and (FState = TQuicConnectionState.Established) and
    (not CurrentPathMute) and FPaths.Current.Mtu.CanSearch(ANow);
end;

function TQuicConnection.BuildMtuProbe(ANow: TQuicInstant; const ABuffer: TBytes;
  AOffset, ACapacity: Int32; out ASize: Int32; out ADeferred: TQuicInstant): Boolean;
var
  LMtu: TPathMtu;
  LState: TPacketSpaceState;
  LCurrent: TQuicPath;
  LPending: TPendingPacket;
  LFrame: TQuicFrame;
  LRtt: TQuicRttSnapshot;
  LWindow: Int64;
  LRelease: TQuicInstant;
  LSpace: TQuicPacketSpace;
  LProbe: Int32;
begin
  ASize := 0;
  ADeferred := High(TQuicInstant);
  Result := False;
  LState := FSpaces[TQuicPacketSpace.ApplicationData];
  if (LState = nil) or (LState.WriteKey = nil) then
    Exit;
  LCurrent := FPaths.Current;
  // a validated path with no validation under way: nothing is gained from a path that is still
  // to be found fit for use, and the probe is no answer to a challenge
  if (not LCurrent.Validated) or LCurrent.Validation.Active then
    Exit;
  // what is owed comes first: an answer to a challenge, a probe timeout, handshake data
  if LCurrent.HasResponse or FHandshakeDonePending then
    Exit;
  for LSpace := Low(TQuicPacketSpace) to High(TQuicPacketSpace) do
    if (FSpaces[LSpace] <> nil) and ((FSpaces[LSpace].Probes > 0) or
      FSpaces[LSpace].Crypto.HasPending) then
      Exit;
  CheckKeyUsage(ANow);
  if FState <> TQuicConnectionState.Established then
    Exit;
  LMtu := LCurrent.Mtu;
  if not LMtu.TryNextProbe(ANow, PathCeiling(LCurrent.Remote), LProbe) then
    Exit;
  // the room of this poll is no limit of the path: a probe that does not fit waits for a poll
  // that has the room
  if LProbe > ACapacity then
    Exit;
  // a probe is in flight and takes the window (RFC 9000 14.4)
  LWindow := FController.CongestionWindow;
  if FLoss.BytesInFlight + LProbe > LWindow then
    Exit;
  LRtt := FLoss.Rtt.Snapshot;
  LRelease := FPacer.ReleaseTime(ANow, LProbe, LWindow, LRtt.Smoothed,
    FController.PacingRate(LRtt));
  if LRelease > ANow then
  begin
    ADeferred := LRelease;
    Exit;
  end;
  PreparePacketParameters(TQuicPacketSpace.ApplicationData, FPaths.Current);
  FPacketizer.BeginDatagram(ABuffer, AOffset, LProbe);
  if not FPacketizer.CanBegin(FPacketParameters) then
    Exit;
  FPacketizer.BeginPacket(FPacketParameters);
  BeginPending(TQuicPacketSpace.ApplicationData, LPending);
  LPending.MtuProbe := True;
  // a PING and then padding, alone in its datagram (RFC 9000 14.4): no acknowledgment rides on
  // a packet that the network may well drop
  LFrame := Default(TQuicFrame);
  LFrame.Kind := TQuicFrameKind.Ping;
  FPacketizer.TryWriteFrame(nil, LFrame);
  LPending.AckEliciting := True;
  FAckOnlyRun := 0;
  FLastAckElicitingSentAt := ANow;
  SendPacket(ANow, LPending, ABuffer, LProbe, True);
  ASize := FPacketizer.DatagramLength;
  LMtu.OnProbeSent(LProbe);
  FPaths.Current.OnDatagramSent(ASize);
  UpdateLossTimer(ANow);
  if not FSentSinceReceive then
  begin
    FSentSinceReceive := True;
    FIdleFrom := ANow;
    ArmIdleTimer;
  end;
  ArmKeepAlive(ANow);
  UpdateAckTimer;
  Result := True;
end;

procedure TQuicConnection.TraceMtu(ANow: TQuicInstant; AOld, ANew: Int32; ADone: Boolean);
var
  LEvent: TQuicTraceEvent;
begin
  if FSink = nil then
    Exit;
  LEvent := NewEvent(TQuicTraceEventKind.MtuUpdated, ANow, TQuicPacketSpace.ApplicationData);
  LEvent.OldMtu := AOld;
  LEvent.NewMtu := ANew;
  LEvent.MtuSearchDone := ADone;
  Trace(LEvent);
end;

procedure TQuicConnection.ApplyDatagramSize(ANow: TQuicInstant; AOld: Int32;
  ATellController: Boolean);
var
  LMtu: TPathMtu;
begin
  LMtu := FPaths.Current.Mtu;
  // the window does not grow with the size; the controllers keep it at least the minimum of the
  // new size, and restart it when the size falls before any congestion event (RFC 9002 7.2)
  if ATellController then
    FController.OnMaxUdpPayloadSizeChanged(LMtu.Current);
  FPacer.OnMaxUdpPayloadSizeChanged(LMtu.Current);
  if LMtu.Current <> AOld then
    TraceMtu(ANow, AOld, LMtu.Current, LMtu.SearchDone);
  RefreshDatagramLimit;
  MarkDirty;
end;

procedure TQuicConnection.TrackMtuLosses(ANow: TQuicInstant);
var
  LMtu: TPathMtu;
  LPacket: TSentPacket;
  LI: Int32;
  LWasDone: Boolean;
begin
  LMtu := FPaths.Current.Mtu;
  if LMtu.Phase = TPathMtuPhase.Disabled then
    Exit;
  for LI := 0 to FLoss.RemovedCount - 1 do
  begin
    LPacket := FLoss.Removed(LI);
    // what was sent on a path left says nothing of this one
    if (LPacket.PathGeneration <> FLoss.PathGeneration) or LPacket.OffPath then
      Continue;
    if LPacket.MtuProbe then
    begin
      LWasDone := LMtu.SearchDone;
      LMtu.OnProbeLost(ANow, PathCeiling(FPaths.Current.Remote));
      // a search that ends with the size it has is told as well
      if (not LWasDone) and LMtu.SearchDone then
        TraceMtu(ANow, LMtu.Current, LMtu.Current, True);
    end
    else if LPacket.InFlight and (LPacket.Size > TPathMtu.Floor) then
      LMtu.OnLargeLost(LPacket.TimeSent);
  end;
end;

procedure TQuicConnection.TrackMtuAcked(ANow: TQuicInstant; const APacket: TSentPacket);
var
  LMtu: TPathMtu;
  LOld: Int32;
begin
  LMtu := FPaths.Current.Mtu;
  if (LMtu.Phase = TPathMtuPhase.Disabled) or
    (APacket.PathGeneration <> FLoss.PathGeneration) or APacket.OffPath then
    Exit;
  if APacket.MtuProbe then
  begin
    LOld := LMtu.Current;
    if LMtu.OnProbeAcked(ANow, PathCeiling(FPaths.Current.Remote)) then
      ApplyDatagramSize(ANow, LOld, True);
  end;
  LMtu.OnAcked(APacket.Size, APacket.TimeSent);
end;

procedure TQuicConnection.CheckBlackHole(ANow: TQuicInstant);
var
  LMtu: TPathMtu;
begin
  LMtu := FPaths.Current.Mtu;
  // decided once the acknowledgments of the frame are in: one that shows the size to pass
  // outweighs the losses it declares. Losses of large packets with a small one acknowledged are
  // also what congestion that drops the tail of a burst looks like: probes at the size in use
  // say which it is (RFC 8899 4.3)
  if LMtu.IsBlackHole then
    EnterBlackHole(ANow)
  else if LMtu.IsSuspect then
    LMtu.BeginConfirmation;
end;

procedure TQuicConnection.EnterBlackHole(ANow: TQuicInstant);
var
  LMtu: TPathMtu;
  LOld: Int32;
begin
  LMtu := FPaths.Current.Mtu;
  LOld := LMtu.Current;
  LMtu.OnBlackHole(ANow);
  ApplyDatagramSize(ANow, LOld, True);
end;

function TQuicConnection.InitialPto: TQuicDuration;
var
  LVariance: TQuicDuration;
begin
  // the probe timeout of a path that has no sample: a round trip of the initial value and a
  // variance of half of it (RFC 9002 6.2.2)
  LVariance := 4 * (FInitialRtt div 2);
  if LVariance < TRttEstimator.Granularity then
    LVariance := TRttEstimator.Granularity;
  Result := FInitialRtt + LVariance + FLoss.Rtt.MaxAckDelay;
end;

procedure TQuicConnection.BeginPathGeneration(ANow: TQuicInstant; AResetRtt: Boolean);
var
  LSpace: TQuicPacketSpace;
  LPacket: TSentPacket;
  LI: Int32;
begin
  // what was in flight on the path left no longer counts, and the packets of the new path start
  // from an empty window (RFC 9000 9.4). It has no probe timeout there, so an ack-eliciting
  // packet of the new path, which has one, is what gets it found lost (RFC 9002 6.2)
  if FLoss.BeginPathGeneration(FLoss.PathGeneration + 1, FInitialRtt, AResetRtt) then
    FPingPending := True;
  // a peer that keeps changing paths cannot make the connection remember without bound
  for LSpace := Low(TQuicPacketSpace) to High(TQuicPacketSpace) do
    if FSpaces[LSpace] <> nil then
    begin
      // forgotten rather than declared lost by a threshold of RFC 9002 6.1, so no loss is
      // traced; its mark is settled as that of a packet that will never be acknowledged
      FLoss.ShedReleased(LSpace);
      for LI := 0 to FLoss.RemovedCount - 1 do
      begin
        LPacket := FLoss.Removed(LI);
        if LPacket.EcnMark > 0 then
          FEcn.OnMarkedLost(LPacket.EcnMark);
        RepeatFrames(FSpaces[LSpace], LPacket.FramesHandle);
      end;
    end;
  if FSink <> nil then
    TraceEcn(ANow);
  FRate.OnFlightReleased(FLoss.BytesInFlight);
  FPacer.OnFlightReduced;
  UpdateLossTimer(ANow);
  UpdateAmplification(ANow);
end;

procedure TQuicConnection.ArmPathTimer(ANow: TQuicInstant);
var
  LDeadline: TQuicInstant;
  LHas: Boolean;
  LIndex: Int32;

  procedure Take(AOther: TQuicInstant);
  begin
    if (not LHas) or (AOther < LDeadline) then
      LDeadline := AOther;
    LHas := True;
  end;

  // a challenge that is due goes with the next poll, so only a later one needs the timer
  procedure TakeValidation(AValidation: TPathValidator);
  var
    LNext: TQuicInstant;
  begin
    if not AValidation.TryGetNextDeadline(LNext) then
      Exit;
    if LNext <= ANow then
      LNext := AValidation.ExpiryInstant;
    Take(LNext);
  end;

begin
  // the next retry or expiry of the validation of any path
  LHas := False;
  LDeadline := 0;
  for LIndex := 0 to FPaths.Count - 1 do
    TakeValidation(FPaths.Path(LIndex).Validation);
  if FPaths.Previous <> nil then
  begin
    TakeValidation(FPaths.Previous.Validation);
    // the instant the path left is given up
    if not FPaths.Current.Validation.Active then
      Take(TQuicTimeMath.Add(FReturnUntil, 1));
  end;
  if LHas then
    FTimers.Arm(TQuicTimer.PathValidation, LDeadline)
  else
    FTimers.Disarm(TQuicTimer.PathValidation);
end;

procedure TQuicConnection.GiveUpPath(APath: TQuicPath);
begin
  if APath = FPaths.Previous then
  begin
    FPaths.DropPrevious;
    FPreviousController := nil;
  end
  else
    FPaths.Remove(APath);
  ReleaseGivenUpCids;
  AnnounceResetTokens;
  MarkDirty;
end;

procedure TQuicConnection.AbandonPath(APath: TQuicPath);
begin
  if APath.Validation.Active then
    AddPathEvent(TQuicConnectionEventKind.PathValidationFailed, APath.Identity);
  GiveUpPath(APath);
end;

procedure TQuicConnection.FailExpiredProbes(ANow: TQuicInstant);
var
  LPath: TQuicPath;
  LIndex: Int32;
begin
  // the probes of a client, and of a server those at its preferred address
  for LIndex := FPaths.Count - 1 downto 1 do
  begin
    LPath := FPaths.Path(LIndex);
    if LPath.Validation.IsExpired(ANow) then
    begin
      AddPathEvent(TQuicConnectionEventKind.PathValidationFailed, LPath.Identity);
      GiveUpPath(LPath);
    end;
  end;
end;

procedure TQuicConnection.DropLeftPath(ANow: TQuicInstant);
begin
  if (FPaths.Previous <> nil) and (not FPaths.Current.Validation.Active) and
    (ANow > FReturnUntil) then
    GiveUpPath(FPaths.Previous);
end;

function TQuicConnection.RefusesPaths(out AResult: TQuicPathRequestResult): Boolean;
begin
  Result := True;
  if FSide <> TQuicSide.Client then
    AResult := TQuicPathRequestResult.NotClient
  else if not (FState in [TQuicConnectionState.Handshaking,
    TQuicConnectionState.Established]) then
    AResult := TQuicPathRequestResult.Closed
  else
  begin
    AResult := TQuicPathRequestResult.Started;
    Result := False;
  end;
end;

function TQuicConnection.Probe(ANow: TQuicInstant; const ALocal: TQuicAddress;
  out APath: TQuicPathId): TQuicPathRequestResult;
var
  LRemote: TQuicAddress;
  LPath: TQuicPath;
  LSequence: UInt64;
begin
  APath := 0;
  if RefusesPaths(Result) then
    Exit;
  if ALocal.Family = TQuicAddressFamily.None then
    raise EQuicArgumentException.CreateRes(@SNoLocalAddress);
  LRemote := FPaths.Current.Remote;
  // an IPv6 socket may reach an IPv4 server, as a dual-stack one does
  if (ALocal.Family = TQuicAddressFamily.IPv4) and not LRemote.IsIpv4 then
    raise EQuicArgumentException.CreateRes(@SLocalAddressFamily);
  // RFC 9000 9, and RFC 9000 18.2 for the parameter, which covers probes
  if not FHandshakeConfirmed then
    Exit(TQuicPathRequestResult.HandshakeNotConfirmed);
  // the parameter does not cover the preferred address (RFC 9000 18.2)
  if FPeer.HasDisableActiveMigration and not AtPreferred then
    Exit(TQuicPathRequestResult.MigrationDisabledByPeer);
  if ZeroLengthPeer then
    Exit(TQuicPathRequestResult.PeerUsesZeroLengthCid);
  // with no local address on the current path, its datagrams cannot be told from those of
  // another
  if FPaths.Current.Local.Family = TQuicAddressFamily.None then
    Exit(TQuicPathRequestResult.LocalAddressUnknown);
  try
    LPath := FPaths.Find(ALocal, LRemote);
    if LPath = FPaths.Current then
    begin
      APath := LPath.Id;
      Exit(TQuicPathRequestResult.AlreadyCurrent);
    end;
    if (LPath <> nil) and (LPath = FPaths.Previous) then
    begin
      APath := LPath.Id;
      // while the move is not validated, the path left is what the connection returns to
      if not FPaths.Current.Validated then
        Exit(TQuicPathRequestResult.AlreadyCurrent);
      if FPaths.Count > TConnectionPaths.MaxProbedPaths then
        Exit(TQuicPathRequestResult.TooManyPaths);
      // nothing is changed for a path that would be left with no ID to probe on
      if not EnsurePathCid(LPath) then
        Exit(TQuicPathRequestResult.NoConnectionId);
      // the application wants the path left for itself: it is probed, and kept until abandoned
      LPath := FPaths.Demote;
      FPreviousController := nil;
    end;
    if LPath = nil then
    begin
      if FPaths.Count > TConnectionPaths.MaxProbedPaths then
        Exit(TQuicPathRequestResult.TooManyPaths);
      // a connection ID that no other path has sent on (RFC 9000 9.5)
      if not FIds.TryReserveRemote(LSequence) then
        Exit(TQuicPathRequestResult.NoConnectionId);
      LPath := FPaths.Open(ALocal, LRemote);
      LPath.SetRemoteCid(LSequence);
      FIdsChanged := True;
    end
    else
    begin
      APath := LPath.Id;
      if LPath.Validation.Active then
        Exit(TQuicPathRequestResult.Started);
      if not EnsurePathCid(LPath) then
        Exit(TQuicPathRequestResult.NoConnectionId);
      LPath.Revalidate;
    end;
    APath := LPath.Id;
    ValidateProbe(ANow, LPath);
  except
    ConvertFault(ANow);
    Result := TQuicPathRequestResult.Closed;
  end;
end;

function TQuicConnection.Switch(ANow: TQuicInstant;
  APath: TQuicPathId): TQuicPathRequestResult;
var
  LPath: TQuicPath;
begin
  if RefusesPaths(Result) then
    Exit;
  LPath := FPaths.ById(APath);
  if LPath = nil then
    Exit(TQuicPathRequestResult.UnknownPath);
  if LPath = FPaths.Current then
    Exit(TQuicPathRequestResult.AlreadyCurrent);
  if FPreferredRemote.Family <> TQuicAddressFamily.None then
  begin
    if TConnectionPaths.SameAddress(LPath.Remote, FPreferredRemote) then
    begin
      // no data goes to the preferred address before it is validated (RFC 9000 9.6.1); the
      // connection moves there by itself then
      if (not AtPreferred) and not LPath.Validated then
        Exit(TQuicPathRequestResult.Started);
    end
    else if AtPreferred then
      Exit(TQuicPathRequestResult.ServerAddressLeft);
  end;
  if not EnsurePathCid(LPath) then
    Exit(TQuicPathRequestResult.NoConnectionId);
  try
    // the server follows a packet that is not a probe (RFC 9000 9.2, 9.3), so one goes at once
    FPingPending := True;
    MigratePath(ANow, LPath);
    ProbePreferred(ANow);
  except
    ConvertFault(ANow);
    Result := TQuicPathRequestResult.Closed;
  end;
end;

function TQuicConnection.Abandon(ANow: TQuicInstant;
  APath: TQuicPathId): TQuicPathRequestResult;
var
  LPath: TQuicPath;
begin
  if RefusesPaths(Result) then
    Exit;
  LPath := FPaths.ById(APath);
  if LPath = nil then
    Exit(TQuicPathRequestResult.UnknownPath);
  if LPath = FPaths.Current then
    Exit(TQuicPathRequestResult.AlreadyCurrent);
  try
    GiveUpPath(LPath);
    ArmPathTimer(ANow);
  except
    ConvertFault(ANow);
    Result := TQuicPathRequestResult.Closed;
  end;
end;

function TQuicConnection.Current: TQuicPathId;
begin
  Result := FPaths.Current.Id;
end;

function TQuicConnection.TryGetInfo(APath: TQuicPathId; out AInfo: TQuicPathInfo): Boolean;
var
  LPath: TQuicPath;
begin
  AInfo := Default(TQuicPathInfo);
  LPath := FPaths.ById(APath);
  Result := LPath <> nil;
  if not Result then
    Exit;
  AInfo.Id := APath;
  AInfo.Local := LPath.Local;
  AInfo.Remote := LPath.Remote;
  AInfo.MaxUdpPayloadSize := LPath.Mtu.Current;
  AInfo.Validated := LPath.Validated;
  if LPath = FPaths.Current then
    AInfo.Phase := TQuicPathPhase.Current
  else if LPath.Validated and not LPath.Validation.Active then
    AInfo.Phase := TQuicPathPhase.Validated
  else
    AInfo.Phase := TQuicPathPhase.Probing;
end;

function TQuicConnection.Count: Int32;
begin
  Result := FPaths.HeldCount;
end;

function TQuicConnection.IdAt(AIndex: Int32): TQuicPathId;
begin
  Result := FPaths.Held(AIndex).Id;
end;

function TQuicConnection.Paths: IQuicPaths;
begin
  Result := Self;
end;

procedure TQuicConnection.StartPathValidation(ANow: TQuicInstant; APto: TQuicDuration);
begin
  FPaths.Current.Validation.Start(ANow, TQuicTimeMath.Add(ANow, ValidationSpan(APto)), APto);
  ArmPathTimer(ANow);
end;

function TQuicConnection.ValidationSpan(APto: TQuicDuration): TQuicDuration;
begin
  // three times the larger of the probe timeouts of the path and of a new one (RFC 9000 8.2.4);
  // APto is that of the path left, taken before its estimate was given up
  Result := InitialPto;
  if APto > Result then
    Result := APto;
  Result := 3 * Result;
end;

procedure TQuicConnection.StartPreviousValidation(ANow: TQuicInstant; APto: TQuicDuration);
begin
  // the path left is challenged too, within the same time (RFC 9000 9.3.3, 8.2.4); the
  // validation of the path moved to may outlast it
  FPaths.Previous.Validation.Start(ANow,
    TQuicTimeMath.Add(ANow, ValidationSpan(APto)), APto);
end;

procedure TQuicConnection.MigratePath(ANow: TQuicInstant; APath: TQuicPath);
var
  LOutcome: TQuicMigrationOutcome;
  LFactory: ICongestionControllerFactory;
  LPto, LNewPto: TQuicDuration;
  LReturn: Boolean;
  LSaved: ICongestionController;
  LState: TRttState;
  LEcnFailed: Boolean;
  LLeft: TQuicPath;
  LSequence: UInt64;
  LKeep, LPreferred: Boolean;
  LOldSize, LPtoCount: Int32;
begin
  LReturn := APath = FPaths.Previous;
  LLeft := FPaths.Current;
  // The connection ID the path moved to sends to (RFC 9000 9.5): its own; or, when the peer
  // kept the destination connection ID of its packets and this side's local address is the same
  // (a NAT rebinding, or one that is undone), the one of the path left, which is the one case
  // in which an ID goes to a second address; or the next one the peer has not given to a path.
  // With none, the connection stays where it is until the peer gives one (RFC 9000 9.3). So
  // that it does, the IDs that can be spared are retired: that of the path left, when the path
  // the connection stays on is validated, and that of an idle probe, which has sent on it (each
  // refused packet retires one more, and the peer replaces each). A peer whose ID is empty has
  // it on every path (RFC 9000 5.1.1).
  LSequence := APath.RemoteCidSequence;
  LKeep := False;
  if ZeroLengthPeer then
    LSequence := 0
  else if not APath.HasRemoteCid then
  begin
    LKeep := LLeft.HasRemoteCid and
      TConnectionPaths.SameAddress(APath.Local, LLeft.Local) and
      (APath.LocalCidSequence = LLeft.LocalCidSequence);
    if LKeep then
      LSequence := LLeft.RemoteCidSequence
    else if not FIds.TryReserveRemote(LSequence) then
    begin
      // the peer sends from a third address: the path left is given up at once, and its ID is
      // retired on the current path while that one is known to reach the peer
      if (not LReturn) and LLeft.Validated and (FPaths.Previous <> nil) then
        GiveUpPath(FPaths.Previous);
      RetireIdleProbedCid;
      Exit;
    end;
  end;
  // a server moves to its preferred address over a path it has validated already (RFC 9000
  // 9.6.2), and has no doubt of the address the client leaves
  LPreferred := (FSide = TQuicSide.Server) and IsPreferredLocal(APath.Local) and
    not IsPreferredLocal(LLeft.Local);
  LPto := PtoDuration;
  // a probe in flight is not answered for the path left: its packets are of another generation
  LOldSize := LLeft.Mtu.Current;
  LLeft.Mtu.AbandonProbe;
  // the move may free the path left, which is not used after it
  if LReturn then
    FPaths.TryMigrateToPrevious(LOutcome)
  else
    FPaths.Migrate(APath, LOutcome);
  if LReturn then
  begin
    // back to the address left, which was validated moments ago: it stays so, with the
    // controller and the estimate it had, which is what an attacker's copy would cost it
    // otherwise (RFC 9000 9.3)
    FMovedIp := False;
    LSaved := FController;
    if FPreviousController <> nil then
      FController := FPreviousController
    else
    begin
      LFactory := FTransport.Congestion;
      FController := LFactory.CreateController(
        FPaths.Current.Mtu.Current);
    end;
    FPreviousController := nil;
    FLoss.Rtt.Save(LState);
    FLoss.Rtt.Restore(FPreviousRtt);
    LPtoCount := FLoss.PtoCount;
    FLoss.PtoCount := FPreviousPtoCount;
    LEcnFailed := FEcn.State = TQuicEcnState.Failed;
    FEcn.Revisit(FPreviousEcnFailed);
    // the path just left was validated, so it is kept in turn, with its state
    if LOutcome.ChallengePrevious then
    begin
      FPreviousController := LSaved;
      FPreviousRtt := LState;
      FPreviousPtoCount := LPtoCount;
      FPreviousEcnFailed := LEcnFailed;
    end;
    BeginPathGeneration(ANow, False);
  end
  else
  begin
    FMovedIp := FMovedIp or LOutcome.PeerIpChanged;
    // the controller and the estimate follow the IP address, not the port (RFC 9000 9.4); the
    // ones left stay for a revert
    if LOutcome.ChallengePrevious then
    begin
      FPreviousController := FController;
      FLoss.Rtt.Save(FPreviousRtt);
      FPreviousPtoCount := FLoss.PtoCount;
      FPreviousEcnFailed := FEcn.State = TQuicEcnState.Failed;
    end;
    if LOutcome.IpChanged then
    begin
      LFactory := FTransport.Congestion;
      FController := LFactory.CreateController(
        FPaths.Current.Mtu.Current);
      // the new address may treat the codepoints differently (RFC 9000 9.4)
      FEcn.Restart;
    end
    else
      FController := FController.Clone;
    BeginPathGeneration(ANow, LOutcome.IpChanged);
  end;
  ApplyDatagramSize(ANow, LOldSize, False);
  FPaths.Current.SetRemoteCid(LSequence);
  FIdsChanged := True;
  ReleaseGivenUpCids;
  AnnounceResetTokens;
  // a client moves to a path its probe has validated as it is, and keeps the validation of one
  // that runs; a server validates every other move (RFC 9000 9.3)
  if (not LReturn) and (not LPreferred) and ((FSide = TQuicSide.Server) or
    ((not FPaths.Current.Validated) and not FPaths.Current.Validation.Active)) then
  begin
    // an address that changed has no estimate: its challenges are spaced as the Initial packets
    // of a new connection are (RFC 9000 8.2.1, 9.4)
    LNewPto := LPto;
    if LOutcome.IpChanged and (LNewPto < InitialPto) then
      LNewPto := InitialPto;
    StartPathValidation(ANow, LNewPto);
  end;
  // the path left, when it was validated, is asked to answer too, so that a copy of the packet
  // from somewhere else gains nothing (RFC 9000 9.3.3); one kept from an earlier move stays
  if LOutcome.ChallengePrevious then
  begin
    // on a return no validation of the current path ends the previous one's; the address a
    // client left is the server's, which it has no doubt of
    if (not LReturn) and (not LPreferred) and (FSide = TQuicSide.Server) then
      StartPreviousValidation(ANow, LPto);
    FReturnUntil := TQuicTimeMath.Add(ANow, ValidationSpan(LPto));
  end;
  if LPreferred then
    SealMovedToken;
  ArmPathTimer(ANow);
  if FSink <> nil then
    TraceEcn(ANow);
  if FSide = TQuicSide.Server then
    AddPathEvent(TQuicConnectionEventKind.PeerMigrated, FPaths.Current.Identity)
  else
    AddPathEvent(TQuicConnectionEventKind.PathSwitched, FPaths.Current.Identity);
  MarkDirty;
end;

procedure TQuicConnection.EndWithoutViablePath(ANow: TQuicInstant);
var
  LError: TQuicConnectionError;
begin
  // the connection ends without a word (RFC 9000 9.3.2)
  LError := Default(TQuicConnectionError);
  LError.Kind := TQuicConnectionErrorKind.NoViablePath;
  FError := LError;
  EnterDrained(ANow);
end;

procedure TQuicConnection.FailPathValidation(ANow: TQuicInstant);
var
  LOldSize: Int32;
  LRestored: Boolean;
  LFailed: TQuicPathIdentity;
begin
  // taken now, as the revert frees the failed path
  LFailed := FPaths.Current.Identity;
  FPaths.Current.Validation.Stop;
  LOldSize := FPaths.Current.Mtu.Current;
  // nowhere to go back to
  if not FPaths.TryRevert then
  begin
    EndWithoutViablePath(ANow);
    Exit;
  end;
  FMovedIp := False;
  LRestored := FPreviousController <> nil;
  if LRestored then
    FController := FPreviousController;
  FPreviousController := nil;
  FLoss.Rtt.Restore(FPreviousRtt);
  FLoss.PtoCount := FPreviousPtoCount;
  FEcn.Revisit(FPreviousEcnFailed);
  if FSink <> nil then
    TraceEcn(ANow);
  BeginPathGeneration(ANow, False);
  // a controller that was not saved with the path is told its size
  ApplyDatagramSize(ANow, LOldSize, not LRestored);
  // the path that failed gives up its connection ID, and the one that is back goes on with its
  // own (RFC 9000 9.5). One that has none, because the peer retired it, takes a spare, never
  // the one of the path that failed, which has gone to another address. With no spare, nothing
  // this side can send would bring one: the peer gives another for each it sees retired, and
  // no retirement can leave
  EnsurePathCid(FPaths.Current);
  if CurrentPathMute then
  begin
    EndWithoutViablePath(ANow);
    Exit;
  end;
  FIdsChanged := True;
  ReleaseGivenUpCids;
  AnnounceResetTokens;
  // the server may have followed a client that now goes back
  if FSide = TQuicSide.Client then
    FPingPending := True;
  AddPathEvent(TQuicConnectionEventKind.PathValidationFailed, LFailed);
  AddPathEvent(TQuicConnectionEventKind.PathSwitched, FPaths.Current.Identity);
  // the preferred address is probed from where the client is now (RFC 9000 9.6.3)
  ProbePreferred(ANow);
  MarkDirty;
end;

function TQuicConnection.BuildPathDatagram(ANow: TQuicInstant; const ABuffer: TBytes;
  AOffset: Int32; out ASize: Int32; out ALocal, ARemote: TQuicAddress): Boolean;
var
  LPending: TPendingPacket;
  LFrame: TQuicFrame;
  LData: TBytes;
  LPath, LOther: TQuicPath;
  LLimit, LPadTo, LI: Int32;
  LAllowance: Int64;
  LPadded, LPrevious, LProbe, LChallenged: Boolean;
  LValue: UInt64;
begin
  LChallenged := False;
  ASize := 0;
  ALocal := Default(TQuicAddress);
  ARemote := Default(TQuicAddress);
  Result := False;
  if (FState <> TQuicConnectionState.Established) or (not FHandshakeComplete) or
    (FSpaces[TQuicPacketSpace.ApplicationData] = nil) or
    (FSpaces[TQuicPacketSpace.ApplicationData].WriteKey = nil) then
    Exit;
  // a path that is not current is owed its response, within what it has sent (RFC 9000 8.1)
  CheckKeyUsage(ANow);
  if FState <> TQuicConnectionState.Established then
    Exit;
  LPath := nil;
  for LI := 1 to FPaths.Count - 1 do
  begin
    LOther := FPaths.Path(LI);
    if (LPath = nil) and LOther.HasResponse and (LOther.Allowance >= MinPathDatagram) and
      EnsurePathCid(LOther) then
      LPath := LOther;
  end;
  if (LPath = nil) and (FPaths.Previous <> nil) and FPaths.Previous.HasResponse and
    EnsurePathCid(FPaths.Previous) then
    LPath := FPaths.Previous;
  // the address left is asked after the new one has been (RFC 9000 9.3.3 orders neither): a
  // path that moved by a rebinding has nobody at the old address, and its datagram, padded to
  // 1200 bytes, must not queue ahead of the challenge that matters. A challenge is owed to the
  // previous path only while a validation of the current path is under way, and a validation
  // starts with its challenge due at once (a stale count after Stop is reset by Start). A
  // path with no connection ID of its own to send to waits for one (RFC 9000 9.5).
  LPrevious := (LPath = nil) and (FPaths.Previous <> nil) and
    (FPaths.Current.Validation.SentCount > 0) and
    FPaths.Previous.Validation.WantsChallenge(ANow) and EnsurePathCid(FPaths.Previous);
  // a path a client has opened is asked whether the server receives there, and one at a
  // server's preferred address whether the client does (RFC 9000 9.6.2)
  LProbe := False;
  if (LPath = nil) and not LPrevious then
    for LI := 1 to FPaths.Count - 1 do
    begin
      LOther := FPaths.Path(LI);
      if (not LProbe) and LOther.Validation.WantsChallenge(ANow) and
        (LOther.Allowance >= MinPathDatagram) and EnsurePathCid(LOther) then
      begin
        LPath := LOther;
        LProbe := True;
      end;
    end;
  if (LPath = nil) and not LPrevious then
    Exit;
  LLimit := MinUdpPayloadSize;
  // the challenge of the previous path is held by no allowance
  if LPrevious then
    LPath := FPaths.Previous
  else
  begin
    LAllowance := LPath.Allowance;
    if LAllowance < LLimit then
      LLimit := Int32(LAllowance);
  end;
  // every path is sent to its own connection ID
  PreparePacketParameters(TQuicPacketSpace.ApplicationData, LPath);
  FPacketizer.BeginDatagram(ABuffer, AOffset, LLimit);
  if not FPacketizer.CanBegin(FPacketParameters) then
    Exit;
  FPacketizer.BeginPacket(FPacketParameters);
  BeginPending(TQuicPacketSpace.ApplicationData, LPending);
  LPending.OffPath := True;
  LData := nil;
  SetLength(LData, TPathValidator.ChallengeLength);
  LFrame := Default(TQuicFrame);
  LFrame.DataLength := TPathValidator.ChallengeLength;
  if LPrevious or LProbe then
  begin
    LFrame.Kind := TQuicFrameKind.PathChallenge;
    // unpredictable in every challenge (RFC 9000 8.2.1)
    FRandom.Fill(LData, 0, TPathValidator.ChallengeLength);
    if FPacketizer.TryWriteFrame(LData, LFrame) then
    begin
      LValue := TBinaryPrimitives.ReadUInt64BigEndian(LData, 0);
      LChallenged := True;
      LPending.AckEliciting := True;
    end;
  end
  else
  begin
    LFrame.Kind := TQuicFrameKind.PathResponse;
    // every challenge of the path is answered, as many in this datagram as it has room for;
    // what does not fit stays owed for the next (RFC 9000 8.2.2)
    while LPath.TryPeekResponse(LValue) do
    begin
      TBinaryPrimitives.WriteUInt64BigEndian(LData, 0, LValue);
      if not FPacketizer.TryWriteFrame(LData, LFrame) then
        Break;
      LPath.TryTakeResponse(LValue);
      LPending.AckEliciting := True;
    end;
  end;
  if not LPending.AckEliciting then
  begin
    // unreachable with MinPathDatagram of room; what is open is closed and nothing is sent
    FPacketizer.FinishPacket(0, LPadded);
    Exit;
  end;
  // 1200 bytes, unless the allowance is smaller, which it may not exceed (RFC 9000 8.2.1,
  // 8.2.2)
  LPadTo := 0;
  if LLimit = MinUdpPayloadSize then
    LPadTo := LLimit;
  SendPacket(ANow, LPending, ABuffer, LPadTo, True);
  ASize := FPacketizer.DatagramLength;
  ALocal := LPath.Local;
  ARemote := LPath.Remote;
  if not LPrevious then
    LPath.OnDatagramSent(ASize);
  if LChallenged then
  begin
    LPath.Validation.OnChallengeSent(ANow, LValue, ASize >= MinUdpPayloadSize);
    ArmPathTimer(ANow);
  end;
  UpdateLossTimer(ANow);
  if not FSentSinceReceive then
  begin
    FSentSinceReceive := True;
    FIdleFrom := ANow;
    ArmIdleTimer;
  end;
  ArmKeepAlive(ANow);
  AnnounceResetTokens;
  Result := True;
end;

procedure TQuicConnection.WriteControlFrames(var APending: TPendingPacket);
var
  LFrame: TQuicFrame;
  LIssued: TQuicIssuedConnectionId;
  LData: TBytes;
  LSequence: UInt64;
  LCount, LI: Int32;
begin
  while FIds.TryNextIssue(LIssued) do
  begin
    LCount := System.Length(LIssued.Cid);
    LData := TArrayUtilities.Concat(LIssued.Cid, LIssued.ResetToken);
    LFrame := Default(TQuicFrame);
    LFrame.Kind := TQuicFrameKind.NewConnectionId;
    LFrame.SequenceNumber := LIssued.Sequence;
    LFrame.ConnectionIdLength := LCount;
    LFrame.ResetTokenOffset := LCount;
    if not FPacketizer.TryWriteFrame(LData, LFrame) then
      Break;
    FIds.OnIssueSent(LIssued.Sequence);
    APending.Frames.AddNewConnectionId(LIssued.Sequence);
    APending.AckEliciting := True;
  end;
  while FIds.TryNextRetirement(LSequence) do
  begin
    LFrame := Default(TQuicFrame);
    LFrame.Kind := TQuicFrameKind.RetireConnectionId;
    LFrame.SequenceNumber := LSequence;
    if not FPacketizer.TryWriteFrame(nil, LFrame) then
      Break;
    FIds.OnRetirementSent(LSequence);
    APending.Frames.AddRetiredConnectionId(LSequence);
    APending.AckEliciting := True;
  end;
  for LI := 0 to NewTokenCount - 1 do
    if (FNewTokensPending and (1 shl LI)) <> 0 then
    begin
      LFrame := Default(TQuicFrame);
      LFrame.Kind := TQuicFrameKind.NewToken;
      LFrame.DataLength := System.Length(FNewTokens[LI]);
      if FPacketizer.TryWriteFrame(FNewTokens[LI], LFrame) then
      begin
        FNewTokensPending := FNewTokensPending and not Byte(1 shl LI);
        APending.Frames.NewTokens := APending.Frames.NewTokens or Byte(1 shl LI);
        APending.AckEliciting := True;
      end;
    end;
end;

procedure TQuicConnection.WriteFrames(ANow: TQuicInstant; ASpace: TQuicPacketSpace; ASendData,
  ASendAck, AProbe, AResponse, AChallenge, AWindowOpen: Boolean; var APending: TPendingPacket);
var
  LState: TPacketSpaceState;
  LFrame: TQuicFrame;
  LOffset: UInt64;
  LLength, LRoom, LKeepFree: Int32;
  LApplication, LAddAck: Boolean;
  LResponseData: TBytes;
  LResponseValue: UInt64;
begin
  LState := FSpaces[ASpace];
  LApplication := ASpace = TQuicPacketSpace.ApplicationData;
  if AProbe and not LState.Crypto.HasPending then
    RequeueOutstanding(ASpace);
  if AProbe and LApplication and not FStreams.HasPending then
    RequeueOldestStreams;

  // HANDSHAKE_DONE, an owed ACK, PATH_RESPONSE, CRYPTO, stream control, DATAGRAM, STREAM,
  // PING, then an ACK that is not owed
  if ASendData and LApplication and FHandshakeDonePending then
  begin
    LFrame := Default(TQuicFrame);
    LFrame.Kind := TQuicFrameKind.HandshakeDone;
    if FPacketizer.TryWriteFrame(nil, LFrame) then
    begin
      FHandshakeDonePending := False;
      APending.Frames.HandshakeDone := True;
      APending.AckEliciting := True;
    end;
  end;

  // the first thing to a new address, whatever else the datagram has to take (RFC 9000 8.2.1)
  if AChallenge and LApplication then
  begin
    // unpredictable in every challenge (RFC 9000 8.2.1)
    LResponseData := nil;
    SetLength(LResponseData, TPathValidator.ChallengeLength);
    FRandom.Fill(LResponseData, 0, TPathValidator.ChallengeLength);
    LFrame := Default(TQuicFrame);
    LFrame.Kind := TQuicFrameKind.PathChallenge;
    LFrame.DataLength := TPathValidator.ChallengeLength;
    if FPacketizer.TryWriteFrame(LResponseData, LFrame) then
    begin
      APending.HasChallenge := True;
      APending.ChallengeData := TBinaryPrimitives.ReadUInt64BigEndian(LResponseData, 0);
      APending.HasPathResponse := True;
      APending.AckEliciting := True;
    end;
  end;

  if (LState.Ack.RangeCount > 0) and (ASendAck or (LState.Ack.PendingCount > 0)) then
    WriteAckFrame(ANow, ASpace, APending);

  if AResponse and LApplication then
  begin
    LResponseData := nil;
    SetLength(LResponseData, TPathValidator.ChallengeLength);
    LFrame := Default(TQuicFrame);
    LFrame.Kind := TQuicFrameKind.PathResponse;
    LFrame.DataLength := TPathValidator.ChallengeLength;
    // every challenge of the path is answered, in the order received, as many in this packet
    // as it has room for (RFC 9000 8.2.2)
    while FPaths.Current.TryPeekResponse(LResponseValue) do
    begin
      TBinaryPrimitives.WriteUInt64BigEndian(LResponseData, 0, LResponseValue);
      if not FPacketizer.TryWriteFrame(LResponseData, LFrame) then
        Break;
      FPaths.Current.TryTakeResponse(LResponseValue);
      APending.HasPathResponse := True;
      APending.AckEliciting := True;
    end;
  end;

  if ASendData and LState.Crypto.HasPending then
  begin
    LOffset := LState.Crypto.NextOffset;
    LRoom := FPacketizer.Room - 1 - TQuicVarInt.EncodedLength(LOffset) -
      TQuicVarInt.EncodedLength(UInt64(FPacketizer.Room));
    if LState.Crypto.TryTake(LRoom, LOffset, LLength) then
    begin
      LFrame := Default(TQuicFrame);
      LFrame.Kind := TQuicFrameKind.Crypto;
      LFrame.Offset := LOffset;
      LFrame.DataOffset := Int32(LOffset);
      LFrame.DataLength := LLength;
      if FPacketizer.TryWriteFrame(LState.Crypto.Data, LFrame) then
      begin
        APending.Frames.CryptoOffset := LOffset;
        APending.Frames.CryptoLength := LLength;
        APending.AckEliciting := True;
      end
      else
        LState.Crypto.Requeue(LOffset, LLength);
    end;
  end;

  // a probe takes the ACK whatever went before it, which may be lost (RFC 9002 6.2.4)
  LAddAck := (not APending.HasAck) and ((AProbe and (LState.Ack.RangeCount > 0)) or
    LState.Ack.IsAckWorthAdding(ANow, FLoss.Rtt.Smoothed));
  if ASendData and LApplication then
  begin
    if FIds.HasPending or (FNewTokensPending <> 0) then
      WriteControlFrames(APending);
    LKeepFree := 0;
    if LAddAck then
      LKeepFree := AckRoomToKeep(ANow, ASpace);
    WriteDatagramFrames(LKeepFree, APending);
    if LAddAck then
      LKeepFree := AckRoomToKeep(ANow, ASpace);
    WriteStreamFrames(LKeepFree, APending);
  end;

  // a probe elicits an acknowledgment, and so does one of many ACK-only packets in a round trip
  // (RFC 9000 13.2.4), when the window has room for it
  if (ASendData and LApplication and FPingPending) or
    ((not APending.AckEliciting) and (AProbe or (AWindowOpen and LApplication and
    APending.HasAck and FHandshakeComplete and (FAckOnlyRun >= AckOnlyRunLimit) and
    (TQuicTimeMath.Since(ANow, FLastAckElicitingSentAt) >= FLoss.Rtt.Smoothed)))) then
  begin
    LFrame := Default(TQuicFrame);
    LFrame.Kind := TQuicFrameKind.Ping;
    if APending.AckEliciting then
    begin
      // the packet already elicits an acknowledgment, and is repeated for the PING if lost
      APending.Frames.Ping := True;
      FPingPending := False;
    end
    else if FPacketizer.TryWriteFrame(nil, LFrame) then
    begin
      APending.Frames.Ping := FPingPending and LApplication;
      if LApplication then
        FPingPending := False;
      APending.AckEliciting := True;
    end;
  end;

  // only in a packet the peer acknowledges, so that the loss of the ACK shows and the ranges
  // it reports can be forgotten (RFC 9000 13.2.4)
  if LAddAck and APending.AckEliciting then
    WriteAckFrame(ANow, ASpace, APending);

  if AProbe and APending.AckEliciting then
    LState.Probes := LState.Probes - 1;
  if LApplication then
    if APending.AckEliciting then
    begin
      FAckOnlyRun := 0;
      FLastAckElicitingSentAt := ANow;
    end
    else
      Inc(FAckOnlyRun);
end;

procedure TQuicConnection.BeginPending(ASpace: TQuicPacketSpace; out APending: TPendingPacket);
begin
  APending := Default(TPendingPacket);
  APending.Space := ASpace;
  APending.Number := FPacketParameters.PacketNumber;
  APending.Frames := FSpaces[ASpace].Sent.Draft;
  APending.Frames.PacketNumber := APending.Number;
end;

procedure TQuicConnection.SendPacket(ANow: TQuicInstant; const APending: TPendingPacket;
  const ABuffer: TBytes; APadDatagramTo: Int32; APaddingInFlight: Boolean);
var
  LSize: Int32;
  LPadded: Boolean;
begin
  LSize := FPacketizer.PadPacket(APadDatagramTo, LPadded);
  if FSink <> nil then
    TraceSent(ANow, APending, ABuffer, LSize);
  FPacketizer.SealPacket;
  Commit(ANow, APending, LSize, LPadded and APaddingInFlight);
end;

procedure TQuicConnection.Commit(ANow: TQuicInstant; const APending: TPendingPacket;
  ASize: Int32; APadded: Boolean);
var
  LPacket: TSentPacket;
  LInfo: TQuicSentPacketInfo;
begin
  LPacket.Number := APending.Number;
  LPacket.TimeSent := ANow;
  LPacket.Size := ASize;
  LPacket.PathGeneration := FLoss.PathGeneration;
  // what goes to another address is neither in flight nor a sample of the current path's round
  // trip (RFC 9000 9.4); the peer acknowledges it all the same
  LPacket.AckEliciting := APending.AckEliciting and not APending.OffPath;
  // padding counts in flight too (RFC 9002 2)
  LPacket.InFlight := (APending.AckEliciting or APadded) and not APending.OffPath;
  LPacket.HasAckedUpTo := APending.HasAck;
  LPacket.AckedUpTo := APending.AckedUpTo;
  LPacket.OffPath := APending.OffPath;
  LPacket.ZeroRtt := APending.ZeroRtt;
  LPacket.MtuProbe := APending.MtuProbe;
  // every packet of a datagram carries its codepoint (RFC 9000 13.4)
  LPacket.EcnMark := 0;
  if (FOutEcn = TQuicEcn.Ect0) and not APending.OffPath then
    LPacket.EcnMark := FEcn.OnMarkedSent(APending.Space, ANow);
  LPacket.FramesHandle := 0;
  if LPacket.AckEliciting then
    LPacket.FramesHandle := FSpaces[APending.Space].Sent.Hold;
  FRate.OnPacketSent(FLoss.BytesInFlight, LPacket);
  FLoss.OnPacketSent(APending.Space, LPacket);
  Inc(FStats.PacketsSent);
  if (APending.Space = TQuicPacketSpace.ApplicationData) and (FKeyPhase <> nil) then
    FKeyPhase.OnPacketSealed(APending.Number, APending.HasAck, APending.AckedUpTo);
  if LPacket.InFlight then
  begin
    LInfo.Size := ASize;
    LInfo.BytesInFlight := FLoss.BytesInFlight;
    LInfo.IsAppLimited := LPacket.IsAppLimited;
    FController.OnPacketSent(ANow, LInfo);
    FPacer.OnPacketSent(ASize);
  end;
end;

function TQuicConnection.BuildClose(ANow: TQuicInstant; const ABuffer: TBytes;
  AOffset, ALimit: Int32; out ASize: Int32): Boolean;
var
  LSpace: TQuicPacketSpace;
  LState: TPacketSpaceState;
  LFrame: TQuicFrame;
  LData: TBytes;
  LPending: TPendingPacket;
  LPadTo: Int32;
  LInitial, LHandshake: Boolean;
begin
  ASize := 0;
  if not FClose.Pending then
    Exit(False);
  FPacketizer.BeginDatagram(ABuffer, AOffset, ALimit);
  LInitial := False;
  LHandshake := False;
  LPending := Default(TPendingPacket);
  for LSpace := Low(TQuicPacketSpace) to High(TQuicPacketSpace) do
  begin
    LState := FSpaces[LSpace];
    // once confirmed only 1-RTT packets, before it every level with keys (RFC 9000 10.2.3)
    if (LState = nil) or (LState.WriteKey = nil) or
      (FHandshakeConfirmed and (LSpace <> TQuicPacketSpace.ApplicationData)) then
      Continue;
    PreparePacketParameters(LSpace, FPaths.Current);
    if not FPacketizer.CanBegin(FPacketParameters) then
      Break;
    if FPacketizer.Open then
      SendPacket(ANow, LPending, ABuffer, 0, False);
    FPacketizer.BeginPacket(FPacketParameters);
    BeginPending(LSpace, LPending);
    FClose.GetFrame(LSpace, FPacketizer.Room, LFrame, LData);
    FPacketizer.TryWriteFrame(LData, LFrame);
    LInitial := LInitial or (LSpace = TQuicPacketSpace.Initial);
    LHandshake := LHandshake or (LSpace = TQuicPacketSpace.Handshake);
  end;
  if not FPacketizer.Open then
    Exit(False);
  LPadTo := 0;
  if LInitial and (FSide = TQuicSide.Client) and (ALimit >= MinUdpPayloadSize) then
    LPadTo := MinUdpPayloadSize;
  SendPacket(ANow, LPending, ABuffer, LPadTo, False);
  ASize := FPacketizer.DatagramLength;
  FPaths.Current.OnDatagramSent(ASize);
  FClose.OnSent;
  if LHandshake and (FSide = TQuicSide.Client) then
    DiscardSpace(ANow, TQuicPacketSpace.Initial);
  Result := True;
end;

procedure TQuicConnection.Close(ANow: TQuicInstant; AErrorCode: UInt64;
  const AReason: TBytes);
var
  LError: TQuicConnectionError;
begin
  if AErrorCode > TQuicVarInt.MaxValue then
    raise EQuicArgumentException.CreateRes(@SBadErrorCode);
  if not (FState in [TQuicConnectionState.Handshaking, TQuicConnectionState.Established]) then
    Exit;
  LError := Default(TQuicConnectionError);
  LError.Kind := TQuicConnectionErrorKind.ApplicationLocal;
  LError.Code := AErrorCode;
  LError.Reason := System.Copy(AReason);
  EnterClosing(ANow, LError, True);
end;

procedure TQuicConnection.Ping;
begin
  if not (FState in [TQuicConnectionState.Handshaking, TQuicConnectionState.Established]) then
    Exit;
  FPingPending := True;
  MarkDirty;
end;

function TQuicConnection.TryNextEvent(out AEvent: TQuicConnectionEvent): Boolean;
var
  LI: Int32;
begin
  // the connection's own events go first, except that its loss follows what the streams
  // still have to tell
  if (FEventCount = 0) or (FEvents[0].Kind = TQuicConnectionEventKind.ConnectionLost) then
  begin
    if FStreams.TryNextEvent(AEvent) then
    begin
      // taking a stream's last event may free it, which raises the peer's stream limit
      MarkDirty;
      Exit(True);
    end;
    if FEventCount = 0 then
      Exit(False);
  end;
  Result := True;
  AEvent := FEvents[0];
  for LI := 1 to FEventCount - 1 do
    FEvents[LI - 1] := FEvents[LI];
  Dec(FEventCount);
  FEvents[FEventCount] := Default(TQuicConnectionEvent);
end;

function TQuicConnection.TryNextEndpointEvent(out AEvent: TQuicEndpointEvent): Boolean;
var
  LI: Int32;
begin
  Result := FEndpointEventCount > 0;
  if not Result then
    Exit;
  AEvent := FEndpointEvents[0];
  for LI := 1 to FEndpointEventCount - 1 do
    FEndpointEvents[LI - 1] := FEndpointEvents[LI];
  Dec(FEndpointEventCount);
  FEndpointEvents[FEndpointEventCount] := Default(TQuicEndpointEvent);
end;

function TQuicConnection.HasEndpointEvents: Boolean;
begin
  Result := FEndpointEventCount > 0;
end;

function TQuicConnection.State: TQuicConnectionState;
begin
  Result := FState;
end;

function TQuicConnection.Error: TQuicConnectionError;
begin
  Result := FError;
  Result.Reason := System.Copy(FError.Reason);
end;

function TQuicConnection.Info: TQuicConnectionInfo;
begin
  Result := Default(TQuicConnectionInfo);
  Result.Side := FSide;
  Result.Version := FVersion;
  Result.Alpn := System.Copy(FTls.NegotiatedApplicationProtocol);
  Result.Resumed := FTls.IsResumed;
  Result.ServerName := FServerName;
  if FHandshakeComplete then
    Result.CipherSuite := FSuite;
  Result.EarlyData := FEarlyData;
  Result.PeerCertificates := TArrayUtilities.DeepCopy<Byte>(FTls.PeerCertificates);
  Result.PeerOcspStaple := System.Copy(FTls.PeerOcspStaple);
  Result.Remote := FPaths.Current.Remote;
  Result.Local := FPaths.Current.Local;
  Result.SmoothedRtt := FLoss.Rtt.Smoothed;
  Result.MinRtt := FLoss.Rtt.Min;
  Result.CongestionWindow := FController.CongestionWindow;
  Result.BytesInFlight := FLoss.BytesInFlight;
  Result.MaxUdpPayloadSize := FPaths.Current.Mtu.Current;
  Result.Stats := FStats;
end;

function TQuicConnection.Streams: IQuicStreams;
begin
  Result := Self;
end;

function TQuicConnection.TryOpen(ADirection: TQuicStreamDirection; out AId: TQuicStreamId): Boolean;
begin
  Result := FStreams.TryOpen(ADirection, AId);
  // a refused open may queue STREAMS_BLOCKED
  MarkDirty;
end;

function TQuicConnection.TryAccept(ADirection: TQuicStreamDirection;
  out AId: TQuicStreamId): Boolean;
begin
  Result := FStreams.TryAccept(ADirection, AId);
  // a stream closed before it was taken frees its credit now
  if Result then
    MarkDirty;
end;

function TQuicConnection.Write(AId: TQuicStreamId; const AData: TBytes;
  AOffset, ALength: Int32): Int32;
begin
  Result := FStreams.Write(AId, AData, AOffset, ALength);
  MarkDirty;
end;

function TQuicConnection.WriteAdopted(AId: TQuicStreamId; const AData: TBytes;
  AOffset, ALength: Int32): Int32;
begin
  Result := FStreams.WriteAdopted(AId, AData, AOffset, ALength);
  MarkDirty;
end;

procedure TQuicConnection.Finish(AId: TQuicStreamId);
begin
  FStreams.Finish(AId);
  MarkDirty;
end;

procedure TQuicConnection.Reset(AId: TQuicStreamId; AErrorCode: UInt64);
begin
  FStreams.Reset(AId, AErrorCode);
  MarkDirty;
end;

function TQuicConnection.Read(AId: TQuicStreamId; const ADest: TBytes;
  ADestOffset, AMaxLength: Int32; out AFinished: Boolean): Int32;
begin
  Result := FStreams.Read(AId, ADest, ADestOffset, AMaxLength, AFinished);
  // what is read frees credit to send
  MarkDirty;
end;

procedure TQuicConnection.StopSending(AId: TQuicStreamId; AErrorCode: UInt64);
begin
  FStreams.StopSending(AId, AErrorCode);
  MarkDirty;
end;

procedure TQuicConnection.SetPriority(AId: TQuicStreamId; AUrgency: Int32; AIncremental: Boolean);
begin
  FStreams.SetPriority(AId, AUrgency, AIncremental);
  MarkDirty;
end;

function TQuicConnection.WritableBytes(AId: TQuicStreamId): Int64;
begin
  Result := FStreams.WritableBytes(AId);
end;

procedure TQuicConnection.SetMaxConcurrent(ADirection: TQuicStreamDirection;
  ACount: UInt64);
begin
  FStreams.SetMaxConcurrent(ADirection, ACount);
  MarkDirty;
end;

function TQuicConnection.MaxConcurrent(ADirection: TQuicStreamDirection): UInt64;
begin
  Result := FStreams.MaxConcurrent(ADirection);
end;

function TQuicConnection.EarlyDataEnd(AId: TQuicStreamId): UInt64;
begin
  Result := FStreams.EarlyDataEnd(AId);
end;

function TQuicConnection.Datagrams: IQuicDatagrams;
begin
  Result := Self;
end;

function TQuicConnection.PeerVerdict: IQuicPeerVerdict;
begin
  Result := Self;
end;

function TQuicConnection.Awaiting: Boolean;
begin
  Result := FParked and
    (FState in [TQuicConnectionState.Handshaking, TQuicConnectionState.Established]);
end;

procedure TQuicConnection.CheckParked;
begin
  if not Awaiting then
    raise EQuicInvalidOperationException.CreateRes(@SNotParked);
end;

function TQuicConnection.ValidatedPath: TArray<TBytes>;
begin
  CheckParked;
  Result := TArrayUtilities.DeepCopy<Byte>(FTlsVerdict.ValidatedPath);
end;

function TQuicConnection.RevocationPosture: TQuicRevocationPosture;
begin
  CheckParked;
  Result := FTlsVerdict.RevocationPosture;
end;

function TQuicConnection.HostName: string;
begin
  CheckParked;
  Result := FTlsVerdict.HostName;
end;

function TQuicConnection.Budget: TQuicPeerVerdictBudget;
begin
  CheckParked;
  Result := FParkBudget;
end;

procedure TQuicConnection.Accept(ANow: TQuicInstant);
begin
  if not CanResolve then
    Exit;
  MarkDirty;
  ResolvePark(ANow, True, 0);
end;

procedure TQuicConnection.Reject(ANow: TQuicInstant; AAlert: Byte);
var
  LAlert: Byte;
begin
  if not CanResolve then
    Exit;
  LAlert := AAlert;
  // a closure alert rejects nothing, and TLS has no alert for an unknown byte
  if (LAlert = AlertCloseNotify) or (LAlert = AlertUserCanceled) then
    LAlert := AlertCertificateUnknown
  else if not (LAlert in KnownAlerts) then
    LAlert := AlertBadCertificate;
  MarkDirty;
  ResolvePark(ANow, False, LAlert);
end;

function TQuicConnection.CanResolve: Boolean;
begin
  Result := Awaiting;
  if Result then
    Exit;
  // a late answer is harmless
  if FEverParked or not (FState in [TQuicConnectionState.Handshaking,
    TQuicConnectionState.Established]) then
    Exit;
  raise EQuicInvalidOperationException.CreateRes(@SNeverParked);
end;

function TQuicConnection.MaxSize: Int32;
var
  LFrameSize, LLimit: UInt64;
begin
  Result := -1;
  LFrameSize := PeerDatagramFrameSize;
  // a frame holds its type and length, so 2 bytes carry an empty datagram at best
  if LFrameSize < 2 then
    Exit;
  LLimit := DatagramFrameLimit;
  if LFrameSize > LLimit then
    LFrameSize := LLimit;
  // the type takes one byte and the length one, two or four, as a payload of up to 63, 16383 or
  // more bytes needs; the largest payload that a frame of that size holds
  if LFrameSize <= 65 then
    Result := Int32(LFrameSize) - 2
  else if LFrameSize <= 16386 then
    Result := Int32(LFrameSize) - 3
  else if LFrameSize <= 16388 then
    Result := 16383
  else
    Result := Int32(LFrameSize) - 5;
end;

function TQuicConnection.TrySend(const AData: TBytes;
  AOffset, ALength: Int32): TQuicDatagramSendResult;
var
  LMax: Int32;
begin
  if (AOffset < 0) or (ALength < 0) or (Int64(AOffset) + ALength > System.Length(AData)) then
    raise EQuicArgumentException.CreateRes(@SBadSpan);
  if not (FState in [TQuicConnectionState.Handshaking, TQuicConnectionState.Established]) then
    Exit(TQuicDatagramSendResult.Closed);
  LMax := MaxSize;
  if LMax < 0 then
    Exit(TQuicDatagramSendResult.NotSupportedByPeer);
  if ALength > LMax then
    Exit(TQuicDatagramSendResult.TooLarge);
  if not FDatagramsOut.Fits(ALength) then
  begin
    FDatagramsBlocked := True;
    Exit(TQuicDatagramSendResult.QueueFull);
  end;
  FDatagramsOut.TryPush(System.Copy(AData, AOffset, ALength));
  MarkDirty;
  Result := TQuicDatagramSendResult.Queued;
end;

function TQuicConnection.TryReceive(out AData: TBytes): Boolean;
begin
  Result := FDatagramsIn.TryPop(AData);
end;

procedure TQuicConnection.AttachDriver(const AList: IQuicDriverDirtyList;
  AHandle: TQuicConnectionHandle);
begin
  if AList = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  if FDirty <> nil then
    raise EQuicInvalidOperationException.CreateRes(@SAlreadyAttached);
  FDirty := AList;
  FDirtyHandle := AHandle;
end;

procedure TQuicConnection.DetachDriver;
begin
  FDirty := nil;
end;

end.
