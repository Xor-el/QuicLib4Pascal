{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicUdpSocket;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
{$IFDEF QUICLIB_MSWINDOWS}
  QlpQuicWindowsUdpOs,
{$ELSE}
  QlpQuicPosixUdpOs,
{$ENDIF}
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpConnectionPaths,
  QlpQuicSocketAddress,
  QlpQuicSocketControl,
  QlpQuicNetExceptions,
  QlpQuicNetTypes,
  QlpIQuicNetSocket;

type
{$IFDEF QUICLIB_MSWINDOWS}
  TQuicUdpOs = TQuicWindowsUdpOs;
  TQuicUdpHandle = TQuicWindowsUdpHandle;
{$ELSE}
  TQuicUdpOs = TQuicPosixUdpOs;
  TQuicUdpHandle = TQuicPosixUdpHandle;
{$ENDIF}

  /// <summary>
  /// The default IQuicDatagramSocket: a non-blocking UDP socket with don't-fragment set where the
  /// system allows (RFC 9000 14), poll on POSIX and select on Windows, and a second loopback
  /// socket that wakes the wait. It marks and reads the ECN codepoint of datagrams where the
  /// system allows (Ecn capability: the receive option took), by the IPv4 control message for an
  /// IPv4-mapped peer of an IPv6 socket; a system that refuses a marked send gets it unmarked,
  /// never failing. An IPv6 socket on the wildcard address takes IPv4 peers too, as the options
  /// say, where the system carries IPv4 on it; any other IPv6 socket is IPv6-only. A
  /// program on Unix must have its thread support loaded first. Where the system segments a
  /// send (SegmentLimit above 1) a run of datagrams goes in one call; when the system refuses
  /// such a send and takes its first datagram alone, the datagrams go one by one, then and from
  /// then on. TryReceiveBatch reads what the system joined (UDP GRO, URO) and, where there is
  /// recvmmsg, several messages at once; joining starts with its first call, and from then on
  /// TryReceive raises. Hold it as IQuicDatagramSocket.
  /// </summary>
  TQuicUdpSocket = class sealed(TInterfacedObject, IQuicDatagramSocket,
    IQuicSegmentedDatagramSocket, IQuicBatchReceiveDatagramSocket)
  strict private
  const
    // the datagrams one segmented send takes, where the system segments; the bytes, what a
    // system can cut, less room for the headers
    SegmentCount = 32;
    SegmentBytes = 65000;
    // the buffer of one message of a batched read: what a joined receive can hold
    ReceiveSlotBytes = 65535;
  var
    FHandle, FWake: TQuicUdpHandle;
    FLocal: TQuicAddress;
    FCapabilities: TQuicDatagramSocketCapabilities;
    FSendAddress, FReceiveAddress, FReceiveControl, FSendControl: TBytes;
    // the system refused a marked send of a level (EINVAL) that then went through unmarked:
    // that level is sent unmarked from then on (IPv4 includes IPv4-mapped peers of an IPv6 socket)
    FIpv4MarkRefused, FIpv6MarkRefused: Boolean;
    FOptions: TQuicUdpSocketOptions;
    FSegmentLimit: Int32;
    // whether the system is to join received datagrams, and whether it has been told to
    FCoalesce, FCoalescing: Boolean;
    // an IPv4 socket whose peers are named ::ffff:a.b.c.d
    FMapPeers: Boolean;
    // per message of a batched read
    FBatchReads: TArray<TQuicSocketRead>;
    FBatchAddresses, FBatchControls: TArray<TBytes>;
    // whether a datagram to ARemote with AEcn is to carry the codepoint, and at which level
    function Marking(const ARemote: TQuicAddress; AEcn: TQuicEcn;
      out AIpv4Level: Boolean): Boolean;
    class function StatusOf(AError: Int32): TQuicDatagramSendStatus; static;
    // writes ARemote to FSendAddress as this socket sends to it, and returns its length
    function EncodeRemote(const ARemote: TQuicAddress): Int32;
    class function BindTo(AHandle: TQuicUdpHandle; const AAddress: TQuicAddress): Int32; static;
    class function ReadLocal(AHandle: TQuicUdpHandle; out AAddress: TQuicAddress): Int32;
      static;
    constructor Create(AHandle, AWake: TQuicUdpHandle; const ALocal: TQuicAddress;
      ACapabilities: TQuicDatagramSocketCapabilities; const AOptions: TQuicUdpSocketOptions);
  private
    // a loopback socket connected to itself, for a socket set too to wake its wait
    class function OpenWake(out AHandle: TQuicUdpHandle): Int32; static;
  public
    /// <summary>
    /// A socket bound to ALocal with the default options; a port of 0 takes one the system
    /// chooses. Raises EQuicArgumentException for an address of no family and EQuicNetException
    /// when the socket cannot be opened or bound. A socket on the IPv6 wildcard takes IPv4
    /// peers where the system allows; an IPv4-mapped ALocal does not bind: bind an IPv4
    /// address as IPv4.
    /// </summary>
    class function Open(const ALocal: TQuicAddress): IQuicDatagramSocket; overload; static;
    /// <summary>
    /// As Open, with AOptions. For an IPv6 ALocal, IPV6_V6ONLY is set before the bind: cleared
    /// when ALocal is the wildcard, DualStack is on and the system carries IPv4 on an IPv6
    /// socket, which gives the socket the DualStack capability, else set, so that the socket
    /// is IPv6-only. A refusal is not an error; a system the OS unit has no option number for
    /// keeps its default. The buffer sizes are asked of the system and may be refused. Raises
    /// EQuicArgumentException for a buffer size below 0.
    /// </summary>
    class function Open(const ALocal: TQuicAddress;
      const AOptions: TQuicUdpSocketOptions): IQuicDatagramSocket; overload; static;
    destructor Destroy; override;

    function LocalAddress: TQuicAddress;
    function TrySend(const AData: TBytes; AOffset, ALength: Int32; const ARemote: TQuicAddress;
      AEcn: TQuicEcn): TQuicDatagramSendStatus;
    /// <summary>As IQuicDatagramSocket.TryReceive. Raises EQuicNotSupportedException once a
    /// TryReceiveBatch has turned joining on.</summary>
    function TryReceive(const ABuffer: TBytes; out ALength: Int32; out ARemote: TQuicAddress;
      out AInfo: TQuicDatagramInfo): Boolean;
    function Wait(ATimeout: TQuicDuration; AWantWrite: Boolean): Boolean;
    function Capabilities: TQuicDatagramSocketCapabilities;
    procedure Wake;
    procedure Close;
    function SegmentLimit: Int32;
    function TrySendSegments(const AData: TBytes; AOffset, ALength, ASegmentSize: Int32;
      const ARemote: TQuicAddress; AEcn: TQuicEcn): TQuicDatagramSendStatus;
    function BatchBufferSize: Int32;
    /// <summary>As IQuicBatchReceiveDatagramSocket.TryReceiveBatch. It takes a buffer of 65535
    /// bytes or more, and reads one message per 65535 bytes at most.</summary>
    function TryReceiveBatch(const ABuffer: TBytes; var ARuns: array of TQuicReceivedRun;
      out ACount: Int32): Boolean;
    /// <summary>What the socket was opened with. Read it as (LSocket as TQuicUdpSocket).Options
    /// while the socket is held as the interface.</summary>
    function Options: TQuicUdpSocketOptions;
    /// <summary>The options ASocket was opened with when it is a TQuicUdpSocket, else the
    /// default ones: what the sockets opened beside it take.</summary>
    class function OptionsOf(const ASocket: IQuicDatagramSocket): TQuicUdpSocketOptions;
      static;
    /// <summary>The receive buffer size the system reports (some systems report twice what
    /// they granted); 0 when it cannot say.</summary>
    function ReceiveBufferSize: Int32;
    /// <summary>The send buffer size the system reports (some systems report twice what they
    /// granted); 0 when it cannot say.</summary>
    function SendBufferSize: Int32;
    /// <summary>The system handle, for options the library does not set; the socket still owns
    /// it.</summary>
    property Handle: TQuicUdpHandle read FHandle;
  end;

  /// <summary>
  /// The IQuicDatagramSocketSet over TQuicUdpSocket: one poll on POSIX and select on Windows
  /// over all of them, and a loopback socket of its own that wakes the wait. It closes a socket
  /// it removes and all of them on Close. Add takes no other kind of socket, and no more than
  /// MaxSockets. Hold it as IQuicDatagramSocketSet.
  /// </summary>
  TQuicUdpSocketSet = class sealed(TInterfacedObject, IQuicDatagramSocketSet)
  strict private
  var
    FWake: TQuicUdpHandle;
    FSockets: TArray<IQuicDatagramSocket>;
    FSegmented: TArray<IQuicSegmentedDatagramSocket>;
    FBatched: TArray<IQuicBatchReceiveDatagramSocket>;
    FHandles: TArray<TQuicUdpHandle>;
    FLocals: TArray<TQuicAddress>;
    procedure CheckIndex(AIndex: Int32);
  public
    /// <summary>The most sockets a set holds.</summary>
    class function MaxSockets: Int32; static;
    /// <summary>The set of ASocket, its first. Raises EQuicArgumentException for nil,
    /// EQuicNotSupportedException for a socket that is no TQuicUdpSocket and EQuicNetException
    /// when the wake socket cannot be opened.</summary>
    constructor Create(const ASocket: IQuicDatagramSocket);
    destructor Destroy; override;

    function Count: Int32;
    function Socket(AIndex: Int32): IQuicDatagramSocket;
    function Segmented(AIndex: Int32): IQuicSegmentedDatagramSocket;
    function Batched(AIndex: Int32): IQuicBatchReceiveDatagramSocket;
    function IndexOf(const ALocal: TQuicAddress): Int32;
    /// <summary>Also raises EQuicArgumentException for a closed socket.</summary>
    procedure Add(const ASocket: IQuicDatagramSocket);
    procedure Remove(const ALocal: TQuicAddress);
    function Wait(ATimeout: TQuicDuration; AWriteIndex: Int32;
      var AReadable: TArray<Boolean>): Boolean;
    procedure Wake;
    procedure Close;
  end;

  /// <summary>
  /// The IQuicDatagramSocketSet over any one socket, whose own wait and wake it uses: for a
  /// socket a set cannot wait on beside others. The socket is listed after every wait, as its
  /// Wait does not say whether it is readable. Hold it as IQuicDatagramSocketSet.
  /// </summary>
  TQuicSingleSocketSet = class sealed(TInterfacedObject, IQuicDatagramSocketSet)
  strict private
  var
    FSocket: IQuicDatagramSocket;
    FSegmented: IQuicSegmentedDatagramSocket;
    FBatched: IQuicBatchReceiveDatagramSocket;
    procedure CheckIndex(AIndex: Int32);
  public
    /// <summary>Raises EQuicArgumentException for nil.</summary>
    constructor Create(const ASocket: IQuicDatagramSocket);

    function Count: Int32;
    function Socket(AIndex: Int32): IQuicDatagramSocket;
    function Segmented(AIndex: Int32): IQuicSegmentedDatagramSocket;
    function Batched(AIndex: Int32): IQuicBatchReceiveDatagramSocket;
    /// <summary>0 whatever ALocal: every datagram goes through the one socket.</summary>
    function IndexOf(const ALocal: TQuicAddress): Int32;
    /// <summary>Raises EQuicArgumentException for nil, else
    /// EQuicNotSupportedException.</summary>
    procedure Add(const ASocket: IQuicDatagramSocket);
    /// <summary>Raises EQuicArgumentException: there is only the one socket.</summary>
    procedure Remove(const ALocal: TQuicAddress);
    function Wait(ATimeout: TQuicDuration; AWriteIndex: Int32;
      var AReadable: TArray<Boolean>): Boolean;
    procedure Wake;
    procedure Close;
  end;

implementation

type
  // the wait of the operating system units, in microseconds of an Int64
  TQuicUdpWaits = class sealed(TObject)
  public
    class function OsTimeout(ATimeout: TQuicDuration): Int64; static;
  end;

const
  // room for the TOS and the traffic class messages of a datagram, and then some
  ControlBufferSize = 128;

resourcestring
  SNoFamily = 'the address has no family';
  SOpenFailed = 'the UDP socket could not be opened or bound: %s';
  SBadSpan = 'the datagram span is out of range';
  SBadSegments = 'the segments are empty, too many or too long';
  SBadBufferSize = 'a buffer size is below 0';
  SEmptyBuffer = 'the receive buffer is empty';
  SSmallBatchBuffer = 'the receive buffer is too small for a batched read';
  SNoRunRoom = 'there is no room for a received run';
  SReadsRuns = 'the socket joins received datagrams: read it with TryReceiveBatch';
  SReceiveFailed = 'receiving from the UDP socket failed: %s';
  SWaitFailed = 'waiting for the UDP socket failed: %s';
  SNilSocket = 'the socket is nil';
  SBadIndex = 'the socket index is out of range';
  SNoSuchSocket = 'no removable socket is bound to the address';
  SClosedSocket = 'the socket is closed';
  SSameLocal = 'the set holds a socket on the same local address';
  SNotUdpSocket = 'the set waits on TQuicUdpSocket sockets only';
  SSetFull = 'the set is full';
  SOneSocket = 'the set holds one socket';
  SWakeFailed = 'the wake socket of the set could not be opened: %s';

{ TQuicUdpWaits }

class function TQuicUdpWaits.OsTimeout(ATimeout: TQuicDuration): Int64;
begin
  if ATimeout > UInt64(High(Int64)) then
    Result := High(Int64)
  else
    Result := Int64(ATimeout);
end;

{ TQuicUdpSocket }

class function TQuicUdpSocket.BindTo(AHandle: TQuicUdpHandle;
  const AAddress: TQuicAddress): Int32;
var
  LBuffer: TBytes;
  LLength: Int32;
begin
  LBuffer := nil;
  SetLength(LBuffer, TQuicSocketAddress.BufferSize);
  LLength := TQuicSocketAddress.Encode(AAddress, LBuffer);
  Result := TQuicUdpOs.Bind(AHandle, LBuffer, LLength);
end;

class function TQuicUdpSocket.ReadLocal(AHandle: TQuicUdpHandle;
  out AAddress: TQuicAddress): Int32;
var
  LBuffer: TBytes;
  LLength: Int32;
begin
  AAddress := Default(TQuicAddress);
  LBuffer := nil;
  SetLength(LBuffer, TQuicSocketAddress.BufferSize);
  Result := TQuicUdpOs.LocalAddress(AHandle, LBuffer, LLength);
  if Result = 0 then
    TQuicSocketAddress.TryDecode(LBuffer, LLength, AAddress);
end;

class function TQuicUdpSocket.OpenWake(out AHandle: TQuicUdpHandle): Int32;
var
  LLoopback, LBound: TQuicAddress;
  LBuffer: TBytes;
begin
  // IPv4 whatever the family of the socket: a host may have no IPv6 loopback address
  LLoopback := Default(TQuicAddress);
  LLoopback.Family := TQuicAddressFamily.IPv4;
  LLoopback.Octets[0] := 127;
  LLoopback.Octets[3] := 1;
  Result := TQuicUdpOs.Open(LLoopback.Family, AHandle);
  if Result = 0 then
    Result := BindTo(AHandle, LLoopback);
  if Result = 0 then
    Result := ReadLocal(AHandle, LBound);
  if Result = 0 then
  begin
    // connected to itself: no other sender can reach it
    LBuffer := nil;
    SetLength(LBuffer, TQuicSocketAddress.BufferSize);
    Result := TQuicUdpOs.Connect(AHandle, LBuffer, TQuicSocketAddress.Encode(LBound, LBuffer));
  end;
end;

class function TQuicUdpSocket.Open(const ALocal: TQuicAddress): IQuicDatagramSocket;
begin
  Result := Open(ALocal, TQuicUdpSocketOptions.Default);
end;

class function TQuicUdpSocket.Open(const ALocal: TQuicAddress;
  const AOptions: TQuicUdpSocketOptions): IQuicDatagramSocket;
var
  LHandle, LWake: TQuicUdpHandle;
  LBound: TQuicAddress;
  LApplied, LEcn, LDual, LMappedApplied: Boolean;
  LCapabilities: TQuicDatagramSocketCapabilities;
  LError: Int32;
begin
  if ALocal.Family = TQuicAddressFamily.None then
    raise EQuicArgumentException.CreateRes(@SNoFamily);
  if (AOptions.ReceiveBufferSize < 0) or (AOptions.SendBufferSize < 0) then
    raise EQuicArgumentException.CreateRes(@SBadBufferSize);
  LWake := TQuicUdpOs.InvalidHandle;
  LApplied := False;
  LEcn := False;
  LDual := False;
  LMappedApplied := False;
  LError := TQuicUdpOs.Open(ALocal.Family, LHandle);
  if LError = 0 then
    LError := TQuicUdpOs.Prepare(LHandle);
  // before the options that read IPv4 peers. A socket that is not to be dual-stack, or cannot
  // be, is made IPv6-only; an OS unit with no option number for the system declines that too
  if (LError = 0) and (ALocal.Family = TQuicAddressFamily.IPv6) then
  begin
    if AOptions.DualStack and TQuicSocketAddress.IsWildcardIPv6(ALocal) then
      LDual := TQuicUdpOs.SetDualStack(LHandle, True) = 0;
    if not LDual then
      TQuicUdpOs.SetDualStack(LHandle, False);
  end;
  if LError = 0 then
    LError := TQuicUdpOs.SetDontFragment(LHandle, ALocal.Family, LApplied);
  // the IPv4 destinations of a dual-stack socket have an option of their own, which may be
  // refused or missing: never an error
  if (LError = 0) and LDual then
    LMappedApplied := (TQuicUdpOs.SetDontFragment(LHandle, TQuicAddressFamily.IPv4,
      LMappedApplied) = 0) and LMappedApplied;
  // never an error: a refusal leaves the socket unmarked
  if LError = 0 then
    LEcn := TQuicUdpOs.EnableEcn(LHandle, ALocal.Family);
  // best effort: the system may grant less or refuse a size
  if (LError = 0) and ((AOptions.ReceiveBufferSize > 0) or (AOptions.SendBufferSize > 0)) then
    TQuicUdpOs.SetBufferSizes(LHandle, AOptions.ReceiveBufferSize, AOptions.SendBufferSize);
  if LError = 0 then
    LError := BindTo(LHandle, ALocal);
  if LError = 0 then
    LError := ReadLocal(LHandle, LBound);
  if LError = 0 then
    LError := OpenWake(LWake);
  if LError <> 0 then
  begin
    if LWake <> TQuicUdpOs.InvalidHandle then
      TQuicUdpOs.Close(LWake);
    if LHandle <> TQuicUdpOs.InvalidHandle then
      TQuicUdpOs.Close(LHandle);
    raise EQuicNetException.CreateResFmt(@SOpenFailed, [SysErrorMessage(LError)]);
  end;
  LCapabilities := [];
  // an IPv6 socket's own option covers IPv6 peers, and the IPv4 option of a dual-stack one the
  // IPv4 peers
  if not LApplied then
    if ALocal.Family = TQuicAddressFamily.IPv4 then
      Include(LCapabilities, TQuicDatagramSocketCapability.MayFragmentIpv4)
    else
      Include(LCapabilities, TQuicDatagramSocketCapability.MayFragmentIpv6);
  if LDual and not LMappedApplied then
    Include(LCapabilities, TQuicDatagramSocketCapability.MayFragmentIpv4);
  if LEcn then
    Include(LCapabilities, TQuicDatagramSocketCapability.Ecn);
  if LDual then
    Include(LCapabilities, TQuicDatagramSocketCapability.DualStack);
  Result := TQuicUdpSocket.Create(LHandle, LWake, LBound, LCapabilities, AOptions);
end;

constructor TQuicUdpSocket.Create(AHandle, AWake: TQuicUdpHandle; const ALocal: TQuicAddress;
  ACapabilities: TQuicDatagramSocketCapabilities; const AOptions: TQuicUdpSocketOptions);
begin
  inherited Create;
  FHandle := AHandle;
  FWake := AWake;
  FLocal := ALocal;
  FCapabilities := ACapabilities;
  FOptions := AOptions;
  SetLength(FSendAddress, TQuicSocketAddress.BufferSize);
  SetLength(FReceiveAddress, TQuicSocketAddress.BufferSize);
  SetLength(FReceiveControl, ControlBufferSize);
  SetLength(FSendControl, ControlBufferSize);
  FSegmentLimit := 1;
  if AOptions.Segmentation and TQuicUdpOs.CanSegment(AHandle) then
    FSegmentLimit := SegmentCount;
  FCoalesce := AOptions.ReceiveCoalescing and TQuicUdpOs.CanCoalesce(AHandle);
  FMapPeers := AOptions.MapIpv4Peers and (ALocal.Family = TQuicAddressFamily.IPv4);
end;

destructor TQuicUdpSocket.Destroy;
begin
  Close;
  inherited Destroy;
end;

function TQuicUdpSocket.LocalAddress: TQuicAddress;
begin
  Result := FLocal;
end;

function TQuicUdpSocket.Marking(const ARemote: TQuicAddress; AEcn: TQuicEcn;
  out AIpv4Level: Boolean): Boolean;
begin
  // an IPv4-mapped destination of an IPv6 socket takes the IPv4 control message
  AIpv4Level := (FLocal.Family = TQuicAddressFamily.IPv4) or
    ((FLocal.Family = TQuicAddressFamily.IPv6) and ARemote.IsIpv4Mapped);
  // NotEct never carries a control message
  Result := (TQuicDatagramSocketCapability.Ecn in FCapabilities) and
    (AEcn <> TQuicEcn.NotEct) and TQuicUdpOs.CanMark(AIpv4Level) and
    not ((AIpv4Level and FIpv4MarkRefused) or (not AIpv4Level and FIpv6MarkRefused));
  // a system that refuses the IPv4 message on an IPv6 socket leaves a mapped peer unmarked
  if Result and AIpv4Level and (FLocal.Family = TQuicAddressFamily.IPv6) then
    Result := TQuicUdpOs.MarksMapped;
end;

function TQuicUdpSocket.EncodeRemote(const ARemote: TQuicAddress): Int32;
var
  LRemote: TQuicAddress;
begin
  if FMapPeers and ARemote.TryUnmapIpv4(LRemote) then
    Result := TQuicSocketAddress.Encode(LRemote, FSendAddress)
  else
    Result := TQuicSocketAddress.Encode(ARemote, FSendAddress);
end;

class function TQuicUdpSocket.StatusOf(AError: Int32): TQuicDatagramSendStatus;
begin
  if AError = 0 then
    Result := TQuicDatagramSendStatus.Sent
  else if TQuicUdpOs.IsWouldBlock(AError) then
    Result := TQuicDatagramSendStatus.WouldBlock
  else
    // a full interface queue included: the socket stays writable, so waiting for room spins
    Result := TQuicDatagramSendStatus.Dropped;
end;

function TQuicUdpSocket.TrySend(const AData: TBytes; AOffset, ALength: Int32;
  const ARemote: TQuicAddress; AEcn: TQuicEcn): TQuicDatagramSendStatus;
var
  LAddressLength, LError: Int32;
  LMarked, LIpv4Level: Boolean;
begin
  if (AOffset < 0) or (ALength < 0) or (Int64(AOffset) + ALength > System.Length(AData)) then
    raise EQuicArgumentException.CreateRes(@SBadSpan);
  LAddressLength := EncodeRemote(ARemote);
  if LAddressLength = 0 then
    Exit(TQuicDatagramSendStatus.Dropped);
  LMarked := Marking(ARemote, AEcn, LIpv4Level);
  if LMarked then
    LError := TQuicUdpOs.SendMarked(FHandle, AData, AOffset, ALength, FSendAddress,
      LAddressLength, Ord(AEcn), LIpv4Level, FSendControl)
  else
    LError := TQuicUdpOs.SendTo(FHandle, AData, AOffset, ALength, FSendAddress,
      LAddressLength);
  if LMarked and TQuicUdpOs.IsInvalidArgument(LError) then
  begin
    // the system refused the control message: send the datagram unmarked. The level is given up
    // only when that went through, and never for CE, which a system may refuse alone (Windows).
    LError := TQuicUdpOs.SendTo(FHandle, AData, AOffset, ALength, FSendAddress,
      LAddressLength);
    if (LError = 0) and (AEcn <> TQuicEcn.Ce) then
    begin
      if LIpv4Level then
        FIpv4MarkRefused := True
      else
        FIpv6MarkRefused := True;
    end;
  end;
  Result := StatusOf(LError);
end;

function TQuicUdpSocket.TrySendSegments(const AData: TBytes; AOffset, ALength,
  ASegmentSize: Int32; const ARemote: TQuicAddress; AEcn: TQuicEcn): TQuicDatagramSendStatus;
var
  LAddressLength, LError, LSent, LPart: Int32;
  LMarked, LIpv4Level: Boolean;
begin
  if (AOffset < 0) or (ALength < 0) or (Int64(AOffset) + ALength > System.Length(AData)) then
    raise EQuicArgumentException.CreateRes(@SBadSpan);
  if (ASegmentSize < 1) or (ALength < 1) or (ALength > SegmentBytes) or
    ((ALength - 1) div ASegmentSize >= FSegmentLimit) then
    raise EQuicArgumentException.CreateRes(@SBadSegments);
  // one datagram needs no segmenting
  if ALength <= ASegmentSize then
    Exit(TrySend(AData, AOffset, ALength, ARemote, AEcn));
  LAddressLength := EncodeRemote(ARemote);
  if LAddressLength = 0 then
    Exit(TQuicDatagramSendStatus.Dropped);
  LMarked := Marking(ARemote, AEcn, LIpv4Level);
  LError := TQuicUdpOs.SendSegmented(FHandle, AData, AOffset, ALength, ASegmentSize,
    FSendAddress, LAddressLength, LMarked, Ord(AEcn), LIpv4Level, FSendControl);
  if LMarked and TQuicUdpOs.IsInvalidArgument(LError) then
  begin
    // the control message may be all the system refused: segment without it. The level is given
    // up only when that went through, and never for CE, which a system may refuse alone (Windows)
    LError := TQuicUdpOs.SendSegmented(FHandle, AData, AOffset, ALength, ASegmentSize,
      FSendAddress, LAddressLength, False, Ord(AEcn), LIpv4Level, FSendControl);
    if (LError = 0) and (AEcn <> TQuicEcn.Ce) then
    begin
      if LIpv4Level then
        FIpv4MarkRefused := True
      else
        FIpv6MarkRefused := True;
    end;
  end;
  if not (TQuicUdpOs.IsInvalidArgument(LError) or TQuicUdpOs.IsSegmentRefused(LError)) then
    Exit(StatusOf(LError));
  // the segmented send was refused, by the system or for the destination: the first datagram
  // sent alone tells which. Segmentation goes off only when that one went through; otherwise its
  // status is the answer, and none of the datagrams was sent
  Result := TrySend(AData, AOffset, ASegmentSize, ARemote, AEcn);
  if Result <> TQuicDatagramSendStatus.Sent then
    Exit;
  FSegmentLimit := 1;
  LSent := ASegmentSize;
  while LSent < ALength do
  begin
    LPart := ALength - LSent;
    if LPart > ASegmentSize then
      LPart := ASegmentSize;
    if TrySend(AData, AOffset + LSent, LPart, ARemote, AEcn) <>
      TQuicDatagramSendStatus.Sent then
      Break;
    Inc(LSent, LPart);
  end;
end;

function TQuicUdpSocket.SegmentLimit: Int32;
begin
  Result := FSegmentLimit;
end;

function TQuicUdpSocket.TryReceive(const ABuffer: TBytes; out ALength: Int32;
  out ARemote: TQuicAddress; out AInfo: TQuicDatagramInfo): Boolean;
var
  LAddressLength, LError, LTos: Int32;
  LHasTos: Boolean;
begin
  ARemote := Default(TQuicAddress);
  AInfo := Default(TQuicDatagramInfo);
  if System.Length(ABuffer) = 0 then
    raise EQuicArgumentException.CreateRes(@SEmptyBuffer);
  // a joined receive would read as one datagram
  if FCoalescing then
    raise EQuicNotSupportedException.CreateRes(@SReadsRuns);
  LTos := 0;
  LHasTos := False;
  if TQuicDatagramSocketCapability.Ecn in FCapabilities then
    LError := TQuicUdpOs.ReceiveMarked(FHandle, ABuffer, FReceiveAddress, FReceiveControl, ALength,
      LAddressLength, LTos, LHasTos)
  else
    LError := TQuicUdpOs.ReceiveFrom(FHandle, ABuffer, FReceiveAddress, ALength,
      LAddressLength);
  if LError <> 0 then
  begin
    if TQuicUdpOs.IsWouldBlock(LError) or TQuicUdpOs.IsTransientReceiveError(LError) then
      Exit(False);
    raise EQuicNetException.CreateResFmt(@SReceiveFailed, [SysErrorMessage(LError)]);
  end;
  if not TQuicSocketAddress.TryDecode(FReceiveAddress, LAddressLength, ARemote) then
    Exit(False);
  if FMapPeers then
    ARemote := ARemote.MapIpv4;
  AInfo.Remote := ARemote;
  AInfo.Local := FLocal;
  AInfo.Ecn := TQuicEcn.NotEct;
  if LHasTos then
    AInfo.Ecn := TQuicEcn(LTos and 3);
  Result := True;
end;

function TQuicUdpSocket.BatchBufferSize: Int32;
var
  LMessages: Int32;
begin
  LMessages := TQuicUdpOs.ReceiveMessages;
  if (LMessages = 1) and not FCoalesce then
    Exit(0);
  Result := LMessages * ReceiveSlotBytes;
end;

function TQuicUdpSocket.TryReceiveBatch(const ABuffer: TBytes;
  var ARuns: array of TQuicReceivedRun; out ACount: Int32): Boolean;
var
  LSlots, LMessages, LError, LI: Int32;
  LRemote: TQuicAddress;
  LRead: TQuicSocketRead;
  LRun: TQuicReceivedRun;
begin
  ACount := 0;
  if System.Length(ARuns) = 0 then
    raise EQuicArgumentException.CreateRes(@SNoRunRoom);
  LSlots := System.Length(ABuffer) div ReceiveSlotBytes;
  if LSlots = 0 then
    raise EQuicArgumentException.CreateRes(@SSmallBatchBuffer);
  if LSlots > System.Length(ARuns) then
    LSlots := System.Length(ARuns);
  LMessages := TQuicUdpOs.ReceiveMessages;
  if LSlots > LMessages then
    LSlots := LMessages;
  if FBatchReads = nil then
  begin
    SetLength(FBatchReads, LMessages);
    SetLength(FBatchAddresses, LMessages);
    SetLength(FBatchControls, LMessages);
    for LI := 0 to LMessages - 1 do
    begin
      SetLength(FBatchAddresses[LI], TQuicSocketAddress.BufferSize);
      SetLength(FBatchControls[LI], ControlBufferSize);
    end;
  end;
  if FCoalesce and not FCoalescing then
  begin
    FCoalescing := TQuicUdpOs.SetCoalescing(FHandle, True);
    FCoalesce := FCoalescing;
  end;
  LError := TQuicUdpOs.ReceiveBatch(FHandle, ABuffer, ReceiveSlotBytes, FBatchAddresses,
    FBatchControls, LSlots, FBatchReads, LMessages);
  if LError <> 0 then
  begin
    if TQuicUdpOs.IsWouldBlock(LError) or TQuicUdpOs.IsTransientReceiveError(LError) then
      Exit(False);
    raise EQuicNetException.CreateResFmt(@SReceiveFailed, [SysErrorMessage(LError)]);
  end;
  for LI := 0 to LMessages - 1 do
  begin
    LRead := FBatchReads[LI];
    // it may hold several datagrams that cannot be told apart: dropped, which loss recovery
    // repairs
    if FCoalescing and LRead.Unsplittable then
      Continue;
    if not TQuicSocketAddress.TryDecode(FBatchAddresses[LI], LRead.AddressLength, LRemote) then
      Continue;
    if FMapPeers then
      LRemote := LRemote.MapIpv4;
    LRun.Offset := LI * ReceiveSlotBytes;
    LRun.Length := LRead.Length;
    LRun.SegmentSize := LRead.SegmentSize;
    if LRun.SegmentSize <= 0 then
      LRun.SegmentSize := LRead.Length;
    LRun.Info := Default(TQuicDatagramInfo);
    LRun.Info.Remote := LRemote;
    LRun.Info.Local := FLocal;
    LRun.Info.Ecn := TQuicEcn.NotEct;
    if (TQuicDatagramSocketCapability.Ecn in FCapabilities) and LRead.HasTos then
      LRun.Info.Ecn := TQuicEcn(LRead.Tos and 3);
    ARuns[ACount] := LRun;
    Inc(ACount);
  end;
  Result := ACount > 0;
end;

function TQuicUdpSocket.Wait(ATimeout: TQuicDuration; AWantWrite: Boolean): Boolean;
var
  LReady: array [0 .. 0] of Boolean;
  LWoken: Boolean;
  LError, LWriteIndex: Int32;
begin
  LWriteIndex := -1;
  if AWantWrite then
    LWriteIndex := 0;
  LError := TQuicUdpOs.Wait([FHandle], FWake, LWriteIndex, TQuicUdpWaits.OsTimeout(ATimeout),
    LReady, LWoken);
  if LError <> 0 then
    raise EQuicNetException.CreateResFmt(@SWaitFailed, [SysErrorMessage(LError)]);
  if LWoken then
    TQuicUdpOs.Drain(FWake);
  Result := LReady[0] or LWoken;
end;

function TQuicUdpSocket.Capabilities: TQuicDatagramSocketCapabilities;
begin
  Result := FCapabilities;
end;

procedure TQuicUdpSocket.Wake;
begin
  TQuicUdpOs.SendByte(FWake);
end;

procedure TQuicUdpSocket.Close;
begin
  if FWake <> TQuicUdpOs.InvalidHandle then
    TQuicUdpOs.Close(FWake);
  FWake := TQuicUdpOs.InvalidHandle;
  if FHandle <> TQuicUdpOs.InvalidHandle then
    TQuicUdpOs.Close(FHandle);
  FHandle := TQuicUdpOs.InvalidHandle;
end;

function TQuicUdpSocket.Options: TQuicUdpSocketOptions;
begin
  Result := FOptions;
end;

class function TQuicUdpSocket.OptionsOf(const ASocket: IQuicDatagramSocket):
  TQuicUdpSocketOptions;
begin
  if ASocket is TQuicUdpSocket then
    Result := (ASocket as TQuicUdpSocket).Options
  else
    Result := TQuicUdpSocketOptions.Default;
end;

function TQuicUdpSocket.ReceiveBufferSize: Int32;
var
  LSend: Int32;
begin
  TQuicUdpOs.GetBufferSizes(FHandle, Result, LSend);
end;

function TQuicUdpSocket.SendBufferSize: Int32;
var
  LReceive: Int32;
begin
  TQuicUdpOs.GetBufferSizes(FHandle, LReceive, Result);
end;

{ TQuicUdpSocketSet }

class function TQuicUdpSocketSet.MaxSockets: Int32;
begin
  Result := TQuicUdpOs.MaxWaitHandles;
end;

constructor TQuicUdpSocketSet.Create(const ASocket: IQuicDatagramSocket);
var
  LError: Int32;
begin
  inherited Create;
  FWake := TQuicUdpOs.InvalidHandle;
  Add(ASocket);
  LError := TQuicUdpSocket.OpenWake(FWake);
  if LError <> 0 then
    raise EQuicNetException.CreateResFmt(@SWakeFailed, [SysErrorMessage(LError)]);
end;

destructor TQuicUdpSocketSet.Destroy;
begin
  // the sockets close themselves with their last reference
  if FWake <> TQuicUdpOs.InvalidHandle then
    TQuicUdpOs.Close(FWake);
  inherited Destroy;
end;

procedure TQuicUdpSocketSet.CheckIndex(AIndex: Int32);
begin
  if (AIndex < 0) or (AIndex >= System.Length(FSockets)) then
    raise EQuicArgumentException.CreateRes(@SBadIndex);
end;

function TQuicUdpSocketSet.IndexOf(const ALocal: TQuicAddress): Int32;
var
  LI: Int32;
begin
  if ALocal.Family = TQuicAddressFamily.None then
    Exit(0);
  for LI := 0 to High(FLocals) do
    if TConnectionPaths.SameAddress(FLocals[LI], ALocal) then
      Exit(LI);
  Result := -1;
end;

function TQuicUdpSocketSet.Batched(AIndex: Int32): IQuicBatchReceiveDatagramSocket;
begin
  CheckIndex(AIndex);
  Result := FBatched[AIndex];
end;

function TQuicUdpSocketSet.Count: Int32;
begin
  Result := System.Length(FSockets);
end;

function TQuicUdpSocketSet.Socket(AIndex: Int32): IQuicDatagramSocket;
begin
  CheckIndex(AIndex);
  Result := FSockets[AIndex];
end;

function TQuicUdpSocketSet.Segmented(AIndex: Int32): IQuicSegmentedDatagramSocket;
begin
  CheckIndex(AIndex);
  Result := FSegmented[AIndex];
end;

procedure TQuicUdpSocketSet.Add(const ASocket: IQuicDatagramSocket);
var
  LUdp: TQuicUdpSocket;
  LCount: Int32;
  LLocal: TQuicAddress;
begin
  if ASocket = nil then
    raise EQuicArgumentException.CreateRes(@SNilSocket);
  if not (ASocket is TQuicUdpSocket) then
    raise EQuicNotSupportedException.CreateRes(@SNotUdpSocket);
  LUdp := ASocket as TQuicUdpSocket;
  if LUdp.Handle = TQuicUdpOs.InvalidHandle then
    raise EQuicArgumentException.CreateRes(@SClosedSocket);
  LLocal := ASocket.LocalAddress;
  if IndexOf(LLocal) >= 0 then
    raise EQuicArgumentException.CreateRes(@SSameLocal);
  LCount := System.Length(FSockets);
  if LCount >= MaxSockets then
    raise EQuicNotSupportedException.CreateRes(@SSetFull);
  SetLength(FSockets, LCount + 1);
  SetLength(FSegmented, LCount + 1);
  SetLength(FBatched, LCount + 1);
  SetLength(FHandles, LCount + 1);
  SetLength(FLocals, LCount + 1);
  FSockets[LCount] := ASocket;
  FLocals[LCount] := LLocal;
  Supports(ASocket, IQuicSegmentedDatagramSocket, FSegmented[LCount]);
  Supports(ASocket, IQuicBatchReceiveDatagramSocket, FBatched[LCount]);
  FHandles[LCount] := LUdp.Handle;
end;

procedure TQuicUdpSocketSet.Remove(const ALocal: TQuicAddress);
var
  LI, LIndex, LLast: Int32;
begin
  LIndex := IndexOf(ALocal);
  // family None names no socket to remove
  if (ALocal.Family = TQuicAddressFamily.None) or (LIndex < 0) or
    (System.Length(FSockets) = 1) then
    raise EQuicArgumentException.CreateRes(@SNoSuchSocket);
  FSockets[LIndex].Close;
  LLast := High(FSockets);
  for LI := LIndex to LLast - 1 do
  begin
    FSockets[LI] := FSockets[LI + 1];
    FSegmented[LI] := FSegmented[LI + 1];
    FBatched[LI] := FBatched[LI + 1];
    FHandles[LI] := FHandles[LI + 1];
    FLocals[LI] := FLocals[LI + 1];
  end;
  SetLength(FSockets, LLast);
  SetLength(FSegmented, LLast);
  SetLength(FBatched, LLast);
  SetLength(FHandles, LLast);
  SetLength(FLocals, LLast);
end;

function TQuicUdpSocketSet.Wait(ATimeout: TQuicDuration; AWriteIndex: Int32;
  var AReadable: TArray<Boolean>): Boolean;
var
  LWoken: Boolean;
  LError, LI: Int32;
begin
  if AWriteIndex <> -1 then
    CheckIndex(AWriteIndex);
  if System.Length(AReadable) <> System.Length(FSockets) then
    SetLength(AReadable, System.Length(FSockets));
  LError := TQuicUdpOs.Wait(FHandles, FWake, AWriteIndex, TQuicUdpWaits.OsTimeout(ATimeout),
    AReadable, LWoken);
  if LError <> 0 then
    raise EQuicNetException.CreateResFmt(@SWaitFailed, [SysErrorMessage(LError)]);
  if LWoken then
    TQuicUdpOs.Drain(FWake);
  Result := LWoken;
  for LI := 0 to High(AReadable) do
    Result := Result or AReadable[LI];
end;

procedure TQuicUdpSocketSet.Wake;
begin
  TQuicUdpOs.SendByte(FWake);
end;

procedure TQuicUdpSocketSet.Close;
var
  LI: Int32;
begin
  if FWake <> TQuicUdpOs.InvalidHandle then
    TQuicUdpOs.Close(FWake);
  FWake := TQuicUdpOs.InvalidHandle;
  for LI := 0 to High(FSockets) do
    FSockets[LI].Close;
end;

{ TQuicSingleSocketSet }

constructor TQuicSingleSocketSet.Create(const ASocket: IQuicDatagramSocket);
begin
  inherited Create;
  if ASocket = nil then
    raise EQuicArgumentException.CreateRes(@SNilSocket);
  FSocket := ASocket;
  Supports(ASocket, IQuicSegmentedDatagramSocket, FSegmented);
  Supports(ASocket, IQuicBatchReceiveDatagramSocket, FBatched);
end;

procedure TQuicSingleSocketSet.CheckIndex(AIndex: Int32);
begin
  if AIndex <> 0 then
    raise EQuicArgumentException.CreateRes(@SBadIndex);
end;

function TQuicSingleSocketSet.Count: Int32;
begin
  Result := 1;
end;

function TQuicSingleSocketSet.Socket(AIndex: Int32): IQuicDatagramSocket;
begin
  CheckIndex(AIndex);
  Result := FSocket;
end;

function TQuicSingleSocketSet.Segmented(AIndex: Int32): IQuicSegmentedDatagramSocket;
begin
  CheckIndex(AIndex);
  Result := FSegmented;
end;

function TQuicSingleSocketSet.Batched(AIndex: Int32): IQuicBatchReceiveDatagramSocket;
begin
  CheckIndex(AIndex);
  Result := FBatched;
end;

function TQuicSingleSocketSet.IndexOf(const ALocal: TQuicAddress): Int32;
begin
  Result := 0;
end;

procedure TQuicSingleSocketSet.Add(const ASocket: IQuicDatagramSocket);
begin
  if ASocket = nil then
    raise EQuicArgumentException.CreateRes(@SNilSocket);
  raise EQuicNotSupportedException.CreateRes(@SOneSocket);
end;

procedure TQuicSingleSocketSet.Remove(const ALocal: TQuicAddress);
begin
  raise EQuicArgumentException.CreateRes(@SNoSuchSocket);
end;

function TQuicSingleSocketSet.Wait(ATimeout: TQuicDuration; AWriteIndex: Int32;
  var AReadable: TArray<Boolean>): Boolean;
begin
  if AWriteIndex <> -1 then
    CheckIndex(AWriteIndex);
  if System.Length(AReadable) <> 1 then
    SetLength(AReadable, 1);
  Result := FSocket.Wait(ATimeout, AWriteIndex >= 0);
  AReadable[0] := True;
end;

procedure TQuicSingleSocketSet.Wake;
begin
  FSocket.Wake;
end;

procedure TQuicSingleSocketSet.Close;
begin
  FSocket.Close;
end;

end.
