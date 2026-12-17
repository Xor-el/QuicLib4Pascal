{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicPosixUdpOs;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

{$IF DEFINED(QUICLIB_UNIXLIKE)}

uses
  SysUtils,
{$IFDEF FPC}
  BaseUnix,
  Sockets,
  initc,
{$ELSE}
  Posix.SysSocket,
  Posix.NetDB,
  Posix.Fcntl,
  Posix.Errno,
  Posix.Unistd,
{$ENDIF}
  QlpDynamicLibrary,
  QlpQuicSystemTime,
  QlpQuicCommonTypes,
  QlpQuicHostLookup,
  QlpQuicSocketAddress,
  QlpQuicSocketControl;

type
  /// <summary>A POSIX socket is a file descriptor, an int on every target.</summary>
  TQuicPosixUdpHandle = Int32;

  /// <summary>The datagram socket calls on a POSIX target, by file descriptor. Every call
  /// returns the OS error code (0 for none) or a plain result, and raises nothing, except
  /// LookupHost for a host name that is not an ASCII name. Addresses are sockaddr structures in
  /// byte buffers.</summary>
  TQuicPosixUdpOs = class sealed(TObject)
  public
  const
    /// <summary>The most sockets one Wait takes beside the wake.</summary>
    MaxWaitHandles = 8;
  strict private
  type
{$IFDEF FPC}
    TSockAddrLen = Sockets.TSockLen;
    TPollFd = BaseUnix.tpollfd;
    PNetAddrInfo = ^TNetAddrInfo;
    // the C struct addrinfo, whose ai_addrlen is never read; Linux and OpenBSD put ai_addr
    // before ai_canonname
    TNetAddrInfo = record
      ai_flags, ai_family, ai_socktype, ai_protocol: Int32;
      ai_addrlen: UInt32;
{$IF (DEFINED(QUICLIB_LINUX) AND NOT DEFINED(QUICLIB_ANDROID)) OR DEFINED(QUICLIB_OPENBSD)}
      ai_addr: Pointer;
      ai_canonname: PAnsiChar;
{$ELSE}
      ai_canonname: PAnsiChar;
      ai_addr: Pointer;
{$IFEND}
      ai_next: PNetAddrInfo;
    end;
    // getaddrinfo, freeaddrinfo and gai_strerror, from the C library at run time
    TGetAddrInfoFunc = function(ANode, AService: PAnsiChar; AHints: PNetAddrInfo;
      out AList: PNetAddrInfo): Int32; cdecl;
    TFreeAddrInfoProc = procedure(AList: PNetAddrInfo); cdecl;
    TGaiStrErrorFunc = function(AError: Int32): PAnsiChar; cdecl;
{$ELSE}
    TNetAddrInfo = addrinfo;
    PNetAddrInfo = Paddrinfo;
    TSockAddrLen = Posix.SysSocket.socklen_t;
    // nfds_t for the systems this declaration serves: an unsigned long in glibc, an unsigned int
    // in the Darwin and Android libraries; where fpPoll is called the RTL types the count
{$IF DEFINED(QUICLIB_LINUX) AND NOT DEFINED(QUICLIB_ANDROID)}
    TPollCount = NativeUInt;
{$ELSE}
    TPollCount = UInt32;
{$IFEND}
    // poll(2), taken from the C library at run time
    TPollFunc = function(AFds: Pointer; ACount: TPollCount; ATimeoutMs: Int32): Int32; cdecl;
    TPollFd = record
      fd: Int32;
      events: Int16;
      revents: Int16;
    end;
{$ENDIF}
    TDontFragmentSetting = record
      Level, Name, Value: Int32;
    end;
    TDontFragmentSettings = array [0 .. 2] of TDontFragmentSetting;
    // sendmsg and recvmsg, from the C library at run time
    TMessageFunc = function(AHandle: Int32; AMessage: Pointer; AFlags: Int32): NativeInt;
      cdecl;
    // recvmmsg, from the C library at run time
    TMessagesFunc = function(AHandle: Int32; AMessages: Pointer; ACount: UInt32;
      AFlags: Int32; ATimeout: Pointer): Int32; cdecl;
  class var
{$IFDEF FPC}
    FGetAddrInfo: TGetAddrInfoFunc;
    FFreeAddrInfo: TFreeAddrInfoProc;
    FGaiStrError: TGaiStrErrorFunc;
{$ELSE}
    FPoll: TPollFunc;
{$ENDIF}
    FSendMessage, FReceiveMessage: TMessageFunc;
    FReceiveMessages: TMessagesFunc;
    class procedure AddSetting(var ASettings: TDontFragmentSettings; var ACount: Int32;
      ALevel, AName, AValue: Int32); static;
    /// <summary>The don't-fragment options of AFamily here; returns how many.</summary>
    class function DontFragmentSettings(AFamily: TQuicAddressFamily;
      out ASettings: TDontFragmentSettings): Int32; static;
    class function LastError: Int32; static;
    class function SocketError: Int32; static;
    class function SetNonBlocking(AHandle: TQuicPosixUdpHandle): Int32; static;
    class function GetIntOption(AHandle: TQuicPosixUdpHandle; ALevel, AName: Int32;
      out AValue: Int32): Int32; static;
    // the lengths and the control messages of a message recvmsg filled
    class procedure ReadMessage(AMessage: Pointer; ALength: Int32; const AControl: TBytes;
      out ARead: TQuicSocketRead); static;
    class function ReceiveOne(AHandle: TQuicPosixUdpHandle; const ABuffer: TBytes;
      ACapacity: Int32; const AAddress, AControl: TBytes;
      out ARead: TQuicSocketRead): Int32; static;
  private
    class procedure ResolveImports; static;
    class procedure BindMessageCalls; static;
    class function ControlLayout: TQuicControlLayout; static;
    class function SupportsEcn(AFamily: TQuicAddressFamily): Boolean; static;
    class function CLibraryError: Int32; static;
    class function BuildMark(ATos: Int32; AIpv4Level: Boolean;
      const AControl: TBytes): Int32; static;
    class function SendControlled(AHandle: TQuicPosixUdpHandle; const AData: TBytes;
      AOffset, ALength: Int32; const AAddress: TBytes; AAddressLength: Int32;
      const AControl: TBytes; AControlLength: Int32): Int32; static;
  public
  const
    InvalidHandle = -1;
    /// <summary>A non-blocking, close-on-exec datagram socket of AFamily.</summary>
    class function Open(AFamily: TQuicAddressFamily;
      out AHandle: TQuicPosixUdpHandle): Int32; static;
    class procedure Close(AHandle: TQuicPosixUdpHandle); static;
    /// <summary>What a bound socket needs here: nothing.</summary>
    class function Prepare(AHandle: TQuicPosixUdpHandle): Int32; static;
    /// <summary>Sets don't-fragment. AApplied is False when the system has no such option,
    /// which is not an error.</summary>
    class function SetDontFragment(AHandle: TQuicPosixUdpHandle; AFamily: TQuicAddressFamily;
      out AApplied: Boolean): Int32; static;
    /// <summary>Whether the socket has don't-fragment set, read back from the system.</summary>
    class function IsDontFragment(AHandle: TQuicPosixUdpHandle;
      AFamily: TQuicAddressFamily): Boolean; static;
    /// <summary>Whether this system has a don't-fragment option for AFamily.</summary>
    class function HasDontFragment(AFamily: TQuicAddressFamily): Boolean; static;
    /// <summary>Asks for receive and send buffers of AReceive and ASend bytes; a size of 0 is
    /// left as it is. The system may
    /// clamp a size to its limit and say nothing (Linux, at net.core.rmem_max and wmem_max;
    /// macOS, at kern.ipc.maxsockbuf; DragonFly BSD, at its own limit), or refuse a size above
    /// its limit and keep the old one (FreeBSD, NetBSD, OpenBSD, illumos and Solaris: ENOBUFS,
    /// which some of them also return for other reasons). Both are tried, so one may be applied
    /// when the other fails; returns 0, or the OS error of the first that failed. On MIPS,
    /// SPARC, Alpha and PA-RISC Linux numbers these options differently from the values this
    /// unit uses, so the call fails there and stays best effort.</summary>
    class function SetBufferSizes(AHandle: TQuicPosixUdpHandle;
      AReceive, ASend: Int32): Int32; static;
    /// <summary>The sizes the system reports for the buffers, which may differ from what was
    /// asked: some systems report twice what they granted. Returns 0, or the OS error of the
    /// first call that failed; a size whose read failed is 0.</summary>
    class function GetBufferSizes(AHandle: TQuicPosixUdpHandle;
      out AReceive, ASend: Int32): Int32; static;
    class function Bind(AHandle: TQuicPosixUdpHandle; const AAddress: TBytes;
      ALength: Int32): Int32; static;
    class function Connect(AHandle: TQuicPosixUdpHandle; const AAddress: TBytes;
      ALength: Int32): Int32; static;
    class function LocalAddress(AHandle: TQuicPosixUdpHandle; const AAddress: TBytes;
      out ALength: Int32): Int32; static;
    class function SendTo(AHandle: TQuicPosixUdpHandle; const AData: TBytes;
      AOffset, ALength: Int32; const AAddress: TBytes; AAddressLength: Int32): Int32; static;
    /// <summary>The next datagram into ABuffer and its source into AAddress.</summary>
    class function ReceiveFrom(AHandle: TQuicPosixUdpHandle; const ABuffer: TBytes;
      const AAddress: TBytes; out ALength, AAddressLength: Int32): Int32; static;
    /// <summary>Asks the system to report the TOS or traffic class of received datagrams: the
    /// IPv4 option on an IPv4 socket, both on an IPv6 one (the IPv4 option covers the
    /// IPv4-mapped peers of a dual-stack socket; a system that refuses it still reads IPv6
    /// peers). True when the option of the socket's own family took and the message calls are
    /// bound; every refusal, and a system without numbers in the chain, gives False, never an
    /// error. The capability means that the receive option took; a send the system later
    /// refuses goes unmarked, see TQuicUdpSocket.TrySend.</summary>
    class function EnableEcn(AHandle: TQuicPosixUdpHandle;
      AFamily: TQuicAddressFamily): Boolean; static;
    /// <summary>Whether a datagram of the IPv4 level, or the IPv6 level, can be marked here.
    /// </summary>
    class function CanMark(AIpv4Level: Boolean): Boolean; static;
    /// <summary>Whether a datagram to an IPv4-mapped peer of an IPv6 socket can carry the IPv4
    /// level mark. False where the system refuses the IPv4 control message on an IPv6 socket:
    /// illumos does, as the socket is not using IPv4 on the wire.</summary>
    class function MarksMapped: Boolean; static;
    /// <summary>Whether a socket of AFamily marks and reads the ECN codepoint. IPv4 is
    /// Unsettled on Solaris: Oracle Solaris 11.4 refuses IP_RECVTOS at IPPROTO_IP and illumos
    /// accepts it. DragonFly BSD has the IPv6 options but never marks an IPv6 send, so only
    /// IPv4 is Supported; NetBSD and OpenBSD have the IPv6 option only; the other systems this
    /// unit knows have both. A mapped IPv4 peer of an IPv6 socket is marked only where
    /// MarksMapped says so.</summary>
    class function EcnSupport(AFamily: TQuicAddressFamily): TQuicEcnSupport; static;
    /// <summary>Whether recvmsg still delivers the datagram when the control buffer is too
    /// small for its control message, which it then truncates (MSG_CTRUNC): True.</summary>
    class function KeepsDatagramOnShortControl: Boolean; static;
    /// <summary>Sets an int socket option; 0 or the OS error code.</summary>
    class function SetIntOption(AHandle: TQuicPosixUdpHandle; ALevel, AName,
      AValue: Int32): Int32; static;
    /// <summary>Whether an IPv6 socket of this system can carry IPv4 as IPv4-mapped addresses
    /// (::ffff:a.b.c.d) once IPV6_V6ONLY is cleared. DragonFly BSD and OpenBSD do not support
    /// IPv4-mapped addresses: their IPv6 socket is IPv6-only whatever the option says. A
    /// system this unit has no option number for is False too.</summary>
    class function CarriesIpv4OnIpv6: Boolean; static;
    /// <summary>Clears IPV6_V6ONLY on an IPv6 socket, before its bind, when AEnable, else sets
    /// it: a dual-stack socket also sends to and receives from IPv4 hosts as ::ffff:a.b.c.d.
    /// 0, or the system's error code. Where the system does not carry IPv4 on an IPv6 socket
    /// (CarriesIpv4OnIpv6: DragonFly BSD accepts the option, OpenBSD refuses it) this unit
    /// declines to clear it, with the code for an unknown option; where it has no option number
    /// for the system, it declines both, with the same code.</summary>
    class function SetDualStack(AHandle: TQuicPosixUdpHandle; AEnable: Boolean): Int32; static;
    /// <summary>sendmsg with one control message carrying ATos: IP_TOS at the IPv4 level when
    /// AIpv4Level, else IPV6_TCLASS at the IPv6 level. AControl is the buffer the message is
    /// built in, at least 64 bytes.</summary>
    class function SendMarked(AHandle: TQuicPosixUdpHandle; const AData: TBytes;
      AOffset, ALength: Int32; const AAddress: TBytes; AAddressLength, ATos: Int32;
      AIpv4Level: Boolean; const AControl: TBytes): Int32; static;
    /// <summary>Whether the system segments a send for AHandle (Linux and Android with
    /// UDP_SEGMENT, from kernel 4.18). The question sets the option of the socket to 0, which
    /// changes nothing.</summary>
    class function CanSegment(AHandle: TQuicPosixUdpHandle): Boolean; static;
    /// <summary>One sendmsg that the system cuts into datagrams of ASegmentSize bytes, the last
    /// possibly shorter, with the control message of SendMarked before the segment size when
    /// AMarked. Only where CanSegment. AControl is the buffer the messages are
    /// built in, at least 64 bytes.</summary>
    class function SendSegmented(AHandle: TQuicPosixUdpHandle; const AData: TBytes;
      AOffset, ALength, ASegmentSize: Int32; const AAddress: TBytes; AAddressLength: Int32;
      AMarked: Boolean; ATos: Int32; AIpv4Level: Boolean; const AControl: TBytes): Int32; static;
    /// <summary>True for EIO, which a device that cannot checksum the segments answers a
    /// segmented send with.</summary>
    class function IsSegmentRefused(AError: Int32): Boolean; static;
    /// <summary>recvmsg; ATos is the TOS byte or traffic class of the datagram when AHasTos,
    /// which a truncated or absent control message leaves False. AControl takes the control
    /// data.</summary>
    class function ReceiveMarked(AHandle: TQuicPosixUdpHandle; const ABuffer, AAddress,
      AControl: TBytes; out ALength, AAddressLength, ATos: Int32;
      out AHasTos: Boolean): Int32; static;
    /// <summary>Whether the system can join datagrams of one peer into one receive for AHandle
    /// (Linux and Android with UDP_GRO, from kernel 5.0). The question sets the option of the
    /// socket to 0, so ask it before SetCoalescing.</summary>
    class function CanCoalesce(AHandle: TQuicPosixUdpHandle): Boolean; static;
    /// <summary>Turns the joining of received datagrams on or off; False when the system
    /// refuses.</summary>
    class function SetCoalescing(AHandle: TQuicPosixUdpHandle;
      AEnable: Boolean): Boolean; static;
    /// <summary>The most messages one ReceiveBatch reads here: above 1 where recvmmsg is
    /// there (Linux, Android, NetBSD, OpenBSD and Oracle Solaris).</summary>
    class function ReceiveMessages: Int32; static;
    /// <summary>
    /// Reads up to AWanted messages, message i into ASlotSize bytes of ABuffer at i *
    /// ASlotSize, its source into AAddresses[i], its control data into AControls[i] and its
    /// sizes into AReads[i]; ACount came, at most ReceiveMessages. ABuffer holds ASlotSize
    /// bytes for each wanted message, and there are as many of the others. 0 with an ACount of
    /// at least 1, else the error and an ACount of 0.
    /// </summary>
    class function ReceiveBatch(AHandle: TQuicPosixUdpHandle; const ABuffer: TBytes;
      ASlotSize: Int32; const AAddresses, AControls: TArray<TBytes>; AWanted: Int32;
      var AReads: array of TQuicSocketRead; out ACount: Int32): Int32; static;
    /// <summary>One byte on a connected socket; every error is ignored.</summary>
    class procedure SendByte(AHandle: TQuicPosixUdpHandle); static;
    /// <summary>Discards everything waiting on a connected socket.</summary>
    class procedure Drain(AHandle: TQuicPosixUdpHandle); static;
    class function IsWouldBlock(AError: Int32): Boolean; static;
    /// <summary>True for EINVAL.</summary>
    class function IsInvalidArgument(AError: Int32): Boolean; static;
    /// <summary>True for EADDRNOTAVAIL (the address is not one of this host's) and for
    /// EAFNOSUPPORT (the host has no such address family): the errors of opening or binding a
    /// socket to an address this host cannot have.</summary>
    class function IsAddressUnavailable(AError: Int32): Boolean; static;
    /// <summary>Whether a datagram marked CE is carried with its mark: True, no system this
    /// unit knows refuses a send marked CE alone.</summary>
    class function CanSendCe: Boolean; static;
    /// <summary>The IPv4 and IPv6 addresses the system resolver gives AHost (an ASCII name or a
    /// numeric address): getaddrinfo with no family, datagram sockets and no flags, in the
    /// system's order, without exact duplicates, with port 0 and the scope id of an IPv6
    /// result. Blocks for as long as the system resolver does. Returns 0, which means at least
    /// one address, or an EAI_* code that only the questions below interpret. Raises
    /// EQuicArgumentException for an empty name, one with a NUL and one with a byte of $80 or
    /// more.</summary>
    class function LookupHost(const AHost: AnsiString;
      out AAddresses: TArray<TQuicAddress>): Int32; static;
    /// <summary>True for a lookup error that says the name has no address: EAI_NONAME, and
    /// EAI_NODATA where the system has it.</summary>
    class function IsHostNotFound(AError: Int32): Boolean; static;
    /// <summary>True for a lookup error that may pass on retry: EAI_AGAIN.</summary>
    class function IsLookupRetryable(AError: Int32): Boolean; static;
    /// <summary>The system's text for a lookup error, for messages.</summary>
    class function LookupErrorText(AError: Int32): string; static;
    /// <summary>True for a receive error that concerns one datagram or one path.</summary>
    class function IsTransientReceiveError(AError: Int32): Boolean; static;
    /// <summary>The error of a network reported unreachable.</summary>
    class function NetworkUnreachableError: Int32; static;
    /// <summary>The error of a host reported unreachable.</summary>
    class function HostUnreachableError: Int32; static;
    /// <summary>The error of a handle that is no socket.</summary>
    class function NotSocketError: Int32; static;
    /// <summary>Waits at most ATimeoutUs for one of AHandles to be readable, or that at
    /// AWriteIndex (-1 for none) writable, or for AWake to be readable. AReady, as long as
    /// AHandles, is True for each that is ready: readable, failed or, at AWriteIndex, writable.
    /// At most MaxWaitHandles. A signal never extends the wait.</summary>
    class function Wait(const AHandles: array of TQuicPosixUdpHandle;
      AWake: TQuicPosixUdpHandle; AWriteIndex: Int32; ATimeoutUs: Int64;
      var AReady: array of Boolean; out AWoken: Boolean): Int32; static;
  end;

{$IFEND}

implementation

{$IF DEFINED(QUICLIB_UNIXLIKE)}

const
  // poll(2) events and the close-on-exec flag, the same on every POSIX target
  PollIn = $0001;
  PollOut = $0004;
  CloseOnExec = 1;
  // SOCK_CLOEXEC; Darwin has none, so fcntl marks its sockets
{$IF DEFINED(QUICLIB_LINUX) OR DEFINED(QUICLIB_ANDROID) OR DEFINED(QUICLIB_SOLARIS)}
  SocketCloseOnExec = $80000;
{$ELSEIF DEFINED(QUICLIB_OPENBSD)}
  SocketCloseOnExec = $8000;
{$ELSEIF DEFINED(QUICLIB_BSD)}
  SocketCloseOnExec = $10000000;
{$ELSE}
  SocketCloseOnExec = 0;
{$IFEND}
  IpProtoIp = 0;
  IpProtoUdp = 17;
  IpProtoIpv6 = 41;
{$IFDEF FPC}
  ErrInterrupted = ESysEINTR;
  ErrAgain = ESysEAGAIN;
  ErrWouldBlock = ESysEWOULDBLOCK;
  ErrConnReset = ESysECONNRESET;
  ErrConnRefused = ESysECONNREFUSED;
  ErrNetReset = ESysENETRESET;
  ErrNetUnreachable = ESysENETUNREACH;
  ErrHostUnreachable = ESysEHOSTUNREACH;
  ErrNotSocket = ESysENOTSOCK;
  ErrMessageSize = ESysEMSGSIZE;
  ErrNoProtocolOption = ESysENOPROTOOPT;
  ErrNotSupported = ESysEOPNOTSUPP;
  ErrInvalidArgument = ESysEINVAL;
  ErrAddressNotAvailable = ESysEADDRNOTAVAIL;
  ErrFamilyNotSupported = ESysEAFNOSUPPORT;
  ErrInputOutput = ESysEIO;
{$ELSE}
  ErrInterrupted = EINTR;
  ErrAgain = EAGAIN;
  ErrWouldBlock = EWOULDBLOCK;
  ErrConnReset = ECONNRESET;
  ErrConnRefused = ECONNREFUSED;
  ErrNetReset = ENETRESET;
  ErrNetUnreachable = ENETUNREACH;
  ErrHostUnreachable = EHOSTUNREACH;
  ErrNotSocket = ENOTSOCK;
  ErrMessageSize = EMSGSIZE;
  ErrNoProtocolOption = ENOPROTOOPT;
  ErrNotSupported = EOPNOTSUPP;
  ErrInvalidArgument = EINVAL;
  ErrAddressNotAvailable = EADDRNOTAVAIL;
  ErrFamilyNotSupported = EAFNOSUPPORT;
  ErrInputOutput = EIO;
{$ENDIF}
  MicrosPerMilli = 1000;

const
  // a number a system does not have: no option or message type is negative (IPPROTO_IP is 0), and
  // where an EAI_* code is -1 the system does not use this stand-in for it
  NoValue = -1;

// The ECN numbers of each system: the option that reports the TOS byte or traffic class
// of a received datagram, the type of the control message that carries it in and out, the width
// of the IPv4 message when sent, the alignment of control data, MSG_CTRUNC, whether the IPv6
// option also reports IPv4 peers, whether the IPv4 message marks a send to a mapped peer of an IPv6
// socket (MappedIpv4Marking), and where the message calls are. NoValue where a family
// cannot mark. Ipv4EcnSupport and Ipv6EcnSupport say what a socket of the family does on the
// system: Supported where a socket of the family marks a send and reads the codepoint,
// Unsupported where it cannot do both, Unsettled where systems that share the header differ.
// The comment of each arm names the headers the numbers come from.
{$IF DEFINED(QUICLIB_LINUX) OR DEFINED(QUICLIB_ANDROID)}
// linux/in.h, linux/in6.h, bits/socket.h. The IPv4 TOS comes back as the type IP_TOS (1 byte);
// the kernel ignores IPV6_TCLASS for a mapped destination, so those take IP_TOS
const
  IpRecvTos = 13;
  IpTosReceivedType = 1;
  IpTosSendType = 1;
  IpTosSendSize = 4;
  Ipv6RecvTclass = 66;
  Ipv6Tclass = 67;
  MappedViaIpv6Receive = False;
  MappedIpv4Marking = True;
  Ipv4EcnSupport = TQuicEcnSupport.Supported;
  Ipv6EcnSupport = TQuicEcnSupport.Supported;
  ControlAlignment = SizeOf(NativeUInt);
  MsgControlTruncated = $08;
  SocketLibrary = '';
  SendMessageName = 'sendmsg';
  ReceiveMessageName = 'recvmsg';
  // the EAI_* numbers of netdb.h: glibc and musl count down from -1, bionic up from 1
{$IFDEF QUICLIB_ANDROID}
  EaiNoName = 8;
  EaiNoData = 7;
  EaiAgain = 2;
  EaiFail = 4;
{$ELSE}
  EaiNoName = -2;
  EaiNoData = -5;
  EaiAgain = -3;
  EaiFail = -4;
{$ENDIF}
type
  // msg_iovlen, msg_controllen and cmsg_len are size_t
  TMessageCount = NativeUInt;
  TControlLength = NativeUInt;
{$ELSEIF DEFINED(QUICLIB_MACOS) OR DEFINED(QUICLIB_IOS)}
// xnu bsd/netinet/in.h, bsd/netinet6/in6.h, bsd/sys/socket.h. The IP_TOS message must be an int:
// a one-byte one is ignored without an error. IPv4 peers of an IPv6 socket come back through
// IPV6_TCLASS, and IP_RECVTOS is refused on an IPv6 socket. __DARWIN_ALIGN32 is 4
const
  IpRecvTos = 27;
  IpTosReceivedType = 27;
  IpTosSendType = 3;
  IpTosSendSize = 4;
  Ipv6RecvTclass = 35;
  Ipv6Tclass = 36;
  MappedViaIpv6Receive = True;
  MappedIpv4Marking = True;
  Ipv4EcnSupport = TQuicEcnSupport.Supported;
  Ipv6EcnSupport = TQuicEcnSupport.Supported;
  ControlAlignment = 4;
  MsgControlTruncated = $20;
  SocketLibrary = '';
  SendMessageName = 'sendmsg';
  ReceiveMessageName = 'recvmsg';
  // the EAI_* numbers of netdb.h
  EaiNoName = 8;
  EaiNoData = 7;
  EaiAgain = 2;
  EaiFail = 4;
type
  TMessageCount = Int32;
  TControlLength = UInt32;
{$ELSEIF DEFINED(QUICLIB_FREEBSD)}
// sys/netinet/in.h, sys/netinet6/in6.h, sys/sys/socket.h of FreeBSD. The IP_TOS message must be
// one byte (four give EINVAL); IPv4 peers of an IPv6 socket come back through IPV6_TCLASS, which
// a socket that is not dual-stack never sees; _ALIGN is the size of a register
const
  IpRecvTos = 68;
  IpTosReceivedType = 68;
  IpTosSendType = 3;
  IpTosSendSize = 1;
  Ipv6RecvTclass = 57;
  Ipv6Tclass = 61;
  MappedViaIpv6Receive = True;
  MappedIpv4Marking = True;
  Ipv4EcnSupport = TQuicEcnSupport.Supported;
  Ipv6EcnSupport = TQuicEcnSupport.Supported;
  ControlAlignment = SizeOf(NativeInt);
  MsgControlTruncated = $20;
  SocketLibrary = '';
  SendMessageName = 'sendmsg';
  ReceiveMessageName = 'recvmsg';
  // the EAI_* numbers of netdb.h; getaddrinfo no longer returns EAI_NODATA
  EaiNoName = 8;
  EaiNoData = 7;
  EaiAgain = 2;
  EaiFail = 4;
type
  TMessageCount = Int32;
  TControlLength = UInt32;
{$ELSEIF DEFINED(QUICLIB_DRAGONFLY)}
// sys/netinet/in.h of DragonFly 6.0 and later, IPv4 as FreeBSD. IPV6_RECVTCLASS (57) and
// IPV6_TCLASS (61) exist and the receive reports the class, but ip6_output never writes the
// class of a send, so an IPv6 socket stays unmarked
const
  IpRecvTos = 68;
  IpTosReceivedType = 68;
  IpTosSendType = 3;
  IpTosSendSize = 1;
  Ipv6RecvTclass = NoValue;
  Ipv6Tclass = NoValue;
  MappedViaIpv6Receive = False;
  MappedIpv4Marking = True;
  Ipv4EcnSupport = TQuicEcnSupport.Supported;
  Ipv6EcnSupport = TQuicEcnSupport.Unsupported;
  ControlAlignment = SizeOf(NativeInt);
  MsgControlTruncated = $20;
  SocketLibrary = '';
  SendMessageName = 'sendmsg';
  ReceiveMessageName = 'recvmsg';
  // the EAI_* numbers of netdb.h
  EaiNoName = 8;
  EaiNoData = 7;
  EaiAgain = 2;
  EaiFail = 4;
type
  TMessageCount = Int32;
  TControlLength = UInt32;
{$ELSEIF DEFINED(QUICLIB_NETBSD) OR DEFINED(QUICLIB_OPENBSD)}
// sys/netinet6/in6.h. There is no IPv4 TOS to receive, and an IPv4 message is ignored (OpenBSD)
// or refused (NetBSD): IPv6 only, with the KAME traffic class. Control data is aligned to
// ALIGNBYTES (machine/cdefs.h of NetBSD, machine/_types.h of OpenBSD), which a CPU sets by its own
// C types: 4 on i386, 16 on NetBSD aarch64, sparc64 and riscv and on OpenBSD sparc64, 8 on every
// other CPU (32-bit arm in its EABI, powerpc, mips, amd64, OpenBSD arm64 and riscv64). A wrong
// value would fail every marked send with EINVAL and read nothing
const
  IpRecvTos = NoValue;
  IpTosReceivedType = NoValue;
  IpTosSendType = NoValue;
  IpTosSendSize = NoValue;
  Ipv6RecvTclass = 57;
  Ipv6Tclass = 61;
  MappedViaIpv6Receive = False;
  MappedIpv4Marking = True;
  Ipv4EcnSupport = TQuicEcnSupport.Unsupported;
  Ipv6EcnSupport = TQuicEcnSupport.Supported;
{$IF DEFINED(CPUI386)}
  ControlAlignment = 4;
{$ELSEIF DEFINED(CPUSPARC64) OR (DEFINED(QUICLIB_NETBSD) AND (DEFINED(CPUAARCH64)
  OR DEFINED(CPURISCV64)))}
  ControlAlignment = 16;
{$ELSE}
  ControlAlignment = 8;
{$IFEND}
  MsgControlTruncated = $20;
  SocketLibrary = '';
  SendMessageName = 'sendmsg';
  ReceiveMessageName = 'recvmsg';
  // the EAI_* numbers of netdb.h: NetBSD counts up from 1, OpenBSD down from -1
{$IFDEF QUICLIB_OPENBSD}
  EaiNoName = -2;
  EaiNoData = -5;
  EaiAgain = -3;
  EaiFail = -4;
{$ELSE}
  EaiNoName = 8;
  EaiNoData = 7;
  EaiAgain = 2;
  EaiFail = 4;
{$ENDIF}
type
  TMessageCount = Int32;
  TControlLength = UInt32;
{$ELSEIF DEFINED(QUICLIB_SOLARIS)}
// illumos uts/common/netinet/in.h and sys/socket.h. The calls are the XPG4.2 ones, which read
// msg_control (the plain ones read msg_accrights); IPv4 peers of an IPv6 socket come back through
// IPV6_TCLASS. The capability is the probe, the option being accepted, and a message of type $0C
// of another length reads as nothing. Oracle Solaris 11.4 refuses IP_RECVTOS at IPPROTO_IP, so
// IPv4 sockets run unmarked there; illumos accepts it. Data is aligned to 4 on every CPU; SPARC
// aligns the header to 8, which changes nothing for the 13 and 16 byte messages here. illumos
// refuses the IPv4 control message on an IPv6 socket, which is not using IPv4 on the wire, so a
// mapped peer is sent unmarked (MappedIpv4Marking).
const
  IpRecvTos = $0C;
  IpTosReceivedType = $0C;
  IpTosSendType = 3;
  IpTosSendSize = 4;
  Ipv6RecvTclass = $19;
  Ipv6Tclass = $26;
  MappedViaIpv6Receive = True;
  MappedIpv4Marking = False;
  Ipv4EcnSupport = TQuicEcnSupport.Unsettled;
  Ipv6EcnSupport = TQuicEcnSupport.Supported;
  ControlAlignment = 4;
  MsgControlTruncated = $10;
  SocketLibrary = 'libsocket.so.1';
  SendMessageName = '__xnet_sendmsg';
  ReceiveMessageName = '__xnet_recvmsg';
  // the EAI_* numbers of netdb.h
  EaiNoName = 8;
  EaiNoData = 7;
  EaiAgain = 2;
  EaiFail = 4;
type
  TMessageCount = Int32;
  TControlLength = UInt32;
{$ELSE}
// a system without numbers here runs unmarked
const
  IpRecvTos = NoValue;
  IpTosReceivedType = NoValue;
  IpTosSendType = NoValue;
  IpTosSendSize = NoValue;
  Ipv6RecvTclass = NoValue;
  Ipv6Tclass = NoValue;
  MappedViaIpv6Receive = False;
  MappedIpv4Marking = False;
  Ipv4EcnSupport = TQuicEcnSupport.Unsupported;
  Ipv6EcnSupport = TQuicEcnSupport.Unsupported;
  ControlAlignment = SizeOf(NativeInt);
  MsgControlTruncated = 0;
  SocketLibrary = '';
  SendMessageName = 'sendmsg';
  ReceiveMessageName = 'recvmsg';
  EaiNoName = NoValue;
  EaiNoData = NoValue;
  EaiAgain = NoValue;
  EaiFail = NoValue;
type
  TMessageCount = Int32;
  TControlLength = UInt32;
{$IFEND}

// IPV6_V6ONLY: linux/in6.h; netinet6/in6.h of xnu and the BSDs; netinet/in.h of illumos, where
// IPV6_TCLASS is 0x26 and this is the next number
// DualStackCarriesIpv4: whether clearing it lets the socket carry IPv4. DragonFly BSD and
// OpenBSD do not support IPv4-mapped addresses: their IPv6 socket is IPv6-only.
{$IF DEFINED(QUICLIB_LINUX) OR DEFINED(QUICLIB_ANDROID)}
const
  Ipv6V6Only = 26;
  DualStackCarriesIpv4 = True;
{$ELSEIF DEFINED(QUICLIB_SOLARIS)}
const
  Ipv6V6Only = $27;
  DualStackCarriesIpv4 = True;
{$ELSEIF DEFINED(QUICLIB_DRAGONFLY) OR DEFINED(QUICLIB_OPENBSD)}
const
  Ipv6V6Only = 27;
  DualStackCarriesIpv4 = False;
{$ELSEIF DEFINED(QUICLIB_MACOS) OR DEFINED(QUICLIB_IOS) OR DEFINED(QUICLIB_BSD)}
const
  Ipv6V6Only = 27;
  DualStackCarriesIpv4 = True;
{$ELSE}
// a system without a number here keeps the IPv6 socket as the system makes it
const
  Ipv6V6Only = NoValue;
  DualStackCarriesIpv4 = False;
{$IFEND}

// UDP_SEGMENT and UDP_GRO of linux/udp.h at SOL_UDP: the first takes a 16-bit segment size, the
// second is switched by an int and reports the segment size of a joined receive as an int
{$IF DEFINED(QUICLIB_LINUX) OR DEFINED(QUICLIB_ANDROID)}
const
  UdpSegment = 103;
  UdpGro = 104;
{$ELSE}
const
  UdpSegment = NoValue;
  UdpGro = NoValue;
{$IFEND}

// recvmmsg, the messages one call of it reads, and MSG_TRUNC of sys/socket.h. FreeBSD's is a
// loop over recvmsg in its C library, and DragonFly BSD declares none. On Solaris it is the XPG
// call, as sendmsg and recvmsg are: the plain one reads another msghdr. illumos has none, and
// the lookup finds nothing there
{$IF DEFINED(QUICLIB_LINUX) OR DEFINED(QUICLIB_ANDROID)}
const
  ReceiveMessagesName = 'recvmmsg';
  MaxReceiveMessages = 8;
  MsgDataTruncated = $20;
{$ELSEIF DEFINED(QUICLIB_NETBSD) OR DEFINED(QUICLIB_OPENBSD)}
const
  ReceiveMessagesName = 'recvmmsg';
  MaxReceiveMessages = 8;
  MsgDataTruncated = $10;
{$ELSEIF DEFINED(QUICLIB_SOLARIS)}
const
  ReceiveMessagesName = '__xnet_recvmmsg';
  MaxReceiveMessages = 8;
  MsgDataTruncated = $20;
{$ELSE}
const
  ReceiveMessagesName = '';
  MaxReceiveMessages = 1;
  MsgDataTruncated = 0;
{$IFEND}

type
  // struct iovec and struct msghdr of the system above
  TIoVector = record
    Base: Pointer;
    Len: NativeUInt;
  end;
  PIoVector = ^TIoVector;
  TMessageHeader = record
    Name: Pointer;
    NameLength: UInt32;
    Vectors: PIoVector;
    VectorCount: TMessageCount;
    Control: Pointer;
    ControlLength: TControlLength;
    Flags: Int32;
  end;
  PMessageHeader = ^TMessageHeader;
  // the msg_len of struct mmsghdr: an ssize_t on Solaris, else an unsigned int
{$IFDEF QUICLIB_SOLARIS}
  TReceivedLength = NativeInt;
{$ELSE}
  TReceivedLength = UInt32;
{$ENDIF}
  // struct mmsghdr
  TMultiMessageHeader = record
    Header: TMessageHeader;
    Received: TReceivedLength;
  end;

resourcestring
  SLookupFailed = 'the name lookup failed with error %d';

{ TQuicPosixUdpOs }

class procedure TQuicPosixUdpOs.ResolveImports;
{$IFDEF FPC}
var
  LLibrary: NativeUInt;
{$ENDIF}
begin
{$IFDEF FPC}
  // the sockets unit has no getaddrinfo; a missing library or symbol makes every lookup fail
  LLibrary := TDynamicLibrary.Open(SocketLibrary);
  FGetAddrInfo := TGetAddrInfoFunc(TDynamicLibrary.Resolve(LLibrary, 'getaddrinfo'));
  FFreeAddrInfo := TFreeAddrInfoProc(TDynamicLibrary.Resolve(LLibrary, 'freeaddrinfo'));
  FGaiStrError := TGaiStrErrorFunc(TDynamicLibrary.Resolve(LLibrary, 'gai_strerror'));
{$ELSE}
  // the global namespace handle stays open for the process lifetime
  FPoll := TPollFunc(TDynamicLibrary.Resolve(TDynamicLibrary.Open(''), 'poll'));
{$ENDIF}
  BindMessageCalls;
end;

class function TQuicPosixUdpOs.CLibraryError: Int32;
begin
{$IFDEF FPC}
  // the sockets unit makes system calls of its own, which set the RTL's errno
  Result := fpgetCerrno;
{$ELSE}
  Result := LastError;
{$ENDIF}
end;

class function TQuicPosixUdpOs.IsInvalidArgument(AError: Int32): Boolean;
begin
  Result := AError = ErrInvalidArgument;
end;

class function TQuicPosixUdpOs.IsAddressUnavailable(AError: Int32): Boolean;
begin
  Result := (AError = ErrAddressNotAvailable) or (AError = ErrFamilyNotSupported);
end;

class function TQuicPosixUdpOs.CanSendCe: Boolean;
begin
  Result := True;
end;

class function TQuicPosixUdpOs.LookupHost(const AHost: AnsiString;
  out AAddresses: TArray<TQuicAddress>): Int32;
var
  LHints: TNetAddrInfo;
  LList, LEntry: PNetAddrInfo;
  LAddress: TQuicAddress;
begin
  AAddresses := nil;
  TQuicHostLookup.CheckHost(AHost);
{$IFDEF FPC}
  if not (Assigned(FGetAddrInfo) and Assigned(FFreeAddrInfo)) then
    Exit(EaiFail);
{$ENDIF}
  LHints := Default(TNetAddrInfo);
  LHints.ai_socktype := SOCK_DGRAM;
  LList := nil;
{$IFDEF FPC}
  Result := FGetAddrInfo(PAnsiChar(AHost), nil, @LHints, LList);
{$ELSE}
  Result := getaddrinfo(PAnsiChar(AHost), nil, LHints, LList);
{$ENDIF}
  if Result <> 0 then
    Exit;
  try
    LEntry := LList;
    while LEntry <> nil do
    begin
      if TQuicHostLookup.TryReadEntry(LEntry^.ai_family, LEntry^.ai_addr, LAddress) then
        TQuicHostLookup.Append(AAddresses, LAddress);
      LEntry := LEntry^.ai_next;
    end;
  finally
{$IFDEF FPC}
    FFreeAddrInfo(LList);
{$ELSE}
    freeaddrinfo(LList^);
{$ENDIF}
  end;
  // a name whose results are all of other families has no address for this library
  Result := TQuicHostLookup.Outcome(AAddresses, EaiNoName);
end;

class function TQuicPosixUdpOs.IsHostNotFound(AError: Int32): Boolean;
begin
  Result := ((EaiNoName <> NoValue) and (AError = EaiNoName)) or
    ((EaiNoData <> NoValue) and (AError = EaiNoData));
end;

class function TQuicPosixUdpOs.IsLookupRetryable(AError: Int32): Boolean;
begin
  Result := (EaiAgain <> NoValue) and (AError = EaiAgain);
end;

class function TQuicPosixUdpOs.LookupErrorText(AError: Int32): string;
var
  LText: PAnsiChar;
begin
  LText := nil;
{$IFDEF FPC}
  if Assigned(FGaiStrError) then
    LText := FGaiStrError(AError);
{$ELSE}
  LText := gai_strerror(AError);
{$ENDIF}
  if LText = nil then
    Result := Format(SLookupFailed, [AError])
  else
    Result := UTF8ToString(LText);
end;

class function TQuicPosixUdpOs.LastError: Int32;
begin
{$IFDEF FPC}
  Result := fpGetErrno;
{$ELSE}
  Result := GetLastError;
{$ENDIF}
end;

class function TQuicPosixUdpOs.SocketError: Int32;
begin
{$IF DEFINED(FPC) AND DEFINED(QUICLIB_ANDROID)}
  // the sockets unit calls the C library here, which sets the C library's errno
  Result := fpgetCerrno;
{$ELSE}
  Result := LastError;
{$IFEND}
end;

class function TQuicPosixUdpOs.DontFragmentSettings(AFamily: TQuicAddressFamily;
  out ASettings: TDontFragmentSettings): Int32;
{$IF DEFINED(QUICLIB_LINUX) OR DEFINED(QUICLIB_ANDROID)}
const
  // PROBE sets don't-fragment but ignores the kernel's path MTU, which forged ICMP can lower
  IpMtuDiscover = 10;
  Ipv6MtuDiscover = 23;
  Ipv6DontFragment = 62;
  PmtuDiscoverProbe = 3;
{$ELSEIF DEFINED(QUICLIB_MACOS) OR DEFINED(QUICLIB_IOS)}
const
  IpDontFragment = 28;
  Ipv6DontFragment = 62;
{$ELSEIF DEFINED(QUICLIB_FREEBSD)}
const
  IpDontFragment = 67;
  Ipv6DontFragment = 62;
{$ELSEIF DEFINED(QUICLIB_BSD)}
const
  Ipv6DontFragment = 62;
{$ELSEIF DEFINED(QUICLIB_SOLARIS)}
const
  IpDontFragment = $1B;
  Ipv6DontFragment = $21;
{$IFEND}
begin
  Result := 0;
  ASettings := Default(TDontFragmentSettings);
{$IF DEFINED(QUICLIB_LINUX) OR DEFINED(QUICLIB_ANDROID)}
  // on an IPv6 socket the IPv4 option covers the IPv4-mapped destinations
  AddSetting(ASettings, Result, IpProtoIp, IpMtuDiscover, PmtuDiscoverProbe);
  if AFamily = TQuicAddressFamily.IPv6 then
  begin
    AddSetting(ASettings, Result, IpProtoIpv6, Ipv6MtuDiscover, PmtuDiscoverProbe);
    AddSetting(ASettings, Result, IpProtoIpv6, Ipv6DontFragment, 1);
  end;
{$ELSEIF DEFINED(QUICLIB_MACOS) OR DEFINED(QUICLIB_IOS) OR DEFINED(QUICLIB_FREEBSD)
  OR DEFINED(QUICLIB_SOLARIS)}
  if AFamily = TQuicAddressFamily.IPv6 then
    AddSetting(ASettings, Result, IpProtoIpv6, Ipv6DontFragment, 1)
  else
    AddSetting(ASettings, Result, IpProtoIp, IpDontFragment, 1);
{$ELSEIF DEFINED(QUICLIB_BSD)}
  if AFamily = TQuicAddressFamily.IPv6 then
    AddSetting(ASettings, Result, IpProtoIpv6, Ipv6DontFragment, 1);
{$IFEND}
end;

class procedure TQuicPosixUdpOs.AddSetting(var ASettings: TDontFragmentSettings;
  var ACount: Int32; ALevel, AName, AValue: Int32);
begin
  ASettings[ACount].Level := ALevel;
  ASettings[ACount].Name := AName;
  ASettings[ACount].Value := AValue;
  Inc(ACount);
end;

class function TQuicPosixUdpOs.SetNonBlocking(AHandle: TQuicPosixUdpHandle): Int32;
var
  LFlags: Int32;
begin
{$IFDEF FPC}
  LFlags := fpFcntl(AHandle, F_GETFL, 0);
  if LFlags >= 0 then
    LFlags := fpFcntl(AHandle, F_SETFL, LFlags or O_NONBLOCK);
{$ELSE}
  LFlags := fcntl(AHandle, F_GETFL, 0);
  if LFlags >= 0 then
    LFlags := fcntl(AHandle, F_SETFL, LFlags or O_NONBLOCK);
{$ENDIF}
  if LFlags < 0 then
    Result := LastError
  else
    Result := 0;
end;

class function TQuicPosixUdpOs.Open(AFamily: TQuicAddressFamily;
  out AHandle: TQuicPosixUdpHandle): Int32;
var
  LFlags: Int32;
begin
  LFlags := SocketCloseOnExec;
  repeat
{$IFDEF FPC}
    AHandle := fpSocket(TQuicSocketAddress.FamilyNumber(AFamily), SOCK_DGRAM or LFlags,
      IpProtoUdp);
{$ELSE}
    AHandle := socket(TQuicSocketAddress.FamilyNumber(AFamily), SOCK_DGRAM or LFlags,
      IpProtoUdp);
{$ENDIF}
    // a kernel older than the flag refuses it; a real failure repeats without it
    if (AHandle >= 0) or (LFlags = 0) then
      Break;
    LFlags := 0;
  until False;
  if AHandle < 0 then
  begin
    AHandle := InvalidHandle;
    Exit(SocketError);
  end;
  // a child process this one starts must not inherit the socket
  if LFlags = 0 then
{$IFDEF FPC}
    fpFcntl(AHandle, F_SETFD, CloseOnExec);
{$ELSE}
    fcntl(AHandle, F_SETFD, CloseOnExec);
{$ENDIF}
  Result := SetNonBlocking(AHandle);
  if Result <> 0 then
  begin
    Close(AHandle);
    AHandle := InvalidHandle;
  end;
end;

class procedure TQuicPosixUdpOs.Close(AHandle: TQuicPosixUdpHandle);
begin
{$IFDEF FPC}
  fpClose(AHandle);
{$ELSE}
  __close(AHandle);
{$ENDIF}
end;

class function TQuicPosixUdpOs.Prepare(AHandle: TQuicPosixUdpHandle): Int32;
begin
  Result := 0;
end;

class function TQuicPosixUdpOs.SetDontFragment(AHandle: TQuicPosixUdpHandle;
  AFamily: TQuicAddressFamily; out AApplied: Boolean): Int32;
var
  LSettings: TDontFragmentSettings;
  LCount, LI, LValue, LError: Int32;
  LFailed: Boolean;
begin
  LCount := DontFragmentSettings(AFamily, LSettings);
  AApplied := LCount > 0;
  for LI := 0 to LCount - 1 do
  begin
    LValue := LSettings[LI].Value;
{$IFDEF FPC}
    LFailed := fpSetSockOpt(AHandle, LSettings[LI].Level, LSettings[LI].Name, @LValue,
      SizeOf(LValue)) <> 0;
{$ELSE}
    LFailed := setsockopt(AHandle, LSettings[LI].Level, LSettings[LI].Name, LValue,
      SizeOf(LValue)) <> 0;
{$ENDIF}
    if LFailed then
    begin
      LError := SocketError;
      if (LError <> ErrNoProtocolOption) and (LError <> ErrNotSupported) then
        Exit(LError);
      AApplied := False;
    end;
  end;
  Result := 0;
end;

class function TQuicPosixUdpOs.IsDontFragment(AHandle: TQuicPosixUdpHandle;
  AFamily: TQuicAddressFamily): Boolean;
var
  LSettings: TDontFragmentSettings;
  LCount, LI, LValue: Int32;
begin
  LCount := DontFragmentSettings(AFamily, LSettings);
  if LCount = 0 then
    Exit(False);
  for LI := 0 to LCount - 1 do
    if (GetIntOption(AHandle, LSettings[LI].Level, LSettings[LI].Name, LValue) <> 0) or
      (LValue <> LSettings[LI].Value) then
      Exit(False);
  Result := True;
end;

class function TQuicPosixUdpOs.HasDontFragment(AFamily: TQuicAddressFamily): Boolean;
var
  LSettings: TDontFragmentSettings;
begin
  Result := DontFragmentSettings(AFamily, LSettings) > 0;
end;

class function TQuicPosixUdpOs.GetIntOption(AHandle: TQuicPosixUdpHandle; ALevel,
  AName: Int32; out AValue: Int32): Int32;
var
  LLength: TSockAddrLen;
  LFailed: Boolean;
begin
  AValue := 0;
  LLength := SizeOf(AValue);
{$IFDEF FPC}
  LFailed := fpGetSockOpt(AHandle, ALevel, AName, @AValue, @LLength) <> 0;
{$ELSE}
  LFailed := getsockopt(AHandle, ALevel, AName, AValue, LLength) <> 0;
{$ENDIF}
  if LFailed then
    Result := SocketError
  else
    Result := 0;
end;

class function TQuicPosixUdpOs.SetBufferSizes(AHandle: TQuicPosixUdpHandle;
  AReceive, ASend: Int32): Int32;
var
  LSend: Int32;
begin
  // a size of 0 is left as it is
  Result := 0;
  if AReceive > 0 then
    Result := SetIntOption(AHandle, SOL_SOCKET, SO_RCVBUF, AReceive);
  LSend := 0;
  if ASend > 0 then
    LSend := SetIntOption(AHandle, SOL_SOCKET, SO_SNDBUF, ASend);
  if Result = 0 then
    Result := LSend;
end;

class function TQuicPosixUdpOs.GetBufferSizes(AHandle: TQuicPosixUdpHandle;
  out AReceive, ASend: Int32): Int32;
var
  LSend: Int32;
begin
  Result := GetIntOption(AHandle, SOL_SOCKET, SO_RCVBUF, AReceive);
  LSend := GetIntOption(AHandle, SOL_SOCKET, SO_SNDBUF, ASend);
  if Result = 0 then
    Result := LSend;
end;

class function TQuicPosixUdpOs.Bind(AHandle: TQuicPosixUdpHandle; const AAddress: TBytes;
  ALength: Int32): Int32;
var
  LFailed: Boolean;
begin
{$IFDEF FPC}
  LFailed := fpBind(AHandle, PSockAddr(@AAddress[0]), ALength) <> 0;
{$ELSE}
  LFailed := Posix.SysSocket.bind(AHandle, PSockAddr(@AAddress[0])^, ALength) <> 0;
{$ENDIF}
  if LFailed then
    Result := SocketError
  else
    Result := 0;
end;

class function TQuicPosixUdpOs.Connect(AHandle: TQuicPosixUdpHandle; const AAddress: TBytes;
  ALength: Int32): Int32;
var
  LFailed: Boolean;
begin
{$IFDEF FPC}
  LFailed := fpConnect(AHandle, PSockAddr(@AAddress[0]), ALength) <> 0;
{$ELSE}
  LFailed := Posix.SysSocket.connect(AHandle, PSockAddr(@AAddress[0])^, ALength) <> 0;
{$ENDIF}
  if LFailed then
    Result := SocketError
  else
    Result := 0;
end;

class function TQuicPosixUdpOs.LocalAddress(AHandle: TQuicPosixUdpHandle;
  const AAddress: TBytes; out ALength: Int32): Int32;
var
  LLength: TSockAddrLen;
  LFailed: Boolean;
begin
  LLength := System.Length(AAddress);
{$IFDEF FPC}
  LFailed := fpGetSockName(AHandle, PSockAddr(@AAddress[0]), @LLength) <> 0;
{$ELSE}
  LFailed := getsockname(AHandle, PSockAddr(@AAddress[0])^, LLength) <> 0;
{$ENDIF}
  ALength := Int32(LLength);
  if LFailed then
    Result := SocketError
  else
    Result := 0;
end;

class function TQuicPosixUdpOs.SendTo(AHandle: TQuicPosixUdpHandle; const AData: TBytes;
  AOffset, ALength: Int32; const AAddress: TBytes; AAddressLength: Int32): Int32;
var
  LData: PByte;
  LNone: Byte;
  LSent: NativeInt;
begin
  LNone := 0;
  LData := @LNone;
  if ALength > 0 then
    LData := @AData[AOffset];
  repeat
{$IFDEF FPC}
    LSent := fpSendTo(AHandle, LData, ALength, 0, PSockAddr(@AAddress[0]), AAddressLength);
{$ELSE}
    LSent := Posix.SysSocket.sendto(AHandle, LData^, ALength, 0, PSockAddr(@AAddress[0])^,
      AAddressLength);
{$ENDIF}
    if LSent >= 0 then
      Exit(0);
    Result := SocketError;
  until Result <> ErrInterrupted;
end;

class function TQuicPosixUdpOs.ReceiveFrom(AHandle: TQuicPosixUdpHandle;
  const ABuffer: TBytes; const AAddress: TBytes; out ALength, AAddressLength: Int32): Int32;
var
  LAddressLength: TSockAddrLen;
  LReceived: NativeInt;
begin
  ALength := 0;
  AAddressLength := 0;
  repeat
    LAddressLength := System.Length(AAddress);
{$IFDEF FPC}
    LReceived := fpRecvFrom(AHandle, @ABuffer[0], System.Length(ABuffer), 0,
      PSockAddr(@AAddress[0]), @LAddressLength);
{$ELSE}
    LReceived := Posix.SysSocket.recvfrom(AHandle, PByte(@ABuffer[0])^,
      System.Length(ABuffer), 0, PSockAddr(@AAddress[0])^, LAddressLength);
{$ENDIF}
    if LReceived >= 0 then
    begin
      ALength := Int32(LReceived);
      AAddressLength := Int32(LAddressLength);
      Exit(0);
    end;
    Result := SocketError;
  until Result <> ErrInterrupted;
end;

class procedure TQuicPosixUdpOs.SendByte(AHandle: TQuicPosixUdpHandle);
var
  LByte: Byte;
begin
  LByte := 0;
{$IFDEF FPC}
  fpSend(AHandle, @LByte, 1, 0);
{$ELSE}
  send(AHandle, LByte, 1, 0);
{$ENDIF}
end;

class procedure TQuicPosixUdpOs.Drain(AHandle: TQuicPosixUdpHandle);
var
  LBytes: array [0 .. 15] of Byte;
  LReceived: NativeInt;
begin
  repeat
{$IFDEF FPC}
    LReceived := fpRecv(AHandle, @LBytes[0], SizeOf(LBytes), 0);
{$ELSE}
    LReceived := recv(AHandle, LBytes[0], SizeOf(LBytes), 0);
{$ENDIF}
  until (LReceived < 0) and (SocketError <> ErrInterrupted);
end;

class function TQuicPosixUdpOs.IsWouldBlock(AError: Int32): Boolean;
begin
  Result := (AError = ErrAgain) or (AError = ErrWouldBlock);
end;

class function TQuicPosixUdpOs.IsTransientReceiveError(AError: Int32): Boolean;
begin
  Result := (AError = ErrConnReset) or (AError = ErrConnRefused) or
    (AError = ErrNetReset) or (AError = ErrMessageSize) or (AError = ErrNetUnreachable) or
    (AError = ErrHostUnreachable);
end;

class function TQuicPosixUdpOs.NetworkUnreachableError: Int32;
begin
  Result := ErrNetUnreachable;
end;

class function TQuicPosixUdpOs.HostUnreachableError: Int32;
begin
  Result := ErrHostUnreachable;
end;

class function TQuicPosixUdpOs.NotSocketError: Int32;
begin
  Result := ErrNotSocket;
end;

class function TQuicPosixUdpOs.Wait(const AHandles: array of TQuicPosixUdpHandle;
  AWake: TQuicPosixUdpHandle; AWriteIndex: Int32; ATimeoutUs: Int64;
  var AReady: array of Boolean; out AWoken: Boolean): Int32;
var
  LFds: array [0 .. MaxWaitHandles] of TPollFd;
  LEndsAt, LLeft, LMs: Int64;
  LCount, LError, LI, LHandles: Int32;
begin
  AWoken := False;
  LHandles := System.Length(AHandles);
  if (LHandles > MaxWaitHandles) or (System.Length(AReady) <> LHandles) then
    Exit(ErrInvalidArgument);
  for LI := 0 to LHandles - 1 do
    AReady[LI] := False;
  // poll waits for ever on a negative time
  if ATimeoutUs < 0 then
    ATimeoutUs := 0;
{$IFNDEF FPC}
  if not Assigned(FPoll) then
    Exit(ErrNotSupported);
{$ENDIF}
  for LI := 0 to LHandles - 1 do
  begin
    LFds[LI].fd := AHandles[LI];
    LFds[LI].events := PollIn;
    if LI = AWriteIndex then
      LFds[LI].events := PollIn or PollOut;
  end;
  LFds[LHandles].fd := AWake;
  LFds[LHandles].events := PollIn;
  LLeft := ATimeoutUs;
  LEndsAt := TQuicSystemTime.MonotonicMicros;
  if LLeft <= High(Int64) - LEndsAt then
    Inc(LEndsAt, LLeft)
  else
    LEndsAt := High(Int64);
  repeat
    // rounded up, so that a wait does not end before the time asked for
    LMs := LLeft div MicrosPerMilli;
    if LLeft mod MicrosPerMilli <> 0 then
      Inc(LMs);
    if LMs > High(Int32) then
      LMs := High(Int32);
    for LI := 0 to LHandles do
      LFds[LI].revents := 0;
{$IFDEF FPC}
    LCount := fpPoll(@LFds[0], LHandles + 1, Int32(LMs));
{$ELSE}
    LCount := FPoll(@LFds[0], LHandles + 1, Int32(LMs));
{$ENDIF}
    if LCount >= 0 then
      Break;
    LError := LastError;
    if LError <> ErrInterrupted then
      Exit(LError);
    // the retry waits only for what is left
    LLeft := LEndsAt - TQuicSystemTime.MonotonicMicros;
    if LLeft < 0 then
      LLeft := 0;
  until False;
  for LI := 0 to LHandles - 1 do
    AReady[LI] := LFds[LI].revents <> 0;
  AWoken := LFds[LHandles].revents <> 0;
  Result := 0;
end;

class function TQuicPosixUdpOs.ControlLayout: TQuicControlLayout;
begin
  Result.LengthSize := SizeOf(TControlLength);
  Result.Alignment := ControlAlignment;
end;

class function TQuicPosixUdpOs.SupportsEcn(AFamily: TQuicAddressFamily): Boolean;
begin
  if AFamily = TQuicAddressFamily.IPv6 then
    Result := (Ipv6RecvTclass <> NoValue) and (Ipv6Tclass <> NoValue)
  else
    Result := (IpRecvTos <> NoValue) and (IpTosSendType <> NoValue);
end;

class function TQuicPosixUdpOs.SetIntOption(AHandle: TQuicPosixUdpHandle; ALevel, AName,
  AValue: Int32): Int32;
var
  LFailed: Boolean;
begin
{$IFDEF FPC}
  LFailed := fpSetSockOpt(AHandle, ALevel, AName, @AValue, SizeOf(AValue)) <> 0;
{$ELSE}
  LFailed := setsockopt(AHandle, ALevel, AName, AValue, SizeOf(AValue)) <> 0;
{$ENDIF}
  if LFailed then
    Result := SocketError
  else
    Result := 0;
end;

class function TQuicPosixUdpOs.SetDualStack(AHandle: TQuicPosixUdpHandle;
  AEnable: Boolean): Int32;
begin
  if (Ipv6V6Only = NoValue) or (AEnable and not CarriesIpv4OnIpv6) then
    Exit(ErrNoProtocolOption);
  Result := SetIntOption(AHandle, IpProtoIpv6, Ipv6V6Only, Ord(not AEnable));
end;

class function TQuicPosixUdpOs.CarriesIpv4OnIpv6: Boolean;
begin
  Result := DualStackCarriesIpv4;
end;

class procedure TQuicPosixUdpOs.BindMessageCalls;
var
  LLibrary: NativeUInt;
begin
  // a missing library or symbol leaves the sockets without ECN
  LLibrary := TDynamicLibrary.Open(SocketLibrary);
  FSendMessage := TMessageFunc(TDynamicLibrary.Resolve(LLibrary, SendMessageName));
  FReceiveMessage := TMessageFunc(TDynamicLibrary.Resolve(LLibrary, ReceiveMessageName));
  if ReceiveMessagesName <> '' then
    FReceiveMessages := TMessagesFunc(TDynamicLibrary.Resolve(LLibrary, ReceiveMessagesName));
end;

class function TQuicPosixUdpOs.CanMark(AIpv4Level: Boolean): Boolean;
begin
  if AIpv4Level then
    Result := Assigned(FSendMessage) and (IpTosSendType <> NoValue)
  else
    Result := Assigned(FSendMessage) and (Ipv6Tclass <> NoValue);
end;

class function TQuicPosixUdpOs.MarksMapped: Boolean;
begin
  Result := MappedIpv4Marking;
end;

class function TQuicPosixUdpOs.EcnSupport(AFamily: TQuicAddressFamily): TQuicEcnSupport;
begin
  if AFamily = TQuicAddressFamily.IPv6 then
    Result := Ipv6EcnSupport
  else
    Result := Ipv4EcnSupport;
end;

class function TQuicPosixUdpOs.KeepsDatagramOnShortControl: Boolean;
begin
  Result := True;
end;

class function TQuicPosixUdpOs.EnableEcn(AHandle: TQuicPosixUdpHandle;
  AFamily: TQuicAddressFamily): Boolean;
begin
  if not (Assigned(FSendMessage) and Assigned(FReceiveMessage) and SupportsEcn(AFamily)) then
    Exit(False);
  if AFamily = TQuicAddressFamily.IPv6 then
  begin
    // the IPv4 peers of the socket, where its IPv6 option does not cover them; a system that
    // refuses it still reads IPv6 peers
    if (not MappedViaIpv6Receive) and (IpRecvTos <> NoValue) then
      SetIntOption(AHandle, IpProtoIp, IpRecvTos, 1);
    Result := SetIntOption(AHandle, IpProtoIpv6, Ipv6RecvTclass, 1) = 0;
  end
  else
    Result := SetIntOption(AHandle, IpProtoIp, IpRecvTos, 1) = 0;
end;

class function TQuicPosixUdpOs.BuildMark(ATos: Int32; AIpv4Level: Boolean;
  const AControl: TBytes): Int32;
begin
  if AIpv4Level then
    Result := TQuicSocketControl.Build(ControlLayout, IpProtoIp, IpTosSendType, ATos,
      IpTosSendSize, AControl)
  else
    Result := TQuicSocketControl.Build(ControlLayout, IpProtoIpv6, Ipv6Tclass, ATos,
      SizeOf(Int32), AControl);
end;

class function TQuicPosixUdpOs.SendControlled(AHandle: TQuicPosixUdpHandle;
  const AData: TBytes; AOffset, ALength: Int32; const AAddress: TBytes; AAddressLength: Int32;
  const AControl: TBytes; AControlLength: Int32): Int32;
var
  LMessage: TMessageHeader;
  LVector: TIoVector;
  LNone: Byte;
  LSent: NativeInt;
begin
  LNone := 0;
  LVector.Base := @LNone;
  if ALength > 0 then
    LVector.Base := @AData[AOffset];
  LVector.Len := NativeUInt(ALength);
  LMessage := Default(TMessageHeader);
  LMessage.Name := @AAddress[0];
  LMessage.NameLength := UInt32(AAddressLength);
  LMessage.Vectors := @LVector;
  LMessage.VectorCount := 1;
  LMessage.Control := @AControl[0];
  LMessage.ControlLength := TControlLength(AControlLength);
  repeat
    LSent := FSendMessage(AHandle, @LMessage, 0);
    if LSent >= 0 then
      Exit(0);
    Result := CLibraryError;
  until Result <> ErrInterrupted;
end;

class function TQuicPosixUdpOs.SendMarked(AHandle: TQuicPosixUdpHandle; const AData: TBytes;
  AOffset, ALength: Int32; const AAddress: TBytes; AAddressLength, ATos: Int32;
  AIpv4Level: Boolean; const AControl: TBytes): Int32;
begin
  if not CanMark(AIpv4Level) then
    Exit(ErrNotSupported);
  Result := SendControlled(AHandle, AData, AOffset, ALength, AAddress, AAddressLength,
    AControl, BuildMark(ATos, AIpv4Level, AControl));
end;

class function TQuicPosixUdpOs.CanSegment(AHandle: TQuicPosixUdpHandle): Boolean;
begin
  // 0 leaves every send as it is; a kernel without the option refuses to set it
  Result := (UdpSegment <> NoValue) and Assigned(FSendMessage) and
    (SetIntOption(AHandle, IpProtoUdp, UdpSegment, 0) = 0);
end;

class function TQuicPosixUdpOs.SendSegmented(AHandle: TQuicPosixUdpHandle;
  const AData: TBytes; AOffset, ALength, ASegmentSize: Int32; const AAddress: TBytes;
  AAddressLength: Int32; AMarked: Boolean; ATos: Int32; AIpv4Level: Boolean;
  const AControl: TBytes): Int32;
var
  LSpace: Int32;
begin
  if (UdpSegment = NoValue) or not Assigned(FSendMessage) then
    Exit(ErrNotSupported);
  LSpace := 0;
  if AMarked then
    LSpace := BuildMark(ATos, AIpv4Level, AControl);
  Inc(LSpace, TQuicSocketControl.Build(ControlLayout, IpProtoUdp, UdpSegment, ASegmentSize,
    SizeOf(UInt16), AControl, LSpace));
  Result := SendControlled(AHandle, AData, AOffset, ALength, AAddress, AAddressLength,
    AControl, LSpace);
end;

class function TQuicPosixUdpOs.IsSegmentRefused(AError: Int32): Boolean;
begin
  Result := AError = ErrInputOutput;
end;

class procedure TQuicPosixUdpOs.ReadMessage(AMessage: Pointer; ALength: Int32;
  const AControl: TBytes; out ARead: TQuicSocketRead);
var
  LMessage: PMessageHeader;
  LControlLength: Int32;
begin
  LMessage := PMessageHeader(AMessage);
  ARead := Default(TQuicSocketRead);
  ARead.Length := ALength;
  ARead.AddressLength := Int32(LMessage^.NameLength);
  ARead.Unsplittable := (LMessage^.Flags and (MsgControlTruncated or MsgDataTruncated)) <> 0;
  // a cut control message is not read
  if (LMessage^.Flags and MsgControlTruncated) <> 0 then
    Exit;
  LControlLength := Int32(LMessage^.ControlLength);
  // the IPv4 message on either socket, else the IPv6 one
  ARead.HasTos := (IpTosReceivedType <> NoValue) and TQuicSocketControl.TryFind(ControlLayout,
    AControl, LControlLength, IpProtoIp, IpTosReceivedType, 1, ARead.Tos);
  if (not ARead.HasTos) and (Ipv6Tclass <> NoValue) then
    ARead.HasTos := TQuicSocketControl.TryFind(ControlLayout, AControl, LControlLength,
      IpProtoIpv6, Ipv6Tclass, SizeOf(Int32), ARead.Tos);
  if (UdpGro <> NoValue) and not TQuicSocketControl.TryReadSegmentSize(ControlLayout,
    AControl, LControlLength, IpProtoUdp, UdpGro, ARead.SegmentSize) then
    ARead.Unsplittable := True;
end;

class function TQuicPosixUdpOs.ReceiveOne(AHandle: TQuicPosixUdpHandle; const ABuffer: TBytes;
  ACapacity: Int32; const AAddress, AControl: TBytes; out ARead: TQuicSocketRead): Int32;
var
  LMessage: TMessageHeader;
  LVector: TIoVector;
  LReceived: NativeInt;
begin
  ARead := Default(TQuicSocketRead);
  if not Assigned(FReceiveMessage) then
    Exit(ErrNotSupported);
  LVector.Base := @ABuffer[0];
  LVector.Len := NativeUInt(ACapacity);
  repeat
    LMessage := Default(TMessageHeader);
    LMessage.Name := @AAddress[0];
    LMessage.NameLength := UInt32(System.Length(AAddress));
    LMessage.Vectors := @LVector;
    LMessage.VectorCount := 1;
    LMessage.Control := @AControl[0];
    LMessage.ControlLength := TControlLength(System.Length(AControl));
    LReceived := FReceiveMessage(AHandle, @LMessage, 0);
    if LReceived >= 0 then
      Break;
    Result := CLibraryError;
    if Result <> ErrInterrupted then
      Exit;
  until False;
  ReadMessage(@LMessage, Int32(LReceived), AControl, ARead);
  Result := 0;
end;

class function TQuicPosixUdpOs.ReceiveMarked(AHandle: TQuicPosixUdpHandle; const ABuffer,
  AAddress, AControl: TBytes; out ALength, AAddressLength, ATos: Int32;
  out AHasTos: Boolean): Int32;
var
  LRead: TQuicSocketRead;
begin
  Result := ReceiveOne(AHandle, ABuffer, System.Length(ABuffer), AAddress, AControl, LRead);
  ALength := LRead.Length;
  AAddressLength := LRead.AddressLength;
  ATos := LRead.Tos;
  AHasTos := LRead.HasTos;
end;

class function TQuicPosixUdpOs.CanCoalesce(AHandle: TQuicPosixUdpHandle): Boolean;
begin
  Result := (UdpGro <> NoValue) and Assigned(FReceiveMessage) and
    (SetIntOption(AHandle, IpProtoUdp, UdpGro, 0) = 0);
end;

class function TQuicPosixUdpOs.SetCoalescing(AHandle: TQuicPosixUdpHandle;
  AEnable: Boolean): Boolean;
begin
  Result := (UdpGro <> NoValue) and
    (SetIntOption(AHandle, IpProtoUdp, UdpGro, Ord(AEnable)) = 0);
end;

class function TQuicPosixUdpOs.ReceiveMessages: Int32;
begin
  Result := 1;
  if Assigned(FReceiveMessages) then
    Result := MaxReceiveMessages;
end;

class function TQuicPosixUdpOs.ReceiveBatch(AHandle: TQuicPosixUdpHandle;
  const ABuffer: TBytes; ASlotSize: Int32; const AAddresses, AControls: TArray<TBytes>;
  AWanted: Int32; var AReads: array of TQuicSocketRead; out ACount: Int32): Int32;
var
  LMessages: array [0 .. MaxReceiveMessages - 1] of TMultiMessageHeader;
  LVectors: array [0 .. MaxReceiveMessages - 1] of TIoVector;
  LWanted, LReceived, LI: Int32;
begin
  ACount := 0;
  LWanted := AWanted;
  if LWanted > ReceiveMessages then
    LWanted := ReceiveMessages;
  if LWanted = 1 then
  begin
    Result := ReceiveOne(AHandle, ABuffer, ASlotSize, AAddresses[0], AControls[0], AReads[0]);
    if Result = 0 then
      ACount := 1;
    Exit;
  end;
  repeat
    for LI := 0 to LWanted - 1 do
    begin
      LVectors[LI].Base := @ABuffer[LI * ASlotSize];
      LVectors[LI].Len := NativeUInt(ASlotSize);
      LMessages[LI] := Default(TMultiMessageHeader);
      LMessages[LI].Header.Name := @AAddresses[LI][0];
      LMessages[LI].Header.NameLength := UInt32(System.Length(AAddresses[LI]));
      LMessages[LI].Header.Vectors := @LVectors[LI];
      LMessages[LI].Header.VectorCount := 1;
      LMessages[LI].Header.Control := @AControls[LI][0];
      LMessages[LI].Header.ControlLength := TControlLength(System.Length(AControls[LI]));
    end;
    // the socket does not block: the call returns what is queued
    LReceived := FReceiveMessages(AHandle, @LMessages[0], UInt32(LWanted), 0, nil);
    if LReceived >= 0 then
      Break;
    Result := CLibraryError;
    if Result <> ErrInterrupted then
      Exit;
  until False;
  for LI := 0 to LReceived - 1 do
    ReadMessage(@LMessages[LI].Header, Int32(LMessages[LI].Received), AControls[LI],
      AReads[LI]);
  ACount := LReceived;
  Result := 0;
end;

initialization
  TQuicPosixUdpOs.ResolveImports;

{$IFEND}

end.
