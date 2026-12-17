{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicWindowsUdpOs;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

{$IFDEF QUICLIB_MSWINDOWS}

uses
  SysUtils,
  Windows,
  Winsock2,
  QlpDynamicLibrary,
  QlpQuicCommonTypes,
  QlpQuicHostLookup,
  QlpQuicSocketAddress,
  QlpQuicSocketControl;

type
  /// <summary>A Winsock SOCKET.</summary>
  TQuicWindowsUdpHandle = NativeUInt;

  /// <summary>The datagram socket calls on Windows, by socket handle. Every call returns the
  /// OS error code (0 for none) or a plain result, and raises nothing, except LookupHost for a
  /// host name that is not an ASCII name. Addresses are sockaddr structures in byte
  /// buffers.</summary>
  TQuicWindowsUdpOs = class sealed(TObject)
  public
  const
    /// <summary>The most sockets one Wait takes beside the wake.</summary>
    MaxWaitHandles = 8;
  strict private
  type
    TBindFunc = function(AHandle: NativeUInt; AAddress: Pointer; ALength: Int32): Int32;
      stdcall;
    TGetSockNameFunc = function(AHandle: NativeUInt; AAddress: Pointer;
      var ALength: Int32): Int32; stdcall;
    TSendToFunc = function(AHandle: NativeUInt; AData: Pointer; ALength, AFlags: Int32;
      AAddress: Pointer; AAddressLength: Int32): Int32; stdcall;
    TReceiveFromFunc = function(AHandle: NativeUInt; AData: Pointer; ALength, AFlags: Int32;
      AAddress: Pointer; var AAddressLength: Int32): Int32; stdcall;
    TIoControlFunc = function(AHandle: NativeUInt; ACode: UInt32; AInput: Pointer;
      AInputLength: UInt32; AOutput: Pointer; AOutputLength: UInt32; var AReturned: UInt32;
      AOverlapped, ACompletion: Pointer): Int32; stdcall;
    // WSASendMsg, and the WSARecvMsg that WSAIoctl gives
    TSendMsgFunc = function(AHandle: NativeUInt; AMessage: Pointer; AFlags: UInt32;
      var ASent: UInt32; AOverlapped, ACompletion: Pointer): Int32; stdcall;
    TReceiveMsgFunc = function(AHandle: NativeUInt; AMessage: Pointer; var AReceived: UInt32;
      AOverlapped, ACompletion: Pointer): Int32; stdcall;
    TGetAddrInfoFunc = function(ANode, AService: PAnsiChar; AHints: Pointer;
      out AList: Pointer): Int32; stdcall;
    TFreeAddrInfoProc = procedure(AList: Pointer); stdcall;
    // the C struct ADDRINFOA; ai_addrlen is a SIZE_T and is never read
    TAddrInfoView = record
      Flags, Family, SockType, Protocol: Int32;
      AddrLength: NativeUInt;
      CanonName: Pointer;
      Addr: Pointer;
      Next: Pointer;
    end;
    PAddrInfoView = ^TAddrInfoView;
  class var
    FBind, FConnect: TBindFunc;
    FGetAddrInfo: TGetAddrInfoFunc;
    FFreeAddrInfo: TFreeAddrInfoProc;
    FGetSockName: TGetSockNameFunc;
    FSendTo: TSendToFunc;
    FReceiveFrom: TReceiveFromFunc;
    FIoControl: TIoControlFunc;
    FSendMessage: TSendMsgFunc;
    FReceiveMessage: TReceiveMsgFunc;
    class function GetIntOption(AHandle: TQuicWindowsUdpHandle; ALevel, AName: Int32;
      out AValue: Int32): Int32; static;
    class function ControlLayout: TQuicControlLayout; static;
    class function ResolveReceiveMessage(AHandle: TQuicWindowsUdpHandle): Boolean; static;
    class function ReceiveOne(AHandle: TQuicWindowsUdpHandle; const ABuffer: TBytes;
      ACapacity: Int32; const AAddress, AControl: TBytes;
      out ARead: TQuicSocketRead): Int32; static;
    class function BuildMark(ATos: Int32; AIpv4Level: Boolean;
      const AControl: TBytes): Int32; static;
    class function SendControlled(AHandle: TQuicWindowsUdpHandle; const AData: TBytes;
      AOffset, ALength: Int32; const AAddress: TBytes; AAddressLength: Int32;
      const AControl: TBytes; AControlLength: Int32): Int32; static;
  private
    class procedure Startup; static;
    class procedure Shutdown; static;
  public
  const
    InvalidHandle = High(NativeUInt);
    /// <summary>A non-blocking, non-inheritable datagram socket of AFamily.</summary>
    class function Open(AFamily: TQuicAddressFamily;
      out AHandle: TQuicWindowsUdpHandle): Int32; static;
    class procedure Close(AHandle: TQuicWindowsUdpHandle); static;
    /// <summary>What a bound socket needs here: no other process on its port, and no error
    /// from a send reported to a later receive.</summary>
    class function Prepare(AHandle: TQuicWindowsUdpHandle): Int32; static;
    /// <summary>Sets don't-fragment. AApplied is False when the system does not know the
    /// option, which is not an error.</summary>
    class function SetDontFragment(AHandle: TQuicWindowsUdpHandle; AFamily: TQuicAddressFamily;
      out AApplied: Boolean): Int32; static;
    /// <summary>Whether the socket has don't-fragment set, read back from the system.</summary>
    class function IsDontFragment(AHandle: TQuicWindowsUdpHandle;
      AFamily: TQuicAddressFamily): Boolean; static;
    /// <summary>Whether the socket ignores the path MTU the system has learned
    /// (IP_PMTUDISC_PROBE), read back from the system; False where the system does not have the
    /// option.</summary>
    class function IsPmtuProbe(AHandle: TQuicWindowsUdpHandle;
      AFamily: TQuicAddressFamily): Boolean; static;
    /// <summary>Whether this system has a don't-fragment option for AFamily.</summary>
    class function HasDontFragment(AFamily: TQuicAddressFamily): Boolean; static;
    /// <summary>Asks for receive and send buffers of AReceive and ASend bytes; a size of 0 is
    /// left as it is. The system may grant less and says nothing. Both are tried, so one may
    /// be applied when the other fails; returns 0, or the OS error of the first that
    /// failed.</summary>
    class function SetBufferSizes(AHandle: TQuicWindowsUdpHandle;
      AReceive, ASend: Int32): Int32; static;
    /// <summary>The sizes the system reports for the buffers, which may differ from what was
    /// asked. Returns 0, or the OS error of the first call that failed; a size whose read
    /// failed is 0.</summary>
    class function GetBufferSizes(AHandle: TQuicWindowsUdpHandle;
      out AReceive, ASend: Int32): Int32; static;
    class function Bind(AHandle: TQuicWindowsUdpHandle; const AAddress: TBytes;
      ALength: Int32): Int32; static;
    class function Connect(AHandle: TQuicWindowsUdpHandle; const AAddress: TBytes;
      ALength: Int32): Int32; static;
    class function LocalAddress(AHandle: TQuicWindowsUdpHandle; const AAddress: TBytes;
      out ALength: Int32): Int32; static;
    class function SendTo(AHandle: TQuicWindowsUdpHandle; const AData: TBytes;
      AOffset, ALength: Int32; const AAddress: TBytes; AAddressLength: Int32): Int32; static;
    /// <summary>The next datagram into ABuffer and its source into AAddress.</summary>
    class function ReceiveFrom(AHandle: TQuicWindowsUdpHandle; const ABuffer: TBytes;
      const AAddress: TBytes; out ALength, AAddressLength: Int32): Int32; static;
    /// <summary>Asks the system to report the ECN codepoint of received datagrams: the IPv4
    /// option on an IPv4 socket, the IPv6 option on an IPv6 one, which also gets the IPv4
    /// option for the IPv4 peers of a dual-stack socket (refused on one that is not). True when
    /// the option of the socket's own family took and WSASendMsg and WSARecvMsg exist; every
    /// refusal, a Windows without the option included, gives False, never an error.</summary>
    class function EnableEcn(AHandle: TQuicWindowsUdpHandle;
      AFamily: TQuicAddressFamily): Boolean; static;
    /// <summary>Whether a datagram can be marked here, at the IPv4 or the IPv6 level.</summary>
    class function CanMark(AIpv4Level: Boolean): Boolean; static;
    /// <summary>Whether a datagram to an IPv4-mapped peer of an IPv6 socket can carry the IPv4
    /// level mark: it can here.</summary>
    class function MarksMapped: Boolean; static;
    /// <summary>Whether a socket of AFamily marks and reads the ECN codepoint: Supported for
    /// both families.</summary>
    class function EcnSupport(AFamily: TQuicAddressFamily): TQuicEcnSupport; static;
    /// <summary>Whether WSARecvMsg still delivers the datagram when the control buffer is too
    /// small for its control message: False, it answers WSAEMSGSIZE and drops the datagram.
    /// </summary>
    class function KeepsDatagramOnShortControl: Boolean; static;
    /// <summary>Sets an int socket option; 0 or the OS error code.</summary>
    class function SetIntOption(AHandle: TQuicWindowsUdpHandle; ALevel, AName,
      AValue: Int32): Int32; static;
    /// <summary>Whether an IPv6 socket of this system can carry IPv4 as IPv4-mapped addresses
    /// (::ffff:a.b.c.d) once IPV6_V6ONLY is cleared: True.</summary>
    class function CarriesIpv4OnIpv6: Boolean; static;
    /// <summary>Clears IPV6_V6ONLY on an IPv6 socket, before its bind, when AEnable, else sets
    /// it: a dual-stack socket also sends to and receives from IPv4 hosts as ::ffff:a.b.c.d.
    /// 0, or the system's error code.</summary>
    class function SetDualStack(AHandle: TQuicWindowsUdpHandle; AEnable: Boolean): Int32; static;
    /// <summary>WSASendMsg with one control message carrying the codepoint ATos: IP_ECN at the
    /// IPv4 level when AIpv4Level, else IPV6_ECN at the IPv6 level. Windows refuses CE with
    /// WSAEINVAL, which the socket answers by sending it unmarked. AControl is the buffer the
    /// message is built in, at least 64 bytes.</summary>
    class function SendMarked(AHandle: TQuicWindowsUdpHandle; const AData: TBytes;
      AOffset, ALength: Int32; const AAddress: TBytes; AAddressLength, ATos: Int32;
      AIpv4Level: Boolean; const AControl: TBytes): Int32; static;
    /// <summary>Whether the system segments a send for AHandle: it knows UDP_SEND_MSG_SIZE and
    /// has WSASendMsg.</summary>
    class function CanSegment(AHandle: TQuicWindowsUdpHandle): Boolean; static;
    /// <summary>One WSASendMsg that the system cuts into datagrams of ASegmentSize bytes, the
    /// last possibly shorter, with the control message of SendMarked before the segment size
    /// when AMarked. AControl is the buffer the messages are built in, at least 64
    /// bytes.</summary>
    class function SendSegmented(AHandle: TQuicWindowsUdpHandle; const AData: TBytes;
      AOffset, ALength, ASegmentSize: Int32; const AAddress: TBytes; AAddressLength: Int32;
      AMarked: Boolean; ATos: Int32; AIpv4Level: Boolean; const AControl: TBytes): Int32; static;
    /// <summary>False: no error but WSAEINVAL says that a segmented send was refused.</summary>
    class function IsSegmentRefused(AError: Int32): Boolean; static;
    /// <summary>WSARecvMsg; ATos holds the codepoint of the datagram when AHasTos, which a
    /// truncated or absent control message leaves False. AControl takes the control data.
    /// </summary>
    class function ReceiveMarked(AHandle: TQuicWindowsUdpHandle; const ABuffer, AAddress,
      AControl: TBytes; out ALength, AAddressLength, ATos: Int32;
      out AHasTos: Boolean): Int32; static;
    /// <summary>Whether the system can join datagrams of one peer into one receive for AHandle:
    /// it knows UDP_RECV_MAX_COALESCED_SIZE and has WSARecvMsg.</summary>
    class function CanCoalesce(AHandle: TQuicWindowsUdpHandle): Boolean; static;
    /// <summary>Turns the joining of received datagrams on, up to the largest UDP payload, or
    /// off; False when the system refuses.</summary>
    class function SetCoalescing(AHandle: TQuicWindowsUdpHandle;
      AEnable: Boolean): Boolean; static;
    /// <summary>The most messages one ReceiveBatch reads here: 1.</summary>
    class function ReceiveMessages: Int32; static;
    /// <summary>
    /// Reads one message into the first ASlotSize bytes of ABuffer, its source into
    /// AAddresses[0] and its control data into AControls[0]; ACount is 1. 0, else the error and
    /// an ACount of 0.
    /// </summary>
    class function ReceiveBatch(AHandle: TQuicWindowsUdpHandle; const ABuffer: TBytes;
      ASlotSize: Int32; const AAddresses, AControls: TArray<TBytes>; AWanted: Int32;
      var AReads: array of TQuicSocketRead; out ACount: Int32): Int32; static;
    /// <summary>True for WSAEINVAL.</summary>
    class function IsInvalidArgument(AError: Int32): Boolean; static;
    /// <summary>True for WSAEADDRNOTAVAIL (the address is not one of this host's) and for
    /// WSAEAFNOSUPPORT (the host has no such address family): the errors of opening or binding
    /// a socket to an address this host cannot have.</summary>
    class function IsAddressUnavailable(AError: Int32): Boolean; static;
    /// <summary>Whether a datagram marked CE is carried with its mark: False, Windows refuses a
    /// send marked CE with WSAEINVAL, which the socket answers by sending it unmarked.
    /// </summary>
    class function CanSendCe: Boolean; static;
    /// <summary>The IPv4 and IPv6 addresses the system resolver gives AHost (an ASCII name or a
    /// numeric address): getaddrinfo with no family, datagram sockets and no flags, in the
    /// system's order, without exact duplicates, with port 0 and the scope id of an IPv6
    /// result. Blocks for as long as the system resolver does. Returns 0, which means at least
    /// one address, or a WinSock error code that only the questions below interpret. Raises
    /// EQuicArgumentException for an empty name, one with a NUL and one with a byte of $80 or
    /// more.</summary>
    class function LookupHost(const AHost: AnsiString;
      out AAddresses: TArray<TQuicAddress>): Int32; static;
    /// <summary>True for a lookup error that says the name has no address: WSAHOST_NOT_FOUND
    /// and WSANO_DATA.</summary>
    class function IsHostNotFound(AError: Int32): Boolean; static;
    /// <summary>True for a lookup error that may pass on retry: WSATRY_AGAIN.</summary>
    class function IsLookupRetryable(AError: Int32): Boolean; static;
    /// <summary>The system's text for a lookup error, for messages.</summary>
    class function LookupErrorText(AError: Int32): string; static;
    /// <summary>One byte on a connected socket; every error is ignored.</summary>
    class procedure SendByte(AHandle: TQuicWindowsUdpHandle); static;
    /// <summary>Discards everything waiting on a connected socket.</summary>
    class procedure Drain(AHandle: TQuicWindowsUdpHandle); static;
    class function IsWouldBlock(AError: Int32): Boolean; static;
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
    /// At most MaxWaitHandles.</summary>
    class function Wait(const AHandles: array of TQuicWindowsUdpHandle;
      AWake: TQuicWindowsUdpHandle; AWriteIndex: Int32; ATimeoutUs: Int64;
      var AReady: array of Boolean; out AWoken: Boolean): Int32; static;
  end;

{$ENDIF}

implementation

{$IFDEF QUICLIB_MSWINDOWS}

const
  // Winsock 2.2
  WinsockVersion = $0202;
  // refuses the same port to every other process, which SO_REUSEADDR would allow on Windows
  SoExclusiveAddrUse = not SO_REUSEADDR;
  // WSA_FLAG_NO_HANDLE_INHERIT
  WsaFlagNoHandleInherit = $80;
  IpProtoIp = 0;
  IpProtoUdp = 17;
  IpProtoIpv6 = 41;
  // IPV6_V6ONLY of ws2ipdef.h
  Ipv6V6Only = 27;
  // IP_DONTFRAGMENT and IPV6_DONTFRAG share a value
  DontFragmentOption = 14;
  // IP_MTU_DISCOVER and IPV6_MTU_DISCOVER share a value, and IP_PMTUDISC_PROBE is 3: don't
  // fragment, and ignore the path MTU the system has learned from ICMP
  MtuDiscoverOption = 71;
  PmtuDiscProbe = 3;
  // _WSAIOW(IOC_VENDOR, 12) and _WSAIOW(IOC_VENDOR, 15)
  SioUdpConnReset = UInt32($9800000C);
  SioUdpNetReset = UInt32($9800000F);
  MicrosPerSecond = 1000000;
  // IP_ECN, IP_RECVECN, IPV6_ECN and IPV6_RECVECN share a value (ws2ipdef.h); Microsoft's
  // "Winsock explicit congestion notification" page names 50 for the message types
  EcnOption = 50;
  // UDP_SEND_MSG_SIZE of ws2ipdef.h at IPPROTO_UDP, whose value is a DWORD segment size
  UdpSendMessageSize = 2;
  // UDP_RECV_MAX_COALESCED_SIZE of ws2ipdef.h at IPPROTO_UDP, a DWORD: the most bytes of a
  // joined receive, 0 for none; UDP_COALESCED_INFO, the control message that gives the segment
  // size of one as a DWORD, has the same number
  UdpRecvMaxCoalescedSize = 3;
  UdpCoalescedInfo = 3;
  MaxCoalescedSize = 65535;
  // WSAMSG.dwFlags: the control data was cut (MSG_CTRUNC of ws2def.h)
  MsgControlTruncated = $0200;
  // _WSAIORW(IOC_WS2, 6), SIO_GET_EXTENSION_FUNCTION_POINTER
  SioGetExtensionFunctionPointer = UInt32($C8000006);
  WsaIdReceiveMsg: TGUID = '{F689D7C8-6F1F-436B-8A53-E54FE351C322}';

type
  // WSABUF and WSAMSG of ws2def.h
  TWsaBuffer = record
    Len: UInt32;
    Buf: Pointer;
  end;
  PWsaBuffer = ^TWsaBuffer;
  TWsaMessage = record
    Name: Pointer;
    NameLength: Int32;
    Buffers: PWsaBuffer;
    BufferCount: UInt32;
    Control: TWsaBuffer;
    Flags: UInt32;
  end;

{ TQuicWindowsUdpOs }

class procedure TQuicWindowsUdpOs.Startup;
var
  LData: TWSAData;
  LLibrary: NativeUInt;
begin
  WSAStartup(WinsockVersion, LData);
  // ws2_32 stays mapped once Winsock has started, so the handle is not closed
  LLibrary := TDynamicLibrary.Open('ws2_32.dll');
  FBind := TBindFunc(TDynamicLibrary.Resolve(LLibrary, 'bind'));
  FConnect := TBindFunc(TDynamicLibrary.Resolve(LLibrary, 'connect'));
  FGetSockName := TGetSockNameFunc(TDynamicLibrary.Resolve(LLibrary, 'getsockname'));
  FSendTo := TSendToFunc(TDynamicLibrary.Resolve(LLibrary, 'sendto'));
  FReceiveFrom := TReceiveFromFunc(TDynamicLibrary.Resolve(LLibrary, 'recvfrom'));
  FIoControl := TIoControlFunc(TDynamicLibrary.Resolve(LLibrary, 'WSAIoctl'));
  // the ANSI call: names are ASCII
  FGetAddrInfo := TGetAddrInfoFunc(TDynamicLibrary.Resolve(LLibrary, 'getaddrinfo'));
  FFreeAddrInfo := TFreeAddrInfoProc(TDynamicLibrary.Resolve(LLibrary, 'freeaddrinfo'));
  // exported since Windows Vista; a missing one leaves the sockets without ECN
  FSendMessage := TSendMsgFunc(TDynamicLibrary.Resolve(LLibrary, 'WSASendMsg'));
end;

class procedure TQuicWindowsUdpOs.Shutdown;
begin
  WSACleanup;
end;

class function TQuicWindowsUdpOs.SetIntOption(AHandle: TQuicWindowsUdpHandle; ALevel, AName,
  AValue: Int32): Int32;
begin
  if setsockopt(AHandle, ALevel, AName, PAnsiChar(@AValue), SizeOf(AValue)) <> 0 then
    Result := WSAGetLastError
  else
    Result := 0;
end;

class function TQuicWindowsUdpOs.SetDualStack(AHandle: TQuicWindowsUdpHandle;
  AEnable: Boolean): Int32;
begin
  Result := SetIntOption(AHandle, IpProtoIpv6, Ipv6V6Only, Ord(not AEnable));
end;

class function TQuicWindowsUdpOs.CarriesIpv4OnIpv6: Boolean;
begin
  Result := True;
end;

class function TQuicWindowsUdpOs.GetIntOption(AHandle: TQuicWindowsUdpHandle; ALevel,
  AName: Int32; out AValue: Int32): Int32;
var
  LLength: Int32;
begin
  AValue := 0;
  LLength := SizeOf(AValue);
  if getsockopt(AHandle, ALevel, AName, PAnsiChar(@AValue), LLength) <> 0 then
    Result := WSAGetLastError
  else
    Result := 0;
end;

class function TQuicWindowsUdpOs.Open(AFamily: TQuicAddressFamily;
  out AHandle: TQuicWindowsUdpHandle): Int32;
var
  LMode: u_long;
begin
  if not (Assigned(FBind) and Assigned(FConnect) and Assigned(FGetSockName) and
    Assigned(FSendTo) and Assigned(FReceiveFrom) and Assigned(FIoControl)) then
  begin
    AHandle := InvalidHandle;
    Exit(WSAEOPNOTSUPP);
  end;
  // created not inheritable: a child cannot take it before it is marked
  AHandle := WSASocketW(TQuicSocketAddress.FamilyNumber(AFamily), SOCK_DGRAM, IpProtoUdp, nil,
    0, WSA_FLAG_OVERLAPPED or WsaFlagNoHandleInherit);
  // a Windows without the flag refuses it, so the handle is marked after the fact
  if AHandle = InvalidHandle then
  begin
    AHandle := socket(TQuicSocketAddress.FamilyNumber(AFamily), SOCK_DGRAM, IpProtoUdp);
    if AHandle = InvalidHandle then
      Exit(WSAGetLastError);
    SetHandleInformation(AHandle, HANDLE_FLAG_INHERIT, 0);
  end;
  LMode := 1;
  if ioctlsocket(AHandle, FIONBIO, LMode) <> 0 then
  begin
    Result := WSAGetLastError;
    Close(AHandle);
    AHandle := InvalidHandle;
    Exit;
  end;
  Result := 0;
end;

class procedure TQuicWindowsUdpOs.Close(AHandle: TQuicWindowsUdpHandle);
begin
  closesocket(AHandle);
end;

class function TQuicWindowsUdpOs.Prepare(AHandle: TQuicWindowsUdpHandle): Int32;
var
  LOff: Int32;
  LReturned: UInt32;
begin
  // else a forged ICMP error for a send fails a later receive; an unknown control is ignored
  LOff := 0;
  LReturned := 0;
  FIoControl(AHandle, SioUdpConnReset, @LOff, SizeOf(LOff), nil, 0, LReturned, nil, nil);
  FIoControl(AHandle, SioUdpNetReset, @LOff, SizeOf(LOff), nil, 0, LReturned, nil, nil);
  Result := SetIntOption(AHandle, SOL_SOCKET, SoExclusiveAddrUse, 1);
end;

class function TQuicWindowsUdpOs.SetDontFragment(AHandle: TQuicWindowsUdpHandle;
  AFamily: TQuicAddressFamily; out AApplied: Boolean): Int32;
var
  LLevel: Int32;
begin
  if AFamily = TQuicAddressFamily.IPv6 then
    LLevel := IpProtoIpv6
  else
    LLevel := IpProtoIp;
  // probing sets don't-fragment as well, and a forged ICMP error then cannot make the system
  // refuse a datagram of a size the path carries; Windows before 10 version 1703 does not know
  // the option, and the plain don't-fragment option, which probing rules out once set, is the
  // next best
  if SetIntOption(AHandle, LLevel, MtuDiscoverOption, PmtuDiscProbe) = 0 then
    Result := 0
  else
    Result := SetIntOption(AHandle, LLevel, DontFragmentOption, 1);
  AApplied := Result = 0;
  if (Result = WSAENOPROTOOPT) or (Result = WSAEOPNOTSUPP) then
    Result := 0;
end;

class function TQuicWindowsUdpOs.IsDontFragment(AHandle: TQuicWindowsUdpHandle;
  AFamily: TQuicAddressFamily): Boolean;
var
  LLevel, LValue: Int32;
begin
  if AFamily = TQuicAddressFamily.IPv6 then
    LLevel := IpProtoIpv6
  else
    LLevel := IpProtoIp;
  Result := (GetIntOption(AHandle, LLevel, DontFragmentOption, LValue) = 0) and (LValue <> 0);
end;

class function TQuicWindowsUdpOs.IsPmtuProbe(AHandle: TQuicWindowsUdpHandle;
  AFamily: TQuicAddressFamily): Boolean;
var
  LLevel, LValue: Int32;
begin
  if AFamily = TQuicAddressFamily.IPv6 then
    LLevel := IpProtoIpv6
  else
    LLevel := IpProtoIp;
  Result := (GetIntOption(AHandle, LLevel, MtuDiscoverOption, LValue) = 0) and
    (LValue = PmtuDiscProbe);
end;

class function TQuicWindowsUdpOs.HasDontFragment(AFamily: TQuicAddressFamily): Boolean;
begin
  Result := True;
end;

class function TQuicWindowsUdpOs.SetBufferSizes(AHandle: TQuicWindowsUdpHandle;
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

class function TQuicWindowsUdpOs.GetBufferSizes(AHandle: TQuicWindowsUdpHandle;
  out AReceive, ASend: Int32): Int32;
var
  LSend: Int32;
begin
  Result := GetIntOption(AHandle, SOL_SOCKET, SO_RCVBUF, AReceive);
  LSend := GetIntOption(AHandle, SOL_SOCKET, SO_SNDBUF, ASend);
  if Result = 0 then
    Result := LSend;
end;

class function TQuicWindowsUdpOs.Bind(AHandle: TQuicWindowsUdpHandle; const AAddress: TBytes;
  ALength: Int32): Int32;
begin
  if FBind(AHandle, @AAddress[0], ALength) <> 0 then
    Result := WSAGetLastError
  else
    Result := 0;
end;

class function TQuicWindowsUdpOs.Connect(AHandle: TQuicWindowsUdpHandle;
  const AAddress: TBytes; ALength: Int32): Int32;
begin
  if FConnect(AHandle, @AAddress[0], ALength) <> 0 then
    Result := WSAGetLastError
  else
    Result := 0;
end;

class function TQuicWindowsUdpOs.LocalAddress(AHandle: TQuicWindowsUdpHandle;
  const AAddress: TBytes; out ALength: Int32): Int32;
begin
  ALength := System.Length(AAddress);
  if FGetSockName(AHandle, @AAddress[0], ALength) <> 0 then
    Result := WSAGetLastError
  else
    Result := 0;
end;

class function TQuicWindowsUdpOs.SendTo(AHandle: TQuicWindowsUdpHandle; const AData: TBytes;
  AOffset, ALength: Int32; const AAddress: TBytes; AAddressLength: Int32): Int32;
var
  LData: Pointer;
begin
  LData := nil;
  if ALength > 0 then
    LData := @AData[AOffset];
  if FSendTo(AHandle, LData, ALength, 0, @AAddress[0], AAddressLength) < 0 then
    Result := WSAGetLastError
  else
    Result := 0;
end;

class function TQuicWindowsUdpOs.ReceiveFrom(AHandle: TQuicWindowsUdpHandle;
  const ABuffer: TBytes; const AAddress: TBytes; out ALength, AAddressLength: Int32): Int32;
begin
  AAddressLength := System.Length(AAddress);
  ALength := FReceiveFrom(AHandle, @ABuffer[0], System.Length(ABuffer), 0, @AAddress[0],
    AAddressLength);
  if ALength < 0 then
  begin
    ALength := 0;
    Result := WSAGetLastError;
  end
  else
    Result := 0;
end;

class function TQuicWindowsUdpOs.ControlLayout: TQuicControlLayout;
begin
  // WSACMSGHDR has a SIZE_T length, and its data is aligned to MAX_NATURAL_ALIGNMENT, the size of
  // a pointer
  Result.LengthSize := SizeOf(NativeUInt);
  Result.Alignment := SizeOf(NativeUInt);
end;

class function TQuicWindowsUdpOs.ResolveReceiveMessage(AHandle: TQuicWindowsUdpHandle): Boolean;
var
  LId: TGUID;
  LFunction: Pointer;
  LReturned: UInt32;
begin
  if Assigned(FReceiveMessage) then
    Exit(True);
  if not Assigned(FIoControl) then
    Exit(False);
  LId := WsaIdReceiveMsg;
  LFunction := nil;
  LReturned := 0;
  if FIoControl(AHandle, SioGetExtensionFunctionPointer, @LId, SizeOf(LId), @LFunction,
    SizeOf(LFunction), LReturned, nil, nil) <> 0 then
    Exit(False);
  // the same pointer for every datagram socket of the base provider
  FReceiveMessage := TReceiveMsgFunc(LFunction);
  Result := Assigned(FReceiveMessage);
end;

class function TQuicWindowsUdpOs.CanMark(AIpv4Level: Boolean): Boolean;
begin
  Result := Assigned(FSendMessage);
end;

class function TQuicWindowsUdpOs.MarksMapped: Boolean;
begin
  Result := True;
end;

class function TQuicWindowsUdpOs.EcnSupport(AFamily: TQuicAddressFamily): TQuicEcnSupport;
begin
  Result := TQuicEcnSupport.Supported;
end;

class function TQuicWindowsUdpOs.KeepsDatagramOnShortControl: Boolean;
begin
  Result := False;
end;

class function TQuicWindowsUdpOs.EnableEcn(AHandle: TQuicWindowsUdpHandle;
  AFamily: TQuicAddressFamily): Boolean;
begin
  if not (Assigned(FSendMessage) and ResolveReceiveMessage(AHandle)) then
    Exit(False);
  if AFamily = TQuicAddressFamily.IPv6 then
  begin
    // the IPv4 peers of a dual-stack socket; refused on one that is not
    SetIntOption(AHandle, IpProtoIp, EcnOption, 1);
    Result := SetIntOption(AHandle, IpProtoIpv6, EcnOption, 1) = 0;
  end
  else
    Result := SetIntOption(AHandle, IpProtoIp, EcnOption, 1) = 0;
end;

class function TQuicWindowsUdpOs.BuildMark(ATos: Int32; AIpv4Level: Boolean;
  const AControl: TBytes): Int32;
var
  LLevel: Int32;
begin
  if AIpv4Level then
    LLevel := IpProtoIp
  else
    LLevel := IpProtoIpv6;
  Result := TQuicSocketControl.Build(ControlLayout, LLevel, EcnOption, ATos, SizeOf(Int32),
    AControl);
end;

class function TQuicWindowsUdpOs.SendControlled(AHandle: TQuicWindowsUdpHandle;
  const AData: TBytes; AOffset, ALength: Int32; const AAddress: TBytes; AAddressLength: Int32;
  const AControl: TBytes; AControlLength: Int32): Int32;
var
  LMessage: TWsaMessage;
  LBuffer: TWsaBuffer;
  LNone: Byte;
  LSent: UInt32;
begin
  LMessage := Default(TWsaMessage);
  LMessage.Control.Len := UInt32(AControlLength);
  LMessage.Control.Buf := @AControl[0];
  LNone := 0;
  LBuffer.Buf := @LNone;
  if ALength > 0 then
    LBuffer.Buf := @AData[AOffset];
  LBuffer.Len := UInt32(ALength);
  LMessage.Name := @AAddress[0];
  LMessage.NameLength := AAddressLength;
  LMessage.Buffers := @LBuffer;
  LMessage.BufferCount := 1;
  LSent := 0;
  if FSendMessage(AHandle, @LMessage, 0, LSent, nil, nil) <> 0 then
    Result := WSAGetLastError
  else
    Result := 0;
end;

class function TQuicWindowsUdpOs.SendMarked(AHandle: TQuicWindowsUdpHandle;
  const AData: TBytes; AOffset, ALength: Int32; const AAddress: TBytes; AAddressLength,
  ATos: Int32; AIpv4Level: Boolean; const AControl: TBytes): Int32;
begin
  if not Assigned(FSendMessage) then
    Exit(WSAEOPNOTSUPP);
  Result := SendControlled(AHandle, AData, AOffset, ALength, AAddress, AAddressLength,
    AControl, BuildMark(ATos, AIpv4Level, AControl));
end;

class function TQuicWindowsUdpOs.CanSegment(AHandle: TQuicWindowsUdpHandle): Boolean;
var
  LValue: Int32;
begin
  Result := Assigned(FSendMessage) and
    (GetIntOption(AHandle, IpProtoUdp, UdpSendMessageSize, LValue) = 0);
end;

class function TQuicWindowsUdpOs.SendSegmented(AHandle: TQuicWindowsUdpHandle;
  const AData: TBytes; AOffset, ALength, ASegmentSize: Int32; const AAddress: TBytes;
  AAddressLength: Int32; AMarked: Boolean; ATos: Int32; AIpv4Level: Boolean;
  const AControl: TBytes): Int32;
var
  LSpace: Int32;
begin
  if not Assigned(FSendMessage) then
    Exit(WSAEOPNOTSUPP);
  LSpace := 0;
  if AMarked then
    LSpace := BuildMark(ATos, AIpv4Level, AControl);
  Inc(LSpace, TQuicSocketControl.Build(ControlLayout, IpProtoUdp, UdpSendMessageSize,
    ASegmentSize, SizeOf(Int32), AControl, LSpace));
  Result := SendControlled(AHandle, AData, AOffset, ALength, AAddress, AAddressLength,
    AControl, LSpace);
end;

class function TQuicWindowsUdpOs.IsSegmentRefused(AError: Int32): Boolean;
begin
  Result := False;
end;

class function TQuicWindowsUdpOs.ReceiveOne(AHandle: TQuicWindowsUdpHandle;
  const ABuffer: TBytes; ACapacity: Int32; const AAddress, AControl: TBytes;
  out ARead: TQuicSocketRead): Int32;
var
  LMessage: TWsaMessage;
  LBuffer: TWsaBuffer;
  LReceived: UInt32;
  LControlLength: Int32;
begin
  ARead := Default(TQuicSocketRead);
  if not Assigned(FReceiveMessage) then
    Exit(WSAEOPNOTSUPP);
  LBuffer.Buf := @ABuffer[0];
  LBuffer.Len := UInt32(ACapacity);
  LMessage := Default(TWsaMessage);
  LMessage.Name := @AAddress[0];
  LMessage.NameLength := System.Length(AAddress);
  LMessage.Buffers := @LBuffer;
  LMessage.BufferCount := 1;
  LMessage.Control.Buf := @AControl[0];
  LMessage.Control.Len := UInt32(System.Length(AControl));
  LReceived := 0;
  if FReceiveMessage(AHandle, @LMessage, LReceived, nil, nil) <> 0 then
    Exit(WSAGetLastError);
  ARead.Length := Int32(LReceived);
  ARead.AddressLength := LMessage.NameLength;
  Result := 0;
  // a cut control message is not read
  ARead.Unsplittable := (LMessage.Flags and MsgControlTruncated) <> 0;
  if ARead.Unsplittable then
    Exit;
  LControlLength := Int32(LMessage.Control.Len);
  // IP_ECN at the IPv4 level, IPV6_ECN at the IPv6 one: one number, two levels
  ARead.HasTos := TQuicSocketControl.TryFind(ControlLayout, AControl, LControlLength,
    IpProtoIp, EcnOption, SizeOf(Int32), ARead.Tos);
  if not ARead.HasTos then
    ARead.HasTos := TQuicSocketControl.TryFind(ControlLayout, AControl, LControlLength,
      IpProtoIpv6, EcnOption, SizeOf(Int32), ARead.Tos);
  ARead.Unsplittable := not TQuicSocketControl.TryReadSegmentSize(ControlLayout, AControl,
    LControlLength, IpProtoUdp, UdpCoalescedInfo, ARead.SegmentSize);
end;

class function TQuicWindowsUdpOs.ReceiveMarked(AHandle: TQuicWindowsUdpHandle; const ABuffer,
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

class function TQuicWindowsUdpOs.CanCoalesce(AHandle: TQuicWindowsUdpHandle): Boolean;
var
  LValue: Int32;
begin
  Result := ResolveReceiveMessage(AHandle) and
    (GetIntOption(AHandle, IpProtoUdp, UdpRecvMaxCoalescedSize, LValue) = 0);
end;

class function TQuicWindowsUdpOs.SetCoalescing(AHandle: TQuicWindowsUdpHandle;
  AEnable: Boolean): Boolean;
var
  LSize: Int32;
begin
  LSize := 0;
  if AEnable then
    LSize := MaxCoalescedSize;
  Result := SetIntOption(AHandle, IpProtoUdp, UdpRecvMaxCoalescedSize, LSize) = 0;
end;

class function TQuicWindowsUdpOs.ReceiveMessages: Int32;
begin
  Result := 1;
end;

class function TQuicWindowsUdpOs.ReceiveBatch(AHandle: TQuicWindowsUdpHandle;
  const ABuffer: TBytes; ASlotSize: Int32; const AAddresses, AControls: TArray<TBytes>;
  AWanted: Int32; var AReads: array of TQuicSocketRead; out ACount: Int32): Int32;
begin
  ACount := 0;
  Result := ReceiveOne(AHandle, ABuffer, ASlotSize, AAddresses[0], AControls[0], AReads[0]);
  if Result = 0 then
    ACount := 1;
end;

class function TQuicWindowsUdpOs.IsInvalidArgument(AError: Int32): Boolean;
begin
  Result := AError = WSAEINVAL;
end;

class function TQuicWindowsUdpOs.IsAddressUnavailable(AError: Int32): Boolean;
begin
  Result := (AError = WSAEADDRNOTAVAIL) or (AError = WSAEAFNOSUPPORT);
end;

class function TQuicWindowsUdpOs.CanSendCe: Boolean;
begin
  Result := False;
end;

class function TQuicWindowsUdpOs.LookupHost(const AHost: AnsiString;
  out AAddresses: TArray<TQuicAddress>): Int32;
var
  LHints: TAddrInfoView;
  LList: Pointer;
  LEntry: PAddrInfoView;
  LAddress: TQuicAddress;
begin
  AAddresses := nil;
  TQuicHostLookup.CheckHost(AHost);
  if not (Assigned(FGetAddrInfo) and Assigned(FFreeAddrInfo)) then
    Exit(WSANO_RECOVERY);
  LHints := Default(TAddrInfoView);
  LHints.SockType := SOCK_DGRAM;
  LList := nil;
  Result := FGetAddrInfo(PAnsiChar(AHost), nil, @LHints, LList);
  if Result <> 0 then
    Exit;
  try
    LEntry := LList;
    while LEntry <> nil do
    begin
      if TQuicHostLookup.TryReadEntry(LEntry^.Family, LEntry^.Addr, LAddress) then
        TQuicHostLookup.Append(AAddresses, LAddress);
      LEntry := LEntry^.Next;
    end;
  finally
    FFreeAddrInfo(LList);
  end;
  // a name whose results are all of other families has no address for this library
  Result := TQuicHostLookup.Outcome(AAddresses, WSANO_DATA);
end;

class function TQuicWindowsUdpOs.IsHostNotFound(AError: Int32): Boolean;
begin
  Result := (AError = WSAHOST_NOT_FOUND) or (AError = WSANO_DATA);
end;

class function TQuicWindowsUdpOs.IsLookupRetryable(AError: Int32): Boolean;
begin
  Result := AError = WSATRY_AGAIN;
end;

class function TQuicWindowsUdpOs.LookupErrorText(AError: Int32): string;
begin
  Result := SysErrorMessage(AError);
end;

class procedure TQuicWindowsUdpOs.SendByte(AHandle: TQuicWindowsUdpHandle);
var
  LByte: Byte;
begin
  LByte := 0;
  send(AHandle, LByte, 1, 0);
end;

class procedure TQuicWindowsUdpOs.Drain(AHandle: TQuicWindowsUdpHandle);
var
  LBytes: array [0 .. 15] of Byte;
begin
  while recv(AHandle, LBytes[0], SizeOf(LBytes), 0) >= 0 do
  begin
  end;
end;

class function TQuicWindowsUdpOs.IsWouldBlock(AError: Int32): Boolean;
begin
  Result := AError = WSAEWOULDBLOCK;
end;

class function TQuicWindowsUdpOs.IsTransientReceiveError(AError: Int32): Boolean;
begin
  Result := (AError = WSAECONNRESET) or (AError = WSAECONNREFUSED) or
    (AError = WSAENETRESET) or (AError = WSAEMSGSIZE) or (AError = WSAENETUNREACH) or
    (AError = WSAEHOSTUNREACH);
end;

class function TQuicWindowsUdpOs.NetworkUnreachableError: Int32;
begin
  Result := WSAENETUNREACH;
end;

class function TQuicWindowsUdpOs.HostUnreachableError: Int32;
begin
  Result := WSAEHOSTUNREACH;
end;

class function TQuicWindowsUdpOs.NotSocketError: Int32;
begin
  Result := WSAENOTSOCK;
end;

class function TQuicWindowsUdpOs.Wait(const AHandles: array of TQuicWindowsUdpHandle;
  AWake: TQuicWindowsUdpHandle; AWriteIndex: Int32; ATimeoutUs: Int64;
  var AReady: array of Boolean; out AWoken: Boolean): Int32;
var
  LRead, LWrite: TFDSet;
  LWritePtr: PFDSet;
  LTime: TTimeVal;
  LSeconds: Int64;
  LI, LJ, LHandles: Int32;
begin
  AWoken := False;
  LHandles := System.Length(AHandles);
  if (LHandles > MaxWaitHandles) or (System.Length(AReady) <> LHandles) then
    Exit(WSAEINVAL);
  for LI := 0 to LHandles - 1 do
    AReady[LI] := False;
  // select fails on a negative time
  if ATimeoutUs < 0 then
    ATimeoutUs := 0;
  LSeconds := ATimeoutUs div MicrosPerSecond;
  if LSeconds > High(Int32) then
    LSeconds := High(Int32);
  LTime.tv_sec := Int32(LSeconds);
  LTime.tv_usec := Int32(ATimeoutUs mod MicrosPerSecond);
  LRead := Default(TFDSet);
  LRead.fd_count := LHandles + 1;
  for LI := 0 to LHandles - 1 do
    LRead.fd_array[LI] := AHandles[LI];
  LRead.fd_array[LHandles] := AWake;
  LWritePtr := nil;
  if (AWriteIndex >= 0) and (AWriteIndex < LHandles) then
  begin
    LWrite := Default(TFDSet);
    LWrite.fd_count := 1;
    LWrite.fd_array[0] := AHandles[AWriteIndex];
    LWritePtr := @LWrite;
  end;
  if select(0, @LRead, LWritePtr, nil, @LTime) = SOCKET_ERROR then
    Exit(WSAGetLastError);
  // select leaves the ready handles alone in the sets
  for LI := 0 to Int32(LRead.fd_count) - 1 do
    if LRead.fd_array[LI] = AWake then
      AWoken := True
    else
      for LJ := 0 to LHandles - 1 do
        if LRead.fd_array[LI] = AHandles[LJ] then
          AReady[LJ] := True;
  if (LWritePtr <> nil) and (LWrite.fd_count > 0) then
    AReady[AWriteIndex] := True;
  Result := 0;
end;

initialization
  TQuicWindowsUdpOs.Startup;

finalization
  TQuicWindowsUdpOs.Shutdown;

{$ENDIF}

end.
