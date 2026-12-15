{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicClient;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicConfigTypes,
  QlpIQuicMonotonicClock,
  QlpQuicSystemMonotonicClock,
  QlpIQuicPeerVerdict,
  QlpIQuicNetSocket,
  QlpQuicNetTypes,
  QlpIQuicHostResolver,
  QlpIQuicNet,
  QlpIQuicNetCore,
  QlpQuicNetCore;

type
  /// <summary>
  /// A QUIC client over UDP with its own I/O thread, which alone touches the endpoint, the
  /// connections and the sockets; the calls are safe from any thread. What the
  /// configurations inject, as trace sinks, runs on that thread: it must not hold the client or
  /// a handle, and a call there that would wait raises EQuicInvalidOperationException. An
  /// object shared by several clients or servers must be thread-safe. A program on Unix must
  /// have its thread support loaded first. Hold it as IQuicClient.
  /// </summary>
  TQuicClient = class sealed(TInterfacedObject, IQuicClient)
  public
  const
    /// <summary>The grace of Close and of releasing the client.</summary>
    DefaultCloseGraceMs = Int32(5000);
  strict private
  var
    FCore: IQuicNetCore;
    class function OpenOn(const ASetup: TQuicClientSetup; const ALocal: TQuicAddress;
      const AOptions: TQuicUdpSocketOptions; const ASocket: IQuicDatagramSocket;
      const AClock: IQuicMonotonicClock;
      const AVerdictResolver: IQuicPeerVerdictResolver): IQuicClient; static;
    constructor Create;
  public
    /// <summary>
    /// A client on a UDP socket bound to ALocal; a port of 0 takes one the system chooses. A
    /// client on the IPv6 wildcard address is made dual-stack where the system allows it, so
    /// that it also reaches IPv4 hosts as ::ffff:a.b.c.d. A resolver decides the parked peer
    /// certificate verdicts on threads of its own, so it must be thread-safe and must return in
    /// the end; it may call the client. Without one every park is rejected with
    /// certificate_unknown. Raises EQuicArgumentException for a setup with a nil field or an
    /// address of no family, and EQuicNetException when the socket cannot be opened or bound.
    /// An IPv4-mapped ALocal does not bind: bind an IPv4 address as IPv4.
    /// </summary>
    class function Open(const ASetup: TQuicClientSetup; const ALocal: TQuicAddress;
      const AVerdictResolver: IQuicPeerVerdictResolver = nil): IQuicClient; overload; static;
    /// <summary>As the overload above, with AOptions for the socket it opens. Every socket the
    /// client opens later (a rebind, a path) takes the options of the first one. Raises
    /// EQuicArgumentException for a buffer size below 0.
    /// On a system with no IPv4 don't-fragment option for an IPv6 socket (NetBSD, OpenBSD,
    /// DragonFly), a dual-stack socket keeps IPv4 peers at 1200 bytes and IPv6 peers probe as
    /// usual.</summary>
    class function Open(const ASetup: TQuicClientSetup; const ALocal: TQuicAddress;
      const AOptions: TQuicUdpSocketOptions;
      const AVerdictResolver: IQuicPeerVerdictResolver = nil): IQuicClient; overload; static;
    /// <summary>The same over a socket of the host's, which the client alone uses from here on
    /// and closes. A nil clock is the system's monotonic one. With a resolver the clock is
    /// called on its threads too. Raises EQuicArgumentException for a setup with a nil field or
    /// a nil socket.</summary>
    class function Open(const ASetup: TQuicClientSetup; const ASocket: IQuicDatagramSocket;
      const AClock: IQuicMonotonicClock = nil;
      const AVerdictResolver: IQuicPeerVerdictResolver = nil): IQuicClient; overload; static;
    destructor Destroy; override;
    function LocalAddress: TQuicAddress;
    function Rebind(const ALocal: TQuicAddress; AImmediate: Boolean): TQuicAddress;
    function Connect(const ARemote: TQuicAddress; const AServerName: string;
      ATimeoutMs: Int32): IQuicNetConnection; overload;
    function Connect(const AHost: string; APort: UInt16;
      ATimeoutMs: Int32): IQuicNetConnection; overload;
    function Connect(const ACandidates: TArray<TQuicAddress>; const AServerName: string;
      ATimeoutMs: Int32): IQuicNetConnection; overload;
    function ConnectEarly(const ARemote: TQuicAddress; const AServerName: string;
      const AEarly: TArray<TQuicNetEarlyStream>; ATimeoutMs: Int32;
      out AStreams: TArray<IQuicNetStream>): IQuicNetConnection; overload;
    function ConnectEarly(const AHost: string; APort: UInt16;
      const AEarly: TArray<TQuicNetEarlyStream>; ATimeoutMs: Int32;
      out AStreams: TArray<IQuicNetStream>): IQuicNetConnection; overload;
    procedure SetLimits(const ALimits: TQuicNetLimits);
    procedure SetConnectPolicy(const APolicy: TQuicConnectPolicy);
    procedure SetHostResolver(const AResolver: IQuicHostResolver);
    procedure Close; overload;
    procedure Close(AGraceMs: Int32); overload;
    procedure Abort;
    function WaitVerdictsDone(ATimeoutMs: Int32): Boolean;
    function ActiveVerdicts: Int32;
    function PendingVerdicts: Int32;
  end;

implementation

uses
  QlpQuicUdpSocket;

resourcestring
  SNilArgument = 'a nil argument';
  SNoFamily = 'the address has no family';

{ TQuicClient }

class function TQuicClient.OpenOn(const ASetup: TQuicClientSetup; const ALocal: TQuicAddress;
  const AOptions: TQuicUdpSocketOptions; const ASocket: IQuicDatagramSocket;
  const AClock: IQuicMonotonicClock;
  const AVerdictResolver: IQuicPeerVerdictResolver): IQuicClient;
var
  LClient: TQuicClient;
begin
  LClient := TQuicClient.Create;
  // wrapped before anything can fail, so that the destructor frees what was built
  Result := LClient;
  LClient.FCore.Start(ASetup.Endpoint, ASetup.Client, nil, ALocal, AOptions, ASocket,
    AClock, AVerdictResolver);
end;

class function TQuicClient.Open(const ASetup: TQuicClientSetup; const ALocal: TQuicAddress;
  const AVerdictResolver: IQuicPeerVerdictResolver): IQuicClient;
begin
  Result := Open(ASetup, ALocal, TQuicUdpSocketOptions.Default, AVerdictResolver);
end;

class function TQuicClient.Open(const ASetup: TQuicClientSetup; const ALocal: TQuicAddress;
  const AOptions: TQuicUdpSocketOptions;
  const AVerdictResolver: IQuicPeerVerdictResolver): IQuicClient;
begin
  if (ASetup.Endpoint = nil) or (ASetup.Client = nil) then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  if ALocal.Family = TQuicAddressFamily.None then
    raise EQuicArgumentException.CreateRes(@SNoFamily);
  Result := OpenOn(ASetup, ALocal, AOptions, nil, nil, AVerdictResolver);
end;

class function TQuicClient.Open(const ASetup: TQuicClientSetup; const ASocket: IQuicDatagramSocket;
  const AClock: IQuicMonotonicClock;
  const AVerdictResolver: IQuicPeerVerdictResolver): IQuicClient;
var
  LNoAddress: TQuicAddress;
  LClock: IQuicMonotonicClock;
  LOptions: TQuicUdpSocketOptions;
begin
  if (ASetup.Endpoint = nil) or (ASetup.Client = nil) or (ASocket = nil) then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  LClock := AClock;
  if LClock = nil then
    LClock := TQuicSystemMonotonicClock.Create as IQuicMonotonicClock;
  LNoAddress := Default(TQuicAddress);
  LOptions := TQuicUdpSocket.OptionsOf(ASocket);
  Result := OpenOn(ASetup, LNoAddress, LOptions, ASocket, LClock, AVerdictResolver);
end;

constructor TQuicClient.Create;
begin
  inherited Create;
  FCore := TQuicNetCore.Create as IQuicNetCore;
end;

destructor TQuicClient.Destroy;
begin
  if FCore <> nil then
    FCore.ReleaseOwner(DefaultCloseGraceMs);
  inherited Destroy;
end;

function TQuicClient.LocalAddress: TQuicAddress;
begin
  Result := FCore.LocalAddress;
end;

function TQuicClient.Rebind(const ALocal: TQuicAddress; AImmediate: Boolean): TQuicAddress;
begin
  Result := FCore.Rebind(ALocal, AImmediate);
end;

function TQuicClient.Connect(const ARemote: TQuicAddress; const AServerName: string;
  ATimeoutMs: Int32): IQuicNetConnection;
begin
  Result := FCore.Connect(ARemote, AServerName, ATimeoutMs);
end;

function TQuicClient.Connect(const AHost: string; APort: UInt16;
  ATimeoutMs: Int32): IQuicNetConnection;
begin
  Result := FCore.ConnectHost(AHost, APort, ATimeoutMs);
end;

function TQuicClient.Connect(const ACandidates: TArray<TQuicAddress>;
  const AServerName: string; ATimeoutMs: Int32): IQuicNetConnection;
begin
  Result := FCore.ConnectCandidates(ACandidates, AServerName, ATimeoutMs);
end;

function TQuicClient.ConnectEarly(const ARemote: TQuicAddress; const AServerName: string;
  const AEarly: TArray<TQuicNetEarlyStream>; ATimeoutMs: Int32;
  out AStreams: TArray<IQuicNetStream>): IQuicNetConnection;
begin
  Result := FCore.ConnectEarly(ARemote, AServerName, AEarly, ATimeoutMs, AStreams);
end;

function TQuicClient.ConnectEarly(const AHost: string; APort: UInt16;
  const AEarly: TArray<TQuicNetEarlyStream>; ATimeoutMs: Int32;
  out AStreams: TArray<IQuicNetStream>): IQuicNetConnection;
begin
  Result := FCore.ConnectEarlyHost(AHost, APort, AEarly, ATimeoutMs, AStreams);
end;

procedure TQuicClient.SetLimits(const ALimits: TQuicNetLimits);
begin
  FCore.SetLimits(ALimits);
end;

procedure TQuicClient.SetConnectPolicy(const APolicy: TQuicConnectPolicy);
begin
  FCore.SetConnectPolicy(APolicy);
end;

procedure TQuicClient.SetHostResolver(const AResolver: IQuicHostResolver);
begin
  FCore.SetHostResolver(AResolver);
end;

procedure TQuicClient.Close;
begin
  FCore.Close(DefaultCloseGraceMs, False);
end;

procedure TQuicClient.Close(AGraceMs: Int32);
begin
  FCore.Close(AGraceMs, False);
end;

procedure TQuicClient.Abort;
begin
  FCore.Close(0, True);
end;

function TQuicClient.WaitVerdictsDone(ATimeoutMs: Int32): Boolean;
begin
  Result := FCore.WaitVerdictsDone(ATimeoutMs);
end;

function TQuicClient.ActiveVerdicts: Int32;
begin
  Result := FCore.ActiveVerdicts;
end;

function TQuicClient.PendingVerdicts: Int32;
begin
  Result := FCore.PendingVerdicts;
end;

end.
