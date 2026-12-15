{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicServer;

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
  QlpIQuicNet,
  QlpIQuicNetCore,
  QlpQuicNetCore;

type
  /// <summary>
  /// A QUIC server over one UDP socket, and one for each preferred address of its
  /// configuration, with its own I/O thread, which alone touches the
  /// endpoint, the connections and the sockets; it listens from when it is opened and refuses
  /// connections beyond the accept backlog. The calls are safe from any thread. What the
  /// configurations inject, as trace sinks, runs on the I/O thread: it must not hold the server
  /// or a handle, and a call there that would wait raises EQuicInvalidOperationException. An
  /// object shared by several clients or servers must be thread-safe. A program on Unix must
  /// have its thread support loaded first. Hold it as IQuicServer.
  /// </summary>
  TQuicServer = class sealed(TInterfacedObject, IQuicServer)
  public
  const
    /// <summary>The grace of Close and of releasing the server.</summary>
    DefaultCloseGraceMs = Int32(5000);
  strict private
  var
    FCore: IQuicNetCore;
    class function OpenOn(const ASetup: TQuicServerSetup; const ALocal: TQuicAddress;
      const AOptions: TQuicUdpSocketOptions; const ASocket: IQuicDatagramSocket;
      const AClock: IQuicMonotonicClock;
      const AVerdictResolver: IQuicPeerVerdictResolver): IQuicServer; static;
    constructor Create;
  public
    /// <summary>
    /// A server on a UDP socket bound to ALocal; a port of 0 takes one the system chooses.
    /// Raises EQuicArgumentException for a setup with a nil field or an address of no family,
    /// and EQuicNetException when the socket cannot be opened or bound. An IPv4-mapped ALocal
    /// does not bind: bind an IPv4 address as IPv4. A server on [::] also takes IPv4 peers
    /// wherever the system carries IPv4 on an IPv6 socket (not DragonFly BSD or OpenBSD). Their
    /// addresses are IPv4-mapped, ::ffff:a.b.c.d (TQuicAddress.TryUnmapIpv4 gives the IPv4
    /// form). For an IPv6-only server open with the options overload and DualStack off. To know
    /// whether IPv4 is taken, open the socket with TQuicUdpSocket.Open, read its DualStack
    /// capability and pass it to the socket overload. Where the capability is absent, a second
    /// server on 0.0.0.0 can take the IPv4 peers on the same port; it is a server of its own,
    /// with its own accept queue and connections, and no connection moves between the two.
    /// Where the capability is present the second server is not needed, and the system may
    /// refuse its bind. Servers on different ports or hosts that share a token key do not
    /// honour a NEW_TOKEN of one another when one is on [::] and the other on 0.0.0.0, since
    /// the two see an IPv4 client's address in different forms; the client's address is then
    /// validated anew. A resolver decides the parked peer certificate verdicts on threads of
    /// its own, so it must be thread-safe and must return in the end; it may call the server.
    /// Without one every park is rejected with certificate_unknown. With a preferred address in
    /// the server configuration (RFC 9000 9.6) the server also binds a socket to it, so it must
    /// be this host's: EQuicNetException names one that cannot be bound, and
    /// EQuicArgumentException one whose port is that of a wildcard ALocal.
    /// </summary>
    class function Open(const ASetup: TQuicServerSetup; const ALocal: TQuicAddress;
      const AVerdictResolver: IQuicPeerVerdictResolver = nil): IQuicServer; overload; static;
    /// <summary>As the overload above, with AOptions for the socket it opens. Every socket the
    /// server opens later, for a preferred address, takes the options of the first one. Raises
    /// EQuicArgumentException for a buffer size below 0.
    /// On a system with no IPv4 don't-fragment option for an IPv6 socket (NetBSD, OpenBSD,
    /// DragonFly), a dual-stack socket keeps IPv4 peers at 1200 bytes and IPv6 peers probe as
    /// usual.</summary>
    class function Open(const ASetup: TQuicServerSetup; const ALocal: TQuicAddress;
      const AOptions: TQuicUdpSocketOptions;
      const AVerdictResolver: IQuicPeerVerdictResolver = nil): IQuicServer; overload; static;
    /// <summary>The same over a socket of the host's, which the server alone uses from here on
    /// and closes. A nil clock is the system's monotonic one. With a resolver the clock is
    /// called on its threads too. Raises EQuicArgumentException for a setup with a nil field or
    /// a nil socket. A TQuicUdpSocket gets the sockets of the preferred addresses beside it, as
    /// above; a socket of another kind gets none, and receives on them itself.</summary>
    class function Open(const ASetup: TQuicServerSetup; const ASocket: IQuicDatagramSocket;
      const AClock: IQuicMonotonicClock = nil;
      const AVerdictResolver: IQuicPeerVerdictResolver = nil): IQuicServer; overload; static;
    destructor Destroy; override;
    function LocalAddress: TQuicAddress;
    function TryAccept(out AConnection: IQuicNetConnection): Boolean; overload;
    function TryAccept(ATimeoutMs: Int32; out AConnection: IQuicNetConnection): Boolean;
      overload;
    procedure SetLimits(const ALimits: TQuicNetLimits);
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

{ TQuicServer }

class function TQuicServer.OpenOn(const ASetup: TQuicServerSetup; const ALocal: TQuicAddress;
  const AOptions: TQuicUdpSocketOptions; const ASocket: IQuicDatagramSocket;
  const AClock: IQuicMonotonicClock;
  const AVerdictResolver: IQuicPeerVerdictResolver): IQuicServer;
var
  LServer: TQuicServer;
begin
  LServer := TQuicServer.Create;
  // wrapped before anything can fail, so that the destructor frees what was built
  Result := LServer;
  LServer.FCore.Start(ASetup.Endpoint, nil, ASetup.Server, ALocal, AOptions, ASocket,
    AClock, AVerdictResolver);
end;

class function TQuicServer.Open(const ASetup: TQuicServerSetup; const ALocal: TQuicAddress;
  const AVerdictResolver: IQuicPeerVerdictResolver): IQuicServer;
begin
  Result := Open(ASetup, ALocal, TQuicUdpSocketOptions.Default, AVerdictResolver);
end;

class function TQuicServer.Open(const ASetup: TQuicServerSetup; const ALocal: TQuicAddress;
  const AOptions: TQuicUdpSocketOptions;
  const AVerdictResolver: IQuicPeerVerdictResolver): IQuicServer;
begin
  if (ASetup.Endpoint = nil) or (ASetup.Server = nil) then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  if ALocal.Family = TQuicAddressFamily.None then
    raise EQuicArgumentException.CreateRes(@SNoFamily);
  Result := OpenOn(ASetup, ALocal, AOptions, nil, nil, AVerdictResolver);
end;

class function TQuicServer.Open(const ASetup: TQuicServerSetup; const ASocket: IQuicDatagramSocket;
  const AClock: IQuicMonotonicClock;
  const AVerdictResolver: IQuicPeerVerdictResolver): IQuicServer;
var
  LNoAddress: TQuicAddress;
  LClock: IQuicMonotonicClock;
  LOptions: TQuicUdpSocketOptions;
begin
  if (ASetup.Endpoint = nil) or (ASetup.Server = nil) or (ASocket = nil) then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  LClock := AClock;
  if LClock = nil then
    LClock := TQuicSystemMonotonicClock.Create as IQuicMonotonicClock;
  LNoAddress := Default(TQuicAddress);
  LOptions := TQuicUdpSocket.OptionsOf(ASocket);
  Result := OpenOn(ASetup, LNoAddress, LOptions, ASocket, LClock, AVerdictResolver);
end;

constructor TQuicServer.Create;
begin
  inherited Create;
  FCore := TQuicNetCore.Create as IQuicNetCore;
end;

destructor TQuicServer.Destroy;
begin
  if FCore <> nil then
    FCore.ReleaseOwner(DefaultCloseGraceMs);
  inherited Destroy;
end;

function TQuicServer.LocalAddress: TQuicAddress;
begin
  Result := FCore.LocalAddress;
end;

function TQuicServer.TryAccept(out AConnection: IQuicNetConnection): Boolean;
begin
  AConnection := nil;
  Result := FCore.TryAccept(False, 0, AConnection);
end;

function TQuicServer.TryAccept(ATimeoutMs: Int32;
  out AConnection: IQuicNetConnection): Boolean;
begin
  AConnection := nil;
  Result := FCore.TryAccept(True, ATimeoutMs, AConnection);
end;

procedure TQuicServer.SetLimits(const ALimits: TQuicNetLimits);
begin
  FCore.SetLimits(ALimits);
end;

procedure TQuicServer.Close;
begin
  FCore.Close(DefaultCloseGraceMs, False);
end;

procedure TQuicServer.Close(AGraceMs: Int32);
begin
  FCore.Close(AGraceMs, False);
end;

procedure TQuicServer.Abort;
begin
  FCore.Close(0, True);
end;

function TQuicServer.WaitVerdictsDone(ATimeoutMs: Int32): Boolean;
begin
  Result := FCore.WaitVerdictsDone(ATimeoutMs);
end;

function TQuicServer.ActiveVerdicts: Int32;
begin
  Result := FCore.ActiveVerdicts;
end;

function TQuicServer.PendingVerdicts: Int32;
begin
  Result := FCore.PendingVerdicts;
end;

end.
