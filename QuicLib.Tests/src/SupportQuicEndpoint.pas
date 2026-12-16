{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit SupportQuicEndpoint;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}
{$SCOPEDENUMS ON}

uses
  QlpITokenCodec,
  SysUtils,
  Generics.Collections,
  QlpQuicCommonTypes,
  QlpQuicConnectionHandle,
  QlpQuicVersions,
  QlpQuicPacketHeader,
  QlpHeaderProtection,
  QlpPacketKeyDerivation,
  QlpQuicFrame,
  QlpQuicFrameReader,
  QlpIQuicCryptoProvider,
  QlpIQuicTls,
  QlpIQuicTraceSink,
  QlpIQuicWallClock,
  QlpIQuicConfig,
  QlpQuicConfigBuilders,
  QlpQuicEndpointTypes,
  QlpQuicConnectionTypes,
  QlpIQuicIncoming,
  QlpIQuicConnection,
  QlpIQuicEndpoint,
  QlpQuicEndpoint,
  MockQuicTls,
  MockQuicClock,
  SupportQuicCrypto,
  SupportQuicPair;

type
  /// <summary>A trace factory that keeps one recorder for each connection, in order of
  /// creation.</summary>
  TSupportQuicTraces = class(TInterfacedObject, IQuicTraceSinkFactory)
  strict private
  var
    FSinks: TList<IQuicTraceSink>;
    FRecorders: TList<TSupportQuicTraceRecorder>;
    FHandles: TList<TQuicConnectionHandle>;
  public
    constructor Create;
    destructor Destroy; override;
    function CreateSink(AHandle: TQuicConnectionHandle): IQuicTraceSink;
    function Count: Int32;
    function Recorder(AIndex: Int32): TSupportQuicTraceRecorder;
    function Handle(AIndex: Int32): TQuicConnectionHandle;
  end;

  /// <summary>The configurations of the endpoint suites: null TLS over the selected crypto
  /// provider, unless told otherwise, and a wall clock for tokens.</summary>
  TSupportQuicEndpointSetup = class(TObject)
  strict private
  var
    FWallClock: IQuicWallClock;
    FServerTraces, FClientTraces: IQuicTraceSinkFactory;
  public
  var
    Crypto: IQuicCryptoProvider;
    ClientTls: IQuicTlsClientFactory;
    ServerTls: IQuicTlsServerFactory;
    ClientEndpoint, ServerEndpoint: IQuicEndpointConfigBuilder;
    ClientTransport, ServerTransport: IQuicTransportConfigBuilder;
    Server: IQuicServerConfigBuilder;
    Client: IQuicClientConfigBuilder;
    /// <summary>Null TLS.</summary>
    constructor Create; overload;
    constructor Create(const AClientTls: IQuicTlsClientFactory;
      const AServerTls: IQuicTlsServerFactory); overload;
    function ClientEndpointConfig: IQuicEndpointConfig;
    function ServerEndpointConfig: IQuicEndpointConfig;
    function ClientConfig: IQuicClientConfig;
    function ServerConfig: IQuicServerConfig;
    /// <summary>The codec of the token key of the server.</summary>
    function TokenCodec: ITokenCodec;
    function WallClock: TMockQuicWallClock;
    function ServerTraces: TSupportQuicTraces;
    function ClientTraces: TSupportQuicTraces;
    function MockClient: TMockQuicTlsClientFactory;
    function MockServer: TMockQuicTlsServerFactory;
  end;

  TSupportQuicNetwork = class;

  /// <summary>One event of a connection a host holds.</summary>
  TSupportQuicHostEvent = record
    Handle: TQuicConnectionHandle;
    Event: TQuicConnectionEvent;
  end;

  /// <summary>
  /// An endpoint with its connections, driven by hand as a sans-IO host would: verdicts are
  /// applied, endpoint events pass both ways, and what is sent goes onto the network. It
  /// accepts every incoming unless told not to.
  /// </summary>
  TSupportQuicHost = class(TObject)
  strict private
  var
    FNetwork: TSupportQuicNetwork;
    FEndpoint: IQuicEndpoint;
    FServer: IQuicServerEndpoint;
    FAddress: TQuicAddress;
    // by handle; nil where there is none
    FConnections: TArray<IQuicConnectionIo>;
    FEvents: TList<TSupportQuicHostEvent>;
    FEndpointEvents: TList<TQuicEndpointEvent>;
    FBuffer, FResponse: TBytes;
    FVerdicts: array[TQuicDatagramRouteKind] of Int32;
    function Handles: TArray<TQuicConnectionHandle>;
    procedure Keep(AHandle: TQuicConnectionHandle; const AConnection: IQuicConnectionIo);
  public
  var
    AutoAccept: Boolean;
    /// <summary>Off: what a connection learns for the token store is recorded but not handed to
    /// the endpoint.</summary>
    ForwardStoreEvents: Boolean;
    /// <summary>Incomings waiting for a decision when AutoAccept is off.</summary>
    Incomings: TList<IQuicIncoming>;
    /// <summary>What the host names as the local address of every datagram it hands the
    /// endpoint; its address unless set.</summary>
    Local: TQuicAddress;
    /// <summary>The handles Accept gave, in order.</summary>
    Accepted: TList<TQuicConnectionHandle>;
    /// <summary>The connection IDs the endpoint issued, as its replies gave them.</summary>
    Issued: TList<TQuicIssuedConnectionId>;
    constructor Create(ANetwork: TSupportQuicNetwork; const AEndpoint: IQuicEndpoint;
      const AAddress: TQuicAddress);
    destructor Destroy; override;
    function Connect(ARemote: TSupportQuicHost; const AConfig: IQuicClientConfig;
      const AServerName: string): TQuicConnectionHandle;
    function Accept(const AIncoming: IQuicIncoming): TQuicConnectionHandle;
    /// <summary>Replaces the endpoint with AEndpoint and forgets every connection, as a server
    /// that lost its state.</summary>
    procedure Restart(const AEndpoint: IQuicEndpoint);
    /// <summary>Hands the endpoint a datagram from AFrom, as the network does.</summary>
    procedure Receive(const AData: TBytes; const AFrom: TQuicAddress);
    /// <summary>Passes the events of a connection between it and the endpoint.</summary>
    procedure Pump(AHandle: TQuicConnectionHandle);
    /// <summary>Sends everything the connections have to send.</summary>
    procedure Flush;
    procedure HandleTimeouts;
    function NextDeadline(out ADeadline: TQuicInstant): Boolean;
    function Connection(AHandle: TQuicConnectionHandle): IQuicConnectionIo;
    function Holds(AHandle: TQuicConnectionHandle): Boolean;
    function ConnectionCount: Int32;
    function Saw(AHandle: TQuicConnectionHandle; AKind: TQuicConnectionEventKind): Boolean;
    function LostError(AHandle: TQuicConnectionHandle): TQuicConnectionError;
    function Verdicts(AKind: TQuicDatagramRouteKind): Int32;
    function EndpointEventCount(AKind: TQuicEndpointEventKind): Int32;
    /// <summary>The AIndex-th endpoint event of AKind.</summary>
    function EndpointEvent(AKind: TQuicEndpointEventKind; AIndex: Int32): TQuicEndpointEvent;
    property Endpoint: IQuicEndpoint read FEndpoint;
    property Server: IQuicServerEndpoint read FServer;
    property Address: TQuicAddress read FAddress;
  end;

  /// <summary>A datagram on the network.</summary>
  TSupportQuicNetworkDatagram = record
    Source, Target: TQuicAddress;
    Data: TBytes;
    DeliverAt: TQuicInstant;
  end;

  /// <summary>Hosts joined by a link with a fixed delay, in virtual time.</summary>
  TSupportQuicNetwork = class(TObject)
  strict private
  var
    FHosts: TList<TSupportQuicHost>;
    FQueue: TList<TSupportQuicNetworkDatagram>;
    FClock: TMockQuicClock;
    function NextInstant(out AWhen: TQuicInstant): Boolean;
    function HostAt(const AAddress: TQuicAddress): TSupportQuicHost;
  public
  const
    StartTime = TQuicInstant(1000000);
    Delay = TQuicDuration(1000);
  var
    /// <summary>Every datagram sent, lost ones included.</summary>
    Log: TList<TSupportQuicNetworkDatagram>;
    /// <summary>The datagrams still to drop.</summary>
    DropCount: Int32;
    constructor Create;
    destructor Destroy; override;
    class function Address(APort: UInt16): TQuicAddress; static;
    class function SameAddress(const ALeft, ARight: TQuicAddress): Boolean; static;
    function AddHost(const AEndpoint: IQuicEndpoint; APort: UInt16): TSupportQuicHost;
    procedure Send(const ASource, ATarget: TQuicAddress; const AData: TBytes);
    procedure Flush;
    function Step: Boolean;
    /// <summary>Runs until nothing is due within ADuration.</summary>
    procedure RunFor(ADuration: TQuicDuration);
    /// <summary>Runs until the connection is established and, on a client, confirmed, or has
    /// closed; True for established.</summary>
    function Establish(AClient: TSupportQuicHost; AHandle: TQuicConnectionHandle): Boolean;
    property Clock: TMockQuicClock read FClock;
  end;

  /// <summary>A client and a server on a network, from one setup.</summary>
  TSupportQuicEndpointWorld = class(TObject)
  public
  var
    Setup: TSupportQuicEndpointSetup;
    Network: TSupportQuicNetwork;
    Client, Server: TSupportQuicHost;
    ClientConfig: IQuicClientConfig;
    /// <summary>Builds the endpoints from ASetup, which it owns.</summary>
    constructor Create(ASetup: TSupportQuicEndpointSetup);
    destructor Destroy; override;
    /// <summary>A connection from the client to the server, run until established.</summary>
    function Establish(out AHandle: TQuicConnectionHandle): Boolean;
    function Connect: TQuicConnectionHandle;
    function ClientConnection(AHandle: TQuicConnectionHandle): IQuicConnectionIo;
    /// <summary>The server's connection of the AIndex-th accept.</summary>
    function ServerConnection(AIndex: Int32): IQuicConnectionIo;
  end;

  /// <summary>Datagrams built by hand, which an endpoint reads no further than their
  /// header.</summary>
  TSupportQuicDatagrams = class sealed(TObject)
  public
    /// <summary>A long header packet of AType bits with a Length covering the rest, padded to
    /// ASize bytes.</summary>
    class function LongPacket(AVersion: UInt32; ATypeBits: Byte; const ADcid, AScid,
      AToken: TBytes; ASize: Int32): TBytes; static;
    class function Initial(const ADcid: TBytes; ASize: Int32): TBytes; overload; static;
    class function Initial(const ADcid, AToken: TBytes; ASize: Int32): TBytes; overload; static;
    class function ZeroRtt(const ADcid: TBytes; ASize: Int32): TBytes; static;
    class function Short(const ADcid: TBytes; ASize: Int32): TBytes; static;
    /// <summary>A connection ID of eight bytes made from AValue.</summary>
    class function Cid(AValue: UInt32): TBytes; static;
    /// <summary>The error code of the CONNECTION_CLOSE in a server's version 1 Initial
    /// answering a client whose first Destination Connection ID was ADcid; High(UInt64) when
    /// there is none.</summary>
    class function CloseCode(const ACrypto: IQuicCryptoProvider; const APacket,
      ADcid: TBytes): UInt64; static;
  end;

implementation

resourcestring
  SRunaway = 'the network does not go quiet';

const
  MaxSteps = 100000;
  MaxDatagramsPerFlush = 400;

{ TSupportQuicTraces }

constructor TSupportQuicTraces.Create;
begin
  inherited Create;
  FSinks := TList<IQuicTraceSink>.Create;
  FRecorders := TList<TSupportQuicTraceRecorder>.Create;
  FHandles := TList<TQuicConnectionHandle>.Create;
end;

destructor TSupportQuicTraces.Destroy;
begin
  FHandles.Free;
  FRecorders.Free;
  FSinks.Free;
  inherited Destroy;
end;

function TSupportQuicTraces.CreateSink(AHandle: TQuicConnectionHandle): IQuicTraceSink;
var
  LRecorder: TSupportQuicTraceRecorder;
begin
  LRecorder := TSupportQuicTraceRecorder.Create;
  Result := LRecorder;
  FSinks.Add(Result);
  FRecorders.Add(LRecorder);
  FHandles.Add(AHandle);
end;

function TSupportQuicTraces.Count: Int32;
begin
  Result := FRecorders.Count;
end;

function TSupportQuicTraces.Recorder(AIndex: Int32): TSupportQuicTraceRecorder;
begin
  Result := FRecorders[AIndex];
end;

function TSupportQuicTraces.Handle(AIndex: Int32): TQuicConnectionHandle;
begin
  Result := FHandles[AIndex];
end;

{ TSupportQuicEndpointSetup }

constructor TSupportQuicEndpointSetup.Create;
begin
  Create(TMockQuicTlsClientFactory.Create as IQuicTlsClientFactory,
    TMockQuicTlsServerFactory.Create as IQuicTlsServerFactory);
end;

constructor TSupportQuicEndpointSetup.Create(const AClientTls: IQuicTlsClientFactory;
  const AServerTls: IQuicTlsServerFactory);
begin
  inherited Create;
  Crypto := TSupportQuicCrypto.Provider;
  ClientTls := AClientTls;
  ServerTls := AServerTls;
  FWallClock := TMockQuicWallClock.Create(UInt64(1700000000000));
  FServerTraces := TSupportQuicTraces.Create;
  FClientTraces := TSupportQuicTraces.Create;
  ClientTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  ServerTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  ClientEndpoint := TQuicEndpointConfigBuilder.Create(Crypto) as IQuicEndpointConfigBuilder;
  ClientEndpoint.WithWallClock(FWallClock).WithTrace(FClientTraces);
  ServerEndpoint := TQuicEndpointConfigBuilder.Create(Crypto) as IQuicEndpointConfigBuilder;
  ServerEndpoint.WithWallClock(FWallClock).WithTrace(FServerTraces);
  Server := TQuicServerConfigBuilder.Create(ServerTls) as IQuicServerConfigBuilder;
  Server.WithTokenKey(TSupportQuicPair.TokenKey);
  Client := TQuicClientConfigBuilder.Create(ClientTls) as IQuicClientConfigBuilder;
end;

function TSupportQuicEndpointSetup.ClientEndpointConfig: IQuicEndpointConfig;
begin
  Result := ClientEndpoint.Build;
end;

function TSupportQuicEndpointSetup.ServerEndpointConfig: IQuicEndpointConfig;
begin
  Result := ServerEndpoint.Build;
end;

function TSupportQuicEndpointSetup.ClientConfig: IQuicClientConfig;
begin
  Client.WithTransport(ClientTransport.Build);
  Result := Client.Build;
end;

function TSupportQuicEndpointSetup.ServerConfig: IQuicServerConfig;
begin
  Server.WithTransport(ServerTransport.Build);
  Result := Server.Build;
end;

function TSupportQuicEndpointSetup.TokenCodec: ITokenCodec;
begin
  Result := TSupportQuicPair.TokenCodec(Crypto);
end;

function TSupportQuicEndpointSetup.WallClock: TMockQuicWallClock;
begin
  Result := FWallClock as TMockQuicWallClock;
end;

function TSupportQuicEndpointSetup.ServerTraces: TSupportQuicTraces;
begin
  Result := FServerTraces as TSupportQuicTraces;
end;

function TSupportQuicEndpointSetup.ClientTraces: TSupportQuicTraces;
begin
  Result := FClientTraces as TSupportQuicTraces;
end;

function TSupportQuicEndpointSetup.MockClient: TMockQuicTlsClientFactory;
begin
  Result := ClientTls as TMockQuicTlsClientFactory;
end;

function TSupportQuicEndpointSetup.MockServer: TMockQuicTlsServerFactory;
begin
  Result := ServerTls as TMockQuicTlsServerFactory;
end;

{ TSupportQuicHost }

constructor TSupportQuicHost.Create(ANetwork: TSupportQuicNetwork;
  const AEndpoint: IQuicEndpoint; const AAddress: TQuicAddress);
begin
  inherited Create;
  FNetwork := ANetwork;
  FEndpoint := AEndpoint;
  Supports(AEndpoint, IQuicServerEndpoint, FServer);
  FAddress := AAddress;
  Local := AAddress;
  FEvents := TList<TSupportQuicHostEvent>.Create;
  FEndpointEvents := TList<TQuicEndpointEvent>.Create;
  Incomings := TList<IQuicIncoming>.Create;
  Accepted := TList<TQuicConnectionHandle>.Create;
  Issued := TList<TQuicIssuedConnectionId>.Create;
  SetLength(FBuffer, 1500);
  SetLength(FResponse, 1500);
  AutoAccept := True;
  ForwardStoreEvents := True;
end;

procedure TSupportQuicHost.Restart(const AEndpoint: IQuicEndpoint);
begin
  FConnections := nil;
  Incomings.Clear;
  FEndpoint := AEndpoint;
  Supports(AEndpoint, IQuicServerEndpoint, FServer);
end;

destructor TSupportQuicHost.Destroy;
begin
  Issued.Free;
  Accepted.Free;
  Incomings.Free;
  FEndpointEvents.Free;
  FEvents.Free;
  inherited Destroy;
end;

procedure TSupportQuicHost.Keep(AHandle: TQuicConnectionHandle;
  const AConnection: IQuicConnectionIo);
begin
  if Int32(AHandle) >= System.Length(FConnections) then
    SetLength(FConnections, Int32(AHandle) + 1);
  FConnections[Int32(AHandle)] := AConnection;
end;

function TSupportQuicHost.Connect(ARemote: TSupportQuicHost;
  const AConfig: IQuicClientConfig; const AServerName: string): TQuicConnectionHandle;
var
  LConnection: IQuicConnectionIo;
begin
  LConnection := FEndpoint.Connect(FNetwork.Clock.Now, AConfig, FAddress, ARemote.Address,
    AServerName, Result);
  Keep(Result, LConnection);
  Pump(Result);
end;

function TSupportQuicHost.Accept(const AIncoming: IQuicIncoming): TQuicConnectionHandle;
var
  LConnection: IQuicConnectionIo;
begin
  LConnection := FServer.Accept(FNetwork.Clock.Now, AIncoming, Result);
  Keep(Result, LConnection);
  Accepted.Add(Result);
  Pump(Result);
end;

procedure TSupportQuicHost.Receive(const AData: TBytes; const AFrom: TQuicAddress);
var
  LInfo: TQuicDatagramInfo;
  LRoute: TQuicDatagramRoute;
  LData: TBytes;
  LConnection: IQuicConnectionIo;
begin
  LInfo := Default(TQuicDatagramInfo);
  LInfo.Remote := AFrom;
  LInfo.Local := Local;
  LData := System.Copy(AData);
  FEndpoint.HandleDatagram(FNetwork.Clock.Now, LInfo, LData, 0, System.Length(LData),
    FResponse, LRoute);
  Inc(FVerdicts[LRoute.Kind]);
  case LRoute.Kind of
    TQuicDatagramRouteKind.ToConnection:
      if Holds(LRoute.Handle) then
      begin
        LConnection := Connection(LRoute.Handle);
        LConnection.HandleDatagram(FNetwork.Clock.Now, LRoute.Datagram);
        Pump(LRoute.Handle);
      end;
    TQuicDatagramRouteKind.NewConnection:
      if AutoAccept then
        Accept(LRoute.Incoming)
      else
        Incomings.Add(LRoute.Incoming);
    TQuicDatagramRouteKind.Respond:
      FNetwork.Send(FAddress, LRoute.Response.Remote,
        System.Copy(FResponse, 0, LRoute.Response.Size));
  end;
end;

procedure TSupportQuicHost.Pump(AHandle: TQuicConnectionHandle);
var
  LConnection: IQuicConnectionIo;
  LEvent: TSupportQuicHostEvent;
  LEndpointEvent: TQuicEndpointEvent;
  LReply: TQuicEndpointReply;
  LI: Int32;
begin
  LConnection := Connection(AHandle);
  if LConnection = nil then
    Exit;
  LEvent.Handle := AHandle;
  while LConnection.TryNextEvent(LEvent.Event) do
    FEvents.Add(LEvent);
  while LConnection.TryNextEndpointEvent(LEndpointEvent) do
  begin
    FEndpointEvents.Add(LEndpointEvent);
    if (not ForwardStoreEvents) and (LEndpointEvent.Kind in
      [TQuicEndpointEventKind.NewTokenReceived, TQuicEndpointEventKind.TicketVersionLearned]) then
      Continue;
    FEndpoint.HandleConnectionEvent(AHandle, LEndpointEvent, LReply);
    for LI := 0 to System.Length(LReply.ConnectionIds) - 1 do
      Issued.Add(LReply.ConnectionIds[LI]);
    if System.Length(LReply.ConnectionIds) > 0 then
      LConnection.HandleEndpointReply(LReply);
    if LEndpointEvent.Kind = TQuicEndpointEventKind.Drained then
    begin
      FConnections[Int32(AHandle)] := nil;
      Break;
    end;
  end;
end;

function TSupportQuicHost.Handles: TArray<TQuicConnectionHandle>;
var
  LI, LCount: Int32;
begin
  Result := nil;
  SetLength(Result, System.Length(FConnections));
  LCount := 0;
  for LI := 0 to System.Length(FConnections) - 1 do
    if FConnections[LI] <> nil then
    begin
      Result[LCount] := TQuicConnectionHandle(LI);
      Inc(LCount);
    end;
  SetLength(Result, LCount);
end;

procedure TSupportQuicHost.Flush;
var
  LHandle: TQuicConnectionHandle;
  LConnection: IQuicConnectionIo;
  LTransmit: TQuicTransmit;
  LCount: Int32;
begin
  for LHandle in Handles do
  begin
    LConnection := Connection(LHandle);
    if LConnection = nil then
      Continue;
    LCount := 0;
    while LConnection.PollTransmit(FNetwork.Clock.Now, 1, FBuffer, 0, System.Length(FBuffer),
      LTransmit) do
    begin
      Inc(LCount);
      if LCount > MaxDatagramsPerFlush then
        raise EInvalidOpException.CreateRes(@SRunaway);
      FNetwork.Send(FAddress, LTransmit.Remote, System.Copy(FBuffer, 0, LTransmit.Size));
    end;
    Pump(LHandle);
  end;
end;

procedure TSupportQuicHost.HandleTimeouts;
var
  LHandle: TQuicConnectionHandle;
  LConnection: IQuicConnectionIo;
  LDeadline: TQuicInstant;
begin
  for LHandle in Handles do
  begin
    LConnection := Connection(LHandle);
    if (LConnection <> nil) and LConnection.NextTimeout(LDeadline) and
      (LDeadline <= FNetwork.Clock.Now) then
    begin
      LConnection.HandleTimeout(FNetwork.Clock.Now);
      Pump(LHandle);
    end;
  end;
end;

function TSupportQuicHost.NextDeadline(out ADeadline: TQuicInstant): Boolean;
var
  LHandle: TQuicConnectionHandle;
  LDeadline: TQuicInstant;
begin
  Result := False;
  ADeadline := 0;
  for LHandle in Handles do
    if Connection(LHandle).NextTimeout(LDeadline) and
      ((not Result) or (LDeadline < ADeadline)) then
    begin
      ADeadline := LDeadline;
      Result := True;
    end;
end;

function TSupportQuicHost.Connection(AHandle: TQuicConnectionHandle): IQuicConnectionIo;
begin
  Result := nil;
  if AHandle < UInt32(System.Length(FConnections)) then
    Result := FConnections[Int32(AHandle)];
end;

function TSupportQuicHost.Holds(AHandle: TQuicConnectionHandle): Boolean;
begin
  Result := Connection(AHandle) <> nil;
end;

function TSupportQuicHost.ConnectionCount: Int32;
begin
  Result := System.Length(Handles);
end;

function TSupportQuicHost.Saw(AHandle: TQuicConnectionHandle;
  AKind: TQuicConnectionEventKind): Boolean;
var
  LI: Int32;
begin
  for LI := 0 to FEvents.Count - 1 do
    if (FEvents[LI].Handle = AHandle) and (FEvents[LI].Event.Kind = AKind) then
      Exit(True);
  Result := False;
end;

function TSupportQuicHost.LostError(AHandle: TQuicConnectionHandle): TQuicConnectionError;
var
  LI: Int32;
begin
  for LI := 0 to FEvents.Count - 1 do
    if (FEvents[LI].Handle = AHandle) and
      (FEvents[LI].Event.Kind = TQuicConnectionEventKind.ConnectionLost) then
      Exit(FEvents[LI].Event.Error);
  Result := Default(TQuicConnectionError);
end;

function TSupportQuicHost.Verdicts(AKind: TQuicDatagramRouteKind): Int32;
begin
  Result := FVerdicts[AKind];
end;

function TSupportQuicHost.EndpointEventCount(AKind: TQuicEndpointEventKind): Int32;
var
  LI: Int32;
begin
  Result := 0;
  for LI := 0 to FEndpointEvents.Count - 1 do
    if FEndpointEvents[LI].Kind = AKind then
      Inc(Result);
end;

function TSupportQuicHost.EndpointEvent(AKind: TQuicEndpointEventKind;
  AIndex: Int32): TQuicEndpointEvent;
var
  LI, LSeen: Int32;
begin
  LSeen := 0;
  for LI := 0 to FEndpointEvents.Count - 1 do
    if FEndpointEvents[LI].Kind = AKind then
    begin
      if LSeen = AIndex then
        Exit(FEndpointEvents[LI]);
      Inc(LSeen);
    end;
  raise EArgumentException.Create('no such endpoint event');
end;

{ TSupportQuicNetwork }

constructor TSupportQuicNetwork.Create;
begin
  inherited Create;
  FHosts := TList<TSupportQuicHost>.Create;
  FQueue := TList<TSupportQuicNetworkDatagram>.Create;
  Log := TList<TSupportQuicNetworkDatagram>.Create;
  FClock := TMockQuicClock.Create(StartTime);
end;

destructor TSupportQuicNetwork.Destroy;
var
  LI: Int32;
begin
  for LI := 0 to FHosts.Count - 1 do
    FHosts[LI].Free;
  FHosts.Free;
  FQueue.Free;
  Log.Free;
  FClock.Free;
  inherited Destroy;
end;

class function TSupportQuicNetwork.Address(APort: UInt16): TQuicAddress;
begin
  Result := Default(TQuicAddress);
  Result.Family := TQuicAddressFamily.IPv4;
  Result.Port := APort;
  Result.Octets[0] := 127;
  Result.Octets[3] := 1;
end;

class function TSupportQuicNetwork.SameAddress(const ALeft, ARight: TQuicAddress): Boolean;
begin
  Result := (ALeft.Family = ARight.Family) and (ALeft.Port = ARight.Port) and
    CompareMem(@ALeft.Octets[0], @ARight.Octets[0], 16);
end;

function TSupportQuicNetwork.AddHost(const AEndpoint: IQuicEndpoint;
  APort: UInt16): TSupportQuicHost;
begin
  Result := TSupportQuicHost.Create(Self, AEndpoint, Address(APort));
  FHosts.Add(Result);
end;

procedure TSupportQuicNetwork.Send(const ASource, ATarget: TQuicAddress;
  const AData: TBytes);
var
  LDatagram: TSupportQuicNetworkDatagram;
begin
  LDatagram.Source := ASource;
  LDatagram.Target := ATarget;
  LDatagram.Data := System.Copy(AData);
  LDatagram.DeliverAt := FClock.Now + Delay;
  Log.Add(LDatagram);
  if DropCount > 0 then
    Dec(DropCount)
  else
    FQueue.Add(LDatagram);
end;

function TSupportQuicNetwork.HostAt(const AAddress: TQuicAddress): TSupportQuicHost;
var
  LI: Int32;
begin
  for LI := 0 to FHosts.Count - 1 do
    if SameAddress(FHosts[LI].Address, AAddress) then
      Exit(FHosts[LI]);
  Result := nil;
end;

procedure TSupportQuicNetwork.Flush;
var
  LI: Int32;
begin
  for LI := 0 to FHosts.Count - 1 do
    FHosts[LI].Flush;
end;

function TSupportQuicNetwork.NextInstant(out AWhen: TQuicInstant): Boolean;
var
  LI: Int32;
  LDeadline: TQuicInstant;
begin
  Result := FQueue.Count > 0;
  AWhen := 0;
  if Result then
    AWhen := FQueue[0].DeliverAt;
  for LI := 0 to FHosts.Count - 1 do
    if FHosts[LI].NextDeadline(LDeadline) and ((not Result) or (LDeadline < AWhen)) then
    begin
      AWhen := LDeadline;
      Result := True;
    end;
end;

function TSupportQuicNetwork.Step: Boolean;
var
  LWhen: TQuicInstant;
  LDatagram: TSupportQuicNetworkDatagram;
  LHost: TSupportQuicHost;
  LI: Int32;
begin
  Flush;
  Result := NextInstant(LWhen);
  if not Result then
    Exit;
  FClock.AdvanceTo(LWhen);
  while (FQueue.Count > 0) and (FQueue[0].DeliverAt <= FClock.Now) do
  begin
    LDatagram := FQueue[0];
    FQueue.Delete(0);
    LHost := HostAt(LDatagram.Target);
    if LHost <> nil then
      LHost.Receive(LDatagram.Data, LDatagram.Source);
  end;
  for LI := 0 to FHosts.Count - 1 do
    FHosts[LI].HandleTimeouts;
  Flush;
end;

procedure TSupportQuicNetwork.RunFor(ADuration: TQuicDuration);
var
  LEnd, LWhen: TQuicInstant;
  LSteps: Int32;
begin
  LEnd := FClock.Now + ADuration;
  Flush;
  LSteps := 0;
  while NextInstant(LWhen) and (LWhen <= LEnd) do
  begin
    Step;
    Inc(LSteps);
    if LSteps > MaxSteps then
      raise EInvalidOpException.CreateRes(@SRunaway);
  end;
  FClock.AdvanceTo(LEnd);
  Flush;
end;

function TSupportQuicNetwork.Establish(AClient: TSupportQuicHost;
  AHandle: TQuicConnectionHandle): Boolean;
var
  LConnection: IQuicConnectionIo;
  LSteps: Int32;
begin
  LSteps := 0;
  repeat
    LConnection := AClient.Connection(AHandle);
    if (LConnection = nil) or (LConnection.State > TQuicConnectionState.Established) then
      Exit(False);
    if (LConnection.State = TQuicConnectionState.Established) and
      AClient.Saw(AHandle, TQuicConnectionEventKind.HandshakeConfirmed) then
    begin
      // what follows the confirmation: connection IDs and tokens
      RunFor(50000);
      Exit(True);
    end;
    Inc(LSteps);
    if (LSteps > 2000) or not Step then
      Exit(False);
  until False;
end;

{ TSupportQuicEndpointWorld }

constructor TSupportQuicEndpointWorld.Create(ASetup: TSupportQuicEndpointSetup);
var
  LClient, LServer: IQuicEndpoint;
begin
  inherited Create;
  Setup := ASetup;
  Network := TSupportQuicNetwork.Create;
  LClient := TQuicEndpoint.Open(ASetup.ClientEndpointConfig);
  LServer := TQuicEndpoint.Open(ASetup.ServerEndpointConfig, ASetup.ServerConfig);
  Client := Network.AddHost(LClient, 50000);
  Server := Network.AddHost(LServer, 4433);
  ClientConfig := ASetup.ClientConfig;
end;

destructor TSupportQuicEndpointWorld.Destroy;
begin
  Network.Free;
  Setup.Free;
  inherited Destroy;
end;

function TSupportQuicEndpointWorld.Connect: TQuicConnectionHandle;
begin
  Result := Client.Connect(Server, ClientConfig, 'localhost');
end;

function TSupportQuicEndpointWorld.Establish(out AHandle: TQuicConnectionHandle): Boolean;
begin
  AHandle := Connect;
  Result := Network.Establish(Client, AHandle);
end;

function TSupportQuicEndpointWorld.ClientConnection(
  AHandle: TQuicConnectionHandle): IQuicConnectionIo;
begin
  Result := Client.Connection(AHandle);
end;

function TSupportQuicEndpointWorld.ServerConnection(AIndex: Int32): IQuicConnectionIo;
begin
  Result := Server.Connection(Server.Accepted[AIndex]);
end;

{ TSupportQuicDatagrams }

class function TSupportQuicDatagrams.LongPacket(AVersion: UInt32; ATypeBits: Byte;
  const ADcid, AScid, AToken: TBytes; ASize: Int32): TBytes;
var
  LAt, LLength: Int32;
begin
  Result := nil;
  SetLength(Result, ASize);
  // fixed bit, type bits and a four byte packet number
  Result[0] := $C3 or (ATypeBits shl 4);
  Result[1] := Byte(AVersion shr 24);
  Result[2] := Byte(AVersion shr 16);
  Result[3] := Byte(AVersion shr 8);
  Result[4] := Byte(AVersion);
  LAt := 5;
  Result[LAt] := Byte(System.Length(ADcid));
  Inc(LAt);
  if System.Length(ADcid) > 0 then
    Move(ADcid[0], Result[LAt], System.Length(ADcid));
  Inc(LAt, System.Length(ADcid));
  Result[LAt] := Byte(System.Length(AScid));
  Inc(LAt);
  if System.Length(AScid) > 0 then
    Move(AScid[0], Result[LAt], System.Length(AScid));
  Inc(LAt, System.Length(AScid));
  // an Initial has a token; its type bits are 0 in version 1 and 1 in version 2
  if ((AVersion = TQuicVersions.V2) and (ATypeBits = 1)) or
    ((AVersion <> TQuicVersions.V2) and (ATypeBits = 0)) then
  begin
    if System.Length(AToken) < 64 then
    begin
      Result[LAt] := Byte(System.Length(AToken));
      Inc(LAt);
    end
    else
    begin
      Result[LAt] := $40 or Byte(System.Length(AToken) shr 8);
      Result[LAt + 1] := Byte(System.Length(AToken));
      Inc(LAt, 2);
    end;
    if System.Length(AToken) > 0 then
      Move(AToken[0], Result[LAt], System.Length(AToken));
    Inc(LAt, System.Length(AToken));
  end;
  // the Length field over the rest, in one byte when it fits
  LLength := ASize - LAt - 1;
  if LLength < 64 then
    Result[LAt] := Byte(LLength)
  else
  begin
    LLength := ASize - LAt - 2;
    Result[LAt] := $40 or Byte(LLength shr 8);
    Result[LAt + 1] := Byte(LLength);
  end;
end;

class function TSupportQuicDatagrams.Initial(const ADcid: TBytes; ASize: Int32): TBytes;
begin
  Result := LongPacket(TQuicVersions.V1, 0, ADcid, nil, nil, ASize);
end;

class function TSupportQuicDatagrams.Initial(const ADcid, AToken: TBytes;
  ASize: Int32): TBytes;
begin
  Result := LongPacket(TQuicVersions.V1, 0, ADcid, nil, AToken, ASize);
end;

class function TSupportQuicDatagrams.ZeroRtt(const ADcid: TBytes; ASize: Int32): TBytes;
begin
  Result := LongPacket(TQuicVersions.V1, 1, ADcid, nil, nil, ASize);
end;

class function TSupportQuicDatagrams.Short(const ADcid: TBytes; ASize: Int32): TBytes;
var
  LI: Int32;
begin
  Result := nil;
  SetLength(Result, ASize);
  Result[0] := $41;
  Move(ADcid[0], Result[1], System.Length(ADcid));
  for LI := 1 + System.Length(ADcid) to ASize - 1 do
    Result[LI] := Byte(LI * 7);
end;

class function TSupportQuicDatagrams.CloseCode(const ACrypto: IQuicCryptoProvider;
  const APacket, ADcid: TBytes): UInt64;
var
  LData: TBytes;
  LHeader: TQuicPacketHeader;
  LPacketKey: IQuicPacketKey;
  LHeaderKey: IQuicHeaderKey;
  LPnLength, LHeaderLength, LPlain, LI: Int32;
  LNumber: UInt64;
  LReader: TQuicFrameReader;
  LFrame: TQuicFrame;
  LError: UInt64;
begin
  Result := High(UInt64);
  LData := System.Copy(APacket);
  if not (TQuicPacketHeader.TryParse(LData, 0, System.Length(LData), 8, LHeader) and
    (LHeader.PacketType = TQuicPacketType.Initial) and
    TPacketKeyDerivation.InitialKeys(ACrypto, TQuicVersions.V1, ADcid, TQuicSide.Client,
    TQuicKeyDirection.Read, LPacketKey, LHeaderKey) and
    THeaderProtection.Unprotect(LHeaderKey, LData, 0, LHeader.PacketLength, LHeader.PnOffset,
    LPnLength)) then
    Exit;
  LNumber := 0;
  for LI := 0 to LPnLength - 1 do
    LNumber := (LNumber shl 8) or LData[LHeader.PnOffset + LI];
  LHeaderLength := LHeader.PnOffset + LPnLength;
  if not LPacketKey.TryOpen(LNumber, LData, 0, LHeaderLength,
    LHeader.PacketLength - LHeaderLength, LPlain) then
    Exit;
  LReader := TQuicFrameReader.Create(LData, LHeaderLength, LPlain, TQuicPacketType.Initial);
  while LReader.TryNext(LFrame, LError) do
    if LFrame.Kind = TQuicFrameKind.ConnectionClose then
      Exit(LFrame.ErrorCode);
end;

class function TSupportQuicDatagrams.Cid(AValue: UInt32): TBytes;
begin
  Result := nil;
  SetLength(Result, 8);
  Result[0] := $E1;
  Result[4] := Byte(AValue shr 24);
  Result[5] := Byte(AValue shr 16);
  Result[6] := Byte(AValue shr 8);
  Result[7] := Byte(AValue);
end;

end.
