{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit SupportQuicNetEngine;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  Classes,
  Generics.Collections,
  QlpQuicCommonTypes,
  QlpDataEncoding,
  QlpQuicConnectionTypes,
  QlpQuicConnectionHandle,
  QlpDatagramQueue,
  QlpIQuicMonotonicClock,
  QlpIQuicConfig,
  QlpIQuicEndpoint,
  QlpQuicEndpoint,
  QlpIQuicEndpointDriver,
  QlpQuicEndpointDriver,
  QlpIQuicNetSocket,
  QlpQuicUdpSocket,
  QlpQuicNetTypes,
  QlpQuicNetStates,
  QlpQuicNetRequests,
  QlpQuicNetEngine,
  QlpIQuicNetVerdictPool,
  SupportQuicNet,
  SupportQuicEndpoint;

type
  /// <summary>
  /// A verdict pool with no thread, that a test scripts: Admit keeps the park it takes, or
  /// refuses it, and TakeVerdict gives the verdicts the test queued, in order. It counts what
  /// the engine asks of it.
  /// </summary>
  ISupportQuicScriptedPool = interface(IQuicNetVerdictPool)
    ['{0D1918EB-A30C-4194-9C7E-911A6545D13E}']
    /// <summary>Whether Admit takes a park; it does until told otherwise.</summary>
    procedure SetAdmitting(AValue: Boolean);
    /// <summary>Queues the verdict TakeVerdict gives next.</summary>
    procedure Answer(ASerial: UInt64; AHandle: TQuicConnectionHandle; AAccept: Boolean;
      AAlert: Byte);
    /// <summary>The parks Admit took, in order.</summary>
    function JobCount: Int32;
    function Jobs(AIndex: Int32): TQuicNetVerdictJob;
    /// <summary>Whether Remove was called for the park of ASerial.</summary>
    function Removed(ASerial: UInt64): Boolean;
    /// <summary>The verdicts queued that TakeVerdict has not given.</summary>
    function AnswersLeft: Int32;
    /// <summary>Every call of Admit, whether it took the park or not.</summary>
    function AdmitCalls: Int32;
    function TakeCalls: Int32;
    function ClearCalls: Int32;
    function ShutCalls: Int32;
  end;

  TSupportQuicScriptedPool = class sealed(TInterfacedObject, ISupportQuicScriptedPool)
  strict private
  var
    FAdmitting, FShut: Boolean;
    FJobs: TList<TQuicNetVerdictJob>;
    FAnswers: TList<TQuicNetVerdict>;
    FRemoved: TList<UInt64>;
    FAdmitCalls, FTakeCalls, FClearCalls, FShutCalls: Int32;
  public
    constructor Create;
    destructor Destroy; override;
    function Admit(const AJob: TQuicNetVerdictJob; AMaxWorkers, AMaxQueued: Int32): Boolean;
    function TakeVerdict(out AVerdict: TQuicNetVerdict): Boolean;
    procedure Remove(ASerial: UInt64);
    procedure Clear;
    procedure Shut;
    function AwaitWorkers(ADeadline: Int64): Boolean;
    function IsWorker(AThreadId: TThreadID): Boolean;
    function Occupied: Int32;
    function Queued: Int32;
    function NextJob(AWorker: UInt64; out AJob: TQuicNetVerdictJob): Boolean;
    function Deliver(AWorker: UInt64; const AVerdict: TQuicNetVerdict): Boolean;
    procedure Retire(AWorker: UInt64);
    procedure SetAdmitting(AValue: Boolean);
    procedure Answer(ASerial: UInt64; AHandle: TQuicConnectionHandle; AAccept: Boolean;
      AAlert: Byte);
    function JobCount: Int32;
    function Jobs(AIndex: Int32): TQuicNetVerdictJob;
    function Removed(ASerial: UInt64): Boolean;
    function AnswersLeft: Int32;
    function AdmitCalls: Int32;
    function TakeCalls: Int32;
    function ClearCalls: Int32;
    function ShutCalls: Int32;
  end;

  /// <summary>
  /// An engine whose further sockets are memory sockets joined to Peer; a port of 0 takes the
  /// next from FirstPort.
  /// </summary>
  TSupportQuicMigratingEngine = class(TQuicNetEngine)
  public
  const
    FirstPort = 6000;
  var
    Peer: TSupportQuicMemorySocket;
    NextPort: UInt16;
    /// <summary>The MayFragmentIpv4 and MayFragmentIpv6 capabilities of the sockets it opens
    /// from now on.</summary>
    OpensFragmenting: TQuicDatagramSocketCapabilities;
    /// <summary>The options of the last socket it was asked to open.</summary>
    LastOptions: TQuicUdpSocketOptions;
  strict protected
    function OpenSocket(const ALocal: TQuicAddress;
      const AOptions: TQuicUdpSocketOptions): IQuicDatagramSocket; override;
  end;

  /// <summary>
  /// One client or server engine with no thread: its own queue, driver and memory socket, which
  /// never blocks in a wait. The test is the pumper: it posts requests as an application thread
  /// does, and then runs one pass at a time with Step, so that what a pass did is exact. The
  /// pumper and the test are one thread, so the states and the requests are read without the
  /// queue lock. Each posting routine says which routine of TQuicNetCore it mirrors.
  /// </summary>
  TSupportQuicNetEngineSide = class(TObject)
  strict private
  var
    FExited: Boolean;
    FSocket: IQuicDatagramSocket;
    // the end of a close: passes until the engine is done, and its exit routine
    procedure RunToEnd;
  public
  const
    /// <summary>The passes a close may take: more means a close that never ends.</summary>
    MaxClosePasses = 1000;
  var
    Queue: TQuicNetRequestQueue;
    Sockets: IQuicDatagramSocketSet;
    Driver: IQuicEndpointDriver;
    Pool: ISupportQuicScriptedPool;
    Engine: TQuicNetEngine;
    /// <summary>AClientConfig is nil for a server, and AServerConfig for a client. With
    /// AManySockets the engine is a TSupportQuicMigratingEngine over a set that takes further
    /// memory sockets.</summary>
    constructor Create(const AAddress: TQuicAddress; const AEndpointConfig: IQuicEndpointConfig;
      const AClientConfig: IQuicClientConfig; const AServerConfig: IQuicServerConfig;
      const AClock: ISupportQuicManualClock; AManySockets: Boolean = False);
    function Socket: TSupportQuicMemorySocket;
    /// <summary>Ends it as the failure path does, if it is not ended, and frees what it
    /// holds. The requests the test holds are the test's: it frees or abandons them.</summary>
    destructor Destroy; override;
    /// <summary>One pass; True once a close is done.</summary>
    function Step: Boolean;
    /// <summary>What the I/O thread does when a pass raises: the failure path, and the exit
    /// routine.</summary>
    procedure Fail;
    /// <summary>SetLimits, without the argument checks.</summary>
    procedure SetLimits(const ALimits: TQuicNetLimits);
    /// <summary>The close that needs no thread: the owner is closing with no closer, which is
    /// what the failure path leaves, and the passes run until the engine is done and its exit
    /// routine has run.</summary>
    procedure Close(AAbort: Boolean);
    /// <summary>A close by a closer that is ASelf this thread, as the pumper's own close of
    /// ReleaseOwner is, or another thread; the pass that ends it, and the exit
    /// routine.</summary>
    procedure CloseBy(ASelf: Boolean);

    // the posting routines, from the test thread
    /// <summary>Connect.</summary>
    function Connect(const ARemote: TQuicAddress; const AServerName: string;
      AEarly: Boolean): TQuicNetRequest;
    /// <summary>ConnectPlan: the critical section of EstablishPlan, which names the plan and
    /// posts it. The budget, below zero for none, runs on the engine's own clock.</summary>
    function ConnectPlan(const ACandidates: TArray<TQuicAddress>; const AServerName: string;
      AMode: TQuicConnectMode; ADelayMs, ABudgetMs: Int32): TQuicNetRequest;
    /// <summary>TryOpenStreams.</summary>
    function Open(AConnection: TQuicNetConnectionState; ADirection: TQuicStreamDirection;
      ACount: Int32): TQuicNetRequest;
    /// <summary>Read, with ReaderBusy, and without the checks of the application side, which a
    /// rejection may have passed since; TakeRead ends it.</summary>
    function Read(AConnection: TQuicNetConnectionState; AStream: TQuicNetStreamState;
      ACount: Int32; AEarly: Boolean): TQuicNetRequest;
    /// <summary>Write's second critical section, Unsent counted with the post. The request is
    /// waited for only when AWaited, so that its failure can be read.</summary>
    function Write(AConnection: TQuicNetConnectionState; AStream: TQuicNetStreamState;
      const AData: TBytes; AWaited: Boolean): TQuicNetRequest;
    /// <summary>SendDatagram without a wait: the critical section of TQuicNetCore.SendDatagram,
    /// which counts the charge and posts in one step. Raises as it does for a lost connection
    /// or a closed owner.</summary>
    function SendDatagram(AConnection: TQuicNetConnectionState;
      const AData: TBytes): TQuicDatagramSendResult;
    /// <summary>TryReceiveDatagram without a wait.</summary>
    function ReceiveDatagram(AConnection: TQuicNetConnectionState;
      out AData: TBytes): Boolean;
    /// <summary>Finish, Reset and StopSending, as PostSend and the three routines make
    /// them.</summary>
    procedure Finish(AConnection: TQuicNetConnectionState; AStream: TQuicNetStreamState);
    procedure Reset(AConnection: TQuicNetConnectionState; AStream: TQuicNetStreamState;
      ACode: UInt64);
    procedure StopSending(AConnection: TQuicNetConnectionState;
      AStream: TQuicNetStreamState; ACode: UInt64);
    /// <summary>CloseConnection, with the state it marks before posting.</summary>
    procedure CloseConnection(AConnection: TQuicNetConnectionState; ACode: UInt64;
      const AReason: TBytes);
    /// <summary>TryAccept without a wait: the oldest server connection offered; nil when there
    /// is none.</summary>
    function Accept: TQuicNetConnectionState;
    /// <summary>The release of a stream handle; ALastHandle when it is the connection's
    /// last.</summary>
    procedure ReleaseStream(AConnection: TQuicNetConnectionState; AStream: TQuicNetStreamState;
      ALastHandle: Boolean);
    /// <summary>The release of the last handle of a connection.</summary>
    procedure ReleaseConnection(AConnection: TQuicNetConnectionState);
    /// <summary>PostGiveUp.</summary>
    procedure GiveUp(ASerial: UInt64);
    /// <summary>Rebind, OpenPath and SwitchPath, waited for as the application's calls
    /// are.</summary>
    function Rebind(const ALocal: TQuicAddress; AImmediate: Boolean): TQuicNetRequest;
    function OpenPath(AConnection: TQuicNetConnectionState;
      const ALocal: TQuicAddress): TQuicNetRequest;
    function SwitchPath(AConnection: TQuicNetConnectionState;
      APath: TQuicNetPathState): TQuicNetRequest;
    /// <summary>The release of a path handle that is not the connection's last.</summary>
    procedure ReleasePath(AConnection: TQuicNetConnectionState; APath: TQuicNetPathState);
    /// <summary>The datagrams all the sockets of the set sent, and those waiting.</summary>
    function SendCalls: Int32;
    function Waiting: Int32;

    // the requests that wait
    function IsDone(ARequest: TQuicNetRequest): Boolean;
    /// <summary>What Await does when the time ran out: a Pending request becomes Abandoned and
    /// is the engine's, and the variable is nil. Fails for one that is not Pending.</summary>
    procedure Abandon(var ARequest: TQuicNetRequest);
    /// <summary>Takes a Done request: frees it and gives its failure. Fails for one that is
    /// not Done.</summary>
    function Take(var ARequest: TQuicNetRequest): TQuicNetFailure;
    /// <summary>Takes a Done Read: the bytes it got, with the failure; ReaderBusy is
    /// cleared.</summary>
    function TakeRead(AStream: TQuicNetStreamState; var ARequest: TQuicNetRequest;
      out AFailure: TQuicNetFailure): TBytes;
  end;

  /// <summary>
  /// A client and a server engine over joined memory sockets and one manual clock, pumped by
  /// the test: the client first, then the server. No thread is made and no real time is read.
  /// </summary>
  TSupportQuicNetEngineRig = class(TObject)
  strict private
  var
    // the servers added after the first, pumped after it
    FOthers: TObjectList<TSupportQuicNetEngineSide>;
  public
  const
    /// <summary>The rounds PumpUntilQuiet may take.</summary>
    MaxRounds = 500;
    /// <summary>The instant the clock starts at, in microseconds.</summary>
    StartMicros = TSupportQuicManualClock.StartMicros;
  var
    Clock: ISupportQuicManualClock;
    Client, Server: TSupportQuicNetEngineSide;
    /// <summary>A pair of the facade's configurations, 0-RTT in both when AEarlyData.</summary>
    constructor Create(AEarlyData: Boolean);
    constructor CreateWith(const AClientEndpoint: IQuicEndpointConfig;
      const AClientConfig: IQuicClientConfig; const AServerEndpoint: IQuicEndpointConfig;
      const AServerConfig: IQuicServerConfig; AClientMigrates: Boolean = False);
    /// <summary>A pair of the facade's configurations whose client engine can take further
    /// sockets.</summary>
    constructor CreateMigrating;
    destructor Destroy; override;
    function ClientAddress: TQuicAddress;
    function ServerAddress: TQuicAddress;
    /// <summary>Another server for the client to reach, at APort; the rig owns it.</summary>
    function AddServer(APort: UInt16; const AEndpointConfig: IQuicEndpointConfig;
      const AServerConfig: IQuicServerConfig): TSupportQuicNetEngineSide;
    /// <summary>Gives every socket of the rig the Ecn capability, or takes it away.</summary>
    procedure SetEcn(AValue: Boolean);
    /// <summary>One pass of the client, then one of each server.</summary>
    procedure Pump;
    /// <summary>Rounds of Pump until one sends nothing on either socket, leaves no datagram in
    /// either inbox and no request posted; the rounds it took. Fails when that takes
    /// MaxRounds.</summary>
    function PumpUntilQuiet: Int32;
    /// <summary>A connection of the client whose handshake completed, and the server's, taken
    /// from its accept queue as TryAccept does.</summary>
    procedure Handshake(AEarly: Boolean; out AClient, AServer: TQuicNetConnectionState);
    /// <summary>A handshake, then a close and quiet: the client holds a ticket.</summary>
    procedure EarnTicket;
  end;

  /// <summary>Clients that send a first Initial and never answer, as a sender that spoofs its
  /// source address does.</summary>
  TSupportQuicSilentClients = class(TObject)
  public
  const
    /// <summary>The first of the ports Address gives, none of which a socket has.</summary>
    FirstPort = 20000;
    /// <summary>ACount first datagrams of connects of the facade's client, each with a
    /// destination connection ID of its own.</summary>
    class function Initials(ACount: Int32): TArray<TBytes>; static;
    /// <summary>The address the AIndex-th of them is given as coming from.</summary>
    class function Address(AIndex: Int32): TQuicAddress; static;
  end;

  /// <summary>What the streams a connection state holds for the application come to.</summary>
  TSupportQuicNetAccepted = class(TObject)
  public
    /// <summary>The streams of both directions the peer opened that were not taken.</summary>
    class function Total(AState: TQuicNetConnectionState): Int32; static;
    /// <summary>The oldest of them; raises when there is none. The resume flag of
    /// TakeAccepted is ignored: no test of the rig reaches the stream limit that makes it
    /// matter, and the application path posts TakeStreams on it.</summary>
    class function Take(AState: TQuicNetConnectionState): TQuicNetStreamState; static;
  end;

  /// <summary>A client that reaches a server from an address of the test's choice: the test
  /// carries its datagrams and the server's, so that it can leave the handshake where it
  /// is.</summary>
  TSupportQuicRelayedClient = class(TObject)
  strict private
  var
    FSide, FServer: TSupportQuicNetEngineSide;
    FSource, FServerAddress: TQuicAddress;
    FRequest: TQuicNetRequest;
    FSent, FAnswered: Int32;
  public
    constructor Create(AServer: TSupportQuicNetEngineSide; const AClock: ISupportQuicManualClock;
      const ASource, AServerAddress: TQuicAddress);
    destructor Destroy; override;
    /// <summary>What the client has to send goes to the server, which runs, and the server's
    /// answers wait in the client for the next call.</summary>
    procedure Relay;
    /// <summary>Whether the connect ended with the server's CONNECTION_REFUSED.</summary>
    function Refused: Boolean;
  end;

implementation

{ TSupportQuicMigratingEngine }

function TSupportQuicMigratingEngine.OpenSocket(const ALocal: TQuicAddress;
  const AOptions: TQuicUdpSocketOptions): IQuicDatagramSocket;
var
  LLocal: TQuicAddress;
begin
  LastOptions := AOptions;
  LLocal := ALocal;
  if LLocal.Port = 0 then
  begin
    LLocal.Port := NextPort;
    Inc(NextPort);
  end;
  Result := TSupportQuicMemorySocket.Create(LLocal) as IQuicDatagramSocket;
  TSupportQuicMemorySocket.Join(Result as TSupportQuicMemorySocket, Peer);
  (Result as TSupportQuicMemorySocket).SetMayFragment(OpensFragmenting);
end;

{ TSupportQuicNetAccepted }

class function TSupportQuicNetAccepted.Total(AState: TQuicNetConnectionState): Int32;
begin
  Result := AState.AcceptedCount(TQuicStreamDirection.Bidirectional) +
    AState.AcceptedCount(TQuicStreamDirection.Unidirectional);
end;

class function TSupportQuicNetAccepted.Take(AState: TQuicNetConnectionState): TQuicNetStreamState;
var
  LResume: Boolean;
begin
  if not AState.TakeAccepted(Result, LResume) then
    raise Exception.Create('no stream was accepted');
end;

{ TSupportQuicSilentClients }

class function TSupportQuicSilentClients.Initials(ACount: Int32): TArray<TBytes>;
const
  // flags and version, then the length of the destination connection ID and the ID
  DcidLengthAt = 5;
  MaxPasses = 1000;
var
  LEndpoint: IQuicEndpointConfig;
  LConfig: IQuicClientConfig;
  LSide: TSupportQuicNetEngineSide;
  LRequests: TArray<TQuicNetRequest>;
  LSeen: TDictionary<string, Boolean>;
  LData: TBytes;
  LKey: string;
  LI, LCount, LNext, LPasses: Int32;
begin
  SetLength(Result, ACount);
  SetLength(LRequests, ACount);
  TSupportQuicNetConfigs.Client(False, nil, LEndpoint, LConfig);
  LSeen := TDictionary<string, Boolean>.Create;
  LSide := nil;
  try
    // joined to no socket: what it sends is only recorded
    LSide := TSupportQuicNetEngineSide.Create(Address(0), LEndpoint, LConfig, nil,
      TSupportQuicManualClock.Create as ISupportQuicManualClock);
    for LI := 0 to ACount - 1 do
      LRequests[LI] := LSide.Connect(Address(1), TSupportQuicNetConfigs.ServerName, False);
    LCount := 0;
    LNext := 0;
    LPasses := 0;
    while LCount < ACount do
    begin
      Inc(LPasses);
      if LPasses > MaxPasses then
        raise Exception.Create('the silent clients do not send');
      LSide.Step;
      while (LNext < LSide.Socket.SendCalls) and (LCount < ACount) do
      begin
        LData := LSide.Socket.SendData(LNext);
        Inc(LNext);
        LKey := TDataEncoding.HexEncode(LData, DcidLengthAt + 1, LData[DcidLengthAt]);
        if LSeen.ContainsKey(LKey) then
          Continue;
        LSeen.Add(LKey, True);
        Result[LCount] := LData;
        Inc(LCount);
      end;
    end;
    for LI := 0 to ACount - 1 do
      LSide.Abandon(LRequests[LI]);
  finally
    LSide.Free;
    LSeen.Free;
  end;
end;

class function TSupportQuicSilentClients.Address(AIndex: Int32): TQuicAddress;
begin
  Result := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, UInt16(FirstPort + AIndex));
end;

{ TSupportQuicRelayedClient }

constructor TSupportQuicRelayedClient.Create(AServer: TSupportQuicNetEngineSide;
  const AClock: ISupportQuicManualClock; const ASource, AServerAddress: TQuicAddress);
var
  LEndpoint: IQuicEndpointConfig;
  LConfig: IQuicClientConfig;
begin
  inherited Create;
  FServer := AServer;
  FSource := ASource;
  FServerAddress := AServerAddress;
  TSupportQuicNetConfigs.Client(False, nil, LEndpoint, LConfig);
  // joined to no socket
  FSide := TSupportQuicNetEngineSide.Create(ASource, LEndpoint, LConfig, nil, AClock);
  FRequest := FSide.Connect(AServerAddress, TSupportQuicNetConfigs.ServerName, False);
  // what the server sent before is not for this client
  FAnswered := FServer.Socket.SendCalls;
end;

destructor TSupportQuicRelayedClient.Destroy;
begin
  if FRequest <> nil then
    if FSide.IsDone(FRequest) then
      FSide.Take(FRequest)
    else
      FSide.Abandon(FRequest);
  FSide.Free;
  inherited Destroy;
end;

procedure TSupportQuicRelayedClient.Relay;
begin
  // what a pass decides to send leaves in the next one
  FSide.Step;
  FSide.Step;
  while FSent < FSide.Socket.SendCalls do
  begin
    FServer.Socket.Deliver(FSide.Socket.SendData(FSent), FSource);
    Inc(FSent);
  end;
  FServer.Step;
  FServer.Step;
  while FAnswered < FServer.Socket.SendCalls do
  begin
    if TSupportQuicNetwork.SameAddress(FServer.Socket.SendRemote(FAnswered), FSource) then
      FSide.Socket.Deliver(FServer.Socket.SendData(FAnswered), FServerAddress);
    Inc(FAnswered);
  end;
end;

function TSupportQuicRelayedClient.Refused: Boolean;
const
  ConnectionRefused = UInt64($02);
var
  LFailure: TQuicNetFailure;
begin
  if (FRequest = nil) or not FSide.IsDone(FRequest) then
    Exit(False);
  LFailure := FSide.Take(FRequest);
  Result := (LFailure.Kind = TQuicNetFailureKind.ConnectionLost) and
    (LFailure.Error.Kind = TQuicConnectionErrorKind.TransportPeer) and
    (LFailure.Error.Code = ConnectionRefused);
end;

{ TSupportQuicScriptedPool }

constructor TSupportQuicScriptedPool.Create;
begin
  inherited Create;
  FAdmitting := True;
  FJobs := TList<TQuicNetVerdictJob>.Create;
  FAnswers := TList<TQuicNetVerdict>.Create;
  FRemoved := TList<UInt64>.Create;
end;

destructor TSupportQuicScriptedPool.Destroy;
begin
  FRemoved.Free;
  FAnswers.Free;
  FJobs.Free;
  inherited Destroy;
end;

function TSupportQuicScriptedPool.Admit(const AJob: TQuicNetVerdictJob;
  AMaxWorkers, AMaxQueued: Int32): Boolean;
begin
  Inc(FAdmitCalls);
  // one that is shut takes no park and says so by accepting it
  if FShut then
    Exit(True);
  Result := FAdmitting;
  if Result then
    FJobs.Add(AJob);
end;

function TSupportQuicScriptedPool.TakeVerdict(out AVerdict: TQuicNetVerdict): Boolean;
begin
  Inc(FTakeCalls);
  AVerdict := Default(TQuicNetVerdict);
  Result := (not FShut) and (FAnswers.Count > 0);
  if not Result then
    Exit;
  AVerdict := FAnswers[0];
  FAnswers.Delete(0);
end;

procedure TSupportQuicScriptedPool.Remove(ASerial: UInt64);
begin
  FRemoved.Add(ASerial);
end;

procedure TSupportQuicScriptedPool.Clear;
begin
  Inc(FClearCalls);
end;

procedure TSupportQuicScriptedPool.Shut;
begin
  Inc(FShutCalls);
  FShut := True;
end;

function TSupportQuicScriptedPool.AwaitWorkers(ADeadline: Int64): Boolean;
begin
  Result := True;
end;

function TSupportQuicScriptedPool.IsWorker(AThreadId: TThreadID): Boolean;
begin
  Result := False;
end;

function TSupportQuicScriptedPool.Occupied: Int32;
begin
  Result := 0;
end;

function TSupportQuicScriptedPool.Queued: Int32;
begin
  Result := 0;
end;

function TSupportQuicScriptedPool.NextJob(AWorker: UInt64;
  out AJob: TQuicNetVerdictJob): Boolean;
begin
  AJob := Default(TQuicNetVerdictJob);
  Result := False;
end;

function TSupportQuicScriptedPool.Deliver(AWorker: UInt64;
  const AVerdict: TQuicNetVerdict): Boolean;
begin
  Result := False;
end;

procedure TSupportQuicScriptedPool.Retire(AWorker: UInt64);
begin
end;

procedure TSupportQuicScriptedPool.SetAdmitting(AValue: Boolean);
begin
  FAdmitting := AValue;
end;

procedure TSupportQuicScriptedPool.Answer(ASerial: UInt64; AHandle: TQuicConnectionHandle;
  AAccept: Boolean; AAlert: Byte);
var
  LVerdict: TQuicNetVerdict;
begin
  LVerdict := Default(TQuicNetVerdict);
  LVerdict.Serial := ASerial;
  LVerdict.Handle := AHandle;
  LVerdict.Accept := AAccept;
  LVerdict.Alert := AAlert;
  FAnswers.Add(LVerdict);
end;

function TSupportQuicScriptedPool.JobCount: Int32;
begin
  Result := FJobs.Count;
end;

function TSupportQuicScriptedPool.Jobs(AIndex: Int32): TQuicNetVerdictJob;
begin
  Result := FJobs[AIndex];
end;

function TSupportQuicScriptedPool.Removed(ASerial: UInt64): Boolean;
begin
  Result := FRemoved.IndexOf(ASerial) >= 0;
end;

function TSupportQuicScriptedPool.AnswersLeft: Int32;
begin
  Result := FAnswers.Count;
end;

function TSupportQuicScriptedPool.AdmitCalls: Int32;
begin
  Result := FAdmitCalls;
end;

function TSupportQuicScriptedPool.TakeCalls: Int32;
begin
  Result := FTakeCalls;
end;

function TSupportQuicScriptedPool.ClearCalls: Int32;
begin
  Result := FClearCalls;
end;

function TSupportQuicScriptedPool.ShutCalls: Int32;
begin
  Result := FShutCalls;
end;

{ TSupportQuicNetEngineSide }

constructor TSupportQuicNetEngineSide.Create(const AAddress: TQuicAddress;
  const AEndpointConfig: IQuicEndpointConfig; const AClientConfig: IQuicClientConfig;
  const AServerConfig: IQuicServerConfig; const AClock: ISupportQuicManualClock;
  AManySockets: Boolean);
var
  LEndpoint: IQuicEndpoint;
  LEngine: TSupportQuicMigratingEngine;
begin
  inherited Create;
  Queue := TQuicNetRequestQueue.Create;
  FSocket := TSupportQuicMemorySocket.Create(AAddress);
  // no wait of this socket ever blocks
  Socket.SetInstant(True);
  Pool := TSupportQuicScriptedPool.Create;
  // as TQuicNetCore.Start makes them, without the thread
  if AServerConfig = nil then
    LEndpoint := TQuicEndpoint.Open(AEndpointConfig)
  else
    LEndpoint := TQuicEndpoint.Open(AEndpointConfig, AServerConfig);
  Driver := TQuicEndpointDriver.Open(LEndpoint);
  if AManySockets then
  begin
    Sockets := TSupportQuicMemorySocketSet.Create([FSocket]);
    LEngine := TSupportQuicMigratingEngine.Create(Queue, Driver, Sockets, AClock, AClientConfig,
      Pool);
    LEngine.NextPort := TSupportQuicMigratingEngine.FirstPort;
    Engine := LEngine;
  end
  else
  begin
    Sockets := TQuicSingleSocketSet.Create(FSocket);
    Engine := TQuicNetEngine.Create(Queue, Driver, Sockets, AClock, AClientConfig, Pool);
  end;
  Engine.ThreadId := TThread.CurrentThread.ThreadID;
  Queue.Sockets := Sockets;
end;

function TSupportQuicNetEngineSide.Socket: TSupportQuicMemorySocket;
begin
  Result := FSocket as TSupportQuicMemorySocket;
end;

destructor TSupportQuicNetEngineSide.Destroy;
begin
  if Engine <> nil then
  begin
    Close(True);
    Engine.Free;
  end;
  // frees what is still posted
  Queue.Free;
  inherited Destroy;
end;

function TSupportQuicNetEngineSide.Step: Boolean;
begin
  Result := Engine.Step;
end;

procedure TSupportQuicNetEngineSide.Fail;
begin
  Engine.Fail;
  Engine.RunExitRoutine;
  FExited := True;
end;

procedure TSupportQuicNetEngineSide.SetLimits(const ALimits: TQuicNetLimits);
begin
  Queue.Enter;
  try
    Queue.Limits := ALimits;
  finally
    Queue.Leave;
  end;
end;

procedure TSupportQuicNetEngineSide.RunToEnd;
var
  LPasses: Int32;
begin
  LPasses := 0;
  while not Engine.Step do
  begin
    Inc(LPasses);
    if LPasses > MaxClosePasses then
      raise Exception.Create('the close does not end');
  end;
  Engine.RunExitRoutine;
  FExited := True;
end;

procedure TSupportQuicNetEngineSide.Close(AAbort: Boolean);
begin
  if FExited then
    Exit;
  Queue.Enter;
  try
    Queue.Closing := True;
    Queue.Abortive := AAbort;
    Queue.HasDeadline := False;
    Queue.HasCloser := False;
  finally
    Queue.Leave;
  end;
  RunToEnd;
end;

procedure TSupportQuicNetEngineSide.CloseBy(ASelf: Boolean);
begin
  Queue.Enter;
  try
    Queue.Closing := True;
    Queue.Abortive := True;
    Queue.HasDeadline := False;
    Queue.HasCloser := True;
    if ASelf then
      Queue.Closer := Engine.ThreadId
    else
      Queue.Closer := Engine.ThreadId + 1;
  finally
    Queue.Leave;
  end;
  RunToEnd;
end;

function TSupportQuicNetEngineSide.Connect(const ARemote: TQuicAddress;
  const AServerName: string; AEarly: Boolean): TQuicNetRequest;
begin
  Result := TQuicNetRequest.Create(TQuicNetRequestKind.Connect, True);
  Result.Remote := ARemote;
  Result.ServerName := AServerName;
  Result.Early := AEarly;
  Queue.Enter;
  try
    Result.Serial := Queue.NewSerial;
    Queue.Post(Result);
  finally
    Queue.Leave;
  end;
end;

function TSupportQuicNetEngineSide.ConnectPlan(const ACandidates: TArray<TQuicAddress>;
  const AServerName: string; AMode: TQuicConnectMode; ADelayMs, ABudgetMs: Int32):
  TQuicNetRequest;
begin
  Result := TQuicNetRequest.Create(TQuicNetRequestKind.ConnectPlan, True);
  Result.Candidates := ACandidates;
  Result.ServerName := AServerName;
  Result.Mode := AMode;
  Result.AttemptDelayUs := Int64(ADelayMs) * 1000;
  if ABudgetMs >= 0 then
    Result.BudgetUs := Int64(ABudgetMs) * 1000
  else
    Result.BudgetUs := -1;
  Queue.Enter;
  try
    Result.Serial := Queue.NewSerial;
    Queue.Post(Result);
  finally
    Queue.Leave;
  end;
end;

function TSupportQuicNetEngineSide.Open(AConnection: TQuicNetConnectionState;
  ADirection: TQuicStreamDirection; ACount: Int32): TQuicNetRequest;
begin
  Result := TQuicNetRequest.Create(TQuicNetRequestKind.OpenStream, True);
  Result.Direction := ADirection;
  Result.OpenCount := ACount;
  Result.Serial := AConnection.Serial;
  Queue.Enter;
  try
    Queue.Post(Result);
  finally
    Queue.Leave;
  end;
end;

function TSupportQuicNetEngineSide.Read(AConnection: TQuicNetConnectionState;
  AStream: TQuicNetStreamState; ACount: Int32; AEarly: Boolean): TQuicNetRequest;
var
  LKind: TQuicNetRequestKind;
begin
  if AEarly then
    LKind := TQuicNetRequestKind.ReadEarlyData
  else
    LKind := TQuicNetRequestKind.Read;
  Result := TQuicNetRequest.Create(LKind, True);
  SetLength(Result.Data, ACount);
  Result.Count := ACount;
  Result.Serial := AConnection.Serial;
  Result.Stream := AStream;
  Queue.Enter;
  try
    Queue.Post(Result);
    AStream.ReaderBusy := True;
  finally
    Queue.Leave;
  end;
end;

function TSupportQuicNetEngineSide.Write(AConnection: TQuicNetConnectionState;
  AStream: TQuicNetStreamState; const AData: TBytes; AWaited: Boolean): TQuicNetRequest;
var
  LRequest: TQuicNetRequest;
begin
  LRequest := TQuicNetRequest.Create(TQuicNetRequestKind.Write, AWaited);
  LRequest.Data := System.Copy(AData);
  LRequest.Serial := AConnection.Serial;
  LRequest.Stream := AStream;
  Queue.Enter;
  try
    // counted and posted in one step, as Write does
    Inc(AStream.Unsent, System.Length(AData));
    Queue.Post(LRequest);
  finally
    Queue.Leave;
  end;
  if AWaited then
    Result := LRequest
  else
    Result := nil;
end;

function TSupportQuicNetEngineSide.SendDatagram(AConnection: TQuicNetConnectionState;
  const AData: TBytes): TQuicDatagramSendResult;
var
  LRequest: TQuicNetRequest;
  LFailure: TQuicNetFailure;
  LCharge: Int64;
begin
  LCharge := Int64(System.Length(AData)) + TDatagramQueue.EntryCharge;
  LRequest := TQuicNetRequest.Create(TQuicNetRequestKind.SendDatagram, False);
  try
    LRequest.Data := System.Copy(AData);
    Queue.Enter;
    try
      Queue.CheckOpen;
      if AConnection.Lost then
      begin
        LFailure := Default(TQuicNetFailure);
        LFailure.Kind := TQuicNetFailureKind.ConnectionLost;
        LFailure.Error := AConnection.LostError;
        LFailure.Check;
      end;
      if AConnection.MaxDatagramSize < 0 then
        Exit(TQuicDatagramSendResult.NotSupportedByPeer);
      if System.Length(AData) > AConnection.MaxDatagramSize then
        Exit(TQuicDatagramSendResult.TooLarge);
      if Queue.Limits.MaxUnsentDatagramBytes - AConnection.UnsentDatagramBytes < LCharge then
        Exit(TQuicDatagramSendResult.QueueFull);
      // counted and posted in one step, as SendDatagram does
      Inc(AConnection.UnsentDatagramBytes, LCharge);
      LRequest.Serial := AConnection.Serial;
      Queue.Post(LRequest);
      LRequest := nil;
      Result := TQuicDatagramSendResult.Queued;
    finally
      Queue.Leave;
    end;
  finally
    LRequest.Free;
  end;
end;

function TSupportQuicNetEngineSide.ReceiveDatagram(AConnection: TQuicNetConnectionState;
  out AData: TBytes): Boolean;
var
  LFailure: TQuicNetFailure;
begin
  AData := nil;
  Queue.Enter;
  try
    Queue.CheckOpen;
    LFailure := Default(TQuicNetFailure);
    LFailure.Kind := TQuicNetFailureKind.ConnectionLost;
    LFailure.Error := AConnection.LostError;
    // after a close of this side nothing more is returned
    if AConnection.Lost and
      (AConnection.LostError.Kind = TQuicConnectionErrorKind.ApplicationLocal) then
      LFailure.Check;
    if AConnection.Datagrams.TryPop(AData) then
      Exit(True);
    if AConnection.Lost then
      LFailure.Check;
    Result := False;
  finally
    Queue.Leave;
  end;
end;

procedure TSupportQuicNetEngineSide.Finish(AConnection: TQuicNetConnectionState;
  AStream: TQuicNetStreamState);
var
  LRequest: TQuicNetRequest;
begin
  LRequest := TQuicNetRequest.Create(TQuicNetRequestKind.Finish, False);
  LRequest.Serial := AConnection.Serial;
  LRequest.Stream := AStream;
  Queue.Enter;
  try
    Queue.Post(LRequest);
    AStream.SendEnded := True;
    if AStream.WriterWaiting then
      AConnection.Waiters.SignalAll;
  finally
    Queue.Leave;
  end;
end;

procedure TSupportQuicNetEngineSide.Reset(AConnection: TQuicNetConnectionState;
  AStream: TQuicNetStreamState; ACode: UInt64);
var
  LRequest: TQuicNetRequest;
begin
  LRequest := TQuicNetRequest.Create(TQuicNetRequestKind.Reset, False);
  LRequest.Code := ACode;
  LRequest.Serial := AConnection.Serial;
  LRequest.Stream := AStream;
  Queue.Enter;
  try
    Queue.Post(LRequest);
    AStream.SendEnded := True;
    if AStream.WriterWaiting then
      AConnection.Waiters.SignalAll;
  finally
    Queue.Leave;
  end;
end;

procedure TSupportQuicNetEngineSide.StopSending(AConnection: TQuicNetConnectionState;
  AStream: TQuicNetStreamState; ACode: UInt64);
var
  LRequest: TQuicNetRequest;
begin
  LRequest := TQuicNetRequest.Create(TQuicNetRequestKind.StopSending, False);
  LRequest.Code := ACode;
  LRequest.Serial := AConnection.Serial;
  LRequest.Stream := AStream;
  Queue.Enter;
  try
    Queue.Post(LRequest);
    AStream.ReceiveStopped := True;
  finally
    Queue.Leave;
  end;
end;

procedure TSupportQuicNetEngineSide.CloseConnection(AConnection: TQuicNetConnectionState;
  ACode: UInt64; const AReason: TBytes);
var
  LRequest: TQuicNetRequest;
begin
  LRequest := TQuicNetRequest.Create(TQuicNetRequestKind.CloseConnection, False);
  LRequest.Code := ACode;
  LRequest.Reason := System.Copy(AReason);
  LRequest.Serial := AConnection.Serial;
  Queue.Enter;
  try
    // the calls after this one see the close, which the pumper carries out
    AConnection.Lost := True;
    AConnection.LostError := Default(TQuicConnectionError);
    AConnection.LostError.Kind := TQuicConnectionErrorKind.ApplicationLocal;
    AConnection.LostError.Code := ACode;
    AConnection.LostError.Reason := LRequest.Reason;
    AConnection.Error := AConnection.LostError;
    AConnection.Waiters.SignalAll;
    Queue.Post(LRequest);
  finally
    Queue.Leave;
  end;
end;

function TSupportQuicNetEngineSide.Accept: TQuicNetConnectionState;
begin
  Result := nil;
  Queue.Enter;
  try
    if Queue.AcceptQueue.Count = 0 then
      Exit;
    Result := Queue.AcceptQueue[0];
    Queue.AcceptQueue.Delete(0);
    // a queued connection counts against the backlog until it is taken
    Dec(Queue.PendingAccepts);
  finally
    Queue.Leave;
  end;
end;

procedure TSupportQuicNetEngineSide.ReleaseStream(AConnection: TQuicNetConnectionState;
  AStream: TQuicNetStreamState; ALastHandle: Boolean);
var
  LRequest: TQuicNetRequest;
begin
  LRequest := TQuicNetRequest.StreamRelease(AConnection, AStream);
  LRequest.LastHandle := ALastHandle;
  Queue.Enter;
  try
    Queue.Post(LRequest);
  finally
    Queue.Leave;
  end;
end;

procedure TSupportQuicNetEngineSide.ReleaseConnection(AConnection: TQuicNetConnectionState);
begin
  Queue.Enter;
  try
    Queue.Post(TQuicNetRequest.ConnectionRelease(AConnection));
  finally
    Queue.Leave;
  end;
end;

function TSupportQuicNetEngineSide.Rebind(const ALocal: TQuicAddress;
  AImmediate: Boolean): TQuicNetRequest;
begin
  Result := TQuicNetRequest.Create(TQuicNetRequestKind.Rebind, True);
  Result.Local := ALocal;
  Result.Immediate := AImmediate;
  Queue.Enter;
  try
    Queue.Post(Result);
  finally
    Queue.Leave;
  end;
end;

function TSupportQuicNetEngineSide.OpenPath(AConnection: TQuicNetConnectionState;
  const ALocal: TQuicAddress): TQuicNetRequest;
begin
  Result := TQuicNetRequest.Create(TQuicNetRequestKind.OpenPath, True);
  Result.Local := ALocal;
  Result.Serial := AConnection.Serial;
  Queue.Enter;
  try
    Queue.Post(Result);
  finally
    Queue.Leave;
  end;
end;

function TSupportQuicNetEngineSide.SwitchPath(AConnection: TQuicNetConnectionState;
  APath: TQuicNetPathState): TQuicNetRequest;
begin
  Result := TQuicNetRequest.Create(TQuicNetRequestKind.SwitchPath, True);
  Result.Path := APath;
  Result.Serial := AConnection.Serial;
  Queue.Enter;
  try
    Queue.Post(Result);
  finally
    Queue.Leave;
  end;
end;

procedure TSupportQuicNetEngineSide.ReleasePath(AConnection: TQuicNetConnectionState;
  APath: TQuicNetPathState);
begin
  Queue.Enter;
  try
    Queue.Post(TQuicNetRequest.PathRelease(AConnection, APath));
  finally
    Queue.Leave;
  end;
end;

function TSupportQuicNetEngineSide.SendCalls: Int32;
var
  LI: Int32;
begin
  Result := 0;
  for LI := 0 to Sockets.Count - 1 do
    Inc(Result, (Sockets.Socket(LI) as TSupportQuicMemorySocket).SendCalls);
end;

function TSupportQuicNetEngineSide.Waiting: Int32;
var
  LI: Int32;
begin
  Result := 0;
  for LI := 0 to Sockets.Count - 1 do
    Inc(Result, (Sockets.Socket(LI) as TSupportQuicMemorySocket).Waiting);
end;

procedure TSupportQuicNetEngineSide.GiveUp(ASerial: UInt64);
begin
  Queue.Enter;
  try
    Queue.Post(TQuicNetRequest.GiveUp(ASerial));
  finally
    Queue.Leave;
  end;
end;

function TSupportQuicNetEngineSide.IsDone(ARequest: TQuicNetRequest): Boolean;
begin
  Queue.Enter;
  try
    Result := ARequest.State = TQuicNetRequestState.Done;
  finally
    Queue.Leave;
  end;
end;

procedure TSupportQuicNetEngineSide.Abandon(var ARequest: TQuicNetRequest);
begin
  Queue.Enter;
  try
    if ARequest.State <> TQuicNetRequestState.Pending then
      raise Exception.Create('only a Pending request is given up');
    ARequest.State := TQuicNetRequestState.Abandoned;
    // the engine's from here on
    ARequest := nil;
  finally
    Queue.Leave;
  end;
end;

function TSupportQuicNetEngineSide.Take(var ARequest: TQuicNetRequest): TQuicNetFailure;
begin
  if not IsDone(ARequest) then
    raise Exception.Create('the request is not Done');
  Result := ARequest.Failure;
  FreeAndNil(ARequest);
end;

function TSupportQuicNetEngineSide.TakeRead(AStream: TQuicNetStreamState;
  var ARequest: TQuicNetRequest; out AFailure: TQuicNetFailure): TBytes;
begin
  if not IsDone(ARequest) then
    raise Exception.Create('the request is not Done');
  Result := System.Copy(ARequest.Data, 0, ARequest.Accepted);
  Queue.Enter;
  try
    AStream.ReaderBusy := False;
  finally
    Queue.Leave;
  end;
  AFailure := Take(ARequest);
end;

{ TSupportQuicNetEngineRig }

constructor TSupportQuicNetEngineRig.Create(AEarlyData: Boolean);
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
begin
  TSupportQuicNetConfigs.Client(AEarlyData, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(AEarlyData, nil, LServerEndpoint, LServerConfig);
  CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint, LServerConfig);
end;

constructor TSupportQuicNetEngineRig.CreateMigrating;
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
begin
  TSupportQuicNetConfigs.Client(False, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint, LServerConfig, True);
end;

constructor TSupportQuicNetEngineRig.CreateWith(const AClientEndpoint: IQuicEndpointConfig;
  const AClientConfig: IQuicClientConfig; const AServerEndpoint: IQuicEndpointConfig;
  const AServerConfig: IQuicServerConfig; AClientMigrates: Boolean);
begin
  inherited Create;
  FOthers := TObjectList<TSupportQuicNetEngineSide>.Create(True);
  Clock := TSupportQuicManualClock.Create;
  Client := TSupportQuicNetEngineSide.Create(ClientAddress, AClientEndpoint, AClientConfig,
    nil, Clock, AClientMigrates);
  Server := TSupportQuicNetEngineSide.Create(ServerAddress, AServerEndpoint, nil,
    AServerConfig, Clock);
  TSupportQuicMemorySocket.Join(Client.Socket, Server.Socket);
  if AClientMigrates then
    (Client.Engine as TSupportQuicMigratingEngine).Peer := Server.Socket;
end;

destructor TSupportQuicNetEngineRig.Destroy;
begin
  FOthers.Free;
  Server.Free;
  Client.Free;
  inherited Destroy;
end;

function TSupportQuicNetEngineRig.ClientAddress: TQuicAddress;
begin
  Result := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4,
    TSupportQuicNetPair.ClientPort);
end;

function TSupportQuicNetEngineRig.ServerAddress: TQuicAddress;
begin
  Result := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4,
    TSupportQuicNetPair.ServerPort);
end;

function TSupportQuicNetEngineRig.AddServer(APort: UInt16;
  const AEndpointConfig: IQuicEndpointConfig;
  const AServerConfig: IQuicServerConfig): TSupportQuicNetEngineSide;
begin
  Result := TSupportQuicNetEngineSide.Create(
    TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, APort), AEndpointConfig, nil,
    AServerConfig, Clock);
  FOthers.Add(Result);
  TSupportQuicMemorySocket.Join(Client.Socket, Result.Socket);
end;

procedure TSupportQuicNetEngineRig.SetEcn(AValue: Boolean);
var
  LI: Int32;
begin
  Client.Socket.SetEcn(AValue);
  Server.Socket.SetEcn(AValue);
  for LI := 0 to FOthers.Count - 1 do
    FOthers[LI].Socket.SetEcn(AValue);
end;

procedure TSupportQuicNetEngineRig.Pump;
var
  LI: Int32;
begin
  Client.Step;
  Server.Step;
  for LI := 0 to FOthers.Count - 1 do
    FOthers[LI].Step;
end;

function TSupportQuicNetEngineRig.PumpUntilQuiet: Int32;
var
  LSends, LWaiting, LI: Int32;
  LQuiet: Boolean;

  function Sends: Int32;
  var
    LJ: Int32;
  begin
    Result := Client.SendCalls + Server.Socket.SendCalls;
    for LJ := 0 to FOthers.Count - 1 do
      Inc(Result, FOthers[LJ].Socket.SendCalls);
  end;

  function Waiting: Int32;
  var
    LJ: Int32;
  begin
    Result := Client.Waiting + Server.Socket.Waiting;
    for LJ := 0 to FOthers.Count - 1 do
      Inc(Result, FOthers[LJ].Socket.Waiting);
  end;

begin
  Result := 0;
  repeat
    Inc(Result);
    if Result > MaxRounds then
      raise Exception.Create('the engines do not fall quiet');
    // a datagram taken in a pass may leave something for the flush of the next one, so a round
    // is quiet only when none was waiting at its start and it sent none
    LSends := Sends;
    LWaiting := Waiting;
    Pump;
    LQuiet := (LWaiting = 0) and (LSends = Sends) and (Waiting = 0) and
      Client.Queue.Requests.IsEmpty and Server.Queue.Requests.IsEmpty;
    for LI := 0 to FOthers.Count - 1 do
      LQuiet := LQuiet and FOthers[LI].Queue.Requests.IsEmpty;
  until LQuiet;
end;

procedure TSupportQuicNetEngineRig.Handshake(AEarly: Boolean; out AClient,
  AServer: TQuicNetConnectionState);
var
  LRequest: TQuicNetRequest;
  LFailure: TQuicNetFailure;
begin
  LRequest := Client.Connect(ServerAddress, TSupportQuicNetConfigs.ServerName, AEarly);
  PumpUntilQuiet;
  if not Client.IsDone(LRequest) then
    raise Exception.Create('the connect does not complete');
  AClient := LRequest.Connection;
  LFailure := Client.Take(LRequest);
  LFailure.Check;
  AServer := Server.Accept;
  if AServer = nil then
    raise Exception.Create('the server offers no connection');
end;

procedure TSupportQuicNetEngineRig.EarnTicket;
var
  LClient, LServer: TQuicNetConnectionState;
begin
  Handshake(False, LClient, LServer);
  Client.CloseConnection(LClient, 0, nil);
  PumpUntilQuiet;
end;

end.
