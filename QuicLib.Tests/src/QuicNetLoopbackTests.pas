{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicNetLoopbackTests;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  Classes,
  SyncObjs,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicConnectionTypes,
  QlpQuicSystemTime,
  QlpIQuicMonotonicClock,
  QlpIQuicConfig,
  QlpQuicConfigTypes,
  QlpQuicConfigBuilders,
  QlpQuicNetExceptions,
  QlpIQuicNetSocket,
  QlpQuicSocketAddress,
  QlpQuicUdpSocket,
  QlpIQuicNet,
  QlpQuicClient,
  QlpQuicServer,
  QlpIQuicPeerVerdict,
  QlpIQuicTraceSink,
  QlpQuicNetTypes,
  SupportQuicTls,
  SupportQuicNet,
  QuicNetInMemoryTests;

type
  /// <summary>A client thread: one stream, its pattern sent and read back.</summary>
  TLoopbackClientThread = class(TThread)
  strict private
  var
    FConnection: IQuicNetConnection;
    FSeed: Byte;
  protected
    procedure Execute; override;
  public
  var
    Failure: string;
    constructor Create(const AConnection: IQuicNetConnection; ASeed: Byte);
  end;

  /// <summary>A server thread: one stream echoed to its end.</summary>
  TLoopbackEchoThread = class(TThread)
  strict private
  var
    FStream: IQuicNetStream;
  protected
    procedure Execute; override;
  public
  var
    Failure: string;
    constructor Create(const AStream: IQuicNetStream);
  end;

  /// <summary>Writes a pattern with short timeouts, resuming from what was accepted. After its
  /// first write it sets FirstWritten, then waits for AGate, when there is one.</summary>
  TLoopbackSlowWriter = class(TThread)
  strict private
  var
    FStream: IQuicNetStream;
    FData: TBytes;
    FGate: TEvent;
  protected
    procedure Execute; override;
  public
  var
    Failure: string;
    Timeouts: Int32;
    FirstWritten: TEvent;
    constructor Create(const AStream: IQuicNetStream; const AData: TBytes; AGate: TEvent);
    destructor Destroy; override;
  end;

  /// <summary>One client instance of a load case: it holds its connections, sends a pattern on
  /// a stream of each and reads the echo of each back.</summary>
  TLoopbackLoadClient = class(TThread)
  strict private
  var
    FClient: IQuicClient;
    FServer: TQuicAddress;
    FCount, FLength: Int32;
    FSeed: Byte;
  protected
    procedure Execute; override;
  public
  var
    Failure: string;
    constructor Create(const AClient: IQuicClient; const AServer: TQuicAddress;
      ACount, ALength: Int32; ASeed: Byte);
  end;

  /// <summary>Writes the chunks of the large transfer and keeps their checksum.</summary>
  TLoopbackBulkWriter = class(TThread)
  strict private
  var
    FStream: IQuicNetStream;
  protected
    procedure Execute; override;
  public
  var
    Failure: string;
    Sum: Int64;
    constructor Create(const AStream: IQuicNetStream);
    // a running checksum that cannot overflow
    class procedure AddToSum(var ASum: Int64; const AData: TBytes; ACount: Int32); static;
  end;

  /// <summary>A UDP socket that counts the segmented sends of more than one datagram, its
  /// batched reads and the runs of them that the system joined. The counts are read after
  /// what owns the socket has closed it.</summary>
  TLoopbackSegmentCounter = class(TInterfacedObject, IQuicDatagramSocket,
    IQuicSegmentedDatagramSocket, IQuicBatchReceiveDatagramSocket)
  strict private
  var
    FInner: IQuicSegmentedDatagramSocket;
    FBatched: IQuicBatchReceiveDatagramSocket;
  public
  var
    Runs, BatchReads, JoinedRuns: Int32;
    constructor Create(const AInner: IQuicSegmentedDatagramSocket);
    function LocalAddress: TQuicAddress;
    function TrySend(const AData: TBytes; AOffset, ALength: Int32; const ARemote: TQuicAddress;
      AEcn: TQuicEcn): TQuicDatagramSendStatus;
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
    function TryReceiveBatch(const ABuffer: TBytes; var ARuns: array of TQuicReceivedRun;
      out ACount: Int32): Boolean;
  end;

  /// <summary>A UDP socket that, once AllowedPort is set, drops what goes to any other port,
  /// as a path would that carries nothing back.</summary>
  TLoopbackOneWaySocket = class(TInterfacedObject, IQuicDatagramSocket)
  strict private
  var
    FInner: IQuicDatagramSocket;
  public
  var
    AllowedPort: UInt16;
    constructor Create(const AInner: IQuicDatagramSocket);
    function LocalAddress: TQuicAddress;
    function TrySend(const AData: TBytes; AOffset, ALength: Int32; const ARemote: TQuicAddress;
      AEcn: TQuicEcn): TQuicDatagramSendStatus;
    function TryReceive(const ABuffer: TBytes; out ALength: Int32; out ARemote: TQuicAddress;
      out AInfo: TQuicDatagramInfo): Boolean;
    function Wait(ATimeout: TQuicDuration; AWantWrite: Boolean): Boolean;
    function Capabilities: TQuicDatagramSocketCapabilities;
    procedure Wake;
    procedure Close;
  end;

  /// <summary>Rebind and OpenPath over UDP on the loopback interface.</summary>
  TTestQuicNetLoopbackMigration = class(TQuicNetLayerTestCaseBase)
  strict private
  var
    FClient: IQuicClient;
    FServer: IQuicServer;
    FConnection, FPeer: IQuicNetConnection;
    // the client on ALocal, the server on 127.0.0.1, one connection, confirmed
    procedure Open(const ALocal: TQuicAddress; const AServerSocket: IQuicDatagramSocket);
    function AnyIpv4: TQuicAddress;
    // a port of 127.0.0.1 that nothing is bound to now
    function FreePort: UInt16;
    // a server on AListen that offers 127.0.0.1:APreferred, and no client
    procedure OpenPreferringServer(const AListen: TQuicAddress; APreferred: UInt16);
    // a client of 127.0.0.1 ends on the preferred address of a server that listens on AListen
    procedure MoveToPreferred(const AListen: TQuicAddress);
    procedure Echo(ALength: Int32; ASeed: Byte);
    // a download during which the client rebinds
    procedure RebindMidDownload(AImmediate: Boolean);
    // whether a socket can be bound to APort within the time: the one that held it is closed
    function PortComesFree(APort: UInt16; ATimeoutMs: Int32): Boolean;
  protected
    procedure TearDown; override;
  published
    procedure TestRebindMovesTheConnection;
    procedure TestRebindImmediate;
    procedure TestAClientAndServerOpenedWithOptionsRebindAndEcho;
    procedure TestAnOpenedPathIsValidatedAndSwitchedTo;
    procedure TestAPathThatCarriesNothingBackFails;
    procedure TestRebindAcrossFamilies;
    procedure TestARebindToTheIPv6WildcardKeepsNamingIPv4PeersAsMapped;
    procedure TestAnIpv6AddressCannotReachAnIpv4Server;
    procedure TestAClientOnAHostSocketOpensNoPath;
    procedure TestServerPreferredAddress;
    procedure TestADualStackServerWithAnIPv4PreferredAddress;
    procedure TestAPreferredAddressThatCannotBeBound;
  end;

  /// <summary>The client and server over UDP sockets on the loopback interface.</summary>
  TTestQuicNetLoopback = class(TQuicNetLayerTestCaseBase)
  strict private
  var
    FClient: IQuicClient;
    FServer: IQuicServer;
    FConnection, FPeer: IQuicNetConnection;
    FClientTrace, FServerTrace: IQuicTraceSinkFactory;
    procedure Open(AEarlyData: Boolean); overload;
    procedure Open(AEarlyData: Boolean; const AClientTrace, AServerTrace: IQuicTraceSinkFactory);
      overload;
    // a server that takes little of a stream at a time, so that a write stops inside a chunk
    procedure OpenWithSmallWindow;
    procedure ConnectAndAccept;
    // a client on [::] and a server on 127.0.0.1; False, with the test not run, where the
    // system has no such sockets
    function OpenADualStackClientOfAnIPv4Server: Boolean;
    procedure Echo(const AConnection, APeer: IQuicNetConnection; ALength: Int32;
      ASeed: Byte);
    // clients of one configuration against one server, which echoes on one accept loop
    procedure RunLoad(AClients, APerClient, ALength: Int32);
    function ServerEcn: TSupportQuicEcnTrace;
    // the server sends a bulk transfer to the client, each over the socket given; both are
    // closed when it returns
    procedure TransferFromServer(const AServerSocket, AClientSocket: IQuicDatagramSocket);
  protected
    procedure TearDown; override;
  published
    procedure TestStreamsAndAGracefulClose;
    procedure TestConcurrentStreamsFromSeveralThreads;
    procedure TestOneThreadReadsAStreamWhileAnotherWritesIt;
    procedure TestRepeatedTimeoutsLoseAndDuplicateNothing;
    procedure TestConnectToLocalhostByName;
    procedure TestARaceReachesAnIPv4ServerFromADualStackClient;
    procedure TestConnectEarlyByNameGoesOnToTheNextAddress;
    procedure TestAServerOnTheIPv6WildcardTakesAnIPv4Client;
    procedure TestADualStackSocketGivenToAServerTakesAnIPv4Client;
    procedure TestAConnectToASilentPeerTimesOut;
    procedure TestZeroRttOverUdp;
    procedure TestAKeyUpdateOverUdp;
    procedure TestALargeTransferKeepsEveryByte;
    procedure TestAHundredConnectionsFromFourClients;
    procedure TestManyClientInstances;
    procedure TestEcnBecomesCapableOverLoopback;
    procedure TestATransferSegmentsItsSends;
    procedure TestATransferReadsWhatTheSystemJoined;
  end;

  /// <summary>A server thread: every datagram of one connection sent back, until it is
  /// stopped or the connection is lost.</summary>
  TLoopbackDatagramEcho = class(TThread)
  strict private
  var
    FConnection: IQuicNetConnection;
  protected
    procedure Execute; override;
  public
  var
    Failure: string;
    Echoed: Int32;
    constructor Create(const AConnection: IQuicNetConnection);
  end;

  /// <summary>The datagrams of a connection over UDP on the loopback interface.</summary>
  TTestQuicNetLoopbackDatagrams = class(TQuicNetLayerTestCaseBase)
  strict private
  const
    Count = 100;
    Batch = 10;
  var
    FClient: IQuicClient;
    FServer: IQuicServer;
    FConnection, FPeer: IQuicNetConnection;
    // a client and a server that advertise the given frame sizes
    procedure Open(AClientFrame, AServerFrame: UInt64);
    procedure ConnectAndAccept;
    // a datagram of ALength bytes whose first byte is AIndex
    function Numbered(ALength: Int32; AIndex: Byte): TBytes;
    // the length of datagram AIndex of the echo case: from 1 to the largest
    function LengthOf(AIndex: Int32): Int32;
  protected
    procedure TearDown; override;
  published
    procedure TestDatagramsEchoOverIPv4;
    procedure TestAPeerWithoutDatagramsIsReportedAsSuch;
  end;

  /// <summary>A live revocation check as the resolver, through the facade, over UDP on the
  /// loopback interface.</summary>
  TTestQuicNetLoopbackVerdicts = class(TQuicNetLayerTestCaseBase)
  strict private
  var
    FClient: IQuicClient;
    FServer: IQuicServer;
    FConnection: IQuicNetConnection;
    FCheck: TSupportQuicRevocationCheck;
    // whether the resolver frees FCheck
    FCheckOwned: Boolean;
    FFetcher: ISupportQuicFetcher;
    // a client that parks on the server certificate, checked by a new FCheck over FFetcher.
    // The resolver is made here, so that no reference of the test outlives this call
    procedure OpenCheckingClient(AHard: Boolean; const ABody: TBytes; AOwning: Boolean;
      const ADestroyed: ISupportQuicCounter);
    procedure OpenCheckingServer;
    procedure NewCheck(AHard: Boolean; const ABody: TBytes;
      const ADestroyed: ISupportQuicCounter);
    procedure DoConnect;
    // the verdict was the check's, not the connection's own at its deadline
    procedure CheckAnswered(AOfAServer: Boolean; AStart: Int64);
  protected
    procedure TearDown; override;
  published
    procedure TestAnUndecidedHardCheckOfAServerCertificateSends113;
    procedure TestAnUndecidedHardCheckOfAClientCertificateSends46;
    procedure TestARevokedCertificateIsRejectedUnderASoftCheck;
    procedure TestAnOwnedResolverOutlivesItsDetachedThread;
  end;

implementation

const
  ShortMs = 100;
  MicrosPerMilli = 1000;
  EchoThreads = 8;
  EchoLength = 100000;
  LoadLength = 2000000;
  // no multiple of the limit on the unsent bytes of a stream
  SmallWindow = 40000;
  BulkChunk = 65536;

{ TLoopbackClientThread }

constructor TLoopbackClientThread.Create(const AConnection: IQuicNetConnection;
  ASeed: Byte);
begin
  FConnection := AConnection;
  FSeed := ASeed;
  inherited Create(False);
end;

procedure TLoopbackClientThread.Execute;
var
  LStream: IQuicNetStream;
  LData, LBack: TBytes;
begin
  try
    LStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
    LData := TSupportQuicNetStreams.Pattern(EchoLength, FSeed);
    TSupportQuicNetStreams.Send(LStream, LData, True);
    LBack := TSupportQuicNetStreams.ReceiveAll(LStream);
    if (System.Length(LBack) <> System.Length(LData)) or
      not CompareMem(@LBack[0], @LData[0], System.Length(LData)) then
      Failure := 'the echo differs';
  except
    on E: Exception do
      Failure := E.ClassName + ': ' + E.Message;
  end;
end;

{ TLoopbackEchoThread }

constructor TLoopbackEchoThread.Create(const AStream: IQuicNetStream);
begin
  FStream := AStream;
  inherited Create(False);
end;

procedure TLoopbackEchoThread.Execute;
var
  LBuffer: TBytes;
  LCount: Int32;
begin
  try
    LBuffer := nil;
    SetLength(LBuffer, 4096);
    repeat
      LCount := FStream.Read(LBuffer, 0, System.Length(LBuffer),
        TSupportQuicNetPair.TimeoutMs);
      if LCount = 0 then
        Break;
      FStream.Write(LBuffer, 0, LCount, TSupportQuicNetPair.TimeoutMs);
    until False;
    FStream.Finish;
  except
    on E: Exception do
      Failure := E.ClassName + ': ' + E.Message;
  end;
end;

{ TLoopbackSlowWriter }

constructor TLoopbackSlowWriter.Create(const AStream: IQuicNetStream; const AData: TBytes;
  AGate: TEvent);
begin
  FStream := AStream;
  FData := AData;
  FGate := AGate;
  FirstWritten := TEvent.Create(nil, True, False, '');
  inherited Create(False);
end;

destructor TLoopbackSlowWriter.Destroy;
begin
  FirstWritten.Free;
  inherited Destroy;
end;

procedure TLoopbackSlowWriter.Execute;
var
  LOffset, LCount, LWritten, LRounds: Int32;
  LEndsAt: Int64;
begin
  try
    LOffset := 0;
    LRounds := 0;
    LEndsAt := TQuicSystemTime.MonotonicMicros + 60000000 * TSupportQuicNetScale.Time;
    while (LOffset < System.Length(FData)) and
      (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    begin
      LCount := System.Length(FData) - LOffset;
      if LCount > 200000 then
        LCount := 200000;
      // what a write that times out reports is what the stream took, no more and no less
      LWritten := LCount;
      try
        FStream.Write(FData, LOffset, LCount, 1);
      except
        on E: EQuicNetWriteTimeout do
        begin
          LWritten := E.BytesWritten;
          Inc(Timeouts);
        end;
      end;
      Inc(LOffset, LWritten);
      Inc(LRounds);
      if LRounds = 1 then
        FirstWritten.SetEvent;
      // with the writer held here and the data it wrote read, the reader's next read times out
      if (LRounds = 1) and (FGate <> nil) then
        FGate.WaitFor(Cardinal(60000 * TSupportQuicNetScale.Time));
    end;
    if LOffset < System.Length(FData) then
      Failure := 'not all written in time';
    FStream.Finish;
  except
    on E: Exception do
      Failure := E.ClassName + ': ' + E.Message;
  end;
end;

{ TLoopbackLoadClient }

constructor TLoopbackLoadClient.Create(const AClient: IQuicClient;
  const AServer: TQuicAddress; ACount, ALength: Int32; ASeed: Byte);
begin
  FClient := AClient;
  FServer := AServer;
  FCount := ACount;
  FLength := ALength;
  FSeed := ASeed;
  inherited Create(False);
end;

procedure TLoopbackLoadClient.Execute;
var
  LConnections: array of IQuicNetConnection;
  LStreams: array of IQuicNetStream;
  LData, LBack: TBytes;
  LI: Int32;
begin
  try
    SetLength(LConnections, FCount);
    SetLength(LStreams, FCount);
    // all of them open at once
    for LI := 0 to FCount - 1 do
    begin
      LConnections[LI] := FClient.Connect(FServer, TSupportQuicNetConfigs.ServerName,
        TSupportQuicNetPair.TimeoutMs);
      LStreams[LI] := TSupportQuicNetStreams.Open(LConnections[LI],
        TQuicStreamDirection.Bidirectional);
      TSupportQuicNetStreams.Send(LStreams[LI],
        TSupportQuicNetStreams.Pattern(FLength, Byte(FSeed + LI)), True);
    end;
    for LI := 0 to FCount - 1 do
    begin
      LData := TSupportQuicNetStreams.Pattern(FLength, Byte(FSeed + LI));
      LBack := TSupportQuicNetStreams.ReceiveAll(LStreams[LI]);
      if (System.Length(LBack) <> FLength) or not CompareMem(@LBack[0], @LData[0], FLength) then
        raise Exception.Create('the echo differs');
    end;
    for LI := 0 to FCount - 1 do
      LConnections[LI].Close(0, nil);
  except
    on E: Exception do
      Failure := E.ClassName + ': ' + E.Message + '; ';
  end;
end;

{ TLoopbackBulkWriter }

constructor TLoopbackBulkWriter.Create(const AStream: IQuicNetStream);
begin
  FStream := AStream;
  inherited Create(False);
end;

class procedure TLoopbackBulkWriter.AddToSum(var ASum: Int64; const AData: TBytes;
  ACount: Int32);
var
  LI: Int32;
begin
  for LI := 0 to ACount - 1 do
    ASum := (ASum * 131 + AData[LI]) mod 1000000007;
end;

procedure TLoopbackBulkWriter.Execute;
var
  LI: Int32;
  LChunk: TBytes;
begin
  try
    for LI := 0 to TSupportQuicNetScale.LoadBytes div BulkChunk - 1 do
    begin
      LChunk := TSupportQuicNetStreams.Pattern(BulkChunk, Byte(LI));
      AddToSum(Sum, LChunk, BulkChunk);
      TSupportQuicNetStreams.Send(FStream, LChunk, False);
    end;
    FStream.Finish;
  except
    on E: Exception do
      Failure := E.ClassName + ': ' + E.Message;
  end;
end;

{ TLoopbackOneWaySocket }

constructor TLoopbackOneWaySocket.Create(const AInner: IQuicDatagramSocket);
begin
  inherited Create;
  FInner := AInner;
end;

function TLoopbackOneWaySocket.LocalAddress: TQuicAddress;
begin
  Result := FInner.LocalAddress;
end;

function TLoopbackOneWaySocket.TrySend(const AData: TBytes; AOffset, ALength: Int32;
  const ARemote: TQuicAddress; AEcn: TQuicEcn): TQuicDatagramSendStatus;
begin
  if (AllowedPort <> 0) and (ARemote.Port <> AllowedPort) then
    Exit(TQuicDatagramSendStatus.Sent);
  Result := FInner.TrySend(AData, AOffset, ALength, ARemote, AEcn);
end;

function TLoopbackOneWaySocket.TryReceive(const ABuffer: TBytes; out ALength: Int32;
  out ARemote: TQuicAddress; out AInfo: TQuicDatagramInfo): Boolean;
begin
  Result := FInner.TryReceive(ABuffer, ALength, ARemote, AInfo);
end;

function TLoopbackOneWaySocket.Wait(ATimeout: TQuicDuration; AWantWrite: Boolean): Boolean;
begin
  Result := FInner.Wait(ATimeout, AWantWrite);
end;

function TLoopbackOneWaySocket.Capabilities: TQuicDatagramSocketCapabilities;
begin
  Result := FInner.Capabilities;
end;

procedure TLoopbackOneWaySocket.Wake;
begin
  FInner.Wake;
end;

procedure TLoopbackOneWaySocket.Close;
begin
  FInner.Close;
end;

{ TTestQuicNetLoopbackMigration }

procedure TTestQuicNetLoopbackMigration.TearDown;
begin
  FConnection := nil;
  FPeer := nil;
  if FClient <> nil then
    FClient.Abort;
  if FServer <> nil then
    FServer.Abort;
  FClient := nil;
  FServer := nil;
  inherited TearDown;
end;

function TTestQuicNetLoopbackMigration.AnyIpv4: TQuicAddress;
begin
  Result := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, 0);
end;

function TTestQuicNetLoopbackMigration.FreePort: UInt16;
begin
  Result := TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0).LocalAddress.Port;
end;

procedure TTestQuicNetLoopbackMigration.OpenPreferringServer(const AListen: TQuicAddress;
  APreferred: UInt16);
var
  LEndpoint: IQuicEndpointConfig;
  LConfig: IQuicServerConfig;
  LNone: TQuicAddress;
begin
  LNone := Default(TQuicAddress);
  TSupportQuicNetConfigs.ServerWithPreferred(TSupportQuicLoopback.Address(
    TQuicAddressFamily.IPv4, APreferred), LNone, LEndpoint, LConfig);
  FServer := TQuicServer.Open(TQuicServerSetup.Create(LEndpoint, LConfig), AListen,
    TQuicUdpSocketOptions.Default);
end;

procedure TTestQuicNetLoopbackMigration.MoveToPreferred(const AListen: TQuicAddress);
var
  LClientEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServer: TQuicAddress;
  LPreferred: UInt16;
begin
  LPreferred := FreePort;
  OpenPreferringServer(AListen, LPreferred);
  TSupportQuicNetConfigs.Client(False, nil, LClientEndpoint, LClientConfig);
  FClient := TQuicClient.Open(TQuicClientSetup.Create(LClientEndpoint, LClientConfig),
    AnyIpv4, TQuicUdpSocketOptions.Default);
  LServer := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, FServer.LocalAddress.Port);
  FConnection := FClient.Connect([LServer], TSupportQuicNetConfigs.ServerName,
    TSupportQuicNetPair.TimeoutMs);
  CheckTrue(FServer.TryAccept(TSupportQuicNetPair.TimeoutMs, FPeer), 'accepted');
  CheckTrue(TSupportQuicNetStreams.WaitEvent(FConnection,
    TQuicConnectionEventKind.PathSwitched), 'the client moved');
  CheckEquals(LPreferred, FConnection.Info.Connection.Remote.Port, 'to the preferred');
  Echo(200000, 10);
  CheckTrue(TSupportQuicNetStreams.WaitEvent(FPeer,
    TQuicConnectionEventKind.PeerMigrated), 'the server moved');
  CheckEquals(LPreferred, FPeer.Info.Connection.Local.Port, 'it sends from the preferred');
  Echo(1000, 11);
end;

procedure TTestQuicNetLoopbackMigration.TestServerPreferredAddress;
begin
  MoveToPreferred(AnyIpv4);
end;

procedure TTestQuicNetLoopbackMigration.TestADualStackServerWithAnIPv4PreferredAddress;
var
  LWhy: string;
  LAny: TQuicAddress;
begin
  LWhy := TSupportQuicLoopback.WhyNoIPv6;
  if LWhy <> '' then
  begin
    NotRun('no IPv6 loopback address: ' + LWhy);
    Exit;
  end;
  if not TQuicUdpOs.CarriesIpv4OnIpv6 then
  begin
    NotRun('the system keeps an IPv6 socket IPv6-only');
    Exit;
  end;
  LAny := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv6, 0);
  // :: in place of ::1
  LAny.Octets[15] := 0;
  MoveToPreferred(LAny);
  // the preferred socket names the client as the listening one does
  CheckTrue(FPeer.Info.Connection.Remote.IsIpv4Mapped,
    'still ::ffff:127.0.0.1');
end;

procedure TTestQuicNetLoopbackMigration.TestAPreferredAddressThatCannotBeBound;
var
  LTaken: IQuicDatagramSocket;
  LListen: TQuicAddress;
  LRaised: Boolean;
begin
  LTaken := TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0);
  LRaised := False;
  try
    OpenPreferringServer(AnyIpv4, LTaken.LocalAddress.Port);
  except
    on E: EQuicNetException do
      LRaised := Pos(LTaken.LocalAddress.ToEndpointString, E.Message) > 0;
  end;
  CheckTrue(LRaised, 'the address in use is named');
  // a wildcard socket cannot tell the datagrams of another address of its port apart
  LListen := AnyIpv4;
  LListen.Octets[0] := 0;
  LListen.Octets[3] := 0;
  LListen.Port := FreePort;
  LRaised := False;
  try
    OpenPreferringServer(LListen, LListen.Port);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'a wildcard of the same port');
end;

procedure TTestQuicNetLoopbackMigration.Open(const ALocal: TQuicAddress;
  const AServerSocket: IQuicDatagramSocket);
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LServer: TQuicAddress;
begin
  TSupportQuicNetConfigs.Client(False, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  FServer := TQuicServer.Open(TQuicServerSetup.Create(LServerEndpoint, LServerConfig),
    AServerSocket);
  // a client that opens its socket itself, so that it can open others
  FClient := TQuicClient.Open(TQuicClientSetup.Create(LClientEndpoint, LClientConfig), ALocal,
    TQuicUdpSocketOptions.Default);
  LServer := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, FServer.LocalAddress.Port);
  FConnection := FClient.Connect([LServer], TSupportQuicNetConfigs.ServerName,
    TSupportQuicNetPair.TimeoutMs);
  CheckTrue(FServer.TryAccept(TSupportQuicNetPair.TimeoutMs, FPeer), 'accepted');
  CheckTrue(TSupportQuicNetStreams.WaitEvent(FConnection,
    TQuicConnectionEventKind.HandshakeConfirmed), 'confirmed');
end;

procedure TTestQuicNetLoopbackMigration.Echo(ALength: Int32; ASeed: Byte);
var
  LStream, LPeerStream: IQuicNetStream;
  LData: TBytes;
begin
  LStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  LData := TSupportQuicNetStreams.Pattern(ALength, ASeed);
  TSupportQuicNetStreams.Send(LStream, LData, True);
  LPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  CheckEqualBytes('to the server', LData, TSupportQuicNetStreams.ReceiveAll(LPeerStream));
  TSupportQuicNetStreams.Send(LPeerStream, LData, True);
  CheckEqualBytes('and back', LData, TSupportQuicNetStreams.ReceiveAll(LStream));
end;

function TTestQuicNetLoopbackMigration.PortComesFree(APort: UInt16;
  ATimeoutMs: Int32): Boolean;
var
  LEndsAt: Int64;
begin
  LEndsAt := TQuicSystemTime.MonotonicMicros + Int64(ATimeoutMs) * MicrosPerMilli;
  repeat
    try
      TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, APort);
      Exit(True);
    except
      on E: EQuicNetException do
        Sleep(10);
    end;
  until TQuicSystemTime.MonotonicMicros >= LEndsAt;
  Result := False;
end;

procedure TTestQuicNetLoopbackMigration.RebindMidDownload(AImmediate: Boolean);
var
  LStream, LPeerStream: IQuicNetStream;
  LWriter: TLoopbackBulkWriter;
  LChunk: TBytes;
  LCount, LTotal: Int32;
  LSum: Int64;
  LOldPort: UInt16;
  LBound: TQuicAddress;
  LRebound, LGone: Boolean;
begin
  Open(AnyIpv4, TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0));
  LOldPort := FClient.LocalAddress.Port;
  CheckEquals(LOldPort, FConnection.Info.Connection.Local.Port, 'the current path');
  LStream := TSupportQuicNetStreams.Open(FPeer, TQuicStreamDirection.Unidirectional);
  LChunk := nil;
  SetLength(LChunk, BulkChunk);
  LTotal := 0;
  LSum := 0;
  LRebound := False;
  LGone := True;
  LWriter := TLoopbackBulkWriter.Create(LStream);
  try
    LPeerStream := TSupportQuicNetStreams.Accept(FConnection);
    repeat
      LCount := LPeerStream.Read(LChunk, 0, System.Length(LChunk),
        TSupportQuicNetPair.TimeoutMs);
      TLoopbackBulkWriter.AddToSum(LSum, LChunk, LCount);
      Inc(LTotal, LCount);
      if not LRebound then
      begin
        LRebound := True;
        LBound := FClient.Rebind(AnyIpv4, AImmediate);
        // the old socket is closed before any connection moves
        if AImmediate then
          LGone := PortComesFree(LOldPort, 0);
      end;
    until LCount = 0;
    LWriter.WaitFor;
    CheckEquals('', LWriter.Failure, 'the writer');
    CheckEquals(TSupportQuicNetScale.LoadBytes div BulkChunk * BulkChunk, LTotal,
      'the size of the transfer');
    CheckEquals(LWriter.Sum, LSum, 'every byte');
  finally
    LWriter.Free;
  end;
  CheckTrue(LGone, 'the old socket is gone at once');
  CheckTrue(LBound.Port <> LOldPort, 'another port');
  CheckEquals(LBound.Port, FClient.LocalAddress.Port, 'the address of the client');
  CheckTrue(TSupportQuicNetStreams.WaitEvent(FConnection,
    TQuicConnectionEventKind.PathSwitched), 'switched');
  CheckEquals(LBound.Port, FConnection.Info.Connection.Local.Port, 'the current path');
  Echo(1000, 7);
  CheckEquals(LBound.Port, FPeer.Info.Connection.Remote.Port, 'the server followed');
  CheckTrue(PortComesFree(LOldPort, TSupportQuicNetPair.TimeoutMs), 'the old socket closes');
end;

procedure TTestQuicNetLoopbackMigration.TestRebindMovesTheConnection;
begin
  RebindMidDownload(False);
end;

procedure TTestQuicNetLoopbackMigration.TestAClientAndServerOpenedWithOptionsRebindAndEcho;
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LOptions: TQuicUdpSocketOptions;
  LServer, LBound: TQuicAddress;
begin
  LOptions := TQuicUdpSocketOptions.Default;
  LOptions.Segmentation := False;
  LOptions.ReceiveCoalescing := False;
  LOptions.ReceiveBufferSize := 256 * 1024;
  LOptions.SendBufferSize := 256 * 1024;
  TSupportQuicNetConfigs.Client(False, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  FServer := TQuicServer.Open(TQuicServerSetup.Create(LServerEndpoint, LServerConfig),
    AnyIpv4, LOptions);
  FClient := TQuicClient.Open(TQuicClientSetup.Create(LClientEndpoint, LClientConfig),
    AnyIpv4, LOptions);
  LServer := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, FServer.LocalAddress.Port);
  FConnection := FClient.Connect([LServer], TSupportQuicNetConfigs.ServerName,
    TSupportQuicNetPair.TimeoutMs);
  CheckTrue(FServer.TryAccept(TSupportQuicNetPair.TimeoutMs, FPeer), 'accepted');
  CheckTrue(TSupportQuicNetStreams.WaitEvent(FConnection,
    TQuicConnectionEventKind.HandshakeConfirmed), 'confirmed');
  Echo(100000, 5);
  LBound := FClient.Rebind(AnyIpv4, False);
  CheckTrue(TSupportQuicNetStreams.WaitEvent(FConnection,
    TQuicConnectionEventKind.PathSwitched), 'switched');
  CheckEquals(LBound.Port, FConnection.Info.Connection.Local.Port, 'the new socket');
  Echo(100000, 6);
end;

procedure TTestQuicNetLoopbackMigration.TestRebindImmediate;
begin
  RebindMidDownload(True);
end;

procedure TTestQuicNetLoopbackMigration.TestAnOpenedPathIsValidatedAndSwitchedTo;
var
  LPath: IQuicNetPath;
  LInfo: TQuicNetPathInfo;
  LFirst: UInt16;
begin
  Open(AnyIpv4, TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0));
  LFirst := FClient.LocalAddress.Port;
  LPath := FConnection.OpenPath(AnyIpv4);
  CheckTrue(LPath.WaitValidated(TSupportQuicNetPair.TimeoutMs), 'validated');
  LInfo := LPath.Info;
  CheckTrue(LInfo.Held and LInfo.Path.Validated, 'held');
  CheckEquals(Ord(TQuicPathPhase.Validated), Ord(LInfo.Path.Phase), 'not moved to');
  CheckEquals(LFirst, FConnection.Info.Connection.Local.Port, 'the connection stayed');
  LPath.Switch;
  CheckEquals(Ord(TQuicPathPhase.Current), Ord(LPath.Info.Path.Phase), 'current');
  CheckEquals(LInfo.Path.Local.Port, FConnection.Info.Connection.Local.Port, 'moved');
  CheckEquals(LFirst, FClient.LocalAddress.Port, 'new connections start where they did');
  Echo(20000, 3);
  CheckEquals(LInfo.Path.Local.Port, FPeer.Info.Connection.Remote.Port, 'the server followed');
  // the current path stays
  LPath.Abandon;
  Echo(1000, 4);
  // nothing is left to give up on a connection that is closed
  FConnection.Close;
  LPath.Abandon;
  LPath := nil;
end;

procedure TTestQuicNetLoopbackMigration.TestAPathThatCarriesNothingBackFails;
var
  LSocket: IQuicDatagramSocket;
  LPath: IQuicNetPath;
  LRaised: Boolean;
begin
  LSocket := TLoopbackOneWaySocket.Create(
    TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0)) as IQuicDatagramSocket;
  Open(AnyIpv4, LSocket);
  (LSocket as TLoopbackOneWaySocket).AllowedPort := FClient.LocalAddress.Port;
  LPath := FConnection.OpenPath(AnyIpv4);
  CheckFalse(LPath.WaitValidated(1), 'not in that time');
  CheckFalse(LPath.WaitValidated(TSupportQuicNetPair.TimeoutMs), 'failed');
  CheckFalse(LPath.Info.Held, 'given up');
  LRaised := False;
  try
    LPath.Switch;
  except
    on E: EQuicNetMigrationRefused do
      LRaised := E.Reason = TQuicPathRequestResult.UnknownPath;
  end;
  CheckTrue(LRaised, 'no move to it');
  Echo(1000, 5);
end;

procedure TTestQuicNetLoopbackMigration.TestAnIpv6AddressCannotReachAnIpv4Server;
var
  LWhy: string;
  LAny, LSpecific: TQuicAddress;
  LFirst: UInt16;
  LRaised: Boolean;
begin
  LWhy := TSupportQuicLoopback.WhyNoIPv6;
  if LWhy <> '' then
  begin
    NotRun('no IPv6 loopback address: ' + LWhy);
    Exit;
  end;
  if not TQuicUdpOs.CarriesIpv4OnIpv6 then
  begin
    NotRun('the system keeps an IPv6 socket IPv6-only');
    Exit;
  end;
  LSpecific := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv6, 0);
  LAny := LSpecific;
  // :: in place of ::1
  LAny.Octets[15] := 0;
  Open(LAny, TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0));
  LRaised := False;
  try
    FConnection.OpenPath(LSpecific);
  except
    on E: EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'no path from an IPv6-only socket');
  LFirst := FClient.LocalAddress.Port;
  FClient.Rebind(LSpecific, False);
  Echo(1000, 10);
  CheckEquals(LFirst, FPeer.Info.Connection.Remote.Port, 'stayed');
  LRaised := False;
  try
    FClient.Connect([FServer.LocalAddress], TSupportQuicNetConfigs.ServerName,
      TSupportQuicNetPair.TimeoutMs);
  except
    on E: EQuicNetResolveFailed do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'no IPv4 candidate is left for it');
  LRaised := False;
  try
    FClient.Connect(FServer.LocalAddress, TSupportQuicNetConfigs.ServerName,
      TSupportQuicNetPair.TimeoutMs);
  except
    on E: EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'no connect to an IPv4 host from it');
end;

procedure TTestQuicNetLoopbackMigration.TestARebindToTheIPv6WildcardKeepsNamingIPv4PeersAsMapped;
var
  LWhy: string;
  LAny, LBound: TQuicAddress;
begin
  LWhy := TSupportQuicLoopback.WhyNoIPv6;
  if LWhy <> '' then
  begin
    NotRun('no IPv6 loopback address: ' + LWhy);
    Exit;
  end;
  if not TQuicUdpOs.CarriesIpv4OnIpv6 then
  begin
    NotRun('the system keeps an IPv6 socket IPv6-only');
    Exit;
  end;
  LAny := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv6, 0);
  // :: in place of ::1
  LAny.Octets[15] := 0;
  Open(LAny, TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0));
  LBound := FClient.Rebind(LAny, False);
  CheckEquals(Ord(TQuicAddressFamily.IPv6), Ord(LBound.Family), 'an IPv6 socket');
  CheckTrue(TSupportQuicNetStreams.WaitEvent(FConnection,
    TQuicConnectionEventKind.PathSwitched), 'switched');
  Echo(200000, 6);
  CheckEquals(LBound.Port, FPeer.Info.Connection.Remote.Port, 'the server followed');
end;

procedure TTestQuicNetLoopbackMigration.TestRebindAcrossFamilies;
var
  LWhy: string;
  LAny, LBound: TQuicAddress;
begin
  LWhy := TSupportQuicLoopback.WhyNoIPv6;
  if LWhy <> '' then
  begin
    NotRun('no IPv6 loopback address: ' + LWhy);
    Exit;
  end;
  if not TQuicUdpOs.CarriesIpv4OnIpv6 then
  begin
    NotRun('the system keeps an IPv6 socket IPv6-only');
    Exit;
  end;
  LAny := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv6, 0);
  // :: in place of ::1
  LAny.Octets[15] := 0;
  Open(LAny, TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0));
  CheckTrue(FConnection.Info.Connection.Remote.IsIpv4Mapped,
    'reached as ::ffff:127.0.0.1');
  LBound := FClient.Rebind(AnyIpv4, False);
  CheckEquals(Ord(TQuicAddressFamily.IPv4), Ord(LBound.Family), 'an IPv4 socket');
  CheckTrue(TSupportQuicNetStreams.WaitEvent(FConnection,
    TQuicConnectionEventKind.PathSwitched), 'switched');
  Echo(200000, 6);
  CheckEquals(LBound.Port, FPeer.Info.Connection.Remote.Port, 'the server followed');
  // a connect by the client, rebound, reaches the IPv4 server
  Echo(1000, 8);
  FConnection := nil;
  FPeer := nil;
  FConnection := FClient.Connect([FServer.LocalAddress], TSupportQuicNetConfigs.ServerName,
    TSupportQuicNetPair.TimeoutMs);
  CheckTrue(FServer.TryAccept(TSupportQuicNetPair.TimeoutMs, FPeer), 'accepted');
  Echo(1000, 9);
end;

procedure TTestQuicNetLoopbackMigration.TestAClientOnAHostSocketOpensNoPath;
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LRaised: Boolean;
begin
  TSupportQuicNetConfigs.Client(False, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  FServer := TQuicServer.Open(TQuicServerSetup.Create(LServerEndpoint, LServerConfig),
    TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0));
  FClient := TQuicClient.Open(TQuicClientSetup.Create(LClientEndpoint, LClientConfig),
    TSupportQuicPlainSocket.Create(
    TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0)) as IQuicDatagramSocket);
  FConnection := FClient.Connect(TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4,
    FServer.LocalAddress.Port), TSupportQuicNetConfigs.ServerName,
    TSupportQuicNetPair.TimeoutMs);
  CheckTrue(FServer.TryAccept(TSupportQuicNetPair.TimeoutMs, FPeer), 'accepted');
  CheckTrue(TSupportQuicNetStreams.WaitEvent(FConnection,
    TQuicConnectionEventKind.HandshakeConfirmed), 'confirmed');
  LRaised := False;
  try
    FConnection.OpenPath(AnyIpv4);
  except
    on E: EQuicNotSupportedException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'the one socket is all it has');
  LRaised := False;
  try
    FPeer.OpenPath(AnyIpv4);
  except
    on E: EQuicNetMigrationRefused do
      LRaised := E.Reason = TQuicPathRequestResult.NotClient;
  end;
  CheckTrue(LRaised, 'a server does not move');
  Echo(FConnection.Info.Connection.MaxUdpPayloadSize, 2);
end;

{ TTestQuicNetLoopback }

procedure TTestQuicNetLoopback.Open(AEarlyData: Boolean);
begin
  Open(AEarlyData, nil, nil);
end;

procedure TTestQuicNetLoopback.Open(AEarlyData: Boolean; const AClientTrace,
  AServerTrace: IQuicTraceSinkFactory);
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
begin
  TSupportQuicNetConfigs.Client(AEarlyData, AClientTrace, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(AEarlyData, AServerTrace, LServerEndpoint, LServerConfig);
  FServer := TQuicServer.Open(
    TQuicServerSetup.Create(LServerEndpoint, LServerConfig),
    TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0));
  FClient := TQuicClient.Open(
    TQuicClientSetup.Create(LClientEndpoint, LClientConfig),
    TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0));
end;

procedure TTestQuicNetLoopback.OpenWithSmallWindow;
var
  LTransport: IQuicTransportConfigBuilder;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LLimits: TQuicNetLimits;
begin
  LTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LTransport.WithStreamWindow(SmallWindow);
  TSupportQuicNetConfigs.Client(False, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.ServerWithTransport(LTransport.Build, LServerEndpoint,
    LServerConfig);
  FServer := TQuicServer.Open(
    TQuicServerSetup.Create(LServerEndpoint, LServerConfig),
    TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0));
  FClient := TQuicClient.Open(
    TQuicClientSetup.Create(LClientEndpoint, LClientConfig),
    TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0));
  // a writer that runs ahead of the window holds about as much again
  LLimits := TQuicNetLimits.Default;
  LLimits.MaxUnsentPerStream := SmallWindow;
  FClient.SetLimits(LLimits);
end;

function TTestQuicNetLoopback.ServerEcn: TSupportQuicEcnTrace;
begin
  Result := FServerTrace as TSupportQuicEcnTrace;
end;

procedure TTestQuicNetLoopback.TearDown;
begin
  FConnection := nil;
  FPeer := nil;
  if FClient <> nil then
    FClient.Abort;
  if FServer <> nil then
    FServer.Abort;
  FClient := nil;
  FServer := nil;
  FClientTrace := nil;
  FServerTrace := nil;
  inherited TearDown;
end;

procedure TTestQuicNetLoopback.ConnectAndAccept;
begin
  FConnection := FClient.Connect(FServer.LocalAddress, TSupportQuicNetConfigs.ServerName,
    TSupportQuicNetPair.TimeoutMs);
  CheckTrue(FServer.TryAccept(TSupportQuicNetPair.TimeoutMs, FPeer), 'accepted');
end;

procedure TTestQuicNetLoopback.Echo(const AConnection, APeer: IQuicNetConnection;
  ALength: Int32; ASeed: Byte);
var
  LStream, LPeerStream: IQuicNetStream;
  LData: TBytes;
begin
  LStream := TSupportQuicNetStreams.Open(AConnection, TQuicStreamDirection.Bidirectional);
  LData := TSupportQuicNetStreams.Pattern(ALength, ASeed);
  TSupportQuicNetStreams.Send(LStream, LData, True);
  LPeerStream := TSupportQuicNetStreams.Accept(APeer);
  CheckEqualBytes('to the server', LData, TSupportQuicNetStreams.ReceiveAll(LPeerStream));
  TSupportQuicNetStreams.Send(LPeerStream, LData, True);
  CheckEqualBytes('and back', LData, TSupportQuicNetStreams.ReceiveAll(LStream));
end;

procedure TTestQuicNetLoopback.TestStreamsAndAGracefulClose;
begin
  Open(False);
  ConnectAndAccept;
  Echo(FConnection, FPeer, 200000, 1);
  Echo(FConnection, FPeer, 1, 2);
  FConnection.Close(9, nil);
  CheckTrue(TSupportQuicNetStreams.WaitEvent(FPeer,
    TQuicConnectionEventKind.ConnectionLost), 'the peer is told');
  CheckEqualsUInt64(9, FPeer.Info.Error.Code, 'with the code');
  CheckTrue(FConnection.WaitClosed(TSupportQuicNetPair.TimeoutMs), 'closed');
  CheckTrue(FPeer.WaitClosed(TSupportQuicNetPair.TimeoutMs), 'the peer too');
  FClient.Close;
  FServer.Close;
end;

procedure TTestQuicNetLoopback.TestConcurrentStreamsFromSeveralThreads;
var
  LClients: array[0..EchoThreads - 1] of TLoopbackClientThread;
  LEchoes: array[0..EchoThreads - 1] of TLoopbackEchoThread;
  LI: Int32;
  LFailures: string;
begin
  Open(False);
  ConnectAndAccept;
  for LI := 0 to EchoThreads - 1 do
  begin
    LClients[LI] := nil;
    LEchoes[LI] := nil;
  end;
  LFailures := '';
  try
    for LI := 0 to EchoThreads - 1 do
      LClients[LI] := TLoopbackClientThread.Create(FConnection, Byte(LI));
    for LI := 0 to EchoThreads - 1 do
      LEchoes[LI] := TLoopbackEchoThread.Create(TSupportQuicNetStreams.Accept(FPeer));
    for LI := 0 to EchoThreads - 1 do
    begin
      LClients[LI].WaitFor;
      LEchoes[LI].WaitFor;
      LFailures := LFailures + LClients[LI].Failure + LEchoes[LI].Failure;
    end;
  finally
    for LI := 0 to EchoThreads - 1 do
    begin
      LClients[LI].Free;
      LEchoes[LI].Free;
    end;
  end;
  CheckEquals('', LFailures, 'every stream echoed');
end;

procedure TTestQuicNetLoopback.TestOneThreadReadsAStreamWhileAnotherWritesIt;
var
  LStream: IQuicNetStream;
  LWriter: TLoopbackBulkWriter;
  LEcho: TLoopbackEchoThread;
  LChunk: TBytes;
  LCount, LTotal: Int32;
  LSum: Int64;
begin
  Open(False);
  ConnectAndAccept;
  LStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  LWriter := nil;
  LEcho := nil;
  try
    // the writer sends the stream's data on one thread while this one reads what the server
    // sends back on the same stream
    LWriter := TLoopbackBulkWriter.Create(LStream);
    LEcho := TLoopbackEchoThread.Create(TSupportQuicNetStreams.Accept(FPeer));
    LChunk := nil;
    SetLength(LChunk, BulkChunk);
    LTotal := 0;
    LSum := 0;
    repeat
      LCount := LStream.Read(LChunk, 0, System.Length(LChunk), TSupportQuicNetPair.TimeoutMs);
      TLoopbackBulkWriter.AddToSum(LSum, LChunk, LCount);
      Inc(LTotal, LCount);
    until LCount = 0;
    LWriter.WaitFor;
    LEcho.WaitFor;
    CheckEquals('', LWriter.Failure, 'the writer');
    CheckEquals('', LEcho.Failure, 'the echo');
    CheckEquals(TSupportQuicNetScale.LoadBytes div BulkChunk * BulkChunk, LTotal,
      'the size of the transfer');
    CheckEquals(LWriter.Sum, LSum, 'every byte came back in order');
  finally
    LEcho.Free;
    LWriter.Free;
  end;
end;

procedure TTestQuicNetLoopback.TestRepeatedTimeoutsLoseAndDuplicateNothing;
var
  LStream, LPeerStream: IQuicNetStream;
  LWriter: TLoopbackSlowWriter;
  LGate: TEvent;
  LData, LReceived, LChunk: TBytes;
  LTotal, LCount, LReadTimeouts: Int32;
  LEndsAt: Int64;
  LEnded: Boolean;
begin
  // the first write, of 200000 bytes with a timeout of 1 ms, cannot be taken whole while
  // nothing is read: it takes the window and what the layer holds
  CheckTrue(2 * SmallWindow < 200000, 'it times out');
  OpenWithSmallWindow;
  ConnectAndAccept;
  LStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Unidirectional);
  LData := TSupportQuicNetStreams.Pattern(LoadLength, 11);
  LReceived := nil;
  SetLength(LReceived, LoadLength + 1);
  LChunk := nil;
  SetLength(LChunk, 8192);
  // the writer waits after its first write until a read has timed out, which it does once what
  // that write left in the stream is read: the reader starts after that write
  LGate := TEvent.Create(nil, True, False, '');
  LWriter := TLoopbackSlowWriter.Create(LStream, LData, LGate);
  try
    LPeerStream := TSupportQuicNetStreams.Accept(FPeer);
    CheckTrue(LWriter.FirstWritten.WaitFor(Cardinal(TSupportQuicNetPair.TimeoutMs)) = wrSignaled,
      'the first write returned');
    LTotal := 0;
    LReadTimeouts := 0;
    LEnded := False;
    LEndsAt := TQuicSystemTime.MonotonicMicros + 60000000 * TSupportQuicNetScale.Time;
    repeat
      try
        // a timeout this short expires often, and takes nothing when it does
        LCount := LPeerStream.Read(LChunk, 0, System.Length(LChunk), 1);
        if LCount = 0 then
          LEnded := True
        else
        begin
          CheckTrue(LTotal + LCount <= LoadLength, 'nothing twice');
          Move(LChunk[0], LReceived[LTotal], LCount);
          Inc(LTotal, LCount);
        end;
      except
        on EQuicNetReadTimeout do
          Inc(LReadTimeouts);
      end;
      if LReadTimeouts > 0 then
        LGate.SetEvent;
    until LEnded or (TQuicSystemTime.MonotonicMicros > LEndsAt);
    // a writer still held at the gate is released, whatever the reader did
    LGate.SetEvent;
    LWriter.WaitFor;
    CheckEquals('', LWriter.Failure, 'the writer');
    CheckTrue(LEnded, 'the end arrived');
    CheckEquals(LoadLength, LTotal, 'every byte once');
    CheckTrue(CompareMem(@LData[0], @LReceived[0], LoadLength), 'in order');
    CheckTrue(LWriter.Timeouts > 0, 'writes timed out');
    CheckTrue(LReadTimeouts > 0, 'reads timed out');
  finally
    // a writer still held at the gate would keep Free waiting out the whole gate timeout
    LGate.SetEvent;
    LWriter.Free;
    LGate.Free;
  end;
end;

procedure TTestQuicNetLoopback.TestConnectToLocalhostByName;
begin
  Open(False);
  // an IPv4 client drops ::1, whatever the hosts file says of localhost
  FConnection := FClient.Connect('localhost', FServer.LocalAddress.Port,
    TSupportQuicNetPair.TimeoutMs);
  CheckTrue(FServer.TryAccept(TSupportQuicNetPair.TimeoutMs, FPeer), 'accepted');
  CheckEquals(FServer.LocalAddress.Port, FConnection.Info.Connection.Remote.Port,
    'the server');
  Echo(FConnection, FPeer, 1000, 3);
end;

function TTestQuicNetLoopback.OpenADualStackClientOfAnIPv4Server: Boolean;
var
  LWhy: string;
  LAny: TQuicAddress;
  LProbe: IQuicDatagramSocket;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
begin
  Result := False;
  LWhy := TSupportQuicLoopback.WhyNoIPv6;
  if LWhy <> '' then
  begin
    NotRun('no IPv6 loopback address: ' + LWhy);
    Exit;
  end;
  LAny := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv6, 0);
  // :: in place of ::1
  LAny.Octets[15] := 0;
  LProbe := TSupportQuicLoopback.OpenSocket(LAny, True);
  if not (TQuicDatagramSocketCapability.DualStack in LProbe.Capabilities) then
  begin
    NotRun('the system keeps an IPv6 socket IPv6-only');
    Exit;
  end;
  LProbe := nil;
  TSupportQuicNetConfigs.Client(False, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  FServer := TQuicServer.Open(
    TQuicServerSetup.Create(LServerEndpoint, LServerConfig),
    TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0));
  // a client on the wildcard address is dual-stack: ::1 is tried first, where nothing
  // listens, and then the mapped IPv4 address
  FClient := TQuicClient.Open(
    TQuicClientSetup.Create(LClientEndpoint, LClientConfig),
    TSupportQuicLoopback.OpenSocket(LAny, True));
  Result := True;
end;

procedure TTestQuicNetLoopback.TestARaceReachesAnIPv4ServerFromADualStackClient;
begin
  if not OpenADualStackClientOfAnIPv4Server then
    Exit;
  FConnection := FClient.Connect('localhost', FServer.LocalAddress.Port,
    TSupportQuicNetPair.TimeoutMs);
  CheckTrue(FServer.TryAccept(TSupportQuicNetPair.TimeoutMs, FPeer), 'accepted');
  CheckTrue(FConnection.Info.Connection.Remote.IsIpv4Mapped,
    'reached as ::ffff:127.0.0.1');
  Echo(FConnection, FPeer, 1000, 4);
end;

procedure TTestQuicNetLoopback.TestConnectEarlyByNameGoesOnToTheNextAddress;
var
  LStreams: TArray<IQuicNetStream>;
  LPeerStream: IQuicNetStream;
  LBuffer: TBytes;
begin
  if not OpenADualStackClientOfAnIPv4Server then
    Exit;
  // no ticket: the call waits for the handshake, and ::1, which nobody answers, uses up its
  // share of the time
  FConnection := FClient.ConnectEarly('localhost', FServer.LocalAddress.Port,
    [TQuicNetEarlyStream.Request(TBytes.Create(7, 8, 9))], 5000 * TSupportQuicNetScale.Time,
    LStreams);
  CheckEquals(1, System.Length(LStreams), 'the stream opened once the handshake completed');
  CheckTrue(FServer.TryAccept(TSupportQuicNetPair.TimeoutMs, FPeer), 'accepted');
  CheckTrue(FConnection.Info.Connection.Remote.IsIpv4Mapped,
    'reached as ::ffff:127.0.0.1');
  LPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  LBuffer := nil;
  SetLength(LBuffer, 8);
  CheckEquals(3, LPeerStream.Read(LBuffer, 0, 8, TSupportQuicNetPair.TimeoutMs), 'its data');
  CheckEquals(7, LBuffer[0], 'the bytes');
end;

procedure TTestQuicNetLoopback.TestAServerOnTheIPv6WildcardTakesAnIPv4Client;
var
  LWhy: string;
  LAny: TQuicAddress;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
begin
  LWhy := TSupportQuicLoopback.WhyNoIPv6;
  if LWhy <> '' then
  begin
    NotRun('no IPv6 loopback address: ' + LWhy);
    Exit;
  end;
  if not TQuicUdpOs.CarriesIpv4OnIpv6 then
  begin
    NotRun('the system keeps an IPv6 socket IPv6-only');
    Exit;
  end;
  LAny := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv6, 0);
  // :: in place of ::1
  LAny.Octets[15] := 0;
  TSupportQuicNetConfigs.Client(False, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  FServer := TQuicServer.Open(
    TQuicServerSetup.Create(LServerEndpoint, LServerConfig),
    TSupportQuicLoopback.OpenSocket(LAny, True));
  FClient := TQuicClient.Open(
    TQuicClientSetup.Create(LClientEndpoint, LClientConfig),
    TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0));
  FConnection := FClient.Connect(TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4,
    FServer.LocalAddress.Port), TSupportQuicNetConfigs.ServerName,
    TSupportQuicNetPair.TimeoutMs);
  CheckTrue(FServer.TryAccept(TSupportQuicNetPair.TimeoutMs, FPeer), 'accepted');
  CheckTrue(FPeer.Info.Connection.Remote.IsIpv4Mapped,
    'the peer is ::ffff:127.0.0.1');
  Echo(FConnection, FPeer, 1000, 5);
end;

procedure TTestQuicNetLoopback.TestADualStackSocketGivenToAServerTakesAnIPv4Client;
var
  LWhy: string;
  LAny: TQuicAddress;
  LSocket: IQuicDatagramSocket;
  LPort: UInt16;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
begin
  LWhy := TSupportQuicLoopback.WhyNoIPv6;
  if LWhy <> '' then
  begin
    NotRun('no IPv6 loopback address: ' + LWhy);
    Exit;
  end;
  LAny := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv6, 0);
  // :: in place of ::1
  LAny.Octets[15] := 0;
  // what a host that must know does: open the socket, read it, then give it to the server
  LSocket := TSupportQuicLoopback.OpenSocket(LAny, True);
  if not (TQuicDatagramSocketCapability.DualStack in LSocket.Capabilities) then
  begin
    NotRun('the system keeps an IPv6 socket IPv6-only');
    Exit;
  end;
  // read before the server takes the socket, which it alone uses from then on
  LPort := LSocket.LocalAddress.Port;
  TSupportQuicNetConfigs.Client(False, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  FServer := TQuicServer.Open(
    TQuicServerSetup.Create(LServerEndpoint, LServerConfig),
    LSocket);
  LSocket := nil;
  FClient := TQuicClient.Open(
    TQuicClientSetup.Create(LClientEndpoint, LClientConfig),
    TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0));
  FConnection := FClient.Connect(TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, LPort),
    TSupportQuicNetConfigs.ServerName, TSupportQuicNetPair.TimeoutMs);
  CheckTrue(FServer.TryAccept(TSupportQuicNetPair.TimeoutMs, FPeer), 'accepted');
  CheckTrue(FPeer.Info.Connection.Remote.IsIpv4Mapped,
    'the peer is ::ffff:127.0.0.1');
  Echo(FConnection, FPeer, 1000, 6);
end;

procedure TTestQuicNetLoopback.TestAConnectToASilentPeerTimesOut;
var
  LSilent: IQuicDatagramSocket;
  LRaised: Boolean;
  LStart: Int64;
begin
  Open(False);
  LSilent := TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0);
  LRaised := False;
  LStart := TQuicSystemTime.MonotonicMicros;
  try
    FClient.Connect(LSilent.LocalAddress, TSupportQuicNetConfigs.ServerName, 300);
  except
    on EQuicNetHandshakeTimeout do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'timed out');
  CheckTrue(TQuicSystemTime.MonotonicMicros - LStart >= 300 * MicrosPerMilli,
    'after the time');
end;

procedure TTestQuicNetLoopback.TestZeroRttOverUdp;
var
  LStream, LPeerStream: IQuicNetStream;
  LData, LReceived: TBytes;
  LTotal, LCount: Int32;
begin
  Open(True);
  ConnectAndAccept;
  Echo(FConnection, FPeer, 100, 3);
  FConnection.Close(0, nil);
  CheckTrue(FConnection.WaitClosed(TSupportQuicNetPair.TimeoutMs), 'closed');
  FConnection := nil;
  FPeer := nil;
  FConnection := TSupportQuicNetStreams.ConnectEarly(FClient,
    FServer.LocalAddress, TSupportQuicNetConfigs.ServerName, TSupportQuicNetPair.TimeoutMs);
  LStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Bidirectional);
  LData := TSupportQuicNetStreams.Pattern(500, 4);
  TSupportQuicNetStreams.Send(LStream, LData, True);
  CheckTrue(FConnection.WaitHandshake(TSupportQuicNetPair.TimeoutMs), 'completes');
  CheckEquals(Ord(TQuicEarlyDataState.Accepted), Ord(FConnection.Info.Connection.EarlyData),
    'accepted');
  CheckTrue(FServer.TryAccept(TSupportQuicNetPair.TimeoutMs, FPeer), 'accepted');
  LPeerStream := TSupportQuicNetStreams.Accept(FPeer);
  LReceived := nil;
  SetLength(LReceived, 1000);
  LTotal := 0;
  // how much of it went in 0-RTT depends on when the handshake completed, which over UDP
  // nothing holds back: the early bytes, if any, are taken first, as a server has to
  repeat
    LCount := LPeerStream.ReadEarlyData(LReceived, LTotal, 1000 - LTotal,
      TSupportQuicNetPair.TimeoutMs);
    Inc(LTotal, LCount);
  until LCount = 0;
  repeat
    LCount := LPeerStream.Read(LReceived, LTotal, 1000 - LTotal,
      TSupportQuicNetPair.TimeoutMs);
    Inc(LTotal, LCount);
  until LCount = 0;
  SetLength(LReceived, LTotal);
  CheckEqualBytes('the data', LData, LReceived);
end;

procedure TTestQuicNetLoopback.TestEcnBecomesCapableOverLoopback;
var
  LClientEcn: TSupportQuicEcnTrace;
  LProbe: IQuicDatagramSocket;
  LExpected: string;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LEndsAt: Int64;
begin
  // what a socket of this platform can do, which the connections below make of it: with the
  // capability both sides validate, without it the marks are not counted and ECN fails; the
  // transfer completes either way
  LProbe := TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0);
  if TQuicDatagramSocketCapability.Ecn in LProbe.Capabilities then
    LExpected := 'capable'
  else
    LExpected := 'failed';
  LProbe := nil;
  FClientTrace := TSupportQuicEcnTrace.Create;
  LClientEcn := FClientTrace as TSupportQuicEcnTrace;
  FServerTrace := TSupportQuicEcnTrace.Create;
  TSupportQuicNetConfigs.Client(False, FClientTrace, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, FServerTrace, LServerEndpoint, LServerConfig);
  FServer := TQuicServer.Open(
    TQuicServerSetup.Create(LServerEndpoint, LServerConfig),
    TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0));
  FClient := TQuicClient.Open(
    TQuicClientSetup.Create(LClientEndpoint, LClientConfig),
    TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0));
  ConnectAndAccept;
  Echo(FConnection, FPeer, 100000, 4);
  LEndsAt := TQuicSystemTime.MonotonicMicros + Int64(TSupportQuicNetPair.TimeoutMs) * 1000;
  while ((LClientEcn.Last <> LExpected) or (ServerEcn.Last <> LExpected)) and
    (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    Sleep(10);
  CheckEquals(LExpected, LClientEcn.Last, 'the client');
  CheckEquals(LExpected, ServerEcn.Last, 'the server');
end;

procedure TTestQuicNetLoopback.TestAKeyUpdateOverUdp;
var
  LEndsAt: Int64;
  LUpdated: Boolean;
  LClientTrace, LServerTrace: IQuicTraceSinkFactory;
  LClientCounter, LServerCounter: TSupportQuicKeyUpdateCounter;
begin
  LClientTrace := TSupportQuicKeyUpdateCounter.Create;
  LClientCounter := LClientTrace as TSupportQuicKeyUpdateCounter;
  LServerTrace := TSupportQuicKeyUpdateCounter.Create;
  LServerCounter := LServerTrace as TSupportQuicKeyUpdateCounter;
  Open(False, LClientTrace, LServerTrace);
  ConnectAndAccept;
  Echo(FConnection, FPeer, 1000, 5);
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  repeat
    LUpdated := FConnection.InitiateKeyUpdate;
    if not LUpdated then
      Sleep(10);
  until LUpdated or (TQuicSystemTime.MonotonicMicros > LEndsAt);
  CheckTrue(LUpdated, 'updated');
  Echo(FConnection, FPeer, 100000, 6);
  // each side discards the previous phase as the last step of the update
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  while ((LClientCounter.DiscardsAfterUpdate < 1) or (LServerCounter.DiscardsAfterUpdate < 1)) and
    (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    Sleep(5);
  CheckTrue(LClientCounter.DiscardsAfterUpdate >= 1, 'the client discarded the previous phase');
  CheckTrue(LServerCounter.DiscardsAfterUpdate >= 1, 'the server discarded the previous phase');
  // a connection closed with the discard fails this, whatever its state shows yet
  Echo(FConnection, FPeer, 100, 7);
  CheckEquals(Ord(TQuicConnectionState.Established), Ord(FConnection.Info.State),
    'the client is still open');
  CheckEquals(Ord(TQuicConnectionState.Established), Ord(FPeer.Info.State), 'still open');
end;

procedure TTestQuicNetLoopback.TransferFromServer(const AServerSocket,
  AClientSocket: IQuicDatagramSocket);
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LStream, LPeerStream: IQuicNetStream;
  LWriter: TLoopbackBulkWriter;
  LChunk: TBytes;
  LCount, LTotal: Int32;
  LSum, LEndsAt: Int64;
  LExpected: string;
  LPort: UInt16;
begin
  LPort := AServerSocket.LocalAddress.Port;
  LExpected := 'failed';
  if TQuicDatagramSocketCapability.Ecn in AServerSocket.Capabilities then
    LExpected := 'capable';
  FServerTrace := TSupportQuicEcnTrace.Create;
  TSupportQuicNetConfigs.Client(False, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, FServerTrace, LServerEndpoint, LServerConfig);
  FServer := TQuicServer.Open(TQuicServerSetup.Create(LServerEndpoint, LServerConfig),
    AServerSocket);
  FClient := TQuicClient.Open(TQuicClientSetup.Create(LClientEndpoint, LClientConfig),
    AClientSocket);
  FConnection := FClient.Connect(TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, LPort),
    TSupportQuicNetConfigs.ServerName, TSupportQuicNetPair.TimeoutMs);
  CheckTrue(FServer.TryAccept(TSupportQuicNetPair.TimeoutMs, FPeer), 'accepted');
  // the server sends the bulk
  LStream := TSupportQuicNetStreams.Open(FPeer, TQuicStreamDirection.Unidirectional);
  LChunk := nil;
  SetLength(LChunk, BulkChunk);
  LTotal := 0;
  LSum := 0;
  LWriter := TLoopbackBulkWriter.Create(LStream);
  try
    LPeerStream := TSupportQuicNetStreams.Accept(FConnection);
    repeat
      LCount := LPeerStream.Read(LChunk, 0, System.Length(LChunk), TSupportQuicNetPair.TimeoutMs);
      TLoopbackBulkWriter.AddToSum(LSum, LChunk, LCount);
      Inc(LTotal, LCount);
    until LCount = 0;
    LWriter.WaitFor;
    CheckEquals('', LWriter.Failure, 'the writer');
    CheckEquals(TSupportQuicNetScale.LoadBytes div BulkChunk * BulkChunk, LTotal,
      'the size of the transfer');
    CheckEquals(LWriter.Sum, LSum, 'every byte');
  finally
    LWriter.Free;
  end;
  LEndsAt := TQuicSystemTime.MonotonicMicros +
    Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
  while (ServerEcn.Last <> LExpected) and (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    Sleep(10);
  CheckEquals(LExpected, ServerEcn.Last, 'the ECN validation of the sender');
  FPeer := nil;
  FConnection := nil;
  FClient.Abort;
  FServer.Abort;
  FServer := nil;
  FClient := nil;
end;

procedure TTestQuicNetLoopback.TestATransferSegmentsItsSends;
var
  LSocket: IQuicSegmentedDatagramSocket;
  LCounter: IQuicSegmentedDatagramSocket;
  LLimit: Int32;
begin
  LSocket := TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0);
  LCounter := TLoopbackSegmentCounter.Create(LSocket) as IQuicSegmentedDatagramSocket;
  LLimit := LCounter.SegmentLimit;
  TransferFromServer(LCounter,
    TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0));
  if LLimit = 1 then
    NotRun('the system does not segment a send')
  else
    CheckTrue((LCounter as TLoopbackSegmentCounter).Runs > 0, 'a send carried several datagrams');
end;

procedure TTestQuicNetLoopback.TestATransferReadsWhatTheSystemJoined;
var
  LSocket: IQuicSegmentedDatagramSocket;
  LCounter: IQuicBatchReceiveDatagramSocket;
  LBatched: Boolean;
begin
  LSocket := TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0);
  // the client takes the bulk
  LCounter := TLoopbackSegmentCounter.Create(LSocket) as IQuicBatchReceiveDatagramSocket;
  LBatched := LCounter.BatchBufferSize > 0;
  TransferFromServer(TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0), LCounter);
  if not LBatched then
  begin
    NotRun('the system neither joins nor reads several messages');
    Exit;
  end;
  CheckTrue((LCounter as TLoopbackSegmentCounter).BatchReads > 0, 'read in batches');
  if (LCounter as TLoopbackSegmentCounter).JoinedRuns = 0 then
    NotRun('the system did not join the datagrams');
end;

{ TLoopbackSegmentCounter }

constructor TLoopbackSegmentCounter.Create(const AInner: IQuicSegmentedDatagramSocket);
begin
  inherited Create;
  FInner := AInner;
  FBatched := AInner as IQuicBatchReceiveDatagramSocket;
end;

function TLoopbackSegmentCounter.BatchBufferSize: Int32;
begin
  Result := FBatched.BatchBufferSize;
end;

function TLoopbackSegmentCounter.TryReceiveBatch(const ABuffer: TBytes;
  var ARuns: array of TQuicReceivedRun; out ACount: Int32): Boolean;
var
  LI: Int32;
begin
  Result := FBatched.TryReceiveBatch(ABuffer, ARuns, ACount);
  if not Result then
    Exit;
  Inc(BatchReads);
  for LI := 0 to ACount - 1 do
    if ARuns[LI].Length > ARuns[LI].SegmentSize then
      Inc(JoinedRuns);
end;

function TLoopbackSegmentCounter.LocalAddress: TQuicAddress;
begin
  Result := FInner.LocalAddress;
end;

function TLoopbackSegmentCounter.TrySend(const AData: TBytes; AOffset, ALength: Int32;
  const ARemote: TQuicAddress; AEcn: TQuicEcn): TQuicDatagramSendStatus;
begin
  Result := FInner.TrySend(AData, AOffset, ALength, ARemote, AEcn);
end;

function TLoopbackSegmentCounter.TryReceive(const ABuffer: TBytes; out ALength: Int32;
  out ARemote: TQuicAddress; out AInfo: TQuicDatagramInfo): Boolean;
begin
  Result := FInner.TryReceive(ABuffer, ALength, ARemote, AInfo);
end;

function TLoopbackSegmentCounter.Wait(ATimeout: TQuicDuration; AWantWrite: Boolean): Boolean;
begin
  Result := FInner.Wait(ATimeout, AWantWrite);
end;

function TLoopbackSegmentCounter.Capabilities: TQuicDatagramSocketCapabilities;
begin
  Result := FInner.Capabilities;
end;

procedure TLoopbackSegmentCounter.Wake;
begin
  FInner.Wake;
end;

procedure TLoopbackSegmentCounter.Close;
begin
  FInner.Close;
end;

function TLoopbackSegmentCounter.SegmentLimit: Int32;
begin
  Result := FInner.SegmentLimit;
end;

function TLoopbackSegmentCounter.TrySendSegments(const AData: TBytes; AOffset, ALength,
  ASegmentSize: Int32; const ARemote: TQuicAddress; AEcn: TQuicEcn): TQuicDatagramSendStatus;
begin
  Result := FInner.TrySendSegments(AData, AOffset, ALength, ASegmentSize, ARemote, AEcn);
  // a send the system refused goes one by one and leaves the limit at 1
  if (Result = TQuicDatagramSendStatus.Sent) and (ALength > ASegmentSize) and
    (FInner.SegmentLimit > 1) then
    Inc(Runs);
end;

{ TTestQuicNetLoopbackVerdicts }

procedure TTestQuicNetLoopbackVerdicts.TearDown;
begin
  FConnection := nil;
  if FClient <> nil then
  begin
    FClient.Abort;
    FClient.WaitVerdictsDone(TSupportQuicNetPair.TimeoutMs);
  end;
  if FServer <> nil then
  begin
    FServer.Abort;
    FServer.WaitVerdictsDone(TSupportQuicNetPair.TimeoutMs);
  end;
  // no thread is in a check once its owner has none left
  if FCheckOwned then
    FCheck := nil
  else
    FreeAndNil(FCheck);
  FClient := nil;
  FServer := nil;
  FFetcher := nil;
  inherited TearDown;
end;

procedure TTestQuicNetLoopbackVerdicts.NewCheck(AHard: Boolean; const ABody: TBytes;
  const ADestroyed: ISupportQuicCounter);
begin
  FFetcher := TSupportQuicFetcher.Create(ABody);
  FCheck := TSupportQuicRevocationCheck.Create(FFetcher, AHard, ADestroyed);
end;

procedure TTestQuicNetLoopbackVerdicts.OpenCheckingClient(AHard: Boolean; const ABody: TBytes;
  AOwning: Boolean; const ADestroyed: ISupportQuicCounter);
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LResolver: IQuicPeerVerdictResolver;
begin
  TSupportQuicNetConfigs.LiveParkingClient(10000 * TSupportQuicNetScale.Time, LClientEndpoint,
    LClientConfig);
  TSupportQuicNetConfigs.LiveServer(LServerEndpoint, LServerConfig);
  NewCheck(AHard, ABody, ADestroyed);
  FCheckOwned := AOwning;
  LResolver := FCheck.Resolver(AOwning);
  FServer := TQuicServer.Open(
    TQuicServerSetup.Create(LServerEndpoint, LServerConfig),
    TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0));
  FClient := TQuicClient.Open(
    TQuicClientSetup.Create(LClientEndpoint, LClientConfig),
    TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0), nil, LResolver);
end;

procedure TTestQuicNetLoopbackVerdicts.OpenCheckingServer;
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
begin
  TSupportQuicNetConfigs.LiveCertifiedClient(LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.LiveParkingServer(LServerEndpoint, LServerConfig);
  NewCheck(True, nil, nil);
  FCheckOwned := False;
  FServer := TQuicServer.Open(
    TQuicServerSetup.Create(LServerEndpoint, LServerConfig),
    TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0), nil, FCheck.Resolver(False));
  FClient := TQuicClient.Open(
    TQuicClientSetup.Create(LClientEndpoint, LClientConfig),
    TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0));
end;

procedure TTestQuicNetLoopbackVerdicts.DoConnect;
begin
  FConnection := FClient.Connect(FServer.LocalAddress, TSupportQuicNetConfigs.ServerName,
    TSupportQuicNetPair.TimeoutMs);
end;

procedure TTestQuicNetLoopbackVerdicts.CheckAnswered(AOfAServer: Boolean; AStart: Int64);
begin
  CheckEquals(1, FCheck.Calls, 'asked once');
  CheckEquals(AOfAServer, FCheck.AskedOfAServer, 'the role of a server certificate');
  CheckEquals(not AOfAServer, FCheck.AskedOfAClient, 'the role of a client certificate');
  CheckEquals(1, FFetcher.Requests, 'the responder was asked');
  CheckTrue((FCheck.ReturnedAt > 0) and
    (FCheck.ReturnedAt - AStart < 5000 * TSupportQuicNetScale.Time * MicrosPerMilli),
    'answered well within the budget');
end;

procedure TTestQuicNetLoopbackVerdicts.TestAnUndecidedHardCheckOfAServerCertificateSends113;
var
  LError: TQuicConnectionError;
  LStart: Int64;
begin
  OpenCheckingClient(True, nil, False, nil);
  LStart := TQuicSystemTime.MonotonicMicros;
  LError := LostBy(DoConnect, 'rejected');
  CheckEquals(Ord(TQuicConnectionErrorKind.TransportLocal), Ord(LError.Kind), 'ours');
  // bad_certificate_status_response
  CheckEqualsUInt64($0171, LError.Code, 'for a server certificate');
  CheckAnswered(True, LStart);
end;

procedure TTestQuicNetLoopbackVerdicts.TestAnUndecidedHardCheckOfAClientCertificateSends46;
var
  LStart: Int64;
begin
  OpenCheckingServer;
  LStart := TQuicSystemTime.MonotonicMicros;
  DoConnect;
  CheckTrue(TSupportQuicNetStreams.WaitEvent(FConnection,
    TQuicConnectionEventKind.ConnectionLost), 'lost');
  CheckEqualsUInt64(CryptoCertificateUnknown, FConnection.Info.Error.Code,
    'for a client certificate');
  CheckAnswered(False, LStart);
end;

procedure TTestQuicNetLoopbackVerdicts.TestARevokedCertificateIsRejectedUnderASoftCheck;
var
  LError: TQuicConnectionError;
  LStart: Int64;
begin
  OpenCheckingClient(False,
    TSupportQuicTls.Field('Certs/LiveRevocation.txt', 'ocsp_revoked'), False, nil);
  LStart := TQuicSystemTime.MonotonicMicros;
  LError := LostBy(DoConnect, 'rejected');
  // certificate_revoked
  CheckEqualsUInt64($012C, LError.Code, 'revoked');
  CheckAnswered(True, LStart);
end;

procedure TTestQuicNetLoopbackVerdicts.TestAnOwnedResolverOutlivesItsDetachedThread;
var
  LGate: TEvent;
  LConnect: TSupportQuicCallThread;
  LDestroyed: ISupportQuicCounter;
  LEndsAt: Int64;
begin
  LDestroyed := TSupportQuicCounter.Create;
  LConnect := nil;
  LGate := TEvent.Create(nil, True, False, '');
  try
    OpenCheckingClient(False, nil, True, LDestroyed);
    FCheck.Gate := LGate;
    LConnect := TSupportQuicCallThread.Create(DoConnect);
    LEndsAt := TQuicSystemTime.MonotonicMicros +
      Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
    while (FCheck.Calls = 0) and (TQuicSystemTime.MonotonicMicros < LEndsAt) do
      Sleep(5);
    CheckEquals(1, FCheck.Calls, 'asked');
    FClient.Abort;
    CheckTrue(LConnect.Returned(TSupportQuicNetPair.TimeoutMs), 'the connect is released');
    FreeAndNil(LConnect);
    // the client and its core go; the thread still in the call keeps the resolver
    FClient := nil;
    // the I/O thread was joined, the connect thread is freed and the client went on this
    // thread: the worker held at the gate is the only other holder, and it releases nothing
    // while it is held
    CheckEquals(0, LDestroyed.Value, 'not while a thread is in its call');
    LGate.SetEvent;
    CheckTrue(LDestroyed.WaitFor(1, TSupportQuicNetPair.TimeoutMs),
      'freed by the thread as it ends');
  finally
    // the count came after the thread's last use of the check, and so of the gate
    LGate.SetEvent;
    LConnect.Free;
    LGate.Free;
  end;
end;

procedure TTestQuicNetLoopback.TestALargeTransferKeepsEveryByte;
var
  LStream, LPeerStream: IQuicNetStream;
  LWriter: TLoopbackBulkWriter;
  LChunk: TBytes;
  LCount, LTotal: Int32;
  LSum: Int64;
begin
  Open(False);
  ConnectAndAccept;
  LStream := TSupportQuicNetStreams.Open(FConnection, TQuicStreamDirection.Unidirectional);
  LChunk := nil;
  SetLength(LChunk, BulkChunk);
  LTotal := 0;
  LSum := 0;
  LWriter := TLoopbackBulkWriter.Create(LStream);
  try
    LPeerStream := TSupportQuicNetStreams.Accept(FPeer);
    repeat
      LCount := LPeerStream.Read(LChunk, 0, BulkChunk, TSupportQuicNetPair.TimeoutMs);
      TLoopbackBulkWriter.AddToSum(LSum, LChunk, LCount);
      Inc(LTotal, LCount);
    until LCount = 0;
    LWriter.WaitFor;
    CheckEquals('', LWriter.Failure, 'the writer');
    CheckEquals(TSupportQuicNetScale.LoadBytes, LTotal, 'every byte');
    CheckTrue(LSum = LWriter.Sum, 'the checksum');
  finally
    LWriter.Free;
  end;
end;

procedure TTestQuicNetLoopback.RunLoad(AClients, APerClient, ALength: Int32);
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LClients: array of IQuicClient;
  LThreads: array of TLoopbackLoadClient;
  LPeers: array of IQuicNetConnection;
  LStream: IQuicNetStream;
  LI: Int32;
  LFailures: string;
begin
  TSupportQuicNetConfigs.Client(False, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  FServer := TQuicServer.Open(
    TQuicServerSetup.Create(LServerEndpoint, LServerConfig),
    TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0));
  SetLength(LClients, AClients);
  SetLength(LThreads, AClients);
  SetLength(LPeers, AClients * APerClient);
  for LI := 0 to AClients - 1 do
    LThreads[LI] := nil;
  LFailures := '';
  try
    for LI := 0 to AClients - 1 do
      LClients[LI] := TQuicClient.Open(
        TQuicClientSetup.Create(LClientEndpoint, LClientConfig),
        TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0));
    for LI := 0 to AClients - 1 do
      LThreads[LI] := TLoopbackLoadClient.Create(LClients[LI], FServer.LocalAddress,
        APerClient, ALength, Byte(LI * 40));
    for LI := 0 to System.High(LPeers) do
    begin
      CheckTrue(FServer.TryAccept(TSupportQuicNetPair.TimeoutMs, LPeers[LI]),
        'accepted ' + IntToStr(LI));
      LStream := TSupportQuicNetStreams.Accept(LPeers[LI]);
      TSupportQuicNetStreams.Send(LStream, TSupportQuicNetStreams.ReceiveAll(LStream), True);
      LStream := nil;
    end;
    for LI := 0 to AClients - 1 do
    begin
      LThreads[LI].WaitFor;
      LFailures := LFailures + LThreads[LI].Failure;
    end;
    CheckEquals('', LFailures, 'every echo came back');
  finally
    // the clients first: their closes end what their threads still wait for
    for LI := 0 to AClients - 1 do
      if LClients[LI] <> nil then
        LClients[LI].Abort;
    for LI := 0 to AClients - 1 do
      LThreads[LI].Free;
  end;
end;

procedure TTestQuicNetLoopback.TestAHundredConnectionsFromFourClients;
begin
  RunLoad(4, TSupportQuicNetScale.ConnectionsPerClient, 2000);
end;

procedure TTestQuicNetLoopback.TestManyClientInstances;
begin
  RunLoad(TSupportQuicNetScale.ManyClients, 2, 100000);
end;

{ TLoopbackDatagramEcho }

constructor TLoopbackDatagramEcho.Create(const AConnection: IQuicNetConnection);
begin
  FConnection := AConnection;
  inherited Create(False);
end;

procedure TLoopbackDatagramEcho.Execute;
var
  LData: TBytes;
begin
  try
    while not Terminated do
      if FConnection.TryReceiveDatagram(ShortMs, LData) then
      begin
        if FConnection.SendDatagram(LData, 0, System.Length(LData),
          TSupportQuicNetPair.TimeoutMs) <> TQuicDatagramSendResult.Queued then
          raise Exception.Create('the echo was not taken in time');
        Inc(Echoed);
      end;
  except
    // the test ends the connection while the thread waits
    on EQuicNetConnectionLost do
      ;
    on E: Exception do
      Failure := E.ClassName + ': ' + E.Message;
  end;
end;

{ TTestQuicNetLoopbackDatagrams }

procedure TTestQuicNetLoopbackDatagrams.TearDown;
begin
  FConnection := nil;
  FPeer := nil;
  if FClient <> nil then
    FClient.Abort;
  if FServer <> nil then
    FServer.Abort;
  FClient := nil;
  FServer := nil;
  inherited TearDown;
end;

procedure TTestQuicNetLoopbackDatagrams.Open(AClientFrame, AServerFrame: UInt64);
var
  LClientTransport, LServerTransport: IQuicTransportConfig;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
begin
  LClientTransport := TSupportQuicNetConfigs.DatagramTransport(AClientFrame, 0);
  LServerTransport := TSupportQuicNetConfigs.DatagramTransport(AServerFrame, 0);
  TSupportQuicNetConfigs.ClientWithTransport(False, LClientTransport, LClientEndpoint,
    LClientConfig);
  TSupportQuicNetConfigs.ServerWithTransport(False, LServerTransport, LServerEndpoint,
    LServerConfig);
  FServer := TQuicServer.Open(
    TQuicServerSetup.Create(LServerEndpoint, LServerConfig),
    TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0));
  FClient := TQuicClient.Open(
    TQuicClientSetup.Create(LClientEndpoint, LClientConfig),
    TSupportQuicLoopback.OpenSocket(TQuicAddressFamily.IPv4, 0));
end;

procedure TTestQuicNetLoopbackDatagrams.ConnectAndAccept;
begin
  FConnection := FClient.Connect(FServer.LocalAddress, TSupportQuicNetConfigs.ServerName,
    TSupportQuicNetPair.TimeoutMs);
  CheckTrue(FServer.TryAccept(TSupportQuicNetPair.TimeoutMs, FPeer), 'accepted');
end;

function TTestQuicNetLoopbackDatagrams.Numbered(ALength: Int32; AIndex: Byte): TBytes;
begin
  Result := TSupportQuicNetStreams.Pattern(ALength, AIndex);
  if ALength > 0 then
    Result[0] := AIndex;
end;

function TTestQuicNetLoopbackDatagrams.LengthOf(AIndex: Int32): Int32;
begin
  Result := 1 + (AIndex * 211) mod 1156;
end;

procedure TTestQuicNetLoopbackDatagrams.TestDatagramsEchoOverIPv4;
var
  LEcho: TLoopbackDatagramEcho;
  LData: TBytes;
  LFailure: string;
  LI, LJ, LBack, LEchoed: Int32;
  LEndsAt: Int64;
begin
  Open(65535, 65535);
  ConnectAndAccept;
  CheckEquals(1156, FConnection.MaxDatagramSize, 'the size the client may send');
  CheckEquals(1156, FPeer.MaxDatagramSize, 'the size the server may send');
  CheckTrue(FConnection.TrySendDatagram(Numbered(1157, 1), 0, 1157) =
    TQuicDatagramSendResult.TooLarge, 'one more than the largest is refused');
  LBack := 0;
  LEcho := TLoopbackDatagramEcho.Create(FPeer);
  try
    // in batches, so that the sockets' buffers are not what the case measures
    for LI := 0 to Count - 1 do
    begin
      LData := Numbered(LengthOf(LI), Byte(LI));
      CheckTrue(FConnection.SendDatagram(LData, 0, System.Length(LData),
        TSupportQuicNetPair.TimeoutMs) = TQuicDatagramSendResult.Queued, 'sent ' + IntToStr(LI));
      if LI mod Batch = Batch - 1 then
        for LJ := 1 to Batch do
          if FConnection.TryReceiveDatagram(ShortMs * 5 * TSupportQuicNetScale.Time, LData) then
          begin
            // what comes back is a datagram that was sent, whole
            CheckTrue((System.Length(LData) > 0) and (LData[0] < Count), 'a datagram of ours');
            CheckEqualBytes('echo of ' + IntToStr(LData[0]),
              Numbered(LengthOf(LData[0]), LData[0]), LData);
            Inc(LBack);
          end;
    end;
    // the rest comes back late, when it comes: the drain ends when nearly all are back, and
    // a gap does not end it
    LEndsAt := TQuicSystemTime.MonotonicMicros +
      Int64(TSupportQuicNetPair.TimeoutMs) * MicrosPerMilli;
    while (LBack < Count * 9 div 10) and (TQuicSystemTime.MonotonicMicros < LEndsAt) do
      if FConnection.TryReceiveDatagram(ShortMs * TSupportQuicNetScale.Time, LData) then
      begin
        CheckEqualBytes('late echo of ' + IntToStr(LData[0]),
          Numbered(LengthOf(LData[0]), LData[0]), LData);
        Inc(LBack);
      end;
    while (LEcho.Echoed < Count * 9 div 10) and (TQuicSystemTime.MonotonicMicros < LEndsAt) do
      Sleep(5);
  finally
    LEcho.Terminate;
    LEcho.WaitFor;
    LFailure := LEcho.Failure;
    LEchoed := LEcho.Echoed;
    LEcho.Free;
  end;
  CheckEquals('', LFailure, 'the echo thread');
  // an operating system may drop a datagram, which the case tolerates
  CheckTrue(LEchoed >= Count * 9 div 10, 'the server received nearly all: ' +
    IntToStr(LEchoed));
  CheckTrue(LBack >= Count * 9 div 10, 'and the client got nearly all back: ' +
    IntToStr(LBack));
end;

procedure TTestQuicNetLoopbackDatagrams.TestAPeerWithoutDatagramsIsReportedAsSuch;
var
  LData: TBytes;
begin
  // the server advertises none, so the client has nothing to send to
  Open(65535, 0);
  ConnectAndAccept;
  CheckEquals(-1, FConnection.MaxDatagramSize, 'the peer has not enabled datagrams');
  LData := Numbered(10, 1);
  CheckTrue(FConnection.TrySendDatagram(LData, 0, 10) =
    TQuicDatagramSendResult.NotSupportedByPeer, 'a send is refused');
  CheckTrue(FConnection.SendDatagram(LData, 0, 10, TSupportQuicNetPair.TimeoutMs) =
    TQuicDatagramSendResult.NotSupportedByPeer, 'a waiting send too');
  CheckEquals(1156, FPeer.MaxDatagramSize, 'the other way it is enabled');
  CheckTrue(FPeer.TrySendDatagram(LData, 0, 10) = TQuicDatagramSendResult.Queued, 'a send');
  CheckTrue(FConnection.TryReceiveDatagram(TSupportQuicNetPair.TimeoutMs, LData),
    'it arrives');
  CheckEqualBytes('as sent', Numbered(10, 1), LData);
end;

initialization
{$IFDEF FPC}
  RegisterTest(TTestQuicNetLoopback);
  RegisterTest(TTestQuicNetLoopbackMigration);
  RegisterTest(TTestQuicNetLoopbackDatagrams);
  RegisterTest(TTestQuicNetLoopbackVerdicts);
{$ELSE}
  RegisterTest(TTestQuicNetLoopback.Suite);
  RegisterTest(TTestQuicNetLoopbackMigration.Suite);
  RegisterTest(TTestQuicNetLoopbackDatagrams.Suite);
  RegisterTest(TTestQuicNetLoopbackVerdicts.Suite);
{$ENDIF FPC}

end.
