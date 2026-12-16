{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

/// <summary>The inside of a client or server: the calls of the application threads, and the one
/// I/O thread, which runs the engine of QlpQuicNetEngine, the one that alone touches the
/// endpoint, its connections and the sockets. The two meet under the owner lock, through
/// requests.</summary>
unit QlpQuicNetCore;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  QlpQuicConnectSteps,
  SysUtils,
  Classes,
  SyncObjs,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicConnectionTypes,
  QlpQuicVarInt,
  QlpArrayUtilities,
  QlpDatagramQueue,
  QlpQuicSystemTime,
  QlpQuicSystemMonotonicClock,
  QlpIQuicMonotonicClock,
  QlpIQuicConfig,
  QlpIQuicEndpoint,
  QlpQuicEndpoint,
  QlpQuicEndpointTypes,
  QlpIQuicPeerVerdict,
  QlpIQuicEndpointDriver,
  QlpQuicEndpointDriver,
  QlpIQuicNetSocket,
  QlpIQuicNet,
  QlpIQuicNetCore,
  QlpQuicUdpSocket,
  QlpQuicSocketAddress,
  QlpConnectionPaths,
  QlpQuicNetExceptions,
  QlpQuicNetTypes,
  QlpIQuicHostResolver,
  QlpQuicHostResolver,
  QlpQuicNetStates,
  QlpQuicNetRequests,
  QlpQuicNetEngine,
  QlpIQuicNetVerdictPool,
  QlpQuicNetVerdictPool,
  QlpQuicNetStream,
  QlpQuicNetConnection;

type
  /// <summary>
  /// The implementation of IQuicNetCore, the one object behind a client or server and its handles.
  /// Hold it as IQuicNetCore.
  /// </summary>
  TQuicNetCore = class sealed(TInterfacedObject, IQuicNetCore)
  strict private
  const
    // the first buffer of a ReadToEnd, which doubles from there
    FirstReadToEndBytes = 4096;
    // the most urgent is 0, the least 7 (IQuicStreams.SetPriority)
    MaxUrgency = 7;
  var
    // the core's own, freed last
    FQueue: TQuicNetRequestQueue;
    // the pumper's own: the endpoint, driver, loop and connections
    FEngine: TQuicNetEngine;
    FPool: IQuicNetVerdictPool;
    FThread: TThread;
    FThreadId: TThreadID;
    FStarted: Boolean;
    // the family of the socket of Open, and whether it also reaches IPv4 hosts, as
    // ::ffff:a.b.c.d: the form of the addresses the connections hold
    FFamily: TQuicAddressFamily;
    FDualStack: Boolean;
    class procedure CheckSpan(const AData: TBytes; AOffset, ACount: Int32); static;
    // one read of at most ACount bytes by the deadline; the arguments are the caller's to check
    function ReadUntil(AConnection: TQuicNetConnectionState; AStream: TQuicNetStreamState;
      var ARequest: TQuicNetRequest; const ADest: TBytes; AOffset, ACount: Int32;
      ADeadline: Int64; AEarly: Boolean): Int32;
    class procedure CheckErrorCode(ACode: UInt64); static;
    // the candidates the client can reach, in the form its connections hold them
    function FitCandidates(const ACandidates: TArray<TQuicAddress>): TArray<TQuicAddress>;
    function OnIoThread: Boolean;
    // raises on the I/O thread, which nothing may make wait
    procedure CheckMayWait;
    // the checks below run under the lock
    procedure CheckConnection(AConnection: TQuicNetConnectionState);
    procedure CheckEpoch(AConnection: TQuicNetConnectionState; AStream: TQuicNetStreamState);
    // whether there is nothing left to give up: the owner closed, the connection closed or
    // lost, or, for a stream, the 0-RTT it was opened in rejected
    function IsGone(AConnection: TQuicNetConnectionState): Boolean; overload;
    function IsGone(AConnection: TQuicNetConnectionState;
      AStream: TQuicNetStreamState): Boolean; overload;
    // what a Write may not go on after: the send part ended, the owner closed, the 0-RTT
    // rejected, the connection lost or the peer's stop
    procedure CheckWritable(AConnection: TQuicNetConnectionState;
      AStream: TQuicNetStreamState);
    // waits for a posted request; True once it is Done, which hands it back to the caller. False
    // when the time ran out: the request was abandoned, is the I/O thread's now, and ARequest is
    // nil
    function Await(var ARequest: TQuicNetRequest; ADeadline: Int64): Boolean;
    procedure Pause(var AWaiter: TEvent; ADeadline: Int64);
    // closes, with application error 0, the connection a Connect that gave up may have made
    procedure PostGiveUp(ASerial: UInt64);
    // posts a Connect, waits for it and hands it back Done, which its caller frees; the wait ends
    // ATimeoutMs after the call
    function Establish(const ARemote: TQuicAddress; const AServerName: string;
      const AEarly: TArray<TQuicNetEarlyStream>; AAttempt: Boolean;
      ATimeoutMs: Int32): TQuicNetRequest;
    // the same until ADeadline, in monotonic microseconds of the system, or none when below zero
    function EstablishBy(const ARemote: TQuicAddress; const AServerName: string;
      const AEarly: TArray<TQuicNetEarlyStream>; AAttempt: Boolean;
      ADeadline: Int64): TQuicNetRequest;
    // posts a ConnectPlan, waits for it until ADeadline and hands it back Done, which its caller
    // frees; the budget of the plan is the time left
    function EstablishPlan(const ACandidates: TArray<TQuicAddress>;
      const AServerName: string; const APolicy: TQuicConnectPolicy;
      ADeadline: Int64): TQuicNetRequest;
    // the addresses of a host, as the resolver and the socket allow, in the order to try them;
    // raises EQuicNetResolveFailed when there is none, and EQuicNetHandshakeTimeout when the
    // lookup used the time
    function ResolveHost(const AHost: string; APort: UInt16;
      ADeadline: Int64): TArray<TQuicAddress>;
    // the connect policy of the connects begun now; raises once the owner is closed
    function CurrentPolicy: TQuicConnectPolicy;
    // the connect of the candidates, as the policy says
    function ConnectTo(const ACandidates: TArray<TQuicAddress>; const AServerName: string;
      const APolicy: TQuicConnectPolicy; ADeadline: Int64): IQuicNetConnection;
    // AAttempt: whether the early data goes in 0-RTT when the ticket allows it; without, the
    // streams open when the handshake completes
    function ConnectEarlyBy(const ARemote: TQuicAddress; const AServerName: string;
      const AEarly: TArray<TQuicNetEarlyStream>; AAttempt: Boolean; ADeadline: Int64;
      out AStreams: TArray<IQuicNetStream>): IQuicNetConnection;
    // posts the order to take the peer's streams the core holds; under the lock
    procedure PostTakeStreams(AConnection: TQuicNetConnectionState);
    // posts a call of a stream or connection that is not waited for; under the lock
    procedure PostSend(AKind: TQuicNetRequestKind; AConnection: TQuicNetConnectionState;
      AStream: TQuicNetStreamState; ACode: UInt64);
    // a server receives on its preferred address on a socket bound to it (RFC 9000 9.6);
    // AMain is the socket it listens on, a TQuicUdpSocket
    class procedure AddPreferred(const ASockets: IQuicDatagramSocketSet;
      const AEndpoint: IQuicEndpoint; const AMain: IQuicDatagramSocket;
      const APreferred: TQuicAddress); static;
    // lowers the ceiling of each family that a socket's datagrams may be fragmented in
    class procedure LimitFragmenting(const AEndpoint: IQuicEndpoint;
      ACapabilities: TQuicDatagramSocketCapabilities); static;
  public
    constructor Create;
    destructor Destroy; override;
    procedure Start(const AEndpointConfig: IQuicEndpointConfig;
      const AClientConfig: IQuicClientConfig; const AServerConfig: IQuicServerConfig;
      const ALocal: TQuicAddress; const AOptions: TQuicUdpSocketOptions;
      const ASocket: IQuicDatagramSocket; const AClock: IQuicMonotonicClock;
      const AResolver: IQuicPeerVerdictResolver);
    procedure ReleaseOwner(AGraceMs: Int32);
    function LocalAddress: TQuicAddress;
    function Rebind(const ALocal: TQuicAddress; AImmediate: Boolean): TQuicAddress;
    function Connect(const ARemote: TQuicAddress; const AServerName: string;
      ATimeoutMs: Int32): IQuicNetConnection;
    function ConnectEarly(const ARemote: TQuicAddress; const AServerName: string;
      const AEarly: TArray<TQuicNetEarlyStream>; ATimeoutMs: Int32;
      out AStreams: TArray<IQuicNetStream>): IQuicNetConnection;
    function ConnectHost(const AHost: string; APort: UInt16;
      ATimeoutMs: Int32): IQuicNetConnection;
    function ConnectCandidates(const ACandidates: TArray<TQuicAddress>;
      const AServerName: string; ATimeoutMs: Int32): IQuicNetConnection;
    function ConnectEarlyHost(const AHost: string; APort: UInt16;
      const AEarly: TArray<TQuicNetEarlyStream>; ATimeoutMs: Int32;
      out AStreams: TArray<IQuicNetStream>): IQuicNetConnection;
    procedure SetConnectPolicy(const APolicy: TQuicConnectPolicy);
    procedure SetHostResolver(const AResolver: IQuicHostResolver);
    function TryAccept(AWait: Boolean; ATimeoutMs: Int32;
      out AConnection: IQuicNetConnection): Boolean;
    procedure SetLimits(const ALimits: TQuicNetLimits);
    procedure Close(AGraceMs: Int32; AAbort: Boolean);
    function WaitVerdictsDone(ATimeoutMs: Int32): Boolean;
    function ActiveVerdicts: Int32;
    function PendingVerdicts: Int32;

    function TryOpenStreams(AConnection: TQuicNetConnectionState;
      ADirection: TQuicStreamDirection; ACount, ATimeoutMs: Int32;
      out AStreams: TArray<IQuicNetStream>): Boolean;
    function TryAcceptStream(AConnection: TQuicNetConnectionState; AWait: Boolean;
      ATimeoutMs: Int32; out AStream: IQuicNetStream): Boolean;
    function TryNextEvent(AConnection: TQuicNetConnectionState; AWait: Boolean;
      ATimeoutMs: Int32; out AEvent: TQuicConnectionEvent): Boolean;
    function WaitHandshake(AConnection: TQuicNetConnectionState;
      ATimeoutMs: Int32): Boolean;
    function InitiateKeyUpdate(AConnection: TQuicNetConnectionState): Boolean;
    function Info(AConnection: TQuicNetConnectionState): TQuicNetConnectionInfo;
    procedure CloseConnection(AConnection: TQuicNetConnectionState; AErrorCode: UInt64;
      const AReason: TBytes);
    function WaitClosed(AConnection: TQuicNetConnectionState; ATimeoutMs: Int32): Boolean;

    function MaxDatagramSize(AConnection: TQuicNetConnectionState): Int32;
    function SendDatagram(AConnection: TQuicNetConnectionState; const AData: TBytes;
      AOffset, ACount: Int32; AWait: Boolean; ATimeoutMs: Int32): TQuicDatagramSendResult;
    function TryReceiveDatagram(AConnection: TQuicNetConnectionState; AWait: Boolean;
      ATimeoutMs: Int32; out AData: TBytes): Boolean;

    function Read(AConnection: TQuicNetConnectionState; AStream: TQuicNetStreamState;
      var ARequest: TQuicNetRequest; const ADest: TBytes;
      AOffset, ACount, ATimeoutMs: Int32; AEarly: Boolean): Int32;
    function ReadToEnd(AConnection: TQuicNetConnectionState; AStream: TQuicNetStreamState;
      var ARequest: TQuicNetRequest; AMaxBytes, ATimeoutMs: Int32): TBytes;
    function Write(AConnection: TQuicNetConnectionState; AStream: TQuicNetStreamState;
      const AData: TBytes; AOffset, ACount, ATimeoutMs: Int32): Int32;
    procedure Finish(AConnection: TQuicNetConnectionState; AStream: TQuicNetStreamState);
    function WaitAcknowledged(AConnection: TQuicNetConnectionState;
      AStream: TQuicNetStreamState; ATimeoutMs: Int32): Boolean;
    procedure Reset(AConnection: TQuicNetConnectionState; AStream: TQuicNetStreamState;
      AErrorCode: UInt64);
    procedure StopSending(AConnection: TQuicNetConnectionState; AStream: TQuicNetStreamState;
      AErrorCode: UInt64);
    procedure SetPriority(AConnection: TQuicNetConnectionState; AStream: TQuicNetStreamState;
      AUrgency: Int32; AIncremental: Boolean);

    function OpenPath(AConnection: TQuicNetConnectionState;
      const ALocal: TQuicAddress): IQuicNetPath;
    function WaitPathValidated(AConnection: TQuicNetConnectionState; APath: TQuicNetPathState;
      ATimeoutMs: Int32): Boolean;
    procedure SwitchPath(AConnection: TQuicNetConnectionState; APath: TQuicNetPathState);
    procedure AbandonPath(AConnection: TQuicNetConnectionState; APath: TQuicNetPathState);
    function PathInfo(APath: TQuicNetPathState): TQuicNetPathInfo;

    procedure AddHandle(AConnection: TQuicNetConnectionState);
    procedure ReleaseConnectionHandle(AConnection: TQuicNetConnectionState;
      ARelease: TQuicNetRequest);
    procedure ReleaseChildHandle(AConnection: TQuicNetConnectionState;
      ARelease: TQuicNetRequest);
  end;

implementation

resourcestring
  SNoFamily = 'the address has no family';
  SPreferredHidden = 'a server on a wildcard address cannot offer the preferred address %s ' +
    'of the same port';
  SPreferredSocket = 'no socket for the preferred address %s: %s';
  SBadSpan = 'the data span is out of range';
  SBadCount = 'at least one byte must be asked for';
  SStreamTooLong = 'the stream carries more than %d bytes';
  SBadStreamCount = 'at least one stream must be asked for';
  SBadErrorCode = 'an error code is at most 2^62-1';
  SBadLimit = 'a limit is below its minimum';
  SOnIoThread = 'a call that would wait was made on the I/O thread';
  SNoSendPart = 'the stream has nothing to send';
  SBadUrgency = 'the urgency is not 0 to 7';
  SNotFinished = 'the stream was not finished';
  SSendReset = 'the send part of the stream was reset';
  SNoReceivePart = 'the stream has nothing to receive';
  SSecondReader = 'another thread is reading the stream';
  SSecondWriter = 'another thread is writing the stream';
  SNoCandidates = 'at least one address must be given';
  SBadPolicy = 'the connect policy is out of range';
  SNilResolver = 'the host resolver is nil';
  SReadTimeout = 'the read timed out';

type
  TQuicNetThread = class(TThread)
  strict private
  var
    FCore: TQuicNetCore;
    FEngine: TQuicNetEngine;
  protected
    procedure Execute; override;
  public
    constructor Create(ACore: TQuicNetCore; AEngine: TQuicNetEngine);
  end;

{ TQuicNetThread }

constructor TQuicNetThread.Create(ACore: TQuicNetCore; AEngine: TQuicNetEngine);
begin
  FCore := ACore;
  FEngine := AEngine;
  inherited Create(True);
end;

procedure TQuicNetThread.Execute;
var
  LCore: IQuicNetCore;
begin
  LCore := FCore;
  try
    try
      FEngine.Run;
    except
      FEngine.Fail;
    end;
    FEngine.RunExitRoutine;
  finally
    LCore := nil;
  end;
end;

{ TQuicNetCore }

constructor TQuicNetCore.Create;
begin
  inherited Create;
  FQueue := TQuicNetRequestQueue.Create;
  FQueue.HostResolver := TQuicSystemHostResolver.Create as IQuicHostResolver;
end;

destructor TQuicNetCore.Destroy;
begin
  // a thread that never ran; one that did was joined by the closer, or freed itself
  FThread.Free;
  FEngine.Free;
  FQueue.Free;
  inherited Destroy;
end;

class procedure TQuicNetCore.AddPreferred(const ASockets: IQuicDatagramSocketSet;
  const AEndpoint: IQuicEndpoint; const AMain: IQuicDatagramSocket;
  const APreferred: TQuicAddress);
var
  LSocket: IQuicDatagramSocket;
  LListen: TQuicAddress;
  LOptions: TQuicUdpSocketOptions;
begin
  if APreferred.Family = TQuicAddressFamily.None then
    Exit;
  // the endpoint sends no preferred_address it could not tell apart from this one
  LListen := AMain.LocalAddress;
  if TConnectionPaths.HidesPreferred(LListen, APreferred) then
    raise EQuicArgumentException.CreateResFmt(@SPreferredHidden,
      [APreferred.ToEndpointString]);
  // the address the server listens on
  if ASockets.IndexOf(APreferred) >= 0 then
    Exit;
  try
    // the options of the main socket; every connection holds the addresses of its peer in the
    // form of the first socket
    LOptions := TQuicUdpSocket.OptionsOf(AMain);
    LOptions.DualStack := False;
    LOptions.MapIpv4Peers := LListen.Family = TQuicAddressFamily.IPv6;
    LSocket := TQuicUdpSocket.Open(APreferred, LOptions);
    ASockets.Add(LSocket);
  except
    on E: EQuicNetException do
      raise EQuicNetException.CreateResFmt(@SPreferredSocket,
        [APreferred.ToEndpointString, E.Message]);
  end;
  LimitFragmenting(AEndpoint, LSocket.Capabilities);
end;

class procedure TQuicNetCore.LimitFragmenting(const AEndpoint: IQuicEndpoint;
  ACapabilities: TQuicDatagramSocketCapabilities);
begin
  // a family whose datagrams may be fragmented would make every probe for a larger datagram
  // pass (RFC 9000 14)
  if TQuicDatagramSocketCapability.MayFragmentIpv4 in ACapabilities then
    AEndpoint.LimitSendPayload(TQuicAddressFamily.IPv4, TQuicPathMtuSettings.MinPayload);
  if TQuicDatagramSocketCapability.MayFragmentIpv6 in ACapabilities then
    AEndpoint.LimitSendPayload(TQuicAddressFamily.IPv6, TQuicPathMtuSettings.MinPayload);
end;

procedure TQuicNetCore.Start(const AEndpointConfig: IQuicEndpointConfig;
  const AClientConfig: IQuicClientConfig; const AServerConfig: IQuicServerConfig;
  const ALocal: TQuicAddress; const AOptions: TQuicUdpSocketOptions;
  const ASocket: IQuicDatagramSocket; const AClock: IQuicMonotonicClock;
  const AResolver: IQuicPeerVerdictResolver);
var
  LEndpoint: IQuicEndpoint;
  LDriver: IQuicEndpointDriver;
  LSocket: IQuicDatagramSocket;
  LSockets: IQuicDatagramSocketSet;
  LClock: IQuicMonotonicClock;
  LEngine: TQuicNetEngine;
begin
  if AServerConfig = nil then
    LEndpoint := TQuicEndpoint.Open(AEndpointConfig)
  else
    LEndpoint := TQuicEndpoint.Open(AEndpointConfig, AServerConfig);
  LDriver := TQuicEndpointDriver.Open(LEndpoint);
  LSocket := ASocket;
  if LSocket = nil then
    LSocket := TQuicUdpSocket.Open(ALocal, AOptions);
  LimitFragmenting(LEndpoint, LSocket.Capabilities);
  LClock := AClock;
  if LClock = nil then
    LClock := TQuicSystemMonotonicClock.Create as IQuicMonotonicClock;
  if LSocket is TQuicUdpSocket then
    LSockets := TQuicUdpSocketSet.Create(LSocket) as IQuicDatagramSocketSet
  else
    LSockets := TQuicSingleSocketSet.Create(LSocket) as IQuicDatagramSocketSet;
  // a socket of another kind names its local addresses itself
  if (AServerConfig <> nil) and (LSocket is TQuicUdpSocket) then
  begin
    AddPreferred(LSockets, LEndpoint, LSocket, AServerConfig.PreferredAddressIpv4);
    AddPreferred(LSockets, LEndpoint, LSocket, AServerConfig.PreferredAddressIpv6);
  end;
  FPool := TQuicNetVerdictPool.Create(AResolver, LClock, LSockets) as IQuicNetVerdictPool;
  LEngine := TQuicNetEngine.Create(FQueue, LDriver, LSockets, LClock, AClientConfig, FPool);
  FEngine := LEngine;
  FFamily := FQueue.Local.Family;
  FDualStack := TQuicDatagramSocketCapability.DualStack in LSocket.Capabilities;
  FThread := TQuicNetThread.Create(Self, LEngine);
  // stored before the thread runs, as every comparison with it relies on
  FThreadId := FThread.ThreadID;
  LEngine.ThreadId := FThreadId;
  FQueue.Sockets := LSockets;
  FStarted := True;
  try
    FThread.Start;
  except
    FStarted := False;
    FQueue.Sockets := nil;
    raise;
  end;
end;

procedure TQuicNetCore.ReleaseOwner(AGraceMs: Int32);
var
  LThread: TThread;
begin
  if not FStarted then
    Exit;
  if not OnIoThread then
  begin
    Close(AGraceMs, False);
    Exit;
  end;
  // an injected object held the owner and let it go on the I/O thread, which cannot join
  // itself: it closes without a grace once the call under way has returned, and frees itself
  FQueue.Enter;
  try
    if FQueue.HasCloser then
      Exit;
    FQueue.HasCloser := True;
    FQueue.Closer := FThreadId;
    FQueue.Abortive := True;
    FQueue.Closing := True;
  finally
    FQueue.Leave;
  end;
  // no worker wakes the sockets from here on
  FPool.Shut;
  LThread := FThread;
  FThread := nil;
  LThread.FreeOnTerminate := True;
end;

class procedure TQuicNetCore.CheckSpan(const AData: TBytes; AOffset, ACount: Int32);
begin
  if (AOffset < 0) or (ACount < 0) or (Int64(AOffset) + ACount > System.Length(AData)) then
    raise EQuicArgumentException.CreateRes(@SBadSpan);
end;

class procedure TQuicNetCore.CheckErrorCode(ACode: UInt64);
begin
  if ACode > TQuicVarInt.MaxValue then
    raise EQuicArgumentException.CreateRes(@SBadErrorCode);
end;

function TQuicNetCore.FitCandidates(
  const ACandidates: TArray<TQuicAddress>): TArray<TQuicAddress>;
var
  LI, LCount: Int32;
  LLocal: TQuicAddress;
begin
  Result := TQuicConnectSteps.ForSocket(ACandidates, FFamily, FDualStack);
  // an IPv6 client that moved to an address of one IP version sends to hosts of that version
  // alone
  LLocal := LocalAddress;
  if (FFamily <> TQuicAddressFamily.IPv6) or TQuicSocketAddress.IsWildcardIPv6(LLocal) then
    Exit;
  LCount := 0;
  for LI := 0 to High(Result) do
    if Result[LI].IsIpv4 = LLocal.IsIpv4 then
    begin
      Result[LCount] := Result[LI];
      Inc(LCount);
    end;
  SetLength(Result, LCount);
end;

function TQuicNetCore.OnIoThread: Boolean;
begin
  if not FStarted or (TThread.CurrentThread.ThreadID <> FThreadId) then
    Exit(False);
  // the system gives the ID of an ended thread to new ones
  FQueue.Enter;
  try
    Result := not FQueue.IoEnded;
  finally
    FQueue.Leave;
  end;
end;

procedure TQuicNetCore.CheckMayWait;
begin
  if OnIoThread then
    raise EQuicInvalidOperationException.CreateRes(@SOnIoThread);
end;

procedure TQuicNetCore.CheckConnection(AConnection: TQuicNetConnectionState);
var
  LFailure: TQuicNetFailure;
begin
  if not AConnection.Lost then
    Exit;
  LFailure := Default(TQuicNetFailure);
  LFailure.Kind := TQuicNetFailureKind.ConnectionLost;
  LFailure.Error := AConnection.LostError;
  LFailure.Check;
end;

procedure TQuicNetCore.CheckEpoch(AConnection: TQuicNetConnectionState;
  AStream: TQuicNetStreamState);
var
  LFailure: TQuicNetFailure;
begin
  if AStream.Epoch >= AConnection.EarlyEpoch then
    Exit;
  LFailure := Default(TQuicNetFailure);
  LFailure.Kind := TQuicNetFailureKind.EarlyDataRejected;
  LFailure.Check;
end;

procedure TQuicNetCore.CheckWritable(AConnection: TQuicNetConnectionState;
  AStream: TQuicNetStreamState);
var
  LFailure: TQuicNetFailure;
begin
  LFailure := Default(TQuicNetFailure);
  if AStream.SendEnded then
  begin
    LFailure.Kind := TQuicNetFailureKind.SendEnded;
    LFailure.Check;
  end;
  FQueue.CheckOpen;
  CheckEpoch(AConnection, AStream);
  CheckConnection(AConnection);
  if AStream.StoppedByPeer then
  begin
    LFailure.Kind := TQuicNetFailureKind.StreamStopped;
    LFailure.Code := AStream.StopCode;
    LFailure.Check;
  end;
end;

function TQuicNetCore.Await(var ARequest: TQuicNetRequest; ADeadline: Int64): Boolean;
var
  LOverdue: Boolean;
begin
  LOverdue := False;
  repeat
    if LOverdue then
      ARequest.Signal.WaitFor(INFINITE)
    else
      ARequest.Signal.WaitFor(TQuicNetDeadline.WaitMs(ADeadline));
    FQueue.Enter;
    try
      // what is done counts, however late
      if ARequest.State = TQuicNetRequestState.Done then
        Exit(True);
      if TQuicNetDeadline.Expired(ADeadline) then
      begin
        if ARequest.State = TQuicNetRequestState.Pending then
        begin
          ARequest.State := TQuicNetRequestState.Abandoned;
          // the buffer of a read is let go: nothing is written into it from here on
          if ARequest.Kind in [TQuicNetRequestKind.Read, TQuicNetRequestKind.ReadEarlyData] then
            ARequest.Data := nil;
          // the I/O thread's from here on: its caller never touches it again
          ARequest := nil;
          Exit(False);
        end;
        // a core call is under way, which never blocks: wait for its end
        ARequest.Overdue := True;
        ARequest.Signal.ResetEvent;
        LOverdue := True;
      end;
    finally
      FQueue.Leave;
    end;
  until False;
end;

procedure TQuicNetCore.Pause(var AWaiter: TEvent; ADeadline: Int64);
begin
  // the first time only makes the waiter; the caller then looks again and lists it
  if AWaiter = nil then
    AWaiter := TEvent.Create(nil, True, False, '')
  else
    AWaiter.WaitFor(TQuicNetDeadline.WaitMs(ADeadline));
end;

function TQuicNetCore.LocalAddress: TQuicAddress;
begin
  FQueue.Enter;
  try
    Result := FQueue.Local;
  finally
    FQueue.Leave;
  end;
end;

procedure TQuicNetCore.PostGiveUp(ASerial: UInt64);
var
  LRelease: TQuicNetRequest;
begin
  LRelease := TQuicNetRequest.GiveUp(ASerial);
  try
    FQueue.Enter;
    try
      // the connection that was made is closed, with application error 0; a closing owner
      // closes every connection itself
      if not FQueue.Closing then
      begin
        FQueue.Post(LRelease);
        LRelease := nil;
      end;
    finally
      FQueue.Leave;
    end;
  finally
    LRelease.Free;
  end;
end;

function TQuicNetCore.Establish(const ARemote: TQuicAddress; const AServerName: string;
  const AEarly: TArray<TQuicNetEarlyStream>; AAttempt: Boolean;
  ATimeoutMs: Int32): TQuicNetRequest;
begin
  Result := EstablishBy(ARemote, AServerName, AEarly, AAttempt,
    TQuicNetDeadline.After(ATimeoutMs));
end;

function TQuicNetCore.EstablishBy(const ARemote: TQuicAddress; const AServerName: string;
  const AEarly: TArray<TQuicNetEarlyStream>; AAttempt: Boolean;
  ADeadline: Int64): TQuicNetRequest;
var
  LRequest: TQuicNetRequest;
  LTimeout: TQuicNetFailure;
  LSerial: UInt64;
begin
  if ARemote.Family = TQuicAddressFamily.None then
    raise EQuicArgumentException.CreateRes(@SNoFamily);
  CheckMayWait;
  // the caller's until posted, and again once Done
  LRequest := TQuicNetRequest.Create(TQuicNetRequestKind.Connect, True);
  try
    LRequest.Remote := ARemote;
    LRequest.ServerName := AServerName;
    LRequest.Early := AAttempt;
    LRequest.EarlyStreams := AEarly;
    FQueue.Enter;
    try
      FQueue.CheckOpen;
      LSerial := FQueue.NewSerial;
      LRequest.Serial := LSerial;
      FQueue.Post(LRequest);
    finally
      FQueue.Leave;
    end;
    if not Await(LRequest, ADeadline) then
    begin
      PostGiveUp(LSerial);
      LTimeout := Default(TQuicNetFailure);
      LTimeout.Kind := TQuicNetFailureKind.HandshakeTimeout;
      LTimeout.Check;
    end;
    LRequest.Failure.Check;
    Result := LRequest;
    LRequest := nil;
  finally
    LRequest.Free;
  end;
end;

function TQuicNetCore.EstablishPlan(const ACandidates: TArray<TQuicAddress>;
  const AServerName: string; const APolicy: TQuicConnectPolicy;
  ADeadline: Int64): TQuicNetRequest;
var
  LRequest: TQuicNetRequest;
  LTimeout: TQuicNetFailure;
  LSerial: UInt64;
  LLeft: Int64;
begin
  CheckMayWait;
  LRequest := TQuicNetRequest.Create(TQuicNetRequestKind.ConnectPlan, True);
  try
    LRequest.Candidates := ACandidates;
    LRequest.ServerName := AServerName;
    LRequest.Mode := APolicy.Mode;
    LRequest.AttemptDelayUs := Int64(APolicy.AttemptDelayMs) * 1000;
    LRequest.BudgetUs := -1;
    if ADeadline >= 0 then
    begin
      LLeft := ADeadline - TQuicSystemTime.MonotonicMicros;
      if LLeft < 0 then
        LLeft := 0;
      LRequest.BudgetUs := LLeft;
    end;
    FQueue.Enter;
    try
      FQueue.CheckOpen;
      LSerial := FQueue.NewSerial;
      LRequest.Serial := LSerial;
      FQueue.Post(LRequest);
    finally
      FQueue.Leave;
    end;
    if not Await(LRequest, ADeadline) then
    begin
      PostGiveUp(LSerial);
      LTimeout := Default(TQuicNetFailure);
      LTimeout.Kind := TQuicNetFailureKind.HandshakeTimeout;
      LTimeout.Check;
    end;
    LRequest.Failure.Check;
    Result := LRequest;
    LRequest := nil;
  finally
    LRequest.Free;
  end;
end;

function TQuicNetCore.CurrentPolicy: TQuicConnectPolicy;
begin
  FQueue.Enter;
  try
    FQueue.CheckOpen;
    Result := FQueue.ConnectPolicy;
  finally
    FQueue.Leave;
  end;
end;

function TQuicNetCore.ResolveHost(const AHost: string; APort: UInt16;
  ADeadline: Int64): TArray<TQuicAddress>;
var
  LResolver: IQuicHostResolver;
  LAll: TArray<TQuicAddress>;
  LError: TQuicResolveError;
  LLeftMs: Cardinal;
  LTimeout: TQuicNetFailure;
begin
  FQueue.Enter;
  try
    FQueue.CheckOpen;
    LResolver := FQueue.HostResolver;
  finally
    FQueue.Leave;
  end;
  // zero is no bound, which only a connect without a budget gives
  LLeftMs := 0;
  if ADeadline >= 0 then
  begin
    LLeftMs := TQuicNetDeadline.WaitMs(ADeadline);
    if LLeftMs = 0 then
      LLeftMs := 1;
  end;
  if not TQuicConnectSteps.TryResolve(AHost, APort, Int32(LLeftMs), LResolver, LAll,
    LError) then
    raise EQuicNetResolveFailed.Create(LError, AHost);
  Result := FitCandidates(TQuicConnectSteps.Interleave(LAll));
  if Result = nil then
    raise EQuicNetResolveFailed.CreateUnreachable(AHost);
  if TQuicNetDeadline.Expired(ADeadline) then
  begin
    LTimeout := Default(TQuicNetFailure);
    LTimeout.Kind := TQuicNetFailureKind.HandshakeTimeout;
    LTimeout.Check;
  end;
end;

function TQuicNetCore.ConnectTo(const ACandidates: TArray<TQuicAddress>;
  const AServerName: string; const APolicy: TQuicConnectPolicy;
  ADeadline: Int64): IQuicNetConnection;
var
  LRequest: TQuicNetRequest;
begin
  if (APolicy.Mode = TQuicConnectMode.First) or (System.Length(ACandidates) = 1) then
    LRequest := EstablishBy(ACandidates[0], AServerName, nil, False, ADeadline)
  else
    LRequest := EstablishPlan(ACandidates, AServerName, APolicy, ADeadline);
  try
    Result := TQuicNetConnection.Create(Self, LRequest.Connection);
  finally
    LRequest.Free;
  end;
end;

function TQuicNetCore.Connect(const ARemote: TQuicAddress; const AServerName: string;
  ATimeoutMs: Int32): IQuicNetConnection;
var
  LRequest: TQuicNetRequest;
begin
  LRequest := Establish(ARemote, AServerName, nil, False, ATimeoutMs);
  try
    Result := TQuicNetConnection.Create(Self, LRequest.Connection);
  finally
    LRequest.Free;
  end;
end;

function TQuicNetCore.ConnectHost(const AHost: string; APort: UInt16;
  ATimeoutMs: Int32): IQuicNetConnection;
var
  LDeadline: Int64;
  LPolicy: TQuicConnectPolicy;
  LCandidates: TArray<TQuicAddress>;
begin
  CheckMayWait;
  LDeadline := TQuicNetDeadline.After(ATimeoutMs);
  LPolicy := CurrentPolicy;
  LCandidates := ResolveHost(AHost, APort, LDeadline);
  Result := ConnectTo(LCandidates, TQuicHostNames.ServerName(AHost), LPolicy, LDeadline);
end;

function TQuicNetCore.ConnectCandidates(const ACandidates: TArray<TQuicAddress>;
  const AServerName: string; ATimeoutMs: Int32): IQuicNetConnection;
var
  LDeadline: Int64;
  LPolicy: TQuicConnectPolicy;
  LFit: TArray<TQuicAddress>;
  LI: Int32;
begin
  CheckMayWait;
  LDeadline := TQuicNetDeadline.After(ATimeoutMs);
  if System.Length(ACandidates) = 0 then
    raise EQuicArgumentException.CreateRes(@SNoCandidates);
  for LI := 0 to High(ACandidates) do
    if ACandidates[LI].Family = TQuicAddressFamily.None then
      raise EQuicArgumentException.CreateRes(@SNoFamily);
  LPolicy := CurrentPolicy;
  LFit := FitCandidates(ACandidates);
  if LFit = nil then
    raise EQuicNetResolveFailed.CreateUnreachable(AServerName);
  Result := ConnectTo(LFit, AServerName, LPolicy, LDeadline);
end;

function TQuicNetCore.ConnectEarlyBy(const ARemote: TQuicAddress; const AServerName: string;
  const AEarly: TArray<TQuicNetEarlyStream>; AAttempt: Boolean; ADeadline: Int64;
  out AStreams: TArray<IQuicNetStream>): IQuicNetConnection;
var
  LRequest: TQuicNetRequest;
  LEarly: TArray<TQuicNetEarlyStream>;
  LI: Int32;
begin
  AStreams := nil;
  // the request keeps its own copy of the caller's bytes
  SetLength(LEarly, System.Length(AEarly));
  for LI := 0 to High(AEarly) do
  begin
    LEarly[LI] := AEarly[LI];
    LEarly[LI].Data := System.Copy(AEarly[LI].Data);
  end;
  LRequest := EstablishBy(ARemote, AServerName, LEarly, AAttempt, ADeadline);
  try
    Result := TQuicNetConnection.Create(Self, LRequest.Connection);
    SetLength(AStreams, System.Length(LRequest.Opened));
    for LI := 0 to High(LRequest.Opened) do
      AStreams[LI] := TQuicNetStream.Create(Self, LRequest.Connection, LRequest.Opened[LI]);
  finally
    LRequest.Free;
  end;
end;

function TQuicNetCore.ConnectEarly(const ARemote: TQuicAddress; const AServerName: string;
  const AEarly: TArray<TQuicNetEarlyStream>; ATimeoutMs: Int32;
  out AStreams: TArray<IQuicNetStream>): IQuicNetConnection;
begin
  Result := ConnectEarlyBy(ARemote, AServerName, AEarly, True,
    TQuicNetDeadline.After(ATimeoutMs), AStreams);
end;

function TQuicNetCore.ConnectEarlyHost(const AHost: string; APort: UInt16;
  const AEarly: TArray<TQuicNetEarlyStream>; ATimeoutMs: Int32;
  out AStreams: TArray<IQuicNetStream>): IQuicNetConnection;
var
  LDeadline, LAttemptEnds, LLeftUs, LSliceUs: Int64;
  LCandidates: TArray<TQuicAddress>;
  LServerName: string;
  LFirst: TQuicNetFailure;
  LI: Int32;
begin
  Result := nil;
  AStreams := nil;
  CheckMayWait;
  LDeadline := TQuicNetDeadline.After(ATimeoutMs);
  LCandidates := ResolveHost(AHost, APort, LDeadline);
  LServerName := TQuicHostNames.ServerName(AHost);
  // only the first address gets the early data in 0-RTT, which a second connection would
  // replay; when an attempt fails or uses up its share of the time, the next addresses are
  // tried one after the other, and the streams open once their handshake completes (RFC 8305 5)
  LFirst := Default(TQuicNetFailure);
  for LI := 0 to High(LCandidates) do
  begin
    LAttemptEnds := LDeadline;
    if (LI < High(LCandidates)) and (LDeadline >= 0) then
    begin
      LLeftUs := LDeadline - TQuicSystemTime.MonotonicMicros;
      if LLeftUs < 0 then
        LLeftUs := 0;
      LSliceUs := TQuicConnectSteps.SerialSliceUs(LLeftUs, System.Length(LCandidates) - LI);
      LAttemptEnds := TQuicSystemTime.MonotonicMicros + LSliceUs;
    end;
    try
      Exit(ConnectEarlyBy(LCandidates[LI], LServerName, AEarly, LI = 0, LAttemptEnds,
        AStreams));
    except
      on EQuicNetHandshakeTimeout do
      begin
        // the last address has all that was left: the budget is spent
        if LI = High(LCandidates) then
          raise;
        if LFirst.Kind = TQuicNetFailureKind.None then
          LFirst.Kind := TQuicNetFailureKind.HandshakeTimeout;
      end;
      on E: EQuicNetConnectionLost do
      begin
        if TQuicConnectSteps.IsCertificateFailure(E.Error) then
          raise;
        if LFirst.Kind = TQuicNetFailureKind.None then
        begin
          LFirst.Kind := TQuicNetFailureKind.ConnectionLost;
          LFirst.Error := E.Error;
        end;
      end;
    end;
  end;
  // every address failed: the first failure is the answer
  LFirst.Check;
end;

function TQuicNetCore.TryAccept(AWait: Boolean; ATimeoutMs: Int32;
  out AConnection: IQuicNetConnection): Boolean;
var
  LWaiter: TEvent;
  LDeadline: Int64;
  LListed: Boolean;
  LState: TQuicNetConnectionState;
begin
  AConnection := nil;
  if AWait then
    CheckMayWait;
  LDeadline := TQuicNetDeadline.After(ATimeoutMs);
  LWaiter := nil;
  LListed := False;
  try
    repeat
      FQueue.Enter;
      try
        if LListed then
          FQueue.AcceptWaiters.Remove(LWaiter);
        LListed := False;
        FQueue.CheckOpen;
        if FQueue.AcceptQueue.Count > 0 then
        begin
          LState := FQueue.AcceptQueue[0];
          FQueue.AcceptQueue.Delete(0);
          // a queued connection counts against the backlog until it is taken
          Dec(FQueue.PendingAccepts);
          Break;
        end;
        if not AWait or TQuicNetDeadline.Expired(LDeadline) then
          Exit(False);
        if LWaiter <> nil then
        begin
          LWaiter.ResetEvent;
          FQueue.AcceptWaiters.Add(LWaiter);
          LListed := True;
        end;
      finally
        FQueue.Leave;
      end;
      Pause(LWaiter, LDeadline);
    until False;
  finally
    LWaiter.Free;
  end;
  AConnection := TQuicNetConnection.Create(Self, LState);
  Result := True;
end;

procedure TQuicNetCore.SetLimits(const ALimits: TQuicNetLimits);
begin
  if (ALimits.MaxPendingEvents < 1) or (ALimits.AcceptBacklog < 1) or
    (ALimits.MaxUnsentPerStream < 1) or (ALimits.MaxConcurrentVerdicts < 1) or
    (ALimits.MaxPendingVerdicts < 0) or (ALimits.HandshakeTimeoutMs < 0) or
    (ALimits.MaxUnsentDatagramBytes < TQuicNetLimits.MinDatagramBytes) or
    (ALimits.MaxReceivedDatagramBytes < TQuicNetLimits.MinDatagramBytes) then
    raise EQuicArgumentException.CreateRes(@SBadLimit);
  FQueue.Enter;
  try
    FQueue.CheckOpen;
    FQueue.Limits := ALimits;
  finally
    FQueue.Leave;
  end;
end;

procedure TQuicNetCore.SetConnectPolicy(const APolicy: TQuicConnectPolicy);
begin
  if (Ord(APolicy.Mode) < Ord(Low(TQuicConnectMode))) or
    (Ord(APolicy.Mode) > Ord(High(TQuicConnectMode))) or
    (APolicy.AttemptDelayMs < TQuicConnectPolicy.MinAttemptDelayMs) or
    (APolicy.AttemptDelayMs > TQuicConnectPolicy.MaxAttemptDelayMs) then
    raise EQuicArgumentException.CreateRes(@SBadPolicy);
  FQueue.Enter;
  try
    FQueue.CheckOpen;
    FQueue.ConnectPolicy := APolicy;
  finally
    FQueue.Leave;
  end;
end;

procedure TQuicNetCore.SetHostResolver(const AResolver: IQuicHostResolver);
begin
  if AResolver = nil then
    raise EQuicArgumentException.CreateRes(@SNilResolver);
  FQueue.Enter;
  try
    FQueue.CheckOpen;
    FQueue.HostResolver := AResolver;
  finally
    FQueue.Leave;
  end;
end;

procedure TQuicNetCore.Close(AGraceMs: Int32; AAbort: Boolean);
var
  LOwn, LUntil: Int64;
  LLater: Boolean;
  LSockets: IQuicDatagramSocketSet;
  LOnWorker: Boolean;
begin
  CheckMayWait;
  if not FStarted then
    Exit;
  // the pool has a lock of its own: not asked under the owner lock
  LOnWorker := FPool.IsWorker(TThread.CurrentThread.ThreadID);
  LOwn := -1;
  if not AAbort then
    LOwn := TQuicNetDeadline.After(AGraceMs);
  LUntil := LOwn;
  FQueue.Enter;
  try
    LLater := FQueue.HasCloser;
    if LLater then
    begin
      // the close under way may be waiting for this very worker
      if LOnWorker then
        Exit;
      // a later abort waits no longer than the close under way
      if AAbort and FQueue.HasDeadline then
        LUntil := FQueue.Deadline;
      // a graceful close under way ends at once
      if AAbort and not FQueue.Abortive then
      begin
        FQueue.Abortive := True;
        if FQueue.Sockets <> nil then
          try
            FQueue.Sockets.Wake;
          except
            // the loop sees Abortive at its next wake, at most TQuicEventLoop.MaxWait later
          end;
      end;
    end
    else
    begin
      FQueue.HasCloser := True;
      FQueue.Closer := TThread.CurrentThread.ThreadID;
      FQueue.Abortive := AAbort;
      FQueue.HasDeadline := LOwn >= 0;
      FQueue.Deadline := LOwn;
      if not FQueue.Closing then
      begin
        FQueue.Closing := True;
        // the last wake
        if FQueue.Sockets <> nil then
          try
            FQueue.Sockets.Wake;
          except
            // the loop sees Closing at its next wake, at most TQuicEventLoop.MaxWait later
          end;
      end;
    end;
  finally
    FQueue.Leave;
  end;
  // no worker wakes the sockets from here on
  FPool.Shut;
  if LLater then
  begin
    // an abort waits for the end of the loop, not for the verdict workers the close under way
    // may still wait for
    if AAbort then
      FQueue.LoopEnded.WaitFor(TQuicNetDeadline.WaitMs(LUntil))
    else
      FQueue.Closed.WaitFor(TQuicNetDeadline.WaitMs(LUntil));
    Exit;
  end;
  // WaitFor waits on the thread itself; freeing alone may not
  FThread.WaitFor;
  FreeAndNil(FThread);
  // taken from the queue first, so that no later Abort wakes a set being closed
  FQueue.Enter;
  try
    LSockets := FQueue.Sockets;
    FQueue.Sockets := nil;
  finally
    FQueue.Leave;
  end;
  if LSockets <> nil then
    try
      LSockets.Close;
    except
      // a socket that failed
    end;
  LSockets := nil;
  FQueue.LoopEnded.SetEvent;
  // a worker still in its resolver at the deadline is left to end by itself; without a grace
  // the wait has no bound, and an abort waits for none
  if not AAbort then
    FPool.AwaitWorkers(LOwn);
  FQueue.Closed.SetEvent;
end;

function TQuicNetCore.WaitVerdictsDone(ATimeoutMs: Int32): Boolean;
var
  LHasCloser: Boolean;
begin
  CheckMayWait;
  FQueue.Enter;
  try
    LHasCloser := FQueue.HasCloser;
  finally
    FQueue.Leave;
  end;
  // before a close the workers stay; and a worker cannot see itself gone
  if not LHasCloser or FPool.IsWorker(TThread.CurrentThread.ThreadID) then
    Exit(False);
  Result := FPool.AwaitWorkers(TQuicNetDeadline.After(ATimeoutMs));
end;

function TQuicNetCore.ActiveVerdicts: Int32;
begin
  Result := FPool.Occupied;
end;

function TQuicNetCore.PendingVerdicts: Int32;
begin
  Result := FPool.Queued;
end;

function TQuicNetCore.TryOpenStreams(AConnection: TQuicNetConnectionState;
  ADirection: TQuicStreamDirection; ACount, ATimeoutMs: Int32;
  out AStreams: TArray<IQuicNetStream>): Boolean;
var
  LRequest: TQuicNetRequest;
  LDeadline: Int64;
  LI: Int32;
begin
  AStreams := nil;
  if ACount < 1 then
    raise EQuicArgumentException.CreateRes(@SBadStreamCount);
  CheckMayWait;
  LDeadline := TQuicNetDeadline.After(ATimeoutMs);
  LRequest := TQuicNetRequest.Create(TQuicNetRequestKind.OpenStream, True);
  try
    LRequest.Direction := ADirection;
    LRequest.OpenCount := ACount;
    FQueue.Enter;
    try
      FQueue.CheckOpen;
      CheckConnection(AConnection);
      LRequest.Serial := AConnection.Serial;
      FQueue.Post(LRequest);
    finally
      FQueue.Leave;
    end;
    if not Await(LRequest, LDeadline) then
      Exit(False);
    LRequest.Failure.Check;
    SetLength(AStreams, Length(LRequest.Opened));
    for LI := 0 to High(LRequest.Opened) do
      AStreams[LI] := TQuicNetStream.Create(Self, AConnection, LRequest.Opened[LI]);
    Result := True;
  finally
    LRequest.Free;
  end;
end;

function TQuicNetCore.TryAcceptStream(AConnection: TQuicNetConnectionState; AWait: Boolean;
  ATimeoutMs: Int32; out AStream: IQuicNetStream): Boolean;
var
  LWaiter: TEvent;
  LDeadline: Int64;
  LListed, LResume: Boolean;
  LStream: TQuicNetStreamState;
begin
  AStream := nil;
  if AWait then
    CheckMayWait;
  LDeadline := TQuicNetDeadline.After(ATimeoutMs);
  LWaiter := nil;
  LListed := False;
  try
    repeat
      FQueue.Enter;
      try
        if LListed then
          AConnection.Waiters.Remove(LWaiter);
        LListed := False;
        FQueue.CheckOpen;
        if AConnection.LostError.Kind = TQuicConnectionErrorKind.ApplicationLocal then
          CheckConnection(AConnection);
        if AConnection.TakeAccepted(LStream, LResume) then
        begin
          // room for the streams the I/O thread left in the core
          if LResume then
            PostTakeStreams(AConnection);
          Break;
        end;
        CheckConnection(AConnection);
        if not AWait or TQuicNetDeadline.Expired(LDeadline) then
          Exit(False);
        if LWaiter <> nil then
        begin
          LWaiter.ResetEvent;
          AConnection.Waiters.Add(LWaiter);
          LListed := True;
        end;
      finally
        FQueue.Leave;
      end;
      Pause(LWaiter, LDeadline);
    until False;
  finally
    LWaiter.Free;
  end;
  AStream := TQuicNetStream.Create(Self, AConnection, LStream);
  Result := True;
end;

function TQuicNetCore.TryNextEvent(AConnection: TQuicNetConnectionState; AWait: Boolean;
  ATimeoutMs: Int32; out AEvent: TQuicConnectionEvent): Boolean;
var
  LWaiter: TEvent;
  LDeadline: Int64;
  LListed: Boolean;
begin
  AEvent := Default(TQuicConnectionEvent);
  if AWait then
    CheckMayWait;
  LDeadline := TQuicNetDeadline.After(ATimeoutMs);
  LWaiter := nil;
  LListed := False;
  try
    repeat
      FQueue.Enter;
      try
        if LListed then
          AConnection.Waiters.Remove(LWaiter);
        LListed := False;
        FQueue.CheckOpen;
        if AConnection.TryDequeue(AEvent) then
        begin
          AEvent.Error.Reason := System.Copy(AEvent.Error.Reason);
          Exit(True);
        end;
        // nothing more comes of a connection that is closed
        if not AWait or AConnection.Lost or TQuicNetDeadline.Expired(LDeadline) then
          Exit(False);
        if LWaiter <> nil then
        begin
          LWaiter.ResetEvent;
          AConnection.Waiters.Add(LWaiter);
          LListed := True;
        end;
      finally
        FQueue.Leave;
      end;
      Pause(LWaiter, LDeadline);
    until False;
  finally
    LWaiter.Free;
  end;
end;

function TQuicNetCore.WaitHandshake(AConnection: TQuicNetConnectionState;
  ATimeoutMs: Int32): Boolean;
var
  LWaiter: TEvent;
  LDeadline: Int64;
  LListed: Boolean;
begin
  CheckMayWait;
  LDeadline := TQuicNetDeadline.After(ATimeoutMs);
  LWaiter := nil;
  LListed := False;
  try
    repeat
      FQueue.Enter;
      try
        if LListed then
          AConnection.Waiters.Remove(LWaiter);
        LListed := False;
        FQueue.CheckOpen;
        if AConnection.LostError.Kind = TQuicConnectionErrorKind.ApplicationLocal then
          CheckConnection(AConnection);
        if AConnection.HandshakeDone then
          Exit(True);
        CheckConnection(AConnection);
        if TQuicNetDeadline.Expired(LDeadline) then
          Exit(False);
        if LWaiter <> nil then
        begin
          LWaiter.ResetEvent;
          AConnection.Waiters.Add(LWaiter);
          LListed := True;
        end;
      finally
        FQueue.Leave;
      end;
      Pause(LWaiter, LDeadline);
    until False;
  finally
    LWaiter.Free;
  end;
end;

function TQuicNetCore.InitiateKeyUpdate(AConnection: TQuicNetConnectionState): Boolean;
var
  LRequest: TQuicNetRequest;
begin
  CheckMayWait;
  LRequest := TQuicNetRequest.Create(TQuicNetRequestKind.InitiateKeyUpdate, True);
  try
    FQueue.Enter;
    try
      FQueue.CheckOpen;
      CheckConnection(AConnection);
      LRequest.Serial := AConnection.Serial;
      FQueue.Post(LRequest);
    finally
      FQueue.Leave;
    end;
    // waits for the I/O thread alone, never for the peer, so it is never given up
    Await(LRequest, -1);
    LRequest.Failure.Check;
    Result := LRequest.Updated;
  finally
    LRequest.Free;
  end;
end;

function TQuicNetCore.Rebind(const ALocal: TQuicAddress;
  AImmediate: Boolean): TQuicAddress;
var
  LRequest: TQuicNetRequest;
begin
  if ALocal.Family = TQuicAddressFamily.None then
    raise EQuicArgumentException.CreateRes(@SNoFamily);
  CheckMayWait;
  LRequest := TQuicNetRequest.Create(TQuicNetRequestKind.Rebind, True);
  try
    LRequest.Local := ALocal;
    LRequest.Immediate := AImmediate;
    FQueue.Enter;
    try
      FQueue.CheckOpen;
      FQueue.Post(LRequest);
    finally
      FQueue.Leave;
    end;
    // waits for the I/O thread alone, so it is never given up
    Await(LRequest, -1);
    LRequest.Failure.Check;
    Result := LRequest.Local;
  finally
    LRequest.Free;
  end;
end;

function TQuicNetCore.OpenPath(AConnection: TQuicNetConnectionState;
  const ALocal: TQuicAddress): IQuicNetPath;
var
  LRequest: TQuicNetRequest;
begin
  if ALocal.Family = TQuicAddressFamily.None then
    raise EQuicArgumentException.CreateRes(@SNoFamily);
  CheckMayWait;
  LRequest := TQuicNetRequest.Create(TQuicNetRequestKind.OpenPath, True);
  try
    LRequest.Local := ALocal;
    FQueue.Enter;
    try
      FQueue.CheckOpen;
      CheckConnection(AConnection);
      LRequest.Serial := AConnection.Serial;
      FQueue.Post(LRequest);
    finally
      FQueue.Leave;
    end;
    // waits for the I/O thread alone, so it is never given up
    Await(LRequest, -1);
    LRequest.Failure.Check;
    Result := TQuicNetPath.Create(Self, AConnection, LRequest.Path);
  finally
    LRequest.Free;
  end;
end;

function TQuicNetCore.WaitPathValidated(AConnection: TQuicNetConnectionState;
  APath: TQuicNetPathState; ATimeoutMs: Int32): Boolean;
var
  LWaiter: TEvent;
  LDeadline: Int64;
  LListed: Boolean;
begin
  CheckMayWait;
  LDeadline := TQuicNetDeadline.After(ATimeoutMs);
  LWaiter := nil;
  LListed := False;
  try
    repeat
      FQueue.Enter;
      try
        if LListed then
          AConnection.Waiters.Remove(LWaiter);
        LListed := False;
        FQueue.CheckOpen;
        if APath.Validated then
          Exit(True);
        CheckConnection(AConnection);
        if APath.Failed or not APath.Info.Held or TQuicNetDeadline.Expired(LDeadline) then
          Exit(False);
        if LWaiter <> nil then
        begin
          LWaiter.ResetEvent;
          AConnection.Waiters.Add(LWaiter);
          LListed := True;
        end;
      finally
        FQueue.Leave;
      end;
      Pause(LWaiter, LDeadline);
    until False;
  finally
    LWaiter.Free;
  end;
end;

procedure TQuicNetCore.SwitchPath(AConnection: TQuicNetConnectionState;
  APath: TQuicNetPathState);
var
  LRequest: TQuicNetRequest;
begin
  CheckMayWait;
  LRequest := TQuicNetRequest.Create(TQuicNetRequestKind.SwitchPath, True);
  try
    LRequest.Path := APath;
    FQueue.Enter;
    try
      FQueue.CheckOpen;
      CheckConnection(AConnection);
      LRequest.Serial := AConnection.Serial;
      FQueue.Post(LRequest);
    finally
      FQueue.Leave;
    end;
    // waits for the I/O thread alone, so it is never given up
    Await(LRequest, -1);
    LRequest.Failure.Check;
  finally
    LRequest.Free;
  end;
end;

procedure TQuicNetCore.AbandonPath(AConnection: TQuicNetConnectionState;
  APath: TQuicNetPathState);
var
  LRequest: TQuicNetRequest;
begin
  FQueue.Enter;
  try
    if IsGone(AConnection) then
      Exit;
    LRequest := TQuicNetRequest.Create(TQuicNetRequestKind.AbandonPath, False);
    LRequest.Serial := AConnection.Serial;
    LRequest.Path := APath;
    FQueue.Post(LRequest);
  finally
    FQueue.Leave;
  end;
end;

function TQuicNetCore.PathInfo(APath: TQuicNetPathState): TQuicNetPathInfo;
begin
  FQueue.Enter;
  try
    Result := APath.Info;
  finally
    FQueue.Leave;
  end;
end;

function TQuicNetCore.Info(AConnection: TQuicNetConnectionState): TQuicNetConnectionInfo;
begin
  FQueue.Enter;
  try
    Result.Connection := AConnection.Info;
    Result.State := AConnection.State;
    // a failure of the owner is what its calls raise from then on, whatever ended the
    // connection
    if FQueue.Failed then
      Result.Error := FQueue.Failure
    else
      Result.Error := AConnection.Error;
    Result.Handle := AConnection.Handle;
    Result.Retried := AConnection.Retried;
    Result.DroppedEvents := AConnection.DroppedEvents;
    Result.DroppedReceivedDatagrams := AConnection.DroppedReceivedDatagrams;
    Result.DroppedSentDatagrams := AConnection.DroppedSentDatagrams;
  finally
    FQueue.Leave;
  end;
  // the caller may write into what it is handed
  Result.Connection.Alpn := System.Copy(Result.Connection.Alpn);
  Result.Connection.PeerCertificates :=
    TArrayUtilities.DeepCopy<Byte>(Result.Connection.PeerCertificates);
  Result.Connection.PeerOcspStaple := System.Copy(Result.Connection.PeerOcspStaple);
  Result.Error.Reason := System.Copy(Result.Error.Reason);
end;

procedure TQuicNetCore.CloseConnection(AConnection: TQuicNetConnectionState;
  AErrorCode: UInt64; const AReason: TBytes);
var
  LRequest: TQuicNetRequest;
begin
  CheckErrorCode(AErrorCode);
  LRequest := TQuicNetRequest.Create(TQuicNetRequestKind.CloseConnection, False);
  try
    LRequest.Code := AErrorCode;
    LRequest.Reason := System.Copy(AReason);
    FQueue.Enter;
    try
      if IsGone(AConnection) then
        Exit;
      // the calls after this one see the close, which the I/O thread carries out
      AConnection.Lost := True;
      AConnection.LostError := Default(TQuicConnectionError);
      AConnection.LostError.Kind := TQuicConnectionErrorKind.ApplicationLocal;
      AConnection.LostError.Code := AErrorCode;
      AConnection.LostError.Reason := LRequest.Reason;
      AConnection.Error := AConnection.LostError;
      AConnection.Waiters.SignalAll;
      LRequest.Serial := AConnection.Serial;
      FQueue.Post(LRequest);
      LRequest := nil;
    finally
      FQueue.Leave;
    end;
  finally
    LRequest.Free;
  end;
end;

function TQuicNetCore.WaitClosed(AConnection: TQuicNetConnectionState;
  ATimeoutMs: Int32): Boolean;
var
  LWaiter: TEvent;
  LDeadline: Int64;
  LListed: Boolean;
begin
  CheckMayWait;
  LDeadline := TQuicNetDeadline.After(ATimeoutMs);
  LWaiter := nil;
  LListed := False;
  try
    repeat
      FQueue.Enter;
      try
        if LListed then
          AConnection.Waiters.Remove(LWaiter);
        LListed := False;
        if AConnection.Finalized then
          Exit(True);
        if TQuicNetDeadline.Expired(LDeadline) then
          Exit(False);
        if LWaiter <> nil then
        begin
          LWaiter.ResetEvent;
          AConnection.Waiters.Add(LWaiter);
          LListed := True;
        end;
      finally
        FQueue.Leave;
      end;
      Pause(LWaiter, LDeadline);
    until False;
  finally
    LWaiter.Free;
  end;
end;

function TQuicNetCore.MaxDatagramSize(AConnection: TQuicNetConnectionState): Int32;
begin
  FQueue.Enter;
  try
    // nothing can be sent once the connection is closed or lost
    if AConnection.Lost then
      Result := -1
    else
      Result := AConnection.MaxDatagramSize;
  finally
    FQueue.Leave;
  end;
end;

function TQuicNetCore.SendDatagram(AConnection: TQuicNetConnectionState; const AData: TBytes;
  AOffset, ACount: Int32; AWait: Boolean; ATimeoutMs: Int32): TQuicDatagramSendResult;
var
  LRequest: TQuicNetRequest;
  LWaiter: TEvent;
  LDeadline, LCharge: Int64;
  LListed: Boolean;
begin
  CheckSpan(AData, AOffset, ACount);
  if AWait then
    CheckMayWait;
  LDeadline := TQuicNetDeadline.After(ATimeoutMs);
  LCharge := Int64(ACount) + TDatagramQueue.EntryCharge;
  // nobody waits for the request: it keeps its own copy of the caller's bytes
  LRequest := TQuicNetRequest.Create(TQuicNetRequestKind.SendDatagram, False);
  LWaiter := nil;
  LListed := False;
  try
    LRequest.Data := System.Copy(AData, AOffset, ACount);
    repeat
      FQueue.Enter;
      try
        if LListed then
        begin
          AConnection.Waiters.Remove(LWaiter);
          Dec(AConnection.WaitingDatagramWriters);
          LListed := False;
        end;
        FQueue.CheckOpen;
        CheckConnection(AConnection);
        if AConnection.MaxDatagramSize < 0 then
          Exit(TQuicDatagramSendResult.NotSupportedByPeer);
        if ACount > AConnection.MaxDatagramSize then
          Exit(TQuicDatagramSendResult.TooLarge);
        // a limit lowered meanwhile applies from this round
        if FQueue.Limits.MaxUnsentDatagramBytes - AConnection.UnsentDatagramBytes >= LCharge then
        begin
          // counted and posted in one step, so that the count never disagrees with what was
          // posted
          Inc(AConnection.UnsentDatagramBytes, LCharge);
          LRequest.Serial := AConnection.Serial;
          FQueue.Post(LRequest);
          LRequest := nil;
          Exit(TQuicDatagramSendResult.Queued);
        end;
        if (not AWait) or TQuicNetDeadline.Expired(LDeadline) then
          Exit(TQuicDatagramSendResult.QueueFull);
        if LWaiter <> nil then
        begin
          LWaiter.ResetEvent;
          AConnection.Waiters.Add(LWaiter);
          Inc(AConnection.WaitingDatagramWriters);
          LListed := True;
        end;
      finally
        FQueue.Leave;
      end;
      // the I/O thread signals it when the core takes a datagram, and at every end of the
      // connection
      Pause(LWaiter, LDeadline);
    until False;
  finally
    if LListed then
    begin
      FQueue.Enter;
      try
        AConnection.Waiters.Remove(LWaiter);
        Dec(AConnection.WaitingDatagramWriters);
      finally
        FQueue.Leave;
      end;
    end;
    LWaiter.Free;
    LRequest.Free;
  end;
end;

function TQuicNetCore.TryReceiveDatagram(AConnection: TQuicNetConnectionState; AWait: Boolean;
  ATimeoutMs: Int32; out AData: TBytes): Boolean;
var
  LWaiter: TEvent;
  LDeadline: Int64;
  LListed: Boolean;
begin
  AData := nil;
  if AWait then
    CheckMayWait;
  LDeadline := TQuicNetDeadline.After(ATimeoutMs);
  LWaiter := nil;
  LListed := False;
  try
    repeat
      FQueue.Enter;
      try
        if LListed then
          AConnection.Waiters.Remove(LWaiter);
        LListed := False;
        FQueue.CheckOpen;
        // after a close of this side nothing more is returned
        if AConnection.LostError.Kind = TQuicConnectionErrorKind.ApplicationLocal then
          CheckConnection(AConnection);
        // what arrived before a loss is returned first
        if AConnection.Datagrams.TryPop(AData) then
          Exit(True);
        CheckConnection(AConnection);
        if (not AWait) or TQuicNetDeadline.Expired(LDeadline) then
          Exit(False);
        if LWaiter <> nil then
        begin
          LWaiter.ResetEvent;
          AConnection.Waiters.Add(LWaiter);
          LListed := True;
        end;
      finally
        FQueue.Leave;
      end;
      Pause(LWaiter, LDeadline);
    until False;
  finally
    LWaiter.Free;
  end;
end;

function TQuicNetCore.Read(AConnection: TQuicNetConnectionState;
  AStream: TQuicNetStreamState; var ARequest: TQuicNetRequest; const ADest: TBytes;
  AOffset, ACount, ATimeoutMs: Int32; AEarly: Boolean): Int32;
begin
  CheckSpan(ADest, AOffset, ACount);
  if ACount = 0 then
    raise EQuicArgumentException.CreateRes(@SBadCount);
  Result := ReadUntil(AConnection, AStream, ARequest, ADest, AOffset, ACount,
    TQuicNetDeadline.After(ATimeoutMs), AEarly);
end;

function TQuicNetCore.ReadToEnd(AConnection: TQuicNetConnectionState;
  AStream: TQuicNetStreamState; var ARequest: TQuicNetRequest;
  AMaxBytes, ATimeoutMs: Int32): TBytes;
var
  LDeadline: Int64;
  LLength, LCapacity, LRead: Int32;
  LBeyond: TBytes;
begin
  if AMaxBytes < 1 then
    raise EQuicArgumentException.CreateRes(@SBadCount);
  LDeadline := TQuicNetDeadline.After(ATimeoutMs);
  Result := nil;
  LLength := 0;
  repeat
    if LLength = AMaxBytes then
    begin
      // only the end may follow
      SetLength(LBeyond, 1);
      if ReadUntil(AConnection, AStream, ARequest, LBeyond, 0, 1, LDeadline, False) > 0 then
        raise EQuicNetStreamTooLong.CreateResFmt(@SStreamTooLong, [AMaxBytes]);
      LRead := 0;
    end
    else
    begin
      if LLength = System.Length(Result) then
      begin
        if LLength = 0 then
          LCapacity := FirstReadToEndBytes
        else if LLength <= AMaxBytes div 2 then
          LCapacity := LLength * 2
        else
          LCapacity := AMaxBytes;
        if LCapacity > AMaxBytes then
          LCapacity := AMaxBytes;
        SetLength(Result, LCapacity);
      end;
      LRead := ReadUntil(AConnection, AStream, ARequest, Result, LLength,
        System.Length(Result) - LLength, LDeadline, False);
      Inc(LLength, LRead);
    end;
  until LRead = 0;
  SetLength(Result, LLength);
end;

function TQuicNetCore.ReadUntil(AConnection: TQuicNetConnectionState;
  AStream: TQuicNetStreamState; var ARequest: TQuicNetRequest; const ADest: TBytes;
  AOffset, ACount: Int32; ADeadline: Int64; AEarly: Boolean): Int32;
var
  LKind: TQuicNetRequestKind;
  LFailure: TQuicNetFailure;
begin
  CheckMayWait;
  if not AStream.HasReceive then
    raise EQuicInvalidOperationException.CreateRes(@SNoReceivePart);
  if AEarly then
    LKind := TQuicNetRequestKind.ReadEarlyData
  else
    LKind := TQuicNetRequestKind.Read;
  FQueue.Enter;
  try
    if AStream.ReaderBusy then
      raise EQuicInvalidOperationException.CreateRes(@SSecondReader);
    if AStream.ReceiveStopped then
    begin
      LFailure := Default(TQuicNetFailure);
      LFailure.Kind := TQuicNetFailureKind.ReceiveStopped;
      LFailure.Check;
    end;
    FQueue.CheckOpen;
    CheckEpoch(AConnection, AStream);
    // after a close of this side nothing more is read
    if AConnection.LostError.Kind = TQuicConnectionErrorKind.ApplicationLocal then
      CheckConnection(AConnection);
    // the stream has one reader: the request is this call's until ReaderBusy is cleared
    if ARequest = nil then
      ARequest := TQuicNetRequest.Create(LKind, True)
    else
      ARequest.Reuse(LKind);
    ARequest.Serial := AConnection.Serial;
    ARequest.Stream := AStream;
    ARequest.Data := ADest;
    ARequest.Offset := AOffset;
    ARequest.Count := ACount;
    FQueue.Post(ARequest);
    AStream.ReaderBusy := True;
  finally
    FQueue.Leave;
  end;
  try
    // a request given up is the I/O thread's, and Await leaves ARequest nil
    if not Await(ARequest, ADeadline) then
      raise EQuicNetReadTimeout.CreateRes(@SReadTimeout);
    ARequest.Failure.Check;
    Result := ARequest.Accepted;
  finally
    FQueue.Enter;
    try
      // a request kept for the next read does not hold the array of this one
      if ARequest <> nil then
        ARequest.Data := nil;
      AStream.ReaderBusy := False;
    finally
      FQueue.Leave;
    end;
  end;
end;

function TQuicNetCore.Write(AConnection: TQuicNetConnectionState;
  AStream: TQuicNetStreamState; const AData: TBytes;
  AOffset, ACount, ATimeoutMs: Int32): Int32;
var
  LRequest: TQuicNetRequest;
  LWaiter: TEvent;
  LDeadline: Int64;
  LRoom, LTake: Int32;
  LListed: Boolean;
begin
  CheckSpan(AData, AOffset, ACount);
  CheckMayWait;
  if not AStream.HasSend then
    raise EQuicInvalidOperationException.CreateRes(@SNoSendPart);
  LDeadline := TQuicNetDeadline.After(ATimeoutMs);
  FQueue.Enter;
  try
    // after the send part ended, that is the answer, whoever else writes
    if AStream.WriterBusy and not AStream.SendEnded then
      raise EQuicInvalidOperationException.CreateRes(@SSecondWriter);
    CheckWritable(AConnection, AStream);
    AStream.WriterBusy := True;
  finally
    FQueue.Leave;
  end;
  Result := 0;
  LWaiter := nil;
  LListed := False;
  try
    while Result < ACount do
    begin
      FQueue.Enter;
      try
        if LListed then
        begin
          AConnection.Waiters.Remove(LWaiter);
          AStream.WriterWaiting := False;
          LListed := False;
        end;
        CheckWritable(AConnection, AStream);
        // a limit lowered meanwhile applies from this round
        LRoom := FQueue.Limits.MaxUnsentPerStream - AStream.Unsent;
        if LRoom < 0 then
          LRoom := 0;
        if (LRoom = 0) and TQuicNetDeadline.Expired(LDeadline) then
          Exit;
        if (LRoom = 0) and (LWaiter <> nil) then
        begin
          LWaiter.ResetEvent;
          AConnection.Waiters.Add(LWaiter);
          AStream.WriterWaiting := True;
          LListed := True;
        end;
      finally
        FQueue.Leave;
      end;
      if LRoom = 0 then
      begin
        // the I/O thread signals it when the core takes bytes, and every end of the stream
        Pause(LWaiter, LDeadline);
        Continue;
      end;
      LTake := ACount - Result;
      if LTake > LRoom then
        LTake := LRoom;
      // nobody waits for the request: it keeps its own copy of the caller's bytes
      LRequest := TQuicNetRequest.Create(TQuicNetRequestKind.Write, False);
      try
        LRequest.Data := System.Copy(AData, AOffset + Result, LTake);
        FQueue.Enter;
        try
          CheckWritable(AConnection, AStream);
          // counted and posted in one step, so that the count never disagrees with what was
          // posted
          Inc(AStream.Unsent, LTake);
          LRequest.Serial := AConnection.Serial;
          LRequest.Stream := AStream;
          FQueue.Post(LRequest);
          LRequest := nil;
          Inc(Result, LTake);
        finally
          FQueue.Leave;
        end;
      finally
        LRequest.Free;
      end;
    end;
  finally
    FQueue.Enter;
    try
      if LListed then
      begin
        AConnection.Waiters.Remove(LWaiter);
        AStream.WriterWaiting := False;
      end;
      AStream.WriterBusy := False;
    finally
      FQueue.Leave;
    end;
    LWaiter.Free;
  end;
end;

procedure TQuicNetCore.PostTakeStreams(AConnection: TQuicNetConnectionState);
var
  LRequest: TQuicNetRequest;
begin
  LRequest := TQuicNetRequest.Create(TQuicNetRequestKind.TakeStreams, False);
  try
    LRequest.Serial := AConnection.Serial;
    FQueue.Post(LRequest);
    LRequest := nil;
  finally
    LRequest.Free;
  end;
end;

procedure TQuicNetCore.PostSend(AKind: TQuicNetRequestKind;
  AConnection: TQuicNetConnectionState; AStream: TQuicNetStreamState; ACode: UInt64);
var
  LRequest: TQuicNetRequest;
begin
  FQueue.CheckOpen;
  CheckEpoch(AConnection, AStream);
  CheckConnection(AConnection);
  LRequest := TQuicNetRequest.Create(AKind, False);
  try
    LRequest.Code := ACode;
    LRequest.Serial := AConnection.Serial;
    LRequest.Stream := AStream;
    FQueue.Post(LRequest);
    LRequest := nil;
  finally
    LRequest.Free;
  end;
end;

procedure TQuicNetCore.Finish(AConnection: TQuicNetConnectionState;
  AStream: TQuicNetStreamState);
begin
  if not AStream.HasSend then
    raise EQuicInvalidOperationException.CreateRes(@SNoSendPart);
  FQueue.Enter;
  try
    PostSend(TQuicNetRequestKind.Finish, AConnection, AStream, 0);
    AStream.SendEnded := True;
    AStream.SendFinished := True;
    if AStream.WriterWaiting then
      AConnection.Waiters.SignalAll;
  finally
    FQueue.Leave;
  end;
end;

function TQuicNetCore.WaitAcknowledged(AConnection: TQuicNetConnectionState;
  AStream: TQuicNetStreamState; ATimeoutMs: Int32): Boolean;
var
  LWaiter: TEvent;
  LDeadline: Int64;
  LListed: Boolean;
  LFailure: TQuicNetFailure;
begin
  CheckMayWait;
  if not AStream.HasSend then
    raise EQuicInvalidOperationException.CreateRes(@SNoSendPart);
  LDeadline := TQuicNetDeadline.After(ATimeoutMs);
  LWaiter := nil;
  LListed := False;
  try
    repeat
      FQueue.Enter;
      try
        if LListed then
          AConnection.Waiters.Remove(LWaiter);
        LListed := False;
        if AStream.SendReset and not AStream.Acknowledged then
          raise EQuicInvalidOperationException.CreateRes(@SSendReset);
        if not AStream.SendFinished then
          raise EQuicInvalidOperationException.CreateRes(@SNotFinished);
        FQueue.CheckOpen;
        if AStream.Acknowledged then
          Exit(True);
        CheckEpoch(AConnection, AStream);
        CheckConnection(AConnection);
        if AStream.StoppedByPeer then
        begin
          LFailure := Default(TQuicNetFailure);
          LFailure.Kind := TQuicNetFailureKind.StreamStopped;
          LFailure.Code := AStream.StopCode;
          LFailure.Check;
        end;
        if TQuicNetDeadline.Expired(LDeadline) then
          Exit(False);
        if LWaiter <> nil then
        begin
          LWaiter.ResetEvent;
          AConnection.Waiters.Add(LWaiter);
          LListed := True;
        end;
      finally
        FQueue.Leave;
      end;
      Pause(LWaiter, LDeadline);
    until False;
  finally
    LWaiter.Free;
  end;
end;

function TQuicNetCore.IsGone(AConnection: TQuicNetConnectionState): Boolean;
begin
  Result := FQueue.Closing or AConnection.Lost;
end;

function TQuicNetCore.IsGone(AConnection: TQuicNetConnectionState;
  AStream: TQuicNetStreamState): Boolean;
begin
  // a rejection of 0-RTT took the streams opened before it
  Result := IsGone(AConnection) or (AStream.Epoch < AConnection.EarlyEpoch);
end;

procedure TQuicNetCore.Reset(AConnection: TQuicNetConnectionState;
  AStream: TQuicNetStreamState; AErrorCode: UInt64);
begin
  CheckErrorCode(AErrorCode);
  if not AStream.HasSend then
    raise EQuicInvalidOperationException.CreateRes(@SNoSendPart);
  FQueue.Enter;
  try
    if not IsGone(AConnection, AStream) then
      PostSend(TQuicNetRequestKind.Reset, AConnection, AStream, AErrorCode);
    AStream.SendEnded := True;
    AStream.SendReset := True;
    // a writer waiting for room, and a WaitAcknowledged, end with the send part
    AConnection.Waiters.SignalAll;
  finally
    FQueue.Leave;
  end;
end;

procedure TQuicNetCore.SetPriority(AConnection: TQuicNetConnectionState;
  AStream: TQuicNetStreamState; AUrgency: Int32; AIncremental: Boolean);
var
  LRequest: TQuicNetRequest;
begin
  if (AUrgency < 0) or (AUrgency > TQuicNetCore.MaxUrgency) then
    raise EQuicArgumentException.CreateRes(@SBadUrgency);
  if not AStream.HasSend then
    raise EQuicInvalidOperationException.CreateRes(@SNoSendPart);
  FQueue.Enter;
  try
    FQueue.CheckOpen;
    CheckEpoch(AConnection, AStream);
    CheckConnection(AConnection);
    LRequest := TQuicNetRequest.Create(TQuicNetRequestKind.SetPriority, False);
    try
      LRequest.Code := UInt64(AUrgency);
      LRequest.Incremental := AIncremental;
      LRequest.Serial := AConnection.Serial;
      LRequest.Stream := AStream;
      FQueue.Post(LRequest);
      LRequest := nil;
    finally
      LRequest.Free;
    end;
  finally
    FQueue.Leave;
  end;
end;

procedure TQuicNetCore.StopSending(AConnection: TQuicNetConnectionState;
  AStream: TQuicNetStreamState; AErrorCode: UInt64);
begin
  CheckErrorCode(AErrorCode);
  if not AStream.HasReceive then
    raise EQuicInvalidOperationException.CreateRes(@SNoReceivePart);
  FQueue.Enter;
  try
    if not IsGone(AConnection, AStream) then
      PostSend(TQuicNetRequestKind.StopSending, AConnection, AStream, AErrorCode);
    AStream.ReceiveStopped := True;
  finally
    FQueue.Leave;
  end;
end;

procedure TQuicNetCore.AddHandle(AConnection: TQuicNetConnectionState);
begin
  FQueue.Enter;
  try
    Inc(AConnection.Handles);
  finally
    FQueue.Leave;
  end;
end;

procedure TQuicNetCore.ReleaseConnectionHandle(AConnection: TQuicNetConnectionState;
  ARelease: TQuicNetRequest);
begin
  FQueue.Enter;
  try
    Dec(AConnection.Handles);
    if (AConnection.Handles = 0) and not FQueue.Closing then
    begin
      FQueue.Post(ARelease);
      ARelease := nil;
    end;
  finally
    FQueue.Leave;
  end;
  // not posted: freeing it allocates nothing
  ARelease.Free;
end;

procedure TQuicNetCore.ReleaseChildHandle(AConnection: TQuicNetConnectionState;
  ARelease: TQuicNetRequest);
begin
  FQueue.Enter;
  try
    Dec(AConnection.Handles);
    if not FQueue.Closing then
    begin
      // one request: the stream's reset or the path's abandon, then the connection's close when
      // this was its last handle
      ARelease.LastHandle := AConnection.Handles = 0;
      FQueue.Post(ARelease);
      ARelease := nil;
    end;
  finally
    FQueue.Leave;
  end;
  ARelease.Free;
end;

end.
