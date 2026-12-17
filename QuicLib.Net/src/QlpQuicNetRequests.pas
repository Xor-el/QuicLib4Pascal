{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

/// <summary>What the application threads and the I/O thread of a client or server share: the
/// requests, and the owner lock that guards them and the states of QlpQuicNetStates. Nothing
/// here references a core object.</summary>
unit QlpQuicNetRequests;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  SyncObjs,
  Generics.Collections,
  QlpQuicCommonTypes,
  QlpQuicConnectionTypes,
  QlpQuicNetTypes,
  QlpIQuicHostResolver,
  QlpIQuicNetSocket,
  QlpQuicNetStates;

type
  TQuicNetRequestKind = (Connect, ConnectPlan, OpenStream, Read, ReadEarlyData, Write,
    SendDatagram, Finish, Reset, StopSending, SetPriority, CloseConnection, InitiateKeyUpdate,
    ReleaseStream, ReleaseConnection, OpenPath, SwitchPath, AbandonPath, ReleasePath, Rebind,
    TakeStreams);

  /// <summary>A caller may make a request Abandoned only from Pending; the I/O thread makes it
  /// Running before any core call for it and Pending or Done after. Done hands a waited request
  /// back to its caller, which frees it; Abandoned leaves it to the I/O thread.</summary>
  TQuicNetRequestState = (Pending, Running, Done, Abandoned);

  /// <summary>
  /// One request of an application thread to the I/O thread, with its arguments, its results
  /// and the event its caller waits on, none for a request nobody waits for. The state is under
  /// the owner lock; the arguments are set before it is posted, and the results are read once
  /// it is Done or Abandoned. It belongs to its maker until it is posted and to the I/O thread
  /// from then on; a waited one that is Done belongs to its caller again, who may use the
  /// request of a read once more for the same stream.
  /// </summary>
  TQuicNetRequest = class sealed(TObject)
  public
  var
    Kind: TQuicNetRequestKind;
    State: TQuicNetRequestState;
    /// <summary>The caller's time ran out while the request was Running, and it waits for
    /// that to end.</summary>
    Overdue: Boolean;
    /// <summary>Manual-reset; nil for a request nobody waits for.</summary>
    Signal: TEvent;
    /// <summary>The next request of the list the request is in.</summary>
    Next: TQuicNetRequest;
    /// <summary>The connection the request is for; for a Connect, the serial its connection
    /// takes.</summary>
    Serial: UInt64;
    /// <summary>The connection a Connect made, set under the lock.</summary>
    Connection: TQuicNetConnectionState;
    /// <summary>The stream, for the calls of a stream and its release.</summary>
    Stream: TQuicNetStreamState;
    // Connect: Early is whether 0-RTT is attempted; EarlyStreams are opened with the
    // connection, and the states of those opened come back in Opened
    Remote: TQuicAddress;
    ServerName: string;
    Early: Boolean;
    EarlyStreams: TArray<TQuicNetEarlyStream>;
    // ConnectPlan: the candidates in the order to try, the mode (Serial or Race), the time between
    // starts (Race) and the budget, in microseconds of the engine's clock (below zero: none);
    // the plan is named by Serial, as a Connect is; ServerName as for a Connect
    Candidates: TArray<TQuicAddress>;
    Mode: TQuicConnectMode;
    AttemptDelayUs, BudgetUs: Int64;
    // OpenStream: how many to open; and the streams opened, for it and for a Connect (set
    // under the lock)
    Direction: TQuicStreamDirection;
    OpenCount: Int32;
    Opened: TArray<TQuicNetStreamState>;
    // Write: the bytes to send; SendDatagram: the datagram, whose charge is its length and
    // TDatagramQueue.EntryCharge; Read: the caller's own array, which the I/O thread writes
    // only while the request is Running and which is let go once the call is over
    Data: TBytes;
    // Read: where in Data the bytes go, and how many it has room for
    Offset, Count: Int32;
    // Read: the bytes taken, unused for a Write. Progress is the I/O thread's own count, which
    // becomes Accepted whenever the request stops Running
    Accepted, Progress: Int32;
    // Reset, StopSending, CloseConnection; SetPriority: the urgency
    Code: UInt64;
    // SetPriority
    Incremental: Boolean;
    Reason: TBytes;
    // InitiateKeyUpdate
    Updated: Boolean;
    // OpenPath and Rebind: the local address asked for, and once Done the one bound; Immediate
    // is Rebind's
    Local: TQuicAddress;
    Immediate: Boolean;
    /// <summary>The path, for the calls of a path handle and its release; OpenPath sets it
    /// under the lock.</summary>
    Path: TQuicNetPathState;
    /// <summary>ReleaseStream and ReleasePath: the connection's last handle went with this
    /// one.</summary>
    LastHandle: Boolean;
    Failure: TQuicNetFailure;
    constructor Create(AKind: TQuicNetRequestKind; AWaited: Boolean);
    destructor Destroy; override;
    /// <summary>Makes a waited request that is Done Pending again, for another call of
    /// AKind.</summary>
    procedure Reuse(AKind: TQuicNetRequestKind);
    /// <summary>The release of a connection handle, made with the handle so that posting it
    /// allocates nothing.</summary>
    class function ConnectionRelease(AConnection: TQuicNetConnectionState): TQuicNetRequest;
      static;
    /// <summary>The close of the connection of ASerial, which a Connect that gave up
    /// posts.</summary>
    class function GiveUp(ASerial: UInt64): TQuicNetRequest; static;
    /// <summary>The release of a path handle, made with the handle.</summary>
    class function PathRelease(AConnection: TQuicNetConnectionState;
      APath: TQuicNetPathState): TQuicNetRequest; static;
    /// <summary>The release of a stream handle, made with the handle.</summary>
    class function StreamRelease(AConnection: TQuicNetConnectionState;
      AStream: TQuicNetStreamState): TQuicNetRequest; static;
  end;

  /// <summary>
  /// A FIFO of requests linked through themselves, so that appending never allocates. The list
  /// holds no request of its own: whoever holds the list holds its requests.
  /// </summary>
  TQuicNetRequestList = record
  strict private
  var
    FFirst, FLast: TQuicNetRequest;
  public
    function IsEmpty: Boolean;
    procedure Append(ARequest: TQuicNetRequest);
    /// <summary>Removes the first request and returns it; nil when the list is empty.</summary>
    function TakeFirst: TQuicNetRequest;
    /// <summary>The first request, which stays in the list; nil when it is empty.</summary>
    property First: TQuicNetRequest read FFirst;
    /// <summary>Moves every request of AFrom here, which must be empty.</summary>
    procedure Take(var AFrom: TQuicNetRequestList);
  end;

  /// <summary>
  /// The owner lock and what it guards for a whole client or server: the requests for the I/O
  /// thread, the closing and failure flags, the limits, the connections waiting for TryAccept
  /// and the sockets, for Wake. Nothing that blocks runs under the lock; Wake and SetEvent do.
  /// The core owns it.
  /// </summary>
  TQuicNetRequestQueue = class sealed(TObject)
  strict private
  var
    FLock: TCriticalSection;
    FSerials: UInt64;
  public
  var
    Requests: TQuicNetRequestList;
    /// <summary>No request is taken any more.</summary>
    Closing: Boolean;
    /// <summary>An owner-level fault, with Failure.</summary>
    Failed: Boolean;
    Failure: TQuicConnectionError;
    /// <summary>The thread that runs the close, once one does.</summary>
    HasCloser: Boolean;
    Closer: TThreadID;
    Abortive: Boolean;
    /// <summary>When the close stops waiting, in monotonic microseconds of the
    /// system.</summary>
    HasDeadline: Boolean;
    Deadline: Int64;
    /// <summary>Set when the I/O loop has ended and the sockets are closed, before the closer
    /// waits for the verdict workers; an abort waits for this and no more.</summary>
    LoopEnded: TEvent;
    /// <summary>Set when the closer is done.</summary>
    Closed: TEvent;
    Sockets: IQuicDatagramSocketSet;
    /// <summary>The address new connections of a client start from, and a server
    /// listens on; the I/O thread sets it when a client rebinds.</summary>
    Local: TQuicAddress;
    Limits: TQuicNetLimits;
    /// <summary>How the next connect by name tries the addresses.</summary>
    ConnectPolicy: TQuicConnectPolicy;
    /// <summary>Where names become addresses; set by the core, never nil.</summary>
    HostResolver: IQuicHostResolver;
    /// <summary>The server connections queued for TryAccept.</summary>
    AcceptQueue: TList<TQuicNetConnectionState>;
    /// <summary>Those queued and not taken, and those still handshaking.</summary>
    PendingAccepts: Int32;
    AcceptWaiters: TQuicNetWaiterList;
    /// <summary>The I/O thread is past its last use of the layer.</summary>
    IoEnded: Boolean;
    constructor Create;
    destructor Destroy; override;
    procedure Enter;
    procedure Leave;
    /// <summary>A serial for a new connection; the caller holds the lock.</summary>
    function NewSerial: UInt64;
    /// <summary>Appends a request, which the I/O thread then owns, and wakes the I/O thread
    /// when there was none; the caller holds the lock and has seen that Closing is False. Never
    /// raises: a set that cannot be woken leaves the request to the next wake of the
    /// loop, at most TQuicEventLoop.MaxWait later.</summary>
    procedure Post(ARequest: TQuicNetRequest);
    /// <summary>Raises EQuicNetClosed once a close was begun, else EQuicNetConnectionLost after
    /// a failure; the caller holds the lock.</summary>
    procedure CheckOpen;
    /// <summary>The same as a value for a waiting request; the caller holds the
    /// lock.</summary>
    function ClosedFailure: TQuicNetFailure;
  end;

implementation

{ TQuicNetRequestList }

function TQuicNetRequestList.IsEmpty: Boolean;
begin
  Result := FFirst = nil;
end;

procedure TQuicNetRequestList.Append(ARequest: TQuicNetRequest);
begin
  if FLast = nil then
    FFirst := ARequest
  else
    FLast.Next := ARequest;
  FLast := ARequest;
end;

function TQuicNetRequestList.TakeFirst: TQuicNetRequest;
begin
  Result := FFirst;
  if Result = nil then
    Exit;
  FFirst := Result.Next;
  if FFirst = nil then
    FLast := nil;
  Result.Next := nil;
end;

procedure TQuicNetRequestList.Take(var AFrom: TQuicNetRequestList);
begin
  FFirst := AFrom.FFirst;
  FLast := AFrom.FLast;
  AFrom.FFirst := nil;
  AFrom.FLast := nil;
end;

{ TQuicNetRequest }

constructor TQuicNetRequest.Create(AKind: TQuicNetRequestKind; AWaited: Boolean);
begin
  inherited Create;
  Kind := AKind;
  State := TQuicNetRequestState.Pending;
  if AWaited then
    Signal := TEvent.Create(nil, True, False, '');
end;

destructor TQuicNetRequest.Destroy;
begin
  Signal.Free;
  inherited Destroy;
end;

procedure TQuicNetRequest.Reuse(AKind: TQuicNetRequestKind);
begin
  Kind := AKind;
  State := TQuicNetRequestState.Pending;
  Overdue := False;
  Signal.ResetEvent;
  Accepted := 0;
  Progress := 0;
  Failure := Default(TQuicNetFailure);
end;

class function TQuicNetRequest.ConnectionRelease(
  AConnection: TQuicNetConnectionState): TQuicNetRequest;
begin
  Result := TQuicNetRequest.Create(TQuicNetRequestKind.ReleaseConnection, False);
  Result.Serial := AConnection.Serial;
end;

class function TQuicNetRequest.GiveUp(ASerial: UInt64): TQuicNetRequest;
begin
  Result := TQuicNetRequest.Create(TQuicNetRequestKind.ReleaseConnection, False);
  Result.Serial := ASerial;
end;

class function TQuicNetRequest.PathRelease(AConnection: TQuicNetConnectionState;
  APath: TQuicNetPathState): TQuicNetRequest;
begin
  Result := TQuicNetRequest.Create(TQuicNetRequestKind.ReleasePath, False);
  Result.Serial := AConnection.Serial;
  Result.Path := APath;
end;

class function TQuicNetRequest.StreamRelease(AConnection: TQuicNetConnectionState;
  AStream: TQuicNetStreamState): TQuicNetRequest;
begin
  Result := TQuicNetRequest.Create(TQuicNetRequestKind.ReleaseStream, False);
  Result.Serial := AConnection.Serial;
  Result.Stream := AStream;
end;

{ TQuicNetRequestQueue }

constructor TQuicNetRequestQueue.Create;
begin
  inherited Create;
  FLock := TCriticalSection.Create;
  Closed := TEvent.Create(nil, True, False, '');
  LoopEnded := TEvent.Create(nil, True, False, '');
  AcceptQueue := TList<TQuicNetConnectionState>.Create;
  AcceptWaiters := TQuicNetWaiterList.Create;
  Limits := TQuicNetLimits.Default;
  ConnectPolicy := TQuicConnectPolicy.Default;
end;

destructor TQuicNetRequestQueue.Destroy;
var
  LRequest: TQuicNetRequest;
begin
  // none has a caller by now: the owner is gone
  repeat
    LRequest := Requests.TakeFirst;
    LRequest.Free;
  until LRequest = nil;
  AcceptWaiters.Free;
  AcceptQueue.Free;
  Closed.Free;
  LoopEnded.Free;
  FLock.Free;
  inherited Destroy;
end;

procedure TQuicNetRequestQueue.Enter;
begin
  FLock.Acquire;
end;

procedure TQuicNetRequestQueue.Leave;
begin
  FLock.Release;
end;

function TQuicNetRequestQueue.NewSerial: UInt64;
begin
  Inc(FSerials);
  Result := FSerials;
end;

procedure TQuicNetRequestQueue.Post(ARequest: TQuicNetRequest);
var
  LWake: Boolean;
begin
  // a list that holds something has a wake pending, or the I/O thread has yet to take it
  LWake := Requests.IsEmpty;
  Requests.Append(ARequest);
  if LWake and (Sockets <> nil) then
    try
      Sockets.Wake;
    except
      // the request is the I/O thread's already: the loop takes it at its next wake
    end;
end;

procedure TQuicNetRequestQueue.CheckOpen;
begin
  if Closing then
    ClosedFailure.Check;
end;

function TQuicNetRequestQueue.ClosedFailure: TQuicNetFailure;
begin
  Result := Default(TQuicNetFailure);
  if HasCloser or not Failed then
    Result.Kind := TQuicNetFailureKind.Closed
  else
  begin
    Result.Kind := TQuicNetFailureKind.ConnectionLost;
    Result.Error := Failure;
  end;
end;

end.
