{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

/// <summary>The threads that ask a peer verdict resolver about parked certificates, so that the
/// I/O thread never waits for one, and the parks waiting for such a thread.</summary>
unit QlpQuicNetVerdictPool;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  Classes,
  SyncObjs,
  Generics.Collections,
  QlpQuicCommonTypes,
  QlpIQuicMonotonicClock,
  QlpIQuicPeerVerdict,
  QlpQuicPeerVerdicts,
  QlpIQuicNetSocket,
  QlpQuicNetStates,
  QlpIQuicNetVerdictPool;

type
  /// <summary>Where a verdict worker is: waiting for a job, running one, or done with one the
  /// I/O thread has yet to take.</summary>
  TQuicNetWorkerState = (Idle, Resolving, Posted);

  /// <summary>The mailbox of one verdict worker, both ways, under the lock of the pool, which
  /// owns it.</summary>
  TQuicNetMailbox = class sealed(TObject)
  public
  var
    Worker: UInt64;
    ThreadId: TThreadID;
    /// <summary>Auto-reset: set for a job and when the pool is shut.</summary>
    Signal: TEvent;
    State: TQuicNetWorkerState;
    Job: TQuicNetVerdictJob;
    Verdict: TQuicNetVerdict;
    constructor Create(AWorker: UInt64);
    destructor Destroy; override;
  end;

  /// <summary>
  /// The implementation of IQuicNetVerdictPool. Hold it as that. The methods the interface marks
  /// for the I/O thread are called by it alone; the others are safe from any thread.
  /// </summary>
  TQuicNetVerdictPool = class sealed(TInterfacedObject, IQuicNetVerdictPool)
  strict private
  var
    FLock: TCriticalSection;
    // nil: every park is rejected
    FResolver: IQuicPeerVerdictResolver;
    FClock: IQuicMonotonicClock;
    // for Wake; nil once shut
    FSockets: IQuicDatagramSocketSet;
    FShut: Boolean;
    FMailboxes: TObjectList<TQuicNetMailbox>;
    FWaiting: TList<TQuicNetVerdictJob>;
    FOccupied: Int32;
    FLastWorker: UInt64;
    FWaiters: TQuicNetWaiterList;
    // the four below run under the lock
    function Find(AWorker: UInt64): TQuicNetMailbox;
    function IdleMailbox: TQuicNetMailbox;
    function HasWorkerOn(AThreadId: TThreadID): Boolean;
    procedure HandOver(AMailbox: TQuicNetMailbox; const AJob: TQuicNetVerdictJob);
    function StartWorker(const AJob: TQuicNetVerdictJob): Boolean;
  public
    constructor Create(const AResolver: IQuicPeerVerdictResolver;
      const AClock: IQuicMonotonicClock; const ASockets: IQuicDatagramSocketSet);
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
  end;

implementation

type
  // one thread of the pool, which takes jobs until the pool is shut and then frees itself;
  // nothing joins it
  TQuicNetVerdictWorker = class(TThread)
  strict private
  var
    FPool: IQuicNetVerdictPool;
    FResolver: IQuicPeerVerdictResolver;
    FClock: IQuicMonotonicClock;
    FWorker: UInt64;
  protected
    procedure Execute; override;
  public
    /// <summary>Makes the thread suspended. Make it with FreeOnTerminate set before
    /// Start.</summary>
    constructor Create(const APool: IQuicNetVerdictPool;
      const AResolver: IQuicPeerVerdictResolver; const AClock: IQuicMonotonicClock;
      AWorker: UInt64);
  end;

{ TQuicNetMailbox }

constructor TQuicNetMailbox.Create(AWorker: UInt64);
begin
  inherited Create;
  Worker := AWorker;
  Signal := TEvent.Create(nil, False, False, '');
  State := TQuicNetWorkerState.Idle;
end;

destructor TQuicNetMailbox.Destroy;
begin
  Signal.Free;
  inherited Destroy;
end;

{ TQuicNetVerdictWorker }

constructor TQuicNetVerdictWorker.Create(const APool: IQuicNetVerdictPool;
  const AResolver: IQuicPeerVerdictResolver; const AClock: IQuicMonotonicClock;
  AWorker: UInt64);
begin
  FPool := APool;
  FResolver := AResolver;
  FClock := AClock;
  FWorker := AWorker;
  inherited Create(True);
end;

procedure TQuicNetVerdictWorker.Execute;
var
  LJob: TQuicNetVerdictJob;
  LVerdict: TQuicNetVerdict;
begin
  while FPool.NextJob(FWorker, LJob) do
  begin
    LVerdict := Default(TQuicNetVerdict);
    LVerdict.Handle := LJob.Handle;
    LVerdict.Serial := LJob.Serial;
    try
      LVerdict.Accept := TQuicPeerVerdicts.Decide(FResolver, LJob.Context, LJob.Budget,
        FClock.Now, LVerdict.Alert);
    except
      // a fault of this thread's own, as of the clock, is no judgement on the certificate
      LVerdict.Accept := False;
      LVerdict.Alert := TQuicPeerVerdicts.FaultAlert;
    end;
    // the job's chain goes with it
    LJob := Default(TQuicNetVerdictJob);
    if not FPool.Deliver(FWorker, LVerdict) then
      Break;
  end;
  // both are let go before the pool says this worker is gone
  try
    FResolver := nil;
  except
  end;
  try
    FClock := nil;
  except
  end;
  FPool.Retire(FWorker);
end;

{ TQuicNetVerdictPool }

constructor TQuicNetVerdictPool.Create(const AResolver: IQuicPeerVerdictResolver;
  const AClock: IQuicMonotonicClock; const ASockets: IQuicDatagramSocketSet);
begin
  inherited Create;
  FLock := TCriticalSection.Create;
  FResolver := AResolver;
  FClock := AClock;
  FSockets := ASockets;
  FMailboxes := TObjectList<TQuicNetMailbox>.Create(True);
  FWaiting := TList<TQuicNetVerdictJob>.Create;
  FWaiters := TQuicNetWaiterList.Create;
end;

destructor TQuicNetVerdictPool.Destroy;
begin
  FWaiters.Free;
  FWaiting.Free;
  FMailboxes.Free;
  FLock.Free;
  inherited Destroy;
end;

function TQuicNetVerdictPool.Find(AWorker: UInt64): TQuicNetMailbox;
var
  LI: Int32;
begin
  for LI := 0 to FMailboxes.Count - 1 do
    if FMailboxes[LI].Worker = AWorker then
      Exit(FMailboxes[LI]);
  Result := nil;
end;

function TQuicNetVerdictPool.IdleMailbox: TQuicNetMailbox;
var
  LI: Int32;
begin
  for LI := 0 to FMailboxes.Count - 1 do
    if FMailboxes[LI].State = TQuicNetWorkerState.Idle then
      Exit(FMailboxes[LI]);
  Result := nil;
end;

function TQuicNetVerdictPool.HasWorkerOn(AThreadId: TThreadID): Boolean;
var
  LI: Int32;
begin
  for LI := 0 to FMailboxes.Count - 1 do
    if FMailboxes[LI].ThreadId = AThreadId then
      Exit(True);
  Result := False;
end;

procedure TQuicNetVerdictPool.HandOver(AMailbox: TQuicNetMailbox;
  const AJob: TQuicNetVerdictJob);
begin
  AMailbox.Job := AJob;
  AMailbox.State := TQuicNetWorkerState.Resolving;
  Inc(FOccupied);
  AMailbox.Signal.SetEvent;
end;

function TQuicNetVerdictPool.StartWorker(const AJob: TQuicNetVerdictJob): Boolean;
var
  LMailbox: TQuicNetMailbox;
  LWorker: TQuicNetVerdictWorker;
  LListed: Boolean;
  LId: UInt64;
begin
  LMailbox := nil;
  LWorker := nil;
  LListed := False;
  try
    FLock.Acquire;
    try
      Inc(FLastWorker);
      LId := FLastWorker;
    finally
      FLock.Release;
    end;
    LMailbox := TQuicNetMailbox.Create(LId);
    LWorker := TQuicNetVerdictWorker.Create(Self, FResolver, FClock, LId);
    LWorker.FreeOnTerminate := True;
    FLock.Acquire;
    try
      if not FShut then
      begin
        // the pool owns the mailbox from here on
        FMailboxes.Add(LMailbox);
        LListed := True;
        LMailbox.ThreadId := LWorker.ThreadID;
        LMailbox.Job := AJob;
        LMailbox.State := TQuicNetWorkerState.Resolving;
        Inc(FOccupied);
      end;
    finally
      FLock.Release;
    end;
    if LListed then
    begin
      // signalled before it starts: once it runs it may finish and free itself and its
      // mailbox, which nothing here touches after Start
      LMailbox.Signal.SetEvent;
      LWorker.Start;
      Exit(True);
    end;
    // the pool was shut meanwhile
    Result := True;
  except
    Result := False;
  end;
  // the thread never ran
  if LListed then
  begin
    FLock.Acquire;
    try
      FMailboxes.Remove(LMailbox);
      Dec(FOccupied);
    finally
      FLock.Release;
    end;
  end
  else
    LMailbox.Free;
  if LWorker <> nil then
  begin
    // freeing resumes a thread that never started, which would then free itself too
    LWorker.FreeOnTerminate := False;
    LWorker.Free;
  end;
end;

function TQuicNetVerdictPool.Admit(const AJob: TQuicNetVerdictJob; AMaxWorkers,
  AMaxQueued: Int32): Boolean;
var
  LMailbox: TQuicNetMailbox;
begin
  if FResolver = nil then
    Exit(False);
  FLock.Acquire;
  try
    if FShut then
      Exit(True);
    LMailbox := IdleMailbox;
    if LMailbox <> nil then
    begin
      HandOver(LMailbox, AJob);
      Exit(True);
    end;
    if FMailboxes.Count >= AMaxWorkers then
    begin
      Result := FWaiting.Count < AMaxQueued;
      if Result then
        FWaiting.Add(AJob);
      Exit;
    end;
  finally
    FLock.Release;
  end;
  // a thread is made outside the lock; one that cannot be made rejects the park
  Result := StartWorker(AJob);
end;

function TQuicNetVerdictPool.TakeVerdict(out AVerdict: TQuicNetVerdict): Boolean;
var
  LI: Int32;
  LMailbox: TQuicNetMailbox;
begin
  AVerdict := Default(TQuicNetVerdict);
  Result := False;
  FLock.Acquire;
  try
    if FShut then
      Exit;
    for LI := 0 to FMailboxes.Count - 1 do
    begin
      LMailbox := FMailboxes[LI];
      if LMailbox.State <> TQuicNetWorkerState.Posted then
        Continue;
      AVerdict := LMailbox.Verdict;
      LMailbox.State := TQuicNetWorkerState.Idle;
      // the oldest waiting park is this worker's
      if FWaiting.Count > 0 then
      begin
        HandOver(LMailbox, FWaiting[0]);
        FWaiting.Delete(0);
      end;
      Exit(True);
    end;
  finally
    FLock.Release;
  end;
end;

procedure TQuicNetVerdictPool.Remove(ASerial: UInt64);
var
  LI: Int32;
begin
  FLock.Acquire;
  try
    for LI := 0 to FWaiting.Count - 1 do
      if FWaiting[LI].Serial = ASerial then
      begin
        FWaiting.Delete(LI);
        Exit;
      end;
  finally
    FLock.Release;
  end;
end;

procedure TQuicNetVerdictPool.Clear;
begin
  FLock.Acquire;
  try
    FWaiting.Clear;
  finally
    FLock.Release;
  end;
end;

procedure TQuicNetVerdictPool.Shut;
var
  LI: Int32;
begin
  FLock.Acquire;
  try
    FShut := True;
    FSockets := nil;
    for LI := 0 to FMailboxes.Count - 1 do
      FMailboxes[LI].Signal.SetEvent;
  finally
    FLock.Release;
  end;
end;

function TQuicNetVerdictPool.AwaitWorkers(ADeadline: Int64): Boolean;
var
  LWaiter: TEvent;
  LListed: Boolean;
  LLeft: Int32;
  LThread: TThreadID;
begin
  LThread := TThread.CurrentThread.ThreadID;
  LWaiter := nil;
  LListed := False;
  try
    repeat
      FLock.Acquire;
      try
        if LListed then
          FWaiters.Remove(LWaiter);
        LListed := False;
        LLeft := FMailboxes.Count;
        if HasWorkerOn(LThread) then
          Dec(LLeft);
        if LLeft = 0 then
          Exit(True);
        if TQuicNetDeadline.Expired(ADeadline) then
          Exit(False);
        if LWaiter <> nil then
        begin
          LWaiter.ResetEvent;
          FWaiters.Add(LWaiter);
          LListed := True;
        end;
      finally
        FLock.Release;
      end;
      // the first time only makes the waiter; the loop then looks again and lists it
      if LWaiter = nil then
        LWaiter := TEvent.Create(nil, True, False, '')
      else
        LWaiter.WaitFor(TQuicNetDeadline.WaitMs(ADeadline));
    until False;
  finally
    LWaiter.Free;
  end;
end;

function TQuicNetVerdictPool.IsWorker(AThreadId: TThreadID): Boolean;
begin
  FLock.Acquire;
  try
    Result := HasWorkerOn(AThreadId);
  finally
    FLock.Release;
  end;
end;

function TQuicNetVerdictPool.Occupied: Int32;
begin
  FLock.Acquire;
  try
    Result := FOccupied;
  finally
    FLock.Release;
  end;
end;

function TQuicNetVerdictPool.Queued: Int32;
begin
  FLock.Acquire;
  try
    Result := FWaiting.Count;
  finally
    FLock.Release;
  end;
end;

function TQuicNetVerdictPool.NextJob(AWorker: UInt64; out AJob: TQuicNetVerdictJob): Boolean;
var
  LMailbox: TQuicNetMailbox;
begin
  AJob := Default(TQuicNetVerdictJob);
  FLock.Acquire;
  try
    LMailbox := Find(AWorker);
  finally
    FLock.Release;
  end;
  // only this worker's Retire frees its mailbox
  repeat
    LMailbox.Signal.WaitFor(INFINITE);
    FLock.Acquire;
    try
      if FShut then
        Exit(False);
      if LMailbox.State = TQuicNetWorkerState.Resolving then
      begin
        // the mailbox keeps no copy of the chain past the job
        AJob := LMailbox.Job;
        LMailbox.Job := Default(TQuicNetVerdictJob);
        Exit(True);
      end;
    finally
      FLock.Release;
    end;
  until False;
end;

function TQuicNetVerdictPool.Deliver(AWorker: UInt64;
  const AVerdict: TQuicNetVerdict): Boolean;
var
  LMailbox: TQuicNetMailbox;
begin
  FLock.Acquire;
  try
    LMailbox := Find(AWorker);
    Dec(FOccupied);
    // nothing is delivered to a closing owner
    Result := not FShut;
    if Result then
    begin
      LMailbox.Verdict := AVerdict;
      LMailbox.State := TQuicNetWorkerState.Posted;
      try
        FSockets.Wake;
      except
        // the verdict stays in the mailbox: the loop takes it at its next wake, at most
        // TQuicEventLoop.MaxWait later
      end;
    end
    else
      LMailbox.State := TQuicNetWorkerState.Idle;
  finally
    FLock.Release;
  end;
end;

procedure TQuicNetVerdictPool.Retire(AWorker: UInt64);
var
  LMailbox: TQuicNetMailbox;
begin
  FLock.Acquire;
  try
    LMailbox := Find(AWorker);
    // a job handed over that was never run
    if LMailbox.State = TQuicNetWorkerState.Resolving then
      Dec(FOccupied);
    FMailboxes.Remove(LMailbox);
    FWaiters.SignalAll;
  finally
    FLock.Release;
  end;
end;

end.
