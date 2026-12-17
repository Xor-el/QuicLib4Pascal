{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicEndpointDriver;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicConnectionHandle,
  QlpQuicEndpointTypes,
  QlpQuicConnectionTypes,
  QlpIQuicConfig,
  QlpIQuicIncoming,
  QlpIQuicConnection,
  QlpIQuicEndpoint,
  QlpIQuicDriverDirtyList,
  QlpIQuicEndpointDriver;

type
  /// <summary>
  /// Opens the default endpoint driver, over an endpoint it owns. It answers
  /// IQuicServerEndpointDriver when the endpoint answers IQuicServerEndpoint. Freeing it frees
  /// its connections. Hold it as IQuicEndpointDriver.
  /// </summary>
  TQuicEndpointDriver = class sealed(TObject)
  public
    /// <summary>Raises EQuicArgumentException for a nil endpoint.</summary>
    class function Open(const AEndpoint: IQuicEndpoint): IQuicEndpointDriver; static;
  end;

implementation

const
  // the stateless responses held at most; more are dropped, as the network would
  MaxQueuedResponses = 64;

type
  // the connections to poll again, by handle; it references nothing
  TQuicDriverDirtyList = class sealed(TInterfacedObject, IQuicDriverDirtyList,
    IQuicDriverDirtyQueue)
  strict private
  var
    FMarked: TArray<Boolean>;
    FHandles: TArray<TQuicConnectionHandle>;
    FCount: Int32;
  public
    procedure MarkDirty(AHandle: TQuicConnectionHandle);
    function TryTake(out AHandle: TQuicConnectionHandle): Boolean;
  end;

  // a FIFO of handles, each once at most
  THandleQueue = record
    Items: TArray<TQuicConnectionHandle>;
    Queued: TArray<Boolean>;
    Head, Count: Int32;
    procedure Add(AHandle: TQuicConnectionHandle);
    function TryPeek(out AHandle: TQuicConnectionHandle): Boolean;
    procedure Take;
  end;

  TSlot = record
    Connection: IQuicConnectionIo;
    Deadline: TQuicInstant;
    HasDeadline: Boolean;
    // how many connections have had the slot, so a stale heap entry is known
    Generation: UInt32;
    // the events of the removed connection the host has not taken, and the event that frees the
    // handle once it has
    Unread: Int32;
    Drained: TQuicEndpointEvent;
  end;

  // a FIFO of the incomings the host has not taken
  TIncomingQueue = record
    Items: TArray<IQuicIncoming>;
    Head, Count: Int32;
    procedure Add(const AIncoming: IQuicIncoming);
    function TryTake(out AIncoming: IQuicIncoming): Boolean;
  end;

  TDeadline = record
    Deadline: TQuicInstant;
    Handle: TQuicConnectionHandle;
    Generation: UInt32;
  end;

  TResponse = record
    Data: TBytes;
    Transmit: TQuicTransmit;
  end;

  TEventEntry = record
    Handle: TQuicConnectionHandle;
    Event: TQuicConnectionEvent;
  end;

  // a FIFO of events with their connections
  TEventQueue = record
    Items: TArray<TEventEntry>;
    Head, Count: Int32;
    procedure Add(const AEntry: TEventEntry);
    function TryTake(out AEntry: TEventEntry): Boolean;
  end;

  // everything a driver holds. The driver owns it and its server role, which live exactly as long
  // as the driver: the role works on this state, and a reference to the role is a reference to
  // the driver
  TQuicEndpointDriverState = class sealed(TObject)
  public
  var
    Endpoint: IQuicEndpoint;
    Server: IQuicServerEndpoint;
    Dirty: IQuicDriverDirtyQueue;
    Slots: TArray<TSlot>;
    Live: Int32;
    Heap: TArray<TDeadline>;
    HeapCount: Int32;
    ToSend, WithEvents: THandleQueue;
    // the events of connections already gone
    Backlog: TEventQueue;
    Responses: array[0..MaxQueuedResponses - 1] of TResponse;
    ResponseHead, ResponseCount: Int32;
    ResponseBuffer: TBytes;
    Incomings: TIncomingQueue;
    constructor Create(const AEndpoint: IQuicEndpoint);
    function Holds(AHandle: TQuicConnectionHandle): Boolean;
    procedure Register(AHandle: TQuicConnectionHandle;
      const AConnection: IQuicConnectionIo);
    procedure Update(AHandle: TQuicConnectionHandle);
    /// <summary>Hands the events of the connection to the endpoint. False when the connection
    /// drained and was removed: nothing may be scheduled for it then.</summary>
    function DrainEndpointEvents(AHandle: TQuicConnectionHandle): Boolean;
    procedure Remove(AHandle: TQuicConnectionHandle; const ADrained: TQuicEndpointEvent);
    procedure ForwardDrained(AHandle: TQuicConnectionHandle;
      const ADrained: TQuicEndpointEvent);
    procedure UpdateDirty;
    procedure Schedule(AHandle: TQuicConnectionHandle);
    procedure Push(const AEntry: TDeadline);
    procedure Pop;
    procedure DropStale;
    procedure Respond(const ATransmit: TQuicTransmit);
  end;

  // the server role, which a host reaches with Supports. A contained object forwards its
  // lifetime to its driver, so a host that holds only the role holds the driver, and it answers
  // its own interface and not the driver's
  TQuicEndpointDriverServerRole = class sealed(TContainedObject, IQuicServerEndpointDriver)
  strict private
  var
    // the driver's
    FState: TQuicEndpointDriverState;
  public
    constructor Create(const ADriver: IQuicEndpointDriver; AState: TQuicEndpointDriverState);
    function TryNextIncoming(out AIncoming: IQuicIncoming): Boolean;
    function Accept(ANow: TQuicInstant; const AIncoming: IQuicIncoming;
      out AHandle: TQuicConnectionHandle): IQuicConnection;
    function Refuse(ANow: TQuicInstant; const AIncoming: IQuicIncoming): Boolean;
    function Retry(ANow: TQuicInstant; const AIncoming: IQuicIncoming): Boolean;
    procedure Ignore(const AIncoming: IQuicIncoming);
  end;

  TQuicEndpointDriverImpl = class sealed(TInterfacedObject, IQuicEndpointDriver,
    IQuicServerEndpointDriver)
  strict private
  var
    FState: TQuicEndpointDriverState;
    // nil over a client-only endpoint, which then does not answer the facet
    FServerRole: TQuicEndpointDriverServerRole;
    function GetServerRole: IQuicServerEndpointDriver;
    // typed as the interface and read through a getter, so that a nil role never answers the
    // facet: a property typed as the role's class would, and the facet would then answer the
    // driver's own interfaces
    property ServerRole: IQuicServerEndpointDriver read GetServerRole
      implements IQuicServerEndpointDriver;
  public
    /// <summary>Raises EQuicArgumentException for a nil endpoint.</summary>
    constructor Create(const AEndpoint: IQuicEndpoint);
    destructor Destroy; override;

    procedure HandleDatagram(ANow: TQuicInstant; const AInfo: TQuicDatagramInfo;
      const AData: TBytes; AOffset, ALength: Int32);
    procedure HandleTimeout(ANow: TQuicInstant);
    function PollTransmit(ANow: TQuicInstant; const ABuffer: TBytes;
      ABufferOffset, ACapacity: Int32; out ATransmit: TQuicTransmit): Boolean;
    function NextTimeout(out ADeadline: TQuicInstant): Boolean;
    function TryNextConnectionEvent(out AHandle: TQuicConnectionHandle;
      out AEvent: TQuicConnectionEvent): Boolean;
    function Connect(ANow: TQuicInstant; const AConfig: IQuicClientConfig;
      const ALocal, ARemote: TQuicAddress; const AServerName: string;
      out AHandle: TQuicConnectionHandle): IQuicConnection;
    function TryGetConnection(AHandle: TQuicConnectionHandle;
      out AConnection: IQuicConnection): Boolean;
  end;

resourcestring
  SNilArgument = 'a nil argument';
  SSmallBuffer = 'the buffer must take %d bytes';

const
  // the smallest buffer a connection writes into (RFC 9000 14)
  MinCapacity = 1200;

{ TQuicEndpointDriver }

class function TQuicEndpointDriver.Open(const AEndpoint: IQuicEndpoint): IQuicEndpointDriver;
begin
  Result := TQuicEndpointDriverImpl.Create(AEndpoint) as IQuicEndpointDriver;
end;

{ TQuicDriverDirtyList }

procedure TQuicDriverDirtyList.MarkDirty(AHandle: TQuicConnectionHandle);
var
  LIndex: Int32;
begin
  LIndex := Int32(AHandle);
  if LIndex >= System.Length(FMarked) then
    SetLength(FMarked, 2 * LIndex + 4);
  if FMarked[LIndex] then
    Exit;
  FMarked[LIndex] := True;
  if FCount = System.Length(FHandles) then
    SetLength(FHandles, 2 * FCount + 4);
  FHandles[FCount] := AHandle;
  Inc(FCount);
end;

function TQuicDriverDirtyList.TryTake(out AHandle: TQuicConnectionHandle): Boolean;
begin
  AHandle := 0;
  Result := FCount > 0;
  if not Result then
    Exit;
  Dec(FCount);
  AHandle := FHandles[FCount];
  FMarked[Int32(AHandle)] := False;
end;

{ THandleQueue }

procedure THandleQueue.Add(AHandle: TQuicConnectionHandle);
var
  LNew: TArray<TQuicConnectionHandle>;
  LI: Int32;
begin
  if Int32(AHandle) >= System.Length(Queued) then
    SetLength(Queued, 2 * Int32(AHandle) + 4);
  if Queued[Int32(AHandle)] then
    Exit;
  Queued[Int32(AHandle)] := True;
  if Count = System.Length(Items) then
  begin
    LNew := nil;
    SetLength(LNew, 2 * Count + 4);
    for LI := 0 to Count - 1 do
      LNew[LI] := Items[(Head + LI) mod Count];
    Items := LNew;
    Head := 0;
  end;
  Items[(Head + Count) mod System.Length(Items)] := AHandle;
  Inc(Count);
end;

function THandleQueue.TryPeek(out AHandle: TQuicConnectionHandle): Boolean;
begin
  AHandle := 0;
  Result := Count > 0;
  if Result then
    AHandle := Items[Head];
end;

procedure THandleQueue.Take;
begin
  Queued[Int32(Items[Head])] := False;
  Head := (Head + 1) mod System.Length(Items);
  Dec(Count);
end;

{ TIncomingQueue }

procedure TIncomingQueue.Add(const AIncoming: IQuicIncoming);
var
  LNew: TArray<IQuicIncoming>;
  LI: Int32;
begin
  if Count = System.Length(Items) then
  begin
    LNew := nil;
    SetLength(LNew, 2 * Count + 4);
    for LI := 0 to Count - 1 do
      LNew[LI] := Items[(Head + LI) mod Count];
    Items := LNew;
    Head := 0;
  end;
  Items[(Head + Count) mod System.Length(Items)] := AIncoming;
  Inc(Count);
end;

function TIncomingQueue.TryTake(out AIncoming: IQuicIncoming): Boolean;
begin
  AIncoming := nil;
  Result := Count > 0;
  if not Result then
    Exit;
  AIncoming := Items[Head];
  Items[Head] := nil;
  Head := (Head + 1) mod System.Length(Items);
  Dec(Count);
end;

{ TEventQueue }

procedure TEventQueue.Add(const AEntry: TEventEntry);
var
  LNew: TArray<TEventEntry>;
  LI: Int32;
begin
  if Count = System.Length(Items) then
  begin
    LNew := nil;
    SetLength(LNew, 2 * Count + 4);
    for LI := 0 to Count - 1 do
      LNew[LI] := Items[(Head + LI) mod Count];
    Items := LNew;
    Head := 0;
  end;
  Items[(Head + Count) mod System.Length(Items)] := AEntry;
  Inc(Count);
end;

function TEventQueue.TryTake(out AEntry: TEventEntry): Boolean;
begin
  AEntry := Default(TEventEntry);
  Result := Count > 0;
  if not Result then
    Exit;
  AEntry := Items[Head];
  Items[Head] := Default(TEventEntry);
  Head := (Head + 1) mod System.Length(Items);
  Dec(Count);
end;

{ TQuicEndpointDriverState }

constructor TQuicEndpointDriverState.Create(const AEndpoint: IQuicEndpoint);
begin
  inherited Create;
  if AEndpoint = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  Endpoint := AEndpoint;
  Supports(AEndpoint, IQuicServerEndpoint, Server);
  Dirty := TQuicDriverDirtyList.Create as IQuicDriverDirtyQueue;
  SetLength(ResponseBuffer, MinCapacity);
end;

function TQuicEndpointDriverState.Holds(AHandle: TQuicConnectionHandle): Boolean;
begin
  Result := (AHandle < UInt32(System.Length(Slots))) and
    (Slots[Int32(AHandle)].Connection <> nil);
end;

procedure TQuicEndpointDriverState.Register(AHandle: TQuicConnectionHandle;
  const AConnection: IQuicConnectionIo);
var
  LAttach: IQuicDriverAttach;
begin
  if AHandle >= UInt32(System.Length(Slots)) then
    SetLength(Slots, 2 * Int32(AHandle) + 4);
  Slots[Int32(AHandle)].Connection := AConnection;
  Slots[Int32(AHandle)].HasDeadline := False;
  Inc(Slots[Int32(AHandle)].Generation);
  Inc(Live);
  if Supports(AConnection, IQuicDriverAttach, LAttach) then
    LAttach.AttachDriver(Dirty, AHandle);
  ToSend.Add(AHandle);
  Update(AHandle);
end;

procedure TQuicEndpointDriverState.Schedule(AHandle: TQuicConnectionHandle);
var
  LEntry: TDeadline;
  LDeadline: TQuicInstant;
  LConnection: IQuicConnectionIo;
  LI: Int32;
begin
  LConnection := Slots[Int32(AHandle)].Connection;
  if not LConnection.NextTimeout(LDeadline) then
  begin
    Slots[Int32(AHandle)].HasDeadline := False;
    Exit;
  end;
  if Slots[Int32(AHandle)].HasDeadline and (Slots[Int32(AHandle)].Deadline = LDeadline) then
    Exit;
  Slots[Int32(AHandle)].Deadline := LDeadline;
  Slots[Int32(AHandle)].HasDeadline := True;
  // stale entries are left behind; rebuild before they outgrow the live ones
  if HeapCount > 4 * Live + 64 then
  begin
    HeapCount := 0;
    for LI := 0 to System.Length(Slots) - 1 do
      if (Slots[LI].Connection <> nil) and Slots[LI].HasDeadline then
      begin
        LEntry.Deadline := Slots[LI].Deadline;
        LEntry.Handle := TQuicConnectionHandle(LI);
        LEntry.Generation := Slots[LI].Generation;
        Push(LEntry);
      end;
    Exit;
  end;
  LEntry.Deadline := LDeadline;
  LEntry.Handle := AHandle;
  LEntry.Generation := Slots[Int32(AHandle)].Generation;
  Push(LEntry);
end;

procedure TQuicEndpointDriverState.Push(const AEntry: TDeadline);
var
  LI, LParent: Int32;
begin
  if HeapCount = System.Length(Heap) then
    SetLength(Heap, 2 * HeapCount + 16);
  LI := HeapCount;
  Inc(HeapCount);
  while LI > 0 do
  begin
    LParent := (LI - 1) div 2;
    if Heap[LParent].Deadline <= AEntry.Deadline then
      Break;
    Heap[LI] := Heap[LParent];
    LI := LParent;
  end;
  Heap[LI] := AEntry;
end;

procedure TQuicEndpointDriverState.Pop;
var
  LLast: TDeadline;
  LI, LChild: Int32;
begin
  Dec(HeapCount);
  LLast := Heap[HeapCount];
  LI := 0;
  while 2 * LI + 1 < HeapCount do
  begin
    LChild := 2 * LI + 1;
    if (LChild + 1 < HeapCount) and (Heap[LChild + 1].Deadline < Heap[LChild].Deadline) then
      Inc(LChild);
    if LLast.Deadline <= Heap[LChild].Deadline then
      Break;
    Heap[LI] := Heap[LChild];
    LI := LChild;
  end;
  if HeapCount > 0 then
    Heap[LI] := LLast;
end;

procedure TQuicEndpointDriverState.DropStale;
var
  LIndex: Int32;
begin
  while HeapCount > 0 do
  begin
    LIndex := Int32(Heap[0].Handle);
    if (Slots[LIndex].Connection <> nil) and Slots[LIndex].HasDeadline and
      (Slots[LIndex].Generation = Heap[0].Generation) and
      (Slots[LIndex].Deadline = Heap[0].Deadline) then
      Exit;
    Pop;
  end;
end;

procedure TQuicEndpointDriverState.Update(AHandle: TQuicConnectionHandle);
begin
  // a drained connection is gone: nothing is scheduled for it
  if Slots[Int32(AHandle)].Connection.HasEndpointEvents and not DrainEndpointEvents(AHandle) then
    Exit;
  Schedule(AHandle);
  WithEvents.Add(AHandle);
end;

function TQuicEndpointDriverState.DrainEndpointEvents(AHandle: TQuicConnectionHandle): Boolean;
var
  LConnection: IQuicConnectionIo;
  LEvent: TQuicEndpointEvent;
  LReply: TQuicEndpointReply;
begin
  LConnection := Slots[Int32(AHandle)].Connection;
  while LConnection.TryNextEndpointEvent(LEvent) do
  begin
    if LEvent.Kind = TQuicEndpointEventKind.Drained then
    begin
      Remove(AHandle, LEvent);
      Exit(False);
    end;
    Endpoint.HandleConnectionEvent(AHandle, LEvent, LReply);
    if System.Length(LReply.ConnectionIds) > 0 then
    begin
      LConnection.HandleEndpointReply(LReply);
      // the frames that carry them wait to be sent
      ToSend.Add(AHandle);
    end;
  end;
  Result := True;
end;

procedure TQuicEndpointDriverState.ForwardDrained(AHandle: TQuicConnectionHandle;
  const ADrained: TQuicEndpointEvent);
var
  LReply: TQuicEndpointReply;
begin
  Endpoint.HandleConnectionEvent(AHandle, ADrained, LReply);
end;

procedure TQuicEndpointDriverState.Remove(AHandle: TQuicConnectionHandle;
  const ADrained: TQuicEndpointEvent);
var
  LConnection: IQuicConnectionIo;
  LAttach: IQuicDriverAttach;
  LEntry: TEventEntry;
begin
  LConnection := Slots[Int32(AHandle)].Connection;
  // what it still has to tell is kept for the host
  LEntry.Handle := AHandle;
  while LConnection.TryNextEvent(LEntry.Event) do
  begin
    Backlog.Add(LEntry);
    Inc(Slots[Int32(AHandle)].Unread);
  end;
  if Supports(LConnection, IQuicDriverAttach, LAttach) then
    LAttach.DetachDriver;
  Slots[Int32(AHandle)].Connection := nil;
  Slots[Int32(AHandle)].HasDeadline := False;
  Dec(Live);
  // the endpoint keeps the handle while the host has an event to take under it, so that no event
  // of this connection is read as one of the next
  if Slots[Int32(AHandle)].Unread = 0 then
    ForwardDrained(AHandle, ADrained)
  else
    Slots[Int32(AHandle)].Drained := ADrained;
end;

procedure TQuicEndpointDriverState.UpdateDirty;
var
  LHandle: TQuicConnectionHandle;
begin
  while Dirty.TryTake(LHandle) do
    if Holds(LHandle) then
    begin
      ToSend.Add(LHandle);
      Update(LHandle);
    end;
end;

procedure TQuicEndpointDriverState.Respond(const ATransmit: TQuicTransmit);
var
  LIndex: Int32;
begin
  if ResponseCount = MaxQueuedResponses then
    Exit;
  LIndex := (ResponseHead + ResponseCount) mod MaxQueuedResponses;
  Responses[LIndex].Data := System.Copy(ResponseBuffer, 0, ATransmit.Size);
  Responses[LIndex].Transmit := ATransmit;
  Inc(ResponseCount);
end;

{ TQuicEndpointDriverServerRole }

constructor TQuicEndpointDriverServerRole.Create(const ADriver: IQuicEndpointDriver;
  AState: TQuicEndpointDriverState);
begin
  inherited Create(ADriver);
  FState := AState;
end;

function TQuicEndpointDriverServerRole.TryNextIncoming(out AIncoming: IQuicIncoming): Boolean;
begin
  Result := FState.Incomings.TryTake(AIncoming);
end;

function TQuicEndpointDriverServerRole.Accept(ANow: TQuicInstant;
  const AIncoming: IQuicIncoming; out AHandle: TQuicConnectionHandle): IQuicConnection;
var
  LConnection: IQuicConnectionIo;
begin
  LConnection := FState.Server.Accept(ANow, AIncoming, AHandle);
  FState.Register(AHandle, LConnection);
  Result := LConnection;
end;

function TQuicEndpointDriverServerRole.Refuse(ANow: TQuicInstant;
  const AIncoming: IQuicIncoming): Boolean;
var
  LTransmit: TQuicTransmit;
begin
  Result := FState.Server.Refuse(ANow, AIncoming, FState.ResponseBuffer, LTransmit);
  if Result then
    FState.Respond(LTransmit);
end;

function TQuicEndpointDriverServerRole.Retry(ANow: TQuicInstant;
  const AIncoming: IQuicIncoming): Boolean;
var
  LTransmit: TQuicTransmit;
begin
  Result := FState.Server.Retry(ANow, AIncoming, FState.ResponseBuffer, LTransmit);
  if Result then
    FState.Respond(LTransmit);
end;

procedure TQuicEndpointDriverServerRole.Ignore(const AIncoming: IQuicIncoming);
begin
  FState.Server.Ignore(AIncoming);
end;

{ TQuicEndpointDriverImpl }

constructor TQuicEndpointDriverImpl.Create(const AEndpoint: IQuicEndpoint);
begin
  inherited Create;
  FState := TQuicEndpointDriverState.Create(AEndpoint);
  if FState.Server <> nil then
    FServerRole := TQuicEndpointDriverServerRole.Create(Self, FState);
end;

destructor TQuicEndpointDriverImpl.Destroy;
begin
  FServerRole.Free;
  FState.Free;
  inherited Destroy;
end;

function TQuicEndpointDriverImpl.GetServerRole: IQuicServerEndpointDriver;
begin
  Result := FServerRole;
end;

procedure TQuicEndpointDriverImpl.HandleDatagram(ANow: TQuicInstant;
  const AInfo: TQuicDatagramInfo; const AData: TBytes; AOffset, ALength: Int32);
var
  LRoute: TQuicDatagramRoute;
  LConnection: IQuicConnectionIo;
begin
  FState.Endpoint.HandleDatagram(ANow, AInfo, AData, AOffset, ALength, FState.ResponseBuffer,
    LRoute);
  case LRoute.Kind of
    TQuicDatagramRouteKind.ToConnection:
      if FState.Holds(LRoute.Handle) then
      begin
        LConnection := FState.Slots[Int32(LRoute.Handle)].Connection;
        LConnection.HandleDatagram(ANow, LRoute.Datagram);
        FState.ToSend.Add(LRoute.Handle);
        FState.Update(LRoute.Handle);
      end;
    TQuicDatagramRouteKind.NewConnection:
      FState.Incomings.Add(LRoute.Incoming);
    TQuicDatagramRouteKind.Respond:
      FState.Respond(LRoute.Response);
  end;
end;

procedure TQuicEndpointDriverImpl.HandleTimeout(ANow: TQuicInstant);
var
  LDue: TArray<TQuicConnectionHandle>;
  LCount, LI: Int32;
  LHandle: TQuicConnectionHandle;
  LConnection: IQuicConnectionIo;
begin
  FState.UpdateDirty;
  // collected first, so that a deadline a connection keeps is not taken twice
  LDue := nil;
  LCount := 0;
  FState.DropStale;
  while (FState.HeapCount > 0) and (FState.Heap[0].Deadline <= ANow) do
  begin
    if LCount = System.Length(LDue) then
      SetLength(LDue, 2 * LCount + 4);
    LDue[LCount] := FState.Heap[0].Handle;
    Inc(LCount);
    FState.Slots[Int32(FState.Heap[0].Handle)].HasDeadline := False;
    FState.Pop;
    FState.DropStale;
  end;
  for LI := 0 to LCount - 1 do
  begin
    LHandle := LDue[LI];
    if not FState.Holds(LHandle) then
      Continue;
    LConnection := FState.Slots[Int32(LHandle)].Connection;
    LConnection.HandleTimeout(ANow);
    FState.ToSend.Add(LHandle);
    FState.Update(LHandle);
  end;
end;

function TQuicEndpointDriverImpl.PollTransmit(ANow: TQuicInstant; const ABuffer: TBytes;
  ABufferOffset, ACapacity: Int32; out ATransmit: TQuicTransmit): Boolean;
var
  LHandle: TQuicConnectionHandle;
  LConnection: IQuicConnectionIo;
  LSize: Int32;
begin
  if (ABufferOffset < 0) or (ACapacity < MinCapacity) or
    (Int64(ABufferOffset) + ACapacity > System.Length(ABuffer)) then
    raise EQuicArgumentException.CreateResFmt(@SSmallBuffer, [MinCapacity]);
  ATransmit := Default(TQuicTransmit);
  FState.UpdateDirty;
  if FState.ResponseCount > 0 then
  begin
    ATransmit := FState.Responses[FState.ResponseHead].Transmit;
    LSize := System.Length(FState.Responses[FState.ResponseHead].Data);
    Move(FState.Responses[FState.ResponseHead].Data[0], ABuffer[ABufferOffset], LSize);
    FState.Responses[FState.ResponseHead].Data := nil;
    FState.ResponseHead := (FState.ResponseHead + 1) mod MaxQueuedResponses;
    Dec(FState.ResponseCount);
    Exit(True);
  end;
  // one datagram of each connection in turn
  while FState.ToSend.TryPeek(LHandle) do
  begin
    FState.ToSend.Take;
    if not FState.Holds(LHandle) then
      Continue;
    LConnection := FState.Slots[Int32(LHandle)].Connection;
    Result := LConnection.PollTransmit(ANow, 1, ABuffer, ABufferOffset, ACapacity, ATransmit);
    if Result then
      FState.ToSend.Add(LHandle);
    FState.Update(LHandle);
    if Result then
      Exit;
  end;
  Result := False;
end;

function TQuicEndpointDriverImpl.NextTimeout(out ADeadline: TQuicInstant): Boolean;
begin
  FState.UpdateDirty;
  FState.DropStale;
  ADeadline := 0;
  Result := FState.HeapCount > 0;
  if Result then
    ADeadline := FState.Heap[0].Deadline;
end;

function TQuicEndpointDriverImpl.TryNextConnectionEvent(out AHandle: TQuicConnectionHandle;
  out AEvent: TQuicConnectionEvent): Boolean;
var
  LConnection: IQuicConnectionIo;
  LEntry: TEventEntry;
begin
  AHandle := 0;
  AEvent := Default(TQuicConnectionEvent);
  FState.UpdateDirty;
  if FState.Backlog.TryTake(LEntry) then
  begin
    AHandle := LEntry.Handle;
    AEvent := LEntry.Event;
    Dec(FState.Slots[Int32(AHandle)].Unread);
    if FState.Slots[Int32(AHandle)].Unread = 0 then
      FState.ForwardDrained(AHandle, FState.Slots[Int32(AHandle)].Drained);
    Exit(True);
  end;
  while FState.WithEvents.TryPeek(AHandle) do
  begin
    if FState.Holds(AHandle) then
    begin
      LConnection := FState.Slots[Int32(AHandle)].Connection;
      if LConnection.TryNextEvent(AEvent) then
        Exit(True);
    end;
    FState.WithEvents.Take;
  end;
  AHandle := 0;
  Result := False;
end;

function TQuicEndpointDriverImpl.Connect(ANow: TQuicInstant; const AConfig: IQuicClientConfig;
  const ALocal, ARemote: TQuicAddress; const AServerName: string;
  out AHandle: TQuicConnectionHandle): IQuicConnection;
var
  LConnection: IQuicConnectionIo;
begin
  LConnection := FState.Endpoint.Connect(ANow, AConfig, ALocal, ARemote, AServerName, AHandle);
  FState.Register(AHandle, LConnection);
  Result := LConnection;
end;

function TQuicEndpointDriverImpl.TryGetConnection(AHandle: TQuicConnectionHandle;
  out AConnection: IQuicConnection): Boolean;
begin
  AConnection := nil;
  Result := FState.Holds(AHandle);
  if Result then
    AConnection := FState.Slots[Int32(AHandle)].Connection;
end;

end.
