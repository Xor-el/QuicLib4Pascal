{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicDriverTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}
{$SCOPEDENUMS ON}

uses
  SysUtils,
  Generics.Collections,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicConnectionHandle,
  QlpQuicVersions,
  QlpQuicTraceTypes,
  QlpIQuicTraceSink,
  QlpQuicEndpointTypes,
  QlpQuicConnectionTypes,
  QlpIQuicIncoming,
  QlpIQuicConnection,
  QlpIQuicEndpoint,
  QlpQuicEndpoint,
  QlpIQuicDriverDirtyList,
  QlpIQuicEndpointDriver,
  QlpQuicEndpointDriver,
  MockQuicClock,
  SupportQuicEndpoint,
  QuicLibTestBase;

type
  TTestDriverSinks = class;

  /// <summary>A trace sink that counts its destruction, and raises when told to.</summary>
  TTestDriverSink = class(TInterfacedObject, IQuicTraceSink)
  strict private
  var
    FFactory: TTestDriverSinks;
  public
  var
    RaiseOnClose: Boolean;
    constructor Create(AFactory: TTestDriverSinks);
    destructor Destroy; override;
    procedure Write(const AEvent: TQuicTraceEvent);
  end;

  /// <summary>Gives each connection a sink of its own and keeps no reference to it.</summary>
  TTestDriverSinks = class(TInterfacedObject, IQuicTraceSinkFactory)
  public
  var
    Created, Destroyed: Int32;
    RaiseOnClose: Boolean;
    function CreateSink(AHandle: TQuicConnectionHandle): IQuicTraceSink;
  end;

  /// <summary>A dirty list that counts its marks.</summary>
  TTestDirtyList = class(TInterfacedObject, IQuicDriverDirtyList)
  public
  var
    Marks: Int32;
    procedure MarkDirty(AHandle: TQuicConnectionHandle);
  end;

  /// <summary>One event a driver gave.</summary>
  TTestDriverEvent = record
    Handle: TQuicConnectionHandle;
    Event: TQuicConnectionEvent;
  end;

  /// <summary>The endpoint driver.</summary>
  TTestQuicDriver = class(TQuicLibTestCaseBase)
  strict private
  var
    FSetup: TSupportQuicEndpointSetup;
    FSinks: IQuicTraceSinkFactory;
    FClock: TMockQuicClock;
    FClient, FServer: IQuicEndpointDriver;
    FServerRole: IQuicServerEndpointDriver;
    FEvents: TList<TTestDriverEvent>;
    FAccepted: TList<TQuicConnectionHandle>;
    FBuffer: TBytes;
    FSentDatagrams: Int32;
    FAutoAccept: Boolean;
    FClientAddress, FServerAddress: TQuicAddress;
    procedure NewDrivers;
    // moves one datagram each way until neither driver has more
    procedure Exchange;
    function Deliver(const AFrom, ATo: IQuicEndpointDriver;
      const AFromAddress, AToAddress: TQuicAddress): Boolean;
    procedure TakeEvents;
    procedure RunFor(ADuration: TQuicDuration);
    function Connect: TQuicConnectionHandle;
    // a new connection of the client, taken by the server without reading any event
    function AcceptOneMore: TQuicConnectionHandle;
    function Saw(AKind: TQuicConnectionEventKind; AHandle: TQuicConnectionHandle): Boolean;
    function ConnectionOf(const ADriver: IQuicEndpointDriver;
      AHandle: TQuicConnectionHandle): IQuicConnection;
    function PolledDatagram(const ADriver: IQuicEndpointDriver): Int32;
    // the facet of a server driver that holds one undecided incoming, whose own reference is gone
    // when this returns
    function TakeFacet: IQuicServerEndpointDriver;
    function Sinks: TTestDriverSinks;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestManyConnectionsThroughOneDriver;
    procedure TestTheServerRoleIsAFacet;
    procedure TestTheFacetAloneKeepsTheDriver;
    procedure TestTheDecisionsThroughTheDriver;
    procedure TestFreeingADriverFreesItsConnections;
    procedure TestARaisingCloseStillSendsAndTimesOut;
    procedure TestAVerdictGoesOutAtTheNextPoll;
    procedure TestAReadThatFreesCreditGoesOutAtTheNextPoll;
    procedure TestAStreamFreedByItsLastEventRaisesTheLimit;
    procedure TestARemovedConnectionIsDetached;
    procedure TestAHandleIsKeptWhileItsEventsWait;
    procedure TestIncomingsComeInTheOrderOfArrival;
    procedure TestConnectionsTakeTurns;
    procedure TestResponsesAreQueuedAndBounded;
    procedure TestASmallBufferIsRefused;
  end;

implementation

{ TTestDriverSink }

constructor TTestDriverSink.Create(AFactory: TTestDriverSinks);
begin
  inherited Create;
  FFactory := AFactory;
  Inc(AFactory.Created);
end;

destructor TTestDriverSink.Destroy;
begin
  Inc(FFactory.Destroyed);
  inherited Destroy;
end;

procedure TTestDriverSink.Write(const AEvent: TQuicTraceEvent);
begin
  if RaiseOnClose and (AEvent.Kind = TQuicTraceEventKind.ConnectionClosed) then
    raise Exception.Create('the sink');
end;

{ TTestDriverSinks }

function TTestDriverSinks.CreateSink(AHandle: TQuicConnectionHandle): IQuicTraceSink;
var
  LSink: TTestDriverSink;
begin
  LSink := TTestDriverSink.Create(Self);
  LSink.RaiseOnClose := RaiseOnClose;
  Result := LSink;
end;

{ TTestDirtyList }

procedure TTestDirtyList.MarkDirty(AHandle: TQuicConnectionHandle);
begin
  Inc(Marks);
end;

{ TTestQuicDriver }

function TTestQuicDriver.Sinks: TTestDriverSinks;
begin
  Result := FSinks as TTestDriverSinks;
end;

procedure TTestQuicDriver.SetUp;
begin
  inherited SetUp;
  FSetup := TSupportQuicEndpointSetup.Create;
  FSinks := TTestDriverSinks.Create;
  FClock := TMockQuicClock.Create(1000000);
  FEvents := TList<TTestDriverEvent>.Create;
  FAccepted := TList<TQuicConnectionHandle>.Create;
  SetLength(FBuffer, 1500);
  FAutoAccept := True;
  FSentDatagrams := 0;
  FClientAddress := TSupportQuicNetwork.Address(50000);
  FServerAddress := TSupportQuicNetwork.Address(4433);
end;

procedure TTestQuicDriver.TearDown;
begin
  FServerRole := nil;
  FClient := nil;
  FServer := nil;
  FreeAndNil(FAccepted);
  FreeAndNil(FEvents);
  FreeAndNil(FClock);
  FSinks := nil;
  FreeAndNil(FSetup);
  inherited TearDown;
end;

procedure TTestQuicDriver.NewDrivers;
var
  LEndpoint: IQuicEndpoint;
begin
  LEndpoint := TQuicEndpoint.Open(FSetup.ClientEndpointConfig);
  FClient := TQuicEndpointDriver.Open(LEndpoint);
  LEndpoint := TQuicEndpoint.Open(FSetup.ServerEndpointConfig, FSetup.ServerConfig);
  FServer := TQuicEndpointDriver.Open(LEndpoint);
  CheckTrue(Supports(FServer, IQuicServerEndpointDriver, FServerRole), 'a server driver');
end;

function TTestQuicDriver.Deliver(const AFrom, ATo: IQuicEndpointDriver;
  const AFromAddress, AToAddress: TQuicAddress): Boolean;
var
  LTransmit: TQuicTransmit;
  LInfo: TQuicDatagramInfo;
  LData: TBytes;
begin
  Result := AFrom.PollTransmit(FClock.Now, FBuffer, 0, System.Length(FBuffer), LTransmit);
  if not Result then
    Exit;
  Inc(FSentDatagrams);
  LData := System.Copy(FBuffer, 0, LTransmit.Size);
  LInfo := Default(TQuicDatagramInfo);
  LInfo.Remote := AFromAddress;
  LInfo.Local := AToAddress;
  ATo.HandleDatagram(FClock.Now, LInfo, LData, 0, System.Length(LData));
end;

procedure TTestQuicDriver.Exchange;
var
  LIncoming: IQuicIncoming;
  LHandle: TQuicConnectionHandle;
  LMoved: Boolean;
  LRounds: Int32;
begin
  LRounds := 0;
  repeat
    LMoved := Deliver(FClient, FServer, FClientAddress, FServerAddress);
    LMoved := Deliver(FServer, FClient, FServerAddress, FClientAddress) or LMoved;
    while FAutoAccept and FServerRole.TryNextIncoming(LIncoming) do
    begin
      FServerRole.Accept(FClock.Now, LIncoming, LHandle);
      FAccepted.Add(LHandle);
      LMoved := True;
    end;
    Inc(LRounds);
    CheckTrue(LRounds < 5000, 'the drivers go quiet');
  until not LMoved;
  TakeEvents;
end;

procedure TTestQuicDriver.TakeEvents;
var
  LEntry, LIgnored: TTestDriverEvent;
begin
  while FClient.TryNextConnectionEvent(LEntry.Handle, LEntry.Event) do
    FEvents.Add(LEntry);
  while FServer.TryNextConnectionEvent(LIgnored.Handle, LIgnored.Event) do
    ;
end;

procedure TTestQuicDriver.RunFor(ADuration: TQuicDuration);
var
  LEnd, LNext, LDeadline: TQuicInstant;
  LSteps: Int32;
  LFound: Boolean;
begin
  LEnd := FClock.Now + ADuration;
  LSteps := 0;
  repeat
    Exchange;
    LFound := FClient.NextTimeout(LNext);
    if FServer.NextTimeout(LDeadline) and ((not LFound) or (LDeadline < LNext)) then
    begin
      LNext := LDeadline;
      LFound := True;
    end;
    if (not LFound) or (LNext > LEnd) then
      Break;
    FClock.AdvanceTo(LNext);
    FClient.HandleTimeout(FClock.Now);
    FServer.HandleTimeout(FClock.Now);
    Inc(LSteps);
    CheckTrue(LSteps < 5000, 'the timers move on');
  until False;
  FClock.AdvanceTo(LEnd);
  Exchange;
end;

function TTestQuicDriver.Connect: TQuicConnectionHandle;
begin
  FClient.Connect(FClock.Now, FSetup.ClientConfig, FClientAddress, FServerAddress, 'localhost',
    Result);
end;

function TTestQuicDriver.Saw(AKind: TQuicConnectionEventKind;
  AHandle: TQuicConnectionHandle): Boolean;
var
  LI: Int32;
begin
  for LI := 0 to FEvents.Count - 1 do
    if (FEvents[LI].Event.Kind = AKind) and (FEvents[LI].Handle = AHandle) then
      Exit(True);
  Result := False;
end;

function TTestQuicDriver.ConnectionOf(const ADriver: IQuicEndpointDriver;
  AHandle: TQuicConnectionHandle): IQuicConnection;
begin
  CheckTrue(ADriver.TryGetConnection(AHandle, Result), 'the connection is held');
end;

function TTestQuicDriver.PolledDatagram(const ADriver: IQuicEndpointDriver): Int32;
var
  LTransmit: TQuicTransmit;
begin
  Result := 0;
  if ADriver.PollTransmit(FClock.Now, FBuffer, 0, System.Length(FBuffer), LTransmit) then
    Result := LTransmit.Size;
end;

procedure TTestQuicDriver.TestManyConnectionsThroughOneDriver;
const
  Count = 40;
var
  LHandles: array[0..Count - 1] of TQuicConnectionHandle;
  LConnection: IQuicConnection;
  LI, LTotal: Int32;
  LId: UInt64;
  LRead: TBytes;
  LFinished: Boolean;
begin
  NewDrivers;
  for LI := 0 to Count - 1 do
    LHandles[LI] := Connect;
  RunFor(100000);
  CheckEquals(Count, FAccepted.Count, 'every one accepted');
  for LI := 0 to Count - 1 do
  begin
    CheckTrue(Saw(TQuicConnectionEventKind.HandshakeConfirmed, LHandles[LI]),
      Format('connection %d', [LI]));
    LConnection := ConnectionOf(FClient, LHandles[LI]);
    CheckTrue(LConnection.Streams.TryOpen(TQuicStreamDirection.Unidirectional, LId));
    LConnection.Streams.Write(LId, RepeatByte(Byte(LI), 3000), 0, 3000);
    LConnection.Streams.Finish(LId);
  end;
  RunFor(100000);
  SetLength(LRead, 4000);
  LTotal := 0;
  for LI := 0 to Count - 1 do
  begin
    LConnection := ConnectionOf(FServer, FAccepted[LI]);
    CheckTrue(LConnection.Streams.TryAccept(TQuicStreamDirection.Unidirectional, LId));
    CheckEquals(3000, LConnection.Streams.Read(LId, LRead, 0, 4000, LFinished));
    CheckTrue(LFinished);
    Inc(LTotal, LRead[0]);
  end;
  CheckEquals(Count * (Count - 1) div 2, LTotal, 'each had its own data');
end;

procedure TTestQuicDriver.TestTheServerRoleIsAFacet;
var
  LRole: IQuicServerEndpointDriver;
begin
  NewDrivers;
  CheckFalse(Supports(FClient, IQuicServerEndpointDriver, LRole), 'client only');
end;

function TTestQuicDriver.TakeFacet: IQuicServerEndpointDriver;
var
  LEndpoint: IQuicEndpoint;
  LDriver: IQuicEndpointDriver;
  LInfo: TQuicDatagramInfo;
  LData: TBytes;
begin
  LEndpoint := TQuicEndpoint.Open(FSetup.ServerEndpointConfig, FSetup.ServerConfig);
  LDriver := TQuicEndpointDriver.Open(LEndpoint);
  LInfo := Default(TQuicDatagramInfo);
  LInfo.Remote := FClientAddress;
  LInfo.Local := FServerAddress;
  LData := TSupportQuicDatagrams.Initial(TSupportQuicDatagrams.Cid(1), 1200);
  LDriver.HandleDatagram(FClock.Now, LInfo, LData, 0, System.Length(LData));
  CheckTrue(Supports(LDriver, IQuicServerEndpointDriver, Result), 'a server driver');
end;

procedure TTestQuicDriver.TestTheFacetAloneKeepsTheDriver;
var
  LFacet: IQuicServerEndpointDriver;
  LIncoming: IQuicIncoming;
  LHandle: TQuicConnectionHandle;
  LConnection: IQuicConnection;
begin
  LFacet := TakeFacet;
  // the driver reference is released; the facet does not answer it, and does not need it
  CheckFalse(Supports(LFacet, IQuicEndpointDriver), 'the facet is not the driver');
  CheckTrue(LFacet.TryNextIncoming(LIncoming), 'the incoming');
  LConnection := LFacet.Accept(FClock.Now, LIncoming, LHandle);
  CheckTrue(LConnection <> nil, 'it accepts');
  CheckFalse(Supports(LFacet, IQuicEndpointDriver), 'still not the driver');
end;

procedure TTestQuicDriver.TestTheDecisionsThroughTheDriver;
var
  LHandle: TQuicConnectionHandle;
  LIncoming: IQuicIncoming;
begin
  FAutoAccept := False;
  NewDrivers;
  // refused: the close goes out at the next poll
  LHandle := Connect;
  Exchange;
  CheckTrue(FServerRole.TryNextIncoming(LIncoming));
  CheckTrue(FServerRole.Refuse(FClock.Now, LIncoming));
  Exchange;
  CheckTrue(Saw(TQuicConnectionEventKind.ConnectionLost, LHandle), 'refused');
  // retried, then accepted
  LHandle := Connect;
  Exchange;
  CheckTrue(FServerRole.TryNextIncoming(LIncoming));
  CheckTrue(FServerRole.Retry(FClock.Now, LIncoming));
  Exchange;
  CheckTrue(FServerRole.TryNextIncoming(LIncoming), 'the retried Initial');
  CheckTrue(LIncoming.HasValidatedAddress);
  CheckFalse(FServerRole.Retry(FClock.Now, LIncoming), 'no second Retry');
  FAutoAccept := True;
  FServerRole.Accept(FClock.Now, LIncoming, LHandle);
  RunFor(100000);
  // ignored
  FAutoAccept := False;
  Connect;
  Exchange;
  CheckTrue(FServerRole.TryNextIncoming(LIncoming));
  FServerRole.Ignore(LIncoming);
  CheckEquals(0, PolledDatagram(FServer), 'nothing sent');
  CheckFalse(FServerRole.TryNextIncoming(LIncoming));
end;

procedure TTestQuicDriver.TestFreeingADriverFreesItsConnections;
var
  LI: Int32;
begin
  FSetup.ClientEndpoint.WithTrace(FSinks);
  FSetup.ServerEndpoint.WithTrace(FSinks);
  NewDrivers;
  for LI := 1 to 5 do
    Connect;
  RunFor(100000);
  CheckEquals(10, Sinks.Created, 'five connections each side');
  CheckEquals(0, Sinks.Destroyed);
  FServerRole := nil;
  FClient := nil;
  FServer := nil;
  CheckEquals(10, Sinks.Destroyed, 'every sink freed with its connection');
end;

procedure TTestQuicDriver.TestARaisingCloseStillSendsAndTimesOut;
var
  LHandle: TQuicConnectionHandle;
  LConnection: IQuicConnection;
  LDeadline, LBefore: TQuicInstant;
  LRaised: Boolean;
begin
  Sinks.RaiseOnClose := True;
  FSetup.ClientEndpoint.WithTrace(FSinks);
  NewDrivers;
  LHandle := Connect;
  RunFor(100000);
  LConnection := ConnectionOf(FClient, LHandle);
  CheckTrue(FClient.NextTimeout(LBefore), 'idle timer');
  LRaised := False;
  try
    LConnection.Close(FClock.Now, 3, nil);
  except
    on Exception do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'the sink raised through Close');
  CheckTrue(FClient.NextTimeout(LDeadline), 'the close timer');
  CheckTrue(LDeadline < LBefore, 'earlier than the idle timer');
  CheckTrue(PolledDatagram(FClient) > 0, 'the CONNECTION_CLOSE');
end;

procedure TTestQuicDriver.TestAVerdictGoesOutAtTheNextPoll;
var
  LHandle: TQuicConnectionHandle;
  LConnection: IQuicConnection;
  LI: Int32;
begin
  FSetup.MockClient.Options.Park := True;
  NewDrivers;
  for LI := 0 to 1 do
  begin
    LHandle := Connect;
    Exchange;
    LConnection := ConnectionOf(FClient, LHandle);
    CheckTrue(LConnection.PeerVerdict.Awaiting, 'parked');
    if LI = 1 then
    begin
      // answered after the driver has polled several times more
      PolledDatagram(FClient);
      PolledDatagram(FClient);
      PolledDatagram(FClient);
    end;
    CheckEquals(0, PolledDatagram(FClient), 'nothing to send while parked');
    LConnection.PeerVerdict.Accept(FClock.Now);
    CheckTrue(PolledDatagram(FClient) > 0, Format('the flight, case %d', [LI]));
  end;
end;

procedure TTestQuicDriver.TestAReadThatFreesCreditGoesOutAtTheNextPoll;
var
  LHandle: TQuicConnectionHandle;
  LClientConnection, LServerConnection: IQuicConnection;
  LId, LAccepted: UInt64;
  LRead: TBytes;
  LFinished: Boolean;
  LI: Int32;
begin
  FSetup.ServerTransport.WithStreamWindow(2000);
  NewDrivers;
  LHandle := Connect;
  RunFor(100000);
  LClientConnection := ConnectionOf(FClient, LHandle);
  CheckTrue(LClientConnection.Streams.TryOpen(TQuicStreamDirection.Unidirectional, LId));
  LClientConnection.Streams.Write(LId, RepeatByte(1, 6000), 0, 6000);
  RunFor(200000);
  LServerConnection := ConnectionOf(FServer, FAccepted[0]);
  CheckTrue(LServerConnection.Streams.TryAccept(TQuicStreamDirection.Unidirectional,
    LAccepted));
  for LI := 1 to 3 do
    PolledDatagram(FServer);
  CheckEquals(0, PolledDatagram(FServer), 'quiet');
  SetLength(LRead, 2000);
  CheckEquals(2000, LServerConnection.Streams.Read(LAccepted, LRead, 0, 2000, LFinished));
  CheckTrue(PolledDatagram(FServer) > 0, 'MAX_STREAM_DATA');
end;

procedure TTestQuicDriver.TestAStreamFreedByItsLastEventRaisesTheLimit;
var
  LHandle: TQuicConnectionHandle;
  LClientConnection, LServerConnection: IQuicConnection;
  LId, LAccepted: UInt64;
  LRead: TBytes;
  LFinished: Boolean;
begin
  FSetup.ServerTransport.WithMaxStreamsBidi(1);
  NewDrivers;
  LHandle := Connect;
  RunFor(100000);
  LClientConnection := ConnectionOf(FClient, LHandle);
  CheckTrue(LClientConnection.Streams.TryOpen(TQuicStreamDirection.Bidirectional, LId));
  LClientConnection.Streams.Write(LId, RepeatByte(1, 10), 0, 10);
  LClientConnection.Streams.Finish(LId);
  RunFor(100000);
  LServerConnection := ConnectionOf(FServer, FAccepted[0]);
  CheckTrue(LServerConnection.Streams.TryAccept(TQuicStreamDirection.Bidirectional,
    LAccepted));
  SetLength(LRead, 100);
  CheckEquals(10, LServerConnection.Streams.Read(LAccepted, LRead, 0, 100, LFinished));
  CheckTrue(LFinished, 'the request ended');
  CheckFalse(LClientConnection.Streams.TryOpen(TQuicStreamDirection.Bidirectional, LId),
    'no second stream yet');
  // the server's side is done once the answer is acknowledged and the event that says so is
  // taken, which is the last thing to happen on the connection
  LServerConnection.Streams.Write(LAccepted, RepeatByte(2, 10), 0, 10);
  LServerConnection.Streams.Finish(LAccepted);
  RunFor(1000000);
  CheckTrue(LClientConnection.Streams.TryOpen(TQuicStreamDirection.Bidirectional, LId),
    'MAX_STREAMS went out');
end;

procedure TTestQuicDriver.TestARemovedConnectionIsDetached;
var
  LHandle, LSecond: TQuicConnectionHandle;
  LOld: IQuicConnection;
  LAttach: IQuicDriverAttach;
  LList: IQuicDriverDirtyList;
begin
  NewDrivers;
  LHandle := Connect;
  RunFor(100000);
  LOld := ConnectionOf(FClient, LHandle);
  LOld.Close(FClock.Now, 0, nil);
  RunFor(30000000);
  CheckFalse(FClient.TryGetConnection(LHandle, LOld), 'gone');
  CheckTrue(Saw(TQuicConnectionEventKind.HandshakeComplete, LHandle));
  LSecond := Connect;
  CheckEquals(LHandle, LSecond, 'the handle is taken again');
  CheckTrue(FClient.TryGetConnection(LSecond, LOld));
  RunFor(100000);
  // the first connection was detached: it can be attached anew, and then marks that list
  LOld := ConnectionOf(FClient, LSecond);
  LOld.Close(FClock.Now, 0, nil);
  RunFor(30000000);
  LList := TTestDirtyList.Create;
  CheckTrue(Supports(LOld, IQuicDriverAttach, LAttach), 'attachable');
  LAttach.AttachDriver(LList, 9);
  LOld.Streams.SetMaxConcurrent(TQuicStreamDirection.Bidirectional, 1);
  CheckEquals(1, (LList as TTestDirtyList).Marks, 'it marks the list it is on');
end;

function TTestQuicDriver.AcceptOneMore: TQuicConnectionHandle;
var
  LIncoming: IQuicIncoming;
  LTries: Int32;
begin
  Connect;
  LTries := 0;
  while not FServerRole.TryNextIncoming(LIncoming) do
  begin
    CheckTrue(Deliver(FClient, FServer, FClientAddress, FServerAddress), 'an Initial');
    Inc(LTries);
    CheckTrue(LTries < 20, 'an incoming');
  end;
  FServerRole.Accept(FClock.Now, LIncoming, Result);
end;

procedure TTestQuicDriver.TestAHandleIsKeptWhileItsEventsWait;
var
  LFirst: TQuicConnectionHandle;
  LEntry: TTestDriverEvent;
  LConnection: IQuicConnection;
  LLost: Boolean;
begin
  NewDrivers;
  Connect;
  RunFor(100000);
  LFirst := FAccepted[0];
  // the server's connection times out idle, and its events stay unread
  FClock.AdvanceTo(FClock.Now + 120000000);
  FServer.HandleTimeout(FClock.Now);
  CheckFalse(FServer.TryGetConnection(LFirst, LConnection), 'gone');
  CheckTrue(AcceptOneMore <> LFirst, 'not the handle with events to read');
  LLost := False;
  while FServer.TryNextConnectionEvent(LEntry.Handle, LEntry.Event) do
    LLost := LLost or ((LEntry.Handle = LFirst) and
      (LEntry.Event.Kind = TQuicConnectionEventKind.ConnectionLost));
  CheckTrue(LLost, 'ConnectionLost under the first handle');
  CheckEquals(LFirst, AcceptOneMore, 'free once they are read');
end;

procedure TTestQuicDriver.TestIncomingsComeInTheOrderOfArrival;
const
  // arrivals, and takes as negative counts: the queue wraps, then grows while wrapped
  Steps: array[0..5] of Int32 = (3, -2, 3, -1, 9, -12);
var
  LInfo: TQuicDatagramInfo;
  LIncoming: IQuicIncoming;
  LStep, LI, LArrived, LTaken: Int32;
begin
  NewDrivers;
  LInfo := Default(TQuicDatagramInfo);
  LArrived := 0;
  LTaken := 0;
  for LStep := 0 to High(Steps) do
    for LI := 1 to Abs(Steps[LStep]) do
      if Steps[LStep] > 0 then
      begin
        Inc(LArrived);
        LInfo.Remote := TSupportQuicNetwork.Address(1000 + LArrived);
        FServer.HandleDatagram(FClock.Now, LInfo,
          TSupportQuicDatagrams.Initial(TSupportQuicDatagrams.Cid(LArrived), 1200), 0, 1200);
      end
      else
      begin
        Inc(LTaken);
        CheckTrue(FServerRole.TryNextIncoming(LIncoming), Format('incoming %d', [LTaken]));
        CheckEquals(1000 + LTaken, LIncoming.Remote.Port, Format('incoming %d', [LTaken]));
      end;
  CheckFalse(FServerRole.TryNextIncoming(LIncoming), 'no more');
end;

procedure TTestQuicDriver.TestConnectionsTakeTurns;
var
  LHandles: array[0..1] of TQuicConnectionHandle;
  LConnection: IQuicConnection;
  LI: Int32;
  LId: UInt64;
  LTransmit: TQuicTransmit;
  LCids: array[0..5] of TBytes;
begin
  NewDrivers;
  LHandles[0] := Connect;
  LHandles[1] := Connect;
  RunFor(100000);
  for LI := 0 to 1 do
  begin
    LConnection := ConnectionOf(FClient, LHandles[LI]);
    CheckTrue(LConnection.Streams.TryOpen(TQuicStreamDirection.Unidirectional, LId));
    LConnection.Streams.Write(LId, RepeatByte(1, 8000), 0, 8000);
  end;
  for LI := 0 to 5 do
  begin
    CheckTrue(FClient.PollTransmit(FClock.Now, FBuffer, 0, System.Length(FBuffer),
      LTransmit), Format('datagram %d', [LI]));
    LCids[LI] := CopySpan(FBuffer, 1, 8);
  end;
  for LI := 1 to 5 do
    CheckFalse(SameBytes(LCids[LI], LCids[LI - 1]), Format('turn %d', [LI]));
end;

procedure TTestQuicDriver.TestResponsesAreQueuedAndBounded;
var
  LInfo: TQuicDatagramInfo;
  LData: TBytes;
  LI, LCount: Int32;
begin
  NewDrivers;
  LInfo := Default(TQuicDatagramInfo);
  LInfo.Remote := FClientAddress;
  LData := TSupportQuicDatagrams.LongPacket(UInt32($1A2A3A4A), 0, TSupportQuicDatagrams.Cid(1),
    nil, nil, 1200);
  for LI := 1 to 200 do
    FServer.HandleDatagram(FClock.Now, LInfo, LData, 0, 1200);
  LCount := 0;
  while PolledDatagram(FServer) > 0 do
    Inc(LCount);
  CheckEquals(64, LCount);
end;

procedure TTestQuicDriver.TestASmallBufferIsRefused;
var
  LTransmit: TQuicTransmit;
  LRaised: Boolean;
begin
  NewDrivers;
  Connect;
  LRaised := False;
  try
    FClient.PollTransmit(FClock.Now, FBuffer, 0, 1199, LTransmit);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised);
  CheckTrue(PolledDatagram(FClient) > 0, 'nothing was lost');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicDriver);
{$ELSE}
  RegisterTest(TTestQuicDriver.Suite);
{$ENDIF FPC}

end.
