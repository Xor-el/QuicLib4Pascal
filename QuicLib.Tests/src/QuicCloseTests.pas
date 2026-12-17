{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicCloseTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}
{$SCOPEDENUMS ON}

uses
  SysUtils,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicConnectionHandle,
  QlpQuicPacketHeader,
  QlpQuicFrame,
  QlpQuicTraceTypes,
  QlpQuicConnectionTypes,
  QlpQuicEndpointTypes,
  QlpIQuicConnection,
  QlpIQuicDriverDirtyList,
  SupportQuicPair,
  SupportQuicWire,
  SupportQuicTls,
  QuicLibTestBase;

type
  /// <summary>Counts the marks of a driver's dirty list.</summary>
  TQuicCountingDirtyList = class(TInterfacedObject, IQuicDriverDirtyList)
  public
  var
    Marks: Int32;
    Last: TQuicConnectionHandle;
    procedure MarkDirty(AHandle: TQuicConnectionHandle);
  end;

  /// <summary>Immediate close, closing and draining, where CONNECTION_CLOSE goes, and the one
  /// ConnectionClosed trace event (RFC 9000 10.2).</summary>
  TTestQuicClose = class(TQuicLibTestCaseBase)
  strict private
  const
    // three times the first probe timeout, with no round-trip sample and 25 ms of ack delay
    ThreePto = TQuicDuration(3 * (333000 + 4 * 166500 + 25000));
    ApplicationCode = UInt64(77);
  var
    FPair: TSupportQuicPair;
    // whether the server takes datagrams, which a send must have to be queued
    FServerDatagrams: Boolean;
    procedure NewPair(AReal: Boolean);
    procedure Established(AReal: Boolean);
    function CloseCount(ASide: TQuicSide): Int32;
    function Reason: TBytes;
    // the datagrams sent after the AFrom-th, as packets
    function SentAfter(AFrom: Int32): TArray<TSupportQuicPacket>;
    function HasType(const APackets: TArray<TSupportQuicPacket>;
      AType: TQuicPacketType): Boolean;
    function Find(const APackets: TArray<TSupportQuicPacket>; AType: TQuicPacketType;
      const AName: string): TQuicFrame;
    procedure CheckTransportClose(const APackets: TArray<TSupportQuicPacket>;
      AType: TQuicPacketType; const AName: string);
  protected
    procedure TearDown; override;
  published
    procedure TestApplicationCloseReachesThePeer;
    procedure TestRealApplicationCloseReachesThePeer;
    procedure TestAChangedErrorReasonLeavesTheStoredOne;
    procedure TestAChangedEventReasonLeavesTheStoredOne;
    procedure TestClosingAndDrainingLastThreePto;
    procedure TestCloseAgainDoesNothing;
    procedure TestACloseBeforeAnyReplyGoesInAnInitialPacket;
    procedure TestAServerClosingBeforeCompletionUsesEveryLevel;
    procedure TestAClientClosingAfterCompletionButBeforeConfirmation;
    procedure TestAfterConfirmationOnlyOneRtt;
    procedure TestAClosingEndpointRepeatsTheCloseLessAndLess;
    procedure TestAClosingEndpointDrainsOnThePeersClose;
    procedure TestALongReasonIsCutToTheDatagram;
    procedure TestALongReasonIsCutBetweenCharacters;
    procedure TestBadErrorCodeIsRefused;
    procedure TestCloseThenSecondCloseWritesOneEvent;
    procedure TestPeerCloseThenCloseWritesOneEvent;
    procedure TestPeerCloseWhileClosingWritesOneEvent;
    procedure TestRaisingSinkThroughCloseKeepsTheTransition;
    procedure TestRaisingSinkOnTheIdleTimeout;
    procedure TestRaisingSinkOnAPeerClose;
    procedure TestASinkThatAlwaysRaisesNeverEscapes;
    procedure TestADriverIsToldWhatHasToBePolled;
    procedure TestThePacketThatClosesIsTracedAsReceived;
    procedure TestAClosedConnectionTracesWhatItDrops;
    procedure TestUnreadableBytesAreTracedAsDropped;
  end;

implementation

{ TQuicCountingDirtyList }

procedure TQuicCountingDirtyList.MarkDirty(AHandle: TQuicConnectionHandle);
begin
  Inc(Marks);
  Last := AHandle;
end;

{ TTestQuicClose }

procedure TTestQuicClose.TearDown;
begin
  FreeAndNil(FPair);
  inherited TearDown;
end;

procedure TTestQuicClose.NewPair(AReal: Boolean);
var
  LSetup: TSupportQuicSetup;
begin
  FreeAndNil(FPair);
  if AReal then
    LSetup := TSupportQuicTls.NewSetup
  else
    LSetup := TSupportQuicSetup.CreateMock;
  try
    if FServerDatagrams then
      LSetup.ServerTransport.WithMaxDatagramFrameSize(65535);
    LSetup.WithoutPathMtu;
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Connect;
end;

procedure TTestQuicClose.Established(AReal: Boolean);
begin
  NewPair(AReal);
  CheckTrue(FPair.Handshake(5000000), 'completes');
  FPair.RunFor(1000000);
end;

function TTestQuicClose.CloseCount(ASide: TQuicSide): Int32;
begin
  Result := FPair.Recorder(ASide).Count(TQuicTraceEventKind.ConnectionClosed);
end;

function TTestQuicClose.Reason: TBytes;
begin
  Result := TBytes.Create($64, $6F, $6E, $65);
end;

function TTestQuicClose.SentAfter(AFrom: Int32): TArray<TSupportQuicPacket>;
var
  LI, LJ: Int32;
  LPackets: TArray<TSupportQuicPacket>;
begin
  Result := nil;
  for LI := AFrom to FPair.SentCount - 1 do
  begin
    LPackets := TSupportQuicWire.Parse(FPair.Sent(LI).Data, FPair.Sent(LI).Towards);
    for LJ := 0 to System.Length(LPackets) - 1 do
    begin
      SetLength(Result, System.Length(Result) + 1);
      Result[High(Result)] := LPackets[LJ];
    end;
  end;
end;

function TTestQuicClose.HasType(const APackets: TArray<TSupportQuicPacket>;
  AType: TQuicPacketType): Boolean;
var
  LI: Int32;
begin
  Result := False;
  for LI := 0 to System.Length(APackets) - 1 do
    if APackets[LI].PacketType = AType then
      Exit(True);
end;

function TTestQuicClose.Find(const APackets: TArray<TSupportQuicPacket>;
  AType: TQuicPacketType; const AName: string): TQuicFrame;
begin
  CheckTrue(TSupportQuicWire.TryFind(APackets, AType, TQuicFrameKind.ConnectionClose, Result),
    AName);
end;

procedure TTestQuicClose.CheckTransportClose(const APackets: TArray<TSupportQuicPacket>;
  AType: TQuicPacketType; const AName: string);
var
  LFrame: TQuicFrame;
begin
  LFrame := Find(APackets, AType, AName);
  CheckFalse(LFrame.IsApplication, AName + ': a transport close');
  CheckEqualsUInt64($0C, LFrame.ErrorCode, AName + ': APPLICATION_ERROR');
  CheckEquals(0, LFrame.DataLength, AName + ': no reason');
end;

procedure TTestQuicClose.TestApplicationCloseReachesThePeer;
var
  LError: TQuicConnectionError;
begin
  Established(False);
  FPair.Client.Close(FPair.Clock.Now, ApplicationCode, Reason);
  CheckTrue(FPair.Client.State = TQuicConnectionState.Closing, 'closing');
  CheckFalse(FPair.Saw(TQuicSide.Client, TQuicConnectionEventKind.ConnectionLost),
    'the application knows');
  FPair.RunFor(100000);
  CheckTrue(FPair.Server.State = TQuicConnectionState.Draining, 'draining');
  LError := FPair.LostError(TQuicSide.Server);
  CheckEquals(Ord(TQuicConnectionErrorKind.ApplicationPeer), Ord(LError.Kind), 'kind');
  CheckEqualsUInt64(ApplicationCode, LError.Code, 'code');
  CheckEqualBytes('reason', Reason, LError.Reason);
  CheckEquals(Ord(TQuicConnectionErrorKind.ApplicationLocal),
    Ord(FPair.Client.Error.Kind), 'the client''s own');
end;

procedure TTestQuicClose.TestThePacketThatClosesIsTracedAsReceived;
var
  LBefore: Int32;
begin
  Established(False);
  LBefore := FPair.Recorder(TQuicSide.Server).Count(TQuicTraceEventKind.PacketReceived);
  FPair.Client.Close(FPair.Clock.Now, ApplicationCode, Reason);
  FPair.RunFor(100000);
  CheckEquals(LBefore + 1,
    FPair.Recorder(TQuicSide.Server).Count(TQuicTraceEventKind.PacketReceived), 'the close');
end;

procedure TTestQuicClose.TestAClosedConnectionTracesWhatItDrops;
var
  LData: TBytes;
begin
  Established(False);
  FPair.Client.Close(FPair.Clock.Now, ApplicationCode, Reason);
  FPair.RunFor(100000);
  CheckTrue(FPair.Server.State = TQuicConnectionState.Draining, 'draining');
  LData := FPair.Sent(FPair.SentCount - 1).Data;
  FPair.Deliver(TQuicSide.Server, LData);
  CheckEquals(1, FPair.Recorder(TQuicSide.Server).CountDetail(TQuicTraceEventKind.PacketDropped,
    'closed'), 'one packet');
end;

procedure TTestQuicClose.TestUnreadableBytesAreTracedAsDropped;
var
  LData: TBytes;
  LRecorder: TSupportQuicTraceRecorder;
begin
  Established(False);
  LRecorder := FPair.Recorder(TQuicSide.Server);
  // a long header cut off after its version
  LData := TBytes.Create($C0, $00, $00, $00, $01);
  FPair.Deliver(TQuicSide.Server, LData);
  CheckEquals(1, LRecorder.CountDetail(TQuicTraceEventKind.PacketDropped, 'unreadable'),
    'dropped');
  CheckTrue(FPair.Server.State = TQuicConnectionState.Established, 'nothing else happens');
end;

procedure TTestQuicClose.TestRealApplicationCloseReachesThePeer;
var
  LError: TQuicConnectionError;
begin
  Established(True);
  FPair.Server.Close(FPair.Clock.Now, ApplicationCode, Reason);
  FPair.RunFor(100000);
  CheckTrue(FPair.Client.State = TQuicConnectionState.Draining, 'draining');
  LError := FPair.LostError(TQuicSide.Client);
  CheckEqualsUInt64(ApplicationCode, LError.Code, 'code');
  CheckEqualBytes('reason', Reason, LError.Reason);
end;

procedure TTestQuicClose.TestAChangedErrorReasonLeavesTheStoredOne;
var
  LError: TQuicConnectionError;
begin
  Established(False);
  FPair.Server.Close(FPair.Clock.Now, ApplicationCode, Reason);
  FPair.RunFor(100000);
  LError := FPair.Client.Error;
  CheckEqualBytes('reason', Reason, LError.Reason);
  LError.Reason[0] := $FF;
  CheckEqualBytes('the next call', Reason, FPair.Client.Error.Reason);
  CheckEqualBytes('the event', Reason, FPair.LostError(TQuicSide.Client).Reason);
end;

procedure TTestQuicClose.TestAChangedEventReasonLeavesTheStoredOne;
var
  LError: TQuicConnectionError;
begin
  Established(False);
  FPair.Server.Close(FPair.Clock.Now, ApplicationCode, Reason);
  FPair.RunFor(100000);
  LError := FPair.LostError(TQuicSide.Client);
  CheckEqualBytes('reason', Reason, LError.Reason);
  LError.Reason[0] := $FF;
  CheckEqualBytes('the connection', Reason, FPair.Client.Error.Reason);
end;

procedure TTestQuicClose.TestClosingAndDrainingLastThreePto;
var
  LDeadline, LStart: TQuicInstant;
begin
  NewPair(False);
  LStart := FPair.Clock.Now;
  FPair.Client.Close(LStart, 1, nil);
  CheckTrue(FPair.Client.NextTimeout(LDeadline), 'a close timer');
  CheckEqualsUInt64(LStart + ThreePto, LDeadline, 'three probe timeouts');
  FPair.Client.HandleTimeout(LDeadline - 1);
  CheckTrue(FPair.Client.State = TQuicConnectionState.Closing, 'not a microsecond early');
  CheckEquals(0, FPair.DrainedCount(TQuicSide.Client), 'not drained');
  FPair.Client.HandleTimeout(LDeadline);
  CheckTrue(FPair.Client.State = TQuicConnectionState.Drained, 'drained');
  CheckFalse(FPair.Client.NextTimeout(LDeadline), 'no timer left');
  CheckEquals(1, FPair.DrainedCount(TQuicSide.Client), 'the endpoint is told');
end;

procedure TTestQuicClose.TestCloseAgainDoesNothing;
var
  LDeadline, LAgain: TQuicInstant;
begin
  NewPair(False);
  FPair.Client.Close(FPair.Clock.Now, 1, nil);
  FPair.Client.NextTimeout(LDeadline);
  FPair.Clock.AdvanceTo(FPair.Clock.Now + 1000);
  FPair.Client.Close(FPair.Clock.Now, 2, nil);
  FPair.Client.NextTimeout(LAgain);
  CheckEqualsUInt64(LDeadline, LAgain, 'the same period');
  CheckEqualsUInt64(1, FPair.Client.Error.Code, 'the first code stands');
end;

procedure TTestQuicClose.TestACloseBeforeAnyReplyGoesInAnInitialPacket;
var
  LPackets: TArray<TSupportQuicPacket>;
begin
  NewPair(False);
  FPair.Flush;
  FPair.Client.Close(FPair.Clock.Now, ApplicationCode, Reason);
  FPair.Flush;
  LPackets := SentAfter(1);
  CheckEquals(1, System.Length(LPackets), 'one packet');
  CheckTransportClose(LPackets, TQuicPacketType.Initial, 'initial');
  CheckTrue(System.Length(FPair.Sent(1).Data) >= 1200, 'padded');
end;

procedure TTestQuicClose.TestAServerClosingBeforeCompletionUsesEveryLevel;
var
  LPackets: TArray<TSupportQuicPacket>;
  LFrame: TQuicFrame;
  LFrom: Int32;
begin
  NewPair(False);
  FPair.Step;
  LFrom := FPair.SentCount;
  FPair.Server.Close(FPair.Clock.Now, ApplicationCode, Reason);
  FPair.Flush;
  LPackets := SentAfter(LFrom);
  CheckTransportClose(LPackets, TQuicPacketType.Initial, 'initial');
  CheckTransportClose(LPackets, TQuicPacketType.Handshake, 'handshake');
  LFrame := Find(LPackets, TQuicPacketType.OneRtt, '1-RTT');
  CheckTrue(LFrame.IsApplication, 'an application close in 1-RTT');
  CheckEqualsUInt64(ApplicationCode, LFrame.ErrorCode, 'its code');
  CheckEquals(System.Length(Reason), LFrame.DataLength, 'its reason');
end;

procedure TTestQuicClose.TestAClientClosingAfterCompletionButBeforeConfirmation;
var
  LPackets: TArray<TSupportQuicPacket>;
  LFrom: Int32;
begin
  NewPair(False);
  // the server's HANDSHAKE_DONE is lost
  FPair.Link.Block(TQuicSide.Client, False);
  FPair.LoseBurst(TQuicSide.Client, 1);
  FPair.Step;
  FPair.Step;
  CheckTrue(FPair.Client.State = TQuicConnectionState.Established, 'complete');
  CheckFalse(FPair.Saw(TQuicSide.Client, TQuicConnectionEventKind.HandshakeConfirmed),
    'not confirmed');
  LFrom := FPair.SentCount;
  FPair.Client.Close(FPair.Clock.Now, ApplicationCode, Reason);
  FPair.Flush;
  LPackets := SentAfter(LFrom);
  CheckTransportClose(LPackets, TQuicPacketType.Handshake, 'handshake');
  CheckTrue(Find(LPackets, TQuicPacketType.OneRtt, '1-RTT').IsApplication, '1-RTT');
  CheckFalse(HasType(LPackets, TQuicPacketType.Initial), 'Initial keys are gone');
end;

procedure TTestQuicClose.TestAfterConfirmationOnlyOneRtt;
var
  LPackets: TArray<TSupportQuicPacket>;
  LFrom: Int32;
begin
  Established(False);
  LFrom := FPair.SentCount;
  FPair.Client.Close(FPair.Clock.Now, ApplicationCode, Reason);
  FPair.Flush;
  LPackets := SentAfter(LFrom);
  CheckEquals(1, System.Length(LPackets), 'one packet');
  CheckTrue(Find(LPackets, TQuicPacketType.OneRtt, '1-RTT').IsApplication,
    'the application close');
end;

procedure TTestQuicClose.TestAClosingEndpointRepeatsTheCloseLessAndLess;
var
  LPing: TArray<TQuicFrame>;
  LI, LFrom: Int32;
begin
  Established(False);
  FPair.Client.Close(FPair.Clock.Now, 1, nil);
  FPair.Flush;
  LFrom := FPair.SentCount;
  SetLength(LPing, 1);
  LPing[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  // after the 1st, 3rd and 7th datagram received, the close goes again (RFC 9000 10.2.1)
  for LI := 1 to 10 do
  begin
    FPair.Deliver(TQuicSide.Client, TSupportQuicWire.Forge(TQuicSide.Client,
      TQuicPacketType.OneRtt, UInt64(100 + LI), LPing, nil, 0));
    FPair.Flush;
  end;
  CheckEquals(3, FPair.SentCount - LFrom, 'rate limited');
end;

procedure TTestQuicClose.TestAClosingEndpointDrainsOnThePeersClose;
var
  LBefore, LAfter: TQuicInstant;
  LFrom: Int32;
  LPing: TArray<TQuicFrame>;
begin
  Established(False);
  FPair.Client.Close(FPair.Clock.Now, 1, nil);
  FPair.Server.Close(FPair.Clock.Now, 2, nil);
  FPair.Client.NextTimeout(LBefore);
  FPair.Link.Delay := 20000;
  FPair.Flush;
  FPair.Step;
  CheckTrue(FPair.Client.State = TQuicConnectionState.Draining, 'draining');
  FPair.Client.NextTimeout(LAfter);
  CheckEqualsUInt64(LBefore, LAfter, 'the same end (RFC 9000 10.2.2)');
  LFrom := FPair.SentCount;
  FPair.RunFor(100000);
  CheckEquals(LFrom, FPair.SentCount, 'a draining endpoint sends nothing');
  // not even in answer to a packet it receives (RFC 9000 10.2.2)
  SetLength(LPing, 1);
  LPing[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  FPair.Deliver(TQuicSide.Client, TSupportQuicWire.Forge(TQuicSide.Client,
    TQuicPacketType.OneRtt, 100, LPing, nil, 0));
  FPair.Flush;
  FPair.RunFor(100000);
  CheckEquals(LFrom, FPair.SentCount, 'a draining endpoint answers nothing');
  CheckEqualsUInt64(1, FPair.Client.Error.Code, 'its own error stands');
end;

procedure TTestQuicClose.TestALongReasonIsCutToTheDatagram;
var
  LFrom: Int32;
  LFrame: TQuicFrame;
begin
  Established(False);
  LFrom := FPair.SentCount;
  FPair.Client.Close(FPair.Clock.Now, 3, RepeatByte($41, 5000));
  FPair.Flush;
  CheckEquals(LFrom + 1, FPair.SentCount, 'one datagram');
  CheckTrue(System.Length(FPair.Sent(LFrom).Data) <= 1200, 'within the datagram');
  LFrame := Find(SentAfter(LFrom), TQuicPacketType.OneRtt, 'the close');
  CheckTrue((LFrame.DataLength > 1000) and (LFrame.DataLength < 1200), 'cut');
end;

procedure TTestQuicClose.TestALongReasonIsCutBetweenCharacters;
var
  LReason, LHeard: TBytes;
  LI, LOffset: Int32;
begin
  // a few bytes of ASCII and then 4000 euro signs of three bytes each: with the three offsets
  // the room ends inside a character for two of them, and on the edge of one for the third
  for LOffset := 0 to 2 do
  begin
    Established(False);
    LReason := nil;
    SetLength(LReason, LOffset + 12000);
    for LI := 0 to LOffset - 1 do
      LReason[LI] := Ord('a');
    for LI := 0 to 3999 do
    begin
      LReason[LOffset + 3 * LI] := $E2;
      LReason[LOffset + 3 * LI + 1] := $82;
      LReason[LOffset + 3 * LI + 2] := $AC;
    end;
    FPair.Client.Close(FPair.Clock.Now, 3, LReason);
    FPair.RunFor(1000000);
    LHeard := FPair.LostError(TQuicSide.Server).Reason;
    CheckTrue((System.Length(LHeard) > 1000) and (System.Length(LHeard) < 1200),
      'cut, offset ' + IntToStr(LOffset));
    CheckEquals(0, (System.Length(LHeard) - LOffset) mod 3,
      'between two characters, offset ' + IntToStr(LOffset));
    CheckEquals($AC, LHeard[System.Length(LHeard) - 1],
      'the last one is whole, offset ' + IntToStr(LOffset));
  end;
end;

procedure TTestQuicClose.TestBadErrorCodeIsRefused;
var
  LRaised: Boolean;
begin
  NewPair(False);
  LRaised := False;
  try
    FPair.Client.Close(FPair.Clock.Now, UInt64(1) shl 62, nil);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'refused');
  CheckTrue(FPair.Client.State = TQuicConnectionState.Handshaking, 'nothing changed');
end;

procedure TTestQuicClose.TestCloseThenSecondCloseWritesOneEvent;
begin
  Established(False);
  FPair.Client.Close(FPair.Clock.Now, 1, nil);
  CheckEquals(1, CloseCount(TQuicSide.Client), 'before Close returns');
  FPair.Client.Close(FPair.Clock.Now, 2, nil);
  FPair.RunFor(4000000);
  CheckEquals(1, CloseCount(TQuicSide.Client), 'once');
  CheckFalse(FPair.Saw(TQuicSide.Client, TQuicConnectionEventKind.ConnectionLost),
    'no ConnectionLost');
end;

procedure TTestQuicClose.TestPeerCloseThenCloseWritesOneEvent;
begin
  Established(False);
  FPair.Server.Close(FPair.Clock.Now, 1, nil);
  FPair.RunFor(100000);
  CheckEquals(1, CloseCount(TQuicSide.Client), 'the peer close');
  FPair.Client.Close(FPair.Clock.Now, 2, nil);
  CheckEquals(1, CloseCount(TQuicSide.Client), 'once');
end;

procedure TTestQuicClose.TestPeerCloseWhileClosingWritesOneEvent;
begin
  Established(False);
  FPair.Client.Close(FPair.Clock.Now, 1, nil);
  FPair.Server.Close(FPair.Clock.Now, 2, nil);
  FPair.RunFor(100000);
  CheckTrue(FPair.Client.State = TQuicConnectionState.Draining, 'received');
  CheckEquals(1, CloseCount(TQuicSide.Client), 'once');
end;

procedure TTestQuicClose.TestRaisingSinkThroughCloseKeepsTheTransition;
var
  LRaised: Boolean;
  LFrom: Int32;
  LStart: TQuicInstant;
begin
  Established(False);
  FPair.Recorder(TQuicSide.Client).RaiseOn := [TQuicTraceEventKind.ConnectionClosed];
  LStart := FPair.Clock.Now;
  LRaised := False;
  try
    FPair.Client.Close(LStart, 1, nil);
  except
    on Exception do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'the fault leaves Close');
  CheckTrue(FPair.Client.State = TQuicConnectionState.Closing, 'closing');
  FPair.Client.Close(LStart, 2, nil);
  CheckEquals(1, CloseCount(TQuicSide.Client), 'latched');
  LFrom := FPair.SentCount;
  FPair.Flush;
  CheckTrue(HasType(SentAfter(LFrom), TQuicPacketType.OneRtt), 'the close is sent');
  FPair.Client.HandleTimeout(LStart + 3 * (FPair.Client.Info.SmoothedRtt + 100000));
  CheckTrue(FPair.Client.State = TQuicConnectionState.Drained, 'drained after the period');
end;

procedure TTestQuicClose.TestRaisingSinkOnTheIdleTimeout;
var
  LDeadline: TQuicInstant;
  LFrom: Int32;
begin
  Established(False);
  FPair.Recorder(TQuicSide.Client).RaiseOn := [TQuicTraceEventKind.ConnectionClosed];
  FPair.Link.Block(TQuicSide.Client, True);
  FPair.Link.Block(TQuicSide.Server, True);
  LFrom := FPair.SentCount;
  CheckTrue(FPair.Client.NextTimeout(LDeadline), 'an idle timer');
  FPair.Client.HandleTimeout(LDeadline + 100000000);
  CheckTrue(FPair.Client.State = TQuicConnectionState.Drained, 'drained');
  CheckEquals(Ord(TQuicConnectionErrorKind.IdleTimeout), Ord(FPair.Client.Error.Kind),
    'idle');
  FPair.Flush;
  CheckEquals(LFrom, FPair.SentCount, 'silent');
  CheckFalse(FPair.Client.NextTimeout(LDeadline), 'no timer');
  CheckTrue(FPair.LostError(TQuicSide.Client).Kind = TQuicConnectionErrorKind.IdleTimeout,
    'ConnectionLost');
  CheckEquals(1, FPair.DrainedCount(TQuicSide.Client), 'drained event');
end;

procedure TTestQuicClose.TestRaisingSinkOnAPeerClose;
var
  LFrom: Int32;
  LPing: TArray<TQuicFrame>;
begin
  Established(False);
  FPair.Recorder(TQuicSide.Server).RaiseOn := [TQuicTraceEventKind.ConnectionClosed];
  FPair.Client.Close(FPair.Clock.Now, 9, nil);
  FPair.Flush;
  LFrom := FPair.SentCount;
  FPair.RunFor(100000);
  CheckTrue(FPair.Server.State = TQuicConnectionState.Draining, 'draining');
  CheckEqualsUInt64(9, FPair.Server.Error.Code, 'the peer''s error');
  CheckEqualsUInt64(9, FPair.LostError(TQuicSide.Server).Code, 'ConnectionLost');
  CheckEquals(LFrom, FPair.SentCount, 'nothing sent');
  SetLength(LPing, 1);
  LPing[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  FPair.Deliver(TQuicSide.Server, TSupportQuicWire.Forge(TQuicSide.Server,
    TQuicPacketType.OneRtt, 100, LPing, nil, 0));
  FPair.Flush;
  CheckEquals(LFrom, FPair.SentCount, 'nothing sent in answer to a packet either');
  FPair.RunFor(4000000);
  CheckTrue(FPair.Server.State = TQuicConnectionState.Drained, 'drained');
end;

procedure TTestQuicClose.TestASinkThatAlwaysRaisesNeverEscapes;
begin
  Established(False);
  FPair.Recorder(TQuicSide.Server).RaiseOn :=
    [Low(TQuicTraceEventKind) .. High(TQuicTraceEventKind)];
  FPair.Client.Ping;
  // an exception leaving HandleDatagram would fail the test
  FPair.RunFor(100000);
  CheckTrue(FPair.Server.State = TQuicConnectionState.Closing, 'closed');
  CheckEqualsUInt64($01, FPair.Server.Error.Code, 'INTERNAL_ERROR');
  CheckEqualsUInt64($01, FPair.LostError(TQuicSide.Server).Code, 'ConnectionLost');
end;

procedure TTestQuicClose.TestADriverIsToldWhatHasToBePolled;
var
  LAttach: IQuicDriverAttach;
  LList: IQuicDriverDirtyList;
  LCounting: TQuicCountingDirtyList;
  LRaised: Boolean;
begin
  FServerDatagrams := True;
  Established(False);
  CheckTrue(Supports(FPair.Client, IQuicDriverAttach, LAttach), 'attachable');
  LList := TQuicCountingDirtyList.Create;
  LCounting := LList as TQuicCountingDirtyList;
  LAttach.AttachDriver(LList, 12);
  LRaised := False;
  try
    LAttach.AttachDriver(LList, 13);
  except
    on EQuicInvalidOperationException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'a second attach is refused');
  FPair.Client.Ping;
  CheckEquals(1, LCounting.Marks, 'Ping marks');
  CheckEquals(12, Int32(LCounting.Last), 'its handle');
  CheckTrue(FPair.Client.Datagrams.TrySend(Reason, 0, System.Length(Reason)) =
    TQuicDatagramSendResult.Queued, 'a datagram is queued');
  CheckEquals(2, LCounting.Marks, 'TrySend marks');
  FPair.Client.Close(FPair.Clock.Now, 1, nil);
  CheckTrue(LCounting.Marks > 2, 'Close marks');
  LAttach.DetachDriver;
  LAttach.DetachDriver;
  LCounting.Marks := 0;
  FPair.Client.HandleTimeout(FPair.Clock.Now + 100000000);
  CheckEquals(0, LCounting.Marks, 'detached');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicClose);
{$ELSE}
  RegisterTest(TTestQuicClose.Suite);
{$ENDIF FPC}

end.
