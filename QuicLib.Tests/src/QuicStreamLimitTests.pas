{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicStreamLimitTests;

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
  QlpQuicTransportErrorCodes,
  QlpQuicFrame,
  QlpQuicConnectionTypes,
  QlpQuicStreamId,
  QlpStreamManager,
  SupportQuicStreams,
  QuicLibTestBase;

type
  /// <summary>Stream IDs and the limits on them (RFC 9000 2.1, 4.6), and the stream state and
  /// limit errors of RFC 9000 19.</summary>
  TTestQuicStreamLimits = class(TQuicLibTestCaseBase)
  strict private
  var
    FStreams: TSupportQuicStreams;
    procedure Start(AClientStreams, AServerStreams: UInt64);
    function Client: TStreamManager;
    function Server: TStreamManager;
    // the server takes a frame of AKind for AStreamId
    function Take(AKind: TQuicFrameKind; AStreamId: UInt64): UInt64;
    procedure CheckVerdict(AKind: TQuicFrameKind; AStreamId, ACode: UInt64;
      const AName: string);
    // opens, ends and drains a client stream
    procedure RunStream(ADirection: TQuicStreamDirection);
  protected
    procedure TearDown; override;
  published
    procedure TestStreamIdsNameInitiatorAndDirection;
    procedure TestOpeningStopsAtThePeersLimit;
    procedure TestStreamsBlockedGoesOncePerLimit;
    procedure TestALowerMaxStreamsIsIgnored;
    procedure TestARaisedLimitIsTold;
    procedure TestClosedStreamsMakeRoom;
    procedure TestAPeerShortOfStreamsIsGivenThoseThatClosed;
    procedure TestAClosedStreamTheHostHasNotTakenKeepsItsCredit;
    procedure TestAStreamClosedAfterTheHostTookItReturnsItsCredit;
    procedure TestOpeningAHigherStreamOpensTheLower;
    procedure TestAFarStreamIdCostsOneStream;
    procedure TestMaxConcurrentRaisesAndNeverTakesBack;
    procedure TestALostMaxStreamsGoesAgain;
    procedure TestLoweringTheCountNeverLowersATold;
    procedure TestNothingOpensBeforeThePeersLimits;
    procedure TestStreamBeyondTheLimit;
    procedure TestEachDirectionHasItsOwnLimit;
    procedure TestEveryFrameKindChecksTheLimit;
    procedure TestFramesForASendOnlyStream;
    procedure TestFramesForAReceiveOnlyStream;
    procedure TestFramesForAStreamNotOpened;
    procedure TestAStreamCountBeyondTheMaximumRaises;
  end;

implementation

{ TTestQuicStreamLimits }

procedure TTestQuicStreamLimits.TearDown;
begin
  FreeAndNil(FStreams);
  inherited TearDown;
end;

procedure TTestQuicStreamLimits.Start(AClientStreams, AServerStreams: UInt64);
begin
  FreeAndNil(FStreams);
  FStreams := TSupportQuicStreams.Create(
    TSupportQuicStreams.Config(100000, 10000, AClientStreams),
    TSupportQuicStreams.Config(100000, 10000, AServerStreams));
end;

function TTestQuicStreamLimits.Client: TStreamManager;
begin
  Result := FStreams.Manager(TQuicSide.Client);
end;

function TTestQuicStreamLimits.Server: TStreamManager;
begin
  Result := FStreams.Manager(TQuicSide.Server);
end;

function TTestQuicStreamLimits.Take(AKind: TQuicFrameKind; AStreamId: UInt64): UInt64;
begin
  Result := Server.Receive(nil, TSupportQuicStreams.Frame(AKind, AStreamId));
end;

procedure TTestQuicStreamLimits.CheckVerdict(AKind: TQuicFrameKind; AStreamId, ACode: UInt64;
  const AName: string);
begin
  Start(100, 4);
  CheckEqualsUInt64(ACode, Take(AKind, AStreamId), AName);
end;

procedure TTestQuicStreamLimits.RunStream(ADirection: TQuicStreamDirection);
var
  LId, LAccepted: UInt64;
  LFinished: Boolean;
begin
  CheckTrue(Client.TryOpen(ADirection, LId), 'opened');
  Client.Finish(LId);
  FStreams.Exchange;
  CheckTrue(Server.TryAccept(ADirection, LAccepted), 'the host takes it');
  CheckEqualsUInt64(LId, LAccepted, 'the stream opened');
  FStreams.ReadAll(TQuicSide.Server, LId, LFinished);
  CheckTrue(LFinished, 'finished');
  if ADirection = TQuicStreamDirection.Bidirectional then
  begin
    Server.Finish(LId);
    FStreams.Exchange;
    FStreams.ReadAll(TQuicSide.Client, LId, LFinished);
  end;
  FStreams.Events(TQuicSide.Client);
  FStreams.Events(TQuicSide.Server);
  FStreams.Exchange;
end;

procedure TTestQuicStreamLimits.TestStreamIdsNameInitiatorAndDirection;
begin
  CheckEqualsUInt64(0, TQuicStreamIds.Make(TQuicSide.Client,
    TQuicStreamDirection.Bidirectional, 0), 'client bidirectional');
  CheckEqualsUInt64(1, TQuicStreamIds.Make(TQuicSide.Server,
    TQuicStreamDirection.Bidirectional, 0), 'server bidirectional');
  CheckEqualsUInt64(2, TQuicStreamIds.Make(TQuicSide.Client,
    TQuicStreamDirection.Unidirectional, 0), 'client unidirectional');
  CheckEqualsUInt64(11, TQuicStreamIds.Make(TQuicSide.Server,
    TQuicStreamDirection.Unidirectional, 2), 'server unidirectional');
  CheckEqualsUInt64(2, TQuicStreamIds.Index(11), 'index');
  CheckEquals(Ord(TQuicSide.Server), Ord(TQuicStreamIds.Initiator(11)), 'initiator');
  CheckEquals(Ord(TQuicStreamDirection.Unidirectional), Ord(TQuicStreamIds.Direction(11)),
    'direction');
end;

procedure TTestQuicStreamLimits.TestOpeningStopsAtThePeersLimit;
var
  LId: UInt64;
begin
  Start(100, 2);
  CheckTrue(Client.TryOpen(TQuicStreamDirection.Bidirectional, LId));
  CheckEqualsUInt64(0, LId);
  CheckTrue(Client.TryOpen(TQuicStreamDirection.Bidirectional, LId));
  CheckEqualsUInt64(4, LId);
  CheckFalse(Client.TryOpen(TQuicStreamDirection.Bidirectional, LId), 'the limit');
  CheckTrue(Client.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'its own limit');
  CheckEqualsUInt64(2, LId);
end;

procedure TTestQuicStreamLimits.TestStreamsBlockedGoesOncePerLimit;
var
  LId: UInt64;
  LFrames: TArray<TSupportQuicStreamFrame>;
begin
  Start(100, 1);
  Client.TryOpen(TQuicStreamDirection.Bidirectional, LId);
  Client.TryOpen(TQuicStreamDirection.Bidirectional, LId);
  Client.TryOpen(TQuicStreamDirection.Bidirectional, LId);
  LFrames := FStreams.Take(TQuicSide.Client);
  CheckEquals(1, TSupportQuicStreams.CountKind(LFrames, TQuicFrameKind.StreamsBlocked), 'once');
  CheckEqualsUInt64(1, LFrames[0].Frame.Limit, 'the limit that blocks');
  Client.TryOpen(TQuicStreamDirection.Bidirectional, LId);
  CheckFalse(Client.HasPending, 'not again for the same limit');
end;

procedure TTestQuicStreamLimits.TestALowerMaxStreamsIsIgnored;
var
  LFrame: TQuicFrame;
  LId: UInt64;
begin
  Start(100, 2);
  LFrame := TSupportQuicStreams.Frame(TQuicFrameKind.MaxStreams, 0);
  LFrame.Bidirectional := True;
  LFrame.Limit := 1;
  CheckEqualsUInt64(0, Client.Receive(nil, LFrame));
  Client.TryOpen(TQuicStreamDirection.Bidirectional, LId);
  CheckTrue(Client.TryOpen(TQuicStreamDirection.Bidirectional, LId), 'the limit stands');
  CheckEquals(0, FStreams.CountOf(TQuicSide.Client,
    TQuicConnectionEventKind.StreamsAvailable), 'nothing new');
end;

procedure TTestQuicStreamLimits.TestARaisedLimitIsTold;
var
  LFrame: TQuicFrame;
  LId: UInt64;
begin
  Start(100, 0);
  CheckFalse(Client.TryOpen(TQuicStreamDirection.Unidirectional, LId));
  LFrame := TSupportQuicStreams.Frame(TQuicFrameKind.MaxStreams, 0);
  LFrame.Limit := 3;
  CheckEqualsUInt64(0, Client.Receive(nil, LFrame));
  CheckEquals(1, FStreams.CountOf(TQuicSide.Client,
    TQuicConnectionEventKind.StreamsAvailable));
  CheckEquals(Ord(TQuicStreamDirection.Unidirectional), Ord(FStreams.Event(TQuicSide.Client,
    TQuicConnectionEventKind.StreamsAvailable).Direction), 'direction');
  CheckTrue(Client.TryOpen(TQuicStreamDirection.Unidirectional, LId));
end;

procedure TTestQuicStreamLimits.TestClosedStreamsMakeRoom;
var
  LId: UInt64;
  LI: Int32;
begin
  Start(100, 8);
  for LI := 0 to 39 do
    RunStream(TQuicStreamDirection.Unidirectional);
  // each closed stream gave the client another: it is never short of one
  CheckTrue(Client.TryOpen(TQuicStreamDirection.Unidirectional, LId));
  CheckEquals(0, Server.StreamCount, 'all released');
  for LI := 0 to 19 do
    RunStream(TQuicStreamDirection.Bidirectional);
  CheckTrue(Client.TryOpen(TQuicStreamDirection.Bidirectional, LId), 'both directions');
end;

procedure TTestQuicStreamLimits.TestAPeerShortOfStreamsIsGivenThoseThatClosed;
var
  LId, LAccepted: UInt64;
  LIds: array[0..99] of UInt64;
  LI: Int32;
  LFinished: Boolean;
begin
  Start(100, 100);
  for LI := 0 to 99 do
    CheckTrue(Client.TryOpen(TQuicStreamDirection.Unidirectional, LIds[LI]), 'opened');
  // fewer close than are worth a new limit while the peer has plenty left
  for LI := 0 to 10 do
    Client.Finish(LIds[LI]);
  FStreams.Exchange;
  for LI := 0 to 10 do
  begin
    CheckTrue(Server.TryAccept(TQuicStreamDirection.Unidirectional, LAccepted), 'taken');
    FStreams.ReadAll(TQuicSide.Server, LAccepted, LFinished);
  end;
  FStreams.Exchange;
  CheckFalse(Client.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'no new limit yet');
  // the peer uses the last of its streams: it is given those that closed
  CheckEquals(1, Client.Write(LIds[99], RepeatByte(1, 1), 0, 1), 'written');
  FStreams.Exchange;
  FStreams.Events(TQuicSide.Client);
  CheckTrue(Client.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'room for another');
end;

// the peer opens and resets streams, a core event loop drains them, and the host takes none
procedure TTestQuicStreamLimits.TestAClosedStreamTheHostHasNotTakenKeepsItsCredit;
var
  LId, LAccepted: UInt64;
  LI: Int32;
begin
  Start(100, 8);
  for LI := 0 to 7 do
  begin
    CheckTrue(Client.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'opened');
    Client.Reset(LId, 7);
  end;
  FStreams.Exchange;
  FStreams.Events(TQuicSide.Server);
  FStreams.Exchange;
  FStreams.Events(TQuicSide.Client);
  CheckEquals(0, Server.StreamCount, 'every stream is closed and released');
  CheckFalse(Client.TryOpen(TQuicStreamDirection.Unidirectional, LId),
    'none gave its place back: the host has not taken them');
  for LI := 0 to 7 do
    CheckTrue(Server.TryAccept(TQuicStreamDirection.Unidirectional, LAccepted), 'taken');
  FStreams.Exchange;
  FStreams.Events(TQuicSide.Client);
  CheckTrue(Client.TryOpen(TQuicStreamDirection.Unidirectional, LId),
    'taking them gives the places back');
end;

procedure TTestQuicStreamLimits.TestAStreamClosedAfterTheHostTookItReturnsItsCredit;
var
  LId, LAccepted: UInt64;
  LI: Int32;
begin
  Start(100, 8);
  for LI := 0 to 7 do
  begin
    CheckTrue(Client.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'opened');
    Client.Reset(LId, 7);
  end;
  FStreams.Exchange;
  for LI := 0 to 7 do
    CheckTrue(Server.TryAccept(TQuicStreamDirection.Unidirectional, LAccepted), 'taken');
  FStreams.Events(TQuicSide.Server);
  FStreams.Exchange;
  FStreams.Events(TQuicSide.Client);
  CheckTrue(Client.TryOpen(TQuicStreamDirection.Unidirectional, LId),
    'a stream closed after it was taken gives its place back at once');
end;

procedure TTestQuicStreamLimits.TestOpeningAHigherStreamOpensTheLower;
var
  LFrame: TQuicFrame;
  LId: UInt64;
  LI: Int32;
begin
  Start(100, 10);
  LFrame := TSupportQuicStreams.Frame(TQuicFrameKind.Stream, 3 * 4 + 2);
  CheckEqualsUInt64(0, Server.Receive(nil, LFrame));
  CheckEquals(1, FStreams.CountOf(TQuicSide.Server, TQuicConnectionEventKind.StreamOpened));
  for LI := 0 to 3 do
  begin
    CheckTrue(Server.TryAccept(TQuicStreamDirection.Unidirectional, LId), 'accepted');
    CheckEqualsUInt64(UInt64(LI) * 4 + 2, LId, 'in order');
  end;
  CheckFalse(Server.TryAccept(TQuicStreamDirection.Unidirectional, LId), 'no more');
  CheckEquals(1, Server.StreamCount, 'state for the one with a frame only');
  // a lower one is open, and its data is taken
  LFrame := TSupportQuicStreams.Frame(TQuicFrameKind.Stream, 4 + 2);
  LFrame.Fin := True;
  CheckEqualsUInt64(0, Server.Receive(nil, LFrame));
  CheckEquals(2, Server.StreamCount);
end;

procedure TTestQuicStreamLimits.TestAFarStreamIdCostsOneStream;
begin
  Start(100, UInt64(1) shl 60);
  CheckEqualsUInt64(0, Take(TQuicFrameKind.StreamDataBlocked, ((UInt64(1) shl 59) * 4)));
  CheckEquals(1, Server.StreamCount);
end;

procedure TTestQuicStreamLimits.TestMaxConcurrentRaisesAndNeverTakesBack;
var
  LFrames: TArray<TSupportQuicStreamFrame>;
begin
  Start(100, 2);
  Server.SetMaxConcurrent(TQuicStreamDirection.Bidirectional, 5);
  LFrames := FStreams.Take(TQuicSide.Server);
  CheckEquals(1, System.Length(LFrames), 'one frame');
  CheckEquals(Ord(TQuicFrameKind.MaxStreams), Ord(LFrames[0].Frame.Kind));
  CheckEqualsUInt64(5, LFrames[0].Frame.Limit);
  Server.SetMaxConcurrent(TQuicStreamDirection.Bidirectional, 1);
  CheckFalse(Server.HasPending, 'a lower count says nothing');
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError,
    Take(TQuicFrameKind.StreamDataBlocked, 4 * 4), 'what was told stands');
end;

procedure TTestQuicStreamLimits.TestALostMaxStreamsGoesAgain;
var
  LFrames, LAgain: TArray<TSupportQuicStreamFrame>;
begin
  Start(100, 2);
  Server.SetMaxConcurrent(TQuicStreamDirection.Unidirectional, 5);
  LFrames := FStreams.Take(TQuicSide.Server);
  Server.OnLost(LFrames[0].Sent);
  LAgain := FStreams.Take(TQuicSide.Server);
  CheckEquals(1, System.Length(LAgain));
  CheckEqualsUInt64(5, LAgain[0].Frame.Limit);
  // an older limit lost is not worth repeating
  Server.SetMaxConcurrent(TQuicStreamDirection.Unidirectional, 9);
  FStreams.Take(TQuicSide.Server);
  Server.OnLost(LAgain[0].Sent);
  CheckFalse(Server.HasPending);
end;

procedure TTestQuicStreamLimits.TestLoweringTheCountNeverLowersATold;
var
  LFrames: TArray<TSupportQuicStreamFrame>;
begin
  Start(100, 4);
  Server.SetMaxConcurrent(TQuicStreamDirection.Bidirectional, 6);
  LFrames := FStreams.Take(TQuicSide.Server);
  Server.SetMaxConcurrent(TQuicStreamDirection.Bidirectional, 1);
  // the lost frame is repeated, with what was told and not less
  Server.OnLost(LFrames[0].Sent);
  LFrames := FStreams.Take(TQuicSide.Server);
  CheckEquals(1, System.Length(LFrames));
  CheckEqualsUInt64(6, LFrames[0].Frame.Limit, 'not lowered');
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError,
    Take(TQuicFrameKind.StreamDataBlocked, 5 * 4), 'the sixth stream stays allowed');
end;

procedure TTestQuicStreamLimits.TestNothingOpensBeforeThePeersLimits;
var
  LManager: TStreamManager;
  LId: UInt64;
begin
  LManager := TStreamManager.Create(TQuicSide.Client,
    TSupportQuicStreams.Config(1000, 1000), 0);
  try
    CheckFalse(LManager.TryOpen(TQuicStreamDirection.Bidirectional, LId));
    CheckFalse(LManager.HasPending, 'no limit is known to be blocked by');
  finally
    LManager.Free;
  end;
end;

procedure TTestQuicStreamLimits.TestStreamBeyondTheLimit;
begin
  // the fifth client stream of either direction with a limit of 4
  CheckVerdict(TQuicFrameKind.Stream, 4 * 4, TQuicTransportErrorCodes.StreamLimitError,
    'STREAM');
  CheckVerdict(TQuicFrameKind.Stream, 3 * 4, TQuicTransportErrorCodes.NoError,
    'the last allowed');
end;

procedure TTestQuicStreamLimits.TestEachDirectionHasItsOwnLimit;
begin
  // bidirectional streams are limited to 4 and unidirectional ones to 9: a client
  // bidirectional stream is 4n, a unidirectional one 4n + 2 (RFC 9000 2.1)
  Start(100, 4);
  Server.SetMaxConcurrent(TQuicStreamDirection.Unidirectional, 9);
  FStreams.Take(TQuicSide.Server);
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError,
    Take(TQuicFrameKind.Stream, 4 * 8 + 2), 'the ninth unidirectional stream');
  CheckEqualsUInt64(TQuicTransportErrorCodes.StreamLimitError,
    Take(TQuicFrameKind.Stream, 4 * 9 + 2), 'the tenth unidirectional stream');
  CheckEqualsUInt64(TQuicTransportErrorCodes.StreamLimitError,
    Take(TQuicFrameKind.Stream, 4 * 4), 'the fifth bidirectional stream');
  // and the other way round
  Start(100, 4);
  Server.SetMaxConcurrent(TQuicStreamDirection.Bidirectional, 9);
  FStreams.Take(TQuicSide.Server);
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError,
    Take(TQuicFrameKind.Stream, 4 * 8), 'the ninth bidirectional stream');
  CheckEqualsUInt64(TQuicTransportErrorCodes.StreamLimitError,
    Take(TQuicFrameKind.Stream, 4 * 4 + 2), 'the fifth unidirectional stream');
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError,
    Take(TQuicFrameKind.Stream, 4 * 3 + 2), 'the fourth unidirectional stream');
end;

procedure TTestQuicStreamLimits.TestEveryFrameKindChecksTheLimit;
const
  Kinds: array[0..4] of TQuicFrameKind = (TQuicFrameKind.ResetStream,
    TQuicFrameKind.StreamDataBlocked, TQuicFrameKind.MaxStreamData, TQuicFrameKind.StopSending,
    TQuicFrameKind.Stream);
var
  LI: Int32;
begin
  for LI := 0 to High(Kinds) do
    CheckVerdict(Kinds[LI], 4 * 4, TQuicTransportErrorCodes.StreamLimitError,
      Format('kind %d', [Ord(Kinds[LI])]));
end;

procedure TTestQuicStreamLimits.TestFramesForASendOnlyStream;
const
  // what the sender of a stream sends (RFC 9000 3.3)
  Kinds: array[0..2] of TQuicFrameKind = (TQuicFrameKind.Stream, TQuicFrameKind.ResetStream,
    TQuicFrameKind.StreamDataBlocked);
var
  LI: Int32;
  LId: UInt64;
begin
  for LI := 0 to High(Kinds) do
  begin
    Start(100, 4);
    CheckTrue(Server.TryOpen(TQuicStreamDirection.Unidirectional, LId));
    CheckEqualsUInt64(TQuicTransportErrorCodes.StreamStateError, Take(Kinds[LI], LId),
      Format('kind %d', [Ord(Kinds[LI])]));
  end;
end;

procedure TTestQuicStreamLimits.TestFramesForAReceiveOnlyStream;
begin
  CheckVerdict(TQuicFrameKind.MaxStreamData, 2, TQuicTransportErrorCodes.StreamStateError,
    'MAX_STREAM_DATA');
  CheckVerdict(TQuicFrameKind.StopSending, 2, TQuicTransportErrorCodes.StreamStateError,
    'STOP_SENDING');
end;

procedure TTestQuicStreamLimits.TestFramesForAStreamNotOpened;
const
  Kinds: array[0..4] of TQuicFrameKind = (TQuicFrameKind.Stream, TQuicFrameKind.ResetStream,
    TQuicFrameKind.StreamDataBlocked, TQuicFrameKind.MaxStreamData,
    TQuicFrameKind.StopSending);
var
  LI: Int32;
begin
  // a server bidirectional stream the server never opened
  for LI := 0 to High(Kinds) do
    CheckVerdict(Kinds[LI], 1, TQuicTransportErrorCodes.StreamStateError,
      Format('kind %d', [Ord(Kinds[LI])]));
end;

procedure TTestQuicStreamLimits.TestAStreamCountBeyondTheMaximumRaises;
begin
  Start(100, 2);
  try
    Server.SetMaxConcurrent(TQuicStreamDirection.Bidirectional, (UInt64(1) shl 60) + 1);
    Fail('above 2^60');
  except
    on EQuicArgumentException do
      CheckFalse(Server.HasPending, 'nothing changed');
  end;
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicStreamLimits);
{$ELSE}
  RegisterTest(TTestQuicStreamLimits.Suite);
{$ENDIF FPC}

end.
