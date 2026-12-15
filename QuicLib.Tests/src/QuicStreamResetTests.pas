{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicStreamResetTests;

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
  QlpStreamManager,
  SupportQuicStreams,
  QuicLibTestBase;

type
  /// <summary>RESET_STREAM and STOP_SENDING (RFC 9000 3.5, 19.4, 19.5) and the final size
  /// (RFC 9000 4.5).</summary>
  TTestQuicStreamReset = class(TQuicLibTestCaseBase)
  strict private
  var
    FStreams: TSupportQuicStreams;
    function Client: TStreamManager;
    function Server: TStreamManager;
    // a client stream with ASent bytes delivered
    function OpenWith(ADirection: TQuicStreamDirection; ASent: Int32): UInt64;
    function Data(AStreamId, AOffset: UInt64; ALength: Int32; AFin: Boolean): UInt64;
    function ResetFrame(AStreamId, AFinalSize: UInt64): UInt64;
    procedure CheckFinalSizeError(AVerdict: UInt64; const AName: string);
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestAResetCarriesTheSentEndAsFinalSize;
    procedure TestUnsentCreditReturns;
    procedure TestThePeerIsToldOfTheReset;
    procedure TestAResetStreamIsClosedOnceAcknowledgedAndTold;
    procedure TestALostResetGoesAgainUnchanged;
    procedure TestDataLostBeforeAResetIsNotSentAgain;
    procedure TestStopSendingIsAnsweredWithAReset;
    procedure TestStopSendingOfAFinishedStream;
    procedure TestStopSendingOfAnAcknowledgedStreamDoesNothing;
    procedure TestWriteAfterThePeerStoppedTakesNothing;
    procedure TestWriteAfterTheApplicationResetRaises;
    procedure TestAStoppedStreamDiscardsAndReturnsCredit;
    procedure TestDataArrivingAfterAStopIsGivenBackAtOnce;
    procedure TestALostStopSendingGoesAgainUntilAReset;
    procedure TestStopSendingGoesWithTheSizeKnownUntilAcknowledged;
    procedure TestDataBeyondTheFinalSize;
    procedure TestAFinThatChangesTheFinalSize;
    procedure TestAFinBelowDataReceived;
    procedure TestAResetThatChangesTheFinalSize;
    procedure TestAResetBelowDataReceived;
    procedure TestAFinalSizeErrorAfterTheDataWasRead;
    procedure TestAResetFrameAgainChangesNothing;
  end;

implementation

{ TTestQuicStreamReset }

procedure TTestQuicStreamReset.SetUp;
begin
  inherited SetUp;
  FStreams := TSupportQuicStreams.Create(TSupportQuicStreams.Config(100000, 10000),
    TSupportQuicStreams.Config(20000, 10000));
end;

procedure TTestQuicStreamReset.TearDown;
begin
  FreeAndNil(FStreams);
  inherited TearDown;
end;

function TTestQuicStreamReset.Client: TStreamManager;
begin
  Result := FStreams.Manager(TQuicSide.Client);
end;

function TTestQuicStreamReset.Server: TStreamManager;
begin
  Result := FStreams.Manager(TQuicSide.Server);
end;

function TTestQuicStreamReset.OpenWith(ADirection: TQuicStreamDirection;
  ASent: Int32): UInt64;
begin
  CheckTrue(Client.TryOpen(ADirection, Result));
  CheckEquals(ASent, Client.Write(Result, RepeatByte(3, ASent), 0, ASent));
  FStreams.Exchange;
end;

function TTestQuicStreamReset.Data(AStreamId, AOffset: UInt64; ALength: Int32;
  AFin: Boolean): UInt64;
var
  LFrame: TQuicFrame;
begin
  LFrame := TSupportQuicStreams.Frame(TQuicFrameKind.Stream, AStreamId);
  LFrame.Offset := AOffset;
  LFrame.DataLength := ALength;
  LFrame.Fin := AFin;
  Result := Server.Receive(RepeatByte(3, ALength), LFrame);
end;

function TTestQuicStreamReset.ResetFrame(AStreamId, AFinalSize: UInt64): UInt64;
var
  LFrame: TQuicFrame;
begin
  LFrame := TSupportQuicStreams.Frame(TQuicFrameKind.ResetStream, AStreamId);
  LFrame.FinalSize := AFinalSize;
  LFrame.ErrorCode := 77;
  Result := Server.Receive(nil, LFrame);
end;

procedure TTestQuicStreamReset.CheckFinalSizeError(AVerdict: UInt64; const AName: string);
begin
  CheckEqualsUInt64(TQuicTransportErrorCodes.FinalSizeError, AVerdict, AName);
end;

procedure TTestQuicStreamReset.TestAResetCarriesTheSentEndAsFinalSize;
var
  LId: UInt64;
  LFrames: TArray<TSupportQuicStreamFrame>;
begin
  LId := OpenWith(TQuicStreamDirection.Unidirectional, 100);
  Client.Write(LId, RepeatByte(1, 50), 0, 50);
  Client.Reset(LId, 5);
  LFrames := FStreams.Take(TQuicSide.Client);
  CheckEquals(1, System.Length(LFrames), 'the reset alone');
  CheckEquals(Ord(TQuicFrameKind.ResetStream), Ord(LFrames[0].Frame.Kind));
  CheckEqualsUInt64(100, LFrames[0].Frame.FinalSize, 'the bytes sent');
  CheckEqualsUInt64(5, LFrames[0].Frame.ErrorCode);
  CheckEqualsUInt64(0, Client.BufferedBytes, 'released');
end;

procedure TTestQuicStreamReset.TestUnsentCreditReturns;
var
  LId, LOther: UInt64;
begin
  LId := OpenWith(TQuicStreamDirection.Unidirectional, 0);
  // the server's connection window of 20000, taken by two streams
  Client.Write(LId, RepeatByte(1, 10000), 0, 10000);
  CheckTrue(Client.TryOpen(TQuicStreamDirection.Unidirectional, LOther));
  CheckEquals(10000, Client.Write(LOther, RepeatByte(1, 10000), 0, 10000));
  CheckTrue(Client.TryOpen(TQuicStreamDirection.Unidirectional, LId));
  CheckEquals(0, Client.WritableBytes(LId), 'no credit left');
  Client.Reset(LOther, 0);
  CheckEquals(10000, Client.WritableBytes(LId), 'the credit of unsent data');
end;

procedure TTestQuicStreamReset.TestThePeerIsToldOfTheReset;
var
  LId: UInt64;
  LEvent: TQuicConnectionEvent;
  LFinished: Boolean;
begin
  LId := OpenWith(TQuicStreamDirection.Unidirectional, 10);
  Client.Reset(LId, 42);
  FStreams.Exchange;
  LEvent := FStreams.Event(TQuicSide.Server, TQuicConnectionEventKind.StreamResetByPeer);
  CheckEqualsUInt64(LId, LEvent.StreamId);
  CheckEqualsUInt64(42, LEvent.ErrorCode);
  CheckEquals(0, System.Length(FStreams.ReadAll(TQuicSide.Server, LId, LFinished)),
    'discarded');
  CheckFalse(LFinished, 'not finished');
end;

procedure TTestQuicStreamReset.TestAResetStreamIsClosedOnceAcknowledgedAndTold;
var
  LId: UInt64;
begin
  LId := OpenWith(TQuicStreamDirection.Unidirectional, 10);
  Client.Reset(LId, 1);
  CheckEquals(1, Client.StreamCount, 'until acknowledged');
  FStreams.Exchange;
  CheckEquals(0, Client.StreamCount, 'acknowledged');
  CheckEquals(1, Server.StreamCount, 'until the application has it');
  FStreams.Events(TQuicSide.Server);
  CheckEquals(0, Server.StreamCount, 'told');
end;

procedure TTestQuicStreamReset.TestALostResetGoesAgainUnchanged;
var
  LId: UInt64;
  LFrames, LAgain: TArray<TSupportQuicStreamFrame>;
begin
  LId := OpenWith(TQuicStreamDirection.Unidirectional, 10);
  Client.Reset(LId, 8);
  LFrames := FStreams.Take(TQuicSide.Client);
  Client.OnLost(LFrames[0].Sent);
  LAgain := FStreams.Take(TQuicSide.Client);
  CheckEquals(1, System.Length(LAgain));
  CheckEqualsUInt64(LFrames[0].Frame.FinalSize, LAgain[0].Frame.FinalSize);
  CheckEqualsUInt64(8, LAgain[0].Frame.ErrorCode);
  // once acknowledged, a loss of an older copy says nothing
  Client.OnAcked(LAgain[0].Sent);
  Client.OnLost(LFrames[0].Sent);
  CheckFalse(Client.HasPending);
end;

procedure TTestQuicStreamReset.TestDataLostBeforeAResetIsNotSentAgain;
var
  LId: UInt64;
  LFrames: TArray<TSupportQuicStreamFrame>;
begin
  CheckTrue(Client.TryOpen(TQuicStreamDirection.Unidirectional, LId));
  Client.Write(LId, RepeatByte(1, 10), 0, 10);
  LFrames := FStreams.Take(TQuicSide.Client);
  Client.Reset(LId, 1);
  Client.OnLost(LFrames[0].Sent);
  LFrames := FStreams.Take(TQuicSide.Client);
  CheckEquals(0, TSupportQuicStreams.CountKind(LFrames, TQuicFrameKind.Stream));
end;

procedure TTestQuicStreamReset.TestStopSendingIsAnsweredWithAReset;
var
  LId: UInt64;
  LEvent: TQuicConnectionEvent;
  LFrames: TArray<TSupportQuicStreamFrame>;
begin
  LId := OpenWith(TQuicStreamDirection.Unidirectional, 10);
  Server.StopSending(LId, 33);
  LFrames := FStreams.Take(TQuicSide.Server);
  CheckEquals(Ord(TQuicFrameKind.StopSending), Ord(LFrames[0].Frame.Kind));
  CheckEqualsUInt64(0, FStreams.Deliver(TQuicSide.Server, LFrames[0]));
  LEvent := FStreams.Event(TQuicSide.Client, TQuicConnectionEventKind.StreamStoppedByPeer);
  CheckEqualsUInt64(33, LEvent.ErrorCode);
  LFrames := FStreams.Take(TQuicSide.Client);
  CheckEquals(Ord(TQuicFrameKind.ResetStream), Ord(LFrames[0].Frame.Kind), 'reset');
  CheckEqualsUInt64(33, LFrames[0].Frame.ErrorCode, 'with the same code');
  CheckEqualsUInt64(0, FStreams.Deliver(TQuicSide.Client, LFrames[0]));
  CheckEquals(0, FStreams.CountOf(TQuicSide.Server,
    TQuicConnectionEventKind.StreamResetByPeer), 'the application stopped it itself');
  CheckEquals(0, Server.StreamCount, 'the stopped stream is done');
end;

procedure TTestQuicStreamReset.TestStopSendingOfAFinishedStream;
var
  LId: UInt64;
  LFrame: TQuicFrame;
begin
  CheckTrue(Client.TryOpen(TQuicStreamDirection.Unidirectional, LId));
  Client.Write(LId, RepeatByte(1, 10), 0, 10);
  Client.Finish(LId);
  FStreams.Take(TQuicSide.Client);
  // the data is sent and not acknowledged
  LFrame := TSupportQuicStreams.Frame(TQuicFrameKind.StopSending, LId);
  CheckEqualsUInt64(0, Client.Receive(nil, LFrame));
  CheckEquals(1, TSupportQuicStreams.CountKind(FStreams.Take(TQuicSide.Client),
    TQuicFrameKind.ResetStream));
end;

procedure TTestQuicStreamReset.TestStopSendingOfAnAcknowledgedStreamDoesNothing;
var
  LId: UInt64;
begin
  CheckTrue(Client.TryOpen(TQuicStreamDirection.Unidirectional, LId));
  Client.Finish(LId);
  FStreams.Exchange;
  CheckEqualsUInt64(0, Client.Receive(nil,
    TSupportQuicStreams.Frame(TQuicFrameKind.StopSending, LId)));
  CheckFalse(Client.HasPending, 'no reset');
  CheckEquals(0, FStreams.CountOf(TQuicSide.Client,
    TQuicConnectionEventKind.StreamStoppedByPeer));
end;

procedure TTestQuicStreamReset.TestWriteAfterThePeerStoppedTakesNothing;
var
  LId: UInt64;
begin
  LId := OpenWith(TQuicStreamDirection.Unidirectional, 10);
  CheckEqualsUInt64(0, Client.Receive(nil,
    TSupportQuicStreams.Frame(TQuicFrameKind.StopSending, LId)));
  CheckEquals(0, Client.Write(LId, RepeatByte(1, 5), 0, 5));
  CheckEquals(0, Client.WritableBytes(LId));
end;

procedure TTestQuicStreamReset.TestWriteAfterTheApplicationResetRaises;
var
  LId: UInt64;
begin
  LId := OpenWith(TQuicStreamDirection.Unidirectional, 10);
  Client.Reset(LId, 1);
  try
    Client.Write(LId, RepeatByte(1, 5), 0, 5);
    Fail('after the reset');
  except
    on EQuicInvalidOperationException do
      CheckEqualsUInt64(0, Client.BufferedBytes);
  end;
end;

procedure TTestQuicStreamReset.TestAStoppedStreamDiscardsAndReturnsCredit;
var
  LId: UInt64;
  LFrames: TArray<TSupportQuicStreamFrame>;
  LRound: Int32;
begin
  // far more than the server's connection window of 20000, on streams it stops
  for LRound := 0 to 7 do
  begin
    CheckTrue(Client.TryOpen(TQuicStreamDirection.Unidirectional, LId));
    CheckEquals(9000, Client.Write(LId, RepeatByte(1, 9000), 0, 9000),
      Format('round %d', [LRound]));
    // one frame arrives, the rest are never delivered
    LFrames := FStreams.Take(TQuicSide.Client);
    CheckEqualsUInt64(0, FStreams.Deliver(TQuicSide.Client, LFrames[0]));
    Server.StopSending(LId, 1);
    FStreams.Exchange;
    FStreams.Events(TQuicSide.Client);
  end;
  CheckEquals(0, Server.StreamCount, 'stopped streams are done');
end;

procedure TTestQuicStreamReset.TestDataArrivingAfterAStopIsGivenBackAtOnce;
var
  LId: UInt64;
  LFrames: TArray<TSupportQuicStreamFrame>;
  LI: Int32;
begin
  LId := OpenWith(TQuicStreamDirection.Unidirectional, 1);
  Client.Write(LId, RepeatByte(1, 9000), 0, 9000);
  Server.StopSending(LId, 1);
  // the data already on its way
  LFrames := FStreams.Take(TQuicSide.Client);
  for LI := 0 to System.Length(LFrames) - 1 do
    CheckEqualsUInt64(0, FStreams.Deliver(TQuicSide.Client, LFrames[LI]));
  LFrames := FStreams.Take(TQuicSide.Server);
  CheckEqualsUInt64(29001,
    TSupportQuicStreams.Find(LFrames, TQuicFrameKind.MaxData).Frame.Limit,
    'a window beyond all of it');
  CheckEquals(0, FStreams.CountOf(TQuicSide.Server,
    TQuicConnectionEventKind.StreamReadable), 'nothing to read');
end;

procedure TTestQuicStreamReset.TestALostStopSendingGoesAgainUntilAReset;
var
  LId: UInt64;
  LFrames: TArray<TSupportQuicStreamFrame>;
begin
  LId := OpenWith(TQuicStreamDirection.Unidirectional, 10);
  Server.StopSending(LId, 1);
  LFrames := FStreams.Take(TQuicSide.Server);
  Server.OnLost(LFrames[0].Sent);
  CheckEquals(1, TSupportQuicStreams.CountKind(FStreams.Take(TQuicSide.Server),
    TQuicFrameKind.StopSending), 'again');
  CheckEqualsUInt64(0, ResetFrame(LId, 10));
  Server.OnLost(LFrames[0].Sent);
  CheckEquals(0, TSupportQuicStreams.CountKind(FStreams.Take(TQuicSide.Server),
    TQuicFrameKind.StopSending), 'not once reset');
end;

procedure TTestQuicStreamReset.TestStopSendingGoesWithTheSizeKnownUntilAcknowledged;
var
  LId: UInt64;
  LFrames: TArray<TSupportQuicStreamFrame>;
begin
  LId := OpenWith(TQuicStreamDirection.Unidirectional, 10);
  // the end arrives ahead of what is before it
  CheckEqualsUInt64(0, Data(LId, 20, 5, True));
  Server.StopSending(LId, 1);
  LFrames := FStreams.Take(TQuicSide.Server);
  CheckEquals(1, TSupportQuicStreams.CountKind(LFrames, TQuicFrameKind.StopSending), 'asked');
  Server.OnLost(LFrames[0].Sent);
  LFrames := FStreams.Take(TQuicSide.Server);
  CheckEquals(1, TSupportQuicStreams.CountKind(LFrames, TQuicFrameKind.StopSending), 'again');
  CheckEquals(1, Server.StreamCount, 'held until answered');
  Server.OnAcked(LFrames[0].Sent);
  CheckEquals(0, Server.StreamCount, 'done');
end;

procedure TTestQuicStreamReset.TestDataBeyondTheFinalSize;
var
  LId: UInt64;
begin
  LId := OpenWith(TQuicStreamDirection.Unidirectional, 0);
  CheckEqualsUInt64(0, Data(LId, 5, 5, True));
  CheckFinalSizeError(Data(LId, 8, 4, False), 'past the end');
end;

procedure TTestQuicStreamReset.TestAFinThatChangesTheFinalSize;
var
  LId: UInt64;
begin
  LId := OpenWith(TQuicStreamDirection.Unidirectional, 0);
  CheckEqualsUInt64(0, Data(LId, 5, 5, True));
  CheckFinalSizeError(Data(LId, 4, 4, True), 'another end');
end;

procedure TTestQuicStreamReset.TestAFinBelowDataReceived;
var
  LId: UInt64;
begin
  LId := OpenWith(TQuicStreamDirection.Unidirectional, 0);
  CheckEqualsUInt64(0, Data(LId, 5, 5, False));
  CheckFinalSizeError(Data(LId, 0, 8, True), 'before data received');
end;

procedure TTestQuicStreamReset.TestAResetThatChangesTheFinalSize;
var
  LId: UInt64;
begin
  LId := OpenWith(TQuicStreamDirection.Unidirectional, 0);
  CheckEqualsUInt64(0, Data(LId, 5, 5, True));
  CheckFinalSizeError(ResetFrame(LId, 11), 'another size');
end;

procedure TTestQuicStreamReset.TestAResetBelowDataReceived;
var
  LId: UInt64;
begin
  LId := OpenWith(TQuicStreamDirection.Unidirectional, 0);
  CheckEqualsUInt64(0, Data(LId, 5, 5, False));
  CheckFinalSizeError(ResetFrame(LId, 9), 'below data received');
end;

procedure TTestQuicStreamReset.TestAFinalSizeErrorAfterTheDataWasRead;
var
  LId: UInt64;
  LFinished: Boolean;
begin
  // a bidirectional stream stays while its other side is open
  LId := OpenWith(TQuicStreamDirection.Bidirectional, 0);
  CheckEqualsUInt64(0, Data(LId, 0, 5, True));
  FStreams.ReadAll(TQuicSide.Server, LId, LFinished);
  CheckTrue(LFinished);
  CheckFinalSizeError(ResetFrame(LId, 6), 'after reading');
end;

procedure TTestQuicStreamReset.TestAResetFrameAgainChangesNothing;
var
  LId: UInt64;
begin
  LId := OpenWith(TQuicStreamDirection.Unidirectional, 0);
  CheckEqualsUInt64(0, ResetFrame(LId, 100));
  CheckEqualsUInt64(0, ResetFrame(LId, 100));
  CheckEquals(1, FStreams.CountOf(TQuicSide.Server,
    TQuicConnectionEventKind.StreamResetByPeer), 'one event');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicStreamReset);
{$ELSE}
  RegisterTest(TTestQuicStreamReset.Suite);
{$ENDIF FPC}

end.
