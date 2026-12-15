{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicStreamStateTests;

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
  QlpSendStream,
  QlpRecvStream,
  QlpStreamTypes,
  QlpStreamManager,
  SupportQuicStreams,
  QuicLibTestBase;

type
  /// <summary>The states of the sending part (RFC 9000 3.1).</summary>
  TTestQuicSendStreamStates = class(TQuicLibTestCaseBase)
  strict private
  var
    FStream: TSendStream;
    procedure Write(ALength: Int32);
    procedure Take(AMaxLength: Int32; out AOffset: UInt64; out ALength: Int32;
      out AFin: Boolean);
    procedure CheckState(AExpected: TSendStreamState; const AName: string);
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestTheFirstFrameStartsSending;
    procedure TestABlockedFrameStartsSendingToo;
    procedure TestTheFinIsDataSent;
    procedure TestAllAcknowledgedIsDataReceived;
    procedure TestWithoutTheFinAcknowledgedItIsNot;
    procedure TestResetFromReady;
    procedure TestResetFromSend;
    procedure TestResetFromDataSent;
    procedure TestResetAcknowledgedIsResetReceived;
    procedure TestNoResetOnceAllIsReceived;
    procedure TestLostDataIsSentAgainButNotWhatWasAcknowledged;
    procedure TestALostFinGoesAlone;
    procedure TestADataLossAfterAResetSendsNothing;
    procedure TestSegmentsReleaseAsTheyAreAcknowledged;
    procedure TestAnAdoptedArrayIsSentFromAndNeverWrittenInto;
    procedure TestAShortRunIsCopiedNotAdopted;
    procedure TestAnAdoptedRunFollowsAPartlyFilledSegment;
  end;

  /// <summary>The states of the receiving part (RFC 9000 3.2).</summary>
  TTestQuicRecvStreamStates = class(TQuicLibTestCaseBase)
  strict private
  var
    FStream: TRecvStream;
    function Data(AOffset: UInt64; ALength: Int32; AFin: Boolean): UInt64;
    function Reset(AFinalSize: UInt64): UInt64;
    procedure CheckState(AExpected: TRecvStreamState; const AName: string);
    function Read(out AFinished: Boolean): Int32;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestTheFinMakesTheSizeKnown;
    procedure TestAllDataInIsDataReceived;
    procedure TestReadingItAllIsDataRead;
    procedure TestAResetWhileReceiving;
    procedure TestAResetWithTheSizeKnown;
    procedure TestAResetWithAllDataInIsSuppressed;
    procedure TestTheApplicationTakesTheReset;
    procedure TestStopWhileReceivingAsksThePeer;
    procedure TestStopWithTheSizeKnownAsksThePeer;
    procedure TestAStopAnsweredBeforeTheSizeWaitsForIt;
    procedure TestStopWithAllDataInIsDone;
    procedure TestDataAfterTheEndIsIgnored;
  end;

  /// <summary>The stream states as the manager moves through them.</summary>
  TTestQuicStreamManagerStates = class(TQuicLibTestCaseBase)
  strict private
  var
    FStreams: TSupportQuicStreams;
    function Client: TStreamManager;
    function Server: TStreamManager;
    function OpenAndWrite(ADirection: TQuicStreamDirection; const AData: TBytes): UInt64;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestABidirectionalStreamClosesBothWays;
    procedure TestAUnidirectionalStreamCloses;
    procedure TestAStreamWithOnlyAFinCloses;
    procedure TestAClosedStreamTakesNoMoreCalls;
    procedure TestEventsWaitForTheApplication;
    procedure TestAReadableEventComesOnlyWithNewData;
    procedure TestAnUnopenedStreamIdRaises;
    procedure TestTheWrongDirectionRaises;
    procedure TestAnOutOfRangeSpanRaisesWithoutChange;
    procedure TestWriteAfterFinishRaises;
    procedure TestNothingNewIsAcceptedOrSentAfterTerminate;
    procedure TestWhatWasReceivedCanBeTakenAfterTerminate;
    procedure TestNoEventInvitesAWriteOrAnOpenAfterTerminate;
    procedure TestAStreamReadToItsEndAnswersSoAgain;
    procedure TestAStreamNotReadToItsEndNeverAnswersFinished;
    procedure TestAnAdoptingWriteCutShortByCreditCopies;
    procedure TestTheEndedStreamsRememberedAreBounded;
  end;

implementation

{ TTestQuicSendStreamStates }

procedure TTestQuicSendStreamStates.SetUp;
begin
  inherited SetUp;
  FStream := TSendStream.Create(1000000);
end;

procedure TTestQuicSendStreamStates.TearDown;
begin
  FreeAndNil(FStream);
  inherited TearDown;
end;

procedure TTestQuicSendStreamStates.Write(ALength: Int32);
begin
  FStream.Append(RepeatByte($5A, ALength), 0, ALength);
end;

procedure TTestQuicSendStreamStates.Take(AMaxLength: Int32; out AOffset: UInt64;
  out ALength: Int32; out AFin: Boolean);
var
  LData: TBytes;
  LDataOffset: Int32;
begin
  CheckTrue(FStream.TryTake(AMaxLength, AOffset, ALength, AFin, LData, LDataOffset), 'taken');
end;

procedure TTestQuicSendStreamStates.CheckState(AExpected: TSendStreamState;
  const AName: string);
begin
  CheckEquals(Ord(AExpected), Ord(FStream.State), AName);
end;

procedure TTestQuicSendStreamStates.TestTheFirstFrameStartsSending;
var
  LOffset: UInt64;
  LLength: Int32;
  LFin: Boolean;
begin
  CheckState(TSendStreamState.Ready, 'new');
  Write(10);
  CheckState(TSendStreamState.Ready, 'buffered');
  Take(100, LOffset, LLength, LFin);
  CheckEquals(10, LLength, 'all');
  CheckState(TSendStreamState.Send, 'sent');
end;

procedure TTestQuicSendStreamStates.TestABlockedFrameStartsSendingToo;
begin
  FStream.OnBlockedSent;
  CheckState(TSendStreamState.Send, 'blocked frame');
end;

procedure TTestQuicSendStreamStates.TestTheFinIsDataSent;
var
  LOffset: UInt64;
  LLength: Int32;
  LFin: Boolean;
begin
  Write(10);
  FStream.Finish;
  Take(6, LOffset, LLength, LFin);
  CheckFalse(LFin, 'not the end yet');
  CheckState(TSendStreamState.Send, 'sending');
  Take(6, LOffset, LLength, LFin);
  CheckTrue(LFin, 'the end');
  CheckState(TSendStreamState.DataSent, 'data sent');
  CheckFalse(FStream.HasPending, 'nothing left');
end;

procedure TTestQuicSendStreamStates.TestAllAcknowledgedIsDataReceived;
var
  LOffset: UInt64;
  LLength: Int32;
  LFin: Boolean;
begin
  Write(10);
  FStream.Finish;
  Take(4, LOffset, LLength, LFin);
  Take(100, LOffset, LLength, LFin);
  // the later part first
  FStream.OnAcked(4, 6, True);
  CheckState(TSendStreamState.DataSent, 'one part missing');
  FStream.OnAcked(0, 4, False);
  CheckState(TSendStreamState.DataRecvd, 'all');
  CheckEqualsUInt64(0, FStream.Buffered, 'released');
end;

procedure TTestQuicSendStreamStates.TestWithoutTheFinAcknowledgedItIsNot;
var
  LOffset: UInt64;
  LLength: Int32;
  LFin: Boolean;
begin
  Write(10);
  Take(100, LOffset, LLength, LFin);
  FStream.Finish;
  Take(100, LOffset, LLength, LFin);
  CheckEquals(0, LLength, 'the end alone');
  CheckTrue(LFin, 'fin');
  FStream.OnAcked(0, 10, False);
  CheckState(TSendStreamState.DataSent, 'the end not acknowledged');
  FStream.OnAcked(10, 0, True);
  CheckState(TSendStreamState.DataRecvd, 'done');
end;

procedure TTestQuicSendStreamStates.TestResetFromReady;
begin
  Write(10);
  CheckTrue(FStream.Reset(7));
  CheckState(TSendStreamState.ResetSent, 'reset');
  CheckEqualsUInt64(0, UInt64(FStream.SentEnd), 'nothing was sent');
  CheckEqualsUInt64(7, FStream.ResetCode, 'code');
  CheckFalse(FStream.HasPending, 'no data after a reset');
end;

procedure TTestQuicSendStreamStates.TestResetFromSend;
var
  LOffset: UInt64;
  LLength: Int32;
  LFin: Boolean;
begin
  Write(10);
  Take(4, LOffset, LLength, LFin);
  CheckTrue(FStream.Reset(1));
  CheckState(TSendStreamState.ResetSent, 'reset');
  CheckEqualsUInt64(4, UInt64(FStream.SentEnd), 'the sent end');
end;

procedure TTestQuicSendStreamStates.TestResetFromDataSent;
var
  LOffset: UInt64;
  LLength: Int32;
  LFin: Boolean;
begin
  Write(10);
  FStream.Finish;
  Take(100, LOffset, LLength, LFin);
  CheckTrue(FStream.Reset(1));
  CheckState(TSendStreamState.ResetSent, 'reset');
end;

procedure TTestQuicSendStreamStates.TestResetAcknowledgedIsResetReceived;
begin
  FStream.Reset(1);
  FStream.OnResetAcked;
  CheckState(TSendStreamState.ResetRecvd, 'terminal');
  CheckFalse(FStream.Reset(2), 'no second reset');
end;

procedure TTestQuicSendStreamStates.TestNoResetOnceAllIsReceived;
var
  LOffset: UInt64;
  LLength: Int32;
  LFin: Boolean;
begin
  FStream.Finish;
  Take(100, LOffset, LLength, LFin);
  FStream.OnAcked(0, 0, True);
  CheckState(TSendStreamState.DataRecvd, 'done');
  CheckFalse(FStream.Reset(1), 'nothing to abandon');
  CheckState(TSendStreamState.DataRecvd, 'unchanged');
end;

procedure TTestQuicSendStreamStates.TestLostDataIsSentAgainButNotWhatWasAcknowledged;
var
  LOffset: UInt64;
  LLength: Int32;
  LFin: Boolean;
begin
  Write(30);
  Take(30, LOffset, LLength, LFin);
  FStream.OnAcked(10, 10, False);
  FStream.OnLost(0, 30, False);
  CheckTrue(FStream.HasLost);
  Take(100, LOffset, LLength, LFin);
  CheckEqualsUInt64(0, LOffset, 'first gap');
  CheckEquals(10, LLength, 'up to the acknowledged part');
  Take(100, LOffset, LLength, LFin);
  CheckEqualsUInt64(20, LOffset, 'second gap');
  CheckEquals(10, LLength, 'the rest');
  CheckFalse(FStream.HasPending, 'nothing else');
end;

procedure TTestQuicSendStreamStates.TestALostFinGoesAlone;
var
  LOffset: UInt64;
  LLength: Int32;
  LFin: Boolean;
begin
  Write(10);
  FStream.Finish;
  Take(100, LOffset, LLength, LFin);
  FStream.OnAcked(0, 10, False);
  FStream.OnLost(10, 0, True);
  Take(100, LOffset, LLength, LFin);
  CheckEqualsUInt64(10, LOffset, 'at the end');
  CheckEquals(0, LLength, 'no data');
  CheckTrue(LFin, 'fin');
end;

procedure TTestQuicSendStreamStates.TestADataLossAfterAResetSendsNothing;
var
  LOffset: UInt64;
  LLength: Int32;
  LFin: Boolean;
begin
  Write(10);
  Take(100, LOffset, LLength, LFin);
  FStream.Reset(1);
  FStream.OnLost(0, 10, False);
  CheckFalse(FStream.HasPending);
end;

procedure TTestQuicSendStreamStates.TestSegmentsReleaseAsTheyAreAcknowledged;
var
  LOffset, LNext: UInt64;
  LLength: Int32;
  LFin: Boolean;
begin
  Write(100000);
  CheckEqualsUInt64(100000, FStream.Buffered, 'held');
  LNext := 0;
  while FStream.HasPending do
  begin
    Take(1000, LOffset, LLength, LFin);
    CheckEqualsUInt64(LNext, LOffset, 'in order');
    FStream.OnAcked(LOffset, LLength, LFin);
    Inc(LNext, UInt64(LLength));
    CheckEqualsUInt64(100000 - LNext, FStream.Buffered, 'released');
  end;
  CheckEqualsUInt64(100000, LNext, 'all');
  Write(5);
  Take(1000, LOffset, LLength, LFin);
  CheckEqualsUInt64(100000, LOffset, 'writing goes on after');
end;

procedure TTestQuicSendStreamStates.TestAnAdoptedArrayIsSentFromAndNeverWrittenInto;
const
  First = 100;
  Run = 5000;
var
  LArray, LCopy, LData: TBytes;
  LOffset: UInt64;
  LLength, LDataOffset: Int32;
  LFin: Boolean;
begin
  LArray := RepeatByte($11, First + Run + First);
  LCopy := System.Copy(LArray);
  FStream.Adopt(LArray, First, Run);
  // a later write has its own room, though the adopted array has bytes to spare
  Write(10);
  CheckTrue(FStream.TryTake(1000, LOffset, LLength, LFin, LData, LDataOffset), 'taken');
  CheckTrue(Pointer(LData) = Pointer(LArray), 'the array itself');
  CheckEquals(First, LDataOffset, 'from where the run starts');
  CheckEquals(1000, LLength, 'as much as asked');
  CheckTrue(FStream.TryTake(High(Int32), LOffset, LLength, LFin, LData, LDataOffset), 'rest');
  CheckEquals(First + 1000, LDataOffset, 'on in the array');
  CheckEquals(Run - 1000, LLength, 'to the end of the run');
  CheckTrue(FStream.TryTake(High(Int32), LOffset, LLength, LFin, LData, LDataOffset), 'next');
  CheckTrue(Pointer(LData) <> Pointer(LArray), 'the later write is apart');
  CheckEquals(10, LLength, 'all of it');
  CheckEqualsUInt64(Run, LOffset, 'after the run');
  FStream.OnLost(2000, 100, False);
  CheckTrue(FStream.TryTake(1000, LOffset, LLength, LFin, LData, LDataOffset), 'again');
  CheckTrue(Pointer(LData) = Pointer(LArray), 'from the array again');
  CheckEquals(First + 2000, LDataOffset, 'at the lost bytes');
  CheckEqualBytes('the array is as it was', LCopy, LArray);
  FStream.OnAcked(0, Run + 10, False);
  CheckEqualsUInt64(0, FStream.Buffered, 'released');
end;

procedure TTestQuicSendStreamStates.TestAShortRunIsCopiedNotAdopted;
var
  LArray, LData: TBytes;
  LOffset: UInt64;
  LLength, LDataOffset: Int32;
  LFin: Boolean;
begin
  LArray := RepeatByte($22, 100);
  FStream.Adopt(LArray, 0, System.Length(LArray));
  CheckTrue(FStream.TryTake(1000, LOffset, LLength, LFin, LData, LDataOffset), 'taken');
  CheckTrue(Pointer(LData) <> Pointer(LArray), 'a copy');
  CheckEquals(100, LLength, 'every byte');
end;

procedure TTestQuicSendStreamStates.TestAnAdoptedRunFollowsAPartlyFilledSegment;
const
  Copied = 100;
  Run = 5000;
var
  LArray, LData: TBytes;
  LOffset: UInt64;
  LLength, LDataOffset: Int32;
  LFin: Boolean;
begin
  Write(Copied);
  LArray := RepeatByte($33, Run);
  FStream.Adopt(LArray, 0, Run);
  CheckTrue(FStream.TryTake(High(Int32), LOffset, LLength, LFin, LData, LDataOffset), 'first');
  CheckEquals(Copied, LLength, 'the copied bytes alone');
  CheckTrue(FStream.TryTake(High(Int32), LOffset, LLength, LFin, LData, LDataOffset), 'next');
  CheckEqualsUInt64(Copied, LOffset, 'right behind them');
  CheckEquals(Run, LLength, 'the whole run');
  CheckTrue(Pointer(LData) = Pointer(LArray), 'the array itself');
  FStream.OnAcked(0, Copied + Run, False);
  CheckEqualsUInt64(0, FStream.Buffered, 'released');
end;

{ TTestQuicRecvStreamStates }

procedure TTestQuicRecvStreamStates.SetUp;
begin
  inherited SetUp;
  FStream := TRecvStream.Create(1000, 0);
end;

procedure TTestQuicRecvStreamStates.TearDown;
begin
  FreeAndNil(FStream);
  inherited TearDown;
end;

function TTestQuicRecvStreamStates.Data(AOffset: UInt64; ALength: Int32;
  AFin: Boolean): UInt64;
var
  LNew: UInt64;
begin
  Result := FStream.OnData(AOffset, RepeatByte(1, ALength), 0, ALength, AFin, LNew);
end;

function TTestQuicRecvStreamStates.Reset(AFinalSize: UInt64): UInt64;
var
  LNew: UInt64;
  LReset: Boolean;
begin
  Result := FStream.OnReset(AFinalSize, 9, LNew, LReset);
end;

procedure TTestQuicRecvStreamStates.CheckState(AExpected: TRecvStreamState;
  const AName: string);
begin
  CheckEquals(Ord(AExpected), Ord(FStream.State), AName);
end;

function TTestQuicRecvStreamStates.Read(out AFinished: Boolean): Int32;
var
  LData: TBytes;
begin
  SetLength(LData, 1000);
  Result := FStream.Read(LData, 0, 1000, AFinished);
end;

procedure TTestQuicRecvStreamStates.TestTheFinMakesTheSizeKnown;
begin
  CheckState(TRecvStreamState.Recv, 'new');
  CheckEqualsUInt64(0, Data(10, 10, True), 'accepted');
  CheckState(TRecvStreamState.SizeKnown, 'a gap remains');
  CheckEqualsUInt64(20, FStream.FinalSize, 'final size');
end;

procedure TTestQuicRecvStreamStates.TestAllDataInIsDataReceived;
begin
  Data(10, 10, True);
  Data(0, 10, False);
  CheckState(TRecvStreamState.DataRecvd, 'filled');
end;

procedure TTestQuicRecvStreamStates.TestReadingItAllIsDataRead;
var
  LFinished: Boolean;
begin
  Data(0, 10, True);
  CheckEquals(10, Read(LFinished));
  CheckTrue(LFinished, 'finished');
  CheckState(TRecvStreamState.DataRead, 'terminal');
  CheckEquals(0, Read(LFinished), 'nothing more');
  CheckTrue(LFinished, 'still the end');
end;

procedure TTestQuicRecvStreamStates.TestAResetWhileReceiving;
var
  LFinished: Boolean;
begin
  Data(0, 10, False);
  CheckEqualsUInt64(0, Reset(20), 'accepted');
  CheckState(TRecvStreamState.ResetRecvd, 'reset');
  CheckEquals(0, Read(LFinished), 'the data is discarded');
end;

procedure TTestQuicRecvStreamStates.TestAResetWithTheSizeKnown;
begin
  Data(10, 10, True);
  CheckEqualsUInt64(0, Reset(20), 'accepted');
  CheckState(TRecvStreamState.ResetRecvd, 'reset');
end;

procedure TTestQuicRecvStreamStates.TestAResetWithAllDataInIsSuppressed;
var
  LFinished: Boolean;
begin
  Data(0, 10, True);
  CheckEqualsUInt64(0, Reset(10), 'accepted');
  CheckState(TRecvStreamState.DataRecvd, 'stays');
  CheckEquals(10, Read(LFinished), 'still readable');
end;

procedure TTestQuicRecvStreamStates.TestTheApplicationTakesTheReset;
begin
  Reset(0);
  FStream.ConfirmReset;
  CheckState(TRecvStreamState.ResetRead, 'terminal');
end;

procedure TTestQuicRecvStreamStates.TestStopWhileReceivingAsksThePeer;
begin
  Data(0, 10, False);
  CheckTrue(FStream.Stop, 'STOP_SENDING is due');
  CheckState(TRecvStreamState.Recv, 'waiting for the final size');
  CheckFalse(FStream.Stop, 'once');
  Data(10, 10, True);
  CheckState(TRecvStreamState.SizeKnown, 'waiting for the answer');
  FStream.ConfirmStop;
  CheckState(TRecvStreamState.DataRead, 'answered');
end;

procedure TTestQuicRecvStreamStates.TestStopWithTheSizeKnownAsksThePeer;
begin
  Data(10, 10, True);
  CheckTrue(FStream.Stop, 'STOP_SENDING is due');
  CheckState(TRecvStreamState.SizeKnown, 'waiting for the answer');
  FStream.ConfirmStop;
  CheckState(TRecvStreamState.DataRead, 'done');
end;

procedure TTestQuicRecvStreamStates.TestAStopAnsweredBeforeTheSizeWaitsForIt;
begin
  Data(0, 10, False);
  FStream.Stop;
  FStream.ConfirmStop;
  CheckState(TRecvStreamState.Recv, 'the size is still to be counted');
  Data(10, 10, True);
  CheckState(TRecvStreamState.DataRead, 'known');
end;

procedure TTestQuicRecvStreamStates.TestStopWithAllDataInIsDone;
var
  LFinished: Boolean;
begin
  Data(0, 10, True);
  CheckFalse(FStream.Stop, 'nothing to ask');
  CheckState(TRecvStreamState.DataRead, 'done');
  CheckEquals(0, Read(LFinished), 'discarded');
  CheckFalse(LFinished, 'never read to its end');
end;

procedure TTestQuicRecvStreamStates.TestDataAfterTheEndIsIgnored;
var
  LFinished: Boolean;
begin
  Data(0, 10, True);
  Read(LFinished);
  CheckEqualsUInt64(0, Data(0, 10, True), 'a retransmission');
  CheckState(TRecvStreamState.DataRead, 'unchanged');
end;

{ TTestQuicStreamManagerStates }

procedure TTestQuicStreamManagerStates.SetUp;
begin
  inherited SetUp;
  FStreams := TSupportQuicStreams.Create(TSupportQuicStreams.Config(100000, 10000),
    TSupportQuicStreams.Config(100000, 10000));
end;

procedure TTestQuicStreamManagerStates.TearDown;
begin
  FreeAndNil(FStreams);
  inherited TearDown;
end;

function TTestQuicStreamManagerStates.Client: TStreamManager;
begin
  Result := FStreams.Manager(TQuicSide.Client);
end;

function TTestQuicStreamManagerStates.Server: TStreamManager;
begin
  Result := FStreams.Manager(TQuicSide.Server);
end;

function TTestQuicStreamManagerStates.OpenAndWrite(ADirection: TQuicStreamDirection;
  const AData: TBytes): UInt64;
begin
  CheckTrue(Client.TryOpen(ADirection, Result), 'opened');
  CheckEquals(System.Length(AData), Client.Write(Result, AData, 0, System.Length(AData)),
    'written');
end;

procedure TTestQuicStreamManagerStates.TestAnAdoptingWriteCutShortByCreditCopies;
const
  // of the stream window of 10000, what is left after the first write is less than a segment
  Ahead = 7000;
  Left = 3000;
var
  LId: UInt64;
  LArray, LExpected: TBytes;
  LFinished: Boolean;
begin
  LId := OpenAndWrite(TQuicStreamDirection.Unidirectional, RepeatByte(1, Ahead));
  LArray := RepeatByte(2, 2 * Left);
  CheckEquals(Left, Client.WriteAdopted(LId, LArray, 0, System.Length(LArray)), 'cut short');
  // what was taken no longer depends on the array
  FillChar(LArray[0], System.Length(LArray), 3);
  Client.Finish(LId);
  FStreams.Exchange;
  CheckTrue(Server.TryAccept(TQuicStreamDirection.Unidirectional, LId), 'accepted');
  LExpected := RepeatByte(1, Ahead + Left);
  FillChar(LExpected[Ahead], Left, 2);
  CheckEqualBytes('as written', LExpected, FStreams.ReadAll(TQuicSide.Server, LId, LFinished));
  CheckTrue(LFinished, 'finished');
end;

procedure TTestQuicStreamManagerStates.TestABidirectionalStreamClosesBothWays;
var
  LId, LAccepted: UInt64;
  LFinished: Boolean;
begin
  LId := OpenAndWrite(TQuicStreamDirection.Bidirectional, TBytes.Create(1, 2, 3));
  Client.Finish(LId);
  FStreams.Exchange;
  CheckTrue(Server.TryAccept(TQuicStreamDirection.Bidirectional, LAccepted), 'accepted');
  CheckEqualsUInt64(LId, LAccepted, 'the same stream');
  CheckEqualBytes('the request', TBytes.Create(1, 2, 3),
    FStreams.ReadAll(TQuicSide.Server, LId, LFinished));
  CheckTrue(LFinished, 'finished');
  Server.Write(LId, TBytes.Create(4), 0, 1);
  Server.Finish(LId);
  FStreams.Exchange;
  CheckEqualBytes('the answer', TBytes.Create(4),
    FStreams.ReadAll(TQuicSide.Client, LId, LFinished));
  CheckTrue(LFinished, 'answer finished');
  CheckEquals(1, FStreams.CountOf(TQuicSide.Client, TQuicConnectionEventKind.StreamAcknowledged),
    'the client told');
  CheckEquals(1, FStreams.CountOf(TQuicSide.Server, TQuicConnectionEventKind.StreamAcknowledged),
    'the server told');
  CheckEquals(0, Client.StreamCount, 'the client holds nothing');
  CheckEquals(0, Server.StreamCount, 'the server holds nothing');
  CheckEqualsUInt64(0, Client.BufferedBytes, 'nothing buffered');
end;

procedure TTestQuicStreamManagerStates.TestAUnidirectionalStreamCloses;
var
  LId: UInt64;
  LFinished: Boolean;
begin
  LId := OpenAndWrite(TQuicStreamDirection.Unidirectional, TBytes.Create(9));
  Client.Finish(LId);
  FStreams.Exchange;
  CheckEquals(1, FStreams.CountOf(TQuicSide.Server, TQuicConnectionEventKind.StreamOpened),
    'opened once');
  CheckEqualBytes('data', TBytes.Create(9),
    FStreams.ReadAll(TQuicSide.Server, LId, LFinished));
  CheckTrue(LFinished);
  FStreams.Events(TQuicSide.Client);
  CheckEquals(0, Client.StreamCount, 'closed on the sender');
  CheckEquals(0, Server.StreamCount, 'closed on the receiver');
end;

procedure TTestQuicStreamManagerStates.TestAStreamWithOnlyAFinCloses;
var
  LId: UInt64;
  LFinished: Boolean;
  LData: TBytes;
begin
  CheckTrue(Client.TryOpen(TQuicStreamDirection.Unidirectional, LId));
  Client.Finish(LId);
  FStreams.Exchange;
  CheckEquals(1, FStreams.CountOf(TQuicSide.Server, TQuicConnectionEventKind.StreamReadable),
    'readable');
  LData := FStreams.ReadAll(TQuicSide.Server, LId, LFinished);
  CheckEquals(0, System.Length(LData));
  CheckTrue(LFinished, 'finished');
  CheckEquals(0, Server.StreamCount, 'closed');
end;

procedure TTestQuicStreamManagerStates.TestAClosedStreamTakesNoMoreCalls;
var
  LId: UInt64;
  LFinished: Boolean;
  LData: TBytes;
begin
  LId := OpenAndWrite(TQuicStreamDirection.Unidirectional, TBytes.Create(9));
  Client.Finish(LId);
  FStreams.Exchange;
  FStreams.ReadAll(TQuicSide.Server, LId, LFinished);
  FStreams.Events(TQuicSide.Client);
  SetLength(LData, 4);
  CheckEquals(0, Client.Write(LId, LData, 0, 4), 'write');
  CheckEquals(0, Client.WritableBytes(LId), 'writable');
  Client.Finish(LId);
  Client.Reset(LId, 1);
  Client.SetPriority(LId, 1, False);
  CheckEquals(0, Server.Read(LId, LData, 0, 4, LFinished), 'read');
  CheckTrue(LFinished, 'still the end');
  Server.StopSending(LId, 1);
  CheckFalse(Client.HasPending, 'nothing to send');
  CheckFalse(Server.HasPending, 'nothing to send');
end;

procedure TTestQuicStreamManagerStates.TestEventsWaitForTheApplication;
var
  LId: UInt64;
begin
  LId := OpenAndWrite(TQuicStreamDirection.Unidirectional, TBytes.Create(9));
  Client.Finish(LId);
  FStreams.Exchange;
  // acknowledged, and the finished event not yet taken
  CheckEquals(1, Client.StreamCount, 'held until told');
  CheckEquals(1, FStreams.CountOf(TQuicSide.Client, TQuicConnectionEventKind.StreamAcknowledged));
  CheckEquals(0, Client.StreamCount, 'released once told');
end;

procedure TTestQuicStreamManagerStates.TestAReadableEventComesOnlyWithNewData;
var
  LId: UInt64;
  LFrames: TArray<TSupportQuicStreamFrame>;
begin
  LId := OpenAndWrite(TQuicStreamDirection.Unidirectional, RepeatByte(1, 10));
  LFrames := FStreams.Take(TQuicSide.Client);
  CheckEqualsUInt64(0, FStreams.Deliver(TQuicSide.Client, LFrames[0]));
  CheckEquals(1, FStreams.CountOf(TQuicSide.Server, TQuicConnectionEventKind.StreamReadable));
  CheckEqualsUInt64(0, FStreams.Deliver(TQuicSide.Client, LFrames[0]), 'a duplicate');
  CheckEquals(1, FStreams.CountOf(TQuicSide.Server, TQuicConnectionEventKind.StreamReadable),
    'no second event');
  Client.Write(LId, RepeatByte(2, 5), 0, 5);
  FStreams.Exchange;
  CheckEquals(2, FStreams.CountOf(TQuicSide.Server, TQuicConnectionEventKind.StreamReadable),
    'new data');
end;

procedure TTestQuicStreamManagerStates.TestAnUnopenedStreamIdRaises;
var
  LData: TBytes;
begin
  SetLength(LData, 1);
  try
    Client.Write(0, LData, 0, 1);
    Fail('never opened');
  except
    on EQuicInvalidOperationException do
      CheckEquals(0, Client.StreamCount, 'nothing changed');
  end;
end;

procedure TTestQuicStreamManagerStates.TestTheWrongDirectionRaises;
var
  LId: UInt64;
  LData: TBytes;
  LFinished: Boolean;
begin
  LId := OpenAndWrite(TQuicStreamDirection.Unidirectional, TBytes.Create(9));
  FStreams.Exchange;
  SetLength(LData, 1);
  try
    Server.Write(LId, LData, 0, 1);
    Fail('receive-only');
  except
    on EQuicInvalidOperationException do
      CheckFalse(Server.HasPending, 'nothing queued');
  end;
  try
    Client.Read(LId, LData, 0, 1, LFinished);
    Fail('send-only');
  except
    on EQuicInvalidOperationException do
      CheckTrue(True);
  end;
end;

procedure TTestQuicStreamManagerStates.TestAnOutOfRangeSpanRaisesWithoutChange;
var
  LId: UInt64;
  LData: TBytes;
begin
  CheckTrue(Client.TryOpen(TQuicStreamDirection.Unidirectional, LId));
  SetLength(LData, 4);
  try
    Client.Write(LId, LData, 2, 3);
    Fail('past the array');
  except
    on EQuicArgumentException do
      CheckEqualsUInt64(0, Client.BufferedBytes, 'nothing taken');
  end;
end;

procedure TTestQuicStreamManagerStates.TestWriteAfterFinishRaises;
var
  LId: UInt64;
begin
  LId := OpenAndWrite(TQuicStreamDirection.Unidirectional, TBytes.Create(9));
  Client.Finish(LId);
  try
    Client.Write(LId, TBytes.Create(1), 0, 1);
    Fail('after the end');
  except
    on EQuicInvalidOperationException do
      CheckEqualsUInt64(1, Client.BufferedBytes, 'nothing taken');
  end;
end;

procedure TTestQuicStreamManagerStates.TestNothingNewIsAcceptedOrSentAfterTerminate;
var
  LId, LOther: UInt64;
  LFrames: TArray<TSupportQuicStreamFrame>;
  LEvent: TQuicConnectionEvent;
begin
  LId := OpenAndWrite(TQuicStreamDirection.Unidirectional, TBytes.Create(9));
  Client.Terminate;
  CheckFalse(Client.TryOpen(TQuicStreamDirection.Unidirectional, LOther), 'open');
  CheckEquals(0, Client.Write(LId, TBytes.Create(1), 0, 1), 'write');
  CheckEquals(0, Client.WritableBytes(LId), 'writable');
  Client.Finish(LId);
  Client.Reset(LId, 1);
  Client.SetPriority(LId, 0, False);
  CheckEqualsUInt64(1, Client.BufferedBytes, 'untouched');
  CheckFalse(Client.HasPending, 'send');
  LFrames := FStreams.Take(TQuicSide.Client);
  CheckEquals(0, System.Length(LFrames), 'no frames');
  LEvent := Default(TQuicConnectionEvent);
  CheckFalse(Client.TryNextEvent(LEvent), 'events');
end;

procedure TTestQuicStreamManagerStates.TestNoEventInvitesAWriteOrAnOpenAfterTerminate;
var
  LWritable, LStopped: UInt64;
  LFrame: TQuicFrame;
begin
  // both writes are short at the stream window of 10000
  CheckTrue(Client.TryOpen(TQuicStreamDirection.Unidirectional, LWritable));
  CheckEquals(10000, Client.Write(LWritable, RepeatByte(1, 20000), 0, 20000));
  CheckTrue(Client.TryOpen(TQuicStreamDirection.Bidirectional, LStopped));
  CheckEquals(10000, Client.Write(LStopped, RepeatByte(1, 20000), 0, 20000));
  // a StreamWritable, a StreamsAvailable and a StreamStoppedByPeer are due
  LFrame := TSupportQuicStreams.Frame(TQuicFrameKind.MaxStreamData, LWritable);
  LFrame.Limit := 30000;
  CheckEqualsUInt64(0, Client.Receive(nil, LFrame));
  LFrame := TSupportQuicStreams.Frame(TQuicFrameKind.MaxStreams, 0);
  LFrame.Limit := 200;
  CheckEqualsUInt64(0, Client.Receive(nil, LFrame));
  LFrame := TSupportQuicStreams.Frame(TQuicFrameKind.StopSending, LStopped);
  CheckEqualsUInt64(0, Client.Receive(nil, LFrame));
  Client.Terminate;
  CheckEquals(0, FStreams.CountOf(TQuicSide.Client,
    TQuicConnectionEventKind.StreamWritable), 'writable');
  CheckEquals(0, FStreams.CountOf(TQuicSide.Client,
    TQuicConnectionEventKind.StreamsAvailable), 'available');
  CheckEquals(1, FStreams.CountOf(TQuicSide.Client,
    TQuicConnectionEventKind.StreamStoppedByPeer), 'the others stay');
end;

procedure TTestQuicStreamManagerStates.TestWhatWasReceivedCanBeTakenAfterTerminate;
var
  LId, LAccepted: UInt64;
  LData: TBytes;
  LFinished: Boolean;
begin
  LId := OpenAndWrite(TQuicStreamDirection.Bidirectional, TBytes.Create(1, 2, 3));
  Client.Finish(LId);
  FStreams.Exchange;
  Server.Terminate;
  CheckEquals(1, FStreams.CountOf(TQuicSide.Server, TQuicConnectionEventKind.StreamReadable),
    'the events due');
  CheckTrue(Server.TryAccept(TQuicStreamDirection.Bidirectional, LAccepted), 'accepted');
  CheckEqualsUInt64(LId, LAccepted);
  SetLength(LData, 10);
  CheckEquals(3, Server.Read(LId, LData, 0, 10, LFinished), 'read');
  CheckTrue(LFinished, 'with its end');
  CheckEquals(0, Server.Read(LId, LData, 0, 10, LFinished), 'again');
  CheckTrue(LFinished, 'still the end');
  Server.StopSending(LId, 1);
  Server.SetMaxConcurrent(TQuicStreamDirection.Bidirectional, 100);
  CheckFalse(Server.HasPending, 'nothing to send');
end;

procedure TTestQuicStreamManagerStates.TestAStreamReadToItsEndAnswersSoAgain;
var
  LBidi, LUni: UInt64;
  LData: TBytes;
  LFinished: Boolean;
begin
  LBidi := OpenAndWrite(TQuicStreamDirection.Bidirectional, TBytes.Create(1));
  LUni := OpenAndWrite(TQuicStreamDirection.Unidirectional, TBytes.Create(2));
  Client.Finish(LBidi);
  Client.Finish(LUni);
  FStreams.Exchange;
  SetLength(LData, 4);
  CheckEquals(1, Server.Read(LBidi, LData, 0, 4, LFinished));
  CheckTrue(LFinished);
  CheckEquals(1, Server.Read(LUni, LData, 0, 4, LFinished));
  CheckTrue(LFinished);
  CheckEquals(1, Server.StreamCount, 'the bidirectional one still sends');
  CheckEquals(0, Server.Read(LBidi, LData, 0, 4, LFinished), 'held');
  CheckTrue(LFinished, 'held');
  CheckEquals(0, Server.Read(LUni, LData, 0, 4, LFinished), 'released');
  CheckTrue(LFinished, 'released');
end;

procedure TTestQuicStreamManagerStates.TestAStreamNotReadToItsEndNeverAnswersFinished;
var
  LReset, LStopped, LOpen: UInt64;
  LData: TBytes;
  LFinished: Boolean;
begin
  LReset := OpenAndWrite(TQuicStreamDirection.Unidirectional, TBytes.Create(1));
  LStopped := OpenAndWrite(TQuicStreamDirection.Unidirectional, TBytes.Create(2));
  LOpen := OpenAndWrite(TQuicStreamDirection.Unidirectional, TBytes.Create(3));
  Client.Finish(LStopped);
  FStreams.Exchange;
  Client.Reset(LReset, 1);
  Server.StopSending(LStopped, 1);
  FStreams.Exchange;
  FStreams.Events(TQuicSide.Server);
  CheckEquals(1, Server.StreamCount, 'two released');
  SetLength(LData, 4);
  CheckEquals(0, Server.Read(LReset, LData, 0, 4, LFinished), 'reset');
  CheckFalse(LFinished, 'reset');
  CheckEquals(0, Server.Read(LStopped, LData, 0, 4, LFinished), 'stopped');
  CheckFalse(LFinished, 'stopped');
  CheckEquals(1, Server.Read(LOpen, LData, 0, 4, LFinished), 'open');
  CheckFalse(LFinished, 'open');
  CheckEquals(0, Server.Read(LOpen, LData, 0, 4, LFinished), 'nothing yet');
  CheckFalse(LFinished, 'nothing yet');
end;

procedure TTestQuicStreamManagerStates.TestTheEndedStreamsRememberedAreBounded;
var
  LIds: TArray<UInt64>;
  LData: TBytes;
  LI: Int32;
  LFinished: Boolean;
  LAccepted: UInt64;
begin
  SetLength(LData, 1);
  SetLength(LIds, 2 * TStreamManager.MaxEndedRuns + 2);
  // every other stream read to its end, so that each of those is a run of its own
  for LI := 0 to High(LIds) do
  begin
    CheckTrue(Client.TryOpen(TQuicStreamDirection.Unidirectional, LIds[LI]));
    Client.Finish(LIds[LI]);
    FStreams.Exchange;
    // the host takes each stream, which gives its place back once the stream is done
    CheckTrue(Server.TryAccept(TQuicStreamDirection.Unidirectional, LAccepted), 'taken');
    if Odd(LI) then
      Server.StopSending(LIds[LI], 0)
    else
      Server.Read(LIds[LI], LData, 0, 0, LFinished);
    FStreams.Exchange;
    FStreams.Events(TQuicSide.Client);
    FStreams.Events(TQuicSide.Server);
  end;
  Server.Read(LIds[0], LData, 0, 1, LFinished);
  CheckFalse(LFinished, 'the oldest run is forgotten');
  Server.Read(LIds[2], LData, 0, 1, LFinished);
  CheckTrue(LFinished, 'the others are kept');
  Server.Read(LIds[High(LIds) - 1], LData, 0, 1, LFinished);
  CheckTrue(LFinished, 'the newest too');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicSendStreamStates);
  RegisterTest(TTestQuicRecvStreamStates);
  RegisterTest(TTestQuicStreamManagerStates);
{$ELSE}
  RegisterTest(TTestQuicSendStreamStates.Suite);
  RegisterTest(TTestQuicRecvStreamStates.Suite);
  RegisterTest(TTestQuicStreamManagerStates.Suite);
{$ENDIF FPC}

end.
