{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicStreamTransferTests;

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
  QlpQuicCommonTypes,
  QlpQuicPacketHeader,
  QlpQuicFrame,
  QlpQuicConnectionTypes,
  QlpQuicStreamId,
  QlpIQuicStreams,
  QlpIQuicConnection,
  SupportQuicPair,
  SupportQuicWire,
  SupportQuicTls,
  QuicLibTestBase;

type
  /// <summary>One direction of one stream a test carries across.</summary>
  TSupportQuicTransfer = class(TObject)
  public
  var
    Id: UInt64;
    Direction: TQuicStreamDirection;
    Sender: TQuicSide;
    Data: TBytes;
    Written, ReadLength: Int32;
    // the bytes of the answer to create once the stream is open; 0 for none
    AnswerLength: Int32;
    Checksum: UInt32;
    // the stream is open, all of it is written, all of it arrived
    Opened, Ended, Finished: Boolean;
  end;

  TSupportQuicClose = (ByPeer, Local, Idle);

  /// <summary>
  /// Streams over two connections on a simulated link: what is written arrives whole and in order,
  /// checked by length and checksum, under loss, reordering and duplication.
  /// </summary>
  TTestQuicStreamTransfer = class(TQuicLibTestCaseBase)
  strict private
  var
    FPair: TSupportQuicPair;
    FTransfers: TObjectList<TSupportQuicTransfer>;
    // the streams each side has accepted
    FAccepted: array[TQuicSide] of TList<UInt64>;
    procedure Start(AReal: Boolean; AConnectionWindow, AStreamWindow, AStreams: UInt64;
      ASeed: UInt64);
    procedure Lossy;
    procedure Accept;
    // whether ASide knows the stream
    function Knows(ASide: TQuicSide; AId: UInt64): Boolean;
    function Streams(ASide: TQuicSide): IQuicStreams;
    class function Checksum(const AData: TBytes; ALength: Int32;
      AHash: UInt32): UInt32; static;
    class function Pattern(ASeed: UInt32; ALength: Int32): TBytes; static;
    // a new stream from ASender, to be driven by RunUntilDone
    function Add(ASender: TQuicSide; ADirection: TQuicStreamDirection;
      ALength: Int32): TSupportQuicTransfer;
    // the answer on a bidirectional stream
    function Reply(const ARequest: TSupportQuicTransfer;
      ALength: Int32): TSupportQuicTransfer;
    procedure Drive(const ATransfer: TSupportQuicTransfer);
    function AllDone: Boolean;
    procedure RunUntilDone(AMaxDuration: TQuicDuration);
    procedure CheckArrived;
    function CountSent(ATowards: TQuicSide; AKind: TQuicFrameKind): Int32;
    // the frames of AKind sent to ATowards by their stream and limit; how many repeat
    function Repeats(ATowards: TQuicSide; AKind: TQuicFrameKind): Int32;
    procedure CheckBulk(AReal: Boolean; ASeed: Int32; ALength: Int32);
    // closes in the given way with data unread, and checks the stream calls after
    procedure CheckAfterClose(AKind: TSupportQuicClose);
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestBulkBidirectional;
    procedure TestBulkBidirectionalUnderLoss;
    procedure TestBulkBidirectionalUnderHeavierLoss;
    procedure TestBulkWithRealTlsUnderLoss;
    procedure TestManyStreamsBeyondTheLimitUnderLoss;
    procedure TestSmallWindowsUnderLoss;
    procedure TestAnUnreadStreamLeavesThePeerBlockedByCredit;
    procedure TestBlockedAndLimitFramesGoOncePerLimit;
    procedure TestReadingSendsCreditAtTheNextPoll;
    procedure TestResetAndStopSendingUnderLoss;
    procedure TestStreamEventsThroughTheConnection;
    procedure TestAProbeRepeatsStreamData;
    procedure TestWhatArrivedStaysReadableAfterAPeerClose;
    procedure TestWhatArrivedStaysReadableAfterALocalClose;
    procedure TestWhatArrivedStaysReadableAfterAnIdleTimeout;
    procedure TestStreamEventsComeBeforeTheLossInOneDatagram;
  end;

implementation

const
  Second = TQuicDuration(1000000);

{ TTestQuicStreamTransfer }

procedure TTestQuicStreamTransfer.SetUp;
var
  LSide: TQuicSide;
begin
  inherited SetUp;
  FTransfers := TObjectList<TSupportQuicTransfer>.Create(True);
  for LSide := Low(TQuicSide) to High(TQuicSide) do
    FAccepted[LSide] := TList<UInt64>.Create;
end;

procedure TTestQuicStreamTransfer.TearDown;
var
  LSide: TQuicSide;
begin
  FreeAndNil(FPair);
  FreeAndNil(FTransfers);
  for LSide := Low(TQuicSide) to High(TQuicSide) do
    FreeAndNil(FAccepted[LSide]);
  inherited TearDown;
end;

procedure TTestQuicStreamTransfer.Start(AReal: Boolean; AConnectionWindow, AStreamWindow,
  AStreams: UInt64; ASeed: UInt64);
var
  LSetup: TSupportQuicSetup;
  LSide: TQuicSide;
begin
  FreeAndNil(FPair);
  FTransfers.Clear;
  for LSide := Low(TQuicSide) to High(TQuicSide) do
    FAccepted[LSide].Clear;
  if AReal then
    LSetup := TSupportQuicTls.NewSetup
  else
    LSetup := TSupportQuicSetup.CreateMock;
  try
    LSetup.Seed := ASeed;
    LSetup.ClientTransport.WithConnectionWindow(AConnectionWindow)
      .WithStreamWindow(AStreamWindow).WithMaxStreamsBidi(AStreams).WithMaxStreamsUni(AStreams);
    LSetup.ServerTransport.WithConnectionWindow(AConnectionWindow)
      .WithStreamWindow(AStreamWindow).WithMaxStreamsBidi(AStreams).WithMaxStreamsUni(AStreams);
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Connect;
  CheckTrue(FPair.Handshake(5 * Second), 'handshake');
end;

procedure TTestQuicStreamTransfer.Lossy;
begin
  FPair.Link.LossPercent := 4;
  FPair.Link.ReorderPercent := 10;
  FPair.Link.DuplicatePercent := 4;
end;

procedure TTestQuicStreamTransfer.Accept;
var
  LSide: TQuicSide;
  LDirection: TQuicStreamDirection;
  LId: UInt64;
begin
  for LSide := Low(TQuicSide) to High(TQuicSide) do
    for LDirection := Low(TQuicStreamDirection) to High(TQuicStreamDirection) do
      while Streams(LSide).TryAccept(LDirection, LId) do
        FAccepted[LSide].Add(LId);
end;

function TTestQuicStreamTransfer.Knows(ASide: TQuicSide; AId: UInt64): Boolean;
begin
  Result := (TQuicStreamIds.Initiator(AId) = ASide) or FAccepted[ASide].Contains(AId);
end;

function TTestQuicStreamTransfer.Streams(ASide: TQuicSide): IQuicStreams;
begin
  Result := FPair.Connection(ASide).Streams;
end;

class function TTestQuicStreamTransfer.Checksum(const AData: TBytes; ALength: Int32;
  AHash: UInt32): UInt32;
var
  LI: Int32;
begin
  // FNV-1a
  Result := AHash;
  for LI := 0 to ALength - 1 do
    Result := (Result xor AData[LI]) * UInt32(16777619);
end;

class function TTestQuicStreamTransfer.Pattern(ASeed: UInt32; ALength: Int32): TBytes;
var
  LState: UInt32;
  LI: Int32;
begin
  Result := nil;
  SetLength(Result, ALength);
  LState := ASeed * UInt32(2654435761) + 1;
  for LI := 0 to ALength - 1 do
  begin
    LState := LState xor (LState shl 13);
    LState := LState xor (LState shr 17);
    LState := LState xor (LState shl 5);
    Result[LI] := Byte(LState shr 8);
  end;
end;

function TTestQuicStreamTransfer.Add(ASender: TQuicSide; ADirection: TQuicStreamDirection;
  ALength: Int32): TSupportQuicTransfer;
begin
  Result := TSupportQuicTransfer.Create;
  FTransfers.Add(Result);
  Result.Sender := ASender;
  Result.Direction := ADirection;
  Result.Data := Pattern(UInt32(FTransfers.Count), ALength);
  Result.Checksum := 2166136261;
  // else once the limit allows
  Result.Opened := Streams(ASender).TryOpen(ADirection, Result.Id);
end;

function TTestQuicStreamTransfer.Reply(const ARequest: TSupportQuicTransfer;
  ALength: Int32): TSupportQuicTransfer;
begin
  Result := TSupportQuicTransfer.Create;
  FTransfers.Add(Result);
  CheckTrue(ARequest.Opened, 'a reply needs its request open');
  Result.Sender := ARequest.Sender.Peer;
  Result.Direction := ARequest.Direction;
  Result.Data := Pattern(UInt32(FTransfers.Count), ALength);
  Result.Checksum := 2166136261;
  Result.Id := ARequest.Id;
  Result.Opened := True;
end;

procedure TTestQuicStreamTransfer.Drive(const ATransfer: TSupportQuicTransfer);
var
  LBuffer: TBytes;
  LReceiver: TQuicSide;
  LCount, LRead: Int32;
  LFinished: Boolean;
begin
  if not ATransfer.Opened then
    ATransfer.Opened := Streams(ATransfer.Sender).TryOpen(ATransfer.Direction, ATransfer.Id);
  if not ATransfer.Opened then
    Exit;
  if ATransfer.AnswerLength > 0 then
  begin
    Reply(ATransfer, ATransfer.AnswerLength);
    ATransfer.AnswerLength := 0;
  end;
  if (not ATransfer.Ended) and Knows(ATransfer.Sender, ATransfer.Id) then
  begin
    LCount := System.Length(ATransfer.Data) - ATransfer.Written;
    if LCount > 40000 then
      LCount := 40000;
    Inc(ATransfer.Written, Streams(ATransfer.Sender).Write(ATransfer.Id, ATransfer.Data,
      ATransfer.Written, LCount));
    if ATransfer.Written = System.Length(ATransfer.Data) then
    begin
      Streams(ATransfer.Sender).Finish(ATransfer.Id);
      ATransfer.Ended := True;
    end;
  end;
  LReceiver := ATransfer.Sender.Peer;
  if ATransfer.Finished or not Knows(LReceiver, ATransfer.Id) then
    Exit;
  // a stream the opener has not heard from yet reads as empty
  SetLength(LBuffer, 8192);
  repeat
    LRead := Streams(LReceiver).Read(ATransfer.Id, LBuffer, 0, System.Length(LBuffer),
      LFinished);
    ATransfer.Checksum := Checksum(LBuffer, LRead, ATransfer.Checksum);
    Inc(ATransfer.ReadLength, LRead);
    if LFinished then
      ATransfer.Finished := True;
  until (LRead = 0) or LFinished;
end;

function TTestQuicStreamTransfer.AllDone: Boolean;
var
  LI: Int32;
begin
  for LI := 0 to FTransfers.Count - 1 do
    if not FTransfers[LI].Finished then
      Exit(False);
  Result := True;
end;

procedure TTestQuicStreamTransfer.RunUntilDone(AMaxDuration: TQuicDuration);
var
  LI: Int32;
  LEnd: TQuicInstant;
begin
  LEnd := FPair.Clock.Now + AMaxDuration;
  repeat
    Accept;
    for LI := 0 to FTransfers.Count - 1 do
      Drive(FTransfers[LI]);
    if AllDone then
      Break;
    CheckTrue(FPair.Step, 'something is still due');
    CheckTrue(FPair.Client.State = TQuicConnectionState.Established, Format(
      'the client lives (%d %d %d)', [Ord(FPair.Client.Error.Kind),
      Int64(FPair.Client.Error.Code), Int64(FPair.Client.Error.FrameType)]));
    CheckTrue(FPair.Server.State = TQuicConnectionState.Established, Format(
      'the server lives (%d %d %d)', [Ord(FPair.Server.Error.Kind),
      Int64(FPair.Server.Error.Code), Int64(FPair.Server.Error.FrameType)]));
  until FPair.Clock.Now > LEnd;
  CheckTrue(AllDone, 'in time');
  // the last acknowledgments
  FPair.RunFor(2 * Second);
end;

procedure TTestQuicStreamTransfer.CheckArrived;
var
  LI: Int32;
  LTransfer: TSupportQuicTransfer;
begin
  CheckTrue(FTransfers.Count > 0, 'transfers');
  // every test of a lossy link ends here or checks this itself
  if FPair.Link.LossPercent > 0 then
    CheckTrue(FPair.Link.LostCount > 0, 'something was lost');
  for LI := 0 to FTransfers.Count - 1 do
  begin
    LTransfer := FTransfers[LI];
    CheckTrue(LTransfer.Finished, Format('transfer %d finished', [LI]));
    CheckEquals(System.Length(LTransfer.Data), LTransfer.ReadLength,
      Format('transfer %d length', [LI]));
    CheckEqualsUInt64(Checksum(LTransfer.Data, System.Length(LTransfer.Data), 2166136261),
      LTransfer.Checksum, Format('transfer %d checksum', [LI]));
  end;
end;

procedure TTestQuicStreamTransfer.CheckBulk(AReal: Boolean; ASeed, ALength: Int32);
var
  LClient, LServer: TSupportQuicTransfer;
begin
  Start(AReal, 1000000, 200000, 10, UInt64(ASeed) + 1);
  if ASeed > 0 then
    Lossy;
  LClient := Add(TQuicSide.Client, TQuicStreamDirection.Bidirectional, ALength);
  Reply(LClient, ALength);
  LServer := Add(TQuicSide.Server, TQuicStreamDirection.Bidirectional, ALength div 2);
  Reply(LServer, ALength div 3);
  Add(TQuicSide.Client, TQuicStreamDirection.Unidirectional, ALength div 4);
  Add(TQuicSide.Server, TQuicStreamDirection.Unidirectional, ALength div 4);
  RunUntilDone(600 * Second);
  CheckArrived;
end;

procedure TTestQuicStreamTransfer.TestBulkBidirectional;
begin
  CheckBulk(False, 0, 600000);
end;

procedure TTestQuicStreamTransfer.TestBulkBidirectionalUnderLoss;
begin
  CheckBulk(False, 1, 600000);
end;

procedure TTestQuicStreamTransfer.TestBulkBidirectionalUnderHeavierLoss;
begin
  Start(False, 300000, 100000, 10, 2);
  FPair.Link.LossPercent := 12;
  FPair.Link.ReorderPercent := 25;
  FPair.Link.DuplicatePercent := 10;
  Reply(Add(TQuicSide.Client, TQuicStreamDirection.Bidirectional, 150000), 150000);
  Add(TQuicSide.Client, TQuicStreamDirection.Unidirectional, 50000);
  RunUntilDone(900 * Second);
  CheckArrived;
end;

procedure TTestQuicStreamTransfer.TestBulkWithRealTlsUnderLoss;
begin
  CheckBulk(True, 3, 120000);
end;

procedure TTestQuicStreamTransfer.TestManyStreamsBeyondTheLimitUnderLoss;
var
  LI: Int32;
begin
  // twenty of each kind, four at once
  Start(False, 200000, 50000, 4, 5);
  Lossy;
  for LI := 0 to 19 do
  begin
    Add(TQuicSide.Client, TQuicStreamDirection.Unidirectional, 3000 + LI);
    Add(TQuicSide.Server, TQuicStreamDirection.Unidirectional, LI);
    // a bidirectional stream closes once both ends have sent
    Add(TQuicSide.Client, TQuicStreamDirection.Bidirectional, 100).AnswerLength := 200;
  end;
  RunUntilDone(600 * Second);
  CheckArrived;
  CheckEquals(80, FTransfers.Count, 'every answer given');
end;

procedure TTestQuicStreamTransfer.TestSmallWindowsUnderLoss;
begin
  Start(False, 8000, 3000, 8, 9);
  Lossy;
  Reply(Add(TQuicSide.Client, TQuicStreamDirection.Bidirectional, 60000), 60000);
  Add(TQuicSide.Client, TQuicStreamDirection.Unidirectional, 40000);
  Add(TQuicSide.Server, TQuicStreamDirection.Unidirectional, 40000);
  RunUntilDone(900 * Second);
  CheckArrived;
end;

procedure TTestQuicStreamTransfer.TestAnUnreadStreamLeavesThePeerBlockedByCredit;
var
  LFirst, LSecond: UInt64;
  LData: TBytes;
  LTotal, LI: Int32;
begin
  Start(False, 30000, 20000, 4, 1);
  LData := Pattern(1, 200000);
  CheckTrue(Streams(TQuicSide.Client).TryOpen(TQuicStreamDirection.Unidirectional, LFirst));
  CheckTrue(Streams(TQuicSide.Client).TryOpen(TQuicStreamDirection.Unidirectional, LSecond));
  LTotal := 0;
  for LI := 0 to 20 do
  begin
    Inc(LTotal, Streams(TQuicSide.Client).Write(LFirst, LData, 0, System.Length(LData)));
    Inc(LTotal, Streams(TQuicSide.Client).Write(LSecond, LData, 0, System.Length(LData)));
    FPair.RunFor(Second);
  end;
  CheckEquals(30000, LTotal, 'never more than the connection window');
  CheckEquals(0, Streams(TQuicSide.Client).WritableBytes(LSecond), 'blocked');
  CheckEquals(0, CountSent(TQuicSide.Client, TQuicFrameKind.MaxData), 'no new credit');
  CheckEquals(0, CountSent(TQuicSide.Client, TQuicFrameKind.MaxStreamData),
    'nor for the streams');
  CheckTrue(FPair.Server.State = TQuicConnectionState.Established, 'quietly blocked');
end;

function TTestQuicStreamTransfer.CountSent(ATowards: TQuicSide;
  AKind: TQuicFrameKind): Int32;
var
  LI, LP, LF: Int32;
  LPackets: TArray<TSupportQuicPacket>;
begin
  Result := 0;
  for LI := 0 to FPair.SentCount - 1 do
  begin
    if FPair.Sent(LI).Towards <> ATowards then
      Continue;
    LPackets := TSupportQuicWire.Parse(FPair.Sent(LI).Data, ATowards);
    for LP := 0 to System.Length(LPackets) - 1 do
      for LF := 0 to System.Length(LPackets[LP].Frames) - 1 do
        if (LPackets[LP].PacketType = TQuicPacketType.OneRtt) and
          (LPackets[LP].Frames[LF].Kind = AKind) then
          Inc(Result);
  end;
end;

function TTestQuicStreamTransfer.Repeats(ATowards: TQuicSide; AKind: TQuicFrameKind): Int32;
var
  LI, LP, LF: Int32;
  LPackets: TArray<TSupportQuicPacket>;
  LSeen: TList<string>;
  LFrame: TQuicFrame;
  LKey: string;
begin
  Result := 0;
  LSeen := TList<string>.Create;
  try
    for LI := 0 to FPair.SentCount - 1 do
    begin
      if FPair.Sent(LI).Towards <> ATowards then
        Continue;
      LPackets := TSupportQuicWire.Parse(FPair.Sent(LI).Data, ATowards);
      for LP := 0 to System.Length(LPackets) - 1 do
        for LF := 0 to System.Length(LPackets[LP].Frames) - 1 do
        begin
          LFrame := LPackets[LP].Frames[LF];
          if (LPackets[LP].PacketType <> TQuicPacketType.OneRtt) or (LFrame.Kind <> AKind) then
            Continue;
          LKey := Format('%d %d %d', [Int64(LFrame.StreamId), Int64(LFrame.Limit),
            Ord(LFrame.Bidirectional)]);
          if LSeen.Contains(LKey) then
            Inc(Result)
          else
            LSeen.Add(LKey);
        end;
    end;
  finally
    LSeen.Free;
  end;
end;

procedure TTestQuicStreamTransfer.TestBlockedAndLimitFramesGoOncePerLimit;
const
  Kinds: array[0..2] of TQuicFrameKind = (TQuicFrameKind.DataBlocked,
    TQuicFrameKind.StreamDataBlocked, TQuicFrameKind.StreamsBlocked);
  Limits: array[0..2] of TQuicFrameKind = (TQuicFrameKind.MaxData,
    TQuicFrameKind.MaxStreamData, TQuicFrameKind.MaxStreams);
var
  LI: Int32;
begin
  // nothing is lost, so nothing is repeated
  // two streams at once, together past the connection window
  Start(False, 8000, 5000, 2, 1);
  for LI := 0 to 7 do
    Add(TQuicSide.Client, TQuicStreamDirection.Unidirectional, 25000);
  RunUntilDone(300 * Second);
  CheckArrived;
  for LI := 0 to High(Kinds) do
  begin
    CheckTrue(CountSent(TQuicSide.Server, Kinds[LI]) > 0,
      Format('blocked kind %d seen', [LI]));
    CheckEquals(0, Repeats(TQuicSide.Server, Kinds[LI]), Format('blocked kind %d once', [LI]));
    CheckTrue(CountSent(TQuicSide.Client, Limits[LI]) > 0, Format('limit kind %d seen', [LI]));
    CheckEquals(0, Repeats(TQuicSide.Client, Limits[LI]), Format('limit kind %d once', [LI]));
  end;
end;

procedure TTestQuicStreamTransfer.TestReadingSendsCreditAtTheNextPoll;
var
  LId: UInt64;
  LData, LBuffer: TBytes;
  LTransmit: TQuicTransmit;
  LPackets: TArray<TSupportQuicPacket>;
  LFrame: TQuicFrame;
  LFinished: Boolean;
begin
  Start(False, 100000, 4000, 4, 1);
  LData := Pattern(2, 4000);
  CheckTrue(Streams(TQuicSide.Client).TryOpen(TQuicStreamDirection.Unidirectional, LId));
  Streams(TQuicSide.Client).Write(LId, LData, 0, System.Length(LData));
  FPair.RunFor(Second);
  SetLength(LBuffer, 1500);
  CheckFalse(FPair.Server.PollTransmit(FPair.Clock.Now, 1, LBuffer, 0, 1500, LTransmit),
    'nothing to say before the read');
  CheckEquals(4000, Streams(TQuicSide.Server).Read(LId, LData, 0, 4000, LFinished));
  CheckTrue(FPair.Server.PollTransmit(FPair.Clock.Now, 1, LBuffer, 0, 1500, LTransmit),
    'credit goes at once');
  LPackets := TSupportQuicWire.Parse(System.Copy(LBuffer, 0, LTransmit.Size),
    TQuicSide.Client);
  CheckTrue(TSupportQuicWire.TryFind(LPackets, TQuicPacketType.OneRtt,
    TQuicFrameKind.MaxStreamData, LFrame), 'MAX_STREAM_DATA');
  CheckEqualsUInt64(8000, LFrame.Limit);
end;

procedure TTestQuicStreamTransfer.TestResetAndStopSendingUnderLoss;
var
  LId, LAccepted: UInt64;
  LIds: array[0..5] of UInt64;
  LData: TBytes;
  LI, LRound, LStopped, LReset: Int32;
begin
  Start(False, 60000, 20000, 6, 11);
  Lossy;
  LData := Pattern(3, 20000);
  for LRound := 0 to 9 do
  begin
    for LI := 0 to 5 do
    begin
      CheckTrue(Streams(TQuicSide.Client).TryOpen(TQuicStreamDirection.Unidirectional,
        LIds[LI]), Format('round %d opens', [LRound]));
      Streams(TQuicSide.Client).Write(LIds[LI], LData, 0, 8000);
    end;
    // half the streams are reset by the writer, the others stopped by the reader
    FPair.RunFor(30000);
    for LI := 0 to 2 do
      Streams(TQuicSide.Client).Reset(LIds[LI], UInt64(LI));
    FPair.RunFor(2 * Second);
    // the server takes the streams, which gives their places back once they are done
    for LI := 0 to 5 do
      CheckTrue(Streams(TQuicSide.Server).TryAccept(TQuicStreamDirection.Unidirectional,
        LAccepted), 'taken');
    for LI := 3 to 5 do
      Streams(TQuicSide.Server).StopSending(LIds[LI], UInt64(LI));
    FPair.RunFor(5 * Second);
    CheckTrue(FPair.Client.State = TQuicConnectionState.Established, 'the client lives');
    CheckTrue(FPair.Server.State = TQuicConnectionState.Established, 'the server lives');
  end;
  LStopped := FPair.EventCount(TQuicSide.Client, TQuicConnectionEventKind.StreamStoppedByPeer);
  LReset := FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.StreamResetByPeer);
  CheckEquals(30, LStopped, 'every stopped stream told');
  CheckEquals(30, LReset, 'every reset told');
  CheckTrue(FPair.Link.LostCount > 0, 'something was lost');
  // sixty streams of 8000 bytes through a window of 60000: credit and limits all returned
  CheckTrue(Streams(TQuicSide.Client).TryOpen(TQuicStreamDirection.Unidirectional, LId));
  CheckEquals(20000, Streams(TQuicSide.Client).Write(LId, LData, 0, 20000), 'full credit');
end;

procedure TTestQuicStreamTransfer.TestStreamEventsThroughTheConnection;
var
  LId: UInt64;
  LData: TBytes;
  LFinished: Boolean;
begin
  Start(False, 100000, 4000, 4, 1);
  CheckTrue(Streams(TQuicSide.Client).TryOpen(TQuicStreamDirection.Bidirectional, LId));
  Streams(TQuicSide.Client).Write(LId, TBytes.Create(1, 2), 0, 2);
  Streams(TQuicSide.Client).Finish(LId);
  FPair.RunFor(Second);
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.StreamOpened),
    'opened');
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.StreamReadable),
    'readable');
  CheckEquals(1, FPair.EventCount(TQuicSide.Client, TQuicConnectionEventKind.StreamAcknowledged),
    'finished');
  SetLength(LData, 10);
  CheckEquals(2, Streams(TQuicSide.Server).Read(LId, LData, 0, 10, LFinished));
  CheckTrue(LFinished);
  Streams(TQuicSide.Server).Reset(LId, 6);
  FPair.RunFor(Second);
  CheckEquals(1, FPair.EventCount(TQuicSide.Client,
    TQuicConnectionEventKind.StreamResetByPeer), 'reset');
end;

procedure TTestQuicStreamTransfer.TestAProbeRepeatsStreamData;
var
  LId: UInt64;
  LData: TBytes;
  LMark, LI, LStreams: Int32;
  LPackets: TArray<TSupportQuicPacket>;
begin
  Start(False, 100000, 40000, 4, 1);
  FPair.RunFor(Second);
  CheckTrue(Streams(TQuicSide.Client).TryOpen(TQuicStreamDirection.Unidirectional, LId));
  LData := Pattern(4, 2000);
  Streams(TQuicSide.Client).Write(LId, LData, 0, 2000);
  Streams(TQuicSide.Client).Finish(LId);
  // the whole flight is lost, so only a probe timeout brings it again
  FPair.LoseBurst(TQuicSide.Server, FPair.Bursts(TQuicSide.Server));
  FPair.Flush;
  LMark := FPair.SentCount;
  CheckTrue(FPair.Step, 'the probe timeout');
  LStreams := 0;
  for LI := LMark to FPair.SentCount - 1 do
    if FPair.Sent(LI).Towards = TQuicSide.Server then
    begin
      LPackets := TSupportQuicWire.Parse(FPair.Sent(LI).Data, TQuicSide.Server);
      if TSupportQuicWire.Has(LPackets[High(LPackets)], TQuicFrameKind.Stream) then
        Inc(LStreams);
    end;
  CheckTrue(LStreams >= 1, 'the probe carries the data');
  FPair.RunFor(Second);
  CheckEquals(1, FPair.EventCount(TQuicSide.Client, TQuicConnectionEventKind.StreamAcknowledged),
    'all acknowledged');
end;

procedure TTestQuicStreamTransfer.CheckAfterClose(AKind: TSupportQuicClose);
var
  LId, LServerId, LAccepted, LOther: UInt64;
  LData: TBytes;
  LFinished: Boolean;
begin
  Start(False, 100000, 4000, 4, 1);
  CheckTrue(Streams(TQuicSide.Client).TryOpen(TQuicStreamDirection.Bidirectional, LId));
  Streams(TQuicSide.Client).Write(LId, TBytes.Create(1, 2, 3), 0, 3);
  FPair.RunFor(Second);
  // an answer on that stream, and one stream of the server's own
  Streams(TQuicSide.Server).Write(LId, TBytes.Create(4, 5), 0, 2);
  Streams(TQuicSide.Server).Finish(LId);
  CheckTrue(Streams(TQuicSide.Server).TryOpen(TQuicStreamDirection.Unidirectional, LServerId));
  Streams(TQuicSide.Server).Write(LServerId, TBytes.Create(6), 0, 1);
  FPair.RunFor(Second);
  case AKind of
    TSupportQuicClose.ByPeer:
      FPair.Server.Close(FPair.Clock.Now, 0, nil);
    TSupportQuicClose.Local:
      FPair.Client.Close(FPair.Clock.Now, 0, nil);
  end;
  if AKind = TSupportQuicClose.Idle then
    FPair.RunFor(120 * Second)
  else
    FPair.RunFor(Second);
  CheckTrue(FPair.Client.State <> TQuicConnectionState.Established, 'closed');
  SetLength(LData, 10);
  CheckFalse(Streams(TQuicSide.Client).TryOpen(TQuicStreamDirection.Bidirectional, LOther));
  CheckEquals(0, Streams(TQuicSide.Client).Write(LId, LData, 0, 4), 'write');
  CheckEquals(0, Streams(TQuicSide.Client).WritableBytes(LId), 'writable');
  Streams(TQuicSide.Client).Finish(LId);
  Streams(TQuicSide.Client).Reset(LId, 1);
  CheckTrue(Streams(TQuicSide.Client).TryAccept(TQuicStreamDirection.Unidirectional,
    LAccepted), 'the stream opened before');
  CheckEqualsUInt64(LServerId, LAccepted);
  CheckEquals(1, Streams(TQuicSide.Client).Read(LAccepted, LData, 0, 10, LFinished), 'its data');
  CheckFalse(LFinished, 'its end never came');
  CheckEquals(0, Streams(TQuicSide.Client).Read(LAccepted, LData, 0, 10, LFinished));
  CheckFalse(LFinished);
  CheckEquals(2, Streams(TQuicSide.Client).Read(LId, LData, 0, 10, LFinished), 'the answer');
  CheckTrue(LFinished, 'with its end');
  CheckEquals(0, Streams(TQuicSide.Client).Read(LId, LData, 0, 10, LFinished));
  CheckTrue(LFinished, 'still the end');
  Streams(TQuicSide.Client).StopSending(LId, 1);
end;

procedure TTestQuicStreamTransfer.TestWhatArrivedStaysReadableAfterAPeerClose;
begin
  CheckAfterClose(TSupportQuicClose.ByPeer);
end;

procedure TTestQuicStreamTransfer.TestWhatArrivedStaysReadableAfterALocalClose;
begin
  CheckAfterClose(TSupportQuicClose.Local);
end;

procedure TTestQuicStreamTransfer.TestWhatArrivedStaysReadableAfterAnIdleTimeout;
begin
  CheckAfterClose(TSupportQuicClose.Idle);
end;

procedure TTestQuicStreamTransfer.TestStreamEventsComeBeforeTheLossInOneDatagram;
var
  LId, LAccepted: UInt64;
  LFrames: TArray<TQuicFrame>;
  LPackets: TArray<TSupportQuicPacket>;
  LTransmit: TQuicTransmit;
  LData, LBuffer: TBytes;
  LEvent: TQuicConnectionEvent;
  LSeen: string;
  LFinished: Boolean;
begin
  Start(False, 100000, 4000, 4, 1);
  FPair.RunFor(Second);
  CheckTrue(Streams(TQuicSide.Client).TryOpen(TQuicStreamDirection.Bidirectional, LId));
  Streams(TQuicSide.Client).Write(LId, TBytes.Create(1), 0, 1);
  Streams(TQuicSide.Client).Finish(LId);
  SetLength(LBuffer, 1500);
  CheckTrue(FPair.Client.PollTransmit(FPair.Clock.Now, 1, LBuffer, 0, 1500, LTransmit));
  LPackets := TSupportQuicWire.Parse(System.Copy(LBuffer, 0, LTransmit.Size),
    TQuicSide.Server);
  SetLength(LFrames, 4);
  // the First ACK Range of 0, then the data of both streams
  LData := TBytes.Create(0, 7, 8, 9);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ack);
  LFrames[0].LargestAcknowledged := LPackets[High(LPackets)].PacketNumber;
  LFrames[0].AckRangeOffset := 0;
  LFrames[1] := TSupportQuicWire.Frame(TQuicFrameKind.Stream);
  LFrames[1].StreamId := LId;
  LFrames[1].DataOffset := 1;
  LFrames[1].DataLength := 2;
  LFrames[1].HasLength := True;
  LFrames[1].Fin := True;
  // the server's first unidirectional stream
  LFrames[2] := TSupportQuicWire.Frame(TQuicFrameKind.Stream);
  LFrames[2].StreamId := 3;
  LFrames[2].DataOffset := 3;
  LFrames[2].DataLength := 1;
  LFrames[2].HasLength := True;
  LFrames[3] := TSupportQuicWire.Frame(TQuicFrameKind.ConnectionClose);
  LFrames[3].IsApplication := True;
  FPair.Client.HandleDatagram(FPair.Clock.Now, FPair.Datagram(TQuicSide.Client,
    TSupportQuicWire.Forge(TQuicSide.Client, TQuicPacketType.OneRtt, 500, LFrames, LData, 0)));
  LSeen := '';
  while FPair.Client.TryNextEvent(LEvent) do
    case LEvent.Kind of
      TQuicConnectionEventKind.StreamOpened:
        LSeen := LSeen + 'opened;';
      TQuicConnectionEventKind.StreamReadable:
        LSeen := LSeen + Format('readable %d;', [Int64(LEvent.StreamId)]);
      TQuicConnectionEventKind.StreamAcknowledged:
        LSeen := LSeen + Format('finished %d;', [Int64(LEvent.StreamId)]);
      TQuicConnectionEventKind.ConnectionLost:
        LSeen := LSeen + 'lost;';
    end;
  CheckEquals('opened;readable 0;finished 0;readable 3;lost;', LSeen);
  CheckTrue(Streams(TQuicSide.Client).TryAccept(TQuicStreamDirection.Unidirectional,
    LAccepted), 'accepted');
  CheckEquals(2, Streams(TQuicSide.Client).Read(LId, LBuffer, 0, 10, LFinished), 'answer');
  CheckTrue(LFinished);
  CheckEquals(1, Streams(TQuicSide.Client).Read(LAccepted, LBuffer, 0, 10, LFinished));
  CheckFalse(FPair.Client.TryNextEvent(LEvent), 'nothing after');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicStreamTransfer);
{$ELSE}
  RegisterTest(TTestQuicStreamTransfer.Suite);
{$ENDIF FPC}

end.
