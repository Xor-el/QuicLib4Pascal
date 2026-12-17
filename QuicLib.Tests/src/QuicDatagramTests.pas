{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicDatagramTests;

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
  QlpQuicTraceTypes,
  QlpQuicConnectionTypes,
  QlpIQuicDatagrams,
  QlpIConnectionIdGenerator,
  QlpRandomConnectionIdGenerator,
  QlpIQuicConfig,
  QlpQuicConfigBuilders,
  QlpDatagramQueue,
  SupportQuicPair,
  QuicLibTestBase;

type
  /// <summary>The queue of datagrams and its charge.</summary>
  TTestQuicDatagramQueue = class(TQuicLibTestCaseBase)
  strict private
  var
    FQueue: TDatagramQueue;
    function Datagram(ALength: Int32; AFirst: Byte): TBytes;
    procedure CheckPop(ALength: Int32; AFirst: Byte; const AName: string);
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestEachDatagramIsChargedItsLengthAndSixtyFour;
    procedure TestAnEmptyDatagramIsChargedToo;
    procedure TestADatagramThatDoesNotFitLeavesTheQueueAsItWas;
    procedure TestTheOldestIsTakenFirstAcrossManyWraps;
    procedure TestDroppingTheOldestMakesRoomForTheNewest;
    procedure TestOneLargerThanTheWholeQueueDropsNothing;
    procedure TestDropLongerThanKeepsTheRestInOrder;
    procedure TestClearFreesTheCharge;
    procedure TestALoweredLimitTakesEffectAtTheNextPush;
  end;

  /// <summary>The datagrams of RFC 9221 over a connection: limits, charges, drop policies,
  /// events and 0-RTT.</summary>
  TTestQuicDatagram = class(TQuicLibTestCaseBase)
  strict private
  var
    FSetup: TSupportQuicSetup;
    FPair: TSupportQuicPair;
    FLongConnectionIds: Boolean;
    FServerPadding: Int32;
    // a setup where the client advertises AClient and the server AServer as
    // max_datagram_frame_size
    procedure Prepare(AClient, AServer: UInt64);
    procedure Establish;
    function Sent(ASide: TQuicSide; ALength: Int32; AFirst: Byte): TQuicDatagramSendResult;
    function Received(ASide: TQuicSide; out AData: TBytes): Boolean;
    function ReceivedCount(ASide: TQuicSide): Int32;
    function MaxSizeFor(AServerFrame: UInt64): Int32;
    // a first connection whose ticket the client keeps, then a second one begun with a delay on
    // the link
    procedure Resume(ARejected: Boolean; ANewServerFrame: UInt64; ASendBuffer: Int32 = 0);
  protected
    procedure TearDown; override;
  published
    procedure TestTheBuilderDefaultsAndBounds;
    procedure TestNoSizeBeforeTheParametersArrive;
    procedure TestNoDatagramsWhenNeitherAdvertises;
    procedure TestOneDirectionIsEnough;
    procedure TestADatagramGoesBothWays;
    procedure TestAnEmptyDatagramIsDelivered;
    procedure TestTheLargestDatagramIsDeliveredAndOneMoreIsTooLarge;
    procedure TestMaxSizeFollowsTheFrameSizeThePeerAdvertised;
    procedure TestSendingAfterACloseAnswersClosedAndReceivedOnesStayReadable;
    procedure TestTheSendQueueIsFullAtTheChargedLimit;
    procedure TestTheSendQueueIsBoundedForEmptyDatagrams;
    procedure TestTheReceiveQueueDropsTheOldest;
    procedure TestTheReceiveQueueIsBoundedForEmptyDatagrams;
    procedure TestOneEventForEachFillingOfTheReceiveQueue;
    procedure TestALostDatagramIsNotSentAgainAndStillReducesTheWindow;
    procedure TestDatagramsWaitBehindTheWindow;
    procedure TestADatagramGoesInZeroRttAndTheLongHeaderBoundsItsSize;
    procedure TestTheZeroRttBoundHoldsUntilTheHandshakeCompletes;
    procedure TestRejectedZeroRttDropsTheOversizedAndTellsTheApplication;
    procedure TestASpanOutsideTheDataRaises;
  end;

implementation

{ TTestQuicDatagramQueue }

procedure TTestQuicDatagramQueue.SetUp;
begin
  inherited SetUp;
  // 1000 bytes of charge
  FQueue := TDatagramQueue.Create(1000);
end;

procedure TTestQuicDatagramQueue.TearDown;
begin
  FreeAndNil(FQueue);
  inherited TearDown;
end;

function TTestQuicDatagramQueue.Datagram(ALength: Int32; AFirst: Byte): TBytes;
var
  LI: Int32;
begin
  Result := nil;
  SetLength(Result, ALength);
  for LI := 0 to ALength - 1 do
    Result[LI] := Byte(AFirst + LI);
end;

procedure TTestQuicDatagramQueue.CheckPop(ALength: Int32; AFirst: Byte; const AName: string);
var
  LData: TBytes;
begin
  CheckTrue(FQueue.TryPop(LData), AName + ' is there');
  CheckEquals(ALength, System.Length(LData), AName + ' length');
  if ALength > 0 then
    CheckEquals(AFirst, LData[0], AName + ' first byte');
end;

procedure TTestQuicDatagramQueue.TestEachDatagramIsChargedItsLengthAndSixtyFour;
var
  LI: Int32;
begin
  CheckEquals(64, TDatagramQueue.EntryCharge, 'the charge');
  // 1000 / (36 + 64) = 10 exactly
  for LI := 1 to 10 do
    CheckTrue(FQueue.TryPush(Datagram(36, Byte(LI))), Format('datagram %d', [LI]));
  CheckFalse(FQueue.Fits(0), 'full to the byte');
  CheckFalse(FQueue.TryPush(Datagram(0, 1)), 'one more');
  CheckEquals(10, FQueue.Count, 'ten kept');
  CheckPop(36, 1, 'the oldest');
  CheckTrue(FQueue.Fits(36), 'room for one of the same size');
  CheckFalse(FQueue.Fits(37), 'and not a byte more');
end;

procedure TTestQuicDatagramQueue.TestAnEmptyDatagramIsChargedToo;
var
  LI, LCount: Int32;
begin
  LCount := 0;
  for LI := 1 to 100 do
    if FQueue.TryPush(nil) then
      Inc(LCount);
  // 1000 / 64
  CheckEquals(15, LCount, 'empty datagrams are bounded');
  CheckEquals(15, FQueue.Count, 'kept');
end;

procedure TTestQuicDatagramQueue.TestADatagramThatDoesNotFitLeavesTheQueueAsItWas;
begin
  CheckTrue(FQueue.TryPush(Datagram(500, 1)), 'first');
  CheckFalse(FQueue.TryPush(Datagram(500, 2)), 'second does not');
  CheckEquals(1, FQueue.Count, 'only the first');
  CheckPop(500, 1, 'the first');
  CheckEquals(0, FQueue.Count, 'empty');
end;

procedure TTestQuicDatagramQueue.TestTheOldestIsTakenFirstAcrossManyWraps;
var
  LI: Int32;
begin
  for LI := 1 to 500 do
  begin
    CheckTrue(FQueue.TryPush(Datagram(100, Byte(LI))), Format('push %d', [LI]));
    if LI mod 3 <> 0 then
      CheckPop(100, Byte(LI), Format('pop %d', [LI]))
    else
    begin
      CheckTrue(FQueue.TryPush(Datagram(10, Byte(LI))), 'a second');
      CheckPop(100, Byte(LI), 'the older');
      CheckPop(10, Byte(LI), 'the newer');
    end;
  end;
end;

procedure TTestQuicDatagramQueue.TestDroppingTheOldestMakesRoomForTheNewest;
var
  LDropped: Int32;
begin
  CheckTrue(FQueue.TryPush(Datagram(300, 1)), 'a');
  CheckTrue(FQueue.TryPush(Datagram(300, 2)), 'b');
  CheckTrue(FQueue.PushDroppingOldest(Datagram(100, 3), LDropped), 'fits without a drop');
  CheckEquals(0, LDropped, 'nothing dropped');
  // 728 charged; 400 more needs 464 free: 1000 - 728 = 272 free, so the oldest, 364, goes
  CheckTrue(FQueue.PushDroppingOldest(Datagram(400, 4), LDropped), 'with a drop');
  CheckEquals(1, LDropped, 'the oldest dropped');
  CheckPop(300, 2, 'b');
  CheckPop(100, 3, 'c');
  CheckPop(400, 4, 'd');
  CheckEquals(0, FQueue.Count, 'empty');
  CheckTrue(FQueue.TryPush(Datagram(100, 1)), 'again');
  CheckTrue(FQueue.TryPush(Datagram(100, 2)), 'again');
  CheckTrue(FQueue.TryPush(Datagram(100, 3)), 'again');
  CheckTrue(FQueue.PushDroppingOldest(Datagram(800, 9), LDropped), 'a large one');
  CheckEquals(3, LDropped, 'all three dropped, 800 + 64 leaves 136');
  CheckPop(800, 9, 'the large one');
end;

procedure TTestQuicDatagramQueue.TestOneLargerThanTheWholeQueueDropsNothing;
var
  LDropped: Int32;
begin
  CheckTrue(FQueue.TryPush(Datagram(100, 1)), 'a');
  // 937 + 64 is one over
  CheckFalse(FQueue.PushDroppingOldest(Datagram(937, 2), LDropped), 'does not fit at all');
  CheckEquals(0, LDropped, 'nothing dropped');
  CheckEquals(1, FQueue.Count, 'a stays');
  CheckTrue(FQueue.PushDroppingOldest(Datagram(936, 3), LDropped), 'the largest that fits');
  CheckEquals(1, LDropped, 'a dropped');
  CheckEquals(1, FQueue.Count, 'only it');
end;

procedure TTestQuicDatagramQueue.TestDropLongerThanKeepsTheRestInOrder;
var
  LI: Int32;
begin
  for LI := 1 to 6 do
    CheckTrue(FQueue.TryPush(Datagram(10 * LI, Byte(LI))), 'push');
  FQueue.DropLongerThan(30);
  CheckEquals(3, FQueue.Count, 'three left');
  CheckPop(10, 1, 'first');
  CheckPop(20, 2, 'second');
  CheckPop(30, 3, 'third');
  // the charge of those dropped is freed
  for LI := 1 to 6 do
    CheckTrue(FQueue.TryPush(Datagram(60, Byte(LI))), 'room for six of 124');
  FQueue.DropLongerThan(0);
  CheckEquals(0, FQueue.Count, 'none left');
  CheckTrue(FQueue.Fits(936), 'all charge freed');
end;

procedure TTestQuicDatagramQueue.TestClearFreesTheCharge;
var
  LData: TBytes;
begin
  CheckTrue(FQueue.TryPush(Datagram(900, 1)), 'a');
  FQueue.Clear;
  CheckEquals(0, FQueue.Count, 'no datagram');
  CheckFalse(FQueue.TryPeek(LData), 'nothing to peek');
  CheckTrue(FQueue.TryPush(Datagram(900, 2)), 'room again');
end;

procedure TTestQuicDatagramQueue.TestALoweredLimitTakesEffectAtTheNextPush;
var
  LDropped: Int32;
begin
  // 328 charged of 1000
  CheckTrue(FQueue.TryPush(Datagram(100, 1)), 'a');
  CheckTrue(FQueue.TryPush(Datagram(100, 2)), 'b');
  FQueue.SetLimit(300);
  // what is held stays
  CheckEquals(2, FQueue.Count, 'both stay');
  CheckFalse(FQueue.TryPush(Datagram(10, 3)), 'but nothing more is taken without a drop');
  // the next push drops the oldest until it fits: one of 74 charged needs 226 or less held
  CheckTrue(FQueue.PushDroppingOldest(Datagram(10, 3), LDropped), 'with a drop');
  CheckEquals(1, LDropped, 'the oldest went');
  CheckPop(100, 2, 'b');
  CheckPop(10, 3, 'c');
  // raised again, the room is there
  FQueue.SetLimit(1000);
  CheckTrue(FQueue.TryPush(Datagram(800, 4)), 'room after a raised limit');
end;

{ TTestQuicDatagram }

procedure TTestQuicDatagram.TearDown;
begin
  FreeAndNil(FPair);
  FreeAndNil(FSetup);
  inherited TearDown;
end;

procedure TTestQuicDatagram.Prepare(AClient, AServer: UInt64);
begin
  FreeAndNil(FPair);
  FreeAndNil(FSetup);
  FSetup := TSupportQuicSetup.CreateMock;
  FSetup.WithoutPathMtu;
  FSetup.ClientTransport.WithMaxDatagramFrameSize(AClient);
  FSetup.ServerTransport.WithMaxDatagramFrameSize(AServer);
end;

procedure TTestQuicDatagram.Establish;
begin
  FPair := FSetup.NewPair;
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  FPair.RunFor(1000000);
end;

function TTestQuicDatagram.Sent(ASide: TQuicSide; ALength: Int32;
  AFirst: Byte): TQuicDatagramSendResult;
var
  LData: TBytes;
  LI: Int32;
begin
  LData := nil;
  SetLength(LData, ALength);
  for LI := 0 to ALength - 1 do
    LData[LI] := Byte(AFirst + LI);
  Result := FPair.Connection(ASide).Datagrams.TrySend(LData, 0, ALength);
end;

function TTestQuicDatagram.Received(ASide: TQuicSide; out AData: TBytes): Boolean;
begin
  Result := FPair.Connection(ASide).Datagrams.TryReceive(AData);
end;

function TTestQuicDatagram.ReceivedCount(ASide: TQuicSide): Int32;
var
  LData: TBytes;
begin
  Result := 0;
  while Received(ASide, LData) do
    Inc(Result);
end;

function TTestQuicDatagram.MaxSizeFor(AServerFrame: UInt64): Int32;
begin
  Prepare(0, AServerFrame);
  Establish;
  Result := FPair.Client.Datagrams.MaxSize;
end;

procedure TTestQuicDatagram.TestTheBuilderDefaultsAndBounds;
var
  LBuilder: IQuicTransportConfigBuilder;
  LConfig: IQuicTransportConfig;
  LRaised: Boolean;
begin
  LBuilder := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LConfig := LBuilder.Build;
  CheckEquals(1048576, LConfig.DatagramSendBufferSize, 'send default');
  CheckEquals(1048576, LConfig.DatagramReceiveBufferSize, 'receive default');
  CheckEqualsUInt64(0, LConfig.MaxDatagramFrameSize, 'datagrams are off unless asked for');
  LConfig := LBuilder.WithDatagramSendBufferSize(4096).WithDatagramReceiveBufferSize(2000000000)
    .Build;
  CheckEquals(4096, LConfig.DatagramSendBufferSize, 'the least');
  CheckEquals(2000000000, LConfig.DatagramReceiveBufferSize, 'a large one');
  LRaised := False;
  try
    LBuilder.WithDatagramSendBufferSize(4095);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'send below the least');
  LRaised := False;
  try
    LBuilder.WithDatagramReceiveBufferSize(-1);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'receive negative');
end;

procedure TTestQuicDatagram.TestNoSizeBeforeTheParametersArrive;
begin
  Prepare(65535, 65535);
  FPair := FSetup.NewPair;
  FPair.Connect;
  CheckEquals(-1, FPair.Client.Datagrams.MaxSize, 'unknown');
  CheckTrue(Sent(TQuicSide.Client, 10, 1) = TQuicDatagramSendResult.NotSupportedByPeer,
    'refused until it is known');
end;

procedure TTestQuicDatagram.TestNoDatagramsWhenNeitherAdvertises;
var
  LData: TBytes;
begin
  Prepare(0, 0);
  Establish;
  CheckEquals(-1, FPair.Client.Datagrams.MaxSize, 'client');
  CheckEquals(-1, FPair.Server.Datagrams.MaxSize, 'server');
  CheckTrue(Sent(TQuicSide.Client, 10, 1) = TQuicDatagramSendResult.NotSupportedByPeer, 'send');
  CheckFalse(Received(TQuicSide.Server, LData), 'nothing to receive');
end;

procedure TTestQuicDatagram.TestOneDirectionIsEnough;
var
  LData: TBytes;
begin
  // the server takes datagrams, the client does not
  Prepare(0, 65535);
  Establish;
  CheckEquals(1156, FPair.Client.Datagrams.MaxSize, 'the client may send');
  CheckEquals(-1, FPair.Server.Datagrams.MaxSize, 'the server may not');
  CheckTrue(Sent(TQuicSide.Server, 10, 1) = TQuicDatagramSendResult.NotSupportedByPeer,
    'refused');
  CheckTrue(Sent(TQuicSide.Client, 10, 1) = TQuicDatagramSendResult.Queued, 'sent');
  FPair.RunFor(100000);
  CheckTrue(Received(TQuicSide.Server, LData), 'received');
  CheckEquals(10, System.Length(LData), 'length');
end;

procedure TTestQuicDatagram.TestADatagramGoesBothWays;
var
  LData: TBytes;
begin
  Prepare(65535, 65535);
  Establish;
  CheckTrue(Sent(TQuicSide.Client, 100, 1) = TQuicDatagramSendResult.Queued, 'client 1');
  CheckTrue(Sent(TQuicSide.Client, 200, 50) = TQuicDatagramSendResult.Queued, 'client 2');
  CheckTrue(Sent(TQuicSide.Server, 300, 100) = TQuicDatagramSendResult.Queued, 'server 1');
  FPair.RunFor(100000);
  CheckTrue(Received(TQuicSide.Server, LData), 'server 1st');
  CheckEquals(100, System.Length(LData), 'first length');
  CheckEquals(1, LData[0], 'first content');
  CheckEquals(100, LData[99], 'first content end');
  CheckTrue(Received(TQuicSide.Server, LData), 'server 2nd');
  CheckEquals(200, System.Length(LData), 'second length');
  CheckEquals(50, LData[0], 'second content');
  CheckFalse(Received(TQuicSide.Server, LData), 'then none');
  CheckTrue(Received(TQuicSide.Client, LData), 'client');
  CheckEquals(300, System.Length(LData), 'to the client');
  CheckEquals(100, LData[0], 'client content');
end;

procedure TTestQuicDatagram.TestAnEmptyDatagramIsDelivered;
var
  LData: TBytes;
begin
  Prepare(65535, 65535);
  Establish;
  CheckTrue(Sent(TQuicSide.Client, 0, 0) = TQuicDatagramSendResult.Queued, 'empty');
  FPair.RunFor(100000);
  CheckTrue(Received(TQuicSide.Server, LData), 'received');
  CheckEquals(0, System.Length(LData), 'empty');
end;

procedure TTestQuicDatagram.TestTheLargestDatagramIsDeliveredAndOneMoreIsTooLarge;
var
  LData: TBytes;
begin
  Prepare(65535, 65535);
  Establish;
  CheckEquals(1156, FPair.Client.Datagrams.MaxSize, 'the largest');
  CheckTrue(Sent(TQuicSide.Client, 1157, 0) = TQuicDatagramSendResult.TooLarge, 'one more');
  CheckTrue(Sent(TQuicSide.Client, 1156, 7) = TQuicDatagramSendResult.Queued, 'the largest');
  FPair.RunFor(100000);
  CheckTrue(Received(TQuicSide.Server, LData), 'received');
  CheckEquals(1156, System.Length(LData), 'whole');
  CheckEquals(7, LData[0], 'first byte');
  CheckEquals(Byte((7 + 1155) and $FF), LData[1155], 'last byte');
end;

procedure TTestQuicDatagram.TestMaxSizeFollowsTheFrameSizeThePeerAdvertised;
begin
  // the frame holds its type, a length of one byte up to 63 and two to 16383, and the payload
  CheckEquals(1156, MaxSizeFor(65535), 'one packet of 1200 bytes bounds it');
  CheckEquals(1156, MaxSizeFor(1159), 'exactly the packet');
  CheckEquals(1155, MaxSizeFor(1158), 'one less');
  CheckEquals(100 - 3, MaxSizeFor(100), '100');
  CheckEquals(64, MaxSizeFor(67), '1 + 2 + 64');
  CheckEquals(63, MaxSizeFor(66), '64 would need 67');
  CheckEquals(63, MaxSizeFor(65), '1 + 1 + 63');
  CheckEquals(62, MaxSizeFor(64), '64');
  CheckEquals(0, MaxSizeFor(2), 'an empty datagram is all that fits');
  CheckEquals(-1, MaxSizeFor(1), 'not even that');
  CheckEquals(-1, MaxSizeFor(0), 'not advertised');
end;

procedure TTestQuicDatagram.TestSendingAfterACloseAnswersClosedAndReceivedOnesStayReadable;
var
  LData: TBytes;
begin
  Prepare(65535, 65535);
  Establish;
  CheckTrue(Sent(TQuicSide.Client, 10, 1) = TQuicDatagramSendResult.Queued, 'one');
  CheckTrue(Sent(TQuicSide.Client, 20, 2) = TQuicDatagramSendResult.Queued, 'two');
  FPair.RunFor(100000);
  FPair.Server.Close(FPair.Clock.Now, 7, nil);
  CheckTrue(Sent(TQuicSide.Server, 10, 1) = TQuicDatagramSendResult.Closed, 'the closer');
  FPair.RunFor(100000);
  CheckTrue(Sent(TQuicSide.Client, 10, 1) = TQuicDatagramSendResult.Closed, 'the peer');
  CheckTrue(Received(TQuicSide.Server, LData), 'first still readable');
  CheckEquals(10, System.Length(LData), 'first');
  CheckTrue(Received(TQuicSide.Server, LData), 'second still readable');
  CheckEquals(20, System.Length(LData), 'second');
  CheckFalse(Received(TQuicSide.Server, LData), 'no more');
end;

procedure TTestQuicDatagram.TestTheSendQueueIsFullAtTheChargedLimit;
var
  LI: Int32;
begin
  Prepare(65535, 65535);
  FSetup.ClientTransport.WithDatagramSendBufferSize(4096);
  Establish;
  // floor(4096 / (100 + 64)) = 24
  for LI := 1 to 24 do
    CheckTrue(Sent(TQuicSide.Client, 100, Byte(LI)) = TQuicDatagramSendResult.Queued,
      Format('datagram %d', [LI]));
  CheckTrue(Sent(TQuicSide.Client, 100, 25) = TQuicDatagramSendResult.QueueFull, 'the 25th');
  CheckTrue(Sent(TQuicSide.Client, 100, 26) = TQuicDatagramSendResult.QueueFull, 'still full');
  CheckEquals(0, FPair.EventCount(TQuicSide.Client, TQuicConnectionEventKind.DatagramsUnblocked),
    'not yet');
  FPair.RunFor(100000);
  CheckEquals(1, FPair.EventCount(TQuicSide.Client,
    TQuicConnectionEventKind.DatagramsUnblocked), 'room again');
  CheckEquals(24, ReceivedCount(TQuicSide.Server), 'the 24 arrived');
  CheckTrue(Sent(TQuicSide.Client, 100, 27) = TQuicDatagramSendResult.Queued, 'sendable again');
end;

procedure TTestQuicDatagram.TestTheSendQueueIsBoundedForEmptyDatagrams;
var
  LI, LQueued: Int32;
begin
  Prepare(65535, 65535);
  Establish;
  LQueued := 0;
  for LI := 1 to 20000 do
    if Sent(TQuicSide.Client, 0, 0) = TQuicDatagramSendResult.Queued then
      Inc(LQueued);
  // 1 MiB / 64
  CheckEquals(16384, LQueued, 'an entry is charged 64 bytes though it holds none');
end;

procedure TTestQuicDatagram.TestTheReceiveQueueDropsTheOldest;
var
  LI: Int32;
  LData: TBytes;
begin
  Prepare(65535, 65535);
  FSetup.ServerTransport.WithDatagramReceiveBufferSize(4096);
  Establish;
  for LI := 0 to 29 do
    CheckTrue(Sent(TQuicSide.Client, 100, Byte(LI)) = TQuicDatagramSendResult.Queued, 'send');
  FPair.RunFor(200000);
  // the last 24 remain, the 6 oldest were dropped
  for LI := 6 to 29 do
  begin
    CheckTrue(Received(TQuicSide.Server, LData), Format('datagram %d is there', [LI]));
    CheckEquals(100, System.Length(LData), 'length');
    CheckEquals(LI, LData[0], 'the oldest left is number 6');
  end;
  CheckFalse(Received(TQuicSide.Server, LData), 'no more');
end;

procedure TTestQuicDatagram.TestTheReceiveQueueIsBoundedForEmptyDatagrams;
var
  LI: Int32;
begin
  Prepare(65535, 65535);
  FSetup.ServerTransport.WithDatagramReceiveBufferSize(4096);
  Establish;
  for LI := 1 to 1000 do
    CheckTrue(Sent(TQuicSide.Client, 0, 0) = TQuicDatagramSendResult.Queued, 'send');
  FPair.RunFor(500000);
  // 4096 / 64
  CheckEquals(64, ReceivedCount(TQuicSide.Server), 'kept');
end;

procedure TTestQuicDatagram.TestOneEventForEachFillingOfTheReceiveQueue;
var
  LI: Int32;
  LData: TBytes;
begin
  Prepare(65535, 65535);
  Establish;
  for LI := 1 to 5 do
    CheckTrue(Sent(TQuicSide.Client, 50, 1) = TQuicDatagramSendResult.Queued, 'send');
  FPair.RunFor(100000);
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.DatagramReceived),
    'once for five');
  CheckTrue(Received(TQuicSide.Server, LData), 'one');
  CheckEquals(4, ReceivedCount(TQuicSide.Server), 'four more');
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.DatagramReceived),
    'reading raises none');
  CheckTrue(Sent(TQuicSide.Client, 50, 1) = TQuicDatagramSendResult.Queued, 'after it emptied');
  FPair.RunFor(100000);
  CheckEquals(2, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.DatagramReceived),
    'once more');
end;

procedure TTestQuicDatagram.TestALostDatagramIsNotSentAgainAndStillReducesTheWindow;
var
  LNext: Int32;
  LBefore: Int64;
  LData: TBytes;
begin
  Prepare(65535, 65535);
  Establish;
  LBefore := FPair.Client.Info.CongestionWindow;
  LNext := FPair.Link.SentCount(TQuicSide.Server);
  FPair.Link.Drop(TQuicSide.Server, LNext);
  CheckTrue(Sent(TQuicSide.Client, 100, 1) = TQuicDatagramSendResult.Queued, 'the lost one');
  FPair.RunFor(10000);
  CheckTrue(Sent(TQuicSide.Client, 100, 2) = TQuicDatagramSendResult.Queued, 'the next');
  FPair.RunFor(3000000);
  CheckTrue(Received(TQuicSide.Server, LData), 'the next arrived');
  CheckEquals(2, LData[0], 'it is the second');
  CheckFalse(Received(TQuicSide.Server, LData), 'the lost one is never repeated');
  CheckTrue(FPair.Client.Info.CongestionWindow < LBefore, 'the loss reduced the window');
end;

procedure TTestQuicDatagram.TestDatagramsWaitBehindTheWindow;
var
  LI, LFrom, LSent: Int32;
  LData: TBytes;
begin
  Prepare(65535, 65535);
  Establish;
  FPair.Link.Delay := 50000;
  LFrom := FPair.Link.SentCount(TQuicSide.Server);
  for LI := 0 to 29 do
    CheckTrue(Sent(TQuicSide.Client, 1000, Byte(LI)) = TQuicDatagramSendResult.Queued, 'queue');
  // well within one round trip
  FPair.RunFor(10000);
  LSent := FPair.Link.SentCount(TQuicSide.Server) - LFrom;
  CheckTrue((LSent >= 1) and (LSent <= 12), Format('a window''s worth went out: %d', [LSent]));
  CheckTrue(FPair.Client.Info.BytesInFlight <= FPair.Client.Info.CongestionWindow,
    'within the window');
  FPair.RunFor(5000000);
  for LI := 0 to 29 do
  begin
    CheckTrue(Received(TQuicSide.Server, LData), Format('datagram %d', [LI]));
    CheckEquals(LI, LData[0], 'in order');
  end;
  CheckFalse(Received(TQuicSide.Server, LData), 'no more');
end;

procedure TTestQuicDatagram.Resume(ARejected: Boolean; ANewServerFrame: UInt64;
  ASendBuffer: Int32);
var
  LIds: IConnectionIdGeneratorFactory;
begin
  FreeAndNil(FPair);
  FreeAndNil(FSetup);
  FSetup := TSupportQuicSetup.CreateMock;
  FSetup.WithoutPathMtu;
  FSetup.EarlyData := True;
  FSetup.MockServer.Options.IssueTickets := True;
  FSetup.MockClient.Options.OfferEarlyData := True;
  FSetup.ServerTransport.WithMaxDatagramFrameSize(65535);
  FSetup.ClientTransport.WithMaxDatagramFrameSize(65535);
  // the early packets leave together, to arrive before the handshake completes
  FSetup.ClientTransport.WithPacing(False);
  if FLongConnectionIds then
  begin
    // connection IDs of the longest length make the long header of 0-RTT as large as it gets
    FSetup.ClientInitialDcidLength := 20;
    LIds := TRandomConnectionIdGeneratorFactory.Create(FSetup.Crypto, 20)
      as IConnectionIdGeneratorFactory;
    FSetup.ClientEndpoint.WithConnectionIdGenerator(LIds);
    LIds := TRandomConnectionIdGeneratorFactory.Create(FSetup.Crypto, 20)
      as IConnectionIdGeneratorFactory;
    FSetup.ServerEndpoint.WithConnectionIdGenerator(LIds);
  end;
  // a server flight over several datagrams, whose parameters come before its Finished
  FSetup.MockServer.Options.CertificatePadding := FServerPadding;
  FPair := FSetup.NewPair;
  try
    FPair.Connect;
    CheckTrue(FPair.Handshake(5000000), 'the first connection');
    FPair.RunFor(500000);
  finally
    FreeAndNil(FPair);
  end;
  FSetup.MockServer.Options.RejectEarlyData := ARejected;
  FSetup.ServerTransport.WithMaxDatagramFrameSize(ANewServerFrame);
  if ASendBuffer > 0 then
    FSetup.ClientTransport.WithDatagramSendBufferSize(ASendBuffer);
  FPair := FSetup.NewPair;
  FPair.Link.Delay := 10000;
  FPair.Connect;
end;

procedure TTestQuicDatagram.TestADatagramGoesInZeroRttAndTheLongHeaderBoundsItsSize;
var
  LData: TBytes;
  LLengths: array[0..2] of Int32;
  LCount: Int32;
begin
  FLongConnectionIds := True;
  Resume(False, 65535);
  // a 0-RTT packet holds less than a 1-RTT one: with connection IDs of 20 bytes, 1128
  CheckEquals(1128, FPair.Client.Datagrams.MaxSize, 'the remembered value, for 0-RTT');
  CheckTrue(Sent(TQuicSide.Client, 1129, 0) = TQuicDatagramSendResult.TooLarge, 'one more');
  CheckTrue(Sent(TQuicSide.Client, 100, 1) = TQuicDatagramSendResult.Queued, 'early');
  // the largest, then a small one behind it
  CheckTrue(Sent(TQuicSide.Client, 1128, 2) = TQuicDatagramSendResult.Queued, 'the largest');
  CheckTrue(Sent(TQuicSide.Client, 50, 3) = TQuicDatagramSendResult.Queued, 'behind it');
  // all three reach the server in 0-RTT packets, while its handshake is not complete
  LCount := 0;
  while (LCount < 3) and FPair.Step do
    while (LCount < 3) and (FPair.Server <> nil) and FPair.Server.Datagrams.TryReceive(LData) do
    begin
      LLengths[LCount] := System.Length(LData);
      Inc(LCount);
    end;
  CheckEquals(3, LCount, 'all three arrived');
  CheckTrue(FPair.Server.State = TQuicConnectionState.Handshaking, 'not complete yet');
  CheckEquals(100, LLengths[0], 'first');
  CheckEquals(1128, LLengths[1], 'the largest');
  CheckEquals(50, LLengths[2], 'last');
  CheckTrue(FPair.Handshake(5000000), 'completes');
  FPair.RunFor(500000);
  CheckFalse(Received(TQuicSide.Server, LData), 'no more');
  // the 1-RTT bound applies from the handshake on
  CheckEquals(1156, FPair.Client.Datagrams.MaxSize, 'the 1-RTT bound');
  CheckTrue(Sent(TQuicSide.Client, 1129, 4) = TQuicDatagramSendResult.Queued, 'now fits');
  FPair.RunFor(500000);
  CheckTrue(Received(TQuicSide.Server, LData), 'delivered');
  CheckEquals(1129, System.Length(LData), 'the gap between the bounds');
end;

procedure TTestQuicDatagram.TestTheZeroRttBoundHoldsUntilTheHandshakeCompletes;
begin
  // the server's flight spans several datagrams: the client has its parameters, with the
  // advertised value, and still sends 0-RTT packets
  FServerPadding := 8000;
  Resume(False, 65535);
  CheckTrue(Sent(TQuicSide.Client, 100, 1) = TQuicDatagramSendResult.Queued, 'early');
  while FPair.Recorder(TQuicSide.Client).CountDetail(TQuicTraceEventKind.ParametersSet,
    'remote') = 0 do
    CheckTrue(FPair.Step, 'the parameters arrive');
  CheckTrue(FPair.Client.State = TQuicConnectionState.Handshaking, 'not complete yet');
  CheckEquals(1128, FPair.Client.Datagrams.MaxSize, 'still a 0-RTT bound');
  CheckTrue(Sent(TQuicSide.Client, 1129, 0) = TQuicDatagramSendResult.TooLarge, 'one more');
  CheckTrue(FPair.Handshake(5000000), 'completes');
  CheckEquals(1156, FPair.Client.Datagrams.MaxSize, 'the 1-RTT bound');
end;

procedure TTestQuicDatagram.TestRejectedZeroRttDropsTheOversizedAndTellsTheApplication;
var
  LUnblocked: Int32;
  LData: TBytes;
begin
  // the server turns 0-RTT down and now takes frames of 500 bytes: 497 of payload
  Resume(True, 500, 32768);
  CheckEquals(1128, FPair.Client.Datagrams.MaxSize, 'the remembered value');
  // more than the window of the first flight takes, until the queue is full
  repeat
  until Sent(TQuicSide.Client, 1000, 0) <> TQuicDatagramSendResult.Queued;
  // one step: the first flight leaves, and the queue has room again; fill it up once more
  CheckTrue(FPair.Step, 'the first flight');
  repeat
  until Sent(TQuicSide.Client, 1000, 0) <> TQuicDatagramSendResult.Queued;
  LUnblocked := FPair.EventCount(TQuicSide.Client,
    TQuicConnectionEventKind.DatagramsUnblocked);
  CheckTrue(FPair.Handshake(5000000), 'completes');
  FPair.RunFor(500000);
  CheckTrue(FPair.Saw(TQuicSide.Client, TQuicConnectionEventKind.EarlyDataRejected), 'rejected');
  CheckEquals(497, FPair.Client.Datagrams.MaxSize, 'the new value');
  CheckEquals(LUnblocked + 1, FPair.EventCount(TQuicSide.Client,
    TQuicConnectionEventKind.DatagramsUnblocked), 'the application hears once of the room');
  CheckTrue(Sent(TQuicSide.Client, 1000, 1) = TQuicDatagramSendResult.TooLarge, 'now too large');
  CheckTrue(Sent(TQuicSide.Client, 100, 2) = TQuicDatagramSendResult.Queued, 'a small one');
  FPair.RunFor(500000);
  CheckTrue(Received(TQuicSide.Server, LData), 'it arrives');
  CheckEquals(100, System.Length(LData), 'the small one');
  CheckFalse(Received(TQuicSide.Server, LData), 'nothing of the dropped ones');
end;

procedure TTestQuicDatagram.TestASpanOutsideTheDataRaises;
var
  LDatagrams: IQuicDatagrams;
  LRaised: Boolean;
begin
  Prepare(65535, 65535);
  Establish;
  LDatagrams := FPair.Client.Datagrams;
  LRaised := False;
  try
    LDatagrams.TrySend(TBytes.Create(1, 2, 3), 2, 2);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'past the end');
  LRaised := False;
  try
    LDatagrams.TrySend(TBytes.Create(1, 2, 3), -1, 1);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'before the start');
  LDatagrams := nil;
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicDatagramQueue);
  RegisterTest(TTestQuicDatagram);
{$ELSE}
  RegisterTest(TTestQuicDatagramQueue.Suite);
  RegisterTest(TTestQuicDatagram.Suite);
{$ENDIF FPC}

end.
