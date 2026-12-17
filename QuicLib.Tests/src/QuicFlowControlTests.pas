{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicFlowControlTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

uses
  SysUtils,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicCommonTypes,
  QlpQuicVarInt,
  QlpQuicTransportErrorCodes,
  QlpQuicFrame,
  QlpQuicConnectionTypes,
  QlpQuicConfigBuilders,
  QlpIQuicConfig,
  QlpFlowControl,
  QlpStreamManager,
  QlpQuicPacketHeader,
  SupportQuicStreams,
  SupportQuicPair,
  SupportQuicWire,
  QuicLibTestBase;

type
  TTestQuicFlowControl = class(TQuicLibTestCaseBase)
  published
    procedure TestALimitThatDoesNotRaiseIsIgnored;
    procedure TestAvailableNeverGoesBelowZero;
    procedure TestEachLimitBlocksOnce;
    procedure TestAnEighthOfTheWindowIsWorthANewLimit;
    procedure TestTheNextLimitStaysAVariableLengthInteger;
    procedure TestAZeroWindowIsNeverRaised;
  end;

  /// <summary>Flow control over the streams of two managers (RFC 9000 4.1, 4.2).</summary>
  TTestQuicStreamFlowControl = class(TQuicLibTestCaseBase)
  strict private
  var
    FStreams: TSupportQuicStreams;
    // connection window 3000, stream window 1000, set up by Start
    procedure Start(AConnectionWindow, AStreamWindow: UInt64);
    function Client: TStreamManager;
    function Server: TStreamManager;
    function Open: UInt64;
    function Write(AId: UInt64; ALength: Int32): Int32;
    function Data(AStreamId, AOffset: UInt64; ALength: Int32): UInt64;
    function ReadSome(AId: UInt64; ALength: Int32): Int32;
  protected
    procedure TearDown; override;
  published
    procedure TestWritesStopAtTheStreamLimit;
    procedure TestWritesStopAtTheConnectionLimit;
    procedure TestStreamDataBlockedGoesOncePerLimit;
    procedure TestDataBlockedGoesOncePerLimit;
    procedure TestABlockUntoldWhenAResetGaveCreditBackIsToldAgain;
    procedure TestALostBlockedFrameGoesAgainOnlyWhileBlocked;
    procedure TestNothingIsGrantedUntilTheApplicationReads;
    procedure TestReadingGrantsCreditAndUnblocks;
    procedure TestOneStreamWritableEventPerBlockedWrite;
    procedure TestAShortWriteIsHeldUntilTheApplicationWritesAgain;
    procedure TestAWriteCutShortByTheSendBufferIsNotHeldByCredit;
    procedure TestAWriteHeldByBothLimitsIsToldOnceBothAreRaised;
    procedure TestALowerLimitIsIgnored;
    procedure TestALostMaxStreamDataGoesAgainOnlyWhileLatest;
    procedure TestALostMaxStreamDataGoesAgainOnAPeersUnidirectionalStream;
    procedure TestALostMaxStreamDataGoesAgainOnceAllOurDataIsAcknowledged;
    procedure TestALostMaxDataGoesAgain;
    procedure TestDataBeyondTheStreamLimit;
    procedure TestTheInitialWindowsAreToldApartByWhoOpenedTheStream;
    procedure TestDataBeyondTheConnectionLimit;
    procedure TestAResetBeyondTheStreamLimit;
    procedure TestAResetBeyondTheConnectionLimit;
    procedure TestTheSendBufferBoundsWrites;
    procedure TestAcknowledgmentsMakeRoomInTheSendBuffer;
  end;

  /// <summary>A connection whose sender the peer never gives more credit.</summary>
  TTestQuicBlockedSender = class(TQuicLibTestCaseBase)
  published
    procedure TestASenderHeldForGoodSaysSoOnceAndIdlesOut;
  end;

implementation

{ TTestQuicFlowControl }

procedure TTestQuicFlowControl.TestALimitThatDoesNotRaiseIsIgnored;
var
  LFlow: TFlowControl;
begin
  LFlow.Init(0, 100);
  CheckFalse(LFlow.RaiseLimit(100), 'the same');
  CheckFalse(LFlow.RaiseLimit(50), 'lower');
  CheckEqualsUInt64(100, LFlow.Limit, 'unchanged');
  CheckTrue(LFlow.RaiseLimit(101), 'higher');
  CheckEqualsUInt64(101, LFlow.Limit, 'raised');
end;

procedure TTestQuicFlowControl.TestAvailableNeverGoesBelowZero;
var
  LFlow: TFlowControl;
begin
  LFlow.Init(0, 10);
  LFlow.Used := 4;
  CheckEqualsUInt64(6, LFlow.Available, 'left');
  LFlow.Used := 12;
  CheckEqualsUInt64(0, LFlow.Available, 'nothing');
end;

procedure TTestQuicFlowControl.TestEachLimitBlocksOnce;
var
  LFlow: TFlowControl;
begin
  LFlow.Init(0, 0);
  CheckTrue(LFlow.MarkBlocked, 'a limit of 0 blocks once');
  CheckFalse(LFlow.MarkBlocked, 'not again');
  LFlow.RaiseLimit(10);
  CheckTrue(LFlow.MarkBlocked, 'the new limit');
  CheckEqualsUInt64(10, LFlow.BlockedAt, 'where');
  CheckFalse(LFlow.MarkBlocked, 'not again either');
end;

procedure TTestQuicFlowControl.TestAnEighthOfTheWindowIsWorthANewLimit;
var
  LFlow: TFlowControl;
begin
  LFlow.Init(800, 0);
  CheckFalse(LFlow.WantsUpdate, 'nothing consumed');
  LFlow.Consumed := 99;
  CheckFalse(LFlow.WantsUpdate, 'below an eighth');
  LFlow.Consumed := 100;
  CheckTrue(LFlow.WantsUpdate, 'an eighth');
  CheckEqualsUInt64(900, LFlow.NextLimit, 'a window beyond the consumed');
  LFlow.Advertised := 900;
  CheckFalse(LFlow.WantsUpdate, 'told');
  // a window below 8 is raised for every byte
  LFlow.Init(4, 0);
  LFlow.Consumed := 1;
  CheckTrue(LFlow.WantsUpdate, 'a small window');
end;

procedure TTestQuicFlowControl.TestTheNextLimitStaysAVariableLengthInteger;
var
  LFlow: TFlowControl;
begin
  LFlow.Init(TQuicVarInt.MaxValue, 0);
  LFlow.Consumed := TQuicVarInt.MaxValue;
  CheckEqualsUInt64(TQuicVarInt.MaxValue, LFlow.NextLimit, 'clamped');
  CheckFalse(LFlow.WantsUpdate, 'no further');
end;

procedure TTestQuicFlowControl.TestAZeroWindowIsNeverRaised;
var
  LFlow: TFlowControl;
begin
  LFlow.Init(0, 0);
  CheckFalse(LFlow.WantsUpdate);
end;

{ TTestQuicStreamFlowControl }

procedure TTestQuicStreamFlowControl.TearDown;
begin
  FreeAndNil(FStreams);
  inherited TearDown;
end;

procedure TTestQuicStreamFlowControl.Start(AConnectionWindow, AStreamWindow: UInt64);
begin
  FreeAndNil(FStreams);
  FStreams := TSupportQuicStreams.Create(TSupportQuicStreams.Config(100000, 10000),
    TSupportQuicStreams.Config(AConnectionWindow, AStreamWindow));
end;

function TTestQuicStreamFlowControl.Client: TStreamManager;
begin
  Result := FStreams.Manager(TQuicSide.Client);
end;

function TTestQuicStreamFlowControl.Server: TStreamManager;
begin
  Result := FStreams.Manager(TQuicSide.Server);
end;

function TTestQuicStreamFlowControl.Open: UInt64;
begin
  CheckTrue(Client.TryOpen(TQuicStreamDirection.Unidirectional, Result));
end;

function TTestQuicStreamFlowControl.Write(AId: UInt64; ALength: Int32): Int32;
begin
  Result := Client.Write(AId, RepeatByte(2, ALength), 0, ALength);
end;

function TTestQuicStreamFlowControl.Data(AStreamId, AOffset: UInt64;
  ALength: Int32): UInt64;
var
  LFrame: TQuicFrame;
begin
  LFrame := TSupportQuicStreams.Frame(TQuicFrameKind.Stream, AStreamId);
  LFrame.Offset := AOffset;
  LFrame.DataLength := ALength;
  Result := Server.Receive(RepeatByte(2, ALength), LFrame);
end;

function TTestQuicStreamFlowControl.ReadSome(AId: UInt64; ALength: Int32): Int32;
var
  LData: TBytes;
  LFinished: Boolean;
begin
  SetLength(LData, ALength);
  Result := Server.Read(AId, LData, 0, ALength, LFinished);
end;

procedure TTestQuicStreamFlowControl.TestWritesStopAtTheStreamLimit;
var
  LId: UInt64;
begin
  Start(3000, 1000);
  LId := Open;
  CheckEquals(1000, Client.WritableBytes(LId));
  CheckEquals(1000, Write(LId, 1500));
  CheckEquals(0, Write(LId, 500));
end;

procedure TTestQuicStreamFlowControl.TestWritesStopAtTheConnectionLimit;
var
  LFirst, LSecond, LThird: UInt64;
begin
  Start(1500, 1000);
  LFirst := Open;
  LSecond := Open;
  LThird := Open;
  CheckEquals(1000, Write(LFirst, 1000));
  CheckEquals(500, Write(LSecond, 1000), 'what the connection has left');
  CheckEquals(0, Write(LThird, 1000));
end;

procedure TTestQuicStreamFlowControl.TestStreamDataBlockedGoesOncePerLimit;
var
  LId: UInt64;
  LFrames: TArray<TSupportQuicStreamFrame>;
begin
  Start(100000, 1000);
  LId := Open;
  Write(LId, 1500);
  Write(LId, 10);
  LFrames := FStreams.Take(TQuicSide.Client);
  CheckEquals(1, TSupportQuicStreams.CountKind(LFrames, TQuicFrameKind.StreamDataBlocked));
  CheckEqualsUInt64(1000,
    TSupportQuicStreams.Find(LFrames, TQuicFrameKind.StreamDataBlocked).Frame.Limit);
  Write(LId, 10);
  CheckEquals(0, TSupportQuicStreams.CountKind(FStreams.Take(TQuicSide.Client),
    TQuicFrameKind.StreamDataBlocked), 'once for this limit');
end;

procedure TTestQuicStreamFlowControl.TestDataBlockedGoesOncePerLimit;
var
  LFirst, LSecond: UInt64;
  LFrames: TArray<TSupportQuicStreamFrame>;
begin
  Start(500, 1000);
  LFirst := Open;
  LSecond := Open;
  Write(LFirst, 800);
  Write(LSecond, 800);
  LFrames := FStreams.Take(TQuicSide.Client);
  CheckEquals(1, TSupportQuicStreams.CountKind(LFrames, TQuicFrameKind.DataBlocked));
  CheckEqualsUInt64(500,
    TSupportQuicStreams.Find(LFrames, TQuicFrameKind.DataBlocked).Frame.Limit);
  CheckEquals(0, TSupportQuicStreams.CountKind(LFrames, TQuicFrameKind.StreamDataBlocked),
    'the streams have credit');
  Write(LSecond, 1);
  CheckFalse(Client.HasPending, 'once for this limit');
end;

procedure TTestQuicStreamFlowControl.TestABlockUntoldWhenAResetGaveCreditBackIsToldAgain;
var
  LFirst, LSecond: UInt64;
  LFrames: TArray<TSupportQuicStreamFrame>;
begin
  Start(500, 1000);
  LFirst := Open;
  LSecond := Open;
  Write(LFirst, 800);
  // nothing was sent, so the reset gives all the credit back
  Client.Reset(LFirst, 1);
  CheckEquals(0, TSupportQuicStreams.CountKind(FStreams.Take(TQuicSide.Client),
    TQuicFrameKind.DataBlocked), 'no longer blocked');
  Write(LSecond, 800);
  LFrames := FStreams.Take(TQuicSide.Client);
  CheckEquals(1, TSupportQuicStreams.CountKind(LFrames, TQuicFrameKind.DataBlocked),
    'blocked at the same limit, and told');
end;

procedure TTestQuicStreamFlowControl.TestALostBlockedFrameGoesAgainOnlyWhileBlocked;
var
  LId: UInt64;
  LFrames: TArray<TSupportQuicStreamFrame>;
  LBlocked: TSupportQuicStreamFrame;
  LMore: TQuicFrame;
begin
  Start(100000, 1000);
  LId := Open;
  Write(LId, 1500);
  LFrames := FStreams.Take(TQuicSide.Client);
  LBlocked := TSupportQuicStreams.Find(LFrames, TQuicFrameKind.StreamDataBlocked);
  Client.OnLost(LBlocked.Sent);
  CheckEquals(1, TSupportQuicStreams.CountKind(FStreams.Take(TQuicSide.Client),
    TQuicFrameKind.StreamDataBlocked), 'while blocked');
  LMore := TSupportQuicStreams.Frame(TQuicFrameKind.MaxStreamData, LId);
  LMore.Limit := 2000;
  CheckEqualsUInt64(0, Client.Receive(nil, LMore));
  Client.OnLost(LBlocked.Sent);
  CheckFalse(Client.HasPending, 'no longer blocked there');
end;

procedure TTestQuicStreamFlowControl.TestNothingIsGrantedUntilTheApplicationReads;
var
  LId: UInt64;
begin
  Start(3000, 1000);
  LId := Open;
  CheckEquals(1000, Write(LId, 5000));
  FStreams.Exchange;
  CheckFalse(Server.HasPending, 'no credit without reading');
  CheckEquals(0, Client.WritableBytes(LId), 'blocked by credit');
  CheckEqualsUInt64(0, Client.BufferedBytes, 'all acknowledged');
end;

procedure TTestQuicStreamFlowControl.TestReadingGrantsCreditAndUnblocks;
var
  LId: UInt64;
  LFrames: TArray<TSupportQuicStreamFrame>;
begin
  Start(3000, 1000);
  LId := Open;
  Write(LId, 5000);
  FStreams.Exchange;
  CheckEquals(100, ReadSome(LId, 100));
  CheckFalse(Server.HasPending, 'below an eighth of the window');
  CheckEquals(100, ReadSome(LId, 100));
  LFrames := FStreams.Take(TQuicSide.Server);
  CheckEquals(1, System.Length(LFrames));
  CheckEquals(Ord(TQuicFrameKind.MaxStreamData), Ord(LFrames[0].Frame.Kind));
  CheckEqualsUInt64(1200, LFrames[0].Frame.Limit);
  CheckEqualsUInt64(0, FStreams.Deliver(TQuicSide.Server, LFrames[0]));
  CheckEquals(200, Client.WritableBytes(LId));
  CheckEquals(1, FStreams.CountOf(TQuicSide.Client,
    TQuicConnectionEventKind.StreamWritable), 'writable');
  // the connection window grows once an eighth of it is read
  CheckEquals(200, ReadSome(LId, 200));
  LFrames := FStreams.Take(TQuicSide.Server);
  CheckEquals(1, TSupportQuicStreams.CountKind(LFrames, TQuicFrameKind.MaxData));
  CheckEqualsUInt64(3400,
    TSupportQuicStreams.Find(LFrames, TQuicFrameKind.MaxData).Frame.Limit);
end;

procedure TTestQuicStreamFlowControl.TestAShortWriteIsHeldUntilTheApplicationWritesAgain;
var
  LId, LOther: UInt64;
  LMore: TQuicFrame;
begin
  Start(100000, 1000);
  LId := Open;
  CheckFalse(Client.HasShortWrite, 'nothing written');
  CheckEquals(1000, Write(LId, 1500), 'cut short');
  CheckTrue(Client.HasShortWrite, 'the rest waits for credit');
  // credit that arrives does not end it: the application has not written since
  LMore := TSupportQuicStreams.Frame(TQuicFrameKind.MaxStreamData, LId);
  LMore.Limit := 5000;
  CheckEqualsUInt64(0, Client.Receive(nil, LMore));
  CheckTrue(Client.HasShortWrite, 'the application has not written');
  CheckEquals(500, Write(LId, 500), 'whole');
  CheckFalse(Client.HasShortWrite, 'a whole write ends it');
  // another cut short, ended by finishing the stream
  CheckEquals(3500, Write(LId, 9000), 'cut short again');
  CheckTrue(Client.HasShortWrite, 'again');
  Client.Finish(LId);
  CheckFalse(Client.HasShortWrite, 'finishing ends it');
  // and by a reset
  LOther := Open;
  CheckEquals(1000, Write(LOther, 1500), 'a second stream, cut short');
  CheckTrue(Client.HasShortWrite, 'the second');
  Client.Reset(LOther, 7);
  CheckFalse(Client.HasShortWrite, 'resetting ends it');
  // and by the rejection of the early data, which gives up the streams
  LOther := Open;
  CheckEquals(1000, Write(LOther, 1500), 'a third stream, cut short');
  CheckTrue(Client.HasShortWrite, 'the third');
  Client.RejectEarlyData;
  CheckFalse(Client.HasShortWrite, 'rejection ends it');
end;

procedure TTestQuicStreamFlowControl.TestAWriteCutShortByTheSendBufferIsNotHeldByCredit;
var
  LId: UInt64;
begin
  // the send buffer of the client holds 4096 bytes, and the peer gives credit for 100000
  FreeAndNil(FStreams);
  FStreams := TSupportQuicStreams.Create(TSupportQuicStreams.Config(100000, 10000, 100, 4096),
    TSupportQuicStreams.Config(100000, 100000));
  LId := Open;
  CheckEquals(4096, Write(LId, 9000), 'the buffer is full');
  CheckFalse(Client.HasShortWrite, 'it was the buffer, which holds data to send');
  // with the credit small and the buffer large, it is the credit
  Start(3000, 1000);
  LId := Open;
  CheckEquals(1000, Write(LId, 9000), 'the credit');
  CheckTrue(Client.HasShortWrite, 'the credit held it');
  // and with both at the same, credit is what binds
  FreeAndNil(FStreams);
  FStreams := TSupportQuicStreams.Create(TSupportQuicStreams.Config(100000, 10000, 100, 1000),
    TSupportQuicStreams.Config(100000, 1000));
  LId := Open;
  CheckEquals(1000, Write(LId, 9000), 'both at 1000');
  CheckTrue(Client.HasShortWrite, 'credit binds when it ties');
  // a call that offers nothing leaves the flag as it is
  CheckEquals(0, Write(LId, 0), 'nothing offered');
  CheckTrue(Client.HasShortWrite, 'the flag stays');
end;

procedure TTestQuicStreamFlowControl.TestOneStreamWritableEventPerBlockedWrite;
var
  LId: UInt64;
  LMore: TQuicFrame;
begin
  Start(100000, 1000);
  LId := Open;
  Write(LId, 1500);
  LMore := TSupportQuicStreams.Frame(TQuicFrameKind.MaxStreamData, LId);
  LMore.Limit := 1100;
  Client.Receive(nil, LMore);
  LMore.Limit := 1200;
  Client.Receive(nil, LMore);
  CheckEquals(1, FStreams.CountOf(TQuicSide.Client,
    TQuicConnectionEventKind.StreamWritable));
  LMore.Limit := 1300;
  Client.Receive(nil, LMore);
  CheckEquals(1, FStreams.CountOf(TQuicSide.Client,
    TQuicConnectionEventKind.StreamWritable), 'no write was short since');
end;

procedure TTestQuicStreamFlowControl.TestAWriteHeldByBothLimitsIsToldOnceBothAreRaised;
var
  LId: UInt64;
  LRaise: array[Boolean] of TQuicFrame;
  LStreamFirst: Boolean;
begin
  for LStreamFirst := False to True do
  begin
    Start(1000, 1000);
    LId := Open;
    CheckEquals(1000, Write(LId, 1500));
    LRaise[False] := TSupportQuicStreams.Frame(TQuicFrameKind.MaxData, 0);
    LRaise[False].Limit := 5000;
    LRaise[True] := TSupportQuicStreams.Frame(TQuicFrameKind.MaxStreamData, LId);
    LRaise[True].Limit := 5000;
    CheckEqualsUInt64(0, Client.Receive(nil, LRaise[LStreamFirst]));
    CheckEquals(0, FStreams.CountOf(TQuicSide.Client,
      TQuicConnectionEventKind.StreamWritable), 'one limit still holds');
    CheckEqualsUInt64(0, Client.Receive(nil, LRaise[not LStreamFirst]));
    CheckEquals(1, FStreams.CountOf(TQuicSide.Client,
      TQuicConnectionEventKind.StreamWritable), 'both raised');
  end;
end;

procedure TTestQuicStreamFlowControl.TestALowerLimitIsIgnored;
var
  LId: UInt64;
  LFrame: TQuicFrame;
begin
  Start(500, 1000);
  LId := Open;
  LFrame := TSupportQuicStreams.Frame(TQuicFrameKind.MaxStreamData, LId);
  LFrame.Limit := 10;
  CheckEqualsUInt64(0, Client.Receive(nil, LFrame));
  LFrame := TSupportQuicStreams.Frame(TQuicFrameKind.MaxData, 0);
  LFrame.Limit := 10;
  CheckEqualsUInt64(0, Client.Receive(nil, LFrame));
  CheckEquals(500, Client.WritableBytes(LId));
end;

procedure TTestQuicStreamFlowControl.TestALostMaxStreamDataGoesAgainOnlyWhileLatest;
var
  LId: UInt64;
  LFirst, LSecond: TArray<TSupportQuicStreamFrame>;
begin
  Start(100000, 1000);
  LId := Open;
  Write(LId, 1000);
  FStreams.Exchange;
  ReadSome(LId, 200);
  LFirst := FStreams.Take(TQuicSide.Server);
  Server.OnLost(LFirst[0].Sent);
  LSecond := FStreams.Take(TQuicSide.Server);
  CheckEquals(1, System.Length(LSecond), 'again');
  ReadSome(LId, 200);
  FStreams.Take(TQuicSide.Server);
  Server.OnLost(LSecond[0].Sent);
  CheckFalse(Server.HasPending, 'a newer limit is on its way');
end;

procedure TTestQuicStreamFlowControl.TestALostMaxStreamDataGoesAgainOnAPeersUnidirectionalStream;
var
  LId: UInt64;
  LFrames: TArray<TSupportQuicStreamFrame>;
begin
  Start(100000, 1000);
  // the server only receives on it
  LId := Open;
  Write(LId, 1000);
  FStreams.Exchange;
  ReadSome(LId, 200);
  LFrames := FStreams.Take(TQuicSide.Server);
  Server.OnLost(TSupportQuicStreams.Find(LFrames, TQuicFrameKind.MaxStreamData).Sent);
  LFrames := FStreams.Take(TQuicSide.Server);
  CheckEquals(1, TSupportQuicStreams.CountKind(LFrames, TQuicFrameKind.MaxStreamData), 'again');
  CheckEqualsUInt64(1200,
    TSupportQuicStreams.Find(LFrames, TQuicFrameKind.MaxStreamData).Frame.Limit);
end;

procedure TTestQuicStreamFlowControl.TestALostMaxStreamDataGoesAgainOnceAllOurDataIsAcknowledged;
var
  LId: UInt64;
  LFrames: TArray<TSupportQuicStreamFrame>;
begin
  Start(100000, 1000);
  CheckTrue(Client.TryOpen(TQuicStreamDirection.Bidirectional, LId));
  Write(LId, 1000);
  FStreams.Exchange;
  // the receiver's own data is sent, ended and acknowledged
  CheckEquals(10, Server.Write(LId, RepeatByte(3, 10), 0, 10));
  Server.Finish(LId);
  FStreams.Exchange;
  CheckEqualsUInt64(0, Server.BufferedBytes, 'all acknowledged');
  ReadSome(LId, 200);
  LFrames := FStreams.Take(TQuicSide.Server);
  Server.OnLost(TSupportQuicStreams.Find(LFrames, TQuicFrameKind.MaxStreamData).Sent);
  LFrames := FStreams.Take(TQuicSide.Server);
  CheckEquals(1, TSupportQuicStreams.CountKind(LFrames, TQuicFrameKind.MaxStreamData), 'again');
  CheckEqualsUInt64(1200,
    TSupportQuicStreams.Find(LFrames, TQuicFrameKind.MaxStreamData).Frame.Limit);
end;

procedure TTestQuicStreamFlowControl.TestALostMaxDataGoesAgain;
var
  LId: UInt64;
  LFrames: TArray<TSupportQuicStreamFrame>;
begin
  Start(1000, 100000);
  LId := Open;
  Write(LId, 1000);
  FStreams.Exchange;
  ReadSome(LId, 500);
  LFrames := FStreams.Take(TQuicSide.Server);
  Server.OnLost(TSupportQuicStreams.Find(LFrames, TQuicFrameKind.MaxData).Sent);
  LFrames := FStreams.Take(TQuicSide.Server);
  CheckEquals(1, TSupportQuicStreams.CountKind(LFrames, TQuicFrameKind.MaxData));
  CheckEqualsUInt64(1500, LFrames[0].Frame.Limit);
end;

procedure TTestQuicStreamFlowControl.TestTheInitialWindowsAreToldApartByWhoOpenedTheStream;
var
  LId, LPeers: UInt64;
begin
  Start(100000, 10000);
  // what the client allows: 1000 on the streams it opened, 2000 on those the server opened
  // (RFC 9000 18.2: bidi_local is local to the endpoint that sent it), and 3000 on unidirectional
  FStreams.SetPeerWindows(TQuicSide.Server, 1000, 2000, 3000);
  CheckTrue(Server.TryOpen(TQuicStreamDirection.Bidirectional, LId), 'a stream the server opens');
  CheckEquals(2000, Server.WritableBytes(LId), 'takes the window for streams the peer opened');
  CheckTrue(Server.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'a unidirectional one');
  CheckEquals(3000, Server.WritableBytes(LId), 'takes the unidirectional window');
  CheckTrue(Client.TryOpen(TQuicStreamDirection.Bidirectional, LPeers), 'one the client opens');
  CheckEquals(1, Client.Write(LPeers, RepeatByte(2, 1), 0, 1), 'and writes');
  FStreams.Exchange;
  CheckEquals(1000, Server.WritableBytes(LPeers), 'takes the window for streams it opened');
end;

procedure TTestQuicStreamFlowControl.TestDataBeyondTheStreamLimit;
begin
  Start(3000, 1000);
  CheckEqualsUInt64(0, Data(2, 999, 1), 'the last byte allowed');
  CheckEqualsUInt64(TQuicTransportErrorCodes.FlowControlError, Data(2, 1000, 1));
  CheckEqualsUInt64(TQuicTransportErrorCodes.FlowControlError,
    Data(6, UInt64(1) shl 61, 1), 'a huge offset');
end;

procedure TTestQuicStreamFlowControl.TestDataBeyondTheConnectionLimit;
begin
  Start(1500, 1000);
  CheckEqualsUInt64(0, Data(2, 999, 1));
  CheckEqualsUInt64(0, Data(6, 499, 1), 'the connection window is full');
  CheckEqualsUInt64(0, Data(6, 0, 10), 'a gap below counts nothing');
  CheckEqualsUInt64(TQuicTransportErrorCodes.FlowControlError, Data(10, 0, 1));
end;

procedure TTestQuicStreamFlowControl.TestAResetBeyondTheStreamLimit;
var
  LFrame: TQuicFrame;
begin
  Start(3000, 1000);
  LFrame := TSupportQuicStreams.Frame(TQuicFrameKind.ResetStream, 2);
  LFrame.FinalSize := 1000;
  CheckEqualsUInt64(0, Server.Receive(nil, LFrame), 'a final size at the limit');
  Start(3000, 1000);
  LFrame := TSupportQuicStreams.Frame(TQuicFrameKind.ResetStream, 2);
  LFrame.FinalSize := 1001;
  CheckEqualsUInt64(TQuicTransportErrorCodes.FlowControlError, Server.Receive(nil, LFrame));
end;

procedure TTestQuicStreamFlowControl.TestAResetBeyondTheConnectionLimit;
var
  LFrame: TQuicFrame;
begin
  Start(1500, 1000);
  CheckEqualsUInt64(0, Data(2, 0, 1000));
  LFrame := TSupportQuicStreams.Frame(TQuicFrameKind.ResetStream, 6);
  LFrame.FinalSize := 500;
  CheckEqualsUInt64(0, Server.Receive(nil, LFrame), 'a final size that fills the connection');
  Start(1500, 1000);
  CheckEqualsUInt64(0, Data(2, 0, 1000));
  LFrame := TSupportQuicStreams.Frame(TQuicFrameKind.ResetStream, 6);
  LFrame.FinalSize := 501;
  CheckEqualsUInt64(TQuicTransportErrorCodes.FlowControlError, Server.Receive(nil, LFrame));
end;

procedure TTestQuicStreamFlowControl.TestTheSendBufferBoundsWrites;
var
  LBuilder: IQuicTransportConfigBuilder;
  LStreams: TSupportQuicStreams;
  LId: UInt64;
begin
  LBuilder := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LBuilder.WithSendBufferLimit(700);
  LStreams := TSupportQuicStreams.Create(LBuilder.Build,
    TSupportQuicStreams.Config(100000, 100000));
  try
    CheckTrue(LStreams.Manager(TQuicSide.Client).TryOpen(
      TQuicStreamDirection.Unidirectional, LId));
    CheckEquals(700, LStreams.Manager(TQuicSide.Client).Write(LId, RepeatByte(1, 1000), 0,
      1000));
    CheckEqualsUInt64(700, LStreams.Manager(TQuicSide.Client).BufferedBytes);
  finally
    LStreams.Free;
  end;
end;

procedure TTestQuicStreamFlowControl.TestAcknowledgmentsMakeRoomInTheSendBuffer;
var
  LBuilder: IQuicTransportConfigBuilder;
  LStreams: TSupportQuicStreams;
  LId: UInt64;
begin
  LBuilder := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LBuilder.WithSendBufferLimit(700);
  LStreams := TSupportQuicStreams.Create(LBuilder.Build,
    TSupportQuicStreams.Config(100000, 100000));
  try
    CheckTrue(LStreams.Manager(TQuicSide.Client).TryOpen(
      TQuicStreamDirection.Unidirectional, LId));
    LStreams.Manager(TQuicSide.Client).Write(LId, RepeatByte(1, 1000), 0, 1000);
    LStreams.Exchange;
    CheckEquals(1, LStreams.CountOf(TQuicSide.Client,
      TQuicConnectionEventKind.StreamWritable), 'writable again');
    CheckEquals(700, LStreams.Manager(TQuicSide.Client).WritableBytes(LId));
  finally
    LStreams.Free;
  end;
end;

{ TTestQuicBlockedSender }

procedure TTestQuicBlockedSender.TestASenderHeldForGoodSaysSoOnceAndIdlesOut;
const
  IdleMs = 5000;
var
  LSetup: TSupportQuicSetup;
  LPair: TSupportQuicPair;
  LId: UInt64;
  LI, LP, LF, LBlocked: Int32;
  LPackets: TArray<TSupportQuicPacket>;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LSetup.ClientTransport.WithMaxIdleTimeoutMs(IdleMs);
    LSetup.ServerTransport.WithMaxIdleTimeoutMs(IdleMs).WithStreamWindow(1000);
    LPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  try
    LPair.Connect;
    CheckTrue(LPair.Handshake(5000000), 'connected');
    CheckTrue(LPair.Client.Streams.TryOpen(TQuicStreamDirection.Unidirectional, LId));
    CheckEquals(1000, LPair.Client.Streams.Write(LId, RepeatByte(1, 5000), 0, 5000));
    // the server never reads, so no MAX_STREAM_DATA ever comes; a hundred timeouts pass
    LPair.RunFor(UInt64(100) * IdleMs * 1000);
    CheckEquals(Ord(TQuicConnectionErrorKind.IdleTimeout),
      Ord(LPair.LostError(TQuicSide.Client).Kind), 'the sender idled out');
    CheckEquals(Ord(TQuicConnectionErrorKind.IdleTimeout),
      Ord(LPair.LostError(TQuicSide.Server).Kind), 'and so did the receiver');
    LBlocked := 0;
    for LI := 0 to LPair.SentCount - 1 do
      if LPair.Sent(LI).Towards = TQuicSide.Server then
      begin
        LPackets := TSupportQuicWire.Parse(LPair.Sent(LI).Data, TQuicSide.Server);
        for LP := 0 to System.Length(LPackets) - 1 do
          for LF := 0 to System.Length(LPackets[LP].Frames) - 1 do
            if (LPackets[LP].PacketType = TQuicPacketType.OneRtt) and
              (LPackets[LP].Frames[LF].Kind = TQuicFrameKind.StreamDataBlocked) then
              Inc(LBlocked);
      end;
    CheckEquals(1, LBlocked, 'told once');
    // a sender that kept probing would have sent far more
    CheckTrue(LPair.SentCount < 40, Format('%d datagrams', [LPair.SentCount]));
  finally
    LPair.Free;
  end;
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicFlowControl);
  RegisterTest(TTestQuicStreamFlowControl);
  RegisterTest(TTestQuicBlockedSender);
{$ELSE}
  RegisterTest(TTestQuicFlowControl.Suite);
  RegisterTest(TTestQuicStreamFlowControl.Suite);
  RegisterTest(TTestQuicBlockedSender.Suite);
{$ENDIF FPC}

end.
