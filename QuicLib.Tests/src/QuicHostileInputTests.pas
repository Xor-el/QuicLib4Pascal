{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicHostileInputTests;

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
  QlpQuicPacketHeader,
  QlpQuicFrame,
  QlpQuicEndpointTypes,
  QlpQuicConnectionTypes,
  QlpQuicConnection,
  QlpQuicTraceTypes,
  SupportQuicPair,
  SupportQuicWire,
  SupportQuicTls,
  QuicLibTestBase;

type
  /// <summary>What a misbehaving peer sends closes with the right transport error, or is
  /// dropped, and never raises.</summary>
  TTestQuicHostileInput = class(TQuicLibTestCaseBase)
  strict private
  var
    FPair: TSupportQuicPair;
    procedure Established(AMigration: Boolean = True);
    // the server receives AFrame in a 1-RTT packet and closes with ACode
    procedure CheckServerCloses(const AFrame: TQuicFrame; const AData: TBytes;
      ACode: UInt64; const AName: string);
    function ForgePing(ANumber: UInt64): TBytes;
    function Forgeries(const AConnection: TSupportQuicPair; ASide: TQuicSide): UInt64;
  protected
    procedure TearDown; override;
  published
    procedure TestStreamBeyondTheLimit;
    procedure TestStreamOfTheServersOwn;
    procedure TestStopSendingOnAReceiveOnlyStream;
    procedure TestStreamDataBeyondTheWindow;
    procedure TestStreamDataBeyondTheConnectionWindow;
    procedure TestAFinalSizeThatChanges;
    procedure TestMaxStreamDataForAStreamNotOpened;
    procedure TestManyTinyFragmentsAreTaken;
    procedure TestLimitsGoingBackwardsAreIgnored;
    procedure TestHandshakeDoneFromAClient;
    procedure TestNewTokenFromAClient;
    procedure TestAcknowledgmentOfAPacketNeverSent;
    procedure TestRetiringAConnectionIdNeverIssued;
    procedure TestACryptoFrameFarBeyondTheBuffer;
    procedure TestReservedBitsAfterProtection;
    procedure TestAPathChallengeIsEchoed;
    procedure TestANewConnectionIdIsAccepted;
    procedure TestDataAtAnEarlierLevelPastItsEnd;
    procedure TestADuplicatePacketIsDropped;
    procedure TestUndecryptablePacketsAreCounted;
    procedure TestRandomDatagramsNeitherRaiseNorClose;
    procedure TestDatagramSpanOutOfRangeIsRefused;
    procedure TestASmallBufferIsRefused;
    procedure TestAShortInitialDatagramIsDropped;
    procedure TestAnotherSourceConnectionIdIsDropped;
    procedure TestAServerWithoutMigrationDropsADatagramFromAnotherAddress;
    procedure TestAClientDropsADatagramFromAnotherAddress;
    procedure TestAClientDropsAnInitialWithAToken;
    procedure TestAPathResponseIsPadded;
  end;

implementation

{ TTestQuicHostileInput }

procedure TTestQuicHostileInput.TearDown;
begin
  FreeAndNil(FPair);
  inherited TearDown;
end;

procedure TTestQuicHostileInput.Established(AMigration: Boolean);
var
  LSetup: TSupportQuicSetup;
begin
  FreeAndNil(FPair);
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LSetup.ServerMigration := AMigration;
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  FPair.RunFor(1000000);
end;

procedure TTestQuicHostileInput.CheckServerCloses(const AFrame: TQuicFrame;
  const AData: TBytes; ACode: UInt64; const AName: string);
var
  LFrames: TArray<TQuicFrame>;
  LError: TQuicConnectionError;
begin
  Established;
  SetLength(LFrames, 1);
  LFrames[0] := AFrame;
  FPair.Deliver(TQuicSide.Server, TSupportQuicWire.Forge(TQuicSide.Server,
    TQuicPacketType.OneRtt, 500, LFrames, AData, 0));
  CheckTrue(FPair.Server.State = TQuicConnectionState.Closing, AName + ': closing');
  LError := FPair.LostError(TQuicSide.Server);
  CheckEquals(Ord(TQuicConnectionErrorKind.TransportLocal), Ord(LError.Kind),
    AName + ': kind');
  CheckEqualsUInt64(ACode, LError.Code, AName + ': code');
end;

procedure TTestQuicHostileInput.TestStreamBeyondTheLimit;
var
  LFrame: TQuicFrame;
begin
  LFrame := TSupportQuicWire.Frame(TQuicFrameKind.Stream);
  // the hundred and first client stream, with the default limit of 100
  LFrame.StreamId := 400;
  CheckServerCloses(LFrame, nil, $04, 'a client stream beyond the limit');
end;

procedure TTestQuicHostileInput.TestStreamOfTheServersOwn;
var
  LFrame: TQuicFrame;
begin
  LFrame := TSupportQuicWire.Frame(TQuicFrameKind.Stream);
  LFrame.StreamId := 1;
  CheckServerCloses(LFrame, nil, $05, 'a server stream never opened');
end;

procedure TTestQuicHostileInput.TestStopSendingOnAReceiveOnlyStream;
var
  LFrame: TQuicFrame;
begin
  LFrame := TSupportQuicWire.Frame(TQuicFrameKind.StopSending);
  // a client unidirectional stream
  LFrame.StreamId := 2;
  CheckServerCloses(LFrame, nil, $05, 'receive-only');
end;

procedure TTestQuicHostileInput.TestStreamDataBeyondTheWindow;
var
  LFrame: TQuicFrame;
begin
  LFrame := TSupportQuicWire.Frame(TQuicFrameKind.Stream);
  // past the default stream window of 1250000
  LFrame.Offset := 1250000;
  LFrame.DataLength := 1;
  LFrame.HasLength := True;
  CheckServerCloses(LFrame, TBytes.Create(1), $03, 'FLOW_CONTROL_ERROR');
end;

procedure TTestQuicHostileInput.TestStreamDataBeyondTheConnectionWindow;
var
  LFrames: TArray<TQuicFrame>;
  LI: Int32;
begin
  // nine streams, each with a byte at the end of its window: past the 10000000 of all
  Established;
  SetLength(LFrames, 9);
  for LI := 0 to 8 do
  begin
    LFrames[LI] := TSupportQuicWire.Frame(TQuicFrameKind.Stream);
    LFrames[LI].StreamId := UInt64(LI) * 4;
    LFrames[LI].Offset := 1249999;
    LFrames[LI].DataLength := 1;
    LFrames[LI].HasLength := True;
  end;
  FPair.Deliver(TQuicSide.Server, TSupportQuicWire.Forge(TQuicSide.Server,
    TQuicPacketType.OneRtt, 500, LFrames, TBytes.Create(1), 0));
  CheckTrue(FPair.Server.State = TQuicConnectionState.Closing, 'closing');
  CheckEqualsUInt64($03, FPair.Server.Error.Code, 'FLOW_CONTROL_ERROR');
end;

procedure TTestQuicHostileInput.TestAFinalSizeThatChanges;
var
  LFrames: TArray<TQuicFrame>;
begin
  Established;
  SetLength(LFrames, 2);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Stream);
  LFrames[0].Fin := True;
  LFrames[0].DataLength := 2;
  LFrames[0].HasLength := True;
  LFrames[1] := TSupportQuicWire.Frame(TQuicFrameKind.ResetStream);
  LFrames[1].FinalSize := 3;
  FPair.Deliver(TQuicSide.Server, TSupportQuicWire.Forge(TQuicSide.Server,
    TQuicPacketType.OneRtt, 500, LFrames, TBytes.Create(1, 2), 0));
  CheckTrue(FPair.Server.State = TQuicConnectionState.Closing, 'closing');
  CheckEqualsUInt64($06, FPair.Server.Error.Code, 'FINAL_SIZE_ERROR');
end;

procedure TTestQuicHostileInput.TestMaxStreamDataForAStreamNotOpened;
var
  LFrame: TQuicFrame;
begin
  LFrame := TSupportQuicWire.Frame(TQuicFrameKind.MaxStreamData);
  // the server's first bidirectional stream, never opened
  LFrame.StreamId := 1;
  LFrame.Limit := 100;
  CheckServerCloses(LFrame, nil, $05, 'STREAM_STATE_ERROR');
end;

procedure TTestQuicHostileInput.TestManyTinyFragmentsAreTaken;
var
  LFrames: TArray<TQuicFrame>;
  LI, LPacket, LAt: Int32;
  LData: TBytes;
  LFinished: Boolean;
begin
  Established;
  // one-byte fragments at every other offset, a hundred to a packet
  SetLength(LFrames, 100);
  LAt := 1;
  for LPacket := 0 to 99 do
  begin
    for LI := 0 to 99 do
    begin
      LFrames[LI] := TSupportQuicWire.Frame(TQuicFrameKind.Stream);
      LFrames[LI].Offset := UInt64(LAt);
      LFrames[LI].DataLength := 1;
      LFrames[LI].HasLength := True;
      Inc(LAt, 2);
    end;
    FPair.Deliver(TQuicSide.Server, TSupportQuicWire.Forge(TQuicSide.Server,
      TQuicPacketType.OneRtt, 500 + UInt64(LPacket), LFrames, TBytes.Create(7), 0));
  end;
  CheckTrue(FPair.Server.State = TQuicConnectionState.Established, 'taken');
  SetLength(LData, 16);
  CheckEquals(0, FPair.Server.Streams.Read(0, LData, 0, 16, LFinished), 'the first is due');
  LFrames[0].Offset := 0;
  SetLength(LFrames, 1);
  FPair.Deliver(TQuicSide.Server, TSupportQuicWire.Forge(TQuicSide.Server,
    TQuicPacketType.OneRtt, 600, LFrames, TBytes.Create(7), 0));
  CheckEquals(2, FPair.Server.Streams.Read(0, LData, 0, 16, LFinished), 'joined');
end;

procedure TTestQuicHostileInput.TestLimitsGoingBackwardsAreIgnored;
var
  LFrames: TArray<TQuicFrame>;
  LId: UInt64;
begin
  Established;
  CheckTrue(FPair.Server.Streams.TryOpen(TQuicStreamDirection.Unidirectional, LId));
  SetLength(LFrames, 3);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.MaxData);
  LFrames[0].Limit := 1;
  LFrames[1] := TSupportQuicWire.Frame(TQuicFrameKind.MaxStreamData);
  LFrames[1].StreamId := LId;
  LFrames[1].Limit := 1;
  LFrames[2] := TSupportQuicWire.Frame(TQuicFrameKind.MaxStreams);
  LFrames[2].Limit := 0;
  FPair.Deliver(TQuicSide.Server, TSupportQuicWire.Forge(TQuicSide.Server,
    TQuicPacketType.OneRtt, 500, LFrames, nil, 0));
  CheckTrue(FPair.Server.State = TQuicConnectionState.Established, 'taken');
  CheckEquals(1250000, FPair.Server.Streams.WritableBytes(LId), 'the limits stand');
  CheckTrue(FPair.Server.Streams.TryOpen(TQuicStreamDirection.Unidirectional, LId),
    'streams too');
end;

procedure TTestQuicHostileInput.TestHandshakeDoneFromAClient;
begin
  CheckServerCloses(TSupportQuicWire.Frame(TQuicFrameKind.HandshakeDone), nil, $0A,
    'HANDSHAKE_DONE');
end;

procedure TTestQuicHostileInput.TestNewTokenFromAClient;
var
  LFrame: TQuicFrame;
begin
  LFrame := TSupportQuicWire.Frame(TQuicFrameKind.NewToken);
  LFrame.DataLength := 3;
  CheckServerCloses(LFrame, TBytes.Create(1, 2, 3), $0A, 'NEW_TOKEN');
end;

procedure TTestQuicHostileInput.TestAcknowledgmentOfAPacketNeverSent;
var
  LFrame: TQuicFrame;
  LData: TBytes;
begin
  LFrame := TSupportQuicWire.Frame(TQuicFrameKind.Ack);
  LFrame.LargestAcknowledged := 100000;
  // the First ACK Range of 0
  LData := TBytes.Create(0);
  LFrame.AckRangeOffset := 0;
  CheckServerCloses(LFrame, LData, $0A, 'an optimistic acknowledgment');
end;

procedure TTestQuicHostileInput.TestRetiringAConnectionIdNeverIssued;
var
  LFrame: TQuicFrame;
begin
  LFrame := TSupportQuicWire.Frame(TQuicFrameKind.RetireConnectionId);
  LFrame.SequenceNumber := 1;
  CheckServerCloses(LFrame, nil, $0A, 'sequence number 1');
end;

procedure TTestQuicHostileInput.TestACryptoFrameFarBeyondTheBuffer;
var
  LFrame: TQuicFrame;
begin
  LFrame := TSupportQuicWire.Frame(TQuicFrameKind.Crypto);
  // 1-RTT data far past what is held out of order
  LFrame.Offset := 1000000;
  LFrame.DataLength := 4;
  CheckServerCloses(LFrame, TBytes.Create(1, 2, 3, 4), $0D, 'CRYPTO_BUFFER_EXCEEDED');
end;

procedure TTestQuicHostileInput.TestReservedBitsAfterProtection;
var
  LFrames: TArray<TQuicFrame>;
  LDatagram: TBytes;
begin
  Established;
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  LDatagram := TSupportQuicWire.Forge(TQuicSide.Server, TQuicPacketType.OneRtt, 500, LFrames,
    nil, 0);
  // a short header's reserved bits, under the all-zero mask of null crypto
  LDatagram[0] := LDatagram[0] or $18;
  FPair.Deliver(TQuicSide.Server, LDatagram);
  CheckEqualsUInt64($0A, FPair.Server.Error.Code, 'PROTOCOL_VIOLATION');
end;

procedure TTestQuicHostileInput.TestAPathChallengeIsEchoed;
var
  LFrames: TArray<TQuicFrame>;
  LData, LEcho: TBytes;
  LFrame: TQuicFrame;
  LFrom, LI: Int32;
  LFound: Boolean;
begin
  Established;
  LData := TBytes.Create(8, 7, 6, 5, 4, 3, 2, 1);
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.PathChallenge);
  LFrames[0].DataLength := 8;
  LFrom := FPair.SentCount;
  FPair.Deliver(TQuicSide.Server, TSupportQuicWire.Forge(TQuicSide.Server,
    TQuicPacketType.OneRtt, 500, LFrames, LData, 0));
  FPair.Flush;
  LFound := False;
  for LI := LFrom to FPair.SentCount - 1 do
    if TSupportQuicWire.TryFind(TSupportQuicWire.Parse(FPair.Sent(LI).Data, TQuicSide.Client),
      TQuicPacketType.OneRtt, TQuicFrameKind.PathResponse, LFrame) then
    begin
      LFound := True;
      LEcho := CopySpan(FPair.Sent(LI).Data, LFrame.DataOffset, LFrame.DataLength);
      CheckEqualBytes('the data (RFC 9000 8.2.2)', LData, LEcho);
    end;
  CheckTrue(LFound, 'answered');
end;

procedure TTestQuicHostileInput.TestANewConnectionIdIsAccepted;
var
  LFrames: TArray<TQuicFrame>;
begin
  Established;
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.NewConnectionId);
  LFrames[0].SequenceNumber := 1;
  LFrames[0].ConnectionIdLength := 8;
  LFrames[0].ConnectionIdOffset := 0;
  LFrames[0].ResetTokenOffset := 8;
  FPair.Deliver(TQuicSide.Server, TSupportQuicWire.Forge(TQuicSide.Server,
    TQuicPacketType.OneRtt, 500, LFrames, RepeatByte($99, 24), 0));
  CheckTrue(FPair.Server.State = TQuicConnectionState.Established, 'open');
end;

procedure TTestQuicHostileInput.TestDataAtAnEarlierLevelPastItsEnd;
var
  LSetup: TSupportQuicSetup;
  LFrames: TArray<TQuicFrame>;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Connect;
  FPair.Link.Block(TQuicSide.Client, True);
  FPair.Step;
  // the client takes the server's flight and still holds Initial keys, as it has sent no
  // Handshake packet yet
  FPair.Deliver(TQuicSide.Client, FPair.Sent(FPair.SentCount - 1).Data);
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Crypto);
  LFrames[0].Offset := 100;
  LFrames[0].DataLength := 4;
  CheckTrue(FPair.Client.State = TQuicConnectionState.Established, 'complete');
  FPair.Deliver(TQuicSide.Client, TSupportQuicWire.Forge(TQuicSide.Client,
    TQuicPacketType.Initial, 500, LFrames, TBytes.Create(1, 2, 3, 4), 0));
  CheckEqualsUInt64($0A, FPair.Client.Error.Code, 'PROTOCOL_VIOLATION (RFC 9001 4.1.3)');
end;

function TTestQuicHostileInput.ForgePing(ANumber: UInt64): TBytes;
var
  LFrames: TArray<TQuicFrame>;
begin
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  Result := TSupportQuicWire.Forge(TQuicSide.Server, TQuicPacketType.OneRtt, ANumber, LFrames,
    nil, 0);
end;

procedure TTestQuicHostileInput.TestADuplicatePacketIsDropped;
var
  LDatagram: TBytes;
begin
  Established;
  LDatagram := ForgePing(500);
  FPair.Deliver(TQuicSide.Server, LDatagram);
  FPair.Deliver(TQuicSide.Server, LDatagram);
  CheckEquals(1, FPair.Recorder(TQuicSide.Server).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'duplicate'), 'once taken');
  CheckTrue(FPair.Server.State = TQuicConnectionState.Established, 'open');
end;

function TTestQuicHostileInput.Forgeries(const AConnection: TSupportQuicPair;
  ASide: TQuicSide): UInt64;
begin
  Result := (AConnection.Connection(ASide) as TQuicConnection).ForgedPackets;
end;

procedure TTestQuicHostileInput.TestUndecryptablePacketsAreCounted;
var
  LDatagram: TBytes;
  LI: Int32;
begin
  Established;
  CheckEqualsUInt64(0, Forgeries(FPair, TQuicSide.Server), 'none yet');
  for LI := 1 to 3 do
  begin
    LDatagram := ForgePing(UInt64(500 + LI));
    // the null AEAD accepts a zero tag only
    LDatagram[High(LDatagram)] := 1;
    FPair.Deliver(TQuicSide.Server, LDatagram);
  end;
  CheckEqualsUInt64(3, Forgeries(FPair, TQuicSide.Server), 'counted');
  CheckTrue(FPair.Server.State = TQuicConnectionState.Established, 'and survived');
end;

procedure TTestQuicHostileInput.TestRandomDatagramsNeitherRaiseNorClose;
var
  LSetup: TSupportQuicSetup;
  LData: TBytes;
  LState: UInt64;
  LI, LJ: Int32;
  LSide: TQuicSide;
begin
  // real crypto: nothing random can open
  LSetup := TSupportQuicTls.NewSetup;
  try
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  LState := UInt64($123456789);
  for LI := 1 to 400 do
  begin
    for LSide := Low(TQuicSide) to High(TQuicSide) do
    begin
      LData := nil;
      SetLength(LData, 1 + (LI * 7) mod 1300);
      for LJ := 0 to System.Length(LData) - 1 do
      begin
        LState := LState * UInt64(6364136223846793005) + 1;
        LData[LJ] := Byte(LState shr 40);
      end;
      // every other one addressed to the connection
      if Odd(LI) and (System.Length(LData) > 9) then
        Move(TSupportQuicWire.Cid(LSide)[0], LData[1], 8);
      FPair.Deliver(LSide, LData);
    end;
    FPair.Flush;
  end;
  CheckTrue(FPair.Client.State = TQuicConnectionState.Established, 'the client is open');
  CheckTrue(FPair.Server.State = TQuicConnectionState.Established, 'and the server');
end;

procedure TTestQuicHostileInput.TestDatagramSpanOutOfRangeIsRefused;
var
  LDatagram: TQuicConnectionDatagram;
  LRaised: Boolean;
begin
  Established;
  LDatagram := Default(TQuicConnectionDatagram);
  LDatagram.Data := TBytes.Create(1, 2, 3);
  LDatagram.Offset := 2;
  LDatagram.Length := 5;
  LRaised := False;
  try
    FPair.Client.HandleDatagram(FPair.Clock.Now, LDatagram);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'refused');
  CheckTrue(FPair.Client.State = TQuicConnectionState.Established, 'nothing changed');
end;

procedure TTestQuicHostileInput.TestASmallBufferIsRefused;
var
  LBuffer: TBytes;
  LTransmit: TQuicTransmit;
  LI: Int32;
  LRaised: Boolean;
begin
  Established;
  SetLength(LBuffer, 1500);
  for LI := 0 to 2 do
  begin
    LRaised := False;
    try
      case LI of
        0:
          FPair.Client.PollTransmit(FPair.Clock.Now, 1, LBuffer, 0, 1199, LTransmit);
        1:
          FPair.Client.PollTransmit(FPair.Clock.Now, 0, LBuffer, 0, 1500, LTransmit);
        2:
          FPair.Client.PollTransmit(FPair.Clock.Now, 1, LBuffer, 400, 1200, LTransmit);
      end;
    except
      on EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, Format('case %d refused', [LI]));
  end;
end;

procedure TTestQuicHostileInput.TestAShortInitialDatagramIsDropped;
var
  LSetup: TSupportQuicSetup;
  LFrames: TArray<TQuicFrame>;
  LShort: TBytes;
  LSent: Int32;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Connect;
  FPair.Step;
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  LShort := TSupportQuicWire.Forge(TQuicSide.Server, TQuicPacketType.Initial, 50, LFrames, nil,
    600);
  LSent := FPair.Recorder(TQuicSide.Server).CountDetail(TQuicTraceEventKind.PacketDropped,
    'short initial datagram');
  FPair.Deliver(TQuicSide.Server, LShort);
  CheckEquals(LSent + 1, FPair.Recorder(TQuicSide.Server).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'short initial datagram'), 'RFC 9000 14.1');
end;

procedure TTestQuicHostileInput.TestAnotherSourceConnectionIdIsDropped;
const
  // after the first byte, the version and the 8-byte Destination Connection ID
  ScidOffset = 15;
var
  LSetup: TSupportQuicSetup;
  LDatagram: TBytes;
  LFrames: TArray<TQuicFrame>;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Connect;
  FPair.Step;
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  LDatagram := TSupportQuicWire.Forge(TQuicSide.Server, TQuicPacketType.Initial, 50, LFrames, nil,
    1200);
  LDatagram[ScidOffset] := LDatagram[ScidOffset] xor 1;
  FPair.Deliver(TQuicSide.Server, LDatagram);
  CheckEquals(1, FPair.Recorder(TQuicSide.Server).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'source connection ID'), 'RFC 9000 7.2');
end;

procedure TTestQuicHostileInput.TestAServerWithoutMigrationDropsADatagramFromAnotherAddress;
var
  LDatagram: TQuicConnectionDatagram;
  LSent: Int32;
begin
  Established(False);
  LDatagram := FPair.Datagram(TQuicSide.Server, ForgePing(500));
  LDatagram.Info.Remote.Port := LDatagram.Info.Remote.Port + 1;
  LSent := FPair.SentCount;
  FPair.Server.HandleDatagram(FPair.Clock.Now, LDatagram);
  FPair.RunFor(100000);
  CheckEquals(1, FPair.Recorder(TQuicSide.Server).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'unknown path'), 'dropped (RFC 9000 9)');
  CheckEquals(LSent, FPair.SentCount, 'not acknowledged');
end;

procedure TTestQuicHostileInput.TestAClientDropsADatagramFromAnotherAddress;
var
  LDatagram: TQuicConnectionDatagram;
  LFrames: TArray<TQuicFrame>;
begin
  Established;
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  LDatagram := FPair.Datagram(TQuicSide.Client, TSupportQuicWire.Forge(TQuicSide.Client,
    TQuicPacketType.OneRtt, 500, LFrames, nil, 0));
  LDatagram.Info.Remote.Octets[3] := 1;
  FPair.Client.HandleDatagram(FPair.Clock.Now, LDatagram);
  CheckEquals(1, FPair.Recorder(TQuicSide.Client).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'unknown path'), 'dropped (RFC 9000 9)');
end;

procedure TTestQuicHostileInput.TestAClientDropsAnInitialWithAToken;
var
  LSetup: TSupportQuicSetup;
  LFrames: TArray<TQuicFrame>;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Connect;
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  FPair.Deliver(TQuicSide.Client, TSupportQuicWire.Forge(TQuicSide.Client,
    TQuicPacketType.Initial, 0, LFrames, nil, 0, TBytes.Create(1, 2, 3)));
  CheckEquals(1, FPair.Recorder(TQuicSide.Client).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'token'), 'RFC 9000 17.2.2');
  CheckEquals(0, FPair.Recorder(TQuicSide.Client).Count(TQuicTraceEventKind.PacketReceived),
    'never opened');
end;

procedure TTestQuicHostileInput.TestAPathResponseIsPadded;
var
  LFrames: TArray<TQuicFrame>;
  LFrame: TQuicFrame;
  LFrom, LI, LSize: Int32;
begin
  Established;
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.PathChallenge);
  LFrames[0].DataLength := 8;
  LFrom := FPair.SentCount;
  FPair.Deliver(TQuicSide.Server, TSupportQuicWire.Forge(TQuicSide.Server,
    TQuicPacketType.OneRtt, 500, LFrames, TBytes.Create(8, 7, 6, 5, 4, 3, 2, 1), 0));
  FPair.Flush;
  LSize := 0;
  for LI := LFrom to FPair.SentCount - 1 do
    if TSupportQuicWire.TryFind(TSupportQuicWire.Parse(FPair.Sent(LI).Data, TQuicSide.Client),
      TQuicPacketType.OneRtt, TQuicFrameKind.PathResponse, LFrame) then
      LSize := System.Length(FPair.Sent(LI).Data);
  CheckEquals(1200, LSize, 'RFC 9000 8.2.2');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicHostileInput);
{$ELSE}
  RegisterTest(TTestQuicHostileInput.Suite);
{$ENDIF FPC}

end.
