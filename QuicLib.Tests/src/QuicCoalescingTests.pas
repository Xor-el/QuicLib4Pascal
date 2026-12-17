{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicCoalescingTests;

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
  QlpQuicCommonTypes,
  QlpQuicPacketHeader,
  QlpQuicFrame,
  QlpQuicTraceTypes,
  QlpQuicConnectionTypes,
  QlpQuicCryptoTypes,
  QlpIQuicCryptoProvider,
  QlpQuicSecretBuffer,
  QlpPacketizer,
  QlpIQuicConfig,
  QlpQuicConfigBuilders,
  MockQuicCrypto,
  MockQuicRandom,
  SupportQuicPair,
  SupportQuicWire,
  QuicLibTestBase;

type
  /// <summary>Packet order, coalescing, padding and early packets (RFC 9000 12.2, 14.1, RFC
  /// 9001 5.4.2, 5.7), under null crypto.</summary>
  TTestQuicCoalescing = class(TQuicLibTestCaseBase)
  strict private
    function NewPair: TSupportQuicPair;
    function HasType(const APackets: TArray<TSupportQuicPacket>;
      AType: TQuicPacketType): Boolean;
    function Ping(ASide: TQuicSide; ANumber: UInt64): TBytes;
    function ClearedBits(AServerGreases: Boolean): Int32;
    function GreasePair(AClientGreases, AServerGreases: Boolean; const APattern: TBytes;
      out ACrypto: TMockQuicPatternCrypto): TSupportQuicPair;
    procedure Settle(APair: TSupportQuicPair; APings: Int32);
    function SentQuicBits(APair: TSupportQuicPair; ASender: TQuicSide): TArray<Boolean>;
    // whether a Handshake packet may begin behind an open short one in a datagram of
    // ACapacity bytes
    function CanFollow(ACapacity: Int32): Boolean;
  published
    procedure TestClientInitialDatagramsArePadded;
    procedure TestServerFirstFlightCoalescesInitialAndHandshake;
    procedure TestFinishedAndOneRttShareADatagram;
    procedure TestEveryShortPacketCanBeSampled;
    procedure TestAClientKeepsAnEarlyOneRttPacket;
    procedure TestAServerReadsNoOneRttPacketBeforeCompletion;
    procedure TestTheEarlyPacketBufferIsBounded;
    procedure TestTheEarlyPacketBufferIsBoundedInBytes;
    procedure TestTheQuicBitIsGreasedOnlyForAPeerThatAcceptsIt;
    procedure TestAPacketBeginsBehindAnOpenOneOnlyWithRoomForItsOwnTagAndTheSample;
    procedure TestTheQuicBitsAreTheRandomBitsFromTheLowest;
    procedure TestTheRandomBitsLastTwoHundredFiftySixPackets;
    procedure TestNothingIsDrawnForTheQuicBitWhenEitherSideDoesNotGrease;
    procedure TestAConnectionRunsWithEveryQuicBitCleared;
  end;

implementation

{ TTestQuicCoalescing }

function TTestQuicCoalescing.NewPair: TSupportQuicPair;
var
  LSetup: TSupportQuicSetup;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    Result := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
end;

function TTestQuicCoalescing.HasType(const APackets: TArray<TSupportQuicPacket>;
  AType: TQuicPacketType): Boolean;
var
  LI: Int32;
begin
  Result := False;
  for LI := 0 to System.Length(APackets) - 1 do
    if APackets[LI].PacketType = AType then
      Exit(True);
end;

function TTestQuicCoalescing.Ping(ASide: TQuicSide; ANumber: UInt64): TBytes;
var
  LFrames: TArray<TQuicFrame>;
begin
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  Result := TSupportQuicWire.Forge(ASide, TQuicPacketType.OneRtt, ANumber, LFrames, nil, 0);
end;

procedure TTestQuicCoalescing.TestClientInitialDatagramsArePadded;
var
  LPair: TSupportQuicPair;
  LI, LInitials: Int32;
begin
  LPair := NewPair;
  try
    LPair.Connect;
    CheckTrue(LPair.Handshake(5000000), 'completes');
    LInitials := 0;
    for LI := 0 to LPair.SentCount - 1 do
      if (LPair.Sent(LI).Towards = TQuicSide.Server) and
        HasType(TSupportQuicWire.Parse(LPair.Sent(LI).Data, TQuicSide.Server),
        TQuicPacketType.Initial) then
      begin
        Inc(LInitials);
        CheckTrue(System.Length(LPair.Sent(LI).Data) >= 1200, Format('datagram %d', [LI]));
      end;
    CheckTrue(LInitials >= 2, 'the ClientHello and the acknowledgment');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicCoalescing.TestServerFirstFlightCoalescesInitialAndHandshake;
var
  LPair: TSupportQuicPair;
  LPackets: TArray<TSupportQuicPacket>;
  LFrame: TQuicFrame;
begin
  LPair := NewPair;
  try
    LPair.Connect;
    LPair.Step;
    CheckEquals(2, LPair.SentCount, 'one datagram each way');
    CheckEquals(1200, System.Length(LPair.Sent(1).Data), 'padded: ack-eliciting Initial');
    LPackets := TSupportQuicWire.Parse(LPair.Sent(1).Data, TQuicSide.Client);
    CheckEquals(2, System.Length(LPackets), 'two packets');
    CheckTrue(LPackets[0].PacketType = TQuicPacketType.Initial, 'Initial first');
    CheckTrue(LPackets[1].PacketType = TQuicPacketType.Handshake, 'then Handshake');
    CheckTrue(TSupportQuicWire.Has(LPackets[0], TQuicFrameKind.Ack), 'acknowledges');
    CheckTrue(TSupportQuicWire.TryFind(LPackets, TQuicPacketType.Initial,
      TQuicFrameKind.Crypto, LFrame), 'ServerHello');
    CheckTrue(TSupportQuicWire.TryFind(LPackets, TQuicPacketType.Handshake,
      TQuicFrameKind.Crypto, LFrame), 'the rest');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicCoalescing.TestFinishedAndOneRttShareADatagram;
var
  LPair: TSupportQuicPair;
  LPackets: TArray<TSupportQuicPacket>;
  LI: Int32;
  LFound: Boolean;
begin
  LPair := NewPair;
  try
    LPair.Connect;
    // sent once the client completes and has 1-RTT keys
    LPair.Client.Ping;
    CheckTrue(LPair.Handshake(5000000), 'completes');
    LFound := False;
    for LI := 0 to LPair.SentCount - 1 do
    begin
      if LPair.Sent(LI).Towards <> TQuicSide.Server then
        Continue;
      LPackets := TSupportQuicWire.Parse(LPair.Sent(LI).Data, TQuicSide.Server);
      if HasType(LPackets, TQuicPacketType.Handshake) and
        HasType(LPackets, TQuicPacketType.OneRtt) then
      begin
        LFound := True;
        CheckTrue(LPackets[High(LPackets)].PacketType = TQuicPacketType.OneRtt,
          'the short header goes last');
        CheckTrue(TSupportQuicWire.Has(LPackets[High(LPackets)], TQuicFrameKind.Ping),
          'the ping');
      end;
    end;
    CheckTrue(LFound, 'one datagram holds Handshake and 1-RTT');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicCoalescing.TestEveryShortPacketCanBeSampled;
var
  LPair: TSupportQuicPair;
  LPackets: TArray<TSupportQuicPacket>;
  LI, LJ, LShort: Int32;
begin
  LPair := NewPair;
  try
    LPair.Connect;
    CheckTrue(LPair.Handshake(5000000), 'completes');
    LPair.Client.Ping;
    LPair.RunFor(1000000);
    LShort := 0;
    for LI := 0 to LPair.SentCount - 1 do
    begin
      LPackets := TSupportQuicWire.Parse(LPair.Sent(LI).Data, LPair.Sent(LI).Towards);
      for LJ := 0 to System.Length(LPackets) - 1 do
        if LPackets[LJ].PacketType = TQuicPacketType.OneRtt then
        begin
          Inc(LShort);
          // 4 bytes from the packet number start, then 16 of sample
          CheckTrue(LPackets[LJ].Size >= 1 + 8 + 4 + 16, Format('packet in datagram %d', [LI]));
        end;
    end;
    CheckTrue(LShort > 0, '1-RTT packets were sent');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicCoalescing.TestAClientKeepsAnEarlyOneRttPacket;
var
  LPair: TSupportQuicPair;
  LRecorder: TSupportQuicTraceRecorder;
begin
  LPair := NewPair;
  try
    LPair.Connect;
    LPair.Flush;
    LRecorder := LPair.Recorder(TQuicSide.Client);
    // a 1-RTT packet that overtakes the server's flight
    LPair.Deliver(TQuicSide.Client, Ping(TQuicSide.Client, 40));
    CheckEquals(0, LRecorder.CountOf(TQuicTraceEventKind.PacketReceived,
      TQuicPacketSpace.ApplicationData), 'not read');
    CheckEquals(0, LRecorder.Count(TQuicTraceEventKind.PacketDropped), 'kept');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicCoalescing.TestAServerReadsNoOneRttPacketBeforeCompletion;
var
  LPair: TSupportQuicPair;
  LRecorder: TSupportQuicTraceRecorder;
  LI: Int32;
  LPackets: TArray<TSupportQuicPacket>;
  LFinished, LOneRtt, LHandshake: TBytes;
  LLast: TQuicPacketType;
begin
  LPair := NewPair;
  try
    LPair.Connect;
    // queued: it travels with the client's Finished
    LPair.Client.Ping;
    LPair.Step;
    LPair.Link.Block(TQuicSide.Server, True);
    LPair.Step;
    LFinished := LPair.Sent(LPair.SentCount - 1).Data;
    LPackets := TSupportQuicWire.Parse(LFinished, TQuicSide.Server);
    LLast := LPackets[High(LPackets)].PacketType;
    CheckTrue(LLast = TQuicPacketType.OneRtt, 'a 1-RTT packet behind the Finished');
    LOneRtt := CopySpan(LFinished, LPackets[High(LPackets)].Offset,
      LPackets[High(LPackets)].Size);
    LHandshake := CopySpan(LFinished, 0, LPackets[High(LPackets)].Offset);

    LRecorder := LPair.Recorder(TQuicSide.Server);
    LPair.Deliver(TQuicSide.Server, LOneRtt);
    LPair.Flush;
    CheckEquals(0, LRecorder.CountOf(TQuicTraceEventKind.PacketReceived,
      TQuicPacketSpace.ApplicationData), 'not read before completion');
    for LI := 0 to LPair.SentCount - 1 do
      if LPair.Sent(LI).Towards = TQuicSide.Client then
      begin
        LPackets := TSupportQuicWire.Parse(LPair.Sent(LI).Data, TQuicSide.Client);
        CheckFalse(HasType(LPackets, TQuicPacketType.OneRtt), 'and not acknowledged');
      end;
    LPair.Deliver(TQuicSide.Server, LHandshake);
    CheckEquals(1, LRecorder.CountOf(TQuicTraceEventKind.PacketReceived,
      TQuicPacketSpace.ApplicationData), 'read once complete');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicCoalescing.TestTheEarlyPacketBufferIsBounded;
var
  LPair: TSupportQuicPair;
  LSetup: TSupportQuicSetup;
  LI: Int32;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LSetup.ClientTransport.WithMaxBufferedEarlyPackets(2);
    LPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  try
    LPair.Connect;
    LPair.Flush;
    for LI := 1 to 5 do
      LPair.Deliver(TQuicSide.Client, Ping(TQuicSide.Client, UInt64(40 + LI)));
    CheckEquals(3, LPair.Recorder(TQuicSide.Client).CountDetail(
      TQuicTraceEventKind.PacketDropped, 'early buffer full'), 'two are kept');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicCoalescing.TestTheEarlyPacketBufferIsBoundedInBytes;
var
  LPair: TSupportQuicPair;
  LFrames: TArray<TQuicFrame>;
  LI: Int32;
begin
  LPair := NewPair;
  try
    LPair.Connect;
    LPair.Flush;
    SetLength(LFrames, 1);
    LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
    // a peer may send datagrams as large as the receive limit allows, 65527 bytes unless set,
    // and each would take a slot of its own
    for LI := 1 to 10 do
      LPair.Deliver(TQuicSide.Client, TSupportQuicWire.Forge(TQuicSide.Client,
        TQuicPacketType.OneRtt, UInt64(40 + LI), LFrames, nil, 5000));
    // 16 packets of 1472 bytes: four of 5000 bytes
    CheckEquals(6, LPair.Recorder(TQuicSide.Client).CountDetail(
      TQuicTraceEventKind.PacketDropped, 'early buffer full'), 'four are kept');
  finally
    LPair.Free;
  end;
end;

function TTestQuicCoalescing.ClearedBits(AServerGreases: Boolean): Int32;
var
  LPair: TSupportQuicPair;
  LCrypto: TMockQuicPatternCrypto;
  LPattern: TBytes;
  LBits: TArray<Boolean>;
  LI: Int32;
begin
  LPattern := RepeatByte($55, 32);
  LPair := GreasePair(True, AServerGreases, LPattern, LCrypto);
  try
    Settle(LPair, 20);
    // the packets the client sends to the server
    LBits := SentQuicBits(LPair, TQuicSide.Client);
    Result := 0;
    for LI := 0 to System.Length(LBits) - 1 do
      if not LBits[LI] then
        Inc(Result);
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicCoalescing.TestTheQuicBitIsGreasedOnlyForAPeerThatAcceptsIt;
begin
  CheckEquals(0, ClearedBits(False), 'the peer does not accept a cleared bit');
  CheckTrue(ClearedBits(True) > 0, 'the peer accepts either value');
end;

function TTestQuicCoalescing.GreasePair(AClientGreases, AServerGreases: Boolean;
  const APattern: TBytes; out ACrypto: TMockQuicPatternCrypto): TSupportQuicPair;
var
  LSetup: TSupportQuicSetup;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LSetup.Crypto := TMockQuicPatternCrypto.Create(LSetup.Crypto, APattern);
    ACrypto := LSetup.Crypto as TMockQuicPatternCrypto;
    LSetup.ClientEndpoint := TQuicEndpointConfigBuilder.Create(LSetup.Crypto)
      as IQuicEndpointConfigBuilder;
    LSetup.ServerEndpoint := TQuicEndpointConfigBuilder.Create(LSetup.Crypto)
      as IQuicEndpointConfigBuilder;
    LSetup.ClientEndpoint.WithGreaseQuicBit(AClientGreases);
    LSetup.ServerEndpoint.WithGreaseQuicBit(AServerGreases);
    Result := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
end;

procedure TTestQuicCoalescing.Settle(APair: TSupportQuicPair; APings: Int32);
var
  LI: Int32;
begin
  APair.Connect;
  CheckTrue(APair.Handshake(5000000), 'completes');
  for LI := 1 to APings do
  begin
    APair.Client.Ping;
    APair.RunFor(100000);
  end;
  CheckTrue(APair.Client.State = TQuicConnectionState.Established, 'client open');
  CheckTrue(APair.Server.State = TQuicConnectionState.Established, 'server open');
end;

function TTestQuicCoalescing.SentQuicBits(APair: TSupportQuicPair;
  ASender: TQuicSide): TArray<Boolean>;
var
  LPackets: TArray<TSupportQuicPacket>;
  LTowards: TQuicSide;
  LI, LJ, LCount, LFirstFromServer: Int32;
begin
  LTowards := TQuicSide.Client;
  if ASender = TQuicSide.Client then
    LTowards := TQuicSide.Server;
  // a client has not heard the server's parameters before its first datagram; this takes the
  // server's whole first flight to come in one datagram, so that the client has read the
  // parameters before it sends a packet after that one
  LFirstFromServer := APair.SentCount;
  for LI := APair.SentCount - 1 downto 0 do
    if APair.Sent(LI).Towards = TQuicSide.Client then
      LFirstFromServer := LI;
  Result := nil;
  LCount := 0;
  for LI := 0 to APair.SentCount - 1 do
  begin
    if APair.Sent(LI).Towards <> LTowards then
      Continue;
    if (ASender = TQuicSide.Client) and (LI < LFirstFromServer) then
      Continue;
    LPackets := TSupportQuicWire.Parse(APair.Sent(LI).Data, LTowards);
    SetLength(Result, LCount + System.Length(LPackets));
    for LJ := 0 to System.Length(LPackets) - 1 do
    begin
      Result[LCount] := LPackets[LJ].FixedBit;
      Inc(LCount);
    end;
  end;
end;

function TTestQuicCoalescing.CanFollow(ACapacity: Int32): Boolean;
var
  LProvider: IQuicCryptoProvider;
  LFirst, LSecond: TPacketParameters;
  LPacketizer: TPacketizer;
  LBuffer: TBytes;
begin
  LProvider := TMockQuicCryptoProvider.Create as IQuicCryptoProvider;
  LFirst := Default(TPacketParameters);
  LFirst.PacketType := TQuicPacketType.OneRtt;
  LFirst.Dcid := RepeatByte(1, 8);
  LFirst.PacketKey := LProvider.CreatePacketKey(TQuicAeadAlgorithm.Aes128Gcm,
    TQuicSecretBuffer.Allocate(16), TQuicSecretBuffer.Allocate(12));
  LFirst.HeaderKey := LProvider.CreateHeaderKey(TQuicHeaderProtectionAlgorithm.Aes128,
    TQuicSecretBuffer.Allocate(16));
  LFirst.PacketNumberLength := 1;
  LFirst.QuicBit := True;
  LSecond := LFirst;
  LSecond.PacketType := TQuicPacketType.Handshake;
  LSecond.Version := 1;
  LSecond.Scid := RepeatByte(2, 8);
  LBuffer := nil;
  SetLength(LBuffer, ACapacity);
  LPacketizer := TPacketizer.Create;
  try
    LPacketizer.BeginDatagram(LBuffer, 0, ACapacity);
    LPacketizer.BeginPacket(LFirst);
    Result := LPacketizer.CanBegin(LSecond);
  finally
    LPacketizer.Free;
  end;
end;

procedure TTestQuicCoalescing.TestAPacketBeginsBehindAnOpenOneOnlyWithRoomForItsOwnTagAndTheSample;
var
  LFirstHeader, LSecondHeader, LNeeded: Int32;
begin
  // the short header: flags, 8 bytes of connection ID and a 1 byte packet number; the long one:
  // flags, version, two connection IDs with their lengths, a 2 byte length and the same number
  LFirstHeader := 1 + 8 + 1;
  LSecondHeader := 1 + 4 + 1 + 8 + 1 + 8 + 2 + 1;
  // the open packet keeps its 16 byte tag and the 4 bytes of sample (RFC 9001 5.4.2)
  LNeeded := LFirstHeader + 16 + 4 + LSecondHeader + TPacketizer.MinPayload + 16;
  CheckFalse(CanFollow(LNeeded - 1), 'a byte short');
  CheckTrue(CanFollow(LNeeded), 'just enough');
end;

procedure TTestQuicCoalescing.TestTheQuicBitsAreTheRandomBitsFromTheLowest;
var
  LPair: TSupportQuicPair;
  LCrypto: TMockQuicPatternCrypto;
  LPattern: TBytes;
  LBits: TArray<Boolean>;
  LSide: TQuicSide;
  LI: Int32;
begin
  LPattern := nil;
  SetLength(LPattern, 32);
  for LI := 0 to 31 do
    LPattern[LI] := Byte(LI * 151 + 7);
  LPair := GreasePair(True, True, LPattern, LCrypto);
  try
    Settle(LPair, 20);
    for LSide := Low(TQuicSide) to High(TQuicSide) do
    begin
      LBits := SentQuicBits(LPair, LSide);
      CheckTrue(System.Length(LBits) > 20, 'packets of the side');
      for LI := 0 to System.Length(LBits) - 1 do
        CheckEquals(((LPattern[(LI mod 256) shr 3] shr (LI and 7)) and 1) = 1, LBits[LI],
          Format('bit %d', [LI]));
    end;
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicCoalescing.TestTheRandomBitsLastTwoHundredFiftySixPackets;
var
  LPair: TSupportQuicPair;
  LCrypto: TMockQuicPatternCrypto;
  LPattern: TBytes;
  LBase, LClient, LServer: Int32;
  LAt256, LAt257: Boolean;
begin
  LPattern := nil;
  SetLength(LPattern, 32);
  LAt256 := False;
  LAt257 := False;
  LPair := GreasePair(True, True, LPattern, LCrypto);
  try
    LBase := LCrypto.Draws;
    LPair.Connect;
    CheckTrue(LPair.Handshake(5000000), 'completes');
    repeat
      LPair.Client.Ping;
      LPair.RunFor(100000);
      LClient := System.Length(SentQuicBits(LPair, TQuicSide.Client));
      LServer := System.Length(SentQuicBits(LPair, TQuicSide.Server));
      CheckTrue(LServer < 256, 'the server stays within its first draw');
      // one draw for the first 256 packets of a side, another for the next 256
      CheckEquals(LBase + (LClient + 255) div 256 + (LServer + 255) div 256, LCrypto.Draws,
        Format('draws after %d packets', [LClient]));
      LAt256 := LAt256 or (LClient = 256);
      LAt257 := LAt257 or (LClient = 257);
    until LClient > 258;
    // the packets of one step may move a boundary past the check
    CheckTrue(LAt256, 'checked with exactly 256 packets sent');
    CheckTrue(LAt257, 'checked with exactly 257 packets sent');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicCoalescing.TestNothingIsDrawnForTheQuicBitWhenEitherSideDoesNotGrease;
const
  Sides: array[0..2, 0..1] of Boolean = ((False, False), (True, False), (False, True));
var
  LPair: TSupportQuicPair;
  LCrypto: TMockQuicPatternCrypto;
  LPattern: TBytes;
  LBits: TArray<Boolean>;
  LCase, LBase, LI: Int32;
  LSide: TQuicSide;
begin
  LPattern := nil;
  SetLength(LPattern, 32);
  for LCase := 0 to 2 do
  begin
    LPair := GreasePair(Sides[LCase, 0], Sides[LCase, 1], LPattern, LCrypto);
    try
      LBase := LCrypto.Draws;
      Settle(LPair, 20);
      CheckEquals(LBase, LCrypto.Draws, Format('no draw in case %d', [LCase]));
      for LSide := Low(TQuicSide) to High(TQuicSide) do
      begin
        LBits := SentQuicBits(LPair, LSide);
        CheckTrue(System.Length(LBits) > 20, 'packets of the side');
        for LI := 0 to System.Length(LBits) - 1 do
          CheckTrue(LBits[LI], Format('bit %d set in case %d', [LI, LCase]));
      end;
    finally
      LPair.Free;
    end;
  end;
end;

procedure TTestQuicCoalescing.TestAConnectionRunsWithEveryQuicBitCleared;
var
  LPair: TSupportQuicPair;
  LCrypto: TMockQuicPatternCrypto;
  LPattern: TBytes;
  LBits: TArray<Boolean>;
  LSide: TQuicSide;
  LI: Int32;
begin
  LPattern := nil;
  SetLength(LPattern, 32);
  LPair := GreasePair(True, True, LPattern, LCrypto);
  try
    Settle(LPair, 20);
    for LSide := Low(TQuicSide) to High(TQuicSide) do
    begin
      LBits := SentQuicBits(LPair, LSide);
      CheckTrue(System.Length(LBits) > 20, 'packets of the side');
      for LI := 0 to System.Length(LBits) - 1 do
        CheckFalse(LBits[LI], Format('bit %d cleared', [LI]));
    end;
  finally
    LPair.Free;
  end;
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicCoalescing);
{$ELSE}
  RegisterTest(TTestQuicCoalescing.Suite);
{$ENDIF FPC}

end.
