{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicFuzzRunner;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  Classes,
  QlpQuicCommonTypes,
  QlpDataEncoding,
  QlpArrayUtilities,
  QlpQuicReader,
  QlpQuicWriter,
  QlpQuicVersions,
  QlpQuicTransportErrorCodes,
  QlpQuicPacketHeader,
  QlpCoalescedDatagram,
  QlpQuicVersionNegotiationPacket,
  QlpQuicRetryPacket,
  QlpPacketNumber,
  QlpRetryIntegrity,
  QlpAckRanges,
  QlpQuicFrame,
  QlpQuicFrameReader,
  QlpQuicFrameWriter,
  QlpQuicVersionInformation,
  QlpQuicTransportParameters,
  QlpQuicTraceTypes,
  QlpIQuicTraceSink,
  QlpIQlogOutput,
  QlpQlogWriter,
  QlpQuicConnectionTypes,
  QlpQuicVarInt,
  QlpQuicExceptions,
  QlpIQuicConfig,
  QlpQuicConfigBuilders,
  QlpStreamManager,
  QlpQuicConnectionHandle,
  QlpQuicEndpointTypes,
  QlpIQuicIncoming,
  QlpIQuicConnection,
  QlpIQuicEndpoint,
  QlpQuicEndpoint,
  QlpIQuicWallClock,
  QlpIQuicTls,
  QlpIQuicCryptoProvider,
  MockQuicClock,
  MockQuicCrypto,
  MockQuicTls,
  SupportQuicStreams,
  SupportQuicPair,
  SupportQuicQlog;

type
  /// <summary>What one stream operation run keeps of its two sides.</summary>
  TQuicFuzzStreams = class(TObject)
  public
  const
    // the stream IDs a sequence works with
    StreamIdSpace = 4096;
    // the send buffer of a side
    SendBuffer = 3000;
    // the exchanges after which streams that are all finished have closed
    SettleRounds = 64;
  var
    Pair: TSupportQuicStreams;
    // the stream IDs each side may call with, and its frames not yet acknowledged or lost
    Known: array[TQuicSide] of TArray<UInt64>;
    Flight: array[TQuicSide] of TArray<TSupportQuicStreamFrame>;
    // the bytes written and read per side, indexed by stream ID
    Written, ReadCount: array[TQuicSide] of TArray<UInt64>;
    // the streams a side reset or stopped, which need not deliver
    WasReset, WasStopped: array[TQuicSide] of TArray<Boolean>;
    // set once a frame no manager sent was handed in
    Hostile: Boolean;
    constructor Create;
    destructor Destroy; override;
  end;

  /// <summary>
  /// Feeds the packet, frame and transport parameter decoders, the stream managers, the qlog
  /// writer, and connections and server endpoints under null TLS and null crypto, mutated and
  /// random input,
  /// after replaying the corpus. Besides no exception escaping, every span returned lies inside
  /// the input, every accepted frame or parameter set encodes back within its bounds, streams
  /// deliver what was written within their limits and all close once finished unless a peer was
  /// hostile, a connection stays within its datagram size and its amplification limit and closes
  /// only with transport error codes, and an endpoint answers only with a smaller datagram and
  /// keeps no more undecided incomings than its limit.
  /// Usage: QuicFuzz [--iterations N | --minutes M | --rounds R] [--seed S|random]
  /// [--corpus DIR]. N counts per target, and a tenth of it for connections and endpoints. With
  /// M or R the targets take turns in rounds of a fixed size, until M minutes have passed or R
  /// rounds are done. The seed is printed before the run, and a failure of a run in rounds
  /// prints its round: the same seed with that many rounds reaches it again.
  /// </summary>
  TQuicFuzzRunner = class sealed(TObject)
  strict private
  type
    TTarget = (Packet, VersionNegotiation, Retry, Frames, Parameters, Information, Streams,
      Connection, Endpoint, Qlog);
  const
    TargetNames: array[TTarget] of string = ('packet', 'vn', 'retry', 'frames', 'parameters',
      'information', 'streams', 'connection', 'endpoint', 'qlog');
    // the undecided incomings an endpoint under test keeps at most, its datagrams per input,
    // and the connections those can open
    EndpointMaxIncoming = 3;
    EndpointMaxSteps = 12;
    EndpointMaxHandles = 16;
    // a fixed budget for the per-push smoke
    SmokeIterations = 20000;
    SmokeSeed = UInt64($51C5F0DD2B7E1A93);
    // the iterations of one target in one round of a timed run
    RoundIterations = 1000;
    MaxInputLength = 4096;
    // the handshake steps after which a connection input can arrive
    ConnectionStages = 6;
    // bytes kept on each side of the input inside its array
    Guard = 16;
  var
    FState: UInt64;
    FSeeds: array[TTarget] of TArray<TBytes>;
    FCorpusInputs: Int32;
    // the current round of a run in rounds, 0 outside one
    FRound: Int32;
    // the inputs run and accepted per target by the mutation runs
    FRuns, FAcceptedRuns: array[TTarget] of Int64;
    // set when a decoder accepts the current input
    FAccepted: Boolean;
    // shared by every endpoint run, so that tokens of the seeds stay good
    FEndpointConfig: IQuicEndpointConfig;
    FClientConfig: IQuicClientConfig;
    FServerConfigs: array[Boolean] of IQuicServerConfig;
    procedure BuildEndpointConfigs;
    class function Address(APort: UInt16): TQuicAddress; static;
    class procedure AppendStep(var AInput: TBytes; AOperation: Byte;
      const ADatagram: TBytes); static;
    procedure AddEndpointSeed(const AInput: TBytes);
    procedure AddEndpointSeeds;
    // a 1200 byte first Initial of version 1, which no endpoint decrypts
    class function FreshInitial(const ADcid, AToken: TBytes): TBytes; static;
    procedure CheckNothingLeaked(const AServer: IQuicEndpoint; const ARole: IQuicServerEndpoint;
      ARetry: Boolean; ANow: TQuicInstant);
    procedure CheckEndpoint(const AData: TBytes; AOffset, ALength: Int32);
    constructor Create(ASeed: UInt64);
    function Next: UInt64;
    function Below(ALimit: Int32): Int32;
    procedure Require(ACondition: Boolean; const AWhat: string);
    procedure RequireSpan(AOffset, ACount, ALow, AHigh: Int32; const AWhat: string);
    class function FindCorpus: string; static;
    procedure LoadCorpusFolder(const ADirectory: string);
    function RandomSeed(ATarget: TTarget): TBytes;
    function Mutate(ATarget: TTarget): TBytes;
    procedure RunInput(ATarget: TTarget; const AInput: TBytes);
    class function NewSeed: UInt64; static;
    procedure RunMutations(ATarget: TTarget; AIterations: Int32);
    procedure CheckPackets(const AData: TBytes; AOffset, ALength: Int32);
    procedure CheckHeader(const AData: TBytes; const AHeader: TQuicPacketHeader;
      AEnd: Int32);
    procedure CheckVersionNegotiation(const AData: TBytes; AOffset, ALength: Int32);
    procedure CheckRetry(const AData: TBytes; AOffset, ALength: Int32);
    procedure CheckFrames(const AData: TBytes; AOffset, ALength: Int32;
      APacketType: TQuicPacketType);
    procedure CheckFrame(const AData: TBytes; const AFrame: TQuicFrame;
      AOffset, ALength: Int32; APacketType: TQuicPacketType; var AEncodedTotal: Int32);
    procedure CheckSameRanges(const AData: TBytes; const AFrame: TQuicFrame; AEnd: Int32;
      const AAgainData: TBytes; const AAgain: TQuicFrame);
    procedure CheckParameters(const AData: TBytes; AOffset, ALength: Int32; ASender: TQuicSide);
    procedure CheckInformation(const AData: TBytes; AOffset, ALength: Int32);
    class function StreamByte(AWriter: TQuicSide; AStreamId, AOffset: UInt64): Byte; static;
    procedure CheckStreamVerdict(const AState: TQuicFuzzStreams; AVerdict: UInt64);
    procedure CheckStreamFrame(const AState: TQuicFuzzStreams; ASide: TQuicSide;
      const AFrame: TSupportQuicStreamFrame; ARoom: Int32);
    function ReadStream(const AState: TQuicFuzzStreams; ASide: TQuicSide; AId: UInt64;
      ALength: Int32): Int32;
    procedure StreamCall(const AState: TQuicFuzzStreams; ASide: TQuicSide; AOperation: Int32;
      const AData: TBytes; var AAt: Int32; AEnd: Int32);
    procedure CheckStreamsSettle(const AState: TQuicFuzzStreams);
    function HostileFrame(const AState: TQuicFuzzStreams; ASide: TQuicSide;
      const AData: TBytes; var AAt: Int32; AEnd: Int32): Boolean;
    procedure CheckStreams(const AData: TBytes; AOffset, ALength: Int32);
    class function NewConnectionPair: TSupportQuicPair; static;
    procedure AddConnectionSeeds;
    procedure AddQlogSeeds;
    procedure CheckRecords(AOutputs: TSupportQuicQlogOutputs);
    procedure CheckQlog(const AData: TBytes; AOffset, ALength: Int32);
    procedure CheckConnection(const AData: TBytes; AOffset, ALength: Int32);
  public
    /// <summary>Runs from the command line; the result is the exit code.</summary>
    class function Run: Int32; static;
  end;

implementation

resourcestring
  SFailed = 'oracle failed: %s';
  SNoCorpus = 'no corpus folder; give --corpus';
  SBadCorpusLine = 'corpus line is not target=hex: %s';
  SOneBudget = 'give only one of --iterations, --minutes and --rounds';
  SNoRounds = '--rounds must be at least 1';
  SBadArgument = 'unknown argument, or one without its value: %s';

{ TQuicFuzzRunner }

constructor TQuicFuzzRunner.Create(ASeed: UInt64);
begin
  inherited Create;
  // the generator has no zero state
  FState := ASeed or 1;
end;

function TQuicFuzzRunner.Next: UInt64;
begin
  // xorshift64: the same sequence for a seed on every platform
  FState := FState xor (FState shl 13);
  FState := FState xor (FState shr 7);
  FState := FState xor (FState shl 17);
  Result := FState;
end;

function TQuicFuzzRunner.Below(ALimit: Int32): Int32;
begin
  Result := Int32(Next mod UInt64(ALimit));
end;

procedure TQuicFuzzRunner.Require(ACondition: Boolean; const AWhat: string);
begin
  if not ACondition then
    raise Exception.CreateResFmt(@SFailed, [AWhat]);
end;

procedure TQuicFuzzRunner.RequireSpan(AOffset, ACount, ALow, AHigh: Int32; const AWhat: string);
begin
  Require((ACount >= 0) and (AOffset >= ALow) and (Int64(AOffset) + ACount <= AHigh),
    AWhat + ' is outside the input');
end;

class function TQuicFuzzRunner.FindCorpus: string;
var
  LDirectory, LParent, LCandidate: string;
  LI: Int32;
begin
  LDirectory := ExcludeTrailingPathDelimiter(GetCurrentDir);
  for LI := 0 to 8 do
  begin
    LCandidate := LDirectory + PathDelim + 'QuicLib.Interop' + PathDelim + 'Data' + PathDelim +
      'Corpus';
    if DirectoryExists(LCandidate) then
      Exit(LCandidate);
    LParent := ExcludeTrailingPathDelimiter(ExtractFilePath(LDirectory));
    if (LParent = '') or SameText(LParent, LDirectory) then
      Break;
    LDirectory := LParent;
  end;
  Result := '';
end;

function TQuicFuzzRunner.RandomSeed(ATarget: TTarget): TBytes;
begin
  Result := Copy(FSeeds[ATarget][Below(System.Length(FSeeds[ATarget]))]);
end;

procedure TQuicFuzzRunner.LoadCorpusFolder(const ADirectory: string);
var
  LSearch: TSearchRec;
  LLines: TStringList;
  LI, LAt: Int32;
  LLine, LName: string;
  LTarget: TTarget;
  LKnown: Boolean;
begin
  // an absent or empty folder adds nothing
  if FindFirst(ADirectory + PathDelim + '*.hex', faAnyFile, LSearch) <> 0 then
    Exit;
  LLines := TStringList.Create;
  try
    repeat
      LLines.LoadFromFile(ADirectory + PathDelim + LSearch.Name);
      for LI := 0 to LLines.Count - 1 do
      begin
        LLine := Trim(LLines[LI]);
        if (LLine = '') or (LLine[1] = '#') then
          Continue;
        LAt := Pos('=', LLine);
        LName := Copy(LLine, 1, LAt - 1);
        LKnown := False;
        for LTarget := Low(TTarget) to High(TTarget) do
          if SameText(TargetNames[LTarget], LName) then
          begin
            SetLength(FSeeds[LTarget], System.Length(FSeeds[LTarget]) + 1);
            FSeeds[LTarget][High(FSeeds[LTarget])] :=
              TDataEncoding.HexDecode(Copy(LLine, LAt + 1, MaxInt));
            LKnown := True;
          end;
        if not LKnown then
          raise Exception.CreateResFmt(@SBadCorpusLine, [LLine]);
        Inc(FCorpusInputs);
      end;
    until FindNext(LSearch) <> 0;
  finally
    LLines.Free;
    FindClose(LSearch);
  end;
end;

function TQuicFuzzRunner.Mutate(ATarget: TTarget): TBytes;
const
  // integers at the edges of the encodings and of 32-bit arithmetic
  Edges: array[0..9] of string = ('00', '3f', '7fff', 'bfffffff', 'c00000007fffffff',
    'c000000080000000', 'c0000000ffffffff', 'c000000100000000', 'ffffffffffffffff',
    'd000000000000001');
var
  LData, LPiece: TBytes;
  LRounds, LI, LJ, LAt, LCount: Int32;
begin
  LData := nil;
  if (System.Length(FSeeds[ATarget]) = 0) or (Below(8) = 0) then
  begin
    // pure noise, mostly short
    if Below(16) = 0 then
      SetLength(LData, Below(MaxInputLength))
    else
      SetLength(LData, Below(80));
    for LI := 0 to System.Length(LData) - 1 do
      LData[LI] := Byte(Next);
    Exit(LData);
  end;

  LData := RandomSeed(ATarget);
  LRounds := 1 + Below(4);
  for LI := 1 to LRounds do
  begin
    if System.Length(LData) = 0 then
      LData := RandomSeed(ATarget);
    if System.Length(LData) = 0 then
      Break;
    LAt := Below(System.Length(LData));
    case Below(8) of
      0:
        LData[LAt] := LData[LAt] xor Byte(1 shl Below(8));
      1:
        LData[LAt] := Byte(Next);
      2:
        SetLength(LData, LAt);
      3:
        begin
          // append another seed, which also builds sequences of frames and parameters
          LPiece := RandomSeed(ATarget);
          LCount := System.Length(LData);
          if LCount + System.Length(LPiece) <= MaxInputLength then
          begin
            SetLength(LData, LCount + System.Length(LPiece));
            if System.Length(LPiece) > 0 then
              Move(LPiece[0], LData[LCount], System.Length(LPiece));
          end;
        end;
      4:
        begin
          LPiece := TDataEncoding.HexDecode(Edges[Below(System.Length(Edges))]);
          for LJ := 0 to System.Length(LPiece) - 1 do
            if LAt + LJ < System.Length(LData) then
              LData[LAt + LJ] := LPiece[LJ];
        end;
      5:
        begin
          // insert an edge integer
          LPiece := TDataEncoding.HexDecode(Edges[Below(System.Length(Edges))]);
          LCount := System.Length(LData);
          SetLength(LData, LCount + System.Length(LPiece));
          Move(LData[LAt], LData[LAt + System.Length(LPiece)], LCount - LAt);
          Move(LPiece[0], LData[LAt], System.Length(LPiece));
        end;
      6:
        begin
          // delete a run
          LCount := 1 + Below(System.Length(LData) - LAt);
          if LAt + LCount < System.Length(LData) then
            Move(LData[LAt + LCount], LData[LAt], System.Length(LData) - LAt - LCount);
          SetLength(LData, System.Length(LData) - LCount);
        end;
    else
      // a small change to a byte, such as a length off by one
      LData[LAt] := Byte(LData[LAt] + Below(5) - 2);
    end;
  end;
  Result := LData;
end;

procedure TQuicFuzzRunner.CheckHeader(const AData: TBytes; const AHeader: TQuicPacketHeader;
  AEnd: Int32);
var
  LEnd: Int32;
begin
  RequireSpan(AHeader.PacketOffset, AHeader.PacketLength, 0, AEnd, 'packet');
  Require(AHeader.PacketLength > 0, 'a packet makes progress');
  LEnd := AHeader.PacketOffset + AHeader.PacketLength;
  RequireSpan(AHeader.DcidOffset, AHeader.DcidLength, AHeader.PacketOffset, LEnd, 'DCID');
  if AHeader.Form = TQuicHeaderForm.Long then
    RequireSpan(AHeader.ScidOffset, AHeader.ScidLength, AHeader.PacketOffset, LEnd, 'SCID');
  if AHeader.TokenLength > 0 then
    RequireSpan(AHeader.TokenOffset, AHeader.TokenLength, AHeader.PacketOffset, LEnd, 'token');
  if AHeader.PacketType in [TQuicPacketType.Initial, TQuicPacketType.ZeroRtt,
    TQuicPacketType.Handshake] then
  begin
    RequireSpan(AHeader.PnOffset, AHeader.LengthField, AHeader.PacketOffset, LEnd, 'Length');
    Require(AHeader.PnOffset + AHeader.LengthField = LEnd, 'a packet ends at its Length');
  end
  else if AHeader.PacketType = TQuicPacketType.OneRtt then
    RequireSpan(AHeader.PnOffset, 0, AHeader.PacketOffset, LEnd, 'packet number');
end;

procedure TQuicFuzzRunner.CheckPackets(const AData: TBytes; AOffset, ALength: Int32);
const
  CidLengths: array[0..2] of Int32 = (0, 8, 20);
var
  LWalk: TCoalescedDatagram;
  LHeader: TQuicPacketHeader;
  LI, LCount, LPrevious, LToken: Int32;
  LReader: TQuicReader;
  LTruncated: UInt32;
begin
  for LI := 0 to High(CidLengths) do
  begin
    if TQuicPacketHeader.TryParse(AData, AOffset, ALength, CidLengths[LI], LHeader) then
    begin
      FAccepted := True;
      CheckHeader(AData, LHeader, AOffset + ALength);
      if LHeader.PnOffset > 0 then
      begin
        LReader := TQuicReader.Create(AData, LHeader.PnOffset,
          LHeader.PacketOffset + LHeader.PacketLength - LHeader.PnOffset);
        if TPacketNumber.TryRead(LReader, 1 + (AData[AOffset] and 3), LTruncated) then
          TPacketNumber.Decode(Next shr 2, True, LTruncated, 1 + (AData[AOffset] and 3));
      end;
    end;
    LWalk := TCoalescedDatagram.Create(AData, AOffset, ALength, CidLengths[LI]);
    LCount := 0;
    LPrevious := AOffset - 1;
    while LWalk.TryNext(LHeader) do
    begin
      CheckHeader(AData, LHeader, AOffset + ALength);
      Require(LHeader.PacketOffset > LPrevious, 'the walk moves on');
      LPrevious := LHeader.PacketOffset;
      Inc(LCount);
      Require(LCount <= ALength, 'no more packets than bytes');
    end;
  end;
  if TQuicPacketHeader.TryGetStatelessResetToken(AData, AOffset, ALength, LToken) then
    RequireSpan(LToken, TQuicPacketHeader.StatelessResetTokenLength, AOffset, AOffset + ALength,
      'reset token');
end;

procedure TQuicFuzzRunner.CheckVersionNegotiation(const AData: TBytes;
  AOffset, ALength: Int32);
var
  LPacket, LAgain: TQuicVersionNegotiationPacket;
  LBuffer: TBytes;
  LVersions: TArray<UInt32>;
  LWriter: TQuicWriter;
  LI: Int32;
begin
  if not TQuicVersionNegotiationPacket.TryParse(AData, AOffset, ALength, LPacket) then
    Exit;
  FAccepted := True;
  RequireSpan(LPacket.DcidOffset, LPacket.DcidLength, AOffset, AOffset + ALength, 'DCID');
  RequireSpan(LPacket.ScidOffset, LPacket.ScidLength, AOffset, AOffset + ALength, 'SCID');
  Require((LPacket.VersionCount > 0) and (4 * LPacket.VersionCount <= ALength), 'versions');
  LVersions := nil;
  SetLength(LVersions, LPacket.VersionCount);
  for LI := 0 to LPacket.VersionCount - 1 do
    LVersions[LI] := LPacket.Versions[LI];
  LBuffer := nil;
  SetLength(LBuffer, ALength);
  LWriter := TQuicWriter.Create(LBuffer, 0, ALength);
  Require(TQuicVersionNegotiationPacket.TryWrite(LWriter, 0,
    Copy(AData, LPacket.DcidOffset, LPacket.DcidLength),
    Copy(AData, LPacket.ScidOffset, LPacket.ScidLength), LVersions), 're-encodes');
  Require(LWriter.Position = ALength, 'the same size');
  Require(TQuicVersionNegotiationPacket.TryParse(LBuffer, 0, ALength, LAgain), 'parses again');
  Require(CompareMem(@LBuffer[1], @AData[AOffset + 1], ALength - 1), 'the same bytes');
end;

procedure TQuicFuzzRunner.CheckRetry(const AData: TBytes; AOffset, ALength: Int32);
var
  LPacket: TQuicRetryPacket;
  LBuffer: TBytes;
  LWriter: TQuicWriter;
begin
  if not TQuicRetryPacket.TryParse(AData, AOffset, ALength, LPacket) then
    Exit;
  FAccepted := True;
  RequireSpan(LPacket.DcidOffset, LPacket.DcidLength, AOffset, AOffset + ALength, 'DCID');
  RequireSpan(LPacket.ScidOffset, LPacket.ScidLength, AOffset, AOffset + ALength, 'SCID');
  RequireSpan(LPacket.TokenOffset, LPacket.TokenLength, AOffset, AOffset + ALength, 'token');
  Require(LPacket.TokenLength > 0, 'a token');
  Require(LPacket.TagOffset + TRetryIntegrity.TagLength = AOffset + ALength, 'tag');
  LBuffer := nil;
  SetLength(LBuffer, ALength);
  LWriter := TQuicWriter.Create(LBuffer, 0, ALength);
  Require(TQuicRetryPacket.TryWriteWithoutTag(LWriter, LPacket.Version, 0,
    Copy(AData, LPacket.DcidOffset, LPacket.DcidLength),
    Copy(AData, LPacket.ScidOffset, LPacket.ScidLength),
    Copy(AData, LPacket.TokenOffset, LPacket.TokenLength)), 're-encodes');
  Require(LWriter.Position = ALength - TRetryIntegrity.TagLength, 'the same size');
  Require(CompareMem(@LBuffer[1], @AData[AOffset + 1], LWriter.Position - 1), 'the same bytes');
end;

procedure TQuicFuzzRunner.CheckFrame(const AData: TBytes; const AFrame: TQuicFrame;
  AOffset, ALength: Int32; APacketType: TQuicPacketType; var AEncodedTotal: Int32);
var
  LBuffer: TBytes;
  LWriter: TQuicWriter;
  LReader: TQuicFrameReader;
  LAgain: TQuicFrame;
  LError, LSmallest, LLargest, LPrevious: UInt64;
  LSize, LEnd: Int32;
  LRanges: TAckRanges;
  LView: TQuicAckFrameView;
  LFirst: Boolean;
begin
  LEnd := AOffset + ALength;
  // a padding run starts at DataOffset and is DataLength bytes of the input
  if (AFrame.DataLength > 0) or (AFrame.DataOffset > 0) then
    RequireSpan(AFrame.DataOffset, AFrame.DataLength, AOffset, LEnd, 'data');
  if AFrame.Kind = TQuicFrameKind.NewConnectionId then
  begin
    RequireSpan(AFrame.ConnectionIdOffset, AFrame.ConnectionIdLength, AOffset, LEnd,
      'connection ID');
    RequireSpan(AFrame.ResetTokenOffset, TQuicPacketHeader.StatelessResetTokenLength, AOffset,
      LEnd, 'reset token');
  end;
  if AFrame.Kind = TQuicFrameKind.Ack then
  begin
    LView := TQuicAckFrameView.FromFrame(AData, AFrame, TQuicPacketSpace.ApplicationData,
      Below(21));
    LRanges := TAckRanges.Create(LView.RangeData, LView.RangeOffset, LEnd,
      LView.LargestAcknowledged, UInt64(LView.RangeCount));
    LFirst := True;
    LPrevious := 0;
    while LRanges.TryNext(LSmallest, LLargest) do
    begin
      Require((LSmallest <= LLargest) and (LLargest <= LView.LargestAcknowledged),
        'range order');
      Require(LFirst or (LLargest + 2 <= LPrevious), 'ranges descend with a gap');
      LFirst := False;
      LPrevious := LSmallest;
    end;
    Require(not LRanges.Failed, 'an accepted ACK walks');
  end;

  LSize := TQuicFrameWriter.EncodedSize(AData, AFrame);
  Inc(AEncodedTotal, LSize);
  Require(AEncodedTotal <= ALength, 'frames re-encode within the packet');
  LBuffer := nil;
  SetLength(LBuffer, LSize);
  LWriter := TQuicWriter.Create(LBuffer, 0, LSize);
  Require(TQuicFrameWriter.TryWrite(LWriter, AData, AFrame), 're-encodes');
  Require(LWriter.Position = LSize, 'the size is exact');
  LReader := TQuicFrameReader.Create(LBuffer, 0, LSize, APacketType);
  Require(LReader.TryNext(LAgain, LError), 'decodes again');
  Require((LAgain.Kind = AFrame.Kind) and (LAgain.StreamId = AFrame.StreamId) and
    (LAgain.ErrorCode = AFrame.ErrorCode) and (LAgain.Offset = AFrame.Offset) and
    (LAgain.Limit = AFrame.Limit) and (LAgain.FinalSize = AFrame.FinalSize) and
    (LAgain.SequenceNumber = AFrame.SequenceNumber) and
    (LAgain.RetirePriorTo = AFrame.RetirePriorTo) and
    (LAgain.CausingFrameType = AFrame.CausingFrameType) and
    (LAgain.LargestAcknowledged = AFrame.LargestAcknowledged) and
    (LAgain.AckDelay = AFrame.AckDelay) and (LAgain.AckRangeCount = AFrame.AckRangeCount) and
    (LAgain.Ect0 = AFrame.Ect0) and (LAgain.Ect1 = AFrame.Ect1) and (LAgain.Ce = AFrame.Ce) and
    (LAgain.DataLength = AFrame.DataLength) and
    (LAgain.ConnectionIdLength = AFrame.ConnectionIdLength) and
    (LAgain.Bidirectional = AFrame.Bidirectional) and (LAgain.Fin = AFrame.Fin) and
    (LAgain.HasLength = AFrame.HasLength) and (LAgain.HasEcnCounts = AFrame.HasEcnCounts) and
    (LAgain.IsApplication = AFrame.IsApplication), 'the same fields');
  if (AFrame.DataLength > 0) and (AFrame.Kind <> TQuicFrameKind.Padding) then
    Require(CompareMem(@LBuffer[LAgain.DataOffset], @AData[AFrame.DataOffset],
      AFrame.DataLength), 'the same data');
  if AFrame.Kind = TQuicFrameKind.NewConnectionId then
    Require(CompareMem(@LBuffer[LAgain.ConnectionIdOffset], @AData[AFrame.ConnectionIdOffset],
      AFrame.ConnectionIdLength) and CompareMem(@LBuffer[LAgain.ResetTokenOffset],
      @AData[AFrame.ResetTokenOffset], TQuicPacketHeader.StatelessResetTokenLength),
      'the same connection ID and token');
  if AFrame.Kind = TQuicFrameKind.Ack then
    CheckSameRanges(AData, AFrame, LEnd, LBuffer, LAgain);
  Require(not LReader.TryNext(LAgain, LError), 'one frame');
end;

procedure TQuicFuzzRunner.CheckSameRanges(const AData: TBytes; const AFrame: TQuicFrame;
  AEnd: Int32; const AAgainData: TBytes; const AAgain: TQuicFrame);
var
  LRanges, LOthers: TAckRanges;
  LSmallest, LLargest, LOtherSmallest, LOtherLargest: UInt64;
  LHas, LOtherHas: Boolean;
begin
  LRanges := TAckRanges.Create(AData, AFrame.AckRangeOffset, AEnd, AFrame.LargestAcknowledged,
    UInt64(AFrame.AckRangeCount));
  LOthers := TAckRanges.Create(AAgainData, AAgain.AckRangeOffset, System.Length(AAgainData),
    AAgain.LargestAcknowledged, UInt64(AAgain.AckRangeCount));
  repeat
    LHas := LRanges.TryNext(LSmallest, LLargest);
    LOtherHas := LOthers.TryNext(LOtherSmallest, LOtherLargest);
    Require((LHas = LOtherHas) and (LSmallest = LOtherSmallest) and
      (LLargest = LOtherLargest), 'the same ACK ranges');
  until not LHas;
end;

procedure TQuicFuzzRunner.CheckFrames(const AData: TBytes; AOffset, ALength: Int32;
  APacketType: TQuicPacketType);
var
  LReader: TQuicFrameReader;
  LFrame: TQuicFrame;
  LError: UInt64;
  LCount, LTotal: Int32;
begin
  LReader := TQuicFrameReader.Create(AData, AOffset, ALength, APacketType);
  LCount := 0;
  LTotal := 0;
  while LReader.TryNext(LFrame, LError) do
  begin
    FAccepted := True;
    Inc(LCount);
    Require(LCount <= ALength, 'no more frames than bytes');
    CheckFrame(AData, LFrame, AOffset, ALength, APacketType, LTotal);
  end;
  Require((LError = TQuicTransportErrorCodes.NoError) or
    (LError = TQuicTransportErrorCodes.FrameEncodingError) or
    (LError = TQuicTransportErrorCodes.ProtocolViolation), 'the frame error codes');
  Require((ALength > 0) or (LError = TQuicTransportErrorCodes.ProtocolViolation),
    'an empty payload');
end;

procedure TQuicFuzzRunner.CheckParameters(const AData: TBytes; AOffset, ALength: Int32;
  ASender: TQuicSide);
var
  LParameters, LAgain: TQuicTransportParameters;
  LError: UInt64;
  LEncoded, LTwice: TBytes;
begin
  if not TQuicTransportParameters.TryDecode(AData, AOffset, ALength, ASender, LParameters,
    LError) then
  begin
    Require(LError = TQuicTransportErrorCodes.TransportParameterError, 'the parameter error');
    Exit;
  end;
  Require(LError = TQuicTransportErrorCodes.NoError, 'no error');
  FAccepted := True;
  LEncoded := LParameters.Encode(ASender);
  Require(System.Length(LEncoded) <= ALength, 'parameters re-encode within the body');
  Require(TQuicTransportParameters.TryDecode(LEncoded, 0, System.Length(LEncoded), ASender,
    LAgain, LError), 'decode again');
  LTwice := LAgain.Encode(ASender);
  Require((System.Length(LTwice) = System.Length(LEncoded)) and ((System.Length(LTwice) = 0) or
    CompareMem(@LTwice[0], @LEncoded[0], System.Length(LTwice))), 'a fixed point');
  LParameters.CheckClientVersionInformation(TQuicVersions.V1);
  LParameters.CheckServerVersionInformation(TArray<UInt32>.Create(TQuicVersions.V1),
    TQuicVersions.V1, TQuicVersions.V2);
  LParameters.CheckAfterVersionNegotiation(TArray<UInt32>.Create(TQuicVersions.V1),
    TArray<UInt32>.Create(TQuicVersions.V2, TQuicVersions.V1), TQuicVersions.V1,
    TQuicVersions.V1);
end;

procedure TQuicFuzzRunner.CheckInformation(const AData: TBytes; AOffset, ALength: Int32);
var
  LInformation: TQuicVersionInformation;
  LBuffer: TBytes;
  LWriter: TQuicWriter;
begin
  if not TQuicVersionInformation.TryDecode(AData, AOffset, ALength, LInformation) then
    Exit;
  FAccepted := True;
  Require(LInformation.EncodedLength = ALength, 'the same size');
  LBuffer := nil;
  SetLength(LBuffer, ALength);
  LWriter := TQuicWriter.Create(LBuffer, 0, ALength);
  Require(LInformation.TryWrite(LWriter), 're-encodes');
  Require(CompareMem(@LBuffer[0], @AData[AOffset], ALength), 'the same bytes');
end;

{ TQuicFuzzStreams }

constructor TQuicFuzzStreams.Create;
var
  LBuilder: IQuicTransportConfigBuilder;
  LConfig: IQuicTransportConfig;
  LSide: TQuicSide;
begin
  inherited Create;
  // small limits, so that every one of them is met
  LBuilder := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LBuilder.WithConnectionWindow(4000).WithStreamWindow(1500).WithMaxStreamsBidi(4)
    .WithMaxStreamsUni(4).WithSendBufferLimit(SendBuffer);
  LConfig := LBuilder.Build;
  Pair := TSupportQuicStreams.Create(LConfig, LConfig);
  for LSide := Low(TQuicSide) to High(TQuicSide) do
  begin
    SetLength(Written[LSide], StreamIdSpace);
    SetLength(ReadCount[LSide], StreamIdSpace);
    SetLength(WasReset[LSide], StreamIdSpace);
    SetLength(WasStopped[LSide], StreamIdSpace);
  end;
end;

destructor TQuicFuzzStreams.Destroy;
begin
  Pair.Free;
  inherited Destroy;
end;

{ TQuicFuzzRunner, streams }

class function TQuicFuzzRunner.StreamByte(AWriter: TQuicSide;
  AStreamId, AOffset: UInt64): Byte;
begin
  // what one side writes at an offset of a stream is always the same
  Result := Byte((AOffset * 31 + (AOffset shr 8) + AStreamId * 7 + UInt64(Ord(AWriter)) * 101)
    and $FF);
end;

procedure TQuicFuzzRunner.CheckStreamVerdict(const AState: TQuicFuzzStreams;
  AVerdict: UInt64);
begin
  if not AState.Hostile then
    Require(AVerdict = TQuicTransportErrorCodes.NoError,
      'a frame of a manager refused with ' + UIntToStr(AVerdict))
  else
    Require((AVerdict = TQuicTransportErrorCodes.NoError) or
      (AVerdict = TQuicTransportErrorCodes.FlowControlError) or
      (AVerdict = TQuicTransportErrorCodes.StreamLimitError) or
      (AVerdict = TQuicTransportErrorCodes.StreamStateError) or
      (AVerdict = TQuicTransportErrorCodes.FinalSizeError), 'a stream error code');
end;

procedure TQuicFuzzRunner.CheckStreamFrame(const AState: TQuicFuzzStreams; ASide: TQuicSide;
  const AFrame: TSupportQuicStreamFrame; ARoom: Int32);
var
  LI: Int32;
begin
  Require(TQuicFrameWriter.EncodedSize(AFrame.Data, AFrame.Frame) <= ARoom,
    'a frame within its room');
  // the peer holds the limits; here the data must be what the side wrote
  if (AFrame.Frame.Kind <> TQuicFrameKind.Stream) or
    (AFrame.Frame.StreamId >= TQuicFuzzStreams.StreamIdSpace) then
    Exit;
  Require(AFrame.Frame.Offset + UInt64(AFrame.Frame.DataLength) <=
    AState.Written[ASide][Int32(AFrame.Frame.StreamId)], 'only what was written');
  for LI := 0 to AFrame.Frame.DataLength - 1 do
    Require(AFrame.Data[LI] = StreamByte(ASide, AFrame.Frame.StreamId,
      AFrame.Frame.Offset + UInt64(LI)), 'the bytes written');
end;

function TQuicFuzzRunner.ReadStream(const AState: TQuicFuzzStreams; ASide: TQuicSide;
  AId: UInt64; ALength: Int32): Int32;
var
  LBuffer: TBytes;
  LAt: UInt64;
  LI: Int32;
  LFinished: Boolean;
begin
  LBuffer := nil;
  SetLength(LBuffer, ALength);
  Result := AState.Pair.Manager(ASide).Read(AId, LBuffer, 0, ALength, LFinished);
  Require((Result >= 0) and (Result <= ALength), 'a read within bounds');
  LAt := AState.ReadCount[ASide][Int32(AId)];
  for LI := 0 to Result - 1 do
    Require(LBuffer[LI] = StreamByte(ASide.Peer, AId, LAt + UInt64(LI)),
      'read in order what was written');
  Inc(AState.ReadCount[ASide][Int32(AId)], UInt64(Result));
  Require(AState.Hostile or (AState.ReadCount[ASide][Int32(AId)] <=
    AState.Written[ASide.Peer][Int32(AId)]), 'no more than was written');
  FAccepted := FAccepted or (Result > 0);
end;

procedure TQuicFuzzRunner.StreamCall(const AState: TQuicFuzzStreams; ASide: TQuicSide;
  AOperation: Int32; const AData: TBytes; var AAt: Int32; AEnd: Int32);
var
  LManager: TStreamManager;
  LBuffer: TBytes;
  LId, LAt: UInt64;
  LFirst, LSecond, LI, LCount: Int32;
begin
  // the parameters of a call: the stream and a value
  LFirst := 0;
  LSecond := 0;
  if AAt < AEnd then
    LFirst := AData[AAt];
  if AAt + 1 < AEnd then
    LSecond := AData[AAt + 1];
  Inc(AAt, 2);
  if System.Length(AState.Known[ASide]) = 0 then
    Exit;
  LId := AState.Known[ASide][LFirst mod System.Length(AState.Known[ASide])];
  if LId >= TQuicFuzzStreams.StreamIdSpace then
    Exit;
  LManager := AState.Pair.Manager(ASide);
  try
    case AOperation of
      2:
        begin
          LCount := LSecond * 8;
          LBuffer := nil;
          SetLength(LBuffer, LCount);
          LAt := AState.Written[ASide][Int32(LId)];
          for LI := 0 to LCount - 1 do
            LBuffer[LI] := StreamByte(ASide, LId, LAt + UInt64(LI));
          LCount := LManager.Write(LId, LBuffer, 0, LCount);
          Inc(AState.Written[ASide][Int32(LId)], UInt64(LCount));
        end;
      3:
        LManager.Finish(LId);
      4:
        begin
          LManager.Reset(LId, UInt64(LSecond));
          AState.WasReset[ASide][Int32(LId)] := True;
        end;
      5:
        begin
          LManager.StopSending(LId, UInt64(LSecond));
          AState.WasStopped[ASide][Int32(LId)] := True;
        end;
      6:
        ReadStream(AState, ASide, LId, LSecond * 8);
      7:
        LManager.SetPriority(LId, LSecond mod 8, (LSecond and 8) <> 0);
    end;
  except
    // a call on the wrong direction, or after the stream was ended by the application
    on EQuicInvalidOperationException do
      ;
  end;
end;

function TQuicFuzzRunner.HostileFrame(const AState: TQuicFuzzStreams; ASide: TQuicSide;
  const AData: TBytes; var AAt: Int32; AEnd: Int32): Boolean;
const
  Kinds: array[0..8] of TQuicFrameKind = (TQuicFrameKind.Stream, TQuicFrameKind.ResetStream,
    TQuicFrameKind.StopSending, TQuicFrameKind.MaxData, TQuicFrameKind.MaxStreamData,
    TQuicFrameKind.MaxStreams, TQuicFrameKind.DataBlocked, TQuicFrameKind.StreamDataBlocked,
    TQuicFrameKind.StreamsBlocked);
var
  LBytes: array[0..5] of Byte;
  LFrame: TQuicFrame;
  LBuffer: TBytes;
  LVerdict: UInt64;
  LI: Int32;
begin
  for LI := 0 to High(LBytes) do
  begin
    LBytes[LI] := 0;
    if AAt < AEnd then
      LBytes[LI] := AData[AAt];
    Inc(AAt);
  end;
  LFrame := TSupportQuicStreams.Frame(Kinds[LBytes[0] mod System.Length(Kinds)], LBytes[1]);
  LFrame.Offset := (UInt64(LBytes[2]) shl 8) or LBytes[3];
  // now and then values at the edges of the encodings
  if (LBytes[0] and $80) <> 0 then
  begin
    if (LBytes[0] and $40) <> 0 then
      LFrame.StreamId := TQuicVarInt.MaxValue - LBytes[1]
    else
      LFrame.Offset := TQuicVarInt.MaxValue - LFrame.Offset - 255;
  end;
  LFrame.DataLength := LBytes[4];
  LFrame.Fin := (LBytes[5] and 1) <> 0;
  LFrame.Bidirectional := (LBytes[5] and 2) <> 0;
  LFrame.Limit := LFrame.Offset;
  if (LFrame.Kind in [TQuicFrameKind.MaxStreams, TQuicFrameKind.StreamsBlocked]) and
    (LFrame.Limit > (UInt64(1) shl 60)) then
    LFrame.Limit := UInt64(1) shl 60;
  LFrame.FinalSize := LFrame.Offset;
  LFrame.ErrorCode := LBytes[5];
  LBuffer := nil;
  SetLength(LBuffer, LFrame.DataLength);
  for LI := 0 to LFrame.DataLength - 1 do
    LBuffer[LI] := StreamByte(ASide.Peer, LFrame.StreamId,
      LFrame.Offset + UInt64(LI));
  AState.Hostile := True;
  LVerdict := AState.Pair.Manager(ASide).Receive(LBuffer, LFrame);
  CheckStreamVerdict(AState, LVerdict);
  // an error closes the connection
  Result := LVerdict = TQuicTransportErrorCodes.NoError;
end;

procedure TQuicFuzzRunner.CheckStreamsSettle(const AState: TQuicFuzzStreams);
var
  LManager: TStreamManager;
  LSide, LPeer: TQuicSide;
  LDirection: TQuicStreamDirection;
  LFrame: TSupportQuicStreamFrame;
  LEvent: TQuicConnectionEvent;
  LData: TBytes;
  LId: UInt64;
  LRound, LI: Int32;
  LMoved: Boolean;
begin
  // both applications now accept, finish and read everything, and nothing is lost
  LRound := 0;
  repeat
    LMoved := False;
    for LSide := Low(TQuicSide) to High(TQuicSide) do
    begin
      LManager := AState.Pair.Manager(LSide);
      for LDirection := Low(TQuicStreamDirection) to High(TQuicStreamDirection) do
        while LManager.TryAccept(LDirection, LId) do
        begin
          SetLength(AState.Known[LSide], System.Length(AState.Known[LSide]) + 1);
          AState.Known[LSide][High(AState.Known[LSide])] := LId;
          LMoved := True;
        end;
      for LI := 0 to System.Length(AState.Known[LSide]) - 1 do
      begin
        LId := AState.Known[LSide][LI];
        try
          LManager.Finish(LId);
        except
          // a stream this side only receives
          on EQuicInvalidOperationException do
            ;
        end;
        if LId >= TQuicFuzzStreams.StreamIdSpace then
          Continue;
        try
          while ReadStream(AState, LSide, LId, 4096) > 0 do
            LMoved := True;
        except
          // a stream this side only sends
          on EQuicInvalidOperationException do
            ;
        end;
      end;
      LEvent := Default(TQuicConnectionEvent);
      while LManager.TryNextEvent(LEvent) do
        LEvent := Default(TQuicConnectionEvent);
    end;
    for LSide := Low(TQuicSide) to High(TQuicSide) do
    begin
      LManager := AState.Pair.Manager(LSide);
      while LManager.TryNextFrame(1200, LFrame.Frame, LData, LFrame.Sent) do
      begin
        LFrame.Data := nil;
        if LFrame.Frame.Kind = TQuicFrameKind.Stream then
        begin
          LFrame.Data := Copy(LData, LFrame.Frame.DataOffset, LFrame.Frame.DataLength);
          LFrame.Frame.DataOffset := 0;
        end;
        CheckStreamFrame(AState, LSide, LFrame, 1200);
        SetLength(AState.Flight[LSide], System.Length(AState.Flight[LSide]) + 1);
        AState.Flight[LSide][High(AState.Flight[LSide])] := LFrame;
      end;
      for LI := 0 to System.Length(AState.Flight[LSide]) - 1 do
      begin
        CheckStreamVerdict(AState, AState.Pair.Deliver(LSide, AState.Flight[LSide][LI]));
        LManager.OnAcked(AState.Flight[LSide][LI].Sent);
        LMoved := True;
      end;
      AState.Flight[LSide] := nil;
    end;
    Inc(LRound);
    Require(LRound <= TQuicFuzzStreams.SettleRounds, 'the exchange ends');
  until not LMoved;
  for LSide := Low(TQuicSide) to High(TQuicSide) do
  begin
    LManager := AState.Pair.Manager(LSide);
    LPeer := LSide.Peer;
    Require(LManager.StreamCount = 0, 'every stream closes');
    Require(LManager.BufferedBytes = 0, 'nothing stays buffered');
    for LI := 0 to TQuicFuzzStreams.StreamIdSpace - 1 do
      Require(AState.WasReset[LPeer][LI] or AState.WasStopped[LSide][LI] or
        (AState.ReadCount[LSide][LI] = AState.Written[LPeer][LI]), 'all that was written arrives');
  end;
end;

procedure TQuicFuzzRunner.CheckStreams(const AData: TBytes; AOffset, ALength: Int32);
var
  LState: TQuicFuzzStreams;
  LManager: TStreamManager;
  LSide: TQuicSide;
  LDirection: TQuicStreamDirection;
  LFrame: TSupportQuicStreamFrame;
  LData: TBytes;
  LEvent: TQuicConnectionEvent;
  LAt, LEnd, LOperation, LFirst, LSecond, LI, LCount, LIndex, LRoom: Int32;
  LId, LVerdict: UInt64;
  LAccepted: Boolean;
begin
  LState := TQuicFuzzStreams.Create;
  try
    LAt := AOffset;
    LEnd := AOffset + ALength;
    while LAt < LEnd do
    begin
      // the operation, and in its top bit the side
      LSide := TQuicSide(AData[LAt] shr 7);
      LOperation := (AData[LAt] and $7F) mod 14;
      Inc(LAt);
      LManager := LState.Pair.Manager(LSide);
      case LOperation of
        0, 1:
          begin
            LDirection := TQuicStreamDirection.Bidirectional;
            if (LAt < LEnd) and ((AData[LAt] and 1) <> 0) then
              LDirection := TQuicStreamDirection.Unidirectional;
            Inc(LAt);
            if LOperation = 0 then
              LAccepted := LManager.TryOpen(LDirection, LId)
            else
              LAccepted := LManager.TryAccept(LDirection, LId);
            if LAccepted then
            begin
              SetLength(LState.Known[LSide], System.Length(LState.Known[LSide]) + 1);
              LState.Known[LSide][High(LState.Known[LSide])] := LId;
            end;
          end;
        2 .. 7:
          StreamCall(LState, LSide, LOperation, AData, LAt, LEnd);
        8:
          begin
            if LAt < LEnd then
              LManager.SetMaxConcurrent(TQuicStreamDirection(AData[LAt] and 1),
                UInt64(AData[LAt] shr 5));
            Inc(LAt);
          end;
        9:
          begin
            LFirst := 0;
            LSecond := 255;
            if LAt < LEnd then
              LFirst := AData[LAt] and 7;
            if LAt + 1 < LEnd then
              LSecond := AData[LAt + 1];
            Inc(LAt, 2);
            LRoom := 30 + LSecond * 4;
            for LI := 0 to LFirst do
            begin
              if not LManager.TryNextFrame(LRoom, LFrame.Frame, LData, LFrame.Sent) then
                Break;
              LFrame.Data := nil;
              if LFrame.Frame.Kind = TQuicFrameKind.Stream then
              begin
                LFrame.Data := Copy(LData, LFrame.Frame.DataOffset, LFrame.Frame.DataLength);
                LFrame.Frame.DataOffset := 0;
              end;
              CheckStreamFrame(LState, LSide, LFrame, LRoom);
              // the oldest gives way
              if System.Length(LState.Flight[LSide]) >= 64 then
              begin
                LManager.OnLost(LState.Flight[LSide][0].Sent);
                for LIndex := 1 to High(LState.Flight[LSide]) do
                  LState.Flight[LSide][LIndex - 1] := LState.Flight[LSide][LIndex];
                SetLength(LState.Flight[LSide], System.Length(LState.Flight[LSide]) - 1);
              end;
              SetLength(LState.Flight[LSide], System.Length(LState.Flight[LSide]) + 1);
              LState.Flight[LSide][High(LState.Flight[LSide])] := LFrame;
            end;
          end;
        10, 11:
          begin
            LFirst := 0;
            LSecond := 1;
            if LAt < LEnd then
              LFirst := AData[LAt];
            if LAt + 1 < LEnd then
              LSecond := AData[LAt + 1];
            Inc(LAt, 2);
            LCount := System.Length(LState.Flight[LSide]);
            if LCount = 0 then
              Continue;
            LIndex := LFirst mod LCount;
            LFrame := LState.Flight[LSide][LIndex];
            if LOperation = 10 then
            begin
              LVerdict := LState.Pair.Deliver(LSide, LFrame);
              CheckStreamVerdict(LState, LVerdict);
              if LVerdict <> TQuicTransportErrorCodes.NoError then
                Break;
              FAccepted := True;
              // kept to arrive again
              if (LSecond and 1) = 0 then
                Continue;
              LManager.OnAcked(LFrame.Sent);
            end
            else
              LManager.OnLost(LFrame.Sent);
            for LI := LIndex + 1 to LCount - 1 do
              LState.Flight[LSide][LI - 1] := LState.Flight[LSide][LI];
            SetLength(LState.Flight[LSide], LCount - 1);
          end;
        12:
          begin
            LCount := 0;
            LEvent := Default(TQuicConnectionEvent);
            while LManager.TryNextEvent(LEvent) do
            begin
              Inc(LCount);
              Require(LCount <= 4 * TQuicFuzzStreams.StreamIdSpace, 'the events end');
              LEvent := Default(TQuicConnectionEvent);
            end;
          end;
      else
        if not HostileFrame(LState, LSide, AData, LAt, LEnd) then
          Break;
      end;
      for LSide := Low(TQuicSide) to High(TQuicSide) do
      begin
        LManager := LState.Pair.Manager(LSide);
        Require(LManager.BufferedBytes <= TQuicFuzzStreams.SendBuffer,
          'the send buffer bound');
        // four of each direction from the peer, and what this side opened or was allowed
        Require(LManager.StreamCount <= 64, 'the streams held');
      end;
    end;
    // a hostile frame may leave a stream that never ends
    if not LState.Hostile then
      CheckStreamsSettle(LState);
  finally
    LState.Free;
  end;
end;

class function TQuicFuzzRunner.NewConnectionPair: TSupportQuicPair;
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

procedure TQuicFuzzRunner.AddConnectionSeeds;
var
  LPair: TSupportQuicPair;
  LSent: TSupportQuicSent;
  LInput: TBytes;
  LI, LStage, LAt: Int32;
begin
  // the datagrams of a handshake and what follows, each after the stages that precede it. An
  // input is one byte, the stage and the receiving side, then the datagram
  LPair := NewConnectionPair;
  try
    LPair.Connect;
    LStage := 0;
    LAt := 0;
    while LStage < ConnectionStages do
    begin
      if LStage = 3 then
      begin
        LPair.Client.Ping;
        LPair.Server.Ping;
      end;
      LPair.Step;
      for LI := LAt to LPair.SentCount - 1 do
      begin
        LSent := LPair.Sent(LI);
        LInput := nil;
        SetLength(LInput, 1 + System.Length(LSent.Data));
        LInput[0] := Byte(LStage or (Ord(LSent.Towards) shl 3));
        Move(LSent.Data[0], LInput[1], System.Length(LSent.Data));
        SetLength(FSeeds[TTarget.Connection], System.Length(FSeeds[TTarget.Connection]) + 1);
        FSeeds[TTarget.Connection][High(FSeeds[TTarget.Connection])] := LInput;
      end;
      LAt := LPair.SentCount;
      Inc(LStage);
    end;
  finally
    LPair.Free;
  end;
end;

procedure TQuicFuzzRunner.CheckRecords(AOutputs: TSupportQuicQlogOutputs);
var
  LRecords: TArray<string>;
  LI, LJ: Int32;
begin
  for LI := 0 to AOutputs.Count - 1 do
  begin
    LRecords := AOutputs.Output(LI).Records;
    for LJ := 0 to System.Length(LRecords) - 1 do
      Require(TSupportQuicJson.IsValid(LRecords[LJ]), 'a qlog record that is no JSON');
  end;
end;

procedure TQuicFuzzRunner.AddQlogSeeds;
var
  LI, LCount: Int32;
  LType: Byte;
begin
  // the frame seeds in each kind of packet. An input is one byte, then frames or parameters
  LCount := 0;
  SetLength(FSeeds[TTarget.Qlog], System.Length(FSeeds[TTarget.Frames]));
  for LI := 0 to System.Length(FSeeds[TTarget.Frames]) - 1 do
  begin
    LType := Byte(LI and 7);
    FSeeds[TTarget.Qlog][LCount] := TArrayUtilities.Concat(TBytes.Create(LType),
      FSeeds[TTarget.Frames][LI]);
    Inc(LCount);
  end;
  for LI := 0 to System.Length(FSeeds[TTarget.Parameters]) - 1 do
  begin
    SetLength(FSeeds[TTarget.Qlog], LCount + 1);
    FSeeds[TTarget.Qlog][LCount] := TArrayUtilities.Concat(TBytes.Create(Byte(8 or (LI and 4))),
      FSeeds[TTarget.Parameters][LI]);
    Inc(LCount);
  end;
end;

procedure TQuicFuzzRunner.CheckQlog(const AData: TBytes; AOffset, ALength: Int32);
const
  Types: array[0..3] of TQuicPacketType = (TQuicPacketType.Initial, TQuicPacketType.ZeroRtt,
    TQuicPacketType.Handshake, TQuicPacketType.OneRtt);
var
  LOutputs: IQlogOutputFactory;
  LWritten: TSupportQuicQlogOutputs;
  LWriter: IQuicTraceSink;
  LEvent: TQuicTraceEvent;
  LCount: Int32;
begin
  if ALength < 1 then
    Exit;
  LOutputs := TSupportQuicQlogOutputs.Create;
  LWritten := LOutputs as TSupportQuicQlogOutputs;
  LWriter := TQlogWriter.Create(LOutputs);
  LEvent := Default(TQuicTraceEvent);
  LEvent.Kind := TQuicTraceEventKind.ConnectionStarted;
  LWriter.Write(LEvent);

  LEvent.Packet := AData;
  if (AData[AOffset] and 8) <> 0 then
  begin
    // transport parameters, of this endpoint or the peer
    LEvent.Kind := TQuicTraceEventKind.ParametersSet;
    LEvent.Local := (AData[AOffset] and 4) <> 0;
    LEvent.PacketOffset := AOffset + 1;
    LEvent.PayloadLength := ALength - 1;
  end
  else
  begin
    // a packet in the clear, whose header is the byte before its frames
    if (AData[AOffset] and 4) <> 0 then
      LEvent.Kind := TQuicTraceEventKind.PacketReceived
    else
      LEvent.Kind := TQuicTraceEventKind.PacketSent;
    LEvent.PacketType := Types[AData[AOffset] and 3];
    LEvent.HasPacketType := True;
    LEvent.Space := TQuicPacketSpace.ApplicationData;
    LEvent.PacketOffset := AOffset;
    LEvent.HeaderLength := 1;
    LEvent.PayloadLength := ALength - 1;
    LEvent.Size := ALength;
  end;
  LWriter.Write(LEvent);

  // the writer ends its trace on a fault, so it must still write the next event
  LCount := System.Length(LWritten.Output(0).Records);
  LEvent := Default(TQuicTraceEvent);
  LEvent.Kind := TQuicTraceEventKind.StateChanged;
  LEvent.State := TQuicConnectionState.Established;
  LWriter.Write(LEvent);
  Require(System.Length(LWritten.Output(0).Records) = LCount + 1, 'the qlog writer stopped');
  FAccepted := FAccepted or (LCount > 2);
  CheckRecords(LWritten);
end;

procedure TQuicFuzzRunner.CheckConnection(const AData: TBytes; AOffset, ALength: Int32);
var
  LPair: TSupportQuicPair;
  LDatagram: TBytes;
  LSide: TQuicSide;
  LError: TQuicConnectionError;
  LStage, LI: Int32;
  LOutputs: IQlogOutputFactory;
begin
  if ALength < 1 then
    Exit;
  LStage := (AData[AOffset] and 7) mod ConnectionStages;
  if (AData[AOffset] and 8) = 0 then
    LSide := TQuicSide.Client
  else
    LSide := TQuicSide.Server;
  LDatagram := Copy(AData, AOffset + 1, ALength - 1);
  LOutputs := TSupportQuicQlogOutputs.Create;
  LPair := NewConnectionPair;
  try
    // each side writes qlog too, of whatever the peer sends
    LPair.Recorder(TQuicSide.Client).Forward := TQlogWriter.Create(LOutputs);
    LPair.Recorder(TQuicSide.Server).Forward := TQlogWriter.Create(LOutputs);
    LPair.Connect;
    for LI := 1 to LStage do
      LPair.Step;
    LPair.Deliver(LSide, LDatagram);
    LPair.Deliver(LSide, LDatagram);
    // the connections carry on after it
    LPair.RunFor(200000);
    for LI := 0 to LPair.SentCount - 1 do
      // path MTU discovery probes up to the payload of an Ethernet link
      Require(System.Length(LPair.Sent(LI).Data) <= TQuicPathMtuSettings.EthernetIpv4Payload,
        'a datagram above the Ethernet payload');
    if (LPair.Server <> nil) and (LPair.Recorder(TQuicSide.Server).CountOf(
      TQuicTraceEventKind.PacketReceived, TQuicPacketSpace.Handshake) = 0) then
      Require(LPair.BytesFromServer <= 3 * LPair.BytesToServer, 'the amplification limit');
    for LSide := Low(TQuicSide) to High(TQuicSide) do
    begin
      if LPair.Connection(LSide) = nil then
        Continue;
      FAccepted := FAccepted or
        (LPair.Recorder(LSide).Count(TQuicTraceEventKind.PacketReceived) > 0);
      LError := LPair.Connection(LSide).Error;
      if LError.Kind = TQuicConnectionErrorKind.TransportLocal then
        // internal_error would be a fault turned into a close
        Require((LError.Code <> TQuicTransportErrorCodes.InternalError) and
          ((LError.Code <= TQuicTransportErrorCodes.VersionNegotiationError) or
          ((LError.Code >= TQuicTransportErrorCodes.CryptoErrorBase) and
          (LError.Code <= TQuicTransportErrorCodes.CryptoErrorLast))),
          'the transport error code ' + UIntToStr(LError.Code));
    end;
    CheckRecords(LOutputs as TSupportQuicQlogOutputs);
  finally
    LPair.Free;
  end;
end;

procedure TQuicFuzzRunner.BuildEndpointConfigs;
var
  LCrypto: IQuicCryptoProvider;
  LEndpoint: IQuicEndpointConfigBuilder;
  LClient: IQuicClientConfigBuilder;
  LServer: IQuicServerConfigBuilder;
  LClientTls: IQuicTlsClientFactory;
  LServerTls: IQuicTlsServerFactory;
  LClock: IQuicWallClock;
  LLimits: TQuicIncomingBufferLimits;
  LRetry: Boolean;
begin
  LCrypto := TMockQuicCryptoProvider.Create as IQuicCryptoProvider;
  LClientTls := TMockQuicTlsClientFactory.Create as IQuicTlsClientFactory;
  LServerTls := TMockQuicTlsServerFactory.Create as IQuicTlsServerFactory;
  LClock := TMockQuicWallClock.Create(UInt64(1700000000000)) as IQuicWallClock;
  LEndpoint := TQuicEndpointConfigBuilder.Create(LCrypto) as IQuicEndpointConfigBuilder;
  LEndpoint.WithWallClock(LClock);
  FEndpointConfig := LEndpoint.Build;
  LClient := TQuicClientConfigBuilder.Create(LClientTls) as IQuicClientConfigBuilder;
  FClientConfig := LClient.Build;
  LLimits.PerIncoming := 3000;
  // as many first Initials as incomings fill it exactly, each its 1200 bytes and the charge
  LLimits.Total := EndpointMaxIncoming * (1200 + TQuicIncomingBufferLimits.HeldDatagramCharge);
  for LRetry := False to True do
  begin
    LServer := TQuicServerConfigBuilder.Create(LServerTls)
      as IQuicServerConfigBuilder;
    LServer.WithRetryRequired(LRetry).WithMaxIncoming(EndpointMaxIncoming)
      .WithIncomingBufferLimits(LLimits);
    FServerConfigs[LRetry] := LServer.Build;
  end;
end;

class function TQuicFuzzRunner.Address(APort: UInt16): TQuicAddress;
begin
  Result := Default(TQuicAddress);
  Result.Family := TQuicAddressFamily.IPv4;
  Result.Port := APort;
end;

class procedure TQuicFuzzRunner.AppendStep(var AInput: TBytes; AOperation: Byte;
  const ADatagram: TBytes);
var
  LAt, LLength: Int32;
begin
  LAt := System.Length(AInput);
  LLength := System.Length(ADatagram);
  SetLength(AInput, LAt + 3 + LLength);
  AInput[LAt] := AOperation;
  AInput[LAt + 1] := Byte(LLength shr 8);
  AInput[LAt + 2] := Byte(LLength);
  if LLength > 0 then
    Move(ADatagram[0], AInput[LAt + 3], LLength);
end;

procedure TQuicFuzzRunner.AddEndpointSeed(const AInput: TBytes);
begin
  if System.Length(AInput) > MaxInputLength then
    Exit;
  SetLength(FSeeds[TTarget.Endpoint], System.Length(FSeeds[TTarget.Endpoint]) + 1);
  FSeeds[TTarget.Endpoint][High(FSeeds[TTarget.Endpoint])] := Copy(AInput);
end;

procedure TQuicFuzzRunner.AddEndpointSeeds;
var
  LUnnamed: TQuicAddress;
  LClient, LServer: IQuicEndpoint;
  LRole: IQuicServerEndpoint;
  LConnection, LAccepted: IQuicConnectionIo;
  LHandle, LServerHandle: TQuicConnectionHandle;
  LBuffer, LResponse, LData, LFirst, LInput, LSequence: TBytes;
  LTransmit: TQuicTransmit;
  LInfo: TQuicDatagramInfo;
  LRoute: TQuicDatagramRoute;
  LNow: TQuicInstant;
  LRetry: Boolean;
  LRound: Int32;
  LOperation: Byte;
begin
  // the client's datagrams of a handshake, with and without a Retry, each alone and as the
  // sequence they came in. An input is a flags byte, then steps of an operation, a two byte
  // length and a datagram
  LFirst := nil;
  for LRetry := False to True do
  begin
    LClient := TQuicEndpoint.Open(FEndpointConfig);
    LServer := TQuicEndpoint.Open(FEndpointConfig, FServerConfigs[LRetry]);
    Supports(LServer, IQuicServerEndpoint, LRole);
    // the datagrams of this harness name no local address
    LUnnamed := Default(TQuicAddress);
    LConnection := LClient.Connect(0, FClientConfig, LUnnamed, Address(4433), 'localhost',
      LHandle);
    LAccepted := nil;
    SetLength(LBuffer, 1200);
    SetLength(LResponse, 1200);
    LSequence := nil;
    SetLength(LSequence, 1);
    LSequence[0] := Ord(LRetry);
    LNow := 0;
    for LRound := 1 to 6 do
    begin
      Inc(LNow, 1000);
      while LConnection.PollTransmit(LNow, 1, LBuffer, 0, 1200, LTransmit) do
      begin
        LData := Copy(LBuffer, 0, LTransmit.Size);
        if LFirst = nil then
          LFirst := Copy(LData);
        LInput := nil;
        SetLength(LInput, 1);
        LInput[0] := Ord(LRetry);
        AppendStep(LInput, 0, LData);
        AddEndpointSeed(LInput);
        AppendStep(LSequence, 0, LData);
        LInfo := Default(TQuicDatagramInfo);
        LInfo.Remote := Address(50000);
        LServer.HandleDatagram(LNow, LInfo, LData, 0, System.Length(LData), LResponse,
          LRoute);
        case LRoute.Kind of
          TQuicDatagramRouteKind.NewConnection:
            LAccepted := LRole.Accept(LNow, LRoute.Incoming, LServerHandle);
          TQuicDatagramRouteKind.ToConnection:
            if LAccepted <> nil then
              LAccepted.HandleDatagram(LNow, LRoute.Datagram);
          TQuicDatagramRouteKind.Respond:
            begin
              LData := Copy(LResponse, 0, LRoute.Response.Size);
              LInfo.Remote := Address(4433);
              LClient.HandleDatagram(LNow, LInfo, LData, 0, System.Length(LData), LResponse,
                LRoute);
              if LRoute.Kind = TQuicDatagramRouteKind.ToConnection then
                LConnection.HandleDatagram(LNow, LRoute.Datagram);
            end;
        end;
      end;
      if LAccepted <> nil then
        while LAccepted.PollTransmit(LNow, 1, LBuffer, 0, 1200, LTransmit) do
        begin
          LData := Copy(LBuffer, 0, LTransmit.Size);
          LInfo := Default(TQuicDatagramInfo);
          LInfo.Remote := Address(4433);
          LClient.HandleDatagram(LNow, LInfo, LData, 0, System.Length(LData), LResponse,
            LRoute);
          if LRoute.Kind = TQuicDatagramRouteKind.ToConnection then
            LConnection.HandleDatagram(LNow, LRoute.Datagram);
        end;
    end;
    AddEndpointSeed(LSequence);
  end;

  // the first Initial under each decision, then repeated
  for LOperation := 0 to 5 do
  begin
    LInput := nil;
    SetLength(LInput, 1);
    AppendStep(LInput, LOperation, LFirst);
    AppendStep(LInput, LOperation, LFirst);
    AddEndpointSeed(LInput);
  end;
  // what draws a stateless reset and a Version Negotiation
  LInput := nil;
  SetLength(LInput, 1);
  LData := nil;
  SetLength(LData, 60);
  LData[0] := $41;
  AppendStep(LInput, 0, LData);
  LData := Copy(LFirst);
  LData[1] := $1A;
  AppendStep(LInput, 0, LData);
  AddEndpointSeed(LInput);
end;

procedure TQuicFuzzRunner.CheckEndpoint(const AData: TBytes; AOffset, ALength: Int32);
var
  LServer: IQuicEndpoint;
  LRole: IQuicServerEndpoint;
  LConnections: array[0..EndpointMaxHandles - 1] of IQuicConnectionIo;
  LHeld: array[0..EndpointMaxSteps - 1] of IQuicIncoming;
  LHandle: TQuicConnectionHandle;
  LConnection: IQuicConnectionIo;
  LInfo: TQuicDatagramInfo;
  LRoute: TQuicDatagramRoute;
  LDatagram, LResponse, LBuffer: TBytes;
  LTransmit: TQuicTransmit;
  LEvent: TQuicEndpointEvent;
  LReply: TQuicEndpointReply;
  LError: TQuicConnectionError;
  LNow, LDeadline: TQuicInstant;
  LAt, LLength, LStep, LHeldCount, LI, LSent: Int32;
  LOperation: Byte;
begin
  if ALength < 1 then
    Exit;
  LServer := TQuicEndpoint.Open(FEndpointConfig,
    FServerConfigs[(AData[AOffset] and 1) <> 0]);
  Supports(LServer, IQuicServerEndpoint, LRole);
  SetLength(LResponse, 1200);
  SetLength(LBuffer, 1200);
  LHeldCount := 0;
  LNow := 1000;
  LAt := AOffset + 1;
  LStep := 0;
  while (LAt + 3 <= AOffset + ALength) and (LStep < EndpointMaxSteps) do
  begin
    Inc(LStep);
    LOperation := AData[LAt];
    LLength := (Int32(AData[LAt + 1]) shl 8) or AData[LAt + 2];
    Inc(LAt, 3);
    if LLength > AOffset + ALength - LAt then
      LLength := AOffset + ALength - LAt;
    LDatagram := Copy(AData, LAt, LLength);
    Inc(LAt, LLength);
    // up to 1.5 s between datagrams, so that timers run
    Inc(LNow, 1000 + UInt64(LOperation shr 4) * 100000);
    LInfo := Default(TQuicDatagramInfo);
    LInfo.Remote := Address(50000 + ((LOperation shr 3) and 1));
    LServer.HandleDatagram(LNow, LInfo, LDatagram, 0, LLength, LResponse, LRoute);
    case LRoute.Kind of
      TQuicDatagramRouteKind.Respond:
        // no response is as large as what drew it
        Require((LRoute.Response.Size > 0) and (LRoute.Response.Size < LLength),
          'the response size');
      TQuicDatagramRouteKind.ToConnection:
        begin
          Require((LRoute.Handle < EndpointMaxHandles) and
            (LConnections[LRoute.Handle] <> nil), 'a route to no connection');
          FAccepted := True;
          LConnections[LRoute.Handle].HandleDatagram(LNow, LRoute.Datagram);
        end;
      TQuicDatagramRouteKind.NewConnection:
        begin
          FAccepted := True;
          case LOperation and 7 of
            1:
              LRole.Refuse(LNow, LRoute.Incoming, LResponse, LTransmit);
            2:
              LRole.Retry(LNow, LRoute.Incoming, LResponse, LTransmit);
            3:
              LRole.Ignore(LRoute.Incoming);
            4:
              begin
                LHeld[LHeldCount] := LRoute.Incoming;
                Inc(LHeldCount);
              end;
            5:
              // released undecided
              ;
          else
            begin
              LConnection := LRole.Accept(LNow, LRoute.Incoming, LHandle);
              Require((LHandle < EndpointMaxHandles) and (LConnections[LHandle] = nil),
                'a handle in use');
              LConnections[LHandle] := LConnection;
            end;
          end;
          // every held one is still undecided, and this one was too
          Require(LHeldCount <= EndpointMaxIncoming, 'more incomings than the limit');
        end;
    end;
    LRoute := Default(TQuicDatagramRoute);
    for LI := 0 to EndpointMaxHandles - 1 do
    begin
      LConnection := LConnections[LI];
      if LConnection = nil then
        Continue;
      if LConnection.NextTimeout(LDeadline) and (LDeadline <= LNow) then
        LConnection.HandleTimeout(LNow);
      LSent := 0;
      while (LSent < 8) and LConnection.PollTransmit(LNow, 1, LBuffer, 0, 1200, LTransmit) do
      begin
        Inc(LSent);
        Require(LTransmit.Size <= 1200, 'a datagram above 1200 bytes');
      end;
      while LConnection.TryNextEndpointEvent(LEvent) do
      begin
        LServer.HandleConnectionEvent(TQuicConnectionHandle(LI), LEvent, LReply);
        if System.Length(LReply.ConnectionIds) > 0 then
          LConnection.HandleEndpointReply(LReply);
        if LEvent.Kind = TQuicEndpointEventKind.Drained then
        begin
          LConnections[LI] := nil;
          Break;
        end;
      end;
    end;
  end;
  for LI := 0 to EndpointMaxHandles - 1 do
    if LConnections[LI] <> nil then
    begin
      LError := LConnections[LI].Error;
      if LError.Kind = TQuicConnectionErrorKind.TransportLocal then
        // internal_error would be a fault turned into a close
        Require(LError.Code <> TQuicTransportErrorCodes.InternalError, 'an internal error');
    end;
  for LI := 0 to LHeldCount - 1 do
  begin
    LRole.Ignore(LHeld[LI]);
    LHeld[LI] := nil;
  end;
  LRoute := Default(TQuicDatagramRoute);
  CheckNothingLeaked(LServer, LRole, (AData[AOffset] and 1) <> 0, LNow);
end;

class function TQuicFuzzRunner.FreshInitial(const ADcid, AToken: TBytes): TBytes;
var
  LWriter: TQuicWriter;
  LLength: Int32;
begin
  Result := nil;
  SetLength(Result, 1200);
  LWriter := TQuicWriter.Create(Result, 0, 1200);
  LWriter.TryWriteUInt8($C0);
  LWriter.TryWriteUInt32(TQuicVersions.V1);
  LWriter.TryWriteUInt8(Byte(System.Length(ADcid)));
  LWriter.TryWriteBytes(ADcid, 0, System.Length(ADcid));
  // no source connection ID
  LWriter.TryWriteUInt8(0);
  LWriter.TryWriteVarInt(UInt64(System.Length(AToken)));
  if System.Length(AToken) > 0 then
    LWriter.TryWriteBytes(AToken, 0, System.Length(AToken));
  // the rest, behind a two byte length
  LLength := 1200 - LWriter.Position - 2;
  LWriter.TryWriteUInt16(UInt16($4000 or LLength));
end;

procedure TQuicFuzzRunner.CheckNothingLeaked(const AServer: IQuicEndpoint;
  const ARole: IQuicServerEndpoint; ARetry: Boolean; ANow: TQuicInstant);
var
  LHeld: array[0..EndpointMaxIncoming - 1] of IQuicIncoming;
  LInfo: TQuicDatagramInfo;
  LRoute: TQuicDatagramRoute;
  LDcid, LData, LResponse: TBytes;
  LPacket: TQuicRetryPacket;
  LI: Int32;
begin
  // whatever the input did, every incoming given up must leave the endpoint as many and as much
  // room as it had at first
  LInfo := Default(TQuicDatagramInfo);
  LInfo.Remote := Address(50000);
  SetLength(LResponse, 1200);
  for LI := 0 to EndpointMaxIncoming - 1 do
  begin
    LDcid := nil;
    SetLength(LDcid, 8);
    FillChar(LDcid[0], 8, $FE);
    LDcid[7] := Byte(LI);
    LData := FreshInitial(LDcid, nil);
    AServer.HandleDatagram(ANow, LInfo, LData, 0, 1200, LResponse, LRoute);
    if ARetry then
    begin
      Require((LRoute.Kind = TQuicDatagramRouteKind.Respond) and
        TQuicRetryPacket.TryParse(LResponse, 0, LRoute.Response.Size, LPacket),
        'no Retry for a fresh Initial');
      LData := FreshInitial(Copy(LResponse, LPacket.ScidOffset, LPacket.ScidLength),
        Copy(LResponse, LPacket.TokenOffset, LPacket.TokenLength));
      AServer.HandleDatagram(ANow, LInfo, LData, 0, 1200, LResponse, LRoute);
    end;
    Require(LRoute.Kind = TQuicDatagramRouteKind.NewConnection, 'room was not given back');
    LHeld[LI] := LRoute.Incoming;
  end;
  for LI := 0 to EndpointMaxIncoming - 1 do
    ARole.Ignore(LHeld[LI]);
end;

procedure TQuicFuzzRunner.RunInput(ATarget: TTarget; const AInput: TBytes);
const
  FrameTypes: array[0..3] of TQuicPacketType = (TQuicPacketType.Initial,
    TQuicPacketType.ZeroRtt, TQuicPacketType.Handshake, TQuicPacketType.OneRtt);
var
  LData: TBytes;
  LLength, LI: Int32;
begin
  // guard bytes around the input: a span past the slice is caught by the span checks
  LLength := System.Length(AInput);
  LData := nil;
  SetLength(LData, LLength + 2 * Guard);
  for LI := 0 to System.Length(LData) - 1 do
    LData[LI] := Byte($A5);
  if LLength > 0 then
    Move(AInput[0], LData[Guard], LLength);
  try
    case ATarget of
      TTarget.Packet:
        CheckPackets(LData, Guard, LLength);
      TTarget.VersionNegotiation:
        CheckVersionNegotiation(LData, Guard, LLength);
      TTarget.Retry:
        CheckRetry(LData, Guard, LLength);
      TTarget.Frames:
        for LI := 0 to High(FrameTypes) do
          CheckFrames(LData, Guard, LLength, FrameTypes[LI]);
      TTarget.Parameters:
        begin
          CheckParameters(LData, Guard, LLength, TQuicSide.Client);
          CheckParameters(LData, Guard, LLength, TQuicSide.Server);
        end;
      TTarget.Information:
        CheckInformation(LData, Guard, LLength);
      TTarget.Streams:
        CheckStreams(LData, Guard, LLength);
      TTarget.Connection:
        CheckConnection(LData, Guard, LLength);
      TTarget.Endpoint:
        CheckEndpoint(LData, Guard, LLength);
      TTarget.Qlog:
        CheckQlog(LData, Guard, LLength);
    end;
  except
    on E: Exception do
    begin
      Writeln(ErrOutput, 'FAIL target ', TargetNames[ATarget], ': ', E.ClassName, ': ',
        E.Message);
      if FRound > 0 then
        Writeln(ErrOutput, 'round ', FRound);
      Writeln(ErrOutput, TargetNames[ATarget], '=', TDataEncoding.HexEncode(LData, Guard, LLength));
      raise;
    end;
  end;
end;

class function TQuicFuzzRunner.NewSeed: UInt64;
begin
  // positive as a signed number, so that --seed takes it back
  Result := ((UInt64(Trunc(Now * MSecsPerDay)) shl 20) xor TThread.GetTickCount64) and
    UInt64(High(Int64));
end;

procedure TQuicFuzzRunner.RunMutations(ATarget: TTarget; AIterations: Int32);
var
  LI, LCount: Int32;
begin
  // a connection run is a handshake and costs far more than a decode, and so does an
  // endpoint run
  if ATarget in [TTarget.Connection, TTarget.Endpoint] then
    LCount := AIterations div 10 + 1
  else
    LCount := AIterations;
  for LI := 1 to LCount do
  begin
    FAccepted := False;
    RunInput(ATarget, Mutate(ATarget));
    Inc(FRuns[ATarget]);
    if FAccepted then
      Inc(FAcceptedRuns[ATarget]);
  end;
end;

class function TQuicFuzzRunner.Run: Int32;
var
  LRunner: TQuicFuzzRunner;
  LIterations, LMinutes, LRounds, LBudgets, LI: Int32;
  LSeed: UInt64;
  LCorpus: string;
  LTarget: TTarget;
  LStart, LBudget: UInt64;
  LDone: Int64;
begin
  LIterations := SmokeIterations;
  LMinutes := 0;
  LRounds := 0;
  LBudgets := 0;
  LSeed := SmokeSeed;
  LCorpus := '';
  LRunner := nil;
  try
    try
      LI := 1;
      while LI <= ParamCount do
      begin
        if LI = ParamCount then
          raise Exception.CreateResFmt(@SBadArgument, [ParamStr(LI)]);
        if ParamStr(LI) = '--iterations' then
        begin
          LIterations := StrToInt(ParamStr(LI + 1));
          Inc(LBudgets);
        end
        else if ParamStr(LI) = '--minutes' then
        begin
          LMinutes := StrToInt(ParamStr(LI + 1));
          Inc(LBudgets);
        end
        else if ParamStr(LI) = '--rounds' then
        begin
          LRounds := StrToInt(ParamStr(LI + 1));
          if LRounds < 1 then
            raise Exception.CreateRes(@SNoRounds);
          Inc(LBudgets);
        end
        else if ParamStr(LI) = '--seed' then
        begin
          if ParamStr(LI + 1) = 'random' then
            LSeed := NewSeed
          else
            LSeed := UInt64(StrToInt64(ParamStr(LI + 1)));
        end
        else if ParamStr(LI) = '--corpus' then
          LCorpus := ParamStr(LI + 1)
        else
          raise Exception.CreateResFmt(@SBadArgument, [ParamStr(LI)]);
        Inc(LI, 2);
      end;
      if LBudgets > 1 then
        raise Exception.CreateRes(@SOneBudget);
      if LCorpus = '' then
        LCorpus := FindCorpus;
      // before the run, so that a run that dies can be repeated; signed, as --seed reads it
      Writeln('seed ', Int64(LSeed));
      Flush(Output);

      LRunner := TQuicFuzzRunner.Create(LSeed);
      if LCorpus = '' then
        raise Exception.CreateRes(@SNoCorpus);
      // the seeds, then the inputs kept from past failures
      LRunner.LoadCorpusFolder(LCorpus);
      LRunner.LoadCorpusFolder(LCorpus + PathDelim + 'regress');
      if LRunner.FCorpusInputs = 0 then
        raise Exception.CreateRes(@SNoCorpus);
      LRunner.AddConnectionSeeds;
      LRunner.BuildEndpointConfigs;
      LRunner.AddEndpointSeeds;
      LRunner.AddQlogSeeds;
      LStart := TThread.GetTickCount64;
      for LTarget := Low(TTarget) to High(TTarget) do
        for LI := 0 to System.Length(LRunner.FSeeds[LTarget]) - 1 do
          LRunner.RunInput(LTarget, LRunner.FSeeds[LTarget][LI]);
      Writeln('corpus: ', LRunner.FCorpusInputs, ' inputs replayed');
      if (LMinutes > 0) or (LRounds > 0) then
      begin
        LBudget := UInt64(LMinutes) * 60000;
        repeat
          Inc(LRunner.FRound);
          for LTarget := Low(TTarget) to High(TTarget) do
            LRunner.RunMutations(LTarget, RoundIterations);
        until (LRunner.FRound = LRounds) or
          ((LMinutes > 0) and (TThread.GetTickCount64 - LStart >= LBudget));
      end
      else
        for LTarget := Low(TTarget) to High(TTarget) do
          LRunner.RunMutations(LTarget, LIterations);
      LDone := 0;
      for LTarget := Low(TTarget) to High(TTarget) do
      begin
        // a target that accepts nothing exercises no oracle
        LRunner.Require(LRunner.FAcceptedRuns[LTarget] > 0,
          TargetNames[LTarget] + ' accepted nothing');
        Writeln(TargetNames[LTarget], ': ', LRunner.FRuns[LTarget], ' iterations, ',
          LRunner.FAcceptedRuns[LTarget], ' accepted');
        Inc(LDone, LRunner.FRuns[LTarget]);
      end;
      Writeln('total: ', LDone, ' iterations, ', LRunner.FRound, ' rounds, seed ',
        Int64(LSeed), ', ', TThread.GetTickCount64 - LStart, ' ms');
      Result := 0;
    except
      on E: Exception do
      begin
        Writeln(ErrOutput, 'QuicFuzz failed: ', E.Message);
        Result := 1;
      end;
    end;
  finally
    LRunner.Free;
  end;
end;

end.
