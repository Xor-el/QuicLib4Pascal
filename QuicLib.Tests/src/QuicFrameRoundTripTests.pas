{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicFrameRoundTripTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

uses
  SysUtils,
  Classes,
  TypInfo,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicWriter,
  QlpQuicTransportErrorCodes,
  QlpQuicPacketHeader,
  QlpAckRanges,
  QlpQuicFrame,
  QlpQuicFrameReader,
  QlpQuicFrameWriter,
  QuicLibTestBase;

type
  /// <summary>Every frame decodes to its fields and encodes back to the same bytes.</summary>
  TTestQuicFrameRoundTrip = class(TQuicLibTestCaseBase)
  strict private
    function Decode(const AData: TBytes; AType: TQuicPacketType): TQuicFrame;
    function Describe(const AData: TBytes; const AFrame: TQuicFrame): string;
    function Ranges(const AData: TBytes; const AFrame: TQuicFrame): string;
    function Normalize(const AFields: string): string;
  published
    procedure TestEveryVectorDecodesToItsFields;
    procedure TestEveryVectorEncodesBackToTheSameBytes;
    procedure TestEncodedSizeIsExact;
    procedure TestWriterRefusesAShortBuffer;
    procedure TestAckFromRanges;
    procedure TestAckFromRangesWithEcnCounts;
    procedure TestAckRangesOutOfOrderAreRefused;
    procedure TestAdjacentAckRangesAreRefused;
    procedure TestAckViewScalesTheDelay;
    procedure TestAckViewSaturatesAHugeDelay;
    procedure TestDataFrameHeaderSizes;
    procedure TestInvalidFieldsAreRefused;
    procedure TestSequenceOfFrames;
  end;

implementation

const
  CaseFile = 'Frames/RoundTrip.txt';

{ TTestQuicFrameRoundTrip }

function TTestQuicFrameRoundTrip.Decode(const AData: TBytes;
  AType: TQuicPacketType): TQuicFrame;
var
  LReader: TQuicFrameReader;
  LNext: TQuicFrame;
  LError: UInt64;
begin
  LReader := TQuicFrameReader.Create(AData, 0, System.Length(AData), AType);
  CheckTrue(LReader.TryNext(Result, LError), 'one frame');
  CheckFalse(LReader.TryNext(LNext, LError), 'nothing after it');
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, LError, 'no error');
end;

function TTestQuicFrameRoundTrip.Ranges(const AData: TBytes; const AFrame: TQuicFrame): string;
var
  LRanges: TAckRanges;
  LSmallest, LLargest: UInt64;
begin
  Result := '';
  LRanges := TAckRanges.Create(AData, AFrame.AckRangeOffset, System.Length(AData),
    AFrame.LargestAcknowledged, UInt64(AFrame.AckRangeCount));
  while LRanges.TryNext(LSmallest, LLargest) do
  begin
    if Result <> '' then
      Result := Result + ',';
    Result := Result + UIntToStr(LSmallest) + '-' + UIntToStr(LLargest);
  end;
  CheckFalse(LRanges.Failed, 'ranges');
end;

function TTestQuicFrameRoundTrip.Describe(const AData: TBytes;
  const AFrame: TQuicFrame): string;
var
  LText: TStringList;

  procedure Number(const AName: string; AValue: UInt64);
  begin
    if AValue <> 0 then
      LText.Add(AName + ':' + UIntToStr(AValue));
  end;

  procedure Bytes(const AName: string; AOffset, ACount: Int32);
  begin
    if ACount > 0 then
      LText.Add(AName + ':' + EncodeHex(CopySpan(AData, AOffset, ACount)));
  end;

begin
  LText := TStringList.Create;
  try
    LText.Add('kind:' + GetEnumName(TypeInfo(TQuicFrameKind), Ord(AFrame.Kind)));
    Number('sid', AFrame.StreamId);
    Number('code', AFrame.ErrorCode);
    Number('offset', AFrame.Offset);
    Number('limit', AFrame.Limit);
    Number('final', AFrame.FinalSize);
    Number('seq', AFrame.SequenceNumber);
    Number('rpt', AFrame.RetirePriorTo);
    Number('cause', AFrame.CausingFrameType);
    Number('largest', AFrame.LargestAcknowledged);
    Number('delay', AFrame.AckDelay);
    Number('ect0', AFrame.Ect0);
    Number('ect1', AFrame.Ect1);
    Number('ce', AFrame.Ce);
    Number('bidi', Ord(AFrame.Bidirectional));
    Number('fin', Ord(AFrame.Fin));
    Number('len', Ord(AFrame.HasLength));
    Number('ecn', Ord(AFrame.HasEcnCounts));
    Number('app', Ord(AFrame.IsApplication));
    if AFrame.Kind = TQuicFrameKind.Padding then
      Number('datalength', AFrame.DataLength)
    else
      Bytes('data', AFrame.DataOffset, AFrame.DataLength);
    Bytes('cid', AFrame.ConnectionIdOffset, AFrame.ConnectionIdLength);
    if AFrame.Kind = TQuicFrameKind.NewConnectionId then
      Bytes('token', AFrame.ResetTokenOffset, TQuicPacketHeader.StatelessResetTokenLength);
    if AFrame.Kind = TQuicFrameKind.Ack then
      LText.Add('ranges:' + Ranges(AData, AFrame));
    LText.Sort;
    Result := Trim(StringReplace(LText.Text, sLineBreak, ';', [rfReplaceAll]));
  finally
    LText.Free;
  end;
end;

function TTestQuicFrameRoundTrip.Normalize(const AFields: string): string;
var
  LText: TStringList;
  LRest, LPart: string;
  LAt: Int32;
begin
  LText := TStringList.Create;
  try
    LRest := AFields;
    while LRest <> '' do
    begin
      LAt := Pos(';', LRest);
      if LAt = 0 then
        LAt := System.Length(LRest) + 1;
      LPart := Trim(Copy(LRest, 1, LAt - 1));
      Delete(LRest, 1, LAt);
      if LPart <> '' then
        LText.Add(LPart);
    end;
    LText.Sort;
    Result := Trim(StringReplace(LText.Text, sLineBreak, ';', [rfReplaceAll]));
  finally
    LText.Free;
  end;
end;

procedure TTestQuicFrameRoundTrip.TestEveryVectorDecodesToItsFields;
var
  LLines: TStringList;
  LI: Int32;
  LLine, LName, LHex: string;
  LData: TBytes;
begin
  LLines := LoadCaseLines(CaseFile);
  try
    for LI := 0 to LLines.Count - 1 do
    begin
      LLine := LLines[LI];
      LName := TakeColumn(LLine);
      TakeColumn(LLine);
      LHex := TakeColumn(LLine);
      LData := DecodeHex(LHex);
      CheckEquals(Normalize(TakeColumn(LLine)) + ';',
        Describe(LData, Decode(LData, TQuicPacketType.OneRtt)) + ';', LName);
    end;
  finally
    LLines.Free;
  end;
end;

procedure TTestQuicFrameRoundTrip.TestEveryVectorEncodesBackToTheSameBytes;
var
  LLines: TStringList;
  LI: Int32;
  LLine, LName: string;
  LData, LOut: TBytes;
  LFrame: TQuicFrame;
  LWriter: TQuicWriter;
begin
  LLines := LoadCaseLines(CaseFile);
  try
    for LI := 0 to LLines.Count - 1 do
    begin
      LLine := LLines[LI];
      LName := TakeColumn(LLine);
      TakeColumn(LLine);
      LData := DecodeHex(TakeColumn(LLine));
      LFrame := Decode(LData, TQuicPacketType.OneRtt);
      LOut := RepeatByte($EE, System.Length(LData) + 8);
      LWriter := TQuicWriter.Create(LOut, 0, System.Length(LOut));
      CheckTrue(TQuicFrameWriter.TryWrite(LWriter, LData, LFrame), LName);
      CheckEqualBytes(LName, LData, CopySpan(LOut, 0, LWriter.Position));
    end;
  finally
    LLines.Free;
  end;
end;

procedure TTestQuicFrameRoundTrip.TestEncodedSizeIsExact;
var
  LLines: TStringList;
  LI: Int32;
  LLine, LName: string;
  LData: TBytes;
begin
  LLines := LoadCaseLines(CaseFile);
  try
    for LI := 0 to LLines.Count - 1 do
    begin
      LLine := LLines[LI];
      LName := TakeColumn(LLine);
      TakeColumn(LLine);
      LData := DecodeHex(TakeColumn(LLine));
      CheckEquals(System.Length(LData),
        TQuicFrameWriter.EncodedSize(LData, Decode(LData, TQuicPacketType.OneRtt)), LName);
    end;
  finally
    LLines.Free;
  end;
end;

procedure TTestQuicFrameRoundTrip.TestWriterRefusesAShortBuffer;
var
  LLines: TStringList;
  LI: Int32;
  LLine, LName: string;
  LData, LOut: TBytes;
  LWriter: TQuicWriter;
begin
  LLines := LoadCaseLines(CaseFile);
  try
    for LI := 0 to LLines.Count - 1 do
    begin
      LLine := LLines[LI];
      LName := TakeColumn(LLine);
      TakeColumn(LLine);
      LData := DecodeHex(TakeColumn(LLine));
      LOut := RepeatByte($EE, System.Length(LData) - 1);
      LWriter := TQuicWriter.Create(LOut, 0, System.Length(LOut));
      CheckFalse(TQuicFrameWriter.TryWrite(LWriter, LData,
        Decode(LData, TQuicPacketType.OneRtt)), LName);
      CheckEquals(0, LWriter.Position, LName + ' unmoved');
    end;
  finally
    LLines.Free;
  end;
end;

procedure TTestQuicFrameRoundTrip.TestAckFromRanges;
var
  LRanges: TArray<TAckRange>;
  LOut: TBytes;
  LWriter: TQuicWriter;
begin
  SetLength(LRanges, 3);
  LRanges[0].Smallest := 98;
  LRanges[0].Largest := 100;
  LRanges[1].Smallest := 95;
  LRanges[1].Largest := 96;
  LRanges[2].Smallest := 90;
  LRanges[2].Largest := 90;
  LOut := RepeatByte(0, 32);
  LWriter := TQuicWriter.Create(LOut, 0, 32);
  CheckTrue(TQuicFrameWriter.TryWriteAck(LWriter, LRanges, 3, 1000, False, 0, 0, 0), 'fits');
  CheckEqualBytes('frame', DecodeHex('02406443e8020200010300'),
    CopySpan(LOut, 0, LWriter.Position));
  CheckEquals(LWriter.Position,
    TQuicFrameWriter.AckSize(LRanges, 3, 1000, False, 0, 0, 0), 'size');
end;

procedure TTestQuicFrameRoundTrip.TestAckFromRangesWithEcnCounts;
var
  LRanges: TArray<TAckRange>;
  LOut: TBytes;
  LWriter: TQuicWriter;
begin
  SetLength(LRanges, 1);
  LRanges[0].Smallest := 10;
  LRanges[0].Largest := 10;
  LOut := RepeatByte(0, 32);
  LWriter := TQuicWriter.Create(LOut, 0, 32);
  CheckTrue(TQuicFrameWriter.TryWriteAck(LWriter, LRanges, 1, 0, True, 1, 2, 3), 'fits');
  CheckEqualBytes('frame', DecodeHex('030a000000010203'),
    CopySpan(LOut, 0, LWriter.Position));
end;

procedure TTestQuicFrameRoundTrip.TestAckRangesOutOfOrderAreRefused;
var
  LRanges: TArray<TAckRange>;
begin
  SetLength(LRanges, 2);
  LRanges[0].Smallest := 1;
  LRanges[0].Largest := 2;
  LRanges[1].Smallest := 8;
  LRanges[1].Largest := 9;
  try
    TAckRanges.EncodedSize(LRanges, 2);
    Fail('expected EQuicArgumentException');
  except
    on EQuicArgumentException do
      CheckTrue(True);
  end;
end;

procedure TTestQuicFrameRoundTrip.TestAdjacentAckRangesAreRefused;
var
  LRanges: TArray<TAckRange>;
begin
  SetLength(LRanges, 2);
  LRanges[0].Smallest := 8;
  LRanges[0].Largest := 9;
  LRanges[1].Smallest := 6;
  LRanges[1].Largest := 7;
  try
    TAckRanges.EncodedSize(LRanges, 2);
    Fail('expected EQuicArgumentException');
  except
    on EQuicArgumentException do
      CheckTrue(True);
  end;
end;

procedure TTestQuicFrameRoundTrip.TestAckViewScalesTheDelay;
var
  LData: TBytes;
  LView: TQuicAckFrameView;
begin
  LData := DecodeHex('030a050000010203');
  LView := TQuicAckFrameView.FromFrame(LData, Decode(LData, TQuicPacketType.OneRtt),
    TQuicPacketSpace.ApplicationData, 3);
  CheckTrue(LView.Space = TQuicPacketSpace.ApplicationData, 'space');
  CheckEqualsUInt64(UInt64(40), LView.AckDelay, 'scaled by 2^3');
  CheckEqualsUInt64(UInt64(10), LView.LargestAcknowledged, 'largest');
  CheckEquals(4, LView.RangeOffset, 'first range');
  CheckEquals(0, LView.RangeCount, 'pairs');
  CheckTrue(LView.HasEcnCounts, 'ecn');
  CheckEqualsUInt64(UInt64(3), LView.Ce, 'ce');
end;

procedure TTestQuicFrameRoundTrip.TestAckViewSaturatesAHugeDelay;
var
  LData: TBytes;
  LView: TQuicAckFrameView;
begin
  LData := DecodeHex('020affffffffffffffff0000');
  LView := TQuicAckFrameView.FromFrame(LData, Decode(LData, TQuicPacketType.OneRtt),
    TQuicPacketSpace.ApplicationData, 20);
  CheckEqualsUInt64(High(UInt64), LView.AckDelay, 'saturates');
end;

procedure TTestQuicFrameRoundTrip.TestDataFrameHeaderSizes;
begin
  CheckEquals(2, TQuicFrameWriter.StreamHeaderSize(4, 0, 10, False), 'stream, bare');
  CheckEquals(5, TQuicFrameWriter.StreamHeaderSize(4, 1024, 10, True), 'stream, both');
  CheckEquals(4, TQuicFrameWriter.CryptoHeaderSize(1024, 3), 'crypto');
  CheckEquals(1, TQuicFrameWriter.DatagramHeaderSize(1000, False), 'datagram, bare');
  CheckEquals(3, TQuicFrameWriter.DatagramHeaderSize(1000, True), 'datagram, length');
end;

procedure TTestQuicFrameRoundTrip.TestInvalidFieldsAreRefused;
var
  LData: TBytes;

  procedure CheckRefused(const AName: string; const AFrame: TQuicFrame);
  begin
    try
      TQuicFrameWriter.EncodedSize(LData, AFrame);
      Fail(AName + ': expected EQuicArgumentException');
    except
      on EQuicArgumentException do
        CheckTrue(True);
    end;
  end;

var
  LFrame: TQuicFrame;
begin
  LData := RepeatByte(1, 64);

  LFrame := Default(TQuicFrame);
  LFrame.Kind := TQuicFrameKind.NewToken;
  CheckRefused('empty token', LFrame);

  LFrame := Default(TQuicFrame);
  LFrame.Kind := TQuicFrameKind.Stream;
  LFrame.DataOffset := 60;
  LFrame.DataLength := 5;
  CheckRefused('data outside the array', LFrame);

  LFrame := Default(TQuicFrame);
  LFrame.Kind := TQuicFrameKind.PathChallenge;
  LFrame.DataLength := 7;
  CheckRefused('short path data', LFrame);

  LFrame := Default(TQuicFrame);
  LFrame.Kind := TQuicFrameKind.MaxStreams;
  LFrame.Limit := (UInt64(1) shl 60) + 1;
  CheckRefused('too many streams', LFrame);

  LFrame := Default(TQuicFrame);
  LFrame.Kind := TQuicFrameKind.NewConnectionId;
  LFrame.ConnectionIdLength := 21;
  CheckRefused('long connection ID', LFrame);

  LFrame := Default(TQuicFrame);
  LFrame.Kind := TQuicFrameKind.NewConnectionId;
  LFrame.ConnectionIdLength := 8;
  LFrame.RetirePriorTo := 2;
  LFrame.SequenceNumber := 1;
  CheckRefused('retire prior to above the sequence number', LFrame);

  LFrame := Default(TQuicFrame);
  LFrame.Kind := TQuicFrameKind.Padding;
  CheckRefused('no padding', LFrame);
end;

procedure TTestQuicFrameRoundTrip.TestSequenceOfFrames;
var
  LData: TBytes;
  LReader: TQuicFrameReader;
  LFrame: TQuicFrame;
  LError: UInt64;
begin
  // PADDING run, PING, STREAM with a length, then MAX_DATA
  LData := DecodeHex('000000010a0402aabb104400');
  LReader := TQuicFrameReader.Create(LData, 0, System.Length(LData), TQuicPacketType.OneRtt);
  CheckTrue(LReader.TryNext(LFrame, LError) and (LFrame.Kind = TQuicFrameKind.Padding), 'pad');
  CheckEquals(3, LFrame.DataLength, 'pad count');
  CheckTrue(LReader.TryNext(LFrame, LError) and (LFrame.Kind = TQuicFrameKind.Ping), 'ping');
  CheckTrue(LReader.TryNext(LFrame, LError) and (LFrame.Kind = TQuicFrameKind.Stream),
    'stream');
  CheckEquals(7, LFrame.DataOffset, 'data offset in the packet');
  CheckTrue(LReader.TryNext(LFrame, LError) and (LFrame.Kind = TQuicFrameKind.MaxData),
    'max data');
  CheckFalse(LReader.TryNext(LFrame, LError), 'end');
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, LError, 'no error');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicFrameRoundTrip);
{$ELSE}
  RegisterTest(TTestQuicFrameRoundTrip.Suite);
{$ENDIF FPC}

end.
