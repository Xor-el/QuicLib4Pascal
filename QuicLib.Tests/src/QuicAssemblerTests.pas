{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicAssemblerTests;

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
  QlpRecvStream,
  QuicLibTestBase;

type
  TTestQuicAssembler = class(TQuicLibTestCaseBase)
  strict private
  var
    FAssembler: TStreamAssembler;
    FSource: TBytes;
    // the bytes of the source at AOffset, as one piece of the stream
    procedure Insert(AOffset, ALength: Int32);
    // reads AMaxLength bytes and compares them with the source from the read offset
    procedure CheckRead(AMaxLength, AExpected: Int32; const AName: string);
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestInOrderDataIsReadable;
    procedure TestAGapHoldsTheDataBehindIt;
    procedure TestDuplicatesAndOverlapsChangeNothing;
    procedure TestDataAlreadyContiguousIsKept;
    procedure TestPagesAreReleasedAsTheyAreRead;
    procedure TestAFarOffsetCostsOnePage;
    procedure TestManyOneBytePiecesOutOfOrder;
    procedure TestSparseBytesCostAtMostThePagesOfTheirSpan;
    procedure TestRandomPiecesGiveTheStream;
    procedure TestASpanOutOfRangeIsRefused;
  end;

implementation

uses
  QlpQuicExceptions;

const
  SourceLength = 5 * TStreamAssembler.PageSize + 100;

{ TTestQuicAssembler }

procedure TTestQuicAssembler.SetUp;
var
  LI: Int32;
begin
  inherited SetUp;
  FAssembler := TStreamAssembler.Create(0);
  SetLength(FSource, SourceLength);
  for LI := 0 to SourceLength - 1 do
    FSource[LI] := Byte((LI * 31 + LI shr 8) and $FF);
end;

procedure TTestQuicAssembler.TearDown;
begin
  FreeAndNil(FAssembler);
  inherited TearDown;
end;

procedure TTestQuicAssembler.Insert(AOffset, ALength: Int32);
begin
  FAssembler.Insert(UInt64(AOffset), FSource, AOffset, ALength);
end;

procedure TTestQuicAssembler.CheckRead(AMaxLength, AExpected: Int32; const AName: string);
var
  LData: TBytes;
  LFrom, LRead, LI: Int32;
begin
  LFrom := Int32(FAssembler.ReadOffset);
  SetLength(LData, AMaxLength + 2);
  LRead := FAssembler.Read(LData, 1, AMaxLength);
  CheckEquals(AExpected, LRead, AName + ': length');
  for LI := 0 to LRead - 1 do
    CheckEquals(Integer(FSource[LFrom + LI]), Integer(LData[LI + 1]), AName + ': byte');
  CheckEquals(0, Integer(LData[0]), AName + ': before the span');
  CheckEquals(0, Integer(LData[LRead + 1]), AName + ': after the data');
end;

procedure TTestQuicAssembler.TestInOrderDataIsReadable;
begin
  Insert(0, 100);
  Insert(100, 50);
  CheckEqualsUInt64(150, FAssembler.Contiguous, 'contiguous');
  CheckRead(60, 60, 'first');
  CheckRead(1000, 90, 'rest');
  CheckRead(10, 0, 'empty');
end;

procedure TTestQuicAssembler.TestAGapHoldsTheDataBehindIt;
begin
  Insert(100, 100);
  CheckEqualsUInt64(0, FAssembler.Contiguous, 'behind a gap');
  CheckRead(500, 0, 'nothing yet');
  Insert(0, 50);
  CheckEqualsUInt64(50, FAssembler.Contiguous, 'up to the gap');
  Insert(50, 50);
  CheckEqualsUInt64(200, FAssembler.Contiguous, 'joined');
  CheckRead(500, 200, 'all');
end;

procedure TTestQuicAssembler.TestDuplicatesAndOverlapsChangeNothing;
begin
  Insert(10, 20);
  Insert(10, 20);
  Insert(25, 20);
  Insert(0, 15);
  CheckEqualsUInt64(45, FAssembler.Contiguous, 'one run');
  Insert(0, 45);
  CheckEqualsUInt64(45, FAssembler.Contiguous, 'the same again');
  CheckRead(100, 45, 'all');
  Insert(0, 45);
  CheckEqualsUInt64(45, FAssembler.Contiguous, 'what was read');
  CheckRead(100, 0, 'nothing back');
end;

procedure TTestQuicAssembler.TestDataAlreadyContiguousIsKept;
var
  LOther, LData: TBytes;
begin
  Insert(0, 10);
  LOther := RepeatByte($EE, 20);
  FAssembler.Insert(0, LOther, 0, 20);
  SetLength(LData, 20);
  CheckEquals(20, FAssembler.Read(LData, 0, 20));
  CheckEqualBytes('the first ten stand', ConcatBytes(CopySpan(FSource, 0, 10),
    RepeatByte($EE, 10)), LData);
end;

procedure TTestQuicAssembler.TestPagesAreReleasedAsTheyAreRead;
begin
  Insert(0, SourceLength);
  CheckEquals(6, FAssembler.PageCount, 'held');
  CheckRead(2 * TStreamAssembler.PageSize + 5, 2 * TStreamAssembler.PageSize + 5, 'two pages');
  CheckEquals(4, FAssembler.PageCount, 'two released');
  CheckRead(SourceLength, SourceLength - 2 * TStreamAssembler.PageSize - 5, 'the rest');
  CheckEquals(1, FAssembler.PageCount, 'the page being filled stays');
end;

procedure TTestQuicAssembler.TestAFarOffsetCostsOnePage;
var
  LData: TBytes;
begin
  LData := TBytes.Create(7);
  FAssembler.Insert(UInt64(1) shl 61, LData, 0, 1);
  CheckEquals(1, FAssembler.PageCount);
  CheckEqualsUInt64(0, FAssembler.Contiguous, 'contiguous');
end;

procedure TTestQuicAssembler.TestManyOneBytePiecesOutOfOrder;
var
  LI: Int32;
begin
  // every other byte, backwards: a list of pieces would cost the square of their number
  LI := SourceLength - 1;
  while LI >= 0 do
  begin
    Insert(LI, 1);
    Dec(LI, 2);
  end;
  CheckTrue(FAssembler.PageCount <= 6, 'pages, not pieces');
  CheckTrue(FAssembler.Contiguous <= 1, 'gaps remain');
  LI := 0;
  while LI < SourceLength do
  begin
    Insert(LI, 1);
    Inc(LI, 2);
  end;
  CheckEqualsUInt64(SourceLength, FAssembler.Contiguous, 'contiguous');
  CheckRead(SourceLength, SourceLength, 'all');
end;

procedure TTestQuicAssembler.TestSparseBytesCostAtMostThePagesOfTheirSpan;
const
  Pages = 64;
var
  LData: TBytes;
  LI: Int32;
begin
  // the costliest gaps for a span, as a flow control window bounds it: a byte at each end of
  // every page, so that no page is whole and none is spared
  LData := TBytes.Create(7);
  for LI := Pages - 1 downto 0 do
  begin
    FAssembler.Insert(UInt64(LI) * TStreamAssembler.PageSize + 1, LData, 0, 1);
    FAssembler.Insert(UInt64(LI + 1) * TStreamAssembler.PageSize - 1, LData, 0, 1);
  end;
  CheckEquals(Pages, FAssembler.PageCount, 'one page for each page of the span');
  CheckEqualsUInt64(0, FAssembler.Contiguous, 'nothing readable');
end;

procedure TTestQuicAssembler.TestRandomPiecesGiveTheStream;
var
  LRun, LStart, LLength, LRead: Int32;
begin
  for LRun := 1 to 20 do
  begin
    RandSeed := 7000 + LRun;
    FreeAndNil(FAssembler);
    FAssembler := TStreamAssembler.Create(UInt64(LRun));
    while FAssembler.ReadOffset < SourceLength do
    begin
      // pieces near the read offset, some far ahead
      LStart := Int32(FAssembler.ReadOffset) + Random(6000) - 300;
      if Random(4) = 0 then
        LStart := Random(SourceLength);
      if LStart < 0 then
        LStart := 0;
      if LStart >= SourceLength then
        LStart := SourceLength - 1;
      LLength := 1 + Random(1500);
      if LStart + LLength > SourceLength then
        LLength := SourceLength - LStart;
      Insert(LStart, LLength);
      if Random(3) = 0 then
      begin
        LRead := Int32(FAssembler.Contiguous - FAssembler.ReadOffset);
        if LRead > 700 then
          LRead := 1 + Random(700);
        CheckRead(LRead, LRead, Format('run %d', [LRun]));
      end;
    end;
  end;
end;

procedure TTestQuicAssembler.TestASpanOutOfRangeIsRefused;
var
  LData: TBytes;
begin
  SetLength(LData, 4);
  try
    FAssembler.Insert(0, LData, 2, 3);
    Fail('the span passes the data');
  except
    on EQuicArgumentException do
      CheckEquals(0, FAssembler.PageCount, 'nothing held');
  end;
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicAssembler);
{$ELSE}
  RegisterTest(TTestQuicAssembler.Suite);
{$ENDIF FPC}

end.
