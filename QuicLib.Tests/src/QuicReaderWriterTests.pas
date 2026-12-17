{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicReaderWriterTests;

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
  QlpQuicExceptions,
  QlpQuicReader,
  QlpQuicWriter,
  QuicLibTestBase;

type
  /// <summary>The bounds-checked big-endian reader and writer.</summary>
  TTestQuicReaderWriter = class(TQuicLibTestCaseBase)
  strict private
    procedure CheckSpanRefused(ALength: UInt64);
  published
    procedure TestReadsBigEndianIntegers;
    procedure TestReadPastTheEndLeavesTheCursor;
    procedure TestReaderStaysInsideItsSlice;
    procedure TestSpanReturnsOffsetAndCount;
    procedure TestSpanOfTwoGiBMinusOneIsRefused;
    procedure TestSpanOfTwoGiBIsRefused;
    procedure TestSpanOfFourGiBIsRefused;
    procedure TestSpanOfMaximumVarIntIsRefused;
    procedure TestWritesBigEndianIntegers;
    procedure TestWriterStopsAtItsCapacity;
    procedure TestSliceOutsideTheArrayIsRefused;
    procedure TestThreeByteReadAndWrite;
    procedure TestZerosAreWrittenOnlyWhenTheyFit;
    procedure TestRewriteKeepsTheWidth;
    procedure TestRewriteOutsideWhatWasWrittenIsRefused;
  end;

implementation

{ TTestQuicReaderWriter }

procedure TTestQuicReaderWriter.CheckSpanRefused(ALength: UInt64);
var
  LReader: TQuicReader;
  LOffset, LCount: Int32;
begin
  LReader := TQuicReader.Create(DecodeHex('0102030405'));
  CheckFalse(LReader.TryReadSpan(ALength, LOffset, LCount), 'refused');
  CheckEquals(0, LCount, 'no count');
  CheckEquals(5, LReader.Remaining, 'cursor unmoved');
end;

procedure TTestQuicReaderWriter.TestReadsBigEndianIntegers;
var
  LReader: TQuicReader;
  LByte: Byte;
  LWord: UInt16;
  LLong: UInt32;
  LVarInt: UInt64;
begin
  LReader := TQuicReader.Create(DecodeHex('aa010203040506077bbd'));
  CheckTrue(LReader.TryReadUInt8(LByte), 'u8');
  CheckEquals($AA, LByte, 'u8 value');
  CheckTrue(LReader.TryReadUInt16(LWord), 'u16');
  CheckEquals($0102, LWord, 'u16 value');
  CheckTrue(LReader.TryReadUInt32(LLong), 'u32');
  CheckTrue(LLong = UInt32($03040506), 'u32 value');
  CheckTrue(LReader.TryReadUInt8(LByte), 'u8 again');
  CheckTrue(LReader.TryReadVarInt(LVarInt), 'varint');
  CheckTrue(LVarInt = 15293, 'varint value');
  CheckEquals(0, LReader.Remaining, 'all consumed');
end;

procedure TTestQuicReaderWriter.TestReadPastTheEndLeavesTheCursor;
var
  LReader: TQuicReader;
  LLong: UInt32;
  LVarInt: UInt64;
begin
  LReader := TQuicReader.Create(DecodeHex('800102'));
  CheckFalse(LReader.TryReadUInt32(LLong), 'u32');
  CheckFalse(LReader.TryReadVarInt(LVarInt), 'varint');
  CheckEquals(3, LReader.Remaining, 'cursor unmoved');
end;

procedure TTestQuicReaderWriter.TestReaderStaysInsideItsSlice;
var
  LReader: TQuicReader;
  LWord: UInt16;
  LByte: Byte;
begin
  LReader := TQuicReader.Create(DecodeHex('0001020304'), 1, 2);
  CheckTrue(LReader.TryReadUInt16(LWord), 'inside');
  CheckEquals($0102, LWord, 'value');
  CheckFalse(LReader.TryReadUInt8(LByte), 'outside the slice');
end;

procedure TTestQuicReaderWriter.TestSpanReturnsOffsetAndCount;
var
  LReader: TQuicReader;
  LOffset, LCount: Int32;
begin
  LReader := TQuicReader.Create(DecodeHex('0001020304'), 1, 4);
  CheckTrue(LReader.TryReadSpan(3, LOffset, LCount), 'read');
  CheckEquals(1, LOffset, 'offset');
  CheckEquals(3, LCount, 'count');
  CheckEquals(4, LReader.Position, 'position');
end;

procedure TTestQuicReaderWriter.TestSpanOfTwoGiBMinusOneIsRefused;
begin
  CheckSpanRefused(UInt64($7FFFFFFF));
end;

procedure TTestQuicReaderWriter.TestSpanOfTwoGiBIsRefused;
begin
  CheckSpanRefused(UInt64($80000000));
end;

procedure TTestQuicReaderWriter.TestSpanOfFourGiBIsRefused;
begin
  CheckSpanRefused(UInt64($100000000));
end;

procedure TTestQuicReaderWriter.TestSpanOfMaximumVarIntIsRefused;
begin
  CheckSpanRefused(UInt64($3FFFFFFFFFFFFFFF));
end;

procedure TTestQuicReaderWriter.TestWritesBigEndianIntegers;
var
  LData: TBytes;
  LWriter: TQuicWriter;
begin
  LData := RepeatByte($EE, 12);
  LWriter := TQuicWriter.Create(LData, 1, 10);
  CheckTrue(LWriter.TryWriteUInt8($AA), 'u8');
  CheckTrue(LWriter.TryWriteUInt16($0102), 'u16');
  CheckTrue(LWriter.TryWriteUInt32(UInt32($03040506)), 'u32');
  CheckTrue(LWriter.TryWriteVarInt(15293), 'varint');
  CheckTrue(LWriter.TryWriteBytes(DecodeHex('99'), 0, 1), 'bytes');
  CheckEqualBytes('written', DecodeHex('eeaa0102030405067bbd99ee'), LData);
  CheckEquals(0, LWriter.Remaining, 'full');
end;

procedure TTestQuicReaderWriter.TestWriterStopsAtItsCapacity;
var
  LData: TBytes;
  LWriter: TQuicWriter;
begin
  LData := RepeatByte($EE, 4);
  LWriter := TQuicWriter.Create(LData, 0, 3);
  CheckFalse(LWriter.TryWriteUInt32(0), 'u32');
  CheckFalse(LWriter.TryWriteVarInt(16384), 'varint');
  CheckFalse(LWriter.TryWriteBytes(DecodeHex('01020304'), 0, 4), 'bytes');
  CheckEqualBytes('untouched', RepeatByte($EE, 4), LData);
  CheckEquals(0, LWriter.Position, 'cursor unmoved');
end;

procedure TTestQuicReaderWriter.TestSliceOutsideTheArrayIsRefused;
var
  LReaderRaised, LWriterRaised: Boolean;
begin
  LReaderRaised := False;
  try
    TQuicReader.Create(DecodeHex('0102'), 1, 2);
  except
    on EQuicArgumentException do
      LReaderRaised := True;
  end;
  CheckTrue(LReaderRaised, 'reader');
  LWriterRaised := False;
  try
    TQuicWriter.Create(DecodeHex('0102'), 1, MaxInt);
  except
    on EQuicArgumentException do
      LWriterRaised := True;
  end;
  CheckTrue(LWriterRaised, 'writer');
end;

procedure TTestQuicReaderWriter.TestThreeByteReadAndWrite;
var
  LData: TBytes;
  LWriter: TQuicWriter;
  LReader: TQuicReader;
  LValue: UInt32;
begin
  LData := RepeatByte(0, 4);
  LWriter := TQuicWriter.Create(LData, 0, 4);
  CheckTrue(LWriter.TryWriteUInt24(UInt32($010203)), 'write');
  CheckFalse(LWriter.TryWriteUInt24(0), 'no room');
  LReader := TQuicReader.Create(LData);
  CheckTrue(LReader.TryReadUInt24(LValue), 'read');
  CheckTrue(LValue = UInt32($010203), 'value');
  CheckFalse(LReader.TryReadUInt24(LValue), 'one byte left');
  CheckEquals(1, LReader.Remaining, 'cursor unmoved');
end;

procedure TTestQuicReaderWriter.TestZerosAreWrittenOnlyWhenTheyFit;
var
  LData: TBytes;
  LWriter: TQuicWriter;
begin
  LData := RepeatByte($EE, 4);
  LWriter := TQuicWriter.Create(LData, 1, 2);
  CheckFalse(LWriter.TryWriteZeros(3), 'too many');
  CheckTrue(LWriter.TryWriteZeros(2), 'fits');
  CheckEqualBytes('zeroed', DecodeHex('ee0000ee'), LData);
end;

procedure TTestQuicReaderWriter.TestRewriteKeepsTheWidth;
var
  LData: TBytes;
  LWriter: TQuicWriter;
begin
  LData := RepeatByte($EE, 6);
  LWriter := TQuicWriter.Create(LData, 0, 6);
  CheckTrue(LWriter.TryWriteZeros(4), 'reserve');
  LWriter.RewriteVarInt(0, 37, 2);
  LWriter.RewriteVarInt(2, 5, 2);
  CheckEqualBytes('two byte forms', DecodeHex('40254005eeee'), LData);
end;

procedure TTestQuicReaderWriter.TestRewriteOutsideWhatWasWrittenIsRefused;
var
  LData: TBytes;
  LWriter: TQuicWriter;
  LRaised: Int32;
begin
  LData := RepeatByte($EE, 8);
  LWriter := TQuicWriter.Create(LData, 2, 6);
  CheckTrue(LWriter.TryWriteZeros(2), 'reserve');
  LRaised := 0;
  try
    LWriter.RewriteVarInt(1, 1, 2);
  except
    on EQuicArgumentException do
      Inc(LRaised);
  end;
  try
    LWriter.RewriteVarInt(3, 1, 2);
  except
    on EQuicArgumentException do
      Inc(LRaised);
  end;
  try
    // a value that does not fit the width
    LWriter.RewriteVarInt(2, 16384, 2);
  except
    on EQuicArgumentException do
      Inc(LRaised);
  end;
  CheckEquals(3, LRaised, 'before, past and too wide');
  CheckEqualBytes('untouched', DecodeHex('eeee0000eeeeeeee'), LData);
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicReaderWriter);
{$ELSE}
  RegisterTest(TTestQuicReaderWriter.Suite);
{$ENDIF FPC}

end.
