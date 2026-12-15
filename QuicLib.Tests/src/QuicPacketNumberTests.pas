{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicPacketNumberTests;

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
  QlpPacketNumber,
  QuicLibTestBase;

type
  /// <summary>Packet number truncation and expansion (RFC 9000 17.1, A.2, A.3).</summary>
  TTestQuicPacketNumber = class(TQuicLibTestCaseBase)
  strict private
    procedure CheckRefused(APacketNumber, ALargestAcked: UInt64; AHasLargest: Boolean);
  published
    procedure TestEncodedLengthExamplesOfAppendixA;
    procedure TestEncodedLengthWithoutAnAcknowledgment;
    procedure TestEncodedLengthBoundaries;
    procedure TestARangeTooWideIsRefused;
    procedure TestAnAcknowledgedNumberIsRefused;
    procedure TestWriteAndReadEveryLength;
    procedure TestDecodeExampleOfAppendixA;
    procedure TestDecodeWindowBoundaries;
    procedure TestDecodeDoesNotWrapAtTheTop;
    procedure TestDecodeDoesNotWrapAtTheBottom;
    procedure TestDecodeUndoesTheTruncation;
  end;

implementation

const
  TopNumber = TPacketNumber.MaxPacketNumber;

{ TTestQuicPacketNumber }

procedure TTestQuicPacketNumber.CheckRefused(APacketNumber, ALargestAcked: UInt64;
  AHasLargest: Boolean);
begin
  try
    TPacketNumber.EncodedLength(APacketNumber, ALargestAcked, AHasLargest);
    Fail('expected EQuicArgumentException');
  except
    on EQuicArgumentException do
      CheckTrue(True);
  end;
end;

procedure TTestQuicPacketNumber.TestEncodedLengthExamplesOfAppendixA;
begin
  CheckEquals(2, TPacketNumber.EncodedLength($AC5C02, $ABE8B3, True), '16 bits');
  CheckEquals(3, TPacketNumber.EncodedLength($ACE8FE, $ABE8B3, True), '24 bits');
end;

procedure TTestQuicPacketNumber.TestEncodedLengthWithoutAnAcknowledgment;
begin
  CheckEquals(1, TPacketNumber.EncodedLength(0, 0, False), 'first');
  CheckEquals(1, TPacketNumber.EncodedLength(127, 0, False), '128 outstanding');
  CheckEquals(2, TPacketNumber.EncodedLength(128, 0, False), '129 outstanding');
end;

procedure TTestQuicPacketNumber.TestEncodedLengthBoundaries;
begin
  CheckEquals(1, TPacketNumber.EncodedLength(1000 + 128, 1000, True), '2^7');
  CheckEquals(2, TPacketNumber.EncodedLength(1000 + 129, 1000, True), '2^7 + 1');
  CheckEquals(2, TPacketNumber.EncodedLength(1000 + 32768, 1000, True), '2^15');
  CheckEquals(3, TPacketNumber.EncodedLength(1000 + 32769, 1000, True), '2^15 + 1');
  CheckEquals(3, TPacketNumber.EncodedLength(1000 + $800000, 1000, True), '2^23');
  CheckEquals(4, TPacketNumber.EncodedLength(1000 + $800001, 1000, True), '2^23 + 1');
  CheckEquals(4, TPacketNumber.EncodedLength(1000 + UInt64($80000000), 1000, True), '2^31');
end;

procedure TTestQuicPacketNumber.TestARangeTooWideIsRefused;
begin
  CheckRefused(1000 + UInt64($80000001), 1000, True);
end;

procedure TTestQuicPacketNumber.TestAnAcknowledgedNumberIsRefused;
begin
  CheckRefused(10, 10, True);
end;

procedure TTestQuicPacketNumber.TestWriteAndReadEveryLength;
const
  Truncated: array[1..4] of UInt32 = ($EF, $CDEF, $ABCDEF, $89ABCDEF);
var
  LLength: Int32;
  LBuffer: TBytes;
  LWriter: TQuicWriter;
  LReader: TQuicReader;
  LValue: UInt32;
begin
  for LLength := 1 to 4 do
  begin
    LBuffer := RepeatByte($11, 4);
    LWriter := TQuicWriter.Create(LBuffer, 0, 4);
    CheckTrue(TPacketNumber.TryWrite(LWriter, UInt64($0123456789ABCDEF), LLength), 'write');
    CheckEquals(LLength, LWriter.Position, 'length');
    CheckEqualBytes('big endian', CopySpan(DecodeHex('89abcdef'), 4 - LLength, LLength),
      CopySpan(LBuffer, 0, LLength));
    LReader := TQuicReader.Create(LBuffer, 0, LLength);
    CheckTrue(TPacketNumber.TryRead(LReader, LLength, LValue), 'read');
    CheckEquals(Int64(Truncated[LLength]), Int64(LValue), 'value');
    LReader := TQuicReader.Create(LBuffer, 0, LLength - 1);
    CheckFalse(TPacketNumber.TryRead(LReader, LLength, LValue), 'short');
  end;
end;

procedure TTestQuicPacketNumber.TestDecodeExampleOfAppendixA;
begin
  CheckEqualsUInt64(UInt64($A82F9B32), TPacketNumber.Decode($A82F30EA, True, $9B32, 2), 'example');
end;

procedure TTestQuicPacketNumber.TestDecodeWindowBoundaries;
begin
  // expected 1000: the window is above 1000 - 128 and at most 1000 + 128
  CheckEqualsUInt64(UInt64(873), TPacketNumber.Decode(999, True, 873 and $FF, 1), 'low edge');
  CheckEqualsUInt64(UInt64(872 + 256), TPacketNumber.Decode(999, True, 872 and $FF, 1), 'below');
  CheckEqualsUInt64(UInt64(1128), TPacketNumber.Decode(999, True, 1128 and $FF, 1), 'high edge');
  CheckEqualsUInt64(UInt64(1129 - 256), TPacketNumber.Decode(999, True, 1129 and $FF, 1), 'above');
end;

procedure TTestQuicPacketNumber.TestDecodeDoesNotWrapAtTheTop;
begin
  CheckEqualsUInt64(TopNumber - 255, TPacketNumber.Decode(TopNumber - 1, True, 0, 1), 'stays');
end;

procedure TTestQuicPacketNumber.TestDecodeDoesNotWrapAtTheBottom;
begin
  CheckEqualsUInt64(UInt64(255), TPacketNumber.Decode(0, False, 255, 1), 'no number below zero');
end;

procedure TTestQuicPacketNumber.TestDecodeUndoesTheTruncation;
var
  LI, LLength: Int32;
  LLargest, LNumber, LGap: UInt64;
  LTruncated: UInt32;
  LBuffer: TBytes;
  LWriter: TQuicWriter;
  LReader: TQuicReader;
begin
  LLargest := 0;
  LGap := 1;
  for LI := 0 to 2000 do
  begin
    LGap := (LGap * 7 + 13) mod 100000;
    LNumber := LLargest + LGap + 1;
    LLength := TPacketNumber.EncodedLength(LNumber, LLargest, True);
    LBuffer := RepeatByte(0, 4);
    LWriter := TQuicWriter.Create(LBuffer, 0, 4);
    TPacketNumber.TryWrite(LWriter, LNumber, LLength);
    LReader := TQuicReader.Create(LBuffer, 0, LLength);
    TPacketNumber.TryRead(LReader, LLength, LTruncated);
    CheckEqualsUInt64(LNumber, TPacketNumber.Decode(LLargest, True, LTruncated, LLength),
      UIntToStr(LNumber));
    LLargest := LNumber;
  end;
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicPacketNumber);
{$ELSE}
  RegisterTest(TTestQuicPacketNumber.Suite);
{$ENDIF FPC}

end.
