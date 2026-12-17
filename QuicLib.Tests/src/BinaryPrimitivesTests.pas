{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit BinaryPrimitivesTests;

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
  QlpBitOperations,
  QlpBinaryPrimitives,
  QuicLibTestBase;

type
  /// <summary>Byte reversal and the bounds-checked reads and writes.</summary>
  TTestBinaryPrimitives = class(TQuicLibTestCaseBase)
  strict private
    procedure CheckRefused(const AData: TBytes; AOffset, AWidth: Int32);
  published
    procedure TestReversesByteOrder;
    procedure TestReadsAtUnalignedOffsets;
    procedure TestWritesAtUnalignedOffsets;
    procedure TestLastWholeValueFits;
    procedure TestAccessOutsideTheArrayIsRefused;
    procedure TestThreeByteValues;
    procedure TestThreeByteAccessOutsideTheArrayIsRefused;
    procedure TestTheLittleEndianRead;
  end;

implementation

{ TTestBinaryPrimitives }

procedure TTestBinaryPrimitives.CheckRefused(const AData: TBytes; AOffset, AWidth: Int32);
var
  LBefore: TBytes;
  LReadRaised, LWriteRaised: Boolean;
begin
  LBefore := Copy(AData);
  LReadRaised := False;
  try
    case AWidth of
      2:
        TBinaryPrimitives.ReadUInt16BigEndian(AData, AOffset);
      4:
        TBinaryPrimitives.ReadUInt32BigEndian(AData, AOffset);
    else
      TBinaryPrimitives.ReadUInt64BigEndian(AData, AOffset);
    end;
  except
    on EQuicArgumentException do
      LReadRaised := True;
  end;
  CheckTrue(LReadRaised, Format('read %d at %d', [AWidth, AOffset]));
  LWriteRaised := False;
  try
    case AWidth of
      2:
        TBinaryPrimitives.WriteUInt16BigEndian(AData, AOffset, 0);
      4:
        TBinaryPrimitives.WriteUInt32BigEndian(AData, AOffset, 0);
    else
      TBinaryPrimitives.WriteUInt64BigEndian(AData, AOffset, 0);
    end;
  except
    on EQuicArgumentException do
      LWriteRaised := True;
  end;
  CheckTrue(LWriteRaised, Format('write %d at %d', [AWidth, AOffset]));
  CheckEqualBytes('untouched', LBefore, AData);
end;

procedure TTestBinaryPrimitives.TestReversesByteOrder;
begin
  CheckTrue(TBitOperations.ReverseBytesUInt16($81F2) = $F281, '16 bits');
  CheckTrue(TBitOperations.ReverseBytesUInt32(UInt32($81F2E3D4)) = UInt32($D4E3F281),
    '32 bits');
  CheckTrue(TBitOperations.ReverseBytesUInt64(UInt64($81F2E3D4C5B6A798)) =
    UInt64($98A7B6C5D4E3F281), '64 bits');
end;

procedure TTestBinaryPrimitives.TestReadsAtUnalignedOffsets;
var
  LData: TBytes;
begin
  LData := DecodeHex('0081f2e3d4c5b6a7988991a2b3');
  CheckTrue(TBinaryPrimitives.ReadUInt16BigEndian(LData, 1) = $81F2, '16 bits');
  CheckTrue(TBinaryPrimitives.ReadUInt32BigEndian(LData, 3) = UInt32($E3D4C5B6),
    '32 bits');
  CheckTrue(TBinaryPrimitives.ReadUInt64BigEndian(LData, 5) = UInt64($C5B6A7988991A2B3),
    '64 bits');
end;

procedure TTestBinaryPrimitives.TestWritesAtUnalignedOffsets;
var
  LData: TBytes;
begin
  LData := RepeatByte($EE, 5);
  TBinaryPrimitives.WriteUInt16BigEndian(LData, 1, $81F2);
  CheckEqualBytes('16 bits', DecodeHex('ee81f2eeee'), LData);
  LData := RepeatByte($EE, 9);
  TBinaryPrimitives.WriteUInt32BigEndian(LData, 3, UInt32($81F2E3D4));
  CheckEqualBytes('32 bits', DecodeHex('eeeeee81f2e3d4eeee'), LData);
  LData := RepeatByte($EE, 15);
  TBinaryPrimitives.WriteUInt64BigEndian(LData, 5, UInt64($81F2E3D4C5B6A798));
  CheckEqualBytes('64 bits', DecodeHex('eeeeeeeeee81f2e3d4c5b6a798eeee'), LData);
end;

procedure TTestBinaryPrimitives.TestLastWholeValueFits;
var
  LData: TBytes;
begin
  LData := DecodeHex('0102030405060708');
  CheckTrue(TBinaryPrimitives.ReadUInt16BigEndian(LData, 6) = $0708, '16 bits');
  CheckTrue(TBinaryPrimitives.ReadUInt32BigEndian(LData, 4) = UInt32($05060708),
    '32 bits');
  CheckTrue(TBinaryPrimitives.ReadUInt64BigEndian(LData, 0) = UInt64($0102030405060708),
    '64 bits');
  TBinaryPrimitives.WriteUInt16BigEndian(LData, 6, $A1A2);
  TBinaryPrimitives.WriteUInt32BigEndian(LData, 2, UInt32($B1B2B3B4));
  CheckEqualBytes('written to the end', DecodeHex('0102b1b2b3b4a1a2'), LData);
  TBinaryPrimitives.WriteUInt64BigEndian(LData, 0, UInt64($C1C2C3C4C5C6C7C8));
  CheckEqualBytes('written whole', DecodeHex('c1c2c3c4c5c6c7c8'), LData);
end;

procedure TTestBinaryPrimitives.TestAccessOutsideTheArrayIsRefused;
const
  Widths: array[0..2] of Int32 = (2, 4, 8);
var
  LData: TBytes;
  LI: Int32;
begin
  LData := DecodeHex('0102030405060708');
  for LI := 0 to High(Widths) do
  begin
    CheckRefused(LData, -1, Widths[LI]);
    CheckRefused(LData, System.Length(LData) - Widths[LI] + 1, Widths[LI]);
    // an extent that wraps in 32 bits
    CheckRefused(LData, MaxInt, Widths[LI]);
    CheckRefused(nil, 0, Widths[LI]);
  end;
end;

procedure TTestBinaryPrimitives.TestThreeByteValues;
var
  LData: TBytes;
begin
  LData := RepeatByte($EE, 6);
  TBinaryPrimitives.WriteUInt24BigEndian(LData, 1, UInt32($FF81F2E3));
  CheckEqualBytes('low three bytes', DecodeHex('ee81f2e3eeee'), LData);
  CheckTrue(TBinaryPrimitives.ReadUInt24BigEndian(LData, 1) = UInt32($81F2E3), 'read');
end;

procedure TTestBinaryPrimitives.TestThreeByteAccessOutsideTheArrayIsRefused;
var
  LData: TBytes;
  LRaised: Int32;
begin
  LData := RepeatByte($EE, 3);
  LRaised := 0;
  try
    TBinaryPrimitives.ReadUInt24BigEndian(LData, 1);
  except
    on EQuicArgumentException do
      Inc(LRaised);
  end;
  try
    TBinaryPrimitives.WriteUInt24BigEndian(LData, 1, 0);
  except
    on EQuicArgumentException do
      Inc(LRaised);
  end;
  CheckEquals(2, LRaised, 'read and write');
  CheckEqualBytes('untouched', RepeatByte($EE, 3), LData);
end;

procedure TTestBinaryPrimitives.TestTheLittleEndianRead;
var
  LData: TBytes;
  LOffsets: array[0..3] of Int32;
  LI: Int32;
  LRaised: Boolean;
begin
  LData := DecodeHex('0081f2e3d4c5b6a798');
  // an unaligned offset, and the last whole value
  CheckTrue(TBinaryPrimitives.ReadUInt64LittleEndian(LData, 1) =
    UInt64($98A7B6C5D4E3F281), '64 bits');
  LOffsets[0] := -1;
  LOffsets[1] := 2;
  // an extent that wraps in 32 bits
  LOffsets[2] := MaxInt;
  LOffsets[3] := 0;
  for LI := 0 to High(LOffsets) do
  begin
    if LI = 3 then
      LData := nil;
    LRaised := False;
    try
      TBinaryPrimitives.ReadUInt64LittleEndian(LData, LOffsets[LI]);
    except
      on EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, Format('case %d refused', [LI]));
  end;
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestBinaryPrimitives);
{$ELSE}
  RegisterTest(TTestBinaryPrimitives.Suite);
{$ENDIF FPC}

end.
