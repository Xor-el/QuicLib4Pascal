{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicVarIntTests;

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
  QlpQuicVarInt,
  QuicLibTestBase;

type
  /// <summary>The variable-length integer, against the samples of RFC 9000 A.1.</summary>
  TTestQuicVarInt = class(TQuicLibTestCaseBase)
  strict private
    procedure CheckDecodes(const AHex: string; AValue: UInt64);
    procedure CheckEncodes(AValue: UInt64; const AHex: string);
  published
    procedure TestDecodesEightByteSample;
    procedure TestDecodesFourByteSample;
    procedure TestDecodesTwoByteSample;
    procedure TestDecodesOneByteSample;
    procedure TestDecodesNonMinimalSample;
    procedure TestEncodesTheShortestForm;
    procedure TestEncodedLengthBoundaries;
    procedure TestValueAboveTheMaximumIsRefused;
    procedure TestTruncatedEncodingIsRefused;
    procedure TestDecodeStopsAtTheLimit;
    procedure TestSpanOutsideTheArrayIsRefused;
  end;

implementation

{ TTestQuicVarInt }

procedure TTestQuicVarInt.CheckDecodes(const AHex: string; AValue: UInt64);
var
  LData: TBytes;
  LValue: UInt64;
  LLength: Int32;
begin
  LData := DecodeHex(AHex);
  CheckTrue(TQuicVarInt.TryDecode(LData, 0, System.Length(LData), LValue, LLength), AHex);
  CheckTrue(LValue = AValue, 'value of ' + AHex);
  CheckEquals(System.Length(LData), LLength, 'length of ' + AHex);
end;

procedure TTestQuicVarInt.CheckEncodes(AValue: UInt64; const AHex: string);
var
  LData: TBytes;
begin
  LData := nil;
  SetLength(LData, TQuicVarInt.EncodedLength(AValue));
  TQuicVarInt.Encode(LData, 0, AValue);
  CheckEqualBytes('encoding', DecodeHex(AHex), LData);
end;

procedure TTestQuicVarInt.TestDecodesEightByteSample;
begin
  CheckDecodes('c2197c5eff14e88c', UInt64(151288809941952652));
end;

procedure TTestQuicVarInt.TestDecodesFourByteSample;
begin
  CheckDecodes('9d7f3e7d', 494878333);
end;

procedure TTestQuicVarInt.TestDecodesTwoByteSample;
begin
  CheckDecodes('7bbd', 15293);
end;

procedure TTestQuicVarInt.TestDecodesOneByteSample;
begin
  CheckDecodes('25', 37);
end;

procedure TTestQuicVarInt.TestDecodesNonMinimalSample;
begin
  CheckDecodes('4025', 37);
end;

procedure TTestQuicVarInt.TestEncodesTheShortestForm;
begin
  CheckEncodes(37, '25');
  CheckEncodes(15293, '7bbd');
  CheckEncodes(494878333, '9d7f3e7d');
  CheckEncodes(UInt64(151288809941952652), 'c2197c5eff14e88c');
end;

procedure TTestQuicVarInt.TestEncodedLengthBoundaries;
begin
  CheckEquals(1, TQuicVarInt.EncodedLength(0), '0');
  CheckEquals(1, TQuicVarInt.EncodedLength(63), '63');
  CheckEquals(2, TQuicVarInt.EncodedLength(64), '64');
  CheckEquals(2, TQuicVarInt.EncodedLength(16383), '16383');
  CheckEquals(4, TQuicVarInt.EncodedLength(16384), '16384');
  CheckEquals(4, TQuicVarInt.EncodedLength(1073741823), '2^30 - 1');
  CheckEquals(8, TQuicVarInt.EncodedLength(1073741824), '2^30');
  CheckEquals(8, TQuicVarInt.EncodedLength(TQuicVarInt.MaxValue), '2^62 - 1');
end;

procedure TTestQuicVarInt.TestValueAboveTheMaximumIsRefused;
var
  LRaised: Boolean;
begin
  LRaised := False;
  try
    TQuicVarInt.EncodedLength(TQuicVarInt.MaxValue + 1);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, '2^62 refused');
end;

procedure TTestQuicVarInt.TestTruncatedEncodingIsRefused;
var
  LData: TBytes;
  LValue: UInt64;
  LLength: Int32;
begin
  LData := DecodeHex('9d7f3e');
  CheckFalse(TQuicVarInt.TryDecode(LData, 0, System.Length(LData), LValue, LLength), 'truncated');
  CheckEquals(0, LLength, 'nothing consumed');
  CheckFalse(TQuicVarInt.TryDecode(LData, 3, System.Length(LData), LValue, LLength), 'empty');
end;

procedure TTestQuicVarInt.TestDecodeStopsAtTheLimit;
var
  LData: TBytes;
  LValue: UInt64;
  LLength: Int32;
begin
  // the bytes are there, the limit is not
  LData := DecodeHex('9d7f3e7d');
  CheckFalse(TQuicVarInt.TryDecode(LData, 0, 3, LValue, LLength), 'past the limit');
end;

procedure TTestQuicVarInt.TestSpanOutsideTheArrayIsRefused;
var
  LData: TBytes;
  LValue: UInt64;
  LLength: Int32;
  LRaised: Boolean;
begin
  LData := DecodeHex('25');
  LRaised := False;
  try
    TQuicVarInt.TryDecode(LData, 0, 2, LValue, LLength);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'limit beyond the array');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicVarInt);
{$ELSE}
  RegisterTest(TTestQuicVarInt.Suite);
{$ENDIF FPC}

end.
