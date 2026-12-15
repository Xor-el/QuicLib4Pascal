{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit ArrayUtilitiesTests;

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
  QlpArrayUtilities,
  QuicLibTestBase;

type
  /// <summary>An element with a key, for the keyed searches.</summary>
  TQuicKeyedItem = record
    Key: Int32;
    Name: string;
  end;

  /// <summary>The array helpers, over literal arrays with hand-written expected
  /// results.</summary>
  TTestArrayUtilities = class(TQuicLibTestCaseBase)
  strict private
    class function KeyOf(const AItem: TQuicKeyedItem): Int32; static;
    function Item(AKey: Int32; const AName: string): TQuicKeyedItem;
    function Items: TArray<TQuicKeyedItem>;
    function Names(const AItems: TArray<TQuicKeyedItem>): string;
  published
    procedure TestConcatTwoArrays;
    procedure TestConcatWithEmptySides;
    procedure TestConcatIsAFreshArray;
    procedure TestConcatMany;
    procedure TestConcatNone;
    procedure TestIsAllZero;
    procedure TestAreEqualBytes;
    procedure TestAreEqualEmptyBytes;
    procedure TestAreEqualSpan;
    procedure TestAreEqualSpanOfDifferentLength;
    procedure TestAreEqualEmptySpan;
    procedure TestCompareEqualArraysIsZero;
    procedure TestCompareEmptyWithEmptyIsZero;
    procedure TestCompareEmptyBeforeNonEmpty;
    procedure TestCompareNonEmptyAfterEmpty;
    procedure TestComparePrefixSortsFirst;
    procedure TestCompareLongerAfterItsPrefix;
    procedure TestCompareFirstDifferingByteDecides;
    procedure TestCompareIsUnsigned;
    procedure TestCompareIsAntisymmetric;
    procedure TestAppend;
    procedure TestConcatGeneric;
    procedure TestDeepCopySharesNothing;
    procedure TestDeepCopyOfEmpty;
    procedure TestRemoveKey;
    procedure TestRemoveAnAbsentKey;
    procedure TestRemoveEveryElement;
    procedure TestAreEqualSameElements;
    procedure TestAreEqualDifferentLength;
    procedure TestAreEqualDifferentElement;
    procedure TestAreEqualBothEmpty;
    procedure TestAreEqualNilAndEmpty;
    procedure TestContains;
    procedure TestIndexOfKey;
  end;

implementation

{ TTestArrayUtilities }

class function TTestArrayUtilities.KeyOf(const AItem: TQuicKeyedItem): Int32;
begin
  Result := AItem.Key;
end;

function TTestArrayUtilities.Item(AKey: Int32; const AName: string): TQuicKeyedItem;
begin
  Result.Key := AKey;
  Result.Name := AName;
end;

function TTestArrayUtilities.Items: TArray<TQuicKeyedItem>;
begin
  Result := nil;
  SetLength(Result, 4);
  Result[0] := Item(1, 'a');
  Result[1] := Item(2, 'b');
  Result[2] := Item(1, 'c');
  Result[3] := Item(3, 'd');
end;

function TTestArrayUtilities.Names(const AItems: TArray<TQuicKeyedItem>): string;
var
  LI: Int32;
begin
  Result := '';
  for LI := 0 to System.Length(AItems) - 1 do
    Result := Result + AItems[LI].Name;
end;

procedure TTestArrayUtilities.TestConcatTwoArrays;
begin
  CheckEqualBytes('the two in order', TBytes.Create($01, $02, $03),
    TArrayUtilities.Concat(TBytes.Create($01, $02), TBytes.Create($03)));
end;

procedure TTestArrayUtilities.TestConcatWithEmptySides;
begin
  CheckEqualBytes('empty first', TBytes.Create($01),
    TArrayUtilities.Concat(nil, TBytes.Create($01)));
  CheckEqualBytes('empty second', TBytes.Create($01),
    TArrayUtilities.Concat(TBytes.Create($01), nil));
  CheckEquals(0, System.Length(TArrayUtilities.Concat(TBytes(nil), TBytes(nil))),
    'both empty');
end;

procedure TTestArrayUtilities.TestConcatIsAFreshArray;
var
  LSource, LResult: TBytes;
begin
  LSource := TBytes.Create($01);
  LResult := TArrayUtilities.Concat(LSource, nil);
  LResult[0] := $FF;
  CheckEquals($01, LSource[0], 'the source is untouched');
end;

procedure TTestArrayUtilities.TestConcatMany;
begin
  CheckEqualBytes('every one in order', TBytes.Create($01, $02, $03, $04),
    TArrayUtilities.Concat([TBytes.Create($01), nil, TBytes.Create($02, $03),
    TBytes.Create($04)]));
end;

procedure TTestArrayUtilities.TestConcatNone;
begin
  CheckEquals(0, System.Length(TArrayUtilities.Concat([])), 'no arrays');
end;

procedure TTestArrayUtilities.TestIsAllZero;
begin
  CheckTrue(TArrayUtilities.IsAllZero(nil), 'empty');
  CheckTrue(TArrayUtilities.IsAllZero(TBytes.Create($00, $00)), 'zeros');
  CheckFalse(TArrayUtilities.IsAllZero(TBytes.Create($01, $00)), 'the first byte');
  CheckFalse(TArrayUtilities.IsAllZero(TBytes.Create($00, $80)), 'the last byte');
end;

procedure TTestArrayUtilities.TestAreEqualBytes;
begin
  CheckTrue(TArrayUtilities.AreEqual(TBytes.Create($01, $02), TBytes.Create($01, $02)),
    'equal byte arrays');
  CheckFalse(TArrayUtilities.AreEqual(TBytes.Create($01, $02), TBytes.Create($01, $03)),
    'a different byte');
  CheckFalse(TArrayUtilities.AreEqual(TBytes.Create($01), TBytes.Create($01, $02)),
    'a prefix');
end;

procedure TTestArrayUtilities.TestAreEqualEmptyBytes;
begin
  CheckTrue(TArrayUtilities.AreEqual(TBytes(nil), TBytes(nil)), 'two empty arrays');
  CheckFalse(TArrayUtilities.AreEqual(TBytes(nil), TBytes.Create($00)),
    'empty against one byte');
end;

procedure TTestArrayUtilities.TestAreEqualSpan;
var
  LData: TBytes;
begin
  LData := TBytes.Create($09, $01, $02, $09);
  CheckTrue(TArrayUtilities.AreEqual(LData, 1, 2, TBytes.Create($01, $02)), 'inside');
  CheckTrue(TArrayUtilities.AreEqual(LData, 0, 4, TBytes.Create($09, $01, $02, $09)),
    'the whole array');
  CheckTrue(TArrayUtilities.AreEqual(LData, 3, 1, TBytes.Create($09)), 'at the end');
  CheckFalse(TArrayUtilities.AreEqual(LData, 1, 2, TBytes.Create($01, $03)),
    'the last byte differs');
  CheckFalse(TArrayUtilities.AreEqual(LData, 0, 2, TBytes.Create($01, $02)),
    'another offset');
end;

procedure TTestArrayUtilities.TestAreEqualSpanOfDifferentLength;
var
  LData: TBytes;
begin
  LData := TBytes.Create($01, $02, $03);
  CheckFalse(TArrayUtilities.AreEqual(LData, 0, 2, TBytes.Create($01)), 'a longer span');
  CheckFalse(TArrayUtilities.AreEqual(LData, 0, 2, TBytes.Create($01, $02, $03)),
    'a shorter span');
end;

procedure TTestArrayUtilities.TestAreEqualEmptySpan;
begin
  CheckTrue(TArrayUtilities.AreEqual(nil, 0, 0, nil), 'of an empty array');
  CheckTrue(TArrayUtilities.AreEqual(TBytes.Create($01), 1, 0, nil), 'at the end');
  CheckFalse(TArrayUtilities.AreEqual(TBytes.Create($01), 0, 0, TBytes.Create($01)),
    'against one byte');
end;

procedure TTestArrayUtilities.TestCompareEqualArraysIsZero;
begin
  CheckEquals(0, TArrayUtilities.CompareLexicographic(TBytes.Create($01, $02, $03),
    TBytes.Create($01, $02, $03)));
end;

procedure TTestArrayUtilities.TestCompareEmptyWithEmptyIsZero;
begin
  CheckEquals(0, TArrayUtilities.CompareLexicographic(nil, nil));
end;

procedure TTestArrayUtilities.TestCompareEmptyBeforeNonEmpty;
begin
  CheckTrue(TArrayUtilities.CompareLexicographic(nil, TBytes.Create($00)) < 0,
    'empty sorts before a one-byte array');
end;

procedure TTestArrayUtilities.TestCompareNonEmptyAfterEmpty;
begin
  CheckTrue(TArrayUtilities.CompareLexicographic(TBytes.Create($00), nil) > 0,
    'a one-byte array sorts after empty');
end;

procedure TTestArrayUtilities.TestComparePrefixSortsFirst;
begin
  CheckTrue(TArrayUtilities.CompareLexicographic(TBytes.Create($01, $02),
    TBytes.Create($01, $02, $00)) < 0, 'a prefix sorts before the longer array');
end;

procedure TTestArrayUtilities.TestCompareLongerAfterItsPrefix;
begin
  CheckTrue(TArrayUtilities.CompareLexicographic(TBytes.Create($01, $02, $00),
    TBytes.Create($01, $02)) > 0, 'the longer array sorts after its prefix');
end;

procedure TTestArrayUtilities.TestCompareFirstDifferingByteDecides;
begin
  CheckTrue(TArrayUtilities.CompareLexicographic(TBytes.Create($01, $02, $FF),
    TBytes.Create($01, $03, $00)) < 0, 'the second byte decides, not the later bytes');
  CheckTrue(TArrayUtilities.CompareLexicographic(TBytes.Create($02, $00),
    TBytes.Create($01, $FF, $FF)) > 0, 'the first byte decides, not the length');
end;

procedure TTestArrayUtilities.TestCompareIsUnsigned;
begin
  CheckTrue(TArrayUtilities.CompareLexicographic(TBytes.Create($7F),
    TBytes.Create($80)) < 0, '$80 sorts after $7F');
  CheckTrue(TArrayUtilities.CompareLexicographic(TBytes.Create($FF),
    TBytes.Create($7F)) > 0, '$FF sorts after $7F');
  CheckTrue(TArrayUtilities.CompareLexicographic(TBytes.Create($00),
    TBytes.Create($FF)) < 0, '$FF sorts after $00');
end;

procedure TTestArrayUtilities.TestCompareIsAntisymmetric;
begin
  CheckTrue(TArrayUtilities.CompareLexicographic(TBytes.Create($01, $80),
    TBytes.Create($01, $7F)) > 0, 'forward direction is positive');
  CheckTrue(TArrayUtilities.CompareLexicographic(TBytes.Create($01, $7F),
    TBytes.Create($01, $80)) < 0, 'reverse direction is negative');
end;

procedure TTestArrayUtilities.TestAppend;
var
  LItems: TArray<UInt64>;
begin
  LItems := nil;
  TArrayUtilities.Append<UInt64>(LItems, 7);
  TArrayUtilities.Append<UInt64>(LItems, 9);
  CheckEquals(2, System.Length(LItems), 'grown by one each time');
  CheckEqualsUInt64(7, LItems[0], 'the first');
  CheckEqualsUInt64(9, LItems[1], 'the second');
end;

procedure TTestArrayUtilities.TestConcatGeneric;
var
  LResult: TArray<string>;
begin
  LResult := TArrayUtilities.Concat<string>(TArray<string>.Create('a', 'b'),
    TArray<string>.Create('c'));
  CheckEquals(3, System.Length(LResult), 'every element');
  CheckEquals('abc', LResult[0] + LResult[1] + LResult[2], 'in order');
  CheckEquals(0, System.Length(TArrayUtilities.Concat<string>(nil, nil)), 'both empty');
end;

procedure TTestArrayUtilities.TestDeepCopySharesNothing;
var
  LSource, LCopy: TArray<TBytes>;
begin
  LSource := TArray<TBytes>.Create(TBytes.Create($01, $02), nil, TBytes.Create($03));
  LCopy := TArrayUtilities.DeepCopy<Byte>(LSource);
  CheckEquals(3, System.Length(LCopy), 'every inner array');
  CheckEqualBytes('the first', TBytes.Create($01, $02), LCopy[0]);
  CheckEquals(0, System.Length(LCopy[1]), 'the empty one');
  CheckEqualBytes('the last', TBytes.Create($03), LCopy[2]);
  LCopy[0][0] := $FF;
  LCopy[2] := nil;
  CheckEquals($01, LSource[0][0], 'an inner array is not shared');
  CheckEquals(1, System.Length(LSource[2]), 'nor is the outer one');
end;

procedure TTestArrayUtilities.TestDeepCopyOfEmpty;
begin
  CheckEquals(0, System.Length(TArrayUtilities.DeepCopy<Byte>(nil)));
end;

procedure TTestArrayUtilities.TestRemoveKey;
var
  LItems: TArray<TQuicKeyedItem>;
begin
  LItems := Items;
  TArrayUtilities.RemoveKey<TQuicKeyedItem, Int32>(LItems, KeyOf, 1);
  CheckEquals('bd', Names(LItems), 'every match goes, the order stays');
end;

procedure TTestArrayUtilities.TestRemoveAnAbsentKey;
var
  LItems: TArray<TQuicKeyedItem>;
begin
  LItems := Items;
  TArrayUtilities.RemoveKey<TQuicKeyedItem, Int32>(LItems, KeyOf, 9);
  CheckEquals('abcd', Names(LItems), 'unchanged');
end;

procedure TTestArrayUtilities.TestRemoveEveryElement;
var
  LItems: TArray<TQuicKeyedItem>;
begin
  LItems := TArray<TQuicKeyedItem>.Create(Item(5, 'a'), Item(5, 'b'));
  TArrayUtilities.RemoveKey<TQuicKeyedItem, Int32>(LItems, KeyOf, 5);
  CheckEquals(0, System.Length(LItems), 'none left');
end;

procedure TTestArrayUtilities.TestAreEqualSameElements;
begin
  CheckTrue(TArrayUtilities.AreEqual<string>(TArray<string>.Create('h3', 'hq'),
    TArray<string>.Create('h3', 'hq')), 'same elements in the same order');
end;

procedure TTestArrayUtilities.TestAreEqualDifferentLength;
begin
  CheckFalse(TArrayUtilities.AreEqual<string>(TArray<string>.Create('h3'),
    TArray<string>.Create('h3', 'hq')), 'a prefix is not equal');
  CheckFalse(TArrayUtilities.AreEqual<string>(TArray<string>.Create('h3', 'hq'),
    TArray<string>.Create('h3')), 'a longer array is not equal to its prefix');
end;

procedure TTestArrayUtilities.TestAreEqualDifferentElement;
begin
  CheckFalse(TArrayUtilities.AreEqual<string>(TArray<string>.Create('h3', 'hq'),
    TArray<string>.Create('h3', 'h2')), 'the last element differs');
  CheckFalse(TArrayUtilities.AreEqual<string>(TArray<string>.Create('h3', 'hq'),
    TArray<string>.Create('hq', 'h3')), 'the order differs');
end;

procedure TTestArrayUtilities.TestAreEqualBothEmpty;
var
  LFirst, LSecond: TArray<string>;
begin
  SetLength(LFirst, 0);
  SetLength(LSecond, 0);
  CheckTrue(TArrayUtilities.AreEqual<string>(LFirst, LSecond), 'two empty arrays');
end;

procedure TTestArrayUtilities.TestAreEqualNilAndEmpty;
var
  LNil, LEmpty: TArray<string>;
begin
  LNil := nil;
  SetLength(LEmpty, 0);
  CheckTrue(TArrayUtilities.AreEqual<string>(LNil, LEmpty), 'nil equals an empty array');
  CheckFalse(TArrayUtilities.AreEqual<string>(LNil, TArray<string>.Create('h3')),
    'nil differs from a one-element array');
end;

procedure TTestArrayUtilities.TestContains;
var
  LItems: TArray<UInt32>;
begin
  LItems := TArray<UInt32>.Create(1, $6B3343CF);
  CheckTrue(TArrayUtilities.Contains<UInt32>(LItems, 1), 'the first');
  CheckTrue(TArrayUtilities.Contains<UInt32>(LItems, $6B3343CF), 'the last');
  CheckFalse(TArrayUtilities.Contains<UInt32>(LItems, 2), 'absent');
  CheckFalse(TArrayUtilities.Contains<UInt32>(nil, 1), 'in an empty array');
end;

procedure TTestArrayUtilities.TestIndexOfKey;
begin
  CheckEquals(0, TArrayUtilities.IndexOfKey<TQuicKeyedItem, Int32>(Items, KeyOf, 1),
    'the first of two');
  CheckEquals(3, TArrayUtilities.IndexOfKey<TQuicKeyedItem, Int32>(Items, KeyOf, 3),
    'the last');
  CheckEquals(-1, TArrayUtilities.IndexOfKey<TQuicKeyedItem, Int32>(Items, KeyOf, 9),
    'absent');
  CheckEquals(-1, TArrayUtilities.IndexOfKey<TQuicKeyedItem, Int32>(nil, KeyOf, 1),
    'in an empty array');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestArrayUtilities);
{$ELSE}
  RegisterTest(TTestArrayUtilities.Suite);
{$ENDIF FPC}

end.
