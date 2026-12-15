{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit DataEncodingTests;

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
  QlpDataEncoding,
  QlpQuicExceptions,
  QuicLibTestBase;

type
  /// <summary>The hex encoding and decoding.</summary>
  TTestDataEncoding = class(TQuicLibTestCaseBase)
  strict private
    procedure CheckEncodeRefused(AOffset, ACount: Int32);
    procedure CheckDecodeRefused(const AHex: string);
  published
    procedure TestEncodesInEitherCase;
    procedure TestEncodesARange;
    procedure TestRefusesARangeOutsideTheData;
    procedure TestDecodesEitherCase;
    procedure TestRefusesMalformedText;
    procedure TestEveryByteRoundTrips;
  end;

implementation

{ TTestDataEncoding }

procedure TTestDataEncoding.CheckEncodeRefused(AOffset, ACount: Int32);
begin
  try
    TDataEncoding.HexEncode(TBytes.Create(1, 2, 3), AOffset, ACount);
    Fail(Format('offset %d, count %d was accepted', [AOffset, ACount]));
  except
    on EQuicArgumentException do
      ;
  end;
end;

procedure TTestDataEncoding.CheckDecodeRefused(const AHex: string);
var
  LBytes: TBytes;
begin
  LBytes := TBytes.Create(1);
  CheckFalse(TDataEncoding.TryHexDecode(AHex, LBytes), AHex);
  CheckEquals(0, System.Length(LBytes), 'no bytes of ' + AHex);
  try
    TDataEncoding.HexDecode(AHex);
    Fail(AHex + ' was accepted');
  except
    on EQuicArgumentException do
      ;
  end;
end;

procedure TTestDataEncoding.TestEncodesInEitherCase;
var
  LData: TBytes;
begin
  LData := TBytes.Create($00, $09, $AB, $FF);
  CheckEquals('0009abff', TDataEncoding.HexEncode(LData), 'lower by default');
  CheckEquals('0009ABFF', TDataEncoding.HexEncode(LData, THexCase.Upper), 'upper');
  CheckEquals('', TDataEncoding.HexEncode(nil), 'no bytes');
end;

procedure TTestDataEncoding.TestEncodesARange;
var
  LData: TBytes;
begin
  LData := TBytes.Create($01, $AB, $CD, $04);
  CheckEquals('abcd', TDataEncoding.HexEncode(LData, 1, 2), 'the middle');
  CheckEquals('CD04', TDataEncoding.HexEncode(LData, 2, 2, THexCase.Upper), 'the end');
  CheckEquals('', TDataEncoding.HexEncode(LData, 4, 0), 'empty at the end');
end;

procedure TTestDataEncoding.TestRefusesARangeOutsideTheData;
begin
  CheckEncodeRefused(-1, 1);
  CheckEncodeRefused(0, -1);
  CheckEncodeRefused(0, 4);
  CheckEncodeRefused(3, 1);
  CheckEncodeRefused(4, 0);
  CheckEncodeRefused(1, MaxInt);
end;

procedure TTestDataEncoding.TestDecodesEitherCase;
var
  LBytes: TBytes;
begin
  CheckEqualBytes('mixed case', TBytes.Create($0A, $BC, $DE), TDataEncoding.HexDecode('0aBcDE'));
  CheckTrue(TDataEncoding.TryHexDecode('', LBytes), 'no digits');
  CheckEquals(0, System.Length(LBytes), 'no bytes');
end;

procedure TTestDataEncoding.TestRefusesMalformedText;
begin
  CheckDecodeRefused('0');
  CheckDecodeRefused('abc');
  CheckDecodeRefused('0g');
  CheckDecodeRefused('g0');
  CheckDecodeRefused('00 1');
  CheckDecodeRefused('0 ');
  CheckDecodeRefused(' 0');
  CheckDecodeRefused('$1');
end;

procedure TTestDataEncoding.TestEveryByteRoundTrips;
var
  LData: TBytes;
  LI: Int32;
begin
  LData := nil;
  SetLength(LData, 256);
  for LI := 0 to 255 do
    LData[LI] := Byte(LI);
  CheckEqualBytes('lower', LData, TDataEncoding.HexDecode(TDataEncoding.HexEncode(LData)));
  CheckEqualBytes('upper', LData,
    TDataEncoding.HexDecode(TDataEncoding.HexEncode(LData, THexCase.Upper)));
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestDataEncoding);
{$ELSE}
  RegisterTest(TTestDataEncoding.Suite);
{$ENDIF FPC}

end.
