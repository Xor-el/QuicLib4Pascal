{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit IpLiteralTests;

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
  QlpIpLiteral,
  QuicLibTestBase;

type
  /// <summary>The strict parse and the canonical format of IPv4 and IPv6 literals.</summary>
  TTestIpLiteral = class(TQuicLibTestCaseBase)
  strict private
    function V4(const AText: string): Boolean;
    function V6(const AText: string): Boolean;
    procedure CheckFormat6(const AExpected, AHex: string);
  published
    procedure TestIPv4ParsesToItsOctets;
    procedure TestIPv4FormatsToItsDottedQuad;
    procedure TestIPv4RefusesAmbiguousOrMalformedQuads;
    procedure TestIPv6ParsesFullAndCompressedForms;
    procedure TestIPv6EmbeddedIPv4;
    procedure TestIPv6RefusesMalformedForms;
    procedure TestIPv6FormatsCanonically;
    procedure TestIPv6FormatsBackToItsCanonicalText;
  end;

implementation

{ TTestIpLiteral }

function TTestIpLiteral.V4(const AText: string): Boolean;
var
  LBytes: TBytes;
begin
  Result := TIpLiteral.TryParseIPv4(AText, LBytes);
end;

function TTestIpLiteral.V6(const AText: string): Boolean;
var
  LBytes: TBytes;
begin
  Result := TIpLiteral.TryParseIPv6(AText, LBytes);
end;

procedure TTestIpLiteral.CheckFormat6(const AExpected, AHex: string);
begin
  CheckEquals(AExpected, TIpLiteral.FormatIPv6(DecodeHex(AHex)), AExpected);
end;

procedure TTestIpLiteral.TestIPv4ParsesToItsOctets;
var
  LBytes: TBytes;
begin
  CheckTrue(TIpLiteral.TryParseIPv4('192.0.2.17', LBytes), 'a dotted quad parses');
  CheckEquals(4, System.Length(LBytes), 'four octets');
  CheckEquals(192, LBytes[0], 'first');
  CheckEquals(0, LBytes[1], 'second');
  CheckEquals(2, LBytes[2], 'third');
  CheckEquals(17, LBytes[3], 'fourth');
  CheckTrue(V4('0.0.0.0') and V4('255.255.255.255'), 'the range ends parse');
end;

procedure TTestIpLiteral.TestIPv4FormatsToItsDottedQuad;
var
  LBytes: TBytes;
begin
  CheckEquals('192.0.2.17', TIpLiteral.FormatIPv4(TBytes.Create(192, 0, 2, 17)), 'a dotted quad');
  CheckEquals('0.0.0.0', TIpLiteral.FormatIPv4(TBytes.Create(0, 0, 0, 0)), 'the lowest');
  CheckEquals('255.255.255.255', TIpLiteral.FormatIPv4(TBytes.Create(255, 255, 255, 255)),
    'the highest');
  CheckTrue(TIpLiteral.TryParseIPv4('10.20.30.40', LBytes), 'a quad parses');
  CheckEquals('10.20.30.40', TIpLiteral.FormatIPv4(LBytes), 'and formats back to itself');
end;

procedure TTestIpLiteral.TestIPv4RefusesAmbiguousOrMalformedQuads;
begin
  CheckFalse(V4('01.2.3.4'), 'a leading zero may read as octal');
  CheckFalse(V4('1.2.3.256'), 'an octet above 255');
  CheckFalse(V4('1.2.3'), 'three parts');
  CheckFalse(V4('1.2.3.4.5'), 'five parts');
  CheckFalse(V4('1..3.4'), 'an empty part');
  CheckFalse(V4('1.2.3.a'), 'a letter');
  CheckFalse(V4('1.2.3.1000'), 'four digits');
  CheckFalse(V4(''), 'empty');
end;

procedure TTestIpLiteral.TestIPv6ParsesFullAndCompressedForms;
var
  LBytes: TBytes;
begin
  CheckTrue(TIpLiteral.TryParseIPv6('2001:db8:0:0:0:0:0:1', LBytes), 'the full form');
  CheckEquals(16, System.Length(LBytes), 'sixteen octets');
  CheckEquals($20, LBytes[0], 'high byte');
  CheckEquals($01, LBytes[1], 'next byte');
  CheckEquals($0D, LBytes[2], 'lower-case hex digit');
  CheckEquals($B8, LBytes[3], 'lower-case hex digits');
  CheckEquals($01, LBytes[15], 'last byte');
  CheckTrue(TIpLiteral.TryParseIPv6('::1', LBytes), 'loopback');
  CheckEquals(0, LBytes[0], 'the compressed head is zero');
  CheckEquals(1, LBytes[15], 'the tail is kept');
  CheckTrue(V6('::') and V6('2001:DB8::'), 'the unspecified address and a trailing "::"');
  CheckTrue(TIpLiteral.TryParseIPv6('FE80::1', LBytes), 'upper-case hex');
  CheckEquals($FE, LBytes[0], 'upper-case hex digits');
  CheckEquals($80, LBytes[1], 'and the next byte');
end;

procedure TTestIpLiteral.TestIPv6EmbeddedIPv4;
var
  LBytes: TBytes;
begin
  CheckTrue(TIpLiteral.TryParseIPv6('::ffff:1.2.3.4', LBytes), 'a trailing embedded quad');
  CheckEquals($FF, LBytes[10], 'the mapped marker');
  CheckEquals(1, LBytes[12], 'embedded first octet');
  CheckEquals(4, LBytes[15], 'embedded last octet');
  CheckFalse(V6('::1.2.3.4:5'), 'an embedded quad only in the final group');
  CheckFalse(V6('::ffff:1.2.3'), 'the embedded quad must itself be valid');
  CheckFalse(V6('1.2.3.4::5'), 'an embedded quad supplies the low-order bits, never the head');
  CheckFalse(V6('1.2.3.4::'), 'an embedded quad before a trailing "::"');
end;

procedure TTestIpLiteral.TestIPv6RefusesMalformedForms;
begin
  CheckFalse(V6('1.2.3.4'), 'no colon is not IPv6');
  CheckFalse(V6('1::2::3'), 'two "::"');
  CheckFalse(V6('1:2:3:4:5:6:7'), 'seven groups without "::"');
  CheckFalse(V6('1:2:3:4:5:6:7:8:9'), 'nine groups');
  CheckFalse(V6('1:2:3:4:5:6:7::8'), '"::" standing for no group');
  CheckFalse(V6('12345::1'), 'a five-digit group');
  CheckFalse(V6('g::1'), 'a non-hex digit');
  CheckFalse(V6(':1:2:3:4:5:6:7'), 'a leading single colon');
  CheckFalse(V6('1:2:3:4:5:6:7:'), 'a trailing single colon');
  CheckFalse(V6(''), 'empty');
end;

procedure TTestIpLiteral.TestIPv6FormatsCanonically;
begin
  CheckFormat6('::', '00000000000000000000000000000000');
  CheckFormat6('::1', '00000000000000000000000000000001');
  CheckFormat6('1::', '00010000000000000000000000000000');
  CheckFormat6('2001:db8::1', '20010db8000000000000000000000001');
  // a single zero group is written out, not compressed (RFC 5952 4.2.2)
  CheckFormat6('2001:db8:0:1:1:1:1:1', '20010db8000000010001000100010001');
  CheckFormat6('1:0:3:4:5:6:7:8', '00010000000300040005000600070008');
  // the longest run of zero groups is compressed, the first on a tie (RFC 5952 4.2.3)
  CheckFormat6('2001:0:0:1::1', '20010000000000010000000000000001');
  CheckFormat6('2001:db8::1:0:0:1', '20010db8000000000001000000000001');
  // lower-case hex without leading zeros (RFC 5952 4.1, 4.3)
  CheckFormat6('fe80::abcd', 'fe80000000000000000000000000abcd');
  CheckFormat6('1:2:3:4:5:6:7:8', '00010002000300040005000600070008');
  // the output for a mapped address: the dotted form is left to the caller
  // (TQuicAddress.ToString writes ::ffff:1.2.3.4)
  CheckFormat6('::ffff:102:304', '00000000000000000000ffff01020304');
end;

procedure TTestIpLiteral.TestIPv6FormatsBackToItsCanonicalText;
const
  Texts: array[0..9] of string = ('::', '::1', '1::', '2001:db8::1', '2001:db8:0:1:1:1:1:1',
    '2001:db8::1:0:0:1', '2001:0:0:1::1', 'fe80::abcd', '1:2:3:4:5:6:7:8', '::ffff:102:304');
var
  LBytes: TBytes;
  LI: Int32;
begin
  for LI := Low(Texts) to High(Texts) do
  begin
    CheckTrue(TIpLiteral.TryParseIPv6(Texts[LI], LBytes), Texts[LI]);
    CheckEquals(Texts[LI], TIpLiteral.FormatIPv6(LBytes), Texts[LI]);
  end;
  CheckTrue(TIpLiteral.TryParseIPv6('2001:DB8:0:0:0:0:0:1', LBytes), 'a full upper-case form');
  CheckEquals('2001:db8::1', TIpLiteral.FormatIPv6(LBytes), 'is written compressed, lower case');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestIpLiteral);
{$ELSE}
  RegisterTest(TTestIpLiteral.Suite);
{$ENDIF FPC}

end.
