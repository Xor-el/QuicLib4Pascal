{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicAddressTests;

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
  QlpQuicCommonTypes,
  QuicLibTestBase;

type
  /// <summary>The text forms of a TQuicAddress: literals with a zone, endpoints, host and port,
  /// and the canonical format with its round trip.</summary>
  TTestQuicAddress = class(TQuicLibTestCaseBase)
  strict private
    function Make(AFamily: TQuicAddressFamily; const AHex: string; APort: UInt16;
      AScopeId: UInt32): TQuicAddress;
    procedure CheckAddress(const AName: string; const AAddress: TQuicAddress;
      AFamily: TQuicAddressFamily; const AHex: string; APort: UInt16; AScopeId: UInt32);
    procedure CheckSameAddress(const AName: string; const AExpected, AActual: TQuicAddress);
    procedure CheckParses(const AText: string; AFamily: TQuicAddressFamily; const AHex: string;
      AScopeId: UInt32);
    procedure CheckRefusedLiteral(const AText: string);
    procedure CheckRefusedEndpoint(const AText: string);
    procedure CheckRefusedSplit(const AText: string);
    procedure CheckFormat(const AExpected, AHex: string; AScopeId: UInt32);
  published
    procedure TestParseGivesWhatTryParseDoesOrRaises;
    procedure TestIPv4LiteralsParse;
    procedure TestIPv6LiteralsParse;
    procedure TestAMappedLiteralStaysIPv6;
    procedure TestADecimalZoneIsTheScopeId;
    procedure TestOtherZonesAreRefused;
    procedure TestOtherTextIsRefusedAsALiteral;
    procedure TestARefusedLiteralLeavesNoAddress;
    procedure TestEndpointsParse;
    procedure TestMalformedEndpointsAreRefused;
    procedure TestThePortOfAnEndpoint;
    procedure TestHostAndPortSplit;
    procedure TestMalformedHostAndPortAreRefused;
    procedure TestHostileTextIsRefusedWithoutRaising;
    procedure TestIPv4Formats;
    procedure TestASourceKeyNamesOneSender;
    procedure TestIPv6FormatsCompressTheLongestRun;
    procedure TestOnlyTheMappedFormIsWrittenDotted;
    procedure TestAScopeIdIsWrittenAsASuffix;
    procedure TestAnAddressOfNoFamilyFormatsToNothing;
    procedure TestEndpointsFormat;
    procedure TestCanonicalTextFormatsBackToItself;
    procedure TestFormatAndParseRoundTrip;
    procedure TestEqualityNamesTheEndpoint;
    procedure TestIPv4MappingRoundTrips;
  end;

implementation

{ TTestQuicAddress }

function TTestQuicAddress.Make(AFamily: TQuicAddressFamily; const AHex: string;
  APort: UInt16; AScopeId: UInt32): TQuicAddress;
var
  LBytes: TBytes;
begin
  Result := Default(TQuicAddress);
  Result.Family := AFamily;
  Result.Port := APort;
  Result.ScopeId := AScopeId;
  LBytes := DecodeHex(AHex);
  Move(LBytes[0], Result.Octets[0], System.Length(LBytes));
end;

procedure TTestQuicAddress.CheckAddress(const AName: string; const AAddress: TQuicAddress;
  AFamily: TQuicAddressFamily; const AHex: string; APort: UInt16; AScopeId: UInt32);
var
  LExpected, LActual: TBytes;
  LI: Int32;
begin
  CheckEquals(Ord(AFamily), Ord(AAddress.Family), AName + ' family');
  CheckEqualsUInt64(APort, AAddress.Port, AName + ' port');
  CheckEqualsUInt64(AScopeId, AAddress.ScopeId, AName + ' scope');
  LExpected := DecodeHex(AHex);
  SetLength(LActual, System.Length(LExpected));
  Move(AAddress.Octets[0], LActual[0], System.Length(LActual));
  CheckEqualBytes(AName + ' octets', LExpected, LActual);
  for LI := System.Length(LExpected) to High(AAddress.Octets) do
    CheckEquals(0, AAddress.Octets[LI], AName + ' unused octet');
end;

procedure TTestQuicAddress.CheckSameAddress(const AName: string; const AExpected,
  AActual: TQuicAddress);
begin
  CheckEquals(Ord(AExpected.Family), Ord(AActual.Family), AName + ' family');
  CheckEqualsUInt64(AExpected.Port, AActual.Port, AName + ' port');
  CheckEqualsUInt64(AExpected.ScopeId, AActual.ScopeId, AName + ' scope');
  CheckTrue(CompareMem(@AExpected.Octets[0], @AActual.Octets[0], System.Length(AExpected.Octets)),
    AName + ' octets');
end;

procedure TTestQuicAddress.CheckParses(const AText: string; AFamily: TQuicAddressFamily;
  const AHex: string; AScopeId: UInt32);
var
  LAddress: TQuicAddress;
begin
  CheckTrue(TQuicAddress.TryParse(AText, 443, LAddress), '"' + AText + '"');
  CheckAddress('"' + AText + '"', LAddress, AFamily, AHex, 443, AScopeId);
end;

procedure TTestQuicAddress.CheckRefusedLiteral(const AText: string);
var
  LAddress: TQuicAddress;
begin
  CheckFalse(TQuicAddress.TryParse(AText, 443, LAddress), '"' + AText + '"');
end;

procedure TTestQuicAddress.CheckRefusedEndpoint(const AText: string);
var
  LAddress: TQuicAddress;
begin
  CheckFalse(TQuicAddress.TryParseEndpoint(AText, LAddress), '"' + AText + '"');
end;

procedure TTestQuicAddress.CheckRefusedSplit(const AText: string);
var
  LHost: string;
  LPort: UInt16;
begin
  CheckFalse(TQuicAddress.TrySplitHostPort(AText, LHost, LPort), '"' + AText + '"');
  CheckEquals('', LHost, '"' + AText + '" leaves no host');
  CheckEqualsUInt64(0, LPort, '"' + AText + '" leaves no port');
end;

procedure TTestQuicAddress.CheckFormat(const AExpected, AHex: string; AScopeId: UInt32);
begin
  CheckEquals(AExpected, Make(TQuicAddressFamily.IPv6, AHex, 1, AScopeId).ToString,
    AExpected);
end;

procedure TTestQuicAddress.TestIPv4LiteralsParse;
begin
  CheckParses('192.0.2.1', TQuicAddressFamily.IPv4, 'c0000201', 0);
  CheckParses('0.0.0.0', TQuicAddressFamily.IPv4, '00000000', 0);
  CheckParses('255.255.255.255', TQuicAddressFamily.IPv4, 'ffffffff', 0);
end;

procedure TTestQuicAddress.TestIPv6LiteralsParse;
begin
  CheckParses('2001:db8::1', TQuicAddressFamily.IPv6, '20010db8000000000000000000000001', 0);
  CheckParses('2001:DB8:0:0:0:0:0:1', TQuicAddressFamily.IPv6, '20010db8000000000000000000000001',
    0);
  CheckParses('::', TQuicAddressFamily.IPv6, '00000000000000000000000000000000', 0);
  CheckParses('::1', TQuicAddressFamily.IPv6, '00000000000000000000000000000001', 0);
  CheckParses('FE80::1', TQuicAddressFamily.IPv6, 'fe800000000000000000000000000001', 0);
  CheckParses('1:2:3:4:5:6:7:8', TQuicAddressFamily.IPv6, '00010002000300040005000600070008', 0);
end;

procedure TTestQuicAddress.TestAMappedLiteralStaysIPv6;
begin
  CheckParses('::ffff:1.2.3.4', TQuicAddressFamily.IPv6, '00000000000000000000ffff01020304', 0);
  CheckParses('::FFFF:102:304', TQuicAddressFamily.IPv6, '00000000000000000000ffff01020304', 0);
end;

procedure TTestQuicAddress.TestADecimalZoneIsTheScopeId;
begin
  CheckParses('fe80::1%3', TQuicAddressFamily.IPv6, 'fe800000000000000000000000000001', 3);
  CheckParses('fe80::1%0', TQuicAddressFamily.IPv6, 'fe800000000000000000000000000001', 0);
  CheckParses('fe80::1%4294967295', TQuicAddressFamily.IPv6,
    'fe800000000000000000000000000001', High(UInt32));
  CheckParses('fe80::1%1234567890', TQuicAddressFamily.IPv6,
    'fe800000000000000000000000000001', 1234567890);
  CheckParses('2001:db8::1%7', TQuicAddressFamily.IPv6, '20010db8000000000000000000000001', 7);
  CheckParses('::ffff:1.2.3.4%2', TQuicAddressFamily.IPv6, '00000000000000000000ffff01020304', 2);
end;

procedure TTestQuicAddress.TestOtherZonesAreRefused;
const
  Texts: array[0..17] of string = ('fe80::1%', 'fe80::1%eth0', 'fe80::1%03', 'fe80::1%00',
    'fe80::1%4294967296', 'fe80::1%12345678901', 'fe80::1%+1', 'fe80::1%-1', 'fe80::1% 3',
    'fe80::1%3 ', 'fe80::1%3%4', 'fe80::1%25eth0', 'fe80::1%0x3', '%3', '::%', '1.2.3.4%1',
    '1.2.3.4%', 'fe80::1%%3');
var
  LI: Int32;
begin
  for LI := Low(Texts) to High(Texts) do
    CheckRefusedLiteral(Texts[LI]);
end;

procedure TTestQuicAddress.TestOtherTextIsRefusedAsALiteral;
const
  Texts: array[0..23] of string = ('', ' ', '1.2.3', '1.2.3.4.5', '256.0.0.1', '010.0.0.1',
    '1.2.3.4 ', ' 1.2.3.4', '1.2.3.4.', 'localhost', 'example.com', '[::1]', '[::1]:443',
    '1.2.3.4:443', '::1::', ':::', '1::2::3', '12345::1', 'g::1', ':1:2:3:4:5:6:7', '::1 ',
    ' ::1', '0x7f.0.0.1', '2130706433');
var
  LI: Int32;
begin
  for LI := Low(Texts) to High(Texts) do
    CheckRefusedLiteral(Texts[LI]);
end;

procedure TTestQuicAddress.TestARefusedLiteralLeavesNoAddress;
var
  LAddress: TQuicAddress;
begin
  CheckFalse(TQuicAddress.TryParse('1.2.3.4.5', 443, LAddress), 'IPv4');
  CheckAddress('refused IPv4', LAddress, TQuicAddressFamily.None,
    '00000000000000000000000000000000', 0, 0);
  CheckFalse(TQuicAddress.TryParse('fe80::1%eth0', 443, LAddress), 'zone');
  CheckAddress('refused zone', LAddress, TQuicAddressFamily.None,
    '00000000000000000000000000000000', 0, 0);
  CheckFalse(TQuicAddress.TryParseEndpoint('[fe80::1%3]:65536', LAddress), 'endpoint');
  CheckAddress('refused endpoint', LAddress, TQuicAddressFamily.None,
    '00000000000000000000000000000000', 0, 0);
end;

procedure TTestQuicAddress.TestEndpointsParse;
var
  LAddress: TQuicAddress;
begin
  CheckTrue(TQuicAddress.TryParseEndpoint('192.0.2.1:443', LAddress), 'IPv4');
  CheckAddress('IPv4', LAddress, TQuicAddressFamily.IPv4, 'c0000201', 443, 0);
  CheckTrue(TQuicAddress.TryParseEndpoint('1.2.3.4:0', LAddress), 'port 0');
  CheckAddress('port 0', LAddress, TQuicAddressFamily.IPv4, '01020304', 0, 0);
  CheckTrue(TQuicAddress.TryParseEndpoint('1.2.3.4:65535', LAddress), 'port 65535');
  CheckAddress('port 65535', LAddress, TQuicAddressFamily.IPv4, '01020304', 65535, 0);
  CheckTrue(TQuicAddress.TryParseEndpoint('[::1]:443', LAddress), 'loopback');
  CheckAddress('loopback', LAddress, TQuicAddressFamily.IPv6,
    '00000000000000000000000000000001', 443, 0);
  CheckTrue(TQuicAddress.TryParseEndpoint('[2001:db8::1]:65535', LAddress), 'IPv6');
  CheckAddress('IPv6', LAddress, TQuicAddressFamily.IPv6, '20010db8000000000000000000000001',
    65535, 0);
  CheckTrue(TQuicAddress.TryParseEndpoint('[fe80::1%3]:443', LAddress), 'zone');
  CheckAddress('zone', LAddress, TQuicAddressFamily.IPv6, 'fe800000000000000000000000000001',
    443, 3);
  CheckTrue(TQuicAddress.TryParseEndpoint('[::ffff:1.2.3.4]:80', LAddress), 'mapped');
  CheckAddress('mapped', LAddress, TQuicAddressFamily.IPv6, '00000000000000000000ffff01020304',
    80, 0);
end;

procedure TTestQuicAddress.TestMalformedEndpointsAreRefused;
const
  Texts: array[0..32] of string = ('', ':', ':443', '1.2.3.4', '1.2.3.4:', '[::1]', '[::1]:',
    '::1:443', '::1', '[::1]:65536', '[::1]:+1', '[::1]:01', '[1.2.3.4]:443', '[]:443',
    '[::1:443', '::1]:443', '[[::1]]:443', '[::1]x:443', '[::1] :443', ' 1.2.3.4:443',
    '1.2.3.4:443 ', '1.2.3.4:443:1', '[::1]:443:1', 'example.com:443', 'localhost:443',
    '[fe80::1%eth0]:443', '1.2.3:443', '[::1]443', '[::1]x80', '[[::1]:443', '[a:b]:443',
    '[x:y]:443', '[::1%]:443');
var
  LI: Int32;
begin
  for LI := Low(Texts) to High(Texts) do
    CheckRefusedEndpoint(Texts[LI]);
end;

procedure TTestQuicAddress.TestThePortOfAnEndpoint;
const
  Refused: array[0..13] of string = ('', '65536', '99999', '100000', '+1', '-1', ' 1', '1 ',
    '00', '007', '1e3', '0x10', '1.5', '4294967296');
var
  LAddress: TQuicAddress;
  LI: Int32;
begin
  for LI := Low(Refused) to High(Refused) do
  begin
    CheckRefusedEndpoint('1.2.3.4:' + Refused[LI]);
    CheckRefusedEndpoint('[::1]:' + Refused[LI]);
  end;
  CheckTrue(TQuicAddress.TryParseEndpoint('1.2.3.4:1', LAddress), '1');
  CheckEquals(1, LAddress.Port, '1');
  CheckTrue(TQuicAddress.TryParseEndpoint('1.2.3.4:10', LAddress), '10');
  CheckEquals(10, LAddress.Port, '10');
  CheckTrue(TQuicAddress.TryParseEndpoint('1.2.3.4:65000', LAddress), '65000');
  CheckEquals(65000, LAddress.Port, '65000');
end;

procedure TTestQuicAddress.TestHostAndPortSplit;
var
  LHost: string;
  LPort: UInt16;
begin
  CheckTrue(TQuicAddress.TrySplitHostPort('example.com:443', LHost, LPort), 'name');
  CheckEquals('example.com', LHost, 'name host');
  CheckEquals(443, LPort, 'name port');
  CheckTrue(TQuicAddress.TrySplitHostPort('a_b-c.d.:1', LHost, LPort), 'odd name');
  CheckEquals('a_b-c.d.', LHost, 'odd name host');
  CheckEquals(1, LPort, 'odd name port');
  CheckTrue(TQuicAddress.TrySplitHostPort('1.2.3.4:80', LHost, LPort), 'IPv4');
  CheckEquals('1.2.3.4', LHost, 'IPv4 host');
  CheckEquals(80, LPort, 'IPv4 port');
  CheckTrue(TQuicAddress.TrySplitHostPort('[::1]:443', LHost, LPort), 'IPv6');
  CheckEquals('::1', LHost, 'brackets are removed');
  CheckEquals(443, LPort, 'IPv6 port');
  CheckTrue(TQuicAddress.TrySplitHostPort('[fe80::1%3]:0', LHost, LPort), 'zone');
  CheckEquals('fe80::1%3', LHost, 'the zone stays with the host');
  CheckEquals(0, LPort, 'zone port');
  CheckTrue(TQuicAddress.TrySplitHostPort('not a host:65535', LHost, LPort), 'unparsed');
  CheckEquals('not a host', LHost, 'the host is not parsed');
  CheckEquals(65535, LPort, 'unparsed port');
  CheckTrue(TQuicAddress.TrySplitHostPort('[fe80::1%eth0]:443', LHost, LPort), 'named zone');
  CheckEquals('fe80::1%eth0', LHost, 'a zone stays text for the caller');
  CheckEquals(443, LPort, 'named zone port');
end;

procedure TTestQuicAddress.TestMalformedHostAndPortAreRefused;
const
  Texts: array[0..27] of string = ('', ':', 'host', 'host:', ':443', 'a:b:443', '::1:443',
    '[::1]', '[::1]:', '[]:80', '[example.com]:443', '[1.2.3.4]:443', '[::1]:99999', '[::1]x:80',
    '[::1:80', 'host]:80', 'ho[st:80', 'host:+1', 'host:01', 'a:443:', '[::1]443', '[::1]x80',
    '[[::1]:443', '[a:b]:443', '[x:y:z]:1', '[::1%]:443', '[%3]:443', '[:::1]:443');
var
  LI: Int32;
begin
  for LI := Low(Texts) to High(Texts) do
    CheckRefusedSplit(Texts[LI]);
end;

procedure TTestQuicAddress.TestHostileTextIsRefusedWithoutRaising;
var
  LTexts: TArray<string>;
  LAddress: TQuicAddress;
  LHost: string;
  LPort: UInt16;
  LI: Int32;

  procedure Put(const AText: string);
  begin
    SetLength(LTexts, System.Length(LTexts) + 1);
    LTexts[High(LTexts)] := AText;
  end;

begin
  LTexts := nil;
  Put(StringOfChar('1', 100000));
  Put(StringOfChar(':', 100000));
  Put(StringOfChar('[', 100000));
  Put('1.2.3.4' + StringOfChar('0', 100000));
  Put('::1%' + StringOfChar('9', 100000));
  Put('1.2.3.4:' + StringOfChar('9', 100000));
  Put('[::1]:' + StringOfChar('9', 100000));
  Put('1.2.3.4' + #0);
  Put(#0 + '::1');
  Put('[::1]:44' + #0);
  Put('::1%' + #0);
  Put(Chr(233) + Chr(233));
  Put('::' + Chr(200));
  Put('1.2.3.4:' + Chr(179));
  Put('%%%%%');
  Put(']]]]]');
  Put(':::::::::');
  Put('::%::');
  Put('[:]:1');
  Put('[::]:');
  Put('::ffff:1.2.3.4.5');
  for LI := 0 to High(LTexts) do
  begin
    CheckFalse(TQuicAddress.TryParse(LTexts[LI], 1, LAddress), 'TryParse ' + IntToStr(LI));
    CheckFalse(TQuicAddress.TryParseEndpoint(LTexts[LI], LAddress),
      'TryParseEndpoint ' + IntToStr(LI));
    CheckFalse(TQuicAddress.TrySplitHostPort(LTexts[LI], LHost, LPort),
      'TrySplitHostPort ' + IntToStr(LI));
  end;
end;

procedure TTestQuicAddress.TestASourceKeyNamesOneSender;
var
  LFirst, LSecond: TQuicAddress;

  function Host4(ALast: Byte; APort: UInt16): TQuicAddress;
  begin
    Result := TQuicAddress.Parse('192.0.2.' + IntToStr(ALast), APort);
  end;

  function Host6(ALast: Byte; APort: UInt16): TQuicAddress;
  begin
    Result := TQuicAddress.Parse('2001:db8::' + IntToHex(ALast, 1), APort);
  end;

begin
  CheckEquals(Host4(4, 443).SourceKey, Host4(4, 50000).SourceKey, 'whatever the port');
  CheckTrue(Host4(4, 443).SourceKey <> Host4(5, 443).SourceKey, 'another IPv4 address');
  CheckEquals(Host4(4, 443).SourceKey, Host4(4, 443).MapIpv4.SourceKey, 'mapped');
  CheckTrue(Host4(4, 443).MapIpv4.SourceKey <> Host4(5, 443).MapIpv4.SourceKey,
    'two mapped hosts');
  CheckEquals(Host6(1, 443).SourceKey, Host6(2, 50000).SourceKey, 'one /64');
  LSecond := Host6(1, 443);
  LSecond.Octets[8] := 1;
  CheckEquals(Host6(1, 443).SourceKey, LSecond.SourceKey, 'the first bit after it');
  LSecond := Host6(1, 443);
  LSecond.Octets[7] := 1;
  CheckTrue(Host6(1, 443).SourceKey <> LSecond.SourceKey, 'the next /64');
  LSecond := Host6(1, 443);
  LSecond.ScopeId := 3;
  CheckEquals(Host6(1, 443).SourceKey, LSecond.SourceKey, 'the scope of a global address');
  LFirst := TQuicAddress.Parse('fe80::1', 443);
  LSecond := LFirst;
  LFirst.ScopeId := 1;
  LSecond.ScopeId := 2;
  CheckTrue(LFirst.SourceKey <> LSecond.SourceKey, 'link-local on two links');
  CheckEquals(Host4(4, 443).SourceKey, TQuicAddress.Parse('64:ff9b::192.0.2.4', 443).SourceKey,
    'translated');
  CheckTrue(TQuicAddress.Parse('64:ff9b::192.0.2.4', 443).SourceKey <>
    TQuicAddress.Parse('64:ff9b::192.0.2.5', 443).SourceKey, 'two translated hosts');
  CheckEquals(TQuicAddress.Parse('64:ff9b::1:192.0.2.4', 443).SourceKey,
    TQuicAddress.Parse('64:ff9b::1:192.0.2.5', 443).SourceKey,
    'outside the /96 the /64 counts');
  CheckEquals(TQuicAddress.Parse('2001:db8::c000:204', 443).SourceKey,
    TQuicAddress.Parse('2001:db8::c000:205', 443).SourceKey, 'another prefix keeps the /64');
  LSecond := Default(TQuicAddress);
  CheckEquals('', LSecond.SourceKey, 'no family');
end;

procedure TTestQuicAddress.TestIPv4Formats;
begin
  CheckEquals('192.0.2.1', Make(TQuicAddressFamily.IPv4, 'c0000201', 1, 0).ToString,
    'a quad');
  CheckEquals('0.0.0.0', Make(TQuicAddressFamily.IPv4, '00000000', 1, 0).ToString,
    'the lowest');
  CheckEquals('255.255.255.255',
    Make(TQuicAddressFamily.IPv4, 'ffffffff', 1, 0).ToString, 'the highest');
  CheckEquals('1.2.3.4', Make(TQuicAddressFamily.IPv4, '01020304', 1, 9).ToString,
    'an IPv4 address has no zone');
end;

procedure TTestQuicAddress.TestIPv6FormatsCompressTheLongestRun;
begin
  CheckFormat('2001:db8::1', '20010db8000000000000000000000001', 0);
  CheckFormat('::', '00000000000000000000000000000000', 0);
  CheckFormat('::1', '00000000000000000000000000000001', 0);
  CheckFormat('1::', '00010000000000000000000000000000', 0);
  CheckFormat('2001:db8:0:1:1:1:1:1', '20010db8000000010001000100010001', 0);
  CheckFormat('2001:db8::1:0:0:1', '20010db8000000000001000000000001', 0);
  CheckFormat('2001:0:0:1::1', '20010000000000010000000000000001', 0);
  CheckFormat('1:0:0:2::3', '00010000000000020000000000000003', 0);
  CheckFormat('fe80::abcd', 'fe80000000000000000000000000abcd', 0);
  CheckFormat('1:2:3:4:5:6:7:8', '00010002000300040005000600070008', 0);
  CheckFormat('1:0:3:4:5:6:7:8', '00010000000300040005000600070008', 0);
end;

procedure TTestQuicAddress.TestOnlyTheMappedFormIsWrittenDotted;
begin
  CheckFormat('::ffff:1.2.3.4', '00000000000000000000ffff01020304', 0);
  CheckFormat('::ffff:0.0.0.0', '00000000000000000000ffff00000000', 0);
  CheckFormat('::102:304', '00000000000000000000000001020304', 0);
  CheckFormat('::ffff:0:0:102:304', '000000000000ffff0000000001020304', 0);
  CheckFormat('64:ff9b::102:304', '0064ff9b000000000000000001020304', 0);
  CheckFormat('::fffe:102:304', '00000000000000000000fffe01020304', 0);
  CheckFormat('1::ffff:102:304', '00010000000000000000ffff01020304', 0);
end;

procedure TTestQuicAddress.TestAScopeIdIsWrittenAsASuffix;
begin
  CheckFormat('fe80::1%3', 'fe800000000000000000000000000001', 3);
  CheckFormat('fe80::1', 'fe800000000000000000000000000001', 0);
  CheckFormat('fe80::1%4294967295', 'fe800000000000000000000000000001', High(UInt32));
  CheckFormat('::ffff:1.2.3.4%2', '00000000000000000000ffff01020304', 2);
end;

procedure TTestQuicAddress.TestAnAddressOfNoFamilyFormatsToNothing;
var
  LAddress: TQuicAddress;
begin
  LAddress := Default(TQuicAddress);
  LAddress.Port := 443;
  CheckEquals('', LAddress.ToString, 'Format');
  CheckEquals('', LAddress.ToEndpointString, 'FormatEndpoint');
end;

procedure TTestQuicAddress.TestEndpointsFormat;
begin
  CheckEquals('192.0.2.1:443',
    Make(TQuicAddressFamily.IPv4, 'c0000201', 443, 0).ToEndpointString, 'IPv4');
  CheckEquals('1.2.3.4:0',
    Make(TQuicAddressFamily.IPv4, '01020304', 0, 0).ToEndpointString, 'port 0');
  CheckEquals('[2001:db8::1]:443',
    Make(TQuicAddressFamily.IPv6, '20010db8000000000000000000000001', 443,
      0).ToEndpointString, 'IPv6');
  CheckEquals('[::]:0',
    Make(TQuicAddressFamily.IPv6, '00000000000000000000000000000000', 0,
      0).ToEndpointString, 'unspecified');
  CheckEquals('[fe80::1%3]:65535',
    Make(TQuicAddressFamily.IPv6, 'fe800000000000000000000000000001', 65535,
      3).ToEndpointString, 'zone');
  CheckEquals('[::ffff:1.2.3.4]:80',
    Make(TQuicAddressFamily.IPv6, '00000000000000000000ffff01020304', 80,
      0).ToEndpointString, 'mapped');
end;

procedure TTestQuicAddress.TestCanonicalTextFormatsBackToItself;
const
  Texts: array[0..13] of string = ('0.0.0.0', '192.0.2.1', '255.255.255.255', '::', '::1', '1::',
    '2001:db8::1', '2001:db8:0:1:1:1:1:1', '2001:db8::1:0:0:1', 'fe80::1%3', '::ffff:1.2.3.4',
    '::ffff:1.2.3.4%4294967295', '::102:304', '1:2:3:4:5:6:7:8');
var
  LAddress: TQuicAddress;
  LI: Int32;
begin
  for LI := Low(Texts) to High(Texts) do
  begin
    CheckTrue(TQuicAddress.TryParse(Texts[LI], 443, LAddress), Texts[LI]);
    CheckEquals(Texts[LI], LAddress.ToString, Texts[LI]);
  end;
end;

procedure TTestQuicAddress.TestFormatAndParseRoundTrip;
var
  LState: Int64;

  function Next(AMax: Int32): Int32;
  begin
    LState := (LState * 1103515245 + 12345) and $7FFFFFFF;
    Result := Int32((LState shr 8) mod AMax);
  end;

var
  LAddress, LParsed: TQuicAddress;
  LRound, LI, LStart, LEnd: Int32;
begin
  LState := 20261207;
  for LRound := 1 to 2000 do
  begin
    LAddress := Default(TQuicAddress);
    LAddress.Port := UInt16(Next(65536));
    if Next(4) = 0 then
    begin
      LAddress.Family := TQuicAddressFamily.IPv4;
      for LI := 0 to 3 do
        LAddress.Octets[LI] := Byte(Next(256));
    end
    else
    begin
      LAddress.Family := TQuicAddressFamily.IPv6;
      for LI := 0 to 15 do
        LAddress.Octets[LI] := Byte(Next(256));
      // zero runs of every length and place, so each compression rule is met
      LStart := Next(8);
      LEnd := LStart + Next(9 - LStart);
      for LI := LStart * 2 to (LEnd * 2) + 1 do
        if LI < 16 then
          LAddress.Octets[LI] := 0;
      if Next(5) = 0 then
      begin
        FillChar(LAddress.Octets[0], 10, 0);
        LAddress.Octets[10] := $FF;
        LAddress.Octets[11] := $FF;
      end;
      if Next(3) = 0 then
        LAddress.ScopeId := UInt32(Next(MaxInt)) * 2 + UInt32(Next(2));
    end;
    CheckTrue(TQuicAddress.TryParse(LAddress.ToString, LAddress.Port, LParsed),
      LAddress.ToString);
    CheckSameAddress(LAddress.ToString, LAddress, LParsed);
    CheckTrue(TQuicAddress.TryParseEndpoint(LAddress.ToEndpointString,
      LParsed), LAddress.ToEndpointString);
    CheckSameAddress(LAddress.ToEndpointString, LAddress, LParsed);
  end;
end;

procedure TTestQuicAddress.TestEqualityNamesTheEndpoint;
var
  LA, LB: TQuicAddress;
begin
  LA := Make(TQuicAddressFamily.IPv4, '01020304', 443, 0);
  LB := Make(TQuicAddressFamily.IPv4, '01020304', 443, 0);
  CheckTrue(LA = LB, 'the same');
  CheckFalse(LA <> LB, 'the same, unequal');
  // the octets beyond the four of IPv4 and its scope do not count
  LB.Octets[9] := 7;
  LB.ScopeId := 5;
  CheckTrue(LA = LB, 'octets beyond IPv4 and the scope are ignored');
  LB := Make(TQuicAddressFamily.IPv4, '01020305', 443, 0);
  CheckTrue(LA <> LB, 'another host');
  LB := Make(TQuicAddressFamily.IPv4, '01020304', 444, 0);
  CheckTrue(LA <> LB, 'another port');
  LA := Make(TQuicAddressFamily.IPv6, 'fe800000000000000000000000000001', 443, 3);
  LB := LA;
  CheckTrue(LA = LB, 'the same IPv6');
  LB.ScopeId := 4;
  CheckTrue(LA <> LB, 'another scope');
  // the mapped form and the plain IPv4 form are two names
  LA := Make(TQuicAddressFamily.IPv4, '01020304', 443, 0);
  CheckTrue(LA <> LA.MapIpv4, 'a mapped address is not its IPv4 form');
  LA := Default(TQuicAddress);
  LB := Default(TQuicAddress);
  CheckTrue(LA = LB, 'two of no family');
end;

procedure TTestQuicAddress.TestIPv4MappingRoundTrips;
var
  LIpv4, LMapped, LBack: TQuicAddress;
begin
  LIpv4 := Make(TQuicAddressFamily.IPv4, '01020304', 443, 0);
  CheckFalse(LIpv4.IsIpv4Mapped, 'plain IPv4');
  LMapped := LIpv4.MapIpv4;
  CheckTrue(LMapped.IsIpv4Mapped, 'mapped');
  CheckTrue(LMapped.IsIpv4, 'IsIpv4 holds for the mapped form');
  CheckEquals('::ffff:1.2.3.4', LMapped.ToString, 'its text');
  CheckEqualsUInt64(443, LMapped.Port, 'the port');
  CheckTrue(LMapped.TryUnmapIpv4(LBack), 'unmapped');
  CheckTrue(LBack = LIpv4, 'back to the IPv4 host');
  CheckFalse(LIpv4.TryUnmapIpv4(LBack), 'an IPv4 address is not mapped');
  CheckEquals(Ord(TQuicAddressFamily.None), Ord(LBack.Family), 'and gives none');
  CheckFalse(Make(TQuicAddressFamily.IPv6, '20010db8000000000000000000000001', 1,
    0).IsIpv4Mapped, 'an IPv6 address');
end;

procedure TTestQuicAddress.TestParseGivesWhatTryParseDoesOrRaises;
const
  Texts: array[0..2] of string = ('192.0.2.1', '2001:db8::1', 'fe80::1%3');
var
  LI: Int32;
  LExpected: TQuicAddress;
  LRaised: Boolean;
begin
  for LI := Low(Texts) to High(Texts) do
  begin
    CheckTrue(TQuicAddress.TryParse(Texts[LI], 443, LExpected), Texts[LI]);
    CheckSameAddress(Texts[LI], LExpected, TQuicAddress.Parse(Texts[LI], 443));
  end;
  LRaised := False;
  try
    TQuicAddress.Parse('localhost', 443);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'a name is not an address');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicAddress);
{$ELSE}
  RegisterTest(TTestQuicAddress.Suite);
{$ENDIF FPC}

end.
