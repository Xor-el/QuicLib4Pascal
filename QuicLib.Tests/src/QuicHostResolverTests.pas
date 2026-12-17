{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicHostResolverTests;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  QlpQuicConnectSteps,
  SysUtils,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicConnectionTypes,
  QlpQuicTransportErrorCodes,
  QlpQuicNetTypes,
  QlpQuicNetExceptions,
  QlpIQuicHostResolver,
  QlpQuicHostResolver,
  SupportQuicNet,
  QuicLibTestBase;

type
  /// <summary>The helpers of the host tests; no test of its own, and never
  /// registered.</summary>
  TQuicHostTestCaseBase = class(TQuicLibTestCaseBase)
  protected
    function Address(const AText: string; APort: UInt16): TQuicAddress;
    function Ipv4(ALast: Byte; APort: UInt16): TQuicAddress;
    function Ipv6(ALast: Byte; APort: UInt16): TQuicAddress;
    function NewFake(out AFake: TSupportQuicFakeHostResolver): IQuicHostResolver;
    function KindOf(const AHost: string): TQuicHostKind;
    function Labels(ACount, ALength: Int32): string;
    procedure CheckSame(const AName: string; const AExpected, AActual: TQuicAddress);
    procedure CheckList(const AName: string; const AExpected, AActual: TArray<TQuicAddress>);
    procedure CheckLiteral(const AText: string; APort: UInt16);
    procedure CheckInvalid(const AText: string);
    procedure CheckName(const AText: string);
    procedure CheckAlert(AKind: TQuicConnectionErrorKind; ACode: UInt64; AExpected: Boolean);
  end;

  /// <summary>The host text: what it is, the server name it gives, the system resolver and the
  /// exception of a failed resolve.</summary>
  TTestQuicHostNames = class(TQuicHostTestCaseBase)
  published
    procedure TestALiteralIsAnsweredWithoutTheResolver;
    procedure TestNumericLookingNamesAreRefused;
    procedure TestZoneTextNeverReachesTheResolver;
    procedure TestHostSyntax;
    procedure TestNamesNearLocalhostAreNames;
    procedure TestAnIpv4AddressMapsAndUnmaps;
    procedure TestTheServerNameOfAHost;
    procedure TestThePolicyDefault;
    procedure TestTheSystemResolverAnswersLiteralsAndLocalhostItself;
    procedure TestTheSystemResolverMapsErrorCodes;
    procedure TestTheSystemResolverRefusesWhatClassifyRefuses;
    procedure TestTheSystemResolverFailsAnUnknownName;
    procedure TestTheResolveExceptionNamesTheHostAndTheError;
  end;

  /// <summary>The steps of a connect by name that need no system and no network: the answers of
  /// a resolver, the order and the fit of the addresses, the Serial slice and the certificate
  /// failures.</summary>
  TTestQuicConnectSteps = class(TQuicHostTestCaseBase)
  published
    procedure TestLocalhostNamesAreAnsweredByTheLibrary;
    procedure TestAResolverAnswerIsCleaned;
    procedure TestAResolverFailureIsPassedOn;
    procedure TestANilResolverIsRefused;
    procedure TestInterleaveAlternatesFromTheFirstFamily;
    procedure TestInterleaveDropsDuplicates;
    procedure TestForSocketOfAnIpv4Socket;
    procedure TestForSocketOfADualStackIpv6Socket;
    procedure TestForSocketOfAnIpv6OnlySocket;
    procedure TestForSocketWithoutAFamilyKeepsEverything;
    procedure TestTheSerialSliceFollowsGo;
    procedure TestCertificateFailures;
  end;

implementation

{ TQuicHostTestCaseBase }

function TQuicHostTestCaseBase.Address(const AText: string; APort: UInt16): TQuicAddress;
begin
  CheckTrue(TQuicAddress.TryParse(AText, APort, Result), AText);
end;

function TQuicHostTestCaseBase.Ipv4(ALast: Byte; APort: UInt16): TQuicAddress;
begin
  Result := Default(TQuicAddress);
  Result.Family := TQuicAddressFamily.IPv4;
  Result.Port := APort;
  Result.Octets[0] := 192;
  Result.Octets[1] := 0;
  Result.Octets[2] := 2;
  Result.Octets[3] := ALast;
end;

function TQuicHostTestCaseBase.Ipv6(ALast: Byte; APort: UInt16): TQuicAddress;
begin
  Result := Default(TQuicAddress);
  Result.Family := TQuicAddressFamily.IPv6;
  Result.Port := APort;
  Result.Octets[0] := $20;
  Result.Octets[1] := $01;
  Result.Octets[2] := $0D;
  Result.Octets[3] := $B8;
  Result.Octets[15] := ALast;
end;

function TQuicHostTestCaseBase.NewFake(out AFake: TSupportQuicFakeHostResolver):
  IQuicHostResolver;
begin
  Result := TSupportQuicFakeHostResolver.Create;
  AFake := Result as TSupportQuicFakeHostResolver;
end;

function TQuicHostTestCaseBase.KindOf(const AHost: string): TQuicHostKind;
var
  LAddresses: TArray<TQuicAddress>;
begin
  Result := TQuicHostNames.Classify(AHost, 443, LAddresses);
end;

function TQuicHostTestCaseBase.Labels(ACount, ALength: Int32): string;
var
  LI: Int32;
begin
  Result := '';
  for LI := 1 to ACount do
  begin
    if LI > 1 then
      Result := Result + '.';
    Result := Result + StringOfChar('a', ALength);
  end;
end;

procedure TQuicHostTestCaseBase.CheckSame(const AName: string; const AExpected,
  AActual: TQuicAddress);
begin
  CheckTrue(AExpected.Family = AActual.Family, AName + ' family');
  CheckEquals(AExpected.Port, AActual.Port, AName + ' port');
  CheckEquals(AExpected.ScopeId, AActual.ScopeId, AName + ' scope');
  CheckTrue(CompareMem(@AExpected.Octets[0], @AActual.Octets[0], SizeOf(AExpected.Octets)),
    AName + ' octets');
end;

procedure TQuicHostTestCaseBase.CheckList(const AName: string; const AExpected,
  AActual: TArray<TQuicAddress>);
var
  LI: Int32;
begin
  CheckEquals(Length(AExpected), Length(AActual), AName + ' count');
  for LI := 0 to Length(AExpected) - 1 do
    if LI < Length(AActual) then
      CheckSame(Format('%s[%d]', [AName, LI]), AExpected[LI], AActual[LI]);
end;

procedure TQuicHostTestCaseBase.CheckLiteral(const AText: string; APort: UInt16);
var
  LFake: TSupportQuicFakeHostResolver;
  LResolver: IQuicHostResolver;
  LAddresses: TArray<TQuicAddress>;
  LError: TQuicResolveError;
begin
  LResolver := NewFake(LFake);
  CheckTrue(TQuicConnectSteps.TryResolve(AText, APort, 0, LResolver, LAddresses, LError),
    AText);
  CheckEquals(1, Length(LAddresses), AText + ' count');
  CheckSame(AText, Address(AText, APort), LAddresses[0]);
  CheckEquals(0, LFake.Calls, AText + ' calls');
end;

procedure TQuicHostTestCaseBase.CheckInvalid(const AText: string);
var
  LFake: TSupportQuicFakeHostResolver;
  LResolver: IQuicHostResolver;
  LAddresses: TArray<TQuicAddress>;
  LError: TQuicResolveError;
begin
  LResolver := NewFake(LFake);
  CheckFalse(TQuicConnectSteps.TryResolve(AText, 443, 0, LResolver, LAddresses, LError),
    AText);
  CheckTrue(LError = TQuicResolveError.InvalidHost, AText + ' error');
  CheckEquals(0, Length(LAddresses), AText + ' addresses');
  CheckEquals(0, LFake.Calls, AText + ' calls');
  CheckTrue(KindOf(AText) = TQuicHostKind.Invalid, AText + ' kind');
end;

procedure TQuicHostTestCaseBase.CheckName(const AText: string);
begin
  CheckTrue(KindOf(AText) = TQuicHostKind.Name, AText);
end;

procedure TQuicHostTestCaseBase.CheckAlert(AKind: TQuicConnectionErrorKind; ACode: UInt64;
  AExpected: Boolean);
var
  LError: TQuicConnectionError;
begin
  LError := Default(TQuicConnectionError);
  LError.Kind := AKind;
  LError.Code := ACode;
  CheckEquals(AExpected, TQuicConnectSteps.IsCertificateFailure(LError),
    Format('kind %d code $%x', [Ord(AKind), ACode]));
end;

procedure TTestQuicHostNames.TestALiteralIsAnsweredWithoutTheResolver;
var
  LAddresses: TArray<TQuicAddress>;
begin
  CheckLiteral('192.0.2.1', 443);
  CheckLiteral('2001:db8::1', 443);
  CheckLiteral('fe80::1%3', 8443);
  CheckTrue(TQuicHostNames.Classify('fe80::1%3', 443, LAddresses) = TQuicHostKind.Literal);
  CheckEquals(3, LAddresses[0].ScopeId, 'scope');
  CheckTrue(TQuicHostNames.Classify('192.0.2.1', 443, LAddresses) = TQuicHostKind.Literal);
end;

procedure TTestQuicHostNames.TestNumericLookingNamesAreRefused;
begin
  CheckInvalid('010.0.0.1');
  CheckInvalid('1.2.3');
  CheckInvalid('0x7f.1');
  CheckInvalid('4294967295');
  CheckInvalid('127.1');
  CheckInvalid('1.2.3.4.');
  CheckInvalid('a.0x');
  CheckInvalid('a.0XfF');
  CheckInvalid('0x');
  CheckName('a.0xg');
  CheckName('1a.b');
  CheckName('x.1a');
  CheckName('0x1.b');
end;

procedure TTestQuicHostNames.TestZoneTextNeverReachesTheResolver;
begin
  CheckInvalid('fe80::1%eth0');
  CheckInvalid('fe80::1%a[b');
  CheckInvalid('::1%');
  CheckInvalid('[::1]');
  CheckInvalid('a:b');
  CheckInvalid('a%b');
  CheckInvalid('a[b');
  CheckInvalid('a]b');
  CheckInvalid('192.0.2.1%1');
end;

procedure TTestQuicHostNames.TestHostSyntax;
begin
  CheckName('example.com');
  CheckName('a-b.c');
  CheckName('_srv.x');
  CheckName('example.com.');
  CheckName('EXAMPLE.Com');
  CheckName(Labels(1, 63) + '.com');
  // 253 characters, and the same with its trailing dot
  CheckName(Labels(3, 63) + '.' + StringOfChar('a', 61));
  CheckName(Labels(3, 63) + '.' + StringOfChar('a', 61) + '.');
  CheckInvalid('');
  CheckInvalid('.');
  CheckInvalid('..');
  CheckInvalid('a..b');
  CheckInvalid('.a');
  CheckInvalid('a.b..');
  CheckInvalid(Labels(1, 64) + '.com');
  CheckInvalid(Labels(3, 63) + '.' + StringOfChar('a', 62));
  CheckInvalid('a b');
  CheckInvalid('a' + #0 + 'b');
  CheckInvalid('a' + Char($E9) + 'b');
  CheckInvalid('a/b');
end;

procedure TTestQuicConnectSteps.TestLocalhostNamesAreAnsweredByTheLibrary;
const
  Hosts: array[0..4] of string = ('localhost', 'LocalHost', 'localhost.', 'a.localhost',
    'x.y.localhost.');
var
  LI: Int32;
  LFake: TSupportQuicFakeHostResolver;
  LResolver: IQuicHostResolver;
  LAddresses: TArray<TQuicAddress>;
  LError: TQuicResolveError;
begin
  LResolver := NewFake(LFake);
  for LI := 0 to High(Hosts) do
  begin
    CheckTrue(KindOf(Hosts[LI]) = TQuicHostKind.Localhost, Hosts[LI]);
    CheckTrue(TQuicConnectSteps.TryResolve(Hosts[LI], 8443, 0, LResolver, LAddresses, LError),
      Hosts[LI]);
    CheckEquals(2, Length(LAddresses), Hosts[LI] + ' count');
    CheckSame(Hosts[LI] + ' first', Address('::1', 8443), LAddresses[0]);
    CheckSame(Hosts[LI] + ' second', Address('127.0.0.1', 8443), LAddresses[1]);
  end;
  CheckEquals(0, LFake.Calls, 'calls');
end;

procedure TTestQuicHostNames.TestNamesNearLocalhostAreNames;
begin
  CheckName('localhost.com');
  CheckName('notlocalhost');
  CheckName('localhostx');
  CheckName('a.localhost.com');
  CheckInvalid('localhost..');
end;

procedure TTestQuicConnectSteps.TestAResolverAnswerIsCleaned;
var
  LFake: TSupportQuicFakeHostResolver;
  LResolver: IQuicHostResolver;
  LAnswer, LAddresses: TArray<TQuicAddress>;
  LError: TQuicResolveError;
  LNoAddress: TQuicAddress;
begin
  LResolver := NewFake(LFake);
  LNoAddress := Default(TQuicAddress);
  SetLength(LAnswer, 3);
  LAnswer[0] := Ipv4(1, 0);
  LAnswer[1] := Ipv6(2, 8443);
  LAnswer[2] := Default(TQuicAddress);
  LFake.Answer('svc.test', LAnswer);
  CheckTrue(TQuicConnectSteps.TryResolve('svc.test', 443, 1500, LResolver, LAddresses, LError));
  CheckEquals(2, Length(LAddresses), 'count');
  CheckSame('port 0 takes the port', Ipv4(1, 443), LAddresses[0]);
  CheckSame('a port is kept', Ipv6(2, 8443), LAddresses[1]);
  CheckEquals(1, LFake.Calls, 'calls');
  CheckEquals('svc.test', LFake.LastHost, 'host as written');
  CheckEquals(443, LFake.LastPort, 'port');
  CheckEquals(1500, LFake.LastTimeoutMs, 'timeout');
  // a name is passed as written, trailing dot included
  LFake.Answer('svc.test.', LAnswer);
  CheckTrue(TQuicConnectSteps.TryResolve('svc.test.', 443, 0, LResolver, LAddresses, LError));
  CheckEquals('svc.test.', LFake.LastHost, 'absolute name');
  CheckEquals(0, LFake.LastTimeoutMs, 'no bound');
  // an answer of addresses with no family is no answer
  LFake.Answer('none.test', TArray<TQuicAddress>.Create(LNoAddress));
  CheckFalse(TQuicConnectSteps.TryResolve('none.test', 443, 0, LResolver, LAddresses, LError));
  CheckTrue(LError = TQuicResolveError.NotFound, 'no family');
  // True without an address is no answer
  LFake.Answer('empty.test', nil);
  CheckFalse(TQuicConnectSteps.TryResolve('empty.test', 443, 0, LResolver, LAddresses, LError));
  CheckTrue(LError = TQuicResolveError.NotFound, 'empty');
end;

procedure TTestQuicConnectSteps.TestAResolverFailureIsPassedOn;
var
  LFake: TSupportQuicFakeHostResolver;
  LResolver: IQuicHostResolver;
  LAddresses: TArray<TQuicAddress>;
  LError: TQuicResolveError;
  LRaised: Boolean;
begin
  LResolver := NewFake(LFake);
  LFake.Fail('a.test', TQuicResolveError.None);
  LFake.Fail('b.test', TQuicResolveError.TryAgain);
  LFake.Fail('c.test', TQuicResolveError.NotFound);
  CheckFalse(TQuicConnectSteps.TryResolve('a.test', 443, 0, LResolver, LAddresses, LError));
  CheckTrue(LError = TQuicResolveError.Failed, 'None reads as Failed');
  CheckFalse(TQuicConnectSteps.TryResolve('b.test', 443, 0, LResolver, LAddresses, LError));
  CheckTrue(LError = TQuicResolveError.TryAgain, 'TryAgain');
  CheckFalse(TQuicConnectSteps.TryResolve('c.test', 443, 0, LResolver, LAddresses, LError));
  CheckTrue(LError = TQuicResolveError.NotFound, 'NotFound');
  LFake.RaiseFor('d.test');
  LRaised := False;
  try
    TQuicConnectSteps.TryResolve('d.test', 443, 0, LResolver, LAddresses, LError);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'what the resolver raises passes through');
end;

procedure TTestQuicConnectSteps.TestANilResolverIsRefused;
var
  LAddresses: TArray<TQuicAddress>;
  LError: TQuicResolveError;
  LRaised: Boolean;
begin
  LRaised := False;
  try
    TQuicConnectSteps.TryResolve('svc.test', 443, 0, nil, LAddresses, LError);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised);
end;

procedure TTestQuicConnectSteps.TestInterleaveAlternatesFromTheFirstFamily;
begin
  CheckList('six first', TArray<TQuicAddress>.Create(Ipv6(1, 443), Ipv4(1, 443), Ipv6(2, 443),
    Ipv4(2, 443), Ipv6(3, 443)),
    TQuicConnectSteps.Interleave(TArray<TQuicAddress>.Create(Ipv6(1, 443), Ipv6(2, 443),
    Ipv6(3, 443), Ipv4(1, 443), Ipv4(2, 443))));
  CheckList('four first', TArray<TQuicAddress>.Create(Ipv4(1, 443), Ipv6(1, 443),
    Ipv6(2, 443)),
    TQuicConnectSteps.Interleave(TArray<TQuicAddress>.Create(Ipv4(1, 443), Ipv6(1, 443),
    Ipv6(2, 443))));
  CheckList('second family exhausted', TArray<TQuicAddress>.Create(Ipv4(1, 443), Ipv6(1, 443),
    Ipv4(2, 443), Ipv4(3, 443)),
    TQuicConnectSteps.Interleave(TArray<TQuicAddress>.Create(Ipv4(1, 443), Ipv4(2, 443),
    Ipv4(3, 443), Ipv6(1, 443))));
  CheckList('one family', TArray<TQuicAddress>.Create(Ipv6(1, 443), Ipv6(2, 443)),
    TQuicConnectSteps.Interleave(TArray<TQuicAddress>.Create(Ipv6(1, 443), Ipv6(2, 443))));
  CheckEquals(0, Length(TQuicConnectSteps.Interleave(nil)), 'empty');
end;

procedure TTestQuicConnectSteps.TestInterleaveDropsDuplicates;
var
  LNoAddress: TQuicAddress;
begin
  LNoAddress := Default(TQuicAddress);
  CheckList('duplicates', TArray<TQuicAddress>.Create(Ipv4(1, 443), Ipv6(1, 443)),
    TQuicConnectSteps.Interleave(TArray<TQuicAddress>.Create(Ipv4(1, 443), Ipv4(1, 443),
    Ipv6(1, 443), Ipv4(1, 443))));
  CheckList('another port', TArray<TQuicAddress>.Create(Ipv4(1, 443), Ipv4(1, 444)),
    TQuicConnectSteps.Interleave(TArray<TQuicAddress>.Create(Ipv4(1, 443), Ipv4(1, 444))));
  CheckList('no family', TArray<TQuicAddress>.Create(Ipv4(1, 443)),
    TQuicConnectSteps.Interleave(TArray<TQuicAddress>.Create(LNoAddress,
    Ipv4(1, 443))));
end;

procedure TTestQuicConnectSteps.TestForSocketOfAnIpv4Socket;
var
  LMapped: TQuicAddress;
begin
  LMapped := Ipv4(4, 443).MapIpv4;
  CheckList('mixed', TArray<TQuicAddress>.Create(Ipv4(4, 443), Ipv4(5, 443)),
    TQuicConnectSteps.ForSocket(TArray<TQuicAddress>.Create(Ipv6(1, 443), LMapped,
    Ipv4(5, 443)), TQuicAddressFamily.IPv4, False));
  CheckList('mapped and plain', TArray<TQuicAddress>.Create(Ipv4(4, 443)),
    TQuicConnectSteps.ForSocket(TArray<TQuicAddress>.Create(Ipv4(4, 443), LMapped),
    TQuicAddressFamily.IPv4, False));
  CheckEquals(0, Length(TQuicConnectSteps.ForSocket(TArray<TQuicAddress>.Create(Ipv6(1, 443)),
    TQuicAddressFamily.IPv4, False)), 'only IPv6');
end;

procedure TTestQuicConnectSteps.TestForSocketOfADualStackIpv6Socket;
var
  LMapped: TQuicAddress;
begin
  LMapped := Ipv4(4, 443).MapIpv4;
  CheckList('IPv4 is mapped', TArray<TQuicAddress>.Create(LMapped, Ipv6(1, 443)),
    TQuicConnectSteps.ForSocket(TArray<TQuicAddress>.Create(Ipv4(4, 443), Ipv6(1, 443)),
    TQuicAddressFamily.IPv6, True));
  CheckList('IPv4 and its mapped form are one', TArray<TQuicAddress>.Create(LMapped),
    TQuicConnectSteps.ForSocket(TArray<TQuicAddress>.Create(Ipv4(4, 443), LMapped),
    TQuicAddressFamily.IPv6, True));
end;

procedure TTestQuicConnectSteps.TestForSocketOfAnIpv6OnlySocket;
var
  LMapped: TQuicAddress;
begin
  LMapped := Ipv4(4, 443).MapIpv4;
  CheckList('IPv6 only', TArray<TQuicAddress>.Create(Ipv6(1, 443)),
    TQuicConnectSteps.ForSocket(TArray<TQuicAddress>.Create(Ipv4(4, 443), Ipv6(1, 443),
    LMapped), TQuicAddressFamily.IPv6, False));
end;

procedure TTestQuicConnectSteps.TestForSocketWithoutAFamilyKeepsEverything;
var
  LMapped: TQuicAddress;
begin
  LMapped := Ipv4(4, 443).MapIpv4;
  CheckList('all', TArray<TQuicAddress>.Create(Ipv4(4, 443), Ipv6(1, 443), LMapped),
    TQuicConnectSteps.ForSocket(TArray<TQuicAddress>.Create(Ipv4(4, 443), Ipv6(1, 443),
    LMapped, Ipv4(4, 443)), TQuicAddressFamily.None, False));
end;

procedure TTestQuicHostNames.TestAnIpv4AddressMapsAndUnmaps;
var
  LMapped, LBack: TQuicAddress;
begin
  LMapped := Ipv4(4, 443).MapIpv4;
  CheckSame('mapped', Address('::ffff:192.0.2.4', 443), LMapped);
  CheckTrue(LMapped.TryUnmapIpv4(LBack), 'unmap');
  CheckSame('back', Ipv4(4, 443), LBack);
  CheckFalse(Ipv6(1, 443).TryUnmapIpv4(LBack), 'not mapped');
  CheckTrue(LBack.Family = TQuicAddressFamily.None, 'no address left');
  CheckFalse(Ipv4(4, 443).TryUnmapIpv4(LBack), 'IPv4');
end;

procedure TTestQuicHostNames.TestTheServerNameOfAHost;
begin
  CheckEquals('example.com', TQuicHostNames.ServerName('example.com.'));
  CheckEquals('example.com', TQuicHostNames.ServerName('example.com'));
  CheckEquals('fe80::1', TQuicHostNames.ServerName('fe80::1%3'));
  CheckEquals('fe80::1', TQuicHostNames.ServerName('fe80::1%eth0'));
  CheckEquals('example%3.test', TQuicHostNames.ServerName('example%3.test'),
    'a percent sign in a name stays');
  CheckEquals('::1', TQuicHostNames.ServerName('::1'));
  CheckEquals('localhost', TQuicHostNames.ServerName('localhost.'));
end;

procedure TTestQuicConnectSteps.TestTheSerialSliceFollowsGo;
const
  Second = Int64(1000000);
begin
  CheckEqualsInt64(Second * 5 div 2, TQuicConnectSteps.SerialSliceUs(10 * Second, 4), '10 s, 4');
  CheckEqualsInt64(2 * Second, TQuicConnectSteps.SerialSliceUs(6 * Second, 4), '6 s, 4');
  CheckEqualsInt64(Second * 3 div 2, TQuicConnectSteps.SerialSliceUs(Second * 3 div 2, 4),
    '1.5 s, 4');
  CheckEqualsInt64(10 * Second, TQuicConnectSteps.SerialSliceUs(10 * Second, 1), '10 s, 1');
  CheckEqualsInt64(2 * Second, TQuicConnectSteps.SerialSliceUs(2 * Second, 2), '2 s, 2');
  CheckEqualsInt64(-1, TQuicConnectSteps.SerialSliceUs(-1, 3), 'no budget');
  CheckEqualsInt64(-1, TQuicConnectSteps.SerialSliceUs(-5, 3), 'any negative is no budget');
  CheckEqualsInt64(0, TQuicConnectSteps.SerialSliceUs(0, 3), 'nothing left');
end;

procedure TTestQuicConnectSteps.TestCertificateFailures;
var
  LAlert: Int32;
begin
  for LAlert := 42 to 46 do
    CheckAlert(TQuicConnectionErrorKind.TransportLocal,
      TQuicTransportErrorCodes.CryptoErrorBase + UInt32(LAlert), True);
  CheckAlert(TQuicConnectionErrorKind.TransportLocal,
    TQuicTransportErrorCodes.CryptoErrorBase + 48, True);
  CheckAlert(TQuicConnectionErrorKind.TransportLocal,
    TQuicTransportErrorCodes.CryptoErrorBase + 51, True);
  CheckAlert(TQuicConnectionErrorKind.TransportPeer,
    TQuicTransportErrorCodes.CryptoErrorBase + 42, False);
  CheckAlert(TQuicConnectionErrorKind.TransportLocal,
    TQuicTransportErrorCodes.CryptoErrorBase + 40, False);
  CheckAlert(TQuicConnectionErrorKind.TransportLocal,
    TQuicTransportErrorCodes.CryptoErrorBase + 41, False);
  CheckAlert(TQuicConnectionErrorKind.TransportLocal,
    TQuicTransportErrorCodes.CryptoErrorBase + 47, False);
  CheckAlert(TQuicConnectionErrorKind.TransportLocal,
    TQuicTransportErrorCodes.CryptoErrorBase + 120, False);
  CheckAlert(TQuicConnectionErrorKind.TransportLocal, TQuicTransportErrorCodes.NoError, False);
  CheckAlert(TQuicConnectionErrorKind.TransportLocal, 42, False);
  CheckAlert(TQuicConnectionErrorKind.IdleTimeout, 0, False);
  CheckAlert(TQuicConnectionErrorKind.ApplicationLocal, 42, False);
  CheckAlert(TQuicConnectionErrorKind.ApplicationLocal,
    TQuicTransportErrorCodes.CryptoErrorBase + 42, False);
end;

procedure TTestQuicHostNames.TestThePolicyDefault;
var
  LPolicy: TQuicConnectPolicy;
begin
  LPolicy := TQuicConnectPolicy.Default;
  CheckTrue(LPolicy.Mode = TQuicConnectMode.Race, 'mode');
  CheckEquals(250, LPolicy.AttemptDelayMs, 'delay');
  CheckEquals(100, TQuicConnectPolicy.MinAttemptDelayMs, 'least');
  CheckEquals(2000, TQuicConnectPolicy.MaxAttemptDelayMs, 'most');
end;

procedure TTestQuicHostNames.TestTheSystemResolverAnswersLiteralsAndLocalhostItself;
var
  LResolver: IQuicHostResolver;
  LAddresses: TArray<TQuicAddress>;
  LError: TQuicResolveError;
begin
  LResolver := TQuicSystemHostResolver.Create;
  CheckTrue(LResolver.TryResolve('::1', 443, 0, LAddresses, LError), 'literal');
  CheckEquals(1, Length(LAddresses), 'literal count');
  CheckSame('literal', Address('::1', 443), LAddresses[0]);
  // the order ::1, 127.0.0.1 is the library's own: the system's order is not that
  CheckTrue(LResolver.TryResolve('localhost', 443, 0, LAddresses, LError), 'localhost');
  CheckEquals(2, Length(LAddresses), 'localhost count');
  CheckSame('first', Address('::1', 443), LAddresses[0]);
  CheckSame('second', Address('127.0.0.1', 443), LAddresses[1]);
end;

procedure TTestQuicHostNames.TestTheSystemResolverMapsErrorCodes;
begin
  CheckTrue(TQuicSystemHostResolver.ErrorOf(0) = TQuicResolveError.None, 'success');
  CheckTrue(TQuicSystemHostResolver.ErrorOf(-1) = TQuicResolveError.Failed, 'an unknown code');
  CheckTrue(TQuicSystemHostResolver.ErrorOf(High(Int32)) = TQuicResolveError.Failed,
    'the largest code');
end;

procedure TTestQuicHostNames.TestTheSystemResolverRefusesWhatClassifyRefuses;
var
  LResolver: IQuicHostResolver;
  LAddresses: TArray<TQuicAddress>;
  LError: TQuicResolveError;
begin
  LResolver := TQuicSystemHostResolver.Create;
  CheckFalse(LResolver.TryResolve('fe80::1%eth0', 443, 0, LAddresses, LError), 'zone');
  CheckTrue(LError = TQuicResolveError.InvalidHost, 'zone error');
  CheckFalse(LResolver.TryResolve('010.0.0.1', 443, 0, LAddresses, LError), 'numeric');
  CheckTrue(LError = TQuicResolveError.InvalidHost, 'numeric error');
  CheckFalse(LResolver.TryResolve('', 443, 0, LAddresses, LError), 'empty');
  CheckTrue(LError = TQuicResolveError.InvalidHost, 'empty error');
end;

procedure TTestQuicHostNames.TestTheSystemResolverFailsAnUnknownName;
var
  LResolver: IQuicHostResolver;
  LAddresses: TArray<TQuicAddress>;
  LError: TQuicResolveError;
begin
  LResolver := TQuicSystemHostResolver.Create;
  if LResolver.TryResolve('quiclib-test.invalid', 443, 0, LAddresses, LError) then
  begin
    NotRun('the system resolver gives addresses to an unknown name');
    Exit;
  end;
  CheckTrue(LError <> TQuicResolveError.None, 'an error');
  CheckEquals(0, Length(LAddresses), 'no addresses');
  // a host with no resolver to ask answers "try again", which says nothing about the name
  if LError = TQuicResolveError.TryAgain then
  begin
    NotRun('the system resolver could not be reached');
    Exit;
  end;
  CheckTrue(LError = TQuicResolveError.NotFound, 'not found');
end;

procedure TTestQuicHostNames.TestTheResolveExceptionNamesTheHostAndTheError;
var
  LError: TQuicResolveError;
  LRaised: Boolean;
begin
  for LError := Low(TQuicResolveError) to High(TQuicResolveError) do
  begin
    LRaised := False;
    try
      raise EQuicNetResolveFailed.Create(LError, 'svc.test');
    except
      on LException: EQuicNetResolveFailed do
      begin
        LRaised := True;
        CheckTrue(LException.Error = LError, 'error');
        CheckTrue(Pos('svc.test', LException.Message) > 0, 'host in the message');
      end;
    end;
    CheckTrue(LRaised, 'raised');
  end;
end;

initialization
{$IFDEF FPC}
  RegisterTest(TTestQuicHostNames);
  RegisterTest(TTestQuicConnectSteps);
{$ELSE}
  RegisterTest(TTestQuicHostNames.Suite);
  RegisterTest(TTestQuicConnectSteps.Suite);
{$ENDIF FPC}

end.
