{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicHostLookupTests;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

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
  QlpQuicSocketAddress,
  QlpQuicHostLookup,
  QlpQuicUdpSocket,
  QuicLibTestBase;

type
  /// <summary>The parts of a lookup that need no system call: the check of the name, the
  /// reading of one result and the list of results.</summary>
  TTestQuicHostLookup = class(TQuicLibTestCaseBase)
  strict private
    function Ipv4(AFirst, ALast: Byte; APort: UInt16): TQuicAddress;
    function Ipv6(ALast: Byte; AScope: UInt32): TQuicAddress;
    function ReadBack(const AAddress: TQuicAddress; out AResult: TQuicAddress): Boolean;
  published
    procedure TestAnEmptyNameIsRefused;
    procedure TestANameWithANulIsRefused;
    procedure TestANameWithAByteOfEightyOrMoreIsRefused;
    procedure TestAnAsciiNameIsAccepted;
    procedure TestAnIpv4ResultIsRead;
    procedure TestAnIpv6ResultIsReadWithItsScope;
    procedure TestTheScopeIdIsReadAtItsOffsetInASockaddrIn6;
    procedure TestAFamilyOtherThanIpIsSkipped;
    procedure TestAResultWithoutAnAddressIsSkipped;
    procedure TestAppendKeepsTheOrderAndDropsExactDuplicates;
    procedure TestAppendKeepsAddressesThatDifferInAnyField;
    procedure TestAnOutcomeWithAnAddressIsSuccess;
    procedure TestAnOutcomeWithoutAnAddressIsTheCodeGiven;
  end;

  /// <summary>The system's name lookup, with names that need no network.</summary>
  TTestQuicUdpOsLookup = class(TQuicLibTestCaseBase)
  strict private
    function IsLoopback(const AAddress: TQuicAddress): Boolean;
    procedure CheckNoDuplicates(const AAddresses: TArray<TQuicAddress>);
  published
    procedure TestLocalhostResolvesToLoopbackAddresses;
    procedure TestAnIpv4LiteralGivesItself;
    procedure TestAnIpv6LiteralGivesItself;
    procedure TestAnUnknownNameIsNotFound;
    procedure TestSuccessIsNeitherNotFoundNorRetryable;
    procedure TestAnErrorCodeOfNoSystemIsNeitherNotFoundNorRetryable;
    procedure TestAnEmptyHostRaises;
    procedure TestAHostWithANulRaises;
  end;

  /// <summary>What the OS unit says about the error code of a socket call.</summary>
  TTestQuicUdpOsErrors = class(TQuicLibTestCaseBase)
  published
    procedure TestABindToAnAddressOfNoInterfaceIsUnavailable;
    procedure TestSuccessAndOtherErrorsAreNotUnavailable;
  end;

implementation

{ TTestQuicHostLookup }

function TTestQuicHostLookup.Ipv4(AFirst, ALast: Byte; APort: UInt16): TQuicAddress;
begin
  Result := Default(TQuicAddress);
  Result.Family := TQuicAddressFamily.IPv4;
  Result.Port := APort;
  Result.Octets[0] := AFirst;
  Result.Octets[3] := ALast;
end;

function TTestQuicHostLookup.Ipv6(ALast: Byte; AScope: UInt32): TQuicAddress;
begin
  Result := Default(TQuicAddress);
  Result.Family := TQuicAddressFamily.IPv6;
  Result.ScopeId := AScope;
  Result.Octets[0] := $FE;
  Result.Octets[1] := $80;
  Result.Octets[15] := ALast;
end;

function TTestQuicHostLookup.ReadBack(const AAddress: TQuicAddress;
  out AResult: TQuicAddress): Boolean;
var
  LBuffer: TBytes;
begin
  SetLength(LBuffer, TQuicSocketAddress.BufferSize);
  TQuicSocketAddress.Encode(AAddress, LBuffer);
  Result := TQuicHostLookup.TryReadEntry(TQuicSocketAddress.FamilyNumber(AAddress.Family),
    @LBuffer[0], AResult);
end;

procedure TTestQuicHostLookup.TestAnEmptyNameIsRefused;
var
  LRaised: Boolean;
begin
  LRaised := False;
  try
    TQuicHostLookup.CheckHost('');
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised);
end;

procedure TTestQuicHostLookup.TestANameWithANulIsRefused;
var
  LRaised: Boolean;
begin
  LRaised := False;
  try
    TQuicHostLookup.CheckHost(AnsiString('a' + #0 + 'b'));
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'inside');
  LRaised := False;
  try
    TQuicHostLookup.CheckHost(AnsiString(#0));
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'alone');
end;

procedure TTestQuicHostLookup.TestANameWithAByteOfEightyOrMoreIsRefused;
var
  LRaised: Boolean;
  LHosts: array [0 .. 2] of AnsiString;
  LI: Int32;
begin
  LHosts[0] := AnsiString('caf' + #$E9 + '.example');
  LHosts[1] := AnsiString('example.com' + #$80);
  LHosts[2] := AnsiString(#$FF);
  for LI := 0 to High(LHosts) do
  begin
    LRaised := False;
    try
      TQuicHostLookup.CheckHost(LHosts[LI]);
    except
      on EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, Format('name %d', [LI]));
  end;
end;

procedure TTestQuicHostLookup.TestAnAsciiNameIsAccepted;
begin
  TQuicHostLookup.CheckHost('example.com');
  TQuicHostLookup.CheckHost('127.0.0.1');
  TQuicHostLookup.CheckHost('x');
  TQuicHostLookup.CheckHost(AnsiString(#$7F));
end;

procedure TTestQuicHostLookup.TestAnIpv4ResultIsRead;
var
  LRead: TQuicAddress;
begin
  CheckTrue(ReadBack(Ipv4(192, 7, 0), LRead));
  CheckTrue(LRead.Family = TQuicAddressFamily.IPv4, 'family');
  CheckEquals(192, LRead.Octets[0]);
  CheckEquals(7, LRead.Octets[3]);
  CheckEquals(0, LRead.Port, 'port');
  CheckEquals(0, LRead.ScopeId, 'scope');
end;

procedure TTestQuicHostLookup.TestAnIpv6ResultIsReadWithItsScope;
var
  LRead: TQuicAddress;
begin
  CheckTrue(ReadBack(Ipv6(9, 3), LRead));
  CheckTrue(LRead.Family = TQuicAddressFamily.IPv6, 'family');
  CheckEquals($FE, LRead.Octets[0]);
  CheckEquals(9, LRead.Octets[15]);
  CheckEquals(3, LRead.ScopeId, 'scope');
  CheckEquals(0, LRead.Port, 'port');
end;

procedure TTestQuicHostLookup.TestTheScopeIdIsReadAtItsOffsetInASockaddrIn6;
const
  // sockaddr_in6 holds the family (two bytes, or the length and the family byte), the port (2),
  // the flow information (4), the address (16) and then the scope id (4), on every system
  ScopeOffset = 24;
var
  LBuffer: TBytes;
  LScope: UInt32;
  LRead: TQuicAddress;
begin
  SetLength(LBuffer, TQuicSocketAddress.BufferSize);
  // the family bytes as this system has them, and no scope id
  TQuicSocketAddress.Encode(Ipv6(9, 0), LBuffer);
  // the scope id is in the order of the host, as the system writes it
  LScope := $01020304;
  Move(LScope, LBuffer[ScopeOffset], SizeOf(LScope));
  CheckTrue(TQuicHostLookup.TryReadEntry(TQuicSocketAddress.FamilyIPv6, @LBuffer[0], LRead));
  CheckEqualsUInt64($01020304, LRead.ScopeId, 'scope id');
  CheckEquals(9, LRead.Octets[15], 'address');
end;

procedure TTestQuicHostLookup.TestAFamilyOtherThanIpIsSkipped;
var
  LBuffer: TBytes;
  LRead: TQuicAddress;
begin
  // the bytes are those of an IPv4 address: the family of the result decides, not the bytes
  SetLength(LBuffer, TQuicSocketAddress.BufferSize);
  TQuicSocketAddress.Encode(Ipv4(10, 1, 0), LBuffer);
  CheckFalse(TQuicHostLookup.TryReadEntry(0, @LBuffer[0], LRead), 'unspecified');
  CheckFalse(TQuicHostLookup.TryReadEntry(1, @LBuffer[0], LRead), 'local');
  CheckFalse(TQuicHostLookup.TryReadEntry(-1, @LBuffer[0], LRead), 'negative');
  CheckTrue(LRead.Family = TQuicAddressFamily.None, 'left empty');
end;

procedure TTestQuicHostLookup.TestAResultWithoutAnAddressIsSkipped;
var
  LRead: TQuicAddress;
begin
  CheckFalse(TQuicHostLookup.TryReadEntry(TQuicSocketAddress.FamilyIPv4, nil, LRead), 'IPv4');
  CheckFalse(TQuicHostLookup.TryReadEntry(TQuicSocketAddress.FamilyIPv6, nil, LRead), 'IPv6');
end;

procedure TTestQuicHostLookup.TestAppendKeepsTheOrderAndDropsExactDuplicates;
var
  LList: TArray<TQuicAddress>;
begin
  LList := nil;
  TQuicHostLookup.Append(LList, Ipv6(1, 0));
  TQuicHostLookup.Append(LList, Ipv4(10, 1, 0));
  TQuicHostLookup.Append(LList, Ipv6(1, 0));
  TQuicHostLookup.Append(LList, Ipv4(10, 2, 0));
  TQuicHostLookup.Append(LList, Ipv4(10, 1, 0));
  CheckEquals(3, Length(LList));
  CheckTrue(LList[0].Family = TQuicAddressFamily.IPv6, 'first');
  CheckEquals(1, LList[0].Octets[15]);
  CheckEquals(1, LList[1].Octets[3], 'second');
  CheckEquals(2, LList[2].Octets[3], 'third');
end;

procedure TTestQuicHostLookup.TestAppendKeepsAddressesThatDifferInAnyField;
var
  LList: TArray<TQuicAddress>;
  LOther: TQuicAddress;
begin
  LList := nil;
  TQuicHostLookup.Append(LList, Ipv6(1, 0));
  TQuicHostLookup.Append(LList, Ipv6(1, 4));
  LOther := Ipv6(1, 0);
  LOther.Port := 443;
  TQuicHostLookup.Append(LList, LOther);
  LOther := Ipv6(1, 0);
  LOther.Octets[8] := 1;
  TQuicHostLookup.Append(LList, LOther);
  // the same octets of the other family
  LOther := Ipv4(0, 1, 0);
  TQuicHostLookup.Append(LList, LOther);
  CheckEquals(5, Length(LList), 'scope, port, octets and family each count');
end;

procedure TTestQuicHostLookup.TestAnOutcomeWithAnAddressIsSuccess;
var
  LList: TArray<TQuicAddress>;
begin
  LList := nil;
  TQuicHostLookup.Append(LList, Ipv4(10, 1, 0));
  CheckEquals(0, TQuicHostLookup.Outcome(LList, 7));
  TQuicHostLookup.Append(LList, Ipv6(1, 0));
  CheckEquals(0, TQuicHostLookup.Outcome(LList, 7));
end;

procedure TTestQuicHostLookup.TestAnOutcomeWithoutAnAddressIsTheCodeGiven;
var
  LEmpty: TArray<TQuicAddress>;
begin
  CheckEquals(7, TQuicHostLookup.Outcome(nil, 7), 'no list');
  LEmpty := nil;
  SetLength(LEmpty, 0);
  CheckEquals(-3, TQuicHostLookup.Outcome(LEmpty, -3), 'empty list');
end;

{ TTestQuicUdpOsLookup }

function TTestQuicUdpOsLookup.IsLoopback(const AAddress: TQuicAddress): Boolean;
var
  LI: Int32;
begin
  if AAddress.Family = TQuicAddressFamily.IPv4 then
    Exit(AAddress.Octets[0] = 127);
  Result := (AAddress.Family = TQuicAddressFamily.IPv6) and (AAddress.Octets[15] = 1);
  for LI := 0 to 14 do
    Result := Result and (AAddress.Octets[LI] = 0);
end;

procedure TTestQuicUdpOsLookup.CheckNoDuplicates(const AAddresses: TArray<TQuicAddress>);
var
  LI, LJ: Int32;
begin
  for LI := 0 to High(AAddresses) do
    for LJ := LI + 1 to High(AAddresses) do
      CheckFalse((AAddresses[LI].Family = AAddresses[LJ].Family) and
        CompareMem(@AAddresses[LI].Octets[0], @AAddresses[LJ].Octets[0],
        SizeOf(AAddresses[LI].Octets)) and (AAddresses[LI].ScopeId = AAddresses[LJ].ScopeId),
        Format('%d and %d are the same address', [LI, LJ]));
end;

procedure TTestQuicUdpOsLookup.TestLocalhostResolvesToLoopbackAddresses;
var
  LAddresses: TArray<TQuicAddress>;
  LError: Int32;
  LI: Int32;
begin
  LError := TQuicUdpOs.LookupHost('localhost', LAddresses);
  // a host whose localhost is not in its hosts file and that has no resolver to ask
  if TQuicUdpOs.IsLookupRetryable(LError) then
  begin
    NotRun('the system resolver could not be reached: ' + TQuicUdpOs.LookupErrorText(LError));
    Exit;
  end;
  CheckEquals(0, LError, 'the lookup');
  CheckTrue(Length(LAddresses) >= 1, 'at least one address');
  for LI := 0 to High(LAddresses) do
  begin
    CheckTrue(IsLoopback(LAddresses[LI]), Format('address %d is a loopback address', [LI]));
    CheckEquals(0, LAddresses[LI].Port, Format('port of %d', [LI]));
  end;
  CheckNoDuplicates(LAddresses);
end;

procedure TTestQuicUdpOsLookup.TestAnIpv4LiteralGivesItself;
var
  LAddresses: TArray<TQuicAddress>;
begin
  CheckEquals(0, TQuicUdpOs.LookupHost('127.0.0.1', LAddresses), 'the lookup');
  CheckEquals(1, Length(LAddresses));
  CheckTrue(LAddresses[0].Family = TQuicAddressFamily.IPv4, 'family');
  CheckEquals(127, LAddresses[0].Octets[0]);
  CheckEquals(0, LAddresses[0].Octets[1]);
  CheckEquals(0, LAddresses[0].Octets[2]);
  CheckEquals(1, LAddresses[0].Octets[3]);
  CheckEquals(0, LAddresses[0].Port, 'port');
end;

procedure TTestQuicUdpOsLookup.TestAnIpv6LiteralGivesItself;
var
  LAddresses: TArray<TQuicAddress>;
begin
  CheckEquals(0, TQuicUdpOs.LookupHost('::1', LAddresses), 'the lookup');
  CheckEquals(1, Length(LAddresses));
  CheckTrue(LAddresses[0].Family = TQuicAddressFamily.IPv6, 'family');
  CheckTrue(IsLoopback(LAddresses[0]), 'loopback');
  CheckEquals(0, LAddresses[0].ScopeId, 'scope');
  CheckEquals(0, LAddresses[0].Port, 'port');
end;

procedure TTestQuicUdpOsLookup.TestAnUnknownNameIsNotFound;
var
  LAddresses: TArray<TQuicAddress>;
  LError: Int32;
begin
  LError := TQuicUdpOs.LookupHost('nonexistent.invalid', LAddresses);
  // a lookup that gives no error gives addresses
  if LError = 0 then
    CheckTrue(Length(LAddresses) > 0, 'addresses for a lookup without an error');
  // a resolver that answers every name has no unknown one to test
  if LError = 0 then
  begin
    NotRun('the system resolver gives addresses to an unknown name');
    Exit;
  end;
  CheckTrue(Length(TQuicUdpOs.LookupErrorText(LError)) > 0, 'text of the error');
  CheckEquals(0, Length(LAddresses), 'no addresses');
  // a host with no resolver to ask answers "try again", which says nothing about the name
  if TQuicUdpOs.IsLookupRetryable(LError) then
  begin
    CheckFalse(TQuicUdpOs.IsHostNotFound(LError), 'a retryable error is not a not-found answer');
    NotRun('the system resolver could not be reached: ' + TQuicUdpOs.LookupErrorText(LError));
    Exit;
  end;
  CheckTrue(TQuicUdpOs.IsHostNotFound(LError), 'not found');
end;

procedure TTestQuicUdpOsLookup.TestSuccessIsNeitherNotFoundNorRetryable;
begin
  CheckFalse(TQuicUdpOs.IsHostNotFound(0), 'not found');
  CheckFalse(TQuicUdpOs.IsLookupRetryable(0), 'retryable');
end;

procedure TTestQuicUdpOsLookup.TestAnErrorCodeOfNoSystemIsNeitherNotFoundNorRetryable;
begin
  // -1 is the marker of a code a system does not have, and some systems do use it (EAI_BADFLAGS
  // on glibc and OpenBSD, where it is no code of the kinds asked), and the guard on the marker
  // keeps the marker from matching
  CheckFalse(TQuicUdpOs.IsHostNotFound(-1), 'not found, -1');
  CheckFalse(TQuicUdpOs.IsLookupRetryable(-1), 'retryable, -1');
  CheckFalse(TQuicUdpOs.IsHostNotFound(High(Int32)), 'not found, largest');
  CheckFalse(TQuicUdpOs.IsLookupRetryable(High(Int32)), 'retryable, largest');
end;

procedure TTestQuicUdpOsLookup.TestAnEmptyHostRaises;
var
  LAddresses: TArray<TQuicAddress>;
  LRaised: Boolean;
begin
  LRaised := False;
  try
    TQuicUdpOs.LookupHost('', LAddresses);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised);
  CheckEquals(0, Length(LAddresses), 'no addresses');
end;

procedure TTestQuicUdpOsLookup.TestAHostWithANulRaises;
var
  LAddresses: TArray<TQuicAddress>;
  LRaised: Boolean;
begin
  LRaised := False;
  try
    TQuicUdpOs.LookupHost(AnsiString('localhost' + #0 + '.invalid'), LAddresses);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised);
end;

{ TTestQuicUdpOsErrors }

procedure TTestQuicUdpOsErrors.TestABindToAnAddressOfNoInterfaceIsUnavailable;
var
  LHandle: TQuicUdpHandle;
  LBuffer: TBytes;
  LAddress: TQuicAddress;
  LError: Int32;
begin
  // 192.0.2.1 is TEST-NET-1 (RFC 5737), a documentation range that a host does not normally
  // own. The test needs the system to refuse the bind as an unavailable address; a system that
  // takes the bind (the host owns the address, or it lets a socket bind an address it does not
  // own) has nothing to classify
  LAddress := Default(TQuicAddress);
  LAddress.Family := TQuicAddressFamily.IPv4;
  LAddress.Octets[0] := 192;
  LAddress.Octets[2] := 2;
  LAddress.Octets[3] := 1;
  LBuffer := nil;
  SetLength(LBuffer, TQuicSocketAddress.BufferSize);
  CheckEquals(0, TQuicUdpOs.Open(TQuicAddressFamily.IPv4, LHandle), 'open');
  try
    LError := TQuicUdpOs.Bind(LHandle, LBuffer, TQuicSocketAddress.Encode(LAddress, LBuffer));
  finally
    TQuicUdpOs.Close(LHandle);
  end;
  if LError = 0 then
  begin
    NotRun('the system took a bind to 192.0.2.1: it owns the address or binds non-local ones');
    Exit;
  end;
  CheckTrue(TQuicUdpOs.IsAddressUnavailable(LError), 'error ' + IntToStr(LError));
end;

procedure TTestQuicUdpOsErrors.TestSuccessAndOtherErrorsAreNotUnavailable;
begin
  CheckFalse(TQuicUdpOs.IsAddressUnavailable(0), 'success');
  CheckFalse(TQuicUdpOs.IsAddressUnavailable(High(Int32)), 'no such error');
  CheckFalse(TQuicUdpOs.IsAddressUnavailable(-1), 'the marker of no code');
end;

initialization
{$IFDEF FPC}
  RegisterTest(TTestQuicHostLookup);
  RegisterTest(TTestQuicUdpOsLookup);
  RegisterTest(TTestQuicUdpOsErrors);
{$ELSE}
  RegisterTest(TTestQuicHostLookup.Suite);
  RegisterTest(TTestQuicUdpOsLookup.Suite);
  RegisterTest(TTestQuicUdpOsErrors.Suite);
{$ENDIF FPC}

end.
