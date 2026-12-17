{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicTokenCodecTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}
{$SCOPEDENUMS ON}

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
  QlpQuicVersions,
  QlpQuicSecretBuffer,
  QlpIQuicCryptoProvider,
  QlpQuicTokenTypes,
  QlpITokenCodec,
  QlpTokenCodec,
  QlpStatelessReset,
  QlpRandomConnectionIdGenerator,
  QlpIConnectionIdGenerator,
  MockQuicRandom,
  SupportQuicCrypto,
  QuicLibTestBase;

type
  /// <summary>Address validation tokens (RFC 9000 8.1), stateless reset tokens and sizes (10.3)
  /// and random connection IDs.</summary>
  TTestQuicTokenCodec = class(TQuicLibTestCaseBase)
  strict private
  const
    Now = UInt64(1000000);
    RetryLifetimeMs = UInt64(15000);
    NewTokenLifetimeMs = UInt64(86400000);
  var
    FCrypto: IQuicCryptoProvider;
    FCodec: ITokenCodec;
    FRandom: IQuicRandom;
    function Address(APort: UInt16; ALast: Byte): TQuicAddress;
    function Address6(AScope: UInt32): TQuicAddress;
    function Retry: TBytes;
    function Open(const AToken: TBytes; ANow: UInt64; const ARemote: TQuicAddress;
      AVersion: UInt32; out AContents: TQuicTokenContents): TQuicTokenCheck;
    procedure CheckResult(AExpected, AActual: TQuicTokenCheck; const AName: string);
    function ResetSize(ATrigger, ABuffer: Int32): Int32;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestARetryTokenCarriesTheConnectionIds;
    procedure TestARetryTokenIsBoundToThePort;
    procedure TestARetryTokenIsBoundToTheVersion;
    procedure TestARetryTokenExpires;
    procedure TestANewTokenIsBoundToTheAddressOnly;
    procedure TestANewTokenFromAnotherScopeIsUnvalidated;
    procedure TestANewTokenOfAnotherVersionOrTooOldIsUnvalidated;
    procedure TestAChangedTokenIsUnvalidated;
    procedure TestATokenOfAnotherKeyIsUnvalidated;
    procedure TestNoTwoSealsAreAlike;
    procedure TestTheCodecRefusesAShortKey;
    procedure TestAResetTokenFollowsTheKeyAndTheConnectionId;
    procedure TestResetSizesFitTheTrigger;
    procedure TestResetTokensCompareByEveryByte;
    procedure TestRandomConnectionIdsHaveTheirLength;
  end;

implementation

{ TTestQuicTokenCodec }

procedure TTestQuicTokenCodec.SetUp;
var
  LKey: TBytes;
begin
  inherited SetUp;
  FCrypto := TSupportQuicCrypto.Provider;
  LKey := RepeatByte($11, 32);
  FCodec := TTokenCodec.Create(FCrypto, TQuicSecretBuffer.From(LKey)) as ITokenCodec;
  FRandom := TMockQuicRandom.Create(3) as IQuicRandom;
end;

procedure TTestQuicTokenCodec.TearDown;
begin
  FCodec := nil;
  FRandom := nil;
  FCrypto := nil;
  inherited TearDown;
end;

function TTestQuicTokenCodec.Address(APort: UInt16; ALast: Byte): TQuicAddress;
begin
  Result := Default(TQuicAddress);
  Result.Family := TQuicAddressFamily.IPv4;
  Result.Port := APort;
  Result.Octets[0] := 10;
  Result.Octets[3] := ALast;
end;

function TTestQuicTokenCodec.Address6(AScope: UInt32): TQuicAddress;
begin
  Result := Default(TQuicAddress);
  Result.Family := TQuicAddressFamily.IPv6;
  Result.Port := 443;
  Result.ScopeId := AScope;
  Result.Octets[0] := $FE;
  Result.Octets[1] := $80;
  Result.Octets[15] := 1;
end;

function TTestQuicTokenCodec.Retry: TBytes;
begin
  Result := FCodec.SealRetryToken(FRandom, Address(5000, 1), DecodeHex('a1a2a3a4a5a6a7a8'),
    DecodeHex('b1b2b3b4'), TQuicVersions.V1, Now);
end;

function TTestQuicTokenCodec.Open(const AToken: TBytes; ANow: UInt64;
  const ARemote: TQuicAddress; AVersion: UInt32;
  out AContents: TQuicTokenContents): TQuicTokenCheck;
begin
  Result := FCodec.Open(AToken, ANow, ARemote, AVersion, RetryLifetimeMs, NewTokenLifetimeMs,
    AContents);
end;

procedure TTestQuicTokenCodec.CheckResult(AExpected, AActual: TQuicTokenCheck;
  const AName: string);
begin
  CheckEquals(Ord(AExpected), Ord(AActual), AName);
end;

procedure TTestQuicTokenCodec.TestARetryTokenCarriesTheConnectionIds;
var
  LContents: TQuicTokenContents;
begin
  CheckResult(TQuicTokenCheck.Valid,
    Open(Retry, Now + RetryLifetimeMs, Address(5000, 1), TQuicVersions.V1, LContents), 'valid');
  CheckEquals(Ord(TQuicTokenKind.Retry), Ord(LContents.Kind));
  CheckEqualBytes('original', DecodeHex('a1a2a3a4a5a6a7a8'), LContents.OriginalDcid);
  CheckEqualBytes('retry', DecodeHex('b1b2b3b4'), LContents.RetryScid);
  CheckEqualsUInt64(TQuicVersions.V1, LContents.Version);
  CheckEqualsUInt64(Now, LContents.IssuedUnixMillis);
end;

procedure TTestQuicTokenCodec.TestARetryTokenIsBoundToThePort;
var
  LContents: TQuicTokenContents;
  LOther: TQuicAddress;
begin
  CheckResult(TQuicTokenCheck.InvalidRetry,
    Open(Retry, Now, Address(5001, 1), TQuicVersions.V1, LContents), 'another port');
  CheckResult(TQuicTokenCheck.InvalidRetry,
    Open(Retry, Now, Address(5000, 2), TQuicVersions.V1, LContents), 'another address');
  LOther := Address(5000, 1);
  LOther.Octets[0] := 11;
  CheckResult(TQuicTokenCheck.InvalidRetry,
    Open(Retry, Now, LOther, TQuicVersions.V1, LContents), 'another network');
  // the same leading bytes in the other family
  LOther := Address(5000, 1);
  LOther.Family := TQuicAddressFamily.IPv6;
  CheckResult(TQuicTokenCheck.InvalidRetry,
    Open(Retry, Now, LOther, TQuicVersions.V1, LContents), 'an IPv6 sender');
end;

procedure TTestQuicTokenCodec.TestARetryTokenIsBoundToTheVersion;
var
  LContents: TQuicTokenContents;
begin
  CheckResult(TQuicTokenCheck.InvalidRetry,
    Open(Retry, Now, Address(5000, 1), TQuicVersions.V2, LContents), 'another version');
end;

procedure TTestQuicTokenCodec.TestARetryTokenExpires;
var
  LContents: TQuicTokenContents;
begin
  CheckResult(TQuicTokenCheck.InvalidRetry, Open(Retry, Now + RetryLifetimeMs + 1,
    Address(5000, 1), TQuicVersions.V1, LContents), 'expired');
end;

procedure TTestQuicTokenCodec.TestANewTokenIsBoundToTheAddressOnly;
var
  LToken: TBytes;
  LContents: TQuicTokenContents;
  LOther: TQuicAddress;
begin
  LToken := FCodec.SealNewToken(FRandom, Address(5000, 1), TQuicVersions.V1, Now);
  CheckResult(TQuicTokenCheck.Valid,
    Open(LToken, Now, Address(6000, 1), TQuicVersions.V1, LContents), 'another port');
  CheckEquals(Ord(TQuicTokenKind.NewToken), Ord(LContents.Kind));
  CheckEqualBytes('the nonce is the token start', CopySpan(LToken, 0, 16), LContents.Nonce);
  CheckResult(TQuicTokenCheck.Unvalidated,
    Open(LToken, Now, Address(5000, 2), TQuicVersions.V1, LContents), 'another address');
  LOther := Address(5000, 1);
  LOther.Octets[0] := 11;
  CheckResult(TQuicTokenCheck.Unvalidated,
    Open(LToken, Now, LOther, TQuicVersions.V1, LContents), 'another network');
  LOther := Address(5000, 1);
  LOther.Family := TQuicAddressFamily.IPv6;
  CheckResult(TQuicTokenCheck.Unvalidated,
    Open(LToken, Now, LOther, TQuicVersions.V1, LContents), 'an IPv6 sender');
end;

procedure TTestQuicTokenCodec.TestANewTokenFromAnotherScopeIsUnvalidated;
var
  LToken: TBytes;
  LContents: TQuicTokenContents;
begin
  LToken := FCodec.SealNewToken(FRandom, Address6(3), TQuicVersions.V1, Now);
  CheckResult(TQuicTokenCheck.Valid,
    Open(LToken, Now, Address6(3), TQuicVersions.V1, LContents), 'the same scope');
  CheckResult(TQuicTokenCheck.Unvalidated,
    Open(LToken, Now, Address6(4), TQuicVersions.V1, LContents), 'another scope');
end;

procedure TTestQuicTokenCodec.TestANewTokenOfAnotherVersionOrTooOldIsUnvalidated;
var
  LToken: TBytes;
  LContents: TQuicTokenContents;
begin
  LToken := FCodec.SealNewToken(FRandom, Address(5000, 1), TQuicVersions.V2, Now);
  CheckResult(TQuicTokenCheck.Unvalidated,
    Open(LToken, Now, Address(5000, 1), TQuicVersions.V1, LContents), 'another version');
  CheckResult(TQuicTokenCheck.Valid, Open(LToken, Now + NewTokenLifetimeMs, Address(5000, 1),
    TQuicVersions.V2, LContents), 'at the end of its life');
  CheckResult(TQuicTokenCheck.Unvalidated, Open(LToken, Now + NewTokenLifetimeMs + 1,
    Address(5000, 1), TQuicVersions.V2, LContents), 'past it');
end;

procedure TTestQuicTokenCodec.TestAChangedTokenIsUnvalidated;
var
  LToken, LChanged: TBytes;
  LContents: TQuicTokenContents;
  LI: Int32;
begin
  LToken := Retry;
  for LI := 0 to System.Length(LToken) - 1 do
  begin
    LChanged := System.Copy(LToken);
    LChanged[LI] := LChanged[LI] xor 1;
    CheckResult(TQuicTokenCheck.Unvalidated,
      Open(LChanged, Now, Address(5000, 1), TQuicVersions.V1, LContents),
      Format('byte %d', [LI]));
  end;
  CheckResult(TQuicTokenCheck.Unvalidated, Open(CopySpan(LToken, 0, 20), Now,
    Address(5000, 1), TQuicVersions.V1, LContents), 'cut short');
  CheckResult(TQuicTokenCheck.Unvalidated, Open(RepeatByte($42, 1200), Now,
    Address(5000, 1), TQuicVersions.V1, LContents), 'far too long');
end;

procedure TTestQuicTokenCodec.TestATokenOfAnotherKeyIsUnvalidated;
var
  LOther: ITokenCodec;
  LContents: TQuicTokenContents;
begin
  LOther := TTokenCodec.Create(FCrypto, TQuicSecretBuffer.From(RepeatByte($12, 32)))
    as ITokenCodec;
  CheckResult(TQuicTokenCheck.Unvalidated, LOther.Open(Retry, Now, Address(5000, 1),
    TQuicVersions.V1, RetryLifetimeMs, NewTokenLifetimeMs, LContents), 'another key');
end;

procedure TTestQuicTokenCodec.TestNoTwoSealsAreAlike;
var
  LFirst, LSecond: TBytes;
begin
  LFirst := Retry;
  LSecond := Retry;
  CheckFalse(SameBytes(LFirst, LSecond), 'a nonce is drawn for each seal');
end;

procedure TTestQuicTokenCodec.TestTheCodecRefusesAShortKey;
var
  LRaised: Boolean;
  LCodec: ITokenCodec;
begin
  LRaised := False;
  try
    LCodec := TTokenCodec.Create(FCrypto, TQuicSecretBuffer.From(RepeatByte($11, 31)))
      as ITokenCodec;
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised);
end;

procedure TTestQuicTokenCodec.TestAResetTokenFollowsTheKeyAndTheConnectionId;
var
  LReset, LOther: TStatelessReset;
  LCids, LFirst: TBytes;
begin
  LCids := DecodeHex('0102030405060708010203040506070900');
  LReset := TStatelessReset.Create(FCrypto, TQuicSecretBuffer.From(RepeatByte($22, 32)));
  try
    LOther := TStatelessReset.Create(FCrypto, TQuicSecretBuffer.From(RepeatByte($23, 32)));
    try
      LFirst := LReset.Token(LCids, 0, 8);
      CheckEquals(16, System.Length(LFirst));
      CheckEqualBytes('the same again', LFirst, LReset.Token(LCids, 0, 8));
      CheckFalse(SameBytes(LFirst, LReset.Token(LCids, 8, 8)), 'another connection ID');
      CheckFalse(SameBytes(LFirst, LOther.Token(LCids, 0, 8)), 'another key');
    finally
      LOther.Free;
    end;
  finally
    LReset.Free;
  end;
end;

function TTestQuicTokenCodec.ResetSize(ATrigger, ABuffer: Int32): Int32;
var
  LReset: TStatelessReset;
  LBuffer: TBytes;
begin
  LReset := TStatelessReset.Create(FCrypto, TQuicSecretBuffer.From(RepeatByte($22, 32)));
  try
    LBuffer := nil;
    SetLength(LBuffer, ABuffer);
    if not LReset.TryWrite(FRandom, DecodeHex('0102030405060708'), 0, 8, ATrigger, LBuffer,
      Result) then
      CheckEquals(0, Result)
    else
      CheckEquals($40, LBuffer[0] and $C0, 'a short header with the fixed bit');
  finally
    LReset.Free;
  end;
end;

procedure TTestQuicTokenCodec.TestResetSizesFitTheTrigger;
var
  LI, LSize: Int32;
begin
  CheckEquals(0, ResetSize(21, 1500), 'no smaller than 21');
  CheckEquals(21, ResetSize(22, 1500));
  CheckEquals(42, ResetSize(43, 1500), 'one byte shorter than a short trigger');
  CheckEquals(0, ResetSize(1200, 20), 'a buffer under 21');
  CheckEquals(40, ResetSize(1200, 40));
  for LI := 1 to 50 do
  begin
    LSize := ResetSize(1200, 1500);
    CheckTrue((LSize >= 41) and (LSize <= 1199), Format('size %d', [LSize]));
  end;
end;

procedure TTestQuicTokenCodec.TestResetTokensCompareByEveryByte;
var
  LData, LToken: TBytes;
  LI: Int32;
begin
  LData := DecodeHex('ff000102030405060708090a0b0c0d0e0f');
  LToken := CopySpan(LData, 1, 16);
  CheckTrue(TStatelessReset.Matches(LData, 1, LToken));
  for LI := 0 to 15 do
  begin
    LToken := CopySpan(LData, 1, 16);
    LToken[LI] := LToken[LI] xor $80;
    CheckFalse(TStatelessReset.Matches(LData, 1, LToken), Format('byte %d', [LI]));
  end;
  CheckFalse(TStatelessReset.Matches(LData, 2, CopySpan(LData, 1, 16)), 'past the end');
  CheckFalse(TStatelessReset.Matches(LData, 1, nil), 'no token');
end;

procedure TTestQuicTokenCodec.TestRandomConnectionIdsHaveTheirLength;
var
  LFactory: IConnectionIdGeneratorFactory;
  LGenerator: IConnectionIdGenerator;
  LCid: TBytes;
  LRaised: Boolean;
begin
  LFactory := TRandomConnectionIdGeneratorFactory.Create(FCrypto)
    as IConnectionIdGeneratorFactory;
  LGenerator := LFactory.CreateGenerator;
  CheckEquals(8, LGenerator.CidLength);
  LCid := RepeatByte(0, 10);
  LGenerator.Generate(LCid, 1);
  CheckEquals(0, LCid[0]);
  CheckEquals(0, LCid[9]);
  CheckTrue(LGenerator.Validate(LCid, 2));
  CheckFalse(LGenerator.Validate(LCid, 3), 'past the end');
  LRaised := False;
  try
    LFactory := TRandomConnectionIdGeneratorFactory.Create(FCrypto, 3)
      as IConnectionIdGeneratorFactory;
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, '3 bytes refused');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicTokenCodec);
{$ELSE}
  RegisterTest(TTestQuicTokenCodec.Suite);
{$ENDIF FPC}

end.
