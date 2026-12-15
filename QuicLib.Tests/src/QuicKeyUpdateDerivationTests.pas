{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicKeyUpdateDerivationTests;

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
  QlpQuicCryptoTypes,
  QlpQuicVersions,
  QlpIQuicSecretBuffer,
  QlpQuicSecretBuffer,
  QlpIQuicCryptoProvider,
  QlpCipherSuiteFacts,
  QlpVersionCrypto,
  QlpPacketKeyDerivation,
  SupportQuicCrypto,
  MockQuicCrypto,
  QuicLibTestBase;

type
  /// <summary>Traffic-secret and key-update derivation, and the cipher suite facts they rest
  /// on.</summary>
  TTestQuicKeyUpdateDerivation = class(TQuicLibTestCaseBase)
  strict private
  var
    FMock: IQuicCryptoProvider;
    function Mock: TMockQuicCryptoProvider;
    function Info(const ALabel: string; ALength: Int32): TBytes;
    procedure CheckSuiteKeys(ASuite: UInt16; AAead: TQuicAeadAlgorithm;
      AHash: TQuicHashAlgorithm; AMask: TQuicHeaderProtectionAlgorithm; AKeyLength: Int32);
    procedure CheckNextSecret(ASuite: UInt16; AVersion: UInt32; const ALabel: string;
      ALength: Int32);
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestAes128SuiteDerivation;
    procedure TestAes256SuiteDerivation;
    procedure TestChaChaSuiteDerivation;
    procedure TestNextSecretUsesTheVersionLabel;
    procedure TestNextSecretIsAsLongAsTheHash;
    procedure TestSuccessiveGenerationsDiffer;
    procedure TestUnsupportedSuiteGivesNoKeys;
    procedure TestUnsupportedVersionGivesNoKeys;
    procedure TestUnsupportedSuiteHasNoNextSecret;
    procedure TestInitialKeysUseAes128;
    procedure TestInitialKeysFollowSideAndDirection;
    procedure TestAeadLimits;
  end;

implementation

{ TTestQuicKeyUpdateDerivation }

procedure TTestQuicKeyUpdateDerivation.SetUp;
begin
  inherited SetUp;
  FMock := TMockQuicCryptoProvider.Create;
end;

procedure TTestQuicKeyUpdateDerivation.TearDown;
begin
  FMock := nil;
  inherited TearDown;
end;

function TTestQuicKeyUpdateDerivation.Info(const ALabel: string; ALength: Int32): TBytes;
var
  LFull: string;
  LI: Int32;
begin
  LFull := 'tls13 ' + ALabel;
  Result := nil;
  SetLength(Result, System.Length(LFull) + 4);
  Result[0] := Byte(ALength shr 8);
  Result[1] := Byte(ALength);
  Result[2] := Byte(System.Length(LFull));
  for LI := 1 to System.Length(LFull) do
    Result[LI + 2] := Byte(Ord(LFull[LI]));
  Result[System.Length(Result) - 1] := 0;
end;

function TTestQuicKeyUpdateDerivation.Mock: TMockQuicCryptoProvider;
begin
  Result := FMock as TMockQuicCryptoProvider;
end;

procedure TTestQuicKeyUpdateDerivation.CheckSuiteKeys(ASuite: UInt16;
  AAead: TQuicAeadAlgorithm; AHash: TQuicHashAlgorithm; AMask: TQuicHeaderProtectionAlgorithm;
  AKeyLength: Int32);
var
  LKey: IQuicPacketKey;
  LHeaderKey: IQuicHeaderKey;
begin
  CheckTrue(TPacketKeyDerivation.FromTrafficSecret(FMock, TQuicVersions.V1, ASuite,
    TQuicSecretBuffer.Allocate(48), LKey, LHeaderKey), 'keys');
  CheckEquals(Ord(AHash), Mock.Request('hkdf', 0).Algorithm, 'hash');
  CheckEqualBytes('key label', Info('quic key', AKeyLength), Mock.Request('expand', 0).Input);
  CheckEqualBytes('iv label', Info('quic iv', 12), Mock.Request('expand', 1).Input);
  CheckEqualBytes('hp label', Info('quic hp', AKeyLength), Mock.Request('expand', 2).Input);
  CheckEquals(Ord(AAead), Mock.Request('packet-key', 0).Algorithm, 'AEAD');
  CheckEquals(AKeyLength, Mock.Request('packet-key', 0).Length, 'key length');
  CheckEquals(12, Mock.Request('packet-iv', 0).Length, 'iv length');
  CheckEquals(Ord(AMask), Mock.Request('header-key', 0).Algorithm, 'mask');
  CheckEquals(AKeyLength, Mock.Request('header-key', 0).Length, 'hp length');
end;

procedure TTestQuicKeyUpdateDerivation.TestAes128SuiteDerivation;
begin
  CheckSuiteKeys(TCipherSuiteCodes.Aes128GcmSha256, TQuicAeadAlgorithm.Aes128Gcm,
    TQuicHashAlgorithm.Sha256, TQuicHeaderProtectionAlgorithm.Aes128, 16);
end;

procedure TTestQuicKeyUpdateDerivation.TestAes256SuiteDerivation;
begin
  CheckSuiteKeys(TCipherSuiteCodes.Aes256GcmSha384, TQuicAeadAlgorithm.Aes256Gcm,
    TQuicHashAlgorithm.Sha384, TQuicHeaderProtectionAlgorithm.Aes256, 32);
end;

procedure TTestQuicKeyUpdateDerivation.TestChaChaSuiteDerivation;
begin
  CheckSuiteKeys(TCipherSuiteCodes.ChaCha20Poly1305Sha256,
    TQuicAeadAlgorithm.ChaCha20Poly1305, TQuicHashAlgorithm.Sha256,
    TQuicHeaderProtectionAlgorithm.ChaCha20, 32);
end;

procedure TTestQuicKeyUpdateDerivation.CheckNextSecret(ASuite: UInt16; AVersion: UInt32;
  const ALabel: string; ALength: Int32);
var
  LIndex: Int32;
begin
  LIndex := Mock.Count('expand');
  CheckEquals(ALength, TPacketKeyDerivation.NextGenerationSecret(FMock, AVersion, ASuite,
    TQuicSecretBuffer.Allocate(ALength)).Len, 'length');
  CheckEqualBytes('label', Info(ALabel, ALength), Mock.Request('expand', LIndex).Input);
end;

procedure TTestQuicKeyUpdateDerivation.TestNextSecretUsesTheVersionLabel;
begin
  CheckNextSecret(TCipherSuiteCodes.Aes128GcmSha256, TQuicVersions.V1, 'quic ku', 32);
  CheckNextSecret(TCipherSuiteCodes.Aes128GcmSha256, TQuicVersions.V2, 'quicv2 ku', 32);
end;

procedure TTestQuicKeyUpdateDerivation.TestNextSecretIsAsLongAsTheHash;
begin
  CheckNextSecret(TCipherSuiteCodes.Aes256GcmSha384, TQuicVersions.V1, 'quic ku', 48);
  CheckNextSecret(TCipherSuiteCodes.ChaCha20Poly1305Sha256, TQuicVersions.V1, 'quic ku', 32);
end;

procedure TTestQuicKeyUpdateDerivation.TestSuccessiveGenerationsDiffer;
var
  LProvider: IQuicCryptoProvider;
  LFirst, LSecond, LThird: IQuicSecretBuffer;
begin
  LProvider := TSupportQuicCrypto.Provider;
  LFirst := TQuicSecretBuffer.From(RepeatByte($42, 48));
  LSecond := TPacketKeyDerivation.NextGenerationSecret(LProvider, TQuicVersions.V1,
    TCipherSuiteCodes.Aes256GcmSha384, LFirst);
  LThird := TPacketKeyDerivation.NextGenerationSecret(LProvider, TQuicVersions.V1,
    TCipherSuiteCodes.Aes256GcmSha384, LSecond);
  CheckEquals(48, LSecond.Len, 'length');
  CheckFalse(SameBytes(LFirst.ToBytes, LSecond.ToBytes), 'second');
  CheckFalse(SameBytes(LSecond.ToBytes, LThird.ToBytes), 'third');
end;

procedure TTestQuicKeyUpdateDerivation.TestUnsupportedSuiteGivesNoKeys;
var
  LKey: IQuicPacketKey;
  LHeaderKey: IQuicHeaderKey;
begin
  // TLS_AES_128_CCM_8_SHA256, never usable with QUIC (RFC 9001 5.3)
  CheckFalse(TPacketKeyDerivation.FromTrafficSecret(FMock, TQuicVersions.V1, $1305,
    TQuicSecretBuffer.Allocate(32), LKey, LHeaderKey), 'refused');
  CheckTrue((LKey = nil) and (LHeaderKey = nil), 'no keys');
  CheckEquals(0, Mock.Count('hkdf'), 'nothing derived');
end;

procedure TTestQuicKeyUpdateDerivation.TestUnsupportedVersionGivesNoKeys;
var
  LKey: IQuicPacketKey;
  LHeaderKey: IQuicHeaderKey;
begin
  CheckFalse(TPacketKeyDerivation.FromTrafficSecret(FMock, UInt32($FF00001D),
    TCipherSuiteCodes.Aes128GcmSha256, TQuicSecretBuffer.Allocate(32), LKey, LHeaderKey),
    'traffic');
  CheckFalse(TPacketKeyDerivation.InitialKeys(FMock, UInt32($FF00001D), RepeatByte(1, 8),
    TQuicSide.Client, TQuicKeyDirection.Write, LKey, LHeaderKey), 'initial');
  CheckTrue((LKey = nil) and (LHeaderKey = nil), 'no keys');
  CheckEquals(0, Mock.Count('hkdf'), 'nothing derived');
end;

procedure TTestQuicKeyUpdateDerivation.TestUnsupportedSuiteHasNoNextSecret;
var
  LRaised: Boolean;
begin
  LRaised := False;
  try
    TPacketKeyDerivation.NextGenerationSecret(FMock, TQuicVersions.V1, $1304,
      TQuicSecretBuffer.Allocate(32));
  except
    on EQuicNotSupportedException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'refused');
end;

procedure TTestQuicKeyUpdateDerivation.TestInitialKeysUseAes128;
var
  LKey: IQuicPacketKey;
  LHeaderKey: IQuicHeaderKey;
begin
  CheckTrue(TPacketKeyDerivation.InitialKeys(FMock, TQuicVersions.V2, RepeatByte(7, 8),
    TQuicSide.Client, TQuicKeyDirection.Write, LKey, LHeaderKey), 'keys');
  CheckEquals(Ord(TQuicHashAlgorithm.Sha256), Mock.Request('hkdf', 0).Algorithm, 'hash');
  CheckEqualBytes('salt', TVersionCrypto.InitialSalt(TQuicVersions.V2),
    Mock.Request('extract-salt', 0).Input);
  CheckEqualBytes('connection ID', RepeatByte(7, 8), Mock.Request('extract-ikm', 0).Input);
  CheckEquals(Ord(TQuicAeadAlgorithm.Aes128Gcm), Mock.Request('packet-key', 0).Algorithm,
    'AEAD');
  CheckEquals(16, Mock.Request('packet-key', 0).Length, 'key length');
  CheckEquals(Ord(TQuicHeaderProtectionAlgorithm.Aes128), Mock.Request('header-key', 0).Algorithm,
    'mask');
end;

procedure TTestQuicKeyUpdateDerivation.TestInitialKeysFollowSideAndDirection;
const
  Expected: array[0..3] of string = ('client in', 'server in', 'server in', 'client in');
var
  LKey: IQuicPacketKey;
  LHeaderKey: IQuicHeaderKey;
  LSide: TQuicSide;
  LDirection: TQuicKeyDirection;
  LCase: Int32;
begin
  // (client, write), (client, read), (server, write), (server, read)
  for LCase := 0 to 3 do
  begin
    if LCase < 2 then
      LSide := TQuicSide.Client
    else
      LSide := TQuicSide.Server;
    if Odd(LCase) then
      LDirection := TQuicKeyDirection.Read
    else
      LDirection := TQuicKeyDirection.Write;
    TPacketKeyDerivation.InitialKeys(FMock, TQuicVersions.V1, RepeatByte(7, 8), LSide,
      LDirection, LKey, LHeaderKey);
    // each derivation expands the side secret, then key, iv and hp
    CheckEqualBytes('case ' + IntToStr(LCase), Info(Expected[LCase], 32),
      Mock.Request('expand', LCase * 4).Input);
  end;
end;

procedure TTestQuicKeyUpdateDerivation.TestAeadLimits;
var
  LFacts: TCipherSuiteFacts;
begin
  CheckTrue(TCipherSuiteSupport.TryGet(TCipherSuiteCodes.Aes128GcmSha256, LFacts), 'AES-128');
  CheckTrue(LFacts.HasConfidentialityLimit, 'AES-128 confidentiality');
  CheckTrue(LFacts.ConfidentialityLimit = UInt64(8388608), '2^23');
  CheckTrue(LFacts.IntegrityLimit = UInt64(4503599627370496), '2^52');
  CheckTrue(TCipherSuiteSupport.TryGet(TCipherSuiteCodes.Aes256GcmSha384, LFacts), 'AES-256');
  CheckTrue(LFacts.ConfidentialityLimit = UInt64(8388608), '2^23');
  CheckTrue(LFacts.IntegrityLimit = UInt64(4503599627370496), '2^52');
  CheckTrue(TCipherSuiteSupport.TryGet(TCipherSuiteCodes.ChaCha20Poly1305Sha256, LFacts),
    'ChaCha20');
  CheckFalse(LFacts.HasConfidentialityLimit, 'ChaCha20 confidentiality');
  CheckTrue(LFacts.IntegrityLimit = UInt64(68719476736), '2^36');
  CheckFalse(TCipherSuiteSupport.TryGet($1304, LFacts), 'AES-128-CCM');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicKeyUpdateDerivation);
{$ELSE}
  RegisterTest(TTestQuicKeyUpdateDerivation.Suite);
{$ENDIF FPC}

end.
