{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit DefaultQuicCryptoProviderTests;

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
  TlpICryptoProvider,
  TlpCryptoDomainTypes,
  TlpISecretBuffer,
  TlpSecretBuffer,
  TlpTlsAlert,
  TlpTlsLibExceptions,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicCryptoTypes,
  QlpIQuicSecretBuffer,
  QlpQuicSecretBuffer,
  QlpIQuicCryptoProvider,
  QlpDefaultQuicCryptoProvider,
  QlpQuicVersions,
  QlpCipherSuiteFacts,
  QlpPacketKeyDerivation,
  QlpRetryIntegrity,
  QlpHeaderProtection,
  SupportQuicCrypto,
  SupportQuicAllocationCounter,
  QuicLibTestBase;

type
  /// <summary>How a TCountingCryptoProvider turns an algorithm down.</summary>
  TCryptoRefusal = (None, NotSupported, Alert);

  /// <summary>
  /// A TlsLib provider that forwards to a real one, counts what reaches it, keeps the secrets it
  /// was given, and refuses creation on demand.
  /// </summary>
  TCountingCryptoProvider = class(TInterfacedObject, ICryptoProvider, ICryptoPrimitives)
  strict private
  var
    FInner: ICryptoProvider;
  public
    HkdfCreates: array[THashAlgorithm] of Int32;
    AeadCreates: array[TAeadAlgorithm] of Int32;
    MaskCreates: array[TSampleMaskAlgorithm] of Int32;
    Extracts, Expands, AeadInits, Seals, Opens, MaskInits, Computes, RandomCalls: Int32;
    RefuseHkdf, RefuseAead, RefuseMask: TCryptoRefusal;
    // a wipe probe turns this off: a kept reference would hold the buffer alive
    KeepSecrets: Boolean;
    // watch the release of the next key an AEAD or mask is given
    ProbeKeys: Boolean;
    LastSalt, LastIkm, LastPrk, LastResult, LastAeadKey, LastMaskKey: ISecretBuffer;

    constructor Create(const AInner: ICryptoProvider);
    class procedure Refuse(ARefusal: TCryptoRefusal); static;

    function Primitives: ICryptoPrimitives;
    function Signing: ISigningCrypto;
    function Hpke: IHpkeCrypto;

    function GetRandom: IRandom;
    function CreateHash(AAlgorithm: THashAlgorithm): IHash;
    function CreateHmac(AAlgorithm: THashAlgorithm): IHmac;
    function CreateHkdf(AAlgorithm: THashAlgorithm): IHkdf;
    function CreateTls12Prf(AAlgorithm: THashAlgorithm): ITls12Prf;
    function CreateAead(AAlgorithm: TAeadAlgorithm): IAead;
    function CreateSampleMask(AAlgorithm: TSampleMaskAlgorithm): ISampleMask;
    function CreateKeyAgreement(AAlgorithm: TKeyAgreementAlgorithm): IKeyAgreement;
    function CreateKem(AAlgorithm: TKemAlgorithm): IKem;
    function HasHardwareAes: Boolean;
  end;

  /// <summary>The forwarder over TlsLib: what reaches the supplied provider, how secrets travel,
  /// and the packet and header key behaviour.</summary>
  TTestDefaultQuicCryptoProvider = class(TQuicLibTestCaseBase)
  strict private
  var
    FCounting: ICryptoProvider;
    function Counting: TCountingCryptoProvider;
    function Wrapped: IQuicCryptoProvider;
    function Secret(AValue: Byte; ALength: Int32): IQuicSecretBuffer;
    function PacketKey(const AProvider: IQuicCryptoProvider;
      AAead: TQuicAeadAlgorithm): IQuicPacketKey;
    function Packet: TBytes;
    procedure CheckRefusedAtCreation(ARefusal: TCryptoRefusal; AProduct: Int32);
    procedure CheckWipedAtRelease(ALength: Int32);
    procedure CheckForged(AAead: TQuicAeadAlgorithm);
    procedure CheckRoundTrip(AAead: TQuicAeadAlgorithm);
    procedure CheckBadSpan(const AName: string; AOperation: Int32);
    function CountDirect(AAead: TAeadAlgorithm; AMask: TSampleMaskAlgorithm;
      APacketSize: Int32): Int64;
    function CountForwarded(AAead: TQuicAeadAlgorithm; AMask: TQuicHeaderProtectionAlgorithm;
      APacketSize: Int32): Int64;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestNilProviderIsRefused;
    procedure TestHkdfReachesTheProvider;
    procedure TestPacketKeysReachTheProvider;
    procedure TestHeaderKeysReachTheProvider;
    procedure TestRandomReachesTheProvider;
    procedure TestInitialKeysGoThroughTheProvider;
    procedure TestTrafficKeysGoThroughTheProvider;
    procedure TestRetryTagsGoThroughTheProvider;
    procedure TestRefusalSurfacesThroughKeyDerivation;
    procedure TestRefusedHkdfIsTypedAtCreation;
    procedure TestRefusedAeadIsTypedAtKeyCreation;
    procedure TestRefusedMaskIsTypedAtKeyCreation;
    procedure TestTlsLibSecretIsUsedWithoutCopy;
    procedure TestDerivedSecretIsNotCopied;
    procedure TestForeignSecretIsCopiedOnce;
    procedure TestDerivedSecretIsWipedOnRelease;
    procedure TestPacketKeyCopyIsWipedWithTheKey;
    procedure TestHeaderKeyCopyIsWiped;
    procedure TestRandomProductsAreIndependent;
    procedure TestRandomFillStaysInItsSpan;
    procedure TestNonceIsIvXorPacketNumber;
    procedure TestAes128RoundTrip;
    procedure TestAes256RoundTrip;
    procedure TestChaChaRoundTrip;
    procedure TestForgedAes128LeavesNoPlaintext;
    procedure TestForgedAes256LeavesNoPlaintext;
    procedure TestForgedChaChaLeavesNoPlaintext;
    procedure TestShortCiphertextIsNotOpened;
    procedure TestBadSealSpanIsRefused;
    procedure TestBadOpenSpanIsRefused;
    procedure TestBadSampleSpanIsRefused;
    procedure TestBadRandomSpanIsRefused;
    procedure TestWrongKeyLengthIsRefused;
    procedure TestForwarderAddsNoAllocation;
  end;

implementation

resourcestring
  SRefusedForTest = 'refused for the test';

type
  TCountingRandom = class(TInterfacedObject, IRandom)
  strict private
  var
    FProvider: ICryptoProvider;
    FInner: IRandom;
    function Provider: TCountingCryptoProvider;
  public
    constructor Create(AProvider: TCountingCryptoProvider; const AInner: IRandom);
    procedure NextBytes(const ABuffer: TBytes);
    function GenerateBytes(ALength: Int32): TBytes;
  end;

  TCountingHkdf = class(TInterfacedObject, IHkdf)
  strict private
  var
    FProvider: ICryptoProvider;
    FInner: IHkdf;
    function Provider: TCountingCryptoProvider;
  public
    constructor Create(AProvider: TCountingCryptoProvider; const AInner: IHkdf);
    function Extract(const ASalt, AIkm: ISecretBuffer): ISecretBuffer;
    function Expand(const APrk: ISecretBuffer; const AInfo: TBytes;
      ALength: Int32): ISecretBuffer;
  end;

  TCountingAead = class(TInterfacedObject, IAead)
  strict private
  var
    FProvider: ICryptoProvider;
    FInner: IAead;
    function Provider: TCountingCryptoProvider;
  public
    constructor Create(AProvider: TCountingCryptoProvider; const AInner: IAead);
    function UsageCategory: TAeadUsageCategory;
    function UsageLimit: UInt64;
    function KeySize: Int32;
    function NonceSize: Int32;
    function TagSize: Int32;
    procedure Init(const AKey: ISecretBuffer);
    function Seal(const ANonce, AAad: TBytes; AAadOff, AAadLen: Int32; const ASrc: TBytes;
      ASrcOff, ALen: Int32; const ADest: TBytes; ADestOff: Int32): Int32;
    function Open(const ANonce, AAad: TBytes; AAadOff, AAadLen: Int32; const ASrc: TBytes;
      ASrcOff, ALen: Int32; const ADest: TBytes; ADestOff: Int32): Int32;
    function TryOpen(const ANonce, AAad: TBytes; AAadOff, AAadLen: Int32;
      const ASrc: TBytes; ASrcOff, ALen: Int32; const ADest: TBytes; ADestOff: Int32;
      out APlainLen: Int32): Boolean;
  end;

  TCountingMask = class(TInterfacedObject, ISampleMask)
  strict private
  var
    FProvider: ICryptoProvider;
    FInner: ISampleMask;
    function Provider: TCountingCryptoProvider;
  public
    constructor Create(AProvider: TCountingCryptoProvider; const AInner: ISampleMask);
    function SampleSize: Int32;
    function KeySize: Int32;
    procedure Init(const AKey: ISecretBuffer);
    procedure Compute(const ASample: TBytes; ASampleOff: Int32; const AMask: TBytes;
      AMaskOff, AMaskLen: Int32);
  end;

const
  HeaderLength = 9;
  PayloadLength = 40;
  TagLength = 16;
  // bytes after the packet that no operation may touch
  SlackLength = 7;

{ TCountingCryptoProvider }

constructor TCountingCryptoProvider.Create(const AInner: ICryptoProvider);
begin
  inherited Create;
  FInner := AInner;
  KeepSecrets := True;
end;

class procedure TCountingCryptoProvider.Refuse(ARefusal: TCryptoRefusal);
begin
  case ARefusal of
    TCryptoRefusal.NotSupported:
      raise ENotSupportedTlsLibException.CreateRes(@SRefusedForTest);
    TCryptoRefusal.Alert:
      raise EFatalAlertTlsLibException.CreateRes(TTlsAlertDescription.HandshakeFailure,
        @SRefusedForTest);
  end;
end;

function TCountingCryptoProvider.Primitives: ICryptoPrimitives;
begin
  Result := Self;
end;

function TCountingCryptoProvider.Signing: ISigningCrypto;
begin
  Result := FInner.Signing;
end;

function TCountingCryptoProvider.Hpke: IHpkeCrypto;
begin
  Result := FInner.Hpke;
end;

function TCountingCryptoProvider.GetRandom: IRandom;
begin
  Result := TCountingRandom.Create(Self, FInner.Primitives.GetRandom);
end;

function TCountingCryptoProvider.CreateHash(AAlgorithm: THashAlgorithm): IHash;
begin
  Result := FInner.Primitives.CreateHash(AAlgorithm);
end;

function TCountingCryptoProvider.CreateHmac(AAlgorithm: THashAlgorithm): IHmac;
begin
  Result := FInner.Primitives.CreateHmac(AAlgorithm);
end;

function TCountingCryptoProvider.CreateHkdf(AAlgorithm: THashAlgorithm): IHkdf;
begin
  Refuse(RefuseHkdf);
  Inc(HkdfCreates[AAlgorithm]);
  Result := TCountingHkdf.Create(Self, FInner.Primitives.CreateHkdf(AAlgorithm));
end;

function TCountingCryptoProvider.CreateTls12Prf(AAlgorithm: THashAlgorithm): ITls12Prf;
begin
  Result := FInner.Primitives.CreateTls12Prf(AAlgorithm);
end;

function TCountingCryptoProvider.CreateAead(AAlgorithm: TAeadAlgorithm): IAead;
begin
  Refuse(RefuseAead);
  Inc(AeadCreates[AAlgorithm]);
  Result := TCountingAead.Create(Self, FInner.Primitives.CreateAead(AAlgorithm));
end;

function TCountingCryptoProvider.CreateSampleMask(
  AAlgorithm: TSampleMaskAlgorithm): ISampleMask;
begin
  Refuse(RefuseMask);
  Inc(MaskCreates[AAlgorithm]);
  Result := TCountingMask.Create(Self, FInner.Primitives.CreateSampleMask(AAlgorithm));
end;

function TCountingCryptoProvider.CreateKeyAgreement(
  AAlgorithm: TKeyAgreementAlgorithm): IKeyAgreement;
begin
  Result := FInner.Primitives.CreateKeyAgreement(AAlgorithm);
end;

function TCountingCryptoProvider.CreateKem(AAlgorithm: TKemAlgorithm): IKem;
begin
  Result := FInner.Primitives.CreateKem(AAlgorithm);
end;

function TCountingCryptoProvider.HasHardwareAes: Boolean;
begin
  Result := FInner.Primitives.HasHardwareAes;
end;

{ TCountingRandom }

constructor TCountingRandom.Create(AProvider: TCountingCryptoProvider; const AInner: IRandom);
begin
  inherited Create;
  FProvider := AProvider;
  FInner := AInner;
end;

function TCountingRandom.Provider: TCountingCryptoProvider;
begin
  Result := FProvider as TCountingCryptoProvider;
end;

procedure TCountingRandom.NextBytes(const ABuffer: TBytes);
begin
  Inc(Provider.RandomCalls);
  FInner.NextBytes(ABuffer);
end;

function TCountingRandom.GenerateBytes(ALength: Int32): TBytes;
begin
  Inc(Provider.RandomCalls);
  Result := FInner.GenerateBytes(ALength);
end;

{ TCountingHkdf }

constructor TCountingHkdf.Create(AProvider: TCountingCryptoProvider; const AInner: IHkdf);
begin
  inherited Create;
  FProvider := AProvider;
  FInner := AInner;
end;

function TCountingHkdf.Provider: TCountingCryptoProvider;
begin
  Result := FProvider as TCountingCryptoProvider;
end;

function TCountingHkdf.Extract(const ASalt, AIkm: ISecretBuffer): ISecretBuffer;
begin
  Inc(Provider.Extracts);
  Result := FInner.Extract(ASalt, AIkm);
  if Provider.KeepSecrets then
  begin
    Provider.LastSalt := ASalt;
    Provider.LastIkm := AIkm;
    Provider.LastResult := Result;
  end;
end;

function TCountingHkdf.Expand(const APrk: ISecretBuffer; const AInfo: TBytes;
  ALength: Int32): ISecretBuffer;
begin
  Inc(Provider.Expands);
  Result := FInner.Expand(APrk, AInfo, ALength);
  if Provider.KeepSecrets then
  begin
    Provider.LastPrk := APrk;
    Provider.LastResult := Result;
  end;
end;

{ TCountingAead }

constructor TCountingAead.Create(AProvider: TCountingCryptoProvider; const AInner: IAead);
begin
  inherited Create;
  FProvider := AProvider;
  FInner := AInner;
end;

function TCountingAead.Provider: TCountingCryptoProvider;
begin
  Result := FProvider as TCountingCryptoProvider;
end;

function TCountingAead.UsageCategory: TAeadUsageCategory;
begin
  Result := FInner.UsageCategory;
end;

function TCountingAead.UsageLimit: UInt64;
begin
  Result := FInner.UsageLimit;
end;

function TCountingAead.KeySize: Int32;
begin
  Result := FInner.KeySize;
end;

function TCountingAead.NonceSize: Int32;
begin
  Result := FInner.NonceSize;
end;

function TCountingAead.TagSize: Int32;
begin
  Result := FInner.TagSize;
end;

procedure TCountingAead.Init(const AKey: ISecretBuffer);
begin
  Inc(Provider.AeadInits);
  if Provider.ProbeKeys then
    TSupportQuicReleaseProbe.Watch(AKey.DataPtr, AKey.Len);
  if Provider.KeepSecrets then
    Provider.LastAeadKey := AKey;
  FInner.Init(AKey);
end;

function TCountingAead.Seal(const ANonce, AAad: TBytes; AAadOff, AAadLen: Int32;
  const ASrc: TBytes; ASrcOff, ALen: Int32; const ADest: TBytes; ADestOff: Int32): Int32;
begin
  Inc(Provider.Seals);
  Result := FInner.Seal(ANonce, AAad, AAadOff, AAadLen, ASrc, ASrcOff, ALen, ADest, ADestOff);
end;

function TCountingAead.Open(const ANonce, AAad: TBytes; AAadOff, AAadLen: Int32;
  const ASrc: TBytes; ASrcOff, ALen: Int32; const ADest: TBytes; ADestOff: Int32): Int32;
begin
  Inc(Provider.Opens);
  Result := FInner.Open(ANonce, AAad, AAadOff, AAadLen, ASrc, ASrcOff, ALen, ADest, ADestOff);
end;

function TCountingAead.TryOpen(const ANonce, AAad: TBytes; AAadOff, AAadLen: Int32;
  const ASrc: TBytes; ASrcOff, ALen: Int32; const ADest: TBytes; ADestOff: Int32;
  out APlainLen: Int32): Boolean;
begin
  Inc(Provider.Opens);
  Result := FInner.TryOpen(ANonce, AAad, AAadOff, AAadLen, ASrc, ASrcOff, ALen, ADest, ADestOff,
    APlainLen);
end;

{ TCountingMask }

constructor TCountingMask.Create(AProvider: TCountingCryptoProvider;
  const AInner: ISampleMask);
begin
  inherited Create;
  FProvider := AProvider;
  FInner := AInner;
end;

function TCountingMask.Provider: TCountingCryptoProvider;
begin
  Result := FProvider as TCountingCryptoProvider;
end;

function TCountingMask.SampleSize: Int32;
begin
  Result := FInner.SampleSize;
end;

function TCountingMask.KeySize: Int32;
begin
  Result := FInner.KeySize;
end;

procedure TCountingMask.Init(const AKey: ISecretBuffer);
begin
  Inc(Provider.MaskInits);
  if Provider.ProbeKeys then
    TSupportQuicReleaseProbe.Watch(AKey.DataPtr, AKey.Len);
  if Provider.KeepSecrets then
    Provider.LastMaskKey := AKey;
  FInner.Init(AKey);
end;

procedure TCountingMask.Compute(const ASample: TBytes; ASampleOff: Int32;
  const AMask: TBytes; AMaskOff, AMaskLen: Int32);
begin
  Inc(Provider.Computes);
  FInner.Compute(ASample, ASampleOff, AMask, AMaskOff, AMaskLen);
end;

{ TTestDefaultQuicCryptoProvider }

procedure TTestDefaultQuicCryptoProvider.SetUp;
begin
  inherited SetUp;
  FCounting := TCountingCryptoProvider.Create(TSupportQuicCrypto.Crypto);
end;

procedure TTestDefaultQuicCryptoProvider.TearDown;
begin
  FCounting := nil;
  inherited TearDown;
end;

function TTestDefaultQuicCryptoProvider.Counting: TCountingCryptoProvider;
begin
  Result := FCounting as TCountingCryptoProvider;
end;

function TTestDefaultQuicCryptoProvider.Wrapped: IQuicCryptoProvider;
begin
  Result := TDefaultQuicCryptoProvider.Create(FCounting) as IQuicCryptoProvider;
end;

function TTestDefaultQuicCryptoProvider.Secret(AValue: Byte;
  ALength: Int32): IQuicSecretBuffer;
begin
  Result := TQuicSecretBuffer.From(RepeatByte(AValue, ALength));
end;

function TTestDefaultQuicCryptoProvider.PacketKey(const AProvider: IQuicCryptoProvider;
  AAead: TQuicAeadAlgorithm): IQuicPacketKey;
var
  LKeyLength: Int32;
begin
  if AAead = TQuicAeadAlgorithm.Aes128Gcm then
    LKeyLength := 16
  else
    LKeyLength := 32;
  Result := AProvider.CreatePacketKey(AAead, Secret($11, LKeyLength), Secret($22, 12));
end;

function TTestDefaultQuicCryptoProvider.Packet: TBytes;
var
  LI: Int32;
begin
  Result := nil;
  SetLength(Result, HeaderLength + PayloadLength + TagLength + SlackLength);
  for LI := 0 to System.Length(Result) - 1 do
    Result[LI] := Byte(LI * 7 + 1);
end;

procedure TTestDefaultQuicCryptoProvider.TestNilProviderIsRefused;
var
  LRaised: Boolean;
begin
  LRaised := False;
  try
    TDefaultQuicCryptoProvider.Create(nil);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'nil provider');
end;

procedure TTestDefaultQuicCryptoProvider.TestHkdfReachesTheProvider;
var
  LProvider: IQuicCryptoProvider;
  LHkdf256, LHkdf384: IQuicHkdf;
  LPrk: IQuicSecretBuffer;
begin
  LProvider := Wrapped;
  LHkdf256 := LProvider.CreateHkdf(TQuicHashAlgorithm.Sha256);
  LHkdf384 := LProvider.CreateHkdf(TQuicHashAlgorithm.Sha384);
  CheckEquals(1, Counting.HkdfCreates[THashAlgorithm.SHA_256], 'SHA-256 created');
  CheckEquals(1, Counting.HkdfCreates[THashAlgorithm.SHA_384], 'SHA-384 created');
  CheckEquals(32, LHkdf256.HashLength, 'SHA-256 length');
  CheckEquals(48, LHkdf384.HashLength, 'SHA-384 length');
  LPrk := LHkdf256.Extract(Secret($01, 20), Secret($02, 8));
  CheckEquals(1, Counting.Extracts, 'extract');
  CheckEquals(32, LPrk.Len, 'PRK length');
  CheckEquals(42, LHkdf256.Expand(LPrk, RepeatByte($03, 5), 42).Len, 'OKM length');
  CheckEquals(1, Counting.Expands, 'expand');
end;

procedure TTestDefaultQuicCryptoProvider.TestPacketKeysReachTheProvider;
var
  LProvider: IQuicCryptoProvider;
  LKey: IQuicPacketKey;
  LAead: TQuicAeadAlgorithm;
  LPacket: TBytes;
  LPlainLength: Int32;
begin
  LProvider := Wrapped;
  for LAead := Low(TQuicAeadAlgorithm) to High(TQuicAeadAlgorithm) do
    LKey := PacketKey(LProvider, LAead);
  CheckEquals(1, Counting.AeadCreates[TAeadAlgorithm.AES_128_GCM], 'AES-128');
  CheckEquals(1, Counting.AeadCreates[TAeadAlgorithm.AES_256_GCM], 'AES-256');
  CheckEquals(1, Counting.AeadCreates[TAeadAlgorithm.CHACHA20_POLY1305], 'ChaCha20');
  CheckEquals(3, Counting.AeadInits, 'keyed');
  LPacket := Packet;
  LKey.Seal(1, LPacket, 0, HeaderLength, PayloadLength);
  CheckEquals(1, Counting.Seals, 'seal');
  CheckTrue(LKey.TryOpen(1, LPacket, 0, HeaderLength, PayloadLength + TagLength, LPlainLength),
    'opens');
  CheckEquals(1, Counting.Opens, 'open');
  CheckEquals(TagLength, LKey.TagSize, 'tag size');
end;

procedure TTestDefaultQuicCryptoProvider.TestHeaderKeysReachTheProvider;
var
  LProvider: IQuicCryptoProvider;
  LKey: IQuicHeaderKey;
  LMask: TQuicHeaderMask;
  LDirect: ISampleMask;
  LSample, LExpected, LActual: TBytes;
begin
  LProvider := Wrapped;
  LProvider.CreateHeaderKey(TQuicHeaderProtectionAlgorithm.Aes256, Secret($31, 32));
  LProvider.CreateHeaderKey(TQuicHeaderProtectionAlgorithm.ChaCha20, Secret($31, 32));
  LKey := LProvider.CreateHeaderKey(TQuicHeaderProtectionAlgorithm.Aes128, Secret($31, 16));
  CheckEquals(1, Counting.MaskCreates[TSampleMaskAlgorithm.AES_128], 'AES-128');
  CheckEquals(1, Counting.MaskCreates[TSampleMaskAlgorithm.AES_256], 'AES-256');
  CheckEquals(1, Counting.MaskCreates[TSampleMaskAlgorithm.CHACHA20], 'ChaCha20');
  CheckEquals(3, Counting.MaskInits, 'keyed');
  CheckEquals(16, LKey.SampleSize, 'sample size');
  LSample := Packet;
  LKey.ComputeMask(LSample, 3, LMask);
  CheckEquals(1, Counting.Computes, 'compute');
  LDirect := TSupportQuicCrypto.Crypto.Primitives.CreateSampleMask(TSampleMaskAlgorithm.AES_128);
  LDirect.Init(TSecretBuffer.From(RepeatByte($31, 16)));
  LExpected := nil;
  SetLength(LExpected, 5);
  LDirect.Compute(LSample, 3, LExpected, 0, 5);
  LActual := nil;
  SetLength(LActual, 5);
  Move(LMask[0], LActual[0], 5);
  CheckEqualBytes('mask', LExpected, LActual);
end;

procedure TTestDefaultQuicCryptoProvider.TestRandomReachesTheProvider;
var
  LRandom: IQuicRandom;
begin
  LRandom := Wrapped.CreateRandom;
  LRandom.Fill(Packet, 0, 8);
  CheckEquals(1, Counting.RandomCalls, 'random');
end;

procedure TTestDefaultQuicCryptoProvider.TestInitialKeysGoThroughTheProvider;
var
  LKey: IQuicPacketKey;
  LHeaderKey: IQuicHeaderKey;
begin
  CheckTrue(TPacketKeyDerivation.InitialKeys(Wrapped, TQuicVersions.V1, RepeatByte(1, 8),
    TQuicSide.Client, TQuicKeyDirection.Write, LKey, LHeaderKey), 'keys');
  CheckEquals(1, Counting.HkdfCreates[THashAlgorithm.SHA_256], 'HKDF');
  CheckEquals(1, Counting.Extracts, 'extract');
  // the side secret, then key, iv and hp
  CheckEquals(4, Counting.Expands, 'expand');
  CheckEquals(1, Counting.AeadCreates[TAeadAlgorithm.AES_128_GCM], 'AEAD');
  CheckEquals(1, Counting.MaskCreates[TSampleMaskAlgorithm.AES_128], 'mask');
end;

procedure TTestDefaultQuicCryptoProvider.TestTrafficKeysGoThroughTheProvider;
var
  LProvider: IQuicCryptoProvider;
  LKey: IQuicPacketKey;
  LHeaderKey: IQuicHeaderKey;
begin
  LProvider := Wrapped;
  CheckTrue(TPacketKeyDerivation.FromTrafficSecret(LProvider, TQuicVersions.V1,
    TCipherSuiteCodes.ChaCha20Poly1305Sha256, Secret($42, 32), LKey, LHeaderKey), 'keys');
  CheckEquals(1, Counting.AeadCreates[TAeadAlgorithm.CHACHA20_POLY1305], 'AEAD');
  CheckEquals(1, Counting.MaskCreates[TSampleMaskAlgorithm.CHACHA20], 'mask');
  CheckEquals(3, Counting.Expands, 'expand');
  TPacketKeyDerivation.NextGenerationSecret(LProvider, TQuicVersions.V1,
    TCipherSuiteCodes.Aes256GcmSha384, Secret($42, 48));
  CheckEquals(1, Counting.HkdfCreates[THashAlgorithm.SHA_384], 'HKDF');
  CheckEquals(4, Counting.Expands, 'key update');
end;

procedure TTestDefaultQuicCryptoProvider.TestRetryTagsGoThroughTheProvider;
var
  LProvider: IQuicCryptoProvider;
begin
  LProvider := Wrapped;
  TRetryIntegrity.ComputeTag(LProvider, TQuicVersions.V1, RepeatByte(1, 8), RepeatByte(2, 20));
  TRetryIntegrity.ComputeTag(LProvider, TQuicVersions.V1, RepeatByte(1, 8), RepeatByte(2, 20));
  CheckEquals(2, Counting.AeadCreates[TAeadAlgorithm.AES_128_GCM], 'a key per tag');
  CheckEquals(2, Counting.Seals, 'sealed by the provider');
end;

procedure TTestDefaultQuicCryptoProvider.TestRefusalSurfacesThroughKeyDerivation;
var
  LKey: IQuicPacketKey;
  LHeaderKey: IQuicHeaderKey;
  LRaised: Boolean;
begin
  Counting.RefuseAead := TCryptoRefusal.Alert;
  LRaised := False;
  try
    TPacketKeyDerivation.InitialKeys(Wrapped, TQuicVersions.V1, RepeatByte(1, 8),
      TQuicSide.Client, TQuicKeyDirection.Write, LKey, LHeaderKey);
  except
    on EQuicNotSupportedException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'typed');
end;

procedure TTestDefaultQuicCryptoProvider.CheckRefusedAtCreation(ARefusal: TCryptoRefusal;
  AProduct: Int32);
var
  LProvider: IQuicCryptoProvider;
  LRaised: Boolean;
begin
  Counting.RefuseHkdf := TCryptoRefusal.None;
  Counting.RefuseAead := TCryptoRefusal.None;
  Counting.RefuseMask := TCryptoRefusal.None;
  case AProduct of
    0:
      Counting.RefuseHkdf := ARefusal;
    1:
      Counting.RefuseAead := ARefusal;
  else
    Counting.RefuseMask := ARefusal;
  end;
  LProvider := Wrapped;
  LRaised := False;
  try
    case AProduct of
      0:
        LProvider.CreateHkdf(TQuicHashAlgorithm.Sha256);
      1:
        PacketKey(LProvider, TQuicAeadAlgorithm.ChaCha20Poly1305);
    else
      LProvider.CreateHeaderKey(TQuicHeaderProtectionAlgorithm.Aes128, Secret($31, 16));
    end;
  except
    on EQuicNotSupportedException do
      LRaised := True;
  end;
  CheckTrue(LRaised, Format('typed refusal %d of product %d', [Ord(ARefusal), AProduct]));
end;

procedure TTestDefaultQuicCryptoProvider.TestRefusedHkdfIsTypedAtCreation;
begin
  CheckRefusedAtCreation(TCryptoRefusal.NotSupported, 0);
  CheckRefusedAtCreation(TCryptoRefusal.Alert, 0);
end;

procedure TTestDefaultQuicCryptoProvider.TestRefusedAeadIsTypedAtKeyCreation;
begin
  CheckRefusedAtCreation(TCryptoRefusal.NotSupported, 1);
  CheckRefusedAtCreation(TCryptoRefusal.Alert, 1);
end;

procedure TTestDefaultQuicCryptoProvider.TestRefusedMaskIsTypedAtKeyCreation;
begin
  CheckRefusedAtCreation(TCryptoRefusal.NotSupported, 2);
  CheckRefusedAtCreation(TCryptoRefusal.Alert, 2);
end;

procedure TTestDefaultQuicCryptoProvider.TestTlsLibSecretIsUsedWithoutCopy;
var
  LProvider: IQuicCryptoProvider;
  LTlsSecret: ISecretBuffer;
  LWrapped: IQuicSecretBuffer;
  LHkdf: IQuicHkdf;
begin
  LProvider := Wrapped;
  LTlsSecret := TSecretBuffer.From(RepeatByte($44, 32));
  LWrapped := TDefaultQuicCryptoProvider.WrapSecret(LTlsSecret);
  CheckTrue(LWrapped.DataPtr = LTlsSecret.DataPtr, 'same memory');
  LHkdf := LProvider.CreateHkdf(TQuicHashAlgorithm.Sha256);
  LHkdf.Expand(LWrapped, RepeatByte($01, 4), 16);
  CheckTrue(Counting.LastPrk = LTlsSecret, 'PRK instance');
  LProvider.CreatePacketKey(TQuicAeadAlgorithm.Aes256Gcm, LWrapped, Secret($22, 12));
  CheckTrue(Counting.LastAeadKey = LTlsSecret, 'AEAD key instance');
  LProvider.CreateHeaderKey(TQuicHeaderProtectionAlgorithm.Aes256, LWrapped);
  CheckTrue(Counting.LastMaskKey = LTlsSecret, 'mask key instance');
end;

procedure TTestDefaultQuicCryptoProvider.TestDerivedSecretIsNotCopied;
var
  LHkdf: IQuicHkdf;
  LPrk: IQuicSecretBuffer;
  LExtracted: ISecretBuffer;
begin
  LHkdf := Wrapped.CreateHkdf(TQuicHashAlgorithm.Sha256);
  LPrk := LHkdf.Extract(Secret($01, 20), Secret($02, 8));
  LExtracted := Counting.LastResult;
  LHkdf.Expand(LPrk, RepeatByte($03, 5), 16);
  CheckTrue(Counting.LastPrk = LExtracted, 'the extracted buffer itself');
end;

procedure TTestDefaultQuicCryptoProvider.TestForeignSecretIsCopiedOnce;
var
  LForeign: IQuicSecretBuffer;
begin
  LForeign := Secret($55, 16);
  Wrapped.CreatePacketKey(TQuicAeadAlgorithm.Aes128Gcm, LForeign, Secret($22, 12));
  CheckEquals(1, Counting.AeadInits, 'keyed once');
  CheckTrue(Counting.LastAeadKey.DataPtr <> LForeign.DataPtr, 'a copy');
  CheckEqualBytes('same bytes', LForeign.ToBytes, Counting.LastAeadKey.ToBytes);
end;

procedure TTestDefaultQuicCryptoProvider.CheckWipedAtRelease(ALength: Int32);
var
  LHeld: TBytes;
begin
  CheckTrue(TSupportQuicReleaseProbe.Released(LHeld), 'released');
  CheckEqualBytes('wiped', RepeatByte(0, ALength), LHeld);
end;

procedure TTestDefaultQuicCryptoProvider.TestDerivedSecretIsWipedOnRelease;
var
  LHkdf: IQuicHkdf;
  LSecret: IQuicSecretBuffer;
begin
  Counting.KeepSecrets := False;
  LHkdf := Wrapped.CreateHkdf(TQuicHashAlgorithm.Sha256);
  LSecret := LHkdf.Expand(Secret($66, 32), RepeatByte($01, 4), 64);
  CheckFalse(SameBytes(RepeatByte(0, 64), LSecret.ToBytes), 'key material present');
  TSupportQuicReleaseProbe.Watch(LSecret.DataPtr, 64);
  LSecret := nil;
  CheckWipedAtRelease(64);
end;

procedure TTestDefaultQuicCryptoProvider.TestPacketKeyCopyIsWipedWithTheKey;
var
  LKey: IQuicPacketKey;
begin
  Counting.KeepSecrets := False;
  Counting.ProbeKeys := True;
  // the key is never used: the AEAD still holds the copy it was keyed with
  LKey := Wrapped.CreatePacketKey(TQuicAeadAlgorithm.Aes256Gcm, Secret($77, 32),
    Secret($22, 12));
  LKey := nil;
  CheckWipedAtRelease(32);
end;

procedure TTestDefaultQuicCryptoProvider.TestHeaderKeyCopyIsWiped;
var
  LKey: IQuicHeaderKey;
begin
  Counting.KeepSecrets := False;
  Counting.ProbeKeys := True;
  LKey := Wrapped.CreateHeaderKey(TQuicHeaderProtectionAlgorithm.Aes256, Secret($88, 32));
  LKey := nil;
  CheckWipedAtRelease(32);
end;

procedure TTestDefaultQuicCryptoProvider.TestRandomProductsAreIndependent;
var
  LProvider: IQuicCryptoProvider;
  LFirst, LSecond: IQuicRandom;
  LA, LB, LC: TBytes;
begin
  LProvider := Wrapped;
  LFirst := LProvider.CreateRandom;
  LSecond := LProvider.CreateRandom;
  CheckTrue(Pointer(LFirst) <> Pointer(LSecond), 'two objects');
  LA := RepeatByte(0, 32);
  LB := RepeatByte(0, 32);
  LFirst.Fill(LA, 0, 32);
  LC := Copy(LA);
  LSecond.Fill(LB, 0, 32);
  CheckEqualBytes('the first output is not overwritten', LC, LA);
  CheckFalse(SameBytes(LA, LB), 'different streams');
  CheckFalse(SameBytes(RepeatByte(0, 32), LA), 'filled');
end;

procedure TTestDefaultQuicCryptoProvider.TestRandomFillStaysInItsSpan;
var
  LRandom: IQuicRandom;
  LData: TBytes;
begin
  LRandom := Wrapped.CreateRandom;
  LData := RepeatByte($EE, 40);
  LRandom.Fill(LData, 8, 24);
  CheckEqualBytes('before', RepeatByte($EE, 8), CopySpan(LData, 0, 8));
  CheckEqualBytes('after', RepeatByte($EE, 8), CopySpan(LData, 32, 8));
  CheckFalse(SameBytes(RepeatByte($EE, 24), CopySpan(LData, 8, 24)), 'filled');
  LData := RepeatByte($EE, 4);
  LRandom.Fill(LData, 2, 0);
  CheckEqualBytes('nothing', RepeatByte($EE, 4), LData);
end;

procedure TTestDefaultQuicCryptoProvider.TestNonceIsIvXorPacketNumber;
const
  Numbers: array[0..3] of UInt64 = (0, 2, UInt64(654360564), UInt64($3FFFFFFFFFFFFFFF));
var
  LKey: IQuicPacketKey;
  LDirect: IAead;
  LIv, LNonce, LActual, LExpected: TBytes;
  LI, LByte: Int32;
begin
  LIv := DecodeHex('e0459b3474bdd0e44a41c144');
  LKey := Wrapped.CreatePacketKey(TQuicAeadAlgorithm.Aes128Gcm, Secret($11, 16),
    TQuicSecretBuffer.From(LIv));
  LDirect := TSupportQuicCrypto.Crypto.Primitives.CreateAead(TAeadAlgorithm.AES_128_GCM);
  LDirect.Init(TSecretBuffer.From(RepeatByte($11, 16)));
  for LI := Low(Numbers) to High(Numbers) do
  begin
    LNonce := Copy(LIv);
    for LByte := 0 to 7 do
      LNonce[11 - LByte] := LNonce[11 - LByte] xor Byte(Numbers[LI] shr (8 * LByte));
    LActual := Packet;
    LExpected := Packet;
    LKey.Seal(Numbers[LI], LActual, 0, HeaderLength, PayloadLength);
    LDirect.Seal(LNonce, LExpected, 0, HeaderLength, LExpected, HeaderLength, PayloadLength,
      LExpected, HeaderLength);
    CheckEqualBytes('packet ' + IntToStr(LI), LExpected, LActual);
  end;
end;

procedure TTestDefaultQuicCryptoProvider.CheckRoundTrip(AAead: TQuicAeadAlgorithm);
var
  LKey: IQuicPacketKey;
  LPacket, LOriginal: TBytes;
  LPlainLength: Int32;
begin
  LKey := PacketKey(Wrapped, AAead);
  // the packet sits at an offset inside the array
  LOriginal := ConcatBytes(RepeatByte($EE, 3), Packet);
  LPacket := Copy(LOriginal);
  CheckEquals(PayloadLength + TagLength,
    LKey.Seal(9, LPacket, 3, HeaderLength, PayloadLength), 'sealed length');
  CheckFalse(SameBytes(CopySpan(LOriginal, 3 + HeaderLength, PayloadLength),
    CopySpan(LPacket, 3 + HeaderLength, PayloadLength)), 'encrypted');
  CheckEqualBytes('header', CopySpan(LOriginal, 0, 3 + HeaderLength),
    CopySpan(LPacket, 0, 3 + HeaderLength));
  CheckEqualBytes('tail', CopySpan(LOriginal, 3 + HeaderLength + PayloadLength + TagLength,
    SlackLength), CopySpan(LPacket, 3 + HeaderLength + PayloadLength + TagLength, SlackLength));
  CheckTrue(LKey.TryOpen(9, LPacket, 3, HeaderLength, PayloadLength + TagLength, LPlainLength),
    'opened');
  CheckEquals(PayloadLength, LPlainLength, 'plain length');
  CheckEqualBytes('payload', CopySpan(LOriginal, 3 + HeaderLength, PayloadLength),
    CopySpan(LPacket, 3 + HeaderLength, PayloadLength));
end;

procedure TTestDefaultQuicCryptoProvider.TestAes128RoundTrip;
begin
  CheckRoundTrip(TQuicAeadAlgorithm.Aes128Gcm);
end;

procedure TTestDefaultQuicCryptoProvider.TestAes256RoundTrip;
begin
  CheckRoundTrip(TQuicAeadAlgorithm.Aes256Gcm);
end;

procedure TTestDefaultQuicCryptoProvider.TestChaChaRoundTrip;
begin
  CheckRoundTrip(TQuicAeadAlgorithm.ChaCha20Poly1305);
end;

procedure TTestDefaultQuicCryptoProvider.CheckForged(AAead: TQuicAeadAlgorithm);
var
  LKey: IQuicPacketKey;
  LPacket, LForged: TBytes;
  LPlainLength: Int32;
begin
  LKey := PacketKey(Wrapped, AAead);
  LPacket := Packet;
  LKey.Seal(9, LPacket, 0, HeaderLength, PayloadLength);
  LPacket[HeaderLength + PayloadLength + TagLength - 1] :=
    LPacket[HeaderLength + PayloadLength + TagLength - 1] xor 1;
  LForged := Copy(LPacket);
  LPlainLength := -1;
  // an escaping exception fails the test
  CheckFalse(LKey.TryOpen(9, LPacket, 0, HeaderLength, PayloadLength + TagLength,
    LPlainLength), 'rejected');
  CheckEquals(0, LPlainLength, 'no plaintext length');
  CheckEqualBytes('output zeroed', RepeatByte(0, PayloadLength),
    CopySpan(LPacket, HeaderLength, PayloadLength));
  CheckEqualBytes('header', CopySpan(LForged, 0, HeaderLength),
    CopySpan(LPacket, 0, HeaderLength));
  CheckEqualBytes('tag and tail', CopySpan(LForged, HeaderLength + PayloadLength,
    TagLength + SlackLength), CopySpan(LPacket, HeaderLength + PayloadLength,
    TagLength + SlackLength));
end;

procedure TTestDefaultQuicCryptoProvider.TestForgedAes128LeavesNoPlaintext;
begin
  CheckForged(TQuicAeadAlgorithm.Aes128Gcm);
end;

procedure TTestDefaultQuicCryptoProvider.TestForgedAes256LeavesNoPlaintext;
begin
  CheckForged(TQuicAeadAlgorithm.Aes256Gcm);
end;

procedure TTestDefaultQuicCryptoProvider.TestForgedChaChaLeavesNoPlaintext;
begin
  CheckForged(TQuicAeadAlgorithm.ChaCha20Poly1305);
end;

procedure TTestDefaultQuicCryptoProvider.TestShortCiphertextIsNotOpened;
var
  LKey: IQuicPacketKey;
  LPacket: TBytes;
  LPlainLength: Int32;
begin
  LKey := PacketKey(Wrapped, TQuicAeadAlgorithm.Aes128Gcm);
  LPacket := Packet;
  CheckFalse(LKey.TryOpen(1, LPacket, 0, HeaderLength, TagLength - 1, LPlainLength), 'short');
  CheckEquals(0, LPlainLength, 'no plaintext length');
  CheckEqualBytes('untouched', Packet, LPacket);
end;

procedure TTestDefaultQuicCryptoProvider.CheckBadSpan(const AName: string; AOperation: Int32);
var
  LProvider: IQuicCryptoProvider;
  LPacket: TBytes;
  LPlainLength: Int32;
  LMask: TQuicHeaderMask;
  LRaised: Boolean;
begin
  LProvider := Wrapped;
  LPacket := Packet;
  LRaised := False;
  try
    case AOperation of
      0:
        // the tag would not fit
        PacketKey(LProvider, TQuicAeadAlgorithm.Aes128Gcm).Seal(1, LPacket, 0, HeaderLength,
          System.Length(LPacket) - HeaderLength - TagLength + 1);
      1:
        PacketKey(LProvider, TQuicAeadAlgorithm.Aes128Gcm).TryOpen(1, LPacket, 0, HeaderLength,
          MaxInt, LPlainLength);
      2:
        LProvider.CreateHeaderKey(TQuicHeaderProtectionAlgorithm.Aes128, Secret($31, 16))
          .ComputeMask(LPacket, System.Length(LPacket) - 15, LMask);
    else
      LProvider.CreateRandom.Fill(LPacket, 1, System.Length(LPacket));
    end;
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, AName);
end;

procedure TTestDefaultQuicCryptoProvider.TestBadSealSpanIsRefused;
begin
  CheckBadSpan('seal', 0);
end;

procedure TTestDefaultQuicCryptoProvider.TestBadOpenSpanIsRefused;
begin
  CheckBadSpan('open', 1);
end;

procedure TTestDefaultQuicCryptoProvider.TestBadSampleSpanIsRefused;
begin
  CheckBadSpan('sample', 2);
end;

procedure TTestDefaultQuicCryptoProvider.TestBadRandomSpanIsRefused;
begin
  CheckBadSpan('random', 3);
end;

procedure TTestDefaultQuicCryptoProvider.TestWrongKeyLengthIsRefused;
var
  LProvider: IQuicCryptoProvider;
  LRaised: Int32;
begin
  LProvider := Wrapped;
  LRaised := 0;
  try
    LProvider.CreatePacketKey(TQuicAeadAlgorithm.Aes128Gcm, Secret($11, 32), Secret($22, 12));
  except
    on EQuicArgumentException do
      Inc(LRaised);
  end;
  try
    LProvider.CreatePacketKey(TQuicAeadAlgorithm.Aes128Gcm, Secret($11, 16), Secret($22, 11));
  except
    on EQuicArgumentException do
      Inc(LRaised);
  end;
  try
    LProvider.CreateHeaderKey(TQuicHeaderProtectionAlgorithm.Aes256, Secret($31, 16));
  except
    on EQuicArgumentException do
      Inc(LRaised);
  end;
  CheckEquals(3, LRaised, 'every wrong length refused');
end;

// seal and mask, then unmask and open, on short headers, by direct TlsLib calls
function TTestDefaultQuicCryptoProvider.CountDirect(AAead: TAeadAlgorithm;
  AMask: TSampleMaskAlgorithm; APacketSize: Int32): Int64;
var
  LSeal, LOpen: IAead;
  LSealMask, LOpenMask, LUsed: ISampleMask;
  LNonce, LPacket, LMask: TBytes;
  LI, LByte, LPass, LPayload, LPlainLength: Int32;
begin
  LSeal := TSupportQuicCrypto.Crypto.Primitives.CreateAead(AAead);
  LOpen := TSupportQuicCrypto.Crypto.Primitives.CreateAead(AAead);
  LSeal.Init(TSecretBuffer.From(RepeatByte($11, LSeal.KeySize)));
  LOpen.Init(TSecretBuffer.From(RepeatByte($11, LOpen.KeySize)));
  LSealMask := TSupportQuicCrypto.Crypto.Primitives.CreateSampleMask(AMask);
  LOpenMask := TSupportQuicCrypto.Crypto.Primitives.CreateSampleMask(AMask);
  LSealMask.Init(TSecretBuffer.From(RepeatByte($31, LSealMask.KeySize)));
  LOpenMask.Init(TSecretBuffer.From(RepeatByte($31, LOpenMask.KeySize)));
  LNonce := RepeatByte($22, 12);
  LMask := RepeatByte(0, 5);
  LPacket := RepeatByte($5A, APacketSize);
  LPacket[0] := $43;
  LPayload := APacketSize - HeaderLength - TagLength;
  // the first packet warms up the ciphers
  for LI := 0 to 32 do
  begin
    if LI = 1 then
      TSupportQuicAllocationCounter.Start;
    // what the forwarder builds for packet number LI + 1
    LNonce[11] := $22 xor Byte(LI + 1);
    LSeal.Seal(LNonce, LPacket, 0, HeaderLength, LPacket, HeaderLength, LPayload, LPacket,
      HeaderLength);
    // protect, then unprotect: the four packet number bytes end the header
    for LPass := 0 to 1 do
    begin
      if LPass = 0 then
        LUsed := LSealMask
      else
        LUsed := LOpenMask;
      LUsed.Compute(LPacket, HeaderLength, LMask, 0, 5);
      LPacket[0] := LPacket[0] xor (LMask[0] and $1F);
      for LByte := 1 to 4 do
        LPacket[HeaderLength - 5 + LByte] := LPacket[HeaderLength - 5 + LByte] xor LMask[LByte];
    end;
    LOpen.TryOpen(LNonce, LPacket, 0, HeaderLength, LPacket, HeaderLength, LPayload + TagLength,
      LPacket, HeaderLength, LPlainLength);
  end;
  Result := TSupportQuicAllocationCounter.Stop;
  CheckEquals(LPayload, LPlainLength, 'direct opened');
end;

// the same through the forwarder and header protection
function TTestDefaultQuicCryptoProvider.CountForwarded(AAead: TQuicAeadAlgorithm;
  AMask: TQuicHeaderProtectionAlgorithm; APacketSize: Int32): Int64;
var
  LProvider: IQuicCryptoProvider;
  LSeal, LOpen: IQuicPacketKey;
  LSealMask, LOpenMask: IQuicHeaderKey;
  LPacket: TBytes;
  LI, LKeyLength, LPayload, LPnLength, LPlainLength: Int32;
begin
  LProvider := TSupportQuicCrypto.Provider;
  LSeal := PacketKey(LProvider, AAead);
  LOpen := PacketKey(LProvider, AAead);
  LKeyLength := 32;
  if AMask = TQuicHeaderProtectionAlgorithm.Aes128 then
    LKeyLength := 16;
  LSealMask := LProvider.CreateHeaderKey(AMask, Secret($31, LKeyLength));
  LOpenMask := LProvider.CreateHeaderKey(AMask, Secret($31, LKeyLength));
  LPacket := RepeatByte($5A, APacketSize);
  LPacket[0] := $43;
  LPayload := APacketSize - HeaderLength - TagLength;
  for LI := 0 to 32 do
  begin
    if LI = 1 then
      TSupportQuicAllocationCounter.Start;
    LSeal.Seal(UInt64(LI + 1), LPacket, 0, HeaderLength, LPayload);
    THeaderProtection.Protect(LSealMask, LPacket, 0, APacketSize, HeaderLength - 4);
    THeaderProtection.Unprotect(LOpenMask, LPacket, 0, APacketSize, HeaderLength - 4,
      LPnLength);
    LOpen.TryOpen(UInt64(LI + 1), LPacket, 0, HeaderLength, LPayload + TagLength, LPlainLength);
  end;
  Result := TSupportQuicAllocationCounter.Stop;
  CheckEquals(LPayload, LPlainLength, 'forwarded opened');
end;

procedure TTestDefaultQuicCryptoProvider.TestForwarderAddsNoAllocation;
const
  Sizes: array[0..1] of Int32 = (1200, 1452);
  Aeads: array[TQuicAeadAlgorithm] of TAeadAlgorithm = (TAeadAlgorithm.AES_128_GCM,
    TAeadAlgorithm.AES_256_GCM, TAeadAlgorithm.CHACHA20_POLY1305);
  Masks: array[TQuicAeadAlgorithm] of TSampleMaskAlgorithm = (TSampleMaskAlgorithm.AES_128,
    TSampleMaskAlgorithm.AES_256, TSampleMaskAlgorithm.CHACHA20);
  HeaderMasks: array[TQuicAeadAlgorithm] of TQuicHeaderProtectionAlgorithm = (
    TQuicHeaderProtectionAlgorithm.Aes128, TQuicHeaderProtectionAlgorithm.Aes256,
    TQuicHeaderProtectionAlgorithm.ChaCha20);
var
  LAead: TQuicAeadAlgorithm;
  LI: Int32;
begin
  for LAead := Low(TQuicAeadAlgorithm) to High(TQuicAeadAlgorithm) do
    for LI := 0 to 1 do
      CheckEquals(Integer(CountDirect(Aeads[LAead], Masks[LAead], Sizes[LI])),
        Integer(CountForwarded(LAead, HeaderMasks[LAead], Sizes[LI])),
        Format('algorithm %d, %d bytes', [Ord(LAead), Sizes[LI]]));
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestDefaultQuicCryptoProvider);
{$ELSE}
  RegisterTest(TTestDefaultQuicCryptoProvider.Suite);
{$ENDIF FPC}

end.
