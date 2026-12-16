{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit SupportQuicCrypto;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}
{$SCOPEDENUMS ON}

uses
  SysUtils,
  TlpICryptoProvider,
  TlpCryptoDomainTypes,
  TlpISecretBuffer,
  TlpDefaultCryptoProvider,
  TlpOSCryptoProvider,
  QlpIQuicCryptoProvider,
  QlpDefaultQuicCryptoProvider;

type
  /// <summary>The crypto providers the suites run over: TlsLib's portable provider, or the OS
  /// overlay over it (which is the portable one where the platform has no native
  /// facets).</summary>
  TQuicCryptoChoice = (Portable, OS);

  /// <summary>The one place the suites obtain their providers.
  /// QUICLIB_CRYPTO_PROVIDER=portable|os selects; unset is portable.</summary>
  TSupportQuicCrypto = class sealed(TObject)
  public
    const
      EnvVar = 'QUICLIB_CRYPTO_PROVIDER';
    class function Selected: TQuicCryptoChoice; static;
    class function Crypto(AChoice: TQuicCryptoChoice): ICryptoProvider; overload; static;
    /// <summary>The selected TlsLib provider.</summary>
    class function Crypto: ICryptoProvider; overload; static;
    /// <summary>A QuicLib provider over the selected TlsLib provider.</summary>
    class function Provider: IQuicCryptoProvider; overload; static;
    class function Provider(AChoice: TQuicCryptoChoice): IQuicCryptoProvider; overload; static;
    /// <summary>A QuicLib provider over primitives that do no work and allocate nothing per
    /// packet: a measurement over it sees QuicLib's own code only.</summary>
    class function IdleProvider: IQuicCryptoProvider; static;
    /// <summary>One line naming the active provider, for runner start-up.</summary>
    class function Describe: string; static;
  end;

implementation

resourcestring
  SUnknownProvider = '%s: unknown provider "%s" (valid: portable, os)';

type
  // opens everything and changes nothing; only packet and header keys are built over it
  TIdleAead = class(TInterfacedObject, IAead)
  strict private
  var
    FKeySize: Int32;
  public
    constructor Create(AKeySize: Int32);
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

  TIdleMask = class(TInterfacedObject, ISampleMask)
  strict private
  var
    FKeySize: Int32;
  public
    constructor Create(AKeySize: Int32);
    function SampleSize: Int32;
    function KeySize: Int32;
    procedure Init(const AKey: ISecretBuffer);
    procedure Compute(const ASample: TBytes; ASampleOff: Int32; const AMask: TBytes;
      AMaskOff, AMaskLen: Int32);
  end;

  TIdleCryptoProvider = class(TInterfacedObject, ICryptoProvider, ICryptoPrimitives)
  public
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

{ TIdleAead }

constructor TIdleAead.Create(AKeySize: Int32);
begin
  inherited Create;
  FKeySize := AKeySize;
end;

function TIdleAead.UsageCategory: TAeadUsageCategory;
begin
  Result := TAeadUsageCategory.AesGcm;
end;

function TIdleAead.UsageLimit: UInt64;
begin
  Result := High(Int64);
end;

function TIdleAead.KeySize: Int32;
begin
  Result := FKeySize;
end;

function TIdleAead.NonceSize: Int32;
begin
  Result := 12;
end;

function TIdleAead.TagSize: Int32;
begin
  Result := 16;
end;

procedure TIdleAead.Init(const AKey: ISecretBuffer);
begin
end;

function TIdleAead.Seal(const ANonce, AAad: TBytes; AAadOff, AAadLen: Int32;
  const ASrc: TBytes; ASrcOff, ALen: Int32; const ADest: TBytes; ADestOff: Int32): Int32;
begin
  Result := ALen + TagSize;
end;

function TIdleAead.Open(const ANonce, AAad: TBytes; AAadOff, AAadLen: Int32;
  const ASrc: TBytes; ASrcOff, ALen: Int32; const ADest: TBytes; ADestOff: Int32): Int32;
begin
  Result := ALen - TagSize;
end;

function TIdleAead.TryOpen(const ANonce, AAad: TBytes; AAadOff, AAadLen: Int32;
  const ASrc: TBytes; ASrcOff, ALen: Int32; const ADest: TBytes; ADestOff: Int32;
  out APlainLen: Int32): Boolean;
begin
  APlainLen := ALen - TagSize;
  Result := True;
end;

{ TIdleMask }

constructor TIdleMask.Create(AKeySize: Int32);
begin
  inherited Create;
  FKeySize := AKeySize;
end;

function TIdleMask.SampleSize: Int32;
begin
  Result := 16;
end;

function TIdleMask.KeySize: Int32;
begin
  Result := FKeySize;
end;

procedure TIdleMask.Init(const AKey: ISecretBuffer);
begin
end;

procedure TIdleMask.Compute(const ASample: TBytes; ASampleOff: Int32; const AMask: TBytes;
  AMaskOff, AMaskLen: Int32);
begin
  FillChar(AMask[AMaskOff], AMaskLen, 0);
end;

{ TIdleCryptoProvider }

function TIdleCryptoProvider.Primitives: ICryptoPrimitives;
begin
  Result := Self;
end;

function TIdleCryptoProvider.Signing: ISigningCrypto;
begin
  Result := nil;
end;

function TIdleCryptoProvider.Hpke: IHpkeCrypto;
begin
  Result := nil;
end;

function TIdleCryptoProvider.GetRandom: IRandom;
begin
  Result := nil;
end;

function TIdleCryptoProvider.CreateHash(AAlgorithm: THashAlgorithm): IHash;
begin
  Result := nil;
end;

function TIdleCryptoProvider.CreateHmac(AAlgorithm: THashAlgorithm): IHmac;
begin
  Result := nil;
end;

function TIdleCryptoProvider.CreateHkdf(AAlgorithm: THashAlgorithm): IHkdf;
begin
  Result := nil;
end;

function TIdleCryptoProvider.CreateTls12Prf(AAlgorithm: THashAlgorithm): ITls12Prf;
begin
  Result := nil;
end;

function TIdleCryptoProvider.CreateAead(AAlgorithm: TAeadAlgorithm): IAead;
begin
  if AAlgorithm = TAeadAlgorithm.AES_128_GCM then
    Result := TIdleAead.Create(16)
  else
    Result := TIdleAead.Create(32);
end;

function TIdleCryptoProvider.CreateSampleMask(AAlgorithm: TSampleMaskAlgorithm): ISampleMask;
begin
  if AAlgorithm = TSampleMaskAlgorithm.AES_128 then
    Result := TIdleMask.Create(16)
  else
    Result := TIdleMask.Create(32);
end;

function TIdleCryptoProvider.CreateKeyAgreement(
  AAlgorithm: TKeyAgreementAlgorithm): IKeyAgreement;
begin
  Result := nil;
end;

function TIdleCryptoProvider.CreateKem(AAlgorithm: TKemAlgorithm): IKem;
begin
  Result := nil;
end;

function TIdleCryptoProvider.HasHardwareAes: Boolean;
begin
  Result := False;
end;

{ TSupportQuicCrypto }

class function TSupportQuicCrypto.IdleProvider: IQuicCryptoProvider;
begin
  Result := TDefaultQuicCryptoProvider.Create(TIdleCryptoProvider.Create as ICryptoProvider)
    as IQuicCryptoProvider;
end;

class function TSupportQuicCrypto.Selected: TQuicCryptoChoice;
var
  LValue: string;
begin
  LValue := Trim(GetEnvironmentVariable(EnvVar));
  if (LValue = '') or SameText(LValue, 'portable') then
    Exit(TQuicCryptoChoice.Portable);
  if SameText(LValue, 'os') then
    Exit(TQuicCryptoChoice.OS);
  raise EArgumentException.CreateResFmt(@SUnknownProvider, [EnvVar, LValue]);
end;

class function TSupportQuicCrypto.Crypto(AChoice: TQuicCryptoChoice): ICryptoProvider;
begin
  Result := TDefaultCryptoProvider.Shared;
  if AChoice = TQuicCryptoChoice.OS then
    Result := TOSCryptoProvider.Compose(Result);
end;

class function TSupportQuicCrypto.Crypto: ICryptoProvider;
begin
  Result := Crypto(Selected);
end;

class function TSupportQuicCrypto.Provider: IQuicCryptoProvider;
begin
  Result := Provider(Selected);
end;

class function TSupportQuicCrypto.Provider(AChoice: TQuicCryptoChoice): IQuicCryptoProvider;
begin
  Result := TDefaultQuicCryptoProvider.Create(Crypto(AChoice)) as IQuicCryptoProvider;
end;

class function TSupportQuicCrypto.Describe: string;
begin
  if Selected = TQuicCryptoChoice.Portable then
    Exit('crypto=portable');
  if TOSCryptoProvider.HasNativeFacets then
    Result := 'crypto=os (' + TOSCryptoProvider.PlatformName + ')'
  else
    Result := 'crypto=os (no native facets here)';
end;

end.
