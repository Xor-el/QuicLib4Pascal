{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpDefaultQuicCryptoProvider;

{$I ..\..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  TlpICryptoProvider,
  TlpCryptoDomainTypes,
  TlpISecretBuffer,
  TlpSecretBuffer,
  TlpTlsLibExceptions,
  QlpQuicExceptions,
  QlpBinaryPrimitives,
  QlpQuicCryptoTypes,
  QlpIQuicSecretBuffer,
  QlpQuicSecureMemory,
  QlpIQuicCryptoProvider;

type
  /// <summary>The default IQuicCryptoProvider: a thin forwarder over a TlsLib ICryptoProvider,
  /// whose overlays and refusals apply to packet protection. Pass the Crypto of the TLS
  /// configuration whose secrets these keys protect: one provider then covers both.</summary>
  TDefaultQuicCryptoProvider = class sealed(TInterfacedObject, IQuicCryptoProvider)
  strict private
  var
    FPrimitives: ICryptoPrimitives;
  public
    constructor Create(const AProvider: ICryptoProvider);

    function CreateHkdf(AHash: TQuicHashAlgorithm): IQuicHkdf;
    function CreatePacketKey(AAead: TQuicAeadAlgorithm;
      const AKey, AIv: IQuicSecretBuffer): IQuicPacketKey;
    function CreateHeaderKey(AAlgorithm: TQuicHeaderProtectionAlgorithm;
      const AKey: IQuicSecretBuffer): IQuicHeaderKey;
    function CreateRandom: IQuicRandom;

    /// <summary>A TlsLib secret as a QuicLib secret, by reference: this provider uses the same
    /// buffer, without a copy.</summary>
    class function WrapSecret(const ASecret: ISecretBuffer): IQuicSecretBuffer; static;
  end;

implementation

resourcestring
  SNilProvider = 'a crypto provider is required';
  SNilSecret = 'a secret is required';
  SAlgorithmRefused = 'the crypto provider refused the algorithm: %s';
  SInvalidKeyLength = 'key or iv length does not suit the algorithm';
  SSpanOutOfRange = 'packet span is out of range';

type
  TForwardedSecret = class sealed(TInterfacedObject, IQuicSecretBuffer)
  strict private
  var
    FInner: ISecretBuffer;
  public
    constructor Create(const AInner: ISecretBuffer);
    function Len: Int32;
    function DataPtr: PByte;
    function ToBytes: TBytes;
    property Inner: ISecretBuffer read FInner;

    /// <summary>The TlsLib buffer behind ASecret; a secret from elsewhere is copied
    /// once.</summary>
    class function Unwrap(const ASecret: IQuicSecretBuffer): ISecretBuffer; static;
  end;

  TForwardedHkdf = class(TInterfacedObject, IQuicHkdf)
  strict private
  var
    FHkdf: IHkdf;
    FHashLength: Int32;
  public
    constructor Create(const AHkdf: IHkdf; AHashLength: Int32);
    function HashLength: Int32;
    function Extract(const ASalt, AIkm: IQuicSecretBuffer): IQuicSecretBuffer;
    function Expand(const APrk: IQuicSecretBuffer; const AInfo: TBytes;
      ALength: Int32): IQuicSecretBuffer;
  end;

  TForwardedPacketKey = class(TInterfacedObject, IQuicPacketKey)
  strict private
  var
    FAead: IAead;
    FIv: ISecretBuffer;
    FNonce: TBytes;
    FTagSize: Int32;
    procedure CheckSpan(const APacket: TBytes; AHeaderOffset, AHeaderLength, ALength,
      ATrailer: Int32);
    procedure BuildNonce(APacketNumber: UInt64);
  public
    constructor Create(const AAead: IAead; const AIv: ISecretBuffer);
    destructor Destroy; override;
    function TagSize: Int32;
    function Seal(APacketNumber: UInt64; const APacket: TBytes;
      AHeaderOffset, AHeaderLength, APayloadLength: Int32): Int32;
    function TryOpen(APacketNumber: UInt64; const APacket: TBytes;
      AHeaderOffset, AHeaderLength, ACiphertextLength: Int32; out APlainLength: Int32): Boolean;
  end;

  TForwardedHeaderKey = class(TInterfacedObject, IQuicHeaderKey)
  strict private
  var
    FMask: ISampleMask;
    FScratch: TBytes;
    FSampleSize: Int32;
  public
    constructor Create(const AMask: ISampleMask);
    function SampleSize: Int32;
    procedure ComputeMask(const APacket: TBytes; ASampleOffset: Int32; out AMask: TQuicHeaderMask);
  end;

  TForwardedRandom = class(TInterfacedObject, IQuicRandom)
  strict private
  var
    FRandom: IRandom;
    FScratch: TBytes;
  public
    constructor Create(const ARandom: IRandom);
    destructor Destroy; override;
    procedure Fill(const ABuffer: TBytes; AOffset, ALength: Int32);
  end;

{ TForwardedSecret }

constructor TForwardedSecret.Create(const AInner: ISecretBuffer);
begin
  inherited Create;
  FInner := AInner;
end;

function TForwardedSecret.Len: Int32;
begin
  Result := FInner.Len;
end;

function TForwardedSecret.DataPtr: PByte;
begin
  Result := FInner.DataPtr;
end;

function TForwardedSecret.ToBytes: TBytes;
begin
  Result := FInner.ToBytes;
end;

class function TForwardedSecret.Unwrap(const ASecret: IQuicSecretBuffer): ISecretBuffer;
var
  LLength: Int32;
begin
  if ASecret = nil then
    raise EQuicArgumentException.CreateRes(@SNilSecret);
  if ASecret is TForwardedSecret then
    Exit((ASecret as TForwardedSecret).Inner);
  LLength := ASecret.Len;
  Result := TSecretBuffer.Allocate(LLength);
  if LLength > 0 then
    Move(ASecret.DataPtr^, Result.DataPtr^, LLength);
end;

{ TForwardedHkdf }

constructor TForwardedHkdf.Create(const AHkdf: IHkdf; AHashLength: Int32);
begin
  inherited Create;
  FHkdf := AHkdf;
  FHashLength := AHashLength;
end;

function TForwardedHkdf.HashLength: Int32;
begin
  Result := FHashLength;
end;

function TForwardedHkdf.Extract(const ASalt, AIkm: IQuicSecretBuffer): IQuicSecretBuffer;
var
  LSalt, LIkm: ISecretBuffer;
begin
  LSalt := TForwardedSecret.Unwrap(ASalt);
  LIkm := TForwardedSecret.Unwrap(AIkm);
  Result := TDefaultQuicCryptoProvider.WrapSecret(FHkdf.Extract(LSalt, LIkm));
end;

function TForwardedHkdf.Expand(const APrk: IQuicSecretBuffer; const AInfo: TBytes;
  ALength: Int32): IQuicSecretBuffer;
var
  LPrk: ISecretBuffer;
begin
  LPrk := TForwardedSecret.Unwrap(APrk);
  Result := TDefaultQuicCryptoProvider.WrapSecret(FHkdf.Expand(LPrk, AInfo, ALength));
end;

{ TForwardedPacketKey }

constructor TForwardedPacketKey.Create(const AAead: IAead; const AIv: ISecretBuffer);
begin
  inherited Create;
  FAead := AAead;
  FIv := AIv;
  FTagSize := AAead.TagSize;
  SetLength(FNonce, AIv.Len);
end;

destructor TForwardedPacketKey.Destroy;
begin
  // the nonce reveals the iv
  TQuicSecureMemory.WipeBytes(FNonce);
  inherited Destroy;
end;

function TForwardedPacketKey.TagSize: Int32;
begin
  Result := FTagSize;
end;

procedure TForwardedPacketKey.CheckSpan(const APacket: TBytes; AHeaderOffset, AHeaderLength,
  ALength, ATrailer: Int32);
begin
  if (AHeaderOffset < 0) or (AHeaderLength < 0) or (ALength < 0) or
    (Int64(AHeaderOffset) + AHeaderLength + ALength + ATrailer > System.Length(APacket)) then
    raise EQuicArgumentException.CreateRes(@SSpanOutOfRange);
end;

procedure TForwardedPacketKey.BuildNonce(APacketNumber: UInt64);
var
  LTail: Int32;
begin
  System.Move(FIv.DataPtr^, FNonce[0], System.Length(FNonce));
  // RFC 9001 5.3: the packet number folds into the last eight bytes, big-endian
  LTail := System.Length(FNonce) - 8;
  TBinaryPrimitives.WriteUInt64BigEndian(FNonce, LTail,
    TBinaryPrimitives.ReadUInt64BigEndian(FNonce, LTail) xor APacketNumber);
end;

function TForwardedPacketKey.Seal(APacketNumber: UInt64; const APacket: TBytes;
  AHeaderOffset, AHeaderLength, APayloadLength: Int32): Int32;
var
  LPayload: Int32;
begin
  CheckSpan(APacket, AHeaderOffset, AHeaderLength, APayloadLength, FTagSize);
  BuildNonce(APacketNumber);
  LPayload := AHeaderOffset + AHeaderLength;
  Result := FAead.Seal(FNonce, APacket, AHeaderOffset, AHeaderLength, APacket, LPayload,
    APayloadLength, APacket, LPayload);
end;

function TForwardedPacketKey.TryOpen(APacketNumber: UInt64; const APacket: TBytes;
  AHeaderOffset, AHeaderLength, ACiphertextLength: Int32; out APlainLength: Int32): Boolean;
var
  LPayload: Int32;
begin
  APlainLength := 0;
  CheckSpan(APacket, AHeaderOffset, AHeaderLength, ACiphertextLength, 0);
  BuildNonce(APacketNumber);
  LPayload := AHeaderOffset + AHeaderLength;
  Result := FAead.TryOpen(FNonce, APacket, AHeaderOffset, AHeaderLength, APacket, LPayload,
    ACiphertextLength, APacket, LPayload, APlainLength);
end;

{ TForwardedHeaderKey }

constructor TForwardedHeaderKey.Create(const AMask: ISampleMask);
begin
  inherited Create;
  FMask := AMask;
  FSampleSize := AMask.SampleSize;
  SetLength(FScratch, High(TQuicHeaderMask) + 1);
end;

function TForwardedHeaderKey.SampleSize: Int32;
begin
  Result := FSampleSize;
end;

procedure TForwardedHeaderKey.ComputeMask(const APacket: TBytes; ASampleOffset: Int32;
  out AMask: TQuicHeaderMask);
begin
  if (ASampleOffset < 0) or (Int64(ASampleOffset) + FSampleSize > System.Length(APacket)) then
    raise EQuicArgumentException.CreateRes(@SSpanOutOfRange);
  FMask.Compute(APacket, ASampleOffset, FScratch, 0, System.Length(FScratch));
  Move(FScratch[0], AMask[0], System.Length(FScratch));
end;

{ TForwardedRandom }

constructor TForwardedRandom.Create(const ARandom: IRandom);
begin
  inherited Create;
  FRandom := ARandom;
end;

destructor TForwardedRandom.Destroy;
begin
  TQuicSecureMemory.WipeBytes(FScratch);
  inherited Destroy;
end;

procedure TForwardedRandom.Fill(const ABuffer: TBytes; AOffset, ALength: Int32);
begin
  if (AOffset < 0) or (ALength < 0) or (Int64(AOffset) + ALength > System.Length(ABuffer)) then
    raise EQuicArgumentException.CreateRes(@SSpanOutOfRange);
  if ALength = 0 then
    Exit;
  if System.Length(FScratch) <> ALength then
  begin
    TQuicSecureMemory.WipeBytes(FScratch);
    SetLength(FScratch, ALength);
  end;
  try
    FRandom.NextBytes(FScratch);
    Move(FScratch[0], ABuffer[AOffset], ALength);
  finally
    // the bytes handed out may be secrets
    TQuicSecureMemory.Wipe(@FScratch[0], ALength);
  end;
end;

{ TDefaultQuicCryptoProvider }

constructor TDefaultQuicCryptoProvider.Create(const AProvider: ICryptoProvider);
begin
  inherited Create;
  if AProvider = nil then
    raise EQuicArgumentException.CreateRes(@SNilProvider);
  FPrimitives := AProvider.Primitives;
  if FPrimitives = nil then
    raise EQuicArgumentException.CreateRes(@SNilProvider);
end;

class function TDefaultQuicCryptoProvider.WrapSecret(
  const ASecret: ISecretBuffer): IQuicSecretBuffer;
begin
  if ASecret = nil then
    raise EQuicArgumentException.CreateRes(@SNilSecret);
  Result := TForwardedSecret.Create(ASecret);
end;

function TDefaultQuicCryptoProvider.CreateHkdf(AHash: TQuicHashAlgorithm): IQuicHkdf;
var
  LHash: THashAlgorithm;
  LHkdf: IHkdf;
begin
  if AHash = TQuicHashAlgorithm.Sha384 then
    LHash := THashAlgorithm.SHA_384
  else
    LHash := THashAlgorithm.SHA_256;
  try
    LHkdf := FPrimitives.CreateHkdf(LHash);
  except
    // a provider refuses either as unsupported or, under a policy, with an alert
    on E: ENotSupportedTlsLibException do
      raise EQuicNotSupportedException.CreateResFmt(@SAlgorithmRefused, [E.Message]);
    on E: EFatalAlertTlsLibException do
      raise EQuicNotSupportedException.CreateResFmt(@SAlgorithmRefused, [E.Message]);
  end;
  Result := TForwardedHkdf.Create(LHkdf, LHash.ByteLength);
end;

function TDefaultQuicCryptoProvider.CreatePacketKey(AAead: TQuicAeadAlgorithm;
  const AKey, AIv: IQuicSecretBuffer): IQuicPacketKey;
var
  LAlgorithm: TAeadAlgorithm;
  LAead: IAead;
  LKey, LIv: ISecretBuffer;
begin
  if (AKey = nil) or (AIv = nil) then
    raise EQuicArgumentException.CreateRes(@SNilSecret);
  case AAead of
    TQuicAeadAlgorithm.Aes128Gcm:
      LAlgorithm := TAeadAlgorithm.AES_128_GCM;
    TQuicAeadAlgorithm.Aes256Gcm:
      LAlgorithm := TAeadAlgorithm.AES_256_GCM;
  else
    LAlgorithm := TAeadAlgorithm.CHACHA20_POLY1305;
  end;
  try
    LAead := FPrimitives.CreateAead(LAlgorithm);
  except
    on E: ENotSupportedTlsLibException do
      raise EQuicNotSupportedException.CreateResFmt(@SAlgorithmRefused, [E.Message]);
    on E: EFatalAlertTlsLibException do
      raise EQuicNotSupportedException.CreateResFmt(@SAlgorithmRefused, [E.Message]);
  end;
  // the packet number is xored into the last eight bytes of the iv
  if (AKey.Len <> LAead.KeySize) or (AIv.Len <> LAead.NonceSize) or (AIv.Len < 8) then
    raise EQuicArgumentException.CreateRes(@SInvalidKeyLength);
  LKey := TForwardedSecret.Unwrap(AKey);
  LIv := TForwardedSecret.Unwrap(AIv);
  LAead.Init(LKey);
  Result := TForwardedPacketKey.Create(LAead, LIv);
end;

function TDefaultQuicCryptoProvider.CreateHeaderKey(AAlgorithm: TQuicHeaderProtectionAlgorithm;
  const AKey: IQuicSecretBuffer): IQuicHeaderKey;
var
  LAlgorithm: TSampleMaskAlgorithm;
  LMask: ISampleMask;
  LKey: ISecretBuffer;
begin
  if AKey = nil then
    raise EQuicArgumentException.CreateRes(@SNilSecret);
  case AAlgorithm of
    TQuicHeaderProtectionAlgorithm.Aes128:
      LAlgorithm := TSampleMaskAlgorithm.AES_128;
    TQuicHeaderProtectionAlgorithm.Aes256:
      LAlgorithm := TSampleMaskAlgorithm.AES_256;
  else
    LAlgorithm := TSampleMaskAlgorithm.CHACHA20;
  end;
  try
    LMask := FPrimitives.CreateSampleMask(LAlgorithm);
  except
    on E: ENotSupportedTlsLibException do
      raise EQuicNotSupportedException.CreateResFmt(@SAlgorithmRefused, [E.Message]);
    on E: EFatalAlertTlsLibException do
      raise EQuicNotSupportedException.CreateResFmt(@SAlgorithmRefused, [E.Message]);
  end;
  if AKey.Len <> LMask.KeySize then
    raise EQuicArgumentException.CreateRes(@SInvalidKeyLength);
  LKey := TForwardedSecret.Unwrap(AKey);
  LMask.Init(LKey);
  Result := TForwardedHeaderKey.Create(LMask);
end;

function TDefaultQuicCryptoProvider.CreateRandom: IQuicRandom;
begin
  Result := TForwardedRandom.Create(FPrimitives.GetRandom);
end;

end.
