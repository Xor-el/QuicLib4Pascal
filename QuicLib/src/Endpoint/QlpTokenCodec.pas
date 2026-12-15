{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpTokenCodec;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicReader,
  QlpQuicWriter,
  QlpQuicTimeMath,
  QlpQuicPacketHeader,
  QlpQuicCryptoTypes,
  QlpIQuicSecretBuffer,
  QlpQuicSecretBuffer,
  QlpIQuicCryptoProvider,
  QlpQuicTokenTypes,
  QlpITokenCodec;

type
  /// <summary>
  /// The default token codec: a 16-byte random nonce, then the fields under AES-256-GCM with a key
  /// derived from the master key and that nonce, so that no key seals twice. The nonce is the
  /// associated data, and for a NEW_TOKEN token the name the token log takes. Immutable and
  /// thread-safe.
  /// </summary>
  TTokenCodec = class sealed(TInterfacedObject, ITokenCodec)
  public const
    /// <summary>The shortest master key taken.</summary>
    MinKeyLength = 32;
  strict private const
    NonceLength = 16;
    TagLength = 16;
    KeyLength = 32;
    IvLength = 12;
    // kind, issue time, version, family, a full IPv6 address, scope, port and two connection IDs
    MaxPlainLength = 1 + 8 + 4 + 1 + 16 + 4 + 2 + 2 * (1 + 20);
    MinPlainLength = 1 + 8 + 4 + 1 + 4;
    KindRetry = 1;
    KindNewToken = 2;
    FamilyIPv4 = 4;
    FamilyIPv6 = 6;
    KeyInfo = 'quic token key';
    IvInfo = 'quic token iv';
  strict private
  var
    FCrypto: IQuicCryptoProvider;
    FKey: IQuicSecretBuffer;
    class function InfoBytes(const AText: string): TBytes; static;
    class function AddressLength(const ARemote: TQuicAddress): Int32; static;
    function NewPacketKey(const ANonce: TBytes): IQuicPacketKey;
    class procedure WriteBinding(var AWriter: TQuicWriter; AKind: Byte; AIssued: UInt64;
      AVersion: UInt32; const ARemote: TQuicAddress); static;
    function SealPlain(const ARandom: IQuicRandom; const APlain: TBytes;
      ALength: Int32): TBytes;
    class function TryReadCid(var AReader: TQuicReader; const AData: TBytes;
      out ACid: TBytes): Boolean; static;
  public
    /// <summary>Raises EQuicArgumentException for a nil argument or a key shorter than 32
    /// bytes.</summary>
    constructor Create(const ACrypto: IQuicCryptoProvider; const AKey: IQuicSecretBuffer);
    function SealRetryToken(const ARandom: IQuicRandom; const ARemote: TQuicAddress;
      const AOriginalDcid, ARetryScid: TBytes; AOriginalVersion: UInt32;
      ANowUnixMillis: UInt64): TBytes;
    function SealNewToken(const ARandom: IQuicRandom; const ARemote: TQuicAddress;
      ANegotiatedVersion: UInt32; ANowUnixMillis: UInt64): TBytes;
    function Open(const AToken: TBytes; ANowUnixMillis: UInt64; const ARemote: TQuicAddress;
      APacketVersion: UInt32; ARetryLifetimeMs, ANewTokenLifetimeMs: UInt64;
      out AContents: TQuicTokenContents): TQuicTokenCheck;
  end;

implementation

resourcestring
  SNilArgument = 'a nil argument';
  SShortKey = 'a token key is at least 32 bytes';
  SNoAddress = 'a token is bound to an IPv4 or IPv6 address';
  SBadConnectionId = 'a connection ID is at most 20 bytes';

{ TTokenCodec }

constructor TTokenCodec.Create(const ACrypto: IQuicCryptoProvider;
  const AKey: IQuicSecretBuffer);
begin
  inherited Create;
  if (ACrypto = nil) or (AKey = nil) then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  if AKey.Len < MinKeyLength then
    raise EQuicArgumentException.CreateRes(@SShortKey);
  FCrypto := ACrypto;
  FKey := AKey;
end;

class function TTokenCodec.InfoBytes(const AText: string): TBytes;
var
  LI: Int32;
begin
  Result := nil;
  SetLength(Result, System.Length(AText));
  for LI := 1 to System.Length(AText) do
    Result[LI - 1] := Byte(Ord(AText[LI]));
end;

class function TTokenCodec.AddressLength(const ARemote: TQuicAddress): Int32;
begin
  case ARemote.Family of
    TQuicAddressFamily.IPv4:
      Result := 4;
    TQuicAddressFamily.IPv6:
      Result := 16;
  else
    Result := 0;
  end;
end;

function TTokenCodec.NewPacketKey(const ANonce: TBytes): IQuicPacketKey;
var
  LHkdf: IQuicHkdf;
  LPrk, LKey, LIv: IQuicSecretBuffer;
begin
  LHkdf := FCrypto.CreateHkdf(TQuicHashAlgorithm.Sha256);
  LPrk := LHkdf.Extract(TQuicSecretBuffer.From(ANonce), FKey);
  LKey := LHkdf.Expand(LPrk, InfoBytes(KeyInfo), KeyLength);
  LIv := LHkdf.Expand(LPrk, InfoBytes(IvInfo), IvLength);
  Result := FCrypto.CreatePacketKey(TQuicAeadAlgorithm.Aes256Gcm, LKey, LIv);
end;

class procedure TTokenCodec.WriteBinding(var AWriter: TQuicWriter; AKind: Byte;
  AIssued: UInt64; AVersion: UInt32; const ARemote: TQuicAddress);
var
  LAddress: TBytes;
  LLength: Int32;
begin
  LLength := AddressLength(ARemote);
  if LLength = 0 then
    raise EQuicArgumentException.CreateRes(@SNoAddress);
  AWriter.TryWriteUInt8(AKind);
  AWriter.TryWriteUInt32(UInt32(AIssued shr 32));
  AWriter.TryWriteUInt32(UInt32(AIssued));
  AWriter.TryWriteUInt32(AVersion);
  if ARemote.Family = TQuicAddressFamily.IPv4 then
    AWriter.TryWriteUInt8(FamilyIPv4)
  else
    AWriter.TryWriteUInt8(FamilyIPv6);
  LAddress := nil;
  SetLength(LAddress, LLength);
  Move(ARemote.Octets[0], LAddress[0], LLength);
  AWriter.TryWriteBytes(LAddress, 0, LLength);
  if ARemote.Family = TQuicAddressFamily.IPv6 then
    AWriter.TryWriteUInt32(ARemote.ScopeId);
end;

function TTokenCodec.SealPlain(const ARandom: IQuicRandom; const APlain: TBytes;
  ALength: Int32): TBytes;
var
  LNonce: TBytes;
  LKey: IQuicPacketKey;
begin
  LNonce := nil;
  SetLength(LNonce, NonceLength);
  ARandom.Fill(LNonce, 0, NonceLength);
  Result := nil;
  SetLength(Result, NonceLength + ALength + TagLength);
  Move(LNonce[0], Result[0], NonceLength);
  Move(APlain[0], Result[NonceLength], ALength);
  LKey := NewPacketKey(LNonce);
  LKey.Seal(0, Result, 0, NonceLength, ALength);
end;

function TTokenCodec.SealRetryToken(const ARandom: IQuicRandom; const ARemote: TQuicAddress;
  const AOriginalDcid, ARetryScid: TBytes; AOriginalVersion: UInt32;
  ANowUnixMillis: UInt64): TBytes;
var
  LPlain: TBytes;
  LWriter: TQuicWriter;
begin
  if ARandom = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  if (System.Length(AOriginalDcid) > TQuicPacketHeader.MaxCidLength) or
    (System.Length(ARetryScid) > TQuicPacketHeader.MaxCidLength) then
    raise EQuicArgumentException.CreateRes(@SBadConnectionId);
  LPlain := nil;
  SetLength(LPlain, MaxPlainLength);
  LWriter := TQuicWriter.Create(LPlain, 0, MaxPlainLength);
  WriteBinding(LWriter, KindRetry, ANowUnixMillis, AOriginalVersion, ARemote);
  LWriter.TryWriteUInt16(ARemote.Port);
  LWriter.TryWriteUInt8(Byte(System.Length(AOriginalDcid)));
  LWriter.TryWriteBytes(AOriginalDcid, 0, System.Length(AOriginalDcid));
  LWriter.TryWriteUInt8(Byte(System.Length(ARetryScid)));
  LWriter.TryWriteBytes(ARetryScid, 0, System.Length(ARetryScid));
  Result := SealPlain(ARandom, LPlain, LWriter.Position);
end;

function TTokenCodec.SealNewToken(const ARandom: IQuicRandom; const ARemote: TQuicAddress;
  ANegotiatedVersion: UInt32; ANowUnixMillis: UInt64): TBytes;
var
  LPlain: TBytes;
  LWriter: TQuicWriter;
begin
  if ARandom = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  LPlain := nil;
  SetLength(LPlain, MaxPlainLength);
  LWriter := TQuicWriter.Create(LPlain, 0, MaxPlainLength);
  WriteBinding(LWriter, KindNewToken, ANowUnixMillis, ANegotiatedVersion, ARemote);
  Result := SealPlain(ARandom, LPlain, LWriter.Position);
end;

class function TTokenCodec.TryReadCid(var AReader: TQuicReader; const AData: TBytes;
  out ACid: TBytes): Boolean;
var
  LLength: Byte;
  LOffset, LCount: Int32;
begin
  ACid := nil;
  Result := AReader.TryReadUInt8(LLength) and (LLength <= TQuicPacketHeader.MaxCidLength) and
    AReader.TryReadSpan(LLength, LOffset, LCount);
  if Result then
    ACid := System.Copy(AData, LOffset, LCount);
end;

function TTokenCodec.Open(const AToken: TBytes; ANowUnixMillis: UInt64;
  const ARemote: TQuicAddress; APacketVersion: UInt32;
  ARetryLifetimeMs, ANewTokenLifetimeMs: UInt64;
  out AContents: TQuicTokenContents): TQuicTokenCheck;
var
  LData, LNonce: TBytes;
  LKey: IQuicPacketKey;
  LReader: TQuicReader;
  LKind, LFamily: Byte;
  LHigh, LLow, LVersion, LScope: UInt32;
  LIssued, LLifetime: UInt64;
  LAddressOffset, LAddressCount, LPlainLength: Int32;
  LPort: UInt16;
  LSame: Boolean;
begin
  AContents := Default(TQuicTokenContents);
  Result := TQuicTokenCheck.Unvalidated;
  // the size is checked before any key is derived: a token is a field of an unauthenticated
  // packet
  if (System.Length(AToken) < NonceLength + MinPlainLength + TagLength) or
    (System.Length(AToken) > NonceLength + MaxPlainLength + TagLength) then
    Exit;
  LData := System.Copy(AToken);
  LNonce := System.Copy(AToken, 0, NonceLength);
  LKey := NewPacketKey(LNonce);
  if not LKey.TryOpen(0, LData, 0, NonceLength, System.Length(LData) - NonceLength,
    LPlainLength) then
    Exit;

  LReader := TQuicReader.Create(LData, NonceLength, LPlainLength);
  if not (LReader.TryReadUInt8(LKind) and LReader.TryReadUInt32(LHigh) and
    LReader.TryReadUInt32(LLow) and LReader.TryReadUInt32(LVersion) and
    LReader.TryReadUInt8(LFamily)) then
    Exit;
  if not (((LKind = KindRetry) or (LKind = KindNewToken)) and
    ((LFamily = FamilyIPv4) or (LFamily = FamilyIPv6))) then
    Exit;
  if LFamily = FamilyIPv4 then
    LAddressCount := 4
  else
    LAddressCount := 16;
  if not LReader.TryReadSpan(UInt64(LAddressCount), LAddressOffset, LAddressCount) then
    Exit;
  LScope := 0;
  if (LFamily = FamilyIPv6) and not LReader.TryReadUInt32(LScope) then
    Exit;
  LIssued := (UInt64(LHigh) shl 32) or UInt64(LLow);

  // the address a token was made for, scope included for IPv6
  LSame := (AddressLength(ARemote) = LAddressCount) and
    CompareMem(@LData[LAddressOffset], @ARemote.Octets[0], LAddressCount) and
    ((LFamily <> FamilyIPv6) or (LScope = ARemote.ScopeId));

  if LKind = KindRetry then
  begin
    if not (LReader.TryReadUInt16(LPort) and
      TryReadCid(LReader, LData, AContents.OriginalDcid) and
      TryReadCid(LReader, LData, AContents.RetryScid)) or (LReader.Remaining <> 0) then
      Exit;
    LSame := LSame and (LPort = ARemote.Port) and (LVersion = APacketVersion);
    LLifetime := ARetryLifetimeMs;
    AContents.Kind := TQuicTokenKind.Retry;
  end
  else
  begin
    if LReader.Remaining <> 0 then
      Exit;
    LSame := LSame and (LVersion = APacketVersion);
    LLifetime := ANewTokenLifetimeMs;
    AContents.Kind := TQuicTokenKind.NewToken;
    AContents.Nonce := LNonce;
  end;

  if (not LSame) or (TQuicTimeMath.Add(LIssued, LLifetime) < ANowUnixMillis) then
  begin
    if LKind = KindRetry then
      Result := TQuicTokenCheck.InvalidRetry;
    AContents := Default(TQuicTokenContents);
    Exit;
  end;
  AContents.Version := LVersion;
  AContents.IssuedUnixMillis := LIssued;
  Result := TQuicTokenCheck.Valid;
end;

end.
