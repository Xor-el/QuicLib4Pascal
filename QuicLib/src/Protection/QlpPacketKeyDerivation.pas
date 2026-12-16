{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpPacketKeyDerivation;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpIQuicSecretBuffer,
  QlpQuicSecretBuffer,
  QlpIQuicCryptoProvider,
  QlpCipherSuiteFacts,
  QlpVersionCrypto,
  QlpQuicHkdfLabel;

type
  /// <summary>The direction a key protects: what the owner reads or what it writes.</summary>
  TQuicKeyDirection = (Read, Write);

  /// <summary>Packet and header protection keys from secrets (RFC 9001 5.1, 5.2,
  /// 6.1).</summary>
  TPacketKeyDerivation = class sealed(TObject)
  strict private
    class procedure DeriveKeys(const AProvider: IQuicCryptoProvider; AVersion: UInt32;
      const AFacts: TCipherSuiteFacts; const AHkdf: IQuicHkdf; const ASecret: IQuicSecretBuffer;
      out APacketKey: IQuicPacketKey; out AHeaderKey: IQuicHeaderKey); static;
  public
    /// <summary>The Initial keys of an endpoint on ASide for ADirection, from the client's
    /// first Destination Connection ID (RFC 9001 5.2). False for an unsupported
    /// version.</summary>
    class function InitialKeys(const AProvider: IQuicCryptoProvider; AVersion: UInt32;
      const AClientDcid: TBytes; ASide: TQuicSide; ADirection: TQuicKeyDirection;
      out APacketKey: IQuicPacketKey; out AHeaderKey: IQuicHeaderKey): Boolean; static;
    /// <summary>The keys of a TLS traffic secret. False for an unsupported version or cipher
    /// suite.</summary>
    class function FromTrafficSecret(const AProvider: IQuicCryptoProvider; AVersion: UInt32;
      ASuite: UInt16; const ASecret: IQuicSecretBuffer; out APacketKey: IQuicPacketKey;
      out AHeaderKey: IQuicHeaderKey): Boolean; static;
    /// <summary>The secret that follows ASecret on a key update (RFC 9001 6.1).</summary>
    class function NextGenerationSecret(const AProvider: IQuicCryptoProvider; AVersion: UInt32;
      ASuite: UInt16; const ASecret: IQuicSecretBuffer): IQuicSecretBuffer; static;
  end;

implementation

resourcestring
  SNilArgument = 'a provider and a secret are required';
  SUnsupportedSuite = 'unsupported cipher suite $%.4x';

{ TPacketKeyDerivation }

class procedure TPacketKeyDerivation.DeriveKeys(const AProvider: IQuicCryptoProvider;
  AVersion: UInt32; const AFacts: TCipherSuiteFacts; const AHkdf: IQuicHkdf;
  const ASecret: IQuicSecretBuffer; out APacketKey: IQuicPacketKey; out AHeaderKey: IQuicHeaderKey);
var
  LKey, LIv, LHp: IQuicSecretBuffer;
begin
  LKey := TQuicHkdfLabel.ExpandLabel(AHkdf, ASecret, TVersionCrypto.KeyLabel(AVersion),
    AFacts.KeyLength);
  LIv := TQuicHkdfLabel.ExpandLabel(AHkdf, ASecret, TVersionCrypto.IvLabel(AVersion),
    AFacts.IvLength);
  LHp := TQuicHkdfLabel.ExpandLabel(AHkdf, ASecret, TVersionCrypto.HpLabel(AVersion),
    AFacts.HpKeyLength);
  APacketKey := AProvider.CreatePacketKey(AFacts.Aead, LKey, LIv);
  AHeaderKey := AProvider.CreateHeaderKey(AFacts.Mask, LHp);
end;

class function TPacketKeyDerivation.InitialKeys(const AProvider: IQuicCryptoProvider;
  AVersion: UInt32; const AClientDcid: TBytes; ASide: TQuicSide; ADirection: TQuicKeyDirection;
  out APacketKey: IQuicPacketKey; out AHeaderKey: IQuicHeaderKey): Boolean;
var
  LFacts: TCipherSuiteFacts;
  LHkdf: IQuicHkdf;
  LSalt, LDcid, LInitial, LSecret: IQuicSecretBuffer;
  LLabel: string;
begin
  APacketKey := nil;
  AHeaderKey := nil;
  if AProvider = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  if not TVersionCrypto.IsSupported(AVersion) then
    Exit(False);
  // Initial packets use AEAD_AES_128_GCM and SHA-256 whatever is negotiated
  TCipherSuiteSupport.TryGet(TCipherSuiteCodes.Aes128GcmSha256, LFacts);
  LHkdf := AProvider.CreateHkdf(LFacts.Hash);
  LSalt := TQuicSecretBuffer.From(TVersionCrypto.InitialSalt(AVersion));
  LDcid := TQuicSecretBuffer.From(AClientDcid);
  LInitial := LHkdf.Extract(LSalt, LDcid);
  // what the client writes is what the server reads
  if (ASide = TQuicSide.Client) = (ADirection = TQuicKeyDirection.Write) then
    LLabel := 'client in'
  else
    LLabel := 'server in';
  LSecret := TQuicHkdfLabel.ExpandLabel(LHkdf, LInitial, LLabel, LHkdf.HashLength);
  DeriveKeys(AProvider, AVersion, LFacts, LHkdf, LSecret, APacketKey, AHeaderKey);
  Result := True;
end;

class function TPacketKeyDerivation.FromTrafficSecret(const AProvider: IQuicCryptoProvider;
  AVersion: UInt32; ASuite: UInt16; const ASecret: IQuicSecretBuffer;
  out APacketKey: IQuicPacketKey; out AHeaderKey: IQuicHeaderKey): Boolean;
var
  LFacts: TCipherSuiteFacts;
  LHkdf: IQuicHkdf;
begin
  APacketKey := nil;
  AHeaderKey := nil;
  if (AProvider = nil) or (ASecret = nil) then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  if (not TVersionCrypto.IsSupported(AVersion)) or
    (not TCipherSuiteSupport.TryGet(ASuite, LFacts)) then
    Exit(False);
  LHkdf := AProvider.CreateHkdf(LFacts.Hash);
  DeriveKeys(AProvider, AVersion, LFacts, LHkdf, ASecret, APacketKey, AHeaderKey);
  Result := True;
end;

class function TPacketKeyDerivation.NextGenerationSecret(const AProvider: IQuicCryptoProvider;
  AVersion: UInt32; ASuite: UInt16; const ASecret: IQuicSecretBuffer): IQuicSecretBuffer;
var
  LFacts: TCipherSuiteFacts;
  LHkdf: IQuicHkdf;
begin
  if (AProvider = nil) or (ASecret = nil) then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  if not TCipherSuiteSupport.TryGet(ASuite, LFacts) then
    raise EQuicNotSupportedException.CreateResFmt(@SUnsupportedSuite, [ASuite]);
  LHkdf := AProvider.CreateHkdf(LFacts.Hash);
  Result := TQuicHkdfLabel.ExpandLabel(LHkdf, ASecret,
    TVersionCrypto.KeyUpdateLabel(AVersion), LHkdf.HashLength);
end;

end.
