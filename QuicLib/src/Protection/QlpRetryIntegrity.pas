{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpRetryIntegrity;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicCryptoTypes,
  QlpQuicSecretBuffer,
  QlpQuicSecureMemory,
  QlpIQuicCryptoProvider,
  QlpVersionCrypto;

type
  /// <summary>The Retry Integrity Tag: AEAD_AES_128_GCM over the Retry Pseudo-Packet (RFC 9001
  /// 5.8, RFC 9369 3.3.3).</summary>
  TRetryIntegrity = class sealed(TObject)
  public const
    TagLength = 16;
  public
    /// <summary>The tag for ARetryWithoutTag in answer to an Initial sent to
    /// AOriginalDcid.</summary>
    class function ComputeTag(const AProvider: IQuicCryptoProvider; AVersion: UInt32;
      const AOriginalDcid, ARetryWithoutTag: TBytes): TBytes; static;
    /// <summary>Whether ARetryPacket ends in the right tag, compared in constant time. False
    /// for an unsupported version or a packet shorter than a tag.</summary>
    class function Verify(const AProvider: IQuicCryptoProvider; AVersion: UInt32;
      const AOriginalDcid, ARetryPacket: TBytes): Boolean; static;
  end;

implementation

resourcestring
  SInvalidArgument = 'a provider and a connection ID of at most 255 bytes are required';

{ TRetryIntegrity }

class function TRetryIntegrity.ComputeTag(const AProvider: IQuicCryptoProvider;
  AVersion: UInt32; const AOriginalDcid, ARetryWithoutTag: TBytes): TBytes;
var
  LKey: IQuicPacketKey;
  LPseudo: TBytes;
  LDcidLength, LRetryLength, LHeaderLength: Int32;
begin
  LDcidLength := System.Length(AOriginalDcid);
  if (AProvider = nil) or (LDcidLength > 255) then
    raise EQuicArgumentException.CreateRes(@SInvalidArgument);
  // a fresh key for every tag: the nonce is fixed and must not repeat under one key
  LKey := AProvider.CreatePacketKey(TQuicAeadAlgorithm.Aes128Gcm,
    TQuicSecretBuffer.From(TVersionCrypto.RetryKey(AVersion)),
    TQuicSecretBuffer.From(TVersionCrypto.RetryNonce(AVersion)));
  LRetryLength := System.Length(ARetryWithoutTag);
  LHeaderLength := 1 + LDcidLength + LRetryLength;
  LPseudo := nil;
  SetLength(LPseudo, LHeaderLength + TagLength);
  LPseudo[0] := Byte(LDcidLength);
  if LDcidLength > 0 then
    Move(AOriginalDcid[0], LPseudo[1], LDcidLength);
  if LRetryLength > 0 then
    Move(ARetryWithoutTag[0], LPseudo[1 + LDcidLength], LRetryLength);
  // packet number 0 leaves the nonce as it is; the plaintext is empty
  LKey.Seal(0, LPseudo, 0, LHeaderLength, 0);
  Result := nil;
  SetLength(Result, TagLength);
  Move(LPseudo[LHeaderLength], Result[0], TagLength);
end;

class function TRetryIntegrity.Verify(const AProvider: IQuicCryptoProvider; AVersion: UInt32;
  const AOriginalDcid, ARetryPacket: TBytes): Boolean;
var
  LLength: Int32;
  LTag: TBytes;
begin
  LLength := System.Length(ARetryPacket) - TagLength;
  if (LLength < 0) or (not TVersionCrypto.IsSupported(AVersion)) then
    Exit(False);
  LTag := ComputeTag(AProvider, AVersion, AOriginalDcid, Copy(ARetryPacket, 0, LLength));
  Result := TQuicSecureMemory.ConstantTimeAreEqual(@LTag[0], @ARetryPacket[LLength], TagLength);
end;

end.
