{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpCipherSuiteFacts;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicCryptoTypes;

type
  /// <summary>TLS 1.3 cipher suite codepoints. An open registry: constants, not an
  /// enum.</summary>
  TCipherSuiteCodes = class sealed(TObject)
  public const
    Aes128GcmSha256 = UInt16($1301);
    Aes256GcmSha384 = UInt16($1302);
    ChaCha20Poly1305Sha256 = UInt16($1303);
  end;

  /// <summary>What packet protection needs to know of a cipher suite.</summary>
  TCipherSuiteFacts = record
    Aead: TQuicAeadAlgorithm;
    Hash: TQuicHashAlgorithm;
    Mask: TQuicHeaderProtectionAlgorithm;
    KeyLength, IvLength, HpKeyLength: Int32;
    /// <summary>False where the limit exceeds the number of possible packets.</summary>
    HasConfidentialityLimit: Boolean;
    /// <summary>Packets that may be sealed under one key (RFC 9001 6.6).</summary>
    ConfidentialityLimit: UInt64;
    /// <summary>Packets that may fail authentication (RFC 9001 6.6).</summary>
    IntegrityLimit: UInt64;
  end;

  TCipherSuiteSupport = class sealed(TObject)
  public
    /// <summary>False for a suite QUIC cannot use here: only the three above are supported
    /// (RFC 9001 5.3).</summary>
    class function TryGet(ASuite: UInt16; out AFacts: TCipherSuiteFacts): Boolean; static;
  end;

implementation

{ TCipherSuiteSupport }

class function TCipherSuiteSupport.TryGet(ASuite: UInt16;
  out AFacts: TCipherSuiteFacts): Boolean;
begin
  AFacts.Aead := TQuicAeadAlgorithm.Aes128Gcm;
  AFacts.Hash := TQuicHashAlgorithm.Sha256;
  AFacts.Mask := TQuicHeaderProtectionAlgorithm.Aes128;
  AFacts.KeyLength := 16;
  AFacts.IvLength := 12;
  AFacts.HpKeyLength := 16;
  AFacts.HasConfidentialityLimit := True;
  AFacts.ConfidentialityLimit := UInt64(1) shl 23;
  AFacts.IntegrityLimit := UInt64(1) shl 52;
  Result := True;
  case ASuite of
    TCipherSuiteCodes.Aes128GcmSha256:
      ;
    TCipherSuiteCodes.Aes256GcmSha384:
      begin
        AFacts.Aead := TQuicAeadAlgorithm.Aes256Gcm;
        AFacts.Hash := TQuicHashAlgorithm.Sha384;
        AFacts.Mask := TQuicHeaderProtectionAlgorithm.Aes256;
        AFacts.KeyLength := 32;
        AFacts.HpKeyLength := 32;
      end;
    TCipherSuiteCodes.ChaCha20Poly1305Sha256:
      begin
        AFacts.Aead := TQuicAeadAlgorithm.ChaCha20Poly1305;
        AFacts.Mask := TQuicHeaderProtectionAlgorithm.ChaCha20;
        AFacts.KeyLength := 32;
        AFacts.HpKeyLength := 32;
        AFacts.HasConfidentialityLimit := False;
        AFacts.ConfidentialityLimit := 0;
        AFacts.IntegrityLimit := UInt64(1) shl 36;
      end;
  else
    FillChar(AFacts, SizeOf(AFacts), 0);
    Result := False;
  end;
end;

end.
