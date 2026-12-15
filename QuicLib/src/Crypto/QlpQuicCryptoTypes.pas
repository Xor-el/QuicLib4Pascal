{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicCryptoTypes;

{$I ..\Include\QuicLib.inc}

interface

type
  TQuicHashAlgorithm = (Sha256, Sha384);

  TQuicAeadAlgorithm = (Aes128Gcm, Aes256Gcm, ChaCha20Poly1305);

  TQuicHeaderProtectionAlgorithm = (Aes128, Aes256, ChaCha20);

  /// <summary>The five header-protection mask bytes (RFC 9001 5.4.1). Pass by var or
  /// out.</summary>
  TQuicHeaderMask = array[0..4] of Byte;

implementation

end.
