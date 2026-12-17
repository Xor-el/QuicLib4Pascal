{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpITokenCodec;

{$I ..\..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicCommonTypes,
  QlpIQuicCryptoProvider,
  QlpQuicTokenTypes;

type
  /// <summary>
  /// Seals and opens address validation tokens (RFC 9000 8.1.1 to 8.1.4). Immutable and
  /// thread-safe; the randomness of a seal comes from the caller's own source. A token must be
  /// authenticated, and a NewToken one must carry a uniformly random 16-byte nonce.
  /// </summary>
  ITokenCodec = interface(IInterface)
    ['{9F6A2C71-3B44-4D8E-95C0-1A7E5D20B6F3}']
    /// <summary>A Retry token, bound to the client's address and port.</summary>
    function SealRetryToken(const ARandom: IQuicRandom; const ARemote: TQuicAddress;
      const AOriginalDcid, ARetryScid: TBytes; AOriginalVersion: UInt32;
      ANowUnixMillis: UInt64): TBytes;
    /// <summary>A NEW_TOKEN token, bound to the client's IP address only.</summary>
    function SealNewToken(const ARandom: IQuicRandom; const ARemote: TQuicAddress;
      ANegotiatedVersion: UInt32; ANowUnixMillis: UInt64): TBytes;
    /// <summary>
    /// Opens a token found in an Initial of APacketVersion from ARemote. AContents is defined
    /// only for Valid. A token that does not authenticate, and a NewToken one whose address,
    /// lifetime or version does not fit, is Unvalidated; an authentic Retry token that does not
    /// fit is InvalidRetry.
    /// </summary>
    function Open(const AToken: TBytes; ANowUnixMillis: UInt64; const ARemote: TQuicAddress;
      APacketVersion: UInt32; ARetryLifetimeMs, ANewTokenLifetimeMs: UInt64;
      out AContents: TQuicTokenContents): TQuicTokenCheck;
  end;

implementation

end.
