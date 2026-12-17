{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicTokenTypes;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils;

type
  /// <summary>How an address validation token reached the client (RFC 9000
  /// 8.1.1).</summary>
  TQuicTokenKind = (Retry, NewToken);

  /// <summary>
  /// What opening a token found. Unvalidated is a token that proves nothing; InvalidRetry is an
  /// authentic Retry token that does not fit the packet, which closes with INVALID_TOKEN (RFC
  /// 9000 8.1.2).
  /// </summary>
  TQuicTokenCheck = (Valid, Unvalidated, InvalidRetry);

  /// <summary>What a valid token carries. Pass by const or var.</summary>
  TQuicTokenContents = record
    Kind: TQuicTokenKind;
    /// <summary>The original version for Retry, the negotiated one for NewToken.</summary>
    Version: UInt32;
    IssuedUnixMillis: UInt64;
    /// <summary>Retry only.</summary>
    OriginalDcid, RetryScid: TBytes;
    /// <summary>NewToken only: 16 random bytes that name the token to the token
    /// log.</summary>
    Nonce: TBytes;
  end;

implementation

end.
