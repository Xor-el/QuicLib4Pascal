{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpIQuicIncoming;

{$I ..\..\Include\QuicLib.inc}

interface

uses
  QlpQuicCommonTypes;

type
  /// <summary>
  /// The first Initial of a would-be connection, which its server endpoint holds until it is
  /// decided by one of Accept, Refuse, Retry or Ignore. Releasing it undecided drops it.
  /// </summary>
  IQuicIncoming = interface(IInterface)
    ['{0F3C8A52-7D1E-4B96-9C40-62B8E5A1D7F3}']
    function Remote: TQuicAddress;
    /// <summary>The local address the Initial came to, of family None when the host names
    /// none.</summary>
    function Local: TQuicAddress;
    function Version: UInt32;
    /// <summary>Whether a valid Retry or NEW_TOKEN token proved the client's address (RFC 9000
    /// 8.1).</summary>
    function HasValidatedAddress: Boolean;
    /// <summary>False once the client has presented a Retry token: it takes only one Retry (RFC
    /// 9000 17.2.5.2).</summary>
    function MayRetry: Boolean;
  end;

implementation

end.
