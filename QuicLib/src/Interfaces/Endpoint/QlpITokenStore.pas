{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpITokenStore;

{$I ..\..\Include\QuicLib.inc}

interface

uses
  SysUtils;

type
  /// <summary>
  /// What a client remembers about each server: the NEW_TOKEN tokens received, and the version
  /// its latest session ticket belongs to. Tokens and tickets are version-specific (RFC 9369
  /// 5). One per endpoint, used only on its thread, and bounded. AServerName is the name the
  /// connection was given, as written; the store decides which names are one server
  /// (TTokenStore: letter case, one trailing dot, the spelling of an IP literal).
  /// </summary>
  ITokenStore = interface(IInterface)
    ['{E2A6C934-7B15-4F8D-90C2-4D8E1B57A60F}']
    procedure Store(const AServerName: string; ANegotiatedVersion: UInt32; const AToken: TBytes);
    /// <summary>Gives and forgets a token of AVersion; False when there is none.</summary>
    function TryTake(const AServerName: string; AVersion: UInt32; out AToken: TBytes): Boolean;
    procedure RememberTicketVersion(const AServerName: string; AVersion: UInt32);
    function TryGetTicketVersion(const AServerName: string; out AVersion: UInt32): Boolean;
  end;

  /// <summary>Immutable and thread-safe; an endpoint calls it once.</summary>
  ITokenStoreFactory = interface(IInterface)
    ['{3B7D1E65-9A42-4C08-B5F1-8C6D0A29E473}']
    function CreateStore: ITokenStore;
  end;

implementation

end.
