{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpITokenLog;

{$I ..\..\Include\QuicLib.inc}

interface

uses
  SysUtils;

type
  /// <summary>Remembers redeemed NEW_TOKEN tokens, so that none is taken twice (RFC 9000
  /// 8.1.4). One per server endpoint, used only on its thread.</summary>
  ITokenLog = interface(IInterface)
    ['{C4B1F07A-2E58-4C13-8B6D-90A5D3E7F214}']
    /// <summary>False when the token of ANonce, 16 bytes, may have been taken before, or cannot
    /// be recorded; True records it.</summary>
    function CheckAndInsert(const ANonce: TBytes;
      AIssuedUnixMillis, ALifetimeMs: UInt64): Boolean;
  end;

  /// <summary>Immutable and thread-safe; an endpoint calls it once.</summary>
  ITokenLogFactory = interface(IInterface)
    ['{1D5E8A93-6C0F-4B27-A9D4-5F3B7C2E0148}']
    function CreateLog: ITokenLog;
  end;

implementation

end.
