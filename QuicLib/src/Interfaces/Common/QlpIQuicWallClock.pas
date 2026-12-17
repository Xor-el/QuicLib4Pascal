{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpIQuicWallClock;

{$I ..\..\Include\QuicLib.inc}

interface

type
  /// <summary>Calendar time, read only for the issue and expiry times of address tokens (RFC
  /// 9000 8.1). Thread-safe.</summary>
  IQuicWallClock = interface(IInterface)
    ['{2FC4F4E4-9C0B-4C6E-8F6B-6B0B8D6E0A41}']
    /// <summary>Milliseconds since the Unix epoch.</summary>
    function NowUnixMillis: UInt64;
  end;

implementation

end.
