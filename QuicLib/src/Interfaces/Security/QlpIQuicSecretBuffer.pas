{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpIQuicSecretBuffer;

{$I ..\..\Include\QuicLib.inc}

interface

uses
  SysUtils;

type
  /// <summary>A handle to key material in a heap-stable region that is wiped on last
  /// release.</summary>
  IQuicSecretBuffer = interface(IInterface)
    ['{941611D5-DCBA-479E-A227-E8CA562D6977}']
    function Len: Int32;
    /// <summary>Borrowed pointer to the secret; nil when Len is 0. Valid only while a reference
    /// to this instance is held.</summary>
    function DataPtr: PByte;
    /// <summary>A copy of the secret; the caller wipes it.</summary>
    function ToBytes: TBytes;
  end;

implementation

end.
