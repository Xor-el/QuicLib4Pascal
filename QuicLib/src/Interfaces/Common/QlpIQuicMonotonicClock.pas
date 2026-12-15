{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpIQuicMonotonicClock;

{$I ..\..\Include\QuicLib.inc}

interface

uses
  QlpQuicCommonTypes;

type
  /// <summary>The host's source of the instants it passes to endpoints and connections, which
  /// read no clock themselves. Thread-safe.</summary>
  IQuicMonotonicClock = interface(IInterface)
    ['{7B1D3C0A-58A6-4D0F-9E1E-3F6C2A94B7D2}']
    /// <summary>Microseconds from an arbitrary origin; never decreases and is never stepped by a
    /// wall-clock change.</summary>
    function Now: TQuicInstant;
  end;

implementation

end.
