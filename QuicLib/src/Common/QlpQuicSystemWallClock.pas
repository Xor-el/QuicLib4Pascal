{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicSystemWallClock;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpIQuicWallClock;

type
  /// <summary>The system's UTC time: GetSystemTimeAsFileTime on Windows, CLOCK_REALTIME elsewhere.
  /// Raises EQuicInvalidOperationException when the OS gives no usable reading: no source, a
  /// failed read, any reading after 2038-01-19 where time_t is 32 bits (for example 32-bit Linux
  /// and Android), or, on every platform, one before 1970. Stateless.</summary>
  TQuicSystemWallClock = class sealed(TInterfacedObject, IQuicWallClock)
  public
    function NowUnixMillis: UInt64;
  end;

implementation

uses
  QlpQuicSystemTime;

{ TQuicSystemWallClock }

function TQuicSystemWallClock.NowUnixMillis: UInt64;
begin
  Result := UInt64(TQuicSystemTime.UtcUnixMillis);
end;

end.
