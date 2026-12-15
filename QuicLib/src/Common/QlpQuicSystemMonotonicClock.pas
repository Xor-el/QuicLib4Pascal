{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicSystemMonotonicClock;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicCommonTypes,
  QlpIQuicMonotonicClock;

type
  /// <summary>The system's elapsed-time source, in microseconds: QueryPerformanceCounter on
  /// Windows, CLOCK_BOOTTIME on Linux and Android (CLOCK_MONOTONIC before Linux 2.6.39),
  /// CLOCK_MONOTONIC_RAW on macOS and iOS, and CLOCK_MONOTONIC elsewhere. No wall-clock change
  /// steps it. It counts system suspend on Windows, Linux and Android from 2.6.39, macOS, iOS and
  /// OpenBSD; FreeBSD, DragonFly, NetBSD and Solaris do not guarantee that, so a timer that spans a
  /// suspend there fires late. Raises EQuicInvalidOperationException when the OS provides no such
  /// source. Stateless.</summary>
  TQuicSystemMonotonicClock = class sealed(TInterfacedObject, IQuicMonotonicClock)
  public
    function Now: TQuicInstant;
  end;

implementation

uses
  QlpQuicSystemTime;

{ TQuicSystemMonotonicClock }

function TQuicSystemMonotonicClock.Now: TQuicInstant;
begin
  Result := TQuicInstant(TQuicSystemTime.MonotonicMicros);
end;

end.
