{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicSystemTime;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicExceptions,
{$IFDEF QUICLIB_MSWINDOWS}
  QlpQuicWindowsSystemTime;
{$ELSE}
  QlpQuicPosixSystemTime;
{$ENDIF}

type
  /// <summary>The OS's UTC time and elapsed time, read directly from the OS: no time-zone
  /// conversion, and elapsed time that a wall-clock change cannot step. A missing OS source, a
  /// failed read or a negative reading raises rather than fall back to a weaker one.</summary>
  TQuicSystemTime = class sealed(TObject)
  public
    /// <summary>The current UTC time as Unix epoch milliseconds.</summary>
    class function UtcUnixMillis: Int64; static;
    /// <summary>Microseconds from an arbitrary origin; never decreases.</summary>
    class function MonotonicMicros: Int64; static;
    /// <summary>The OS primitive behind MonotonicMicros; empty when none is
    /// available.</summary>
    class function MonotonicSourceName: string; static;
  end;

implementation

type
{$IFDEF QUICLIB_MSWINDOWS}
  TQuicPlatformSystemTime = TQuicWindowsSystemTime;
{$ELSE}
  TQuicPlatformSystemTime = TQuicPosixSystemTime;
{$ENDIF}

resourcestring
  SNoClockSource = 'the operating system gave no usable %s clock reading';

{ TQuicSystemTime }

class function TQuicSystemTime.UtcUnixMillis: Int64;
begin
  if not TQuicPlatformSystemTime.TryUtcUnixMillis(Result) then
    raise EQuicInvalidOperationException.CreateResFmt(@SNoClockSource, ['UTC']);
end;

class function TQuicSystemTime.MonotonicMicros: Int64;
begin
  if not TQuicPlatformSystemTime.TryMonotonicMicros(Result) then
    raise EQuicInvalidOperationException.CreateResFmt(@SNoClockSource, ['monotonic']);
end;

class function TQuicSystemTime.MonotonicSourceName: string;
begin
  Result := TQuicPlatformSystemTime.MonotonicSourceName;
end;

end.
