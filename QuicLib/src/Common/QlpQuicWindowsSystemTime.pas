{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicWindowsSystemTime;

{$I ..\Include\QuicLib.inc}

interface

{$IFDEF QUICLIB_MSWINDOWS}

uses
  Windows;

type
  /// <summary>The Windows time sources. The counter frequency is read once at unit
  /// initialization.</summary>
  TQuicWindowsSystemTime = class sealed(TObject)
  strict private
  class var
    FFrequency: Int64;
  private
    class procedure ReadFrequency; static;
  public
    class function TryUtcUnixMillis(out AMillis: Int64): Boolean; static;
    /// <summary>QueryPerformanceCounter: counts sleep and hibernation and is never
    /// stepped.</summary>
    class function TryMonotonicMicros(out AMicros: Int64): Boolean; static;
    class function MonotonicSourceName: string; static;
  end;

{$ENDIF}

implementation

{$IFDEF QUICLIB_MSWINDOWS}

const
  MicrosPerSecond = Int64(1000000);
  // FILETIME counts 100 ns ticks from 1601-01-01
  FileTimeTicksPerMilli = Int64(10000);
  // 1970-01-01 as milliseconds since 1601-01-01
  UnixEpochFileTimeMillis = Int64(11644473600000);

{ TQuicWindowsSystemTime }

class procedure TQuicWindowsSystemTime.ReadFrequency;
var
  LFrequency: Int64;
begin
  if (not QueryPerformanceFrequency(LFrequency)) or (LFrequency <= 0) then
    LFrequency := 0;
  FFrequency := LFrequency;
end;

class function TQuicWindowsSystemTime.TryUtcUnixMillis(out AMillis: Int64): Boolean;
var
  LFileTime: TFileTime;
begin
  GetSystemTimeAsFileTime(LFileTime);
  AMillis := ((Int64(LFileTime.dwHighDateTime) shl 32) or Int64(LFileTime.dwLowDateTime)) div
    FileTimeTicksPerMilli - UnixEpochFileTimeMillis;
  // a clock set before 1970 is a failed read
  Result := AMillis >= 0;
  if not Result then
    AMillis := 0;
end;

class function TQuicWindowsSystemTime.TryMonotonicMicros(out AMicros: Int64): Boolean;
var
  LTicks: Int64;
begin
  AMicros := 0;
  Result := FFrequency > 0;
  if not Result then
    Exit;
  // never fails on Windows XP and later
  QueryPerformanceCounter(LTicks);
  // whole seconds first, so the multiplication cannot overflow
  AMicros := (LTicks div FFrequency) * MicrosPerSecond +
    (LTicks mod FFrequency) * MicrosPerSecond div FFrequency;
end;

class function TQuicWindowsSystemTime.MonotonicSourceName: string;
begin
  if FFrequency > 0 then
    Result := 'QueryPerformanceCounter'
  else
    Result := '';
end;

initialization
  TQuicWindowsSystemTime.ReadFrequency;

{$ENDIF}

end.
