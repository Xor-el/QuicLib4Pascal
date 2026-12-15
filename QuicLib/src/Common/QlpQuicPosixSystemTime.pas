{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicPosixSystemTime;

{$I ..\Include\QuicLib.inc}

interface

{$IF DEFINED(QUICLIB_UNIXLIKE)}

uses
{$IFDEF FPC}
  UnixType;
{$ELSE}
  Posix.Time;
{$ENDIF}

type
  /// <summary>The libc clock_gettime sources, resolved once at unit initialization.</summary>
  TQuicPosixSystemTime = class sealed(TObject)
  strict private
  type
    TQuicClockGetTimeFunc = function(AClockId: Int32; var ATime: timespec): Int32; cdecl;
  class var
    FClockGetTime: TQuicClockGetTimeFunc;
    FMonotonicIndex: Int32;
    class function TryReadMicros(AClockId: Int32; out AMicros: Int64): Boolean; static;
  private
    class procedure ResolveImports; static;
  public
    class function TryUtcUnixMillis(out AMillis: Int64): Boolean; static;
    class function TryMonotonicMicros(out AMicros: Int64): Boolean; static;
    class function MonotonicSourceName: string; static;
  end;

{$IFEND}

implementation

{$IF DEFINED(QUICLIB_UNIXLIKE)}

uses
  QlpDynamicLibrary;

type
  TQuicClockChoice = record
    Id: Int32;
    Name: string;
  end;

const
  MicrosPerSecond = Int64(1000000);
  NanosPerMicro = 1000;
  MicrosPerMilli = 1000;
  // clock ids are kernel ABI, from each OS's <time.h>; the monotonic candidates are tried in
  // order and the first the kernel accepts is kept
{$IF DEFINED(QUICLIB_MACOS) OR DEFINED(QUICLIB_IOS)}
  ClockRealtime = 0;
  MonotonicClocks: array [0 .. 0] of TQuicClockChoice = ((Id: 4; Name: 'CLOCK_MONOTONIC_RAW'));
{$ELSEIF DEFINED(QUICLIB_NETBSD) OR DEFINED(QUICLIB_OPENBSD)}
  ClockRealtime = 0;
  MonotonicClocks: array [0 .. 0] of TQuicClockChoice = ((Id: 3; Name: 'CLOCK_MONOTONIC'));
{$ELSEIF DEFINED(QUICLIB_FREEBSD) OR DEFINED(QUICLIB_DRAGONFLY)}
  ClockRealtime = 0;
  MonotonicClocks: array [0 .. 0] of TQuicClockChoice = ((Id: 4; Name: 'CLOCK_MONOTONIC'));
{$ELSEIF DEFINED(QUICLIB_SOLARIS)}
  ClockRealtime = 3;
  MonotonicClocks: array [0 .. 0] of TQuicClockChoice = ((Id: 4; Name: 'CLOCK_MONOTONIC'));
{$ELSEIF DEFINED(QUICLIB_LINUX) OR DEFINED(QUICLIB_ANDROID)}
  ClockRealtime = 0;
  // CLOCK_BOOTTIME; a kernel before Linux 2.6.39 refuses it
  MonotonicClocks: array [0 .. 1] of TQuicClockChoice = ((Id: 7; Name: 'CLOCK_BOOTTIME'),
    (Id: 1; Name: 'CLOCK_MONOTONIC'));
{$ELSE}
  {$MESSAGE ERROR 'No monotonic clock id is known for this Unix target.'}
{$IFEND}
{$IF DEFINED(QUICLIB_NETBSD) AND DEFINED(CPU64)}
  // the plain name is the 32-bit time_t entry point; a 64-bit CPU uses the current one
  ClockGetTimeSymbol = '__clock_gettime50';
{$ELSE}
  ClockGetTimeSymbol = 'clock_gettime';
{$IFEND}

{ TQuicPosixSystemTime }

class procedure TQuicPosixSystemTime.ResolveImports;
var
  LI: Int32;
  LMicros: Int64;
begin
  // the global namespace handle stays open for the process lifetime
  FClockGetTime := TQuicClockGetTimeFunc(TDynamicLibrary.Resolve(
    TDynamicLibrary.Open(''), ClockGetTimeSymbol));
  FMonotonicIndex := -1;
  for LI := Low(MonotonicClocks) to High(MonotonicClocks) do
    if TryReadMicros(MonotonicClocks[LI].Id, LMicros) then
    begin
      FMonotonicIndex := LI;
      Exit;
    end;
end;

class function TQuicPosixSystemTime.TryReadMicros(AClockId: Int32; out AMicros: Int64): Boolean;
var
  LTime: timespec;
begin
  AMicros := 0;
  // a 32-bit time_t reads negative past 2038
  Result := Assigned(FClockGetTime) and (FClockGetTime(AClockId, LTime) = 0) and
    (LTime.tv_sec >= 0);
  if Result then
    // tv_sec widens first: a 32-bit multiplication would overflow
    AMicros := Int64(LTime.tv_sec) * MicrosPerSecond + Int64(LTime.tv_nsec) div NanosPerMicro;
end;

class function TQuicPosixSystemTime.TryUtcUnixMillis(out AMillis: Int64): Boolean;
var
  LMicros: Int64;
begin
  Result := TryReadMicros(ClockRealtime, LMicros);
  AMillis := LMicros div MicrosPerMilli;
end;

class function TQuicPosixSystemTime.TryMonotonicMicros(out AMicros: Int64): Boolean;
begin
  AMicros := 0;
  Result := (FMonotonicIndex >= 0) and
    TryReadMicros(MonotonicClocks[FMonotonicIndex].Id, AMicros);
end;

class function TQuicPosixSystemTime.MonotonicSourceName: string;
begin
  if FMonotonicIndex >= 0 then
    Result := MonotonicClocks[FMonotonicIndex].Name
  else
    Result := '';
end;

initialization
  TQuicPosixSystemTime.ResolveImports;

{$IFEND}

end.
