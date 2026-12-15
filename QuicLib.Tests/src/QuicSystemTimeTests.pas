{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicSystemTimeTests;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  DateUtils,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpIQuicMonotonicClock,
  QlpIQuicWallClock,
  QlpQuicSystemMonotonicClock,
  QlpQuicSystemWallClock,
  QlpQuicSystemTime,
  QuicLibTestBase;

type
  /// <summary>The OS time sources and the system clocks over them.</summary>
  TTestQuicSystemTime = class(TQuicLibTestCaseBase)
  strict private
    function ReadPairedClocks(out AMonoMicros, AWallMillis: Int64): Boolean;
  published
    procedure TestSourcesResolveAndNameTheExpectedPrimitive;
    procedure TestMonotonicNeverDecreases;
    procedure TestMonotonicResolvesBelowAMillisecond;
    procedure TestMonotonicAdvancesInStepWithTheWallClock;
    procedure TestUtcMatchesTheRuntimeLibrary;
    procedure TestTheClockClassesReadTheSameSources;
  end;

implementation

const
  ReadingCount = 10000;
  SpinTargetMicros = 200000;
  SpinCeilingMs = 3000;
  // fewer readings than this say nothing about the resolution
  MinimumReadings = 1000;
  // the two monotonic readings around a wall reading, at most this far apart, bound the
  // moment of the wall reading to within it
  BracketMicros = 1000;
  BracketTries = 1000;
  MeasurementAttempts = 3;
  MicrosPerMilli = 1000;
  WallToleranceMs = 100;
  UtcToleranceMs = 2000;
  OriginToleranceMs = 2000;
  // 2001-09-09 in Unix milliseconds: a wall reading is beyond it
  UnixEpochMagnitudeMs = Int64(1000000000000);
{$IF DEFINED(QUICLIB_MSWINDOWS)}
  ExpectedSource = 'QueryPerformanceCounter';
{$ELSEIF DEFINED(QUICLIB_LINUX) OR DEFINED(QUICLIB_ANDROID)}
  ExpectedSource = 'CLOCK_BOOTTIME';
{$ELSEIF DEFINED(QUICLIB_MACOS) OR DEFINED(QUICLIB_IOS)}
  ExpectedSource = 'CLOCK_MONOTONIC_RAW';
{$ELSE}
  ExpectedSource = 'CLOCK_MONOTONIC';
{$IFEND}

{ TTestQuicSystemTime }

// a monotonic and a wall reading of one moment: a preemption between the two reads makes the
// pair be read again; False when no try gave a pair bracketed closely enough
function TTestQuicSystemTime.ReadPairedClocks(out AMonoMicros, AWallMillis: Int64): Boolean;
var
  LBefore, LAfter: Int64;
  LTry: Int32;
begin
  LTry := 0;
  repeat
    LBefore := TQuicSystemTime.MonotonicMicros;
    AWallMillis := TQuicSystemTime.UtcUnixMillis;
    LAfter := TQuicSystemTime.MonotonicMicros;
    Inc(LTry);
    Result := LAfter - LBefore <= BracketMicros;
  until Result or (LTry >= BracketTries);
  AMonoMicros := LBefore + (LAfter - LBefore) div 2;
end;

procedure TTestQuicSystemTime.TestSourcesResolveAndNameTheExpectedPrimitive;
begin
  CheckEquals(ExpectedSource, TQuicSystemTime.MonotonicSourceName,
    'the monotonic clock uses the intended OS primitive');
  CheckTrue(TQuicSystemTime.MonotonicMicros >= 0, 'the monotonic source resolves');
  CheckTrue(TQuicSystemTime.UtcUnixMillis > UnixEpochMagnitudeMs, 'the UTC source resolves');
end;

procedure TTestQuicSystemTime.TestMonotonicNeverDecreases;
var
  LI: Int32;
  LPrevious, LCurrent: Int64;
begin
  LPrevious := TQuicSystemTime.MonotonicMicros;
  for LI := 1 to ReadingCount do
  begin
    LCurrent := TQuicSystemTime.MonotonicMicros;
    CheckTrue(LCurrent >= LPrevious, 'reading ' + IntToStr(LI) + ' did not go backwards');
    LPrevious := LCurrent;
  end;
end;

procedure TTestQuicSystemTime.TestMonotonicResolvesBelowAMillisecond;
var
  LWallStart, LPrevious, LCurrent, LSmallest: Int64;
  LReadings: Int32;
begin
  LSmallest := High(Int64);
  LReadings := 0;
  LWallStart := TQuicSystemTime.UtcUnixMillis;
  LPrevious := TQuicSystemTime.MonotonicMicros;
  // a step below a millisecond ends the spin; a late thread only delays that step
  repeat
    LCurrent := TQuicSystemTime.MonotonicMicros;
    Inc(LReadings);
    if (LCurrent > LPrevious) and (LCurrent - LPrevious < LSmallest) then
      LSmallest := LCurrent - LPrevious;
    LPrevious := LCurrent;
  until (LSmallest < MicrosPerMilli) or ((LReadings >= MinimumReadings) and
    (Abs(TQuicSystemTime.UtcUnixMillis - LWallStart) >= SpinCeilingMs));
  CheckTrue(LSmallest < MicrosPerMilli, 'the smallest step is below a millisecond');
end;

procedure TTestQuicSystemTime.TestMonotonicAdvancesInStepWithTheWallClock;
var
  LWallStart, LWallEnd, LWallDelta, LMonoStart, LMonoEnd, LMonoDelta: Int64;
  LAttempt: Int32;
  LAgree, LAdvanced, LPaired: Boolean;
begin
  LAgree := False;
  LAdvanced := False;
  LPaired := False;
  LAttempt := 0;
  // the system may step the wall clock while the test runs (a time sync): that spoils the
  // measurement it falls in, while clocks that run at different rates spoil every one
  while (not LAgree) and (LAttempt < MeasurementAttempts) do
  begin
    Inc(LAttempt);
    LPaired := ReadPairedClocks(LMonoStart, LWallStart);
    // a since-boot reading differs from the wall clock by the time of boot, however long the
    // uptime
    CheckTrue(Abs(LWallStart - LMonoStart div MicrosPerMilli) > OriginToleranceMs,
      'the monotonic origin is not the Unix epoch');
    // a bounded spin, so no Sleep is needed
    repeat
      LMonoDelta := TQuicSystemTime.MonotonicMicros - LMonoStart;
      LWallDelta := TQuicSystemTime.UtcUnixMillis - LWallStart;
    until (LMonoDelta >= SpinTargetMicros) or (Abs(LWallDelta) >= SpinCeilingMs);
    LAdvanced := LMonoDelta >= SpinTargetMicros;
    // the end pair is read as the start pair was, so a preemption cannot skew either
    LPaired := ReadPairedClocks(LMonoEnd, LWallEnd) and LPaired;
    LMonoDelta := LMonoEnd - LMonoStart;
    LWallDelta := LWallEnd - LWallStart;
    // a pair that could not be bracketed spends the attempt
    LAgree := LPaired and LAdvanced and
      (Abs(LWallDelta - LMonoDelta div MicrosPerMilli) <= WallToleranceMs);
  end;
  CheckTrue(LAdvanced, 'the monotonic clock advanced');
  CheckTrue(LPaired, 'the readings were paired');
  CheckTrue(LAgree, 'the monotonic and wall clocks advance by the same amount');
end;

procedure TTestQuicSystemTime.TestUtcMatchesTheRuntimeLibrary;
var
  LLocalNow, LFromUtc: TDateTime;
  LMillis: Int64;
begin
  LLocalNow := Now;
  LMillis := TQuicSystemTime.UtcUnixMillis;
  LFromUtc := IncMilliSecond(UnixToDateTime(LMillis div MicrosPerMilli),
    LMillis mod MicrosPerMilli);
  // UTC to local has one answer in every zone, unlike local to UTC in a repeated DST hour
{$IFDEF FPC}
  LFromUtc := UniversalTimeToLocal(LFromUtc);
{$ELSE}
  LFromUtc := TTimeZone.Local.ToLocalTime(LFromUtc);
{$ENDIF FPC}
  CheckTrue(MilliSecondsBetween(LFromUtc, LLocalNow) <= UtcToleranceMs,
    'the OS UTC reading agrees with the runtime library local clock');
end;

procedure TTestQuicSystemTime.TestTheClockClassesReadTheSameSources;
var
  LWall: IQuicWallClock;
  LMonotonic: IQuicMonotonicClock;
  LBefore, LReading: Int64;
begin
  LWall := TQuicSystemWallClock.Create as IQuicWallClock;
  LMonotonic := TQuicSystemMonotonicClock.Create as IQuicMonotonicClock;
  LBefore := TQuicSystemTime.UtcUnixMillis;
  LReading := Int64(LWall.NowUnixMillis);
  CheckTrue((LReading >= LBefore) and (LReading - LBefore <= UtcToleranceMs),
    'the wall clock reads UtcUnixMillis');
  LBefore := TQuicSystemTime.MonotonicMicros;
  LReading := Int64(LMonotonic.Now);
  CheckTrue(LReading >= LBefore, 'the monotonic clock reads MonotonicMicros');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicSystemTime);
{$ELSE}
  RegisterTest(TTestQuicSystemTime.Suite);
{$ENDIF FPC}

end.
