{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit SupportQuicAllocationCounter;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

uses
  SysUtils;

type
  /// <summary>
  /// Counts the allocation calls (GetMem, AllocMem, ReallocMem) the measuring thread makes
  /// between Start and Stop, through a chaining memory manager installed for that span only.
  /// Allocations that bypass the Pascal memory manager are not seen.
  /// </summary>
  TSupportQuicAllocationCounter = class sealed(TObject)
  strict private
    class var
      FPrevious: {$IFDEF FPC}TMemoryManager{$ELSE}TMemoryManagerEx{$ENDIF};
      FCount: Int64;
    class threadvar
      FMeasuring: Boolean;
{$IFDEF FPC}
    class function CountingGetMem(ASize: PtrUInt): Pointer; static;
    class function CountingAllocMem(ASize: PtrUInt): Pointer; static;
    class function CountingReallocMem(var APointer: Pointer; ASize: PtrUInt): Pointer; static;
{$ELSE}
    class function CountingGetMem(ASize: NativeInt): Pointer; static;
    class function CountingAllocMem(ASize: NativeInt): Pointer; static;
    class function CountingReallocMem(APointer: Pointer; ASize: NativeInt): Pointer; static;
{$ENDIF FPC}
  public
    class procedure Start; static;
    /// <summary>Restores the previous manager and returns the number of calls
    /// counted.</summary>
    class function Stop: Int64; static;
  end;

  /// <summary>
  /// Notes what a watched block holds at the moment it is handed back to the memory manager,
  /// before the manager can reuse or overwrite it. One block at a time, on the watching thread.
  /// </summary>
  TSupportQuicReleaseProbe = class sealed(TObject)
  strict private
    class var
      FPrevious: {$IFDEF FPC}TMemoryManager{$ELSE}TMemoryManagerEx{$ENDIF};
      FTarget: Pointer;
      FContent: TBytes;
      FReleased: Boolean;
    class procedure Note(APointer: Pointer); static;
{$IFDEF FPC}
    class function ProbeFreeMem(APointer: Pointer): PtrUInt; static;
    class function ProbeFreeMemSize(APointer: Pointer; ASize: PtrUInt): PtrUInt; static;
{$ELSE}
    class function ProbeFreeMem(APointer: Pointer): Integer; static;
{$ENDIF FPC}
  public
    class procedure Watch(APointer: Pointer; ALength: Int32); static;
    /// <summary>Stops watching. True when the block was released, with what it then
    /// held.</summary>
    class function Released(out AContent: TBytes): Boolean; static;
  end;

implementation

{ TSupportQuicAllocationCounter }

{$IFDEF FPC}

class function TSupportQuicAllocationCounter.CountingGetMem(ASize: PtrUInt): Pointer;
begin
  if FMeasuring then
    Inc(FCount);
  Result := FPrevious.GetMem(ASize);
end;

class function TSupportQuicAllocationCounter.CountingAllocMem(ASize: PtrUInt): Pointer;
begin
  if FMeasuring then
    Inc(FCount);
  Result := FPrevious.AllocMem(ASize);
end;

class function TSupportQuicAllocationCounter.CountingReallocMem(var APointer: Pointer;
  ASize: PtrUInt): Pointer;
begin
  if FMeasuring then
    Inc(FCount);
  Result := FPrevious.ReAllocMem(APointer, ASize);
end;

{$ELSE}

class function TSupportQuicAllocationCounter.CountingGetMem(ASize: NativeInt): Pointer;
begin
  if FMeasuring then
    Inc(FCount);
  Result := FPrevious.GetMem(ASize);
end;

class function TSupportQuicAllocationCounter.CountingAllocMem(ASize: NativeInt): Pointer;
begin
  if FMeasuring then
    Inc(FCount);
  Result := FPrevious.AllocMem(ASize);
end;

class function TSupportQuicAllocationCounter.CountingReallocMem(APointer: Pointer;
  ASize: NativeInt): Pointer;
begin
  if FMeasuring then
    Inc(FCount);
  Result := FPrevious.ReallocMem(APointer, ASize);
end;

{$ENDIF FPC}

class procedure TSupportQuicAllocationCounter.Start;
var
  LCounting: {$IFDEF FPC}TMemoryManager{$ELSE}TMemoryManagerEx{$ENDIF};
begin
  GetMemoryManager(FPrevious);
  LCounting := FPrevious;
  LCounting.GetMem := CountingGetMem;
  LCounting.AllocMem := CountingAllocMem;
  LCounting.ReallocMem := CountingReallocMem;
  FCount := 0;
  SetMemoryManager(LCounting);
  FMeasuring := True;
end;

class function TSupportQuicAllocationCounter.Stop: Int64;
begin
  FMeasuring := False;
  SetMemoryManager(FPrevious);
  Result := FCount;
end;

{ TSupportQuicReleaseProbe }

class procedure TSupportQuicReleaseProbe.Note(APointer: Pointer);
begin
  if (APointer <> FTarget) or FReleased or (APointer = nil) then
    Exit;
  Move(APointer^, FContent[0], System.Length(FContent));
  FReleased := True;
end;

{$IFDEF FPC}

class function TSupportQuicReleaseProbe.ProbeFreeMem(APointer: Pointer): PtrUInt;
begin
  Note(APointer);
  Result := FPrevious.FreeMem(APointer);
end;

class function TSupportQuicReleaseProbe.ProbeFreeMemSize(APointer: Pointer;
  ASize: PtrUInt): PtrUInt;
begin
  Note(APointer);
  Result := FPrevious.FreeMemSize(APointer, ASize);
end;

{$ELSE}

class function TSupportQuicReleaseProbe.ProbeFreeMem(APointer: Pointer): Integer;
begin
  Note(APointer);
  Result := FPrevious.FreeMem(APointer);
end;

{$ENDIF FPC}

class procedure TSupportQuicReleaseProbe.Watch(APointer: Pointer; ALength: Int32);
var
  LProbing: {$IFDEF FPC}TMemoryManager{$ELSE}TMemoryManagerEx{$ENDIF};
begin
  // allocated before the hooks are in, and filled with what a wiped block must not show
  FContent := nil;
  SetLength(FContent, ALength);
  FillChar(FContent[0], ALength, $FF);
  FTarget := APointer;
  FReleased := False;
  GetMemoryManager(FPrevious);
  LProbing := FPrevious;
  LProbing.FreeMem := ProbeFreeMem;
{$IFDEF FPC}
  LProbing.FreeMemSize := ProbeFreeMemSize;
{$ENDIF FPC}
  SetMemoryManager(LProbing);
end;

class function TSupportQuicReleaseProbe.Released(out AContent: TBytes): Boolean;
begin
  SetMemoryManager(FPrevious);
  FTarget := nil;
  AContent := FContent;
  Result := FReleased;
end;

end.
