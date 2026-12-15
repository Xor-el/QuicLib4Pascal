{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpTokenLog;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicTimeMath,
  QlpBinaryPrimitives,
  QlpITokenLog;

type
  /// <summary>
  /// A token log of two periods, each as long as a token lives, by the period in which a token
  /// expires. A period holds the nonces exactly, by 64 bits of each, until that would take too
  /// much memory, and then in a Bloom filter, which can only refuse more: a token is never taken
  /// twice, and rarely a fresh one is refused. Single-threaded.
  /// </summary>
  TTokenLog = class sealed(TInterfacedObject, ITokenLog)
  public const
    DefaultMaxBytes = Int64(10) * 1024 * 1024;
    DefaultExpectedPerPeriod = Int64(1000000);
    MinMaxBytes = Int64(64) * 1024;
    NonceLength = 16;
  strict private const
    InitialTableEntries = 16;
    // more probes would not be worth their cost
    MaxProbes = 64;
  strict private
  type
    // the nonces of one period: a table until it would outgrow its share, then a filter
    TPeriod = record
      Table: TArray<UInt64>;
      TableCount: Int32;
      Filter: TArray<UInt64>;
    end;
  var
    FPeriods: array[0..1] of TPeriod;
    // which of FPeriods is the first period
    FFirst: Int32;
    FFirstStart: UInt64;
    FFilterBytes, FMaxTableBytes, FAllocatedBytes, FPeakBytes: Int64;
    FProbes: Int32;
    class function Mix64(AValue: UInt64): UInt64; static;
    procedure Allocate(var ATable: TArray<UInt64>; AEntries: Int64);
    procedure Release(var ATable: TArray<UInt64>);
    procedure Clear(AIndex: Int32);
    function InFilter(const AFilter: TArray<UInt64>; AKey: UInt64): Boolean;
    procedure AddToFilter(const AFilter: TArray<UInt64>; AKey: UInt64);
    class function Place(const ATable: TArray<UInt64>; AKey: UInt64): Boolean; static;
    function Remember(AIndex: Int32; AKey: UInt64): Boolean;
    procedure Grow(AIndex: Int32);
    procedure Convert(AIndex: Int32);
  public
    /// <summary>At most AMaxBytes of memory, for about AExpectedPerPeriod tokens a period.
    /// Raises EQuicArgumentException for less than 64 KiB or less than 1.</summary>
    constructor Create(AMaxBytes, AExpectedPerPeriod: Int64);
    function CheckAndInsert(const ANonce: TBytes;
      AIssuedUnixMillis, ALifetimeMs: UInt64): Boolean;
    /// <summary>The bytes the tables and filters hold now.</summary>
    property AllocatedBytes: Int64 read FAllocatedBytes;
    /// <summary>The most AllocatedBytes has ever been.</summary>
    property PeakAllocatedBytes: Int64 read FPeakBytes;
  end;

  /// <summary>Makes token logs. Thread-safe.</summary>
  TTokenLogFactory = class sealed(TInterfacedObject, ITokenLogFactory)
  strict private
  var
    FMaxBytes, FExpectedPerPeriod: Int64;
  public
    /// <summary>10 MiB for 1,000,000 redemptions a period.</summary>
    constructor Create; overload;
    /// <summary>Raises EQuicArgumentException as TTokenLog does.</summary>
    constructor Create(AMaxBytes, AExpectedPerPeriod: Int64); overload;
    function CreateLog: ITokenLog;
  end;

implementation

resourcestring
  SBadLogSize = 'a token log takes at least 64 KiB';
  SBadExpected = 'a token log expects at least one token';

{ TTokenLog }

constructor TTokenLog.Create(AMaxBytes, AExpectedPerPeriod: Int64);
var
  LProbes: Double;
begin
  inherited Create;
  if AMaxBytes < MinMaxBytes then
    raise EQuicArgumentException.CreateRes(@SBadLogSize);
  if AExpectedPerPeriod < 1 then
    raise EQuicArgumentException.CreateRes(@SBadExpected);
  // the largest power of two within two fifths: two filters and a table being converted stay
  // within the whole
  FFilterBytes := 1;
  while FFilterBytes * 2 <= AMaxBytes div 5 * 2 do
    FFilterBytes := FFilterBytes * 2;
  FMaxTableBytes := FFilterBytes div 2;
  // the probe count that gives the fewest false positives, (m / n) ln 2
  LProbes := (Double(FFilterBytes) * 8 / Double(AExpectedPerPeriod)) * Ln(2);
  if LProbes >= MaxProbes then
    FProbes := MaxProbes
  else
    FProbes := Int32(Round(LProbes));
  if FProbes < 1 then
    FProbes := 1;
end;

class function TTokenLog.Mix64(AValue: UInt64): UInt64;
begin
  // the SplitMix64 finalizer
  AValue := (AValue xor (AValue shr 30)) * UInt64($BF58476D1CE4E5B9);
  AValue := (AValue xor (AValue shr 27)) * UInt64($94D049BB133111EB);
  Result := AValue xor (AValue shr 31);
end;

procedure TTokenLog.Allocate(var ATable: TArray<UInt64>; AEntries: Int64);
begin
  SetLength(ATable, Int32(AEntries));
  Inc(FAllocatedBytes, AEntries * SizeOf(UInt64));
  if FAllocatedBytes > FPeakBytes then
    FPeakBytes := FAllocatedBytes;
end;

procedure TTokenLog.Release(var ATable: TArray<UInt64>);
begin
  Dec(FAllocatedBytes, Int64(System.Length(ATable)) * SizeOf(UInt64));
  ATable := nil;
end;

procedure TTokenLog.Clear(AIndex: Int32);
begin
  Release(FPeriods[AIndex].Table);
  Release(FPeriods[AIndex].Filter);
  FPeriods[AIndex].TableCount := 0;
end;

function TTokenLog.InFilter(const AFilter: TArray<UInt64>; AKey: UInt64): Boolean;
var
  LMask, LIndex, LStep: UInt64;
  LI: Int32;
begin
  LMask := UInt64(System.Length(AFilter)) * 64 - 1;
  LIndex := AKey and LMask;
  // odd, so the probes cycle through every bit
  LStep := (Mix64(AKey) or 1) and LMask;
  for LI := 1 to FProbes do
  begin
    if (AFilter[Int32(LIndex shr 6)] and (UInt64(1) shl Int32(LIndex and 63))) = 0 then
      Exit(False);
    LIndex := (LIndex + LStep) and LMask;
  end;
  Result := True;
end;

procedure TTokenLog.AddToFilter(const AFilter: TArray<UInt64>; AKey: UInt64);
var
  LMask, LIndex, LStep: UInt64;
  LWord, LI: Int32;
begin
  LMask := UInt64(System.Length(AFilter)) * 64 - 1;
  LIndex := AKey and LMask;
  LStep := (Mix64(AKey) or 1) and LMask;
  for LI := 1 to FProbes do
  begin
    LWord := Int32(LIndex shr 6);
    AFilter[LWord] := AFilter[LWord] or (UInt64(1) shl Int32(LIndex and 63));
    LIndex := (LIndex + LStep) and LMask;
  end;
end;

class function TTokenLog.Place(const ATable: TArray<UInt64>; AKey: UInt64): Boolean;
var
  LIndex, LMask: Int32;
begin
  // the keys are bytes of authenticated random nonces, so their low bits spread them
  LMask := System.Length(ATable) - 1;
  LIndex := Int32(AKey and UInt64(LMask));
  while ATable[LIndex] <> 0 do
  begin
    if ATable[LIndex] = AKey then
      Exit(False);
    LIndex := (LIndex + 1) and LMask;
  end;
  ATable[LIndex] := AKey;
  Result := True;
end;

procedure TTokenLog.Grow(AIndex: Int32);
var
  LNew: TArray<UInt64>;
  LI: Int32;
begin
  LNew := nil;
  Allocate(LNew, Int64(2) * System.Length(FPeriods[AIndex].Table));
  for LI := 0 to System.Length(FPeriods[AIndex].Table) - 1 do
    if FPeriods[AIndex].Table[LI] <> 0 then
      Place(LNew, FPeriods[AIndex].Table[LI]);
  Release(FPeriods[AIndex].Table);
  FPeriods[AIndex].Table := LNew;
end;

procedure TTokenLog.Convert(AIndex: Int32);
var
  LI: Int32;
begin
  Allocate(FPeriods[AIndex].Filter, FFilterBytes div SizeOf(UInt64));
  for LI := 0 to System.Length(FPeriods[AIndex].Table) - 1 do
    if FPeriods[AIndex].Table[LI] <> 0 then
      AddToFilter(FPeriods[AIndex].Filter, FPeriods[AIndex].Table[LI]);
  Release(FPeriods[AIndex].Table);
  FPeriods[AIndex].TableCount := 0;
end;

function TTokenLog.Remember(AIndex: Int32; AKey: UInt64): Boolean;
var
  LEntries: Int64;
begin
  if FPeriods[AIndex].Filter = nil then
  begin
    if FPeriods[AIndex].Table = nil then
      Allocate(FPeriods[AIndex].Table, InitialTableEntries);
    LEntries := System.Length(FPeriods[AIndex].Table);
    // the table stays at most half full
    if Int64(FPeriods[AIndex].TableCount + 1) * 2 > LEntries then
    begin
      if LEntries * 2 * SizeOf(UInt64) <= FMaxTableBytes then
        Grow(AIndex)
      else
        Convert(AIndex);
    end;
  end;
  if FPeriods[AIndex].Filter = nil then
  begin
    Result := Place(FPeriods[AIndex].Table, AKey);
    if Result then
      Inc(FPeriods[AIndex].TableCount);
    Exit;
  end;
  Result := not InFilter(FPeriods[AIndex].Filter, AKey);
  if Result then
    AddToFilter(FPeriods[AIndex].Filter, AKey);
end;

function TTokenLog.CheckAndInsert(const ANonce: TBytes;
  AIssuedUnixMillis, ALifetimeMs: UInt64): Boolean;
var
  LExpiry, LForward, LKey: UInt64;
  LIndex: Int32;
begin
  if (System.Length(ANonce) <> NonceLength) or (ALifetimeMs = 0) then
    Exit(False);
  LExpiry := TQuicTimeMath.Add(AIssuedUnixMillis, ALifetimeMs);
  // before the first period: what was taken then is forgotten
  if LExpiry < FFirstStart then
    Exit(False);
  LForward := (LExpiry - FFirstStart) div ALifetimeMs;
  if LForward = 0 then
    LIndex := FFirst
  else if LForward = 1 then
    LIndex := 1 - FFirst
  else if LForward = 2 then
  begin
    // the second period becomes the first, and an empty one follows it
    Clear(FFirst);
    LIndex := FFirst;
    FFirst := 1 - FFirst;
    Inc(FFirstStart, ALifetimeMs);
  end
  else
  begin
    Clear(0);
    Clear(1);
    FFirstStart := LExpiry;
    LIndex := FFirst;
  end;
  // 64 bits of the nonce, which is random, name it; 0 marks a free slot
  LKey := TBinaryPrimitives.ReadUInt64LittleEndian(ANonce, 0);
  if LKey = 0 then
    LKey := 1;
  Result := Remember(LIndex, LKey);
end;

{ TTokenLogFactory }

constructor TTokenLogFactory.Create;
begin
  Create(TTokenLog.DefaultMaxBytes, TTokenLog.DefaultExpectedPerPeriod);
end;

constructor TTokenLogFactory.Create(AMaxBytes, AExpectedPerPeriod: Int64);
begin
  inherited Create;
  if AMaxBytes < TTokenLog.MinMaxBytes then
    raise EQuicArgumentException.CreateRes(@SBadLogSize);
  if AExpectedPerPeriod < 1 then
    raise EQuicArgumentException.CreateRes(@SBadExpected);
  FMaxBytes := AMaxBytes;
  FExpectedPerPeriod := AExpectedPerPeriod;
end;

function TTokenLogFactory.CreateLog: ITokenLog;
begin
  Result := TTokenLog.Create(FMaxBytes, FExpectedPerPeriod);
end;

end.
