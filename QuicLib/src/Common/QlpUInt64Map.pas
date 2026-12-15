{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpUInt64Map;

{$I ..\Include\QuicLib.inc}

interface

type
  /// <summary>
  /// Objects held by a UInt64 key, in an open-addressed table whose size follows their number.
  /// Where a key goes depends on the salt, so that whoever chooses keys without knowing it cannot
  /// make them collide. Destroying the map frees the objects; Remove leaves them to the caller.
  /// Single-threaded.
  /// </summary>
  TUInt64Map<T: class> = class sealed(TObject)
  strict private
  var
    FKeys: TArray<UInt64>;
    // nil marks a free slot
    FValues: TArray<T>;
    FSalt: UInt64;
    FCount, FShift: Int32;
    function Home(AKey: UInt64): Int32;
    procedure Grow;
    procedure Place(AKey: UInt64; AValue: T);
  public
    constructor Create(ASalt: UInt64);
    destructor Destroy; override;
    /// <summary>Takes AValue, not nil, under a key not yet held.</summary>
    procedure Add(AKey: UInt64; AValue: T);
    /// <summary>nil when the key is not held.</summary>
    function Find(AKey: UInt64): T;
    procedure Remove(AKey: UInt64);
    /// <summary>The objects held.</summary>
    property Count: Int32 read FCount;
  end;

implementation

{ TUInt64Map }

constructor TUInt64Map<T>.Create(ASalt: UInt64);
begin
  inherited Create;
  FSalt := ASalt;
  SetLength(FKeys, 16);
  SetLength(FValues, 16);
  FShift := 60;
end;

destructor TUInt64Map<T>.Destroy;
var
  LI: Int32;
begin
  for LI := 0 to Length(FValues) - 1 do
    FValues[LI].Free;
  inherited Destroy;
end;

function TUInt64Map<T>.Home(AKey: UInt64): Int32;
var
  LMixed: UInt64;
begin
  // not linear in the key, so that the salt does more than turn the table round
  LMixed := AKey xor FSalt;
  LMixed := (LMixed xor (LMixed shr 30)) * UInt64($BF58476D1CE4E5B9);
  LMixed := (LMixed xor (LMixed shr 27)) * UInt64($94D049BB133111EB);
  Result := Int32((LMixed xor (LMixed shr 31)) shr FShift);
end;

procedure TUInt64Map<T>.Place(AKey: UInt64; AValue: T);
var
  LAt: Int32;
begin
  LAt := Home(AKey);
  while FValues[LAt] <> nil do
    LAt := (LAt + 1) and (Length(FValues) - 1);
  FKeys[LAt] := AKey;
  FValues[LAt] := AValue;
end;

procedure TUInt64Map<T>.Grow;
var
  LKeys: TArray<UInt64>;
  LValues: TArray<T>;
  LI: Int32;
begin
  LKeys := FKeys;
  LValues := FValues;
  FKeys := nil;
  FValues := nil;
  SetLength(FKeys, 2 * Length(LKeys));
  SetLength(FValues, 2 * Length(LValues));
  Dec(FShift);
  for LI := 0 to Length(LValues) - 1 do
    if LValues[LI] <> nil then
      Place(LKeys[LI], LValues[LI]);
end;

procedure TUInt64Map<T>.Add(AKey: UInt64; AValue: T);
begin
  // at most half full
  if 2 * (FCount + 1) > Length(FValues) then
    Grow;
  Place(AKey, AValue);
  Inc(FCount);
end;

function TUInt64Map<T>.Find(AKey: UInt64): T;
var
  LAt: Int32;
begin
  LAt := Home(AKey);
  while FValues[LAt] <> nil do
  begin
    if FKeys[LAt] = AKey then
      Exit(FValues[LAt]);
    LAt := (LAt + 1) and (Length(FValues) - 1);
  end;
  Result := nil;
end;

procedure TUInt64Map<T>.Remove(AKey: UInt64);
var
  LHole, LAt, LHome, LMask: Int32;
begin
  LMask := Length(FValues) - 1;
  LHole := Home(AKey);
  while (FValues[LHole] <> nil) and (FKeys[LHole] <> AKey) do
    LHole := (LHole + 1) and LMask;
  if FValues[LHole] = nil then
    Exit;
  // move back what probed past the hole
  LAt := LHole;
  while True do
  begin
    LAt := (LAt + 1) and LMask;
    if FValues[LAt] = nil then
      Break;
    LHome := Home(FKeys[LAt]);
    if ((LAt - LHome) and LMask) >= ((LAt - LHole) and LMask) then
    begin
      FKeys[LHole] := FKeys[LAt];
      FValues[LHole] := FValues[LAt];
      LHole := LAt;
    end;
  end;
  FValues[LHole] := nil;
  Dec(FCount);
end;

end.
