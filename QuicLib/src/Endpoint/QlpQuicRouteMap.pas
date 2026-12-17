{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicRouteMap;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpBinaryPrimitives,
  QlpIQuicCryptoProvider,
  QlpUInt64Map,
  QlpArrayUtilities;

type
  /// <summary>
  /// Objects found by a short byte string, such as a connection ID, which a peer may choose:
  /// the keys are spread by a randomly keyed universal hash, so that they cannot be made to
  /// collide. The objects are not owned. Single-threaded.
  /// </summary>
  TQuicRouteMap<T: class> = class sealed(TObject)
  public const
    /// <summary>The longest key.</summary>
    MaxKeyLength = 32;
  strict private
  type
    TNode = class sealed(TObject)
    public
      Key: TBytes;
      Value: T;
      Next: TNode;
      destructor Destroy; override;
    end;
  const
    // one multiplier for each 32-bit word of a key, one for its length and one added
    MultiplierCount = MaxKeyLength div 4 + 2;
  var
    FMap: TUInt64Map<TNode>;
    FMultipliers: array[0..MultiplierCount - 1] of UInt64;
    FCount: Int32;
    function Hash(const AData: TBytes; AOffset, ALength: Int32): UInt64;
    function FindNode(const AData: TBytes; AOffset, ALength: Int32; AHash: UInt64): TNode;
  public
    constructor Create(const ARandom: IQuicRandom);
    destructor Destroy; override;
    /// <summary>Puts AValue under AKey, in place of any value under it. Raises
    /// EQuicArgumentException for a key longer than 32 bytes.</summary>
    procedure Put(const AKey: TBytes; AValue: T);
    /// <summary>The value under AData[AOffset .. AOffset + ALength), or nil.</summary>
    function Find(const AData: TBytes; AOffset, ALength: Int32): T;
    procedure Remove(const AKey: TBytes);
    property Count: Int32 read FCount;
  end;

resourcestring
  SQuicRouteKeyTooLong = 'a route key is at most 32 bytes';

implementation

{ TQuicRouteMap<T>.TNode }

destructor TQuicRouteMap<T>.TNode.Destroy;
begin
  Next.Free;
  inherited Destroy;
end;

{ TQuicRouteMap<T> }

constructor TQuicRouteMap<T>.Create(const ARandom: IQuicRandom);
var
  LBytes: TBytes;
  LI: Int32;
begin
  inherited Create;
  LBytes := nil;
  SetLength(LBytes, 8 * (MultiplierCount + 1));
  ARandom.Fill(LBytes, 0, System.Length(LBytes));
  for LI := 0 to MultiplierCount - 1 do
    FMultipliers[LI] := TBinaryPrimitives.ReadUInt64LittleEndian(LBytes, 8 * LI);
  FMap := TUInt64Map<TNode>.Create(
    TBinaryPrimitives.ReadUInt64LittleEndian(LBytes, 8 * MultiplierCount));
end;

destructor TQuicRouteMap<T>.Destroy;
begin
  FMap.Free;
  inherited Destroy;
end;

function TQuicRouteMap<T>.Hash(const AData: TBytes; AOffset, ALength: Int32): UInt64;
var
  LWord: UInt32;
  LI, LJ, LLeft: Int32;
begin
  // multiply-shift over the words: the high half is strongly universal
  Result := FMultipliers[0] + UInt64(ALength) * FMultipliers[1];
  LI := 0;
  while 4 * LI < ALength do
  begin
    LWord := 0;
    LLeft := ALength - 4 * LI;
    if LLeft > 4 then
      LLeft := 4;
    for LJ := 0 to LLeft - 1 do
      LWord := LWord or (UInt32(AData[AOffset + 4 * LI + LJ]) shl (8 * LJ));
    Result := Result + UInt64(LWord) * FMultipliers[LI + 2];
    Inc(LI);
  end;
  Result := Result shr 32;
end;

function TQuicRouteMap<T>.FindNode(const AData: TBytes; AOffset, ALength: Int32;
  AHash: UInt64): TNode;
begin
  Result := FMap.Find(AHash);
  while (Result <> nil) and
    not TArrayUtilities.AreEqual(AData, AOffset, ALength, Result.Key) do
    Result := Result.Next;
end;

function TQuicRouteMap<T>.Find(const AData: TBytes; AOffset, ALength: Int32): T;
var
  LNode: TNode;
begin
  Result := nil;
  if ALength > MaxKeyLength then
    Exit;
  LNode := FindNode(AData, AOffset, ALength, Hash(AData, AOffset, ALength));
  if LNode <> nil then
    Result := LNode.Value;
end;

procedure TQuicRouteMap<T>.Put(const AKey: TBytes; AValue: T);
var
  LNode, LHead: TNode;
  LHash: UInt64;
begin
  if System.Length(AKey) > MaxKeyLength then
    raise EQuicArgumentException.CreateRes(@SQuicRouteKeyTooLong);
  LHash := Hash(AKey, 0, System.Length(AKey));
  LNode := FindNode(AKey, 0, System.Length(AKey), LHash);
  if LNode <> nil then
  begin
    LNode.Value := AValue;
    Exit;
  end;
  LNode := TNode.Create;
  LNode.Key := System.Copy(AKey);
  LNode.Value := AValue;
  LHead := FMap.Find(LHash);
  if LHead <> nil then
  begin
    // behind the head, which stays in the map
    LNode.Next := LHead.Next;
    LHead.Next := LNode;
  end
  else
    FMap.Add(LHash, LNode);
  Inc(FCount);
end;

procedure TQuicRouteMap<T>.Remove(const AKey: TBytes);
var
  LNode, LPrevious: TNode;
  LHash: UInt64;
begin
  if System.Length(AKey) > MaxKeyLength then
    Exit;
  LHash := Hash(AKey, 0, System.Length(AKey));
  LPrevious := nil;
  LNode := FMap.Find(LHash);
  while (LNode <> nil) and
    not TArrayUtilities.AreEqual(AKey, 0, System.Length(AKey), LNode.Key) do
  begin
    LPrevious := LNode;
    LNode := LNode.Next;
  end;
  if LNode = nil then
    Exit;
  if LPrevious <> nil then
    LPrevious.Next := LNode.Next
  else
  begin
    FMap.Remove(LHash);
    if LNode.Next <> nil then
      FMap.Add(LHash, LNode.Next);
  end;
  LNode.Next := nil;
  LNode.Free;
  Dec(FCount);
end;

end.
