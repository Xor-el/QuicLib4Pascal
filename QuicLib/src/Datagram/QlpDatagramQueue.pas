{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpDatagramQueue;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils;

type
  /// <summary>A first in, first out queue of datagrams (RFC 9221) bounded in charged bytes: each
  /// datagram is charged its length plus EntryCharge, so that empty ones count too.
  /// Single-threaded.</summary>
  TDatagramQueue = class sealed(TObject)
  public const
    EntryCharge = 64;
  strict private
  var
    // a ring, doubled when full
    FItems: TArray<TBytes>;
    FHead, FCount: Int32;
    FCharged, FLimit: Int64;
    procedure Grow;
    procedure Append(const AData: TBytes);
    procedure DropOldest;
  public
    constructor Create(ALimit: Int64);

    /// <summary>Whether a datagram of ALength bytes fits now.</summary>
    function Fits(ALength: Int32): Boolean;
    /// <summary>Takes AData itself; False, keeping nothing, when it does not fit.</summary>
    function TryPush(const AData: TBytes): Boolean;
    /// <summary>Drops the oldest datagrams until AData fits, then takes it; False, dropping
    /// nothing, only when AData alone exceeds the limit. ADropped counts the datagrams
    /// dropped.</summary>
    function PushDroppingOldest(const AData: TBytes; out ADropped: Int32): Boolean;
    /// <summary>Changes the limit. The datagrams held stay, even above a lowered limit, which
    /// takes effect at the next push: PushDroppingOldest then drops the oldest until the new
    /// datagram fits.</summary>
    procedure SetLimit(ALimit: Int64);
    /// <summary>The oldest datagram, left in place.</summary>
    function TryPeek(out AData: TBytes): Boolean;
    function TryPop(out AData: TBytes): Boolean;
    /// <summary>Drops every datagram longer than AMaxLength, keeping the order of the
    /// rest.</summary>
    procedure DropLongerThan(AMaxLength: Int32);
    procedure Clear;
    function Count: Int32;
  end;

implementation

{ TDatagramQueue }

constructor TDatagramQueue.Create(ALimit: Int64);
begin
  inherited Create;
  FLimit := ALimit;
end;

procedure TDatagramQueue.SetLimit(ALimit: Int64);
begin
  FLimit := ALimit;
end;

function TDatagramQueue.Fits(ALength: Int32): Boolean;
begin
  Result := FCharged + ALength + EntryCharge <= FLimit;
end;

procedure TDatagramQueue.Grow;
var
  LItems: TArray<TBytes>;
  LI, LCapacity: Int32;
begin
  LCapacity := System.Length(FItems);
  LItems := nil;
  SetLength(LItems, 2 * LCapacity + 8);
  for LI := 0 to FCount - 1 do
    LItems[LI] := FItems[(FHead + LI) mod LCapacity];
  FItems := LItems;
  FHead := 0;
end;

procedure TDatagramQueue.Append(const AData: TBytes);
begin
  if FCount = System.Length(FItems) then
    Grow;
  FItems[(FHead + FCount) mod System.Length(FItems)] := AData;
  Inc(FCount);
  Inc(FCharged, System.Length(AData) + EntryCharge);
end;

procedure TDatagramQueue.DropOldest;
begin
  Dec(FCharged, System.Length(FItems[FHead]) + EntryCharge);
  FItems[FHead] := nil;
  FHead := (FHead + 1) mod System.Length(FItems);
  Dec(FCount);
end;

function TDatagramQueue.TryPush(const AData: TBytes): Boolean;
begin
  Result := Fits(System.Length(AData));
  if Result then
    Append(AData);
end;

function TDatagramQueue.PushDroppingOldest(const AData: TBytes;
  out ADropped: Int32): Boolean;
begin
  ADropped := 0;
  Result := System.Length(AData) + EntryCharge <= FLimit;
  if not Result then
    Exit;
  while not Fits(System.Length(AData)) do
  begin
    DropOldest;
    Inc(ADropped);
  end;
  Append(AData);
end;

function TDatagramQueue.TryPeek(out AData: TBytes): Boolean;
begin
  Result := FCount > 0;
  if Result then
    AData := FItems[FHead]
  else
    AData := nil;
end;

function TDatagramQueue.TryPop(out AData: TBytes): Boolean;
begin
  Result := TryPeek(AData);
  if Result then
    DropOldest;
end;

procedure TDatagramQueue.DropLongerThan(AMaxLength: Int32);
var
  LKept: TArray<TBytes>;
  LI, LCapacity, LCount: Int32;
begin
  LCapacity := System.Length(FItems);
  LKept := nil;
  SetLength(LKept, LCapacity);
  LCount := 0;
  FCharged := 0;
  for LI := 0 to FCount - 1 do
    if System.Length(FItems[(FHead + LI) mod LCapacity]) <= AMaxLength then
    begin
      LKept[LCount] := FItems[(FHead + LI) mod LCapacity];
      Inc(FCharged, System.Length(LKept[LCount]) + EntryCharge);
      Inc(LCount);
    end;
  FItems := LKept;
  FHead := 0;
  FCount := LCount;
end;

procedure TDatagramQueue.Clear;
begin
  FItems := nil;
  FHead := 0;
  FCount := 0;
  FCharged := 0;
end;

function TDatagramQueue.Count: Int32;
begin
  Result := FCount;
end;

end.
