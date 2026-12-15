{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpSpanSet;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils;

type
  /// <summary>
  /// A set of integers kept as spans from Start up to Finish, ascending, apart and not touching.
  /// Adding or removing at either end is cheap; in the middle it moves up to half the spans.
  /// Single-threaded.
  /// </summary>
  TSpanSet = class sealed(TObject)
  strict private
  type
    TSpan = record
      Start, Finish: Int64;
    end;
  var
    FSpans: TArray<TSpan>;
    // the spans are FSpans[FHead .. FHead + FCount)
    FHead, FCount: Int32;
    function FirstEndingAfter(AValue: Int64): Int32;
    procedure InsertAt(AIndex: Int32; AStart, AFinish: Int64);
    procedure DeleteAt(AIndex, ACount: Int32);
  public
    /// <summary>Adds the values from AStart up to AFinish.</summary>
    procedure Add(AStart, AFinish: Int64);
    /// <summary>Takes the values from AStart up to AFinish out.</summary>
    procedure Remove(AStart, AFinish: Int64);
    /// <summary>The first span holding a value at AValue or above. False when there is
    /// none.</summary>
    function TryNext(AValue: Int64; out AStart, AFinish: Int64): Boolean;
    function Contains(AValue: Int64): Boolean;
    procedure Clear;
    /// <summary>The number of spans.</summary>
    property Count: Int32 read FCount;
  end;

implementation

{ TSpanSet }

function TSpanSet.FirstEndingAfter(AValue: Int64): Int32;
var
  LLow, LHigh, LMiddle: Int32;
begin
  LLow := 0;
  LHigh := FCount;
  while LLow < LHigh do
  begin
    LMiddle := LLow + (LHigh - LLow) div 2;
    if FSpans[FHead + LMiddle].Finish > AValue then
      LHigh := LMiddle
    else
      LLow := LMiddle + 1;
  end;
  Result := LLow;
end;

procedure TSpanSet.InsertAt(AIndex: Int32; AStart, AFinish: Int64);
begin
  // the shorter side moves, as one block: a span holds no managed field
  if (FHead > 0) and (AIndex < FCount - AIndex) then
  begin
    if AIndex > 0 then
      Move(FSpans[FHead], FSpans[FHead - 1], AIndex * SizeOf(TSpan));
    Dec(FHead);
  end
  else
  begin
    if FHead + FCount = System.Length(FSpans) then
    begin
      if FHead > FCount then
      begin
        if FCount > 0 then
          Move(FSpans[FHead], FSpans[0], FCount * SizeOf(TSpan));
        FHead := 0;
      end
      else
        SetLength(FSpans, 2 * System.Length(FSpans) + 4);
    end;
    if AIndex < FCount then
      Move(FSpans[FHead + AIndex], FSpans[FHead + AIndex + 1],
        (FCount - AIndex) * SizeOf(TSpan));
  end;
  FSpans[FHead + AIndex].Start := AStart;
  FSpans[FHead + AIndex].Finish := AFinish;
  Inc(FCount);
end;

procedure TSpanSet.DeleteAt(AIndex, ACount: Int32);
begin
  if AIndex < FCount - AIndex - ACount then
  begin
    if AIndex > 0 then
      Move(FSpans[FHead], FSpans[FHead + ACount], AIndex * SizeOf(TSpan));
    Inc(FHead, ACount);
  end
  else if AIndex + ACount < FCount then
    Move(FSpans[FHead + AIndex + ACount], FSpans[FHead + AIndex],
      (FCount - AIndex - ACount) * SizeOf(TSpan));
  Dec(FCount, ACount);
  if FCount = 0 then
    FHead := 0;
end;

procedure TSpanSet.Add(AStart, AFinish: Int64);
var
  LFirst, LNext: Int32;
begin
  if AStart >= AFinish then
    Exit;
  // a span that only touches is swallowed too
  LFirst := FirstEndingAfter(AStart - 1);
  LNext := LFirst;
  while (LNext < FCount) and (FSpans[FHead + LNext].Start <= AFinish) do
  begin
    if FSpans[FHead + LNext].Start < AStart then
      AStart := FSpans[FHead + LNext].Start;
    if FSpans[FHead + LNext].Finish > AFinish then
      AFinish := FSpans[FHead + LNext].Finish;
    Inc(LNext);
  end;
  if LNext = LFirst then
  begin
    InsertAt(LFirst, AStart, AFinish);
    Exit;
  end;
  FSpans[FHead + LFirst].Start := AStart;
  FSpans[FHead + LFirst].Finish := AFinish;
  if LNext - LFirst > 1 then
    DeleteAt(LFirst + 1, LNext - LFirst - 1);
end;

procedure TSpanSet.Remove(AStart, AFinish: Int64);
var
  LIndex, LCovered: Int32;
  LEnd: Int64;
begin
  if AStart >= AFinish then
    Exit;
  LIndex := FirstEndingAfter(AStart);
  if (LIndex >= FCount) or (FSpans[FHead + LIndex].Start >= AFinish) then
    Exit;
  if FSpans[FHead + LIndex].Start < AStart then
  begin
    LEnd := FSpans[FHead + LIndex].Finish;
    FSpans[FHead + LIndex].Finish := AStart;
    // the middle of one span is cut out
    if LEnd > AFinish then
    begin
      InsertAt(LIndex + 1, AFinish, LEnd);
      Exit;
    end;
    Inc(LIndex);
  end;
  LCovered := 0;
  while (LIndex + LCovered < FCount) and
    (FSpans[FHead + LIndex + LCovered].Finish <= AFinish) do
    Inc(LCovered);
  if LCovered > 0 then
    DeleteAt(LIndex, LCovered);
  if (LIndex < FCount) and (FSpans[FHead + LIndex].Start < AFinish) then
    FSpans[FHead + LIndex].Start := AFinish;
end;

function TSpanSet.TryNext(AValue: Int64; out AStart, AFinish: Int64): Boolean;
var
  LIndex: Int32;
begin
  AStart := 0;
  AFinish := 0;
  LIndex := FirstEndingAfter(AValue);
  Result := LIndex < FCount;
  if not Result then
    Exit;
  AStart := FSpans[FHead + LIndex].Start;
  AFinish := FSpans[FHead + LIndex].Finish;
end;

function TSpanSet.Contains(AValue: Int64): Boolean;
var
  LIndex: Int32;
begin
  LIndex := FirstEndingAfter(AValue);
  Result := (LIndex < FCount) and (FSpans[FHead + LIndex].Start <= AValue);
end;

procedure TSpanSet.Clear;
begin
  FHead := 0;
  FCount := 0;
end;

end.
