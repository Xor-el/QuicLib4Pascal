{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicSpanSetTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

uses
  SysUtils,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpSpanSet,
  QuicLibTestBase;

type
  TTestQuicSpanSet = class(TQuicLibTestCaseBase)
  strict private
  var
    FSet: TSpanSet;
    function Describe: string;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestSpansThatTouchBecomeOne;
    procedure TestAnOverlapSwallowsEverySpanItMeets;
    procedure TestRemovingTheMiddleSplits;
    procedure TestRemovingAcrossSpans;
    procedure TestTheNextSpanFromAValue;
    procedure TestAgainstAModel;
  end;

implementation

{ TTestQuicSpanSet }

procedure TTestQuicSpanSet.SetUp;
begin
  inherited SetUp;
  FSet := TSpanSet.Create;
end;

procedure TTestQuicSpanSet.TearDown;
begin
  FreeAndNil(FSet);
  inherited TearDown;
end;

function TTestQuicSpanSet.Describe: string;
var
  LAt, LStart, LFinish: Int64;
begin
  Result := '';
  LAt := 0;
  while FSet.TryNext(LAt, LStart, LFinish) do
  begin
    Result := Result + Format('[%d,%d)', [LStart, LFinish]);
    LAt := LFinish;
  end;
end;

procedure TTestQuicSpanSet.TestSpansThatTouchBecomeOne;
begin
  FSet.Add(10, 20);
  FSet.Add(30, 40);
  FSet.Add(20, 30);
  CheckEquals('[10,40)', Describe);
  CheckEquals(1, FSet.Count);
end;

procedure TTestQuicSpanSet.TestAnOverlapSwallowsEverySpanItMeets;
begin
  FSet.Add(10, 20);
  FSet.Add(30, 40);
  FSet.Add(50, 60);
  FSet.Add(0, 5);
  FSet.Add(15, 55);
  CheckEquals('[0,5)[10,60)', Describe);
end;

procedure TTestQuicSpanSet.TestRemovingTheMiddleSplits;
begin
  FSet.Add(10, 40);
  FSet.Remove(20, 30);
  CheckEquals('[10,20)[30,40)', Describe);
  CheckTrue(FSet.Contains(19));
  CheckFalse(FSet.Contains(20));
  CheckTrue(FSet.Contains(30));
  CheckFalse(FSet.Contains(40));
end;

procedure TTestQuicSpanSet.TestRemovingAcrossSpans;
begin
  FSet.Add(10, 20);
  FSet.Add(30, 40);
  FSet.Add(50, 60);
  FSet.Remove(15, 55);
  CheckEquals('[10,15)[55,60)', Describe);
  FSet.Remove(0, 100);
  CheckEquals(0, FSet.Count);
end;

procedure TTestQuicSpanSet.TestTheNextSpanFromAValue;
var
  LStart, LFinish: Int64;
begin
  FSet.Add(10, 20);
  FSet.Add(30, 40);
  CheckTrue(FSet.TryNext(20, LStart, LFinish));
  CheckEquals(30, LStart);
  CheckTrue(FSet.TryNext(19, LStart, LFinish));
  CheckEquals(10, LStart);
  CheckFalse(FSet.TryNext(40, LStart, LFinish));
end;

procedure TTestQuicSpanSet.TestAgainstAModel;
const
  Size = 200;
var
  LModel: array[0..Size - 1] of Boolean;
  LStep, LStart, LFinish, LI, LSpans: Int32;
  LAdd: Boolean;
begin
  RandSeed := 20260401;
  FillChar(LModel, SizeOf(LModel), 0);
  for LStep := 0 to 5000 do
  begin
    LStart := Random(Size);
    LFinish := LStart + Random(12);
    if LFinish > Size then
      LFinish := Size;
    // adds mostly near the end and removes near the start use both ways of moving
    LAdd := Random(2) = 0;
    if LAdd then
      FSet.Add(LStart, LFinish)
    else
      FSet.Remove(LStart, LFinish);
    for LI := LStart to LFinish - 1 do
      LModel[LI] := LAdd;
    LSpans := 0;
    for LI := 0 to Size - 1 do
    begin
      CheckTrue(LModel[LI] = FSet.Contains(LI), Format('step %d value %d', [LStep, LI]));
      if LModel[LI] and ((LI = 0) or not LModel[LI - 1]) then
        Inc(LSpans);
    end;
    CheckEquals(LSpans, FSet.Count, Format('step %d spans', [LStep]));
  end;
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicSpanSet);
{$ELSE}
  RegisterTest(TTestQuicSpanSet.Suite);
{$ENDIF FPC}

end.
