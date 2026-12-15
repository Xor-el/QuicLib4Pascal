{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicStreamPriorityTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}
{$SCOPEDENUMS ON}

uses
  SysUtils,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicFrame,
  QlpQuicConnectionTypes,
  QlpSendStream,
  QlpUInt64Map,
  QlpStreamCollections,
  QlpStreamManager,
  SupportQuicStreams,
  QuicLibTestBase;

type
  /// <summary>The order in which streams send (RFC 9000 2.3).</summary>
  TTestQuicStreamPriority = class(TQuicLibTestCaseBase)
  strict private
  var
    FStreams: TSupportQuicStreams;
    function Client: TStreamManager;
    function Open(ALength: Int32): UInt64;
    // the stream of each STREAM frame sent, 500 bytes of room each
    function Order: string;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestIncrementalStreamsTakeTurns;
    procedure TestTheMoreUrgentGoFirst;
    procedure TestStreamsNotIncrementalGoWholeInIdOrder;
    procedure TestLostDataGoesFirstAmongEquals;
    procedure TestAnUrgencyOutOfRangeRaises;
    procedure TestTheSchedulerKeepsItsOrderUnderChange;
    procedure TestTheMapFindsWhatItHolds;
  end;

implementation

{ TTestQuicStreamPriority }

procedure TTestQuicStreamPriority.SetUp;
begin
  inherited SetUp;
  FStreams := TSupportQuicStreams.Create(TSupportQuicStreams.Config(100000, 10000),
    TSupportQuicStreams.Config(100000, 10000));
end;

procedure TTestQuicStreamPriority.TearDown;
begin
  FreeAndNil(FStreams);
  inherited TearDown;
end;

function TTestQuicStreamPriority.Client: TStreamManager;
begin
  Result := FStreams.Manager(TQuicSide.Client);
end;

function TTestQuicStreamPriority.Open(ALength: Int32): UInt64;
begin
  CheckTrue(Client.TryOpen(TQuicStreamDirection.Unidirectional, Result));
  CheckEquals(ALength, Client.Write(Result, RepeatByte(4, ALength), 0, ALength));
end;

function TTestQuicStreamPriority.Order: string;
var
  LFrames: TArray<TSupportQuicStreamFrame>;
  LI: Int32;
begin
  LFrames := FStreams.Take(TQuicSide.Client, 500);
  Result := '';
  for LI := 0 to System.Length(LFrames) - 1 do
    if LFrames[LI].Frame.Kind = TQuicFrameKind.Stream then
      Result := Result + Format('%d ', [(LFrames[LI].Frame.StreamId shr 2)]);
end;

procedure TTestQuicStreamPriority.TestIncrementalStreamsTakeTurns;
begin
  Open(1200);
  Open(1200);
  Open(1200);
  CheckEquals('0 1 2 0 1 2 0 1 2 ', Order);
end;

procedure TTestQuicStreamPriority.TestTheMoreUrgentGoFirst;
var
  LFirst, LSecond, LThird: UInt64;
begin
  LFirst := Open(1200);
  LSecond := Open(1200);
  LThird := Open(400);
  Client.SetPriority(LFirst, 5, True);
  Client.SetPriority(LThird, 0, True);
  CheckEquals('2 1 1 1 0 0 0 ', Order);
  CheckTrue(LSecond > LFirst);
end;

procedure TTestQuicStreamPriority.TestStreamsNotIncrementalGoWholeInIdOrder;
var
  LFirst, LSecond, LThird: UInt64;
begin
  LFirst := Open(900);
  LSecond := Open(900);
  LThird := Open(400);
  Client.SetPriority(LSecond, 3, False);
  Client.SetPriority(LFirst, 3, False);
  CheckEquals('0 0 1 1 2 ', Order);
  CheckTrue(LThird > LSecond);
end;

procedure TTestQuicStreamPriority.TestLostDataGoesFirstAmongEquals;
var
  LFirst: UInt64;
  LFrames: TArray<TSupportQuicStreamFrame>;
begin
  LFirst := Open(400);
  LFrames := FStreams.Take(TQuicSide.Client, 500);
  Open(400);
  Client.OnLost(LFrames[0].Sent);
  CheckEquals('0 1 ', Order);
  CheckEqualsUInt64(2, LFirst);
end;

procedure TTestQuicStreamPriority.TestAnUrgencyOutOfRangeRaises;
var
  LId: UInt64;
begin
  LId := Open(10);
  try
    Client.SetPriority(LId, 8, True);
    Fail('above 7');
  except
    on EQuicArgumentException do
      CheckTrue(True);
  end;
  try
    Client.SetPriority(LId, -1, True);
    Fail('below 0');
  except
    on EQuicArgumentException do
      CheckTrue(True);
  end;
end;

procedure TTestQuicStreamPriority.TestTheSchedulerKeepsItsOrderUnderChange;
const
  Count = 200;
var
  LHeap: TStreamPriorityHeap;
  LEntries: array[0..Count - 1] of TStreamEntry;
  LI, LStep, LAt, LLast: Int32;
  LTop: TStreamEntry;
begin
  RandSeed := 4242;
  LHeap := TStreamPriorityHeap.Create;
  for LI := 0 to Count - 1 do
  begin
    LEntries[LI] := TStreamEntry.Create(UInt64(LI) * 4);
    LEntries[LI].Send := TSendStream.Create(0);
  end;
  try
    for LStep := 0 to 5000 do
    begin
      LAt := Random(Count);
      if Random(4) = 0 then
        LHeap.Remove(LEntries[LAt])
      else
      begin
        LEntries[LAt].Urgency := Random(8);
        LHeap.Update(LEntries[LAt]);
      end;
    end;
    // taking from the top gives the urgencies in order
    LLast := 0;
    LTop := LHeap.Top;
    while LTop <> nil do
    begin
      CheckTrue(LTop.Urgency >= LLast, 'ordered');
      LLast := LTop.Urgency;
      LHeap.Remove(LTop);
      LTop := LHeap.Top;
    end;
  finally
    LHeap.Free;
    for LI := 0 to Count - 1 do
      LEntries[LI].Free;
  end;
end;

procedure TTestQuicStreamPriority.TestTheMapFindsWhatItHolds;
const
  Count = 300;
var
  LMap: TUInt64Map<TStreamEntry>;
  LHeld: array[0..Count - 1] of TStreamEntry;
  LI, LStep, LAt, LCount: Int32;
begin
  RandSeed := 77;
  LMap := TUInt64Map<TStreamEntry>.Create(UInt64($5A5A5A5A5A5A5A5A));
  try
    for LI := 0 to Count - 1 do
      LHeld[LI] := nil;
    LCount := 0;
    for LStep := 0 to 20000 do
    begin
      LAt := Random(Count);
      if LHeld[LAt] = nil then
      begin
        LHeld[LAt] := TStreamEntry.Create(UInt64(LAt) * 4 + 1);
        LMap.Add(LHeld[LAt].Id, LHeld[LAt]);
        Inc(LCount);
      end
      else
      begin
        LMap.Remove(LHeld[LAt].Id);
        FreeAndNil(LHeld[LAt]);
        Dec(LCount);
      end;
      LAt := Random(Count);
      CheckTrue(LMap.Find(UInt64(LAt) * 4 + 1) = LHeld[LAt], Format('step %d', [LStep]));
    end;
    CheckEquals(LCount, LMap.Count);
    for LI := 0 to Count - 1 do
      CheckTrue(LMap.Find(UInt64(LI) * 4 + 1) = LHeld[LI], 'at the end');
  finally
    // the map frees what it holds
    LMap.Free;
  end;
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicStreamPriority);
{$ELSE}
  RegisterTest(TTestQuicStreamPriority.Suite);
{$ENDIF FPC}

end.
