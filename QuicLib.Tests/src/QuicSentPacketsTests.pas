{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicSentPacketsTests;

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
  QlpQuicExceptions,
  QlpIQuicCryptoProvider,
  QlpSentPackets,
  QlpPacketSpaceState,
  QlpStreamTypes,
  QlpIQuicConfig,
  QlpIQuicConnection,
  QlpQuicConnectionTypes,
  MockQuicCrypto,
  SupportQuicPair,
  QuicLibTestBase;

type
  /// <summary>The sent packet store: numbering, the numbers skipped, the slots and the counts
  /// of what is in flight.</summary>
  TTestQuicSentPackets = class(TQuicLibTestCaseBase)
  strict private
  var
    FSent: TSentPackets;
    procedure UseScript(const AValues: array of Byte);
    function Add(AAckEliciting, AInFlight: Boolean; ASize: Int32): UInt64;
    procedure CheckRefused(const APacket: TSentPacket; const AName: string);
    procedure RemoveNumber(ANumber: UInt64; AAcknowledged: Boolean);
    function Follows(ANumber: UInt64): Boolean;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestNumbersAreConsecutiveWithoutASource;
    procedure TestWrongPacketsAreRefused;
    procedure TestNilSourceIsRefused;
    procedure TestSkippedNumbersFollowTheSchedule;
    procedure TestFirstNumberCanBeSkipped;
    procedure TestAdjacentSkipsAreBothTaken;
    procedure TestSkippedNumbersAreRecognised;
    procedure TestCountsFollowRemovals;
    procedure TestLookupSurvivesGrowthAndCompaction;
    procedure TestDeadSlotsInTheMiddleAreSqueezedOut;
    procedure TestPacketsNotInFlightAreCapped;
    procedure TestAcknowledgmentMarkMovesToTheNextPacket;
    procedure TestAcknowledgmentMarkWaitsForTheNextPacket;
    procedure TestClearKeepsTheNumbering;
  end;

  /// <summary>The frames the packets in flight carried: handles, the draft of the packet being
  /// built and the slots used again.</summary>
  TTestQuicSentFrameStore = class(TQuicLibTestCaseBase)
  strict private
  var
    FStore: TSentFrameStore;
    function HoldNumber(ANumber: UInt64): UInt64;
    function HeldCount: Int32;
    procedure CheckEmpty(AFrames: TSentFrames);
    procedure CheckHoldRefused(const AName: string);
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestADraftThatIsNotHeldIsGivenAgainEmpty;
    procedure TestADraftTakesAReleasedSlotEmpty;
    procedure TestAHandleThatIsNotHeldGivesNothing;
    procedure TestClearStartsTheHandlesAgain;
    procedure TestAnOpenDraftIsNotWalked;
    procedure TestHoldWithoutADraftIsRefused;
    procedure TestAnAcknowledgmentCoversWhatItsPacketCarriedInAReusedSlot;
  end;

implementation

{ TTestQuicSentPackets }

procedure TTestQuicSentPackets.SetUp;
begin
  inherited SetUp;
  FSent := TSentPackets.Create;
end;

procedure TTestQuicSentPackets.TearDown;
begin
  FreeAndNil(FSent);
  inherited TearDown;
end;

procedure TTestQuicSentPackets.UseScript(const AValues: array of Byte);
var
  LRandom: IQuicRandom;
begin
  LRandom := TMockQuicScriptedRandom.Create(AValues) as IQuicRandom;
  FreeAndNil(FSent);
  FSent := TSentPackets.Create(LRandom);
end;

function TTestQuicSentPackets.Add(AAckEliciting, AInFlight: Boolean; ASize: Int32): UInt64;
var
  LPacket: TSentPacket;
begin
  FillChar(LPacket, SizeOf(LPacket), 0);
  LPacket.Number := FSent.NextNumber;
  LPacket.Size := ASize;
  LPacket.AckEliciting := AAckEliciting;
  LPacket.InFlight := AInFlight;
  FSent.Add(LPacket);
  Result := LPacket.Number;
end;

procedure TTestQuicSentPackets.CheckRefused(const APacket: TSentPacket; const AName: string);
var
  LRaised: Boolean;
begin
  LRaised := False;
  try
    FSent.Add(APacket);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, AName);
end;

procedure TTestQuicSentPackets.RemoveNumber(ANumber: UInt64; AAcknowledged: Boolean);
begin
  FSent.Remove(FSent.IndexFrom(ANumber), AAcknowledged);
end;

function TTestQuicSentPackets.Follows(ANumber: UInt64): Boolean;
begin
  Result := FSent.FollowsAck(FSent.IndexFrom(ANumber));
end;

procedure TTestQuicSentPackets.TestNumbersAreConsecutiveWithoutASource;
var
  LI: Int32;
begin
  for LI := 0 to 199 do
    CheckEqualsUInt64(UInt64(LI), Add(True, True, 10), 'number');
  CheckFalse(FSent.ContainsSkipped(0, 1000), 'none skipped');
end;

procedure TTestQuicSentPackets.TestWrongPacketsAreRefused;
var
  LPacket: TSentPacket;
begin
  FillChar(LPacket, SizeOf(LPacket), 0);
  LPacket.Number := 1;
  CheckRefused(LPacket, 'not the next number');
  LPacket.Number := 0;
  LPacket.AckEliciting := True;
  CheckRefused(LPacket, 'ack-eliciting and not in flight');
  LPacket.AckEliciting := False;
  LPacket.Size := -1;
  CheckRefused(LPacket, 'a negative size');
  CheckEqualsUInt64(0, FSent.NextNumber, 'nothing taken');
  CheckEquals(0, FSent.LiveCount, 'nothing kept');
end;

procedure TTestQuicSentPackets.TestNilSourceIsRefused;
var
  LSent: TSentPackets;
  LRaised: Boolean;
begin
  LRaised := False;
  try
    LSent := TSentPackets.Create(nil);
    LSent.Free;
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'refused');
end;

procedure TTestQuicSentPackets.TestSkippedNumbersFollowTheSchedule;
var
  LI: Int32;
begin
  // all one bits: 63, then the top of [64, 128), then the top of [128, 256)
  UseScript([$FF]);
  for LI := 0 to 298 do
    Add(True, True, 1);
  CheckEqualsUInt64(302, Add(True, True, 1), 'three numbers skipped');
  CheckTrue(FSent.ContainsSkipped(63, 63), 'first');
  CheckTrue(FSent.ContainsSkipped(127, 127), 'second');
  CheckTrue(FSent.ContainsSkipped(255, 255), 'third');
  CheckFalse(FSent.ContainsSkipped(64, 126), 'between');
  CheckFalse(FSent.ContainsSkipped(256, 302), 'after');
end;

procedure TTestQuicSentPackets.TestFirstNumberCanBeSkipped;
begin
  UseScript([0]);
  CheckEqualsUInt64(1, FSent.NextNumber, 'zero was skipped');
  CheckTrue(FSent.ContainsSkipped(0, 0), 'recorded');
end;

procedure TTestQuicSentPackets.TestAdjacentSkipsAreBothTaken;
var
  LI: Int32;
begin
  // 63, then 64 itself
  UseScript([$FF, 0]);
  for LI := 0 to 62 do
    Add(True, True, 1);
  CheckEqualsUInt64(65, FSent.NextNumber, 'both skipped');
  CheckTrue(FSent.ContainsSkipped(64, 64), 'recorded');
  CheckEqualsUInt64(65, Add(True, True, 1), 'and numbering goes on');
end;

procedure TTestQuicSentPackets.TestSkippedNumbersAreRecognised;
var
  LI: Int32;
begin
  UseScript([$FF]);
  for LI := 0 to 69 do
    Add(True, True, 1);
  CheckTrue(FSent.ContainsSkipped(0, 63), 'at the end of a range');
  CheckTrue(FSent.ContainsSkipped(63, 70), 'at the start of a range');
  CheckFalse(FSent.ContainsSkipped(0, 62), 'before');
  CheckFalse(FSent.ContainsSkipped(64, 70), 'after');
end;

procedure TTestQuicSentPackets.TestCountsFollowRemovals;
begin
  Add(True, True, 100);
  Add(False, True, 20);
  Add(False, False, 3);
  CheckEqualsUInt64(120, UInt64(FSent.BytesInFlight), 'bytes');
  CheckEquals(1, FSent.AckElicitingInFlight, 'ack-eliciting');
  CheckEquals(3, FSent.LiveCount, 'live');
  RemoveNumber(2, True);
  RemoveNumber(0, False);
  CheckEqualsUInt64(20, UInt64(FSent.BytesInFlight), 'bytes left');
  CheckEquals(0, FSent.AckElicitingInFlight, 'none ack-eliciting');
  CheckEquals(1, FSent.LiveCount, 'one left');
  FSent.Compact;
  CheckEquals(1, FSent.SlotCount, 'the dead ends are dropped');
  CheckEqualsUInt64(1, FSent.PacketAt(0).Number, 'the survivor');
end;

procedure TTestQuicSentPackets.TestLookupSurvivesGrowthAndCompaction;
var
  LI, LRound: Int32;
  LNumber: UInt64;
begin
  // the head moves round the ring while it grows
  for LRound := 0 to 3 do
  begin
    for LI := 0 to 99 do
      Add(True, True, 1);
    LNumber := UInt64(LRound) * 100;
    for LI := 0 to 49 do
      RemoveNumber(LNumber + UInt64(2 * LI), True);
    FSent.Compact;
  end;
  // dead slots outnumber the live ones: removing the rest of the first half squeezes
  for LI := 0 to 99 do
    RemoveNumber(UInt64(2 * LI + 1), True);
  FSent.Compact;
  CheckEquals(100, FSent.LiveCount, 'live');
  for LI := 0 to FSent.SlotCount - 1 do
    if FSent.IsLive(LI) then
      CheckTrue(Odd(FSent.PacketAt(LI).Number) and (FSent.PacketAt(LI).Number >= 200),
        'a survivor');
  CheckEqualsUInt64(201, FSent.PacketAt(FSent.IndexFrom(200)).Number, 'lookup');
  CheckEquals(FSent.SlotCount, FSent.IndexFrom(400), 'past the end');
  CheckTrue(FSent.SlotCount <= 2 * FSent.LiveCount + 17, 'bounded by the live packets');
end;

procedure TTestQuicSentPackets.TestDeadSlotsInTheMiddleAreSqueezedOut;
var
  LI: Int32;
begin
  for LI := 0 to 99 do
    Add(True, True, 1);
  for LI := 1 to 98 do
    RemoveNumber(UInt64(LI), True);
  FSent.Compact;
  CheckEquals(2, FSent.SlotCount, 'only the live slots');
  CheckEqualsUInt64(99, FSent.PacketAt(1).Number, 'in order');
end;

procedure TTestQuicSentPackets.TestPacketsNotInFlightAreCapped;
var
  LI, LAt: Int32;
begin
  Add(True, True, 5);
  for LI := 1 to TSentPackets.MaxNotInFlight + 300 do
    Add(False, False, 1);
  CheckEquals(TSentPackets.MaxNotInFlight + 1, FSent.LiveCount, 'live');
  CheckTrue(FSent.SlotCount <= 2 * FSent.LiveCount + 17, 'slots');
  CheckEqualsUInt64(0, FSent.PacketAt(0).Number, 'the packet in flight stays');
  CheckTrue(FSent.IsLive(0), 'and is live');
  // the oldest 300 of the others are gone
  LAt := 1;
  while not FSent.IsLive(LAt) do
    Inc(LAt);
  CheckEqualsUInt64(301, FSent.PacketAt(LAt).Number, 'the oldest kept');
  CheckEqualsUInt64(5, UInt64(FSent.BytesInFlight), 'bytes');
end;

procedure TTestQuicSentPackets.TestAcknowledgmentMarkMovesToTheNextPacket;
var
  LI: Int32;
begin
  for LI := 0 to 4 do
    Add(True, True, 1);
  RemoveNumber(1, True);
  CheckTrue(Follows(2), 'marked');
  CheckFalse(Follows(3), 'only the next');
  // a loss carries the mark on
  RemoveNumber(2, False);
  CheckTrue(Follows(3), 'carried');
  RemoveNumber(3, False);
  CheckTrue(Follows(4), 'carried again');
end;

procedure TTestQuicSentPackets.TestAcknowledgmentMarkWaitsForTheNextPacket;
begin
  Add(True, True, 1);
  Add(True, True, 1);
  RemoveNumber(1, True);
  FSent.Compact;
  Add(True, True, 1);
  CheckFalse(Follows(0), 'not the older one');
  CheckTrue(Follows(2), 'the next one sent');
  Add(True, True, 1);
  CheckFalse(Follows(3), 'only once');
end;

procedure TTestQuicSentPackets.TestClearKeepsTheNumbering;
begin
  Add(True, True, 7);
  Add(False, False, 1);
  FSent.Clear;
  CheckEqualsUInt64(0, UInt64(FSent.BytesInFlight), 'bytes');
  CheckEquals(0, FSent.LiveCount, 'live');
  CheckEquals(0, FSent.SlotCount, 'slots');
  CheckEqualsUInt64(2, Add(True, True, 1), 'the next number');
end;

{ TTestQuicSentFrameStore }

procedure TTestQuicSentFrameStore.SetUp;
begin
  inherited SetUp;
  FStore := TSentFrameStore.Create;
end;

procedure TTestQuicSentFrameStore.TearDown;
begin
  FreeAndNil(FStore);
  inherited TearDown;
end;

function TTestQuicSentFrameStore.HoldNumber(ANumber: UInt64): UInt64;
begin
  FStore.Draft.PacketNumber := ANumber;
  Result := FStore.Hold;
end;

function TTestQuicSentFrameStore.HeldCount: Int32;
var
  LI: Int32;
  LFrames: TSentFrames;
begin
  Result := 0;
  for LI := 1 to FStore.Capacity do
    if FStore.TryGet(UInt64(LI), LFrames) then
      Inc(Result);
end;

procedure TTestQuicSentFrameStore.CheckEmpty(AFrames: TSentFrames);
begin
  CheckEqualsUInt64(0, AFrames.PacketNumber, 'number');
  CheckEqualsUInt64(0, AFrames.CryptoOffset, 'CRYPTO offset');
  CheckEquals(0, AFrames.CryptoLength, 'CRYPTO length');
  CheckFalse(AFrames.HandshakeDone, 'HANDSHAKE_DONE');
  CheckFalse(AFrames.Ping, 'PING');
  CheckEquals(0, AFrames.NewTokens, 'NEW_TOKEN');
  CheckEquals(0, AFrames.StreamCount, 'stream frames');
  CheckEquals(0, AFrames.NewConnectionIdCount, 'NEW_CONNECTION_ID');
  CheckEquals(0, AFrames.RetiredConnectionIdCount, 'RETIRE_CONNECTION_ID');
end;

procedure TTestQuicSentFrameStore.CheckHoldRefused(const AName: string);
var
  LRaised: Boolean;
begin
  LRaised := False;
  try
    FStore.Hold;
  except
    on EQuicInvalidOperationException do
      LRaised := True;
  end;
  CheckTrue(LRaised, AName);
end;

procedure TTestQuicSentFrameStore.TestADraftThatIsNotHeldIsGivenAgainEmpty;
var
  LFirst, LSecond, LFrames: TSentFrames;
  LSent: TStreamSent;
begin
  LFirst := FStore.Draft;
  LFirst.Ping := True;
  FillChar(LSent, SizeOf(LSent), 0);
  LFirst.AddStream(LSent);
  LSecond := FStore.Draft;
  CheckTrue(LFirst = LSecond, 'the same frames');
  CheckEmpty(LSecond);
  CheckEquals(0, FStore.Capacity, 'no handle');
  CheckFalse(FStore.TryGet(1, LFrames), 'not held');
end;

procedure TTestQuicSentFrameStore.TestADraftTakesAReleasedSlotEmpty;
var
  LFirst, LAgain: TSentFrames;
  LSent: TStreamSent;
  LHandle: UInt64;
begin
  FillChar(LSent, SizeOf(LSent), 0);
  LFirst := FStore.Draft;
  LFirst.PacketNumber := 5;
  LFirst.CryptoOffset := 100;
  LFirst.CryptoLength := 10;
  LFirst.HandshakeDone := True;
  LFirst.Ping := True;
  LFirst.NewTokens := 3;
  LFirst.AddStream(LSent);
  LFirst.AddNewConnectionId(1);
  LFirst.AddRetiredConnectionId(2);
  LHandle := FStore.Hold;
  HoldNumber(6);
  FStore.Release(LHandle);
  LAgain := FStore.Draft;
  CheckTrue(LFirst = LAgain, 'the released slot');
  CheckEmpty(LAgain);
  CheckEqualsUInt64(LHandle, FStore.Hold, 'its handle');
  CheckEquals(2, FStore.Capacity, 'no new slot');
end;

procedure TTestQuicSentFrameStore.TestAHandleThatIsNotHeldGivesNothing;
var
  LFrames: TSentFrames;
  LHandle: UInt64;
begin
  CheckFalse(FStore.TryGet(0, LFrames), 'zero');
  LHandle := HoldNumber(1);
  CheckTrue(FStore.TryGet(LHandle, LFrames), 'held');
  CheckEqualsUInt64(1, LFrames.PacketNumber);
  CheckFalse(FStore.TryGet(LHandle + 1, LFrames), 'above');
  FStore.Release(LHandle);
  CheckFalse(FStore.TryGet(LHandle, LFrames), 'released');
  CheckTrue(LFrames = nil, 'nothing given');
  // releasing it again frees no second slot
  FStore.Release(LHandle);
  CheckEqualsUInt64(1, HoldNumber(2), 'the free slot');
  CheckEqualsUInt64(2, HoldNumber(3), 'then a new one');
end;

procedure TTestQuicSentFrameStore.TestClearStartsTheHandlesAgain;
var
  LFrames: TSentFrames;
  LI: Int32;
begin
  for LI := 1 to 3 do
    HoldNumber(UInt64(LI));
  FStore.Release(2);
  FStore.Clear;
  CheckEquals(0, FStore.Capacity, 'none to walk');
  CheckFalse(FStore.TryGet(1, LFrames), 'released');
  CheckEqualsUInt64(1, HoldNumber(4), 'from the start');
  CheckEqualsUInt64(2, HoldNumber(5), 'no slot twice');
end;

procedure TTestQuicSentFrameStore.TestAnOpenDraftIsNotWalked;
var
  LFirst: UInt64;
begin
  LFirst := HoldNumber(1);
  HoldNumber(2);
  FStore.Draft;
  CheckEquals(2, HeldCount, 'beyond the held ones');
  FStore.Release(LFirst);
  FStore.Draft;
  CheckEquals(1, HeldCount, 'in a released slot');
end;

procedure TTestQuicSentFrameStore.TestHoldWithoutADraftIsRefused;
var
  LHandle: UInt64;
begin
  CheckHoldRefused('no draft');
  LHandle := HoldNumber(1);
  CheckHoldRefused('held already');
  FStore.Draft;
  FStore.Release(LHandle);
  CheckHoldRefused('after a release');
  FStore.Draft;
  FStore.Clear;
  CheckHoldRefused('after a clear');
end;

procedure TTestQuicSentFrameStore.TestAnAcknowledgmentCoversWhatItsPacketCarriedInAReusedSlot;
const
  Room = 1000;
var
  LSetup: TSupportQuicSetup;
  LPair: TSupportQuicPair;
  LClient: IQuicConnectionIo;
  LId: UInt64;
  LRound: Int32;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LSetup.ClientTransport.WithSendBufferLimit(Room);
    LPair := LSetup.NewPair;
    try
      LPair.Connect;
      CheckTrue(LPair.Handshake(1000000), 'handshake');
      LPair.RunFor(1000000);
      LClient := LPair.Client;
      CheckTrue(LClient.Streams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'open');
      // the buffer holds one round: the next is taken only once the last was acknowledged,
      // and each round's packet takes the slot the one before it left
      for LRound := 1 to 8 do
      begin
        CheckEquals(Room, LClient.Streams.Write(LId, RepeatByte(Byte(LRound), Room), 0, Room),
          Format('round %d', [LRound]));
        CheckEquals(0, LClient.Streams.Write(LId, RepeatByte(0, 1), 0, 1), 'full');
        LPair.RunFor(1000000);
      end;
    finally
      LClient := nil;
      LPair.Free;
    end;
  finally
    LSetup.Free;
  end;
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicSentPackets);
  RegisterTest(TTestQuicSentFrameStore);
{$ELSE}
  RegisterTest(TTestQuicSentPackets.Suite);
  RegisterTest(TTestQuicSentFrameStore.Suite);
{$ENDIF FPC}

end.
