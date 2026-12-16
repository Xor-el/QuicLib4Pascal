{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicEcnTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}
{$SCOPEDENUMS ON}

uses
  QlpQuicCongestionTypes,
  SysUtils,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  Generics.Collections,
  QlpQuicCommonTypes,
  QlpQuicPacketHeader,
  QlpQuicFrame,
  QlpQuicTraceTypes,
  QlpRecoveryTypes,
  QlpEcnValidator,
  QlpICongestionController,
  QlpCubicController,
  QlpConnectionPaths,
  QlpQuicConnectionTypes,
  QlpIQuicStreams,
  QlpAckManager,
  SupportQuicLinkSimulator,
  SupportQuicPair,
  SupportQuicTls,
  SupportQuicWire,
  QuicLibTestBase;

type
  /// <summary>The validation of the codepoints the peer reports (RFC 9000 13.4.2, A.4), alone.
  /// </summary>
  TTestQuicEcnValidator = class(TQuicLibTestCaseBase)
  strict private
  var
    FEcn: TEcnValidator;
    // the mark of the last packet sent marked
    FLastMark: UInt64;
    // marks ACount datagrams as the connection would
    procedure Mark(ACount: Int32; ASpace: TQuicPacketSpace; ANow: TQuicInstant);
    // declares the packets with the marks AFromMark to AToMark lost
    procedure Lose(AFromMark, AToMark: UInt64);
    function Counts(AEct0, AEct1, ACe: UInt64): TQuicEcnCounts;
    procedure CheckState(AExpected: TQuicEcnState; const AName: string);
    procedure CheckPhase(AExpected: TQuicEcnPhase; const AName: string);
    // ACount probe timeouts, with no acknowledgment between
    procedure Timeouts(ACount: Int32);
    // an ACK frame that newly acknowledges the ACount marks that end at ALargestMark
    function Ack(ASpace: TQuicPacketSpace; AHasCounts: Boolean; const ACounts: TQuicEcnCounts;
      ACount, ALargestMark: UInt64; ALargestIncreased: Boolean): Boolean;
    // the peer acknowledges ACount packets, the last sent among them
    procedure AckAll(ACount: Int32);
    // two marks left on another path, ten sent on this one, and one ACK frame for all of
    // them whose rise is short of the two
    procedure AckShortWithAnotherPathsMarks(ATestOver: Boolean);
    // three marked packets sent and acknowledged
    procedure MakeCapable;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestTestingMarksTenPacketsThenStopsUntilValidated;
    procedure TestTestingEndsAfterThreeProbeTimeouts;
    procedure TestMarksAreNumberedFromOneInTheOrderSent;
    procedure TestACorrectAcknowledgmentMakesItCapable;
    procedure TestNoCountsForMarkedPacketsFails;
    procedure TestACountThatWentDownFails;
    procedure TestARiseShortOfTheNewlyAcknowledgedFails;
    procedure TestMoreEct0ThanWasSentFails;
    procedure TestAnyEct1Fails;
    procedure TestAnAcknowledgmentThatDoesNotRaiseTheLargestNeverFails;
    procedure TestCountsCountPerSpace;
    procedure TestEveryMarkedPacketLostFailsOnceTestingIsOver;
    procedure TestACeRiseIsACongestionEventOnce;
    procedure TestFailedStaysFailedAndSignalsNothing;
    procedure TestFailedIsNotValidatedAgainOnTheSamePath;
    procedure TestAReturnTestsAgainUnlessThePathHadFailed;
    procedure TestTheTimeoutsOfAnotherPathDoNotSuspendANewTest;
    procedure TestWhatWasSentBeforeAMoveDoesNotValidateTheNewPath;
    procedure TestWhatWasSentElsewhereCountsForNothingOnAReturn;
    procedure TestAShortRiseThatCoversAnotherPathsMarksDoesNotFail;
    procedure TestAShortRiseDoesNotValidateOnAnotherPathsMarks;
    procedure TestAnUndecidedTestIsFollowedByAnother;
    procedure TestAnUndecidedAcknowledgmentWhileTestingLeadsToAnotherTest;
    procedure TestABleachingPathFailsOnFramesThatSpanTwoRoundsOfMarks;
    procedure TestMarksLeftOfAnUndecidedTestStillFailIt;
    procedure TestAfterARestartOnlyThePathsOwnPacketsCountAsLost;
    procedure TestEct1OfBeforeIsNoFaultOfTheNewPath;
    procedure TestOneProbeTimeoutDoesNotSuspend;
    procedure TestTheSecondProbeTimeoutSuspendsMarkingWhileCapable;
    procedure TestProbeTimeoutsDoNotSuspendWhatIsNotMarking;
    procedure TestTheSecondProbeTimeoutSuspendsTesting;
    procedure TestTheSecondProbeTimeoutEndsARetest;
    procedure TestAProbeTimeoutEndsARetestThatLostNothingYet;
    procedure TestAnAcknowledgmentThatShowsProgressEndsTheRow;
    procedure TestASuspendedPathIgnoresAnAcknowledgmentThatRaisesNothing;
    procedure TestASuspendedPathFailsOnACountThatWentDown;
    procedure TestATimeoutBeforeAnyMarkEndsNothing;
    procedure TestAMarkOfThisValidationAcknowledgedAfterSuspensionIsCapable;
    procedure TestAnAcknowledgmentOfNoMarkAfterSuspensionTestsAgain;
    procedure TestAnOldMarkDoesNotValidateTheRetest;
    procedure TestAnUnsuspendedUnknownTakesAnyMarkOfThePath;
  end;

  /// <summary>The counts of the packets received (RFC 9000 13.4.1).</summary>
  TTestQuicEcnReceiveCounts = class(TQuicLibTestCaseBase)
  published
    procedure TestEachCodepointHasItsCount;
    procedure TestACePacketThatCallsForAnAcknowledgmentGetsItAtOnce;
  end;

  /// <summary>What the ECN counters of a connection's controllers were told.</summary>
  TEcnLog = class(TObject)
  public
    EcnEvents, EcnReductions, LossEvents: Int32;
    // the CE events each controller was told of, in the order the controllers were made
    PerController: TList<Int32>;
    constructor Create;
    destructor Destroy; override;
  end;

  TEcnCountingController = class(TInterfacedObject, ICongestionController)
  strict private
  var
    FInner: ICongestionController;
    FLog: TEcnLog;
    FId: Int32;
  public
    constructor Create(const AInner: ICongestionController; ALog: TEcnLog);
    procedure OnPacketSent(ANow: TQuicInstant; const APacket: TQuicSentPacketInfo);
    procedure OnPacketsAcked(ANow: TQuicInstant; const AAck: TQuicAckSummary;
      const ARtt: TQuicRttSnapshot; const ARate: TQuicRateSample);
    procedure OnPacketLost(ANow: TQuicInstant; const APacket: TQuicLostPacketInfo);
    procedure OnCongestionEvent(ANow: TQuicInstant; ASentTime: TQuicInstant;
      APersistent, AFromEcn: Boolean; ALostBytes: Int64);
    procedure OnMaxUdpPayloadSizeChanged(ASize: Int32);
    function SlowStartThreshold: Int64;
    function CongestionWindow: Int64;
    function PacingRate(const ARtt: TQuicRttSnapshot): UInt64;
    function Clone: ICongestionController;
    function HoldsAppLimited: Boolean;
  end;

  TEcnCountingFactory = class(TInterfacedObject, ICongestionControllerFactory)
  strict private
  var
    FLog: TEcnLog;
  public
    constructor Create(ALog: TEcnLog);
    function CreateController(AMaxUdpPayloadSize: Int32): ICongestionController;
    function RequiresPacing: Boolean;
  end;

  /// <summary>Two connections over a link that passes, clears or rewrites the ECN field.
  /// </summary>
  TTestQuicEcn = class(TQuicLibTestCaseBase)
  strict private
  var
    FPair: TSupportQuicPair;
    FLog: TEcnLog;
    // the settings of a client that resumes with early data
    FSetup: TSupportQuicSetup;
    // what the handshake may take, in microseconds of the link's clock
    FBudget: TQuicDuration;
    // whether the connections search for a larger datagram size, which most tests leave off
    FMtu: Boolean;
    // the pair, not yet connected
    procedure Prepare(AMode: TSupportQuicEcnMode; AMigration: Boolean);
    procedure Establish(AMode: TSupportQuicEcnMode; AMigration: Boolean);
    // a copy from another address moves the server, nobody answers there, and the server goes
    // back; the link stays blocked
    procedure FailAMoveOfTheServer;
    // a pair whose client has a ticket for 0-RTT, not yet connected
    procedure PrepareResumption(AMode: TSupportQuicEcnMode);
    // opens a unidirectional stream of the client and writes AData and the end of it
    function SendEarly(const AData: TBytes): UInt64;
    function Seen(ASide: TQuicSide; const AState: string): Int32;
    // the ECN states the side traced, in order, separated by commas
    function Trail(ASide: TQuicSide): string;
    // the time of the ANth (from 1) trace of the state AState
    function WhenSeen(ASide: TQuicSide; const AState: string; ANth: Int32): TQuicInstant;
    // runs the pair until the side has traced the state ACount times, or AMax has passed
    function RunUntilSeen(ASide: TQuicSide; const AState: string; ACount: Int32;
      AMax: TQuicDuration): Boolean;
    // opens a unidirectional stream of the server and writes AData and the end of it
    procedure StartDownload(ALength: Int32; out AId: UInt64; out AData: TBytes);
    function Transfer(ALength: Int32): Boolean;
    // the datagrams sent to ATowards from AFrom on, and before ATo
    function SentSince(ATowards: TQuicSide; AFrom: TQuicInstant): Int32;
    function MarkedBetween(ATowards: TQuicSide; AFrom, ATo: TQuicInstant): Int32;
    function MarkedSince(ATowards: TQuicSide; AFrom: TQuicInstant): Int32;
    // the codepoints of the datagrams AFrom sent after the index
    function CountCodepoint(ATowards: TQuicSide; ACodepoint: TQuicEcn; AFrom: Int32): Int32;
    function LastEcnFrame(ATowards: TQuicSide; AType: TQuicPacketType;
      out AFrame: TQuicFrame): Boolean;
    function MarkedPackets(ATowards: TQuicSide; AType: TQuicPacketType): Int32;
    function Victim: TQuicAddress;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestAPassingLinkMakesBothSidesCapable;
    procedure TestTheProbesOfPathMtuDiscoveryAreNoPartOfTheValidation;
    procedure TestTheCountsAreExactAndADuplicateIsNotCounted;
    procedure TestCoalescedPacketsAreCountedEach;
    procedure TestBleachingFailsBothSidesAndTheMarksStop;
    procedure TestRemarkingToEct1FailsBothSides;
    procedure TestAHostThatReadsNoCodepointFailsAfterTheFirstAcknowledgment;
    procedure TestACeMarkingLinkGivesCongestionEventsWithoutLoss;
    procedure TestAnIpChangeTestsAgain;
    procedure TestAFailedMoveTestsThePathReturnedToAgain;
    procedure TestAFailedMoveLeavesAFailedPathFailed;
    procedure TestAReturnToAPathThatFailedLeavesItFailed;
    procedure TestACongestionSignalAboutThePathLeftIsNotOneOfTheNewPath;
    procedure TestProbesAreNotMarked;
    procedure TestOneProbeTimeoutDoesNotSuspend;
    procedure TestTwoProbeTimeoutsWhileCapableSendUnmarked;
    procedure TestAGenericOutageKeepsEcn;
    procedure TestABlackHoleRetestsAndFails;
    procedure TestAPathThatRecoversRetestsToCapable;
    procedure TestAClientThatDoesNotKnowItMovedRecovers;
    procedure TestADroppingPathFailsWhileThePeerKeepsTalking;
    procedure TestLossOnAHealthyPathDoesNotSuspend;
    procedure TestAPathResponseDatagramIsUnmarked;
    procedure TestADatagramThatElicitsNothingIsNotMarked;
    procedure TestARepeatedOutageSuspendsAgain;
    procedure TestAClientKeepsItsBackoffThroughTheHandshake;
    procedure TestTwoLostInitialBurstsSuspendThenRetestAndFailNothing;
    procedure TestZeroRttIsMarkedLikeTheRest;
    procedure TestZeroRttThroughABlackHoleStillArrives;
    procedure TestAPortOnlyRebindStillFailsWhenEveryMarkIsLost;
    procedure TestABlackHoleForMarkedDatagramsStillCompletesTheHandshake;
    procedure TestMovingIntoABlackHoleForMarkedDatagramsEndsInFailedAndCompletes;
    procedure TestABufferedPacketKeepsItsCodepointForTheReplay;
    procedure TestAnUndecryptableMarkedDatagramIsNotCounted;
    procedure TestTheEct1OfAPathLeftDoesNotFailTheNewOne;
  end;

implementation

{ TTestQuicEcnValidator }

procedure TTestQuicEcnValidator.SetUp;
begin
  inherited SetUp;
  FEcn := TEcnValidator.Create;
  FLastMark := 0;
end;

procedure TTestQuicEcnValidator.TearDown;
begin
  FreeAndNil(FEcn);
  inherited TearDown;
end;

procedure TTestQuicEcnValidator.Mark(ACount: Int32; ASpace: TQuicPacketSpace; ANow: TQuicInstant);
var
  LI: Int32;
begin
  for LI := 1 to ACount do
  begin
    CheckTrue(FEcn.Codepoint(ANow, 100000) = TQuicEcn.Ect0, 'marked');
    FLastMark := FEcn.OnMarkedSent(ASpace, ANow);
  end;
end;

function TTestQuicEcnValidator.Counts(AEct0, AEct1, ACe: UInt64): TQuicEcnCounts;
begin
  Result.Ect0 := AEct0;
  Result.Ect1 := AEct1;
  Result.Ce := ACe;
end;

procedure TTestQuicEcnValidator.CheckState(AExpected: TQuicEcnState; const AName: string);
begin
  CheckTrue(FEcn.State = AExpected, AName);
end;

procedure TTestQuicEcnValidator.CheckPhase(AExpected: TQuicEcnPhase; const AName: string);
begin
  CheckTrue(FEcn.Phase = AExpected, AName);
end;

procedure TTestQuicEcnValidator.Timeouts(ACount: Int32);
var
  LI: Int32;
begin
  for LI := 1 to ACount do
    FEcn.OnProbeTimeout;
end;

procedure TTestQuicEcnValidator.Lose(AFromMark, AToMark: UInt64);
var
  LMark: UInt64;
begin
  LMark := AFromMark;
  while LMark <= AToMark do
  begin
    FEcn.OnMarkedLost(LMark);
    Inc(LMark);
  end;
end;

procedure TTestQuicEcnValidator.AckAll(ACount: Int32);
begin
  // the peer reports the ECT(0) packets it got, ACount of them newly acknowledged, the last
  // sent marked among them; the counts are those of the whole connection
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(FLastMark, 0, 0), ACount, FLastMark,
    True);
end;

function TTestQuicEcnValidator.Ack(ASpace: TQuicPacketSpace; AHasCounts: Boolean;
  const ACounts: TQuicEcnCounts; ACount, ALargestMark: UInt64;
  ALargestIncreased: Boolean): Boolean;
var
  LI: Int32;
begin
  for LI := 0 to Int32(ACount) - 1 do
    FEcn.OnMarkedAcked(ALargestMark - UInt64(LI));
  Result := FEcn.OnAck(ASpace, AHasCounts, ACounts, ALargestIncreased);
end;

procedure TTestQuicEcnValidator.AckShortWithAnotherPathsMarks(ATestOver: Boolean);
var
  LAway: UInt64;
  LI: Int32;
begin
  FEcn.Restart;
  Mark(2, TQuicPacketSpace.ApplicationData, 1000);
  LAway := FLastMark;
  FEcn.Revisit(False);
  Mark(TEcnValidator.TestingPackets, TQuicPacketSpace.ApplicationData, 2000);
  if ATestOver then
  begin
    CheckTrue(FEcn.Codepoint(2000, 100000) = TQuicEcn.NotEct, 'the test is over');
    CheckPhase(TQuicEcnPhase.Unknown, 'nothing acknowledged');
  end;
  for LI := 0 to TEcnValidator.TestingPackets - 1 do
    FEcn.OnMarkedAcked(FLastMark - UInt64(LI));
  FEcn.OnMarkedAcked(LAway - 1);
  FEcn.OnMarkedAcked(LAway);
  FEcn.OnAck(TQuicPacketSpace.ApplicationData, True,
    Counts(TEcnValidator.TestingPackets, 0, 0), True);
end;

procedure TTestQuicEcnValidator.MakeCapable;
begin
  Mark(3, TQuicPacketSpace.ApplicationData, 1000);
  AckAll(3);
  CheckState(TQuicEcnState.Capable, 'capable');
end;

procedure TTestQuicEcnValidator.TestTestingMarksTenPacketsThenStopsUntilValidated;
begin
  CheckState(TQuicEcnState.Testing, 'starts testing');
  Mark(TEcnValidator.TestingPackets, TQuicPacketSpace.ApplicationData, 1000);
  CheckState(TQuicEcnState.Testing, 'still testing until asked again');
  CheckTrue(FEcn.Codepoint(1000, 100000) = TQuicEcn.NotEct, 'the eleventh is unmarked');
  CheckState(TQuicEcnState.Unknown, 'unknown now');
  CheckTrue(FEcn.Codepoint(2000, 100000) = TQuicEcn.NotEct, 'and the rest');
end;

procedure TTestQuicEcnValidator.TestTestingEndsAfterThreeProbeTimeouts;
begin
  Mark(2, TQuicPacketSpace.ApplicationData, 1000);
  // 300000 after the first marked packet is three probe timeouts of 100000
  CheckTrue(FEcn.Codepoint(1000 + 299999, 100000) = TQuicEcn.Ect0, 'just before');
  CheckState(TQuicEcnState.Testing, 'testing');
  CheckTrue(FEcn.Codepoint(1000 + 300000, 100000) = TQuicEcn.NotEct, 'at three');
  CheckState(TQuicEcnState.Unknown, 'unknown');
end;

procedure TTestQuicEcnValidator.TestMarksAreNumberedFromOneInTheOrderSent;
begin
  CheckEqualsUInt64(1, FEcn.OnMarkedSent(TQuicPacketSpace.Initial, 1000), 'the first');
  CheckEqualsUInt64(2, FEcn.OnMarkedSent(TQuicPacketSpace.ApplicationData, 1000), 'the second');
  CheckEqualsUInt64(3, FEcn.OnMarkedSent(TQuicPacketSpace.ApplicationData, 1000), 'the third');
end;

procedure TTestQuicEcnValidator.TestACorrectAcknowledgmentMakesItCapable;
begin
  Mark(3, TQuicPacketSpace.ApplicationData, 1000);
  CheckFalse(Ack(TQuicPacketSpace.ApplicationData, True, Counts(3, 0, 0), 3, 3, True),
    'no congestion');
  CheckState(TQuicEcnState.Capable, 'capable');
  CheckTrue(FEcn.Codepoint(5000, 100000) = TQuicEcn.Ect0, 'marking goes on');
end;

procedure TTestQuicEcnValidator.TestNoCountsForMarkedPacketsFails;
begin
  Mark(3, TQuicPacketSpace.ApplicationData, 1000);
  Ack(TQuicPacketSpace.ApplicationData, False, Counts(0, 0, 0), 2, 2, True);
  CheckState(TQuicEcnState.Failed, 'failed');
  CheckTrue(FEcn.Codepoint(5000, 100000) = TQuicEcn.NotEct, 'unmarked from now on');
end;

procedure TTestQuicEcnValidator.TestACountThatWentDownFails;
begin
  Mark(6, TQuicPacketSpace.ApplicationData, 1000);
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(3, 0, 1), 4, 4, True);
  CheckState(TQuicEcnState.Capable, 'capable');
  // ECT(0) rose by 3 for 2 packets, which a loss of the CE count must not make up for
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(6, 0, 0), 2, 6, True);
  CheckState(TQuicEcnState.Failed, 'the CE count went down');
end;

procedure TTestQuicEcnValidator.TestARiseShortOfTheNewlyAcknowledgedFails;
begin
  Mark(6, TQuicPacketSpace.ApplicationData, 1000);
  // four marked packets newly acknowledged, three reported
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(2, 0, 1), 4, 4, True);
  CheckState(TQuicEcnState.Failed, 'failed');
end;

procedure TTestQuicEcnValidator.TestMoreEct0ThanWasSentFails;
begin
  Mark(3, TQuicPacketSpace.ApplicationData, 1000);
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(4, 0, 0), 3, 3, True);
  CheckState(TQuicEcnState.Failed, 'failed');
end;

procedure TTestQuicEcnValidator.TestAnyEct1Fails;
begin
  Mark(3, TQuicPacketSpace.ApplicationData, 1000);
  // the rise and the ECT(0) count are right, and the one ECT(1) is the only fault
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(3, 1, 0), 3, 3, True);
  CheckState(TQuicEcnState.Failed, 'ECT(1) is never sent');
end;

procedure TTestQuicEcnValidator.TestAnAcknowledgmentThatDoesNotRaiseTheLargestNeverFails;
begin
  Mark(3, TQuicPacketSpace.ApplicationData, 1000);
  CheckFalse(Ack(TQuicPacketSpace.ApplicationData, False, Counts(0, 0, 0), 3, 3, False),
    'no');
  CheckFalse(Ack(TQuicPacketSpace.ApplicationData, True, Counts(0, 9, 0), 3, 3, False),
    'no');
  CheckState(TQuicEcnState.Testing, 'nothing happened');
end;

procedure TTestQuicEcnValidator.TestCountsCountPerSpace;
begin
  Mark(2, TQuicPacketSpace.Initial, 1000);
  Mark(2, TQuicPacketSpace.ApplicationData, 1000);
  Ack(TQuicPacketSpace.Initial, True, Counts(2, 0, 0), 2, 2, True);
  CheckState(TQuicEcnState.Capable, 'capable');
  // the space has sent two, and the other's counts do not add to them
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(3, 0, 0), 2, 4, True);
  CheckState(TQuicEcnState.Failed, 'three of two');
end;

procedure TTestQuicEcnValidator.TestEveryMarkedPacketLostFailsOnceTestingIsOver;
begin
  Mark(TEcnValidator.TestingPackets, TQuicPacketSpace.ApplicationData, 1000);
  CheckTrue(FEcn.Codepoint(1000, 100000) = TQuicEcn.NotEct, 'testing is over');
  Lose(1, FLastMark - 1);
  CheckState(TQuicEcnState.Unknown, 'one is not lost yet');
  FEcn.OnMarkedLost(FLastMark);
  CheckState(TQuicEcnState.Failed, 'all lost');
end;

procedure TTestQuicEcnValidator.TestACeRiseIsACongestionEventOnce;
begin
  Mark(5, TQuicPacketSpace.ApplicationData, 1000);
  CheckTrue(Ack(TQuicPacketSpace.ApplicationData, True, Counts(2, 0, 1), 3, 3, True),
    'rise');
  CheckFalse(Ack(TQuicPacketSpace.ApplicationData, True, Counts(2, 0, 1), 0, 0, True),
    'not again');
  CheckTrue(Ack(TQuicPacketSpace.ApplicationData, True, Counts(3, 0, 2), 2, 5, True),
    'more');
end;

procedure TTestQuicEcnValidator.TestFailedStaysFailedAndSignalsNothing;
begin
  Mark(3, TQuicPacketSpace.ApplicationData, 1000);
  Ack(TQuicPacketSpace.ApplicationData, False, Counts(0, 0, 0), 1, 1, True);
  CheckFalse(Ack(TQuicPacketSpace.ApplicationData, True, Counts(1, 0, 5), 1, 1, True),
    'no event');
  CheckState(TQuicEcnState.Failed, 'failed');
end;

procedure TTestQuicEcnValidator.TestFailedIsNotValidatedAgainOnTheSamePath;
begin
  Mark(3, TQuicPacketSpace.ApplicationData, 1000);
  Ack(TQuicPacketSpace.ApplicationData, False, Counts(0, 0, 0), 1, 1, True);
  CheckState(TQuicEcnState.Failed, 'failed');
  // neither a timeout, nor a mark acknowledged, nor the passing of time revives it
  Timeouts(5);
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(3, 0, 0), 2, 3, True);
  CheckTrue(FEcn.Codepoint(1000000000, 100000) = TQuicEcn.NotEct, 'unmarked');
  CheckState(TQuicEcnState.Failed, 'still failed');
  // only another path starts again
  FEcn.Restart;
  CheckState(TQuicEcnState.Testing, 'a new path tests');
end;

procedure TTestQuicEcnValidator.TestAReturnTestsAgainUnlessThePathHadFailed;
begin
  MakeCapable;
  FEcn.Restart;
  CheckState(TQuicEcnState.Testing, 'a new path tests');
  FEcn.Revisit(False);
  CheckState(TQuicEcnState.Testing, 'the path returned to is tested again');
  Mark(1, TQuicPacketSpace.ApplicationData, 2000);
  // the counts go on over a change of path: the peer's cumulative counts are not forgotten
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(4, 0, 0), 1, FLastMark, True);
  CheckState(TQuicEcnState.Capable, 'capable again');
  FEcn.Revisit(True);
  CheckState(TQuicEcnState.Failed, 'a path that had failed stays so');
  CheckTrue(FEcn.Codepoint(3000, 100000) = TQuicEcn.NotEct, 'unmarked');
end;

procedure TTestQuicEcnValidator.TestAnUndecidedTestIsFollowedByAnother;
begin
  AckShortWithAnotherPathsMarks(True);
  CheckPhase(TQuicEcnPhase.Retesting, 'no mark is left to decide on');
  Mark(1, TQuicPacketSpace.ApplicationData, 3000);
  Ack(TQuicPacketSpace.ApplicationData, True,
    Counts(TEcnValidator.TestingPackets + 1, 0, 0), 1, FLastMark, True);
  CheckState(TQuicEcnState.Capable, 'its own marks alone decide');
end;

procedure TTestQuicEcnValidator.TestAnUndecidedAcknowledgmentWhileTestingLeadsToAnotherTest;
begin
  AckShortWithAnotherPathsMarks(False);
  CheckPhase(TQuicEcnPhase.Testing, 'the test goes on');
  CheckTrue(FEcn.Codepoint(2000, 100000) = TQuicEcn.Ect0, 'it ends with no verdict');
  CheckPhase(TQuicEcnPhase.Retesting, 'and another follows');
end;

procedure TTestQuicEcnValidator.TestABleachingPathFailsOnFramesThatSpanTwoRoundsOfMarks;
var
  LAway, LFirstRound: UInt64;
  LI: Int32;
begin
  FEcn.Restart;
  Mark(2, TQuicPacketSpace.ApplicationData, 1000);
  LAway := FLastMark;
  FEcn.Revisit(False);
  Mark(TEcnValidator.TestingPackets, TQuicPacketSpace.ApplicationData, 2000);
  LFirstRound := FLastMark;
  CheckTrue(FEcn.Codepoint(2000, 100000) = TQuicEcn.NotEct, 'the test is over');
  // this path clears the codepoint: only the other one's two marks are counted
  FEcn.OnMarkedAcked(LAway - 1);
  FEcn.OnMarkedAcked(LAway);
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(2, 0, 0), 5, LFirstRound - 5, True);
  CheckPhase(TQuicEcnPhase.Retesting, 'undecided');
  Mark(5, TQuicPacketSpace.ApplicationData, 3000);
  // the rest of the first round and the whole of the second
  for LI := 0 to 4 do
    FEcn.OnMarkedAcked(LFirstRound - UInt64(LI));
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(2, 0, 0), 5, FLastMark, True);
  CheckState(TQuicEcnState.Failed, 'failed');
end;

procedure TTestQuicEcnValidator.TestMarksLeftOfAnUndecidedTestStillFailIt;
var
  LAway, LFirstRound: UInt64;
begin
  FEcn.Restart;
  Mark(2, TQuicPacketSpace.ApplicationData, 1000);
  LAway := FLastMark;
  FEcn.Revisit(False);
  Mark(TEcnValidator.TestingPackets, TQuicPacketSpace.ApplicationData, 2000);
  LFirstRound := FLastMark;
  FEcn.OnMarkedAcked(LAway - 1);
  FEcn.OnMarkedAcked(LAway);
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(2, 0, 0), 5, LFirstRound - 5, True);
  CheckTrue(FEcn.Codepoint(2000, 100000) = TQuicEcn.Ect0, 'it ends undecided');
  // nothing of the second round is sent: what is left of the first decides
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(2, 0, 0), 5, LFirstRound, True);
  CheckState(TQuicEcnState.Failed, 'failed');
end;

procedure TTestQuicEcnValidator.TestTheTimeoutsOfAnotherPathDoNotSuspendANewTest;
begin
  MakeCapable;
  Timeouts(1);
  FEcn.Revisit(False);
  Mark(1, TQuicPacketSpace.ApplicationData, 2000);
  Timeouts(1);
  CheckState(TQuicEcnState.Testing, 'one timeout here');
  Timeouts(1);
  CheckPhase(TQuicEcnPhase.Suspended, 'two do suspend');
end;

procedure TTestQuicEcnValidator.TestWhatWasSentElsewhereCountsForNothingOnAReturn;
var
  LFirst, LLast: UInt64;
begin
  Mark(TEcnValidator.TestingPackets, TQuicPacketSpace.ApplicationData, 1000);
  LFirst := FLastMark - TEcnValidator.TestingPackets + 1;
  FEcn.Restart;
  Mark(TEcnValidator.TestingPackets, TQuicPacketSpace.ApplicationData, 2000);
  LLast := FLastMark;
  FEcn.Revisit(False);
  Mark(TEcnValidator.TestingPackets, TQuicPacketSpace.ApplicationData, 3000);
  CheckTrue(FEcn.Codepoint(3000, 100000) = TQuicEcn.NotEct, 'the test is over');
  Lose(LFirst, LLast);
  CheckState(TQuicEcnState.Unknown, 'the losses of what went before are not of this test');
  Lose(LLast + 1, FLastMark);
  CheckState(TQuicEcnState.Failed, 'its own losses are');
end;

procedure TTestQuicEcnValidator.TestAShortRiseThatCoversAnotherPathsMarksDoesNotFail;
var
  LAway: UInt64;
begin
  MakeCapable;
  FEcn.Restart;
  // sent on a path that clears the codepoint, and acknowledged only after the return
  Mark(2, TQuicPacketSpace.ApplicationData, 2000);
  LAway := FLastMark;
  FEcn.Revisit(False);
  Mark(2, TQuicPacketSpace.ApplicationData, 3000);
  FEcn.OnMarkedAcked(LAway - 1);
  FEcn.OnMarkedAcked(LAway);
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(5, 0, 0), 2, FLastMark, True);
  CheckState(TQuicEcnState.Testing, 'neither failed nor validated');
  Mark(1, TQuicPacketSpace.ApplicationData, 3000);
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(6, 0, 0), 1, FLastMark, True);
  CheckState(TQuicEcnState.Capable, 'the next frame of its own marks alone decides');
end;

procedure TTestQuicEcnValidator.TestAShortRiseDoesNotValidateOnAnotherPathsMarks;
var
  LAway: UInt64;
begin
  Mark(3, TQuicPacketSpace.ApplicationData, 1000);
  LAway := FLastMark;
  FEcn.Restart;
  Mark(2, TQuicPacketSpace.ApplicationData, 2000);
  // the rise is that of the other path's three alone: this path's marks came unmarked
  FEcn.OnMarkedAcked(LAway - 2);
  FEcn.OnMarkedAcked(LAway - 1);
  FEcn.OnMarkedAcked(LAway);
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(3, 0, 0), 2, FLastMark, True);
  CheckState(TQuicEcnState.Testing, 'nothing says the marks of this path get through');
end;

procedure TTestQuicEcnValidator.TestWhatWasSentBeforeAMoveDoesNotValidateTheNewPath;
begin
  Mark(4, TQuicPacketSpace.ApplicationData, 1000);
  FEcn.Restart;
  // three of them went before the move and were counted by the peer: nothing of the new path
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(3, 0, 0), 3, 3, True);
  CheckState(TQuicEcnState.Testing, 'still testing');
  Mark(1, TQuicPacketSpace.ApplicationData, 1000);
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(4, 0, 0), 1, FLastMark, True);
  CheckState(TQuicEcnState.Capable, 'a packet of its own is acknowledged');
end;

procedure TTestQuicEcnValidator.TestAfterARestartOnlyThePathsOwnPacketsCountAsLost;
begin
  Mark(3, TQuicPacketSpace.ApplicationData, 1000);
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(2, 0, 0), 2, 2, True);
  FEcn.OnMarkedLost(3);
  FEcn.Restart;
  Mark(TEcnValidator.TestingPackets, TQuicPacketSpace.ApplicationData, 2000);
  CheckTrue(FEcn.Codepoint(2000, 100000) = TQuicEcn.NotEct, 'testing is over');
  // a packet of the path left, declared lost after the move, is nothing of the new one
  FEcn.OnMarkedLost(1);
  FEcn.OnMarkedLost(3);
  Lose(FLastMark - TEcnValidator.TestingPackets + 1, FLastMark - 1);
  CheckState(TQuicEcnState.Unknown, 'one is not lost yet');
  FEcn.OnMarkedLost(FLastMark);
  CheckState(TQuicEcnState.Failed, 'all of the new path lost, whatever the old one had');
end;

procedure TTestQuicEcnValidator.TestEct1OfBeforeIsNoFaultOfTheNewPath;
begin
  Mark(6, TQuicPacketSpace.ApplicationData, 1000);
  // a path that rewrote ECT(0) as ECT(1)
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(2, 1, 0), 3, 3, True);
  CheckState(TQuicEcnState.Failed, 'failed there');
  FEcn.Restart;
  Mark(2, TQuicPacketSpace.ApplicationData, 2000);
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(4, 1, 0), 2, FLastMark, True);
  CheckState(TQuicEcnState.Capable, 'the ECT(1) of the old path is the baseline');
end;

procedure TTestQuicEcnValidator.TestOneProbeTimeoutDoesNotSuspend;
begin
  MakeCapable;
  Timeouts(1);
  CheckPhase(TQuicEcnPhase.Capable, 'the first is the usual tail probe');
  CheckTrue(FEcn.Codepoint(5000, 100000) = TQuicEcn.Ect0, 'marking goes on');
end;

procedure TTestQuicEcnValidator.TestTheSecondProbeTimeoutSuspendsMarkingWhileCapable;
begin
  MakeCapable;
  // the second in a row, whatever the constant says
  Timeouts(2);
  CheckState(TQuicEcnState.Unknown, 'unknown');
  CheckPhase(TQuicEcnPhase.Suspended, 'by the timeouts');
  CheckTrue(FEcn.Codepoint(5000, 100000) = TQuicEcn.NotEct, 'nothing is marked now');
  // more timeouts change nothing
  Timeouts(1);
  CheckPhase(TQuicEcnPhase.Suspended, 'still');
end;

procedure TTestQuicEcnValidator.TestProbeTimeoutsDoNotSuspendWhatIsNotMarking;
begin
  // unknown for lack of an answer to the testing: no suspension to speak of
  Mark(TEcnValidator.TestingPackets, TQuicPacketSpace.ApplicationData, 1000);
  CheckTrue(FEcn.Codepoint(1000, 100000) = TQuicEcn.NotEct, 'testing is over');
  Timeouts(TEcnValidator.SuspendPtos);
  CheckPhase(TQuicEcnPhase.Unknown, 'unknown, not suspended');
  // failed
  Ack(TQuicPacketSpace.ApplicationData, False, Counts(0, 0, 0), 1, 1, True);
  CheckState(TQuicEcnState.Failed, 'failed');
  Timeouts(TEcnValidator.SuspendPtos);
  CheckPhase(TQuicEcnPhase.Failed, 'and failed stays');
end;

procedure TTestQuicEcnValidator.TestTheSecondProbeTimeoutSuspendsTesting;
begin
  Mark(3, TQuicPacketSpace.ApplicationData, 1000);
  Timeouts(1);
  CheckState(TQuicEcnState.Testing, 'one is not enough');
  Timeouts(1);
  CheckPhase(TQuicEcnPhase.Suspended, 'suspended as when capable');
  CheckTrue(FEcn.Codepoint(1000, 100000) = TQuicEcn.NotEct, 'unmarked');
  // what the testing lost to a generic outage does not fail it: the retest starts afresh
  Lose(1, 3);
  CheckState(TQuicEcnState.Unknown, 'the all-lost rule does not take the suspension');
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(0, 0, 0), 0, 0, True);
  CheckPhase(TQuicEcnPhase.Retesting, 'tested again');
end;

procedure TTestQuicEcnValidator.TestTheSecondProbeTimeoutEndsARetest;
begin
  MakeCapable;
  Timeouts(TEcnValidator.SuspendPtos);
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(3, 0, 0), 0, 0, True);
  CheckPhase(TQuicEcnPhase.Retesting, 'retesting');
  Mark(3, TQuicPacketSpace.ApplicationData, 2000);
  Timeouts(1);
  CheckPhase(TQuicEcnPhase.Retesting, 'one is not enough');
  Lose(4, 6);
  Timeouts(1);
  CheckState(TQuicEcnState.Failed, 'the retest ends and every mark of it was lost');
end;

procedure TTestQuicEcnValidator.TestAProbeTimeoutEndsARetestThatLostNothingYet;
begin
  MakeCapable;
  Timeouts(TEcnValidator.SuspendPtos);
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(3, 0, 0), 0, 0, True);
  Mark(3, TQuicPacketSpace.ApplicationData, 2000);
  Timeouts(TEcnValidator.SuspendPtos);
  CheckPhase(TQuicEcnPhase.Unknown, 'unknown, not suspended again');
  CheckTrue(FEcn.Codepoint(2000, 100000) = TQuicEcn.NotEct, 'unmarked');
end;

procedure TTestQuicEcnValidator.TestAnAcknowledgmentThatShowsProgressEndsTheRow;
begin
  MakeCapable;
  Timeouts(1);
  // an acknowledgment of nothing new does not end it
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(3, 0, 0), 0, 0, False);
  Timeouts(1);
  CheckPhase(TQuicEcnPhase.Suspended, 'the second of one row');
  // one that does: the retest starts, and the next timeout is the first of a new row
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(3, 0, 0), 0, 0, True);
  Mark(1, TQuicPacketSpace.ApplicationData, 2000);
  Timeouts(1);
  CheckPhase(TQuicEcnPhase.Retesting, 'one timeout is not two');
end;

procedure TTestQuicEcnValidator.TestASuspendedPathIgnoresAnAcknowledgmentThatRaisesNothing;
begin
  MakeCapable;
  Timeouts(2);
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(3, 0, 0), 0, 0, False);
  CheckPhase(TQuicEcnPhase.Suspended, 'still suspended');
end;

procedure TTestQuicEcnValidator.TestASuspendedPathFailsOnACountThatWentDown;
begin
  MakeCapable;
  Timeouts(2);
  // the peer reports fewer ECT(0) than before
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(1, 0, 0), 0, 0, True);
  CheckState(TQuicEcnState.Failed, 'failed');
end;

procedure TTestQuicEcnValidator.TestATimeoutBeforeAnyMarkEndsNothing;
begin
  Timeouts(TEcnValidator.SuspendPtos);
  CheckState(TQuicEcnState.Testing, 'nothing was marked');
  CheckTrue(FEcn.Codepoint(1000, 100000) = TQuicEcn.Ect0, 'and testing begins');
end;

procedure TTestQuicEcnValidator.TestAMarkOfThisValidationAcknowledgedAfterSuspensionIsCapable;
begin
  MakeCapable;
  Mark(2, TQuicPacketSpace.ApplicationData, 2000);
  Timeouts(TEcnValidator.SuspendPtos);
  CheckPhase(TQuicEcnPhase.Suspended, 'suspended');
  // the outage was not of the marks: what was sent marked before it is acknowledged
  AckAll(2);
  CheckPhase(TQuicEcnPhase.Capable, 'capable again');
  CheckTrue(FEcn.Codepoint(5000, 100000) = TQuicEcn.Ect0, 'marking again');
end;

procedure TTestQuicEcnValidator.TestAnAcknowledgmentOfNoMarkAfterSuspensionTestsAgain;
begin
  MakeCapable;
  // marks 4 and 5 go out and are not acknowledged; 4 is declared lost while capable
  Mark(2, TQuicPacketSpace.ApplicationData, 2000);
  FEcn.OnMarkedLost(4);
  Timeouts(TEcnValidator.SuspendPtos);
  // an acknowledgment of unmarked probes only
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(3, 0, 0), 0, 0, True);
  CheckState(TQuicEcnState.Testing, 'testing');
  CheckPhase(TQuicEcnPhase.Retesting, 'again, as a retest');
  CheckTrue(FEcn.Codepoint(3000, 100000) = TQuicEcn.Ect0, 'with marks');
  // what was marked before the retest counts for nothing in it
  FEcn.OnMarkedLost(5);
  Mark(TEcnValidator.TestingPackets, TQuicPacketSpace.ApplicationData, 3000);
  CheckTrue(FEcn.Codepoint(3000, 100000) = TQuicEcn.NotEct, 'ten are enough');
  CheckPhase(TQuicEcnPhase.Unknown, 'unknown, and not suspended');
  Lose(FLastMark - TEcnValidator.TestingPackets + 1, FLastMark - 1);
  CheckState(TQuicEcnState.Unknown, 'one is not lost yet');
  FEcn.OnMarkedLost(FLastMark);
  CheckState(TQuicEcnState.Failed, 'every mark of the retest lost');
end;

procedure TTestQuicEcnValidator.TestAnOldMarkDoesNotValidateTheRetest;
begin
  MakeCapable;
  Mark(2, TQuicPacketSpace.ApplicationData, 2000);
  Timeouts(TEcnValidator.SuspendPtos);
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(3, 0, 0), 0, 0, True);
  CheckPhase(TQuicEcnPhase.Retesting, 'retesting from mark 6');
  // mark 5 arrives late: it says nothing of the retest
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(4, 0, 0), 1, 5, True);
  CheckPhase(TQuicEcnPhase.Retesting, 'still');
  Mark(1, TQuicPacketSpace.ApplicationData, 3000);
  Ack(TQuicPacketSpace.ApplicationData, True, Counts(5, 0, 0), 1, FLastMark, True);
  CheckPhase(TQuicEcnPhase.Capable, 'a mark of its own does');
end;

procedure TTestQuicEcnValidator.TestAnUnsuspendedUnknownTakesAnyMarkOfThePath;
begin
  Mark(TEcnValidator.TestingPackets, TQuicPacketSpace.ApplicationData, 1000);
  CheckTrue(FEcn.Codepoint(1000, 100000) = TQuicEcn.NotEct, 'testing is over');
  CheckPhase(TQuicEcnPhase.Unknown, 'unknown');
  AckAll(1);
  CheckPhase(TQuicEcnPhase.Capable, 'one of its marks is enough');
end;

{ TTestQuicEcnReceiveCounts }

procedure TTestQuicEcnReceiveCounts.TestACePacketThatCallsForAnAcknowledgmentGetsItAtOnce;
var
  LAck: TAckManager;
begin
  // each case on its own, so that no earlier packet takes the count to the threshold
  LAck := TAckManager.Create(TQuicPacketSpace.ApplicationData, 25000);
  try
    LAck.OnPacketReceived(1000, 0, True);
    LAck.CountEcn(TQuicEcn.Ect0, True);
    CheckFalse(LAck.IsAckDue(1000), 'a marked packet waits as any');
  finally
    LAck.Free;
  end;
  LAck := TAckManager.Create(TQuicPacketSpace.ApplicationData, 25000);
  try
    LAck.OnPacketReceived(1000, 0, False);
    LAck.CountEcn(TQuicEcn.Ce, False);
    CheckFalse(LAck.IsAckDue(1000), 'one that elicits nothing waits');
  finally
    LAck.Free;
  end;
  LAck := TAckManager.Create(TQuicPacketSpace.ApplicationData, 25000);
  try
    LAck.OnPacketReceived(1000, 0, True);
    LAck.CountEcn(TQuicEcn.Ce, True);
    CheckTrue(LAck.IsAckDue(1000), 'CE is acknowledged at once (RFC 9000 13.2.1)');
  finally
    LAck.Free;
  end;
end;

procedure TTestQuicEcnReceiveCounts.TestEachCodepointHasItsCount;
var
  LAck: TAckManager;
  LCounts: TQuicEcnCounts;
begin
  LAck := TAckManager.Create(TQuicPacketSpace.ApplicationData, 25000);
  try
    LAck.CountEcn(TQuicEcn.NotEct, False);
    LAck.CountEcn(TQuicEcn.Ect0, False);
    LAck.CountEcn(TQuicEcn.Ect0, False);
    LAck.CountEcn(TQuicEcn.Ect1, False);
    LAck.CountEcn(TQuicEcn.Ce, False);
    LAck.CountEcn(TQuicEcn.Ce, False);
    LAck.CountEcn(TQuicEcn.Ce, False);
    LCounts := LAck.EcnCounts;
    CheckEqualsUInt64(2, LCounts.Ect0, 'ECT(0)');
    CheckEqualsUInt64(1, LCounts.Ect1, 'ECT(1)');
    CheckEqualsUInt64(3, LCounts.Ce, 'CE');
  finally
    LAck.Free;
  end;
end;

{ TEcnLog }

constructor TEcnLog.Create;
begin
  inherited Create;
  PerController := TList<Int32>.Create;
end;

destructor TEcnLog.Destroy;
begin
  PerController.Free;
  inherited Destroy;
end;

{ TEcnCountingController }

constructor TEcnCountingController.Create(const AInner: ICongestionController;
  ALog: TEcnLog);
begin
  inherited Create;
  FInner := AInner;
  FLog := ALog;
  FId := ALog.PerController.Add(0);
end;

procedure TEcnCountingController.OnPacketSent(ANow: TQuicInstant;
  const APacket: TQuicSentPacketInfo);
begin
  FInner.OnPacketSent(ANow, APacket);
end;

function TEcnCountingController.HoldsAppLimited: Boolean;
begin
  Result := FInner.HoldsAppLimited;
end;

procedure TEcnCountingController.OnPacketsAcked(ANow: TQuicInstant; const AAck: TQuicAckSummary;
  const ARtt: TQuicRttSnapshot; const ARate: TQuicRateSample);
begin
  FInner.OnPacketsAcked(ANow, AAck, ARtt, ARate);
end;

procedure TEcnCountingController.OnPacketLost(ANow: TQuicInstant;
  const APacket: TQuicLostPacketInfo);
begin
  FInner.OnPacketLost(ANow, APacket);
end;

procedure TEcnCountingController.OnCongestionEvent(ANow: TQuicInstant;
  ASentTime: TQuicInstant; APersistent, AFromEcn: Boolean; ALostBytes: Int64);
var
  LBefore: Int64;
begin
  LBefore := FInner.CongestionWindow;
  if AFromEcn then
  begin
    Inc(FLog.EcnEvents);
    FLog.PerController[FId] := FLog.PerController[FId] + 1;
  end
  else
    Inc(FLog.LossEvents);
  FInner.OnCongestionEvent(ANow, ASentTime, APersistent, AFromEcn, ALostBytes);
  if AFromEcn and (FInner.CongestionWindow < LBefore) then
    Inc(FLog.EcnReductions);
end;

procedure TEcnCountingController.OnMaxUdpPayloadSizeChanged(ASize: Int32);
begin
  FInner.OnMaxUdpPayloadSizeChanged(ASize);
end;

function TEcnCountingController.SlowStartThreshold: Int64;
begin
  Result := FInner.SlowStartThreshold;
end;

function TEcnCountingController.CongestionWindow: Int64;
begin
  Result := FInner.CongestionWindow;
end;

function TEcnCountingController.PacingRate(const ARtt: TQuicRttSnapshot): UInt64;
begin
  Result := FInner.PacingRate(ARtt);
end;

function TEcnCountingController.Clone: ICongestionController;
begin
  Result := TEcnCountingController.Create(FInner.Clone, FLog);
end;

{ TEcnCountingFactory }

constructor TEcnCountingFactory.Create(ALog: TEcnLog);
begin
  inherited Create;
  FLog := ALog;
end;

function TEcnCountingFactory.CreateController(AMaxUdpPayloadSize: Int32): ICongestionController;
begin
  Result := TEcnCountingController.Create(
    TCubicController.Create(AMaxUdpPayloadSize) as ICongestionController, FLog);
end;

function TEcnCountingFactory.RequiresPacing: Boolean;
begin
  Result := False;
end;

{ TTestQuicEcn }

procedure TTestQuicEcn.SetUp;
begin
  inherited SetUp;
  FLog := TEcnLog.Create;
  FBudget := 5000000;
end;

procedure TTestQuicEcn.TearDown;
begin
  FreeAndNil(FPair);
  FreeAndNil(FSetup);
  FreeAndNil(FLog);
  inherited TearDown;
end;

procedure TTestQuicEcn.Prepare(AMode: TSupportQuicEcnMode; AMigration: Boolean);
var
  LSetup: TSupportQuicSetup;
  LFactory: ICongestionControllerFactory;
begin
  FreeAndNil(FPair);
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LFactory := TEcnCountingFactory.Create(FLog);
    LSetup.ServerTransport.WithCongestion(LFactory);
    LSetup.ServerMigration := AMigration;
    LSetup.ServerTransport.WithMaxIdleTimeoutMs(600000);
    LSetup.ClientTransport.WithMaxIdleTimeoutMs(600000);
    if not FMtu then
      LSetup.WithoutPathMtu;
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Link.EcnMode := AMode;
end;

procedure TTestQuicEcn.Establish(AMode: TSupportQuicEcnMode; AMigration: Boolean);
begin
  Prepare(AMode, AMigration);
  FPair.Connect;
  CheckTrue(FPair.Handshake(FBudget), 'completes');
  FPair.RunFor(1000000);
end;

procedure TTestQuicEcn.FailAMoveOfTheServer;
var
  LFrames: TArray<TQuicFrame>;
  LId: UInt64;
  LData: TBytes;
  LSteps: Int32;
begin
  FPair.RunFor(500000);
  FPair.Link.Block(TQuicSide.Client, True);
  FPair.Link.Block(TQuicSide.Server, True);
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  // a number above the client's, and near enough for the client's later ones to be read
  FPair.InjectFrom(TQuicSide.Server, Victim, TSupportQuicWire.Forge(TQuicSide.Server,
    TQuicPacketType.OneRtt, 100, LFrames, nil, 100));
  // something of the server's in flight there, for its probe timeouts
  StartDownload(2000, LId, LData);
  LSteps := 0;
  while (FPair.EventCount(TQuicSide.Server,
    TQuicConnectionEventKind.PathValidationFailed) = 0) and (LSteps < 1000) and FPair.Step do
    Inc(LSteps);
  CheckEquals(1, FPair.EventCount(TQuicSide.Server,
    TQuicConnectionEventKind.PathValidationFailed), 'the validation failed');
end;

procedure TTestQuicEcn.PrepareResumption(AMode: TSupportQuicEcnMode);
begin
  FreeAndNil(FPair);
  FreeAndNil(FSetup);
  FSetup := TSupportQuicTls.EarlyDataSetup;
  // a first connection earns the ticket
  FPair := FSetup.NewPair;
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'the first connection');
  FPair.RunFor(500000);
  FreeAndNil(FPair);
  FPair := FSetup.NewPair;
  FPair.Link.Delay := 10000;
  FPair.Link.EcnMode := AMode;
  FPair.Connect;
end;

function TTestQuicEcn.SendEarly(const AData: TBytes): UInt64;
var
  LStreams: IQuicStreams;
begin
  LStreams := FPair.Client.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, Result),
    'a stream before the handshake');
  CheckEquals(System.Length(AData), LStreams.Write(Result, AData, 0, System.Length(AData)),
    'all taken');
  LStreams.Finish(Result);
  LStreams := nil;
end;

function TTestQuicEcn.Seen(ASide: TQuicSide; const AState: string): Int32;
begin
  Result := FPair.Recorder(ASide).CountDetail(TQuicTraceEventKind.EcnStateChanged, AState);
end;

function TTestQuicEcn.Trail(ASide: TQuicSide): string;
var
  LI: Int32;
  LEvent: TQuicTraceEvent;
begin
  Result := '';
  for LI := 0 to FPair.Recorder(ASide).Count(TQuicTraceEventKind.EcnStateChanged) - 1 do
  begin
    LEvent := FPair.Recorder(ASide).Event(TQuicTraceEventKind.EcnStateChanged, LI);
    if Result <> '' then
      Result := Result + ',';
    Result := Result + TSupportQuicTraceRecorder.DetailOf(LEvent);
  end;
end;

function TTestQuicEcn.WhenSeen(ASide: TQuicSide; const AState: string;
  ANth: Int32): TQuicInstant;
var
  LI, LFound: Int32;
  LEvent: TQuicTraceEvent;
begin
  Result := 0;
  LFound := 0;
  for LI := 0 to FPair.Recorder(ASide).Count(TQuicTraceEventKind.EcnStateChanged) - 1 do
  begin
    LEvent := FPair.Recorder(ASide).Event(TQuicTraceEventKind.EcnStateChanged, LI);
    if TSupportQuicTraceRecorder.DetailOf(LEvent) = AState then
    begin
      Inc(LFound);
      if LFound = ANth then
        Exit(LEvent.Time);
    end;
  end;
  Fail(Format('no trace %d of ecn %s', [ANth, AState]));
end;

function TTestQuicEcn.RunUntilSeen(ASide: TQuicSide; const AState: string; ACount: Int32;
  AMax: TQuicDuration): Boolean;
var
  LEnd: TQuicInstant;
begin
  LEnd := FPair.Clock.Now + AMax;
  while (Seen(ASide, AState) < ACount) and (FPair.Clock.Now < LEnd) do
    FPair.RunFor(5000);
  Result := Seen(ASide, AState) >= ACount;
end;

procedure TTestQuicEcn.StartDownload(ALength: Int32; out AId: UInt64; out AData: TBytes);
var
  LStreams: IQuicStreams;
begin
  LStreams := FPair.Server.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, AId), 'a stream');
  AData := TSupportQuicPair.Pattern(ALength, 5);
  LStreams.Write(AId, AData, 0, ALength);
  LStreams.Finish(AId);
  LStreams := nil;
end;

function TTestQuicEcn.Transfer(ALength: Int32): Boolean;
var
  LData, LReceived: TBytes;
  LId: UInt64;
begin
  StartDownload(ALength, LId, LData);
  Result := FPair.Receive(TQuicSide.Client, LId, ALength, 120000000, LReceived) and
    SameBytes(LReceived, LData);
end;

function TTestQuicEcn.SentSince(ATowards: TQuicSide; AFrom: TQuicInstant): Int32;
var
  LI: Int32;
begin
  Result := 0;
  for LI := 0 to FPair.SentCount - 1 do
    if (FPair.Sent(LI).Towards = ATowards) and (FPair.Sent(LI).SentAt >= AFrom) then
      Inc(Result);
end;

function TTestQuicEcn.MarkedBetween(ATowards: TQuicSide; AFrom, ATo: TQuicInstant): Int32;
var
  LI: Int32;
begin
  Result := 0;
  for LI := 0 to FPair.SentCount - 1 do
    if (FPair.Sent(LI).Towards = ATowards) and (FPair.Sent(LI).Ecn = TQuicEcn.Ect0) and
      (FPair.Sent(LI).SentAt >= AFrom) and (FPair.Sent(LI).SentAt < ATo) then
      Inc(Result);
end;

function TTestQuicEcn.MarkedSince(ATowards: TQuicSide; AFrom: TQuicInstant): Int32;
begin
  Result := MarkedBetween(ATowards, AFrom, High(TQuicInstant));
end;

function TTestQuicEcn.CountCodepoint(ATowards: TQuicSide; ACodepoint: TQuicEcn;
  AFrom: Int32): Int32;
var
  LI: Int32;
begin
  Result := 0;
  for LI := AFrom to FPair.SentCount - 1 do
    if (FPair.Sent(LI).Towards = ATowards) and (FPair.Sent(LI).Ecn = ACodepoint) then
      Inc(Result);
end;

function TTestQuicEcn.MarkedPackets(ATowards: TQuicSide; AType: TQuicPacketType): Int32;
var
  LI, LJ: Int32;
  LPackets: TArray<TSupportQuicPacket>;
begin
  Result := 0;
  for LI := 0 to FPair.SentCount - 1 do
    if (FPair.Sent(LI).Towards = ATowards) and (FPair.Sent(LI).Ecn = TQuicEcn.Ect0) then
    begin
      LPackets := TSupportQuicWire.Parse(FPair.Sent(LI).Data, ATowards);
      for LJ := 0 to System.Length(LPackets) - 1 do
        if LPackets[LJ].PacketType = AType then
          Inc(Result);
    end;
end;

function TTestQuicEcn.LastEcnFrame(ATowards: TQuicSide; AType: TQuicPacketType;
  out AFrame: TQuicFrame): Boolean;
var
  LI, LJ, LK: Int32;
  LPackets: TArray<TSupportQuicPacket>;
begin
  // the acknowledgments travel the other way: those to ATowards were sent by its peer
  AFrame := Default(TQuicFrame);
  Result := False;
  for LI := 0 to FPair.SentCount - 1 do
    if FPair.Sent(LI).Towards = ATowards then
    begin
      LPackets := TSupportQuicWire.Parse(FPair.Sent(LI).Data, ATowards);
      for LJ := 0 to System.Length(LPackets) - 1 do
        if LPackets[LJ].PacketType = AType then
          for LK := 0 to System.Length(LPackets[LJ].Frames) - 1 do
            if (LPackets[LJ].Frames[LK].Kind = TQuicFrameKind.Ack) and
              LPackets[LJ].Frames[LK].HasEcnCounts then
            begin
              AFrame := LPackets[LJ].Frames[LK];
              Result := True;
            end;
    end;
end;

function TTestQuicEcn.Victim: TQuicAddress;
begin
  Result := FPair.ClientAddress;
  Result.Octets[3] := 99;
  Result.Port := 4000;
end;

procedure TTestQuicEcn.TestAPassingLinkMakesBothSidesCapable;
begin
  Establish(TSupportQuicEcnMode.Pass, False);
  CheckTrue(Transfer(50000), 'a transfer');
  CheckEquals(1, Seen(TQuicSide.Client, 'capable'), 'the client is capable');
  CheckEquals(1, Seen(TQuicSide.Server, 'capable'), 'the server is capable');
  CheckEquals(0, Seen(TQuicSide.Client, 'failed') + Seen(TQuicSide.Server, 'failed'),
    'nothing failed');
  // both sides marked their first datagram, and the Initial too
  CheckTrue(FPair.Sent(0).Ecn = TQuicEcn.Ect0, 'the first datagram is marked');
end;

procedure TTestQuicEcn.TestTheProbesOfPathMtuDiscoveryAreNoPartOfTheValidation;
begin
  FMtu := True;
  Establish(TSupportQuicEcnMode.Pass, False);
  CheckTrue(Transfer(50000), 'a transfer');
  CheckEquals(1472, FPair.Client.Info.MaxUdpPayloadSize, 'the client found its size');
  CheckEquals(1472, FPair.Server.Info.MaxUdpPayloadSize, 'the server found its size');
  CheckEquals(1, Seen(TQuicSide.Client, 'capable'), 'the client is capable');
  CheckEquals(1, Seen(TQuicSide.Server, 'capable'), 'the server is capable');
  CheckEquals(0, Seen(TQuicSide.Client, 'failed') + Seen(TQuicSide.Server, 'failed'),
    'nothing failed');
end;

procedure TTestQuicEcn.TestTheCountsAreExactAndADuplicateIsNotCounted;
var
  LI: Int32;
  LCopy: TBytes;
  LFrame: TQuicFrame;
begin
  Establish(TSupportQuicEcnMode.Pass, False);
  FPair.Client.Ping;
  FPair.RunFor(200000);
  LCopy := nil;
  for LI := FPair.SentCount - 1 downto 0 do
    if (FPair.Sent(LI).Towards = TQuicSide.Server) and
      (FPair.Sent(LI).Ecn = TQuicEcn.Ect0) then
    begin
      LCopy := FPair.Sent(LI).Data;
      Break;
    end;
  CheckTrue(System.Length(LCopy) > 0, 'a marked packet of the client');
  // a copy of it, again as ECT(0): a duplicate, which counts for nothing
  FPair.InjectFrom(TQuicSide.Server, FPair.ClientAddress, LCopy, TQuicEcn.Ect0);
  FPair.Client.Ping;
  FPair.RunFor(200000);
  CheckTrue(LastEcnFrame(TQuicSide.Client, TQuicPacketType.OneRtt, LFrame), 'an ACK_ECN');
  CheckEqualsUInt64(MarkedPackets(TQuicSide.Server, TQuicPacketType.OneRtt),
    LFrame.Ect0, 'exactly the packets that arrived marked');
  CheckEqualsUInt64(0, LFrame.Ce, 'no CE');
  CheckEqualsUInt64(0, LFrame.Ect1, 'no ECT(1)');
end;

procedure TTestQuicEcn.TestCoalescedPacketsAreCountedEach;
var
  LFrame: TQuicFrame;
begin
  Establish(TSupportQuicEcnMode.Pass, False);
  // the server's first flight is one datagram of an Initial and a Handshake packet, both
  // marked; the client reports both
  CheckTrue(LastEcnFrame(TQuicSide.Server, TQuicPacketType.Initial, LFrame),
    'the client counts its Initial');
  CheckTrue(LFrame.Ect0 >= 1, 'an Initial packet marked');
  CheckTrue(LastEcnFrame(TQuicSide.Server, TQuicPacketType.Handshake, LFrame),
    'and its Handshake packets');
  CheckTrue(LFrame.Ect0 >= 1, 'a Handshake packet marked');
end;

procedure TTestQuicEcn.TestBleachingFailsBothSidesAndTheMarksStop;
var
  LFrom: Int32;
begin
  Establish(TSupportQuicEcnMode.Bleach, False);
  CheckTrue(Transfer(50000), 'the transfer still completes');
  CheckEquals(1, Seen(TQuicSide.Client, 'failed'), 'the client fails');
  CheckEquals(1, Seen(TQuicSide.Server, 'failed'), 'the server fails');
  LFrom := FPair.SentCount;
  FPair.Client.Ping;
  FPair.Server.Ping;
  FPair.RunFor(200000);
  CheckTrue(FPair.SentCount > LFrom, 'datagrams went');
  CheckEquals(0, CountCodepoint(TQuicSide.Server, TQuicEcn.Ect0, LFrom),
    'none marked to the server');
  CheckEquals(0, CountCodepoint(TQuicSide.Client, TQuicEcn.Ect0, LFrom),
    'none marked to the client');
end;

procedure TTestQuicEcn.TestRemarkingToEct1FailsBothSides;
begin
  Establish(TSupportQuicEcnMode.Remark, False);
  CheckTrue(Transfer(50000), 'the transfer completes');
  CheckEquals(1, Seen(TQuicSide.Client, 'failed'), 'the client fails');
  CheckEquals(1, Seen(TQuicSide.Server, 'failed'), 'the server fails');
  CheckEquals(0, Seen(TQuicSide.Server, 'capable'), 'never capable');
end;

procedure TTestQuicEcn.TestAHostThatReadsNoCodepointFailsAfterTheFirstAcknowledgment;
var
  LFrom: Int32;
begin
  Establish(TSupportQuicEcnMode.Absent, False);
  CheckTrue(Transfer(50000), 'the transfer completes');
  CheckEquals(1, Seen(TQuicSide.Client, 'failed'), 'the client fails');
  CheckEquals(1, Seen(TQuicSide.Server, 'failed'), 'the server fails');
  CheckEquals(0, FLog.EcnEvents, 'and no congestion event came of it');
  // the only mark of a side after the failure is the testing before it
  LFrom := FPair.SentCount;
  FPair.Client.Ping;
  FPair.RunFor(200000);
  CheckEquals(0, CountCodepoint(TQuicSide.Server, TQuicEcn.Ect0, LFrom), 'unmarked after');
end;

procedure TTestQuicEcn.TestACeMarkingLinkGivesCongestionEventsWithoutLoss;
begin
  Establish(TSupportQuicEcnMode.Pass, False);
  FPair.Link.CePercent := 2;
  CheckTrue(Transfer(300000), 'the transfer completes');
  CheckEquals(0, FPair.Link.LostCount, 'the link lost nothing');
  CheckTrue(FLog.EcnEvents > 0, 'CE marks are congestion events');
  CheckEquals(0, FLog.LossEvents, 'and no loss was needed');
  CheckEquals(0, Seen(TQuicSide.Server, 'failed'), 'the validation holds');
  // the window is cut when it can be, and not once for each mark
  CheckTrue(FLog.EcnReductions > 0, 'the window was reduced');
  CheckTrue(FLog.EcnReductions < FLog.EcnEvents,
    Format('once for each recovery period: %d reductions of %d events',
    [FLog.EcnReductions, FLog.EcnEvents]));
end;

procedure TTestQuicEcn.TestAnIpChangeTestsAgain;
var
  LNew: TQuicAddress;
begin
  Establish(TSupportQuicEcnMode.Pass, True);
  CheckTrue(Transfer(20000), 'a transfer');
  CheckEquals(1, Seen(TQuicSide.Server, 'capable'), 'capable first');
  LNew := FPair.ClientAddress;
  LNew.Octets[3] := LNew.Octets[3] + 7;
  FPair.RebindClient(LNew);
  FPair.Client.Ping;
  FPair.RunFor(2000000);
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'the server moved');
  CheckEquals(1, Seen(TQuicSide.Server, 'testing'), 'testing again on the new address');
  CheckEquals(1, Seen(TQuicSide.Server, 'capable'), 'not capable on what was sent before');
  // what it sends there is marked and acknowledged
  CheckTrue(Transfer(20000), 'a transfer on the new address');
  CheckEquals(2, Seen(TQuicSide.Server, 'capable'), 'capable again');
end;

procedure TTestQuicEcn.TestAFailedMoveTestsThePathReturnedToAgain;
begin
  Establish(TSupportQuicEcnMode.Pass, True);
  CheckTrue(Transfer(20000), 'a transfer');
  CheckEquals(1, Seen(TQuicSide.Server, 'capable'), 'capable first');
  FailAMoveOfTheServer;
  CheckEquals('capable,testing', Trail(TQuicSide.Server), 'the path returned to is tested again');
  FPair.Link.Block(TQuicSide.Client, False);
  FPair.Link.Block(TQuicSide.Server, False);
  CheckTrue(Transfer(20000), 'another transfer');
  // the acknowledgments of it arrive
  FPair.RunFor(1000000);
  CheckEquals(2, Seen(TQuicSide.Server, 'capable'), 'and validates');
end;

procedure TTestQuicEcn.TestAFailedMoveLeavesAFailedPathFailed;
begin
  Establish(TSupportQuicEcnMode.Bleach, True);
  CheckTrue(Transfer(20000), 'a transfer');
  CheckEquals('failed', Trail(TQuicSide.Server), 'the path bleaches');
  FailAMoveOfTheServer;
  CheckEquals('failed,testing,failed', Trail(TQuicSide.Server), 'as it was left');
end;

procedure TTestQuicEcn.TestAReturnToAPathThatFailedLeavesItFailed;
var
  LOld, LNew: TQuicAddress;
begin
  Establish(TSupportQuicEcnMode.Bleach, True);
  CheckTrue(Transfer(20000), 'a transfer');
  CheckEquals('failed', Trail(TQuicSide.Server), 'the path bleaches');
  // the other path keeps the codepoints
  FPair.Link.EcnMode := TSupportQuicEcnMode.Pass;
  LOld := FPair.ClientAddress;
  LNew := LOld;
  LNew.Octets[3] := LNew.Octets[3] + 7;
  FPair.RebindClient(LNew);
  FPair.Client.Ping;
  CheckTrue(Transfer(20000), 'a transfer on the new address');
  FPair.RunFor(1000000);
  CheckEquals('failed,testing,capable', Trail(TQuicSide.Server), 'the new path');
  FPair.RebindClient(LOld);
  FPair.Client.Ping;
  FPair.RunFor(1000000);
  CheckEquals('failed,testing,capable,failed', Trail(TQuicSide.Server), 'the one left');
  // and back, to the path that was capable
  FPair.RebindClient(LNew);
  FPair.Client.Ping;
  FPair.RunFor(1000000);
  CheckEquals(2, Seen(TQuicSide.Server, 'testing'), 'is tested, not failed');
end;

procedure TTestQuicEcn.TestACongestionSignalAboutThePathLeftIsNotOneOfTheNewPath;
var
  LStreams: IQuicStreams;
  LData: TBytes;
  LId: UInt64;
  LNew: TQuicAddress;
begin
  Establish(TSupportQuicEcnMode.Pass, True);
  // everything the server sends in this burst arrives marked CE
  FPair.Link.CePercent := 100;
  LStreams := FPair.Server.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'a stream');
  LData := TSupportQuicPair.Pattern(12000, 5);
  LStreams.Write(LId, LData, 0, 12000);
  LStreams.Finish(LId);
  LStreams := nil;
  FPair.Flush;
  FPair.Link.CePercent := 0;
  // the client moves before the burst reaches it, and acknowledges it from the new address
  LNew := FPair.ClientAddress;
  LNew.Octets[3] := LNew.Octets[3] + 7;
  FPair.RebindClient(LNew);
  FPair.Client.Ping;
  FPair.RunFor(2000000);
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'the server moved');
  CheckEquals(2, FLog.PerController.Count, 'a controller for the new address');
  CheckEquals(0, FLog.PerController[1],
    'what the marks of the old path said is nothing to the new one');
end;

procedure TTestQuicEcn.TestOneProbeTimeoutDoesNotSuspend;
var
  LId: UInt64;
  LData, LReceived: TBytes;
  LFrom: Int32;
begin
  Establish(TSupportQuicEcnMode.Pass, False);
  CheckTrue(Transfer(20000), 'a transfer');
  CheckEquals(1, Seen(TQuicSide.Server, 'capable'), 'capable');
  // the next flight of the server is lost, and its probe timeout fires once
  FPair.LoseBurst(TQuicSide.Client, FPair.Bursts(TQuicSide.Client));
  LFrom := FPair.SentCount;
  StartDownload(5000, LId, LData);
  FPair.Flush;
  CheckTrue(FPair.Receive(TQuicSide.Client, LId, 5000, 20000000, LReceived) and
    SameBytes(LReceived, LData), 'the data arrives');
  FPair.RunFor(1000000);
  CheckTrue(FPair.SentCount > LFrom, 'datagrams went');
  CheckEquals(0, Seen(TQuicSide.Server, 'unknown suspended'), 'not suspended');
  CheckEquals(0, CountCodepoint(TQuicSide.Client, TQuicEcn.NotEct, LFrom), 'marking went on');
  CheckEquals(1, Seen(TQuicSide.Server, 'capable'), 'and capable');
end;

procedure TTestQuicEcn.TestTwoProbeTimeoutsWhileCapableSendUnmarked;
var
  LId: UInt64;
  LData: TBytes;
  LWhen, LRetest: TQuicInstant;
begin
  Establish(TSupportQuicEcnMode.Pass, False);
  CheckTrue(Transfer(20000), 'a transfer');
  CheckEquals(1, Seen(TQuicSide.Server, 'capable'), 'capable');
  // from now on the path drops what is marked, both ways
  StartDownload(300000, LId, LData);
  FPair.Link.EcnMode := TSupportQuicEcnMode.DropMarked;
  FPair.Flush;
  CheckTrue(RunUntilSeen(TQuicSide.Server, 'unknown suspended', 1, 20000000),
    'the second probe timeout suspends marking');
  LWhen := WhenSeen(TQuicSide.Server, 'unknown suspended', 1);
  // the first acknowledgment of what is unmarked starts the retest, which marks again
  CheckTrue(RunUntilSeen(TQuicSide.Server, 'testing retest', 1, 20000000), 'then tested again');
  LRetest := WhenSeen(TQuicSide.Server, 'testing retest', 1);
  CheckEquals(0, MarkedBetween(TQuicSide.Client, LWhen, LRetest),
    'nothing the server sends is marked until then');
  CheckTrue(SentSince(TQuicSide.Client, LWhen) > 0, 'and it went on probing');
end;

procedure TTestQuicEcn.TestAGenericOutageKeepsEcn;
var
  LId: UInt64;
  LData, LReceived: TBytes;
  LSuspended, LCapable: TQuicInstant;
begin
  Establish(TSupportQuicEcnMode.Pass, False);
  CheckTrue(Transfer(20000), 'a transfer');
  StartDownload(300000, LId, LData);
  FPair.Flush;
  // nothing reaches the server for a while: the acknowledgments of what it marked are lost
  FPair.Link.Block(TQuicSide.Server, True);
  CheckTrue(RunUntilSeen(TQuicSide.Server, 'unknown suspended', 1, 20000000), 'suspended');
  FPair.RunFor(500000);
  FPair.Link.Block(TQuicSide.Server, False);
  CheckTrue(FPair.Receive(TQuicSide.Client, LId, 300000, 120000000, LReceived) and
    SameBytes(LReceived, LData), 'the transfer completes');
  FPair.RunFor(1000000);
  // the first acknowledgment says the marks got through: no retest, and capable again
  CheckEquals(1, Seen(TQuicSide.Server, 'unknown suspended'), 'once suspended');
  CheckEquals(2, Seen(TQuicSide.Server, 'capable'), 'capable again');
  CheckEquals(0, Seen(TQuicSide.Server, 'testing retest'), 'without a retest');
  CheckEquals(0, Seen(TQuicSide.Server, 'failed'), 'and never failed');
  LSuspended := WhenSeen(TQuicSide.Server, 'unknown suspended', 1);
  LCapable := WhenSeen(TQuicSide.Server, 'capable', 2);
  CheckEquals(0, MarkedBetween(TQuicSide.Client, LSuspended, LCapable),
    'nothing was marked in between');
end;

procedure TTestQuicEcn.TestABlackHoleRetestsAndFails;
var
  LOk: Boolean;
  LId: UInt64;
  LData, LReceived: TBytes;
  LFrom: Int32;
  LFailed: TQuicInstant;
begin
  Establish(TSupportQuicEcnMode.Pass, False);
  CheckTrue(Transfer(20000), 'a transfer');
  StartDownload(1000000, LId, LData);
  FPair.Link.EcnMode := TSupportQuicEcnMode.DropMarked;
  LFrom := FPair.SentCount;
  FPair.Flush;
  LOk := FPair.Receive(TQuicSide.Client, LId, 1000000, 600000000, LReceived) and
    SameBytes(LReceived, LData);
  CheckTrue(LOk, 'the transfer completes');
  CheckEquals(1, Seen(TQuicSide.Server, 'unknown suspended'), 'suspended');
  CheckEquals(1, Seen(TQuicSide.Server, 'testing retest'), 'tested again');
  CheckEquals(1, Seen(TQuicSide.Server, 'unknown'), 'unknown when the test ends');
  CheckEquals(1, Seen(TQuicSide.Server, 'failed'), 'and failed');
  CheckEquals(1, Seen(TQuicSide.Server, 'capable'), 'it was capable only before');
  // a failed path is not tested again, and nothing is marked on it
  LFailed := WhenSeen(TQuicSide.Server, 'failed', 1);
  LFrom := FPair.SentCount;
  FPair.RunFor(120000000);
  FPair.Client.Ping;
  FPair.Server.Ping;
  FPair.RunFor(1000000);
  CheckTrue(FPair.SentCount > LFrom, 'datagrams went');
  CheckEquals(0, MarkedSince(TQuicSide.Client, LFailed + 1), 'none marked after the failure');
  CheckEquals(1, Seen(TQuicSide.Server, 'testing retest'), 'no second test');
end;

procedure TTestQuicEcn.TestAPathThatRecoversRetestsToCapable;
var
  LId: UInt64;
  LData, LReceived: TBytes;
begin
  Establish(TSupportQuicEcnMode.Pass, False);
  CheckTrue(Transfer(20000), 'a transfer');
  StartDownload(500000, LId, LData);
  FPair.Link.EcnMode := TSupportQuicEcnMode.DropMarked;
  FPair.Flush;
  CheckTrue(RunUntilSeen(TQuicSide.Server, 'unknown suspended', 1, 20000000), 'suspended');
  // the path stops dropping what is marked before the retest has marks to lose
  FPair.Link.EcnMode := TSupportQuicEcnMode.Pass;
  CheckTrue(FPair.Receive(TQuicSide.Client, LId, 500000, 120000000, LReceived) and
    SameBytes(LReceived, LData), 'the transfer completes');
  FPair.RunFor(1000000);
  CheckEquals(1, Seen(TQuicSide.Server, 'testing retest'), 'tested again');
  CheckEquals(2, Seen(TQuicSide.Server, 'capable'), 'and capable again');
  CheckEquals(0, Seen(TQuicSide.Server, 'failed'), 'never failed');
end;

procedure TTestQuicEcn.TestADroppingPathFailsWhileThePeerKeepsTalking;
const
  Upload = 30000;
var
  LServerId, LUp: UInt64;
  LI: Int32;
  LChunk, LData, LReceived: TBytes;
  LStreams: IQuicStreams;
begin
  Establish(TSupportQuicEcnMode.Pass, False);
  FPair.Link.Delay := 15000;
  CheckTrue(Transfer(20000), 'a transfer');
  CheckEquals(1, Seen(TQuicSide.Client, 'capable'), 'the client is capable');
  LStreams := FPair.Server.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LServerId), 'opened');
  LChunk := TSupportQuicPair.Pattern(1000, 7);
  // from here on what the client marks is dropped, while the server goes on sending, and so
  // acknowledging what the client does not mark
  FPair.Link.EcnMode := TSupportQuicEcnMode.DropMarked;
  FPair.Link.DropMarkedTowards := [TQuicSide.Server];
  LStreams := FPair.Client.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LUp), 'opened too');
  LData := TSupportQuicPair.Pattern(Upload, 3);
  CheckEquals(Upload, LStreams.Write(LUp, LData, 0, Upload), 'written');
  LStreams.Finish(LUp);
  for LI := 1 to 100 do
  begin
    LStreams := FPair.Server.Streams;
    LStreams.Write(LServerId, LChunk, 0, 1000);
    LStreams := nil;
    FPair.RunFor(50000);
  end;
  CheckEquals(1, Seen(TQuicSide.Client, 'failed'), 'the client stops marking');
  CheckTrue(FPair.Receive(TQuicSide.Server, LUp, Upload, 0, LReceived) and
    SameBytes(LReceived, LData), 'and its data has arrived');
end;

procedure TTestQuicEcn.TestLossOnAHealthyPathDoesNotSuspend;
const
  Download = 1000000;
var
  LId: UInt64;
  LData, LReceived: TBytes;
  LI, LFrom, LScenario: Int32;
begin
  // one burst of the server's datagrams lost, then a tenth of them in fives all through
  for LScenario := 0 to 1 do
  begin
    Establish(TSupportQuicEcnMode.Pass, False);
    FPair.Link.Delay := 15000;
    CheckTrue(Transfer(20000), 'a transfer');
    LFrom := FPair.Link.SentCount(TQuicSide.Client) + 30;
    if LScenario = 0 then
      for LI := 0 to 15 do
        FPair.Link.Drop(TQuicSide.Client, LFrom + LI)
    else
      for LI := 0 to 99 do
        FPair.Link.Drop(TQuicSide.Client, LFrom + 50 * (LI div 5) + LI mod 5);
    StartDownload(Download, LId, LData);
    CheckTrue(FPair.Receive(TQuicSide.Client, LId, Download, 600000000, LReceived) and
      SameBytes(LReceived, LData), 'arrives');
    CheckTrue(FPair.Recorder(TQuicSide.Server).Count(TQuicTraceEventKind.PacketLost) >= 10,
      'losses');
    CheckEquals(0, Seen(TQuicSide.Server, 'unknown suspended'), 'the server marks on');
    CheckEquals(0, Seen(TQuicSide.Client, 'unknown suspended'), 'and the client');
  end;
end;

procedure TTestQuicEcn.TestAClientThatDoesNotKnowItMovedRecovers;
var
  LOk: Boolean;
  LId: UInt64;
  LData, LReceived: TBytes;
  LNew: TQuicAddress;
begin
  Establish(TSupportQuicEcnMode.Pass, True);
  CheckTrue(Transfer(20000), 'a transfer');
  StartDownload(300000, LId, LData);
  FPair.Flush;
  // the client's address changes behind its back, to one whose path drops what is marked
  FPair.Link.EcnMode := TSupportQuicEcnMode.DropMarked;
  LNew := FPair.ClientAddress;
  LNew.Octets[3] := LNew.Octets[3] + 7;
  FPair.RebindClient(LNew);
  LOk := FPair.Receive(TQuicSide.Client, LId, 300000, 600000000, LReceived) and
    SameBytes(LReceived, LData);
  FPair.RunFor(10000000);
  CheckTrue(LOk, 'the transfer completes');
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'the server moved');
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PathValidated),
    'and validated the new address');
  CheckEquals(0, FPair.EventCount(TQuicSide.Server,
    TQuicConnectionEventKind.PathValidationFailed), 'it did not go back');
  CheckEquals(1, Seen(TQuicSide.Server, 'failed'), 'the server fails on the new path');
  // the download over, the client's retest waits for something to mark
  FPair.Client.Ping;
  FPair.RunFor(10000000);
  CheckEquals(1, Seen(TQuicSide.Client, 'failed'), 'and the client');
end;

procedure TTestQuicEcn.TestAPathResponseDatagramIsUnmarked;
var
  LFrames: TArray<TQuicFrame>;
  LData: TBytes;
  LFrom, LIndex: Int32;
  LPackets: TArray<TSupportQuicPacket>;
  LFrame: TQuicFrame;
  LServer: TQuicAddress;
begin
  Establish(TSupportQuicEcnMode.Pass, False);
  CheckTrue(Transfer(20000), 'a transfer');
  CheckEquals(1, Seen(TQuicSide.Client, 'capable'), 'the client is capable');
  // the address the client sends to
  LIndex := 0;
  while FPair.Sent(LIndex).Towards <> TQuicSide.Server do
    Inc(LIndex);
  LServer := FPair.Sent(LIndex).Remote;
  // a challenge on the path the client is on
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.PathChallenge);
  LFrames[0].DataLength := 8;
  LData := TBytes.Create(7, 7, 7, 7, 7, 7, 7, 7);
  LFrom := FPair.SentCount;
  FPair.InjectFrom(TQuicSide.Client, LServer, TSupportQuicWire.Forge(TQuicSide.Client,
    TQuicPacketType.OneRtt, 5000, LFrames, LData, 1200));
  FPair.Flush;
  LIndex := LFrom;
  while (LIndex < FPair.SentCount) and not (FPair.Sent(LIndex).Towards = TQuicSide.Server) do
    Inc(LIndex);
  CheckTrue(LIndex < FPair.SentCount, 'answered');
  LPackets := TSupportQuicWire.Parse(FPair.Sent(LIndex).Data, TQuicSide.Server);
  CheckTrue(TSupportQuicWire.TryFind(LPackets, TQuicPacketType.OneRtt,
    TQuicFrameKind.PathResponse, LFrame), 'the datagram holds the PATH_RESPONSE');
  CheckTrue(FPair.Sent(LIndex).Ecn = TQuicEcn.NotEct, 'and is not marked');
  // the datagram that follows is
  LFrom := FPair.SentCount;
  FPair.Client.Ping;
  FPair.Flush;
  CheckTrue(FPair.SentCount > LFrom, 'a ping goes');
  CheckEquals(0, CountCodepoint(TQuicSide.Server, TQuicEcn.NotEct, LFrom), 'marked again');
end;

procedure TTestQuicEcn.TestADatagramThatElicitsNothingIsNotMarked;
var
  LFrom, LI, LJ, LK, LAckOnly: Int32;
  LPackets: TArray<TSupportQuicPacket>;
  LEliciting: Boolean;
begin
  Establish(TSupportQuicEcnMode.Pass, False);
  LFrom := FPair.SentCount;
  CheckTrue(Transfer(100000), 'a transfer');
  // what the client sends while it takes the data is acknowledgments: no timeout would tell
  // the loss of a mark on them, and the acknowledgment of one long after proves nothing
  LAckOnly := 0;
  for LI := LFrom to FPair.SentCount - 1 do
    if FPair.Sent(LI).Towards = TQuicSide.Server then
    begin
      LPackets := TSupportQuicWire.Parse(FPair.Sent(LI).Data, TQuicSide.Server);
      LEliciting := False;
      for LJ := 0 to System.Length(LPackets) - 1 do
        for LK := 0 to System.Length(LPackets[LJ].Frames) - 1 do
          if not (LPackets[LJ].Frames[LK].Kind in [TQuicFrameKind.Ack,
            TQuicFrameKind.Padding]) then
            LEliciting := True;
      if not LEliciting then
      begin
        Inc(LAckOnly);
        CheckTrue(FPair.Sent(LI).Ecn = TQuicEcn.NotEct, 'an acknowledgment is not marked');
      end;
    end;
  CheckTrue(LAckOnly > 0, 'the client sent acknowledgments');
  // one that elicits an acknowledgment is
  LFrom := FPair.SentCount;
  FPair.Client.Ping;
  FPair.Flush;
  CheckTrue(FPair.SentCount > LFrom, 'a ping goes');
  CheckEquals(0, CountCodepoint(TQuicSide.Server, TQuicEcn.NotEct, LFrom), 'and is marked');
end;

procedure TTestQuicEcn.TestARepeatedOutageSuspendsAgain;
var
  LId: UInt64;
  LData, LReceived: TBytes;
  LRound: Int32;
begin
  Establish(TSupportQuicEcnMode.Pass, False);
  CheckTrue(Transfer(20000), 'a transfer');
  for LRound := 1 to 2 do
  begin
    StartDownload(200000, LId, LData);
    FPair.Flush;
    FPair.Link.Block(TQuicSide.Server, True);
    CheckTrue(RunUntilSeen(TQuicSide.Server, 'unknown suspended', LRound, 20000000),
      'suspended in round ' + IntToStr(LRound));
    FPair.RunFor(300000);
    FPair.Link.Block(TQuicSide.Server, False);
    CheckTrue(FPair.Receive(TQuicSide.Client, LId, 200000, 120000000, LReceived) and
      SameBytes(LReceived, LData), 'the transfer completes in round ' + IntToStr(LRound));
    FPair.RunFor(500000);
    CheckEquals(LRound + 1, Seen(TQuicSide.Server, 'capable'),
      'capable again after round ' + IntToStr(LRound));
  end;
  CheckEquals(0, Seen(TQuicSide.Server, 'failed'), 'never failed');
end;

procedure TTestQuicEcn.TestAClientKeepsItsBackoffThroughTheHandshake;
begin
  // the client's first flight is lost, so its probe timer backs off, and the loss detector keeps
  // the backoff until the server has validated the address; one timeout is no outage
  Prepare(TSupportQuicEcnMode.Pass, False);
  FPair.LoseBurst(TQuicSide.Server, 0);
  FPair.Connect;
  CheckTrue(FPair.Handshake(30000000), 'completes');
  FPair.RunFor(1000000);
  CheckTrue(Transfer(50000), 'a transfer');
  CheckEquals(0, Seen(TQuicSide.Client, 'unknown suspended'), 'the client is not suspended');
  CheckEquals(1, Seen(TQuicSide.Client, 'capable'), 'the client is capable');
  CheckEquals(1, Seen(TQuicSide.Server, 'capable'), 'and the server');
  CheckEquals(0, Seen(TQuicSide.Client, 'failed') + Seen(TQuicSide.Server, 'failed'),
    'nothing failed');
end;

procedure TTestQuicEcn.TestTwoLostInitialBurstsSuspendThenRetestAndFailNothing;
begin
  // the client's first flight and its first probe are lost: the second timeout in a row suspends
  // marking, and the server's answer to the unmarked probe starts a retest. The retest's marks
  // go out in the Initial and Handshake spaces, whose keys go before anything is acknowledged
  // or lost, and a client that only downloads sends nothing else to mark: the retest stays
  // open, with no mark to end it, and nothing fails; the server is capable
  Prepare(TSupportQuicEcnMode.Pass, False);
  FPair.LoseBurst(TQuicSide.Server, 0);
  FPair.LoseBurst(TQuicSide.Server, 1);
  FPair.Connect;
  CheckTrue(FPair.Handshake(60000000), 'completes');
  FPair.RunFor(1000000);
  CheckTrue(Transfer(50000), 'a transfer');
  CheckEquals('unknown suspended,testing retest', Trail(TQuicSide.Client), 'client');
  CheckEquals('capable', Trail(TQuicSide.Server), 'server');
  CheckEquals(0, Seen(TQuicSide.Client, 'failed') + Seen(TQuicSide.Server, 'failed'),
    'nothing failed');
end;

procedure TTestQuicEcn.TestZeroRttIsMarkedLikeTheRest;
begin
  PrepareResumption(TSupportQuicEcnMode.Pass);
  SendEarly(TSupportQuicPair.Pattern(3000, 7));
  CheckTrue(FPair.Handshake(30000000), 'completes');
  FPair.RunFor(1000000);
  CheckTrue(MarkedPackets(TQuicSide.Server, TQuicPacketType.ZeroRtt) > 0,
    'the early packets are marked');
  CheckEquals(1, Seen(TQuicSide.Client, 'capable'), 'the client is capable');
  CheckEquals(1, Seen(TQuicSide.Server, 'capable'), 'and the server');
end;

procedure TTestQuicEcn.TestZeroRttThroughABlackHoleStillArrives;
var
  LData, LReceived: TBytes;
  LId: UInt64;
begin
  PrepareResumption(TSupportQuicEcnMode.DropMarked);
  LData := TSupportQuicPair.Pattern(3000, 7);
  LId := SendEarly(LData);
  CheckTrue(FPair.Handshake(60000000), 'completes');
  CheckTrue(FPair.Receive(TQuicSide.Server, LId, 3000, 60000000, LReceived) and
    SameBytes(LReceived, LData), 'the early data arrives, unmarked');
  CheckEquals(0, Seen(TQuicSide.Client, 'capable') + Seen(TQuicSide.Server, 'capable'),
    'never capable');
end;

procedure TTestQuicEcn.TestAPortOnlyRebindStillFailsWhenEveryMarkIsLost;
var
  LId: UInt64;
  LData, LReceived: TBytes;
  LNew, LPort: TQuicAddress;
  LTesting: TQuicInstant;
  LOk: Boolean;
  LSteps: Int32;
begin
  Establish(TSupportQuicEcnMode.Pass, True);
  CheckTrue(Transfer(20000), 'a transfer');
  // a long way round, so that the client's port changes before the acknowledgments that
  // would declare the first marks lost
  FPair.Link.Delay := 200000;
  StartDownload(300000, LId, LData);
  FPair.Link.EcnMode := TSupportQuicEcnMode.DropMarked;
  FPair.Link.DropMarkedTowards := [TQuicSide.Client];
  FPair.Flush;
  LNew := FPair.ClientAddress;
  LNew.Octets[3] := LNew.Octets[3] + 7;
  FPair.RebindClient(LNew);
  FPair.Client.Ping;
  CheckTrue(RunUntilSeen(TQuicSide.Server, 'testing', 1, 60000000), 'testing at the new address');
  LTesting := WhenSeen(TQuicSide.Server, 'testing', 1);
  LSteps := 0;
  while (MarkedSince(TQuicSide.Client, LTesting) < TEcnValidator.TestingPackets) and
    (LSteps < 100000) do
  begin
    FPair.RunFor(1000);
    Inc(LSteps);
  end;
  CheckTrue(MarkedSince(TQuicSide.Client, LTesting) >= TEcnValidator.TestingPackets,
    'the whole test went out');
  CheckEquals(0, Seen(TQuicSide.Server, 'failed'), 'none of it is known lost yet');

  // the client's port changes: the server keeps the validation and the marks it has sent
  LPort := LNew;
  LPort.Port := LNew.Port + 1;
  FPair.RebindClient(LPort);
  FPair.Client.Ping;
  LOk := FPair.Receive(TQuicSide.Client, LId, 300000, 600000000, LReceived) and
    SameBytes(LReceived, LData);
  FPair.RunFor(2000000);
  CheckTrue(LOk, 'the transfer completes');
  CheckEquals(2, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'the server moved twice');
  CheckEquals(1, Seen(TQuicSide.Server, 'testing'), 'testing once, as a port is not a path');
  // the suspension is of the path left, by the probe timeouts before the move; the new path
  // goes from testing to failed by its own marks alone, with no suspension or retest of its own,
  // through the state in which all its marks are sent and the losses are not yet known
  CheckEquals(1, Seen(TQuicSide.Server, 'unknown suspended'), 'the suspension of the path left');
  CheckEquals(0, Seen(TQuicSide.Server, 'testing retest'), 'no retest');
  CheckEquals('capable,unknown suspended,testing,unknown,failed', Trail(TQuicSide.Server),
    'the trail');
  CheckEquals(1, Seen(TQuicSide.Server, 'failed'), 'every mark lost ends in failed');
end;

procedure TTestQuicEcn.TestABlackHoleForMarkedDatagramsStillCompletesTheHandshake;
begin
  // the first flights are lost, the second probe timeout suspends marking, and the unmarked
  // packets that get through are acknowledged; the first of them is a probe timeout or three
  // after the first flight
  FBudget := 30000000;
  Establish(TSupportQuicEcnMode.DropMarked, False);
  CheckTrue(Transfer(50000), 'a transfer');
  FPair.RunFor(10000000);
  CheckEquals(0, Seen(TQuicSide.Server, 'capable') + Seen(TQuicSide.Client, 'capable'),
    'never capable');
  CheckEquals(1, Seen(TQuicSide.Server, 'failed'), 'the marked packets lost end it');
  // the second probe timeout suspends marking, the first acknowledgment of what is unmarked
  // tests again, and the marks of that test are lost too
  CheckEquals(1, Seen(TQuicSide.Client, 'unknown suspended'), 'the client suspends');
  CheckEquals(1, Seen(TQuicSide.Client, 'testing retest'), 'tests again');
  CheckEquals(1, Seen(TQuicSide.Client, 'failed'), 'and fails');
end;

procedure TTestQuicEcn.TestMovingIntoABlackHoleForMarkedDatagramsEndsInFailedAndCompletes;
var
  LStreams: IQuicStreams;
  LData, LReceived: TBytes;
  LId: UInt64;
  LNew: TQuicAddress;
  LFrom, LI: Int32;
begin
  Establish(TSupportQuicEcnMode.Pass, True);
  CheckTrue(Transfer(20000), 'a transfer');
  CheckEquals(1, Seen(TQuicSide.Server, 'capable'), 'capable first');
  LStreams := FPair.Server.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'a stream');
  LData := TSupportQuicPair.Pattern(100000, 5);
  LStreams.Write(LId, LData, 0, 100000);
  LStreams.Finish(LId);
  LStreams := nil;
  FPair.Flush;
  // the client moves to an address behind which marked datagrams die, and acknowledges from
  // there what reached it before
  // what the server marks is lost on the way to the client; the client, which does not know
  // of its move, goes on marking its own, which gets through
  FPair.Link.EcnMode := TSupportQuicEcnMode.DropMarked;
  FPair.Link.DropMarkedTowards := [TQuicSide.Client];
  LNew := FPair.ClientAddress;
  LNew.Octets[3] := LNew.Octets[3] + 7;
  FPair.RebindClient(LNew);
  LFrom := FPair.SentCount;
  FPair.Client.Ping;
  CheckTrue(FPair.Receive(TQuicSide.Client, LId, 100000, 120000000, LReceived) and
    SameBytes(LReceived, LData), 'the transfer completes');
  // the first datagram to the new address, which holds the challenge, was not marked
  LI := LFrom;
  while (LI < FPair.SentCount) and not ((FPair.Sent(LI).Towards = TQuicSide.Client) and
    TConnectionPaths.SameAddress(FPair.Sent(LI).Remote, LNew)) do
    Inc(LI);
  CheckTrue(LI < FPair.SentCount, 'something went to the new address');
  CheckTrue(FPair.Sent(LI).Ecn = TQuicEcn.NotEct, 'the first of it was unmarked');
  FPair.RunFor(10000000);
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'the server moved');
  CheckEquals(1, Seen(TQuicSide.Server, 'testing'), 'testing again');
  CheckEquals(1, Seen(TQuicSide.Server, 'capable'), 'the old path was the only capable one');
  CheckEquals(1, Seen(TQuicSide.Server, 'failed'), 'and ECN ends in failed on the new one');
end;

procedure TTestQuicEcn.TestABufferedPacketKeepsItsCodepointForTheReplay;
var
  LSetup: TSupportQuicSetup;
  LFrames: TArray<TQuicFrame>;
  LFrame: TQuicFrame;
begin
  FreeAndNil(FPair);
  LSetup := TSupportQuicSetup.CreateMock;
  try
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Connect;
  while (FPair.Server = nil) or (FPair.Server.State <> TQuicConnectionState.Handshaking) do
    CheckTrue(FPair.Step, 'the server appears');
  // a 1-RTT packet that comes before the keys: kept, and marked CE
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  FPair.InjectFrom(TQuicSide.Server, FPair.ClientAddress, TSupportQuicWire.Forge(
    TQuicSide.Server, TQuicPacketType.OneRtt, 100, LFrames, nil, 100), TQuicEcn.Ce);
  // the datagrams that follow are unmarked, and the replay must not take their codepoint, nor
  // leave its own to them; the client takes the acknowledgment of a number it never sent for
  // what it is, which is of no matter to the counts the server reported
  FPair.RunFor(2000000);
  CheckTrue(LastEcnFrame(TQuicSide.Client, TQuicPacketType.OneRtt, LFrame),
    'the server reports counts');
  CheckEqualsUInt64(1, LFrame.Ce, 'the one CE packet');
  CheckEqualsUInt64(0, LFrame.Ect0, 'and nothing else');
end;

procedure TTestQuicEcn.TestAnUndecryptableMarkedDatagramIsNotCounted;
var
  LBad: TBytes;
  LFrames: TArray<TQuicFrame>;
  LFrame: TQuicFrame;
begin
  Establish(TSupportQuicEcnMode.Pass, False);
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  LBad := TSupportQuicWire.Forge(TQuicSide.Server, TQuicPacketType.OneRtt, 5000, LFrames, nil,
    100);
  LBad[System.Length(LBad) - 1] := LBad[System.Length(LBad) - 1] xor $FF;
  FPair.InjectFrom(TQuicSide.Server, FPair.ClientAddress, LBad, TQuicEcn.Ect0);
  FPair.Client.Ping;
  FPair.RunFor(200000);
  CheckTrue(LastEcnFrame(TQuicSide.Client, TQuicPacketType.OneRtt, LFrame), 'an ACK_ECN');
  CheckEqualsUInt64(MarkedPackets(TQuicSide.Server, TQuicPacketType.OneRtt),
    LFrame.Ect0, 'only what opened is counted');
end;

procedure TTestQuicEcn.TestTheEct1OfAPathLeftDoesNotFailTheNewOne;
var
  LNew: TQuicAddress;
begin
  Establish(TSupportQuicEcnMode.Remark, True);
  CheckTrue(Transfer(50000), 'a transfer');
  CheckEquals(1, Seen(TQuicSide.Server, 'failed'), 'failed on the path that remarks');
  FPair.RunFor(1000000);
  // another address, whose path passes the codepoints as they are
  FPair.Link.EcnMode := TSupportQuicEcnMode.Pass;
  LNew := FPair.ClientAddress;
  LNew.Octets[3] := LNew.Octets[3] + 7;
  FPair.RebindClient(LNew);
  FPair.Client.Ping;
  FPair.RunFor(2000000);
  CheckTrue(Transfer(50000), 'another transfer');
  CheckEquals(1, Seen(TQuicSide.Server, 'testing'), 'testing again');
  CheckEquals(1, Seen(TQuicSide.Server, 'capable'), 'and capable on the new one');
  CheckEquals(1, Seen(TQuicSide.Server, 'failed'), 'with no second failure');
end;

procedure TTestQuicEcn.TestProbesAreNotMarked;
var
  LFrames: TArray<TQuicFrame>;
  LData: TBytes;
  LFrom: Int32;
begin
  Prepare(TSupportQuicEcnMode.Pass, True);
  // the client gives IDs, one of which the path of the probe sends to (RFC 9000 9.5)
  FPair.IssueConnectionIds := True;
  FPair.Connect;
  CheckTrue(FPair.Handshake(FBudget), 'completes');
  FPair.RunFor(1000000);
  FPair.Link.Block(TQuicSide.Client, True);
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.PathChallenge);
  LFrames[0].DataLength := 8;
  LData := TBytes.Create(7, 7, 7, 7, 7, 7, 7, 7);
  LFrom := FPair.SentCount;
  FPair.InjectFrom(TQuicSide.Server, Victim, TSupportQuicWire.Forge(TQuicSide.Server,
    TQuicPacketType.OneRtt, 5000, LFrames, LData, 1200));
  FPair.Flush;
  CheckTrue(FPair.SentCount > LFrom, 'answered');
  CheckEquals(0, CountCodepoint(TQuicSide.Client, TQuicEcn.Ect0, LFrom),
    'the answer to a probe is sent unmarked');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicEcnValidator);
  RegisterTest(TTestQuicEcnReceiveCounts);
  RegisterTest(TTestQuicEcn);
{$ELSE}
  RegisterTest(TTestQuicEcnValidator.Suite);
  RegisterTest(TTestQuicEcnReceiveCounts.Suite);
  RegisterTest(TTestQuicEcn.Suite);
{$ENDIF FPC}

end.
