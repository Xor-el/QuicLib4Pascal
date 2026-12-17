{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicPathValidationTests;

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
  QlpQuicTransportErrorCodes,
  QlpQuicCommonTypes,
  QlpQuicPacketHeader,
  QlpQuicFrame,
  QlpQuicConnectionTypes,
  QlpQuicEndpointTypes,
  QlpQuicConnection,
  QlpQuicTraceTypes,
  QlpIQuicStreams,
  QlpRecoveryTypes,
  QlpSentPackets,
  QlpLossDetector,
  QlpPathValidator,
  QlpQuicPath,
  QlpConnectionPaths,
  QlpArrayUtilities,
  SupportQuicPair,
  SupportQuicWire,
  SupportQuicRecovery,
  QuicLibTestBase;

type
  TQuicSideSet = set of TQuicSide;

  /// <summary>One path validation: challenges, retries and the deadline (RFC 9000
  /// 8.2).</summary>
  TTestQuicPathValidator = class(TQuicLibTestCaseBase)
  strict private
  var
    FValidator: TPathValidator;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestNothingIsWantedBeforeStart;
    procedure TestTheFirstChallengeIsDueAtOnce;
    procedure TestEachRetryWaitsTwiceAsLongAsTheLast;
    procedure TestAtMostThreeChallengesAreSent;
    procedure TestOnlyChallengesSentAreAnswered;
    procedure TestTheValidationExpiresAtItsDeadline;
    procedure TestNoChallengeIsDueAtOrAfterTheDeadline;
    procedure TestAThirdChallengeFitsAWiderDeadline;
    procedure TestTimesSaturateInsteadOfWrapping;
    procedure TestTheNextDeadlineIsTheEarlierOfRetryAndExpiry;
    procedure TestStopEndsIt;
    procedure TestAStartReplacesOneInProgress;
  end;

  /// <summary>The peer addresses of a connection: amplification and responses of each (RFC 9000
  /// 8.1, 8.2.2).</summary>
  TTestQuicConnectionPaths = class(TQuicLibTestCaseBase)
  strict private
  var
    FPaths: TConnectionPaths;
    FOutcome: TQuicMigrationOutcome;
    function Address(APort: UInt16): TQuicAddress;
    // an address of the local host
    function Local(AHost: Byte; APort: UInt16): TQuicAddress;
    // the path to ARemote from the one local address most tests have
    function PathOfRemote(const ARemote: TQuicAddress; AAdd: Boolean): TQuicPath;
    // a probe of 1400 bytes passes on APath
    procedure FindLargerSize(APath: TQuicPath);
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestAnUnvalidatedPathMaySendThreeTimesWhatItSent;
    procedure TestTheLimitIsExactAndNeverNegativeInEffect;
    procedure TestAValidatedPathIsNotLimited;
    procedure TestBytesReceivedCountOnlyWhileUnvalidated;
    procedure TestEachPathCountsItsOwnBytes;
    procedure TestAKnownAddressIsFoundAndAnUnknownOneAddedOnRequest;
    procedure TestAddressesDifferByPortFamilyAndScope;
    procedure TestAFifthProbedPathReplacesTheOldestUnvalidatedOne;
    procedure TestWhenEveryProbedPathIsValidatedTheOldestGivesWay;
    procedure TestEveryChallengeOfAPathIsAnsweredInTheOrderReceived;
    procedure TestAChallengeOwedAlreadyIsTheSameResponse;
    procedure TestAChallengeIsAnsweredAgainOnceItsResponseIsTaken;
    procedure TestPeekingAResponseLeavesItOwed;
    procedure TestAFloodKeepsTheLatestEightAndNoMoreState;
    procedure TestADuplicateAtTheBoundKeepsTheOldestOwed;
    procedure TestAChallengeOfOnePathLeavesTheOthersAlone;
    procedure TestTheResponsesOfAPathLeftValidatedAreKeptAndOfAnotherForgotten;
    procedure TestTheResponsesOfAProbedPathMoveUpWhenAnotherGivesWay;
    procedure TestAResponseValidatesTheCurrentPathOnlyWhenItMatches;
    procedure TestAResponseValidatesThePathOfItsChallengeWhicheverItCameOn;
    procedure TestEachPathHasItsOwnValidation;
    procedure TestAnIndexOutOfRangeRaises;
    procedure TestWhatTheHeldPathsDoNotAllowRaises;
    procedure TestMigrationKeepsAValidatedPathAsPrevious;
    procedure TestAnUnvalidatedPathLeftIsForgottenAndThePreviousStays;
    procedure TestARevertGoesBackAndNothingIsLeftWithoutAPrevious;
    procedure TestAMigrationKeepsWhatThePathOwesAndHasCounted;
    procedure TestOnlyThePortDiffersForTheSameIp;
    procedure TestMovingBackToThePreviousPathKeepsItValidated;
    procedure TestMovingBackFromAValidatedPathLeavesItAsThePrevious;
    procedure TestThePreviousPathAnswersLikeAnyOther;
    procedure TestAPathIsAPairOfAddresses;
    procedure TestOnlyAnAddressOfFamilyNoneIsTheSameAsOneOfFamilyNone;
    procedure TestTheCurrentPathTakesTheFirstLocalNamedOnlyFromItsRemote;
    procedure TestAChangeOfTheLocalIpIsAnIpChange;
    procedure TestAChangeOfTheLocalPortAloneIsNot;
    procedure TestAMoveBackReportsAChangeOfTheLocalIp;
    procedure TestEveryPathHasAnIdThatIsNeverReused;
    procedure TestAnIdFindsThePathWhereverItIs;
    procedure TestAPathGivenUpIsFoundNoMore;
    procedure TestAPathMadeProbedAgainKeepsItsId;
    procedure TestAMoveOfThePortAloneTakesTheDatagramSize;
    procedure TestANewPathStartsAtTheMinimumDatagramSize;
    procedure TestAPathHasItsOwnPeerCid;
    procedure TestAnUnvalidatedPathLeftGivesUpItsPeerCid;
    procedure TestAValidatedPathLeftKeepsItsPeerCidUntilItIsDropped;
    procedure TestAPreviousPathReplacedGivesUpItsPeerCid;
    procedure TestAFailedPathGivesUpItsPeerCidAndThePreviousKeepsItsOwn;
    procedure TestAPathGivenWayToGivesUpItsPeerCid;
    procedure TestAnUnvalidatedPathLeftByAMoveBackGivesUpItsPeerCid;
    procedure TestAPathWithoutAPeerCidGivesUpNone;
    procedure TestTheChallengeOfThePreviousPathStopsWhenItsTimeIsOut;
    procedure TestAResponseAlsoAnswersTheChallengeOfThePreviousPath;
    procedure TestAMoveReportsAChangeOfThePeersIpAlone;
    procedure TestAPathLeftOrRevertedToIsNotBeingValidated;
    procedure TestAPathNotesTheIdOfOursThePeerSentTo;
  end;

  /// <summary>Packets of a path left behind stay out of congestion control and the
  /// round-trip estimate (RFC 9000 9.4).</summary>
  TTestQuicPathGeneration = class(TQuicLibTestCaseBase)
  strict private
  var
    FRecovery: TSupportQuicRecovery;
    FState: UInt64;
    function Roll(ABound: Int32): Int32;
    // two ack-eliciting packets 3 s apart and lost, then one acknowledged; whether the first two
    // were sent before a change of path, and whether the loss was judged persistent
    function LoseTwoApart(ASwitchBefore: Boolean): Boolean;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestPacketsOfAnOlderPathLeaveFlightAtOnce;
    procedure TestPacketsOfAnOlderPathFormNoPersistentCongestion;
    procedure TestTheirAcknowledgmentAddsNoBytesAndNoSample;
    procedure TestTheirLossIsNoCongestionEvent;
    procedure TestAnAnswerOnAnotherPathIsNeverTheSample;
    procedure TestThePacketsOfTheNewPathCountAsBefore;
    procedure TestTheEstimateRestartsFromTheInitialRttAndKeepsMaxAckDelay;
    procedure TestTheEstimateStaysWhenNotReset;
    procedure TestTheProbeBackoffRestartsWithTheEstimate;
    procedure TestAGenerationMustAdvance;
    procedure TestARefusedChangeLeavesTheBytesInFlight;
    procedure TestReleasedPacketsAreNotForgottenForWantOfRoom;
    procedure TestTheOldestReleasedPacketsBeyondTheCapAreShed;
    procedure TestBytesInFlightAreTheCurrentGenerationUnderRandomRebinds;
  end;

  /// <summary>A PATH_CHALLENGE and its PATH_RESPONSE over a connection (RFC 9000
  /// 8.2).</summary>
  TTestQuicPathResponses = class(TQuicLibTestCaseBase)
  strict private
  var
    FPair: TSupportQuicPair;
    procedure Established;
    procedure Challenge(const AData: TBytes; ANumber: UInt64);
    // one packet with a PATH_CHALLENGE for each 8 bytes of AData
    procedure Challenges(const AData: TBytes; ANumber: UInt64);
    // a stream from the server longer than its window takes
    procedure FillTheWindow;
    // the client's packets arrive from two addresses in turn, each with a PATH_CHALLENGE
    procedure FloodFromTwoAddresses;
    function Responses(AFrom: Int32): TArray<TBytes>;
  protected
    procedure TearDown; override;
  published
    procedure TestAChallengeIsAnsweredOnceWithTheSameData;
    procedure TestTwoChallengesInTwoPacketsAreBothAnsweredInOrder;
    procedure TestTwoChallengesInOnePacketAreBothAnsweredInOrder;
    procedure TestTheChallengesOfSeveralPacketsAreAnsweredInOrderInFewPackets;
    procedure TestADuplicateChallengeIsAnsweredOnce;
    procedure TestAFloodOfChallengesIsAnsweredWithTheLatestEightOnly;
    procedure TestAnAnsweredChallengeRepeatedIsAnsweredAgain;
    procedure TestAResponseWaitsForTheWindowUntilAProbe;
    procedure TestAResponseGoesOnceAnAcknowledgmentFreesTheWindow;
    procedure TestAFloodFromAPeerThatNeverAcknowledgesStaysBounded;
    procedure TestAFloodFromTwoAddressesInTurnStaysBounded;
    procedure TestStreamDataOfAShedPacketIsSentAgain;
    procedure TestAResponseIsNotHeldBackByThePacer;
    procedure TestTheResponsePacketCarriesANonProbingFrame;
  end;

  /// <summary>Paths are pairs of a local and a remote address, each with the connection ID of
  /// the peer it sends to (RFC 9000 9, 9.5).</summary>
  TTestQuicPathPairs = class(TQuicLibTestCaseBase)
  strict private
  var
    FPair: TSupportQuicPair;
    FClientZeroLength: Boolean;
    FClientConnectsUnnamed: Boolean;
    FNoIdleTimeout: Boolean;
    // the address of a host of the server, which has the same port as the one the client
    // dialled
    function ServerLocal(AHost: Byte): TQuicAddress;
    // the packets of a datagram to the client, whose connection IDs may be empty
    function ParseToClient(const AData: TBytes): TArray<TSupportQuicPacket>;
    // whether a ResetTokenIssued or ResetTokenRetired event from the AFrom-th of its kind is for
    // AToken
    function EndpointTokenSince(AKind: TQuicEndpointEventKind; AFrom: Int32;
      const AToken: TBytes): Boolean;
    procedure EstablishWithAZeroLengthClientId;
    // the same without path MTU discovery, whose probes would recover a tail; then a copy of
    // a packet of the client from a port beside it moves the server there, and AData goes to
    // that port alone. Gives the stream that holds it
    function SendATailToACopiedAddress(const AData: TBytes): UInt64;
    procedure Establish(ANamesLocals: Boolean; AIssueIds: Boolean = True;
      ATokens: Boolean = False; ANoIdsFrom: TQuicSideSet = []; AServerIdLimit: UInt64 = 0);
    // a packet of the client that repeats the NEW_CONNECTION_ID of ASequence with another
    // Retire Prior To, which gives no new ID
    function RepeatIdPacket(ANumber, ASequence, ARetirePriorTo: UInt64; const ACid,
      AToken: TBytes): TBytes;
    function ProbePacket(ANumber: UInt64): TBytes;
    function PingPacketTo(ANumber: UInt64; const ADcid: TBytes): TBytes;
    // a RETIRE_CONNECTION_ID of ASequence in a packet to ADcid
    function RetirePacketTo(ANumber, ASequence: UInt64; const ADcid: TBytes): TBytes;
    procedure CheckServerCloses(ACode: UInt64; const AName: string);
    // a NEW_CONNECTION_ID whose ID is 8 bytes of $77 - $11 * AShade and whose token is 16 of
    // $88 + $11 * AShade
    function NewIdPacket(ANumber, ASequence, ARetirePriorTo: UInt64;
      AShade: Int32 = 0): TBytes;
    // ACount NEW_CONNECTION_ID frames, of sequence ASequence and then ASecond, of shade 0, 1,
    // the second with ASecondRetirePriorTo as its Retire Prior To when that is not negative
    function NewIdsPacket(ANumber, ASequence, ASecond, ARetirePriorTo: UInt64;
      ACount, AShade: Int32; ASecondRetirePriorTo: Int64 = -1): TBytes;
    function PacketsTo(const ARemote: TQuicAddress; AFrom: Int32): TArray<TSupportQuicPacket>;
    function FindResponse(const APackets: TArray<TSupportQuicPacket>;
      out APacket: TSupportQuicPacket): Boolean;
    // the 8 bytes of the first PATH_CHALLENGE of the packets
    function ChallengeData(const APackets: TArray<TSupportQuicPacket>): TBytes;
    function ChallengesFrom(const ALocal: TQuicAddress; AFrom: Int32): Int32;
    // a packet that the peer of ATowards sent and that was lost on the way; it is the highest
    // number ATowards has not seen
    function UnseenPacket(ATowards: TQuicSide): TBytes;
    // the packets in the datagrams the server sent from ALocal after the AFrom-th
    function SentFrom(const ALocal: TQuicAddress; AFrom: Int32): TArray<TSupportQuicPacket>;
    function FindChallenge(const APackets: TArray<TSupportQuicPacket>;
      out APacket: TSupportQuicPacket): Boolean;
    function RetireSentSince(AFrom: Int32): Boolean;
    // whether a RETIRE_CONNECTION_ID for ASequence was sent after the AFrom-th datagram
    function RetireOfSentSince(AFrom: Int32; ASequence: UInt64): Boolean;
    function LastServerDcid: TBytes;
  protected
    procedure TearDown; override;
  published
    procedure TestServerTreatsAnotherLocalAsAnotherPath;
    procedure TestTheFirstLocalNamedIsTheCurrentPathsOwn;
    procedure TestNoneLocalIsOnePath;
    procedure TestTheCurrentPathLearnsItsLocalFromTheFirstDatagram;
    procedure TestClientDropsDatagramsOnAnUnknownLocal;
    procedure TestEachPathUsesItsOwnPeerCid;
    procedure TestTheIdOfThePathLeftIsRetiredWhenTheTimeToReturnHasPassed;
    procedure TestAResponseLeavesFromTheLocalOfItsPath;
    procedure TestAPathWhoseIdThePeerRetiredIsNotChallenged;
    procedure TestAZeroLengthPeerIdIsUsedOnEveryPath;
    procedure TestATailSentToACopiedAddressIsRecoveredOnTheReturn;
    procedure TestATailSentOnAPathThatFailedIsRecovered;
    procedure TestAZeroLengthPeerMovesToAnotherIdOfTheServer;
    procedure TestAPathBackWithNoIdToSendOnEndsTheConnection;
    procedure TestAPathBackDoesNotTakeTheIdOfTheFailedOne;
    procedure TestTheProbeBackoffOfAPathReturnedToGoesOn;
    procedure TestTheCurrentPathWaitsRatherThanUseAnIdSentToAnotherAddress;
    procedure TestAPathWithNoIdEndsTheConnectionAfterThreeProbeTimeouts;
    procedure TestAnIdThatArrivesInTimeKeepsTheConnection;
    procedure TestARetirementOfTheIdOfThePacketClosesTheConnection;
    procedure TestMoreIdsThanTheLimitCloseTheConnection;
    procedure TestAnIdRepeatedWithAnotherValueClosesTheConnection;
    procedure TestAnIdFromAPeerWithNoIdClosesTheConnection;
    procedure TestTheCurrentPathWaitsRatherThanUseAnIdOfAnotherLocalAddress;
    procedure TestARebindingWithNoSpareIdGoesOnWithTheOneInUse;
    procedure TestARebindingUndoneGoesOnWithTheIdOfThePathLeft;
    procedure TestAReorderedPacketOnAnOlderIdDoesNotTurnARebindingIntoAMove;
    procedure TestARefusedMoveRetiresTheIdOfAnIdleProbedPath;
    procedure TestAResetTokenIsAnnouncedForEachPathAndRetiredWithIt;
    procedure TestARebindingAnnouncesTheTokenOfTheIdItKeepsForTheNewAddress;
    procedure TestTheServersFirstLocalComesFromItsAdmissionNotFromADatagram;
    procedure TestAProbedPathIsAnsweredOnAnIdOfItsOwn;
    procedure TestAProbeWithoutASpareIdIsAnsweredOnceOneArrives;
    procedure TestAPreviousPathOwedAResponseTakesAnIdOfItsOwn;
    procedure TestAPreviousPathWhoseIdWasRetiredAnswersOnAnotherOfItsOwn;
    procedure TestAPathWhoseIdThePeerRetiredIsChallengedOnASpareId;
    procedure TestAMoveOnAnotherIdOfTheServerTakesAnotherIdOfTheClient;
    procedure TestAMoveOnANewIdWithoutASpareDoesNotMove;
    procedure TestAnotherLocalWithoutASpareIdIsNotSentFrom;
    procedure TestAnUnauthenticatedDatagramOnAnotherLocalDoesNotFixTheClientsLocal;
    procedure TestThePreviousPathIsChallengedAgainUntilItAnswers;
    procedure TestNoNewTokenWhenOnlyTheServerLocalChanged;
    procedure TestAStatelessResetOfAProbedPathsIdIsRecognised;
    procedure TestTheResetTokenIsAnnouncedForTheNewAddress;
    procedure TestTwoProbesAnsweredInOneFlushAnnounceBothTokens;
    procedure TestTheTokenOfAProbedPathAloneIsRetiredWithItsId;
    procedure TestTheTokenOfThePathLeftIsRetiredWhenTheTimeToReturnHasPassed;
    procedure TestAPathBackTakesASpareIdBeforeTheOneItFailedOn;
    procedure TestADatagramOfAProbedPathWithoutAnIdDoesNotResetOnAnotherPathsToken;
    procedure TestTheCurrentPathWaitsRatherThanUseTheIdOfThePreviousPath;
    procedure TestAnInitialDoesNotFixTheClientsLocal;
    procedure TestARepeatOfAReleasedIdDoesNotTakeTheIdOfTheCurrentPath;
    procedure TestThePathLeftExpiresAloneWhenTheMoveGoesOnToAnother;
    procedure TestTheCurrentPathWaitsRatherThanUseTheIdOfAnEvictedProbe;
    procedure TestAnIdTakenAndRetiredInOneDatagramReachesTheEndpointNeitherWay;
  end;

implementation

{ TTestQuicPathValidator }

procedure TTestQuicPathValidator.SetUp;
begin
  inherited SetUp;
  FValidator := TPathValidator.Create;
end;

procedure TTestQuicPathValidator.TearDown;
begin
  FreeAndNil(FValidator);
  inherited TearDown;
end;

procedure TTestQuicPathValidator.TestNothingIsWantedBeforeStart;
var
  LDeadline: TQuicInstant;
begin
  CheckFalse(FValidator.Active, 'not active');
  CheckFalse(FValidator.WantsChallenge(1000), 'no challenge');
  CheckFalse(FValidator.IsExpired(1000000), 'never expired');
  CheckFalse(FValidator.TryGetNextDeadline(LDeadline), 'no deadline');
  CheckFalse(FValidator.Matches(1), 'nothing matches');
end;

procedure TTestQuicPathValidator.TestTheFirstChallengeIsDueAtOnce;
begin
  FValidator.Start(1000, 31000, 2000);
  CheckTrue(FValidator.Active, 'active');
  CheckTrue(FValidator.WantsChallenge(1000), 'due now');
end;

procedure TTestQuicPathValidator.TestEachRetryWaitsTwiceAsLongAsTheLast;
begin
  FValidator.Start(1000, 100000, 2000);
  FValidator.OnChallengeSent(1000, 11, False);
  CheckFalse(FValidator.WantsChallenge(2999), 'not before one interval');
  CheckTrue(FValidator.WantsChallenge(3000), 'after 2000');
  FValidator.OnChallengeSent(3000, 22, False);
  CheckFalse(FValidator.WantsChallenge(6999), 'not before twice the interval');
  CheckTrue(FValidator.WantsChallenge(7000), 'after 4000');
end;

procedure TTestQuicPathValidator.TestAtMostThreeChallengesAreSent;
begin
  FValidator.Start(1000, 1000000, 2000);
  FValidator.OnChallengeSent(1000, 11, False);
  FValidator.OnChallengeSent(3000, 22, False);
  FValidator.OnChallengeSent(7000, 33, False);
  CheckEquals(3, FValidator.SentCount, 'three');
  CheckFalse(FValidator.WantsChallenge(900000), 'no fourth');
  FValidator.OnChallengeSent(900000, 44, False);
  CheckEquals(3, FValidator.SentCount, 'a fourth is not taken');
  CheckFalse(FValidator.Matches(44), 'and not matched');
end;

procedure TTestQuicPathValidator.TestOnlyChallengesSentAreAnswered;
begin
  FValidator.Start(1000, 100000, 2000);
  CheckFalse(FValidator.Matches(11), 'not sent yet');
  FValidator.OnChallengeSent(1000, 11, False);
  CheckTrue(FValidator.Matches(11), 'the first');
  CheckFalse(FValidator.Matches(12), 'another value');
  FValidator.OnChallengeSent(3000, 22, False);
  CheckTrue(FValidator.Matches(11), 'the first still answers');
  CheckTrue(FValidator.Matches(22), 'and the retry');
  CheckFalse(FValidator.Matches(High(UInt64) - 5), 'no other');
end;

procedure TTestQuicPathValidator.TestTheValidationExpiresAtItsDeadline;
begin
  FValidator.Start(1000, 31000, 2000);
  CheckFalse(FValidator.IsExpired(31000), 'a response at the deadline still counts');
  CheckTrue(FValidator.IsExpired(31001), 'past it');
  CheckFalse(FValidator.WantsChallenge(31001), 'none due once expired');
end;

procedure TTestQuicPathValidator.TestNoChallengeIsDueAtOrAfterTheDeadline;
var
  LDeadline: TQuicInstant;
begin
  // the numbers of RFC 9000 8.2.4: three times the probe timeout, which is also the first gap;
  // the third challenge would fall on the deadline, where no response counts any more
  FValidator.Start(1000, 1000 + 3 * 2000, 2000);
  CheckTrue(FValidator.WantsChallenge(1000), 'the first at the start');
  FValidator.OnChallengeSent(1000, 11, False);
  CheckTrue(FValidator.WantsChallenge(3000), 'the second after one interval');
  FValidator.OnChallengeSent(3000, 22, False);
  CheckFalse(FValidator.WantsChallenge(6999), 'the third not yet');
  CheckFalse(FValidator.WantsChallenge(7000), 'and not at the deadline');
  CheckTrue(FValidator.TryGetNextDeadline(LDeadline), 'armed');
  CheckEqualsUInt64(7001, LDeadline, 'the expiry, with no challenge left to wait for');
  CheckEquals(2, FValidator.SentCount, 'two were sent');
  CheckFalse(FValidator.IsExpired(7000), 'a response at the deadline still counts');
  CheckTrue(FValidator.IsExpired(7001), 'it does a moment later');
end;

procedure TTestQuicPathValidator.TestAThirdChallengeFitsAWiderDeadline;
begin
  FValidator.Start(1000, 1000 + 4 * 2000, 2000);
  FValidator.OnChallengeSent(1000, 11, False);
  FValidator.OnChallengeSent(3000, 22, False);
  CheckTrue(FValidator.WantsChallenge(7000), 'the third after twice the interval');
  FValidator.OnChallengeSent(7000, 33, False);
  CheckEquals(3, FValidator.SentCount, 'three were sent');
  CheckFalse(FValidator.WantsChallenge(8999), 'no fourth');
end;

procedure TTestQuicPathValidator.TestTimesSaturateInsteadOfWrapping;
var
  LDeadline: TQuicInstant;
begin
  FValidator.Start(High(TQuicInstant) - 5, High(TQuicInstant), High(TQuicDuration));
  FValidator.OnChallengeSent(High(TQuicInstant) - 5, 11, False);
  CheckFalse(FValidator.WantsChallenge(High(TQuicInstant) - 4),
    'the retry is not wrapped to the past');
  CheckTrue(FValidator.TryGetNextDeadline(LDeadline), 'armed');
  CheckEqualsUInt64(High(UInt64), LDeadline, 'saturated');
end;

procedure TTestQuicPathValidator.TestTheNextDeadlineIsTheEarlierOfRetryAndExpiry;
var
  LDeadline: TQuicInstant;
begin
  FValidator.Start(1000, 10000, 2000);
  CheckTrue(FValidator.TryGetNextDeadline(LDeadline), 'armed');
  CheckEqualsUInt64(1000, LDeadline, 'the first challenge');
  FValidator.OnChallengeSent(1000, 11, False);
  CheckTrue(FValidator.TryGetNextDeadline(LDeadline), 'armed again');
  CheckEqualsUInt64(3000, LDeadline, 'the retry');
  FValidator.OnChallengeSent(3000, 22, False);
  FValidator.OnChallengeSent(7000, 33, False);
  CheckTrue(FValidator.TryGetNextDeadline(LDeadline), 'and again');
  CheckEqualsUInt64(10001, LDeadline, 'the expiry once none is left to send');
end;

procedure TTestQuicPathValidator.TestStopEndsIt;
var
  LDeadline: TQuicInstant;
begin
  FValidator.Start(1000, 31000, 2000);
  FValidator.OnChallengeSent(1000, 11, False);
  FValidator.Stop;
  CheckFalse(FValidator.Active, 'stopped');
  CheckFalse(FValidator.Matches(11), 'nothing matches');
  CheckFalse(FValidator.IsExpired(99999), 'never expires');
  CheckFalse(FValidator.TryGetNextDeadline(LDeadline), 'no deadline');
end;

procedure TTestQuicPathValidator.TestAStartReplacesOneInProgress;
begin
  FValidator.Start(1000, 31000, 2000);
  FValidator.OnChallengeSent(1000, 11, False);
  FValidator.Start(5000, 35000, 4000);
  CheckEquals(0, FValidator.SentCount, 'counting again');
  CheckFalse(FValidator.Matches(11), 'the old challenge no longer answers');
  CheckTrue(FValidator.WantsChallenge(5000), 'the first is due at once');
end;

{ TTestQuicConnectionPaths }

procedure TTestQuicConnectionPaths.SetUp;
var
  LNoAddress: TQuicAddress;
begin
  inherited SetUp;
  LNoAddress := Default(TQuicAddress);
  FPaths := TConnectionPaths.Create(LNoAddress, Address(1000), False, False);
end;

procedure TTestQuicConnectionPaths.TearDown;
begin
  FreeAndNil(FPaths);
  inherited TearDown;
end;

function TTestQuicConnectionPaths.Address(APort: UInt16): TQuicAddress;
begin
  Result := Default(TQuicAddress);
  Result.Family := TQuicAddressFamily.IPv4;
  Result.Port := APort;
  Result.Octets[0] := 10;
end;

function TTestQuicConnectionPaths.PathOfRemote(const ARemote: TQuicAddress;
  AAdd: Boolean): TQuicPath;
var
  LNoAddress: TQuicAddress;
begin
  LNoAddress := Default(TQuicAddress);
  Result := FPaths.Lookup(LNoAddress, ARemote, AAdd);
end;

function TTestQuicConnectionPaths.Local(AHost: Byte; APort: UInt16): TQuicAddress;
begin
  Result := Default(TQuicAddress);
  Result.Family := TQuicAddressFamily.IPv4;
  Result.Port := APort;
  Result.Octets[0] := 192;
  Result.Octets[3] := AHost;
end;

procedure TTestQuicConnectionPaths.FindLargerSize(APath: TQuicPath);
var
  LSize: Int32;
begin
  CheckTrue(APath.Mtu.TryNextProbe(1000, 1400, LSize), 'a probe is due');
  APath.Mtu.OnProbeSent(LSize);
  CheckTrue(APath.Mtu.OnProbeAcked(1000, 1400), 'the size grew');
end;

procedure TTestQuicConnectionPaths.TestAnUnvalidatedPathMaySendThreeTimesWhatItSent;
begin
  CheckTrue(FPaths.Current.Allowance <= 0, 'nothing before anything is received');
  FPaths.Current.OnDatagramReceived(1200);
  CheckEquals(3600, FPaths.Current.Allowance, 'three times 1200');
  FPaths.Current.OnDatagramSent(1000);
  CheckEquals(2600, FPaths.Current.Allowance, 'less what was sent');
end;

procedure TTestQuicConnectionPaths.TestTheLimitIsExactAndNeverNegativeInEffect;
begin
  FPaths.Current.OnDatagramReceived(400);
  FPaths.Current.OnDatagramSent(1200);
  CheckEquals(0, FPaths.Current.Allowance, 'exactly at the limit');
  FPaths.Current.OnDatagramSent(1);
  CheckTrue(FPaths.Current.Allowance <= 0, 'past it is still blocked');
end;

procedure TTestQuicConnectionPaths.TestAValidatedPathIsNotLimited;
var
  LNoAddress: TQuicAddress;
begin
  FreeAndNil(FPaths);
  LNoAddress := Default(TQuicAddress);
  FPaths := TConnectionPaths.Create(LNoAddress, Address(1000), True, False);
  CheckTrue(FPaths.Current.Validated, 'validated');
  CheckTrue(FPaths.Current.Allowance = High(Int64), 'no limit');
  FPaths.Current.OnDatagramSent(100000);
  CheckTrue(FPaths.Current.Allowance = High(Int64), 'still none');
end;

procedure TTestQuicConnectionPaths.TestBytesReceivedCountOnlyWhileUnvalidated;
begin
  FPaths.Current.OnDatagramReceived(1200);
  FPaths.Current.MarkValidated;
  FPaths.Current.OnDatagramReceived(1200);
  CheckEqualsUInt64(1200, FPaths.Current.BytesReceived, 'counting stopped');
  CheckTrue(FPaths.Current.Validated, 'validated');
end;

procedure TTestQuicConnectionPaths.TestEachPathCountsItsOwnBytes;
var
  LOther: TQuicPath;
begin
  LOther := PathOfRemote(Address(2000), True);
  CheckTrue(LOther = FPaths.Path(1), 'a second path');
  LOther.OnDatagramReceived(1200);
  FPaths.Current.OnDatagramSent(10);
  CheckEquals(3600, LOther.Allowance, 'the other has its own');
  CheckEqualsUInt64(0, FPaths.Current.BytesReceived, 'nothing credited to the first');
  CheckEqualsUInt64(0, LOther.BytesSent, 'nothing charged to the other');
end;

procedure TTestQuicConnectionPaths.TestAKnownAddressIsFoundAndAnUnknownOneAddedOnRequest;
var
  LAdded: TQuicPath;
begin
  CheckTrue(PathOfRemote(Address(1000), False) = FPaths.Current, 'the current');
  CheckTrue(PathOfRemote(Address(2000), False) = nil, 'unknown, not added');
  CheckEquals(1, FPaths.Count, 'still one');
  LAdded := PathOfRemote(Address(2000), True);
  CheckTrue(LAdded = FPaths.Path(1), 'added');
  CheckTrue(PathOfRemote(Address(2000), False) = FPaths.Path(1), 'found now');
  CheckTrue(PathOfRemote(Address(2000), True) = LAdded, 'not added twice');
  CheckEquals(2, FPaths.Count, 'two');
end;

procedure TTestQuicConnectionPaths.TestAddressesDifferByPortFamilyAndScope;
var
  LV4, LV6, LScoped: TQuicAddress;
begin
  LV4 := Address(1000);
  LV6 := Address(1000);
  LV6.Family := TQuicAddressFamily.IPv6;
  LScoped := LV6;
  LScoped.ScopeId := 7;
  CheckFalse(TConnectionPaths.SameAddress(LV4, Address(1001)), 'the port');
  CheckFalse(TConnectionPaths.SameAddress(LV4, LV6), 'the family');
  CheckFalse(TConnectionPaths.SameAddress(LV6, LScoped), 'the scope of IPv6');
  CheckTrue(TConnectionPaths.SameAddress(LV4, Address(1000)), 'the same');
  // the scope means nothing for IPv4
  LScoped := LV4;
  LScoped.ScopeId := 9;
  CheckTrue(TConnectionPaths.SameAddress(LV4, LScoped), 'IPv4 has no scope');
end;

procedure TTestQuicConnectionPaths.TestAFifthProbedPathReplacesTheOldestUnvalidatedOne;
var
  LI: Int32;
  LAdded: TQuicPath;
begin
  for LI := 1 to TConnectionPaths.MaxProbedPaths do
  begin
    LAdded := PathOfRemote(Address(UInt16(2000 + LI)), True);
    CheckTrue(LAdded = FPaths.Path(LI), 'probed ' + IntToStr(LI));
  end;
  FPaths.Path(1).MarkValidated;
  // the oldest, 2001, is validated: 2002 gives way
  LAdded := PathOfRemote(Address(3000), True);
  CheckTrue(LAdded = FPaths.Path(TConnectionPaths.MaxProbedPaths), 'the new one is last');
  CheckEquals(TConnectionPaths.MaxProbedPaths + 1, FPaths.Count, 'the number is bounded');
  CheckTrue(PathOfRemote(Address(2001), False) = FPaths.Path(1), 'the validated one stays');
  CheckTrue(PathOfRemote(Address(2002), False) = nil, 'the oldest unvalidated one left');
  CheckTrue(PathOfRemote(Address(2003), False) = FPaths.Path(2), 'the others moved up');
  CheckTrue(PathOfRemote(Address(1000), False) = FPaths.Current, 'the current never gives way');
end;

procedure TTestQuicConnectionPaths.TestWhenEveryProbedPathIsValidatedTheOldestGivesWay;
var
  LI: Int32;
  LAdded: TQuicPath;
begin
  for LI := 1 to TConnectionPaths.MaxProbedPaths do
  begin
    PathOfRemote(Address(UInt16(2000 + LI)), True);
    FPaths.Path(LI).MarkValidated;
  end;
  // a validated path that is not current says nothing, so it may not keep a new one out
  LAdded := PathOfRemote(Address(3000), True);
  CheckTrue(LAdded = FPaths.Path(TConnectionPaths.MaxProbedPaths), 'added');
  CheckEquals(TConnectionPaths.MaxProbedPaths + 1, FPaths.Count, 'the number is bounded');
  CheckTrue(PathOfRemote(Address(2001), False) = nil, 'the oldest left');
  CheckTrue(PathOfRemote(Address(2002), False) = FPaths.Path(1), 'the others moved up');
  CheckTrue(PathOfRemote(Address(1000), False) = FPaths.Current, 'the current stays at 0');
  // again and again: it never refuses
  for LI := 1 to 20 do
    CheckTrue(FPaths.IsProbed(PathOfRemote(Address(UInt16(4000 + LI)), True)), 'always room');
  CheckTrue(PathOfRemote(Address(1000), False) = FPaths.Current, 'the current still at 0');
end;

procedure TTestQuicConnectionPaths.TestEveryChallengeOfAPathIsAnsweredInTheOrderReceived;
var
  LData: UInt64;
begin
  CheckFalse(FPaths.Current.HasResponse, 'none owed');
  FPaths.Current.OnChallenge(11);
  FPaths.Current.OnChallenge(22);
  FPaths.Current.OnChallenge(33);
  CheckTrue(FPaths.Current.HasResponse, 'owed');
  CheckEquals(3, FPaths.Current.ResponseCount, 'three owed');
  CheckTrue(FPaths.Current.TryTakeResponse(LData), 'the first taken');
  CheckEqualsUInt64(11, LData, 'the oldest first');
  CheckTrue(FPaths.Current.TryTakeResponse(LData), 'the second taken');
  CheckEqualsUInt64(22, LData, 'then the next');
  CheckTrue(FPaths.Current.TryTakeResponse(LData), 'the third taken');
  CheckEqualsUInt64(33, LData, 'then the last');
  CheckFalse(FPaths.Current.HasResponse, 'each once');
  CheckFalse(FPaths.Current.TryTakeResponse(LData), 'not again');
  CheckEquals(0, FPaths.Current.ResponseCount, 'none left');
end;

procedure TTestQuicConnectionPaths.TestAChallengeOwedAlreadyIsTheSameResponse;
var
  LData: UInt64;
begin
  FPaths.Current.OnChallenge(11);
  FPaths.Current.OnChallenge(22);
  FPaths.Current.OnChallenge(11);
  CheckEquals(2, FPaths.Current.ResponseCount, 'the repeat is not owed twice');
  CheckTrue(FPaths.Current.TryTakeResponse(LData), 'taken');
  CheckEqualsUInt64(11, LData, 'it keeps its place');
  CheckTrue(FPaths.Current.TryTakeResponse(LData), 'taken');
  CheckEqualsUInt64(22, LData, 'the other');
  CheckFalse(FPaths.Current.HasResponse, 'no more');
end;

procedure TTestQuicConnectionPaths.TestAChallengeIsAnsweredAgainOnceItsResponseIsTaken;
var
  LData: UInt64;
begin
  FPaths.Current.OnChallenge(11);
  CheckTrue(FPaths.Current.TryTakeResponse(LData), 'answered');
  // a peer that repeats a challenge it has had no answer to is answered again
  FPaths.Current.OnChallenge(11);
  CheckTrue(FPaths.Current.TryTakeResponse(LData), 'answered again');
  CheckEqualsUInt64(11, LData, 'with the same data');
end;

procedure TTestQuicConnectionPaths.TestPeekingAResponseLeavesItOwed;
var
  LData: UInt64;
begin
  CheckFalse(FPaths.Current.TryPeekResponse(LData), 'nothing to peek');
  CheckEqualsUInt64(0, LData, 'no data');
  FPaths.Current.OnChallenge(11);
  FPaths.Current.OnChallenge(22);
  CheckTrue(FPaths.Current.TryPeekResponse(LData), 'peeked');
  CheckEqualsUInt64(11, LData, 'the oldest');
  CheckTrue(FPaths.Current.TryPeekResponse(LData), 'peeked again');
  CheckEqualsUInt64(11, LData, 'still the oldest');
  CheckEquals(2, FPaths.Current.ResponseCount, 'both owed');
end;

procedure TTestQuicConnectionPaths.TestAFloodKeepsTheLatestEightAndNoMoreState;
var
  LI: Int32;
  LData: UInt64;
begin
  CheckEquals(8, TQuicPath.MaxOwedResponses, 'the bound');
  for LI := 1 to 1000 do
  begin
    FPaths.Current.OnChallenge(UInt64(LI));
    CheckTrue(FPaths.Current.ResponseCount <= TQuicPath.MaxOwedResponses,
      'never above the bound');
  end;
  CheckEquals(8, FPaths.Current.ResponseCount, 'the bound is held');
  // the oldest gave way: the peer still waiting is waiting for the latest
  for LI := 993 to 1000 do
  begin
    CheckTrue(FPaths.Current.TryTakeResponse(LData), 'owed ' + IntToStr(LI));
    CheckEqualsUInt64(UInt64(LI), LData, 'in order ' + IntToStr(LI));
  end;
  CheckFalse(FPaths.Current.HasResponse, 'nothing else');
end;

procedure TTestQuicConnectionPaths.TestADuplicateAtTheBoundKeepsTheOldestOwed;
var
  LI: Int32;
  LData: UInt64;
begin
  for LI := 1 to 8 do
    FPaths.Current.OnChallenge(UInt64(LI));
  // already owed: nothing gives way for it
  FPaths.Current.OnChallenge(1);
  CheckEquals(8, FPaths.Current.ResponseCount, 'still eight');
  CheckTrue(FPaths.Current.TryTakeResponse(LData), 'taken');
  CheckEqualsUInt64(1, LData, 'the oldest is still there');
  // a new one at the bound gives the oldest way
  FPaths.Current.OnChallenge(9);
  FPaths.Current.OnChallenge(10);
  CheckTrue(FPaths.Current.TryTakeResponse(LData), 'taken');
  CheckEqualsUInt64(3, LData, 'the second oldest left with the overflow');
end;

procedure TTestQuicConnectionPaths.TestTheResponsesOfAPathLeftValidatedAreKeptAndOfAnotherForgotten;
var
  LOutcome: TQuicMigrationOutcome;
  LData: UInt64;
begin
  FPaths.Current.MarkValidated;
  FPaths.Current.OnChallenge(5);
  FPaths.Current.OnChallenge(6);
  FPaths.Migrate(PathOfRemote(Address(2000), True), LOutcome);
  // a validated path left is still owed what it was asked, and answered there (RFC 9000 8.2.2)
  CheckEquals(2, FPaths.Previous.ResponseCount, 'kept');
  CheckFalse(FPaths.Current.HasResponse, 'none on the new current');
  CheckTrue(FPaths.Previous.TryTakeResponse(LData), 'taken');
  CheckEqualsUInt64(5, LData, 'in order');
  CheckTrue(FPaths.Previous.TryTakeResponse(LData), 'taken');
  CheckEqualsUInt64(6, LData, 'then the next');
  // an unvalidated path left is forgotten, and with it what it was owed
  FPaths.Current.OnChallenge(7);
  FPaths.Migrate(PathOfRemote(Address(3000), True), LOutcome);
  CheckTrue(PathOfRemote(Address(2000), False) = nil, 'forgotten');
  CheckFalse(FPaths.Current.HasResponse, 'nothing owed on the new current');
  CheckFalse(FPaths.Previous.HasResponse, 'nor on the previous');
end;

procedure TTestQuicConnectionPaths.TestTheResponsesOfAProbedPathMoveUpWhenAnotherGivesWay;
var
  LI: Int32;
  LOther: TQuicPath;
  LData: UInt64;
begin
  for LI := 1 to TConnectionPaths.MaxProbedPaths do
    PathOfRemote(Address(UInt16(2000 + LI)), True);
  PathOfRemote(Address(2003), False).OnChallenge(55);
  PathOfRemote(Address(2003), False).OnChallenge(56);
  PathOfRemote(Address(2001), False).OnChallenge(99);
  // 2001, the oldest, gives way with its response
  PathOfRemote(Address(3000), True);
  CheckTrue(PathOfRemote(Address(2001), False) = nil, 'the oldest left');
  LOther := PathOfRemote(Address(2003), False);
  CheckTrue(LOther = FPaths.Path(2), 'moved up');
  CheckEquals(2, LOther.ResponseCount, 'with what it owes');
  CheckTrue(LOther.TryTakeResponse(LData), 'taken');
  CheckEqualsUInt64(55, LData, 'in order');
  CheckTrue(LOther.TryTakeResponse(LData), 'taken');
  CheckEqualsUInt64(56, LData, 'then the next');
  CheckFalse(PathOfRemote(Address(3000), False).HasResponse, 'the new one owes none');
end;

procedure TTestQuicConnectionPaths.TestAChallengeOfOnePathLeavesTheOthersAlone;
var
  LOther: TQuicPath;
  LData: UInt64;
begin
  LOther := PathOfRemote(Address(2000), True);
  LOther.OnChallenge(33);
  CheckFalse(FPaths.Current.HasResponse, 'not owed on the current');
  FPaths.Current.OnChallenge(44);
  CheckTrue(LOther.TryTakeResponse(LData), 'owed on the other');
  CheckEqualsUInt64(33, LData, 'its own data');
  CheckTrue(FPaths.Current.HasResponse, 'the current still owed');
end;

procedure TTestQuicConnectionPaths.TestAResponseValidatesTheCurrentPathOnlyWhenItMatches;
var
  LAnswered: TQuicPath;
begin
  FPaths.Current.Validation.Start(1000, 100000, 2000);
  FPaths.Current.Validation.OnChallengeSent(1000, 55, False);
  CheckFalse(FPaths.OnResponse(56, LAnswered), 'another value is ignored');
  CheckFalse(FPaths.Current.Validated, 'still unvalidated');
  CheckTrue(FPaths.Current.Validation.Active, 'still validating');
  CheckTrue(FPaths.OnResponse(55, LAnswered), 'the matching one');
  CheckTrue(LAnswered = FPaths.Current, 'the current path');
  CheckTrue(FPaths.Current.Validated, 'validated');
  CheckFalse(FPaths.Current.Validation.Active, 'the validation is over');
end;

procedure TTestQuicConnectionPaths.TestAResponseValidatesThePathOfItsChallengeWhicheverItCameOn;
var
  LOther: TQuicPath;
  LAnswered: TQuicPath;
begin
  LOther := PathOfRemote(Address(2000), True);
  // the challenge went to the other path; the response may come from anywhere (RFC 9000 8.2.3)
  LOther.Validation.Start(1000, 100000, 2000);
  LOther.Validation.OnChallengeSent(1000, 55, False);
  CheckTrue(FPaths.OnResponse(55, LAnswered), 'it answers a challenge');
  CheckTrue(LAnswered = LOther, 'the path the challenge went to');
  CheckTrue(LOther.Validated, 'validated');
  CheckFalse(LOther.Validation.Active, 'its validation is over');
  CheckFalse(FPaths.Current.Validated, 'not the current path');
end;

procedure TTestQuicConnectionPaths.TestEachPathHasItsOwnValidation;
var
  LOther: TQuicPath;
  LAnswered: TQuicPath;
begin
  LOther := PathOfRemote(Address(2000), True);
  FPaths.Current.Validation.Start(1000, 100000, 2000);
  FPaths.Current.Validation.OnChallengeSent(1000, 55, False);
  CheckFalse(LOther.Validation.Active, 'the other is not validating');
  CheckFalse(LOther.Validation.Matches(55), 'and answers nothing of the current');
  LOther.Validation.Start(1000, 100000, 2000);
  LOther.Validation.OnChallengeSent(1000, 66, False);
  CheckEquals(1, FPaths.Current.Validation.SentCount, 'the current counts its own challenges');
  CheckFalse(FPaths.Current.Validation.Matches(66), 'and answers its own');
  CheckTrue(FPaths.OnResponse(66, LAnswered), 'the other path answers');
  CheckTrue(LAnswered = LOther, 'it is the other path');
  CheckTrue(FPaths.Current.Validation.Active, 'the current is still validating');
  CheckFalse(FPaths.Current.Validated, 'and unvalidated');
end;

procedure TTestQuicConnectionPaths.TestAnIndexOutOfRangeRaises;
var
  LRaised: Boolean;
begin
  LRaised := False;
  try
    FPaths.Path(1);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'past the end');
  LRaised := False;
  try
    FPaths.Path(-1);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'negative');
end;

procedure TTestQuicConnectionPaths.TestWhatTheHeldPathsDoNotAllowRaises;
var
  LI: Int32;
  LRaised: Boolean;
  LCurrent: TQuicPath;
  LOutcome: TQuicMigrationOutcome;
begin
  LCurrent := FPaths.Current;
  for LI := 0 to 6 do
  begin
    LRaised := False;
    try
      case LI of
        0: FPaths.Migrate(LCurrent, LOutcome);
        1: FPaths.Migrate(nil, LOutcome);
        2: FPaths.Remove(LCurrent);
        3: FPaths.Remove(nil);
        4: FPaths.Demote;
        5: FPaths.Held(FPaths.HeldCount);
      else
        FPaths.Held(-1);
      end;
    except
      on EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, 'refused, case ' + IntToStr(LI));
  end;
  CheckTrue(FPaths.Current = LCurrent, 'the current path stays');
  CheckEquals(1, FPaths.HeldCount, 'and nothing is added or dropped');
end;

procedure TTestQuicConnectionPaths.TestMigrationKeepsAValidatedPathAsPrevious;
var
  LOutcome: TQuicMigrationOutcome;
  LPath: TQuicPath;
begin
  FPaths.Current.MarkValidated;
  LPath := PathOfRemote(Address(2000), True);
  PathOfRemote(Address(3000), True);
  FPaths.Migrate(LPath, LOutcome);
  CheckFalse(LOutcome.IpChanged, 'the port alone');
  CheckTrue(LOutcome.ChallengePrevious, 'the validated one is kept and challenged');
  CheckTrue(PathOfRemote(Address(2000), False) = FPaths.Current, 'the new current path is first');
  CheckTrue(PathOfRemote(Address(3000), False) = FPaths.Path(1), 'the others move up');
  CheckTrue(PathOfRemote(Address(1000), False) = FPaths.Previous,
    'the old one is the previous only');
  CheckTrue(FPaths.Previous <> nil, 'there is a previous');
  CheckEquals(1000, FPaths.Previous.Remote.Port, 'the old path');
  CheckFalse(FPaths.Current.Validated, 'the new one is not validated');
end;

procedure TTestQuicConnectionPaths.TestAnUnvalidatedPathLeftIsForgottenAndThePreviousStays;
var
  LOutcome: TQuicMigrationOutcome;
begin
  FPaths.Current.MarkValidated;
  FPaths.Migrate(PathOfRemote(Address(2000), True), LOutcome);
  // the second move comes before the first path is validated
  FPaths.Migrate(PathOfRemote(Address(3000), True), LOutcome);
  CheckFalse(LOutcome.ChallengePrevious, 'nothing validated was left');
  CheckEquals(1000, FPaths.Previous.Remote.Port, 'the validated one is still the previous');
  CheckTrue(PathOfRemote(Address(2000), False) = nil, 'the middle one is gone');
end;

procedure TTestQuicConnectionPaths.TestARevertGoesBackAndNothingIsLeftWithoutAPrevious;
var
  LOutcome: TQuicMigrationOutcome;
begin
  CheckFalse(FPaths.TryRevert, 'no previous at first');
  FPaths.Current.MarkValidated;
  FPaths.Migrate(PathOfRemote(Address(2000), True), LOutcome);
  CheckTrue(FPaths.TryRevert, 'back');
  CheckEquals(1000, FPaths.Current.Remote.Port, 'the validated path is current again');
  CheckTrue(FPaths.Current.Validated, 'still validated');
  CheckTrue(PathOfRemote(Address(2000), False) = nil, 'the failed one is forgotten');
  CheckTrue(FPaths.Previous = nil, 'and nothing to go back to');
  CheckFalse(FPaths.TryRevert, 'a second revert has no path');
end;

procedure TTestQuicConnectionPaths.TestAMigrationKeepsWhatThePathOwesAndHasCounted;
var
  LOutcome: TQuicMigrationOutcome;
  LPath: TQuicPath;
  LData: UInt64;
begin
  LPath := PathOfRemote(Address(2000), True);
  LPath.OnDatagramReceived(1200);
  LPath.OnChallenge(77);
  FPaths.Migrate(LPath, LOutcome);
  CheckEquals(3600, FPaths.Current.Allowance, 'its own counts');
  CheckTrue(FPaths.Current.TryTakeResponse(LData), 'its response');
  CheckEqualsUInt64(77, LData, 'with its data');
end;

procedure TTestQuicConnectionPaths.TestOnlyThePortDiffersForTheSameIp;
var
  LOther: TQuicAddress;
begin
  CheckTrue(TConnectionPaths.SameIp(Address(1000), Address(2000)), 'the port alone');
  LOther := Address(1000);
  LOther.Octets[3] := 9;
  CheckFalse(TConnectionPaths.SameIp(Address(1000), LOther), 'an octet');
  LOther := Address(1000);
  LOther.Family := TQuicAddressFamily.IPv6;
  CheckFalse(TConnectionPaths.SameIp(Address(1000), LOther), 'the family');
end;

procedure TTestQuicConnectionPaths.TestMovingBackToThePreviousPathKeepsItValidated;
var
  LOutcome: TQuicMigrationOutcome;
begin
  CheckFalse(FPaths.TryMigrateToPrevious(LOutcome), 'nothing to go back to at first');
  FPaths.Current.MarkValidated;
  FPaths.Migrate(PathOfRemote(Address(2000), True), LOutcome);
  CheckTrue(FPaths.TryMigrateToPrevious(LOutcome), 'back');
  CheckEquals(1000, FPaths.Current.Remote.Port, 'the first path is current again');
  CheckTrue(FPaths.Current.Validated, 'and still validated, with no allowance to count');
  CheckTrue(FPaths.Current.Allowance = High(Int64), 'unlimited');
  CheckFalse(LOutcome.ChallengePrevious, 'the path left was not validated');
  CheckTrue(FPaths.Previous = nil, 'and is forgotten');
  CheckTrue(PathOfRemote(Address(2000), False) = nil, 'gone');
end;

procedure TTestQuicConnectionPaths.TestMovingBackFromAValidatedPathLeavesItAsThePrevious;
var
  LOutcome: TQuicMigrationOutcome;
begin
  FPaths.Current.MarkValidated;
  FPaths.Migrate(PathOfRemote(Address(2000), True), LOutcome);
  FPaths.Current.MarkValidated;
  // the first path comes back while the second is validated too
  CheckTrue(FPaths.TryMigrateToPrevious(LOutcome), 'back');
  CheckTrue(LOutcome.ChallengePrevious, 'the validated path left is kept');
  CheckEquals(1000, FPaths.Current.Remote.Port, 'the first path is current');
  CheckEquals(2000, FPaths.Previous.Remote.Port, 'the second is the previous');
  CheckTrue(FPaths.Previous.Validated, 'still validated');
end;

procedure TTestQuicConnectionPaths.TestThePreviousPathAnswersLikeAnyOther;
var
  LOutcome: TQuicMigrationOutcome;
  LData: UInt64;
begin
  FPaths.Current.MarkValidated;
  FPaths.Migrate(PathOfRemote(Address(2000), True), LOutcome);
  FPaths.Previous.OnChallenge(5);
  CheckTrue(FPaths.Previous.HasResponse, 'owed there');
  CheckFalse(FPaths.Current.HasResponse, 'not on the current');
  CheckTrue(FPaths.Previous.TryTakeResponse(LData), 'taken');
  CheckEqualsUInt64(5, LData, 'its data');
  CheckTrue(FPaths.Previous.Allowance = High(Int64), 'validated');
end;

procedure TTestQuicConnectionPaths.TestAPathIsAPairOfAddresses;
var
  LFirst, LSecond: TQuicPath;
begin
  FreeAndNil(FPaths);
  FPaths := TConnectionPaths.Create(Local(1, 4433), Address(1000), False, False);
  CheckTrue(FPaths.Lookup(Local(1, 4433), Address(1000), False) = FPaths.Current, 'the same pair');
  CheckTrue(FPaths.Lookup(Local(2, 4433), Address(1000), False) = nil,
    'the same remote on another local IP');
  CheckTrue(FPaths.Lookup(Local(1, 4434), Address(1000), False) = nil,
    'the same remote on another local port');
  CheckTrue(FPaths.Lookup(Local(1, 4433), Address(1001), False) = nil,
    'another remote from the same local');
  LFirst := FPaths.Lookup(Local(2, 4433), Address(1000), True);
  CheckTrue(LFirst = FPaths.Path(1), 'a path of its own');
  LSecond := FPaths.Lookup(Local(1, 4433), Address(1001), True);
  CheckTrue(LSecond = FPaths.Path(2), 'and another');
  CheckTrue(FPaths.Lookup(Local(2, 4433), Address(1000), False) = FPaths.Path(1), 'found again');
  CheckEquals(3, FPaths.Count, 'three paths');
  CheckTrue(Local(2, 4433).Port = FPaths.Path(1).Local.Port, 'it knows its local');
  CheckEquals(1000, FPaths.Path(1).Remote.Port, 'and its remote');
end;

procedure TTestQuicConnectionPaths.TestOnlyAnAddressOfFamilyNoneIsTheSameAsOneOfFamilyNone;
var
  LNone: TQuicAddress;
begin
  LNone := Default(TQuicAddress);
  CheckTrue(TConnectionPaths.SamePath(LNone, Address(1000), LNone, Address(1000)),
    'a host that names none');
  CheckFalse(TConnectionPaths.SamePath(LNone, Address(1000), Local(1, 4433), Address(1000)),
    'none is no address');
  CheckFalse(TConnectionPaths.SamePath(Local(1, 4433), Address(1000), LNone, Address(1000)),
    'nor an address none');
  CheckTrue(TConnectionPaths.SamePath(Local(1, 4433), Address(1000), Local(1, 4433),
    Address(1000)), 'the same pair');
  CheckFalse(TConnectionPaths.SamePath(Local(1, 4433), Address(1000), Local(1, 4433),
    Address(1001)), 'the remotes differ');
  CheckTrue(FPaths.Lookup(LNone, Address(1000), False) = FPaths.Current, 'one path with no local');
  // until a packet that opened names its local address, the path is on whichever one it came to
  CheckTrue(FPaths.Lookup(Local(1, 4433), Address(1000), False) = FPaths.Current,
    'any local address reaches it');
  CheckTrue(FPaths.Lookup(Local(1, 4433), Address(1001), False) = nil,
    'but not from another remote');
  FPaths.AdoptLocal(Local(1, 4433), Address(1000));
  CheckTrue(FPaths.Lookup(Local(2, 4433), Address(1000), False) = nil,
    'and from then on only the one it has');
end;

procedure TTestQuicConnectionPaths.TestTheCurrentPathTakesTheFirstLocalNamedOnlyFromItsRemote;
var
  LNoAddress: TQuicAddress;
begin
  LNoAddress := Default(TQuicAddress);
  FPaths.AdoptLocal(Local(1, 4433), Address(2000));
  CheckTrue(FPaths.Current.Local.Family = TQuicAddressFamily.None, 'not from another remote');
  FPaths.AdoptLocal(LNoAddress, Address(1000));
  CheckTrue(FPaths.Current.Local.Family = TQuicAddressFamily.None, 'nor from none');
  FPaths.AdoptLocal(Local(1, 4433), Address(1000));
  CheckTrue(TConnectionPaths.SameAddress(FPaths.Current.Local, Local(1, 4433)), 'the first');
  FPaths.AdoptLocal(Local(2, 4433), Address(1000));
  CheckTrue(TConnectionPaths.SameAddress(FPaths.Current.Local, Local(1, 4433)),
    'and only the first');
  CheckTrue(FPaths.Lookup(Local(1, 4433), Address(1000), False) = FPaths.Current,
    'the path is found by it');
end;

procedure TTestQuicConnectionPaths.TestAChangeOfTheLocalIpIsAnIpChange;
var
  LOutcome: TQuicMigrationOutcome;
begin
  FreeAndNil(FPaths);
  FPaths := TConnectionPaths.Create(Local(1, 4433), Address(1000), False, False);
  FPaths.Migrate(FPaths.Lookup(Local(2, 4433), Address(1000), True), LOutcome);
  CheckTrue(LOutcome.IpChanged, 'the same remote, another local IP');
end;

procedure TTestQuicConnectionPaths.TestAChangeOfTheLocalPortAloneIsNot;
var
  LOutcome: TQuicMigrationOutcome;
begin
  FreeAndNil(FPaths);
  FPaths := TConnectionPaths.Create(Local(1, 4433), Address(1000), False, False);
  FPaths.Migrate(FPaths.Lookup(Local(1, 4434), Address(1000), True), LOutcome);
  CheckFalse(LOutcome.IpChanged, 'the same remote, another local port');
  FPaths.Migrate(FPaths.Lookup(Local(1, 4434), Address(1001), True), LOutcome);
  CheckFalse(LOutcome.IpChanged, 'another remote port');
end;

procedure TTestQuicConnectionPaths.TestAMoveBackReportsAChangeOfTheLocalIp;
var
  LOutcome: TQuicMigrationOutcome;
begin
  FreeAndNil(FPaths);
  FPaths := TConnectionPaths.Create(Local(1, 4433), Address(1000), True, False);
  FPaths.Migrate(FPaths.Lookup(Local(2, 4433), Address(1000), True), LOutcome);
  CheckTrue(FPaths.TryMigrateToPrevious(LOutcome), 'there is a path to go back to');
  CheckTrue(LOutcome.IpChanged, 'back to another local IP');
end;

procedure TTestQuicConnectionPaths.TestEveryPathHasAnIdThatIsNeverReused;
var
  LOutcome: TQuicMigrationOutcome;
  LFirst, LSecond, LThird: TQuicPathId;
  LI: Int32;
begin
  LFirst := FPaths.Current.Id;
  CheckEquals(8, SizeOf(TQuicPathId), 'wide enough never to be reused');
  FPaths.Current.MarkValidated;
  LSecond := PathOfRemote(Address(2000), True).Id;
  CheckTrue(LFirst <> LSecond, 'two paths, two ids');
  FPaths.Migrate(PathOfRemote(Address(2000), False), LOutcome);
  CheckTrue(FPaths.Current.Id = LSecond, 'the id goes with the path that moves');
  CheckTrue(FPaths.Previous.Id = LFirst, 'and stays with the one left');
  FPaths.DropPrevious;
  LThird := PathOfRemote(Address(1000), True).Id;
  CheckTrue((LThird <> LFirst) and (LThird <> LSecond),
    'the address of a path that is gone is another path');
  // paths that give way to others leave their ids behind
  for LI := 1 to 2 * TConnectionPaths.MaxProbedPaths do
    CheckTrue(PathOfRemote(Address(UInt16(3000 + LI)), True).Id > LThird,
      'ever higher');
end;

procedure TTestQuicConnectionPaths.TestAnIdFindsThePathWhereverItIs;
var
  LOutcome: TQuicMigrationOutcome;
  LFirst, LSecond, LThird: TQuicPathId;
begin
  LFirst := FPaths.Current.Id;
  FPaths.Current.MarkValidated;
  LSecond := PathOfRemote(Address(2000), True).Id;
  LThird := PathOfRemote(Address(3000), True).Id;
  CheckTrue(FPaths.ById(LFirst) = FPaths.Current, 'current');
  CheckTrue(FPaths.ById(LSecond) = FPaths.Path(1), 'probed');
  CheckTrue(FPaths.ById(LThird) = FPaths.Path(2), 'another probed');
  CheckTrue(FPaths.ById(LThird + 100) = nil, 'unknown');
  FPaths.Migrate(FPaths.Path(1), LOutcome);
  CheckTrue(FPaths.ById(LSecond) = FPaths.Current, 'moved');
  CheckTrue(FPaths.ById(LFirst) = FPaths.Previous, 'previous');
  CheckTrue(FPaths.ById(LThird) = FPaths.Path(1), 'moved up');
  CheckTrue(FPaths.Require(LThird) = FPaths.Path(1), 'required');
  FPaths.DropPrevious;
  CheckTrue(FPaths.ById(LFirst) = nil, 'given up');
end;

procedure TTestQuicConnectionPaths.TestAPathGivenUpIsFoundNoMore;
var
  LId: TQuicPathId;
  LPath: TQuicPath;
  LNoAddress: TQuicAddress;
  LRaised: Boolean;
begin
  LPath := PathOfRemote(Address(2000), True);
  LId := LPath.Id;
  FPaths.Remove(LPath);
  CheckTrue(FPaths.ById(LId) = nil, 'not by its id');
  CheckTrue(PathOfRemote(Address(2000), False) = nil, 'not by its addresses');
  LNoAddress := Default(TQuicAddress);
  CheckTrue(FPaths.Find(LNoAddress, Address(2000)) = nil, 'nor exactly');
  LRaised := False;
  try
    FPaths.Require(LId);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'and required it raises');
end;

procedure TTestQuicConnectionPaths.TestAPathMadeProbedAgainKeepsItsId;
var
  LId: TQuicPathId;
begin
  LId := FPaths.Current.Id;
  FPaths.Current.MarkValidated;
  FPaths.Migrate(PathOfRemote(Address(2000), True), FOutcome);
  CheckTrue(FPaths.Previous.Id = LId, 'the path left');
  CheckTrue(FPaths.Demote.Id = LId, 'the same path');
  CheckTrue(FPaths.Previous = nil, 'no longer the previous');
  CheckTrue(FPaths.IsProbed(FPaths.ById(LId)), 'probed');
end;

procedure TTestQuicConnectionPaths.TestAMoveOfThePortAloneTakesTheDatagramSize;
var
  LPath: TQuicPath;
  LOther: TQuicAddress;
begin
  FreeAndNil(FPaths);
  FPaths := TConnectionPaths.Create(Local(1, 4433), Address(1000), True, True);
  FindLargerSize(FPaths.Current);
  FPaths.Migrate(FPaths.Lookup(Local(1, 4433), Address(1001), True), FOutcome);
  CheckFalse(FOutcome.IpChanged, 'the port alone');
  CheckEquals(1400, FPaths.Current.Mtu.Current, 'the size of the path left');
  LOther := Address(1001);
  LOther.Octets[3] := 9;
  LPath := FPaths.Lookup(Local(1, 4433), LOther, True);
  FPaths.Migrate(LPath, FOutcome);
  CheckTrue(FOutcome.IpChanged, 'another IP address');
  CheckEquals(TCongestionLimits.MinUdpPayloadSize, LPath.Mtu.Current, 'starts at the floor');
end;

procedure TTestQuicConnectionPaths.TestANewPathStartsAtTheMinimumDatagramSize;
var
  LPath: TQuicPath;
begin
  CheckEquals(1200, TCongestionLimits.MinUdpPayloadSize, 'RFC 9000 14');
  CheckEquals(TCongestionLimits.MinUdpPayloadSize, FPaths.Current.Mtu.Current, 'the first path');
  LPath := PathOfRemote(Address(2000), True);
  CheckEquals(TCongestionLimits.MinUdpPayloadSize, LPath.Mtu.Current, 'a new path');
end;

procedure TTestQuicConnectionPaths.TestAPathHasItsOwnPeerCid;
var
  LSequence: UInt64;
  LOther: TQuicPath;
begin
  CheckFalse(FPaths.Current.TryGetRemoteCid(LSequence), 'none at first');
  CheckFalse(FPaths.UsesRemoteCid(0), 'nobody uses it');
  LOther := PathOfRemote(Address(2000), True);
  FPaths.Current.SetRemoteCid(3);
  CheckTrue(FPaths.Current.TryGetRemoteCid(LSequence), 'set');
  CheckEqualsUInt64(3, LSequence, 'the sequence');
  CheckFalse(LOther.TryGetRemoteCid(LSequence), 'the other has none');
  LOther.SetRemoteCid(4);
  CheckTrue(FPaths.UsesRemoteCid(3) and FPaths.UsesRemoteCid(4), 'both are used');
  CheckFalse(FPaths.UsesRemoteCid(5), 'another is not');
  FPaths.Current.ClearRemoteCid;
  CheckFalse(FPaths.Current.TryGetRemoteCid(LSequence), 'cleared');
  CheckFalse(FPaths.UsesRemoteCid(3), 'no longer used');
  FPaths.Current.MarkValidated;
  FPaths.Current.SetRemoteCid(6);
  FPaths.Migrate(LOther, FOutcome);
  CheckTrue(FPaths.UsesRemoteCid(6), 'the previous path uses its own');
  CheckEquals(6, FPaths.Previous.RemoteCidSequence, 'recorded in it');
end;

procedure TTestQuicConnectionPaths.TestAnUnvalidatedPathLeftGivesUpItsPeerCid;
var
  LSequence: UInt64;
  LPath: TQuicPath;
begin
  FPaths.Current.SetRemoteCid(4);
  LPath := PathOfRemote(Address(2000), True);
  LPath.SetRemoteCid(5);
  FPaths.Migrate(LPath, FOutcome);
  CheckTrue(FPaths.TryTakeGivenUpCid(LSequence), 'the one left gave it up');
  CheckEqualsUInt64(4, LSequence, 'its own');
  CheckFalse(FPaths.TryTakeGivenUpCid(LSequence), 'once');
  CheckTrue(FPaths.UsesRemoteCid(5), 'the one it moved to has its own');
  CheckFalse(FPaths.UsesRemoteCid(4), 'and nobody the one given up');
end;

procedure TTestQuicConnectionPaths.TestAValidatedPathLeftKeepsItsPeerCidUntilItIsDropped;
var
  LSequence: UInt64;
  LPath: TQuicPath;
begin
  FPaths.Current.MarkValidated;
  FPaths.Current.SetRemoteCid(4);
  LPath := PathOfRemote(Address(2000), True);
  LPath.SetRemoteCid(5);
  FPaths.Migrate(LPath, FOutcome);
  CheckFalse(FPaths.TryTakeGivenUpCid(LSequence), 'it is kept for a return');
  CheckTrue(FPaths.UsesRemoteCid(4), 'and uses its ID');
  FPaths.DropPrevious;
  CheckTrue(FPaths.TryTakeGivenUpCid(LSequence), 'dropped');
  CheckEqualsUInt64(4, LSequence, 'its own');
  CheckFalse(FPaths.UsesRemoteCid(4), 'unused now');
  FPaths.DropPrevious;
  CheckFalse(FPaths.TryTakeGivenUpCid(LSequence), 'a second drop gives up nothing');
end;

procedure TTestQuicConnectionPaths.TestAPreviousPathReplacedGivesUpItsPeerCid;
var
  LSequence: UInt64;
  LPath: TQuicPath;
begin
  FPaths.Current.MarkValidated;
  FPaths.Current.SetRemoteCid(4);
  LPath := PathOfRemote(Address(2000), True);
  LPath.SetRemoteCid(5);
  FPaths.Migrate(LPath, FOutcome);
  // the path moved to is validated, and is kept in its turn
  FPaths.Current.MarkValidated;
  LPath := PathOfRemote(Address(3000), True);
  LPath.SetRemoteCid(6);
  FPaths.Migrate(LPath, FOutcome);
  CheckTrue(FPaths.TryTakeGivenUpCid(LSequence), 'the older previous path is forgotten');
  CheckEqualsUInt64(4, LSequence, 'with its ID');
  CheckFalse(FPaths.TryTakeGivenUpCid(LSequence), 'and nothing else');
  CheckTrue(FPaths.UsesRemoteCid(5), 'the new previous path keeps its own');
end;

procedure TTestQuicConnectionPaths.TestAFailedPathGivesUpItsPeerCidAndThePreviousKeepsItsOwn;
var
  LSequence: UInt64;
  LPath: TQuicPath;
begin
  FPaths.Current.MarkValidated;
  FPaths.Current.SetRemoteCid(4);
  LPath := PathOfRemote(Address(2000), True);
  LPath.SetRemoteCid(5);
  FPaths.Migrate(LPath, FOutcome);
  CheckTrue(FPaths.TryRevert, 'back');
  CheckTrue(FPaths.TryTakeGivenUpCid(LSequence), 'the failed path gave up its ID');
  CheckEqualsUInt64(5, LSequence, 'its own');
  CheckTrue(FPaths.Current.TryGetRemoteCid(LSequence), 'the path that is back has one');
  CheckEqualsUInt64(4, LSequence, 'the one it had');
end;

procedure TTestQuicConnectionPaths.TestAPathGivenWayToGivesUpItsPeerCid;
var
  LSequence: UInt64;
  LI: Int32;
begin
  for LI := 1 to TConnectionPaths.MaxProbedPaths do
    PathOfRemote(Address(UInt16(2000 + LI)), True).SetRemoteCid(UInt64(10 + LI));
  CheckFalse(FPaths.TryTakeGivenUpCid(LSequence), 'room for all');
  PathOfRemote(Address(3000), True);
  CheckTrue(FPaths.TryTakeGivenUpCid(LSequence), 'the oldest gave way');
  CheckEqualsUInt64(11, LSequence, 'with its ID');
  CheckFalse(FPaths.TryTakeGivenUpCid(LSequence), 'only that');
end;

procedure TTestQuicConnectionPaths.TestAnUnvalidatedPathLeftByAMoveBackGivesUpItsPeerCid;
var
  LSequence: UInt64;
  LPath: TQuicPath;
begin
  FPaths.Current.MarkValidated;
  FPaths.Current.SetRemoteCid(4);
  LPath := PathOfRemote(Address(2000), True);
  LPath.SetRemoteCid(5);
  FPaths.Migrate(LPath, FOutcome);
  // the path moved to is not validated, and the one before is current again
  CheckTrue(FPaths.TryMigrateToPrevious(FOutcome), 'back');
  CheckTrue(FPaths.TryTakeGivenUpCid(LSequence), 'the unvalidated one gave up its ID');
  CheckEqualsUInt64(5, LSequence, 'its own');
  CheckFalse(FPaths.UsesRemoteCid(5), 'unused');
  CheckTrue(FPaths.UsesRemoteCid(4), 'the one it went back to keeps its own');
end;

procedure TTestQuicConnectionPaths.TestAResponseAlsoAnswersTheChallengeOfThePreviousPath;
var
  LAnswered: TQuicPath;
  LPath: TQuicPath;
begin
  FPaths.Current.MarkValidated;
  LPath := PathOfRemote(Address(2000), True);
  FPaths.Migrate(LPath, FOutcome);
  FPaths.Previous.Validation.Start(1000, 100000, 2000);
  FPaths.Previous.Validation.OnChallengeSent(1000, 77, False);
  CheckTrue(FPaths.OnResponse(77, LAnswered), 'the previous path answers');
  CheckTrue(LAnswered = FPaths.Previous, 'it is the previous path');
  CheckFalse(FPaths.Previous.Validation.Active, 'and is asked no more');
  CheckFalse(FPaths.OnResponse(77, LAnswered), 'once');
end;

procedure TTestQuicConnectionPaths.TestAMoveReportsAChangeOfThePeersIpAlone;
var
  LOutcome: TQuicMigrationOutcome;
begin
  FreeAndNil(FPaths);
  FPaths := TConnectionPaths.Create(Local(1, 4433), Address(1000), False, False);
  FPaths.Migrate(FPaths.Lookup(Local(2, 4433), Address(1000), True), LOutcome);
  CheckTrue(LOutcome.IpChanged and not LOutcome.PeerIpChanged, 'the server local IP');
  FPaths.Migrate(FPaths.Lookup(Local(2, 4433), Address(1001), True), LOutcome);
  CheckFalse(LOutcome.IpChanged or LOutcome.PeerIpChanged, 'a port of the peer');
  FPaths.Migrate(FPaths.Lookup(Local(2, 4433), Local(9, 1001), True), LOutcome);
  CheckTrue(LOutcome.IpChanged and LOutcome.PeerIpChanged, 'the IP of the peer');
end;

procedure TTestQuicConnectionPaths.TestAPathLeftOrRevertedToIsNotBeingValidated;
var
  LPath: TQuicPath;
begin
  FPaths.Current.MarkValidated;
  LPath := PathOfRemote(Address(2000), True);
  FPaths.Migrate(LPath, FOutcome);
  // the path left is challenged, as the one moved to is
  FPaths.Previous.Validation.Start(1000, 100000, 2000);
  FPaths.Current.Validation.Start(1000, 100000, 2000);
  CheckTrue(FPaths.TryRevert, 'back');
  CheckFalse(FPaths.Current.Validation.Active, 'the path back is not on trial');
  LPath := PathOfRemote(Address(3000), True);
  FPaths.Current.MarkValidated;
  FPaths.Migrate(LPath, FOutcome);
  FPaths.Previous.Validation.Start(1000, 100000, 2000);
  CheckTrue(FPaths.TryMigrateToPrevious(FOutcome), 'a return');
  CheckFalse(FPaths.Current.Validation.Active, 'the path returned to is not on trial either');
end;

procedure TTestQuicConnectionPaths.TestAPathNotesTheIdOfOursThePeerSentTo;
var
  LOther: TQuicPath;
begin
  LOther := PathOfRemote(Address(2000), True);
  LOther.SetLocalCid(3);
  CheckEqualsUInt64(0, FPaths.Current.LocalCidSequence, 'the current path has its own');
  CheckEqualsUInt64(3, LOther.LocalCidSequence, 'the other');
  FPaths.Current.MarkValidated;
  FPaths.Migrate(LOther, FOutcome);
  CheckEqualsUInt64(3, FPaths.Current.LocalCidSequence, 'it goes with the path');
  CheckEqualsUInt64(0, FPaths.Previous.LocalCidSequence, 'and the previous keeps its own');
end;

procedure TTestQuicConnectionPaths.TestTheChallengeOfThePreviousPathStopsWhenItsTimeIsOut;
var
  LPath: TQuicPath;
begin
  FPaths.Current.MarkValidated;
  LPath := PathOfRemote(Address(2000), True);
  FPaths.Migrate(LPath, FOutcome);
  FPaths.Previous.Validation.Start(1000, 5000, 2000);
  FPaths.Current.Validation.Start(1000, 9000, 2000);
  FPaths.StopExpiredPrevious(5000);
  CheckTrue(FPaths.Previous.Validation.Active, 'on its last instant');
  FPaths.StopExpiredPrevious(5001);
  CheckFalse(FPaths.Previous.Validation.Active, 'past it');
  CheckTrue(FPaths.Current.Validation.Active, 'the path moved to has its own time');
end;

procedure TTestQuicConnectionPaths.TestAPathWithoutAPeerCidGivesUpNone;
var
  LSequence: UInt64;
begin
  FPaths.Migrate(PathOfRemote(Address(2000), True), FOutcome);
  CheckFalse(FPaths.TryTakeGivenUpCid(LSequence), 'nothing to give up');
end;

{ TTestQuicPathGeneration }

procedure TTestQuicPathGeneration.SetUp;
begin
  inherited SetUp;
  FRecovery := TSupportQuicRecovery.Create(TQuicSide.Server, 333000);
end;

procedure TTestQuicPathGeneration.TearDown;
begin
  FreeAndNil(FRecovery);
  inherited TearDown;
end;

function TTestQuicPathGeneration.Roll(ABound: Int32): Int32;
begin
  FState := FState * UInt64(6364136223846793005) + UInt64(1442695040888963407);
  Result := Int32((FState shr 33) mod UInt64(ABound));
end;

function TTestQuicPathGeneration.LoseTwoApart(ASwitchBefore: Boolean): Boolean;
const
  Origin = TQuicInstant(10000000);
  Second = TQuicInstant(1000000);
var
  LNumber: UInt64;
begin
  FRecovery.Detector.ConfirmHandshake;
  // a first sample of 0.3 s: the persistent duration is about 2.8 s
  FRecovery.Send(TQuicPacketSpace.ApplicationData, Origin);
  FRecovery.Ack(TQuicPacketSpace.ApplicationData, Origin + 300000, 0, 0);
  FRecovery.Send(TQuicPacketSpace.ApplicationData, Origin + Second);
  FRecovery.Send(TQuicPacketSpace.ApplicationData, Origin + 4 * Second);
  if ASwitchBefore then
    FRecovery.Detector.BeginPathGeneration(1, 333000, False);
  LNumber := FRecovery.Send(TQuicPacketSpace.ApplicationData, Origin + 5 * Second);
  Result := FRecovery.Ack(TQuicPacketSpace.ApplicationData, Origin + 5 * Second + 50000, LNumber,
    LNumber).PersistentCongestion;
end;

procedure TTestQuicPathGeneration.TestPacketsOfAnOlderPathFormNoPersistentCongestion;
begin
  CheckTrue(LoseTwoApart(False), 'the same two packets on one path are persistent');
  FreeAndNil(FRecovery);
  FRecovery := TSupportQuicRecovery.Create(TQuicSide.Server, 333000);
  CheckFalse(LoseTwoApart(True), 'sent on a path left behind they are not');
end;

procedure TTestQuicPathGeneration.TestPacketsOfAnOlderPathLeaveFlightAtOnce;
begin
  FRecovery.Send(TQuicPacketSpace.ApplicationData, 1000);
  FRecovery.Send(TQuicPacketSpace.ApplicationData, 1001);
  FRecovery.Send(TQuicPacketSpace.ApplicationData, 1002);
  CheckEquals(3600, FRecovery.Detector.BytesInFlight, 'in flight');
  FRecovery.Detector.BeginPathGeneration(1, 333000, False);
  CheckEquals(0, FRecovery.Detector.BytesInFlight, 'out of flight');
  CheckEquals(1, FRecovery.Detector.PathGeneration, 'the generation');
  FRecovery.Send(TQuicPacketSpace.ApplicationData, 1003);
  CheckEquals(1200, FRecovery.Detector.BytesInFlight, 'the new path counts');
end;

procedure TTestQuicPathGeneration.TestTheirAcknowledgmentAddsNoBytesAndNoSample;
var
  LOutcome: TAckOutcome;
begin
  FRecovery.Send(TQuicPacketSpace.ApplicationData, 1000);
  FRecovery.Send(TQuicPacketSpace.ApplicationData, 1001);
  FRecovery.Detector.BeginPathGeneration(1, 333000, False);
  LOutcome := FRecovery.Ack(TQuicPacketSpace.ApplicationData, 50000, 0, 1);
  CheckEquals(2, FRecovery.Detector.AckedCount, 'both are resolved, for their frames');
  CheckEqualsUInt64(0, UInt64(LOutcome.Ack.NewlyAckedBytes), 'no bytes acknowledged');
  CheckFalse(LOutcome.RttSampled, 'no round-trip sample');
  CheckFalse(FRecovery.Detector.Rtt.HasSample, 'the estimate is untouched');
end;

procedure TTestQuicPathGeneration.TestAnAnswerOnAnotherPathIsNeverTheSample;
var
  LOutcome: TAckOutcome;
  LSmoothed: UInt64;
begin
  FRecovery.Detector.ConfirmHandshake;
  FRecovery.Send(TQuicPacketSpace.ApplicationData, 1000);
  FRecovery.Ack(TQuicPacketSpace.ApplicationData, 11000, 0, 0);
  LSmoothed := FRecovery.Detector.Rtt.Smoothed;
  CheckEqualsUInt64(10000, LSmoothed, 'the round trip of the path');
  // an ack-eliciting packet of the path and, after it, the answer to a probe elsewhere,
  // acknowledged together half a second later: the largest is not a sample of this path
  FRecovery.Send(TQuicPacketSpace.ApplicationData, 20000);
  FRecovery.SendOffPath(TQuicPacketSpace.ApplicationData, 20001);
  LOutcome := FRecovery.Ack(TQuicPacketSpace.ApplicationData, 520000, 1, 2);
  CheckFalse(LOutcome.RttSampled, 'no sample');
  CheckEqualsUInt64(LSmoothed, FRecovery.Detector.Rtt.Smoothed, 'the estimate stays');
  CheckEqualsUInt64(10000, FRecovery.Detector.Rtt.Min, 'and the minimum');
  // the next one of the path is a sample as before
  FRecovery.Send(TQuicPacketSpace.ApplicationData, 600000);
  LOutcome := FRecovery.Ack(TQuicPacketSpace.ApplicationData, 610000, 3, 3);
  CheckTrue(LOutcome.RttSampled, 'sampled again');
end;

procedure TTestQuicPathGeneration.TestTheirLossIsNoCongestionEvent;
var
  LI: Int32;
  LOutcome: TAckOutcome;
  LNumber: UInt64;
begin
  for LI := 0 to 3 do
    FRecovery.Send(TQuicPacketSpace.ApplicationData, 1000 + UInt64(LI));
  FRecovery.Detector.BeginPathGeneration(1, 333000, False);
  // a packet of the new path, acknowledged: the old ones below it are lost by the threshold
  LNumber := FRecovery.Send(TQuicPacketSpace.ApplicationData, 2000);
  LOutcome := FRecovery.Ack(TQuicPacketSpace.ApplicationData, 3000, LNumber, LNumber);
  CheckEquals(4, FRecovery.Detector.RemovedCount, 'the old packets are declared lost');
  CheckEqualsUInt64(0, UInt64(FRecovery.Detector.LostBytes), 'and no byte counts as lost');
  CheckEqualsUInt64(1200, UInt64(LOutcome.Ack.NewlyAckedBytes), 'the new one counts');
  CheckTrue(LOutcome.RttSampled, 'and samples');
end;

procedure TTestQuicPathGeneration.TestThePacketsOfTheNewPathCountAsBefore;
var
  LFirst, LSecond: UInt64;
begin
  FRecovery.Detector.BeginPathGeneration(1, 333000, False);
  LFirst := FRecovery.Send(TQuicPacketSpace.ApplicationData, 1000);
  LSecond := FRecovery.Send(TQuicPacketSpace.ApplicationData, 1001);
  CheckEquals(2400, FRecovery.Detector.BytesInFlight, 'in flight');
  FRecovery.Ack(TQuicPacketSpace.ApplicationData, 51000, LFirst, LSecond);
  CheckEquals(0, FRecovery.Detector.BytesInFlight, 'acknowledged');
  CheckTrue(FRecovery.Detector.Rtt.HasSample, 'with a sample');
end;

procedure TTestQuicPathGeneration.TestTheEstimateRestartsFromTheInitialRttAndKeepsMaxAckDelay;
var
  LNumber: UInt64;
begin
  LNumber := FRecovery.Send(TQuicPacketSpace.ApplicationData, 1000);
  FRecovery.Ack(TQuicPacketSpace.ApplicationData, 21000, LNumber, LNumber);
  FRecovery.Detector.Rtt.MaxAckDelay := 40000;
  CheckEqualsUInt64(20000, FRecovery.Detector.Rtt.Smoothed, 'a sample of 20 ms');
  FRecovery.Detector.BeginPathGeneration(1, 500000, True);
  CheckEqualsUInt64(500000, FRecovery.Detector.Rtt.Smoothed, 'the initial value again');
  CheckEqualsUInt64(250000, FRecovery.Detector.Rtt.Variance, 'half of it');
  CheckFalse(FRecovery.Detector.Rtt.HasSample, 'no sample');
  CheckEqualsUInt64(40000, FRecovery.Detector.Rtt.MaxAckDelay, 'the peer''s max_ack_delay stays');
end;

procedure TTestQuicPathGeneration.TestTheEstimateStaysWhenNotReset;
var
  LNumber: UInt64;
begin
  LNumber := FRecovery.Send(TQuicPacketSpace.ApplicationData, 1000);
  FRecovery.Ack(TQuicPacketSpace.ApplicationData, 21000, LNumber, LNumber);
  FRecovery.Detector.BeginPathGeneration(1, 500000, False);
  CheckEqualsUInt64(20000, FRecovery.Detector.Rtt.Smoothed, 'kept');
  CheckTrue(FRecovery.Detector.Rtt.HasSample, 'with its sample');
end;

procedure TTestQuicPathGeneration.TestTheProbeBackoffRestartsWithTheEstimate;
var
  LDeadline: TQuicInstant;
begin
  FRecovery.Detector.ConfirmHandshake;
  FRecovery.Send(TQuicPacketSpace.ApplicationData, 1000);
  CheckTrue(FRecovery.TryArm(1000, LDeadline), 'a probe timeout');
  FRecovery.Detector.OnTimeout(LDeadline);
  CheckEquals(1, FRecovery.Detector.PtoCount, 'one in a row');
  FRecovery.Detector.BeginPathGeneration(1, 500000, False);
  CheckEquals(1, FRecovery.Detector.PtoCount, 'kept with the estimate');
  FRecovery.Detector.BeginPathGeneration(2, 500000, True);
  CheckEquals(0, FRecovery.Detector.PtoCount, 'those of the path left are gone');
end;

procedure TTestQuicPathGeneration.TestAGenerationMustAdvance;
var
  LRaised: Boolean;
begin
  FRecovery.Detector.BeginPathGeneration(2, 333000, False);
  LRaised := False;
  try
    FRecovery.Detector.BeginPathGeneration(2, 333000, False);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'the same');
  LRaised := False;
  try
    FRecovery.Detector.BeginPathGeneration(3, 0, True);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'an initial round-trip time of 0');
  CheckEquals(2, FRecovery.Detector.PathGeneration, 'a refusal changes nothing');
end;

procedure TTestQuicPathGeneration.TestARefusedChangeLeavesTheBytesInFlight;
var
  LRaised: Boolean;
begin
  FRecovery.Send(TQuicPacketSpace.ApplicationData, 1000);
  FRecovery.Send(TQuicPacketSpace.ApplicationData, 1001);
  LRaised := False;
  try
    // the estimate cannot restart from nothing
    FRecovery.Detector.BeginPathGeneration(1, 0, True);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'refused');
  CheckEquals(2400, FRecovery.Detector.BytesInFlight, 'the packets are still in flight');
  LRaised := False;
  try
    FRecovery.Detector.BeginPathGeneration(0, 333000, False);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'a generation that does not advance');
  CheckEquals(2400, FRecovery.Detector.BytesInFlight, 'and again');
end;

procedure TTestQuicPathGeneration.TestReleasedPacketsAreNotForgottenForWantOfRoom;
var
  LI, LOld: Int32;
  LNumber: UInt64;
begin
  for LI := 1 to 300 do
    FRecovery.Send(TQuicPacketSpace.ApplicationData, 1000 + UInt64(LI));
  FRecovery.Detector.BeginPathGeneration(1, 333000, False);
  // more packets out of flight than the detector keeps
  for LI := 1 to 300 do
    FRecovery.Send(TQuicPacketSpace.ApplicationData, 2000 + UInt64(LI), False, False);
  LNumber := FRecovery.Send(TQuicPacketSpace.ApplicationData, 3000);
  // acknowledging the last packet declares the older ones lost, and hands them back
  FRecovery.Ack(TQuicPacketSpace.ApplicationData, 4000, LNumber, LNumber);
  LOld := 0;
  for LI := 0 to FRecovery.Detector.RemovedCount - 1 do
    if FRecovery.Detector.Removed(LI).PathGeneration = 0 then
      Inc(LOld);
  CheckEquals(300, LOld, 'every packet of the old path is still there');
end;

procedure TTestQuicPathGeneration.TestTheOldestReleasedPacketsBeyondTheCapAreShed;
var
  LI: Int32;
  LFirst: UInt64;
begin
  CheckFalse(FRecovery.Detector.BeginPathGeneration(1, 333000, False), 'nothing in flight');
  LFirst := FRecovery.Send(TQuicPacketSpace.ApplicationData, 1000);
  for LI := 2 to TSentPackets.MaxReleased + 10 do
    FRecovery.Send(TQuicPacketSpace.ApplicationData, 1000 + UInt64(LI));
  CheckTrue(FRecovery.Detector.BeginPathGeneration(2, 333000, False),
    'ack-eliciting packets left flight');
  FRecovery.Detector.ShedReleased(TQuicPacketSpace.ApplicationData);
  CheckEquals(10, FRecovery.Detector.RemovedCount, 'those beyond the cap');
  CheckEqualsUInt64(LFirst, FRecovery.Detector.Removed(0).Number, 'the oldest first');
  CheckEquals(TSentPackets.MaxReleased, FRecovery.Detector.HeldPackets, 'the cap is kept');
  CheckEquals(0, FRecovery.Detector.LostBytes, 'no loss to congestion control');
  FRecovery.Detector.ShedReleased(TQuicPacketSpace.ApplicationData);
  CheckEquals(0, FRecovery.Detector.RemovedCount, 'no more');
end;

procedure TTestQuicPathGeneration.TestBytesInFlightAreTheCurrentGenerationUnderRandomRebinds;
const
  Runs = 6;
  Steps = 1500;
type
  TModelPacket = record
    Generation: UInt32;
    InFlight: Boolean;
    Outstanding: Boolean;
  end;
var
  LRun, LStep, LI, LKind, LCount: Int32;
  LModel: array of TModelPacket;
  LGeneration: UInt32;
  LNow, LDeadline: TQuicInstant;
  LNumber, LLow, LHigh: UInt64;
  LExpected: Int64;
  LOutcome: TAckOutcome;

  procedure Resolve;
  var
    LJ: Int32;
  begin
    for LJ := 0 to FRecovery.Detector.AckedCount - 1 do
      LModel[Int32(FRecovery.Detector.Acked(LJ).Number)].Outstanding := False;
    for LJ := 0 to FRecovery.Detector.RemovedCount - 1 do
      LModel[Int32(FRecovery.Detector.Removed(LJ).Number)].Outstanding := False;
  end;

begin
  for LRun := 1 to Runs do
  begin
    FState := UInt64(LRun) * UInt64($2545F4914F6CDD1D) + 7;
    FreeAndNil(FRecovery);
    FRecovery := TSupportQuicRecovery.Create(TQuicSide.Server, 333000);
    LModel := nil;
    SetLength(LModel, 4000);
    LCount := 0;
    LGeneration := 0;
    LNow := 1000;
    for LStep := 1 to Steps do
    begin
      Inc(LNow, UInt64(1 + Roll(40000)));
      LKind := Roll(12);
      case LKind of
        0..3, 4:
          begin
            // most are in flight; some are not, as acknowledgments alone are
            if LKind = 4 then
              LNumber := FRecovery.Send(TQuicPacketSpace.ApplicationData, LNow, False, False)
            else
              LNumber := FRecovery.Send(TQuicPacketSpace.ApplicationData, LNow);
            LCount := Int32(LNumber) + 1;
            LModel[Int32(LNumber)].Generation := LGeneration;
            LModel[Int32(LNumber)].Outstanding := True;
            LModel[Int32(LNumber)].InFlight := LKind <> 4;
          end;
        5..7:
          if LCount > 0 then
          begin
            LHigh := UInt64(Roll(LCount));
            LLow := LHigh - UInt64(Roll(Int32(LHigh) + 1));
            LOutcome := FRecovery.Ack(TQuicPacketSpace.ApplicationData, LNow, LLow, LHigh);
            if LOutcome.Error = 0 then
              Resolve;
          end;
        8, 9:
          // the loss timer: packets lost by time, and probes
          if FRecovery.TryArm(LNow, LDeadline) then
          begin
            if LDeadline > LNow then
              LNow := LDeadline;
            FRecovery.Detector.OnTimeout(LNow);
            Resolve;
          end;
      else
        begin
          Inc(LGeneration);
          FRecovery.Detector.BeginPathGeneration(LGeneration, 333000, Roll(2) = 0);
        end;
      end;
      LExpected := 0;
      for LI := 0 to LCount - 1 do
        if LModel[LI].Outstanding and LModel[LI].InFlight and
          (LModel[LI].Generation = LGeneration) then
          Inc(LExpected, TSupportQuicRecovery.PacketSize);
      CheckTrue(FRecovery.Detector.BytesInFlight >= 0,
        Format('run %d step %d: never negative', [LRun, LStep]));
      CheckEquals(LExpected, FRecovery.Detector.BytesInFlight,
        Format('run %d step %d: the current generation', [LRun, LStep]));
    end;
  end;
end;

{ TTestQuicPathResponses }

procedure TTestQuicPathResponses.TearDown;
begin
  FreeAndNil(FPair);
  inherited TearDown;
end;

procedure TTestQuicPathResponses.Established;
var
  LSetup: TSupportQuicSetup;
begin
  FreeAndNil(FPair);
  LSetup := TSupportQuicSetup.CreateMock;
  try
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  FPair.RunFor(1000000);
end;

procedure TTestQuicPathResponses.Challenge(const AData: TBytes; ANumber: UInt64);
var
  LFrames: TArray<TQuicFrame>;
begin
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.PathChallenge);
  LFrames[0].DataLength := 8;
  FPair.Deliver(TQuicSide.Server, TSupportQuicWire.Forge(TQuicSide.Server,
    TQuicPacketType.OneRtt, ANumber, LFrames, AData, 0));
end;

function TTestQuicPathResponses.Responses(AFrom: Int32): TArray<TBytes>;
var
  LI, LJ, LK: Int32;
  LPackets: TArray<TSupportQuicPacket>;
begin
  Result := nil;
  // every PATH_RESPONSE frame of every datagram to the client, in the order sent
  for LI := AFrom to FPair.SentCount - 1 do
    if FPair.Sent(LI).Towards = TQuicSide.Client then
    begin
      LPackets := TSupportQuicWire.Parse(FPair.Sent(LI).Data, TQuicSide.Client);
      for LJ := 0 to System.Length(LPackets) - 1 do
        for LK := 0 to System.Length(LPackets[LJ].Frames) - 1 do
          if (LPackets[LJ].PacketType = TQuicPacketType.OneRtt) and
            (LPackets[LJ].Frames[LK].Kind = TQuicFrameKind.PathResponse) then
          begin
            SetLength(Result, System.Length(Result) + 1);
            Result[High(Result)] := CopySpan(FPair.Sent(LI).Data,
              LPackets[LJ].Frames[LK].DataOffset, LPackets[LJ].Frames[LK].DataLength);
          end;
    end;
end;

procedure TTestQuicPathResponses.TestAChallengeIsAnsweredOnceWithTheSameData;
var
  LFrom: Int32;
  LAnswers: TArray<TBytes>;
begin
  Established;
  LFrom := FPair.SentCount;
  Challenge(TBytes.Create(1, 2, 3, 4, 5, 6, 7, 8), 500);
  FPair.RunFor(1000000);
  LAnswers := Responses(LFrom);
  CheckEquals(1, System.Length(LAnswers), 'one response');
  CheckEqualBytes('the data', TBytes.Create(1, 2, 3, 4, 5, 6, 7, 8), LAnswers[0]);
end;

procedure TTestQuicPathResponses.Challenges(const AData: TBytes; ANumber: UInt64);
var
  LFrames: TArray<TQuicFrame>;
  LI: Int32;
begin
  SetLength(LFrames, System.Length(AData) div 8);
  for LI := 0 to High(LFrames) do
  begin
    LFrames[LI] := TSupportQuicWire.Frame(TQuicFrameKind.PathChallenge);
    LFrames[LI].DataOffset := LI * 8;
    LFrames[LI].DataLength := 8;
  end;
  FPair.Deliver(TQuicSide.Server, TSupportQuicWire.Forge(TQuicSide.Server,
    TQuicPacketType.OneRtt, ANumber, LFrames, AData, 0));
end;

procedure TTestQuicPathResponses.TestTwoChallengesInTwoPacketsAreBothAnsweredInOrder;
var
  LFrom: Int32;
  LAnswers: TArray<TBytes>;
begin
  Established;
  LFrom := FPair.SentCount;
  Challenge(TBytes.Create(1, 1, 1, 1, 1, 1, 1, 1), 500);
  Challenge(TBytes.Create(2, 2, 2, 2, 2, 2, 2, 2), 501);
  FPair.RunFor(1000000);
  LAnswers := Responses(LFrom);
  CheckEquals(2, System.Length(LAnswers), 'a response for each (RFC 9000 8.2.2)');
  CheckEqualBytes('the first', TBytes.Create(1, 1, 1, 1, 1, 1, 1, 1), LAnswers[0]);
  CheckEqualBytes('then the second', TBytes.Create(2, 2, 2, 2, 2, 2, 2, 2), LAnswers[1]);
end;

procedure TTestQuicPathResponses.TestTwoChallengesInOnePacketAreBothAnsweredInOrder;
var
  LFrom: Int32;
  LAnswers: TArray<TBytes>;
begin
  Established;
  LFrom := FPair.SentCount;
  Challenges(TArrayUtilities.Concat(TSupportQuicWire.PathData($1111111111111111),
    TSupportQuicWire.PathData($2222222222222222)), 500);
  FPair.RunFor(1000000);
  LAnswers := Responses(LFrom);
  CheckEquals(2, System.Length(LAnswers), 'a response for each');
  CheckEqualBytes('the first', TSupportQuicWire.PathData($1111111111111111), LAnswers[0]);
  CheckEqualBytes('then the second', TSupportQuicWire.PathData($2222222222222222), LAnswers[1]);
end;

procedure TTestQuicPathResponses.TestTheChallengesOfSeveralPacketsAreAnsweredInOrderInFewPackets;
var
  LFrom, LI, LPackets: Int32;
  LAnswers: TArray<TBytes>;
begin
  Established;
  LFrom := FPair.SentCount;
  for LI := 1 to 5 do
    Challenge(TSupportQuicWire.PathData(UInt64(LI)), UInt64(500 + LI));
  FPair.RunFor(1000000);
  LAnswers := Responses(LFrom);
  CheckEquals(5, System.Length(LAnswers), 'a response for each');
  for LI := 1 to 5 do
    CheckEqualBytes('in order ' + IntToStr(LI), TSupportQuicWire.PathData(UInt64(LI)),
      LAnswers[LI - 1]);
  // together, as many as fit a datagram
  LPackets := 0;
  for LI := LFrom to FPair.SentCount - 1 do
    if FPair.Sent(LI).Towards = TQuicSide.Client then
      Inc(LPackets);
  CheckTrue(LPackets <= 2, Format('%d datagrams for five responses', [LPackets]));
end;

procedure TTestQuicPathResponses.TestADuplicateChallengeIsAnsweredOnce;
var
  LFrom: Int32;
  LAnswers: TArray<TBytes>;
begin
  Established;
  LFrom := FPair.SentCount;
  Challenge(TSupportQuicWire.PathData(7), 500);
  Challenge(TSupportQuicWire.PathData(8), 501);
  Challenge(TSupportQuicWire.PathData(7), 502);
  FPair.RunFor(1000000);
  LAnswers := Responses(LFrom);
  CheckEquals(2, System.Length(LAnswers), 'the repeat is the same response');
  CheckEqualBytes('the first', TSupportQuicWire.PathData(7), LAnswers[0]);
  CheckEqualBytes('then the other', TSupportQuicWire.PathData(8), LAnswers[1]);
end;

procedure TTestQuicPathResponses.TestAFloodOfChallengesIsAnsweredWithTheLatestEightOnly;
var
  LFrom, LI, LBytes: Int32;
  LAnswers: TArray<TBytes>;
begin
  Established;
  LFrom := FPair.SentCount;
  for LI := 1 to 200 do
    Challenge(TSupportQuicWire.PathData(UInt64(LI)), UInt64(500 + LI));
  FPair.RunFor(1000000);
  LAnswers := Responses(LFrom);
  CheckEquals(TQuicPath.MaxOwedResponses, System.Length(LAnswers), 'bounded');
  // the oldest gave way
  for LI := 0 to High(LAnswers) do
    CheckEqualBytes('the latest, in order ' + IntToStr(LI),
      TSupportQuicWire.PathData(UInt64(193 + LI)), LAnswers[LI]);
  // and it was answered by a single datagram, not by one for each challenge
  LBytes := 0;
  for LI := LFrom to FPair.SentCount - 1 do
    if FPair.Sent(LI).Towards = TQuicSide.Client then
      Inc(LBytes, System.Length(FPair.Sent(LI).Data));
  CheckTrue(LBytes <= 3 * TQuicConnection.MinUdpPayloadSize,
    Format('%d bytes in answer', [LBytes]));
end;

procedure TTestQuicPathResponses.TestAnAnsweredChallengeRepeatedIsAnsweredAgain;
var
  LFrom: Int32;
  LAnswers: TArray<TBytes>;
begin
  Established;
  LFrom := FPair.SentCount;
  Challenge(TSupportQuicWire.PathData(7), 500);
  FPair.Flush;
  Challenge(TSupportQuicWire.PathData(7), 501);
  FPair.Flush;
  LAnswers := Responses(LFrom);
  CheckEquals(2, System.Length(LAnswers), 'answered each time it came');
end;

procedure TTestQuicPathResponses.TestStreamDataOfAShedPacketIsSentAgain;
var
  LId: UInt64;
  LStreams: IQuicStreams;
  LData: TBytes;
  LFrom, LI, LSent: Int32;
  LFrame: TQuicFrame;
begin
  Established;
  FPair.Link.Block(TQuicSide.Client, True);
  LFrom := FPair.SentCount;
  LStreams := FPair.Server.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'a stream');
  LData := TSupportQuicPair.Pattern(1000, 3);
  LStreams.Write(LId, LData, 0, System.Length(LData));
  LStreams.Finish(LId);
  LStreams := nil;
  FPair.Flush;
  // the packet of the data leaves flight at the first move, and is the oldest to be shed
  FloodFromTwoAddresses;
  // the pacer lets the data go, and no probe timeout is due this soon
  FPair.RunFor(10000);
  LSent := 0;
  for LI := LFrom to FPair.SentCount - 1 do
    if (FPair.Sent(LI).Towards = TQuicSide.Client) and
      TSupportQuicWire.TryFind(TSupportQuicWire.Parse(FPair.Sent(LI).Data, TQuicSide.Client),
      TQuicPacketType.OneRtt, TQuicFrameKind.Stream, LFrame) then
      Inc(LSent);
  CheckTrue(LSent > 1, Format('the data was sent %d times', [LSent]));
end;

procedure TTestQuicPathResponses.FillTheWindow;
var
  LId: UInt64;
  LStreams: IQuicStreams;
  LData: TBytes;
begin
  LStreams := FPair.Server.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'a stream');
  LData := TSupportQuicPair.Pattern(100000, 5);
  LStreams.Write(LId, LData, 0, System.Length(LData));
  LStreams := nil;
  FPair.Flush;
  CheckTrue(FPair.Server.Info.BytesInFlight + TQuicConnection.MinUdpPayloadSize >
    FPair.Server.Info.CongestionWindow, 'the window is full');
end;

procedure TTestQuicPathResponses.TestAResponseWaitsForTheWindowUntilAProbe;
var
  LFrom: Int32;
begin
  Established;
  // nothing the server sends is acknowledged, so its window stays full
  FPair.Link.Block(TQuicSide.Client, True);
  FillTheWindow;
  LFrom := FPair.SentCount;
  Challenge(TBytes.Create(9, 8, 7, 6, 5, 4, 3, 2), 500);
  FPair.Flush;
  CheckEquals(0, System.Length(Responses(LFrom)), 'held while the window is full');
  // a probe may exceed the window (RFC 9002 7.5)
  FPair.RunFor(2000000);
  CheckEquals(1, System.Length(Responses(LFrom)), 'sent with a probe');
end;

procedure TTestQuicPathResponses.TestAResponseGoesOnceAnAcknowledgmentFreesTheWindow;
var
  LSetup: TSupportQuicSetup;
  LFrom, LI: Int32;
  LNumber: UInt64;
  LTrace: TSupportQuicTraceRecorder;
  LEvent: TQuicTraceEvent;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  // a round trip of 200 ms, so that the acknowledgments arrive before any probe timeout
  FPair.Link.Delay := 100000;
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  FPair.RunFor(2000000);
  // the challenge takes a number the client has used by the time the server's
  // acknowledgment of it arrives, and not that of the packet acknowledging the server's data
  LNumber := 0;
  LTrace := FPair.Recorder(TQuicSide.Client);
  for LI := 0 to LTrace.Count(TQuicTraceEventKind.PacketSent) - 1 do
  begin
    LEvent := LTrace.Event(TQuicTraceEventKind.PacketSent, LI);
    if LEvent.Space = TQuicPacketSpace.ApplicationData then
      LNumber := LEvent.PacketNumber + 1;
  end;
  FillTheWindow;
  LFrom := FPair.SentCount;
  Challenge(TBytes.Create(9, 8, 7, 6, 5, 4, 3, 2), LNumber + 1);
  for LI := 0 to 1 do
  begin
    FPair.Client.Ping;
    FPair.Flush;
  end;
  CheckEquals(0, System.Length(Responses(LFrom)), 'held while the window is full');
  FPair.RunFor(210000);
  CheckEquals(1, System.Length(Responses(LFrom)), 'sent with the room that came');
end;

procedure TTestQuicPathResponses.TestAFloodFromAPeerThatNeverAcknowledgesStaysBounded;
var
  LI: Int32;
  LServer: TQuicConnection;
begin
  Established;
  FPair.Link.Block(TQuicSide.Client, True);
  for LI := 1 to 3000 do
  begin
    Challenge(TSupportQuicWire.PathData(UInt64(LI)), UInt64(500 + LI));
    FPair.Flush;
    if LI mod 10 = 0 then
      FPair.RunFor(1000);
  end;
  LServer := FPair.Server as TQuicConnection;
  // beside what is in flight, only the acknowledgments kept
  CheckTrue(LServer.HeldSentPackets <= TSentPackets.MaxNotInFlight + 100,
    Format('%d packets remembered', [LServer.HeldSentPackets]));
  CheckTrue(LServer.SentFrameRoom <= 100, Format('%d frame records', [LServer.SentFrameRoom]));
end;

procedure TTestQuicPathResponses.FloodFromTwoAddresses;
var
  LI: Int32;
  LFirst, LSecond, LFrom: TQuicAddress;
  LFrames: TArray<TQuicFrame>;
begin
  LFirst := FPair.ClientAddress;
  LSecond := LFirst;
  LSecond.Port := LSecond.Port + 1;
  SetLength(LFrames, 2);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  LFrames[1] := TSupportQuicWire.Frame(TQuicFrameKind.PathChallenge);
  LFrames[1].DataLength := 8;
  // each packet moves the server, which lets go of what was in flight on the path it leaves
  for LI := 1 to 3000 do
  begin
    if Odd(LI) then
      LFrom := LSecond
    else
      LFrom := LFirst;
    FPair.InjectFrom(TQuicSide.Server, LFrom, TSupportQuicWire.Forge(TQuicSide.Server,
      TQuicPacketType.OneRtt, UInt64(500 + LI), LFrames, TSupportQuicWire.PathData(UInt64(LI)),
      TQuicConnection.MinUdpPayloadSize));
    FPair.Flush;
  end;
end;

procedure TTestQuicPathResponses.TestAFloodFromTwoAddressesInTurnStaysBounded;
var
  LBound: Int32;
  LServer: TQuicConnection;
begin
  Established;
  FPair.Link.Block(TQuicSide.Client, True);
  FloodFromTwoAddresses;
  CheckTrue(FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated) > 2000,
    'the server moved each time');
  LServer := FPair.Server as TQuicConnection;
  // beside what left flight, the answers on other paths and what is in flight
  LBound := TSentPackets.MaxReleased + TSentPackets.MaxNotInFlight + 100;
  CheckTrue(LServer.HeldSentPackets <= LBound,
    Format('%d packets remembered', [LServer.HeldSentPackets]));
  CheckTrue(LServer.SentFrameRoom <= LBound,
    Format('%d frame records', [LServer.SentFrameRoom]));
end;

procedure TTestQuicPathResponses.TestTheResponsePacketCarriesANonProbingFrame;
var
  LFrom, LI: Int32;
  LFrame: TQuicFrame;
  LPackets: TArray<TSupportQuicPacket>;
  LFound: Boolean;
begin
  Established;
  LFrom := FPair.SentCount;
  Challenge(TBytes.Create(1, 2, 3, 4, 5, 6, 7, 8), 500);
  FPair.RunFor(1000000);
  LFound := False;
  for LI := LFrom to FPair.SentCount - 1 do
  begin
    LPackets := TSupportQuicWire.Parse(FPair.Sent(LI).Data, TQuicSide.Client);
    if (FPair.Sent(LI).Towards = TQuicSide.Client) and TSupportQuicWire.TryFind(LPackets,
      TQuicPacketType.OneRtt, TQuicFrameKind.PathResponse, LFrame) then
    begin
      LFound := True;
      // a path challenge is answered by a packet that is more than a probe (RFC 9000 9.3.3)
      CheckTrue(TSupportQuicWire.TryFind(LPackets, TQuicPacketType.OneRtt,
        TQuicFrameKind.Ack, LFrame) or TSupportQuicWire.TryFind(LPackets,
        TQuicPacketType.OneRtt, TQuicFrameKind.Ping, LFrame), 'an ACK or a PING with it');
    end;
  end;
  CheckTrue(LFound, 'answered');
end;

procedure TTestQuicPathResponses.TestAResponseIsNotHeldBackByThePacer;
var
  LFrom: Int32;
  LId: UInt64;
  LStreams: IQuicStreams;
  LData: TBytes;
begin
  Established;
  FPair.Link.Delay := 20000;
  LStreams := FPair.Server.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'a stream');
  // a first transfer grows the window well beyond what the next burst fills
  LData := TSupportQuicPair.Pattern(400000, 5);
  CheckEquals(System.Length(LData), LStreams.Write(LId, LData, 0, System.Length(LData)), 'taken');
  FPair.RunFor(3000000);
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'another stream');
  LStreams.Write(LId, LData, 0, System.Length(LData));
  LStreams := nil;
  FPair.RunFor(2000);
  CheckTrue(FPair.Server.Info.BytesInFlight + TQuicConnection.MinUdpPayloadSize <=
    FPair.Server.Info.CongestionWindow, 'the window has room');
  // the pacer is what holds the rest: another poll sends nothing. The reply also carries an
  // ACK, which opens a packet on its own, so this guards the response from the pacer without
  // proving it alone sends it
  LFrom := FPair.SentCount;
  FPair.Flush;
  CheckEquals(LFrom, FPair.SentCount, 'the pacer holds the next packet');
  Challenge(TBytes.Create(9, 8, 7, 6, 5, 4, 3, 2), 500);
  FPair.Flush;
  CheckEquals(1, System.Length(Responses(LFrom)), 'answered all the same');
end;

{ TTestQuicPathPairs }

procedure TTestQuicPathPairs.TearDown;
begin
  FreeAndNil(FPair);
  inherited TearDown;
end;

function TTestQuicPathPairs.ServerLocal(AHost: Byte): TQuicAddress;
begin
  Result := Default(TQuicAddress);
  Result.Family := TQuicAddressFamily.IPv4;
  Result.Port := TSupportQuicPair.ServerPort;
  Result.Octets[0] := 192;
  Result.Octets[3] := AHost;
end;

procedure TTestQuicPathPairs.Establish(ANamesLocals: Boolean; AIssueIds: Boolean;
  ATokens: Boolean; ANoIdsFrom: TQuicSideSet; AServerIdLimit: UInt64);
var
  LSetup: TSupportQuicSetup;
begin
  FreeAndNil(FPair);
  LSetup := TSupportQuicSetup.CreateMock;
  try
    if FNoIdleTimeout then
    begin
      LSetup.ServerTransport.WithMaxIdleTimeoutMs(0);
      LSetup.ClientTransport.WithMaxIdleTimeoutMs(0);
    end
    else
    begin
      LSetup.ServerTransport.WithMaxIdleTimeoutMs(600000);
      LSetup.ClientTransport.WithMaxIdleTimeoutMs(600000);
    end;
    if AServerIdLimit > 0 then
      LSetup.ServerTransport.WithActiveConnectionIdLimit(AServerIdLimit);
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.IssueConnectionIds := AIssueIds;
  FPair.SendNewTokens := ATokens;
  FPair.NoIdsFrom := ANoIdsFrom;
  FPair.ClientConnectsUnnamed := FClientConnectsUnnamed;
  if ANamesLocals then
  begin
    FPair.ClientLocal := FPair.ClientAddress;
    FPair.ServerLocal := ServerLocal(1);
  end;
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  FPair.RunFor(1000000);
end;

function TTestQuicPathPairs.UnseenPacket(ATowards: TQuicSide): TBytes;
var
  LI, LFrom: Int32;
begin
  FPair.Link.Block(ATowards, True);
  LFrom := FPair.SentCount;
  FPair.Connection(ATowards.Peer).Ping;
  FPair.RunFor(5000);
  FPair.Link.Block(ATowards, False);
  Result := nil;
  for LI := FPair.SentCount - 1 downto LFrom do
    if FPair.Sent(LI).Towards = ATowards then
      Exit(FPair.Sent(LI).Data);
end;

function TTestQuicPathPairs.SentFrom(const ALocal: TQuicAddress;
  AFrom: Int32): TArray<TSupportQuicPacket>;
var
  LI, LJ: Int32;
  LPackets: TArray<TSupportQuicPacket>;
begin
  Result := nil;
  for LI := AFrom to FPair.SentCount - 1 do
    if (FPair.Sent(LI).Towards = TQuicSide.Client) and
      TConnectionPaths.SameAddress(FPair.Sent(LI).Local, ALocal) then
    begin
      LPackets := ParseToClient(FPair.Sent(LI).Data);
      for LJ := 0 to System.Length(LPackets) - 1 do
      begin
        SetLength(Result, System.Length(Result) + 1);
        Result[High(Result)] := LPackets[LJ];
      end;
    end;
end;

function TTestQuicPathPairs.FindChallenge(const APackets: TArray<TSupportQuicPacket>;
  out APacket: TSupportQuicPacket): Boolean;
var
  LI: Int32;
begin
  APacket := Default(TSupportQuicPacket);
  Result := False;
  for LI := 0 to System.Length(APackets) - 1 do
    if TSupportQuicWire.Has(APackets[LI], TQuicFrameKind.PathChallenge) then
    begin
      APacket := APackets[LI];
      Exit(True);
    end;
end;

function TTestQuicPathPairs.RetireOfSentSince(AFrom: Int32; ASequence: UInt64): Boolean;
var
  LI, LJ, LK: Int32;
  LPackets: TArray<TSupportQuicPacket>;
begin
  Result := False;
  for LI := AFrom to FPair.SentCount - 1 do
    if FPair.Sent(LI).Towards = TQuicSide.Client then
    begin
      LPackets := ParseToClient(FPair.Sent(LI).Data);
      for LJ := 0 to System.Length(LPackets) - 1 do
        for LK := 0 to System.Length(LPackets[LJ].Frames) - 1 do
          Result := Result or
            ((LPackets[LJ].Frames[LK].Kind = TQuicFrameKind.RetireConnectionId) and
            (LPackets[LJ].Frames[LK].SequenceNumber = ASequence));
    end;
end;

function TTestQuicPathPairs.RetireSentSince(AFrom: Int32): Boolean;
var
  LI: Int32;
  LFrame: TQuicFrame;
begin
  Result := False;
  for LI := AFrom to FPair.SentCount - 1 do
    if FPair.Sent(LI).Towards = TQuicSide.Client then
      Result := Result or TSupportQuicWire.TryFind(ParseToClient(FPair.Sent(LI).Data),
        TQuicPacketType.OneRtt, TQuicFrameKind.RetireConnectionId, LFrame);
end;

function TTestQuicPathPairs.LastServerDcid: TBytes;
var
  LI: Int32;
begin
  Result := nil;
  for LI := FPair.SentCount - 1 downto 0 do
    if FPair.Sent(LI).Towards = TQuicSide.Client then
      Exit(ParseToClient(FPair.Sent(LI).Data)[0].Dcid);
end;

function TTestQuicPathPairs.ProbePacket(ANumber: UInt64): TBytes;
var
  LFrames: TArray<TQuicFrame>;
begin
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.PathChallenge);
  LFrames[0].DataLength := 8;
  Result := TSupportQuicWire.Forge(TQuicSide.Server, TQuicPacketType.OneRtt, ANumber, LFrames,
    TBytes.Create(1, 2, 3, 4, 5, 6, 7, 8), 1200);
end;

function TTestQuicPathPairs.PingPacketTo(ANumber: UInt64; const ADcid: TBytes): TBytes;
var
  LFrames: TArray<TQuicFrame>;
begin
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  Result := TSupportQuicWire.ForgeTo(TQuicSide.Server, ADcid, TQuicPacketType.OneRtt, ANumber,
    LFrames, nil, 100);
end;

function TTestQuicPathPairs.RetirePacketTo(ANumber, ASequence: UInt64;
  const ADcid: TBytes): TBytes;
var
  LFrames: TArray<TQuicFrame>;
begin
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.RetireConnectionId);
  LFrames[0].SequenceNumber := ASequence;
  Result := TSupportQuicWire.ForgeTo(TQuicSide.Server, ADcid, TQuicPacketType.OneRtt, ANumber,
    LFrames, nil, 100);
end;

procedure TTestQuicPathPairs.CheckServerCloses(ACode: UInt64; const AName: string);
begin
  FPair.Flush;
  CheckEquals(Ord(TQuicConnectionErrorKind.TransportLocal),
    Ord(FPair.LostError(TQuicSide.Server).Kind), AName + ': the server closes');
  CheckEqualsUInt64(ACode, FPair.LostError(TQuicSide.Server).Code, AName + ': with this code');
end;

function TTestQuicPathPairs.RepeatIdPacket(ANumber, ASequence, ARetirePriorTo: UInt64;
  const ACid, AToken: TBytes): TBytes;
var
  LFrames: TArray<TQuicFrame>;
begin
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.NewConnectionId);
  LFrames[0].SequenceNumber := ASequence;
  LFrames[0].RetirePriorTo := ARetirePriorTo;
  LFrames[0].ConnectionIdOffset := 0;
  LFrames[0].ConnectionIdLength := System.Length(ACid);
  LFrames[0].ResetTokenOffset := System.Length(ACid);
  Result := TSupportQuicWire.Forge(TQuicSide.Server, TQuicPacketType.OneRtt, ANumber, LFrames,
    ConcatBytes(ACid, AToken), 100);
end;

function TTestQuicPathPairs.NewIdPacket(ANumber, ASequence, ARetirePriorTo: UInt64;
  AShade: Int32): TBytes;
begin
  Result := NewIdsPacket(ANumber, ASequence, 0, ARetirePriorTo, 1, AShade);
end;

function TTestQuicPathPairs.NewIdsPacket(ANumber, ASequence, ASecond, ARetirePriorTo: UInt64;
  ACount, AShade: Int32; ASecondRetirePriorTo: Int64): TBytes;
var
  LFrames: TArray<TQuicFrame>;
  LData: TBytes;
  LI: Int32;
begin
  // the IDs are 8 bytes of $77, then $66, with tokens of 16 bytes of $88, then $99
  SetLength(LFrames, ACount);
  LData := nil;
  for LI := 0 to ACount - 1 do
  begin
    LFrames[LI] := TSupportQuicWire.Frame(TQuicFrameKind.NewConnectionId);
    if LI = 0 then
      LFrames[LI].SequenceNumber := ASequence
    else
      LFrames[LI].SequenceNumber := ASecond;
    LFrames[LI].RetirePriorTo := ARetirePriorTo;
    if (LI > 0) and (ASecondRetirePriorTo >= 0) then
      LFrames[LI].RetirePriorTo := UInt64(ASecondRetirePriorTo);
    LFrames[LI].ConnectionIdOffset := 24 * LI;
    LFrames[LI].ConnectionIdLength := 8;
    LFrames[LI].ResetTokenOffset := 24 * LI + 8;
    LData := ConcatBytes(LData, ConcatBytes(RepeatByte($77 - $11 * (LI + AShade), 8),
      RepeatByte($88 + $11 * (LI + AShade), 16)));
  end;
  Result := TSupportQuicWire.Forge(TQuicSide.Server, TQuicPacketType.OneRtt, ANumber, LFrames,
    LData, 100);
end;

function TTestQuicPathPairs.PacketsTo(const ARemote: TQuicAddress;
  AFrom: Int32): TArray<TSupportQuicPacket>;
var
  LI, LJ: Int32;
  LPackets: TArray<TSupportQuicPacket>;
begin
  Result := nil;
  for LI := AFrom to FPair.SentCount - 1 do
    if (FPair.Sent(LI).Towards = TQuicSide.Client) and
      TConnectionPaths.SameAddress(FPair.Sent(LI).Remote, ARemote) then
    begin
      LPackets := ParseToClient(FPair.Sent(LI).Data);
      for LJ := 0 to System.Length(LPackets) - 1 do
      begin
        SetLength(Result, System.Length(Result) + 1);
        Result[High(Result)] := LPackets[LJ];
      end;
    end;
end;

function TTestQuicPathPairs.FindResponse(const APackets: TArray<TSupportQuicPacket>;
  out APacket: TSupportQuicPacket): Boolean;
var
  LI: Int32;
begin
  APacket := Default(TSupportQuicPacket);
  Result := False;
  for LI := 0 to System.Length(APackets) - 1 do
    if TSupportQuicWire.Has(APackets[LI], TQuicFrameKind.PathResponse) then
    begin
      APacket := APackets[LI];
      Exit(True);
    end;
end;

function TTestQuicPathPairs.ChallengeData(const APackets: TArray<TSupportQuicPacket>): TBytes;
var
  LI, LJ: Int32;
begin
  Result := nil;
  for LI := 0 to System.Length(APackets) - 1 do
    for LJ := 0 to System.Length(APackets[LI].Frames) - 1 do
      if (System.Length(Result) = 0) and
        (APackets[LI].Frames[LJ].Kind = TQuicFrameKind.PathChallenge) then
        Result := System.Copy(APackets[LI].Data, APackets[LI].Frames[LJ].DataOffset, 8);
end;

function TTestQuicPathPairs.ChallengesFrom(const ALocal: TQuicAddress; AFrom: Int32): Int32;
var
  LPackets: TArray<TSupportQuicPacket>;
  LI, LJ: Int32;
begin
  Result := 0;
  LPackets := SentFrom(ALocal, AFrom);
  for LI := 0 to System.Length(LPackets) - 1 do
    for LJ := 0 to System.Length(LPackets[LI].Frames) - 1 do
      if LPackets[LI].Frames[LJ].Kind = TQuicFrameKind.PathChallenge then
        Inc(Result);
end;

procedure TTestQuicPathPairs.TestServerTreatsAnotherLocalAsAnotherPath;
var
  LPacket: TBytes;
  LFrom: Int32;
  LChallenge: TSupportQuicPacket;
begin
  Establish(True);
  LPacket := UnseenPacket(TQuicSide.Server);
  CheckTrue(System.Length(LPacket) > 0, 'a packet of the client');
  LFrom := FPair.SentCount;
  // the same address of the client, on another address of the server
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress, LPacket);
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'the server moved to the new pair');
  FPair.Flush;
  CheckTrue(FindChallenge(SentFrom(ServerLocal(2), LFrom), LChallenge),
    'the new path is validated, from its own local address');
  CheckTrue(FindChallenge(SentFrom(ServerLocal(1), LFrom), LChallenge),
    'and the path left is asked from the address it had (RFC 9000 9.3.3)');
end;

procedure TTestQuicPathPairs.TestTheFirstLocalNamedIsTheCurrentPathsOwn;
var
  LFrom: Int32;
begin
  // a host that names no local address until now, and then names one
  Establish(False);
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress,
    UnseenPacket(TQuicSide.Server));
  CheckEquals(0, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'the first one named is the path the connection is on');
  // the host names its local addresses from now on
  FPair.ServerLocal := ServerLocal(1);
  LFrom := FPair.SentCount;
  FPair.Server.Ping;
  FPair.Flush;
  CheckTrue(System.Length(SentFrom(ServerLocal(1), LFrom)) > 0, 'and is sent from');
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress,
    UnseenPacket(TQuicSide.Server));
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'another one is another path');
end;

procedure TTestQuicPathPairs.TestNoneLocalIsOnePath;
var
  LI: Int32;
begin
  Establish(False);
  CheckTrue(FPair.Transfer(TQuicSide.Client, TSupportQuicPair.Pattern(20000, 3), 20000000),
    'data flows');
  CheckEquals(0, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'no other path');
  for LI := 0 to FPair.SentCount - 1 do
    CheckTrue(FPair.Sent(LI).Local.Family = TQuicAddressFamily.None, 'none named');
end;

procedure TTestQuicPathPairs.TestTheCurrentPathLearnsItsLocalFromTheFirstDatagram;
var
  LI, LFirst, LLast: Int32;
begin
  // a client that named no local when it connected takes the one it is heard on
  FClientConnectsUnnamed := True;
  Establish(True);
  LFirst := -1;
  LLast := -1;
  for LI := 0 to FPair.SentCount - 1 do
    if FPair.Sent(LI).Towards = TQuicSide.Server then
    begin
      if LFirst < 0 then
        LFirst := LI;
      LLast := LI;
    end;
  CheckTrue(LFirst >= 0, 'the client sent');
  CheckTrue(FPair.Sent(LFirst).Local.Family = TQuicAddressFamily.None,
    'the client names no local before it has heard from the server');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Sent(LLast).Local, FPair.ClientLocal),
    'and names the one the server was heard on after');
  for LI := 0 to FPair.SentCount - 1 do
    if FPair.Sent(LI).Towards = TQuicSide.Client then
      CheckTrue(TConnectionPaths.SameAddress(FPair.Sent(LI).Local, FPair.ServerLocal),
        'the server names it from its first datagram');
end;

procedure TTestQuicPathPairs.TestClientDropsDatagramsOnAnUnknownLocal;
var
  LUnknown, LOwn, LServer: TQuicAddress;
  LDropped, LReceived: Int32;
begin
  Establish(True);
  LServer := FPair.Client.Info.Remote;
  LOwn := FPair.ClientLocal;
  LUnknown := LOwn;
  LUnknown.Octets[3] := 77;
  LDropped := FPair.Recorder(TQuicSide.Client).CountDetail(TQuicTraceEventKind.PacketDropped,
    'unknown path');
  LReceived := FPair.Recorder(TQuicSide.Client).Count(TQuicTraceEventKind.PacketReceived);
  FPair.InjectOn(TQuicSide.Client, LUnknown, LServer, UnseenPacket(TQuicSide.Client));
  CheckEquals(LDropped + 1, FPair.Recorder(TQuicSide.Client).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'unknown path'), 'dropped, as one from an unknown server');
  CheckEquals(LReceived, FPair.Recorder(TQuicSide.Client).Count(
    TQuicTraceEventKind.PacketReceived), 'and read by no one');
  FPair.InjectOn(TQuicSide.Client, LOwn, LServer, UnseenPacket(TQuicSide.Client));
  CheckEquals(LDropped + 1, FPair.Recorder(TQuicSide.Client).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'unknown path'), 'one on its own local is not');
  CheckEquals(LReceived + 1, FPair.Recorder(TQuicSide.Client).Count(
    TQuicTraceEventKind.PacketReceived), 'it is read');
end;

procedure TTestQuicPathPairs.TestEachPathUsesItsOwnPeerCid;
var
  LBefore: TBytes;
  LFrom: Int32;
  LNew, LOld: TSupportQuicPacket;
begin
  Establish(True);
  LBefore := LastServerDcid;
  LFrom := FPair.SentCount;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress,
    UnseenPacket(TQuicSide.Server));
  FPair.Flush;
  CheckTrue(FindChallenge(SentFrom(ServerLocal(2), LFrom), LNew), 'the new path is challenged');
  CheckTrue(FindChallenge(SentFrom(ServerLocal(1), LFrom), LOld), 'and the old');
  CheckFalse(SameBytes(LNew.Dcid, LBefore), 'the new path has an ID of its own');
  CheckTrue(SameBytes(LOld.Dcid, LBefore), 'and the old keeps the one it had');
end;

procedure TTestQuicPathPairs.TestTheIdOfThePathLeftIsRetiredWhenTheTimeToReturnHasPassed;
var
  LFrom: Int32;
begin
  Establish(True);
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress,
    UnseenPacket(TQuicSide.Server));
  LFrom := FPair.SentCount;
  FPair.Flush;
  CheckFalse(RetireSentSince(LFrom), 'the path left still uses its ID');
  // the client reaches the server on its new address from now on
  FPair.ServerLocal := ServerLocal(2);
  FPair.Client.Ping;
  FPair.RunFor(1000000);
  CheckTrue(FPair.Saw(TQuicSide.Server, TQuicConnectionEventKind.PathValidated), 'validated');
  CheckFalse(RetireOfSentSince(LFrom, 0), 'the path left is held for a return');
  FPair.RunFor(10000000);
  CheckTrue(RetireOfSentSince(LFrom, 0), 'the ID of the path left is retired');
end;

procedure TTestQuicPathPairs.TestAPathWhoseIdThePeerRetiredIsNotChallenged;
var
  LFrames: TArray<TQuicFrame>;
  LFrom: Int32;
  LChallenge: TSupportQuicPacket;
begin
  Establish(True);
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress,
    UnseenPacket(TQuicSide.Server));
  // the client takes back every ID it gave so far, and gives one more (RFC 9000 5.1.2, 19.15)
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.NewConnectionId);
  LFrames[0].SequenceNumber := 20;
  LFrames[0].RetirePriorTo := 20;
  LFrames[0].ConnectionIdOffset := 0;
  LFrames[0].ConnectionIdLength := 8;
  LFrames[0].ResetTokenOffset := 8;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress,
    TSupportQuicWire.Forge(TQuicSide.Server, TQuicPacketType.OneRtt, 6000, LFrames,
    ConcatBytes(RepeatByte($77, 8), RepeatByte($88, 16)), 100));
  LFrom := FPair.SentCount;
  FPair.Flush;
  CheckTrue(FindChallenge(SentFrom(ServerLocal(2), LFrom), LChallenge),
    'the new path is challenged');
  CheckTrue(SameBytes(LChallenge.Dcid, RepeatByte($77, 8)), 'on the ID that is left');
  CheckEquals(0, System.Length(SentFrom(ServerLocal(1), LFrom)),
    'the path left has no ID to be asked on');
end;

procedure TTestQuicPathPairs.TestAProbedPathIsAnsweredOnAnIdOfItsOwn;
var
  LBefore: TBytes;
  LFrom: Int32;
  LResponse: TSupportQuicPacket;
begin
  Establish(True);
  LBefore := LastServerDcid;
  LFrom := FPair.SentCount;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress, ProbePacket(5000));
  FPair.Flush;
  CheckTrue(FindResponse(SentFrom(ServerLocal(2), LFrom), LResponse), 'answered there');
  CheckFalse(SameBytes(LResponse.Dcid, LBefore), 'not on the ID of the path in use');
  CheckTrue(SameBytes(LResponse.Dcid, FPair.IssuedCid(TQuicSide.Client, 1)),
    'on the next ID the client gave');
  CheckEquals(0, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'no move');
end;

procedure TTestQuicPathPairs.TestAProbeWithoutASpareIdIsAnsweredOnceOneArrives;
var
  LFrom: Int32;
  LResponse: TSupportQuicPacket;
begin
  Establish(True, False);
  LFrom := FPair.SentCount;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress, ProbePacket(5000));
  FPair.Flush;
  CheckEquals(0, System.Length(SentFrom(ServerLocal(2), LFrom)),
    'nothing is sent on the ID of another path');
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress, NewIdPacket(6000, 20, 0));
  FPair.Flush;
  CheckTrue(FindResponse(SentFrom(ServerLocal(2), LFrom), LResponse), 'answered once there is one');
  CheckTrue(SameBytes(LResponse.Dcid, RepeatByte($77, 8)), 'on the ID that came');
end;

procedure TTestQuicPathPairs.TestAPreviousPathOwedAResponseTakesAnIdOfItsOwn;
var
  LBefore: TBytes;
  LNew: TQuicAddress;
  LFrom: Int32;
  LResponse: TSupportQuicPacket;
begin
  Establish(True);
  LBefore := LastServerDcid;
  // a rebinding in which the client keeps the ID: the address left holds the ID of the new one
  LNew := FPair.ClientAddress;
  LNew.Port := LNew.Port + 1;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), LNew, PingPacketTo(8000, nil));
  FPair.Flush;
  LFrom := FPair.SentCount;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress, ProbePacket(8001));
  FPair.Flush;
  CheckTrue(FindResponse(PacketsTo(FPair.ClientAddress, LFrom), LResponse),
    'answered on the address left');
  CheckFalse(SameBytes(LResponse.Dcid, LBefore), 'on an ID the new address does not use');
end;

procedure TTestQuicPathPairs.TestAPreviousPathWhoseIdWasRetiredAnswersOnAnotherOfItsOwn;
var
  LFrom: Int32;
  LResponse: TSupportQuicPacket;
begin
  Establish(True);
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress,
    UnseenPacket(TQuicSide.Server));
  // the client takes back every ID, and gives one: the current path takes it
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress, NewIdPacket(6000, 20, 20));
  FPair.Flush;
  LFrom := FPair.SentCount;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress, ProbePacket(7000));
  FPair.Flush;
  CheckEquals(0, System.Length(SentFrom(ServerLocal(1), LFrom)),
    'with no ID of its own it is not answered on the current path''s');
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress,
    NewIdPacket(6001, 21, 20, 1));
  FPair.Flush;
  CheckTrue(FindResponse(SentFrom(ServerLocal(1), LFrom), LResponse),
    'answered once another comes');
  CheckTrue(SameBytes(LResponse.Dcid, RepeatByte($66, 8)), 'on it');
end;

procedure TTestQuicPathPairs.TestAPathWhoseIdThePeerRetiredIsChallengedOnASpareId;
var
  LFrom: Int32;
  LChallenge: TSupportQuicPacket;
begin
  Establish(True);
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress,
    UnseenPacket(TQuicSide.Server));
  // two new IDs and the old ones taken back: the current path takes one, the path left the other
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress,
    NewIdsPacket(6000, 20, 21, 20, 2, 0));
  LFrom := FPair.SentCount;
  FPair.Flush;
  CheckTrue(FindChallenge(SentFrom(ServerLocal(2), LFrom), LChallenge), 'the new path');
  CheckTrue(SameBytes(LChallenge.Dcid, RepeatByte($77, 8)), 'on the first');
  CheckTrue(FindChallenge(SentFrom(ServerLocal(1), LFrom), LChallenge),
    'and the path left, which a spare ID lets it be (RFC 9000 9.3.3)');
  CheckTrue(SameBytes(LChallenge.Dcid, RepeatByte($66, 8)), 'on the second');
end;

procedure TTestQuicPathPairs.TestAMoveOnAnotherIdOfTheServerTakesAnotherIdOfTheClient;
var
  LBefore: TBytes;
  LNew: TQuicAddress;
  LFrom: Int32;
  LChallenge: TSupportQuicPacket;
begin
  Establish(True);
  LBefore := LastServerDcid;
  LNew := FPair.ClientAddress;
  LNew.Port := LNew.Port + 1;
  LFrom := FPair.SentCount;
  // the client moves and sends to another ID of the server, as RFC 9000 9.5 asks of it
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), LNew, PingPacketTo(8000,
    FPair.IssuedCid(TQuicSide.Server, 1)));
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'the server moved');
  FPair.Flush;
  CheckTrue(FindChallenge(PacketsTo(LNew, LFrom), LChallenge), 'the new address is challenged');
  CheckFalse(SameBytes(LChallenge.Dcid, LBefore), 'on another ID than the one it had');
  CheckTrue(SameBytes(LChallenge.Dcid, FPair.IssuedCid(TQuicSide.Client, 1)),
    'the next the client gave');
end;

procedure TTestQuicPathPairs.TestAMoveOnANewIdWithoutASpareDoesNotMove;
var
  LNew: TQuicAddress;
begin
  Establish(True, True, False, [TQuicSide.Client]);
  LNew := FPair.ClientAddress;
  LNew.Port := LNew.Port + 1;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), LNew, PingPacketTo(8000,
    FPair.IssuedCid(TQuicSide.Server, 1)));
  CheckEquals(0, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'the connection stays where it is until the client gives an ID (RFC 9000 9.3)');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, FPair.ClientAddress),
    'with the client');
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress,
    NewIdPacket(8001, 20, 0));
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), LNew, PingPacketTo(8002,
    FPair.IssuedCid(TQuicSide.Server, 1)));
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'and moves once it has one');
end;

procedure TTestQuicPathPairs.TestAnotherLocalWithoutASpareIdIsNotSentFrom;
var
  LFrom: Int32;
begin
  Establish(True, True, False, [TQuicSide.Client]);
  LFrom := FPair.SentCount;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress,
    UnseenPacket(TQuicSide.Server));
  FPair.Flush;
  CheckEquals(0, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'no move: one ID is not sent from two local addresses (RFC 9000 9.5)');
  CheckEquals(0, System.Length(SentFrom(ServerLocal(2), LFrom)), 'nothing from the new address');
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress,
    NewIdPacket(8001, 20, 0));
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress,
    PingPacketTo(8002, nil));
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'it moves once the client gives an ID');
end;

procedure TTestQuicPathPairs.TestAnUnauthenticatedDatagramOnAnotherLocalDoesNotFixTheClientsLocal;
var
  LSetup: TSupportQuicSetup;
  LOther: TQuicAddress;
  LGarbage: TBytes;
  LI: Int32;
begin
  FreeAndNil(FPair);
  LSetup := TSupportQuicSetup.CreateMock;
  try
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.ClientConnectsUnnamed := True;
  FPair.ClientLocal := FPair.ClientAddress;
  FPair.ServerLocal := ServerLocal(1);
  FPair.Connect;
  LOther := FPair.ClientAddress;
  LOther.Octets[3] := 77;
  SetLength(LGarbage, 60);
  LGarbage[0] := $40;
  for LI := 1 to High(LGarbage) do
    LGarbage[LI] := Byte(LI);
  // before the server has said anything, whatever is sent to the client from its address
  FPair.InjectOn(TQuicSide.Client, LOther, FPair.Client.Info.Remote, LGarbage);
  CheckTrue(FPair.Handshake(5000000), 'the handshake completes on the local address that is used');
  CheckEquals(0, FPair.Recorder(TQuicSide.Client).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'unknown path'), 'nothing of the server is dropped');
end;

procedure TTestQuicPathPairs.TestThePreviousPathIsChallengedAgainUntilItAnswers;
var
  LFrom, LCount, LStep: Int32;
  LFrames: TArray<TQuicFrame>;
begin
  Establish(True);
  // the client says nothing, so nothing answers the challenges
  FPair.Link.Block(TQuicSide.Server, True);
  LFrom := FPair.SentCount;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress, PingPacketTo(9000, nil));
  // the path left is asked, and again after a retry interval (RFC 9000 8.2.1)
  LStep := 0;
  repeat
    FPair.Flush;
    FPair.RunFor(20000);
    Inc(LStep);
  until (ChallengesFrom(ServerLocal(1), LFrom) >= 2) or (LStep > 200);
  CheckEquals(2, ChallengesFrom(ServerLocal(1), LFrom), 'the path left is asked again');
  // the answer ends it
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.PathResponse);
  LFrames[0].DataLength := 8;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress,
    TSupportQuicWire.Forge(TQuicSide.Server, TQuicPacketType.OneRtt, 9001, LFrames,
    ChallengeData(SentFrom(ServerLocal(1), LFrom)), 100));
  LCount := ChallengesFrom(ServerLocal(1), LFrom);
  FPair.RunFor(500000);
  CheckEquals(LCount, ChallengesFrom(ServerLocal(1), LFrom), 'and no more once it has answered');
end;

procedure TTestQuicPathPairs.TestNoNewTokenWhenOnlyTheServerLocalChanged;
var
  LFrom, LI: Int32;
  LFrame: TQuicFrame;
  LToken: Boolean;
begin
  Establish(True, True, True);
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress,
    UnseenPacket(TQuicSide.Server));
  LFrom := FPair.SentCount;
  // the client reaches the server on its new address from now on, and answers the challenge
  FPair.ServerLocal := ServerLocal(2);
  FPair.Client.Ping;
  FPair.RunFor(1000000);
  CheckTrue(FPair.Saw(TQuicSide.Server, TQuicConnectionEventKind.PathValidated), 'validated');
  LToken := False;
  for LI := LFrom to FPair.SentCount - 1 do
    if FPair.Sent(LI).Towards = TQuicSide.Client then
      LToken := LToken or TSupportQuicWire.TryFind(ParseToClient(FPair.Sent(LI).Data),
        TQuicPacketType.OneRtt, TQuicFrameKind.NewToken, LFrame);
  CheckFalse(LToken, 'the address of the client did not change (RFC 9000 9.3)');
end;

procedure TTestQuicPathPairs.TestAStatelessResetOfAProbedPathsIdIsRecognised;
var
  LReset: TBytes;
  LI: Int32;
begin
  Establish(True);
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress, ProbePacket(5000));
  FPair.Flush;
  SetLength(LReset, 40);
  LReset[0] := $40;
  for LI := 1 to 23 do
    LReset[LI] := Byte(LI);
  Move(FPair.IssuedToken(TQuicSide.Client, 1)[0], LReset[24], 16);
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress, LReset);
  CheckTrue(FPair.LostError(TQuicSide.Server).Kind = TQuicConnectionErrorKind.StatelessReset,
    'a reset for the ID that path sends to ends the connection (RFC 9000 10.3.1)');
end;

procedure TTestQuicPathPairs.TestTheResetTokenIsAnnouncedForTheNewAddress;
var
  LNew: TQuicAddress;
  LBefore, LI: Int32;
  LFound: Boolean;
  LEvent: TQuicEndpointEvent;
begin
  Establish(True);
  LBefore := FPair.EndpointEventCount(TQuicSide.Server, TQuicEndpointEventKind.ResetTokenIssued);
  LNew := FPair.ClientAddress;
  LNew.Port := LNew.Port + 1;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), LNew, PingPacketTo(8000,
    FPair.IssuedCid(TQuicSide.Server, 1)));
  LFound := False;
  for LI := LBefore to FPair.EndpointEventCount(TQuicSide.Server,
    TQuicEndpointEventKind.ResetTokenIssued) - 1 do
  begin
    LEvent := FPair.EndpointEvent(TQuicSide.Server, TQuicEndpointEventKind.ResetTokenIssued, LI);
    LFound := LFound or (TConnectionPaths.SameAddress(LEvent.Remote, LNew) and
      SameBytes(LEvent.ResetToken, FPair.IssuedToken(TQuicSide.Client, 1)));
  end;
  CheckTrue(LFound, 'the token of the connection ID in use, for the new address');
end;

function TTestQuicPathPairs.ParseToClient(const AData: TBytes): TArray<TSupportQuicPacket>;
begin
  if FClientZeroLength then
    Result := TSupportQuicWire.Parse(AData, TQuicSide.Client, 0)
  else
    Result := TSupportQuicWire.Parse(AData, TQuicSide.Client);
end;

function TTestQuicPathPairs.EndpointTokenSince(AKind: TQuicEndpointEventKind; AFrom: Int32;
  const AToken: TBytes): Boolean;
var
  LI: Int32;
begin
  Result := False;
  for LI := AFrom to FPair.EndpointEventCount(TQuicSide.Server, AKind) - 1 do
    Result := Result or SameBytes(FPair.EndpointEvent(TQuicSide.Server, AKind, LI).ResetToken,
      AToken);
end;

function TTestQuicPathPairs.SendATailToACopiedAddress(const AData: TBytes): UInt64;
var
  LSetup: TSupportQuicSetup;
  LMine, LWaste: TBytes;
  LOther: TQuicAddress;
  LId: UInt64;
  LStreams: IQuicStreams;
  LFrom: Int32;
begin
  FClientZeroLength := True;
  FreeAndNil(FPair);
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LSetup.WithoutPathMtu;
    LSetup.ServerTransport.WithMaxIdleTimeoutMs(600000);
    LSetup.ClientTransport.WithMaxIdleTimeoutMs(600000);
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.IssueConnectionIds := True;
  FPair.ClientZeroLengthCid := True;
  FPair.ClientLocal := FPair.ClientAddress;
  FPair.ServerLocal := ServerLocal(1);
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  FPair.RunFor(1000000);
  // a large packet of the client, lost, whose copy gives the other address its allowance
  LStreams := FPair.Client.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'a stream');
  FPair.Link.Block(TQuicSide.Server, True);
  LFrom := FPair.SentCount;
  LMine := TSupportQuicPair.Pattern(1000, 3);
  LStreams.Write(LId, LMine, 0, System.Length(LMine));
  LStreams := nil;
  FPair.Flush;
  CheckTrue(FPair.SentCount > LFrom, 'a packet of the client');
  LWaste := FPair.Sent(LFrom).Data;
  // the server's words to the client are lost from here, the challenge of its address included
  FPair.Link.Block(TQuicSide.Client, True);
  LOther := FPair.ClientAddress;
  LOther.Port := LOther.Port + 1;
  FPair.InjectFrom(TQuicSide.Server, LOther, LWaste);
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'the server moved');
  FPair.Flush;
  LStreams := FPair.Server.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, Result), 'a stream');
  CheckEquals(System.Length(AData), LStreams.Write(Result, AData, 0, System.Length(AData)),
    'taken');
  LStreams.Finish(Result);
  LStreams := nil;
  FPair.Flush;
end;

procedure TTestQuicPathPairs.TestATailSentToACopiedAddressIsRecoveredOnTheReturn;
var
  LData, LGot: TBytes;
  LId: UInt64;
begin
  LData := TSupportQuicPair.Pattern(1000, 7);
  LId := SendATailToACopiedAddress(LData);
  FPair.Link.Block(TQuicSide.Server, False);
  FPair.Link.Block(TQuicSide.Client, False);
  // one packet of the client brings the server back; neither side has anything more to send
  FPair.Client.Ping;
  CheckTrue(FPair.Receive(TQuicSide.Client, LId, System.Length(LData), 5000000, LGot),
    'the tail arrives');
  CheckEqualBytes('the tail', LData, LGot);
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, FPair.ClientAddress),
    'back with the client');
end;

procedure TTestQuicPathPairs.TestATailSentOnAPathThatFailedIsRecovered;
var
  LData, LGot: TBytes;
  LId: UInt64;
begin
  LData := TSupportQuicPair.Pattern(1000, 7);
  LId := SendATailToACopiedAddress(LData);
  // nothing passes until the server has given the other address up
  FPair.RunFor(5000000);
  CheckEquals(1, FPair.EventCount(TQuicSide.Server,
    TQuicConnectionEventKind.PathValidationFailed), 'validation failed');
  FPair.Link.Block(TQuicSide.Server, False);
  FPair.Link.Block(TQuicSide.Client, False);
  CheckTrue(FPair.Receive(TQuicSide.Client, LId, System.Length(LData), 60000000, LGot),
    'the tail arrives');
  CheckEqualBytes('the tail', LData, LGot);
end;

procedure TTestQuicPathPairs.EstablishWithAZeroLengthClientId;
var
  LSetup: TSupportQuicSetup;
begin
  FClientZeroLength := True;
  FreeAndNil(FPair);
  LSetup := TSupportQuicSetup.CreateMock;
  try
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.IssueConnectionIds := True;
  FPair.ClientZeroLengthCid := True;
  FPair.ClientLocal := FPair.ClientAddress;
  FPair.ServerLocal := ServerLocal(1);
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  FPair.RunFor(1000000);
end;

procedure TTestQuicPathPairs.TestAZeroLengthPeerIdIsUsedOnEveryPath;
var
  LFrom, LI, LCount: Int32;
  LResponse: TArray<TSupportQuicPacket>;
begin
  EstablishWithAZeroLengthClientId;
  // a probe from another address of the server is answered, though the peer has no ID to give
  LFrom := FPair.SentCount;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress, ProbePacket(5000));
  FPair.Flush;
  LCount := 0;
  for LI := LFrom to FPair.SentCount - 1 do
    if TConnectionPaths.SameAddress(FPair.Sent(LI).Local, ServerLocal(2)) then
      Inc(LCount);
  CheckTrue(LCount > 0, 'the probe is answered');
  LResponse := SentFrom(ServerLocal(2), LFrom);
  CheckTrue(System.Length(LResponse) > 0, 'with a packet');
  CheckEquals(0, System.Length(LResponse[0].Dcid), 'to an ID that is empty');
  CheckFalse(RetireSentSince(0), 'and no ID of the client is ever retired');
end;

procedure TTestQuicPathPairs.TestAZeroLengthPeerMovesToAnotherIdOfTheServer;
var
  LNew: TQuicAddress;
  LFrom: Int32;
  LChallenge: TSupportQuicPacket;
begin
  EstablishWithAZeroLengthClientId;
  // a move to another address of the client, on another ID of the server, is taken
  LNew := FPair.ClientAddress;
  LNew.Port := LNew.Port + 1;
  LFrom := FPair.SentCount;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), LNew, PingPacketTo(8000,
    FPair.IssuedCid(TQuicSide.Server, 1)));
  FPair.Flush;
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'the server follows');
  CheckTrue(FindChallenge(PacketsTo(FPair.ClientAddress, LFrom), LChallenge),
    'and asks the address left (RFC 9000 9.3.3)');
  CheckFalse(RetireSentSince(0), 'no ID of the client is ever retired');
end;

procedure TTestQuicPathPairs.TestAPathBackWithNoIdToSendOnEndsTheConnection;
begin
  // the client gives the server one spare ID
  Establish(True, True, False, [], 2);
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress,
    UnseenPacket(TQuicSide.Server));
  // the client says nothing from now on, so the new path fails; the old ID is taken back
  FPair.Link.Block(TQuicSide.Server, True);
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress,
    RepeatIdPacket(6000, 1, 1, FPair.IssuedCid(TQuicSide.Client, 1),
    FPair.IssuedToken(TQuicSide.Client, 1)));
  FPair.RunFor(15000000);
  CheckEquals(Ord(TQuicConnectionErrorKind.NoViablePath),
    Ord(FPair.LostError(TQuicSide.Server).Kind),
    'the one ID left was sent from another local address (RFC 9000 9.5)');
end;

procedure TTestQuicPathPairs.TestAPathBackDoesNotTakeTheIdOfTheFailedOne;
var
  LNew: TQuicAddress;
begin
  // the client gives the server one spare ID
  Establish(True, True, False, [], 2);
  // it moves to another port and another ID of the server, so the server takes the spare
  LNew := FPair.ClientAddress;
  LNew.Port := LNew.Port + 1;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), LNew, PingPacketTo(8000,
    FPair.IssuedCid(TQuicSide.Server, 1)));
  FPair.Link.Block(TQuicSide.Server, True);
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), LNew,
    RepeatIdPacket(8001, 1, 1, FPair.IssuedCid(TQuicSide.Client, 1),
    FPair.IssuedToken(TQuicSide.Client, 1)));
  FPair.RunFor(15000000);
  CheckEquals(Ord(TQuicConnectionErrorKind.NoViablePath),
    Ord(FPair.LostError(TQuicSide.Server).Kind),
    'the one ID left was sent to another address (RFC 9000 9.5)');
end;

procedure TTestQuicPathPairs.TestTheProbeBackoffOfAPathReturnedToGoesOn;
var
  LOther: TQuicAddress;
  LNumber: Int32;

  function Ping(ANumber: UInt64): TBytes;
  var
    LFrames: TArray<TQuicFrame>;
  begin
    SetLength(LFrames, 1);
    LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
    Result := TSupportQuicWire.Forge(TQuicSide.Server, TQuicPacketType.OneRtt, ANumber,
      LFrames, nil, 1200);
  end;

  function NextPtoCount: Int32;
  var
    LI, LFrom, LSteps: Int32;
  begin
    LFrom := FPair.Recorder(TQuicSide.Server).Count(TQuicTraceEventKind.MetricsUpdated);
    for LSteps := 1 to 1000 do
    begin
      CheckTrue(FPair.Step, 'something is due');
      for LI := LFrom to
        FPair.Recorder(TQuicSide.Server).Count(TQuicTraceEventKind.MetricsUpdated) - 1 do
      begin
        Result := FPair.Recorder(TQuicSide.Server).Event(TQuicTraceEventKind.MetricsUpdated,
          LI).Metrics.PtoCount;
        if Result > 0 then
          Exit;
      end;
    end;
    Result := 0;
    Fail('no probe timeout');
  end;

begin
  Establish(True);
  FPair.Link.Block(TQuicSide.Server, True);
  FPair.Link.Block(TQuicSide.Client, True);
  FPair.Server.Ping;
  while NextPtoCount < 4 do
  begin
  end;
  // a copy of a packet comes from another address first, and then the client's own again
  LOther := FPair.ClientAddress;
  LOther.Octets[3] := LOther.Octets[3] + 1;
  // enough of them that the limit on an unvalidated address does not stop the timer
  for LNumber := 9000 to 9004 do
    FPair.InjectOn(TQuicSide.Server, ServerLocal(1), LOther, Ping(LNumber));
  CheckEquals(1, NextPtoCount, 'the backoff starts again on the path moved to');
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress, Ping(9005));
  CheckEquals(5, NextPtoCount, 'and that of the path returned to goes on');
end;

procedure TTestQuicPathPairs.TestTheCurrentPathWaitsRatherThanUseAnIdSentToAnotherAddress;
var
  LOther: TQuicAddress;
  LFrom: Int32;
  LPackets: TArray<TSupportQuicPacket>;
begin
  Establish(True, True, False, [], 2);
  // a probed path on the same local address takes the only spare ID
  LOther := FPair.ClientAddress;
  LOther.Port := LOther.Port + 1;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), LOther, ProbePacket(5000));
  FPair.Flush;
  // the client takes back the ID of the current path, and gives no other
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress,
    RepeatIdPacket(6000, 1, 1, FPair.IssuedCid(TQuicSide.Client, 1),
    FPair.IssuedToken(TQuicSide.Client, 1)));
  LFrom := FPair.SentCount;
  FPair.Server.Ping;
  FPair.Flush;
  CheckEquals(0, System.Length(PacketsTo(FPair.ClientAddress, LFrom)),
    'nothing is sent (RFC 9000 9.5)');
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress,
    NewIdPacket(6001, 2, 1, 0));
  FPair.Flush;
  LPackets := PacketsTo(FPair.ClientAddress, LFrom);
  CheckTrue(System.Length(LPackets) > 0, 'and goes on once an ID comes');
  CheckTrue(SameBytes(LPackets[0].Dcid, RepeatByte($77, 8)), 'on it');
end;

procedure TTestQuicPathPairs.TestAPathWithNoIdEndsTheConnectionAfterThreeProbeTimeouts;
var
  LOther: TQuicAddress;
begin
  FNoIdleTimeout := True;
  Establish(True, True, False, [], 2);
  // a probed path takes the only spare ID, and the client takes back that of the current one
  LOther := FPair.ClientAddress;
  LOther.Port := LOther.Port + 1;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), LOther, ProbePacket(5000));
  FPair.Flush;
  FPair.Link.Block(TQuicSide.Server, True);
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress,
    RepeatIdPacket(6000, 1, 1, FPair.IssuedCid(TQuicSide.Client, 1),
    FPair.IssuedToken(TQuicSide.Client, 1)));
  FPair.RunFor(2000000);
  CheckEquals(Ord(TQuicConnectionErrorKind.None),
    Ord(FPair.LostError(TQuicSide.Server).Kind), 'it waits for an ID');
  // the frame that comes again does not put the end off
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress,
    RepeatIdPacket(6001, 1, 1, FPair.IssuedCid(TQuicSide.Client, 1),
    FPair.IssuedToken(TQuicSide.Client, 1)));
  FPair.RunFor(1500000);
  CheckEquals(Ord(TQuicConnectionErrorKind.NoViablePath),
    Ord(FPair.LostError(TQuicSide.Server).Kind), 'three probe timeouts, and no more');
end;

procedure TTestQuicPathPairs.TestARetirementOfTheIdOfThePacketClosesTheConnection;
begin
  FNoIdleTimeout := True;
  Establish(True, True, False, [], 2);
  // RFC 9000 19.16: the ID the packet itself was sent to cannot be retired by it
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress,
    RetirePacketTo(6000, 1, FPair.IssuedCid(TQuicSide.Server, 1)));
  CheckServerCloses(TQuicTransportErrorCodes.ProtocolViolation, 'the sequence of the packet');
end;

procedure TTestQuicPathPairs.TestMoreIdsThanTheLimitCloseTheConnection;
begin
  FNoIdleTimeout := True;
  Establish(True, True, False, [], 2);
  // the server allows two, and holds the client's first and second; a third with nothing
  // retired is more than it said it would keep (RFC 9000 5.1.1)
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress,
    NewIdPacket(6000, 2, 0, 2));
  CheckServerCloses(TQuicTransportErrorCodes.ConnectionIdLimitError, 'the third id');
end;

procedure TTestQuicPathPairs.TestAnIdFromAPeerWithNoIdClosesTheConnection;
begin
  EstablishWithAZeroLengthClientId;
  // an endpoint that uses a zero-length ID cannot send NEW_CONNECTION_ID (RFC 9000 19.15)
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress,
    NewIdPacket(6000, 1, 0));
  CheckServerCloses(TQuicTransportErrorCodes.ProtocolViolation, 'a zero-length peer');
end;

procedure TTestQuicPathPairs.TestAnIdRepeatedWithAnotherValueClosesTheConnection;
begin
  FNoIdleTimeout := True;
  Establish(True, True, False, [], 2);
  // the same sequence with another ID is a violation (RFC 9000 19.15)
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress,
    RepeatIdPacket(6000, 1, 0, RepeatByte($55, 8), FPair.IssuedToken(TQuicSide.Client, 1)));
  CheckServerCloses(TQuicTransportErrorCodes.ProtocolViolation, 'another value');
end;

procedure TTestQuicPathPairs.TestAnIdThatArrivesInTimeKeepsTheConnection;
var
  LOther: TQuicAddress;
  LFrom: Int32;
  LPackets: TArray<TSupportQuicPacket>;
begin
  Establish(True, True, False, [], 2);
  LOther := FPair.ClientAddress;
  LOther.Port := LOther.Port + 1;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), LOther, ProbePacket(5000));
  FPair.Flush;
  FPair.Link.Block(TQuicSide.Server, True);
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress,
    RepeatIdPacket(6000, 1, 1, FPair.IssuedCid(TQuicSide.Client, 1),
    FPair.IssuedToken(TQuicSide.Client, 1)));
  FPair.RunFor(2000000);
  LFrom := FPair.SentCount;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress,
    NewIdPacket(6001, 2, 1, 0));
  FPair.RunFor(5000000);
  CheckEquals(Ord(TQuicConnectionErrorKind.None),
    Ord(FPair.LostError(TQuicSide.Server).Kind), 'the connection goes on');
  LPackets := PacketsTo(FPair.ClientAddress, LFrom);
  CheckTrue(System.Length(LPackets) > 0, 'and sends');
  CheckTrue(SameBytes(LPackets[0].Dcid, RepeatByte($77, 8)), 'on the ID that came');
end;

procedure TTestQuicPathPairs.TestARebindingWithNoSpareIdGoesOnWithTheOneInUse;
var
  LBefore: TBytes;
  LNew: TQuicAddress;
  LFrom: Int32;
  LPackets: TArray<TSupportQuicPacket>;
begin
  // the client gives the server no ID but the one of the handshake
  Establish(True, True, False, [TQuicSide.Client]);
  LBefore := LastServerDcid;
  LNew := FPair.ClientAddress;
  LNew.Port := LNew.Port + 1;
  FPair.RebindClient(LNew);
  LFrom := FPair.SentCount;
  CheckTrue(FPair.Transfer(TQuicSide.Client, TSupportQuicPair.Pattern(20000, 7), 20000000),
    'to the server');
  CheckTrue(FPair.Transfer(TQuicSide.Server, TSupportQuicPair.Pattern(20000, 9), 20000000),
    'to the client');
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'the server follows');
  CheckTrue(FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PathValidated) > 0,
    'and validates the address');
  LPackets := PacketsTo(LNew, LFrom);
  CheckTrue(System.Length(LPackets) > 0, 'packets to the new address');
  CheckTrue(SameBytes(LPackets[High(LPackets)].Dcid, LBefore),
    'on the ID in use, which the client goes on with (RFC 9000 9.5)');
end;

procedure TTestQuicPathPairs.TestARebindingUndoneGoesOnWithTheIdOfThePathLeft;
var
  LNew: TQuicAddress;
  LFrom: Int32;
  LPackets: TArray<TSupportQuicPacket>;
begin
  Establish(True, True, False, [TQuicSide.Client]);
  LNew := FPair.ClientAddress;
  LNew.Port := LNew.Port + 1;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), LNew, PingPacketTo(8000, nil));
  // the client takes back the one ID and gives one other, which the new address takes
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), LNew, NewIdPacket(8001, 1, 1, 0));
  FPair.Flush;
  // then the address changes back, the client's destination connection ID still the same
  LFrom := FPair.SentCount;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress,
    PingPacketTo(8002, nil));
  FPair.Server.Ping;
  FPair.Flush;
  LPackets := PacketsTo(FPair.ClientAddress, LFrom);
  CheckTrue(System.Length(LPackets) > 0, 'the server is back at the first address');
  CheckTrue(SameBytes(LPackets[0].Dcid, RepeatByte($77, 8)), 'on the ID in use');
end;

procedure TTestQuicPathPairs.TestTheCurrentPathWaitsRatherThanUseAnIdOfAnotherLocalAddress;
var
  LFrom: Int32;
  LPackets: TArray<TSupportQuicPacket>;
begin
  Establish(True, True, False, [], 2);
  // a probed path on another local address takes the only spare ID
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress, ProbePacket(5000));
  FPair.Flush;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress,
    RepeatIdPacket(6000, 1, 1, FPair.IssuedCid(TQuicSide.Client, 1),
    FPair.IssuedToken(TQuicSide.Client, 1)));
  LFrom := FPair.SentCount;
  FPair.Server.Ping;
  FPair.Flush;
  CheckEquals(0, System.Length(PacketsTo(FPair.ClientAddress, LFrom)),
    'nothing is sent (RFC 9000 9.5)');
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress,
    NewIdPacket(6001, 2, 1, 0));
  FPair.Flush;
  LPackets := PacketsTo(FPair.ClientAddress, LFrom);
  CheckTrue(System.Length(LPackets) > 0, 'and goes on once an ID comes');
  CheckTrue(SameBytes(LPackets[0].Dcid, RepeatByte($77, 8)), 'on it');
end;

procedure TTestQuicPathPairs.TestAReorderedPacketOnAnOlderIdDoesNotTurnARebindingIntoAMove;
var
  LBefore: TBytes;
  LNew: TQuicAddress;
  LFrom: Int32;
  LChallenge: TSupportQuicPacket;
begin
  Establish(True);
  LBefore := LastServerDcid;
  // the client has moved to another ID of the server, and an older packet on the first one
  // comes last
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress,
    PingPacketTo(9000, FPair.IssuedCid(TQuicSide.Server, 1)));
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress,
    PingPacketTo(8000, nil));
  // then its NAT rebinds it, and it keeps the ID it is on
  LNew := FPair.ClientAddress;
  LNew.Port := LNew.Port + 1;
  LFrom := FPair.SentCount;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), LNew,
    PingPacketTo(9001, FPair.IssuedCid(TQuicSide.Server, 1)));
  FPair.Flush;
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'the server follows');
  CheckTrue(FindChallenge(PacketsTo(LNew, LFrom), LChallenge), 'the new address is challenged');
  CheckTrue(SameBytes(LChallenge.Dcid, LBefore), 'on the ID in use: a rebinding, not a move');
end;

procedure TTestQuicPathPairs.TestARefusedMoveRetiresTheIdOfAnIdleProbedPath;
var
  LFrom: Int32;
  LChallenge: TSupportQuicPacket;
begin
  Establish(True, True, False, [], 2);
  // a probe took the only spare ID, and is answered
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress, ProbePacket(5000));
  FPair.Flush;
  LFrom := FPair.SentCount;
  // the client moves to another address of the server: the probe has sent on its ID, so the
  // server may not send to it from there; it retires the ID, and stays where it is
  FPair.InjectOn(TQuicSide.Server, ServerLocal(3), FPair.ClientAddress, PingPacketTo(5001, nil));
  FPair.Flush;
  CheckEquals(0, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'the server does not follow');
  CheckFalse(FindChallenge(SentFrom(ServerLocal(3), LFrom), LChallenge), 'nor challenge it');
  CheckTrue(RetireOfSentSince(LFrom, 1), 'it retires the ID of the probe');
  // the client gives another ID, and the move goes on
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress, NewIdPacket(5002, 2, 0, 3));
  FPair.Flush;
  LFrom := FPair.SentCount;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(3), FPair.ClientAddress, PingPacketTo(5003, nil));
  FPair.Flush;
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'the server follows once it has an ID');
  CheckTrue(FindChallenge(SentFrom(ServerLocal(3), LFrom), LChallenge), 'and challenges it');
  CheckTrue(SameBytes(LChallenge.Dcid, RepeatByte($77 - $11 * 3, 8)), 'on the new ID');
  // the probed path has no ID now, and is not answered
  LFrom := FPair.SentCount;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress, ProbePacket(5004));
  FPair.Flush;
  CheckEquals(0, System.Length(SentFrom(ServerLocal(2), LFrom)), 'and the probe is not answered');
end;

procedure TTestQuicPathPairs.TestTwoProbesAnsweredInOneFlushAnnounceBothTokens;
var
  LBefore: Int32;
begin
  Establish(True);
  LBefore := FPair.EndpointEventCount(TQuicSide.Server, TQuicEndpointEventKind.ResetTokenIssued);
  // the endpoint takes events once for the two answers, and learns the token of each path
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress, ProbePacket(5000));
  FPair.InjectOn(TQuicSide.Server, ServerLocal(3), FPair.ClientAddress, ProbePacket(5001));
  FPair.Flush;
  CheckTrue(EndpointTokenSince(TQuicEndpointEventKind.ResetTokenIssued, LBefore,
    FPair.IssuedToken(TQuicSide.Client, 1)), 'the first');
  CheckTrue(EndpointTokenSince(TQuicEndpointEventKind.ResetTokenIssued, LBefore,
    FPair.IssuedToken(TQuicSide.Client, 2)), 'the second');
end;

procedure TTestQuicPathPairs.TestTheTokenOfAProbedPathAloneIsRetiredWithItsId;
var
  LNew: TQuicAddress;
  LRetired: Int32;
begin
  Establish(True);
  // a probe takes the ID of sequence 1, and then the current path moves to the ID of sequence 2
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress, ProbePacket(5000));
  FPair.Flush;
  LNew := FPair.ClientAddress;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(3), LNew, PingPacketTo(5001, nil));
  FPair.Flush;
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'the move is taken');
  // the client takes back the IDs below 2: the current path keeps its own
  LRetired := FPair.EndpointEventCount(TQuicSide.Server, TQuicEndpointEventKind.ResetTokenRetired);
  FPair.InjectOn(TQuicSide.Server, ServerLocal(3), LNew,
    RepeatIdPacket(6000, 2, 2, FPair.IssuedCid(TQuicSide.Client, 2),
    FPair.IssuedToken(TQuicSide.Client, 2)));
  FPair.Flush;
  CheckTrue(EndpointTokenSince(TQuicEndpointEventKind.ResetTokenRetired, LRetired,
    FPair.IssuedToken(TQuicSide.Client, 1)), 'the token of the probed path is retired');
  CheckFalse(EndpointTokenSince(TQuicEndpointEventKind.ResetTokenRetired, LRetired,
    FPair.IssuedToken(TQuicSide.Client, 2)), 'and the current path keeps its own');
end;

procedure TTestQuicPathPairs.TestTheTokenOfThePathLeftIsRetiredWhenTheTimeToReturnHasPassed;
var
  LRetired: Int32;
begin
  Establish(True);
  // the current path moves to the ID of sequence 1, whose token is known
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress,
    UnseenPacket(TQuicSide.Server));
  FPair.ServerLocal := ServerLocal(2);
  FPair.Client.Ping;
  FPair.RunFor(1000000);
  // and moves on: its token is retired when the path it left is given up
  FPair.InjectOn(TQuicSide.Server, ServerLocal(3), FPair.ClientAddress,
    UnseenPacket(TQuicSide.Server));
  FPair.Flush;
  LRetired := FPair.EndpointEventCount(TQuicSide.Server, TQuicEndpointEventKind.ResetTokenRetired);
  CheckFalse(EndpointTokenSince(TQuicEndpointEventKind.ResetTokenRetired, LRetired,
    FPair.IssuedToken(TQuicSide.Client, 1)), 'nothing yet');
  // the client gives no other ID in answer to the retirement
  FPair.NoIdsFrom := [TQuicSide.Client];
  FPair.ServerLocal := ServerLocal(3);
  FPair.Client.Ping;
  FPair.RunFor(1000000);
  CheckFalse(EndpointTokenSince(TQuicEndpointEventKind.ResetTokenRetired, LRetired,
    FPair.IssuedToken(TQuicSide.Client, 1)), 'the path left is held for a return');
  FPair.RunFor(10000000);
  CheckTrue(EndpointTokenSince(TQuicEndpointEventKind.ResetTokenRetired, LRetired,
    FPair.IssuedToken(TQuicSide.Client, 1)), 'the token of the path left is retired');
end;

procedure TTestQuicPathPairs.TestAPathBackTakesASpareIdBeforeTheOneItFailedOn;
var
  LFrom: Int32;
  LPackets: TArray<TSupportQuicPacket>;
begin
  // the client gives the server two spare IDs
  Establish(True, True, False, [], 3);
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress,
    UnseenPacket(TQuicSide.Server));
  FPair.Link.Block(TQuicSide.Server, True);
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress,
    RepeatIdPacket(6000, 1, 1, FPair.IssuedCid(TQuicSide.Client, 1),
    FPair.IssuedToken(TQuicSide.Client, 1)));
  FPair.RunFor(15000000);
  CheckEquals(1, FPair.EventCount(TQuicSide.Server,
    TQuicConnectionEventKind.PathValidationFailed), 'the validation fails');
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PathSwitched),
    'and the return is told');
  LFrom := FPair.SentCount;
  FPair.Server.Ping;
  FPair.Flush;
  LPackets := PacketsTo(FPair.ClientAddress, LFrom);
  CheckTrue(System.Length(LPackets) > 0, 'the path back sends');
  CheckTrue(SameBytes(LPackets[0].Dcid, FPair.IssuedCid(TQuicSide.Client, 2)),
    'on the spare ID, which no path has sent on');
end;

procedure TTestQuicPathPairs.TestADatagramOfAProbedPathWithoutAnIdDoesNotResetOnAnotherPathsToken;
var
  LReset: TBytes;
  LI: Int32;
begin
  Establish(True, True, False, [], 2);
  // the current path moves to the only spare ID
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress, PingPacketTo(5000, nil));
  FPair.Flush;
  // a probe from yet another address has no ID to be answered on
  FPair.InjectOn(TQuicSide.Server, ServerLocal(3), FPair.ClientAddress, ProbePacket(5001));
  FPair.Flush;
  SetLength(LReset, 40);
  LReset[0] := $40;
  for LI := 1 to 23 do
    LReset[LI] := Byte(LI);
  Move(FPair.IssuedToken(TQuicSide.Client, 1)[0], LReset[24], 16);
  FPair.InjectOn(TQuicSide.Server, ServerLocal(3), FPair.ClientAddress, LReset);
  CheckFalse(FPair.LostError(TQuicSide.Server).Kind = TQuicConnectionErrorKind.StatelessReset,
    'the token of the current path is not the one of the address (RFC 9000 10.3.1)');
end;

procedure TTestQuicPathPairs.TestTheCurrentPathWaitsRatherThanUseTheIdOfThePreviousPath;
var
  LNew: TQuicAddress;
  LFrom: Int32;
begin
  // only the server's endpoint gives IDs: the client's are those the packets here give
  Establish(True, True, False, [TQuicSide.Client]);
  // the client gives the ID of sequence 5, which the current path takes, and then, its packet
  // having been late, the one of sequence 3
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress, NewIdPacket(6000, 5, 1));
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress,
    NewIdPacket(6001, 3, 1, 1));
  // it moves to another port and another ID of the server: the current path takes the lowest
  // ID that is spare, and the path left keeps the one it has
  LNew := FPair.ClientAddress;
  LNew.Port := LNew.Port + 1;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), LNew, PingPacketTo(6002,
    FPair.IssuedCid(TQuicSide.Server, 1)));
  FPair.Flush;
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'the server follows');
  // the client takes back the ID the current path has, and gives no other: the previous path
  // is the only one that has one that is not retired
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), LNew,
    RepeatIdPacket(6003, 5, 4, RepeatByte($77, 8), RepeatByte($88, 16)));
  LFrom := FPair.SentCount;
  FPair.Server.Ping;
  FPair.Flush;
  CheckEquals(0, System.Length(PacketsTo(LNew, LFrom)),
    'the ID of the path left is not sent to another address (RFC 9000 9.5)');
  CheckTrue(FPair.Server.State = TQuicConnectionState.Established, 'the connection is open');
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), LNew, NewIdPacket(6004, 6, 4, 1));
  FPair.Flush;
  CheckTrue(System.Length(PacketsTo(LNew, LFrom)) > 0, 'and goes on once an ID comes');
end;

procedure TTestQuicPathPairs.TestTheCurrentPathWaitsRatherThanUseTheIdOfAnEvictedProbe;
var
  LI, LFrom: Int32;

  // the AIndex-th packet of a probed path, from another port
  procedure Inject(AIndex: Int32; const APacket: TBytes);
  var
    LAddress: TQuicAddress;
  begin
    LAddress := FPair.ClientAddress;
    LAddress.Port := LAddress.Port + AIndex;
    FPair.InjectOn(TQuicSide.Server, ServerLocal(1), LAddress, APacket);
  end;

begin
  // the client lets the server hold two IDs: the second goes to the first probe
  Establish(True, True, False, [], 2);
  Inject(1, ProbePacket(5000));
  FPair.Flush;
  // the other probes have no ID
  for LI := 2 to 4 do
    Inject(LI, ProbePacket(4999 + LI));
  FPair.Flush;
  // a fifth probe takes the place of the first, and carries the frame again, retiring the ID of
  // the current path
  Inject(5, RepeatIdPacket(6000, 1, 1, FPair.IssuedCid(TQuicSide.Client, 1),
    FPair.IssuedToken(TQuicSide.Client, 1)));
  FPair.Flush;
  LFrom := FPair.SentCount;
  FPair.Server.Ping;
  FPair.Flush;
  CheckEquals(0, System.Length(PacketsTo(FPair.ClientAddress, LFrom)),
    'nothing is sent on an ID of another address (RFC 9000 9.5)');
  CheckTrue(FPair.Server.State = TQuicConnectionState.Established, 'the connection is open');
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress,
    NewIdPacket(6001, 2, 1, 1));
  FPair.Flush;
  CheckTrue(System.Length(PacketsTo(FPair.ClientAddress, LFrom)) > 0,
    'and goes on once an ID comes');
end;

procedure TTestQuicPathPairs.TestAnIdTakenAndRetiredInOneDatagramReachesTheEndpointNeitherWay;
var
  LBefore: Int32;
begin
  Establish(True, False);
  LBefore := FPair.EndpointEventCount(TQuicSide.Server, TQuicEndpointEventKind.ResetTokenIssued);
  // one packet gives the ID of sequence 5, which retires the one in use, and the one of
  // sequence 6, which retires that: the current path takes each in turn
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress,
    NewIdsPacket(6000, 5, 6, 5, 2, 0, 6));
  FPair.Flush;
  CheckTrue(EndpointTokenSince(TQuicEndpointEventKind.ResetTokenIssued, LBefore,
    RepeatByte($99, 16)), 'the token of the ID kept is announced');
  CheckFalse(EndpointTokenSince(TQuicEndpointEventKind.ResetTokenIssued, LBefore,
    RepeatByte($88, 16)), 'the one of the ID retired is not');
  CheckFalse(EndpointTokenSince(TQuicEndpointEventKind.ResetTokenRetired, 0,
    RepeatByte($88, 16)), 'nor retired, which the endpoint never knew');
end;

procedure TTestQuicPathPairs.TestARepeatOfAReleasedIdDoesNotTakeTheIdOfTheCurrentPath;
var
  LFrom: Int32;
  LBefore: TBytes;
  LPackets: TArray<TSupportQuicPacket>;
begin
  Establish(True, True, False, [], 2);
  LBefore := LastServerDcid;
  // a probe takes the only spare ID, and a move is refused, so that the ID is retired
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress, ProbePacket(5000));
  FPair.Flush;
  FPair.NoIdsFrom := [TQuicSide.Client];
  FPair.InjectOn(TQuicSide.Server, ServerLocal(3), FPair.ClientAddress, PingPacketTo(5001, nil));
  FPair.Flush;
  CheckTrue(RetireOfSentSince(0, 1), 'the ID of the probe is retired');
  // the frame that gave it comes again, with a Retire Prior To that would take the current ID
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress,
    RepeatIdPacket(6000, 1, 1, FPair.IssuedCid(TQuicSide.Client, 1),
    FPair.IssuedToken(TQuicSide.Client, 1)));
  FPair.Flush;
  LFrom := FPair.SentCount;
  FPair.Server.Ping;
  FPair.Flush;
  LPackets := PacketsTo(FPair.ClientAddress, LFrom);
  CheckTrue(System.Length(LPackets) > 0, 'the connection still sends');
  CheckTrue(SameBytes(LPackets[0].Dcid, LBefore), 'to the ID it had');
end;

procedure TTestQuicPathPairs.TestThePathLeftExpiresAloneWhenTheMoveGoesOnToAnother;
var
  LStep, LMark, LDeadlines: Int32;
  LDeadline: TQuicInstant;
begin
  Establish(True);
  FPair.Link.Block(TQuicSide.Server, True);
  // a move, and another before the first is validated: the path left first keeps its deadline
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress, PingPacketTo(5000, nil));
  FPair.Flush;
  FPair.RunFor(2500000);
  CheckTrue(ChallengesFrom(ServerLocal(1), 0) > 0, 'the path left was asked');
  FPair.InjectOn(TQuicSide.Server, ServerLocal(3), FPair.ClientAddress, PingPacketTo(5001, nil));
  FPair.Flush;
  // a validation lasts three probe timeouts of a new path, about 3 s: that of the path left
  // ends first, and that of the current one about 2.5 s later
  LMark := 0;
  LDeadlines := 0;
  for LStep := 1 to 280 do
  begin
    FPair.RunFor(10000);
    if LStep = 70 then
      LMark := FPair.SentCount;
    if FPair.Server.NextTimeout(LDeadline) then
    begin
      Inc(LDeadlines);
      CheckTrue(LDeadline > FPair.Clock.Now, 'no timer is set for an instant that has passed');
    end;
  end;
  CheckTrue(LDeadlines > 0, 'deadlines were looked at');
  CheckEquals(0, ChallengesFrom(ServerLocal(1), LMark), 'the path left is asked no more');
  CheckTrue(ChallengesFrom(ServerLocal(3), LMark) > 0, 'the current one still is');
  CheckEquals(0, FPair.EventCount(TQuicSide.Server,
    TQuicConnectionEventKind.PathValidationFailed), 'and has not failed');
  // the path that expired is still the one to go back to
  FPair.RunFor(2000000);
  CheckEquals(1, FPair.EventCount(TQuicSide.Server,
    TQuicConnectionEventKind.PathValidationFailed), 'the current one fails in its time');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Local, ServerLocal(1)),
    'back on the first path');
end;

procedure TTestQuicPathPairs.TestAnInitialDoesNotFixTheClientsLocal;
var
  LSetup: TSupportQuicSetup;
  LFrames: TArray<TQuicFrame>;
  LOther: TQuicAddress;
  LFrom, LI, LFound: Int32;
begin
  FreeAndNil(FPair);
  LSetup := TSupportQuicSetup.CreateMock;
  try
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Connect;
  LOther := FPair.ClientAddress;
  LOther.Octets[3] := 77;
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  LFrom := FPair.SentCount;
  LFound := 0;
  // one who saw the first packet of the client can make an Initial packet, which the client
  // opens: it names no address of the client
  FPair.InjectOn(TQuicSide.Client, LOther, FPair.Client.Info.Remote,
    TSupportQuicWire.Forge(TQuicSide.Client, TQuicPacketType.Initial, 6, LFrames, nil, 1200));
  FPair.Flush;
  for LI := LFrom to FPair.SentCount - 1 do
    if FPair.Sent(LI).Towards = TQuicSide.Server then
    begin
      Inc(LFound);
      CheckFalse(TConnectionPaths.SameAddress(FPair.Sent(LI).Local, LOther),
        'the client does not send from the address that was named by an Initial');
    end;
  CheckTrue(LFound > 0, 'the client answers');
end;

procedure TTestQuicPathPairs.TestAResetTokenIsAnnouncedForEachPathAndRetiredWithIt;
var
  LBefore, LI, LRetired: Int32;
  LFound: Boolean;
  LEvent: TQuicEndpointEvent;
begin
  Establish(True);
  LBefore := FPair.EndpointEventCount(TQuicSide.Server, TQuicEndpointEventKind.ResetTokenIssued);
  // the probed path takes an ID of its own, and the endpoint is told its token
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress, ProbePacket(5000));
  FPair.Flush;
  LFound := False;
  for LI := LBefore to FPair.EndpointEventCount(TQuicSide.Server,
    TQuicEndpointEventKind.ResetTokenIssued) - 1 do
  begin
    LEvent := FPair.EndpointEvent(TQuicSide.Server, TQuicEndpointEventKind.ResetTokenIssued, LI);
    LFound := LFound or SameBytes(LEvent.ResetToken, FPair.IssuedToken(TQuicSide.Client, 1));
  end;
  CheckTrue(LFound, 'announced');
  // the client takes the ID back: the path has none, and its token is retired
  LRetired := FPair.EndpointEventCount(TQuicSide.Server, TQuicEndpointEventKind.ResetTokenRetired);
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), FPair.ClientAddress, NewIdPacket(6000, 20, 2));
  FPair.Flush;
  LFound := False;
  for LI := LRetired to FPair.EndpointEventCount(TQuicSide.Server,
    TQuicEndpointEventKind.ResetTokenRetired) - 1 do
  begin
    LEvent := FPair.EndpointEvent(TQuicSide.Server, TQuicEndpointEventKind.ResetTokenRetired, LI);
    LFound := LFound or SameBytes(LEvent.ResetToken, FPair.IssuedToken(TQuicSide.Client, 1));
  end;
  CheckTrue(LFound, 'retired with the ID');
end;

procedure TTestQuicPathPairs.TestARebindingAnnouncesTheTokenOfTheIdItKeepsForTheNewAddress;
var
  LFirst, LSecond: TQuicAddress;
  LBefore, LI: Int32;
  LFound: Boolean;
  LEvent: TQuicEndpointEvent;
begin
  Establish(True);
  // the client moves to another ID of the server, which has a token
  LFirst := FPair.ClientAddress;
  LFirst.Port := LFirst.Port + 1;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), LFirst,
    PingPacketTo(8000, FPair.IssuedCid(TQuicSide.Server, 1)));
  LBefore := FPair.EndpointEventCount(TQuicSide.Server, TQuicEndpointEventKind.ResetTokenIssued);
  // then its NAT rebinds it and it keeps the ID: the token is the same, for another address
  LSecond := LFirst;
  LSecond.Port := LSecond.Port + 1;
  FPair.InjectOn(TQuicSide.Server, ServerLocal(1), LSecond,
    PingPacketTo(8001, FPair.IssuedCid(TQuicSide.Server, 1)));
  LFound := False;
  for LI := LBefore to FPair.EndpointEventCount(TQuicSide.Server,
    TQuicEndpointEventKind.ResetTokenIssued) - 1 do
  begin
    LEvent := FPair.EndpointEvent(TQuicSide.Server, TQuicEndpointEventKind.ResetTokenIssued, LI);
    LFound := LFound or (TConnectionPaths.SameAddress(LEvent.Remote, LSecond) and
      SameBytes(LEvent.ResetToken, FPair.IssuedToken(TQuicSide.Client, 1)));
  end;
  CheckTrue(LFound, 'announced for the new address');
end;

procedure TTestQuicPathPairs.TestTheServersFirstLocalComesFromItsAdmissionNotFromADatagram;
var
  LSetup: TSupportQuicSetup;
  LI: Int32;
begin
  FreeAndNil(FPair);
  LSetup := TSupportQuicSetup.CreateMock;
  try
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.ClientLocal := FPair.ClientAddress;
  // the endpoint saw the first datagram on one address; this one says another
  FPair.ServerAdmissionLocal := ServerLocal(1);
  FPair.ServerLocal := ServerLocal(2);
  FPair.Connect;
  FPair.RunFor(2000000);
  CheckFalse(FPair.Server.State = TQuicConnectionState.Established, 'the datagram is not taken');
  CheckTrue(FPair.Recorder(TQuicSide.Server).CountDetail(TQuicTraceEventKind.PacketDropped,
    'unknown path') > 0, 'for it is on a path that was never used');
  for LI := 0 to FPair.SentCount - 1 do
    CheckFalse(TConnectionPaths.SameAddress(FPair.Sent(LI).Local, ServerLocal(2)),
      'nothing is sent from it');
end;

procedure TTestQuicPathPairs.TestAResponseLeavesFromTheLocalOfItsPath;
var
  LFrames: TArray<TQuicFrame>;
  LFrom: Int32;
  LResponse: TQuicFrame;
begin
  Establish(True);
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.PathChallenge);
  LFrames[0].DataLength := 8;
  LFrom := FPair.SentCount;
  // a probing packet on another address of the server moves nothing, and is answered there
  FPair.InjectOn(TQuicSide.Server, ServerLocal(2), FPair.ClientAddress,
    TSupportQuicWire.Forge(TQuicSide.Server, TQuicPacketType.OneRtt, 5000, LFrames,
    TBytes.Create(1, 2, 3, 4, 5, 6, 7, 8), 1200));
  FPair.Flush;
  CheckEquals(0, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'no move');
  CheckTrue(TSupportQuicWire.TryFind(SentFrom(ServerLocal(2), LFrom), TQuicPacketType.OneRtt,
    TQuicFrameKind.PathResponse, LResponse), 'answered from the address it came to');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicPathValidator);
  RegisterTest(TTestQuicConnectionPaths);
  RegisterTest(TTestQuicPathGeneration);
  RegisterTest(TTestQuicPathResponses);
  RegisterTest(TTestQuicPathPairs);
{$ELSE}
  RegisterTest(TTestQuicPathValidator.Suite);
  RegisterTest(TTestQuicConnectionPaths.Suite);
  RegisterTest(TTestQuicPathGeneration.Suite);
  RegisterTest(TTestQuicPathResponses.Suite);
  RegisterTest(TTestQuicPathPairs.Suite);
{$ENDIF FPC}

end.
