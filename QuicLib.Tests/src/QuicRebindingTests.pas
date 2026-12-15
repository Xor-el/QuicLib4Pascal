{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicRebindingTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}
{$SCOPEDENUMS ON}

uses
  QlpQuicCongestionTypes,
  SysUtils,
  Generics.Collections,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicCommonTypes,
  QlpQuicPacketHeader,
  QlpQuicFrame,
  QlpQuicTransportParameters,
  QlpQuicTraceTypes,
  MockQuicTls,
  QlpRecoveryTypes,
  QlpICongestionController,
  QlpCubicController,
  QlpConnectionPaths,
  QlpQuicEndpointTypes,
  QlpQuicConnectionTypes,
  QlpIQuicStreams,
  QlpIQuicPaths,
  SupportQuicPair,
  SupportQuicWire,
  QuicLibTestBase;

type
  /// <summary>What the controllers of a connection were told, kept for a test.</summary>
  TCongestionLog = class(TObject)
  public
  type
    TStat = record
      SentBytes, AckedBytes, LostBytes: Int64;
      Acks, Events: Int32;
      EarliestSent: TQuicInstant;
    end;
  var
    Created, Cloned: Int32;
    Controllers: TList<TStat>;
    constructor Create;
    destructor Destroy; override;
    function Add: Int32;
  end;

  /// <summary>A Cubic controller that tells a log what it is given.</summary>
  TCountingController = class(TInterfacedObject, ICongestionController)
  strict private
  var
    FInner: ICongestionController;
    FLog: TCongestionLog;
    FId: Int32;
  public
    constructor Create(const AInner: ICongestionController; ALog: TCongestionLog);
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

  TCountingFactory = class(TInterfacedObject, ICongestionControllerFactory)
  strict private
  var
    FLog: TCongestionLog;
  public
    constructor Create(ALog: TCongestionLog);
    function CreateController(AMaxUdpPayloadSize: Int32): ICongestionController;
    function RequiresPacing: Boolean;
  end;

  /// <summary>A server that follows its client to another address (RFC 9000 9.3, 9.4), and
  /// the protections against a forged source (RFC 9000 9.3.1 to 9.3.3).</summary>
  TTestQuicRebinding = class(TQuicLibTestCaseBase)
  strict private
  var
    FPair: TSupportQuicPair;
    FLog: TCongestionLog;
    procedure Establish(AMigration, AIssueIds, ATokens: Boolean);
    // the server writes ALength bytes to the client and the first part is on its way
    function StartDownload(ALength: Int32): UInt64;
    function FinishDownload(AId: UInt64; ALength: Int32): Boolean;
    // the client's address changes, in the port alone or in the IP address; the new one
    function Rebind(AIpChange: Boolean): TQuicAddress;
    // steps until the server has migrated
    procedure RunToMigration;
    function RunUntilServerSaw(AKind: TQuicConnectionEventKind; AMaxSteps: Int32): Boolean;
    function EventIndex(ASide: TQuicSide; AKind: TQuicConnectionEventKind;
      AOccurrence: Int32): Int32;
    function SentTo(const AAddress: TQuicAddress; AFrom: Int32): TArray<TSupportQuicPacket>;
    function SentBytesTo(const AAddress: TQuicAddress; AFrom: Int32): Int32;
    function FindIn(const APackets: TArray<TSupportQuicPacket>; AKind: TQuicFrameKind;
      out AFrame: TQuicFrame): Boolean;
    // the sizes of the datagrams to AAddress that hold a PATH_CHALLENGE, in order
    function ChallengeSizes(const AAddress: TQuicAddress; AFrom: Int32): TArray<Int32>;
    // the first packet that holds a PATH_CHALLENGE
    function ChallengePacket(const APackets: TArray<TSupportQuicPacket>;
      out APacket: TSupportQuicPacket): Boolean;
    // a packet of the client, as sent but not yet taken by the server
    function UnseenClientPacket: TBytes;
    function Forged(ANumber: UInt64; AKind: TQuicFrameKind; APadTo: Int32): TBytes;
    // a packet with a PATH_CHALLENGE of data AData, 8 bytes
    function ForgedChallenge(ANumber: UInt64; const AData: TBytes; APadTo: Int32): TBytes;
    // the data of the PATH_RESPONSE frames sent to AAddress, in order
    function ResponsesTo(const AAddress: TQuicAddress; AFrom: Int32): TArray<TBytes>;
    function Victim: TQuicAddress;
    // the server moves to Victim on a forged packet, with nothing going either way on the
    // link from now on; the data of the challenge sent there
    function MoveToVictim: TBytes;
    // the answer with AData to that challenge comes from the address left, alone or with a
    // frame of kind AOther behind it in the same packet, a PATH_CHALLENGE with PathData(9)
    procedure AnswerFromTheAddressLeft(const AData: TBytes); overload;
    procedure AnswerFromTheAddressLeft(const AData: TBytes; AOther: TQuicFrameKind);
      overload;
    // whether a datagram the server has sent from AFrom on retires a connection ID
    function ServerRetiresAnId(AFrom: Int32): Boolean;
    // the connection ID the server's latest datagram is addressed to
    function LastServerDcid: TBytes;
    // a handshake under way: the server has sent its first flight, which the client has not
    // heard; AMigration says whether the server follows its client, and APadding grows its
    // flight
    procedure BeginHandshake(AMigration: Boolean; APadding: Int32);
    // steps until the server is Established; False when it is not within the steps
    function RunToServerEstablished: Boolean;
    // the client's address changes in the handshake, so that the server hears its Finished from
    // the new address; the connection ends on that path, validated
    procedure CheckHandshakeSurvivesRebind(AIpChange: Boolean);
    // the bytes the client sent from the address it has now, from the datagram AFrom on
    function ClientBytesFrom(AFrom: Int32): Int32;
    // the datagrams the client sends when it has heard the first flight of the server, still on
    // the way
    function ClientFlight: TArray<TBytes>;
    // a Handshake packet that opens, from the client, of 100 bytes or APadTo
    function ForgedHandshake(ANumber: UInt64; APadTo: Int32): TBytes;
    // what the server sent from the datagram AFrom on, in order, to either address: the packets
    // that carry a PATH_CHALLENGE, with the address of each
    function ChallengeTargets(AFrom: Int32): TArray<TQuicAddress>;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestPortRebindingMidTransferKeepsTheTransferAndAClone;
    procedure TestAnIpChangeStartsOverAndTheOldPathReachesNoController;
    procedure TestTheFirstDatagramToTheNewAddressCarriesAChallenge;
    procedure TestASmallFirstPacketFromANewAddressIsFollowedByAPaddedChallenge;
    procedure TestAPathThatCarriesNo1200BytesFailsValidationAndTheServerGoesBack;
    procedure TestAChallengeToANewIpAddressIsRepeatedNoSoonerThanAnInitialTimeout;
    procedure TestARebindingKeepsTheIdWhenThePeerKeptItsOwn;
    procedure TestWithoutAnotherConnectionIdTheServerKeepsTheOne;
    procedure TestAReorderedOlderPacketFromTheOldAddressDoesNotMoveBack;
    procedure TestAProbingPacketFromANewAddressIsAnsweredThereAndMovesNothing;
    procedure TestAProbeUnderASmallAllowanceIsAnsweredUnpaddedWithinIt;
    procedure TestEveryProbeFromANewAddressIsAnsweredThereInOrder;
    procedure TestAFloodOfProbesIsAnsweredWithTheLatestEightWithinTheAllowance;
    procedure TestTheProbesOfOneAddressAreAnsweredOnlyThere;
    procedure TestWhatTheAddressLeftWasAskedIsStillAnsweredThere;
    procedure TestAChallengeFromTheAddressLeftIsAnsweredThereAfterItsOwnWasSent;
    procedure TestTheAddressLeftIsAskedOnAnIdOfItsOwn;
    procedure TestAResponseSentFromTheAddressLeftValidatesTheNewOne;
    procedure TestAResponseFromTheAddressLeftWithAPingKeepsTheConnection;
    procedure TestAResponseFromTheAddressLeftWithAChallengeKeepsTheConnection;
    procedure TestTheAddressLeftIsGivenUpWhenTheTimeToReturnHasPassed;
    procedure TestAForeignAddressBeforeConfirmationAndInLongPacketsIsDropped;
    procedure TestWithoutMigrationForeignDatagramsAreDropped;
    procedure TestAClientNeverSendsDisableActiveMigration;
    procedure TestAReplayedPacketFromAnotherAddressMovesNothing;
    procedure TestASpoofedSourceGainsAtMostThreeTimesAndTheServerGoesBack;
    procedure TestARevertAfterARebindingKeepsTheIdThePathsShared;
    procedure TestTheOldPathIsAlsoChallengedAndTheRealClientMovesBack;
    procedure TestAServerWithoutMigrationSendsDisableActiveMigration;
    procedure TestADatagramFromANewAddressThatDoesNotOpenMovesNothing;
    procedure TestGoingBackToTheAddressLeftKeepsItsControllerAndEstimate;
    procedure TestFlippingBackAndForthFasterThanARoundTripMakesProgress;
    procedure TestTwoCopiesBeforeAPollStillChallengeTheRealAddress;
    procedure TestUndecryptableBytesCountTowardTheAllowance;
    procedure TestTheChallengeComesBeforeTheAcknowledgment;
    procedure TestAReturnAfterTheChainOutlastedTheWindowIsANewPath;
    procedure TestOneNewTokenAfterAnIpChangeAndNoneAfterAPortChange;
    procedure TestAPortRebindBeforeTheClientsFinishedStillCompletesTheHandshake;
    procedure TestAnAddressChangeBeforeTheClientsFinishedStillCompletesTheHandshake;
    procedure TestWithoutMigrationAMoveInTheHandshakeStaysDropped;
    procedure TestUnauthenticatedPacketsFromANewAddressInTheHandshakeKeepNoPath;
    procedure TestAHandshakePacketThatOpensFromANewAddressMakesItAPath;
    procedure TestTheAddressLeftInTheHandshakeIsValidatedAndNotAskedWithoutAnId;
    procedure TestAHandshakePacketFromANewAddressValidatesTheOldPathAndMovesNothing;
    procedure TestACopyOfTheFinishedThatRacesAheadValidatesTheCurrentPath;
    procedure TestAServerMovedByARacedCopyGoesBackToTheAddressItValidated;
    procedure TestAHigherEarlyPacketOfTheCurrentAddressCancelsAMoveAsked;
    procedure TestAHigherProbingPacketOfTheCurrentAddressCancelsNothing;
    procedure TestAnEarlyPacketOfAPathThatWasEvictedIsDropped;
    procedure TestTheHighestOfTwoEarlyMovesDecidesWhereTheServerGoes;
    procedure TestAnEarlyPacketIsReadOnTheAddressItCameFrom;
    procedure TestACopyOfAHandshakePacketFromAForgedAddressKeepsNoPath;
    procedure TestAZeroRttPacketFromANewAddressIsDropped;
    procedure TestTheNewPathOfTheHandshakeHasAllowanceOfItsOwn;
    procedure TestTheFirstTransmitAfterAPortRebindIsTheChallengeToTheNewAddress;
    procedure TestTheFirstTransmitAfterAnAddressChangeIsTheChallengeToTheNewAddress;
  end;

implementation

{ TCongestionLog }

constructor TCongestionLog.Create;
begin
  inherited Create;
  Controllers := TList<TStat>.Create;
end;

destructor TCongestionLog.Destroy;
begin
  Controllers.Free;
  inherited Destroy;
end;

function TCongestionLog.Add: Int32;
var
  LStat: TStat;
begin
  LStat.SentBytes := 0;
  LStat.AckedBytes := 0;
  LStat.LostBytes := 0;
  LStat.Acks := 0;
  LStat.Events := 0;
  LStat.EarliestSent := High(TQuicInstant);
  Result := Controllers.Add(LStat);
end;

{ TCountingController }

constructor TCountingController.Create(const AInner: ICongestionController;
  ALog: TCongestionLog);
begin
  inherited Create;
  FInner := AInner;
  FLog := ALog;
  FId := ALog.Add;
end;

procedure TCountingController.OnPacketSent(ANow: TQuicInstant;
  const APacket: TQuicSentPacketInfo);
var
  LStat: TCongestionLog.TStat;
begin
  LStat := FLog.Controllers[FId];
  Inc(LStat.SentBytes, APacket.Size);
  FLog.Controllers[FId] := LStat;
  FInner.OnPacketSent(ANow, APacket);
end;

function TCountingController.HoldsAppLimited: Boolean;
begin
  Result := FInner.HoldsAppLimited;
end;

procedure TCountingController.OnPacketLost(ANow: TQuicInstant;
  const APacket: TQuicLostPacketInfo);
var
  LStat: TCongestionLog.TStat;
begin
  LStat := FLog.Controllers[FId];
  Inc(LStat.LostBytes, APacket.Size);
  FLog.Controllers[FId] := LStat;
  FInner.OnPacketLost(ANow, APacket);
end;

procedure TCountingController.OnPacketsAcked(ANow: TQuicInstant; const AAck: TQuicAckSummary;
  const ARtt: TQuicRttSnapshot; const ARate: TQuicRateSample);
var
  LStat: TCongestionLog.TStat;
begin
  LStat := FLog.Controllers[FId];
  if AAck.NewlyAckedBytes > 0 then
  begin
    Inc(LStat.AckedBytes, AAck.NewlyAckedBytes);
    Inc(LStat.Acks);
    if AAck.LargestAckedSentAt < LStat.EarliestSent then
      LStat.EarliestSent := AAck.LargestAckedSentAt;
    FLog.Controllers[FId] := LStat;
  end;
  FInner.OnPacketsAcked(ANow, AAck, ARtt, ARate);
end;

procedure TCountingController.OnCongestionEvent(ANow: TQuicInstant; ASentTime: TQuicInstant;
  APersistent, AFromEcn: Boolean; ALostBytes: Int64);
var
  LStat: TCongestionLog.TStat;
begin
  LStat := FLog.Controllers[FId];
  Inc(LStat.Events);
  FLog.Controllers[FId] := LStat;
  FInner.OnCongestionEvent(ANow, ASentTime, APersistent, AFromEcn, ALostBytes);
end;

procedure TCountingController.OnMaxUdpPayloadSizeChanged(ASize: Int32);
begin
  FInner.OnMaxUdpPayloadSizeChanged(ASize);
end;

function TCountingController.SlowStartThreshold: Int64;
begin
  Result := FInner.SlowStartThreshold;
end;

function TCountingController.CongestionWindow: Int64;
begin
  Result := FInner.CongestionWindow;
end;

function TCountingController.PacingRate(const ARtt: TQuicRttSnapshot): UInt64;
begin
  Result := FInner.PacingRate(ARtt);
end;

function TCountingController.Clone: ICongestionController;
begin
  Inc(FLog.Cloned);
  Result := TCountingController.Create(FInner.Clone, FLog);
end;

{ TCountingFactory }

constructor TCountingFactory.Create(ALog: TCongestionLog);
begin
  inherited Create;
  FLog := ALog;
end;

function TCountingFactory.CreateController(AMaxUdpPayloadSize: Int32): ICongestionController;
begin
  Inc(FLog.Created);
  Result := TCountingController.Create(
    TCubicController.Create(AMaxUdpPayloadSize) as ICongestionController,
    FLog);
end;

function TCountingFactory.RequiresPacing: Boolean;
begin
  Result := False;
end;

{ TTestQuicRebinding }

procedure TTestQuicRebinding.SetUp;
begin
  inherited SetUp;
  FLog := TCongestionLog.Create;
end;

procedure TTestQuicRebinding.TearDown;
begin
  FreeAndNil(FPair);
  FreeAndNil(FLog);
  inherited TearDown;
end;

procedure TTestQuicRebinding.Establish(AMigration, AIssueIds, ATokens: Boolean);
var
  LSetup: TSupportQuicSetup;
  LFactory: ICongestionControllerFactory;
begin
  FreeAndNil(FPair);
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LFactory := TCountingFactory.Create(FLog);
    LSetup.ServerTransport.WithCongestion(LFactory);
    LSetup.ServerMigration := AMigration;
    LSetup.ServerTransport.WithMaxIdleTimeoutMs(600000);
    LSetup.ClientTransport.WithMaxIdleTimeoutMs(600000);
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.IssueConnectionIds := AIssueIds;
  FPair.SendNewTokens := ATokens;
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  FPair.RunFor(1000000);
end;

function TTestQuicRebinding.StartDownload(ALength: Int32): UInt64;
var
  LStreams: IQuicStreams;
  LData: TBytes;
begin
  LStreams := FPair.Server.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, Result), 'a stream');
  LData := TSupportQuicPair.Pattern(ALength, 9);
  CheckEquals(ALength, LStreams.Write(Result, LData, 0, ALength), 'taken');
  LStreams.Finish(Result);
  LStreams := nil;
  FPair.RunFor(60000);
end;

function TTestQuicRebinding.FinishDownload(AId: UInt64; ALength: Int32): Boolean;
var
  LReceived: TBytes;
begin
  Result := FPair.Receive(TQuicSide.Client, AId, ALength, 120000000, LReceived) and
    SameBytes(LReceived, TSupportQuicPair.Pattern(ALength, 9));
end;

function TTestQuicRebinding.Rebind(AIpChange: Boolean): TQuicAddress;
begin
  Result := FPair.ClientAddress;
  if AIpChange then
    Result.Octets[3] := Result.Octets[3] + 7
  else
    Result.Port := Result.Port + 1;
  FPair.RebindClient(Result);
end;

function TTestQuicRebinding.LastServerDcid: TBytes;
var
  LI: Int32;
begin
  Result := nil;
  for LI := FPair.SentCount - 1 downto 0 do
    if FPair.Sent(LI).Towards = TQuicSide.Client then
      Exit(TSupportQuicWire.Parse(FPair.Sent(LI).Data, TQuicSide.Client)[0].Dcid);
end;

function TTestQuicRebinding.Victim: TQuicAddress;
begin
  Result := FPair.ClientAddress;
  Result.Octets[3] := 99;
  Result.Port := 4000;
end;

function TTestQuicRebinding.RunUntilServerSaw(AKind: TQuicConnectionEventKind;
  AMaxSteps: Int32): Boolean;
var
  LSteps: Int32;
begin
  LSteps := 0;
  while (not FPair.Saw(TQuicSide.Server, AKind)) and (LSteps < AMaxSteps) do
  begin
    if not FPair.Step then
      Break;
    Inc(LSteps);
  end;
  Result := FPair.Saw(TQuicSide.Server, AKind);
end;

procedure TTestQuicRebinding.RunToMigration;
begin
  CheckTrue(RunUntilServerSaw(TQuicConnectionEventKind.PeerMigrated, 2000), 'the server moved');
end;

function TTestQuicRebinding.EventIndex(ASide: TQuicSide; AKind: TQuicConnectionEventKind;
  AOccurrence: Int32): Int32;
var
  LI: Int32;
  LEvent: TQuicConnectionEvent;
begin
  Result := -1;
  LI := 0;
  while FPair.TryEvent(ASide, LI, LEvent) do
  begin
    if LEvent.Kind = AKind then
    begin
      if AOccurrence = 0 then
        Exit(LI);
      Dec(AOccurrence);
    end;
    Inc(LI);
  end;
end;

function TTestQuicRebinding.SentTo(const AAddress: TQuicAddress;
  AFrom: Int32): TArray<TSupportQuicPacket>;
var
  LI, LJ: Int32;
  LPackets: TArray<TSupportQuicPacket>;
begin
  Result := nil;
  for LI := AFrom to FPair.SentCount - 1 do
    if (FPair.Sent(LI).Towards = TQuicSide.Client) and
      TConnectionPaths.SameAddress(FPair.Sent(LI).Remote, AAddress) then
    begin
      LPackets := TSupportQuicWire.Parse(FPair.Sent(LI).Data, TQuicSide.Client);
      for LJ := 0 to System.Length(LPackets) - 1 do
      begin
        SetLength(Result, System.Length(Result) + 1);
        Result[High(Result)] := LPackets[LJ];
      end;
    end;
end;

function TTestQuicRebinding.SentBytesTo(const AAddress: TQuicAddress; AFrom: Int32): Int32;
var
  LI: Int32;
begin
  Result := 0;
  for LI := AFrom to FPair.SentCount - 1 do
    if (FPair.Sent(LI).Towards = TQuicSide.Client) and
      TConnectionPaths.SameAddress(FPair.Sent(LI).Remote, AAddress) then
      Inc(Result, System.Length(FPair.Sent(LI).Data));
end;

function TTestQuicRebinding.FindIn(const APackets: TArray<TSupportQuicPacket>;
  AKind: TQuicFrameKind; out AFrame: TQuicFrame): Boolean;
begin
  Result := TSupportQuicWire.TryFind(APackets, TQuicPacketType.OneRtt, AKind, AFrame);
end;

function TTestQuicRebinding.ChallengeSizes(const AAddress: TQuicAddress;
  AFrom: Int32): TArray<Int32>;
var
  LI: Int32;
  LFrame: TQuicFrame;
begin
  Result := nil;
  for LI := AFrom to FPair.SentCount - 1 do
    if (FPair.Sent(LI).Towards = TQuicSide.Client) and
      TConnectionPaths.SameAddress(FPair.Sent(LI).Remote, AAddress) and
      FindIn(TSupportQuicWire.Parse(FPair.Sent(LI).Data, TQuicSide.Client),
      TQuicFrameKind.PathChallenge, LFrame) then
    begin
      SetLength(Result, System.Length(Result) + 1);
      Result[High(Result)] := System.Length(FPair.Sent(LI).Data);
    end;
end;

function TTestQuicRebinding.ChallengePacket(const APackets: TArray<TSupportQuicPacket>;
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

function TTestQuicRebinding.UnseenClientPacket: TBytes;
var
  LI, LFrom: Int32;
begin
  // the client's packets are lost on the way to the server, which never sees them
  FPair.Link.Block(TQuicSide.Server, True);
  LFrom := FPair.SentCount;
  FPair.Client.Ping;
  FPair.RunFor(5000);
  Result := nil;
  for LI := FPair.SentCount - 1 downto LFrom do
    if FPair.Sent(LI).Towards = TQuicSide.Server then
      Exit(FPair.Sent(LI).Data);
end;

function TTestQuicRebinding.Forged(ANumber: UInt64; AKind: TQuicFrameKind;
  APadTo: Int32): TBytes;
var
  LFrames: TArray<TQuicFrame>;
  LData: TBytes;
begin
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(AKind);
  LData := nil;
  if AKind = TQuicFrameKind.PathChallenge then
  begin
    LFrames[0].DataLength := 8;
    LData := TBytes.Create(7, 7, 7, 7, 7, 7, 7, 7);
  end;
  Result := TSupportQuicWire.Forge(TQuicSide.Server, TQuicPacketType.OneRtt, ANumber, LFrames,
    LData, APadTo);
end;

function TTestQuicRebinding.ForgedChallenge(ANumber: UInt64; const AData: TBytes;
  APadTo: Int32): TBytes;
var
  LFrames: TArray<TQuicFrame>;
begin
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.PathChallenge);
  LFrames[0].DataLength := 8;
  Result := TSupportQuicWire.Forge(TQuicSide.Server, TQuicPacketType.OneRtt, ANumber, LFrames,
    AData, APadTo);
end;

function TTestQuicRebinding.ResponsesTo(const AAddress: TQuicAddress;
  AFrom: Int32): TArray<TBytes>;
var
  LPackets: TArray<TSupportQuicPacket>;
  LI, LJ, LK: Int32;
begin
  Result := nil;
  LPackets := SentTo(AAddress, AFrom);
  for LI := 0 to System.Length(LPackets) - 1 do
    for LJ := 0 to System.Length(LPackets[LI].Frames) - 1 do
      if LPackets[LI].Frames[LJ].Kind = TQuicFrameKind.PathResponse then
      begin
        LK := System.Length(Result);
        SetLength(Result, LK + 1);
        Result[LK] := CopySpan(LPackets[LI].Data, LPackets[LI].Frames[LJ].DataOffset,
          LPackets[LI].Frames[LJ].DataLength);
      end;
end;

procedure TTestQuicRebinding.TestEveryProbeFromANewAddressIsAnsweredThereInOrder;
var
  LFrom, LI: Int32;
  LAnswers: TArray<TBytes>;
begin
  Establish(True, True, False);
  FPair.Link.Block(TQuicSide.Client, True);
  LFrom := FPair.SentCount;
  for LI := 1 to 3 do
    FPair.InjectFrom(TQuicSide.Server, Victim, ForgedChallenge(5000 + UInt64(LI),
      TSupportQuicWire.PathData(UInt64(LI)), 100));
  FPair.Flush;
  LAnswers := ResponsesTo(Victim, LFrom);
  CheckEquals(3, System.Length(LAnswers), 'a response for each (RFC 9000 8.2.2)');
  for LI := 1 to 3 do
    CheckEqualBytes('in order ' + IntToStr(LI), TSupportQuicWire.PathData(UInt64(LI)),
      LAnswers[LI - 1]);
  // three times the 300 bytes that came, at most (RFC 9000 8.1)
  CheckTrue(SentBytesTo(Victim, LFrom) <= 900, Format('%d bytes', [SentBytesTo(Victim, LFrom)]));
  CheckEquals(0, System.Length(ResponsesTo(FPair.ClientAddress, LFrom)), 'none to the client');
  CheckEquals(0, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'no move on probes');
end;

procedure TTestQuicRebinding.TestAFloodOfProbesIsAnsweredWithTheLatestEightWithinTheAllowance;
var
  LFrom, LI: Int32;
  LAnswers: TArray<TBytes>;
begin
  Establish(True, True, False);
  FPair.Link.Block(TQuicSide.Client, True);
  LFrom := FPair.SentCount;
  for LI := 1 to 40 do
    FPair.InjectFrom(TQuicSide.Server, Victim, ForgedChallenge(5000 + UInt64(LI),
      TSupportQuicWire.PathData(UInt64(LI)), 100));
  FPair.Flush;
  LAnswers := ResponsesTo(Victim, LFrom);
  CheckEquals(8, System.Length(LAnswers), 'the state of a path is bounded');
  for LI := 0 to High(LAnswers) do
    CheckEqualBytes('the latest, in order ' + IntToStr(LI),
      TSupportQuicWire.PathData(UInt64(33 + LI)), LAnswers[LI]);
  // 40 packets of 100 bytes came: three times that, at most, and in one datagram
  CheckTrue(SentBytesTo(Victim, LFrom) <= 12000, Format('%d bytes',
    [SentBytesTo(Victim, LFrom)]));
  CheckEquals(1, System.Length(SentTo(Victim, LFrom)), 'answered together');
  // more of the same, and the allowance is the limit still
  FPair.Flush;
  CheckTrue(SentBytesTo(Victim, LFrom) <= 12000, 'still within it');
end;

procedure TTestQuicRebinding.TestTheProbesOfOneAddressAreAnsweredOnlyThere;
var
  LFrom: Int32;
  LOther: TQuicAddress;
  LAnswers: TArray<TBytes>;
begin
  Establish(True, True, False);
  FPair.Link.Block(TQuicSide.Client, True);
  LOther := Victim;
  LOther.Octets[3] := 98;
  LFrom := FPair.SentCount;
  FPair.InjectFrom(TQuicSide.Server, Victim, ForgedChallenge(5001,
    TSupportQuicWire.PathData(1), 100));
  FPair.InjectFrom(TQuicSide.Server, LOther, ForgedChallenge(5002,
    TSupportQuicWire.PathData(2), 100));
  FPair.InjectFrom(TQuicSide.Server, Victim, ForgedChallenge(5003,
    TSupportQuicWire.PathData(3), 100));
  FPair.Flush;
  LAnswers := ResponsesTo(Victim, LFrom);
  CheckEquals(2, System.Length(LAnswers), 'two for the first address');
  CheckEqualBytes('its first', TSupportQuicWire.PathData(1), LAnswers[0]);
  CheckEqualBytes('its second', TSupportQuicWire.PathData(3), LAnswers[1]);
  LAnswers := ResponsesTo(LOther, LFrom);
  CheckEquals(1, System.Length(LAnswers), 'one for the other');
  CheckEqualBytes('its own', TSupportQuicWire.PathData(2), LAnswers[0]);
  CheckEquals(0, System.Length(ResponsesTo(FPair.ClientAddress, LFrom)), 'none to the client');
end;

procedure TTestQuicRebinding.TestWhatTheAddressLeftWasAskedIsStillAnsweredThere;
var
  LFrom: Int32;
  LAnswers: TArray<TBytes>;
begin
  Establish(True, True, False);
  FPair.Link.Block(TQuicSide.Client, True);
  LFrom := FPair.SentCount;
  // two challenges of the client's address are owed when a non-probing packet of another
  // address moves the server there
  FPair.Deliver(TQuicSide.Server, ForgedChallenge(5001, TSupportQuicWire.PathData(1), 0));
  FPair.Deliver(TQuicSide.Server, ForgedChallenge(5002, TSupportQuicWire.PathData(2), 0));
  FPair.InjectFrom(TQuicSide.Server, Victim, Forged(5003, TQuicFrameKind.Ping, 100));
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'moved to the new address');
  FPair.Flush;
  // the client's address is validated and kept, and is owed what it asked, there (RFC 9000
  // 8.2.2, 9.3.2); nothing of it goes to the new address
  LAnswers := ResponsesTo(FPair.ClientAddress, LFrom);
  CheckEquals(2, System.Length(LAnswers), 'both answered on the address they came from');
  CheckEqualBytes('the first', TSupportQuicWire.PathData(1), LAnswers[0]);
  CheckEqualBytes('then the second', TSupportQuicWire.PathData(2), LAnswers[1]);
  CheckEquals(0, System.Length(ResponsesTo(Victim, LFrom)), 'none to the new address');
end;

procedure TTestQuicRebinding.TestAChallengeFromTheAddressLeftIsAnsweredThereAfterItsOwnWasSent;
var
  LFrom: Int32;
  LAnswers: TArray<TBytes>;
begin
  Establish(True, True, False);
  FPair.Link.Block(TQuicSide.Client, True);
  FPair.InjectFrom(TQuicSide.Server, Victim, Forged(5003, TQuicFrameKind.Ping, 100));
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'moved to the new address');
  // the server asks the address it left, and nothing more is owed to it
  FPair.Flush;
  LFrom := FPair.SentCount;
  FPair.InjectFrom(TQuicSide.Server, FPair.ClientAddress,
    ForgedChallenge(5004, TSupportQuicWire.PathData(9), 0));
  FPair.Flush;
  LAnswers := ResponsesTo(FPair.ClientAddress, LFrom);
  CheckEquals(1, System.Length(LAnswers), 'answered on the address it came from');
  CheckEqualBytes('the data', TSupportQuicWire.PathData(9), LAnswers[0]);
end;

function TTestQuicRebinding.MoveToVictim: TBytes;
var
  LFrom, LI: Int32;
  LChallenge: TSupportQuicPacket;
begin
  FPair.Link.Block(TQuicSide.Client, True);
  FPair.Link.Block(TQuicSide.Server, True);
  LFrom := FPair.SentCount;
  FPair.InjectFrom(TQuicSide.Server, Victim, Forged(5003, TQuicFrameKind.Ping, 1200));
  FPair.Flush;
  CheckTrue(ChallengePacket(SentTo(Victim, LFrom), LChallenge), 'the new address is asked');
  Result := nil;
  for LI := 0 to System.Length(LChallenge.Frames) - 1 do
    if LChallenge.Frames[LI].Kind = TQuicFrameKind.PathChallenge then
      Result := CopySpan(LChallenge.Data, LChallenge.Frames[LI].DataOffset,
        LChallenge.Frames[LI].DataLength);
  CheckEquals(8, System.Length(Result), 'the data of the challenge');
end;

procedure TTestQuicRebinding.AnswerFromTheAddressLeft(const AData: TBytes);
var
  LFrames: TArray<TQuicFrame>;
begin
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.PathResponse);
  LFrames[0].DataLength := 8;
  FPair.InjectFrom(TQuicSide.Server, FPair.ClientAddress, TSupportQuicWire.Forge(
    TQuicSide.Server, TQuicPacketType.OneRtt, 5004, LFrames, AData, 0));
end;

procedure TTestQuicRebinding.AnswerFromTheAddressLeft(const AData: TBytes;
  AOther: TQuicFrameKind);
var
  LFrames: TArray<TQuicFrame>;
  LData: TBytes;
begin
  SetLength(LFrames, 2);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.PathResponse);
  LFrames[0].DataLength := 8;
  LFrames[1] := TSupportQuicWire.Frame(AOther);
  LData := System.Copy(AData);
  if AOther = TQuicFrameKind.PathChallenge then
  begin
    SetLength(LData, 16);
    Move(TSupportQuicWire.PathData(9)[0], LData[8], 8);
    LFrames[1].DataOffset := 8;
    LFrames[1].DataLength := 8;
  end;
  FPair.InjectFrom(TQuicSide.Server, FPair.ClientAddress, TSupportQuicWire.Forge(
    TQuicSide.Server, TQuicPacketType.OneRtt, 5004, LFrames, LData, 0));
end;

function TTestQuicRebinding.ServerRetiresAnId(AFrom: Int32): Boolean;
var
  LI: Int32;
  LFrame: TQuicFrame;
begin
  Result := False;
  for LI := AFrom to FPair.SentCount - 1 do
    if FPair.Sent(LI).Towards = TQuicSide.Client then
      Result := Result or FindIn(TSupportQuicWire.Parse(FPair.Sent(LI).Data, TQuicSide.Client),
        TQuicFrameKind.RetireConnectionId, LFrame);
end;

procedure TTestQuicRebinding.TestAResponseSentFromTheAddressLeftValidatesTheNewOne;
begin
  Establish(True, True, False);
  // the answer validates the path the challenge was sent on, whichever path it comes on
  // (RFC 9000 8.2.3)
  AnswerFromTheAddressLeft(MoveToVictim);
  FPair.Flush;
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PathValidated),
    'the new address is validated');
  CheckFalse(FPair.Saw(TQuicSide.Server, TQuicConnectionEventKind.ConnectionLost),
    'the connection goes on');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, Victim),
    'a probing packet moves nothing');
end;

procedure TTestQuicRebinding.TestAResponseFromTheAddressLeftWithAPingKeepsTheConnection;
var
  LData: TBytes;
  LFrom, LI: Int32;
  LMoved, LValidated: TQuicConnectionEvent;
  LPackets: TArray<TSupportQuicPacket>;
begin
  Establish(True, True, False);
  LData := MoveToVictim;
  LFrom := FPair.SentCount;
  AnswerFromTheAddressLeft(LData, TQuicFrameKind.Ping);
  // long enough for the acknowledgment of the ping
  FPair.RunFor(100000);
  CheckFalse(FPair.Saw(TQuicSide.Server, TQuicConnectionEventKind.ConnectionLost),
    'the connection goes on');
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PathValidated),
    'the new address is validated');
  CheckTrue(FPair.TryEvent(TQuicSide.Server, EventIndex(TQuicSide.Server,
    TQuicConnectionEventKind.PeerMigrated, 0), LMoved), 'moved there');
  CheckTrue(FPair.TryEvent(TQuicSide.Server, EventIndex(TQuicSide.Server,
    TQuicConnectionEventKind.PathValidated, 0), LValidated), 'validated');
  CheckEqualsUInt64(LMoved.PathId, LValidated.PathId, 'the path of the new address');
  // the highest-numbered non-probing packet comes from the address left, which was seen
  // recently: the server is back there (RFC 9000 9.3, 9.3.2)
  CheckEquals(2, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'and back');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, FPair.ClientAddress),
    'with the client');
  LPackets := SentTo(FPair.ClientAddress, LFrom);
  CheckTrue(System.Length(LPackets) > 0, 'sent there');
  for LI := 0 to System.Length(LPackets) - 1 do
    CheckFalse(TSupportQuicWire.Has(LPackets[LI], TQuicFrameKind.PathChallenge),
      'not validated again');
end;

procedure TTestQuicRebinding.TestAResponseFromTheAddressLeftWithAChallengeKeepsTheConnection;
var
  LData: TBytes;
  LFrom: Int32;
  LAnswers: TArray<TBytes>;
begin
  Establish(True, True, False);
  LData := MoveToVictim;
  LFrom := FPair.SentCount;
  AnswerFromTheAddressLeft(LData, TQuicFrameKind.PathChallenge);
  FPair.Flush;
  CheckFalse(FPair.Saw(TQuicSide.Server, TQuicConnectionEventKind.ConnectionLost),
    'the connection goes on');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, Victim),
    'probing frames move nothing');
  // the response goes on the path the challenge came on (RFC 9000 8.2.2)
  LAnswers := ResponsesTo(FPair.ClientAddress, LFrom);
  CheckEquals(1, System.Length(LAnswers), 'answered there');
  CheckEqualBytes('the data', TSupportQuicWire.PathData(9), LAnswers[0]);
end;

procedure TTestQuicRebinding.TestTheAddressLeftIsGivenUpWhenTheTimeToReturnHasPassed;
var
  LData: TBytes;
  LFrom, LRetired: Int32;
  LLeft: TQuicPathId;
  LInfo: TQuicPathInfo;
begin
  Establish(True, True, False);
  LLeft := FPair.Server.Paths.Current;
  LData := MoveToVictim;
  LFrom := FPair.SentCount;
  LRetired := FPair.EndpointEventCount(TQuicSide.Server,
    TQuicEndpointEventKind.ResetTokenRetired);
  AnswerFromTheAddressLeft(LData);
  FPair.RunFor(1000000);
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PathValidated),
    'validated');
  CheckTrue(FPair.Server.Paths.TryGetInfo(LLeft, LInfo), 'the path left is held');
  CheckFalse(ServerRetiresAnId(LFrom), 'with its connection ID');
  CheckEquals(LRetired, FPair.EndpointEventCount(TQuicSide.Server,
    TQuicEndpointEventKind.ResetTokenRetired), 'and its token');
  // past three probe timeouts of a new path (RFC 9000 8.2.4)
  FPair.RunFor(10000000);
  CheckFalse(FPair.Server.Paths.TryGetInfo(LLeft, LInfo), 'the path left is given up');
  CheckTrue(ServerRetiresAnId(LFrom), 'its connection ID is retired');
  CheckTrue(FPair.EndpointEventCount(TQuicSide.Server,
    TQuicEndpointEventKind.ResetTokenRetired) > LRetired, 'and its token');
end;

procedure TTestQuicRebinding.TestTheAddressLeftIsAskedOnAnIdOfItsOwn;
var
  LOld, LNew: TQuicAddress;
  LCidBefore: TBytes;
  LFrom, LAsked, LI, LChecked: Int32;
  LPackets: TArray<TSupportQuicPacket>;
begin
  Establish(True, True, False);
  LOld := FPair.ClientAddress;
  StartDownload(300000);
  LCidBefore := LastServerDcid;
  LFrom := FPair.SentCount;
  LNew := Rebind(False);
  RunToMigration;
  FPair.RunFor(200000);
  // the address left is asked, on an ID of its own: the new address goes on with the one the
  // client kept (RFC 9000 9.3.3, 9.5)
  LAsked := -1;
  for LI := LFrom to FPair.SentCount - 1 do
    if (LAsked < 0) and (FPair.Sent(LI).Towards = TQuicSide.Client) and
      TConnectionPaths.SameAddress(FPair.Sent(LI).Remote, LOld) and
      TSupportQuicWire.Has(TSupportQuicWire.Parse(FPair.Sent(LI).Data, TQuicSide.Client)[0],
      TQuicFrameKind.PathChallenge) then
      LAsked := LI;
  CheckTrue(LAsked >= 0, 'the address left is asked');
  LPackets := TSupportQuicWire.Parse(FPair.Sent(LAsked).Data, TQuicSide.Client);
  CheckFalse(SameBytes(LPackets[0].Dcid, LCidBefore), 'on an ID the new address does not use');
  // what follows to the new address is on the connection ID the client kept
  LChecked := 0;
  for LI := LAsked + 1 to FPair.SentCount - 1 do
    if (FPair.Sent(LI).Towards = TQuicSide.Client) and
      TConnectionPaths.SameAddress(FPair.Sent(LI).Remote, LNew) then
    begin
      LPackets := TSupportQuicWire.Parse(FPair.Sent(LI).Data, TQuicSide.Client);
      CheckTrue(SameBytes(LPackets[0].Dcid, LCidBefore),
        Format('datagram %d is on the connection ID the client kept', [LI]));
      Inc(LChecked);
    end;
  CheckTrue(LChecked > 0, 'datagrams follow');
end;

procedure TTestQuicRebinding.TestPortRebindingMidTransferKeepsTheTransferAndAClone;
var
  LNew: TQuicAddress;
  LId: UInt64;
  LRttBefore: TQuicDuration;
  LMigrated, LValidated: Int32;
begin
  Establish(True, False, False);
  LId := StartDownload(300000);
  LRttBefore := FPair.Server.Info.SmoothedRtt;
  CheckTrue(LRttBefore < 100000, 'a sample of the link');
  LNew := Rebind(False);
  RunToMigration;
  CheckEquals(1, FLog.Created, 'the first controller only');
  CheckEquals(1, FLog.Cloned, 'a clone of it for the new port');
  CheckTrue(FPair.Server.Info.SmoothedRtt < 100000, 'the round-trip estimate is kept');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, LNew),
    'the new address');
  CheckTrue(FinishDownload(LId, 300000), 'the transfer completes, intact');
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'one move');
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PathValidated),
    'validated once');
  LMigrated := EventIndex(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated, 0);
  LValidated := EventIndex(TQuicSide.Server, TQuicConnectionEventKind.PathValidated, 0);
  CheckTrue((LMigrated >= 0) and (LValidated > LMigrated), 'the move comes first');
  CheckEquals(0, FPair.EventCount(TQuicSide.Server,
    TQuicConnectionEventKind.PathValidationFailed), 'nothing failed');
  // what went to the address left, which is dead, is no loss of the new path (RFC 9000 9.4)
  CheckEquals(0, FLog.Controllers[1].Events, 'no congestion event of the clone');
end;

procedure TTestQuicRebinding.TestAnIpChangeStartsOverAndTheOldPathReachesNoController;
var
  LNew: TQuicAddress;
  LId: UInt64;
  LAt: TQuicInstant;
begin
  Establish(True, False, False);
  LId := StartDownload(300000);
  CheckTrue(FPair.Server.Info.BytesInFlight > 0, 'data is in flight');
  LNew := Rebind(True);
  RunToMigration;
  LAt := FPair.Clock.Now;
  CheckEquals(2, FLog.Created, 'a new controller');
  CheckEquals(0, FLog.Cloned, 'no clone');
  CheckEqualsUInt64(333000, FPair.Server.Info.SmoothedRtt, 'the estimate starts over');
  // what was in flight on the old path no longer counts
  CheckTrue(FPair.Server.Info.BytesInFlight < 2400, 'only the new path is in flight');
  CheckTrue(FinishDownload(LId, 300000), 'the transfer completes, intact');
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PathValidated),
    'validated');
  // nothing sent on the old path was acknowledged to the new controller (RFC 9000 9.4)
  CheckTrue(FLog.Controllers[1].Acks > 0, 'the new path is acknowledged');
  CheckTrue(FLog.Controllers[1].EarliestSent >= LAt, 'only packets sent after the move');
  CheckEquals(0, FLog.Controllers[1].Events, 'no congestion event of the new controller');
  // nor was it told of a packet of the old path being lost or more being acknowledged than
  // it sent
  CheckTrue(FLog.Controllers[1].SentBytes >=
    FLog.Controllers[1].AckedBytes + FLog.Controllers[1].LostBytes, 'only its own packets');
  CheckEqualsInt64(0, FLog.Controllers[1].LostBytes, 'nothing of its own was lost');
end;

procedure TTestQuicRebinding.TestTheFirstDatagramToTheNewAddressCarriesAChallenge;
var
  LNew: TQuicAddress;
  LFrom: Int32;
  LPackets: TArray<TSupportQuicPacket>;
  LFrame: TQuicFrame;
begin
  Establish(True, False, False);
  StartDownload(100000);
  LFrom := FPair.SentCount;
  LNew := Rebind(False);
  RunToMigration;
  LPackets := SentTo(LNew, LFrom);
  CheckTrue(System.Length(LPackets) > 0, 'sent there');
  CheckTrue(LPackets[0].Frames[0].Kind = TQuicFrameKind.PathChallenge,
    'the first frame there is the challenge');
  CheckTrue(FindIn(LPackets, TQuicFrameKind.PathChallenge, LFrame), 'found');
end;

procedure TTestQuicRebinding.TestASmallFirstPacketFromANewAddressIsFollowedByAPaddedChallenge;
var
  LNew: TQuicAddress;
  LFrom: Int32;
  LSizes: TArray<Int32>;
begin
  Establish(True, True, False);
  LFrom := FPair.SentCount;
  LNew := Rebind(False);
  // the first datagram from the new address is small, so the allowance is a few dozen bytes
  FPair.Client.Ping;
  RunToMigration;
  FPair.RunFor(500000);
  LSizes := ChallengeSizes(LNew, LFrom);
  CheckTrue(System.Length(LSizes) >= 2, 'a second challenge followed the first');
  CheckTrue(LSizes[0] < 1200, 'the first fits the allowance, unpadded');
  CheckTrue(LSizes[High(LSizes)] >= 1200,
    'the last is padded to 1200 bytes, once the path is validated (RFC 9000 8.2.1)');
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PathValidated),
    'validated once, by the answer to the padded challenge');
  CheckEquals(0, FPair.EventCount(TQuicSide.Server,
    TQuicConnectionEventKind.PathValidationFailed), 'nothing failed');
end;

procedure TTestQuicRebinding.TestAPathThatCarriesNo1200BytesFailsValidationAndTheServerGoesBack;
var
  LOld, LNew: TQuicAddress;
begin
  Establish(True, True, False);
  LOld := FPair.ClientAddress;
  // datagrams of the server above 1199 bytes are lost, wherever they go
  FPair.Link.SetMaxDatagramBytes(TQuicSide.Client, 1199);
  LNew := Rebind(False);
  FPair.Client.Ping;
  RunToMigration;
  FPair.RunFor(10000000);
  CheckEquals(0, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PathValidated),
    'the small challenge validated nothing by itself');
  CheckEquals(1, FPair.EventCount(TQuicSide.Server,
    TQuicConnectionEventKind.PathValidationFailed), 'the validation failed');
  CheckFalse(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, LNew),
    'the server went back to the address it left');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, LOld), 'the old one');
end;

procedure TTestQuicRebinding.TestAChallengeToANewIpAddressIsRepeatedNoSoonerThanAnInitialTimeout;
var
  LNew: TQuicAddress;
  LFrom: Int32;
begin
  Establish(True, True, False);
  // the client does not answer: the server's datagrams are lost
  FPair.Link.Block(TQuicSide.Client, True);
  LFrom := FPair.SentCount;
  LNew := Rebind(True);
  FPair.Client.Ping;
  RunToMigration;
  // the link had a short round trip, but the new address has no estimate: the retry waits for
  // the probe timeout of a new connection, about a second (RFC 9000 9.4, RFC 9002 6.2.2)
  FPair.RunFor(800000);
  CheckEquals(1, System.Length(ChallengeSizes(LNew, LFrom)), 'one challenge so far');
  FPair.RunFor(600000);
  CheckTrue(System.Length(ChallengeSizes(LNew, LFrom)) >= 2, 'and a second after that');
end;

procedure TTestQuicRebinding.TestARebindingKeepsTheIdWhenThePeerKeptItsOwn;
var
  LNew: TQuicAddress;
  LFrom: Int32;
  LBefore: TBytes;
  LPackets: TArray<TSupportQuicPacket>;
  LFrame: TQuicFrame;
  LI: Int32;
  LRetired: Boolean;
begin
  Establish(True, True, False);
  StartDownload(100000);
  LFrom := FPair.SentCount;
  LBefore := LastServerDcid;
  LNew := Rebind(False);
  RunToMigration;
  FPair.RunFor(200000);
  LPackets := SentTo(LNew, LFrom);
  CheckTrue(System.Length(LPackets) > 0, 'sent to the new address');
  // the client kept the connection ID of its packets, and this side's local address is the
  // same: the new address goes on with the ID in use (RFC 9000 9.5). The address left is asked
  // on a spare ID of its own, which is retired when the address left is given up
  CheckTrue(SameBytes(LPackets[0].Dcid, LBefore), 'to the same connection ID');
  LRetired := False;
  for LI := LFrom to FPair.SentCount - 1 do
    if FPair.Sent(LI).Towards = TQuicSide.Client then
    begin
      TSupportQuicWire.TryFind(TSupportQuicWire.Parse(FPair.Sent(LI).Data, TQuicSide.Client),
        TQuicPacketType.OneRtt, TQuicFrameKind.RetireConnectionId, LFrame);
      LRetired := LRetired or ((LFrame.Kind = TQuicFrameKind.RetireConnectionId) and
        (LFrame.SequenceNumber = 0));
    end;
  CheckFalse(LRetired, 'the one in use is not retired');
end;

procedure TTestQuicRebinding.TestWithoutAnotherConnectionIdTheServerKeepsTheOne;
var
  LNew: TQuicAddress;
  LFrom: Int32;
  LBefore: TBytes;
  LPackets: TArray<TSupportQuicPacket>;
begin
  Establish(True, False, False);
  StartDownload(100000);
  LFrom := FPair.SentCount;
  LBefore := LastServerDcid;
  LNew := Rebind(False);
  RunToMigration;
  LPackets := SentTo(LNew, LFrom);
  CheckTrue(System.Length(LPackets) > 0, 'sent to the new address');
  CheckTrue(SameBytes(LPackets[0].Dcid, LBefore), 'the same connection ID');
end;

procedure TTestQuicRebinding.TestAReorderedOlderPacketFromTheOldAddressDoesNotMoveBack;
var
  LNew: TQuicAddress;
  LOld: TQuicAddress;
begin
  Establish(True, False, False);
  LOld := FPair.ClientAddress;
  StartDownload(100000);
  LNew := Rebind(False);
  RunToMigration;
  CheckTrue(RunUntilServerSaw(TQuicConnectionEventKind.PathValidated, 2000), 'validated');
  // the acknowledgments of what the forged numbers are never reach the client
  FPair.Link.Block(TQuicSide.Client, True);
  FPair.InjectFrom(TQuicSide.Server, LNew, Forged(5000, TQuicFrameKind.Ping, 100));
  FPair.InjectFrom(TQuicSide.Server, LOld, Forged(4999, TQuicFrameKind.Ping, 100));
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, LNew),
    'the lower number does not move the path');
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'one move');
  // a higher one does
  FPair.InjectFrom(TQuicSide.Server, LOld, Forged(5001, TQuicFrameKind.Ping, 100));
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, LOld), 'moved back');
  CheckEquals(2, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'a second move');
end;

procedure TTestQuicRebinding.TestAProbingPacketFromANewAddressIsAnsweredThereAndMovesNothing;
var
  LFrom: Int32;
  LPackets: TArray<TSupportQuicPacket>;
  LFrame: TQuicFrame;
  LBytes: Int32;
begin
  Establish(True, True, False);
  FPair.Link.Block(TQuicSide.Client, True);
  LFrom := FPair.SentCount;
  FPair.InjectFrom(TQuicSide.Server, Victim, Forged(5000, TQuicFrameKind.PathChallenge, 1200));
  FPair.Flush;
  CheckEquals(0, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'no move on a probe');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, FPair.ClientAddress),
    'the client is still the peer');
  LPackets := SentTo(Victim, LFrom);
  CheckTrue(FindIn(LPackets, TQuicFrameKind.PathResponse, LFrame), 'answered there');
  LBytes := SentBytesTo(Victim, LFrom);
  CheckEquals(1200, LBytes, 'padded, as the 1200 bytes received allow');
end;

procedure TTestQuicRebinding.TestAProbeUnderASmallAllowanceIsAnsweredUnpaddedWithinIt;
var
  LFrom, LSize: Int32;
  LPackets: TArray<TSupportQuicPacket>;
  LFrame: TQuicFrame;
begin
  Establish(True, True, False);
  FPair.Link.Block(TQuicSide.Client, True);
  LFrom := FPair.SentCount;
  FPair.InjectFrom(TQuicSide.Server, Victim, Forged(5000, TQuicFrameKind.PathChallenge, 80));
  FPair.Flush;
  LPackets := SentTo(Victim, LFrom);
  CheckTrue(FindIn(LPackets, TQuicFrameKind.PathResponse, LFrame), 'answered');
  LSize := SentBytesTo(Victim, LFrom);
  // three times what came, and not padded past it (RFC 9000 8.1, 8.2.2)
  CheckTrue(LSize <= 3 * 80, Format('within the allowance: %d', [LSize]));
  CheckTrue(LSize < 120, Format('not expanded: %d bytes', [LSize]));
end;

procedure TTestQuicRebinding.TestAForeignAddressBeforeConfirmationAndInLongPacketsIsDropped;
var
  LLong: TQuicConnectionDatagram;
  LFrames: TArray<TQuicFrame>;
  LSetup: TSupportQuicSetup;
begin
  // before the handshake is confirmed, a short header packet of another address is dropped (RFC
  // 9000 9)
  LSetup := TSupportQuicSetup.CreateMock;
  try
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Connect;
  while (FPair.Server = nil) or (FPair.Server.State <> TQuicConnectionState.Handshaking) do
    CheckTrue(FPair.Step, 'the server appears');
  FPair.Link.Block(TQuicSide.Client, True);
  FPair.InjectFrom(TQuicSide.Server, Victim, Forged(5000, TQuicFrameKind.Ping, 100));
  CheckEquals(1, FPair.Recorder(TQuicSide.Server).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'unknown path'), 'dropped before confirmation');
  FreeAndNil(FPair);
  Establish(True, False, False);
  // after it, a long header packet from another address is still dropped (RFC 9000 9)
  FPair.Link.Block(TQuicSide.Client, True);
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  LLong := FPair.Datagram(TQuicSide.Server, Victim, TSupportQuicWire.Forge(TQuicSide.Server,
    TQuicPacketType.Handshake, 5, LFrames, nil, 100));
  FPair.Server.HandleDatagram(FPair.Clock.Now, LLong);
  CheckEquals(1, FPair.Recorder(TQuicSide.Server).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'unknown path'), 'dropped');
  CheckEquals(0, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'no move');
end;

procedure TTestQuicRebinding.TestWithoutMigrationForeignDatagramsAreDropped;
begin
  Establish(False, False, False);
  FPair.Link.Block(TQuicSide.Client, True);
  FPair.InjectFrom(TQuicSide.Server, Victim, Forged(5000, TQuicFrameKind.Ping, 100));
  CheckEquals(1, FPair.Recorder(TQuicSide.Server).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'unknown path'), 'dropped');
  CheckEquals(0, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'no move');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, FPair.ClientAddress),
    'the client stays the peer');
end;

procedure TTestQuicRebinding.TestAClientNeverSendsDisableActiveMigration;
var
  LSetup: TSupportQuicSetup;
  LParameters: TQuicTransportParameters;
  LError: UInt64;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    FPair := LSetup.NewPair;
    FPair.Connect;
    CheckTrue(TQuicTransportParameters.TryDecode(LSetup.MockClient.LastParameters, 0,
      System.Length(LSetup.MockClient.LastParameters), TQuicSide.Client, LParameters, LError),
      'decoded');
    CheckFalse(LParameters.HasDisableActiveMigration, 'a client has no use for it');
  finally
    LSetup.Free;
  end;
end;

procedure TTestQuicRebinding.TestAReplayedPacketFromAnotherAddressMovesNothing;
var
  LCopy: TBytes;
  LI: Int32;
begin
  Establish(True, False, False);
  FPair.Client.Ping;
  FPair.RunFor(50000);
  // a packet the server has taken, copied by an attacker
  LCopy := nil;
  for LI := FPair.SentCount - 1 downto 0 do
    if FPair.Sent(LI).Towards = TQuicSide.Server then
    begin
      LCopy := FPair.Sent(LI).Data;
      Break;
    end;
  FPair.Link.Block(TQuicSide.Client, True);
  FPair.InjectFrom(TQuicSide.Server, Victim, LCopy);
  CheckEquals(1, FPair.Recorder(TQuicSide.Server).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'duplicate'), 'a duplicate');
  CheckEquals(0, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'no move');
end;

procedure TTestQuicRebinding.TestASpoofedSourceGainsAtMostThreeTimesAndTheServerGoesBack;
var
  LCopy, LCidBefore: TBytes;
  LFrom, LBytes, LAcksBefore, LI: Int32;
  LId: UInt64;
  LFrame: TQuicFrame;
  LChallenge: TSupportQuicPacket;
  LRetired: Boolean;
begin
  Establish(True, True, False);
  LId := StartDownload(200000);
  LCidBefore := LastServerDcid;
  LCopy := UnseenClientPacket;
  CheckTrue(System.Length(LCopy) > 0, 'a packet of the client');
  LFrom := FPair.SentCount;
  // an attacker hands the server a copy from a victim; the client says nothing meanwhile
  FPair.InjectFrom(TQuicSide.Server, Victim, LCopy);
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'the server moved to the victim');
  FPair.Flush;
  CheckTrue(ChallengePacket(SentTo(Victim, LFrom), LChallenge),
    'a challenge reached the victim');
  CheckTrue(SameBytes(LChallenge.Dcid, LCidBefore),
    'the copy kept the ID of its packets, and the path takes it (RFC 9000 9.5)');
  LAcksBefore := FLog.Controllers[0].Acks;
  FPair.RunFor(10000000);
  LBytes := SentBytesTo(Victim, LFrom);
  CheckTrue((LBytes > 0) and (LBytes <= 3 * System.Length(LCopy)),
    Format('%d bytes to the victim', [LBytes]));
  CheckEquals(1, FPair.EventCount(TQuicSide.Server,
    TQuicConnectionEventKind.PathValidationFailed), 'validation failed');
  // the failed path gave its connection ID up (RFC 9000 5.1.2), at once: the client has said
  // nothing since
  LRetired := False;
  for LI := LFrom to FPair.SentCount - 1 do
    if FPair.Sent(LI).Towards = TQuicSide.Client then
      LRetired := LRetired or FindIn(TSupportQuicWire.Parse(FPair.Sent(LI).Data,
        TQuicSide.Client), TQuicFrameKind.RetireConnectionId, LFrame);
  CheckTrue(LRetired, 'the connection ID of the failed path is retired');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, FPair.ClientAddress),
    'back with the client');
  // the controller it had is back, not a third one, and the path back takes another ID: the
  // one the copy used is retired
  CheckEquals(2, FLog.Created, 'no controller for the revert');
  FPair.Link.Block(TQuicSide.Server, False);
  CheckTrue(FinishDownload(LId, 200000), 'the transfer still completes');
  CheckTrue(FLog.Controllers[0].Acks > LAcksBefore, 'the first controller is in use again');
  CheckFalse(SameBytes(LastServerDcid, LCidBefore), 'not the ID of the failed path');
end;

procedure TTestQuicRebinding.TestARevertAfterARebindingKeepsTheIdThePathsShared;
var
  LCopy, LCidBefore: TBytes;
  LFrom, LI: Int32;
  LFrame: TQuicFrame;
  LRetired: Boolean;
begin
  // the client has given no other ID: the copy keeps the one in use, and the path left has none
  // to be asked on
  Establish(True, False, False);
  LCidBefore := LastServerDcid;
  LCopy := UnseenClientPacket;
  LFrom := FPair.SentCount;
  FPair.InjectFrom(TQuicSide.Server, Victim, LCopy);
  FPair.RunFor(10000000);
  CheckEquals(1, FPair.EventCount(TQuicSide.Server,
    TQuicConnectionEventKind.PathValidationFailed), 'validation failed');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, FPair.ClientAddress),
    'back with the client');
  FPair.Link.Block(TQuicSide.Server, False);
  FPair.Client.Ping;
  FPair.RunFor(500000);
  // the path back goes on with the ID it had, which the failed path shared: nothing is retired
  CheckTrue(SameBytes(LastServerDcid, LCidBefore), 'on the same connection ID');
  LRetired := False;
  for LI := LFrom to FPair.SentCount - 1 do
    if FPair.Sent(LI).Towards = TQuicSide.Client then
      LRetired := LRetired or FindIn(TSupportQuicWire.Parse(FPair.Sent(LI).Data,
        TQuicSide.Client), TQuicFrameKind.RetireConnectionId, LFrame);
  CheckFalse(LRetired, 'and no ID is retired');
end;

procedure TTestQuicRebinding.TestTheOldPathIsAlsoChallengedAndTheRealClientMovesBack;
var
  LCopy, LCidBefore: TBytes;
  LFrom: Int32;
  LPackets: TArray<TSupportQuicPacket>;
  LChallenge: TSupportQuicPacket;
  LId: UInt64;
begin
  Establish(True, True, False);
  LId := StartDownload(200000);
  LCidBefore := LastServerDcid;
  LCopy := UnseenClientPacket;
  LFrom := FPair.SentCount;
  FPair.InjectFrom(TQuicSide.Server, Victim, LCopy);
  FPair.Flush;
  LPackets := SentTo(FPair.ClientAddress, LFrom);
  CheckTrue(ChallengePacket(LPackets, LChallenge),
    'the old address is challenged too (RFC 9000 9.3.3)');
  CheckFalse(SameBytes(LChallenge.Dcid, LCidBefore),
    'on an ID of its own, not the one the copy kept (RFC 9000 9.5)');
  // the real client's next packet is higher than the copy, and moves the path back
  FPair.Link.Block(TQuicSide.Server, False);
  FPair.Client.Ping;
  FPair.RunFor(500000);
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, FPair.ClientAddress),
    'back with the client');
  CheckEquals(2, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'moved there and back');
  // back on an address validated moments ago: nothing to validate, no new controller, the
  // estimate it had (RFC 9000 9.3)
  CheckEquals(0, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PathValidated),
    'the answer to the challenge validates nothing new');
  CheckEquals(0, FPair.EventCount(TQuicSide.Server,
    TQuicConnectionEventKind.PathValidationFailed), 'and nothing failed');
  CheckEquals(2, FLog.Created, 'the controller of the copy was the second');
  CheckTrue(FPair.Server.Info.SmoothedRtt < 100000, 'the estimate of the client is back');
  CheckTrue(FinishDownload(LId, 200000), 'the transfer completes');
  CheckEquals(0, FLog.Controllers[0].Events, 'no congestion event on the way');
end;

procedure TTestQuicRebinding.TestAServerWithoutMigrationSendsDisableActiveMigration;
var
  LSetup: TSupportQuicSetup;
  LLog: TMockParameterLog;
  LParameters: TQuicTransportParameters;
  LError: UInt64;
  LFlag: array[Boolean] of Boolean;
  LMigration: Boolean;
begin
  LLog := TMockParameterLog.Create;
  try
    for LMigration := False to True do
    begin
      LSetup := TSupportQuicSetup.CreateMock;
      try
        LSetup.MockClient.Options.Log := LLog;
        LSetup.ServerMigration := LMigration;
        FreeAndNil(FPair);
        FPair := LSetup.NewPair;
        FPair.Connect;
        CheckTrue(FPair.Handshake(5000000), 'completes');
      finally
        LSetup.Free;
      end;
      CheckTrue(TQuicTransportParameters.TryDecode(LLog.ServerParameters, 0,
        System.Length(LLog.ServerParameters), TQuicSide.Server, LParameters, LError), 'decoded');
      LFlag[LMigration] := LParameters.HasDisableActiveMigration;
    end;
    CheckTrue(LFlag[False], 'a server that does not follow says so (RFC 9000 18.2)');
    CheckFalse(LFlag[True], 'one that follows its client sends none');
  finally
    LLog.Free;
  end;
end;

procedure TTestQuicRebinding.TestADatagramFromANewAddressThatDoesNotOpenMovesNothing;
var
  LBad: TBytes;
  LFrom: Int32;
begin
  Establish(True, False, False);
  FPair.Link.Block(TQuicSide.Client, True);
  LBad := Forged(5000, TQuicFrameKind.Ping, 100);
  LBad[System.Length(LBad) - 1] := 1;
  LFrom := FPair.SentCount;
  FPair.InjectFrom(TQuicSide.Server, Victim, LBad);
  FPair.Flush;
  CheckEquals(1, FPair.Recorder(TQuicSide.Server).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'undecryptable'), 'does not open');
  CheckEquals(0, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'no move');
  CheckEquals(0, SentBytesTo(Victim, LFrom), 'and nothing sent there');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, FPair.ClientAddress),
    'the client stays the peer');
end;

procedure TTestQuicRebinding.TestGoingBackToTheAddressLeftKeepsItsControllerAndEstimate;
var
  LNew, LOld: TQuicAddress;
  LBefore: TQuicDuration;
  LId: UInt64;
begin
  Establish(True, True, False);
  LId := StartDownload(100000);
  CheckTrue(FinishDownload(LId, 100000), 'the transfer completes');
  FPair.RunFor(200000);
  LOld := FPair.ClientAddress;
  LBefore := FPair.Server.Info.SmoothedRtt;
  CheckTrue(LBefore < 100000, 'a sample of the link');
  LNew := Rebind(True);
  FPair.Client.Ping;
  RunToMigration;
  CheckEqualsUInt64(333000, FPair.Server.Info.SmoothedRtt, 'the new path starts over');
  // before the new address answers, the client is back where it was
  FPair.RebindClient(LOld);
  FPair.Client.Ping;
  FPair.RunFor(11000);
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, LOld), 'back');
  CheckEquals(2, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'moved there and back');
  CheckEquals(2, FLog.Created, 'no third controller');
  CheckEqualsUInt64(LBefore, FPair.Server.Info.SmoothedRtt, 'exactly the estimate it had');
  CheckEquals(0, FPair.EventCount(TQuicSide.Server,
    TQuicConnectionEventKind.PathValidationFailed), 'nothing failed');
  CheckFalse(TConnectionPaths.SameAddress(LNew, LOld), 'the two addresses differ');
end;

procedure TTestQuicRebinding.TestFlippingBackAndForthFasterThanARoundTripMakesProgress;
var
  LId: UInt64;
  LOld, LNew: TQuicAddress;
  LI: Int32;
begin
  Establish(True, True, False);
  LId := StartDownload(300000);
  LOld := FPair.ClientAddress;
  for LI := 1 to 3 do
  begin
    LNew := Rebind(True);
    FPair.Client.Ping;
    // a little over the time a datagram takes, and well under a round trip and a half
    FPair.RunFor(11000);
    FPair.RebindClient(LOld);
    FPair.Client.Ping;
    FPair.RunFor(11000);
  end;
  CheckEquals(6, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'three flips there and back');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, LOld), 'at home');
  CheckTrue(FinishDownload(LId, 300000), 'and the transfer completes');
  CheckEquals(0, FPair.EventCount(TQuicSide.Server,
    TQuicConnectionEventKind.PathValidationFailed), 'nothing failed');
  CheckFalse(TConnectionPaths.SameAddress(LNew, LOld), 'the two addresses differ');
end;

procedure TTestQuicRebinding.TestTwoCopiesBeforeAPollStillChallengeTheRealAddress;
var
  LFirst, LSecond, LCidBefore: TBytes;
  LFrom, LI, LCount: Int32;
  LPackets: TArray<TSupportQuicPacket>;
  LChallenge: TSupportQuicPacket;
  LOtherVictim: TQuicAddress;
begin
  Establish(True, True, False);
  StartDownload(100000);
  LCidBefore := LastServerDcid;
  FPair.Link.Block(TQuicSide.Server, True);
  FPair.Client.Ping;
  FPair.RunFor(5000);
  LFirst := nil;
  LSecond := nil;
  for LI := FPair.SentCount - 1 downto 0 do
    if FPair.Sent(LI).Towards = TQuicSide.Server then
    begin
      if LSecond = nil then
        LSecond := FPair.Sent(LI).Data
      else
      begin
        LFirst := FPair.Sent(LI).Data;
        Break;
      end;
    end;
  CheckTrue((System.Length(LFirst) > 0) and (System.Length(LSecond) > 0), 'two packets');
  LOtherVictim := Victim;
  LOtherVictim.Octets[3] := 98;
  LFrom := FPair.SentCount;
  FPair.InjectFrom(TQuicSide.Server, Victim, LFirst);
  FPair.InjectFrom(TQuicSide.Server, LOtherVictim, LSecond);
  FPair.Flush;
  CheckEquals(2, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'two moves');
  LPackets := SentTo(FPair.ClientAddress, LFrom);
  LCount := 0;
  for LI := 0 to System.Length(LPackets) - 1 do
    if TSupportQuicWire.Has(LPackets[LI], TQuicFrameKind.PathChallenge) then
      Inc(LCount);
  CheckEquals(1, LCount, 'the real address is challenged once');
  CheckTrue(ChallengePacket(LPackets, LChallenge), 'found');
  CheckFalse(SameBytes(LChallenge.Dcid, LCidBefore),
    'on an ID of its own, not the one the copies kept (RFC 9000 9.5)');
end;

procedure TTestQuicRebinding.TestOneNewTokenAfterAnIpChangeAndNoneAfterAPortChange;
var
  LNew, LOld: TQuicAddress;
  LBefore: Int32;
  LToken: TBytes;
begin
  Establish(True, False, True);
  LOld := FPair.ClientAddress;
  LBefore := FPair.EndpointEventCount(TQuicSide.Client,
    TQuicEndpointEventKind.NewTokenReceived);
  CheckTrue(LBefore > 0, 'tokens at confirmation');
  StartDownload(100000);
  LNew := Rebind(False);
  RunToMigration;
  FPair.RunFor(2000000);
  CheckEquals(LBefore, FPair.EndpointEventCount(TQuicSide.Client,
    TQuicEndpointEventKind.NewTokenReceived), 'none for a new port');
  LNew := Rebind(True);
  FPair.Client.Ping;
  FPair.RunFor(3000000);
  CheckEquals(2, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'a second move');
  CheckEquals(LBefore + 1, FPair.EndpointEventCount(TQuicSide.Client,
    TQuicEndpointEventKind.NewTokenReceived), 'one for a new IP address');
  LToken := FPair.EndpointEvent(TQuicSide.Client, TQuicEndpointEventKind.NewTokenReceived,
    LBefore).Token;
  CheckTrue(FPair.ServerAcceptsToken(LToken, LNew), 'the new token validates from the new IP');
  CheckFalse(FPair.ServerAcceptsToken(LToken, LOld), 'and not from the old one');
end;

procedure TTestQuicRebinding.TestTheChallengeComesBeforeTheAcknowledgment;
var
  LFrom, LI, LChallenge, LAck: Int32;
  LPackets: TArray<TSupportQuicPacket>;
begin
  Establish(True, False, False);
  FPair.Link.Block(TQuicSide.Client, True);
  LFrom := FPair.SentCount;
  // a number far above the last one leaves a gap, which is acknowledged at once
  FPair.InjectFrom(TQuicSide.Server, Victim, Forged(5000, TQuicFrameKind.Ping, 100));
  FPair.Flush;
  LPackets := SentTo(Victim, LFrom);
  CheckTrue(System.Length(LPackets) > 0, 'sent there');
  LChallenge := -1;
  LAck := -1;
  for LI := 0 to System.Length(LPackets[0].Frames) - 1 do
    case LPackets[0].Frames[LI].Kind of
      TQuicFrameKind.PathChallenge:
        LChallenge := LI;
      TQuicFrameKind.Ack:
        LAck := LI;
    end;
  CheckTrue(LChallenge >= 0, 'a challenge in the first datagram');
  CheckTrue(LAck >= 0, 'and an acknowledgment');
  CheckEquals(0, LChallenge, 'the challenge comes first');
end;

procedure TTestQuicRebinding.TestUndecryptableBytesCountTowardTheAllowance;
var
  LBad: TBytes;
  LFrom: Int32;
begin
  Establish(True, True, False);
  FPair.Link.Block(TQuicSide.Client, True);
  LBad := Forged(5000, TQuicFrameKind.Ping, 400);
  LBad[System.Length(LBad) - 1] := LBad[System.Length(LBad) - 1] xor $FF;
  LFrom := FPair.SentCount;
  FPair.InjectFrom(TQuicSide.Server, Victim, LBad);
  FPair.InjectFrom(TQuicSide.Server, Victim, Forged(5001, TQuicFrameKind.PathChallenge, 60));
  FPair.Flush;
  // the 400 bytes that did not open count (RFC 9000 8.1): 3 x 460 allows a datagram of 1200
  CheckEquals(1200, SentBytesTo(Victim, LFrom), 'padded to 1200, which only they allow');
end;

procedure TTestQuicRebinding.TestAReturnAfterTheChainOutlastedTheWindowIsANewPath;
var
  LSecond: TQuicAddress;
  LCopy: TBytes;
  LFrom, LCreated, LNumber, LI: Int32;
begin
  Establish(True, False, False);
  // the client hears nothing and is not heard, so that only the copies arrive
  FPair.Link.Block(TQuicSide.Client, True);
  FPair.Link.Block(TQuicSide.Server, True);
  StartDownload(300000);
  LSecond := Victim;
  LSecond.Octets[3] := 98;
  // copies from two addresses in turn, each before the validation of the last one ends: the
  // address the client really has stays the previous one all the while
  LNumber := 5000;
  for LI := 0 to 2 do
  begin
    if LI = 1 then
      FPair.InjectFrom(TQuicSide.Server, LSecond, Forged(LNumber, TQuicFrameKind.Ping, 100))
    else
      FPair.InjectFrom(TQuicSide.Server, Victim, Forged(LNumber, TQuicFrameKind.Ping, 100));
    Inc(LNumber);
    FPair.RunFor(2000000);
  end;
  CheckEquals(3, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'three moves');
  CheckEquals(0, FPair.EventCount(TQuicSide.Server,
    TQuicConnectionEventKind.PathValidationFailed), 'no validation ended yet');
  LCreated := FLog.Created;
  LFrom := FPair.SentCount;
  // the first of them was long ago: the real address is no longer one seen recently, so it is
  // as unknown as any other, with the allowance of one and a controller of its own
  LCopy := Forged(LNumber, TQuicFrameKind.Ping, 100);
  FPair.InjectFrom(TQuicSide.Server, FPair.ClientAddress, LCopy);
  FPair.Flush;
  CheckEquals(4, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'moved there');
  CheckEquals(LCreated + 1, FLog.Created, 'a new controller');
  CheckEquals(3 * System.Length(LCopy), SentBytesTo(FPair.ClientAddress, LFrom),
    'what the allowance of the new address permits, and no more');
end;

procedure TTestQuicRebinding.BeginHandshake(AMigration: Boolean; APadding: Int32);
var
  LSetup: TSupportQuicSetup;
begin
  FreeAndNil(FPair);
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LSetup.MockServer.Options.CertificatePadding := APadding;
    LSetup.ServerMigration := AMigration;
    LSetup.ServerTransport.WithMaxIdleTimeoutMs(600000);
    LSetup.ClientTransport.WithMaxIdleTimeoutMs(600000);
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Connect;
  // the server has answered the client's Initial; the client has not heard it
  FPair.Step;
  CheckTrue(FPair.Server <> nil, 'the server appears');
  CheckTrue(FPair.Server.State = TQuicConnectionState.Handshaking,
    'the server is in the handshake');
  CheckTrue(FPair.Client.State = TQuicConnectionState.Handshaking, 'the client is');
end;

function TTestQuicRebinding.RunToServerEstablished: Boolean;
var
  LSteps: Int32;
begin
  LSteps := 0;
  while (FPair.Server.State = TQuicConnectionState.Handshaking) and (LSteps < 500) do
  begin
    if not FPair.Step then
      Break;
    Inc(LSteps);
  end;
  Result := FPair.Server.State = TQuicConnectionState.Established;
end;

function TTestQuicRebinding.ClientBytesFrom(AFrom: Int32): Int32;
var
  LI: Int32;
begin
  Result := 0;
  for LI := AFrom to FPair.SentCount - 1 do
    if FPair.Sent(LI).Towards = TQuicSide.Server then
      Inc(Result, System.Length(FPair.Sent(LI).Data));
end;

function TTestQuicRebinding.ChallengeTargets(AFrom: Int32): TArray<TQuicAddress>;
var
  LI, LJ: Int32;
  LPackets: TArray<TSupportQuicPacket>;
begin
  Result := nil;
  for LI := AFrom to FPair.SentCount - 1 do
    if FPair.Sent(LI).Towards = TQuicSide.Client then
    begin
      LPackets := TSupportQuicWire.Parse(FPair.Sent(LI).Data, TQuicSide.Client);
      for LJ := 0 to System.Length(LPackets) - 1 do
        if TSupportQuicWire.Has(LPackets[LJ], TQuicFrameKind.PathChallenge) then
        begin
          SetLength(Result, System.Length(Result) + 1);
          Result[High(Result)] := FPair.Sent(LI).Remote;
          Break;
        end;
    end;
end;

procedure TTestQuicRebinding.CheckHandshakeSurvivesRebind(AIpChange: Boolean);
var
  LOld, LNew: TQuicAddress;
  LFrom: Int32;
  LId: UInt64;
begin
  BeginHandshake(True, 0);
  LOld := FPair.ClientAddress;
  LFrom := FPair.SentCount;
  LNew := Rebind(AIpChange);
  CheckTrue(RunToServerEstablished, 'the Finished from the new address completes the handshake');
  // the client sends its first 1-RTT packet, as one that has a request does at once
  FPair.Client.Ping;
  CheckTrue(FPair.Handshake(5000000), 'the client confirms');
  CheckTrue(RunUntilServerSaw(TQuicConnectionEventKind.PathValidated, 2000), 'validated');
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.HandshakeConfirmed),
    'confirmed once');
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'moved once');
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PathValidated),
    'validated once');
  CheckTrue(EventIndex(TQuicSide.Server, TQuicConnectionEventKind.HandshakeConfirmed, 0) <
    EventIndex(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated, 0),
    'it moves only once the handshake is confirmed');
  CheckTrue(EventIndex(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated, 0) <
    EventIndex(TQuicSide.Server, TQuicConnectionEventKind.PathValidated, 0), 'then validates');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, LNew),
    'the new address is the peer');
  CheckFalse(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, LOld), 'not the old');
  // what the server writes now reaches the client
  LId := StartDownload(60000);
  CheckTrue(FinishDownload(LId, 60000), 'the transfer completes, intact');
  CheckTrue(SentBytesTo(LNew, LFrom) > 0, 'the server writes to the new address');
end;

procedure TTestQuicRebinding.TestAPortRebindBeforeTheClientsFinishedStillCompletesTheHandshake;
begin
  CheckHandshakeSurvivesRebind(False);
end;

procedure TTestQuicRebinding.TestAnAddressChangeBeforeTheClientsFinishedStillCompletesTheHandshake;
begin
  CheckHandshakeSurvivesRebind(True);
end;

procedure TTestQuicRebinding.TestWithoutMigrationAMoveInTheHandshakeStaysDropped;
var
  LOld: TQuicAddress;
begin
  BeginHandshake(False, 0);
  LOld := FPair.ClientAddress;
  Rebind(False);
  FPair.RunFor(3000000);
  CheckTrue(FPair.Server.State = TQuicConnectionState.Handshaking, 'the handshake does not end');
  CheckTrue(FPair.Recorder(TQuicSide.Server).CountDetail(TQuicTraceEventKind.PacketDropped,
    'unknown path') > 0, 'what came from the new address is dropped');
  CheckEquals(0, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'no move');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, LOld),
    'the client stays the peer');
end;

procedure TTestQuicRebinding.TestUnauthenticatedPacketsFromANewAddressInTheHandshakeKeepNoPath;
var
  LFrames: TArray<TQuicFrame>;
  LGarbage, LInitial: TBytes;
  LBefore, LReceived: Int32;
begin
  BeginHandshake(True, 0);
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  LBefore := FPair.BytesFromServer;
  LReceived := FPair.Recorder(TQuicSide.Server).Count(TQuicTraceEventKind.PacketReceived);
  // a Handshake packet that does not open
  LGarbage := TSupportQuicWire.Forge(TQuicSide.Server, TQuicPacketType.Handshake, 5, LFrames,
    nil, 100);
  LGarbage[System.Length(LGarbage) - 1] := LGarbage[System.Length(LGarbage) - 1] xor 1;
  FPair.InjectFrom(TQuicSide.Server, Victim, LGarbage);
  CheckEquals(1, FPair.Recorder(TQuicSide.Server).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'undecryptable'), 'it does not open');
  // an Initial packet that does open, which a path is not made for either
  LInitial := TSupportQuicWire.Forge(TQuicSide.Server, TQuicPacketType.Initial, 6, LFrames,
    nil, 1200);
  FPair.InjectFrom(TQuicSide.Server, Victim, LInitial);
  CheckEquals(1, FPair.Recorder(TQuicSide.Server).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'unknown path'), 'the Initial is dropped');
  // so the address is still unknown: a short header packet from it is dropped as such, where
  // from a path that exists it would wait for its keys
  FPair.InjectFrom(TQuicSide.Server, Victim, Forged(5000, TQuicFrameKind.Ping, 100));
  CheckEquals(2, FPair.Recorder(TQuicSide.Server).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'unknown path'), 'and so is a packet of the address');
  FPair.Flush;
  CheckEquals(LReceived, FPair.Recorder(TQuicSide.Server).Count(
    TQuicTraceEventKind.PacketReceived), 'nothing was received');
  CheckEquals(LBefore, FPair.BytesFromServer, 'nothing was sent in answer');
  CheckEquals(0, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'no move');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, FPair.ClientAddress),
    'the client stays the peer');
  CheckTrue(FPair.Handshake(5000000), 'the real client completes');
  CheckEquals(0, SentBytesTo(Victim, 0), 'and nothing was ever sent to the address');
end;

procedure TTestQuicRebinding.TestAHandshakePacketThatOpensFromANewAddressMakesItAPath;
var
  LFrames: TArray<TQuicFrame>;
  LOpen: TBytes;
  LDropped, LReceived: Int32;
begin
  BeginHandshake(True, 0);
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  LReceived := FPair.Recorder(TQuicSide.Server).Count(TQuicTraceEventKind.PacketReceived);
  LOpen := TSupportQuicWire.Forge(TQuicSide.Server, TQuicPacketType.Handshake, 5, LFrames, nil,
    100);
  FPair.InjectFrom(TQuicSide.Server, Victim, LOpen);
  CheckEquals(LReceived + 1, FPair.Recorder(TQuicSide.Server).Count(
    TQuicTraceEventKind.PacketReceived), 'it opens');
  // the address is a path now: a short header packet from it waits for its keys and is not
  // dropped for its address
  LDropped := FPair.Recorder(TQuicSide.Server).CountDetail(TQuicTraceEventKind.PacketDropped,
    'unknown path');
  FPair.InjectFrom(TQuicSide.Server, Victim, Forged(5000, TQuicFrameKind.Ping, 100));
  CheckEquals(LDropped, FPair.Recorder(TQuicSide.Server).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'unknown path'), 'the address is known');
  // the packet moved nothing, and the old address is still the peer
  CheckEquals(0, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'no move');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, FPair.ClientAddress),
    'the client stays the peer');
  FPair.Flush;
  CheckEquals(0, SentBytesTo(Victim, 0), 'nothing was ever sent to the address');
end;

function TTestQuicRebinding.ClientFlight: TArray<TBytes>;
var
  LFrom, LI, LJ, LSteps: Int32;
  LPackets: TArray<TSupportQuicPacket>;
  LHandshake: Boolean;
begin
  // the client hears the server's flight and answers; its datagrams are on the way
  Result := nil;
  LFrom := FPair.SentCount;
  LSteps := 0;
  while (Result = nil) and (LSteps < 50) do
  begin
    FPair.Step;
    Inc(LSteps);
    for LI := LFrom to FPair.SentCount - 1 do
      if FPair.Sent(LI).Towards = TQuicSide.Server then
      begin
        SetLength(Result, System.Length(Result) + 1);
        Result[High(Result)] := FPair.Sent(LI).Data;
      end;
  end;
  LHandshake := False;
  for LI := 0 to System.Length(Result) - 1 do
  begin
    LPackets := TSupportQuicWire.Parse(Result[LI], TQuicSide.Server);
    for LJ := 0 to System.Length(LPackets) - 1 do
      LHandshake := LHandshake or (LPackets[LJ].PacketType = TQuicPacketType.Handshake);
  end;
  CheckTrue(LHandshake, 'the client answers with a Handshake packet');
end;

function TTestQuicRebinding.ForgedHandshake(ANumber: UInt64; APadTo: Int32): TBytes;
var
  LFrames: TArray<TQuicFrame>;
begin
  // a Handshake packet that opens, and asks for no acknowledgment, which nobody sent
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Padding);
  LFrames[0].DataLength := 50;
  Result := TSupportQuicWire.Forge(TQuicSide.Server, TQuicPacketType.Handshake, ANumber,
    LFrames, nil, APadTo);
end;

procedure TTestQuicRebinding.TestTheAddressLeftInTheHandshakeIsValidatedAndNotAskedWithoutAnId;
var
  LOld: TQuicAddress;
  LFrom, LI: Int32;
  LTargets: TArray<TQuicAddress>;
begin
  BeginHandshake(True, 0);
  LOld := FPair.ClientAddress;
  LFrom := FPair.SentCount;
  Rebind(False);
  CheckTrue(RunToServerEstablished, 'completes');
  FPair.Client.Ping;
  CheckTrue(FPair.Handshake(5000000), 'the client confirms');
  CheckTrue(RunUntilServerSaw(TQuicConnectionEventKind.PathValidated, 2000), 'validated');
  // the Handshake packet of the client shows that it read what was sent to the old address,
  // which is validated by it, the previous path then (RFC 9000 8.1). The client kept the
  // destination connection ID of its packets and has given no other, so the address left has
  // no ID to be asked on, and is not (RFC 9000 9.5, 9.3)
  LTargets := ChallengeTargets(LFrom);
  CheckTrue(System.Length(LTargets) >= 1, 'the new address is challenged');
  CheckFalse(TConnectionPaths.SameAddress(LTargets[0], LOld), 'the new address first');
  for LI := 0 to System.Length(LTargets) - 1 do
    CheckFalse(TConnectionPaths.SameAddress(LTargets[LI], LOld), 'the old address is not');
end;

procedure TTestQuicRebinding.TestAHandshakePacketFromANewAddressValidatesTheOldPathAndMovesNothing;
var
  LOld: TQuicAddress;
  LFrom: Int32;
begin
  // a flight the server cannot finish to the old address: it is at three times what it has
  // received there, until the client answers
  BeginHandshake(True, 8000);
  CheckEquals(3600, FPair.BytesFromServer, 'three datagrams and no more');
  LOld := FPair.ClientAddress;
  LFrom := FPair.SentCount;
  Rebind(False);
  FPair.RunFor(200000);
  CheckTrue(ClientBytesFrom(LFrom) > 0, 'the client answered from the new address');
  CheckTrue(FPair.Recorder(TQuicSide.Server).CountOf(TQuicTraceEventKind.PacketReceived,
    TQuicPacketSpace.Handshake) > 0, 'a Handshake packet of the new address opened');
  // it shows that the client read the Initial the old address was sent: the old path is
  // validated, and the limit is gone (RFC 9000 8.1)
  CheckTrue(FPair.BytesFromServer > 3600, 'the old path is validated');
  CheckEquals(0, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'a Handshake packet moves nothing');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, LOld),
    'the old address is still the peer');
  CheckTrue(FPair.Server.State = TQuicConnectionState.Handshaking, 'in the handshake still');
end;

procedure TTestQuicRebinding.TestACopyOfTheFinishedThatRacesAheadValidatesTheCurrentPath;
var
  LFlight: TArray<TBytes>;
  LI, LDiscarded: Int32;
  LId: UInt64;
begin
  // the client does not move; a copy of its Finished from another address is read first, which
  // completes the handshake and discards the Handshake keys, so that the packet of the client
  // does not open
  BeginHandshake(True, 0);
  LFlight := ClientFlight;
  CheckTrue(FPair.Server.State = TQuicConnectionState.Handshaking,
    'the genuine flight is not in');
  LDiscarded := FPair.Recorder(TQuicSide.Server).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'keys discarded');
  for LI := 0 to System.Length(LFlight) - 1 do
    FPair.InjectFrom(TQuicSide.Server, Victim, LFlight[LI]);
  CheckTrue(FPair.Server.State = TQuicConnectionState.Established, 'the copy completes it');
  CheckTrue(FPair.Handshake(5000000), 'the client confirms');
  CheckTrue(FPair.Recorder(TQuicSide.Server).CountDetail(TQuicTraceEventKind.PacketDropped,
    'keys discarded') > LDiscarded, 'the packet of the client came second');
  CheckEquals(0, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'no move');
  CheckEquals(0, SentBytesTo(Victim, 0), 'nothing is sent to the address of the copy');
  // the address of the client is validated all the same: no limit of three times what it sent
  LId := StartDownload(200000);
  CheckTrue(FinishDownload(LId, 200000), 'the transfer completes, intact');
  CheckTrue(FPair.BytesFromServer > 3 * FPair.BytesToServer, 'it is not limited');
end;

procedure TTestQuicRebinding.TestAServerMovedByARacedCopyGoesBackToTheAddressItValidated;
var
  LOld: TQuicAddress;
  LFlight: TArray<TBytes>;
  LFrom, LI, LHandshakes: Int32;
  LTargets: TArray<TQuicAddress>;
begin
  BeginHandshake(True, 0);
  LOld := FPair.ClientAddress;
  LFlight := ClientFlight;
  CheckTrue(FPair.Server.State = TQuicConnectionState.Handshaking,
    'the genuine flight is not in');
  FPair.Link.Block(TQuicSide.Client, True);
  LFrom := FPair.SentCount;
  // the copy of the Finished, and of the first 1-RTT packet, from another address
  for LI := 0 to System.Length(LFlight) - 1 do
    FPair.InjectFrom(TQuicSide.Server, Victim, LFlight[LI]);
  FPair.InjectFrom(TQuicSide.Server, Victim, Forged(5000, TQuicFrameKind.Ping, 100));
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'the highest packet moves it');
  LHandshakes := FPair.Recorder(TQuicSide.Server).CountOf(TQuicTraceEventKind.PacketReceived,
    TQuicPacketSpace.Handshake);
  FPair.RunFor(10000);
  CheckEquals(LHandshakes, FPair.Recorder(TQuicSide.Server).CountOf(
    TQuicTraceEventKind.PacketReceived, TQuicPacketSpace.Handshake),
    'the packet of the client came second, and opened nothing');
  // the old address, validated by the Handshake packet, is the previous path; the copy kept the
  // destination connection ID and the client has given no other, so it is not asked until it
  // can be on an ID of its own (RFC 9000 9.5)
  LTargets := ChallengeTargets(LFrom);
  CheckTrue(System.Length(LTargets) >= 1, 'the new address is challenged');
  CheckTrue(TConnectionPaths.SameAddress(LTargets[0], Victim), 'the new address first');
  // nobody answers at the new address, and the server goes back, where it ends otherwise
  FPair.RunFor(20000000);
  CheckEquals(1, FPair.EventCount(TQuicSide.Server,
    TQuicConnectionEventKind.PathValidationFailed), 'the validation fails');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, LOld), 'back');
  CheckTrue(FPair.Server.State = TQuicConnectionState.Established, 'the connection lives');
end;

procedure TTestQuicRebinding.TestAHigherEarlyPacketOfTheCurrentAddressCancelsAMoveAsked;
begin
  BeginHandshake(True, 0);
  FPair.InjectFrom(TQuicSide.Server, Victim, ForgedHandshake(5, 100));
  // two packets that cannot be read yet, the lower from the address that is a path, the higher
  // from the address of the client
  FPair.InjectFrom(TQuicSide.Server, Victim, Forged(5000, TQuicFrameKind.Ping, 100));
  FPair.InjectFrom(TQuicSide.Server, FPair.ClientAddress,
    Forged(6000, TQuicFrameKind.Ping, 100));
  CheckTrue(RunToServerEstablished, 'completes');
  // the highest of them is from the current address (RFC 9000 9.3)
  CheckEquals(0, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'no move');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, FPair.ClientAddress),
    'the client stays the peer');
end;

procedure TTestQuicRebinding.TestAHigherProbingPacketOfTheCurrentAddressCancelsNothing;
begin
  BeginHandshake(True, 0);
  FPair.InjectFrom(TQuicSide.Server, Victim, ForgedHandshake(5, 100));
  FPair.InjectFrom(TQuicSide.Server, Victim, Forged(5000, TQuicFrameKind.Ping, 100));
  // a higher packet from the address of the client that only probes (a PATH_CHALLENGE and
  // padding) is no packet to follow (RFC 9000 9.3)
  FPair.InjectFrom(TQuicSide.Server, FPair.ClientAddress, ForgedChallenge(6000,
    TSupportQuicWire.PathData(7), 100));
  CheckTrue(RunToServerEstablished, 'completes');
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'the move of the non-probing packet stands');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, Victim),
    'to the address of the packet');
end;

procedure TTestQuicRebinding.TestAnEarlyPacketOfAPathThatWasEvictedIsDropped;
var
  LAddress: TQuicAddress;
  LDropped, LI: Int32;
begin
  BeginHandshake(True, 0);
  FPair.InjectFrom(TQuicSide.Server, Victim, ForgedHandshake(5, 100));
  FPair.InjectFrom(TQuicSide.Server, Victim, Forged(5000, TQuicFrameKind.Ping, 100));
  // four more addresses are heard, which takes the place of the oldest of the paths held
  for LI := 0 to TConnectionPaths.MaxProbedPaths - 1 do
  begin
    LAddress := Victim;
    LAddress.Octets[3] := 98 - LI;
    FPair.InjectFrom(TQuicSide.Server, LAddress, ForgedHandshake(6 + LI, 100));
  end;
  LDropped := FPair.Recorder(TQuicSide.Server).CountDetail(TQuicTraceEventKind.PacketDropped,
    'unknown path');
  CheckTrue(RunToServerEstablished, 'completes');
  CheckEquals(LDropped + 1, FPair.Recorder(TQuicSide.Server).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'unknown path'), 'the packet of the path that is gone');
  CheckEquals(0, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'no move');
end;

procedure TTestQuicRebinding.TestTheHighestOfTwoEarlyMovesDecidesWhereTheServerGoes;
var
  LSecond: TQuicAddress;
begin
  BeginHandshake(True, 0);
  LSecond := Victim;
  LSecond.Octets[3] := 98;
  FPair.InjectFrom(TQuicSide.Server, Victim, ForgedHandshake(5, 100));
  FPair.InjectFrom(TQuicSide.Server, LSecond, ForgedHandshake(6, 100));
  FPair.InjectFrom(TQuicSide.Server, Victim, Forged(5000, TQuicFrameKind.Ping, 100));
  FPair.InjectFrom(TQuicSide.Server, LSecond, Forged(6000, TQuicFrameKind.Ping, 100));
  CheckTrue(RunToServerEstablished, 'completes');
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'one move');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, LSecond),
    'to the address of the higher packet');
end;

procedure TTestQuicRebinding.TestAnEarlyPacketIsReadOnTheAddressItCameFrom;
var
  LOpen, LEarly: TBytes;
  LId: UInt64;
  LSent, LCredited: Int32;
begin
  BeginHandshake(True, 0);
  // the server has more to send than the allowance of the address will permit
  CheckTrue(FPair.Server.Streams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'a stream');
  CheckEquals(100000, FPair.Server.Streams.Write(LId, TSupportQuicPair.Pattern(100000, 5), 0,
    100000), 'taken');
  // the client at another address has been heard in the handshake (by a packet that asks for no
  // acknowledgment, which nobody sent), and its first 1-RTT packet, which cannot be read yet,
  // comes before the handshake is complete
  LOpen := ForgedHandshake(5, 1200);
  LEarly := Forged(5000, TQuicFrameKind.Ping, 100);
  FPair.InjectFrom(TQuicSide.Server, Victim, LOpen);
  FPair.InjectFrom(TQuicSide.Server, Victim, LEarly);
  CheckEquals(0, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'nothing moves while it waits');
  // the handshake completes from the address the server knew; the packet that waited is read as
  // what it was, a packet of the other address, the highest of the connection, which moves the
  // server there (RFC 9000 9.3)
  CheckTrue(RunToServerEstablished, 'completes');
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'moved');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, Victim),
    'to the address of the packet');
  // what came from there, each datagram once, is its allowance: three times that, and the
  // server uses it to within a datagram
  FPair.RunFor(100000);
  LSent := SentBytesTo(Victim, 0);
  LCredited := System.Length(LOpen) + System.Length(LEarly);
  CheckTrue(LSent <= 3 * LCredited,
    Format('the limit holds: %d of %d', [LSent, 3 * LCredited]));
  CheckTrue(LSent > 3 * LCredited - 1200,
    Format('and is used: %d of %d', [LSent, 3 * LCredited]));
end;

procedure TTestQuicRebinding.TestACopyOfAHandshakePacketFromAForgedAddressKeepsNoPath;
var
  LFrom, LI, LDuplicates, LDropped: Int32;
  LCopy: TBytes;
  LPackets: TArray<TSupportQuicPacket>;
begin
  BeginHandshake(True, 8000);
  LFrom := FPair.SentCount;
  Rebind(False);
  FPair.RunFor(200000);
  // the first datagram of the client that holds a Handshake packet
  LCopy := nil;
  for LI := LFrom to FPair.SentCount - 1 do
    if (LCopy = nil) and (FPair.Sent(LI).Towards = TQuicSide.Server) then
    begin
      LPackets := TSupportQuicWire.Parse(FPair.Sent(LI).Data, TQuicSide.Server);
      if (System.Length(LPackets) > 0) and
        (LPackets[System.Length(LPackets) - 1].PacketType = TQuicPacketType.Handshake) then
        LCopy := FPair.Sent(LI).Data;
    end;
  CheckTrue(LCopy <> nil, 'a Handshake datagram of the client');
  // already read: from another address it opens to nothing, and makes no path
  LDuplicates := FPair.Recorder(TQuicSide.Server).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'duplicate');
  FPair.InjectFrom(TQuicSide.Server, Victim, LCopy);
  CheckEquals(LDuplicates + 1, FPair.Recorder(TQuicSide.Server).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'duplicate'), 'a copy');
  // so the address is unknown still: a short header packet of it is dropped for its address
  LDropped := FPair.Recorder(TQuicSide.Server).CountDetail(TQuicTraceEventKind.PacketDropped,
    'unknown path');
  FPair.InjectFrom(TQuicSide.Server, Victim, Forged(5000, TQuicFrameKind.Ping, 100));
  CheckEquals(LDropped + 1, FPair.Recorder(TQuicSide.Server).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'unknown path'), 'the address is no path');
  CheckEquals(0, SentBytesTo(Victim, LFrom), 'and nothing is sent there');
end;

procedure TTestQuicRebinding.TestAZeroRttPacketFromANewAddressIsDropped;
var
  LFrames: TArray<TQuicFrame>;
  LDropped: Int32;
begin
  BeginHandshake(True, 0);
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  LDropped := FPair.Recorder(TQuicSide.Server).CountDetail(TQuicTraceEventKind.PacketDropped,
    'unknown path');
  FPair.InjectFrom(TQuicSide.Server, Victim, TSupportQuicWire.Forge(TQuicSide.Server,
    TQuicPacketType.ZeroRtt, 7, LFrames, nil, 100));
  CheckEquals(LDropped + 1, FPair.Recorder(TQuicSide.Server).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'unknown path'), 'dropped for its address');
  // and no path was made for it
  FPair.InjectFrom(TQuicSide.Server, Victim, Forged(5000, TQuicFrameKind.Ping, 100));
  CheckEquals(LDropped + 2, FPair.Recorder(TQuicSide.Server).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'unknown path'), 'so is a packet of the address');
end;

procedure TTestQuicRebinding.TestTheNewPathOfTheHandshakeHasAllowanceOfItsOwn;
var
  LNew: TQuicAddress;
  LFrom, LSent, LHeard: Int32;
  LId: UInt64;
begin
  BeginHandshake(True, 0);
  LFrom := FPair.SentCount;
  LNew := Rebind(False);
  CheckTrue(RunToServerEstablished, 'completes');
  // the server has more to send than the new address may be sent before it is validated
  LId := StartDownload(200000);
  FPair.Client.Ping;
  RunToMigration;
  // three times what came from the new address, and none of it lent by another path
  LSent := SentBytesTo(LNew, LFrom);
  LHeard := ClientBytesFrom(LFrom);
  CheckTrue(LSent > 0, 'the server writes there');
  CheckTrue(LSent <= 3 * LHeard, Format('within the allowance: %d for %d', [LSent, LHeard]));
  CheckTrue(FPair.Handshake(5000000), 'the client confirms');
  CheckTrue(FinishDownload(LId, 200000), 'the transfer completes, intact');
end;

procedure TTestQuicRebinding.TestTheFirstTransmitAfterAPortRebindIsTheChallengeToTheNewAddress;
var
  LNew, LOld: TQuicAddress;
  LFrom, LFirst: Int32;
  LTargets: TArray<TQuicAddress>;
  LPackets: TArray<TSupportQuicPacket>;
begin
  Establish(True, True, False);
  LOld := FPair.ClientAddress;
  LFrom := FPair.SentCount;
  LNew := Rebind(False);
  FPair.Client.Ping;
  RunToMigration;
  // the first datagram the server sends goes to the new address and carries the challenge
  LFirst := LFrom;
  while (LFirst < FPair.SentCount) and (FPair.Sent(LFirst).Towards <> TQuicSide.Client) do
    Inc(LFirst);
  CheckTrue(LFirst < FPair.SentCount, 'the server sent');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Sent(LFirst).Remote, LNew), 'to the new address');
  LPackets := TSupportQuicWire.Parse(FPair.Sent(LFirst).Data, TQuicSide.Client);
  CheckTrue(TSupportQuicWire.Has(LPackets[0], TQuicFrameKind.PathChallenge), 'a challenge');
  // the address left is asked too, after it (RFC 9000 9.3.3), padded
  FPair.RunFor(10000);
  LTargets := ChallengeTargets(LFrom);
  CheckTrue(System.Length(LTargets) >= 2, 'both are asked');
  CheckTrue(TConnectionPaths.SameAddress(LTargets[0], LNew), 'the new one first');
  CheckTrue(TConnectionPaths.SameAddress(LTargets[1], LOld), 'the old one next');
end;

procedure TTestQuicRebinding.TestTheFirstTransmitAfterAnAddressChangeIsTheChallengeToTheNewAddress;
var
  LNew, LOld: TQuicAddress;
  LFrom, LFirst: Int32;
  LTargets: TArray<TQuicAddress>;
  LPackets: TArray<TSupportQuicPacket>;
begin
  Establish(True, True, False);
  LOld := FPair.ClientAddress;
  LFrom := FPair.SentCount;
  LNew := Rebind(True);
  FPair.Client.Ping;
  RunToMigration;
  LFirst := LFrom;
  while (LFirst < FPair.SentCount) and (FPair.Sent(LFirst).Towards <> TQuicSide.Client) do
    Inc(LFirst);
  CheckTrue(LFirst < FPair.SentCount, 'the server sent');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Sent(LFirst).Remote, LNew), 'to the new address');
  LPackets := TSupportQuicWire.Parse(FPair.Sent(LFirst).Data, TQuicSide.Client);
  CheckTrue(TSupportQuicWire.Has(LPackets[0], TQuicFrameKind.PathChallenge), 'a challenge');
  FPair.RunFor(10000);
  LTargets := ChallengeTargets(LFrom);
  CheckTrue(System.Length(LTargets) >= 2, 'both are asked');
  CheckTrue(TConnectionPaths.SameAddress(LTargets[0], LNew), 'the new one first');
  CheckTrue(TConnectionPaths.SameAddress(LTargets[1], LOld), 'the old one next');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicRebinding);
{$ELSE}
  RegisterTest(TTestQuicRebinding.Suite);
{$ENDIF FPC}

end.
