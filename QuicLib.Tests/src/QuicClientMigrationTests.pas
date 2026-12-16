{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicClientMigrationTests;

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
  QlpQuicPacketHeader,
  QlpQuicTraceTypes,
  QlpQuicFrame,
  QlpQuicConnectionTypes,
  QlpQuicEndpointTypes,
  QlpConnectionPaths,
  QlpIQuicPaths,
  SupportQuicLinkSimulator,
  SupportQuicPair,
  SupportQuicWire,
  QuicLibTestBase;

type
  /// <summary>A client probes another local address and moves to it (RFC 9000 9), over a pair
  /// whose client host has several.</summary>
  TTestQuicClientMigration = class(TQuicLibTestCaseBase)
  strict private
  var
    FPair: TSupportQuicPair;
    // the address the client connects from, and two more, each of another IP
    FFirst, FSecond, FThird: TQuicAddress;
    // whether the client's host names no local address for its first path
    FUnnamed: Boolean;
    FAddresses: TSupportQuicAddressKind;
    function Address(AHost: Byte): TQuicAddress;
    // established, the client holding one connection ID of the server besides the first
    procedure EstablishWithOneSpare;
    function ServerAddress: TQuicAddress;
    // a 1-RTT packet of the server that gives the connection ID of ASequence
    function IdPacket(ANumber, ASequence, ARetirePriorTo: UInt64;
      const ACid, AToken: TBytes): TBytes;
    // a datagram that reads as a stateless reset with AToken
    function ResetPacket(const AToken: TBytes): TBytes;
    // the last datagram the server sent to the client's ARemote since the AFrom-th
    function LastToClient(const ARemote: TQuicAddress; AFrom: Int32): TBytes;
    // the position of the last event of AKind among those of the client; -1 for none
    function LastIndexOf(AKind: TQuicConnectionEventKind): Int32;
    procedure RunUntilEvent(AKind: TQuicConnectionEventKind);
    // runs until the client's probe timeout next fires, and gives the count it fired with
    function NextPtoCount: Int32;
    function LastEcnPhase: string;
    // frees ASetup; a pair that is connecting
    procedure Connect(ASetup: TSupportQuicSetup; AIssueIds, AServerZeroLengthCid: Boolean);
    // the same, with the handshake confirmed
    procedure Establish(ASetup: TSupportQuicSetup; AIssueIds: Boolean); overload;
    procedure Establish; overload;
    function Paths: IQuicPaths;
    function Probe(const ALocal: TQuicAddress): TQuicPathId;
    procedure CheckResult(AExpected, AActual: TQuicPathRequestResult; const AMessage: string);
    procedure CheckPhase(APath: TQuicPathId; APhase: TQuicPathPhase; const AMessage: string);
    // the last event of AKind of a side
    function LastEvent(ASide: TQuicSide; AKind: TQuicConnectionEventKind): TQuicConnectionEvent;
    // the packets the client has sent from ALocal since the AFrom-th datagram
    function SentFrom(const ALocal: TQuicAddress; AFrom: Int32): TArray<TSupportQuicPacket>;
    function DcidFrom(const ALocal: TQuicAddress; AFrom: Int32): TBytes;
    procedure CheckDataMoves(const AMessage: string);
    procedure CheckRefused(AExpected: TQuicPathRequestResult);
    // moves to the second address, the probe of it answered first or not, and looks for the
    // answer to the server's challenge of the path left
    procedure CheckOldPathAnswered(AValidatedFirst: Boolean);
  protected
    procedure TearDown; override;
  published
    procedure TestAClientNamesItsLocalFromConnect;
    procedure TestProbeValidatesWithoutMoving;
    procedure TestProbeDatagramIsPaddedTo1200;
    procedure TestALostProbeIsSentAgain;
    procedure TestAProbeIsRepeatedNoSoonerThanAnInitialTimeout;
    procedure TestAFailedProbeIsGivenUp;
    procedure TestProbingAgainValidatesAfresh;
    procedure TestEachProbeUsesAFreshCid;
    procedure TestSwitchToValidatedPathMovesData;
    procedure TestImmediateSwitchSurvivesTheOldPathGone;
    procedure TestImmediateSwitchRevertsWhenTheNewPathFails;
    procedure TestSwitchingBackBeforeValidationReturns;
    procedure TestSwitchingBackAfterValidationNeedsNoChallenge;
    procedure TestAProbeOfThePathLeftKeepsIt;
    procedure TestNoViablePathOnceThePathLeftIsAbandoned;
    procedure TestAbandonRetiresTheCid;
    procedure TestCongestionStateResetOnSwitch;
    procedure TestServerChallengeOfOldPathIsAnswered;
    procedure TestTheOldPathIsAnsweredAfterAnImmediateSwitch;
    procedure TestTheClientFollowsNoServerToAnotherPath;
    procedure TestUnknownAndCurrentPaths;
    procedure TestAtMostFourPathsAreProbed;
    procedure TestRefusedBeforeConfirmation;
    procedure TestRefusedWhenPeerDisabledMigration;
    procedure TestRefusedWithZeroLengthPeerCid;
    procedure TestRefusedWithoutSpareCid;
    procedure TestRefusedOnServer;
    procedure TestRefusedOnceClosed;
    procedure TestAClientWithNoLocalAddressProbesNoOther;
    procedure TestARefusedProbeOfThePathLeftChangesNothing;
    procedure TestAMoveRestartsThePathStateAndARevertRestoresIt;
    procedure TestAMoveOfThePortAloneKeepsThePathState;
    procedure TestTheProbeBackoffMovesWithThePath;
    procedure TestTheDroppedPathIsHeardNoMore;
    procedure TestAStatelessResetOnAProbedPathDrains;
    procedure TestTheTokenOfAnAbandonedProbeResetsNothing;
    procedure TestAProbeWhoseIdWasRetiredIsSentOnAnother;
    procedure TestAPathWithNoIdFromItsAddressWaitsForOne;
    procedure TestAReturnWithNoIdToSendOnEndsTheConnection;
    procedure TestASwitchFromAPathWithNoIdKeepsTheConnection;
    procedure TestAnIpv4LocalIsNotProbedTowardAnIpv6Server;
    procedure TestAProbeReachesAServerOfTheOtherFamilyThatItCan;
    procedure TestASecondSwitchGivesUpAnUnvalidatedPath;
    procedure TestAServerWithNoSpareIdRetiresThatOfThePathLeftForAThirdAddress;
    procedure TestThePathLeftIsNotProbedPastFour;
    procedure TestALateAnswerToAnAbandonedProbeIsIgnored;
  end;

implementation

{ TTestQuicClientMigration }

procedure TTestQuicClientMigration.TearDown;
begin
  FreeAndNil(FPair);
  FUnnamed := False;
  inherited TearDown;
end;

procedure TTestQuicClientMigration.EstablishWithOneSpare;
var
  LSetup: TSupportQuicSetup;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  LSetup.ClientTransport.WithActiveConnectionIdLimit(2);
  LSetup.WithoutPathMtu;
  Establish(LSetup, True);
end;

function TTestQuicClientMigration.ServerAddress: TQuicAddress;
begin
  Result := FFirst;
  Result.Port := TSupportQuicPair.ServerPort;
end;

function TTestQuicClientMigration.IdPacket(ANumber, ASequence, ARetirePriorTo: UInt64;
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
  Result := TSupportQuicWire.Forge(TQuicSide.Client, TQuicPacketType.OneRtt, ANumber, LFrames,
    ConcatBytes(ACid, AToken), 100);
end;

function TTestQuicClientMigration.ResetPacket(const AToken: TBytes): TBytes;
var
  LI: Int32;
begin
  Result := nil;
  SetLength(Result, 40);
  Result[0] := $40;
  for LI := 1 to 23 do
    Result[LI] := Byte(LI);
  Move(AToken[0], Result[24], 16);
end;

function TTestQuicClientMigration.LastToClient(const ARemote: TQuicAddress;
  AFrom: Int32): TBytes;
var
  LI: Int32;
begin
  Result := nil;
  for LI := AFrom to FPair.SentCount - 1 do
    if (FPair.Sent(LI).Towards = TQuicSide.Client) and
      TConnectionPaths.SameAddress(FPair.Sent(LI).Remote, ARemote) then
      Result := FPair.Sent(LI).Data;
  CheckTrue(System.Length(Result) > 0, 'a datagram of the server');
end;

function TTestQuicClientMigration.LastIndexOf(AKind: TQuicConnectionEventKind): Int32;
var
  LI: Int32;
  LEvent: TQuicConnectionEvent;
begin
  Result := -1;
  LI := 0;
  while FPair.TryEvent(TQuicSide.Client, LI, LEvent) do
  begin
    if LEvent.Kind = AKind then
      Result := LI;
    Inc(LI);
  end;
end;

procedure TTestQuicClientMigration.RunUntilEvent(AKind: TQuicConnectionEventKind);
var
  LSteps: Int32;
begin
  LSteps := 0;
  while (FPair.EventCount(TQuicSide.Client, AKind) = 0) and (LSteps < 1000) do
  begin
    CheckTrue(FPair.Step, 'something is due');
    Inc(LSteps);
  end;
  CheckTrue(FPair.EventCount(TQuicSide.Client, AKind) > 0, 'the event comes');
end;

function TTestQuicClientMigration.NextPtoCount: Int32;
var
  LI, LFrom, LSteps: Int32;
begin
  LFrom := FPair.Recorder(TQuicSide.Client).Count(TQuicTraceEventKind.MetricsUpdated);
  for LSteps := 1 to 1000 do
  begin
    CheckTrue(FPair.Step, 'something is due');
    for LI := LFrom to
      FPair.Recorder(TQuicSide.Client).Count(TQuicTraceEventKind.MetricsUpdated) - 1 do
    begin
      Result := FPair.Recorder(TQuicSide.Client).Event(TQuicTraceEventKind.MetricsUpdated,
        LI).Metrics.PtoCount;
      if Result > 0 then
        Exit;
    end;
  end;
  Result := 0;
  Fail('no probe timeout');
end;

function TTestQuicClientMigration.LastEcnPhase: string;
var
  LCount: Int32;
begin
  LCount := FPair.Recorder(TQuicSide.Client).Count(TQuicTraceEventKind.EcnStateChanged);
  CheckTrue(LCount > 0, 'ECN was traced');
  Result := TSupportQuicTraceRecorder.DetailOf(
    FPair.Recorder(TQuicSide.Client).Event(TQuicTraceEventKind.EcnStateChanged, LCount - 1));
end;

function TTestQuicClientMigration.Address(AHost: Byte): TQuicAddress;
begin
  Result := FFirst;
  Result.Octets[3] := AHost;
end;

procedure TTestQuicClientMigration.Connect(ASetup: TSupportQuicSetup;
  AIssueIds, AServerZeroLengthCid: Boolean);
begin
  FreeAndNil(FPair);
  try
    ASetup.ClientTransport.WithMaxIdleTimeoutMs(600000);
    ASetup.ServerTransport.WithMaxIdleTimeoutMs(600000);
    FPair := ASetup.NewPair;
  finally
    ASetup.Free;
  end;
  FPair.IssueConnectionIds := AIssueIds;
  FPair.ServerZeroLengthCid := AServerZeroLengthCid;
  FPair.UseAddresses(FAddresses);
  FFirst := FPair.ClientAddress;
  FSecond := Address(2);
  FThird := Address(3);
  if not FUnnamed then
    FPair.ClientLocal := FFirst;
  FPair.AddClientAddress(FSecond);
  FPair.AddClientAddress(FThird);
  FPair.Connect;
end;

procedure TTestQuicClientMigration.Establish(ASetup: TSupportQuicSetup; AIssueIds: Boolean);
begin
  Connect(ASetup, AIssueIds, False);
  CheckTrue(FPair.Handshake(5000000), 'the handshake completes');
  FPair.RunFor(1000000);
end;

procedure TTestQuicClientMigration.Establish;
begin
  Establish(TSupportQuicSetup.CreateMock, True);
end;

function TTestQuicClientMigration.Paths: IQuicPaths;
begin
  Result := FPair.Client.Paths;
end;

function TTestQuicClientMigration.Probe(const ALocal: TQuicAddress): TQuicPathId;
begin
  CheckResult(TQuicPathRequestResult.Started, Paths.Probe(FPair.Clock.Now, ALocal, Result),
    'the probe starts');
end;

procedure TTestQuicClientMigration.CheckResult(AExpected, AActual: TQuicPathRequestResult;
  const AMessage: string);
begin
  CheckEquals(Ord(AExpected), Ord(AActual), AMessage);
end;

procedure TTestQuicClientMigration.CheckPhase(APath: TQuicPathId; APhase: TQuicPathPhase;
  const AMessage: string);
var
  LInfo: TQuicPathInfo;
begin
  CheckTrue(Paths.TryGetInfo(APath, LInfo), AMessage);
  CheckEquals(Ord(APhase), Ord(LInfo.Phase), AMessage);
end;

function TTestQuicClientMigration.LastEvent(ASide: TQuicSide;
  AKind: TQuicConnectionEventKind): TQuicConnectionEvent;
var
  LI: Int32;
  LEvent: TQuicConnectionEvent;
  LFound: Boolean;
begin
  Result := Default(TQuicConnectionEvent);
  LFound := False;
  LI := 0;
  while FPair.TryEvent(ASide, LI, LEvent) do
  begin
    if LEvent.Kind = AKind then
    begin
      Result := LEvent;
      LFound := True;
    end;
    Inc(LI);
  end;
  CheckTrue(LFound, 'the event was raised');
end;

function TTestQuicClientMigration.SentFrom(const ALocal: TQuicAddress;
  AFrom: Int32): TArray<TSupportQuicPacket>;
var
  LI, LJ: Int32;
  LPackets: TArray<TSupportQuicPacket>;
begin
  Result := nil;
  for LI := AFrom to FPair.SentCount - 1 do
    if (FPair.Sent(LI).Towards = TQuicSide.Server) and
      TConnectionPaths.SameAddress(FPair.Sent(LI).Local, ALocal) then
    begin
      LPackets := TSupportQuicWire.Parse(FPair.Sent(LI).Data, TQuicSide.Server);
      for LJ := 0 to System.Length(LPackets) - 1 do
      begin
        SetLength(Result, System.Length(Result) + 1);
        Result[High(Result)] := LPackets[LJ];
      end;
    end;
end;

function TTestQuicClientMigration.DcidFrom(const ALocal: TQuicAddress; AFrom: Int32): TBytes;
var
  LPackets: TArray<TSupportQuicPacket>;
begin
  LPackets := SentFrom(ALocal, AFrom);
  CheckTrue(System.Length(LPackets) > 0, 'a packet was sent from the address');
  Result := LPackets[High(LPackets)].Dcid;
end;

procedure TTestQuicClientMigration.CheckDataMoves(const AMessage: string);
begin
  CheckTrue(FPair.Transfer(TQuicSide.Client, TSupportQuicPair.Pattern(20000, 7), 20000000),
    AMessage + ': to the server');
  CheckTrue(FPair.Transfer(TQuicSide.Server, TSupportQuicPair.Pattern(20000, 9), 20000000),
    AMessage + ': to the client');
end;

procedure TTestQuicClientMigration.TestAClientNamesItsLocalFromConnect;
var
  LInfo: TQuicPathInfo;
begin
  Connect(TSupportQuicSetup.CreateMock, True, False);
  CheckTrue(Paths.TryGetInfo(Paths.Current, LInfo), 'the first path');
  CheckTrue(TConnectionPaths.SameAddress(LInfo.Local, FFirst), 'named at once');
  FPair.Flush;
  CheckTrue(TConnectionPaths.SameAddress(FPair.Sent(0).Local, FFirst),
    'and on the first datagram');
end;

procedure TTestQuicClientMigration.TestProbeValidatesWithoutMoving;
var
  LFirst, LPath: TQuicPathId;
  LEvent: TQuicConnectionEvent;
  LInfo: TQuicPathInfo;
begin
  Establish;
  LFirst := Paths.Current;
  LPath := Probe(FSecond);
  CheckPhase(LPath, TQuicPathPhase.Probing, 'before the answer');
  FPair.RunFor(1000000);
  CheckPhase(LPath, TQuicPathPhase.Validated, 'after the answer');
  CheckEqualsUInt64(LFirst, Paths.Current, 'the connection has not moved');
  CheckEquals(2, Paths.Count, 'two paths');
  CheckEqualsUInt64(LFirst, Paths.IdAt(0), 'the current one first');
  CheckEqualsUInt64(LPath, Paths.IdAt(1), 'then the probed one');
  CheckTrue(Paths.TryGetInfo(LPath, LInfo), 'the probed path');
  CheckEqualsUInt64(LPath, LInfo.Id, 'the info names its path');
  CheckTrue(TConnectionPaths.SameAddress(LInfo.Local, FSecond), 'from the second address');
  CheckEquals(1200, LInfo.MaxUdpPayloadSize, 'at the minimum size');
  LEvent := LastEvent(TQuicSide.Client, TQuicConnectionEventKind.PathValidated);
  CheckEqualsUInt64(LPath, LEvent.PathId, 'the event names the path');
  CheckTrue(TConnectionPaths.SameAddress(LEvent.Local, FSecond), 'and its local address');
  CheckEquals(Int32(TSupportQuicPair.ServerPort), Int32(LEvent.Remote.Port),
    'and its remote one');
  CheckEquals(0, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'a probe moves no server');
  CheckDataMoves('after the probe');
end;

procedure TTestQuicClientMigration.TestProbeDatagramIsPaddedTo1200;
var
  LI, LJ, LK, LFrom, LCount: Int32;
  LPackets: TArray<TSupportQuicPacket>;
  LChallenged: Boolean;
begin
  Establish;
  LFrom := FPair.SentCount;
  Probe(FSecond);
  FPair.Flush;
  LCount := 0;
  LChallenged := False;
  for LI := LFrom to FPair.SentCount - 1 do
    if TConnectionPaths.SameAddress(FPair.Sent(LI).Local, FSecond) then
    begin
      Inc(LCount);
      CheckEquals(1200, System.Length(FPair.Sent(LI).Data), 'padded (RFC 9000 8.2.1)');
      LPackets := TSupportQuicWire.Parse(FPair.Sent(LI).Data, TQuicSide.Server);
      for LJ := 0 to System.Length(LPackets) - 1 do
      begin
        LChallenged := LChallenged or
          TSupportQuicWire.Has(LPackets[LJ], TQuicFrameKind.PathChallenge);
        for LK := 0 to System.Length(LPackets[LJ].Frames) - 1 do
          CheckTrue(LPackets[LJ].Frames[LK].Kind in [TQuicFrameKind.Padding,
            TQuicFrameKind.PathChallenge], 'probing frames only (RFC 9000 9.1)');
      end;
    end;
  CheckEquals(1, LCount, 'one datagram at first');
  CheckTrue(LChallenged, 'with a challenge');
end;

procedure TTestQuicClientMigration.TestALostProbeIsSentAgain;
var
  LPath: TQuicPathId;
begin
  Establish;
  FPair.Link.Block(TQuicSide.Server, True);
  LPath := Probe(FSecond);
  FPair.RunFor(1000);
  FPair.Link.Block(TQuicSide.Server, False);
  FPair.RunFor(2000000);
  CheckPhase(LPath, TQuicPathPhase.Validated, 'a later challenge got through');
end;

procedure TTestQuicClientMigration.TestAProbeIsRepeatedNoSoonerThanAnInitialTimeout;
var
  LFrom: Int32;

  function Challenges: Int32;
  var
    LI, LJ: Int32;
    LPackets: TArray<TSupportQuicPacket>;
  begin
    Result := 0;
    for LI := LFrom to FPair.SentCount - 1 do
      if TConnectionPaths.SameAddress(FPair.Sent(LI).Local, FSecond) then
      begin
        LPackets := TSupportQuicWire.Parse(FPair.Sent(LI).Data, TQuicSide.Server);
        for LJ := 0 to System.Length(LPackets) - 1 do
          if TSupportQuicWire.Has(LPackets[LJ], TQuicFrameKind.PathChallenge) then
            Inc(Result);
      end;
  end;

begin
  Establish;
  // nothing reaches the server
  FPair.Link.Block(TQuicSide.Server, True);
  LFrom := FPair.SentCount;
  Probe(FSecond);
  // the link has a short round trip, but a probed path has no estimate: the retry waits for the
  // probe timeout of a new connection, about a second (RFC 9000 8.2.1, RFC 9002 6.2.2)
  FPair.RunFor(800000);
  CheckEquals(1, Challenges, 'one challenge so far');
  FPair.RunFor(600000);
  CheckTrue(Challenges >= 2, 'and a second after that');
end;

procedure TTestQuicClientMigration.TestAFailedProbeIsGivenUp;
var
  LFirst, LPath: TQuicPathId;
  LInfo: TQuicPathInfo;
  LEvent: TQuicConnectionEvent;
begin
  Establish;
  LFirst := Paths.Current;
  FPair.CutClientAddress(FSecond);
  LPath := Probe(FSecond);
  FPair.RunFor(10000000);
  LEvent := LastEvent(TQuicSide.Client, TQuicConnectionEventKind.PathValidationFailed);
  CheckEqualsUInt64(LPath, LEvent.PathId, 'the event names the path');
  CheckTrue(TConnectionPaths.SameAddress(LEvent.Local, FSecond), 'and its local address');
  CheckFalse(Paths.TryGetInfo(LPath, LInfo), 'the path is given up');
  CheckEquals(1, Paths.Count, 'the current path is left');
  CheckEqualsUInt64(LFirst, Paths.Current, 'unmoved');
  CheckEquals(1, FPair.EndpointEventCount(TQuicSide.Server,
    TQuicEndpointEventKind.RetireConnectionId), 'its connection ID is retired');
  CheckDataMoves('after the failure');
end;

procedure TTestQuicClientMigration.TestProbingAgainValidatesAfresh;
var
  LPath, LAgain: TQuicPathId;
begin
  Establish;
  LPath := Probe(FSecond);
  LAgain := Probe(FSecond);
  CheckEqualsUInt64(LPath, LAgain, 'the path that is being validated');
  FPair.RunFor(1000000);
  LAgain := Probe(FSecond);
  CheckEqualsUInt64(LPath, LAgain, 'the same path');
  CheckPhase(LPath, TQuicPathPhase.Probing, 'validated afresh');
  FPair.RunFor(1000000);
  CheckPhase(LPath, TQuicPathPhase.Validated, 'and answered again');
  CheckEquals(2, FPair.EventCount(TQuicSide.Client, TQuicConnectionEventKind.PathValidated),
    'each validation is reported');
end;

procedure TTestQuicClientMigration.TestEachProbeUsesAFreshCid;
var
  LFrom: Int32;
  LFirst, LSecond, LThird: TBytes;
begin
  Establish;
  LFrom := FPair.SentCount;
  FPair.Client.Ping;
  Probe(FSecond);
  Probe(FThird);
  FPair.RunFor(1000000);
  LFirst := DcidFrom(FFirst, LFrom);
  LSecond := DcidFrom(FSecond, LFrom);
  LThird := DcidFrom(FThird, LFrom);
  CheckFalse(SameBytes(LFirst, LSecond), 'the second path (RFC 9000 9.5)');
  CheckFalse(SameBytes(LFirst, LThird), 'the third path');
  CheckFalse(SameBytes(LSecond, LThird), 'each its own');
end;

procedure TTestQuicClientMigration.TestSwitchToValidatedPathMovesData;
var
  LFirst, LPath: TQuicPathId;
  LFrom, LSince: Int32;
  LBefore: TBytes;
  LEvent: TQuicConnectionEvent;
  LInfo: TQuicPathInfo;
  LSetup: TSupportQuicSetup;
  LFrame: TQuicFrame;
begin
  // no probe for a larger size, which would take the server along by itself
  LSetup := TSupportQuicSetup.CreateMock;
  LSetup.WithoutPathMtu;
  Establish(LSetup, True);
  LFrom := FPair.SentCount;
  CheckDataMoves('before the move');
  LBefore := DcidFrom(FFirst, LFrom);
  LFirst := Paths.Current;
  LPath := Probe(FSecond);
  FPair.RunFor(1000000);
  LFrom := FPair.SentCount;
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LPath), 'moves');
  CheckEqualsUInt64(LPath, Paths.Current, 'at once');
  CheckPhase(LPath, TQuicPathPhase.Current, 'the new path');
  CheckPhase(LFirst, TQuicPathPhase.Validated, 'the path left is held a while');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Client.Info.Local, FSecond),
    'Info.Local follows the switch');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Client.Info.Remote, ServerAddress),
    'Info.Remote is the server');
  LEvent := LastEvent(TQuicSide.Client, TQuicConnectionEventKind.PathSwitched);
  CheckEqualsUInt64(LPath, LEvent.PathId, 'the event names the path');
  CheckTrue(TConnectionPaths.SameAddress(LEvent.Local, FSecond), 'and its local address');
  FPair.RunFor(100000);
  LEvent := LastEvent(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated);
  CheckTrue(TConnectionPaths.SameAddress(LEvent.Remote, FSecond),
    'the server follows without data to send');
  LSince := FPair.SentCount;
  CheckDataMoves('after the move');
  CheckFalse(SameBytes(LBefore, DcidFrom(FSecond, LFrom)), 'another connection ID');
  CheckFalse(TSupportQuicWire.TryFind(SentFrom(FFirst, LSince), TQuicPacketType.OneRtt,
    TQuicFrameKind.Stream, LFrame), 'no data from the address left');
  FPair.RunFor(10000000);
  CheckFalse(Paths.TryGetInfo(LFirst, LInfo), 'the path left is given up in the end');
  CheckEquals(1, Paths.Count, 'one path');
  CheckEquals(0, FPair.EventCount(TQuicSide.Client,
    TQuicConnectionEventKind.PathValidationFailed), 'no failure');
  CheckEquals(0, FPair.EventCount(TQuicSide.Client, TQuicConnectionEventKind.PeerMigrated),
    'a client is told of its own move only');
end;

procedure TTestQuicClientMigration.TestImmediateSwitchSurvivesTheOldPathGone;
var
  LPath: TQuicPathId;
  LInfo: TQuicPathInfo;
begin
  Establish;
  FPair.CutClientAddress(FFirst);
  LPath := Probe(FSecond);
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LPath), 'moves');
  CheckTrue(Paths.TryGetInfo(LPath, LInfo), 'the path');
  CheckFalse(LInfo.Validated, 'not validated yet');
  CheckDataMoves('on the new path');
  FPair.RunFor(10000000);
  CheckEqualsUInt64(LPath, Paths.Current, 'it stays there');
  CheckEqualsUInt64(LPath,
    LastEvent(TQuicSide.Client, TQuicConnectionEventKind.PathValidated).PathId,
    'and the path is validated');
  CheckTrue(Paths.TryGetInfo(LPath, LInfo), 'the path');
  CheckTrue(LInfo.Validated, 'and its information says so');
  CheckEquals(0, FPair.EventCount(TQuicSide.Client,
    TQuicConnectionEventKind.PathValidationFailed), 'no failure');
  CheckEquals(1, Paths.Count, 'the path left is given up');
  CheckDataMoves('later');
end;

procedure TTestQuicClientMigration.TestImmediateSwitchRevertsWhenTheNewPathFails;
var
  LFirst, LPath: TQuicPathId;
  LInfo: TQuicPathInfo;
  LEvent: TQuicConnectionEvent;
begin
  Establish;
  LFirst := Paths.Current;
  FPair.CutClientAddress(FSecond);
  LPath := Probe(FSecond);
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LPath), 'moves');
  FPair.RunFor(10000000);
  LEvent := LastEvent(TQuicSide.Client, TQuicConnectionEventKind.PathValidationFailed);
  CheckEqualsUInt64(LPath, LEvent.PathId, 'the event names the path that failed');
  CheckTrue(TConnectionPaths.SameAddress(LEvent.Local, FSecond), 'and its local address');
  CheckEqualsUInt64(LFirst, Paths.Current, 'back on the first');
  CheckFalse(Paths.TryGetInfo(LPath, LInfo), 'the failed path is given up');
  CheckEquals(1, Paths.Count, 'one path');
  CheckEquals(2, FPair.EventCount(TQuicSide.Client, TQuicConnectionEventKind.PathSwitched),
    'the move and the return');
  CheckEqualsUInt64(LFirst,
    LastEvent(TQuicSide.Client, TQuicConnectionEventKind.PathSwitched).PathId,
    'the return names the path returned to');
  CheckTrue(LastIndexOf(TQuicConnectionEventKind.PathSwitched) >
    LastIndexOf(TQuicConnectionEventKind.PathValidationFailed), 'after the failure');
  CheckDataMoves('on the first path again');
end;

procedure TTestQuicClientMigration.TestSwitchingBackBeforeValidationReturns;
var
  LFirst, LPath, LId: TQuicPathId;
begin
  Establish;
  LFirst := Paths.Current;
  FPair.CutClientAddress(FSecond);
  LPath := Probe(FSecond);
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LPath), 'moves');
  CheckResult(TQuicPathRequestResult.AlreadyCurrent,
    Paths.Probe(FPair.Clock.Now, FFirst, LId), 'the path to return to is not probed');
  CheckEqualsUInt64(LFirst, LId, 'and is named');
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LFirst),
    'back again');
  CheckEqualsUInt64(LFirst, Paths.Current, 'on the first');
  CheckEquals(1, Paths.Count, 'a path that was not validated is not kept');
  CheckEquals(2, FPair.EventCount(TQuicSide.Client, TQuicConnectionEventKind.PathSwitched),
    'both moves are reported');
  CheckDataMoves('on the first path');
  FPair.RunFor(10000000);
  CheckEquals(0, FPair.EventCount(TQuicSide.Client,
    TQuicConnectionEventKind.PathValidationFailed), 'nothing is left to fail');
end;

procedure TTestQuicClientMigration.TestSwitchingBackAfterValidationNeedsNoChallenge;
var
  LFirst, LPath: TQuicPathId;
  LFrom, LI: Int32;
  LPackets: TArray<TSupportQuicPacket>;
begin
  Establish;
  LFirst := Paths.Current;
  LPath := Probe(FSecond);
  FPair.RunFor(1000000);
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LPath), 'moves');
  FPair.RunFor(10000);
  LFrom := FPair.SentCount;
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LFirst), 'back');
  CheckEqualsUInt64(LFirst, Paths.Current, 'on the first');
  CheckPhase(LPath, TQuicPathPhase.Validated, 'the path left is held');
  FPair.RunFor(100000);
  LPackets := SentFrom(FFirst, LFrom);
  CheckTrue(System.Length(LPackets) > 0, 'packets on the first path');
  for LI := 0 to System.Length(LPackets) - 1 do
    CheckFalse(TSupportQuicWire.Has(LPackets[LI], TQuicFrameKind.PathChallenge),
      'a validated path is not challenged');
  CheckDataMoves('on the first path');
end;

procedure TTestQuicClientMigration.TestAProbeOfThePathLeftKeepsIt;
var
  LFirst, LPath, LId: TQuicPathId;
begin
  Establish;
  LFirst := Paths.Current;
  LPath := Probe(FSecond);
  FPair.RunFor(1000000);
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LPath), 'moves');
  LId := Probe(FFirst);
  CheckEqualsUInt64(LFirst, LId, 'the path left');
  FPair.RunFor(10000000);
  CheckPhase(LFirst, TQuicPathPhase.Validated, 'kept, and validated anew');
  CheckEquals(2, Paths.Count, 'both paths');
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LFirst), 'back');
  CheckDataMoves('on the first path');
end;

procedure TTestQuicClientMigration.TestNoViablePathOnceThePathLeftIsAbandoned;
var
  LFirst, LPath: TQuicPathId;
begin
  Establish;
  LFirst := Paths.Current;
  FPair.CutClientAddress(FSecond);
  LPath := Probe(FSecond);
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LPath), 'moves');
  CheckResult(TQuicPathRequestResult.Started, Paths.Abandon(FPair.Clock.Now, LFirst),
    'gives up the path left');
  CheckEquals(1, Paths.Count, 'one path');
  FPair.RunFor(10000000);
  CheckEquals(Ord(TQuicConnectionErrorKind.NoViablePath),
    Ord(FPair.LostError(TQuicSide.Client).Kind), 'nothing to return to (RFC 9000 9.3.2)');
end;

procedure TTestQuicClientMigration.TestAbandonRetiresTheCid;
var
  LPath: TQuicPathId;
  LInfo: TQuicPathInfo;
begin
  Establish;
  LPath := Probe(FSecond);
  FPair.RunFor(1000000);
  CheckResult(TQuicPathRequestResult.Started, Paths.Abandon(FPair.Clock.Now, LPath), 'given up');
  CheckFalse(Paths.TryGetInfo(LPath, LInfo), 'no such path');
  CheckEquals(1, Paths.Count, 'one path');
  FPair.RunFor(1000000);
  CheckEquals(1, FPair.EndpointEventCount(TQuicSide.Server,
    TQuicEndpointEventKind.RetireConnectionId), 'its connection ID is retired');
  CheckResult(TQuicPathRequestResult.UnknownPath, Paths.Abandon(FPair.Clock.Now, LPath),
    'once only');
end;

procedure TTestQuicClientMigration.TestCongestionStateResetOnSwitch;
var
  LSetup: TSupportQuicSetup;
  LPath: TQuicPathId;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  LSetup.WithoutPathMtu;
  Establish(LSetup, True);
  CheckTrue(FPair.Transfer(TQuicSide.Client, TSupportQuicPair.Pattern(400000, 1), 20000000),
    'a transfer');
  FPair.RunFor(1000000);
  CheckTrue(FPair.Client.Info.CongestionWindow > 24000, 'the window grew');
  LPath := Probe(FSecond);
  FPair.RunFor(1000000);
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LPath), 'moves');
  CheckEqualsInt64(12000, FPair.Client.Info.CongestionWindow,
    'the initial window of the new path (RFC 9000 9.4)');
end;

procedure TTestQuicClientMigration.CheckOldPathAnswered(AValidatedFirst: Boolean);
var
  LPath: TQuicPathId;
  LFrom, LI: Int32;
  LPackets: TArray<TSupportQuicPacket>;
  LAnswered: Boolean;
begin
  Establish;
  LPath := Probe(FSecond);
  if AValidatedFirst then
    FPair.RunFor(1000000);
  LFrom := FPair.SentCount;
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LPath), 'moves');
  FPair.RunFor(200000);
  LPackets := SentFrom(FFirst, LFrom);
  LAnswered := False;
  for LI := 0 to System.Length(LPackets) - 1 do
    LAnswered := LAnswered or
      TSupportQuicWire.Has(LPackets[LI], TQuicFrameKind.PathResponse);
  CheckTrue(LAnswered, 'answered from the address it was sent to (RFC 9000 9.3.3)');
end;

procedure TTestQuicClientMigration.TestServerChallengeOfOldPathIsAnswered;
begin
  CheckOldPathAnswered(True);
end;

procedure TTestQuicClientMigration.TestTheOldPathIsAnsweredAfterAnImmediateSwitch;
begin
  CheckOldPathAnswered(False);
end;

procedure TTestQuicClientMigration.TestTheClientFollowsNoServerToAnotherPath;
var
  LFirst, LPath: TQuicPathId;
  LI, LFrom: Int32;
  LServer: TQuicAddress;
  LPacket: TBytes;
begin
  Establish;
  LFirst := Paths.Current;
  LPath := Probe(FSecond);
  FPair.RunFor(1000000);
  // a packet of the server that the client has not read
  FPair.Link.Block(TQuicSide.Client, True);
  LFrom := FPair.SentCount;
  FPair.Server.Ping;
  FPair.RunFor(5000);
  FPair.Link.Block(TQuicSide.Client, False);
  LPacket := nil;
  for LI := FPair.SentCount - 1 downto LFrom do
    if FPair.Sent(LI).Towards = TQuicSide.Client then
      LPacket := FPair.Sent(LI).Data;
  CheckTrue(System.Length(LPacket) > 0, 'a packet of the server');
  LServer := FFirst;
  LServer.Port := TSupportQuicPair.ServerPort;
  FPair.InjectOn(TQuicSide.Client, FSecond, LServer, LPacket);
  CheckEqualsUInt64(LFirst, Paths.Current, 'only the application moves a client');
  CheckPhase(LPath, TQuicPathPhase.Validated, 'the probed path stays one');
  CheckEquals(0, FPair.EventCount(TQuicSide.Client, TQuicConnectionEventKind.PathSwitched),
    'no move');
end;

procedure TTestQuicClientMigration.TestUnknownAndCurrentPaths;
var
  LFirst, LId: TQuicPathId;
  LInfo: TQuicPathInfo;
  LAddress: TQuicAddress;
  LI: Int32;
  LRaised: Boolean;
begin
  Establish;
  LFirst := Paths.Current;
  CheckResult(TQuicPathRequestResult.UnknownPath, Paths.Switch(FPair.Clock.Now, 999),
    'no path to move to');
  CheckResult(TQuicPathRequestResult.UnknownPath, Paths.Abandon(FPair.Clock.Now, 999),
    'no path to abandon');
  CheckResult(TQuicPathRequestResult.AlreadyCurrent, Paths.Switch(FPair.Clock.Now, LFirst),
    'there already');
  CheckResult(TQuicPathRequestResult.AlreadyCurrent, Paths.Abandon(FPair.Clock.Now, LFirst),
    'the current path is not abandoned');
  CheckResult(TQuicPathRequestResult.AlreadyCurrent,
    Paths.Probe(FPair.Clock.Now, FFirst, LId), 'the current path is not probed');
  CheckEqualsUInt64(LFirst, LId, 'and is named');
  CheckFalse(Paths.TryGetInfo(999, LInfo), 'no such path');
  LAddress := Default(TQuicAddress);
  for LI := 0 to 1 do
  begin
    LRaised := False;
    try
      case LI of
        0:
          Paths.Probe(FPair.Clock.Now, LAddress, LId);
        1:
          Paths.IdAt(1);
      end;
    except
      on EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, 'an argument out of range raises');
  end;
end;

procedure TTestQuicClientMigration.TestAtMostFourPathsAreProbed;
var
  LSetup: TSupportQuicSetup;
  LId: TQuicPathId;
  LI: Int32;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  LSetup.ClientTransport.WithActiveConnectionIdLimit(8);
  Establish(LSetup, True);
  for LI := 2 to 5 do
    Probe(Address(LI));
  CheckResult(TQuicPathRequestResult.TooManyPaths,
    Paths.Probe(FPair.Clock.Now, Address(6), LId), 'a fifth');
  CheckEquals(5, Paths.Count, 'the current path and four');
end;

procedure TTestQuicClientMigration.CheckRefused(AExpected: TQuicPathRequestResult);
var
  LId: TQuicPathId;
begin
  CheckResult(AExpected, Paths.Probe(FPair.Clock.Now, FSecond, LId), 'refused');
  CheckEquals(1, Paths.Count, 'no path was opened');
end;

procedure TTestQuicClientMigration.TestRefusedBeforeConfirmation;
begin
  Connect(TSupportQuicSetup.CreateMock, True, False);
  CheckRefused(TQuicPathRequestResult.HandshakeNotConfirmed);
end;

procedure TTestQuicClientMigration.TestRefusedWhenPeerDisabledMigration;
var
  LSetup: TSupportQuicSetup;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  LSetup.ServerMigration := False;
  Establish(LSetup, True);
  CheckRefused(TQuicPathRequestResult.MigrationDisabledByPeer);
end;

procedure TTestQuicClientMigration.TestRefusedWithZeroLengthPeerCid;
begin
  Connect(TSupportQuicSetup.CreateMock, True, True);
  CheckTrue(FPair.Handshake(5000000), 'the handshake completes');
  CheckRefused(TQuicPathRequestResult.PeerUsesZeroLengthCid);
end;

procedure TTestQuicClientMigration.TestRefusedWithoutSpareCid;
begin
  Establish(TSupportQuicSetup.CreateMock, False);
  CheckRefused(TQuicPathRequestResult.NoConnectionId);
end;

procedure TTestQuicClientMigration.TestRefusedOnServer;
var
  LPaths: IQuicPaths;
  LId: TQuicPathId;
  LNone: TQuicAddress;
begin
  LNone := Default(TQuicAddress);
  Establish;
  LPaths := FPair.Server.Paths;
  CheckResult(TQuicPathRequestResult.NotClient,
    LPaths.Probe(FPair.Clock.Now, FSecond, LId), 'no probe');
  CheckResult(TQuicPathRequestResult.NotClient,
    LPaths.Probe(FPair.Clock.Now, LNone, LId),
    'whatever address it is asked for');
  CheckResult(TQuicPathRequestResult.NotClient,
    LPaths.Switch(FPair.Clock.Now, LPaths.Current), 'no switch');
  CheckResult(TQuicPathRequestResult.NotClient,
    LPaths.Abandon(FPair.Clock.Now, LPaths.Current), 'no abandon');
  CheckEquals(1, LPaths.Count, 'a server has its path all the same');
end;

procedure TTestQuicClientMigration.TestRefusedOnceClosed;
begin
  Establish;
  FPair.Client.Close(FPair.Clock.Now, 0, nil);
  CheckRefused(TQuicPathRequestResult.Closed);
end;

procedure TTestQuicClientMigration.TestAClientWithNoLocalAddressProbesNoOther;
var
  LInfo: TQuicPathInfo;
begin
  FUnnamed := True;
  Establish;
  CheckRefused(TQuicPathRequestResult.LocalAddressUnknown);
  FPair.RunFor(1000000);
  CheckTrue(Paths.TryGetInfo(Paths.Current, LInfo), 'the path');
  CheckTrue(LInfo.Local.Family = TQuicAddressFamily.None, 'still unnamed');
  CheckDataMoves('on the one path');
end;

procedure TTestQuicClientMigration.TestARefusedProbeOfThePathLeftChangesNothing;
var
  LFirst, LPath, LId: TQuicPathId;
  LInfo: TQuicPathInfo;
begin
  EstablishWithOneSpare;
  LFirst := Paths.Current;
  LPath := Probe(FSecond);
  FPair.RunFor(1000000);
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LPath), 'moves');
  FPair.RunFor(10000);
  // the server takes back the ID of the path left, and gives no other. The client's
  // acknowledgment of a packet the server never sent must not reach it
  FPair.Link.Block(TQuicSide.Server, True);
  FPair.InjectOn(TQuicSide.Client, FSecond, ServerAddress, IdPacket(5000, 1, 1,
    FPair.IssuedCid(TQuicSide.Server, 1), FPair.IssuedToken(TQuicSide.Server, 1)));
  CheckResult(TQuicPathRequestResult.NoConnectionId,
    Paths.Probe(FPair.Clock.Now, FFirst, LId), 'no ID to probe it on');
  CheckEquals(2, Paths.Count, 'as it was');
  // still the path left, which goes in its time; a probed path would be kept
  FPair.RunFor(10000000);
  CheckFalse(Paths.TryGetInfo(LFirst, LInfo), 'the path left is given up');
end;

procedure TTestQuicClientMigration.TestAMoveRestartsThePathStateAndARevertRestoresIt;
var
  LPath: TQuicPathId;
  LWindow: Int64;
  LRtt: TQuicDuration;
  LSize: Int32;
begin
  Connect(TSupportQuicSetup.CreateMock, True, False);
  // a link that keeps the codepoints, for ECN to be validated on
  FPair.Link.EcnMode := TSupportQuicEcnMode.Pass;
  CheckTrue(FPair.Handshake(5000000), 'the handshake completes');
  CheckTrue(FPair.Transfer(TQuicSide.Client, TSupportQuicPair.Pattern(400000, 1), 20000000),
    'a transfer');
  FPair.RunFor(1000000);
  LWindow := FPair.Client.Info.CongestionWindow;
  LRtt := FPair.Client.Info.SmoothedRtt;
  LSize := FPair.Client.Info.MaxUdpPayloadSize;
  CheckTrue(LWindow > 24000, 'the window grew');
  CheckTrue(LSize > 1200, 'a larger size was found');
  CheckTrue(LRtt < 333000, 'the estimate is of the link');
  CheckEquals('capable', LastEcnPhase, 'ECN');
  FPair.CutClientAddress(FSecond);
  LPath := Probe(FSecond);
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LPath), 'moves');
  CheckEqualsInt64(333000, FPair.Client.Info.SmoothedRtt, 'the initial estimate');
  CheckEquals(1200, FPair.Client.Info.MaxUdpPayloadSize, 'the minimum size');
  CheckEquals('testing', LastEcnPhase, 'ECN is tried again');
  RunUntilEvent(TQuicConnectionEventKind.PathValidationFailed);
  CheckEqualsInt64(LWindow, FPair.Client.Info.CongestionWindow, 'the window of the path');
  CheckEqualsInt64(LRtt, FPair.Client.Info.SmoothedRtt, 'its estimate');
  CheckEquals(LSize, FPair.Client.Info.MaxUdpPayloadSize, 'its size');
  // ECN is not taken over: the path is tested again (RFC 9000 13.4.2.2)
  CheckEquals('testing', LastEcnPhase, 'ECN is tried again on the path returned to');
  CheckTrue(FPair.Transfer(TQuicSide.Client, TSupportQuicPair.Pattern(20000, 2), 20000000),
    'another transfer');
  // the acknowledgments of it arrive
  FPair.RunFor(1000000);
  CheckEquals('capable', LastEcnPhase, 'and validates');
end;

procedure TTestQuicClientMigration.TestAMoveOfThePortAloneKeepsThePathState;
var
  LOther: TQuicAddress;
  LPath: TQuicPathId;
  LWindow: Int64;
  LRtt: TQuicDuration;
  LSize: Int32;
begin
  Establish;
  LOther := FFirst;
  LOther.Port := LOther.Port + 1;
  FPair.AddClientAddress(LOther);
  CheckTrue(FPair.Transfer(TQuicSide.Client, TSupportQuicPair.Pattern(400000, 1), 20000000),
    'a transfer');
  FPair.RunFor(1000000);
  LPath := Probe(LOther);
  FPair.RunFor(1000000);
  LWindow := FPair.Client.Info.CongestionWindow;
  LRtt := FPair.Client.Info.SmoothedRtt;
  LSize := FPair.Client.Info.MaxUdpPayloadSize;
  CheckTrue(LWindow > 24000, 'the window grew');
  CheckTrue(LSize > 1200, 'a larger size was found');
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LPath), 'moves');
  CheckEqualsInt64(LWindow, FPair.Client.Info.CongestionWindow, 'the window (RFC 9000 9.4)');
  CheckEqualsInt64(LRtt, FPair.Client.Info.SmoothedRtt, 'the estimate');
  CheckEquals(LSize, FPair.Client.Info.MaxUdpPayloadSize, 'the size');
end;

procedure TTestQuicClientMigration.TestTheProbeBackoffMovesWithThePath;
var
  LSetup: TSupportQuicSetup;
  LPath: TQuicPathId;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  LSetup.WithoutPathMtu;
  Establish(LSetup, True);
  // nothing reaches the server any longer
  FPair.Link.Block(TQuicSide.Server, True);
  FPair.Client.Ping;
  while NextPtoCount < 4 do
  begin
  end;
  LPath := Probe(FSecond);
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LPath), 'moves');
  CheckEquals(1, NextPtoCount, 'the backoff starts again on the new path');
  RunUntilEvent(TQuicConnectionEventKind.PathValidationFailed);
  CheckEquals(5, NextPtoCount, 'and that of the path returned to goes on');
end;

procedure TTestQuicClientMigration.TestTheDroppedPathIsHeardNoMore;
var
  LPath: TQuicPathId;
  LFrom, LRetired, LDropped: Int32;
  LPacket: TBytes;
begin
  Establish;
  // two moves: the second leaves a path on an ID that came with a reset token
  LPath := Probe(FSecond);
  FPair.RunFor(1000000);
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LPath), 'moves');
  FPair.RunFor(10000000);
  LPath := Probe(FThird);
  FPair.RunFor(1000000);
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LPath), 'again');
  LRetired := FPair.EndpointEventCount(TQuicSide.Client,
    TQuicEndpointEventKind.ResetTokenRetired);
  FPair.RunFor(10000000);
  CheckEquals(1, Paths.Count, 'the path left is given up');
  CheckTrue(FPair.EndpointEventCount(TQuicSide.Client,
    TQuicEndpointEventKind.ResetTokenRetired) > LRetired, 'with the token of its ID');
  FPair.Link.Block(TQuicSide.Client, True);
  LFrom := FPair.SentCount;
  FPair.Server.Ping;
  FPair.RunFor(5000);
  FPair.Link.Block(TQuicSide.Client, False);
  LPacket := LastToClient(FThird, LFrom);
  LDropped := FPair.Recorder(TQuicSide.Client).CountDetail(TQuicTraceEventKind.PacketDropped,
    'unknown path');
  // a packet of the server that reaches the address left
  FPair.InjectOn(TQuicSide.Client, FSecond, ServerAddress, LPacket);
  CheckEquals(LDropped + 1, FPair.Recorder(TQuicSide.Client).CountDetail(
    TQuicTraceEventKind.PacketDropped, 'unknown path'), 'what arrives there is dropped');
end;

procedure TTestQuicClientMigration.TestAStatelessResetOnAProbedPathDrains;
begin
  Establish;
  Probe(FSecond);
  FPair.RunFor(1000000);
  FPair.InjectOn(TQuicSide.Client, FSecond, ServerAddress,
    ResetPacket(FPair.IssuedToken(TQuicSide.Server, 1)));
  CheckEquals(Ord(TQuicConnectionErrorKind.StatelessReset),
    Ord(FPair.LostError(TQuicSide.Client).Kind), 'the token of the probed ID (RFC 9000 10.3.1)');
end;

procedure TTestQuicClientMigration.TestTheTokenOfAnAbandonedProbeResetsNothing;
var
  LPath: TQuicPathId;
begin
  Establish;
  LPath := Probe(FSecond);
  FPair.RunFor(1000000);
  CheckResult(TQuicPathRequestResult.Started, Paths.Abandon(FPair.Clock.Now, LPath), 'given up');
  // at the address it was given for, where a token the connection still held would match
  FPair.InjectOn(TQuicSide.Client, FSecond, ServerAddress,
    ResetPacket(FPair.IssuedToken(TQuicSide.Server, 1)));
  CheckTrue(FPair.Client.State = TQuicConnectionState.Established, 'still open');
end;

procedure TTestQuicClientMigration.TestAProbeWhoseIdWasRetiredIsSentOnAnother;
var
  LFrames: TArray<TQuicFrame>;
  LPackets: TArray<TSupportQuicPacket>;
  LFrom, LI: Int32;
begin
  EstablishWithOneSpare;
  FPair.Link.Block(TQuicSide.Client, True);
  Probe(FSecond);
  FPair.RunFor(1000);
  // the server takes back both IDs and gives two, of 8 bytes of $77 and of $66
  SetLength(LFrames, 2);
  for LI := 0 to 1 do
  begin
    LFrames[LI] := TSupportQuicWire.Frame(TQuicFrameKind.NewConnectionId);
    LFrames[LI].SequenceNumber := 10 + LI;
    LFrames[LI].RetirePriorTo := 2;
    LFrames[LI].ConnectionIdOffset := 24 * LI;
    LFrames[LI].ConnectionIdLength := 8;
    LFrames[LI].ResetTokenOffset := 24 * LI + 8;
  end;
  FPair.Link.Block(TQuicSide.Server, True);
  LFrom := FPair.SentCount;
  FPair.InjectOn(TQuicSide.Client, FFirst, ServerAddress,
    TSupportQuicWire.Forge(TQuicSide.Client, TQuicPacketType.OneRtt, 5000, LFrames,
    ConcatBytes(ConcatBytes(RepeatByte($77, 8), RepeatByte($88, 16)),
    ConcatBytes(RepeatByte($66, 8), RepeatByte($99, 16))), 100));
  FPair.RunFor(1500000);
  LPackets := SentFrom(FSecond, LFrom);
  CheckTrue(System.Length(LPackets) > 0, 'the probe is sent again');
  for LI := 0 to System.Length(LPackets) - 1 do
    CheckTrue(SameBytes(LPackets[LI].Dcid, RepeatByte($66, 8)),
      'on a new ID, never that of the current path');
  CheckTrue(SameBytes(DcidFrom(FFirst, LFrom), RepeatByte($77, 8)), 'which has the other');
end;

procedure TTestQuicClientMigration.TestAPathWithNoIdFromItsAddressWaitsForOne;
var
  LFrom: Int32;
begin
  EstablishWithOneSpare;
  FPair.CutClientAddress(FSecond);
  // the probed path takes the only spare ID, and the server takes back that of the current one.
  // The client's acknowledgment of a packet the server never sent must not reach it
  Probe(FSecond);
  FPair.Flush;
  FPair.Link.Block(TQuicSide.Server, True);
  FPair.InjectOn(TQuicSide.Client, FFirst, ServerAddress, IdPacket(5000, 1, 1,
    FPair.IssuedCid(TQuicSide.Server, 1), FPair.IssuedToken(TQuicSide.Server, 1)));
  LFrom := FPair.SentCount;
  FPair.Client.Ping;
  FPair.RunFor(1000000);
  CheckEquals(0, System.Length(SentFrom(FFirst, LFrom)),
    'the ID of the probe is not sent from here (RFC 9000 9.5)');
  CheckTrue(FPair.Client.State = TQuicConnectionState.Established, 'the path waits');
  LFrom := FPair.SentCount;
  FPair.InjectOn(TQuicSide.Client, FFirst, ServerAddress,
    IdPacket(5001, 2, 1, RepeatByte($77, 8), RepeatByte($88, 16)));
  FPair.Flush;
  CheckTrue(SameBytes(DcidFrom(FFirst, LFrom), RepeatByte($77, 8)), 'and goes on with it');
end;

procedure TTestQuicClientMigration.TestAReturnWithNoIdToSendOnEndsTheConnection;
var
  LPath: TQuicPathId;
begin
  EstablishWithOneSpare;
  FPair.CutClientAddress(FSecond);
  LPath := Probe(FSecond);
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LPath), 'moves');
  // the server takes back the ID of the path left, and gives no other
  FPair.InjectOn(TQuicSide.Client, FSecond, ServerAddress, IdPacket(5000, 1, 1,
    FPair.IssuedCid(TQuicSide.Server, 1), FPair.IssuedToken(TQuicSide.Server, 1)));
  FPair.RunFor(10000000);
  CheckEquals(Ord(TQuicConnectionErrorKind.NoViablePath),
    Ord(FPair.LostError(TQuicSide.Client).Kind), 'nothing could bring an ID');
end;

procedure TTestQuicClientMigration.TestASwitchFromAPathWithNoIdKeepsTheConnection;
var
  LPath: TQuicPathId;
begin
  EstablishWithOneSpare;
  // the probed path takes the only spare ID and is validated; the server then takes back the
  // ID of the current path. The client's acknowledgment of a packet the server never sent must
  // not reach it
  LPath := Probe(FSecond);
  FPair.RunFor(1000000);
  FPair.Link.Block(TQuicSide.Server, True);
  FPair.InjectOn(TQuicSide.Client, FFirst, ServerAddress, IdPacket(5000, 1, 1,
    FPair.IssuedCid(TQuicSide.Server, 1), FPair.IssuedToken(TQuicSide.Server, 1)));
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LPath), 'moves');
  FPair.RunFor(10000000);
  CheckTrue(FPair.Client.State = TQuicConnectionState.Established,
    'the path moved to has an ID, so the wait is over');
end;

procedure TTestQuicClientMigration.TestAnIpv4LocalIsNotProbedTowardAnIpv6Server;
var
  LAddress: TQuicAddress;
  LId: TQuicPathId;
  LRaised: Boolean;
begin
  FAddresses := TSupportQuicAddressKind.Ipv6;
  Establish;
  LAddress := FSecond;
  LAddress.Family := TQuicAddressFamily.IPv4;
  LRaised := False;
  try
    Paths.Probe(FPair.Clock.Now, LAddress, LId);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'an argument out of range raises');
end;

procedure TTestQuicClientMigration.TestAProbeReachesAServerOfTheOtherFamilyThatItCan;
var
  LAddress: TQuicAddress;
  LId: TQuicPathId;
begin
  // a dual-stack socket reaches an IPv4 server from an IPv6 address
  Establish;
  LAddress := FSecond;
  LAddress.Family := TQuicAddressFamily.IPv6;
  CheckResult(TQuicPathRequestResult.Started, Paths.Probe(FPair.Clock.Now, LAddress, LId),
    'an IPv6 local toward an IPv4 server');
  FAddresses := TSupportQuicAddressKind.MappedIpv4;
  Establish;
  LAddress := FSecond;
  LAddress.Family := TQuicAddressFamily.IPv4;
  CheckResult(TQuicPathRequestResult.Started, Paths.Probe(FPair.Clock.Now, LAddress, LId),
    'an IPv4 local toward an IPv4-mapped server');
end;

procedure TTestQuicClientMigration.TestAServerWithNoSpareIdRetiresThatOfThePathLeftForAThirdAddress;
var
  LSetup: TSupportQuicSetup;
  LSecond, LThird, LLeft: TQuicPathId;
  LInfo: TQuicPathInfo;
  LRetired: Int32;
begin
  // the server holds one connection ID of the client besides the first
  LSetup := TSupportQuicSetup.CreateMock;
  LSetup.ServerTransport.WithActiveConnectionIdLimit(2);
  LSetup.WithoutPathMtu;
  Establish(LSetup, True);
  LLeft := FPair.Server.Paths.Current;
  LSecond := Probe(FSecond);
  FPair.RunFor(200000);
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LSecond),
    'to the second address');
  FPair.RunFor(200000);
  CheckEquals(1, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PathValidated),
    'the server validated it');
  CheckTrue(FPair.Server.Paths.TryGetInfo(LLeft, LInfo), 'the path left is held');
  LRetired := FPair.EndpointEventCount(TQuicSide.Client,
    TQuicEndpointEventKind.RetireConnectionId);
  // on to a third address, well inside the time in which the path left is held for a return
  LThird := Probe(FThird);
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LThird),
    'to the third address');
  FPair.RunFor(500000);
  CheckFalse(FPair.Server.Paths.TryGetInfo(LLeft, LInfo), 'the path left is given up');
  CheckTrue(FPair.EndpointEventCount(TQuicSide.Client,
    TQuicEndpointEventKind.RetireConnectionId) > LRetired, 'its connection ID is retired');
  CheckEquals(2, FPair.EventCount(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'and the server moves with the ID that replaces it');
  CheckTrue(TConnectionPaths.SameAddress(FPair.Server.Info.Remote, FThird),
    'to the third address');
  CheckDataMoves('at the third address');
end;

procedure TTestQuicClientMigration.TestASecondSwitchGivesUpAnUnvalidatedPath;
var
  LSetup: TSupportQuicSetup;
  LSecond, LThird: TQuicPathId;
  LInfo: TQuicPathInfo;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  LSetup.ClientTransport.WithActiveConnectionIdLimit(8);
  Establish(LSetup, True);
  FPair.CutClientAddress(FSecond);
  LThird := Probe(FThird);
  FPair.RunFor(1000000);
  LSecond := Probe(FSecond);
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LSecond), 'moves');
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LThird),
    'and on');
  CheckFalse(Paths.TryGetInfo(LSecond, LInfo), 'the unvalidated path is given up');
  CheckEquals(2, Paths.Count, 'the new path and the one to return to');
  CheckEquals(2, FPair.EventCount(TQuicSide.Client, TQuicConnectionEventKind.PathSwitched),
    'two moves');
  FPair.RunFor(10000000);
  CheckEquals(0, FPair.EventCount(TQuicSide.Client,
    TQuicConnectionEventKind.PathValidationFailed), 'with no failure');
  CheckDataMoves('on the third path');
end;

procedure TTestQuicClientMigration.TestThePathLeftIsNotProbedPastFour;
var
  LSetup: TSupportQuicSetup;
  LPath, LId: TQuicPathId;
  LI: Int32;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  LSetup.ClientTransport.WithActiveConnectionIdLimit(8);
  Establish(LSetup, True);
  LPath := Probe(FSecond);
  FPair.RunFor(1000000);
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LPath), 'moves');
  for LI := 3 to 6 do
    Probe(Address(LI));
  CheckResult(TQuicPathRequestResult.TooManyPaths,
    Paths.Probe(FPair.Clock.Now, FFirst, LId), 'it would be a fifth probed path');
  CheckEquals(6, Paths.Count, 'the current path, the one left and four');
end;

procedure TTestQuicClientMigration.TestALateAnswerToAnAbandonedProbeIsIgnored;
var
  LPath: TQuicPathId;
  LFrom: Int32;
  LPacket: TBytes;
begin
  Establish;
  FPair.Link.Block(TQuicSide.Client, True);
  LFrom := FPair.SentCount;
  LPath := Probe(FSecond);
  FPair.RunFor(15000);
  LPacket := LastToClient(FSecond, LFrom);
  CheckResult(TQuicPathRequestResult.Started, Paths.Abandon(FPair.Clock.Now, LPath), 'given up');
  FPair.Link.Block(TQuicSide.Client, False);
  FPair.InjectOn(TQuicSide.Client, FSecond, ServerAddress, LPacket);
  FPair.InjectOn(TQuicSide.Client, FFirst, ServerAddress, LPacket);
  CheckEquals(0, FPair.EventCount(TQuicSide.Client, TQuicConnectionEventKind.PathValidated),
    'nothing is validated');
  CheckEquals(1, Paths.Count, 'one path');
  CheckDataMoves('afterwards');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicClientMigration);
{$ELSE}
  RegisterTest(TTestQuicClientMigration.Suite);
{$ENDIF FPC}

end.
