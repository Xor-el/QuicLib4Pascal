{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicConnectionIdTests;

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
  QlpQuicEndpointTypes,
  QlpConnectionIds,
  QlpQuicCommonTypes,
  QlpQuicPacketHeader,
  QlpQuicFrame,
  QlpQuicConnectionTypes,
  QlpQuicTransportParameters,
  QlpICongestionController,
  QlpIQuicConfig,
  QlpQuicConfigBuilders,
  QlpIQuicConnection,
  SupportQuicPair,
  SupportQuicWire,
  QuicLibTestBase;

type
  /// <summary>A transport configuration of a host's own: AInner's, but for the connection ID
  /// limit, which no builder bounds here.</summary>
  TTestHostTransport = class(TInterfacedObject, IQuicTransportConfig)
  strict private
  var
    FInner: IQuicTransportConfig;
    FLimit: UInt64;
  public
    constructor Create(const AInner: IQuicTransportConfig; ALimit: UInt64);
    function ConnectionWindow: UInt64;
    function StreamWindow: UInt64;
    function MaxStreamsBidi: UInt64;
    function MaxStreamsUni: UInt64;
    function SendBufferLimit: UInt64;
    function MaxIdleTimeoutMs: UInt64;
    function InitialRttMs: UInt64;
    function AckDelayExponent: UInt64;
    function MaxAckDelayMs: UInt64;
    function ActiveConnectionIdLimit: UInt64;
    function CryptoBufferLimit: Int32;
    function Congestion: ICongestionControllerFactory;
    function Pacing: Boolean;
    function VerdictDeadlineMs: UInt64;
    function MaxBufferedEarlyPackets: Int32;
    function KeepAliveIntervalMs: UInt64;
    function MaxDatagramFrameSize: UInt64;
    function DatagramSendBufferSize: Int32;
    function DatagramReceiveBufferSize: Int32;
  end;

  /// <summary>The issue and retirement of connection IDs (RFC 9000 5.1, 19.15,
  /// 19.16).</summary>
  TTestQuicConnectionIds = class(TQuicLibTestCaseBase)
  strict private
  var
    FIds: TConnectionIds;
    function Cid(AValue: Byte): TBytes;
    function Token(AValue: Byte): TBytes;
    function Issued(AFirst, ACount: Int32): TArray<TQuicIssuedConnectionId>;
    procedure SendAll;
    function Add(ASequence, ARetirePriorTo: UInt64; AValue: Byte): UInt64;
    procedure CheckRetirements(const AExpected: array of UInt64; const AName: string);
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestTheRequestFollowsThePeerLimitAndTheCap;
    procedure TestIssuedIdsAreAcceptedAndSentOnce;
    procedure TestIssuedIdsAreSentInTheOrderGiven;
    procedure TestIssuedIdsOfAWrongShapeAreRefused;
    procedure TestALostIdIsSentAgain;
    procedure TestRetiringAnIdNeverSentIsRefused;
    procedure TestRetiringTheIdOfThePacketIsRefused;
    procedure TestARetiredIdIsNoLongerAccepted;
    procedure TestARepeatedFrameIsHarmless;
    procedure TestAReleasedIdIsNotAddedAgainByARepeatedFrame;
    procedure TestTheFrameOfAReleasedIdIsIgnoredWhole;
    procedure TestEverySequenceThatComesOutOfOrderIsTaken;
    procedure TestMoreGapsThanTheLimitAllowsAreRefused;
    procedure TestSequencesThatTouchAreOneRange;
    procedure TestRetirePriorToJoinsWhatCameBeforeIt;
    procedure TestRetirePriorToJoinsTheRangeThatStartsAtIt;
    procedure TestARefusedFrameLeavesTheIdsAsTheyWere;
    procedure TestAReusedSequenceOrIdIsRefused;
    procedure TestRetirePriorToRetiresTheOlderIds;
    procedure TestAnIdBelowRetirePriorToIsRetiredAtOnce;
    procedure TestTooManyActiveIdsAreRefused;
    procedure TestAFloodOfRetirementsIsRefused;
    procedure TestALostRetirementIsSentAgain;
    procedure TestEachIdHasItsOwnResetToken;
    procedure TestTheInitialIdIsReserved;
    procedure TestAnIdIsReservedForOnePathOnlyLowestFirst;
    procedure TestReleasingAnIdRetiresIt;
    procedure TestAnIdRetiredByThePeerIsNotReserved;
  end;

  /// <summary>The connection ID and token frames at a connection.</summary>
  TTestQuicConnectionIdFrames = class(TQuicLibTestCaseBase)
  strict private
  var
    FPair: TSupportQuicPair;
    FNumber: UInt64;
    // hands ASide one 1-RTT packet holding AFrame, whose data is AData
    procedure Deliver(ASide: TQuicSide; const AFrame: TQuicFrame; const AData: TBytes);
    function TryEndpointEvent(const AConnection: IQuicConnectionIo;
      AKind: TQuicEndpointEventKind; out AEvent: TQuicEndpointEvent): Boolean;
    procedure DrainEndpointEvents(const AConnection: IQuicConnectionIo);
    // the next datagram of AConnection, to the peer on ATowards
    function Sent(const AConnection: IQuicConnectionIo;
      ATowards: TQuicSide): TArray<TSupportQuicPacket>;
    function NewConnectionIdFrame(ASequence, ARetirePriorTo: UInt64): TQuicFrame;
    function NewConnectionIdData: TBytes;
    // hands the server ACount IDs from ASequence on
    procedure Give(ACount: Int32; var ASequence: UInt64);
    // takes the server's events as an endpoint does, counting the IDs it holds for it
    procedure PlayTheEndpoint(var AIssued: Int32; var ASequence: UInt64);
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestTheConnectionSaysWhetherAnEventWaitsForItsEndpoint;
    procedure TestANewerIdIsUsedAndTheOlderRetired;
    procedure TestAPeerRetirementAsksForAnother;
    procedure TestRetiringAnIdNotSentCloses;
    procedure TestOnlyAFewTokensWaitForTheEndpoint;
    procedure TestALongTokenIsNotKept;
    procedure TestTwoRetirementsAtOnceAreBothReplaced;
    procedure TestAHostConfigurationsLimitIsAdvertisedBounded;
  end;

implementation

{ TTestHostTransport }

constructor TTestHostTransport.Create(const AInner: IQuicTransportConfig; ALimit: UInt64);
begin
  inherited Create;
  FInner := AInner;
  FLimit := ALimit;
end;

function TTestHostTransport.ConnectionWindow: UInt64;
begin
  Result := FInner.ConnectionWindow;
end;

function TTestHostTransport.StreamWindow: UInt64;
begin
  Result := FInner.StreamWindow;
end;

function TTestHostTransport.MaxStreamsBidi: UInt64;
begin
  Result := FInner.MaxStreamsBidi;
end;

function TTestHostTransport.MaxStreamsUni: UInt64;
begin
  Result := FInner.MaxStreamsUni;
end;

function TTestHostTransport.SendBufferLimit: UInt64;
begin
  Result := FInner.SendBufferLimit;
end;

function TTestHostTransport.MaxIdleTimeoutMs: UInt64;
begin
  Result := FInner.MaxIdleTimeoutMs;
end;

function TTestHostTransport.InitialRttMs: UInt64;
begin
  Result := FInner.InitialRttMs;
end;

function TTestHostTransport.AckDelayExponent: UInt64;
begin
  Result := FInner.AckDelayExponent;
end;

function TTestHostTransport.MaxAckDelayMs: UInt64;
begin
  Result := FInner.MaxAckDelayMs;
end;

function TTestHostTransport.ActiveConnectionIdLimit: UInt64;
begin
  Result := FLimit;
end;

function TTestHostTransport.CryptoBufferLimit: Int32;
begin
  Result := FInner.CryptoBufferLimit;
end;

function TTestHostTransport.Congestion: ICongestionControllerFactory;
begin
  Result := FInner.Congestion;
end;

function TTestHostTransport.Pacing: Boolean;
begin
  Result := FInner.Pacing;
end;

function TTestHostTransport.VerdictDeadlineMs: UInt64;
begin
  Result := FInner.VerdictDeadlineMs;
end;

function TTestHostTransport.MaxBufferedEarlyPackets: Int32;
begin
  Result := FInner.MaxBufferedEarlyPackets;
end;

function TTestHostTransport.KeepAliveIntervalMs: UInt64;
begin
  Result := FInner.KeepAliveIntervalMs;
end;

function TTestHostTransport.MaxDatagramFrameSize: UInt64;
begin
  Result := FInner.MaxDatagramFrameSize;
end;

function TTestHostTransport.DatagramSendBufferSize: Int32;
begin
  Result := FInner.DatagramSendBufferSize;
end;

function TTestHostTransport.DatagramReceiveBufferSize: Int32;
begin
  Result := FInner.DatagramReceiveBufferSize;
end;

{ TTestQuicConnectionIds }

procedure TTestQuicConnectionIds.SetUp;
begin
  inherited SetUp;
  FIds := TConnectionIds.Create(Cid(0), 4);
  FIds.SetRemoteInitial(Cid(100));
end;

procedure TTestQuicConnectionIds.TearDown;
begin
  FreeAndNil(FIds);
  inherited TearDown;
end;

function TTestQuicConnectionIds.Cid(AValue: Byte): TBytes;
begin
  Result := RepeatByte(AValue, 8);
end;

function TTestQuicConnectionIds.Token(AValue: Byte): TBytes;
begin
  Result := RepeatByte(AValue, 16);
end;

function TTestQuicConnectionIds.Issued(AFirst,
  ACount: Int32): TArray<TQuicIssuedConnectionId>;
var
  LI: Int32;
begin
  Result := nil;
  SetLength(Result, ACount);
  for LI := 0 to ACount - 1 do
  begin
    Result[LI].Sequence := UInt64(AFirst + LI);
    Result[LI].Cid := Cid(Byte(AFirst + LI));
    Result[LI].ResetToken := Token(Byte(AFirst + LI));
  end;
end;

procedure TTestQuicConnectionIds.SendAll;
var
  LCid: TQuicIssuedConnectionId;
begin
  while FIds.TryNextIssue(LCid) do
    FIds.OnIssueSent(LCid.Sequence);
end;

function TTestQuicConnectionIds.Add(ASequence, ARetirePriorTo: UInt64; AValue: Byte): UInt64;
begin
  Result := FIds.AddRemote(ASequence, ARetirePriorTo, Cid(AValue), Token(AValue));
end;

procedure TTestQuicConnectionIds.CheckRetirements(const AExpected: array of UInt64;
  const AName: string);
var
  LI: Int32;
  LSequence: UInt64;
begin
  for LI := 0 to High(AExpected) do
  begin
    CheckTrue(FIds.TryNextRetirement(LSequence), AName + ': one waits');
    CheckEqualsUInt64(AExpected[LI], LSequence, AName);
    FIds.OnRetirementSent(LSequence);
  end;
  CheckFalse(FIds.TryNextRetirement(LSequence), AName + ': no more');
end;

procedure TTestQuicConnectionIds.TestTheRequestFollowsThePeerLimitAndTheCap;
var
  LIds: TConnectionIds;
begin
  CheckEquals(3, FIds.Request(4), 'one is already issued');
  CheckEquals(0, FIds.Request(4), 'asked already');
  LIds := TConnectionIds.Create(Cid(0), 4);
  try
    CheckEquals(TConnectionIds.MaxIssued - 1, LIds.Request(1000), 'the cap');
  finally
    LIds.Free;
  end;
  LIds := TConnectionIds.Create(nil, 4);
  try
    CheckEquals(0, LIds.Request(8), 'a zero-length connection ID has none to give');
  finally
    LIds.Free;
  end;
end;

procedure TTestQuicConnectionIds.TestIssuedIdsAreAcceptedAndSentOnce;
var
  LSequence: UInt64;
  LCid: TQuicIssuedConnectionId;
begin
  FIds.Request(3);
  FIds.Issue(Issued(1, 4));
  CheckTrue(FIds.TryMatchLocal(Cid(2), 0, 8, LSequence), 'the second');
  CheckEqualsUInt64(2, LSequence);
  CheckFalse(FIds.TryMatchLocal(Cid(3), 0, 8, LSequence), 'beyond what was asked');
  CheckTrue(FIds.HasPending);
  SendAll;
  CheckFalse(FIds.TryNextIssue(LCid));
end;

procedure TTestQuicConnectionIds.TestIssuedIdsAreSentInTheOrderGiven;
var
  LCid: TQuicIssuedConnectionId;
  LSequence: UInt64;
  LI: Int32;
begin
  FIds.Request(4);
  FIds.Issue(Issued(1, 3));
  for LI := 1 to 3 do
  begin
    LSequence := UInt64(LI);
    CheckTrue(FIds.TryNextIssue(LCid), 'one waits');
    CheckEqualsUInt64(LSequence, LCid.Sequence, 'in order');
    CheckEqualBytes('with its ID', Cid(Byte(LSequence)), LCid.Cid);
    CheckEqualBytes('and its token', Token(Byte(LSequence)), LCid.ResetToken);
    FIds.OnIssueSent(LSequence);
  end;
  CheckFalse(FIds.TryNextIssue(LCid), 'none is left');
  CheckFalse(FIds.HasPending, 'nothing waits');
end;

procedure TTestQuicConnectionIds.TestIssuedIdsOfAWrongShapeAreRefused;
var
  LIssued: TArray<TQuicIssuedConnectionId>;
  LI: Int32;
  LRaised: Boolean;
begin
  FIds.Request(4);
  for LI := 0 to 2 do
  begin
    LIssued := Issued(1, 1);
    case LI of
      0:
        LIssued[0].Cid := nil;
      1:
        LIssued[0].Cid := RepeatByte(1, 21);
      2:
        LIssued[0].ResetToken := RepeatByte(1, 15);
    end;
    LRaised := False;
    try
      FIds.Issue(LIssued);
    except
      on EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, Format('case %d refused', [LI]));
  end;
end;

procedure TTestQuicConnectionIds.TestALostIdIsSentAgain;
var
  LCid: TQuicIssuedConnectionId;
begin
  FIds.Request(2);
  FIds.Issue(Issued(1, 1));
  SendAll;
  FIds.OnIssueLost(1);
  CheckTrue(FIds.TryNextIssue(LCid));
  CheckEqualsUInt64(1, LCid.Sequence);
end;

procedure TTestQuicConnectionIds.TestRetiringAnIdNeverSentIsRefused;
var
  LRetired: Boolean;
begin
  FIds.Request(4);
  FIds.Issue(Issued(1, 3));
  CheckEqualsUInt64(TQuicTransportErrorCodes.ProtocolViolation,
    FIds.PeerRetired(1, 0, LRetired), 'issued but not sent');
  SendAll;
  CheckEqualsUInt64(TQuicTransportErrorCodes.ProtocolViolation,
    FIds.PeerRetired(4, 0, LRetired), 'above every one sent');
end;

procedure TTestQuicConnectionIds.TestRetiringTheIdOfThePacketIsRefused;
var
  LRetired: Boolean;
begin
  FIds.Request(4);
  FIds.Issue(Issued(1, 3));
  SendAll;
  CheckEqualsUInt64(TQuicTransportErrorCodes.ProtocolViolation,
    FIds.PeerRetired(2, 2, LRetired));
end;

procedure TTestQuicConnectionIds.TestARetiredIdIsNoLongerAccepted;
var
  LRetired: Boolean;
  LSequence: UInt64;
begin
  FIds.Request(4);
  FIds.Issue(Issued(1, 3));
  SendAll;
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, FIds.PeerRetired(0, 1, LRetired));
  CheckTrue(LRetired);
  CheckFalse(FIds.TryMatchLocal(Cid(0), 0, 8, LSequence), 'the first one');
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, FIds.PeerRetired(0, 1, LRetired));
  CheckFalse(LRetired, 'a repeat');
  CheckEquals(1, FIds.Request(4), 'another takes its place');
end;

procedure TTestQuicConnectionIds.TestARepeatedFrameIsHarmless;
begin
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(1, 0, 1));
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(1, 0, 1));
  CheckRetirements([], 'nothing retired');
end;

procedure TTestQuicConnectionIds.TestAReleasedIdIsNotAddedAgainByARepeatedFrame;
begin
  // sequences that come out of order
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(3, 0, 3));
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(1, 0, 1));
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(2, 0, 2));
  FIds.ReleaseRemote(1);
  FIds.ReleaseRemote(2);
  // the frames come again, as when the acknowledgment of the packet was lost
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(2, 0, 2));
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(1, 0, 1));
  CheckFalse(FIds.HasRemote(1), 'a retired ID stays retired');
  CheckFalse(FIds.HasRemote(2), 'whichever it was');
  CheckTrue(FIds.HasRemote(3), 'and the one held is kept');
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(4, 0, 4));
  CheckTrue(FIds.HasRemote(4), 'a new one is taken');
end;

procedure TTestQuicConnectionIds.TestTheFrameOfAReleasedIdIsIgnoredWhole;
begin
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(1, 0, 1));
  FIds.ReleaseRemote(1);
  // the frame comes again, with a Retire Prior To that would take the ID in use
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(1, 1, 1));
  CheckTrue(FIds.HasRemote(0), 'the ID in use is kept');
  CheckFalse(FIds.HasRemote(1), 'the ID released stays so');
end;

procedure TTestQuicConnectionIds.TestEverySequenceThatComesOutOfOrderIsTaken;
var
  LIds: TConnectionIds;
  LI: Int32;
begin
  LIds := TConnectionIds.Create(Cid(0), 100);
  try
    LIds.SetRemoteInitial(Cid(100));
    // the odd sequences first: each leaves a gap, and there are more of them than 32
    for LI := 0 to 32 do
      CheckEqualsUInt64(TQuicTransportErrorCodes.NoError,
        LIds.AddRemote(2 * LI + 1, 0, Cid(2 * LI + 1), Token(2 * LI + 1)));
    for LI := 1 to 32 do
    begin
      CheckEqualsUInt64(TQuicTransportErrorCodes.NoError,
        LIds.AddRemote(2 * LI, 0, Cid(2 * LI), Token(2 * LI)));
      CheckTrue(LIds.HasRemote(2 * LI), 'a sequence that comes late is taken');
    end;
  finally
    LIds.Free;
  end;
end;

procedure TTestQuicConnectionIds.TestMoreGapsThanTheLimitAllowsAreRefused;
var
  LI: Int32;
begin
  // the limit is 4: at most that many sequences are yet to come, so no more gaps than that
  for LI := 1 to 3 do
  begin
    CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(2 * LI, 0, 2 * LI));
    FIds.ReleaseRemote(2 * LI);
  end;
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(8, 0, 8));
  FIds.ReleaseRemote(8);
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(10, 0, 10));
  FIds.ReleaseRemote(10);
  CheckEqualsUInt64(TQuicTransportErrorCodes.ConnectionIdLimitError, Add(12, 0, 12),
    'a seventh range');
end;

procedure TTestQuicConnectionIds.TestSequencesThatTouchAreOneRange;
var
  LI: Int32;
  LOrder: array[0..4] of Byte;
begin
  // 5 comes first, then 1 to 4, the last of which meets both sides
  LOrder[0] := 5;
  for LI := 1 to 4 do
    LOrder[LI] := LI;
  for LI := 0 to 4 do
  begin
    CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(LOrder[LI], 0, LOrder[LI]));
    FIds.ReleaseRemote(LOrder[LI]);
  end;
  // one range holds 0 to 5, so five more are room for five gaps, and no more
  for LI := 0 to 4 do
  begin
    CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(7 + 2 * LI, 0, 7 + 2 * LI));
    FIds.ReleaseRemote(7 + 2 * LI);
  end;
  CheckEqualsUInt64(TQuicTransportErrorCodes.ConnectionIdLimitError, Add(17, 0, 17),
    'a seventh range');
end;

procedure TTestQuicConnectionIds.TestRetirePriorToJoinsWhatCameBeforeIt;
var
  LI: Int32;
begin
  for LI := 1 to 3 do
  begin
    CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(2 * LI, 0, 2 * LI));
    FIds.ReleaseRemote(2 * LI);
  end;
  // what is below 7 is retired, so it needs no range of its own
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(7, 7, 7));
  for LI := 4 to 6 do
  begin
    CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(2 * LI + 6, 0, 2 * LI + 6));
    FIds.ReleaseRemote(2 * LI + 6);
  end;
end;

procedure TTestQuicConnectionIds.TestRetirePriorToJoinsTheRangeThatStartsAtIt;
var
  LI: Int32;
begin
  for LI := 1 to 2 do
  begin
    CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(2 * LI, 0, 2 * LI));
    FIds.ReleaseRemote(2 * LI);
  end;
  // 4 came, and Retire Prior To is 4: what is below it and 4 are one range
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(6, 4, 6));
  for LI := 4 to 7 do
  begin
    CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(2 * LI, 0, 2 * LI),
      'room for the gaps that follow');
    FIds.ReleaseRemote(2 * LI);
  end;
end;

procedure TTestQuicConnectionIds.TestARefusedFrameLeavesTheIdsAsTheyWere;
var
  LI: Int32;
begin
  // retirements the peer has not acknowledged pile up to the most that are kept
  for LI := 1 to 16 do
  begin
    CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(LI, 0, LI));
    FIds.ReleaseRemote(LI);
  end;
  CheckEqualsUInt64(TQuicTransportErrorCodes.ConnectionIdLimitError, Add(20, 20, 20),
    'one more retirement is too many');
  CheckTrue(FIds.HasRemote(0), 'the ID in use is still there, to close to');
end;

procedure TTestQuicConnectionIds.TestAReusedSequenceOrIdIsRefused;
var
  LToken: TBytes;
begin
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(1, 0, 1));
  CheckEqualsUInt64(TQuicTransportErrorCodes.ProtocolViolation, Add(1, 0, 2),
    'another ID under the sequence');
  CheckEqualsUInt64(TQuicTransportErrorCodes.ProtocolViolation, Add(2, 0, 1),
    'the ID under another sequence');
  CheckEqualsUInt64(TQuicTransportErrorCodes.ProtocolViolation,
    FIds.AddRemote(1, 0, Cid(1), Token(9)), 'another token');
  LToken := Token(1);
  LToken[High(LToken)] := 9;
  CheckEqualsUInt64(TQuicTransportErrorCodes.ProtocolViolation,
    FIds.AddRemote(1, 0, Cid(1), LToken), 'a token with another last byte');
end;

procedure TTestQuicConnectionIds.TestRetirePriorToRetiresTheOlderIds;
begin
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(1, 0, 1));
  CheckEqualBytes('the first', Cid(100), FIds.RemoteCidOf(0));
  CheckEqualBytes('the second', Cid(1), FIds.RemoteCidOf(1));
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(2, 2, 2));
  CheckEqualBytes('the newer one', Cid(2), FIds.RemoteCidOf(2));
  CheckFalse(FIds.HasRemote(0), 'the first is gone');
  CheckFalse(FIds.HasRemote(1), 'and the second');
  CheckEquals(0, System.Length(FIds.RemoteCidOf(0)), 'with no ID');
  CheckRetirements([1, 0], 'the two before');
end;

procedure TTestQuicConnectionIds.TestAnIdBelowRetirePriorToIsRetiredAtOnce;
begin
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(3, 3, 3));
  CheckRetirements([0], 'the first');
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(2, 0, 2));
  CheckRetirements([2], 'the late one');
  CheckEqualBytes('held', Cid(3), FIds.RemoteCidOf(3));
  CheckFalse(FIds.HasRemote(2), 'the late one is not held');
end;

procedure TTestQuicConnectionIds.TestTooManyActiveIdsAreRefused;
var
  LI: Int32;
begin
  for LI := 1 to 3 do
    CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Add(LI, 0, Byte(LI)),
      Format('%d within the limit', [LI]));
  CheckEqualsUInt64(TQuicTransportErrorCodes.ConnectionIdLimitError, Add(4, 0, 4));
end;

procedure TTestQuicConnectionIds.TestAFloodOfRetirementsIsRefused;
var
  LI: Int32;
  LError: UInt64;
begin
  // each frame retires the one before; none of the retirements is acknowledged
  LError := TQuicTransportErrorCodes.NoError;
  LI := 0;
  while (LError = TQuicTransportErrorCodes.NoError) and (LI < 100) do
  begin
    Inc(LI);
    LError := Add(LI, LI, Byte(LI));
  end;
  CheckEqualsUInt64(TQuicTransportErrorCodes.ConnectionIdLimitError, LError);
  CheckEquals(17, LI, 'four times the limit are held');
end;

procedure TTestQuicConnectionIds.TestALostRetirementIsSentAgain;
begin
  Add(1, 1, 1);
  CheckRetirements([0], 'first sent');
  FIds.OnRetirementLost(0);
  CheckRetirements([0], 'sent again');
  FIds.OnRetirementAcked(0);
  FIds.OnRetirementLost(0);
  CheckRetirements([], 'gone once acknowledged');
end;

procedure TTestQuicConnectionIds.TestEachIdHasItsOwnResetToken;
begin
  CheckEquals(0, System.Length(FIds.RemoteResetTokenOf(0)), 'the first has none yet');
  FIds.SetRemoteInitialToken(Token(50));
  CheckEqualBytes('from the transport parameter', Token(50), FIds.RemoteResetTokenOf(0));
  Add(1, 0, 1);
  CheckEqualBytes('of the newer ID', Token(1), FIds.RemoteResetTokenOf(1));
  CheckEqualBytes('the first is unchanged', Token(50), FIds.RemoteResetTokenOf(0));
  CheckEquals(0, System.Length(FIds.RemoteResetTokenOf(7)), 'none for an ID not held');
end;

procedure TTestQuicConnectionIds.TestTheInitialIdIsReserved;
var
  LSequence: UInt64;
begin
  CheckFalse(FIds.TryReserveRemote(LSequence), 'the first path has it');
  Add(1, 0, 1);
  CheckTrue(FIds.TryReserveRemote(LSequence), 'another is free');
  CheckEqualsUInt64(1, LSequence, 'not the first');
end;

procedure TTestQuicConnectionIds.TestAnIdIsReservedForOnePathOnlyLowestFirst;
var
  LSequence: UInt64;
begin
  Add(3, 0, 3);
  Add(1, 0, 1);
  Add(2, 0, 2);
  CheckTrue(FIds.TryReserveRemote(LSequence), 'the first');
  CheckEqualsUInt64(1, LSequence, 'the lowest, whatever the order they came in');
  CheckTrue(FIds.TryReserveRemote(LSequence), 'the second');
  CheckEqualsUInt64(2, LSequence, 'the next, and not the one reserved');
  CheckTrue(FIds.TryReserveRemote(LSequence), 'the third');
  CheckEqualsUInt64(3, LSequence);
  CheckFalse(FIds.TryReserveRemote(LSequence), 'none is left');
  CheckEqualBytes('a reserved ID is still held', Cid(2), FIds.RemoteCidOf(2));
end;

procedure TTestQuicConnectionIds.TestReleasingAnIdRetiresIt;
var
  LSequence: UInt64;
begin
  Add(1, 0, 1);
  CheckTrue(FIds.TryReserveRemote(LSequence));
  FIds.ReleaseRemote(LSequence);
  CheckFalse(FIds.HasRemote(1), 'no longer held');
  CheckRetirements([1], 'retired');
  FIds.ReleaseRemote(1);
  FIds.ReleaseRemote(9);
  CheckRetirements([], 'an ID not held retires nothing');
  CheckFalse(FIds.TryReserveRemote(LSequence), 'and is not reserved again');
end;

procedure TTestQuicConnectionIds.TestAnIdRetiredByThePeerIsNotReserved;
var
  LSequence: UInt64;
begin
  Add(1, 0, 1);
  Add(2, 2, 2);
  CheckTrue(FIds.TryReserveRemote(LSequence));
  CheckEqualsUInt64(2, LSequence, 'the one that is left');
  CheckFalse(FIds.TryReserveRemote(LSequence), 'none else');
end;

{ TTestQuicConnectionIdFrames }

procedure TTestQuicConnectionIdFrames.SetUp;
var
  LSetup: TSupportQuicSetup;
begin
  inherited SetUp;
  LSetup := TSupportQuicSetup.CreateMock;
  try
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Connect;
  CheckTrue(FPair.Handshake(10000000), 'the handshake');
  FPair.RunFor(100000);
  FNumber := 100;
end;

procedure TTestQuicConnectionIdFrames.TearDown;
begin
  FreeAndNil(FPair);
  inherited TearDown;
end;

procedure TTestQuicConnectionIdFrames.Deliver(ASide: TQuicSide; const AFrame: TQuicFrame;
  const AData: TBytes);
var
  LFrames: TArray<TQuicFrame>;
  LDatagram: TQuicConnectionDatagram;
begin
  SetLength(LFrames, 1);
  LFrames[0] := AFrame;
  Inc(FNumber);
  LDatagram := FPair.Datagram(ASide, TSupportQuicWire.Forge(ASide, TQuicPacketType.OneRtt,
    FNumber, LFrames, AData, 100));
  FPair.Connection(ASide).HandleDatagram(FPair.Clock.Now, LDatagram);
end;

function TTestQuicConnectionIdFrames.TryEndpointEvent(const AConnection: IQuicConnectionIo;
  AKind: TQuicEndpointEventKind; out AEvent: TQuicEndpointEvent): Boolean;
begin
  while AConnection.TryNextEndpointEvent(AEvent) do
    if AEvent.Kind = AKind then
      Exit(True);
  Result := False;
end;

procedure TTestQuicConnectionIdFrames.DrainEndpointEvents(
  const AConnection: IQuicConnectionIo);
var
  LEvent: TQuicEndpointEvent;
begin
  while AConnection.TryNextEndpointEvent(LEvent) do
    ;
end;

function TTestQuicConnectionIdFrames.Sent(const AConnection: IQuicConnectionIo;
  ATowards: TQuicSide): TArray<TSupportQuicPacket>;
var
  LBuffer: TBytes;
  LTransmit: TQuicTransmit;
begin
  SetLength(LBuffer, 1500);
  CheckTrue(AConnection.PollTransmit(FPair.Clock.Now, 1, LBuffer, 0, 1500, LTransmit),
    'something to send');
  Result := TSupportQuicWire.Parse(CopySpan(LBuffer, 0, LTransmit.Size), ATowards);
end;

function TTestQuicConnectionIdFrames.NewConnectionIdFrame(ASequence,
  ARetirePriorTo: UInt64): TQuicFrame;
begin
  Result := TSupportQuicWire.Frame(TQuicFrameKind.NewConnectionId);
  Result.SequenceNumber := ASequence;
  Result.RetirePriorTo := ARetirePriorTo;
  Result.ConnectionIdOffset := 0;
  Result.ConnectionIdLength := 8;
  Result.ResetTokenOffset := 8;
end;

function TTestQuicConnectionIdFrames.NewConnectionIdData: TBytes;
begin
  Result := ConcatBytes(RepeatByte($77, 8), RepeatByte($88, 16));
end;

procedure TTestQuicConnectionIdFrames.TestTheConnectionSaysWhetherAnEventWaitsForItsEndpoint;
var
  LEvent: TQuicEndpointEvent;
begin
  DrainEndpointEvents(FPair.Server);
  CheckFalse(FPair.Server.HasEndpointEvents, 'none waits');
  Deliver(TQuicSide.Server, NewConnectionIdFrame(1, 1), NewConnectionIdData);
  CheckTrue(FPair.Server.HasEndpointEvents, 'one waits');
  while FPair.Server.HasEndpointEvents do
    CheckTrue(FPair.Server.TryNextEndpointEvent(LEvent), 'it is there to take');
  CheckFalse(FPair.Server.TryNextEndpointEvent(LEvent), 'none is left');
end;

procedure TTestQuicConnectionIdFrames.TestANewerIdIsUsedAndTheOlderRetired;
var
  LEvent: TQuicEndpointEvent;
  LPackets: TArray<TSupportQuicPacket>;
  LFrame: TQuicFrame;
begin
  DrainEndpointEvents(FPair.Server);
  Deliver(TQuicSide.Server, NewConnectionIdFrame(1, 1), NewConnectionIdData);
  CheckTrue(TryEndpointEvent(FPair.Server, TQuicEndpointEventKind.ResetTokenIssued, LEvent),
    'the token of the ID now in use');
  CheckEqualBytes('the token', RepeatByte($88, 16), LEvent.ResetToken);
  LPackets := Sent(FPair.Server, TQuicSide.Client);
  CheckEqualBytes('sent to the newer ID', RepeatByte($77, 8), LPackets[0].Dcid);
  CheckTrue(TSupportQuicWire.TryFind(LPackets, TQuicPacketType.OneRtt,
    TQuicFrameKind.RetireConnectionId, LFrame), 'the first is retired');
  CheckEqualsUInt64(0, LFrame.SequenceNumber);
end;

procedure TTestQuicConnectionIdFrames.TestAPeerRetirementAsksForAnother;
var
  LReply: TQuicEndpointReply;
  LEvent: TQuicEndpointEvent;
  LFrame: TQuicFrame;
  LPackets: TArray<TSupportQuicPacket>;
begin
  SetLength(LReply.ConnectionIds, 1);
  LReply.ConnectionIds[0].Sequence := 1;
  LReply.ConnectionIds[0].Cid := RepeatByte($66, 8);
  LReply.ConnectionIds[0].ResetToken := RepeatByte($55, 16);
  DrainEndpointEvents(FPair.Server);
  FPair.Server.HandleEndpointReply(LReply);
  LPackets := Sent(FPair.Server, TQuicSide.Client);
  CheckTrue(TSupportQuicWire.TryFind(LPackets, TQuicPacketType.OneRtt,
    TQuicFrameKind.NewConnectionId, LFrame), 'announced');
  CheckEqualsUInt64(1, LFrame.SequenceNumber);
  // the packet came to the first connection ID, so retiring the second is allowed
  LFrame := TSupportQuicWire.Frame(TQuicFrameKind.RetireConnectionId);
  LFrame.SequenceNumber := 1;
  Deliver(TQuicSide.Server, LFrame, nil);
  CheckTrue(TryEndpointEvent(FPair.Server, TQuicEndpointEventKind.RetireConnectionId,
    LEvent), 'given up');
  CheckEqualsUInt64(1, LEvent.Sequence);
  CheckTrue(TryEndpointEvent(FPair.Server, TQuicEndpointEventKind.NeedConnectionIds, LEvent),
    'and another asked for');
  CheckEquals(1, LEvent.Count);
end;

procedure TTestQuicConnectionIdFrames.TestRetiringAnIdNotSentCloses;
var
  LFrame: TQuicFrame;
begin
  LFrame := TSupportQuicWire.Frame(TQuicFrameKind.RetireConnectionId);
  LFrame.SequenceNumber := 1;
  Deliver(TQuicSide.Server, LFrame, nil);
  CheckEquals(Ord(TQuicConnectionState.Closing), Ord(FPair.Server.State));
  CheckEqualsUInt64(10, FPair.Server.Error.Code, 'PROTOCOL_VIOLATION');
end;

procedure TTestQuicConnectionIdFrames.TestOnlyAFewTokensWaitForTheEndpoint;
var
  LFrame: TQuicFrame;
  LEvent: TQuicEndpointEvent;
  LI, LCount: Int32;
begin
  DrainEndpointEvents(FPair.Client);
  LFrame := TSupportQuicWire.Frame(TQuicFrameKind.NewToken);
  LFrame.DataLength := 20;
  for LI := 1 to 10 do
    Deliver(TQuicSide.Client, LFrame, RepeatByte(Byte(LI), 20));
  LCount := 0;
  while TryEndpointEvent(FPair.Client, TQuicEndpointEventKind.NewTokenReceived, LEvent) do
    Inc(LCount);
  CheckEquals(4, LCount);
end;

procedure TTestQuicConnectionIdFrames.TestALongTokenIsNotKept;
var
  LFrame: TQuicFrame;
  LEvent: TQuicEndpointEvent;
begin
  DrainEndpointEvents(FPair.Client);
  LFrame := TSupportQuicWire.Frame(TQuicFrameKind.NewToken);
  LFrame.DataLength := 513;
  Deliver(TQuicSide.Client, LFrame, RepeatByte(1, 513));
  CheckFalse(TryEndpointEvent(FPair.Client, TQuicEndpointEventKind.NewTokenReceived, LEvent),
    '513 bytes');
  LFrame.DataLength := 512;
  Deliver(TQuicSide.Client, LFrame, RepeatByte(2, 512));
  CheckTrue(TryEndpointEvent(FPair.Client, TQuicEndpointEventKind.NewTokenReceived, LEvent),
    '512 bytes');
  CheckEquals(512, System.Length(LEvent.Token));
end;

procedure TTestQuicConnectionIdFrames.Give(ACount: Int32; var ASequence: UInt64);
var
  LReply: TQuicEndpointReply;
  LI: Int32;
begin
  LReply := Default(TQuicEndpointReply);
  SetLength(LReply.ConnectionIds, ACount);
  for LI := 0 to ACount - 1 do
  begin
    LReply.ConnectionIds[LI].Sequence := ASequence;
    LReply.ConnectionIds[LI].Cid := RepeatByte(Byte($40 + ASequence), 8);
    LReply.ConnectionIds[LI].ResetToken := RepeatByte(Byte($60 + ASequence), 16);
    Inc(ASequence);
  end;
  FPair.Server.HandleEndpointReply(LReply);
end;

procedure TTestQuicConnectionIdFrames.PlayTheEndpoint(var AIssued: Int32;
  var ASequence: UInt64);
var
  LEvent: TQuicEndpointEvent;
  LCount: Int32;
begin
  while FPair.Server.TryNextEndpointEvent(LEvent) do
    if LEvent.Kind = TQuicEndpointEventKind.RetireConnectionId then
      Dec(AIssued)
    else if LEvent.Kind = TQuicEndpointEventKind.NeedConnectionIds then
    begin
      // never more than 8 for a connection
      LCount := LEvent.Count;
      if LCount > 8 - AIssued then
        LCount := 8 - AIssued;
      if LCount <= 0 then
        Continue;
      Inc(AIssued, LCount);
      Give(LCount, ASequence);
    end;
end;

procedure TTestQuicConnectionIdFrames.TestTwoRetirementsAtOnceAreBothReplaced;
var
  LSetup: TSupportQuicSetup;
  LFrame: TQuicFrame;
  LIssued: Int32;
  LSequence: UInt64;
begin
  // a peer that takes as many IDs as are ever issued
  FreeAndNil(FPair);
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LSetup.ClientTransport.WithActiveConnectionIdLimit(8);
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Connect;
  CheckTrue(FPair.Handshake(10000000), 'the handshake');
  FPair.RunFor(100000);
  // the handshake asked for seven beside the first
  LSequence := 1;
  Give(7, LSequence);
  LIssued := 8;
  Sent(FPair.Server, TQuicSide.Client);
  // both are retired before the endpoint takes an event
  LFrame := TSupportQuicWire.Frame(TQuicFrameKind.RetireConnectionId);
  LFrame.SequenceNumber := 1;
  Deliver(TQuicSide.Server, LFrame, nil);
  LFrame.SequenceNumber := 2;
  Deliver(TQuicSide.Server, LFrame, nil);
  PlayTheEndpoint(LIssued, LSequence);
  CheckEquals(8, LIssued, 'both replaced');
end;

procedure TTestQuicConnectionIdFrames.TestAHostConfigurationsLimitIsAdvertisedBounded;
var
  LSetup: TSupportQuicSetup;
  LClient: IQuicClientConfigBuilder;
  LServer: IQuicServerConfigBuilder;
  LParameters: TQuicTransportParameters;
  LBody: TBytes;
  LError: UInt64;
begin
  FreeAndNil(FPair);
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LClient := TQuicClientConfigBuilder.Create(LSetup.ClientTls) as IQuicClientConfigBuilder;
    LClient.WithTransport(TTestHostTransport.Create(LSetup.ClientTransport.Build, 2000)
      as IQuicTransportConfig);
    LServer := TQuicServerConfigBuilder.Create(LSetup.ServerTls)
      as IQuicServerConfigBuilder;
    LServer.WithTransport(LSetup.ServerTransport.Build);
    FPair := TSupportQuicPair.Create(LSetup.ClientEndpoint.Build, LSetup.ServerEndpoint.Build,
      LClient.Build, LServer.Build, LSetup.Seed);
    FPair.Connect;
    LBody := LSetup.MockClient.LastParameters;
  finally
    LSetup.Free;
  end;
  CheckTrue(TQuicTransportParameters.TryDecode(LBody, 0, System.Length(LBody),
    TQuicSide.Client, LParameters, LError), 'decoded');
  CheckEqualsUInt64(1024, LParameters.ActiveConnectionIdLimit);
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicConnectionIds);
  RegisterTest(TTestQuicConnectionIdFrames);
{$ELSE}
  RegisterTest(TTestQuicConnectionIds.Suite);
  RegisterTest(TTestQuicConnectionIdFrames.Suite);
{$ENDIF FPC}

end.
