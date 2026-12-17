{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicKeyUpdateTests;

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
  QlpQuicCommonTypes,
  QlpQuicTransportErrorCodes,
  QlpQuicTraceTypes,
  QlpQuicConnectionTypes,
  QlpIQuicConnection,
  QlpQuicConnection,
  SupportQuicPair,
  SupportQuicTls,
  SupportQuicForge,
  SupportQuicLinkSimulator,
  QuicLibTestBase;

type
  /// <summary>1-RTT key updates (RFC 9001 6) over real TLS and packet protection.</summary>
  TTestQuicKeyUpdate = class(TQuicLibTestCaseBase)
  strict private
  const
    // the link of the pair has a round trip of 20 ms and the peers a maximum acknowledgment
    // delay of 25 ms, so a probe timeout is a little over 45 ms, and three of them last from
    // 135 ms to a little over 200 ms
    ThreePtoLeast = TQuicDuration(135000);
    ThreePtoMost = TQuicDuration(210000);
  var
    FPair: TSupportQuicPair;
    FForge: TSupportQuicForge;
    // a confirmed pair, each side with a packet of its keys acknowledged
    procedure NewPair;
    // the same, made over a link that goes on losing, reordering and duplicating; True when the
    // handshake lost something
    function NewLossyPair(ASeed: Int32): Boolean;
    procedure Prime;
    function Updates(ASide: TQuicSide; const ADetail: string): Int32;
    function Discards(ASide: TQuicSide): Int32;
    function Received(ASide: TQuicSide): Int32;
    function Forged(ASide: TQuicSide): UInt64;
    procedure CheckTransfers(const AName: string);
    procedure CheckKeyUpdateError(ASide: TQuicSide);
    procedure CheckUpdate(AInitiator: TQuicSide);
  protected
    procedure TearDown; override;
  published
    procedure TestAClientUpdate;
    procedure TestAServerUpdate;
    procedure TestRepeatedUpdatesOverALossyLink;
    procedure TestSimultaneousUpdates;
    procedure TestSimultaneousUpdatesOverALossyLink;
    procedure TestASecondUpdateIsRefusedAfterALossyHandshake;
    procedure TestNoUpdateBeforeConfirmation;
    procedure TestAnUpdateWaitsForAnAcknowledgmentAndThreeProbeTimeouts;
    procedure TestAReorderedPacketOfTheOldPhaseIsRead;
    procedure TestTheOldKeysAreGoneAfterThreeProbeTimeouts;
    procedure TestASecondUpdateWithoutAnAcknowledgmentIsRefused;
    procedure TestASecondUpdateAfterTheAcknowledgmentIsTaken;
    procedure TestOldKeysOnAHigherNumberAreDropped;
    procedure TestNewKeysOnALowerNumberAreRefused;
    procedure TestNewKeysBelowALaterOldPacketAreRefused;
    procedure TestAFlippedPhaseBitWithoutNewKeysChangesNothing;
  end;

implementation

{ TTestQuicKeyUpdate }

procedure TTestQuicKeyUpdate.TearDown;
begin
  FreeAndNil(FForge);
  FreeAndNil(FPair);
  inherited TearDown;
end;

procedure TTestQuicKeyUpdate.NewPair;
begin
  FForge := TSupportQuicForge.Create;
  FPair := FForge.NewPair;
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  Prime;
end;

function TTestQuicKeyUpdate.NewLossyPair(ASeed: Int32): Boolean;
begin
  FreeAndNil(FForge);
  FreeAndNil(FPair);
  FForge := TSupportQuicForge.Create;
  FPair := FForge.NewPair(UInt64(ASeed));
  FPair.Link.LossPercent := 15;
  FPair.Link.ReorderPercent := 20;
  FPair.Link.DuplicatePercent := 10;
  FPair.Connect;
  CheckTrue(FPair.Handshake(60000000), Format('seed %d: completes', [ASeed]));
  Result := FPair.Link.LostCount > 0;
  FPair.Client.Ping;
  FPair.Server.Ping;
  FPair.RunFor(10000000);
end;

procedure TTestQuicKeyUpdate.Prime;
begin
  FPair.Client.Ping;
  FPair.Server.Ping;
  FPair.RunFor(1000000);
end;

function TTestQuicKeyUpdate.Updates(ASide: TQuicSide; const ADetail: string): Int32;
begin
  Result := FPair.Recorder(ASide).CountDetail(TQuicTraceEventKind.KeyUpdated, ADetail);
end;

function TTestQuicKeyUpdate.Discards(ASide: TQuicSide): Int32;
begin
  Result := FPair.Recorder(ASide).CountDetail(TQuicTraceEventKind.KeyDiscarded,
    'previous phase');
end;

function TTestQuicKeyUpdate.Received(ASide: TQuicSide): Int32;
begin
  Result := FPair.Recorder(ASide).CountOf(TQuicTraceEventKind.PacketReceived,
    TQuicPacketSpace.ApplicationData);
end;

function TTestQuicKeyUpdate.Forged(ASide: TQuicSide): UInt64;
begin
  Result := (FPair.Connection(ASide) as TQuicConnection).ForgedPackets;
end;

procedure TTestQuicKeyUpdate.CheckTransfers(const AName: string);
var
  LSide: TQuicSide;
begin
  for LSide := Low(TQuicSide) to High(TQuicSide) do
  begin
    CheckTrue(FPair.Transfer(LSide, TSupportQuicPair.Pattern(30000, 3), 30000000),
      AName + ': data arrives');
    CheckTrue(FPair.Connection(LSide).State = TQuicConnectionState.Established,
      AName + ': open');
  end;
end;

procedure TTestQuicKeyUpdate.CheckKeyUpdateError(ASide: TQuicSide);
var
  LError: TQuicConnectionError;
begin
  CheckTrue(FPair.Connection(ASide).State = TQuicConnectionState.Closing, 'closing');
  LError := FPair.LostError(ASide);
  CheckEquals(Ord(TQuicConnectionErrorKind.TransportLocal), Ord(LError.Kind), 'kind');
  CheckEqualsUInt64(TQuicTransportErrorCodes.KeyUpdateError, LError.Code, 'KEY_UPDATE_ERROR');
end;

procedure TTestQuicKeyUpdate.CheckUpdate(AInitiator: TQuicSide);
begin
  NewPair;
  CheckTrue(FPair.Connection(AInitiator).InitiateKeyUpdate(FPair.Clock.Now), 'updated');
  CheckEquals(1, Updates(AInitiator, 'local'), 'the initiator');
  CheckTransfers('after the update');
  CheckEquals(1, Updates(AInitiator.Peer, 'peer'), 'the peer follows');
  CheckEquals(0, Updates(AInitiator.Peer, 'local'), 'once');
  CheckEquals(0, Updates(AInitiator, 'peer'), 'not answered back');
  FPair.RunFor(1000000);
  CheckEquals(1, Discards(AInitiator), 'old keys discarded');
  CheckEquals(1, Discards(AInitiator.Peer), 'and the peer''s');
end;

procedure TTestQuicKeyUpdate.TestAClientUpdate;
begin
  CheckUpdate(TQuicSide.Client);
end;

procedure TTestQuicKeyUpdate.TestAServerUpdate;
begin
  CheckUpdate(TQuicSide.Server);
end;

procedure TTestQuicKeyUpdate.TestRepeatedUpdatesOverALossyLink;
var
  LI: Int32;
  LSide: TQuicSide;
begin
  NewPair;
  FPair.Link.LossPercent := 8;
  FPair.Link.ReorderPercent := 15;
  FPair.Link.DuplicatePercent := 8;
  for LI := 0 to 5 do
  begin
    if (LI and 1) = 0 then
      LSide := TQuicSide.Client
    else
      LSide := TQuicSide.Server;
    FPair.Client.Ping;
    FPair.Server.Ping;
    FPair.RunFor(2000000);
    CheckTrue(FPair.Connection(LSide).InitiateKeyUpdate(FPair.Clock.Now), 'update');
    CheckTransfers('round ' + IntToStr(LI));
  end;
  CheckTrue(FPair.Link.LostCount > 0, 'something was lost');
  CheckEquals(3, Updates(TQuicSide.Client, 'local'), 'the client''s own');
  CheckEquals(3, Updates(TQuicSide.Client, 'peer'), 'the server''s');
  CheckEquals(3, Updates(TQuicSide.Server, 'local'), 'the server''s own');
  CheckEquals(3, Updates(TQuicSide.Server, 'peer'), 'the client''s');
end;

procedure TTestQuicKeyUpdate.TestSimultaneousUpdates;
begin
  NewPair;
  CheckTrue(FPair.Client.InitiateKeyUpdate(FPair.Clock.Now), 'the client');
  CheckTrue(FPair.Server.InitiateKeyUpdate(FPair.Clock.Now), 'the server');
  FPair.Client.Ping;
  FPair.Server.Ping;
  CheckTransfers('both updated');
  CheckEquals(0, Updates(TQuicSide.Client, 'peer'), 'one phase, not two');
  CheckEquals(0, Updates(TQuicSide.Server, 'peer'), 'one phase, not two');
end;

procedure TTestQuicKeyUpdate.TestSimultaneousUpdatesOverALossyLink;
var
  LName: string;
  LSeeds: TSupportQuicLossySeeds;
  LSeed: Int32;
  LLost: Boolean;
begin
  LSeeds := TSupportQuicLossySeeds.Create(8);
  while LSeeds.Next(LSeed) do
  begin
    LName := Format('seed %d', [LSeed]);
    LLost := NewLossyPair(LSeed);
    CheckTrue(FPair.Client.InitiateKeyUpdate(FPair.Clock.Now), LName + ': the client');
    CheckTrue(FPair.Server.InitiateKeyUpdate(FPair.Clock.Now), LName + ': the server');
    FPair.Client.Ping;
    FPair.Server.Ping;
    CheckTransfers(LName);
    CheckEquals(0, Updates(TQuicSide.Client, 'peer'), LName + ': one phase, not two');
    CheckEquals(0, Updates(TQuicSide.Server, 'peer'), LName + ': one phase, not two');
    LSeeds.Ran(LLost);
  end;
end;

procedure TTestQuicKeyUpdate.TestASecondUpdateIsRefusedAfterALossyHandshake;
var
  LSeeds: TSupportQuicLossySeeds;
  LSeed: Int32;
  LLost: Boolean;
begin
  LSeeds := TSupportQuicLossySeeds.Create(6);
  while LSeeds.Next(LSeed) do
  begin
    LLost := NewLossyPair(LSeed);
    FPair.Deliver(TQuicSide.Server, FForge.Ping(TQuicSide.Server, 1, 1000));
    FPair.Deliver(TQuicSide.Server, FForge.Ping(TQuicSide.Server, 2, 1001));
    CheckKeyUpdateError(TQuicSide.Server);
    LSeeds.Ran(LLost);
  end;
end;

procedure TTestQuicKeyUpdate.TestNoUpdateBeforeConfirmation;
var
  LNow: TQuicInstant;
begin
  FForge := TSupportQuicForge.Create;
  FPair := FForge.NewPair;
  FPair.Connect;
  LNow := FPair.Clock.Now;
  CheckFalse(FPair.Client.InitiateKeyUpdate(LNow), 'before the handshake');
  while (FPair.Server = nil) or
    (FPair.Client.State <> TQuicConnectionState.Established) do
  begin
    CheckTrue(FPair.Step, 'progress');
    CheckFalse(FPair.Client.InitiateKeyUpdate(FPair.Clock.Now) and
      not FPair.Saw(TQuicSide.Client, TQuicConnectionEventKind.HandshakeConfirmed),
      'before confirmation');
  end;
  CheckEquals(0, Updates(TQuicSide.Client, 'local'), 'nothing happened');
end;

procedure TTestQuicKeyUpdate.TestAnUpdateWaitsForAnAcknowledgmentAndThreeProbeTimeouts;
begin
  NewPair;
  CheckTrue(FPair.Client.InitiateKeyUpdate(FPair.Clock.Now), 'the first');
  CheckFalse(FPair.Client.InitiateKeyUpdate(FPair.Clock.Now), 'nothing acknowledged yet');
  FPair.Client.Ping;
  while FPair.Client.Info.BytesInFlight = 0 do
    CheckTrue(FPair.Step, 'sent');
  while FPair.Client.Info.BytesInFlight > 0 do
    CheckTrue(FPair.Step, 'acknowledged');
  CheckFalse(FPair.Client.InitiateKeyUpdate(FPair.Clock.Now),
    'within three probe timeouts of the acknowledgment');
  // before three probe timeouts have passed, and not much after (RFC 9001 6.5)
  FPair.RunFor(ThreePtoLeast - 1);
  CheckFalse(FPair.Client.InitiateKeyUpdate(FPair.Clock.Now), 'one probe timeout is not three');
  FPair.RunFor(ThreePtoMost - ThreePtoLeast + 1);
  CheckTrue(FPair.Client.InitiateKeyUpdate(FPair.Clock.Now), 'the second');
  CheckTransfers('after the second');
end;

procedure TTestQuicKeyUpdate.TestAReorderedPacketOfTheOldPhaseIsRead;
var
  LOld: TBytes;
  LReceived: Int32;
begin
  NewPair;
  // a packet of the first phase that arrives after those of the second
  FPair.Link.Block(TQuicSide.Server, True);
  FPair.Client.Ping;
  FPair.Flush;
  LOld := FPair.Sent(FPair.SentCount - 1).Data;
  FPair.Link.Block(TQuicSide.Server, False);
  CheckTrue(FPair.Client.InitiateKeyUpdate(FPair.Clock.Now), 'updated');
  FPair.Client.Ping;
  FPair.Flush;
  while Updates(TQuicSide.Server, 'peer') = 0 do
    CheckTrue(FPair.Step, 'the server follows');
  LReceived := Received(TQuicSide.Server);
  FPair.Deliver(TQuicSide.Server, LOld);
  CheckEquals(LReceived + 1, Received(TQuicSide.Server), 'read with the old keys');
  CheckTransfers('after it');
end;

procedure TTestQuicKeyUpdate.TestTheOldKeysAreGoneAfterThreeProbeTimeouts;
var
  LOld: TBytes;
  LReceived: Int32;
begin
  NewPair;
  FPair.Link.Block(TQuicSide.Server, True);
  FPair.Client.Ping;
  FPair.Flush;
  LOld := FPair.Sent(FPair.SentCount - 1).Data;
  FPair.Link.Block(TQuicSide.Server, False);
  CheckTrue(FPair.Client.InitiateKeyUpdate(FPair.Clock.Now), 'updated');
  FPair.Client.Ping;
  while Updates(TQuicSide.Server, 'peer') = 0 do
    CheckTrue(FPair.Step, 'the server follows');
  // the old keys are kept for three probe timeouts from the update (RFC 9001 6.5)
  FPair.RunFor(ThreePtoLeast - 1);
  CheckEquals(0, Discards(TQuicSide.Server), 'kept for more than one or two');
  FPair.RunFor(ThreePtoMost - ThreePtoLeast + 1);
  CheckEquals(1, Discards(TQuicSide.Server), 'discarded');
  LReceived := Received(TQuicSide.Server);
  FPair.Deliver(TQuicSide.Server, LOld);
  CheckEquals(LReceived, Received(TQuicSide.Server), 'not read');
  CheckEqualsUInt64(1, Forged(TQuicSide.Server), 'and counted');
  CheckTrue(FPair.Server.State = TQuicConnectionState.Established, 'the connection goes on');
end;

procedure TTestQuicKeyUpdate.TestASecondUpdateWithoutAnAcknowledgmentIsRefused;
begin
  NewPair;
  FPair.Deliver(TQuicSide.Server, FForge.Ping(TQuicSide.Server, 1, 1000));
  CheckEquals(1, Updates(TQuicSide.Server, 'peer'), 'the first update');
  // the server has sent nothing since
  FPair.Deliver(TQuicSide.Server, FForge.Ping(TQuicSide.Server, 2, 1001));
  CheckKeyUpdateError(TQuicSide.Server);
end;

procedure TTestQuicKeyUpdate.TestASecondUpdateAfterTheAcknowledgmentIsTaken;
begin
  NewPair;
  // the client never sent the forged numbers, so their acknowledgments must not reach it
  FPair.Link.Block(TQuicSide.Client, True);
  FPair.Deliver(TQuicSide.Server, FForge.Ping(TQuicSide.Server, 1, 1000));
  FPair.RunFor(100000);
  FPair.Deliver(TQuicSide.Server, FForge.Ping(TQuicSide.Server, 2, 1001));
  CheckEquals(2, Updates(TQuicSide.Server, 'peer'), 'both taken');
  CheckTrue(FPair.Server.State = TQuicConnectionState.Established, 'open');
end;

procedure TTestQuicKeyUpdate.TestOldKeysOnAHigherNumberAreDropped;
var
  LReceived: Int32;
begin
  NewPair;
  FPair.Deliver(TQuicSide.Server, FForge.Ping(TQuicSide.Server, 1, 1000));
  LReceived := Received(TQuicSide.Server);
  // a number above those of the new keys is tried with the next keys alone
  FPair.Deliver(TQuicSide.Server, FForge.Ping(TQuicSide.Server, 0, 1001));
  CheckEquals(LReceived, Received(TQuicSide.Server), 'not read');
  CheckEqualsUInt64(1, Forged(TQuicSide.Server), 'counted as a forgery');
  CheckTrue(FPair.Server.State = TQuicConnectionState.Established, 'the connection goes on');
end;

procedure TTestQuicKeyUpdate.TestNewKeysOnALowerNumberAreRefused;
begin
  NewPair;
  FPair.Deliver(TQuicSide.Server, FForge.Ping(TQuicSide.Server, 0, 1001));
  FPair.Deliver(TQuicSide.Server, FForge.Ping(TQuicSide.Server, 1, 1000));
  CheckKeyUpdateError(TQuicSide.Server);
end;

procedure TTestQuicKeyUpdate.TestNewKeysBelowALaterOldPacketAreRefused;
begin
  NewPair;
  FPair.Deliver(TQuicSide.Server, FForge.Ping(TQuicSide.Server, 1, 1005));
  // a late packet of the old keys, then one of the new keys with a number below it
  FPair.Deliver(TQuicSide.Server, FForge.Ping(TQuicSide.Server, 0, 1003));
  CheckTrue(FPair.Server.State = TQuicConnectionState.Established, 'the late one is taken');
  FPair.Deliver(TQuicSide.Server, FForge.Ping(TQuicSide.Server, 1, 1002));
  CheckKeyUpdateError(TQuicSide.Server);
end;

procedure TTestQuicKeyUpdate.TestAFlippedPhaseBitWithoutNewKeysChangesNothing;
begin
  NewPair;
  FPair.Deliver(TQuicSide.Server, FForge.PingWithPhase(TQuicSide.Server, 0, True, 1000));
  CheckEqualsUInt64(1, Forged(TQuicSide.Server), 'counted');
  CheckEquals(0, Updates(TQuicSide.Server, 'peer'), 'no update');
  CheckTransfers('after it');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicKeyUpdate);
{$ELSE}
  RegisterTest(TTestQuicKeyUpdate.Suite);
{$ENDIF FPC}

end.
