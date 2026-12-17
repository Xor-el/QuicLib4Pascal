{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicAeadLimitTests;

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
  QlpQuicPacketHeader,
  QlpQuicFrame,
  QlpQuicTransportErrorCodes,
  QlpQuicTraceTypes,
  QlpQuicConnectionTypes,
  QlpCipherSuiteFacts,
  QlpQuicConnection,
  SupportQuicPair,
  SupportQuicWire,
  SupportQuicForge,
  SupportQuicLinkSimulator,
  QuicLibTestBase;

type
  /// <summary>The AEAD usage limits (RFC 9001 6.6) over real TLS and packet
  /// protection.</summary>
  TTestQuicAeadLimit = class(TQuicLibTestCaseBase)
  strict private
  var
    FPair: TSupportQuicPair;
    FForge: TSupportQuicForge;
    // the one suite both sides offer
    FSuite: UInt16;
    // a new pair of the suite ASuite over a link seeded with ASeed
    procedure UsePair(ASuite: UInt16; ASeed: UInt64);
    function Connection(ASide: TQuicSide): TQuicConnection;
    function Facts: TCipherSuiteFacts;
    // a packet of AType protected with other keys
    function ForgedPacket(ASide: TQuicSide; AType: TQuicPacketType; ANumber: UInt64): TBytes;
    procedure Established;
    procedure CheckLimitReached(ASide: TQuicSide);
    // over a lossy link when ASeed is above 0; the forged packets do not cross it. True when
    // the handshake lost something
    function CheckIntegrityLimit(ASeed: Int32): Boolean;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestTheIntegrityLimitCountsAcrossSpacesAndKeyPhases;
    procedure TestTheIntegrityLimitAfterALossyHandshake;
    procedure TestHalfTheConfidentialityLimitUpdatesTheKeys;
    procedure TestAKeyAtTheConfidentialityLimitThatCannotUpdateEndsTheConnection;
    procedure TestTheLimitsOfChaCha20Poly1305AreItsOwn;
  end;

implementation

{ TTestQuicAeadLimit }

procedure TTestQuicAeadLimit.SetUp;
begin
  inherited SetUp;
  UsePair(TCipherSuiteCodes.Aes128GcmSha256, 1);
end;

procedure TTestQuicAeadLimit.UsePair(ASuite: UInt16; ASeed: UInt64);
begin
  FreeAndNil(FPair);
  FreeAndNil(FForge);
  FSuite := ASuite;
  FForge := TSupportQuicForge.Create;
  FPair := FForge.NewPair(ASeed, TArray<UInt16>.Create(ASuite));
end;

procedure TTestQuicAeadLimit.TearDown;
begin
  FreeAndNil(FPair);
  FreeAndNil(FForge);
  inherited TearDown;
end;

function TTestQuicAeadLimit.Connection(ASide: TQuicSide): TQuicConnection;
begin
  Result := FPair.Connection(ASide) as TQuicConnection;
end;

function TTestQuicAeadLimit.Facts: TCipherSuiteFacts;
begin
  CheckTrue(TCipherSuiteSupport.TryGet(FSuite, Result), 'facts');
end;

function TTestQuicAeadLimit.ForgedPacket(ASide: TQuicSide; AType: TQuicPacketType;
  ANumber: UInt64): TBytes;
var
  LFrames: TArray<TQuicFrame>;
  LPadTo: Int32;
begin
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  LPadTo := 100;
  if AType = TQuicPacketType.Initial then
    LPadTo := 1200;
  Result := TSupportQuicWire.Forge(ASide, AType, ANumber, LFrames, nil, LPadTo);
end;

procedure TTestQuicAeadLimit.Established;
begin
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  FPair.Client.Ping;
  FPair.Server.Ping;
  FPair.RunFor(1000000);
end;

procedure TTestQuicAeadLimit.CheckLimitReached(ASide: TQuicSide);
var
  LError: TQuicConnectionError;
begin
  CheckTrue(FPair.Connection(ASide).State = TQuicConnectionState.Closing, 'closing');
  LError := FPair.LostError(ASide);
  CheckEquals(Ord(TQuicConnectionErrorKind.TransportLocal), Ord(LError.Kind), 'kind');
  CheckEqualsUInt64(TQuicTransportErrorCodes.AeadLimitReached, LError.Code,
    'AEAD_LIMIT_REACHED');
end;

procedure TTestQuicAeadLimit.TestTheIntegrityLimitCountsAcrossSpacesAndKeyPhases;
begin
  CheckIntegrityLimit(0);
end;

procedure TTestQuicAeadLimit.TestTheIntegrityLimitAfterALossyHandshake;
var
  LSeeds: TSupportQuicLossySeeds;
  LSeed: Int32;
begin
  LSeeds := TSupportQuicLossySeeds.Create(4);
  while LSeeds.Next(LSeed) do
    LSeeds.Ran(CheckIntegrityLimit(LSeed));
end;

function TTestQuicAeadLimit.CheckIntegrityLimit(ASeed: Int32): Boolean;
var
  LReceived: Int32;
begin
  if ASeed > 0 then
  begin
    UsePair(FSuite, UInt64(ASeed));
    FPair.Link.LossPercent := 15;
    FPair.Link.ReorderPercent := 20;
    FPair.Link.DuplicatePercent := 10;
  end;
  FPair.Connect;
  // the server has Initial and Handshake keys once its flight is out
  while (FPair.Server = nil) or (FPair.Recorder(TQuicSide.Server).CountOf(
    TQuicTraceEventKind.PacketSent, TQuicPacketSpace.Handshake) = 0) do
    CheckTrue(FPair.Step, 'the server''s flight');
  Connection(TQuicSide.Server).AddForgedPackets(Facts.IntegrityLimit - 3);
  FPair.Deliver(TQuicSide.Server, ForgedPacket(TQuicSide.Server, TQuicPacketType.Initial, 900));
  FPair.Deliver(TQuicSide.Server, ForgedPacket(TQuicSide.Server, TQuicPacketType.Handshake,
    901));
  CheckEqualsUInt64(Facts.IntegrityLimit - 1, Connection(TQuicSide.Server).ForgedPackets,
    'both counted');

  CheckTrue(FPair.Handshake(60000000), 'completes');
  Result := FPair.Link.LostCount > 0;
  FPair.Client.Ping;
  FPair.Server.Ping;
  FPair.RunFor(10000000);
  FPair.Deliver(TQuicSide.Server, ForgedPacket(TQuicSide.Server, TQuicPacketType.OneRtt, 902));
  CheckEqualsUInt64(Facts.IntegrityLimit, Connection(TQuicSide.Server).ForgedPackets,
    'at the limit');
  CheckTrue(FPair.Server.State = TQuicConnectionState.Established, 'not past it');

  CheckTrue(FPair.Client.InitiateKeyUpdate(FPair.Clock.Now), 'a key update');
  CheckTrue(FPair.Transfer(TQuicSide.Client, TSupportQuicPair.Pattern(1000, 1), 60000000),
    'the next phase');
  CheckTrue(FPair.Server.State = TQuicConnectionState.Established, 'the count stays');
  FPair.Deliver(TQuicSide.Server, ForgedPacket(TQuicSide.Server, TQuicPacketType.OneRtt, 903));
  CheckLimitReached(TQuicSide.Server);

  LReceived := FPair.Recorder(TQuicSide.Server).Count(TQuicTraceEventKind.PacketReceived);
  FPair.Client.Ping;
  FPair.RunFor(100000);
  CheckEquals(LReceived,
    FPair.Recorder(TQuicSide.Server).Count(TQuicTraceEventKind.PacketReceived),
    'nothing more is processed');
end;

procedure TTestQuicAeadLimit.TestHalfTheConfidentialityLimitUpdatesTheKeys;
begin
  Established;
  Connection(TQuicSide.Client).AddSealedPackets(Facts.ConfidentialityLimit div 2);
  CheckTrue(FPair.Transfer(TQuicSide.Client, TSupportQuicPair.Pattern(20000, 1), 5000000),
    'data arrives');
  CheckEquals(1, FPair.Recorder(TQuicSide.Client).CountDetail(TQuicTraceEventKind.KeyUpdated,
    'local'), 'the client updated');
  CheckEquals(1, FPair.Recorder(TQuicSide.Server).CountDetail(TQuicTraceEventKind.KeyUpdated,
    'peer'), 'the server followed');
  CheckTrue(FPair.Client.State = TQuicConnectionState.Established, 'open');
end;

procedure TTestQuicAeadLimit.TestAKeyAtTheConfidentialityLimitThatCannotUpdateEndsTheConnection;
const
  // the packets kept back to close with
  Reserve = 1024;
var
  LSent, LPings: Int32;
begin
  Established;
  CheckTrue(FPair.Client.InitiateKeyUpdate(FPair.Clock.Now), 'a key update');
  // nothing reaches the client, so no packet of the new keys is acknowledged and there is no
  // further update
  FPair.Link.Block(TQuicSide.Client, True);
  Connection(TQuicSide.Client).AddSealedPackets(Facts.ConfidentialityLimit - Reserve - 3);
  LSent := FPair.Recorder(TQuicSide.Client).CountOf(TQuicTraceEventKind.PacketSent,
    TQuicPacketSpace.ApplicationData);
  FPair.Client.Ping;
  FPair.Flush;
  CheckTrue(FPair.Client.State = TQuicConnectionState.Established, 'under the reserve');
  LPings := 1;
  while (FPair.Client.State = TQuicConnectionState.Established) and (LPings < 10) do
  begin
    FPair.Client.Ping;
    FPair.Flush;
    Inc(LPings);
  end;
  CheckLimitReached(TQuicSide.Client);
  // the close went out with the packets of the keys still short of their limit
  CheckTrue(FPair.Recorder(TQuicSide.Client).CountOf(TQuicTraceEventKind.PacketSent,
    TQuicPacketSpace.ApplicationData) - LSent < Reserve, 'before the limit');
  FPair.RunFor(100000);
  CheckEqualsUInt64(TQuicTransportErrorCodes.AeadLimitReached, FPair.Server.Error.Code,
    'and the server learns why');
end;

procedure TTestQuicAeadLimit.TestTheLimitsOfChaCha20Poly1305AreItsOwn;
begin
  UsePair(TCipherSuiteCodes.ChaCha20Poly1305Sha256, 1);
  CheckFalse(Facts.HasConfidentialityLimit, 'no confidentiality limit');
  CheckEqualsUInt64(UInt64(1) shl 36, Facts.IntegrityLimit, 'the integrity limit');
  CheckIntegrityLimit(0);
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicAeadLimit);
{$ELSE}
  RegisterTest(TTestQuicAeadLimit.Suite);
{$ENDIF FPC}

end.
