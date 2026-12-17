{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicPreferredAddressTests;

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
  QlpQuicConnectionTypes,
  QlpConnectionPaths,
  QlpIQuicPaths,
  SupportQuicPair,
  SupportQuicWire,
  QuicLibTestBase;

type
  /// <summary>A server's preferred address and the client's move to it (RFC 9000 9.6), over a
  /// pair whose server host has two addresses.</summary>
  TTestQuicPreferredAddress = class(TQuicLibTestCaseBase)
  strict private
  var
    FPair: TSupportQuicPair;
    // the addresses of the client's host, and of the server's
    FFirst, FSecond, FMain, FPreferred: TQuicAddress;
    FKind: TSupportQuicAddressKind;
    class function Ipv4(AFirst, ALast: Byte; APort: UInt16): TQuicAddress; static;
    class function Mapped(AFirst, ALast: Byte; APort: UInt16): TQuicAddress; static;
    class function Ipv6(ALast: Byte; APort: UInt16): TQuicAddress; static;
    function NewSetup: TSupportQuicSetup;
    // frees ASetup; a pair that is connecting, the server's host having a second address
    procedure Connect(ASetup: TSupportQuicSetup);
    // the same, with the handshake confirmed and the client's probe not answered yet
    procedure Confirm(ASetup: TSupportQuicSetup); overload;
    procedure Confirm; overload;
    function Paths: IQuicPaths;
    function CurrentInfo(ASide: TQuicSide): TQuicPathInfo;
    procedure CheckAddress(const AExpected, AActual: TQuicAddress; const AMessage: string);
    procedure CheckResult(AExpected, AActual: TQuicPathRequestResult; const AMessage: string);
    function Events(ASide: TQuicSide; AKind: TQuicConnectionEventKind): Int32;
    function LastEvent(ASide: TQuicSide;
      AKind: TQuicConnectionEventKind): TQuicConnectionEvent;
    procedure CheckDataMoves(const AMessage: string);
    // the datagrams sent towards ATowards since the AFrom-th to ARemote, from ALocal; an
    // address of family None is any
    function SentBetween(ATowards: TQuicSide; const ALocal, ARemote: TQuicAddress;
      AFrom: Int32): TArray<TSupportQuicSent>;
    function AnyAddress: TQuicAddress;
    // a 1-RTT packet of the client with one frame of AKind, padded to 1200 bytes
    function ClientPacket(ANumber: UInt64; AKind: TQuicFrameKind; const AData: TBytes): TBytes;
    // hands the server a packet of the client on ALocal, and sends what it has to say
    procedure ToServer(const ALocal: TQuicAddress; const AData: TBytes);
    // the data of the challenge the server sent from ALocal to ARemote since the AFrom-th
    // datagram
    function ChallengeFrom(const ALocal, ARemote: TQuicAddress; AFrom: Int32): TBytes;
    // the last frame of AKind in ASent, and the packet it is in
    function TryFindFrame(const ASent: TArray<TSupportQuicSent>; ATowards: TQuicSide;
      AKind: TQuicFrameKind; out APacket: TSupportQuicPacket;
      out AFrame: TQuicFrame): Boolean;
    // a server that has heard from the client on its preferred address, before the path there
    // is validated, the client probing nothing by itself; the data of the server's challenge
    function HeardOnPreferred(ANumber: UInt64): TBytes;
    procedure CheckMoved(const AMessage: string);
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestTheClientMovesToThePreferredAddress;
    procedure TestTheMoveSpansATransfer;
    procedure TestTheMoveIsAnnouncedAtOnce;
    procedure TestTheServerFollowsTheClientAtAnotherAddress;
    procedure TestADelayedPacketOnTheOldAddressIsRead;
    procedure TestTheMoveGivesUpTheProbesOfTheAddressLeft;
    procedure TestAMappedClientMovesToTheMappedForm;
    procedure TestAnIpv6ClientMovesToTheIpv6Address;
    procedure TestOnlyTheFamilyOfTheServerAddressIsUsed;
    procedure TestTheChoiceOfAPreferredAddress;
    procedure TestTheMoveIsMadeWithMigrationDisabled;
    procedure TestTheClientStaysWhenTheAddressIsUnreachable;
    procedure TestTheClientThatOptsOutStays;
    procedure TestTheServerKeepsTheOriginalUntilValidated;
    procedure TestALaterPacketOnTheOriginalCancelsTheMove;
    procedure TestTheServerGivesUpAPreferredPathThatIsNotAnswered;
    procedure TestNothingAtTheOldAddressMovesTheServerBack;
    procedure TestTheClientDoesNotGoBack;
    procedure TestASwitchBeforeTheMoveProbesFromTheNewAddress;
    procedure TestAFailedSwitchProbesAgainFromTheOldAddress;
    procedure TestASwitchToThePreferredPathWaitsForValidation;
  end;

implementation

{ TTestQuicPreferredAddress }

procedure TTestQuicPreferredAddress.SetUp;
begin
  inherited SetUp;
  FKind := TSupportQuicAddressKind.Ipv4;
end;

procedure TTestQuicPreferredAddress.TearDown;
begin
  FreeAndNil(FPair);
  inherited TearDown;
end;

class function TTestQuicPreferredAddress.Ipv4(AFirst, ALast: Byte;
  APort: UInt16): TQuicAddress;
begin
  Result := Default(TQuicAddress);
  Result.Family := TQuicAddressFamily.IPv4;
  Result.Port := APort;
  Result.Octets[0] := AFirst;
  Result.Octets[3] := ALast;
end;

class function TTestQuicPreferredAddress.Mapped(AFirst, ALast: Byte;
  APort: UInt16): TQuicAddress;
begin
  Result := Default(TQuicAddress);
  Result.Family := TQuicAddressFamily.IPv6;
  Result.Port := APort;
  Result.Octets[10] := $FF;
  Result.Octets[11] := $FF;
  Result.Octets[12] := AFirst;
  Result.Octets[15] := ALast;
end;

class function TTestQuicPreferredAddress.Ipv6(ALast: Byte; APort: UInt16): TQuicAddress;
begin
  Result := Default(TQuicAddress);
  Result.Family := TQuicAddressFamily.IPv6;
  Result.Port := APort;
  Result.Octets[0] := $FD;
  Result.Octets[15] := ALast;
end;

function TTestQuicPreferredAddress.NewSetup: TSupportQuicSetup;
begin
  Result := TSupportQuicSetup.CreateMock;
  Result.WithoutPathMtu;
  Result.PreferredAddressIpv4 := Ipv4(10, 9, 4434);
  Result.ClientTransport.WithMaxIdleTimeoutMs(600000);
  Result.ServerTransport.WithMaxIdleTimeoutMs(600000);
end;

procedure TTestQuicPreferredAddress.Connect(ASetup: TSupportQuicSetup);
var
  LPreferredIpv6: TQuicAddress;
begin
  FreeAndNil(FPair);
  LPreferredIpv6 := ASetup.PreferredAddressIpv6;
  try
    FPreferred := ASetup.PreferredAddressIpv4;
    FPair := ASetup.NewPair;
  finally
    ASetup.Free;
  end;
  FPair.IssueConnectionIds := True;
  FPair.UseAddresses(FKind);
  FFirst := FPair.ClientAddress;
  FSecond := FFirst;
  FSecond.Port := FFirst.Port + 1;
  case FKind of
    TSupportQuicAddressKind.Ipv4:
      FMain := Ipv4(10, 1, TSupportQuicPair.ServerPort);
    TSupportQuicAddressKind.MappedIpv4:
      begin
        FMain := Mapped(10, 1, TSupportQuicPair.ServerPort);
        FPreferred := Mapped(10, 9, 4434);
      end;
  else
    FMain := Ipv6(1, TSupportQuicPair.ServerPort);
    FPreferred := LPreferredIpv6;
  end;
  FPair.ClientLocal := FFirst;
  FPair.ServerLocal := FMain;
  FPair.AddClientAddress(FSecond);
  FPair.AddServerAddress(FPreferred);
  FPair.Connect;
end;

procedure TTestQuicPreferredAddress.Confirm(ASetup: TSupportQuicSetup);
begin
  Connect(ASetup);
  CheckTrue(FPair.Handshake(5000000), 'the handshake completes');
end;

procedure TTestQuicPreferredAddress.Confirm;
begin
  Confirm(NewSetup);
end;

function TTestQuicPreferredAddress.Paths: IQuicPaths;
begin
  Result := FPair.Client.Paths;
end;

function TTestQuicPreferredAddress.CurrentInfo(ASide: TQuicSide): TQuicPathInfo;
var
  LPaths: IQuicPaths;
begin
  LPaths := FPair.Connection(ASide).Paths;
  CheckTrue(LPaths.TryGetInfo(LPaths.Current, Result), 'a current path');
end;

procedure TTestQuicPreferredAddress.CheckAddress(const AExpected, AActual: TQuicAddress;
  const AMessage: string);
begin
  CheckTrue(TConnectionPaths.SameAddress(AExpected, AActual), AMessage);
end;

procedure TTestQuicPreferredAddress.CheckResult(AExpected, AActual: TQuicPathRequestResult;
  const AMessage: string);
begin
  CheckEquals(Ord(AExpected), Ord(AActual), AMessage);
end;

function TTestQuicPreferredAddress.Events(ASide: TQuicSide;
  AKind: TQuicConnectionEventKind): Int32;
begin
  Result := FPair.EventCount(ASide, AKind);
end;

function TTestQuicPreferredAddress.LastEvent(ASide: TQuicSide;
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

procedure TTestQuicPreferredAddress.CheckDataMoves(const AMessage: string);
begin
  CheckTrue(FPair.Transfer(TQuicSide.Client, TSupportQuicPair.Pattern(20000, 7), 20000000),
    AMessage + ': to the server');
  CheckTrue(FPair.Transfer(TQuicSide.Server, TSupportQuicPair.Pattern(20000, 9), 20000000),
    AMessage + ': to the client');
end;

function TTestQuicPreferredAddress.AnyAddress: TQuicAddress;
begin
  Result := Default(TQuicAddress);
end;

function TTestQuicPreferredAddress.SentBetween(ATowards: TQuicSide;
  const ALocal, ARemote: TQuicAddress; AFrom: Int32): TArray<TSupportQuicSent>;
var
  LI: Int32;
  LSent: TSupportQuicSent;
begin
  Result := nil;
  for LI := AFrom to FPair.SentCount - 1 do
  begin
    LSent := FPair.Sent(LI);
    if (LSent.Towards = ATowards) and
      ((ALocal.Family = TQuicAddressFamily.None) or
      TConnectionPaths.SameAddress(LSent.Local, ALocal)) and
      ((ARemote.Family = TQuicAddressFamily.None) or
      TConnectionPaths.SameAddress(LSent.Remote, ARemote)) then
    begin
      SetLength(Result, System.Length(Result) + 1);
      Result[High(Result)] := LSent;
    end;
  end;
end;

function TTestQuicPreferredAddress.ClientPacket(ANumber: UInt64; AKind: TQuicFrameKind;
  const AData: TBytes): TBytes;
var
  LFrames: TArray<TQuicFrame>;
begin
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(AKind);
  LFrames[0].DataOffset := 0;
  LFrames[0].DataLength := System.Length(AData);
  Result := TSupportQuicWire.ForgeTo(TQuicSide.Server,
    FPair.IssuedCid(TQuicSide.Server, 1), TQuicPacketType.OneRtt, ANumber, LFrames, AData,
    1200);
end;

procedure TTestQuicPreferredAddress.ToServer(const ALocal: TQuicAddress;
  const AData: TBytes);
begin
  FPair.InjectOn(TQuicSide.Server, ALocal, FFirst, AData);
  FPair.Flush;
end;

function TTestQuicPreferredAddress.TryFindFrame(const ASent: TArray<TSupportQuicSent>;
  ATowards: TQuicSide; AKind: TQuicFrameKind; out APacket: TSupportQuicPacket;
  out AFrame: TQuicFrame): Boolean;
var
  LPackets: TArray<TSupportQuicPacket>;
  LI, LJ, LK: Int32;
begin
  Result := False;
  for LI := 0 to System.Length(ASent) - 1 do
  begin
    LPackets := TSupportQuicWire.Parse(ASent[LI].Data, ATowards);
    for LJ := 0 to System.Length(LPackets) - 1 do
      for LK := 0 to System.Length(LPackets[LJ].Frames) - 1 do
        if LPackets[LJ].Frames[LK].Kind = AKind then
        begin
          APacket := LPackets[LJ];
          AFrame := LPackets[LJ].Frames[LK];
          Result := True;
        end;
  end;
end;

function TTestQuicPreferredAddress.ChallengeFrom(const ALocal, ARemote: TQuicAddress;
  AFrom: Int32): TBytes;
var
  LPacket: TSupportQuicPacket;
  LFrame: TQuicFrame;
begin
  CheckTrue(TryFindFrame(SentBetween(TQuicSide.Client, ALocal, ARemote, AFrom),
    TQuicSide.Client, TQuicFrameKind.PathChallenge, LPacket, LFrame), 'a challenge was sent');
  Result := System.Copy(LPacket.Data, LFrame.DataOffset, LFrame.DataLength);
end;

function TTestQuicPreferredAddress.HeardOnPreferred(ANumber: UInt64): TBytes;
var
  LSetup: TSupportQuicSetup;
  LFrom: Int32;
begin
  LSetup := NewSetup;
  LSetup.PreferredMigration := False;
  Confirm(LSetup);
  FPair.RunFor(1000000);
  LFrom := FPair.SentCount;
  ToServer(FPreferred, ClientPacket(ANumber, TQuicFrameKind.Ping, nil));
  Result := ChallengeFrom(FPreferred, FFirst, LFrom);
end;

procedure TTestQuicPreferredAddress.CheckMoved(const AMessage: string);
begin
  CheckAddress(FPreferred, CurrentInfo(TQuicSide.Client).Remote, AMessage + ': the client');
  CheckAddress(FPreferred, CurrentInfo(TQuicSide.Server).Local, AMessage + ': the server');
end;

procedure TTestQuicPreferredAddress.TestTheClientMovesToThePreferredAddress;
var
  LFrom, LI, LJ: Int32;
  LSent: TArray<TSupportQuicSent>;
  LPackets: TArray<TSupportQuicPacket>;
  LEvent: TQuicConnectionEvent;
begin
  Confirm;
  FPair.RunFor(1000000);
  CheckMoved('after the handshake');
  CheckEquals(1, Events(TQuicSide.Client, TQuicConnectionEventKind.PathValidated),
    'the probe was answered');
  CheckEquals(1, Events(TQuicSide.Client, TQuicConnectionEventKind.PathSwitched),
    'and the client moved');
  CheckEquals(0, Events(TQuicSide.Client, TQuicConnectionEventKind.PathValidationFailed),
    'no failure');
  LEvent := LastEvent(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated);
  CheckAddress(FPreferred, LEvent.Local, 'the server is told where it is now');
  CheckAddress(FFirst, LEvent.Remote, 'and where the client is');
  CheckEquals(1, Events(TQuicSide.Server, TQuicConnectionEventKind.PathValidated),
    'the server validated the path');
  // every datagram to the preferred address has the connection ID given with it
  LSent := SentBetween(TQuicSide.Server, AnyAddress, FPreferred, 0);
  CheckTrue(System.Length(LSent) > 0, 'sent to the preferred address');
  for LI := 0 to System.Length(LSent) - 1 do
  begin
    LPackets := TSupportQuicWire.Parse(LSent[LI].Data, TQuicSide.Server);
    for LJ := 0 to System.Length(LPackets) - 1 do
      CheckEqualBytes('the ID of sequence 1', FPair.IssuedCid(TQuicSide.Server, 1),
        LPackets[LJ].Dcid);
  end;
  LFrom := FPair.SentCount;
  CheckDataMoves('at the preferred address');
  CheckEquals(0,
    System.Length(SentBetween(TQuicSide.Client, FMain, AnyAddress, LFrom)),
    'the server sends from the preferred address only');
  CheckEquals(0,
    System.Length(SentBetween(TQuicSide.Server, AnyAddress, FPair.Sent(0).Remote, LFrom)),
    'the client sends to it only');
  FPair.RunFor(10000000);
  CheckEquals(1, Paths.Count, 'the path left is given up');
  CheckEquals(1, FPair.Server.Paths.Count, 'on both sides');
  CheckDataMoves('later');
end;

procedure TTestQuicPreferredAddress.TestTheMoveSpansATransfer;
var
  LData: TBytes;
begin
  Confirm;
  CheckAddress(FPair.Sent(0).Remote, CurrentInfo(TQuicSide.Client).Remote,
    'not moved yet');
  LData := TSupportQuicPair.Pattern(200000, 3);
  CheckTrue(FPair.Transfer(TQuicSide.Client, LData, 60000000), 'the data arrives');
  CheckMoved('during the transfer');
  CheckTrue(FPair.Transfer(TQuicSide.Server, LData, 60000000), 'and back');
end;

procedure TTestQuicPreferredAddress.TestTheMoveIsAnnouncedAtOnce;
var
  LPacket: TSupportQuicPacket;
  LFrame: TQuicFrame;
  LSent: TArray<TSupportQuicSent>;
  LI, LFrom: Int32;
  LResponse: TBytes;
begin
  Confirm;
  // the server's answer alone reaches the client, not the challenge it sends after it, so the
  // client owes nothing on the path when it moves
  LResponse := nil;
  while LResponse = nil do
  begin
    CheckTrue(FPair.Step, 'something is due');
    LSent := SentBetween(TQuicSide.Client, FPreferred, FFirst, 0);
    for LI := 0 to System.Length(LSent) - 1 do
    begin
      LPacket := TSupportQuicWire.Parse(LSent[LI].Data, TQuicSide.Client)[0];
      if TSupportQuicWire.Has(LPacket, TQuicFrameKind.PathResponse) then
        LResponse := LSent[LI].Data;
    end;
  end;
  LFrom := FPair.SentCount;
  FPair.InjectOn(TQuicSide.Client, FFirst, FPreferred, LResponse);
  FPair.Flush;
  CheckEquals(1, Events(TQuicSide.Client, TQuicConnectionEventKind.PathSwitched), 'moved');
  CheckTrue(TryFindFrame(SentBetween(TQuicSide.Server, AnyAddress, FPreferred, LFrom),
    TQuicSide.Server, TQuicFrameKind.Ping, LPacket, LFrame),
    'a packet that is not a probe goes at once (RFC 9000 9.6.2)');
  FPair.RunFor(1000000);
  CheckMoved('the server too');
end;

procedure TTestQuicPreferredAddress.TestTheServerFollowsTheClientAtAnotherAddress;
var
  LSetup: TSupportQuicSetup;
  LOther: TQuicAddress;
  LFrames: TArray<TQuicFrame>;
  LData, LChallenge: TBytes;
  LSent: TArray<TSupportQuicSent>;
  LPacket: TSupportQuicPacket;
  LFrame: TQuicFrame;
  LFrom, LI, LBytes: Int32;
begin
  LSetup := NewSetup;
  LSetup.PreferredMigration := False;
  Connect(LSetup);
  FPair.SendNewTokens := True;
  CheckTrue(FPair.Handshake(5000000), 'the handshake completes');
  FPair.RunFor(1000000);
  // as a NAT gives the client another address toward the preferred one (RFC 9000 9.6.3)
  LOther := FFirst;
  LOther.Octets[3] := 2;
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Ping);
  LData := TSupportQuicWire.ForgeTo(TQuicSide.Server, FPair.IssuedCid(TQuicSide.Server, 1),
    TQuicPacketType.OneRtt, 1000, LFrames, nil, 100);
  LFrom := FPair.SentCount;
  FPair.InjectOn(TQuicSide.Server, FPreferred, LOther, LData);
  FPair.Flush;
  LSent := SentBetween(TQuicSide.Client, FPreferred, LOther, LFrom);
  LBytes := 0;
  for LI := 0 to System.Length(LSent) - 1 do
    Inc(LBytes, System.Length(LSent[LI].Data));
  CheckTrue(LBytes <= 3 * System.Length(LData), 'within three times what came (RFC 9000 8.1)');
  LChallenge := ChallengeFrom(FPreferred, LOther, LFrom);
  LFrom := FPair.SentCount;
  FPair.InjectOn(TQuicSide.Server, FPreferred, LOther,
    ClientPacket(1001, TQuicFrameKind.PathResponse, LChallenge));
  FPair.Flush;
  CheckAddress(LOther,
    LastEvent(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated).Remote,
    'the server moves to the new address');
  CheckTrue(TryFindFrame(SentBetween(TQuicSide.Client, FPreferred, LOther, LFrom),
    TQuicSide.Client, TQuicFrameKind.NewToken, LPacket, LFrame), 'a token is sent');
  CheckTrue(FPair.ServerAcceptsToken(
    System.Copy(LPacket.Data, LFrame.DataOffset, LFrame.DataLength), LOther),
    'for the new address (RFC 9000 9.3)');
end;

procedure TTestQuicPreferredAddress.TestADelayedPacketOnTheOldAddressIsRead;
var
  LPacket: TSupportQuicPacket;
  LFrame: TQuicFrame;
  LFrom: Int32;
begin
  Confirm;
  FPair.RunFor(1000000);
  CheckMoved('moved');
  ToServer(FPreferred, ClientPacket(100001, TQuicFrameKind.Ping, nil));
  LFrom := FPair.SentCount;
  ToServer(FMain, ClientPacket(100000, TQuicFrameKind.Ping, nil));
  CheckTrue(TryFindFrame(SentBetween(TQuicSide.Client, AnyAddress, AnyAddress, LFrom),
    TQuicSide.Client, TQuicFrameKind.Ack, LPacket, LFrame), 'acknowledged (RFC 9000 9.6.2)');
  CheckEqualsUInt64(100001, LFrame.LargestAcknowledged, 'up to the newest');
  CheckEquals(1, Int32(LPacket.Data[LFrame.AckRangeOffset]), 'and the delayed one below it');
  CheckAddress(FPreferred, CurrentInfo(TQuicSide.Server).Local, 'the server stays');
end;

procedure TTestQuicPreferredAddress.TestTheMoveGivesUpTheProbesOfTheAddressLeft;
var
  LPath: TQuicPathId;
  LInfo: TQuicPathInfo;
begin
  Connect(NewSetup);
  FPair.CutClientAddress(FSecond);
  CheckTrue(FPair.Handshake(5000000), 'the handshake completes');
  CheckResult(TQuicPathRequestResult.Started,
    Paths.Probe(FPair.Clock.Now, FSecond, LPath), 'probed');
  while Events(TQuicSide.Client, TQuicConnectionEventKind.PathSwitched) = 0 do
    CheckTrue(FPair.Step, 'something is due');
  CheckFalse(Paths.TryGetInfo(LPath, LInfo),
    'the probe of the address left is given up (RFC 9000 9.6.3)');
  CheckEqualsUInt64(LPath,
    LastEvent(TQuicSide.Client, TQuicConnectionEventKind.PathValidationFailed).PathId,
    'and reported');
end;

procedure TTestQuicPreferredAddress.TestAMappedClientMovesToTheMappedForm;
var
  LSetup: TSupportQuicSetup;
begin
  FKind := TSupportQuicAddressKind.MappedIpv4;
  LSetup := NewSetup;
  // the server takes the datagrams only for knowing the mapped form to be its address
  LSetup.ServerMigration := False;
  Confirm(LSetup);
  FPair.RunFor(1000000);
  CheckMoved('a dual-stack host');
  CheckDataMoves('at the preferred address');
end;

procedure TTestQuicPreferredAddress.TestAnIpv6ClientMovesToTheIpv6Address;
var
  LSetup: TSupportQuicSetup;
begin
  FKind := TSupportQuicAddressKind.Ipv6;
  LSetup := NewSetup;
  LSetup.PreferredAddressIpv6 := Ipv6(9, 4434);
  Confirm(LSetup);
  FPair.RunFor(1000000);
  CheckMoved('over IPv6');
  CheckDataMoves('at the preferred address');
end;

procedure TTestQuicPreferredAddress.TestOnlyTheFamilyOfTheServerAddressIsUsed;
var
  LSetup: TSupportQuicSetup;
begin
  LSetup := NewSetup;
  LSetup.PreferredAddressIpv4 := AnyAddress;
  LSetup.PreferredAddressIpv6 := Ipv6(9, 4434);
  Confirm(LSetup);
  FPair.RunFor(1000000);
  CheckEquals(1, Paths.Count, 'nothing probed');
  CheckEquals(0, Events(TQuicSide.Client, TQuicConnectionEventKind.PathSwitched),
    'and no move');
  CheckDataMoves('at the first address');
end;

procedure TTestQuicPreferredAddress.TestTheChoiceOfAPreferredAddress;

  procedure Refused(const ARemote, APreferred: TQuicAddress; const AMessage: string);
  var
    LChosen, LNone: TQuicAddress;
  begin
    LNone := Default(TQuicAddress);
    CheckFalse(TConnectionPaths.TryChoosePreferred(ARemote, APreferred, LNone, LChosen),
      AMessage);
  end;

var
  LRemote, LLoopback, LChosen, LNone: TQuicAddress;
begin
  LNone := Default(TQuicAddress);
  LRemote := Ipv4(10, 1, 443);
  LLoopback := Ipv4(127, 1, 443);
  CheckTrue(TConnectionPaths.TryChoosePreferred(LRemote, Ipv4(10, 9, 443),
    Ipv6(9, 443), LChosen), 'a unicast address');
  CheckAddress(Ipv4(10, 9, 443), LChosen, 'of the family of the server address');
  CheckTrue(TConnectionPaths.TryChoosePreferred(Ipv6(1, 443), Ipv4(10, 9, 443),
    Ipv6(9, 443), LChosen), 'IPv6');
  CheckAddress(Ipv6(9, 443), LChosen, 'the IPv6 one');
  CheckTrue(TConnectionPaths.TryChoosePreferred(Mapped(10, 1, 443), Ipv4(10, 9, 443),
    Ipv6(9, 443), LChosen), 'mapped');
  CheckAddress(Mapped(10, 9, 443), LChosen, 'in the mapped form');
  Refused(LRemote, LNone, 'none');
  Refused(LRemote, Ipv4(10, 9, 0), 'no port (RFC 9000 18.2)');
  Refused(LRemote, Ipv4(0, 0, 443), 'unspecified');
  Refused(LRemote, Ipv4(224, 1, 443), 'multicast');
  Refused(LRemote, Ipv4(127, 1, 443), 'loopback from elsewhere (RFC 9000 21.5.6)');
  Refused(LRemote, LRemote, 'the address the client is at');
  CheckTrue(TConnectionPaths.TryChoosePreferred(LLoopback, Ipv4(127, 2, 443), LNone,
    LChosen), 'loopback of a server on loopback');
  LChosen := Ipv4(255, 255, 443);
  LChosen.Octets[1] := 255;
  LChosen.Octets[2] := 255;
  Refused(LRemote, LChosen, 'broadcast');
  CheckFalse(TConnectionPaths.TryChoosePreferred(Ipv6(1, 443), LNone,
    Mapped(10, 9, 443), LChosen), 'a mapped address is no IPv6 one');
end;

procedure TTestQuicPreferredAddress.TestTheMoveIsMadeWithMigrationDisabled;
var
  LSetup: TSupportQuicSetup;
  LPath: TQuicPathId;
  LInfo: TQuicPathInfo;
begin
  LSetup := NewSetup;
  LSetup.ServerMigration := False;
  Confirm(LSetup);
  CheckResult(TQuicPathRequestResult.MigrationDisabledByPeer,
    Paths.Probe(FPair.Clock.Now, FSecond, LPath), 'the client may not move by itself');
  FPair.RunFor(1000000);
  CheckMoved('but to the preferred address (RFC 9000 18.2)');
  CheckDataMoves('at the preferred address');
  CheckResult(TQuicPathRequestResult.Started,
    Paths.Probe(FPair.Clock.Now, FSecond, LPath),
    'and there the parameter no longer covers it');
  FPair.RunFor(1000000);
  CheckTrue(Paths.TryGetInfo(LPath, LInfo), 'the server answers the probe');
  CheckTrue(LInfo.Validated, 'validated');
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LPath), 'moves');
  CheckDataMoves('at another address of the client');
  CheckAddress(FSecond, CurrentInfo(TQuicSide.Server).Remote, 'the server follows');
  CheckAddress(FPreferred, CurrentInfo(TQuicSide.Server).Local, 'at the preferred one');
end;

procedure TTestQuicPreferredAddress.TestTheClientStaysWhenTheAddressIsUnreachable;
var
  LSetup: TSupportQuicSetup;
  LRemote: TQuicAddress;
begin
  // the client holds the first connection ID and the preferred one only, so the server has
  // sent none in NEW_CONNECTION_ID when the preferred one is retired (RFC 9000 19.16)
  LSetup := NewSetup;
  LSetup.ClientTransport.WithActiveConnectionIdLimit(2);
  Connect(LSetup);
  FPair.CutServerAddress(FPreferred);
  CheckTrue(FPair.Handshake(5000000), 'the handshake completes');
  LRemote := CurrentInfo(TQuicSide.Client).Remote;
  FPair.RunFor(10000000);
  CheckEquals(1, Events(TQuicSide.Client, TQuicConnectionEventKind.PathValidationFailed),
    'the probe fails');
  CheckEquals(0, Events(TQuicSide.Client, TQuicConnectionEventKind.PathSwitched), 'no move');
  CheckAddress(LRemote, CurrentInfo(TQuicSide.Client).Remote, 'the first address');
  CheckEquals(1, Paths.Count, 'the probed path is given up');
  CheckDataMoves('at the first address');
end;

procedure TTestQuicPreferredAddress.TestTheClientThatOptsOutStays;
var
  LSetup: TSupportQuicSetup;
begin
  LSetup := NewSetup;
  LSetup.PreferredMigration := False;
  Confirm(LSetup);
  FPair.RunFor(1000000);
  CheckEquals(0,
    System.Length(SentBetween(TQuicSide.Server, AnyAddress, FPreferred, 0)),
    'nothing goes to the preferred address');
  CheckEquals(1, Paths.Count, 'one path');
  CheckDataMoves('at the first address');
end;

procedure TTestQuicPreferredAddress.TestTheServerKeepsTheOriginalUntilValidated;
var
  LData: TBytes;
  LFrom, LI: Int32;
  LSent: TArray<TSupportQuicSent>;
begin
  LData := HeardOnPreferred(1000);
  CheckAddress(FMain, CurrentInfo(TQuicSide.Server).Local, 'not moved by the request');
  CheckEquals(0, Events(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'no migration yet');
  LFrom := FPair.SentCount;
  FPair.Server.Ping;
  FPair.Flush;
  LSent := SentBetween(TQuicSide.Client, FPreferred, AnyAddress, LFrom);
  for LI := 0 to System.Length(LSent) - 1 do
    CheckFalse(TSupportQuicWire.Has(
      TSupportQuicWire.Parse(LSent[LI].Data, TQuicSide.Client)[0], TQuicFrameKind.Ping),
      'data does not go from the preferred address');
  CheckTrue(System.Length(SentBetween(TQuicSide.Client, FMain, AnyAddress, LFrom)) > 0,
    'it goes from the original');
  ToServer(FPreferred, ClientPacket(1001, TQuicFrameKind.PathResponse, LData));
  CheckAddress(FPreferred, CurrentInfo(TQuicSide.Server).Local, 'moved once validated');
  CheckEquals(1, Events(TQuicSide.Server, TQuicConnectionEventKind.PathValidated),
    'validated');
  CheckEquals(1, Events(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'and moved');
end;

procedure TTestQuicPreferredAddress.TestALaterPacketOnTheOriginalCancelsTheMove;
var
  LData: TBytes;
begin
  LData := HeardOnPreferred(1000);
  ToServer(FMain, ClientPacket(1001, TQuicFrameKind.Ping, nil));
  ToServer(FPreferred, ClientPacket(1002, TQuicFrameKind.PathResponse, LData));
  CheckEquals(1, Events(TQuicSide.Server, TQuicConnectionEventKind.PathValidated),
    'the path is validated');
  CheckAddress(FMain, CurrentInfo(TQuicSide.Server).Local,
    'the newest packet was on the original');
end;

procedure TTestQuicPreferredAddress.TestTheServerGivesUpAPreferredPathThatIsNotAnswered;
begin
  HeardOnPreferred(1000);
  FPair.CutClientAddress(FFirst);
  FPair.RunFor(10000000);
  CheckEquals(1, Events(TQuicSide.Server, TQuicConnectionEventKind.PathValidationFailed),
    'the path is not validated');
  CheckEquals(1, FPair.Server.Paths.Count, 'and given up');
  CheckAddress(FMain, CurrentInfo(TQuicSide.Server).Local, 'the original');
end;

procedure TTestQuicPreferredAddress.TestNothingAtTheOldAddressMovesTheServerBack;
var
  LFrom: Int32;
begin
  Confirm;
  FPair.RunFor(1000000);
  CheckMoved('moved');
  LFrom := FPair.SentCount;
  ToServer(FMain, ClientPacket(100000, TQuicFrameKind.Ping, nil));
  CheckAddress(FPreferred, CurrentInfo(TQuicSide.Server).Local, 'not moved back');
  CheckEquals(1, Events(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated),
    'the one move');
  CheckEquals(0,
    System.Length(SentBetween(TQuicSide.Client, FMain, AnyAddress, LFrom)),
    'a newer packet there is dropped (RFC 9000 9.6.2)');
  ToServer(FMain, ClientPacket(100001, TQuicFrameKind.PathChallenge,
    TSupportQuicWire.PathData($0102030405060708)));
  CheckTrue(System.Length(SentBetween(TQuicSide.Client, FMain, AnyAddress, LFrom)) > 0,
    'a probing one is answered');
  CheckAddress(FPreferred, CurrentInfo(TQuicSide.Server).Local, 'still there');
end;

procedure TTestQuicPreferredAddress.TestTheClientDoesNotGoBack;
var
  LFirst: TQuicPathId;
begin
  Confirm;
  LFirst := Paths.Current;
  while Events(TQuicSide.Client, TQuicConnectionEventKind.PathSwitched) = 0 do
    CheckTrue(FPair.Step, 'something is due');
  CheckResult(TQuicPathRequestResult.ServerAddressLeft,
    Paths.Switch(FPair.Clock.Now, LFirst), 'the address left (RFC 9000 9.6.1)');
  CheckAddress(FPreferred, CurrentInfo(TQuicSide.Client).Remote, 'still there');
end;

procedure TTestQuicPreferredAddress.TestASwitchBeforeTheMoveProbesFromTheNewAddress;
var
  LPath: TQuicPathId;
  LFrom: Int32;
begin
  Confirm;
  CheckResult(TQuicPathRequestResult.Started,
    Paths.Probe(FPair.Clock.Now, FSecond, LPath), 'probed');
  LFrom := FPair.SentCount;
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LPath), 'moves');
  FPair.RunFor(1000000);
  CheckMoved('from the new address');
  CheckAddress(FSecond, CurrentInfo(TQuicSide.Client).Local, 'the address switched to');
  CheckTrue(System.Length(SentBetween(TQuicSide.Server, FSecond, FPreferred, LFrom)) > 0,
    'the preferred address was probed from it (RFC 9000 9.6.3)');
  CheckDataMoves('at the end');
end;

procedure TTestQuicPreferredAddress.TestAFailedSwitchProbesAgainFromTheOldAddress;
var
  LPath: TQuicPathId;
begin
  Connect(NewSetup);
  FPair.CutClientAddress(FSecond);
  CheckTrue(FPair.Handshake(5000000), 'the handshake completes');
  CheckResult(TQuicPathRequestResult.Started,
    Paths.Probe(FPair.Clock.Now, FSecond, LPath), 'probed');
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LPath), 'moves');
  FPair.RunFor(20000000);
  CheckMoved('after the failure');
  CheckAddress(FFirst, CurrentInfo(TQuicSide.Client).Local, 'from the old address');
  CheckDataMoves('at the end');
end;

procedure TTestQuicPreferredAddress.TestASwitchToThePreferredPathWaitsForValidation;
var
  LPath, LCurrent: TQuicPathId;
  LInfo: TQuicPathInfo;
begin
  Confirm;
  LCurrent := Paths.Current;
  CheckEquals(2, Paths.Count, 'the probe of the preferred address');
  LPath := Paths.IdAt(1);
  CheckTrue(Paths.TryGetInfo(LPath, LInfo), 'the path');
  CheckAddress(FPreferred, LInfo.Remote, 'to the preferred address');
  CheckResult(TQuicPathRequestResult.Started, Paths.Switch(FPair.Clock.Now, LPath), 'taken');
  CheckEqualsUInt64(LCurrent, Paths.Current, 'no data before validation');
  FPair.RunFor(1000000);
  CheckEqualsUInt64(LPath, Paths.Current, 'moved when validated');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicPreferredAddress);
{$ELSE}
  RegisterTest(TTestQuicPreferredAddress.Suite);
{$ENDIF FPC}

end.
