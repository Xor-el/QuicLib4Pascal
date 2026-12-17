{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicKeyDiscardTests;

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
  QlpQuicTraceTypes,
  SupportQuicPair,
  SupportQuicWire,
  SupportQuicTls,
  QuicLibTestBase;

type
  /// <summary>When the Initial and Handshake keys are discarded (RFC 9001 4.9).</summary>
  TTestQuicKeyDiscard = class(TQuicLibTestCaseBase)
  strict private
    function Completed: TSupportQuicPair;
    // the position of the discard of a space's keys among the side's trace events
    function DiscardedAt(APair: TSupportQuicPair; ASide: TQuicSide;
      ASpace: TQuicPacketSpace): Int32;
  published
    procedure TestClientDiscardsInitialKeysAtItsFirstHandshakePacket;
    procedure TestServerDiscardsInitialKeysAtTheFirstHandshakePacket;
    procedure TestBothDiscardHandshakeKeysAtConfirmation;
    procedure TestNothingIsSentInADiscardedSpace;
    procedure TestLateInitialPacketsAreDropped;
    procedure TestBytesInFlightOfADiscardedSpaceAreForgotten;
    procedure TestRealKeysAreDiscardedOnBothSides;
  end;

implementation

{ TTestQuicKeyDiscard }

function TTestQuicKeyDiscard.Completed: TSupportQuicPair;
var
  LSetup: TSupportQuicSetup;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    Result := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  Result.Connect;
  CheckTrue(Result.Handshake(5000000), 'completes');
  Result.RunFor(1000000);
end;

function TTestQuicKeyDiscard.DiscardedAt(APair: TSupportQuicPair; ASide: TQuicSide;
  ASpace: TQuicPacketSpace): Int32;
begin
  Result := APair.Recorder(ASide).Position(TQuicTraceEventKind.KeyDiscarded, ASpace, 0);
  CheckTrue(Result >= 0, 'discarded');
  CheckEquals(-1, APair.Recorder(ASide).Position(TQuicTraceEventKind.KeyDiscarded, ASpace, 1),
    'once');
end;

procedure TTestQuicKeyDiscard.TestClientDiscardsInitialKeysAtItsFirstHandshakePacket;
var
  LPair: TSupportQuicPair;
  LAt, LSent: Int32;
begin
  LPair := Completed;
  try
    LAt := DiscardedAt(LPair, TQuicSide.Client, TQuicPacketSpace.Initial);
    LSent := LPair.Recorder(TQuicSide.Client).Position(TQuicTraceEventKind.PacketSent,
      TQuicPacketSpace.Handshake, 0);
    CheckTrue((LSent >= 0) and (LSent < LAt), 'after the Handshake packet is sent');
    // the same datagram holds the Initial acknowledgment sent before the discard
    CheckTrue(LPair.Recorder(TQuicSide.Client).Position(TQuicTraceEventKind.PacketSent,
      TQuicPacketSpace.Initial, 1) < LAt, 'the Initial acknowledgment went first');
    CheckEquals(-1, LPair.Recorder(TQuicSide.Client).Position(TQuicTraceEventKind.PacketSent,
      TQuicPacketSpace.Initial, 2), 'no Initial packet after');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicKeyDiscard.TestServerDiscardsInitialKeysAtTheFirstHandshakePacket;
var
  LPair: TSupportQuicPair;
  LAt, LReceived: Int32;
begin
  LPair := Completed;
  try
    LAt := DiscardedAt(LPair, TQuicSide.Server, TQuicPacketSpace.Initial);
    LReceived := LPair.Recorder(TQuicSide.Server).Position(TQuicTraceEventKind.PacketReceived,
      TQuicPacketSpace.Handshake, 0);
    CheckTrue((LReceived >= 0) and (LReceived < LAt), 'after a Handshake packet is processed');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicKeyDiscard.TestBothDiscardHandshakeKeysAtConfirmation;
var
  LPair: TSupportQuicPair;
  LReceived: Int32;
begin
  LPair := Completed;
  try
    DiscardedAt(LPair, TQuicSide.Client, TQuicPacketSpace.Handshake);
    DiscardedAt(LPair, TQuicSide.Server, TQuicPacketSpace.Handshake);
    // the client discards them on HANDSHAKE_DONE, which comes in a 1-RTT packet
    LReceived := LPair.Recorder(TQuicSide.Client).Position(TQuicTraceEventKind.PacketReceived,
      TQuicPacketSpace.ApplicationData, 0);
    CheckTrue(LReceived >= 0, 'a 1-RTT packet arrived');
    CheckTrue(DiscardedAt(LPair, TQuicSide.Client, TQuicPacketSpace.Handshake) > LReceived,
      'not before it arrived');
    CheckTrue(DiscardedAt(LPair, TQuicSide.Client, TQuicPacketSpace.Handshake) >
      LPair.Recorder(TQuicSide.Client).Position(TQuicTraceEventKind.PacketSent,
      TQuicPacketSpace.Handshake, 0), 'not before the client sent its Finished');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicKeyDiscard.TestNothingIsSentInADiscardedSpace;
var
  LPair: TSupportQuicPair;
  LPackets: TArray<TSupportQuicPacket>;
  LI, LJ, LLongAfter: Int32;
  LSent: Int32;
begin
  LPair := Completed;
  try
    LSent := LPair.SentCount;
    for LI := 1 to 5 do
    begin
      LPair.Client.Ping;
      LPair.Server.Ping;
      LPair.RunFor(200000);
    end;
    CheckTrue(LPair.SentCount > LSent, 'traffic');
    LLongAfter := 0;
    for LI := LSent to LPair.SentCount - 1 do
    begin
      LPackets := TSupportQuicWire.Parse(LPair.Sent(LI).Data, LPair.Sent(LI).Towards);
      for LJ := 0 to System.Length(LPackets) - 1 do
        if LPackets[LJ].PacketType <> TQuicPacketType.OneRtt then
          Inc(LLongAfter);
    end;
    CheckEquals(0, LLongAfter, 'only 1-RTT packets');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicKeyDiscard.TestLateInitialPacketsAreDropped;
var
  LPair: TSupportQuicPair;
  LFirst: TBytes;
begin
  LPair := Completed;
  try
    LFirst := LPair.Sent(0).Data;
    LPair.Deliver(TQuicSide.Server, LFirst);
    CheckEquals(1, LPair.Recorder(TQuicSide.Server).CountDetail(
      TQuicTraceEventKind.PacketDropped, 'keys discarded'), 'dropped');
    LPair.Flush;
    CheckEquals(0, LPair.Server.Info.BytesInFlight, 'and not answered');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicKeyDiscard.TestBytesInFlightOfADiscardedSpaceAreForgotten;
var
  LPair: TSupportQuicPair;
  LSetup: TSupportQuicSetup;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LSetup.WithoutPathMtu;
    LPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  try
    LPair.Connect;
    // the client's Finished is never acknowledged: the server discards its Handshake keys at
    // once and the client when HANDSHAKE_DONE arrives
    CheckTrue(LPair.Handshake(5000000), 'completes');
    CheckEquals(0, LPair.Client.Info.BytesInFlight, 'nothing left in flight');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicKeyDiscard.TestRealKeysAreDiscardedOnBothSides;
var
  LSetup: TSupportQuicSetup;
  LPair: TSupportQuicPair;
begin
  LSetup := TSupportQuicTls.NewSetup;
  try
    LPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  try
    LPair.Connect;
    CheckTrue(LPair.Handshake(5000000), 'completes');
    // DiscardedAt checks that each happens once
    CheckTrue(DiscardedAt(LPair, TQuicSide.Client, TQuicPacketSpace.Initial) <
      DiscardedAt(LPair, TQuicSide.Client, TQuicPacketSpace.Handshake), 'the client');
    DiscardedAt(LPair, TQuicSide.Server, TQuicPacketSpace.Initial);
    DiscardedAt(LPair, TQuicSide.Server, TQuicPacketSpace.Handshake);
  finally
    LPair.Free;
  end;
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicKeyDiscard);
{$ELSE}
  RegisterTest(TTestQuicKeyDiscard.Suite);
{$ENDIF FPC}

end.
