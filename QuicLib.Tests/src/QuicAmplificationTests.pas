{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicAmplificationTests;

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
  QlpQuicTraceTypes,
  QlpQuicPacketHeader,
  QlpQuicFrame,
  QlpQuicConnectionTypes,
  QlpQuicEndpointTypes,
  SupportQuicPair,
  SupportQuicWire,
  SupportQuicTls,
  SupportQuicLinkSimulator,
  QuicLibTestBase;

type
  /// <summary>A server's three times limit before the client's address is validated (RFC 9000
  /// 8.1).</summary>
  TTestQuicAmplification = class(TQuicLibTestCaseBase)
  strict private
    // a server whose first flight is far above three datagrams
    function NewPair: TSupportQuicPair;
    function ClientDatagram(APair: TSupportQuicPair; AIndex: Int32): TBytes;
  published
    procedure TestServerStopsAtExactlyThreeTimesWhatItReceived;
    procedure TestEveryByteReceivedRaisesTheLimit;
    procedure TestServerNeverExceedsTheLimitBeforeValidation;
    procedure TestClientProbesBreakTheDeadlock;
    procedure TestAProbeDueWhileBlockedIsSentWhenUnblocked;
    procedure TestValidationLiftsTheLimit;
    procedure TestRealServerKeepsTheLimitUnderLoss;
    procedure TestAnotherAddressGainsNoAllowance;
  end;

implementation

{ TTestQuicAmplification }

function TTestQuicAmplification.NewPair: TSupportQuicPair;
var
  LSetup: TSupportQuicSetup;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LSetup.MockServer.Options.CertificatePadding := 8000;
    LSetup.ClientTransport.WithMaxIdleTimeoutMs(600000);
    LSetup.ServerTransport.WithMaxIdleTimeoutMs(600000);
    LSetup.WithoutPathMtu;
    Result := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
end;

function TTestQuicAmplification.ClientDatagram(APair: TSupportQuicPair; AIndex: Int32): TBytes;
var
  LI, LSeen: Int32;
begin
  Result := nil;
  LSeen := 0;
  for LI := 0 to APair.SentCount - 1 do
    if APair.Sent(LI).Towards = TQuicSide.Server then
    begin
      if LSeen = AIndex then
        Exit(APair.Sent(LI).Data);
      Inc(LSeen);
    end;
end;

procedure TTestQuicAmplification.TestServerStopsAtExactlyThreeTimesWhatItReceived;
var
  LPair: TSupportQuicPair;
begin
  LPair := NewPair;
  try
    LPair.Link.Block(TQuicSide.Client, True);
    LPair.Connect;
    LPair.Flush;
    LPair.Step;
    CheckEquals(1200, LPair.BytesToServer, 'one padded Initial arrived');
    CheckEquals(3600, LPair.BytesFromServer, 'three datagrams and not a byte more');
    LPair.Flush;
    CheckEquals(3600, LPair.BytesFromServer, 'still blocked');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicAmplification.TestAnotherAddressGainsNoAllowance;
var
  LPair: TSupportQuicPair;
  LDatagram: TQuicConnectionDatagram;
  LJunk: TBytes;
begin
  LPair := NewPair;
  try
    LPair.Link.Block(TQuicSide.Client, True);
    LPair.Connect;
    LPair.Flush;
    LPair.Step;
    LJunk := ConcatBytes(ConcatBytes(TBytes.Create($40),
      TSupportQuicWire.Cid(TQuicSide.Server)), RepeatByte($AB, 91));
    LDatagram := LPair.Datagram(TQuicSide.Server, LJunk);
    LDatagram.Info.Remote.Port := LDatagram.Info.Remote.Port + 1;
    LPair.Server.HandleDatagram(LPair.Clock.Now, LDatagram);
    LPair.Flush;
    CheckEquals(3600, LPair.BytesFromServer, 'not counted toward the allowance (RFC 9000 9)');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicAmplification.TestEveryByteReceivedRaisesTheLimit;
var
  LPair: TSupportQuicPair;
  LJunk: TBytes;
  LCid: TBytes;
begin
  LPair := NewPair;
  try
    LPair.Link.Block(TQuicSide.Client, True);
    LPair.Connect;
    LPair.Flush;
    LPair.Step;
    // a short header to the server which opens nowhere still counts (RFC 9000 8.1)
    LCid := TSupportQuicWire.Cid(TQuicSide.Server);
    LJunk := ConcatBytes(ConcatBytes(TBytes.Create($40), LCid), RepeatByte($AB, 91));
    LPair.Deliver(TQuicSide.Server, LJunk);
    LPair.Flush;
    CheckEquals(1300, LPair.BytesToServer, 'counted');
    CheckTrue(LPair.BytesFromServer <= 3 * 1300, 'never above three times');
    CheckTrue(LPair.BytesFromServer > 3600, 'the new allowance is used');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicAmplification.TestServerNeverExceedsTheLimitBeforeValidation;
var
  LPair: TSupportQuicPair;
  LSteps: Int32;
begin
  LPair := NewPair;
  try
    LPair.Link.LossPercent := 30;
    LPair.Connect;
    for LSteps := 1 to 200 do
    begin
      LPair.Step;
      // the client's first Handshake packet validates its address
      if LPair.Recorder(TQuicSide.Server).CountOf(TQuicTraceEventKind.PacketReceived,
        TQuicPacketSpace.Handshake) > 0 then
        Break;
      CheckTrue(LPair.BytesFromServer <= 3 * LPair.BytesToServer,
        Format('step %d: %d sent for %d received', [LSteps, LPair.BytesFromServer,
        LPair.BytesToServer]));
    end;
    CheckTrue(LPair.Server <> nil, 'a connection was made');
    CheckTrue(LPair.Handshake(60000000), 'it completed');
    CheckTrue(LPair.Link.LostCount > 0, 'something was lost');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicAmplification.TestClientProbesBreakTheDeadlock;
var
  LPair: TSupportQuicPair;
begin
  LPair := NewPair;
  try
    // the client's first answer is lost: the server is at its limit with nothing to say
    LPair.LoseBurst(TQuicSide.Server, 1);
    LPair.LoseBurst(TQuicSide.Server, 2);
    LPair.Connect;
    CheckTrue(LPair.Handshake(60000000), 'the probes bring it through');
    CheckTrue(LPair.Bursts(TQuicSide.Server) > 3, 'the client probed after the losses');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicAmplification.TestAProbeDueWhileBlockedIsSentWhenUnblocked;
var
  LPair: TSupportQuicPair;
  LSent: Int64;
  LCopy: TBytes;
  LFrame: TQuicFrame;
  LBefore: Int32;
begin
  LPair := NewPair;
  try
    LPair.Link.Block(TQuicSide.Client, True);
    LPair.Connect;
    LPair.Flush;
    LPair.Step;
    LSent := LPair.BytesFromServer;
    CheckEquals(3600, LSent, 'blocked');
    // far beyond the probe timeout, with nothing arriving
    LPair.Link.Block(TQuicSide.Server, True);
    LPair.RunFor(20000000);
    CheckEquals(LSent, LPair.BytesFromServer, 'nothing may be sent');
    LCopy := ClientDatagram(LPair, 0);
    LBefore := LPair.SentCount;
    LPair.Deliver(TQuicSide.Server, LCopy);
    LPair.Flush;
    CheckTrue(LPair.SentCount > LBefore, 'something is sent');
    // the probe repeats the unacknowledged start of the flight, not new data
    CheckTrue(TSupportQuicWire.TryFind(TSupportQuicWire.Parse(LPair.Sent(LBefore).Data,
      TQuicSide.Client), TQuicPacketType.Initial, TQuicFrameKind.Crypto, LFrame),
      'an Initial CRYPTO frame');
    CheckEqualsUInt64(0, LFrame.Offset, 'from the start');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicAmplification.TestValidationLiftsTheLimit;
var
  LPair: TSupportQuicPair;
  LI: Int32;
begin
  LPair := NewPair;
  try
    LPair.Connect;
    CheckTrue(LPair.Handshake(60000000), 'completes');
    LPair.RunFor(1000000);
    // pings need no allowance once the address is validated
    LPair.Link.Block(TQuicSide.Server, True);
    for LI := 1 to 40 do
    begin
      LPair.Server.Ping;
      LPair.Flush;
      LPair.RunFor(1000);
    end;
    CheckTrue(LPair.BytesFromServer > 3 * LPair.BytesToServer,
      'the server is past three times what it received');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicAmplification.TestRealServerKeepsTheLimitUnderLoss;
var
  LSetup: TSupportQuicSetup;
  LPair: TSupportQuicPair;
  LSeeds: TSupportQuicLossySeeds;
  LSeed, LSteps: Int32;
begin
  LSeeds := TSupportQuicLossySeeds.Create(5);
  while LSeeds.Next(LSeed) do
  begin
    LSetup := TSupportQuicTls.NewSetup;
    try
      LSetup.Seed := UInt64(LSeed);
      LSetup.ClientTransport.WithMaxIdleTimeoutMs(600000);
      LSetup.ServerTransport.WithMaxIdleTimeoutMs(600000);
      LPair := LSetup.NewPair;
    finally
      LSetup.Free;
    end;
    try
      LPair.Link.LossPercent := 40;
      LPair.Connect;
      for LSteps := 1 to 300 do
      begin
        if not LPair.Step then
          Break;
        if LPair.Recorder(TQuicSide.Server).CountOf(TQuicTraceEventKind.PacketReceived,
          TQuicPacketSpace.Handshake) > 0 then
          Break;
        CheckTrue(LPair.BytesFromServer <= 3 * LPair.BytesToServer,
          Format('seed %d step %d', [LSeed, LSteps]));
      end;
      LSeeds.Ran(LPair.Link.LostCount > 0);
    finally
      LPair.Free;
    end;
  end;
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicAmplification);
{$ELSE}
  RegisterTest(TTestQuicAmplification.Suite);
{$ENDIF FPC}

end.
