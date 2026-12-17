{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicDatagramFrameTests;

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
  QlpIQuicDatagrams,
  SupportQuicPair,
  SupportQuicWire,
  QuicLibTestBase;

type
  /// <summary>DATAGRAM frames against the size advertised (RFC 9221 3), and one within it
  /// delivered.</summary>
  TTestQuicDatagramFrame = class(TQuicLibTestCaseBase)
  strict private
    // a pair of which ASide advertises AAdvertised, after a handshake
    function Established(ASide: TQuicSide; AAdvertised: UInt64): TSupportQuicPair;
    // hands ASide a 1-RTT packet with a DATAGRAM frame of three data bytes, five with its type
    // and length, or four without a length
    procedure SendDatagram(APair: TSupportQuicPair; ASide: TQuicSide; AHasLength: Boolean);
    procedure CheckRefused(ASide: TQuicSide; AHasLength: Boolean; AAdvertised: UInt64);
    procedure CheckDelivered(ASide: TQuicSide; AHasLength: Boolean; AAdvertised: UInt64);
  published
    procedure TestServerRefusesADatagramWithoutSupport;
    procedure TestServerRefusesADatagramWithALength;
    procedure TestClientRefusesADatagramWithoutSupport;
    procedure TestADatagramAboveTheAdvertisedSizeIsRefused;
    procedure TestADatagramWithinTheAdvertisedSizeIsAcknowledgedAndDelivered;
    procedure TestTheFacetReportsNoSupport;
  end;

implementation

{ TTestQuicDatagramFrame }

function TTestQuicDatagramFrame.Established(ASide: TQuicSide;
  AAdvertised: UInt64): TSupportQuicPair;
var
  LSetup: TSupportQuicSetup;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    if ASide = TQuicSide.Client then
      LSetup.ClientTransport.WithMaxDatagramFrameSize(AAdvertised)
    else
      LSetup.ServerTransport.WithMaxDatagramFrameSize(AAdvertised);
    Result := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  Result.Connect;
  CheckTrue(Result.Handshake(5000000), 'completes');
  Result.RunFor(1000000);
end;

procedure TTestQuicDatagramFrame.SendDatagram(APair: TSupportQuicPair; ASide: TQuicSide;
  AHasLength: Boolean);
var
  LFrames: TArray<TQuicFrame>;
begin
  SetLength(LFrames, 1);
  LFrames[0] := TSupportQuicWire.Frame(TQuicFrameKind.Datagram);
  LFrames[0].HasLength := AHasLength;
  LFrames[0].DataLength := 3;
  APair.Deliver(ASide, TSupportQuicWire.Forge(ASide, TQuicPacketType.OneRtt, 500, LFrames,
    TBytes.Create(1, 2, 3), 0));
end;

procedure TTestQuicDatagramFrame.CheckRefused(ASide: TQuicSide; AHasLength: Boolean;
  AAdvertised: UInt64);
var
  LPair: TSupportQuicPair;
  LError: TQuicConnectionError;
  LFrom: Int32;
begin
  LPair := Established(ASide, AAdvertised);
  try
    LFrom := LPair.SentCount;
    SendDatagram(LPair, ASide, AHasLength);
    CheckTrue(LPair.Connection(ASide).State = TQuicConnectionState.Closing, 'closing');
    LError := LPair.LostError(ASide);
    CheckEquals(Ord(TQuicConnectionErrorKind.TransportLocal), Ord(LError.Kind), 'kind');
    CheckEqualsUInt64($0A, LError.Code, 'PROTOCOL_VIOLATION');
    LPair.RunFor(100000);
    CheckTrue(LPair.SentCount > LFrom, 'a close is sent');
    CheckEqualsUInt64($0A, LPair.Connection(ASide.Peer).Error.Code, 'and the peer learns why');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicDatagramFrame.CheckDelivered(ASide: TQuicSide; AHasLength: Boolean;
  AAdvertised: UInt64);
var
  LPair: TSupportQuicPair;
  LData: TBytes;
  LFrom: Int32;
begin
  LPair := Established(ASide, AAdvertised);
  try
    // the peer never sent the forged number, so its acknowledgment must not reach it
    LPair.Link.Block(ASide.Peer, True);
    LFrom := LPair.SentCount;
    SendDatagram(LPair, ASide, AHasLength);
    LPair.RunFor(100000);
    CheckTrue(LPair.Connection(ASide).State = TQuicConnectionState.Established, 'stays');
    CheckTrue(LPair.SentCount > LFrom, 'acknowledged');
    CheckTrue(LPair.Connection(ASide).Datagrams.TryReceive(LData), 'delivered');
    CheckEqualBytes('the data', TBytes.Create(1, 2, 3), LData);
    CheckFalse(LPair.Connection(ASide).Datagrams.TryReceive(LData), 'once');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicDatagramFrame.TestServerRefusesADatagramWithoutSupport;
begin
  CheckRefused(TQuicSide.Server, False, 0);
end;

procedure TTestQuicDatagramFrame.TestServerRefusesADatagramWithALength;
begin
  CheckRefused(TQuicSide.Server, True, 0);
end;

procedure TTestQuicDatagramFrame.TestClientRefusesADatagramWithoutSupport;
begin
  CheckRefused(TQuicSide.Client, True, 0);
end;

procedure TTestQuicDatagramFrame.TestADatagramAboveTheAdvertisedSizeIsRefused;
begin
  // the type and length count towards the size
  CheckRefused(TQuicSide.Server, True, 4);
  CheckRefused(TQuicSide.Client, False, 3);
end;

procedure TTestQuicDatagramFrame.TestADatagramWithinTheAdvertisedSizeIsAcknowledgedAndDelivered;
begin
  CheckDelivered(TQuicSide.Server, True, 5);
  CheckDelivered(TQuicSide.Client, False, 4);
end;

procedure TTestQuicDatagramFrame.TestTheFacetReportsNoSupport;
var
  LPair: TSupportQuicPair;
  LSetup: TSupportQuicSetup;
  LDatagrams: IQuicDatagrams;
  LData: TBytes;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  try
    LPair.Connect;
    CheckTrue(LPair.Handshake(5000000), 'completes');
    LDatagrams := LPair.Client.Datagrams;
    CheckEquals(-1, LDatagrams.MaxSize, 'no datagrams');
    CheckTrue(LDatagrams.TrySend(TBytes.Create(1), 0, 1) =
      TQuicDatagramSendResult.NotSupportedByPeer, 'refused');
    CheckFalse(LDatagrams.TryReceive(LData), 'nothing to receive');
    LDatagrams := nil;
  finally
    LPair.Free;
  end;
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicDatagramFrame);
{$ELSE}
  RegisterTest(TTestQuicDatagramFrame.Suite);
{$ENDIF FPC}

end.
