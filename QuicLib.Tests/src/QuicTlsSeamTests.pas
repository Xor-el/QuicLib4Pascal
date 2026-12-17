{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicTlsSeamTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

uses
  SysUtils,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicTransportErrorCodes,
  QlpQuicTlsTypes,
  QlpIQuicTls,
  SupportQuicTls,
  MockQuicTls,
  QuicLibTestBase;

type
  /// <summary>The TLS seam driven over null TLS: nothing above it needs a TLS
  /// library.</summary>
  TTestQuicTlsSeam = class(TQuicLibTestCaseBase)
  strict private
    function NewPair(APark: Boolean): TSupportQuicTlsPair;
  published
    procedure TestNullHandshakeCompletes;
    procedure TestNullHandshakeOutputOrder;
    procedure TestNullHandshakeInSingleByteReversedPieces;
    procedure TestPeerVerdictIsReachedWithSupports;
    procedure TestRejectedNullVerdictFails;
  end;

implementation

{ TTestQuicTlsSeam }

function TTestQuicTlsSeam.NewPair(APark: Boolean): TSupportQuicTlsPair;
var
  LClient: IQuicTlsClientSession;
  LServer: IQuicTlsServerSession;
begin
  LClient := TMockQuicTlsClientSession.Create(DecodeHex('c1c2'), APark)
    as IQuicTlsClientSession;
  LServer := TMockQuicTlsServerSession.Create as IQuicTlsServerSession;
  Result := TSupportQuicTlsPair.Create(LClient, LServer);
  Result.ServerParameters := DecodeHex('5e');
end;

procedure TTestQuicTlsSeam.TestNullHandshakeCompletes;
var
  LPair: TSupportQuicTlsPair;
  LBody: TBytes;
begin
  LPair := NewPair(False);
  try
    LPair.Run;
    CheckTrue(LPair.ClientSession.IsHandshakeComplete, 'the client completed');
    CheckTrue(LPair.ServerSession.IsHandshakeComplete, 'the server completed');
    CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, LPair.Client.Violation, 'client');
    CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, LPair.Server.Violation, 'server');
    CheckTrue(LPair.ServerSession.TryGetPeerTransportParameters(LBody), 'at the server');
    CheckEqualBytes('the client''s', DecodeHex('c1c2'), LBody);
    CheckTrue(LPair.ClientSession.TryGetPeerTransportParameters(LBody), 'at the client');
    CheckEqualBytes('the server''s', DecodeHex('5e'), LBody);
    CheckEqualBytes('1-RTT secrets agree',
      LPair.Client.SecretBytes(TQuicTlsOutputKind.WriteSecret, TQuicEncryptionLevel.Application),
      LPair.Server.SecretBytes(TQuicTlsOutputKind.ReadSecret, TQuicEncryptionLevel.Application));
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicTlsSeam.TestNullHandshakeOutputOrder;
var
  LPair: TSupportQuicTlsPair;
begin
  LPair := NewPair(False);
  try
    LPair.Run;
    CheckEquals('D0 R2 W2 R3 D2 W3 C', LPair.Client.Describe, 'client');
    CheckEquals('D0 W2 R2 D2 D2 W3 R3 C', LPair.Server.Describe, 'server');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicTlsSeam.TestNullHandshakeInSingleByteReversedPieces;
var
  LPair: TSupportQuicTlsPair;
begin
  LPair := NewPair(False);
  try
    LPair.ChunkSize := 1;
    LPair.Reversed := True;
    LPair.Run;
    CheckTrue(LPair.ClientSession.IsHandshakeComplete, 'the client completed');
    CheckTrue(LPair.ServerSession.IsHandshakeComplete, 'the server completed');
    CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, LPair.Client.Violation, 'client');
    CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, LPair.Server.Violation, 'server');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicTlsSeam.TestPeerVerdictIsReachedWithSupports;
var
  LPair: TSupportQuicTlsPair;
  LVerdict: IQuicTlsPeerVerdict;
begin
  LPair := NewPair(True);
  try
    LPair.Run;
    CheckTrue(Supports(LPair.ClientSession, IQuicTlsPeerVerdict, LVerdict), 'the facet');
    CheckTrue(LVerdict.Awaiting, 'parked');
    CheckTrue(LPair.Client.Saw(TQuicTlsEventKind.PeerCertificateReceived), 'the event');
    CheckFalse(LPair.ClientSession.IsHandshakeComplete, 'not complete');
    LVerdict.Accept;
    LPair.Client.Drain;
    LPair.Settle;
    CheckTrue(LPair.ClientSession.IsHandshakeComplete, 'the client completed');
    CheckTrue(LPair.ServerSession.IsHandshakeComplete, 'the server completed');
  finally
    LPair.Free;
  end;
end;

procedure TTestQuicTlsSeam.TestRejectedNullVerdictFails;
var
  LPair: TSupportQuicTlsPair;
  LVerdict: IQuicTlsPeerVerdict;
begin
  LPair := NewPair(True);
  try
    LPair.Run;
    CheckTrue(Supports(LPair.ClientSession, IQuicTlsPeerVerdict, LVerdict), 'the facet');
    LVerdict.Reject(44);
    CheckEquals(Ord(TQuicTlsFailureKind.Alert), Ord(LPair.ClientSession.Failure.Kind), 'kind');
    CheckEquals(44, Integer(LPair.ClientSession.Failure.Alert), 'alert');
  finally
    LPair.Free;
  end;
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicTlsSeam);
{$ELSE}
  RegisterTest(TTestQuicTlsSeam.Suite);
{$ENDIF FPC}

end.
