{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit SupportQuicForge;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}
{$SCOPEDENUMS ON}

uses
  SysUtils,
  QlpQuicCommonTypes,
  QlpQuicVersions,
  QlpQuicPacketHeader,
  QlpQuicFrame,
  QlpIQuicSecretBuffer,
  QlpIQuicCryptoProvider,
  QlpIQuicTls,
  QlpPacketKeyDerivation,
  QlpPacketizer,
  SupportQuicCrypto,
  SupportQuicPair,
  SupportQuicTls,
  SupportQuicWire;

type
  /// <summary>
  /// A pair over real TLS whose 1-RTT secrets are kept, to protect 1-RTT packets as either side
  /// would, with the keys of any generation (RFC 9001 6.1).
  /// </summary>
  TSupportQuicForge = class(TObject)
  strict private
  var
    FCrypto: IQuicCryptoProvider;
    FTls: IQuicTlsClientFactory;
  public
    constructor Create;
    /// <summary>The pair whose packets can be forged, its link seeded with ASeed; both sides
    /// offer only ASuites when it is not empty, else the suites of the default
    /// configuration.</summary>
    function NewPair(ASeed: UInt64 = 1; const ASuites: TArray<UInt16> = nil): TSupportQuicPair;
    /// <summary>A 1-RTT packet to ATowards holding a PING, numbered ANumber, with the keys of
    /// generation AGeneration and its phase bit.</summary>
    function Ping(ATowards: TQuicSide; AGeneration: Int32; ANumber: UInt64): TBytes;
    /// <summary>The same with the phase bit APhase.</summary>
    function PingWithPhase(ATowards: TQuicSide; AGeneration: Int32; APhase: Boolean;
      ANumber: UInt64): TBytes;
  end;

implementation

{ TSupportQuicForge }

constructor TSupportQuicForge.Create;
begin
  inherited Create;
  FCrypto := TSupportQuicCrypto.Provider;
end;

function TSupportQuicForge.NewPair(ASeed: UInt64; const ASuites: TArray<UInt16>):
  TSupportQuicPair;
var
  LSetup: TSupportQuicSetup;
  LClient: IQuicTlsClientFactory;
  LServer: IQuicTlsServerFactory;
begin
  TSupportQuicTls.Factories(ASuites, LClient, LServer);
  FTls := TSupportQuicRecordingTls.Create(LClient, LServer);
  LSetup := TSupportQuicTls.NewSetup(FTls, FTls as IQuicTlsServerFactory);
  LSetup.Seed := ASeed;
  try
    Result := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
end;

function TSupportQuicForge.Ping(ATowards: TQuicSide; AGeneration: Int32;
  ANumber: UInt64): TBytes;
begin
  Result := PingWithPhase(ATowards, AGeneration, Odd(AGeneration), ANumber);
end;

function TSupportQuicForge.PingWithPhase(ATowards: TQuicSide; AGeneration: Int32;
  APhase: Boolean; ANumber: UInt64): TBytes;
var
  LSecret: IQuicSecretBuffer;
  LPacketKey: IQuicPacketKey;
  LHeaderKey, LLater: IQuicHeaderKey;
  LParameters: TPacketParameters;
  LPacketizer: TPacketizer;
  LBuffer: TBytes;
  LPadded: Boolean;
  LI: Int32;
  LTls: TSupportQuicRecordingTls;
begin
  LTls := FTls as TSupportQuicRecordingTls;
  LSecret := LTls.WriteSecrets[ATowards.Peer];
  // the header key is that of the first generation
  TPacketKeyDerivation.FromTrafficSecret(FCrypto, TQuicVersions.V1, LTls.Suite, LSecret,
    LPacketKey, LHeaderKey);
  for LI := 1 to AGeneration do
    LSecret := TPacketKeyDerivation.NextGenerationSecret(FCrypto, TQuicVersions.V1, LTls.Suite,
      LSecret);
  if AGeneration > 0 then
    TPacketKeyDerivation.FromTrafficSecret(FCrypto, TQuicVersions.V1, LTls.Suite, LSecret,
      LPacketKey, LLater);
  LParameters := Default(TPacketParameters);
  LParameters.PacketType := TQuicPacketType.OneRtt;
  LParameters.Dcid := TSupportQuicWire.Cid(ATowards);
  LParameters.PacketKey := LPacketKey;
  LParameters.HeaderKey := LHeaderKey;
  LParameters.PacketNumber := ANumber;
  LParameters.PacketNumberLength := 4;
  LParameters.QuicBit := True;
  LParameters.KeyPhase := APhase;
  LBuffer := nil;
  SetLength(LBuffer, 1500);
  LPacketizer := TPacketizer.Create;
  try
    LPacketizer.BeginDatagram(LBuffer, 0, System.Length(LBuffer));
    LPacketizer.BeginPacket(LParameters);
    LPacketizer.TryWriteFrame(nil, TSupportQuicWire.Frame(TQuicFrameKind.Ping));
    // large enough not to be taken for a stateless reset
    LPacketizer.FinishPacket(60, LPadded);
    Result := System.Copy(LBuffer, 0, LPacketizer.DatagramLength);
  finally
    LPacketizer.Free;
  end;
end;

end.
