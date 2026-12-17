{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit MockQuicCrypto;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

uses
  SysUtils,
  QlpQuicCryptoTypes,
  QlpIQuicSecretBuffer,
  QlpQuicSecretBuffer,
  QlpIQuicCryptoProvider;

type
  /// <summary>One request a TMockQuicCryptoProvider served.</summary>
  TMockQuicCryptoRequest = record
    Kind: string;
    Algorithm: Int32;
    Input: TBytes;
    Length: Int32;
  end;

  /// <summary>
  /// Null crypto for state and derivation tests: HKDF returns zeros, a packet key leaves the
  /// payload as it is and writes a zero tag, a header key has a fixed mask. Every request is
  /// recorded.
  /// </summary>
  TMockQuicCryptoProvider = class(TInterfacedObject, IQuicCryptoProvider)
  strict private
  var
    FRequests: TArray<TMockQuicCryptoRequest>;
  public
    const
      TagLength = 16;
    procedure Note(const AKind: string; AAlgorithm: Int32; const AInput: TBytes;
      ALength: Int32);
    /// <summary>The number of recorded requests of AKind.</summary>
    function Count(const AKind: string): Int32;
    /// <summary>The AIndex-th recorded request of AKind.</summary>
    function Request(const AKind: string; AIndex: Int32): TMockQuicCryptoRequest;

    function CreateHkdf(AHash: TQuicHashAlgorithm): IQuicHkdf;
    function CreatePacketKey(AAead: TQuicAeadAlgorithm;
      const AKey, AIv: IQuicSecretBuffer): IQuicPacketKey;
    function CreateHeaderKey(AAlgorithm: TQuicHeaderProtectionAlgorithm;
      const AKey: IQuicSecretBuffer): IQuicHeaderKey;
    function CreateRandom: IQuicRandom;
  end;

  /// <summary>A header key with a given mask, which records where it sampled.</summary>
  TMockHeaderKey = class(TInterfacedObject, IQuicHeaderKey)
  strict private
  var
    FMask: TBytes;
    FSampleOffset: Int32;
  public
    constructor Create(const AMask: TBytes);
    function SampleSize: Int32;
    procedure ComputeMask(const APacket: TBytes; ASampleOffset: Int32; out AMask: TQuicHeaderMask);
    /// <summary>The sample offset of the last call; -1 before any.</summary>
    property SampleOffset: Int32 read FSampleOffset;
  end;

  /// <summary>A random source that chooses what it decides: each Fill repeats the next of the
  /// given bytes, and the last one from then on.</summary>
  TMockQuicScriptedRandom = class(TInterfacedObject, IQuicRandom)
  strict private
  var
    FValues: TBytes;
    FNext: Int32;
  public
    constructor Create(const AValues: array of Byte);
    procedure Fill(const ABuffer: TBytes; AOffset, ALength: Int32);
  end;

implementation

resourcestring
  SNoSuchRequest = 'no such request: %s';

type
  TMockQuicHkdf = class(TInterfacedObject, IQuicHkdf)
  strict private
  var
    FProvider: IQuicCryptoProvider;
    FHashLength: Int32;
    function Provider: TMockQuicCryptoProvider;
  public
    constructor Create(AProvider: TMockQuicCryptoProvider; AHashLength: Int32);
    function HashLength: Int32;
    function Extract(const ASalt, AIkm: IQuicSecretBuffer): IQuicSecretBuffer;
    function Expand(const APrk: IQuicSecretBuffer; const AInfo: TBytes;
      ALength: Int32): IQuicSecretBuffer;
  end;

  TMockPacketKey = class(TInterfacedObject, IQuicPacketKey)
  public
    function TagSize: Int32;
    function Seal(APacketNumber: UInt64; const APacket: TBytes;
      AHeaderOffset, AHeaderLength, APayloadLength: Int32): Int32;
    function TryOpen(APacketNumber: UInt64; const APacket: TBytes;
      AHeaderOffset, AHeaderLength, ACiphertextLength: Int32; out APlainLength: Int32): Boolean;
  end;

  TMockQuicRandomProduct = class(TInterfacedObject, IQuicRandom)
  strict private
  var
    FNext: Byte;
  public
    procedure Fill(const ABuffer: TBytes; AOffset, ALength: Int32);
  end;

{ TMockQuicHkdf }

constructor TMockQuicHkdf.Create(AProvider: TMockQuicCryptoProvider; AHashLength: Int32);
begin
  inherited Create;
  FProvider := AProvider;
  FHashLength := AHashLength;
end;

function TMockQuicHkdf.Provider: TMockQuicCryptoProvider;
begin
  Result := FProvider as TMockQuicCryptoProvider;
end;

function TMockQuicHkdf.HashLength: Int32;
begin
  Result := FHashLength;
end;

function TMockQuicHkdf.Extract(const ASalt, AIkm: IQuicSecretBuffer): IQuicSecretBuffer;
begin
  Provider.Note('extract-salt', 0, ASalt.ToBytes, ASalt.Len);
  Provider.Note('extract-ikm', 0, AIkm.ToBytes, AIkm.Len);
  Result := TQuicSecretBuffer.Allocate(FHashLength);
end;

function TMockQuicHkdf.Expand(const APrk: IQuicSecretBuffer; const AInfo: TBytes;
  ALength: Int32): IQuicSecretBuffer;
begin
  Provider.Note('expand', APrk.Len, Copy(AInfo), ALength);
  Result := TQuicSecretBuffer.Allocate(ALength);
end;

{ TMockPacketKey }

function TMockPacketKey.TagSize: Int32;
begin
  Result := TMockQuicCryptoProvider.TagLength;
end;

function TMockPacketKey.Seal(APacketNumber: UInt64; const APacket: TBytes;
  AHeaderOffset, AHeaderLength, APayloadLength: Int32): Int32;
begin
  FillChar(APacket[AHeaderOffset + AHeaderLength + APayloadLength],
    TMockQuicCryptoProvider.TagLength, 0);
  Result := APayloadLength + TMockQuicCryptoProvider.TagLength;
end;

function TMockPacketKey.TryOpen(APacketNumber: UInt64; const APacket: TBytes;
  AHeaderOffset, AHeaderLength, ACiphertextLength: Int32; out APlainLength: Int32): Boolean;
var
  LI: Int32;
begin
  APlainLength := 0;
  if ACiphertextLength < TMockQuicCryptoProvider.TagLength then
    Exit(False);
  for LI := ACiphertextLength - TMockQuicCryptoProvider.TagLength to ACiphertextLength - 1 do
    if APacket[AHeaderOffset + AHeaderLength + LI] <> 0 then
      Exit(False);
  APlainLength := ACiphertextLength - TMockQuicCryptoProvider.TagLength;
  Result := True;
end;

{ TMockQuicScriptedRandom }

constructor TMockQuicScriptedRandom.Create(const AValues: array of Byte);
var
  LI: Int32;
begin
  inherited Create;
  SetLength(FValues, System.Length(AValues));
  for LI := 0 to System.Length(AValues) - 1 do
    FValues[LI] := AValues[LI];
end;

procedure TMockQuicScriptedRandom.Fill(const ABuffer: TBytes; AOffset, ALength: Int32);
var
  LI: Int32;
begin
  for LI := 0 to ALength - 1 do
    ABuffer[AOffset + LI] := FValues[FNext];
  if FNext < System.Length(FValues) - 1 then
    Inc(FNext);
end;

{ TMockQuicRandomProduct }

procedure TMockQuicRandomProduct.Fill(const ABuffer: TBytes; AOffset, ALength: Int32);
var
  LI: Int32;
begin
  for LI := 0 to ALength - 1 do
  begin
    ABuffer[AOffset + LI] := FNext;
    FNext := Byte(FNext + 1);
  end;
end;

{ TMockHeaderKey }

constructor TMockHeaderKey.Create(const AMask: TBytes);
begin
  inherited Create;
  FMask := Copy(AMask);
  FSampleOffset := -1;
end;

function TMockHeaderKey.SampleSize: Int32;
begin
  Result := 16;
end;

procedure TMockHeaderKey.ComputeMask(const APacket: TBytes; ASampleOffset: Int32;
  out AMask: TQuicHeaderMask);
begin
  FSampleOffset := ASampleOffset;
  Move(FMask[0], AMask[0], System.Length(FMask));
end;

{ TMockQuicCryptoProvider }

procedure TMockQuicCryptoProvider.Note(const AKind: string; AAlgorithm: Int32;
  const AInput: TBytes; ALength: Int32);
var
  LIndex: Int32;
begin
  LIndex := System.Length(FRequests);
  SetLength(FRequests, LIndex + 1);
  FRequests[LIndex].Kind := AKind;
  FRequests[LIndex].Algorithm := AAlgorithm;
  FRequests[LIndex].Input := AInput;
  FRequests[LIndex].Length := ALength;
end;

function TMockQuicCryptoProvider.Count(const AKind: string): Int32;
var
  LI: Int32;
begin
  Result := 0;
  for LI := 0 to High(FRequests) do
    if FRequests[LI].Kind = AKind then
      Inc(Result);
end;

function TMockQuicCryptoProvider.Request(const AKind: string;
  AIndex: Int32): TMockQuicCryptoRequest;
var
  LI, LSeen: Int32;
begin
  LSeen := 0;
  for LI := 0 to High(FRequests) do
    if FRequests[LI].Kind = AKind then
    begin
      if LSeen = AIndex then
        Exit(FRequests[LI]);
      Inc(LSeen);
    end;
  raise EArgumentException.CreateResFmt(@SNoSuchRequest, [AKind]);
end;

function TMockQuicCryptoProvider.CreateHkdf(AHash: TQuicHashAlgorithm): IQuicHkdf;
var
  LLength: Int32;
begin
  Note('hkdf', Ord(AHash), nil, 0);
  if AHash = TQuicHashAlgorithm.Sha384 then
    LLength := 48
  else
    LLength := 32;
  Result := TMockQuicHkdf.Create(Self, LLength);
end;

function TMockQuicCryptoProvider.CreatePacketKey(AAead: TQuicAeadAlgorithm;
  const AKey, AIv: IQuicSecretBuffer): IQuicPacketKey;
begin
  Note('packet-key', Ord(AAead), AKey.ToBytes, AKey.Len);
  Note('packet-iv', Ord(AAead), AIv.ToBytes, AIv.Len);
  Result := TMockPacketKey.Create;
end;

function TMockQuicCryptoProvider.CreateHeaderKey(AAlgorithm: TQuicHeaderProtectionAlgorithm;
  const AKey: IQuicSecretBuffer): IQuicHeaderKey;
var
  LMask: TBytes;
begin
  Note('header-key', Ord(AAlgorithm), AKey.ToBytes, AKey.Len);
  LMask := nil;
  SetLength(LMask, 5);
  Result := TMockHeaderKey.Create(LMask);
end;

function TMockQuicCryptoProvider.CreateRandom: IQuicRandom;
begin
  Result := TMockQuicRandomProduct.Create;
end;

end.
