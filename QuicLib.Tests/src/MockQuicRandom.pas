{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit MockQuicRandom;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

uses
  SysUtils,
  QlpQuicCryptoTypes,
  QlpIQuicSecretBuffer,
  QlpIQuicCryptoProvider;

type
  /// <summary>Deterministic randomness: a stream from a seed, or the bytes given, in order,
  /// which raises when they run out.</summary>
  TMockQuicRandom = class(TInterfacedObject, IQuicRandom)
  strict private
  var
    FState: UInt64;
    FScript: TBytes;
    FScripted: Boolean;
    FNext: Int32;
    FFills: Int32;
  public
    constructor Create(ASeed: UInt64);
    constructor CreateScripted(const ABytes: TBytes);
    procedure Fill(const ABuffer: TBytes; AOffset, ALength: Int32);
    /// <summary>The bytes of the script served.</summary>
    property Used: Int32 read FNext;
    property Fills: Int32 read FFills;
  end;

  /// <summary>A crypto provider that hands everything but its random sources to an inner
  /// provider. A descendant gives the random sources.</summary>
  TMockQuicForwardingCrypto = class abstract(TInterfacedObject, IQuicCryptoProvider)
  strict private
  var
    FInner: IQuicCryptoProvider;
  public
    constructor Create(const AInner: IQuicCryptoProvider);
    function CreateHkdf(AHash: TQuicHashAlgorithm): IQuicHkdf;
    function CreatePacketKey(AAead: TQuicAeadAlgorithm;
      const AKey, AIv: IQuicSecretBuffer): IQuicPacketKey;
    function CreateHeaderKey(AAlgorithm: TQuicHeaderProtectionAlgorithm;
      const AKey: IQuicSecretBuffer): IQuicHeaderKey;
    function CreateRandom: IQuicRandom; virtual; abstract;
  end;

  /// <summary>A crypto provider whose random sources all come from one seed, except the next
  /// one after Arm, which is the source given. The rest is the inner provider's.</summary>
  TMockQuicSeededCrypto = class(TMockQuicForwardingCrypto)
  strict private
  var
    FSeed: UInt64;
    FArmed: IQuicRandom;
  public
    constructor Create(const AInner: IQuicCryptoProvider; ASeed: UInt64);
    procedure Arm(const ARandom: IQuicRandom);
    function CreateRandom: IQuicRandom; override;
  end;

  /// <summary>A crypto provider whose random sources give APattern to every draw of its length
  /// and count those draws, and fill any other draw with the bytes 0, 2, 4 and so on, going on
  /// across draws: none of them has its lowest bit set. The rest is the inner
  /// provider's.</summary>
  TMockQuicPatternCrypto = class(TMockQuicForwardingCrypto)
  strict private
  var
    FPattern: TBytes;
    FDraws: Int32;
    FCounter: Int32;
  public
    constructor Create(const AInner: IQuicCryptoProvider; const APattern: TBytes);
    /// <summary>Gives APattern, or the counter's bytes, to a draw.</summary>
    procedure Serve(const ABuffer: TBytes; AOffset, ALength: Int32);
    function CreateRandom: IQuicRandom; override;
    /// <summary>The draws of the length of the pattern so far, by all the sources.</summary>
    property Draws: Int32 read FDraws;
  end;

implementation

resourcestring
  SExhausted = 'the scripted random has no more bytes';

{ TMockQuicRandom }

constructor TMockQuicRandom.Create(ASeed: UInt64);
begin
  inherited Create;
  FState := ASeed or 1;
end;

constructor TMockQuicRandom.CreateScripted(const ABytes: TBytes);
begin
  inherited Create;
  FScript := System.Copy(ABytes);
  FScripted := True;
end;

procedure TMockQuicRandom.Fill(const ABuffer: TBytes; AOffset, ALength: Int32);
var
  LI: Int32;
begin
  Inc(FFills);
  if FScripted then
  begin
    if FNext + ALength > System.Length(FScript) then
      raise EInvalidOpException.CreateRes(@SExhausted);
    if ALength > 0 then
      Move(FScript[FNext], ABuffer[AOffset], ALength);
    Inc(FNext, ALength);
    Exit;
  end;
  for LI := 0 to ALength - 1 do
  begin
    // xorshift64
    FState := FState xor (FState shl 13);
    FState := FState xor (FState shr 7);
    FState := FState xor (FState shl 17);
    ABuffer[AOffset + LI] := Byte(FState shr 24);
  end;
end;

type
  TMockQuicPatternRandom = class(TInterfacedObject, IQuicRandom)
  strict private
  var
    FOwner: IQuicCryptoProvider;
  public
    constructor Create(AOwner: TMockQuicPatternCrypto);
    procedure Fill(const ABuffer: TBytes; AOffset, ALength: Int32);
  end;

{ TMockQuicPatternRandom }

constructor TMockQuicPatternRandom.Create(AOwner: TMockQuicPatternCrypto);
begin
  inherited Create;
  FOwner := AOwner;
end;

procedure TMockQuicPatternRandom.Fill(const ABuffer: TBytes; AOffset, ALength: Int32);
begin
  (FOwner as TMockQuicPatternCrypto).Serve(ABuffer, AOffset, ALength);
end;

{ TMockQuicForwardingCrypto }

constructor TMockQuicForwardingCrypto.Create(const AInner: IQuicCryptoProvider);
begin
  inherited Create;
  FInner := AInner;
end;

function TMockQuicForwardingCrypto.CreateHkdf(AHash: TQuicHashAlgorithm): IQuicHkdf;
begin
  Result := FInner.CreateHkdf(AHash);
end;

function TMockQuicForwardingCrypto.CreatePacketKey(AAead: TQuicAeadAlgorithm;
  const AKey, AIv: IQuicSecretBuffer): IQuicPacketKey;
begin
  Result := FInner.CreatePacketKey(AAead, AKey, AIv);
end;

function TMockQuicForwardingCrypto.CreateHeaderKey(AAlgorithm: TQuicHeaderProtectionAlgorithm;
  const AKey: IQuicSecretBuffer): IQuicHeaderKey;
begin
  Result := FInner.CreateHeaderKey(AAlgorithm, AKey);
end;

{ TMockQuicSeededCrypto }

constructor TMockQuicSeededCrypto.Create(const AInner: IQuicCryptoProvider; ASeed: UInt64);
begin
  inherited Create(AInner);
  FSeed := ASeed;
end;

procedure TMockQuicSeededCrypto.Arm(const ARandom: IQuicRandom);
begin
  FArmed := ARandom;
end;

function TMockQuicSeededCrypto.CreateRandom: IQuicRandom;
begin
  if FArmed <> nil then
  begin
    Result := FArmed;
    FArmed := nil;
  end
  else
    Result := TMockQuicRandom.Create(FSeed) as IQuicRandom;
end;

{ TMockQuicPatternCrypto }

constructor TMockQuicPatternCrypto.Create(const AInner: IQuicCryptoProvider;
  const APattern: TBytes);
begin
  inherited Create(AInner);
  FPattern := System.Copy(APattern);
end;

procedure TMockQuicPatternCrypto.Serve(const ABuffer: TBytes; AOffset, ALength: Int32);
var
  LI: Int32;
begin
  if ALength = System.Length(FPattern) then
  begin
    Inc(FDraws);
    Move(FPattern[0], ABuffer[AOffset], ALength);
    Exit;
  end;
  for LI := 0 to ALength - 1 do
  begin
    ABuffer[AOffset + LI] := Byte(2 * FCounter);
    Inc(FCounter);
  end;
end;

function TMockQuicPatternCrypto.CreateRandom: IQuicRandom;
begin
  Result := TMockQuicPatternRandom.Create(Self) as IQuicRandom;
end;

end.
