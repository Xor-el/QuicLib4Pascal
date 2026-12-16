{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpStatelessReset;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpBinaryPrimitives,
  QlpQuicPacketHeader,
  QlpQuicCryptoTypes,
  QlpIQuicSecretBuffer,
  QlpQuicSecretBuffer,
  QlpQuicSecureMemory,
  QlpIQuicCryptoProvider;

type
  /// <summary>
  /// The stateless reset of an endpoint (RFC 9000 10.3): the token of a connection ID is
  /// derived from it and the endpoint's key, so that the endpoint can give it back after losing
  /// the connection. Single-threaded.
  /// </summary>
  TStatelessReset = class sealed(TObject)
  public const
    TokenLength = TQuicPacketHeader.StatelessResetTokenLength;
    MinKeyLength = 16;
    /// <summary>A reset shorter than this can be told from a packet (RFC 9000
    /// 10.3.3).</summary>
    PreferredLength = 41;
  strict private
  var
    FHkdf: IQuicHkdf;
    FKey: IQuicSecretBuffer;
    FDraw: TBytes;
  public
    /// <summary>Raises EQuicArgumentException for a nil argument or a key shorter than 16
    /// bytes.</summary>
    constructor Create(const ACrypto: IQuicCryptoProvider; const AKey: IQuicSecretBuffer);
    /// <summary>The token of the connection ID at AData[AOffset .. AOffset + ALength) (RFC 9000
    /// 10.3.2).</summary>
    function Token(const AData: TBytes; AOffset, ALength: Int32): TBytes;
    /// <summary>
    /// Writes to ABuffer the reset answering a datagram of ATriggerLength bytes sent to the
    /// connection ID given: smaller than the datagram, no larger than the buffer, at least 21
    /// bytes, and drawn from 41 bytes up when there is room (RFC 9000 10.3, 10.3.3). False when
    /// those leave no size; ASize is then 0.
    /// </summary>
    function TryWrite(const ARandom: IQuicRandom; const AData: TBytes;
      ACidOffset, ACidLength, ATriggerLength: Int32; const ABuffer: TBytes;
      out ASize: Int32): Boolean;
    /// <summary>Whether the 16 bytes at AData[AOffset] are AToken, compared in constant
    /// time.</summary>
    class function Matches(const AData: TBytes; AOffset: Int32;
      const AToken: TBytes): Boolean; static;
  end;

implementation

resourcestring
  SNilArgument = 'a nil argument';
  SShortKey = 'a stateless reset key is at least 16 bytes';

{ TStatelessReset }

constructor TStatelessReset.Create(const ACrypto: IQuicCryptoProvider;
  const AKey: IQuicSecretBuffer);
begin
  inherited Create;
  if (ACrypto = nil) or (AKey = nil) then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  if AKey.Len < MinKeyLength then
    raise EQuicArgumentException.CreateRes(@SShortKey);
  FHkdf := ACrypto.CreateHkdf(TQuicHashAlgorithm.Sha256);
  FKey := AKey;
  SetLength(FDraw, 8);
end;

function TStatelessReset.Token(const AData: TBytes; AOffset, ALength: Int32): TBytes;
var
  LCid: TBytes;
  LOutput: IQuicSecretBuffer;
begin
  LCid := System.Copy(AData, AOffset, ALength);
  // the key as input keying material, the connection ID as salt
  LOutput := FHkdf.Extract(TQuicSecretBuffer.From(LCid), FKey);
  Result := nil;
  SetLength(Result, TokenLength);
  Move(LOutput.DataPtr^, Result[0], TokenLength);
end;

function TStatelessReset.TryWrite(const ARandom: IQuicRandom; const AData: TBytes;
  ACidOffset, ACidLength, ATriggerLength: Int32; const ABuffer: TBytes;
  out ASize: Int32): Boolean;
var
  LToken: TBytes;
  LMax, LSize: Int32;
  LDrawn: UInt64;
begin
  ASize := 0;
  LMax := ATriggerLength - 1;
  if System.Length(ABuffer) < LMax then
    LMax := System.Length(ABuffer);
  if LMax < TQuicPacketHeader.MinStatelessResetLength then
    Exit(False);
  LSize := LMax;
  // one byte shorter than a short trigger (RFC 9000 10.3)
  if LMax > PreferredLength + 1 then
  begin
    ARandom.Fill(FDraw, 0, 8);
    LDrawn := TBinaryPrimitives.ReadUInt64LittleEndian(FDraw, 0);
    LSize := PreferredLength + Int32(LDrawn mod UInt64(LMax - PreferredLength + 1));
  end;
  // the token comes first: deriving it can fail, and nothing may be left half written
  LToken := Token(AData, ACidOffset, ACidLength);
  ARandom.Fill(ABuffer, 0, LSize - TokenLength);
  // a short header with the fixed bit
  ABuffer[0] := $40 or (ABuffer[0] shr 2);
  Move(LToken[0], ABuffer[LSize - TokenLength], TokenLength);
  ASize := LSize;
  Result := True;
end;

class function TStatelessReset.Matches(const AData: TBytes; AOffset: Int32;
  const AToken: TBytes): Boolean;
begin
  Result := (System.Length(AToken) = TokenLength) and (AOffset >= 0) and
    (Int64(AOffset) + TokenLength <= System.Length(AData)) and
    TQuicSecureMemory.ConstantTimeAreEqual(@AData[AOffset], @AToken[0], TokenLength);
end;

end.
