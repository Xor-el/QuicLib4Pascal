{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpRandomConnectionIdGenerator;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicPacketHeader,
  QlpIQuicCryptoProvider,
  QlpIConnectionIdGenerator;

type
  /// <summary>Connection IDs of random bytes, which carry nothing an observer can link (RFC
  /// 9000 5.1). Single-threaded.</summary>
  TRandomConnectionIdGenerator = class sealed(TInterfacedObject, IConnectionIdGenerator)
  public const
    DefaultCidLength = 8;
    /// <summary>The shortest ID that is unlikely to be drawn twice.</summary>
    MinCidLength = 4;
  strict private
  var
    FRandom: IQuicRandom;
    FLength: Int32;
  public
    /// <summary>Raises EQuicArgumentException for a nil source or a length outside 4 to
    /// 20.</summary>
    constructor Create(const ARandom: IQuicRandom; ALength: Int32);
    function CidLength: Int32;
    procedure Generate(const ADest: TBytes; ADestOffset: Int32);
    function Validate(const AData: TBytes; AOffset: Int32): Boolean;
  end;

  /// <summary>Makes random generators. Thread-safe.</summary>
  TRandomConnectionIdGeneratorFactory = class sealed(TInterfacedObject,
    IConnectionIdGeneratorFactory)
  strict private
  var
    FCrypto: IQuicCryptoProvider;
    FLength: Int32;
  public
    /// <summary>IDs of 8 bytes.</summary>
    constructor Create(const ACrypto: IQuicCryptoProvider); overload;
    /// <summary>Raises EQuicArgumentException for a nil provider or a length outside 4 to
    /// 20.</summary>
    constructor Create(const ACrypto: IQuicCryptoProvider; ALength: Int32); overload;
    function CreateGenerator: IConnectionIdGenerator;
  end;

implementation

resourcestring
  SNilArgument = 'a nil argument';
  SBadCidLength = 'a random connection ID is 4 to 20 bytes';

{ TRandomConnectionIdGenerator }

constructor TRandomConnectionIdGenerator.Create(const ARandom: IQuicRandom; ALength: Int32);
begin
  inherited Create;
  if ARandom = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  if (ALength < MinCidLength) or (ALength > TQuicPacketHeader.MaxCidLength) then
    raise EQuicArgumentException.CreateRes(@SBadCidLength);
  FRandom := ARandom;
  FLength := ALength;
end;

function TRandomConnectionIdGenerator.CidLength: Int32;
begin
  Result := FLength;
end;

procedure TRandomConnectionIdGenerator.Generate(const ADest: TBytes; ADestOffset: Int32);
begin
  FRandom.Fill(ADest, ADestOffset, FLength);
end;

function TRandomConnectionIdGenerator.Validate(const AData: TBytes; AOffset: Int32): Boolean;
begin
  // any bytes of the right length could have been drawn
  Result := (AOffset >= 0) and (Int64(AOffset) + FLength <= System.Length(AData));
end;

{ TRandomConnectionIdGeneratorFactory }

constructor TRandomConnectionIdGeneratorFactory.Create(const ACrypto: IQuicCryptoProvider);
begin
  Create(ACrypto, TRandomConnectionIdGenerator.DefaultCidLength);
end;

constructor TRandomConnectionIdGeneratorFactory.Create(const ACrypto: IQuicCryptoProvider;
  ALength: Int32);
begin
  inherited Create;
  if ACrypto = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  if (ALength < TRandomConnectionIdGenerator.MinCidLength) or
    (ALength > TQuicPacketHeader.MaxCidLength) then
    raise EQuicArgumentException.CreateRes(@SBadCidLength);
  FCrypto := ACrypto;
  FLength := ALength;
end;

function TRandomConnectionIdGeneratorFactory.CreateGenerator: IConnectionIdGenerator;
begin
  Result := TRandomConnectionIdGenerator.Create(FCrypto.CreateRandom, FLength);
end;

end.
