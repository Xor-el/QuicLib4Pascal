{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicProtectionVectorTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

uses
  SysUtils,
  Classes,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicCommonTypes,
  QlpQuicCryptoTypes,
  QlpQuicVersions,
  QlpIQuicSecretBuffer,
  QlpQuicSecretBuffer,
  QlpIQuicCryptoProvider,
  QlpCipherSuiteFacts,
  QlpQuicHkdfLabel,
  QlpVersionCrypto,
  QlpPacketKeyDerivation,
  QlpHeaderProtection,
  QlpRetryIntegrity,
  SupportQuicCrypto,
  MockQuicCrypto,
  QuicLibTestBase;

type
  /// <summary>
  /// The packet protection samples of Appendix A of RFC 9001 and RFC 9369, through the selected
  /// provider.
  /// </summary>
  TQuicProtectionVectorTestsBase = class abstract(TQuicLibTestCaseBase)
  strict private
  var
    FFields: TStringList;
    FProvider: IQuicCryptoProvider;
    function Vector(const AName: string): TBytes;
    function Expand(const AHkdf: IQuicHkdf; const ASecret: IQuicSecretBuffer;
      const ALabel: string; ALength: Int32): IQuicSecretBuffer;
    function InitialSecret(const AName: string; const AHkdf: IQuicHkdf): IQuicSecretBuffer;
    procedure CheckSideKeys(const ASide: string);
    procedure CheckLabel(const AName, ALabel: string; ALength: Int32);
    procedure CheckInitialPacket(const APrefix: string; ASide: TQuicSide;
      APacketNumber: UInt64; const APayload: TBytes);
    procedure CheckInitialOpens(const APrefix: string; ASide: TQuicSide;
      APacketNumber: UInt64; const APayload: TBytes);
    function ClientPayload: TBytes;
  protected
    function Version: UInt32; virtual; abstract;
    function VectorFile: string; virtual; abstract;
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestVersionConstants;
    procedure TestHkdfLabels;
    procedure TestInitialSecrets;
    procedure TestClientInitialKeys;
    procedure TestServerInitialKeys;
    procedure TestClientInitialIsProtected;
    procedure TestClientInitialOpens;
    procedure TestServerInitialIsProtected;
    procedure TestServerInitialOpens;
    procedure TestRetryTag;
    procedure TestRetryPacketVerifies;
    procedure TestChaChaKeys;
    procedure TestChaChaKeyUpdateSecret;
    procedure TestChaChaPacketIsProtected;
    procedure TestChaChaPacketOpens;
  end;

  TTestQuicV1ProtectionVectors = class(TQuicProtectionVectorTestsBase)
  protected
    function Version: UInt32; override;
    function VectorFile: string; override;
  end;

  TTestQuicV2ProtectionVectors = class(TQuicProtectionVectorTestsBase)
  protected
    function Version: UInt32; override;
    function VectorFile: string; override;
  end;

implementation

const
  // the unprotected client Initial carries this many bytes of frames, padding included
  ClientFramesLength = 1162;
  TagLength = 16;

{ TTestQuicV1ProtectionVectors }

function TTestQuicV1ProtectionVectors.Version: UInt32;
begin
  Result := TQuicVersions.V1;
end;

function TTestQuicV1ProtectionVectors.VectorFile: string;
begin
  Result := 'Rfc9001/AppendixA.txt';
end;

{ TTestQuicV2ProtectionVectors }

function TTestQuicV2ProtectionVectors.Version: UInt32;
begin
  Result := TQuicVersions.V2;
end;

function TTestQuicV2ProtectionVectors.VectorFile: string;
begin
  Result := 'Rfc9369/AppendixA.txt';
end;

{ TQuicProtectionVectorTestsBase }

procedure TQuicProtectionVectorTestsBase.SetUp;
begin
  inherited SetUp;
  FFields := LoadVectorFields(VectorFile);
  FProvider := TSupportQuicCrypto.Provider;
end;

procedure TQuicProtectionVectorTestsBase.TearDown;
begin
  FreeAndNil(FFields);
  FProvider := nil;
  inherited TearDown;
end;

function TQuicProtectionVectorTestsBase.Vector(const AName: string): TBytes;
begin
  Result := Field(FFields, AName);
end;

function TQuicProtectionVectorTestsBase.Expand(const AHkdf: IQuicHkdf;
  const ASecret: IQuicSecretBuffer; const ALabel: string; ALength: Int32): IQuicSecretBuffer;
begin
  Result := TQuicHkdfLabel.ExpandLabel(AHkdf, ASecret, ALabel, ALength);
end;

function TQuicProtectionVectorTestsBase.InitialSecret(const AName: string;
  const AHkdf: IQuicHkdf): IQuicSecretBuffer;
var
  LSalt, LDcid: IQuicSecretBuffer;
begin
  LSalt := TQuicSecretBuffer.From(TVersionCrypto.InitialSalt(Version));
  LDcid := TQuicSecretBuffer.From(Vector('dcid'));
  Result := AHkdf.Extract(LSalt, LDcid);
  CheckEqualBytes(AName, Vector('initial_secret'), Result.ToBytes);
end;

procedure TQuicProtectionVectorTestsBase.TestVersionConstants;
begin
  CheckEqualBytes('initial salt', Vector('initial_salt'), TVersionCrypto.InitialSalt(Version));
  CheckEqualBytes('retry key', Vector('retry_key'), TVersionCrypto.RetryKey(Version));
  CheckEqualBytes('retry nonce', Vector('retry_nonce'), TVersionCrypto.RetryNonce(Version));
end;

procedure TQuicProtectionVectorTestsBase.CheckLabel(const AName, ALabel: string;
  ALength: Int32);
var
  LMock: IQuicCryptoProvider;
begin
  LMock := TMockQuicCryptoProvider.Create;
  Expand(LMock.CreateHkdf(TQuicHashAlgorithm.Sha256), TQuicSecretBuffer.Allocate(32),
    ALabel, ALength);
  CheckEqualBytes(AName, Vector(AName),
    (LMock as TMockQuicCryptoProvider).Request('expand', 0).Input);
end;

procedure TQuicProtectionVectorTestsBase.TestHkdfLabels;
begin
  CheckLabel('label_client_in', 'client in', 32);
  CheckLabel('label_server_in', 'server in', 32);
  CheckLabel('label_key', TVersionCrypto.KeyLabel(Version), 16);
  CheckLabel('label_iv', TVersionCrypto.IvLabel(Version), 12);
  CheckLabel('label_hp', TVersionCrypto.HpLabel(Version), 16);
end;

procedure TQuicProtectionVectorTestsBase.TestInitialSecrets;
var
  LHkdf: IQuicHkdf;
  LInitial: IQuicSecretBuffer;
begin
  LHkdf := FProvider.CreateHkdf(TQuicHashAlgorithm.Sha256);
  LInitial := InitialSecret('initial secret', LHkdf);
  CheckEqualBytes('client', Vector('client_initial_secret'),
    Expand(LHkdf, LInitial, 'client in', 32).ToBytes);
  CheckEqualBytes('server', Vector('server_initial_secret'),
    Expand(LHkdf, LInitial, 'server in', 32).ToBytes);
end;

procedure TQuicProtectionVectorTestsBase.CheckSideKeys(const ASide: string);
var
  LHkdf: IQuicHkdf;
  LSecret: IQuicSecretBuffer;
begin
  LHkdf := FProvider.CreateHkdf(TQuicHashAlgorithm.Sha256);
  LSecret := TQuicSecretBuffer.From(Vector(ASide + '_initial_secret'));
  CheckEqualBytes('key', Vector(ASide + '_key'),
    Expand(LHkdf, LSecret, TVersionCrypto.KeyLabel(Version), 16).ToBytes);
  CheckEqualBytes('iv', Vector(ASide + '_iv'),
    Expand(LHkdf, LSecret, TVersionCrypto.IvLabel(Version), 12).ToBytes);
  CheckEqualBytes('hp', Vector(ASide + '_hp'),
    Expand(LHkdf, LSecret, TVersionCrypto.HpLabel(Version), 16).ToBytes);
end;

procedure TQuicProtectionVectorTestsBase.TestClientInitialKeys;
begin
  CheckSideKeys('client');
end;

procedure TQuicProtectionVectorTestsBase.TestServerInitialKeys;
begin
  CheckSideKeys('server');
end;

function TQuicProtectionVectorTestsBase.ClientPayload: TBytes;
var
  LFrames: TBytes;
begin
  LFrames := Vector('client_frames');
  Result := ConcatBytes(LFrames, RepeatByte(0, ClientFramesLength - System.Length(LFrames)));
end;

procedure TQuicProtectionVectorTestsBase.CheckInitialPacket(const APrefix: string;
  ASide: TQuicSide; APacketNumber: UInt64; const APayload: TBytes);
var
  LKey: IQuicPacketKey;
  LHeaderKey: IQuicHeaderKey;
  LHeader, LPacket: TBytes;
  LPnOffset, LPnLength: Int32;
  LMask: TQuicHeaderMask;
  LMaskBytes: TBytes;
begin
  CheckTrue(TPacketKeyDerivation.InitialKeys(FProvider, Version, Vector('dcid'), ASide,
    TQuicKeyDirection.Write, LKey, LHeaderKey), 'keys');
  LHeader := Vector(APrefix + '_header');
  LPnLength := (LHeader[0] and $03) + 1;
  LPnOffset := System.Length(LHeader) - LPnLength;
  LPacket := ConcatBytes(ConcatBytes(LHeader, APayload), RepeatByte(0, TagLength));
  CheckEquals(System.Length(APayload) + TagLength,
    LKey.Seal(APacketNumber, LPacket, 0, System.Length(LHeader), System.Length(APayload)),
    'sealed length');
  CheckEqualBytes('sample', Vector(APrefix + '_sample'), CopySpan(LPacket, LPnOffset + 4, 16));
  LHeaderKey.ComputeMask(LPacket, LPnOffset + 4, LMask);
  LMaskBytes := nil;
  SetLength(LMaskBytes, 5);
  Move(LMask[0], LMaskBytes[0], 5);
  CheckEqualBytes('mask', Vector(APrefix + '_mask'), LMaskBytes);
  CheckTrue(THeaderProtection.Protect(LHeaderKey, LPacket, 0, System.Length(LPacket),
    LPnOffset), 'protected');
  CheckEqualBytes('protected header', Vector(APrefix + '_protected_header'),
    CopySpan(LPacket, 0, System.Length(LHeader)));
  CheckEqualBytes('packet', Vector(APrefix + '_packet'), LPacket);
end;

procedure TQuicProtectionVectorTestsBase.CheckInitialOpens(const APrefix: string;
  ASide: TQuicSide; APacketNumber: UInt64; const APayload: TBytes);
var
  LKey: IQuicPacketKey;
  LHeaderKey: IQuicHeaderKey;
  LHeader, LPacket: TBytes;
  LPnOffset, LPnLength, LActualPnLength, LPlainLength: Int32;
begin
  CheckTrue(TPacketKeyDerivation.InitialKeys(FProvider, Version, Vector('dcid'), ASide,
    TQuicKeyDirection.Read, LKey, LHeaderKey), 'keys');
  LHeader := Vector(APrefix + '_header');
  LPnLength := (LHeader[0] and $03) + 1;
  LPnOffset := System.Length(LHeader) - LPnLength;
  LPacket := Vector(APrefix + '_packet');
  CheckTrue(THeaderProtection.Unprotect(LHeaderKey, LPacket, 0, System.Length(LPacket),
    LPnOffset, LActualPnLength), 'unprotected');
  CheckEquals(LPnLength, LActualPnLength, 'packet number length');
  CheckEqualBytes('header', LHeader, CopySpan(LPacket, 0, System.Length(LHeader)));
  CheckTrue(LKey.TryOpen(APacketNumber, LPacket, 0, System.Length(LHeader),
    System.Length(LPacket) - System.Length(LHeader), LPlainLength), 'opened');
  CheckEquals(System.Length(APayload), LPlainLength, 'payload length');
  CheckEqualBytes('payload', APayload, CopySpan(LPacket, System.Length(LHeader), LPlainLength));
end;

procedure TQuicProtectionVectorTestsBase.TestClientInitialIsProtected;
begin
  CheckInitialPacket('client', TQuicSide.Client, 2, ClientPayload);
end;

procedure TQuicProtectionVectorTestsBase.TestClientInitialOpens;
begin
  // the server reads what the client wrote
  CheckInitialOpens('client', TQuicSide.Server, 2, ClientPayload);
end;

procedure TQuicProtectionVectorTestsBase.TestServerInitialIsProtected;
begin
  CheckInitialPacket('server', TQuicSide.Server, 1, Vector('server_frames'));
end;

procedure TQuicProtectionVectorTestsBase.TestServerInitialOpens;
begin
  CheckInitialOpens('server', TQuicSide.Client, 1, Vector('server_frames'));
end;

procedure TQuicProtectionVectorTestsBase.TestRetryTag;
var
  LPacket: TBytes;
  LLength: Int32;
begin
  LPacket := Vector('retry_packet');
  LLength := System.Length(LPacket) - TagLength;
  CheckEqualBytes('tag', CopySpan(LPacket, LLength, TagLength),
    TRetryIntegrity.ComputeTag(FProvider, Version, Vector('dcid'),
    CopySpan(LPacket, 0, LLength)));
end;

procedure TQuicProtectionVectorTestsBase.TestRetryPacketVerifies;
begin
  CheckTrue(TRetryIntegrity.Verify(FProvider, Version, Vector('dcid'), Vector('retry_packet')),
    'verifies');
end;

procedure TQuicProtectionVectorTestsBase.TestChaChaKeys;
var
  LHkdf: IQuicHkdf;
  LSecret: IQuicSecretBuffer;
begin
  LHkdf := FProvider.CreateHkdf(TQuicHashAlgorithm.Sha256);
  LSecret := TQuicSecretBuffer.From(Vector('chacha_secret'));
  CheckEqualBytes('key', Vector('chacha_key'),
    Expand(LHkdf, LSecret, TVersionCrypto.KeyLabel(Version), 32).ToBytes);
  CheckEqualBytes('iv', Vector('chacha_iv'),
    Expand(LHkdf, LSecret, TVersionCrypto.IvLabel(Version), 12).ToBytes);
  CheckEqualBytes('hp', Vector('chacha_hp'),
    Expand(LHkdf, LSecret, TVersionCrypto.HpLabel(Version), 32).ToBytes);
end;

procedure TQuicProtectionVectorTestsBase.TestChaChaKeyUpdateSecret;
begin
  CheckEqualBytes('ku', Vector('chacha_ku'),
    TPacketKeyDerivation.NextGenerationSecret(FProvider, Version,
    TCipherSuiteCodes.ChaCha20Poly1305Sha256,
    TQuicSecretBuffer.From(Vector('chacha_secret'))).ToBytes);
end;

procedure TQuicProtectionVectorTestsBase.TestChaChaPacketIsProtected;
var
  LKey: IQuicPacketKey;
  LHeaderKey: IQuicHeaderKey;
  LHeader, LPlain, LPacket: TBytes;
  LNumber: UInt64;
  LMask: TQuicHeaderMask;
  LMaskBytes: TBytes;
begin
  CheckTrue(TPacketKeyDerivation.FromTrafficSecret(FProvider, Version,
    TCipherSuiteCodes.ChaCha20Poly1305Sha256,
    TQuicSecretBuffer.From(Vector('chacha_secret')), LKey, LHeaderKey), 'keys');
  LNumber := UInt64(StrToInt64(FFields.Values['chacha_packet_number']));
  LHeader := Vector('chacha_header');
  LPlain := Vector('chacha_plaintext');
  LPacket := ConcatBytes(ConcatBytes(LHeader, LPlain), RepeatByte(0, TagLength));
  LKey.Seal(LNumber, LPacket, 0, System.Length(LHeader), System.Length(LPlain));
  CheckEqualBytes('ciphertext', Vector('chacha_ciphertext'),
    CopySpan(LPacket, System.Length(LHeader), System.Length(LPlain) + TagLength));
  // an empty Destination Connection ID: the packet number starts at offset 1
  CheckEqualBytes('sample', Vector('chacha_sample'), CopySpan(LPacket, 5, 16));
  LHeaderKey.ComputeMask(LPacket, 5, LMask);
  LMaskBytes := nil;
  SetLength(LMaskBytes, 5);
  Move(LMask[0], LMaskBytes[0], 5);
  CheckEqualBytes('mask', Vector('chacha_mask'), LMaskBytes);
  CheckTrue(THeaderProtection.Protect(LHeaderKey, LPacket, 0, System.Length(LPacket), 1),
    'protected');
  CheckEqualBytes('protected header', Vector('chacha_protected_header'),
    CopySpan(LPacket, 0, System.Length(LHeader)));
  CheckEqualBytes('packet', Vector('chacha_packet'), LPacket);
end;

procedure TQuicProtectionVectorTestsBase.TestChaChaPacketOpens;
var
  LKey: IQuicPacketKey;
  LHeaderKey: IQuicHeaderKey;
  LHeader, LPacket: TBytes;
  LNumber: UInt64;
  LPnLength, LPlainLength: Int32;
begin
  CheckTrue(TPacketKeyDerivation.FromTrafficSecret(FProvider, Version,
    TCipherSuiteCodes.ChaCha20Poly1305Sha256,
    TQuicSecretBuffer.From(Vector('chacha_secret')), LKey, LHeaderKey), 'keys');
  LNumber := UInt64(StrToInt64(FFields.Values['chacha_packet_number']));
  LHeader := Vector('chacha_header');
  LPacket := Vector('chacha_packet');
  CheckTrue(THeaderProtection.Unprotect(LHeaderKey, LPacket, 0, System.Length(LPacket), 1,
    LPnLength), 'unprotected');
  CheckEquals(3, LPnLength, 'packet number length');
  CheckEqualBytes('header', LHeader, CopySpan(LPacket, 0, System.Length(LHeader)));
  CheckTrue(LKey.TryOpen(LNumber, LPacket, 0, System.Length(LHeader),
    System.Length(LPacket) - System.Length(LHeader), LPlainLength), 'opened');
  CheckEqualBytes('payload', Vector('chacha_plaintext'),
    CopySpan(LPacket, System.Length(LHeader), LPlainLength));
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicV1ProtectionVectors);
  RegisterTest(TTestQuicV2ProtectionVectors);
{$ELSE}
  RegisterTest(TTestQuicV1ProtectionVectors.Suite);
  RegisterTest(TTestQuicV2ProtectionVectors.Suite);
{$ENDIF FPC}

end.
