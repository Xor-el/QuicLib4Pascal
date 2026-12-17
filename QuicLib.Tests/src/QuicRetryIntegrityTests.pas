{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicRetryIntegrityTests;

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
  QlpQuicVersions,
  QlpIQuicCryptoProvider,
  QlpRetryIntegrity,
  SupportQuicCrypto,
  MockQuicCrypto,
  QuicLibTestBase;

type
  /// <summary>The Retry Integrity Tag: a fresh key per tag, and verification.</summary>
  TTestQuicRetryIntegrity = class(TQuicLibTestCaseBase)
  strict private
    function Dcid: TBytes;
    function Retry: TBytes;
    function Sealed(const AProvider: IQuicCryptoProvider): TBytes;
    procedure CheckTwoTags(AChoice: TQuicCryptoChoice);
  published
    procedure TestTwoTagsFromOneProviderPortable;
    procedure TestTwoTagsFromOneProviderOs;
    procedure TestEveryTagTakesItsOwnKey;
    procedure TestSealedPacketVerifies;
    procedure TestAlteredTagIsRejected;
    procedure TestAlteredPacketIsRejected;
    procedure TestOtherOriginalDcidIsRejected;
    procedure TestOtherVersionIsRejected;
    procedure TestShortPacketIsRejected;
    procedure TestUnsupportedVersionIsRejected;
  end;

implementation

{ TTestQuicRetryIntegrity }

function TTestQuicRetryIntegrity.Dcid: TBytes;
begin
  Result := DecodeHex('0102030405060708');
end;

function TTestQuicRetryIntegrity.Retry: TBytes;
begin
  // a Retry packet without its tag: first byte, version, connection IDs and token
  Result := DecodeHex('f00000000100080102030405060708746f6b656e');
end;

function TTestQuicRetryIntegrity.Sealed(const AProvider: IQuicCryptoProvider): TBytes;
begin
  Result := ConcatBytes(Retry,
    TRetryIntegrity.ComputeTag(AProvider, TQuicVersions.V1, Dcid, Retry));
end;

procedure TTestQuicRetryIntegrity.CheckTwoTags(AChoice: TQuicCryptoChoice);
var
  LProvider: IQuicCryptoProvider;
  LFirst, LSecond: TBytes;
begin
  LProvider := TSupportQuicCrypto.Provider(AChoice);
  LFirst := TRetryIntegrity.ComputeTag(LProvider, TQuicVersions.V1, Dcid, Retry);
  // a reused key would refuse to seal again under the fixed nonce
  LSecond := TRetryIntegrity.ComputeTag(LProvider, TQuicVersions.V1, Dcid, Retry);
  CheckEquals(TRetryIntegrity.TagLength, System.Length(LFirst), 'length');
  CheckEqualBytes('same input, same tag', LFirst, LSecond);
end;

procedure TTestQuicRetryIntegrity.TestTwoTagsFromOneProviderPortable;
begin
  CheckTwoTags(TQuicCryptoChoice.Portable);
end;

procedure TTestQuicRetryIntegrity.TestTwoTagsFromOneProviderOs;
begin
  CheckTwoTags(TQuicCryptoChoice.OS);
end;

procedure TTestQuicRetryIntegrity.TestEveryTagTakesItsOwnKey;
var
  LMock: IQuicCryptoProvider;
begin
  LMock := TMockQuicCryptoProvider.Create;
  TRetryIntegrity.ComputeTag(LMock, TQuicVersions.V1, Dcid, Retry);
  TRetryIntegrity.ComputeTag(LMock, TQuicVersions.V1, Dcid, Retry);
  TRetryIntegrity.Verify(LMock, TQuicVersions.V1, Dcid, ConcatBytes(Retry,
    RepeatByte(0, TRetryIntegrity.TagLength)));
  CheckEquals(3, (LMock as TMockQuicCryptoProvider).Count('packet-key'), 'keys');
end;

procedure TTestQuicRetryIntegrity.TestSealedPacketVerifies;
var
  LProvider: IQuicCryptoProvider;
begin
  LProvider := TSupportQuicCrypto.Provider;
  CheckTrue(TRetryIntegrity.Verify(LProvider, TQuicVersions.V1, Dcid, Sealed(LProvider)),
    'verifies');
end;

procedure TTestQuicRetryIntegrity.TestAlteredTagIsRejected;
var
  LProvider: IQuicCryptoProvider;
  LPacket: TBytes;
  LI: Int32;
begin
  LProvider := TSupportQuicCrypto.Provider;
  for LI := 1 to TRetryIntegrity.TagLength do
  begin
    LPacket := Sealed(LProvider);
    LPacket[System.Length(LPacket) - LI] := LPacket[System.Length(LPacket) - LI] xor $80;
    CheckFalse(TRetryIntegrity.Verify(LProvider, TQuicVersions.V1, Dcid, LPacket),
      'byte ' + IntToStr(LI));
  end;
end;

procedure TTestQuicRetryIntegrity.TestAlteredPacketIsRejected;
var
  LProvider: IQuicCryptoProvider;
  LPacket: TBytes;
begin
  LProvider := TSupportQuicCrypto.Provider;
  LPacket := Sealed(LProvider);
  LPacket[0] := LPacket[0] xor 1;
  CheckFalse(TRetryIntegrity.Verify(LProvider, TQuicVersions.V1, Dcid, LPacket), 'altered');
end;

procedure TTestQuicRetryIntegrity.TestOtherOriginalDcidIsRejected;
var
  LProvider: IQuicCryptoProvider;
begin
  LProvider := TSupportQuicCrypto.Provider;
  CheckFalse(TRetryIntegrity.Verify(LProvider, TQuicVersions.V1,
    DecodeHex('0102030405060709'), Sealed(LProvider)), 'other connection ID');
end;

procedure TTestQuicRetryIntegrity.TestOtherVersionIsRejected;
var
  LProvider: IQuicCryptoProvider;
begin
  LProvider := TSupportQuicCrypto.Provider;
  CheckFalse(TRetryIntegrity.Verify(LProvider, TQuicVersions.V2, Dcid, Sealed(LProvider)),
    'v2 key');
end;

procedure TTestQuicRetryIntegrity.TestShortPacketIsRejected;
begin
  CheckFalse(TRetryIntegrity.Verify(TSupportQuicCrypto.Provider, TQuicVersions.V1, Dcid,
    RepeatByte(0, TRetryIntegrity.TagLength - 1)), 'short');
end;

procedure TTestQuicRetryIntegrity.TestUnsupportedVersionIsRejected;
var
  LProvider: IQuicCryptoProvider;
begin
  LProvider := TSupportQuicCrypto.Provider;
  CheckFalse(TRetryIntegrity.Verify(LProvider, UInt32($FF00001D), Dcid, Sealed(LProvider)),
    'unknown version');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicRetryIntegrity);
{$ELSE}
  RegisterTest(TTestQuicRetryIntegrity.Suite);
{$ENDIF FPC}

end.
