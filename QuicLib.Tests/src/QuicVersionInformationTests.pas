{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicVersionInformationTests;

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
  QlpQuicCommonTypes,
  QlpQuicVersions,
  QlpQuicWriter,
  QlpQuicTransportErrorCodes,
  QlpQuicVersionInformation,
  QlpQuicTransportParameters,
  QuicLibTestBase;

type
  /// <summary>The version_information value and the checks of RFC 9368 4.</summary>
  TTestQuicVersionInformation = class(TQuicLibTestCaseBase)
  strict private
    function Decodes(const AHex: string): Boolean;
    function Parameters(AChosen: UInt32;
      const AAvailable: TArray<UInt32>): TQuicTransportParameters;
    procedure CheckVersionError(AActual: UInt64; const AName: string);
    procedure CheckNoError(AActual: UInt64; const AName: string);
  published
    procedure TestRoundTrip;
    procedure TestZeroLengthIsAParsingFailure;
    procedure TestShortAndUnalignedValuesAreParsingFailures;
    procedure TestZeroVersionsAreParsingFailures;
    procedure TestReservedVersions;
    procedure TestServerChecksTheClientChosenVersion;
    procedure TestServerAcceptsAClientWithoutInformation;
    procedure TestClientChecksTheServerChosenVersion;
    procedure TestClientRejectsAbsentInformationAfterAnUpgrade;
    procedure TestClientAcceptsAbsentInformationInTheOriginalVersion;
    procedure TestClientAcceptsAChosenVersionTheServerDoesNotList;
    procedure TestMissingInformationAfterVersionNegotiation;
    procedure TestDowngradeIsDetectedAfterVersionNegotiation;
    procedure TestEmptyAvailableVersionsAfterVersionNegotiation;
    procedure TestCompatibleChoiceAfterVersionNegotiation;
    procedure TestReservedVersionsAreNeverPicked;
  end;

implementation

const
  V10 = UInt32(10);
  V12 = UInt32(12);
  V13 = UInt32(13);
  V14 = UInt32(14);

{ TTestQuicVersionInformation }

function TTestQuicVersionInformation.Decodes(const AHex: string): Boolean;
var
  LData: TBytes;
  LInformation: TQuicVersionInformation;
begin
  LData := DecodeHex(AHex);
  Result := TQuicVersionInformation.TryDecode(LData, 0, System.Length(LData), LInformation);
end;

function TTestQuicVersionInformation.Parameters(AChosen: UInt32;
  const AAvailable: TArray<UInt32>): TQuicTransportParameters;
begin
  Result := TQuicTransportParameters.CreateDefault;
  Result.HasVersionInformation := True;
  Result.VersionInformation.ChosenVersion := AChosen;
  Result.VersionInformation.AvailableVersions := AAvailable;
end;

procedure TTestQuicVersionInformation.CheckVersionError(AActual: UInt64;
  const AName: string);
begin
  CheckEqualsUInt64(TQuicTransportErrorCodes.VersionNegotiationError, AActual, AName);
end;

procedure TTestQuicVersionInformation.CheckNoError(AActual: UInt64; const AName: string);
begin
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, AActual, AName);
end;

procedure TTestQuicVersionInformation.TestRoundTrip;
var
  LData: TBytes;
  LInformation: TQuicVersionInformation;
  LBuffer: TBytes;
  LWriter: TQuicWriter;
begin
  LData := DecodeHex('6b3343cf000000016b3343cf');
  CheckTrue(TQuicVersionInformation.TryDecode(LData, 0, System.Length(LData), LInformation),
    'decodes');
  CheckEquals(Int64(TQuicVersions.V2), Int64(LInformation.ChosenVersion), 'chosen');
  CheckEquals(2, System.Length(LInformation.AvailableVersions), 'two');
  CheckTrue(LInformation.Offers(TQuicVersions.V1), 'offers v1');
  CheckFalse(LInformation.Offers(V10), 'does not offer 10');
  CheckEquals(12, LInformation.EncodedLength, 'length');
  LBuffer := RepeatByte(0, 12);
  LWriter := TQuicWriter.Create(LBuffer, 0, 12);
  CheckTrue(LInformation.TryWrite(LWriter), 'writes');
  CheckEqualBytes('same', LData, LBuffer);
  LWriter := TQuicWriter.Create(LBuffer, 0, 11);
  CheckFalse(LInformation.TryWrite(LWriter), 'no room');
end;

procedure TTestQuicVersionInformation.TestZeroLengthIsAParsingFailure;
var
  LData: TBytes;
  LParameters: TQuicTransportParameters;
  LError: UInt64;
begin
  CheckFalse(Decodes(''), 'value');
  LData := DecodeHex('1100');
  CheckFalse(TQuicTransportParameters.TryDecode(LData, 0, 2, TQuicSide.Server, LParameters,
    LError), 'parameter');
  CheckEqualsUInt64(TQuicTransportErrorCodes.TransportParameterError, LError, 'code');
end;

procedure TTestQuicVersionInformation.TestShortAndUnalignedValuesAreParsingFailures;
begin
  CheckFalse(Decodes('000000'), 'three');
  CheckFalse(Decodes('0000000100'), 'five');
  CheckFalse(Decodes('000000010000000100'), 'nine');
  CheckTrue(Decodes('00000001'), 'chosen only');
end;

procedure TTestQuicVersionInformation.TestZeroVersionsAreParsingFailures;
begin
  CheckFalse(Decodes('00000000'), 'chosen');
  CheckFalse(Decodes('0000000100000000'), 'available');
  CheckFalse(Decodes('000000010000000100000000'), 'second available');
end;

procedure TTestQuicVersionInformation.TestReservedVersions;
begin
  CheckTrue(TQuicVersions.IsReserved(UInt32($0A0A0A0A)), '0a0a0a0a');
  CheckTrue(TQuicVersions.IsReserved(UInt32($FAFAFAFA)), 'fafafafa');
  CheckFalse(TQuicVersions.IsReserved(TQuicVersions.V1), 'v1');
  CheckFalse(TQuicVersions.IsReserved(TQuicVersions.V2), 'v2');
  CheckFalse(TQuicVersions.IsReserved(UInt32($0A0A0A0B)), 'one nibble off');
end;

procedure TTestQuicVersionInformation.TestServerChecksTheClientChosenVersion;
var
  LParameters: TQuicTransportParameters;
begin
  LParameters := Parameters(TQuicVersions.V1,
    TArray<UInt32>.Create(TQuicVersions.V2, TQuicVersions.V1));
  CheckNoError(LParameters.CheckClientVersionInformation(TQuicVersions.V1), 'the one in use');
  CheckVersionError(LParameters.CheckClientVersionInformation(TQuicVersions.V2),
    'another version in use');
end;

procedure TTestQuicVersionInformation.TestServerAcceptsAClientWithoutInformation;
var
  LParameters: TQuicTransportParameters;
begin
  LParameters := TQuicTransportParameters.CreateDefault;
  CheckNoError(LParameters.CheckClientVersionInformation(TQuicVersions.V1), 'server side');
  CheckNoError(LParameters.CheckServerVersionInformation(
    TArray<UInt32>.Create(TQuicVersions.V1), TQuicVersions.V1, TQuicVersions.V1),
    'client side, version kept');
end;

procedure TTestQuicVersionInformation.TestClientRejectsAbsentInformationAfterAnUpgrade;
var
  LParameters: TQuicTransportParameters;
  LSent: TArray<UInt32>;
begin
  LSent := TArray<UInt32>.Create(TQuicVersions.V1, TQuicVersions.V2);
  LParameters := TQuicTransportParameters.CreateDefault;
  CheckVersionError(LParameters.CheckServerVersionInformation(LSent, TQuicVersions.V1,
    TQuicVersions.V2), 'version 1 to 2');
  CheckVersionError(LParameters.CheckServerVersionInformation(LSent, TQuicVersions.V2,
    TQuicVersions.V1), 'version 2 to 1');
end;

procedure TTestQuicVersionInformation.TestClientAcceptsAbsentInformationInTheOriginalVersion;
var
  LParameters: TQuicTransportParameters;
  LSent: TArray<UInt32>;
begin
  LSent := TArray<UInt32>.Create(TQuicVersions.V1, TQuicVersions.V2);
  LParameters := TQuicTransportParameters.CreateDefault;
  CheckNoError(LParameters.CheckServerVersionInformation(LSent, TQuicVersions.V1,
    TQuicVersions.V1), 'version 1');
  CheckNoError(LParameters.CheckServerVersionInformation(LSent, TQuicVersions.V2,
    TQuicVersions.V2), 'version 2');
end;

procedure TTestQuicVersionInformation.TestClientChecksTheServerChosenVersion;
var
  LSent: TArray<UInt32>;
  LParameters: TQuicTransportParameters;
begin
  LSent := TArray<UInt32>.Create(TQuicVersions.V1, TQuicVersions.V2);
  LParameters := Parameters(TQuicVersions.V2, TArray<UInt32>.Create(TQuicVersions.V2));
  CheckNoError(LParameters.CheckServerVersionInformation(LSent, TQuicVersions.V1,
    TQuicVersions.V2), 'match');
  CheckVersionError(LParameters.CheckServerVersionInformation(LSent, TQuicVersions.V1,
    TQuicVersions.V1), 'not the negotiated version');
  CheckVersionError(LParameters.CheckServerVersionInformation(
    TArray<UInt32>.Create(TQuicVersions.V1), TQuicVersions.V1, TQuicVersions.V2),
    'never offered');
end;

procedure TTestQuicVersionInformation.TestClientAcceptsAChosenVersionTheServerDoesNotList;
var
  LSent: TArray<UInt32>;
  LParameters: TQuicTransportParameters;
begin
  LSent := TArray<UInt32>.Create(TQuicVersions.V1);
  LParameters := Parameters(TQuicVersions.V1, nil);
  CheckNoError(LParameters.CheckServerVersionInformation(LSent, TQuicVersions.V1,
    TQuicVersions.V1), 'empty list');
  LParameters := Parameters(TQuicVersions.V1, TArray<UInt32>.Create(TQuicVersions.V2));
  CheckNoError(LParameters.CheckServerVersionInformation(LSent, TQuicVersions.V1,
    TQuicVersions.V1), 'other versions only');
end;

procedure TTestQuicVersionInformation.TestMissingInformationAfterVersionNegotiation;
var
  LSent, LPreferred: TArray<UInt32>;
  LParameters: TQuicTransportParameters;
begin
  LSent := TArray<UInt32>.Create(TQuicVersions.V1, TQuicVersions.V2);
  LPreferred := TArray<UInt32>.Create(TQuicVersions.V2, TQuicVersions.V1);
  LParameters := TQuicTransportParameters.CreateDefault;
  // a version 1 only server may omit it
  CheckNoError(LParameters.CheckAfterVersionNegotiation(LSent, LPreferred, TQuicVersions.V1,
    TQuicVersions.V1), 'version 1 attempt');
  CheckVersionError(LParameters.CheckAfterVersionNegotiation(LSent, LPreferred,
    TQuicVersions.V1, TQuicVersions.V2), 'version 1 attempt, switched');
  CheckVersionError(LParameters.CheckAfterVersionNegotiation(LSent, LPreferred,
    TQuicVersions.V2, TQuicVersions.V2), 'version 2 attempt');
end;

procedure TTestQuicVersionInformation.TestDowngradeIsDetectedAfterVersionNegotiation;
var
  LSent, LPreferred: TArray<UInt32>;
  LParameters: TQuicTransportParameters;
begin
  // the two scenarios of RFC 9368 4
  LSent := TArray<UInt32>.Create(V14, V12, V10);
  LPreferred := TArray<UInt32>.Create(V14, V12, V10);
  LParameters := Parameters(V14, TArray<UInt32>.Create(V13, V14));
  CheckNoError(LParameters.CheckAfterVersionNegotiation(LSent, LPreferred, V14, V14),
    'genuine');
  LParameters := Parameters(V10, TArray<UInt32>.Create(V10, V13, V14));
  CheckVersionError(LParameters.CheckAfterVersionNegotiation(LSent, LPreferred, V10, V10),
    'forged list');
end;

procedure TTestQuicVersionInformation.TestEmptyAvailableVersionsAfterVersionNegotiation;
var
  LSent: TArray<UInt32>;
  LParameters: TQuicTransportParameters;
begin
  LSent := TArray<UInt32>.Create(V14);
  LParameters := Parameters(V14, nil);
  CheckVersionError(LParameters.CheckAfterVersionNegotiation(LSent, LSent, V14, V14),
    'empty list');
end;

procedure TTestQuicVersionInformation.TestCompatibleChoiceAfterVersionNegotiation;
var
  LSent, LPreferred: TArray<UInt32>;
  LParameters: TQuicTransportParameters;
begin
  // RFC 9368 2.3: the client attempted 12 and the server then negotiated 13
  LSent := TArray<UInt32>.Create(V12, V13);
  LPreferred := TArray<UInt32>.Create(V12, V13);
  LParameters := Parameters(V13, TArray<UInt32>.Create(V13, V12));
  CheckNoError(LParameters.CheckAfterVersionNegotiation(LSent, LPreferred, V12, V13),
    'still the attempted version');
end;

procedure TTestQuicVersionInformation.TestReservedVersionsAreNeverPicked;
var
  LPreferred: TArray<UInt32>;
  LParameters: TQuicTransportParameters;
begin
  LPreferred := TArray<UInt32>.Create(UInt32($1A2A3A4A), V12);
  LParameters := Parameters(V12, TArray<UInt32>.Create(UInt32($1A2A3A4A), V12));
  CheckNoError(LParameters.CheckAfterVersionNegotiation(TArray<UInt32>.Create(V12),
    LPreferred, V12, V12), 'skipped');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicVersionInformation);
{$ELSE}
  RegisterTest(TTestQuicVersionInformation.Suite);
{$ENDIF FPC}

end.
