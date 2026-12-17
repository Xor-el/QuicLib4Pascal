{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicTransportParameterTests;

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
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicTransportErrorCodes,
  QlpQuicTransportParameterIds,
  QlpQuicTransportParameters,
  QuicLibTestBase;

type
  /// <summary>The transport parameter codec and the connection ID checks of RFC 9000
  /// 7.3.</summary>
  TTestQuicTransportParameters = class(TQuicLibTestCaseBase)
  strict private
    function Sender(const AName: string): TQuicSide;
    function Decode(const AData: TBytes; ASender: TQuicSide;
      out AParameters: TQuicTransportParameters): Boolean;
    function Describe(const AParameters: TQuicTransportParameters): string;
    function Sorted(const AFields: string): string;
    procedure CheckRejected(const AData: TBytes; ASender: TQuicSide; const AName: string);
    procedure CheckEncodeRefused(const AParameters: TQuicTransportParameters;
      ASender: TQuicSide; const AName: string);
    function ServerParameters: TQuicTransportParameters;
  published
    procedure TestValidBodiesDecodeToTheirFields;
    procedure TestDefaultsApplyToAbsentParameters;
    procedure TestInvalidBodiesAreRejected;
    procedure TestEncodedBodiesDecodeToTheSameParameters;
    procedure TestEveryTruncationOfABodyIsRejectedOrDecodes;
    procedure TestManyUnknownIdsAreAccepted;
    procedure TestRepeatedUnknownIdIsSkipped;
    procedure TestReservedIds;
    procedure TestReservedParameterIsSentAndIgnored;
    procedure TestReservedParameterMustHaveAReservedId;
    procedure TestEncodeRefusesInvalidValues;
    procedure TestEncodeRefusesServerOnlyParametersFromAClient;
    procedure TestClientConnectionIds;
    procedure TestServerConnectionIds;
    procedure TestRetryConnectionIdPresence;
    procedure TestPreferredAddressNeedsAServerConnectionId;
  end;

implementation

const
  ValidFile = 'TransportParameters/Valid.txt';
  InvalidFile = 'TransportParameters/Invalid.txt';

{ TTestQuicTransportParameters }

function TTestQuicTransportParameters.Sender(const AName: string): TQuicSide;
begin
  if AName = 'client' then
    Result := TQuicSide.Client
  else
    Result := TQuicSide.Server;
end;

function TTestQuicTransportParameters.Decode(const AData: TBytes; ASender: TQuicSide;
  out AParameters: TQuicTransportParameters): Boolean;
var
  LError: UInt64;
begin
  Result := TQuicTransportParameters.TryDecode(AData, 0, System.Length(AData), ASender,
    AParameters, LError);
  if Result then
    CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, LError, 'no error on success')
  else
    CheckEqualsUInt64(TQuicTransportErrorCodes.TransportParameterError, LError, 'the one code');
end;

function TTestQuicTransportParameters.Describe(
  const AParameters: TQuicTransportParameters): string;
var
  LText: TStringList;
  LI: Int32;
  LAvailable: string;

  procedure Number(AHas: Boolean; const AName: string; AValue: UInt64);
  begin
    if AHas then
      LText.Add(AName + ':' + UIntToStr(AValue));
  end;

  procedure Bytes(AHas: Boolean; const AName: string; const AValue: TBytes);
  begin
    if AHas then
      LText.Add(AName + ':' + EncodeHex(AValue));
  end;

  function Octets(const AOctets: array of Byte; ACount: Int32): string;
  var
    LBytes: TBytes;
    LJ: Int32;
  begin
    LBytes := nil;
    SetLength(LBytes, ACount);
    for LJ := 0 to ACount - 1 do
      LBytes[LJ] := AOctets[LJ];
    Result := EncodeHex(LBytes);
  end;

begin
  LText := TStringList.Create;
  try
    Bytes(AParameters.HasOriginalDestinationConnectionId, 'odcid',
      AParameters.OriginalDestinationConnectionId);
    Number(AParameters.HasMaxIdleTimeout, 'idle', AParameters.MaxIdleTimeout);
    Bytes(AParameters.HasStatelessResetToken, 'token', AParameters.StatelessResetToken);
    Number(AParameters.HasMaxUdpPayloadSize, 'udp', AParameters.MaxUdpPayloadSize);
    Number(AParameters.HasInitialMaxData, 'data', AParameters.InitialMaxData);
    Number(AParameters.HasInitialMaxStreamDataBidiLocal, 'bidilocal',
      AParameters.InitialMaxStreamDataBidiLocal);
    Number(AParameters.HasInitialMaxStreamDataBidiRemote, 'bidiremote',
      AParameters.InitialMaxStreamDataBidiRemote);
    Number(AParameters.HasInitialMaxStreamDataUni, 'uni', AParameters.InitialMaxStreamDataUni);
    Number(AParameters.HasInitialMaxStreamsBidi, 'streamsbidi',
      AParameters.InitialMaxStreamsBidi);
    Number(AParameters.HasInitialMaxStreamsUni, 'streamsuni',
      AParameters.InitialMaxStreamsUni);
    Number(AParameters.HasAckDelayExponent, 'ackexp', AParameters.AckDelayExponent);
    Number(AParameters.HasMaxAckDelay, 'ackdelay', AParameters.MaxAckDelay);
    Number(AParameters.HasDisableActiveMigration, 'migration', 1);
    if AParameters.HasPreferredAddress then
      LText.Add('preferred:' + Octets(AParameters.PreferredAddress.Ipv4.Octets, 4) + '/' +
        IntToStr(AParameters.PreferredAddress.Ipv4.Port) + '/' +
        Octets(AParameters.PreferredAddress.Ipv6.Octets, 16) + '/' +
        IntToStr(AParameters.PreferredAddress.Ipv6.Port) + '/' +
        EncodeHex(AParameters.PreferredAddress.ConnectionId) + '/' +
        EncodeHex(AParameters.PreferredAddress.StatelessResetToken));
    Number(AParameters.HasActiveConnectionIdLimit, 'cidlimit',
      AParameters.ActiveConnectionIdLimit);
    Bytes(AParameters.HasInitialSourceConnectionId, 'iscid',
      AParameters.InitialSourceConnectionId);
    Bytes(AParameters.HasRetrySourceConnectionId, 'rscid',
      AParameters.RetrySourceConnectionId);
    if AParameters.HasVersionInformation then
    begin
      Number(True, 'chosen', AParameters.VersionInformation.ChosenVersion);
      LAvailable := '';
      for LI := 0 to System.Length(AParameters.VersionInformation.AvailableVersions) - 1 do
      begin
        if LI > 0 then
          LAvailable := LAvailable + ',';
        LAvailable := LAvailable +
          UIntToStr(AParameters.VersionInformation.AvailableVersions[LI]);
      end;
      LText.Add('available:' + LAvailable);
    end;
    Number(AParameters.HasMaxDatagramFrameSize, 'datagram', AParameters.MaxDatagramFrameSize);
    Number(AParameters.HasGreaseQuicBit, 'grease', 1);
    LText.Sort;
    Result := Trim(StringReplace(LText.Text, sLineBreak, ';', [rfReplaceAll]));
  finally
    LText.Free;
  end;
end;

function TTestQuicTransportParameters.Sorted(const AFields: string): string;
var
  LText: TStringList;
  LRest, LPart: string;
  LAt: Int32;
begin
  LText := TStringList.Create;
  try
    LRest := AFields;
    while LRest <> '' do
    begin
      LAt := Pos(';', LRest);
      if LAt = 0 then
        LAt := System.Length(LRest) + 1;
      LPart := Trim(Copy(LRest, 1, LAt - 1));
      Delete(LRest, 1, LAt);
      if LPart <> '' then
        LText.Add(LPart);
    end;
    LText.Sort;
    Result := Trim(StringReplace(LText.Text, sLineBreak, ';', [rfReplaceAll]));
  finally
    LText.Free;
  end;
end;

procedure TTestQuicTransportParameters.CheckRejected(const AData: TBytes; ASender: TQuicSide;
  const AName: string);
var
  LParameters: TQuicTransportParameters;
begin
  CheckFalse(Decode(AData, ASender, LParameters), AName);
end;

procedure TTestQuicTransportParameters.TestValidBodiesDecodeToTheirFields;
var
  LLines: TStringList;
  LI: Int32;
  LLine, LName, LSide: string;
  LData: TBytes;
  LParameters: TQuicTransportParameters;
begin
  LLines := LoadCaseLines(ValidFile);
  try
    for LI := 0 to LLines.Count - 1 do
    begin
      LLine := LLines[LI];
      LName := TakeColumn(LLine);
      LSide := TakeColumn(LLine);
      LData := DecodeHex(TakeColumn(LLine));
      CheckTrue(Decode(LData, Sender(LSide), LParameters), LName);
      CheckEquals(Sorted(TakeColumn(LLine)) + ';', Describe(LParameters) + ';', LName);
    end;
  finally
    LLines.Free;
  end;
end;

procedure TTestQuicTransportParameters.TestDefaultsApplyToAbsentParameters;
var
  LData: TBytes;
  LParameters: TQuicTransportParameters;
begin
  LData := nil;
  CheckTrue(Decode(LData, TQuicSide.Server, LParameters), 'empty');
  CheckEqualsUInt64(UInt64(65527), LParameters.MaxUdpPayloadSize, 'max_udp_payload_size');
  CheckEqualsUInt64(UInt64(3), LParameters.AckDelayExponent, 'ack_delay_exponent');
  CheckEqualsUInt64(UInt64(25), LParameters.MaxAckDelay, 'max_ack_delay');
  CheckEqualsUInt64(UInt64(2), LParameters.ActiveConnectionIdLimit, 'active_connection_id_limit');
  CheckEqualsUInt64(UInt64(0), LParameters.MaxIdleTimeout, 'max_idle_timeout');
  CheckEqualsUInt64(UInt64(0), LParameters.MaxDatagramFrameSize, 'max_datagram_frame_size');
end;

procedure TTestQuicTransportParameters.TestInvalidBodiesAreRejected;
var
  LLines: TStringList;
  LI: Int32;
  LLine, LName, LSide: string;
  LData: TBytes;
begin
  LLines := LoadCaseLines(InvalidFile);
  try
    for LI := 0 to LLines.Count - 1 do
    begin
      LLine := LLines[LI];
      LName := TakeColumn(LLine);
      LSide := TakeColumn(LLine);
      LData := DecodeHex(TakeColumn(LLine));
      if LSide <> 'server' then
        CheckRejected(LData, TQuicSide.Client, LName + ' from a client');
      if LSide <> 'client' then
        CheckRejected(LData, TQuicSide.Server, LName + ' from a server');
    end;
  finally
    LLines.Free;
  end;
end;

procedure TTestQuicTransportParameters.TestEncodedBodiesDecodeToTheSameParameters;
var
  LLines: TStringList;
  LI: Int32;
  LLine, LName, LSide: string;
  LData: TBytes;
  LParameters, LAgain: TQuicTransportParameters;
begin
  LLines := LoadCaseLines(ValidFile);
  try
    for LI := 0 to LLines.Count - 1 do
    begin
      LLine := LLines[LI];
      LName := TakeColumn(LLine);
      LSide := TakeColumn(LLine);
      CheckTrue(Decode(DecodeHex(TakeColumn(LLine)), Sender(LSide), LParameters), LName);
      LData := LParameters.Encode(Sender(LSide));
      CheckTrue(Decode(LData, Sender(LSide), LAgain), LName + ' again');
      CheckEquals(Describe(LParameters) + ';', Describe(LAgain) + ';', LName);
    end;
  finally
    LLines.Free;
  end;
end;

procedure TTestQuicTransportParameters.TestEveryTruncationOfABodyIsRejectedOrDecodes;
var
  LLines: TStringList;
  LI, LLength: Int32;
  LLine: string;
  LData, LCut: TBytes;
  LParameters: TQuicTransportParameters;
  LRejected: Int32;
begin
  LRejected := 0;
  LLines := LoadCaseLines(ValidFile);
  try
    for LI := 0 to LLines.Count - 1 do
    begin
      LLine := LLines[LI];
      TakeColumn(LLine);
      TakeColumn(LLine);
      LData := DecodeHex(TakeColumn(LLine));
      for LLength := 1 to System.Length(LData) - 1 do
      begin
        LCut := CopySpan(LData, 0, LLength);
        if not Decode(LCut, TQuicSide.Server, LParameters) then
          Inc(LRejected);
      end;
    end;
    // the cuts of the bodies of Valid.txt that end inside a parameter
    CheckEquals(257, LRejected, 'cut bodies are refused');
  finally
    LLines.Free;
  end;
end;

procedure TTestQuicTransportParameters.TestManyUnknownIdsAreAccepted;
var
  LData: TBytes;
  LI: Int32;
  LParameters: TQuicTransportParameters;
begin
  LData := nil;
  SetLength(LData, 3 * 4000);
  for LI := 0 to 3999 do
  begin
    // unknown ids from 0x1000 down, as two byte integers, each with no value
    LData[3 * LI] := $40 or Byte(($1FFF - LI) shr 8);
    LData[3 * LI + 1] := Byte(($1FFF - LI) and $FF);
    LData[3 * LI + 2] := 0;
  end;
  CheckTrue(Decode(LData, TQuicSide.Client, LParameters), 'all unknown');
end;

procedure TTestQuicTransportParameters.TestRepeatedUnknownIdIsSkipped;
var
  LParameters: TQuicTransportParameters;
begin
  // unknown id 0x21 twice around a known one
  CheckTrue(Decode(DecodeHex('21000f01aa2100'), TQuicSide.Client, LParameters), 'accepted');
  CheckEqualBytes('known one kept', DecodeHex('aa'), LParameters.InitialSourceConnectionId);
end;

procedure TTestQuicTransportParameters.TestReservedIds;
begin
  CheckTrue(TQuicTransportParameterIds.IsReserved(27), '27');
  CheckTrue(TQuicTransportParameterIds.IsReserved(58), '58');
  CheckTrue(TQuicTransportParameterIds.IsReserved(31 * 1000 + 27), 'N = 1000');
  CheckFalse(TQuicTransportParameterIds.IsReserved(26), '26');
  CheckFalse(TQuicTransportParameterIds.IsReserved(28), '28');
  CheckFalse(TQuicTransportParameterIds.IsReserved(0), '0');
end;

procedure TTestQuicTransportParameters.TestReservedParameterIsSentAndIgnored;
var
  LParameters, LAgain: TQuicTransportParameters;
begin
  LParameters := TQuicTransportParameters.CreateDefault;
  LParameters.HasReservedParameter := True;
  LParameters.ReservedParameterId := 58;
  LParameters.ReservedParameterValue := DecodeHex('0102');
  CheckEqualBytes('encoded', DecodeHex('3a020102'), LParameters.Encode(TQuicSide.Client));
  CheckTrue(Decode(DecodeHex('3a020102'), TQuicSide.Client, LAgain), 'ignored');
  CheckFalse(LAgain.HasReservedParameter, 'not reported');
end;

procedure TTestQuicTransportParameters.CheckEncodeRefused(
  const AParameters: TQuicTransportParameters; ASender: TQuicSide; const AName: string);
begin
  try
    AParameters.Encode(ASender);
    Fail(AName + ': expected EQuicArgumentException');
  except
    on EQuicArgumentException do
      CheckTrue(True);
  end;
end;

procedure TTestQuicTransportParameters.TestReservedParameterMustHaveAReservedId;
var
  LParameters: TQuicTransportParameters;
begin
  LParameters := TQuicTransportParameters.CreateDefault;
  LParameters.HasReservedParameter := True;
  LParameters.ReservedParameterId := 28;
  CheckEncodeRefused(LParameters, TQuicSide.Client, 'not reserved');
end;

procedure TTestQuicTransportParameters.TestEncodeRefusesInvalidValues;
var
  LParameters: TQuicTransportParameters;
begin
  LParameters := TQuicTransportParameters.CreateDefault;
  LParameters.HasMaxUdpPayloadSize := True;
  LParameters.MaxUdpPayloadSize := 1199;
  CheckEncodeRefused(LParameters, TQuicSide.Client, 'udp');

  LParameters := TQuicTransportParameters.CreateDefault;
  LParameters.HasInitialSourceConnectionId := True;
  LParameters.InitialSourceConnectionId := RepeatByte(1, 21);
  CheckEncodeRefused(LParameters, TQuicSide.Client, 'long connection ID');

  LParameters := TQuicTransportParameters.CreateDefault;
  LParameters.HasVersionInformation := True;
  LParameters.VersionInformation.ChosenVersion := 1;
  LParameters.VersionInformation.AvailableVersions := TArray<UInt32>.Create(2);
  CheckEncodeRefused(LParameters, TQuicSide.Client, 'chosen version not offered');
end;

procedure TTestQuicTransportParameters.TestEncodeRefusesServerOnlyParametersFromAClient;
var
  LParameters: TQuicTransportParameters;
begin
  LParameters := TQuicTransportParameters.CreateDefault;
  LParameters.HasOriginalDestinationConnectionId := True;
  LParameters.OriginalDestinationConnectionId := RepeatByte(1, 8);
  CheckEncodeRefused(LParameters, TQuicSide.Client, 'server only');
  CheckTrue(System.Length(LParameters.Encode(TQuicSide.Server)) > 0, 'from a server');
end;

procedure TTestQuicTransportParameters.TestClientConnectionIds;
var
  LParameters: TQuicTransportParameters;
begin
  LParameters := TQuicTransportParameters.CreateDefault;
  CheckEqualsUInt64(TQuicTransportErrorCodes.TransportParameterError,
    LParameters.CheckClientConnectionIds(nil), 'absent');
  LParameters.HasInitialSourceConnectionId := True;
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, LParameters.CheckClientConnectionIds(nil),
    'both empty');
  LParameters.InitialSourceConnectionId := DecodeHex('0102');
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError,
    LParameters.CheckClientConnectionIds(DecodeHex('0102')), 'match');
  CheckEqualsUInt64(TQuicTransportErrorCodes.TransportParameterError,
    LParameters.CheckClientConnectionIds(DecodeHex('0103')), 'mismatch');
  CheckEqualsUInt64(TQuicTransportErrorCodes.TransportParameterError,
    LParameters.CheckClientConnectionIds(DecodeHex('01')), 'shorter');
end;

function TTestQuicTransportParameters.ServerParameters: TQuicTransportParameters;
begin
  Result := TQuicTransportParameters.CreateDefault;
  Result.HasOriginalDestinationConnectionId := True;
  Result.OriginalDestinationConnectionId := DecodeHex('aa');
  Result.HasInitialSourceConnectionId := True;
  Result.InitialSourceConnectionId := DecodeHex('bb');
end;

procedure TTestQuicTransportParameters.TestServerConnectionIds;
var
  LParameters: TQuicTransportParameters;
begin
  LParameters := ServerParameters;
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, LParameters.CheckServerConnectionIds(
    DecodeHex('aa'), DecodeHex('bb'), nil, False), 'match');
  CheckEqualsUInt64(TQuicTransportErrorCodes.TransportParameterError,
    LParameters.CheckServerConnectionIds(DecodeHex('ab'), DecodeHex('bb'), nil, False),
    'original destination');
  CheckEqualsUInt64(TQuicTransportErrorCodes.TransportParameterError,
    LParameters.CheckServerConnectionIds(DecodeHex('aa'), DecodeHex('bc'), nil, False),
    'initial source');
  LParameters.HasOriginalDestinationConnectionId := False;
  CheckEqualsUInt64(TQuicTransportErrorCodes.TransportParameterError,
    LParameters.CheckServerConnectionIds(nil, DecodeHex('bb'), nil, False),
    'absent original destination');
end;

procedure TTestQuicTransportParameters.TestRetryConnectionIdPresence;
var
  LParameters: TQuicTransportParameters;
begin
  LParameters := ServerParameters;
  CheckEqualsUInt64(TQuicTransportErrorCodes.TransportParameterError,
    LParameters.CheckServerConnectionIds(DecodeHex('aa'), DecodeHex('bb'), DecodeHex('cc'),
    True), 'absent after a Retry');
  // a Retry with an empty connection ID still needs the parameter
  CheckEqualsUInt64(TQuicTransportErrorCodes.TransportParameterError,
    LParameters.CheckServerConnectionIds(DecodeHex('aa'), DecodeHex('bb'), nil, True),
    'absent after a Retry with an empty connection ID');
  LParameters.HasRetrySourceConnectionId := True;
  LParameters.RetrySourceConnectionId := DecodeHex('cc');
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, LParameters.CheckServerConnectionIds(
    DecodeHex('aa'), DecodeHex('bb'), DecodeHex('cc'), True), 'match');
  CheckEqualsUInt64(TQuicTransportErrorCodes.TransportParameterError,
    LParameters.CheckServerConnectionIds(DecodeHex('aa'), DecodeHex('bb'), DecodeHex('cd'),
    True), 'mismatch');
  CheckEqualsUInt64(TQuicTransportErrorCodes.TransportParameterError,
    LParameters.CheckServerConnectionIds(DecodeHex('aa'), DecodeHex('bb'), nil, False),
    'present without a Retry');
end;

procedure TTestQuicTransportParameters.TestPreferredAddressNeedsAServerConnectionId;
var
  LParameters: TQuicTransportParameters;
begin
  LParameters := ServerParameters;
  LParameters.HasPreferredAddress := True;
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, LParameters.CheckServerConnectionIds(
    DecodeHex('aa'), DecodeHex('bb'), nil, False), 'with a connection ID');
  LParameters.InitialSourceConnectionId := nil;
  CheckEqualsUInt64(TQuicTransportErrorCodes.TransportParameterError,
    LParameters.CheckServerConnectionIds(DecodeHex('aa'), nil, nil, False),
    'with an empty one');
  LParameters.HasPreferredAddress := False;
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, LParameters.CheckServerConnectionIds(
    DecodeHex('aa'), nil, nil, False), 'an empty one without it');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicTransportParameters);
{$ELSE}
  RegisterTest(TTestQuicTransportParameters.Suite);
{$ENDIF FPC}

end.
