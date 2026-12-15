{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicQlogTests;

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}
{$SCOPEDENUMS ON}

interface

uses
  SysUtils,
  Classes,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  System.IOUtils,
  TestFramework,
{$ENDIF FPC}
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicPacketHeader,
  QlpQuicTransportParameters,
  QlpQuicConnectionTypes,
  QlpQuicTransportErrorCodes,
  QlpEcnValidator,
  QlpIQuicStreams,
  QlpQuicEndpointTypes,
  QlpQuicTraceTypes,
  QlpIQuicTraceSink,
  QlpIQlogOutput,
  QlpQlogWriter,
  QlpQlogFileOutput,
  SupportQuicPair,
  SupportQuicQlog,
  SupportQuicResourceLoader,
  QuicLibTestBase;

type
  /// <summary>The qlog writer and the directory output.</summary>
  TTestQuicQlog = class(TQuicLibTestCaseBase)
  strict private
  const
    Marker = 'QLOGSECRETMARKER';
    Handshaking = TQuicDuration(2000000);
  var
    FPair: TSupportQuicPair;
    FOutputs: IQlogOutputFactory;
    function Outputs: TSupportQuicQlogOutputs;
    procedure NewPair;
    // a transfer of the marker, a close and the drain
    procedure Exchange;
    function SideOutput(ASide: TQuicSide): TSupportQuicQlogOutput;
    function TextOf(ASide: TQuicSide): string;
    class function OutputText(AOutput: TSupportQuicQlogOutput): string; static;
    class function CountOf(const APart, AText: string): Int32; static;
    procedure CheckContains(const APart, AText: string);
    procedure CheckAbsent(const APart, AText: string);
    procedure CheckRecords(AOutput: TSupportQuicQlogOutput);
    class function StartedEvent: TQuicTraceEvent; static;
    // a 1-RTT packet received with AFrames after its two byte header
    class function PacketEvent(const AFrames: TBytes): TQuicTraceEvent; static;
    function NewWriter: IQuicTraceSink;
    class function TempPath: string; static;
    // a directory name no other run uses
    class function NewDirectoryName: string; static;
    // the records AEvent adds to the client file of AWriter
    function Written(const AWriter: IQuicTraceSink; const AEvent: TQuicTraceEvent): string;
    class function Event(AKind: TQuicTraceEventKind): TQuicTraceEvent; static;
    function StartedWriter: IQuicTraceSink;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestEveryRecordIsFramedStrictJson;
    procedure TestTheHeaderRecordIsExact;
    procedure TestAHandshakeAndAStreamAreLogged;
    procedure TestAHandshakeMatchesTheGoldenFile;
    procedure TestNoSecretIsWritten;
    procedure TestTheParametersAndFramesOfSecretsKeepThemOut;
    procedure TestAReasonThatIsNotTextIsHex;
    procedure TestTheFramesBeforeGarbageAreLogged;
    procedure TestNothingIsWrittenBeforeTheConnectionStarts;
    procedure TestAFailingOutputEndsTheTraceAlone;
    procedure TestAMissingDirectoryIsRefused;
    procedure TestADirectoryHoldsAFileForEachConnection;
    procedure TestNoFileIsWrittenOver;
    procedure TestDroppedPacketsAreNamed;
    procedure TestALostPacketNamesItsThreshold;
    procedure TestOneRttKeysNameTheirPhase;
    procedure TestVersionsAreListedAndTheChoiceNamedWhenMade;
    procedure TestEveryCloseIsNamed;
    procedure TestOnlyWhatChangedIsRepeated;
    procedure TestPaddingAndTokensGiveTheirLengths;
    procedure TestConnectionIdsAreLowercaseHexOfTheirSlice;
  end;

implementation

{ TTestQuicQlog }

procedure TTestQuicQlog.SetUp;
begin
  inherited SetUp;
  FPair := nil;
  FOutputs := TSupportQuicQlogOutputs.Create;
end;

procedure TTestQuicQlog.TearDown;
begin
  FreeAndNil(FPair);
  FOutputs := nil;
  inherited TearDown;
end;

class function TTestQuicQlog.TempPath: string;
begin
{$IFDEF FPC}
  Result := IncludeTrailingPathDelimiter(GetTempDir);
{$ELSE}
  Result := IncludeTrailingPathDelimiter(TPath.GetTempPath);
{$ENDIF FPC}
end;

class function TTestQuicQlog.NewDirectoryName: string;
var
  LGuid: TGUID;
begin
  CreateGUID(LGuid);
  Result := TempPath + 'quiclib-qlog-' + StringReplace(StringReplace(GUIDToString(LGuid), '{', '',
    []), '}', '', []);
end;

function TTestQuicQlog.Outputs: TSupportQuicQlogOutputs;
begin
  Result := FOutputs as TSupportQuicQlogOutputs;
end;

function TTestQuicQlog.NewWriter: IQuicTraceSink;
begin
  Result := TQlogWriter.Create(FOutputs);
end;

procedure TTestQuicQlog.NewPair;
var
  LSetup: TSupportQuicSetup;
  LSide: TQuicSide;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  for LSide := Low(TQuicSide) to High(TQuicSide) do
    FPair.Recorder(LSide).Forward := NewWriter;
end;

procedure TTestQuicQlog.Exchange;
begin
  FPair.Connect;
  CheckTrue(FPair.Handshake(Handshaking), 'the handshake');
  CheckTrue(FPair.Transfer(TQuicSide.Client, TEncoding.ASCII.GetBytes(Marker), Handshaking),
    'the transfer');
  FPair.Client.Close(FPair.Clock.Now, 7, TEncoding.ASCII.GetBytes('done "here"'));
  FPair.RunFor(5000000);
  CheckTrue(FPair.Client.State = TQuicConnectionState.Drained, 'drained');
end;

function TTestQuicQlog.SideOutput(ASide: TQuicSide): TSupportQuicQlogOutput;
var
  LI: Int32;
  LSuffix: string;
begin
  if ASide = TQuicSide.Client then
    LSuffix := '_client'
  else
    LSuffix := '_server';
  for LI := 0 to Outputs.Count - 1 do
    if Pos(LSuffix, Outputs.Output(LI).Name) > 0 then
      Exit(Outputs.Output(LI));
  Result := nil;
  Fail('no output' + LSuffix);
end;

function TTestQuicQlog.TextOf(ASide: TQuicSide): string;
begin
  Result := OutputText(SideOutput(ASide));
end;

class function TTestQuicQlog.OutputText(AOutput: TSupportQuicQlogOutput): string;
var
  LData: TBytes;
  LI: Int32;
begin
  LData := AOutput.Data;
  SetLength(Result, System.Length(LData));
  for LI := 0 to System.Length(LData) - 1 do
    Result[LI + 1] := Char(LData[LI]);
end;

class function TTestQuicQlog.CountOf(const APart, AText: string): Int32;
var
  LAt: Int32;
begin
  Result := 0;
  LAt := Pos(APart, AText);
  while LAt > 0 do
  begin
    Inc(Result);
    LAt := Pos(APart, AText, LAt + System.Length(APart));
  end;
end;

procedure TTestQuicQlog.CheckContains(const APart, AText: string);
begin
  CheckTrue(Pos(APart, AText) > 0, 'present: ' + APart);
end;

procedure TTestQuicQlog.CheckAbsent(const APart, AText: string);
begin
  CheckEquals(0, Pos(APart, AText), 'absent: ' + APart);
end;

procedure TTestQuicQlog.CheckRecords(AOutput: TSupportQuicQlogOutput);
var
  LRecords: TArray<string>;
  LI: Int32;
begin
  LRecords := AOutput.Records;
  CheckTrue(System.Length(LRecords) > 1, 'records');
  for LI := 0 to System.Length(LRecords) - 1 do
    CheckTrue(TSupportQuicJson.IsValid(LRecords[LI]), LRecords[LI]);
end;

procedure TTestQuicQlog.TestEveryRecordIsFramedStrictJson;
var
  LSide: TQuicSide;
begin
  NewPair;
  Exchange;
  CheckEquals(2, Outputs.Count, 'one output for each side');
  for LSide := Low(TQuicSide) to High(TQuicSide) do
    CheckRecords(SideOutput(LSide));
end;

procedure TTestQuicQlog.TestTheHeaderRecordIsExact;
var
  LOutput: TSupportQuicQlogOutput;
  LOdcid, LExpected: string;
begin
  NewPair;
  FPair.Connect;
  LOutput := SideOutput(TQuicSide.Client);
  LOdcid := Copy(LOutput.Name, 1, Pos('_', LOutput.Name) - 1);
  CheckTrue(System.Length(LOdcid) >= 16, 'a connection ID');
  LExpected := '{"file_schema":"urn:ietf:params:qlog:file:sequential",' +
    '"serialization_format":"application/qlog+json-seq",' +
    '"trace":{"event_schemas":["urn:ietf:params:qlog:events:quic-14"],' +
    '"vantage_point":{"name":"QuicLib","type":"client"},' +
    '"common_fields":{"time_format":"relative_to_epoch",' +
    '"reference_time":{"clock_type":"monotonic","epoch":"unknown"},' +
    '"group_id":"' + LOdcid + '"}}}';
  CheckEquals(LExpected, LOutput.Records[0], 'the header');
end;

procedure TTestQuicQlog.TestAHandshakeAndAStreamAreLogged;
var
  LClient, LServer, LName: string;
  LRecords: TArray<string>;
  LI: Int32;
  LTime, LLast: Int64;
begin
  NewPair;
  Exchange;
  LClient := TextOf(TQuicSide.Client);
  LServer := TextOf(TQuicSide.Server);
  LRecords := SideOutput(TQuicSide.Client).Records;
  CheckContains('"name":"quic:connection_started"', LRecords[1]);
  CheckContains('"time":0.000,', LRecords[1]);
  CheckContains('"remote":{"address_v4":{"ip":"0.0.0.0","port":4433}', LRecords[1]);
  CheckContains('"initiator":"local"', LClient);
  CheckContains('"initiator":"remote"', LClient);
  CheckContains('"chosen_version":"00000001"', LClient);
  CheckContains('"chosen_version":"00000001"', LServer);
  CheckContains('"new":"handshake_started"', LRecords[2]);
  CheckContains('"name":"quic:version_information"', LRecords[3]);
  CheckAbsent('chosen_version', LRecords[3]);
  CheckEquals(FPair.Recorder(TQuicSide.Client).Count(TQuicTraceEventKind.PacketSent),
    CountOf('"quic:packet_sent"', LClient), 'the packets sent');
  CheckEquals(FPair.Recorder(TQuicSide.Client).Count(TQuicTraceEventKind.PacketReceived),
    CountOf('"quic:packet_received"', LClient), 'the packets received');
  CheckContains('"frame_type":"crypto","offset":0,"raw":{', LClient);
  // the unidirectional stream the transfer opens, with its end
  LName := '"frame_type":"stream","stream_id":2,"offset":0,"fin":true,';
  CheckContains(LName, LClient);
  CheckContains(LName, LServer);
  CheckContains('"payload_length":16}', LClient);
  CheckContains('"frame_type":"ack","ack_delay":', LClient);
  CheckContains('"acked_ranges":[[0', LServer);
  CheckContains('"frame_type":"connection_close","error_space":"application",' +
    '"error":"unknown","error_code":7,"reason":"done \"here\""}', LClient);
  CheckContains('"application_error":"unknown","error_code":7,"trigger":"application"',
    LClient);
  CheckContains('"quic:recovery_metrics_updated"', LClient);
  CheckContains('"key_type":"client_initial_secret","trigger":"tls"', LClient);
  CheckContains('"new":"handshake_complete"', LClient);
  CheckContains('"new":"closed"', LRecords[System.High(LRecords)]);

  // times rise and are those of the clock since the start, in milliseconds
  LLast := 0;
  for LI := 1 to System.Length(LRecords) - 1 do
  begin
    LName := Copy(LRecords[LI], 9, Pos(',', LRecords[LI]) - 9);
    LTime := StrToInt64(StringReplace(LName, '.', '', []));
    CheckTrue(LTime >= LLast, 'time order');
    LLast := LTime;
  end;
  CheckTrue(LLast <= Int64(FPair.Clock.Now - TSupportQuicPair.StartTime), 'within the clock');
  CheckTrue(LLast > 0, 'time passes');
end;

procedure TTestQuicQlog.TestAHandshakeMatchesTheGoldenFile;
var
  LStream: TFileStream;
  LExpected: TBytes;
begin
  NewPair;
  FPair.Connect;
  CheckTrue(FPair.Handshake(Handshaking), 'the handshake');
  FPair.Client.Ping;
  FPair.RunFor(100000);
  LStream := TFileStream.Create(TSupportQuicResourceLoader.ResourcePath(
    'Qlog/handshake_client.sqlog'), fmOpenRead or fmShareDenyWrite);
  try
    LExpected := nil;
    SetLength(LExpected, LStream.Size);
    LStream.ReadBuffer(LExpected[0], System.Length(LExpected));
  finally
    LStream.Free;
  end;
  CheckEqualBytes('the client file', LExpected, SideOutput(TQuicSide.Client).Data);
end;

procedure TTestQuicQlog.TestNoSecretIsWritten;
var
  LSetup: TSupportQuicSetup;
  LSide: TQuicSide;
  LText: string;
  LToken: TBytes;
  LI: Int32;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.SendNewTokens := True;
  FPair.IssueConnectionIds := True;
  for LSide := Low(TQuicSide) to High(TQuicSide) do
    FPair.Recorder(LSide).Forward := NewWriter;
  Exchange;
  LToken := FPair.EndpointEvent(TQuicSide.Client,
    TQuicEndpointEventKind.NewTokenReceived, 0).Token;
  CheckTrue(System.Length(LToken) > 0, 'a token was sent');
  for LSide := Low(TQuicSide) to High(TQuicSide) do
  begin
    LText := TextOf(LSide);
    CheckContains('"frame_type":"new_connection_id"', LText);
    CheckContains('"frame_type":"new_token","token":{"raw":{"length":', LText);
    CheckAbsent(Marker, LText);
    CheckAbsent(EncodeHex(TEncoding.ASCII.GetBytes(Marker)), LText);
    CheckAbsent(EncodeHex(LToken), LText);
    CheckAbsent('stateless_reset_token', LText);
    // the reset token of the first connection ID issued
    CheckAbsent(EncodeHex(RepeatByte(1, 16)), LText);
    // the traffic secrets of the run, each 32 bytes of one value
    for LI := 0 to 3 do
    begin
      CheckAbsent(EncodeHex(RepeatByte(Byte(16 * LI), 32)), LText);
      CheckAbsent(EncodeHex(RepeatByte(Byte(16 * LI + 1), 32)), LText);
    end;
  end;
end;

class function TTestQuicQlog.StartedEvent: TQuicTraceEvent;
begin
  Result := Default(TQuicTraceEvent);
  Result.Kind := TQuicTraceEventKind.ConnectionStarted;
  Result.Side := TQuicSide.Client;
  Result.Packet := TBytes.Create($0A, $0B);
  Result.PayloadLength := 2;
end;

class function TTestQuicQlog.PacketEvent(const AFrames: TBytes): TQuicTraceEvent;
begin
  Result := Default(TQuicTraceEvent);
  Result.Kind := TQuicTraceEventKind.PacketReceived;
  Result.Space := TQuicPacketSpace.ApplicationData;
  Result.PacketType := TQuicPacketType.OneRtt;
  Result.HasPacketType := True;
  SetLength(Result.Packet, 2 + System.Length(AFrames));
  Result.Packet[0] := $40;
  Result.Packet[1] := 5;
  Move(AFrames[0], Result.Packet[2], System.Length(AFrames));
  Result.PacketNumber := 5;
  Result.DcidOffset := 1;
  Result.HeaderLength := 2;
  Result.PayloadLength := System.Length(AFrames);
  Result.Size := System.Length(Result.Packet) + 16;
end;

procedure TTestQuicQlog.TestTheParametersAndFramesOfSecretsKeepThemOut;
var
  LWriter: IQuicTraceSink;
  LParameters: TQuicTransportParameters;
  LEvent: TQuicTraceEvent;
  LText: string;
begin
  LWriter := NewWriter;
  LWriter.Write(StartedEvent);
  LParameters := TQuicTransportParameters.CreateDefault;
  LParameters.HasStatelessResetToken := True;
  LParameters.StatelessResetToken := RepeatByte($A5, 16);
  LParameters.HasPreferredAddress := True;
  LParameters.PreferredAddress.Ipv4.Family := TQuicAddressFamily.IPv4;
  LParameters.PreferredAddress.Ipv4.Port := 9;
  LParameters.PreferredAddress.ConnectionId := TBytes.Create($C1, $C2);
  LParameters.PreferredAddress.StatelessResetToken := RepeatByte($B6, 16);
  LEvent := Default(TQuicTraceEvent);
  LEvent.Kind := TQuicTraceEventKind.ParametersSet;
  LEvent.Packet := LParameters.Encode(TQuicSide.Server);
  LEvent.PayloadLength := System.Length(LEvent.Packet);
  LWriter.Write(LEvent);
  // PATH_CHALLENGE and PATH_RESPONSE
  LWriter.Write(PacketEvent(DecodeHex('1a c7c7c7c7c7c7c7c7 1b d8d8d8d8d8d8d8d8')));
  CheckRecords(SideOutput(TQuicSide.Client));
  LText := TextOf(TQuicSide.Client);
  CheckContains('"preferred_address":{', LText);
  CheckContains('"connection_id":"c1c2"}', LText);
  CheckContains('"preferred_address":{"address_v4":{"ip":"0.0.0.0","port":9},"connection_id"',
    LText);
  CheckContains('{"frame_type":"path_challenge"},{"frame_type":"path_response"}', LText);
  CheckAbsent('a5a5', LText);
  CheckAbsent('b6b6', LText);
  CheckAbsent('c7c7', LText);
  CheckAbsent('d8d8', LText);
end;

procedure TTestQuicQlog.TestAReasonThatIsNotTextIsHex;
var
  LWriter: IQuicTraceSink;
begin
  LWriter := NewWriter;
  LWriter.Write(StartedEvent);
  // CONNECTION_CLOSE of an application with a reason of two bytes that are no text
  LWriter.Write(PacketEvent(DecodeHex('1d 00 02 0aff')));
  CheckRecords(SideOutput(TQuicSide.Client));
  CheckContains('"error_code":0,"reason_bytes":"0aff"}', TextOf(TQuicSide.Client));
end;

procedure TTestQuicQlog.TestTheFramesBeforeGarbageAreLogged;
var
  LWriter: IQuicTraceSink;
begin
  LWriter := NewWriter;
  LWriter.Write(StartedEvent);
  // PING, MAX_DATA 5 and a frame type there is none of
  LWriter.Write(PacketEvent(DecodeHex('01 10 05 3f')));
  CheckRecords(SideOutput(TQuicSide.Client));
  CheckContains('"frames":[{"frame_type":"ping"},{"frame_type":"max_data","maximum":5}],',
    TextOf(TQuicSide.Client));
end;

procedure TTestQuicQlog.TestNothingIsWrittenBeforeTheConnectionStarts;
var
  LWriter: IQuicTraceSink;
begin
  LWriter := NewWriter;
  LWriter.Write(PacketEvent(TBytes.Create(1)));
  CheckEquals(0, Outputs.Count, 'no output asked for');
end;

procedure TTestQuicQlog.TestAFailingOutputEndsTheTraceAlone;
var
  LSide: TQuicSide;
begin
  Outputs.Failing := True;
  NewPair;
  Exchange;
  for LSide := Low(TQuicSide) to High(TQuicSide) do
    CheckEquals(1, SideOutput(LSide).Writes, 'nothing after the failure');
end;

procedure TTestQuicQlog.TestAMissingDirectoryIsRefused;
begin
  try
    TQlog.Directory(TempPath + 'quiclib-qlog-no-such-dir');
    Fail('no refusal');
  except
    on EQuicArgumentException do
      ;
  end;
end;

procedure TTestQuicQlog.TestADirectoryHoldsAFileForEachConnection;
var
  LDirectory, LPath: string;
  LOutputs: IQlogOutputFactory;
  LOutput: IQlogOutput;
  LData, LRead: TBytes;
  LStream: TFileStream;
  LI: Int32;
begin
  LDirectory := NewDirectoryName;
  CheckTrue(ForceDirectories(LDirectory), 'a directory');
  LPath := IncludeTrailingPathDelimiter(LDirectory) + 'ab_client.sqlog';
  try
    LOutputs := TQlogDirectory.Create(LDirectory);
    LOutput := LOutputs.CreateOutput('ab_client');
    // more than the buffer holds, in parts and at once
    LData := RepeatByte(7, 40000);
    LOutput.Write(LData, System.Length(LData));
    LOutput.Write(LData, System.Length(LData));
    LData := RepeatByte(7, 70000);
    LOutput.Write(LData, System.Length(LData));
    LOutput.Write(LData, 3);
    LOutput := nil;
    LStream := TFileStream.Create(LPath, fmOpenRead or fmShareDenyWrite);
    try
      LRead := nil;
      SetLength(LRead, LStream.Size);
      LStream.ReadBuffer(LRead[0], System.Length(LRead));
    finally
      LStream.Free;
    end;
    CheckEquals(150003, System.Length(LRead), 'every byte');
    for LI := 0 to System.Length(LRead) - 1 do
      if LRead[LI] <> 7 then
        Fail('a byte differs');
  finally
    DeleteFile(LPath);
    RemoveDir(LDirectory);
  end;
end;

class function TTestQuicQlog.Event(AKind: TQuicTraceEventKind): TQuicTraceEvent;
begin
  Result := Default(TQuicTraceEvent);
  Result.Kind := AKind;
  Result.Space := TQuicPacketSpace.ApplicationData;
end;

function TTestQuicQlog.StartedWriter: IQuicTraceSink;
begin
  Result := NewWriter;
  Result.Write(StartedEvent);
end;

function TTestQuicQlog.Written(const AWriter: IQuicTraceSink;
  const AEvent: TQuicTraceEvent): string;
var
  LOutput: TSupportQuicQlogOutput;
  LRecords: TArray<string>;
  LBefore, LI: Int32;
begin
  LOutput := Outputs.Output(Outputs.Count - 1);
  LBefore := System.Length(LOutput.Records);
  AWriter.Write(AEvent);
  LRecords := LOutput.Records;
  Result := '';
  for LI := LBefore to System.Length(LRecords) - 1 do
  begin
    CheckTrue(TSupportQuicJson.IsValid(LRecords[LI]), LRecords[LI]);
    Result := Result + LRecords[LI];
  end;
end;

procedure TTestQuicQlog.TestNoFileIsWrittenOver;
var
  LDirectory, LPath: string;
  LOutputs: IQlogOutputFactory;
  LOutput: IQlogOutput;
  LI: Int32;

  function SizeOf(const AName: string): Int64;
  var
    LStream: TFileStream;
  begin
    LStream := TFileStream.Create(LPath + AName, fmOpenRead or fmShareDenyWrite);
    try
      Result := LStream.Size;
    finally
      LStream.Free;
    end;
  end;

begin
  LDirectory := NewDirectoryName;
  CheckTrue(ForceDirectories(LDirectory), 'a directory');
  LPath := IncludeTrailingPathDelimiter(LDirectory);
  try
    LOutputs := TQlogDirectory.Create(LDirectory);
    LOutput := LOutputs.CreateOutput('cd_server');
    LOutput.Write(RepeatByte(1, 5), 5);
    // while the first is open and after it is closed
    LOutput := LOutputs.CreateOutput('cd_server');
    LOutput.Write(RepeatByte(2, 3), 3);
    LOutput := nil;
    LOutput := LOutputs.CreateOutput('cd_server');
    LOutput := nil;
    CheckEquals(5, SizeOf('cd_server.sqlog'), 'the first is kept');
    CheckEquals(3, SizeOf('cd_server_2.sqlog'), 'the second');
    CheckEquals(0, SizeOf('cd_server_3.sqlog'), 'the third');
    for LI := 4 to 100 do
      CheckTrue(LOutputs.CreateOutput('cd_server') <> nil, 'a name is left');
    CheckTrue(LOutputs.CreateOutput('cd_server') = nil, 'no name is left');
  finally
    DeleteFile(LPath + 'cd_server.sqlog');
    for LI := 2 to 100 do
      DeleteFile(LPath + 'cd_server_' + IntToStr(LI) + '.sqlog');
    RemoveDir(LDirectory);
  end;
end;

procedure TTestQuicQlog.TestDroppedPacketsAreNamed;
const
  Expected: array[TQuicTraceReason] of string = ('none/general', 'unknown_path/rejected',
    'unreadable/invalid', 'closed/rejected', 'unsupported/unsupported',
    'unknown_connection_id/connection_unknown', 'source_connection_id/rejected',
    'short_initial_datagram/invalid', 'unexpected_token/rejected', 'fixed_bit/invalid',
    'keys_discarded/keys_unavailable', 'wrong_version/unsupported', 'no_keys/keys_unavailable',
    'too_short/invalid', 'undecryptable/decryption_failure', 'reserved_bits/invalid',
    'duplicate/duplicate', 'key_update_violation/invalid', 'invalid_retry/invalid',
    'invalid_version_negotiation/invalid', 'early_buffer_full/keys_unavailable',
    'local_key_update/general', 'remote_key_update/general', 'previous_key_phase/general',
    'reordering_threshold/general', 'time_threshold/general');
var
  LWriter: IQuicTraceSink;
  LEvent: TQuicTraceEvent;
  LReason: TQuicTraceReason;
  LText: string;
  LAt: Int32;
begin
  LWriter := StartedWriter;
  LEvent := Event(TQuicTraceEventKind.PacketDropped);
  LEvent.Size := 40;
  for LReason := Low(TQuicTraceReason) to High(TQuicTraceReason) do
  begin
    LEvent.Reason := LReason;
    LAt := Pos('/', Expected[LReason]);
    CheckContains('"data":{"raw":{"length":40},"details":{"reason":"' +
      Copy(Expected[LReason], 1, LAt - 1) + '"},"trigger":"' +
      Copy(Expected[LReason], LAt + 1, MaxInt) + '"}', Written(LWriter, LEvent));
  end;
  LEvent.HasPacketType := True;
  LEvent.PacketType := TQuicPacketType.Handshake;
  LEvent.PacketNumber := 9;
  for LReason in [TQuicTraceReason.Undecryptable, TQuicTraceReason.ReservedBits,
    TQuicTraceReason.Duplicate, TQuicTraceReason.KeyUpdateViolation] do
  begin
    LEvent.Reason := LReason;
    CheckContains('"header":{"packet_type":"handshake","packet_number":9}',
      Written(LWriter, LEvent));
  end;
  // the number was not read
  LEvent.Reason := TQuicTraceReason.NoKeys;
  LText := Written(LWriter, LEvent);
  CheckContains('"header":{"packet_type":"handshake"}', LText);
end;

procedure TTestQuicQlog.TestALostPacketNamesItsThreshold;
var
  LWriter: IQuicTraceSink;
  LEvent: TQuicTraceEvent;
begin
  LWriter := StartedWriter;
  LEvent := Event(TQuicTraceEventKind.PacketLost);
  LEvent.HasPacketType := True;
  LEvent.PacketType := TQuicPacketType.ZeroRtt;
  LEvent.PacketNumber := 4;
  LEvent.Reason := TQuicTraceReason.ReorderingThreshold;
  CheckContains('"name":"quic:packet_lost","data":{"header":{"packet_type":"0RTT",' +
    '"packet_number":4},"trigger":"reordering_threshold"}}', Written(LWriter, LEvent));
  LEvent.Reason := TQuicTraceReason.TimeThreshold;
  CheckContains('"trigger":"time_threshold"}}', Written(LWriter, LEvent));
end;

procedure TTestQuicQlog.TestOneRttKeysNameTheirPhase;
var
  LWriter: IQuicTraceSink;
  LEvent: TQuicTraceEvent;
  LText: string;
begin
  LWriter := StartedWriter;
  LEvent := Event(TQuicTraceEventKind.KeyUpdated);
  LEvent.HasPacketType := True;
  LEvent.PacketType := TQuicPacketType.OneRtt;
  LEvent.Reason := TQuicTraceReason.RemoteKeyUpdate;
  LEvent.KeyGeneration := 2;
  LText := Written(LWriter, LEvent);
  CheckContains('"name":"quic:key_updated","data":{"key_type":"client_1rtt_secret",' +
    '"key_phase":2,"trigger":"remote_update"}', LText);
  CheckContains('"key_type":"server_1rtt_secret","key_phase":2,', LText);
  LEvent.Reason := TQuicTraceReason.LocalKeyUpdate;
  CheckContains('"trigger":"local_update"', Written(LWriter, LEvent));
  LEvent.Kind := TQuicTraceEventKind.KeyDiscarded;
  LEvent.Reason := TQuicTraceReason.PreviousKeyPhase;
  LEvent.KeyGeneration := 1;
  CheckContains('"name":"quic:key_discarded","data":{"key_type":"client_1rtt_secret",' +
    '"key_phase":1}', Written(LWriter, LEvent));
  LEvent.PacketType := TQuicPacketType.ZeroRtt;
  LEvent.Reason := TQuicTraceReason.None;
  LText := Written(LWriter, LEvent);
  CheckContains('"key_type":"client_0rtt_secret","trigger":"tls"}', LText);
  CheckAbsent('server_0rtt', LText);
end;

procedure TTestQuicQlog.TestVersionsAreListedAndTheChoiceNamedWhenMade;
var
  LWriter: IQuicTraceSink;
  LEvent: TQuicTraceEvent;
begin
  LWriter := StartedWriter;
  LEvent := Event(TQuicTraceEventKind.VersionChosen);
  LEvent.Offered := TArray<UInt32>.Create(1, $6B3343CF);
  CheckContains('"data":{"client_versions":["00000001","6b3343cf"]}}',
    Written(LWriter, LEvent));
  LEvent.PeerOffered := TArray<UInt32>.Create($6B3343CF);
  CheckContains('"data":{"server_versions":["6b3343cf"],' +
    '"client_versions":["00000001","6b3343cf"]}}', Written(LWriter, LEvent));
  LEvent.Offered := TArray<UInt32>.Create(0, 1, $0A1B2C3D, $FF000000, $FFFFFFFF);
  LEvent.PeerOffered := nil;
  CheckContains('"client_versions":["00000000","00000001","0a1b2c3d","ff000000","ffffffff"]}}',
    Written(LWriter, LEvent));
  LEvent.Offered := TArray<UInt32>.Create(1, $6B3343CF);
  LEvent.Version := $6B3343CF;
  CheckContains('"6b3343cf"],"chosen_version":"6b3343cf"}}', Written(LWriter, LEvent));
end;

procedure TTestQuicQlog.TestEveryCloseIsNamed;

  procedure Check(AKind: TQuicConnectionErrorKind; ACode: UInt64; const AExpected: string);
  var
    LEvent: TQuicTraceEvent;
  begin
    LEvent := Event(TQuicTraceEventKind.ConnectionClosed);
    LEvent.ErrorKind := AKind;
    LEvent.ErrorCode := ACode;
    CheckContains('"name":"quic:connection_closed","data":{' + AExpected + '}}',
      Written(StartedWriter, LEvent));
  end;

begin
  Check(TQuicConnectionErrorKind.TransportPeer, TQuicTransportErrorCodes.NoError,
    '"initiator":"remote","connection_error":"no_error","trigger":"error"');
  Check(TQuicConnectionErrorKind.TransportLocal, TQuicTransportErrorCodes.NoViablePath,
    '"initiator":"local","connection_error":"no_viable_path","trigger":"error"');
  Check(TQuicConnectionErrorKind.TransportLocal,
    TQuicTransportErrorCodes.CryptoErrorBase + $2F,
    '"initiator":"local","connection_error":"crypto_error_0x12f","trigger":"error"');
  Check(TQuicConnectionErrorKind.TransportLocal, TQuicTransportErrorCodes.CryptoErrorBase,
    '"initiator":"local","connection_error":"crypto_error_0x100","trigger":"error"');
  Check(TQuicConnectionErrorKind.TransportLocal, TQuicTransportErrorCodes.CryptoErrorLast,
    '"initiator":"local","connection_error":"crypto_error_0x1ff","trigger":"error"');
  Check(TQuicConnectionErrorKind.TransportLocal,
    TQuicTransportErrorCodes.CryptoErrorBase + $AB,
    '"initiator":"local","connection_error":"crypto_error_0x1ab","trigger":"error"');
  Check(TQuicConnectionErrorKind.TransportLocal, TQuicTransportErrorCodes.CryptoErrorBase - 1,
    '"initiator":"local","connection_error":"unknown","error_code":255,"trigger":"error"');
  Check(TQuicConnectionErrorKind.TransportLocal, TQuicTransportErrorCodes.CryptoErrorLast + 1,
    '"initiator":"local","connection_error":"unknown","error_code":512,"trigger":"error"');
  Check(TQuicConnectionErrorKind.TransportPeer, $4242,
    '"initiator":"remote","connection_error":"unknown","error_code":16962,"trigger":"error"');
  Check(TQuicConnectionErrorKind.ApplicationPeer, 3,
    '"initiator":"remote","application_error":"unknown","error_code":3,' +
    '"trigger":"application"');
  Check(TQuicConnectionErrorKind.IdleTimeout, 0,
    '"initiator":"local","trigger":"idle_timeout"');
  Check(TQuicConnectionErrorKind.StatelessReset, 0,
    '"initiator":"remote","trigger":"stateless_reset"');
  Check(TQuicConnectionErrorKind.VersionNegotiationFailed, 0, '"trigger":"version_mismatch"');
  Check(TQuicConnectionErrorKind.NoViablePath, 0,
    '"initiator":"local","connection_error":"no_viable_path","trigger":"error"');
end;

procedure TTestQuicQlog.TestConnectionIdsAreLowercaseHexOfTheirSlice;
var
  LEvent: TQuicTraceEvent;
  LWriter: IQuicTraceSink;
begin
  LEvent := StartedEvent;
  LEvent.Packet := TBytes.Create($00, $AB, $0C, $DE, $F1, $23, $FF);
  LEvent.PacketOffset := 1;
  LEvent.PayloadLength := 3;
  LEvent.ScidOffset := 2;
  LEvent.ScidLength := 2;
  LEvent.DcidOffset := 4;
  LEvent.DcidLength := 3;
  LWriter := NewWriter;
  LWriter.Write(LEvent);
  CheckEquals('ab0cde_client', Outputs.Output(0).Name, 'the file is named by the packet bytes');
  CheckContains('"local":{"connection_ids":["0cde"]}', TextOf(TQuicSide.Client));
  CheckContains('"remote":{"connection_ids":["f123ff"]}', TextOf(TQuicSide.Client));
  LEvent.ScidOffset := System.Length(LEvent.Packet);
  LEvent.ScidLength := 0;
  LEvent.DcidLength := 0;
  LWriter := NewWriter;
  LWriter.Write(LEvent);
  CheckContains('"local":{"connection_ids":[""]}',
    OutputText(Outputs.Output(1)));
  CheckContains('"remote":{"connection_ids":[""]}',
    OutputText(Outputs.Output(1)));
end;

procedure TTestQuicQlog.TestOnlyWhatChangedIsRepeated;
var
  LWriter: IQuicTraceSink;
  LEvent: TQuicTraceEvent;
  LText: string;
begin
  LWriter := StartedWriter;
  LEvent := Event(TQuicTraceEventKind.MetricsUpdated);
  LEvent.Metrics.CongestionWindow := 12000;
  LEvent.Metrics.SlowStartThreshold := High(Int64);
  LEvent.Metrics.SmoothedRtt := 333000;
  LText := Written(LWriter, LEvent);
  CheckContains('"smoothed_rtt":333.000,', LText);
  CheckContains('"congestion_window":12000,"bytes_in_flight":0}', LText);
  CheckAbsent('ssthresh', LText);
  CheckAbsent('min_rtt', LText);
  LEvent.Metrics.SlowStartThreshold := 6000;
  LEvent.Metrics.CongestionWindow := 6000;
  CheckContains('"data":{"congestion_window":6000,"ssthresh":6000}}',
    Written(LWriter, LEvent));

  LEvent := Event(TQuicTraceEventKind.EcnStateChanged);
  LEvent.EcnPhase := TQuicEcnPhase.Testing;
  CheckContains('"new":"testing"', Written(LWriter, LEvent));
  LEvent.EcnPhase := TQuicEcnPhase.Retesting;
  CheckEquals('', Written(LWriter, LEvent), 'the same state to qlog');
  LEvent.EcnPhase := TQuicEcnPhase.Capable;
  CheckContains('"new":"capable"', Written(LWriter, LEvent));
end;

procedure TTestQuicQlog.TestPaddingAndTokensGiveTheirLengths;
var
  LWriter: IQuicTraceSink;
  LEvent: TQuicTraceEvent;
begin
  LWriter := StartedWriter;
  CheckContains('{"frame_type":"padding","raw":{"payload_length":3}}',
    Written(LWriter, PacketEvent(TBytes.Create(0, 0, 0))));
  LEvent := PacketEvent(TBytes.Create(1));
  LEvent.PacketType := TQuicPacketType.Initial;
  LEvent.TokenLength := 21;
  CheckContains('"token":{"raw":{"length":21}}', Written(LWriter, LEvent));
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicQlog);
{$ELSE}
  RegisterTest(TTestQuicQlog.Suite);
{$ENDIF FPC}

end.
