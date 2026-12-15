{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQlogWriter;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicConnectionHandle,
  QlpQuicConnectionTypes,
  QlpQuicTransportErrorCodes,
  QlpQuicPacketHeader,
  QlpQuicRetryPacket,
  QlpQuicVersionNegotiationPacket,
  QlpAckRanges,
  QlpQuicFrame,
  QlpQuicFrameReader,
  QlpQuicTransportParameters,
  QlpEcnValidator,
  QlpIpLiteral,
  QlpDataEncoding,
  QlpQuicTraceTypes,
  QlpIQuicTraceSink,
  QlpIQlogOutput;

type
  /// <summary>
  /// Writes the qlog file of one connection to an IQlogOutput: JSON-SEQ records (RFC 7464) of
  /// draft-ietf-quic-qlog-main-schema and the events of draft-ietf-quic-qlog-quic-events. It
  /// writes no payload, token, stateless reset token, path data or key. It names the connection
  /// IDs and the peer's address. It raises nothing: an output that fails ends the trace.
  /// Single-threaded.
  /// </summary>
  TQlogWriter = class sealed(TInterfacedObject, IQuicTraceSink)
  public const
    /// <summary>The event schema written, of the draft it follows.</summary>
    EventSchema = 'urn:ietf:params:qlog:events:quic-14';
  strict private
  const
    RecordSeparator = $1E;
    LineFeed = $0A;
  var
    FOutputs: IQlogOutputFactory;
    FOutput: IQlogOutput;
    // the record being built, kept between records
    FBuffer: TBytes;
    FCount: Int32;
    FStarted, FEnded: Boolean;
    FStart: TQuicInstant;
    FSide: TQuicSide;
    // the ack_delay_exponent of each endpoint, this one's first
    FExponent: array[Boolean] of Int32;
    FMetrics: TQuicTraceMetrics;
    FHasMetrics: Boolean;
    FEcnState: string;

    procedure Put(AValue: Byte);
    // ASCII text as it is
    procedure Raw(const AText: string);
    procedure Number(AValue: UInt64);
    // microseconds as milliseconds with three decimals
    procedure Millis(AValue: UInt64);
    procedure Hex(const AData: TBytes; AOffset, ACount: Int32);
    // a comma unless the object or array was just opened
    procedure Separate;
    procedure Key(const AName: string);
    procedure NumberField(const AName: string; AValue: UInt64);
    procedure MillisField(const AName: string; AValue: UInt64);
    // AValue needs no escaping
    procedure TextField(const AName, AValue: string);
    procedure HexField(const AName: string; const AData: TBytes; AOffset, ACount: Int32);
    procedure BoolField(const AName: string; AValue: Boolean);
    procedure Version(AValue: UInt32);
    procedure VersionField(const AName: string; AValue: UInt32);
    procedure VersionsField(const AName: string; const AValues: TArray<UInt32>);
    procedure OpenObject(const AName: string);
    procedure CloseObject;
    // "raw": the whole length when ALength >= 0 and that of the payload when APayload >= 0
    procedure RawInfo(ALength, APayload: Int32);
    // a reason phrase: as text when printable ASCII, else False and nothing written
    function TryReason(const AData: TBytes; AOffset, ACount: Int32): Boolean;
    procedure BeginRecord(const AName: string; ATime: TQuicInstant);
    procedure EndRecord;

    class function PacketTypeName(AType: TQuicPacketType): string; static;
    class function TransportErrorName(ACode: UInt64): string; static;
    procedure TransportErrorField(const AName: string; ACode: UInt64);

    procedure Start(const AEvent: TQuicTraceEvent);
    procedure WriteHeaderRecord(const AEvent: TQuicTraceEvent);
    procedure WriteStarted(const AEvent: TQuicTraceEvent);
    procedure WriteVersion(const AEvent: TQuicTraceEvent);
    procedure WriteParameters(const AEvent: TQuicTraceEvent);
    procedure AddressField(const AName: string; const AAddress: TQuicAddress);
    // a family a preferred address leaves out is all zero (RFC 9000 18.2)
    procedure PreferredAddressField(const AName: string; const AAddress: TQuicAddress);
    procedure WritePacket(const AEvent: TQuicTraceEvent);
    procedure WritePacketHeader(const AEvent: TQuicTraceEvent);
    procedure WriteFrames(const AEvent: TQuicTraceEvent);
    procedure WriteFrame(const AEvent: TQuicTraceEvent; const AFrame: TQuicFrame);
    procedure WriteAckFrame(const AEvent: TQuicTraceEvent; const AFrame: TQuicFrame);
    procedure WriteCloseFrame(const AData: TBytes; const AFrame: TQuicFrame);
    procedure WriteDropped(const AEvent: TQuicTraceEvent);
    procedure WriteLost(const AEvent: TQuicTraceEvent);
    procedure WriteMetrics(const AEvent: TQuicTraceEvent);
    procedure WriteKeys(const AEvent: TQuicTraceEvent);
    procedure WriteState(const AEvent: TQuicTraceEvent);
    procedure WriteEcn(const AEvent: TQuicTraceEvent);
    procedure WriteMtu(const AEvent: TQuicTraceEvent);
    procedure WriteClosed(const AEvent: TQuicTraceEvent);
    procedure Dispatch(const AEvent: TQuicTraceEvent);
    procedure Release;
  public
    /// <summary>The output is asked of AOutputs at the ConnectionStarted event, and nothing is
    /// written before it. Raises EQuicArgumentException for nil.</summary>
    constructor Create(const AOutputs: IQlogOutputFactory);
    destructor Destroy; override;
    procedure Write(const AEvent: TQuicTraceEvent);
  end;

  /// <summary>Gives each connection a TQlogWriter over one output factory.</summary>
  TQlogTraceFactory = class sealed(TInterfacedObject, IQuicTraceSinkFactory)
  strict private
  var
    FOutputs: IQlogOutputFactory;
  public
    /// <summary>Raises EQuicArgumentException for nil.</summary>
    constructor Create(const AOutputs: IQlogOutputFactory);
    function CreateSink(AHandle: TQuicConnectionHandle): IQuicTraceSink;
  end;

implementation

resourcestring
  SNilOutputs = 'a qlog writer needs an output factory';

{ TQlogWriter }

constructor TQlogWriter.Create(const AOutputs: IQlogOutputFactory);
begin
  inherited Create;
  if AOutputs = nil then
    raise EQuicArgumentException.CreateRes(@SNilOutputs);
  FOutputs := AOutputs;
  SetLength(FBuffer, 2048);
  FExponent[False] := Int32(TQuicTransportParameters.DefaultAckDelayExponent);
  FExponent[True] := FExponent[False];
end;

destructor TQlogWriter.Destroy;
begin
  Release;
  inherited Destroy;
end;

procedure TQlogWriter.Release;
begin
  FEnded := True;
  if FOutput = nil then
    Exit;
  try
    FOutput.Flush;
  except
    // the trace is over either way
  end;
  FOutput := nil;
end;

procedure TQlogWriter.Write(const AEvent: TQuicTraceEvent);
begin
  if FEnded then
    Exit;
  try
    Dispatch(AEvent);
  except
    // a sink raises nothing: the trace of this connection ends here
    FEnded := True;
    FOutput := nil;
  end;
end;

procedure TQlogWriter.Dispatch(const AEvent: TQuicTraceEvent);
begin
  if AEvent.Kind = TQuicTraceEventKind.ConnectionStarted then
  begin
    Start(AEvent);
    Exit;
  end;
  if not FStarted then
    Exit;
  case AEvent.Kind of
    TQuicTraceEventKind.VersionChosen:
      WriteVersion(AEvent);
    TQuicTraceEventKind.ParametersSet:
      WriteParameters(AEvent);
    TQuicTraceEventKind.PacketSent, TQuicTraceEventKind.PacketReceived:
      WritePacket(AEvent);
    TQuicTraceEventKind.PacketDropped:
      WriteDropped(AEvent);
    TQuicTraceEventKind.PacketLost:
      WriteLost(AEvent);
    TQuicTraceEventKind.MetricsUpdated:
      WriteMetrics(AEvent);
    TQuicTraceEventKind.KeyUpdated, TQuicTraceEventKind.KeyDiscarded:
      WriteKeys(AEvent);
    TQuicTraceEventKind.StateChanged:
      WriteState(AEvent);
    TQuicTraceEventKind.EcnStateChanged:
      WriteEcn(AEvent);
    TQuicTraceEventKind.MtuUpdated:
      WriteMtu(AEvent);
    TQuicTraceEventKind.ConnectionClosed:
      WriteClosed(AEvent);
  end;
end;

procedure TQlogWriter.Put(AValue: Byte);
begin
  if FCount = System.Length(FBuffer) then
    SetLength(FBuffer, 2 * FCount);
  FBuffer[FCount] := AValue;
  Inc(FCount);
end;

procedure TQlogWriter.Raw(const AText: string);
var
  LI: Int32;
begin
  for LI := 1 to System.Length(AText) do
    Put(Byte(Ord(AText[LI])));
end;

procedure TQlogWriter.Number(AValue: UInt64);
var
  LDigits: array[0..19] of Byte;
  LCount: Int32;
begin
  LCount := 0;
  repeat
    LDigits[LCount] := Byte(Ord('0') + Int32(AValue mod 10));
    AValue := AValue div 10;
    Inc(LCount);
  until AValue = 0;
  while LCount > 0 do
  begin
    Dec(LCount);
    Put(LDigits[LCount]);
  end;
end;

procedure TQlogWriter.Millis(AValue: UInt64);
var
  LFraction: Int32;
begin
  Number(AValue div 1000);
  LFraction := Int32(AValue mod 1000);
  Put(Ord('.'));
  Put(Byte(Ord('0') + LFraction div 100));
  Put(Byte(Ord('0') + (LFraction div 10) mod 10));
  Put(Byte(Ord('0') + LFraction mod 10));
end;

procedure TQlogWriter.Hex(const AData: TBytes; AOffset, ACount: Int32);
begin
  Put(Ord('"'));
  Raw(TDataEncoding.HexEncode(AData, AOffset, ACount));
  Put(Ord('"'));
end;

procedure TQlogWriter.Separate;
begin
  if not (FBuffer[FCount - 1] in [Ord('{'), Ord('[')]) then
    Put(Ord(','));
end;

procedure TQlogWriter.Key(const AName: string);
begin
  Separate;
  Put(Ord('"'));
  Raw(AName);
  Put(Ord('"'));
  Put(Ord(':'));
end;

procedure TQlogWriter.NumberField(const AName: string; AValue: UInt64);
begin
  Key(AName);
  Number(AValue);
end;

procedure TQlogWriter.MillisField(const AName: string; AValue: UInt64);
begin
  Key(AName);
  Millis(AValue);
end;

procedure TQlogWriter.TextField(const AName, AValue: string);
begin
  Key(AName);
  Put(Ord('"'));
  Raw(AValue);
  Put(Ord('"'));
end;

procedure TQlogWriter.HexField(const AName: string; const AData: TBytes;
  AOffset, ACount: Int32);
begin
  Key(AName);
  Hex(AData, AOffset, ACount);
end;

procedure TQlogWriter.BoolField(const AName: string; AValue: Boolean);
begin
  Key(AName);
  if AValue then
    Raw('true')
  else
    Raw('false');
end;

procedure TQlogWriter.Version(AValue: UInt32);
begin
  Put(Ord('"'));
  Raw(LowerCase(IntToHex(Int64(AValue), 8)));
  Put(Ord('"'));
end;

procedure TQlogWriter.VersionField(const AName: string; AValue: UInt32);
begin
  Key(AName);
  Version(AValue);
end;

procedure TQlogWriter.VersionsField(const AName: string; const AValues: TArray<UInt32>);
var
  LI: Int32;
begin
  if System.Length(AValues) = 0 then
    Exit;
  Key(AName);
  Put(Ord('['));
  for LI := 0 to System.Length(AValues) - 1 do
  begin
    Separate;
    Version(AValues[LI]);
  end;
  Put(Ord(']'));
end;

procedure TQlogWriter.OpenObject(const AName: string);
begin
  Key(AName);
  Put(Ord('{'));
end;

procedure TQlogWriter.CloseObject;
begin
  Put(Ord('}'));
end;

procedure TQlogWriter.RawInfo(ALength, APayload: Int32);
begin
  OpenObject('raw');
  if ALength >= 0 then
    NumberField('length', UInt64(ALength));
  if APayload >= 0 then
    NumberField('payload_length', UInt64(APayload));
  CloseObject;
end;

function TQlogWriter.TryReason(const AData: TBytes; AOffset, ACount: Int32): Boolean;
var
  LI: Int32;
begin
  for LI := AOffset to AOffset + ACount - 1 do
    if (AData[LI] < $20) or (AData[LI] > $7E) then
      Exit(False);
  Key('reason');
  Put(Ord('"'));
  for LI := AOffset to AOffset + ACount - 1 do
  begin
    if AData[LI] in [Ord('"'), Ord('\')] then
      Put(Ord('\'));
    Put(AData[LI]);
  end;
  Put(Ord('"'));
  Result := True;
end;

procedure TQlogWriter.BeginRecord(const AName: string; ATime: TQuicInstant);
begin
  FCount := 0;
  Put(RecordSeparator);
  Put(Ord('{'));
  // a datagram may have arrived before the connection it started was made
  if ATime > FStart then
    MillisField('time', ATime - FStart)
  else
    MillisField('time', 0);
  Key('name');
  Raw('"quic:');
  Raw(AName);
  Put(Ord('"'));
  OpenObject('data');
end;

procedure TQlogWriter.EndRecord;
begin
  CloseObject;
  CloseObject;
  Put(LineFeed);
  FOutput.Write(FBuffer, FCount);
end;

class function TQlogWriter.PacketTypeName(AType: TQuicPacketType): string;
begin
  case AType of
    TQuicPacketType.Initial:
      Result := 'initial';
    TQuicPacketType.ZeroRtt:
      Result := '0RTT';
    TQuicPacketType.Handshake:
      Result := 'handshake';
    TQuicPacketType.Retry:
      Result := 'retry';
    TQuicPacketType.OneRtt:
      Result := '1RTT';
    TQuicPacketType.VersionNegotiation:
      Result := 'version_negotiation';
  else
    Result := 'unknown';
  end;
end;

class function TQlogWriter.TransportErrorName(ACode: UInt64): string;
const
  Names: array[0..16] of string = ('no_error', 'internal_error', 'connection_refused',
    'flow_control_error', 'stream_limit_error', 'stream_state_error', 'final_size_error',
    'frame_encoding_error', 'transport_parameter_error', 'connection_id_limit_error',
    'protocol_violation', 'invalid_token', 'application_error', 'crypto_buffer_exceeded',
    'key_update_error', 'aead_limit_reached', 'no_viable_path');
begin
  if ACode <= High(Names) then
    Result := Names[Int32(ACode)]
  else if (ACode >= TQuicTransportErrorCodes.CryptoErrorBase) and
    (ACode <= TQuicTransportErrorCodes.CryptoErrorLast) then
    Result := 'crypto_error_0x' + LowerCase(IntToHex(Int64(ACode), 3))
  else
    Result := 'unknown';
end;

procedure TQlogWriter.TransportErrorField(const AName: string; ACode: UInt64);
var
  LName: string;
begin
  LName := TransportErrorName(ACode);
  TextField(AName, LName);
  if LName = 'unknown' then
    NumberField('error_code', ACode);
end;

procedure TQlogWriter.Start(const AEvent: TQuicTraceEvent);
var
  LName: string;
begin
  if FStarted then
    Exit;
  FSide := AEvent.Side;
  FStart := AEvent.Time;
  LName := TDataEncoding.HexEncode(AEvent.Packet, AEvent.PacketOffset, AEvent.PayloadLength);
  if FSide = TQuicSide.Client then
    LName := LName + '_client'
  else
    LName := LName + '_server';
  FOutput := FOutputs.CreateOutput(LName);
  if FOutput = nil then
  begin
    FEnded := True;
    Exit;
  end;
  FStarted := True;
  WriteHeaderRecord(AEvent);
  WriteStarted(AEvent);
end;

procedure TQlogWriter.WriteHeaderRecord(const AEvent: TQuicTraceEvent);
begin
  FCount := 0;
  Put(RecordSeparator);
  Put(Ord('{'));
  TextField('file_schema', 'urn:ietf:params:qlog:file:sequential');
  TextField('serialization_format', 'application/qlog+json-seq');
  OpenObject('trace');
  Key('event_schemas');
  Raw('["' + EventSchema + '"]');
  OpenObject('vantage_point');
  TextField('name', 'QuicLib');
  if FSide = TQuicSide.Client then
    TextField('type', 'client')
  else
    TextField('type', 'server');
  CloseObject;
  OpenObject('common_fields');
  TextField('time_format', 'relative_to_epoch');
  OpenObject('reference_time');
  TextField('clock_type', 'monotonic');
  TextField('epoch', 'unknown');
  CloseObject;
  HexField('group_id', AEvent.Packet, AEvent.PacketOffset, AEvent.PayloadLength);
  CloseObject;
  CloseObject;
  CloseObject;
  Put(LineFeed);
  FOutput.Write(FBuffer, FCount);
end;

procedure TQlogWriter.AddressField(const AName: string; const AAddress: TQuicAddress);
var
  LOctets: TBytes;
  LCount: Int32;
begin
  if AAddress.Family = TQuicAddressFamily.None then
    Exit;
  if AAddress.Family = TQuicAddressFamily.IPv4 then
    LCount := 4
  else
    LCount := 16;
  LOctets := nil;
  SetLength(LOctets, LCount);
  Move(AAddress.Octets[0], LOctets[0], LCount);
  OpenObject(AName);
  if LCount = 4 then
    TextField('ip', TIpLiteral.FormatIPv4(LOctets))
  else
    TextField('ip', TIpLiteral.FormatIPv6(LOctets));
  NumberField('port', AAddress.Port);
  CloseObject;
end;

procedure TQlogWriter.WriteStarted(const AEvent: TQuicTraceEvent);
begin
  BeginRecord('connection_started', AEvent.Time);
  OpenObject('local');
  Key('connection_ids');
  Put(Ord('['));
  Hex(AEvent.Packet, AEvent.ScidOffset, AEvent.ScidLength);
  Put(Ord(']'));
  CloseObject;
  OpenObject('remote');
  if AEvent.Remote.Family = TQuicAddressFamily.IPv4 then
    AddressField('address_v4', AEvent.Remote)
  else
    AddressField('address_v6', AEvent.Remote);
  Key('connection_ids');
  Put(Ord('['));
  Hex(AEvent.Packet, AEvent.DcidOffset, AEvent.DcidLength);
  Put(Ord(']'));
  CloseObject;
  EndRecord;
end;

procedure TQlogWriter.PreferredAddressField(const AName: string;
  const AAddress: TQuicAddress);
var
  LI: Int32;
begin
  if AAddress.Port = 0 then
  begin
    LI := 0;
    while (LI <= System.High(AAddress.Octets)) and (AAddress.Octets[LI] = 0) do
      Inc(LI);
    if LI > System.High(AAddress.Octets) then
      Exit;
  end;
  AddressField(AName, AAddress);
end;

procedure TQlogWriter.WriteVersion(const AEvent: TQuicTraceEvent);
begin
  BeginRecord('version_information', AEvent.Time);
  if FSide = TQuicSide.Client then
  begin
    VersionsField('server_versions', AEvent.PeerOffered);
    VersionsField('client_versions', AEvent.Offered);
  end
  else
    VersionsField('server_versions', AEvent.Offered);
  if AEvent.Version <> 0 then
    VersionField('chosen_version', AEvent.Version);
  EndRecord;
end;

procedure TQlogWriter.WriteParameters(const AEvent: TQuicTraceEvent);
var
  LParameters: TQuicTransportParameters;
  LError: UInt64;
  LSender: TQuicSide;
begin
  if AEvent.Local then
    LSender := FSide
  else
    LSender := FSide.Peer;
  if not TQuicTransportParameters.TryDecode(AEvent.Packet, AEvent.PacketOffset,
    AEvent.PayloadLength, LSender, LParameters, LError) then
    Exit;
  FExponent[not AEvent.Local] := Int32(LParameters.AckDelayExponent);

  BeginRecord('parameters_set', AEvent.Time);
  if AEvent.Local then
    TextField('initiator', 'local')
  else
    TextField('initiator', 'remote');
  if LParameters.HasOriginalDestinationConnectionId then
    HexField('original_destination_connection_id', LParameters.OriginalDestinationConnectionId,
      0, System.Length(LParameters.OriginalDestinationConnectionId));
  if LParameters.HasInitialSourceConnectionId then
    HexField('initial_source_connection_id', LParameters.InitialSourceConnectionId, 0,
      System.Length(LParameters.InitialSourceConnectionId));
  if LParameters.HasRetrySourceConnectionId then
    HexField('retry_source_connection_id', LParameters.RetrySourceConnectionId, 0,
      System.Length(LParameters.RetrySourceConnectionId));
  if LParameters.HasDisableActiveMigration then
    BoolField('disable_active_migration', True);
  if LParameters.HasMaxIdleTimeout then
    NumberField('max_idle_timeout', LParameters.MaxIdleTimeout);
  if LParameters.HasMaxUdpPayloadSize then
    NumberField('max_udp_payload_size', LParameters.MaxUdpPayloadSize);
  if LParameters.HasAckDelayExponent then
    NumberField('ack_delay_exponent', LParameters.AckDelayExponent);
  if LParameters.HasMaxAckDelay then
    NumberField('max_ack_delay', LParameters.MaxAckDelay);
  if LParameters.HasActiveConnectionIdLimit then
    NumberField('active_connection_id_limit', LParameters.ActiveConnectionIdLimit);
  if LParameters.HasInitialMaxData then
    NumberField('initial_max_data', LParameters.InitialMaxData);
  if LParameters.HasInitialMaxStreamDataBidiLocal then
    NumberField('initial_max_stream_data_bidi_local',
      LParameters.InitialMaxStreamDataBidiLocal);
  if LParameters.HasInitialMaxStreamDataBidiRemote then
    NumberField('initial_max_stream_data_bidi_remote',
      LParameters.InitialMaxStreamDataBidiRemote);
  if LParameters.HasInitialMaxStreamDataUni then
    NumberField('initial_max_stream_data_uni', LParameters.InitialMaxStreamDataUni);
  if LParameters.HasInitialMaxStreamsBidi then
    NumberField('initial_max_streams_bidi', LParameters.InitialMaxStreamsBidi);
  if LParameters.HasInitialMaxStreamsUni then
    NumberField('initial_max_streams_uni', LParameters.InitialMaxStreamsUni);
  // the schema requires the stateless reset token of a preferred address; it is a secret and
  // is left out
  if LParameters.HasPreferredAddress then
  begin
    OpenObject('preferred_address');
    PreferredAddressField('address_v4', LParameters.PreferredAddress.Ipv4);
    PreferredAddressField('address_v6', LParameters.PreferredAddress.Ipv6);
    HexField('connection_id', LParameters.PreferredAddress.ConnectionId, 0,
      System.Length(LParameters.PreferredAddress.ConnectionId));
    CloseObject;
  end;
  if LParameters.HasMaxDatagramFrameSize then
    NumberField('max_datagram_frame_size', LParameters.MaxDatagramFrameSize);
  if LParameters.HasGreaseQuicBit then
    BoolField('grease_quic_bit', True);
  EndRecord;
end;

procedure TQlogWriter.WritePacketHeader(const AEvent: TQuicTraceEvent);
var
  LRetry: TQuicRetryPacket;
  LFirst: Byte;
  LNumbered: Boolean;
begin
  OpenObject('header');
  TextField('packet_type', PacketTypeName(AEvent.PacketType));
  LNumbered := AEvent.PacketType in [TQuicPacketType.Initial, TQuicPacketType.ZeroRtt,
    TQuicPacketType.Handshake, TQuicPacketType.OneRtt];
  // a packet dropped before its number was read has none
  if LNumbered and ((AEvent.Kind <> TQuicTraceEventKind.PacketDropped) or
    (AEvent.Reason in [TQuicTraceReason.Duplicate, TQuicTraceReason.ReservedBits,
    TQuicTraceReason.Undecryptable, TQuicTraceReason.KeyUpdateViolation])) then
    NumberField('packet_number', AEvent.PacketNumber);
  // a lost or dropped packet is not given
  if AEvent.Packet <> nil then
  begin
    LFirst := AEvent.Packet[AEvent.PacketOffset];
    if LNumbered then
      NumberField('packet_number_length', UInt64((LFirst and 3) + 1));
    if AEvent.PacketType = TQuicPacketType.OneRtt then
      BoolField('key_phase_bit', (LFirst and TQuicPacketHeader.KeyPhaseBit) <> 0)
    else
    begin
      if AEvent.PacketType <> TQuicPacketType.VersionNegotiation then
        VersionField('version', AEvent.Version);
      HexField('scid', AEvent.Packet, AEvent.ScidOffset, AEvent.ScidLength);
    end;
    HexField('dcid', AEvent.Packet, AEvent.DcidOffset, AEvent.DcidLength);
    // of a token, the length alone
    if AEvent.TokenLength > 0 then
    begin
      OpenObject('token');
      RawInfo(AEvent.TokenLength, -1);
      CloseObject;
    end
    else if (AEvent.PacketType = TQuicPacketType.Retry) and TQuicRetryPacket.TryParse(
      AEvent.Packet, AEvent.PacketOffset, AEvent.HeaderLength, LRetry) then
    begin
      OpenObject('token');
      TextField('type', 'retry');
      RawInfo(LRetry.TokenLength, -1);
      CloseObject;
    end;
  end;
  CloseObject;
end;

procedure TQlogWriter.WritePacket(const AEvent: TQuicTraceEvent);
var
  LNegotiation: TQuicVersionNegotiationPacket;
  LI: Int32;
begin
  if AEvent.Kind = TQuicTraceEventKind.PacketSent then
    BeginRecord('packet_sent', AEvent.Time)
  else
    BeginRecord('packet_received', AEvent.Time);
  WritePacketHeader(AEvent);
  if (AEvent.Kind = TQuicTraceEventKind.PacketSent) and AEvent.MtuProbe then
    BoolField('is_mtu_probe_packet', True);
  if (AEvent.PacketType = TQuicPacketType.VersionNegotiation) and
    TQuicVersionNegotiationPacket.TryParse(AEvent.Packet, AEvent.PacketOffset,
    AEvent.HeaderLength, LNegotiation) then
  begin
    Key('supported_versions');
    Put(Ord('['));
    for LI := 0 to LNegotiation.VersionCount - 1 do
    begin
      Separate;
      Version(LNegotiation.Versions[LI]);
    end;
    Put(Ord(']'));
  end;
  if AEvent.PacketType in [TQuicPacketType.Initial, TQuicPacketType.ZeroRtt,
    TQuicPacketType.Handshake, TQuicPacketType.OneRtt] then
  begin
    WriteFrames(AEvent);
    RawInfo(AEvent.Size, AEvent.PayloadLength);
  end
  else
    RawInfo(AEvent.Size, -1);
  EndRecord;
end;

procedure TQlogWriter.WriteFrames(const AEvent: TQuicTraceEvent);
var
  LReader: TQuicFrameReader;
  LFrame: TQuicFrame;
  LError: UInt64;
begin
  Key('frames');
  Put(Ord('['));
  LReader := TQuicFrameReader.Create(AEvent.Packet, AEvent.PacketOffset + AEvent.HeaderLength,
    AEvent.PayloadLength, AEvent.PacketType);
  // the list ends at a frame that does not decode
  while LReader.TryNext(LFrame, LError) do
    WriteFrame(AEvent, LFrame);
  Put(Ord(']'));
end;

procedure TQlogWriter.WriteFrame(const AEvent: TQuicTraceEvent; const AFrame: TQuicFrame);
const
  Names: array[TQuicFrameKind] of string = ('padding', 'ping', 'ack', 'reset_stream',
    'stop_sending', 'crypto', 'new_token', 'stream', 'max_data', 'max_stream_data',
    'max_streams', 'data_blocked', 'stream_data_blocked', 'streams_blocked',
    'new_connection_id', 'retire_connection_id', 'path_challenge', 'path_response',
    'connection_close', 'handshake_done', 'datagram');
begin
  Separate;
  Put(Ord('{'));
  TextField('frame_type', Names[AFrame.Kind]);
  case AFrame.Kind of
    TQuicFrameKind.Padding:
      RawInfo(-1, AFrame.Size);
    TQuicFrameKind.Ack:
      WriteAckFrame(AEvent, AFrame);
    TQuicFrameKind.ResetStream, TQuicFrameKind.StopSending:
      begin
        NumberField('stream_id', AFrame.StreamId);
        TextField('error', 'unknown');
        NumberField('error_code', AFrame.ErrorCode);
        if AFrame.Kind = TQuicFrameKind.ResetStream then
          NumberField('final_size', AFrame.FinalSize);
      end;
    TQuicFrameKind.Crypto:
      begin
        NumberField('offset', AFrame.Offset);
        RawInfo(AFrame.Size, AFrame.DataLength);
      end;
    TQuicFrameKind.NewToken:
      begin
        OpenObject('token');
        RawInfo(AFrame.DataLength, -1);
        CloseObject;
      end;
    TQuicFrameKind.Stream:
      begin
        NumberField('stream_id', AFrame.StreamId);
        NumberField('offset', AFrame.Offset);
        BoolField('fin', AFrame.Fin);
        RawInfo(AFrame.Size, AFrame.DataLength);
      end;
    TQuicFrameKind.MaxData:
      NumberField('maximum', AFrame.Limit);
    TQuicFrameKind.MaxStreamData:
      begin
        NumberField('stream_id', AFrame.StreamId);
        NumberField('maximum', AFrame.Limit);
      end;
    TQuicFrameKind.MaxStreams, TQuicFrameKind.StreamsBlocked:
      begin
        if AFrame.Bidirectional then
          TextField('stream_type', 'bidirectional')
        else
          TextField('stream_type', 'unidirectional');
        if AFrame.Kind = TQuicFrameKind.MaxStreams then
          NumberField('maximum', AFrame.Limit)
        else
          NumberField('limit', AFrame.Limit);
      end;
    TQuicFrameKind.DataBlocked:
      NumberField('limit', AFrame.Limit);
    TQuicFrameKind.StreamDataBlocked:
      begin
        NumberField('stream_id', AFrame.StreamId);
        NumberField('limit', AFrame.Limit);
      end;
    // without the reset token
    TQuicFrameKind.NewConnectionId:
      begin
        NumberField('sequence_number', AFrame.SequenceNumber);
        NumberField('retire_prior_to', AFrame.RetirePriorTo);
        HexField('connection_id', AEvent.Packet, AFrame.ConnectionIdOffset,
          AFrame.ConnectionIdLength);
      end;
    TQuicFrameKind.RetireConnectionId:
      NumberField('sequence_number', AFrame.SequenceNumber);
    TQuicFrameKind.ConnectionClose:
      WriteCloseFrame(AEvent.Packet, AFrame);
    TQuicFrameKind.Datagram:
      RawInfo(AFrame.Size, AFrame.DataLength);
  end;
  CloseObject;
end;

procedure TQlogWriter.WriteAckFrame(const AEvent: TQuicTraceEvent; const AFrame: TQuicFrame);
var
  LRanges: TAckRanges;
  LView: TQuicAckFrameView;
  LSmallest, LLargest: UInt64;
begin
  // scaled by the exponent of the endpoint that wrote it
  LView := TQuicAckFrameView.FromFrame(AEvent.Packet, AFrame, AEvent.Space,
    FExponent[AEvent.Kind = TQuicTraceEventKind.PacketReceived]);
  MillisField('ack_delay', LView.AckDelay);
  Key('acked_ranges');
  Put(Ord('['));
  LRanges := TAckRanges.Create(AEvent.Packet, AFrame.AckRangeOffset,
    AEvent.PacketOffset + AEvent.HeaderLength + AEvent.PayloadLength,
    AFrame.LargestAcknowledged, UInt64(AFrame.AckRangeCount));
  while LRanges.TryNext(LSmallest, LLargest) do
  begin
    Separate;
    Put(Ord('['));
    Number(LSmallest);
    if LLargest <> LSmallest then
    begin
      Put(Ord(','));
      Number(LLargest);
    end;
    Put(Ord(']'));
  end;
  Put(Ord(']'));
  if AFrame.HasEcnCounts then
  begin
    NumberField('ect1', AFrame.Ect1);
    NumberField('ect0', AFrame.Ect0);
    NumberField('ce', AFrame.Ce);
  end;
end;

procedure TQlogWriter.WriteCloseFrame(const AData: TBytes; const AFrame: TQuicFrame);
begin
  if AFrame.IsApplication then
  begin
    TextField('error_space', 'application');
    TextField('error', 'unknown');
    NumberField('error_code', AFrame.ErrorCode);
  end
  else
  begin
    TextField('error_space', 'transport');
    TransportErrorField('error', AFrame.ErrorCode);
  end;
  if not TryReason(AData, AFrame.DataOffset, AFrame.DataLength) then
    HexField('reason_bytes', AData, AFrame.DataOffset, AFrame.DataLength);
  if not AFrame.IsApplication then
    NumberField('trigger_frame_type', AFrame.CausingFrameType);
end;

procedure TQlogWriter.WriteDropped(const AEvent: TQuicTraceEvent);
const
  Triggers: array[TQuicTraceReason] of string = ('general', 'rejected', 'invalid', 'rejected',
    'unsupported', 'connection_unknown', 'rejected', 'invalid', 'rejected', 'invalid',
    'keys_unavailable', 'unsupported', 'keys_unavailable', 'invalid', 'decryption_failure',
    'invalid', 'duplicate', 'invalid', 'invalid', 'invalid', 'keys_unavailable', 'general',
    'general', 'general', 'general', 'general');
  Details: array[TQuicTraceReason] of string = ('none', 'unknown_path', 'unreadable',
    'closed', 'unsupported', 'unknown_connection_id', 'source_connection_id',
    'short_initial_datagram', 'unexpected_token', 'fixed_bit', 'keys_discarded',
    'wrong_version', 'no_keys', 'too_short', 'undecryptable', 'reserved_bits', 'duplicate',
    'key_update_violation', 'invalid_retry', 'invalid_version_negotiation',
    'early_buffer_full', 'local_key_update', 'remote_key_update', 'previous_key_phase',
    'reordering_threshold', 'time_threshold');
begin
  BeginRecord('packet_dropped', AEvent.Time);
  if AEvent.HasPacketType then
    WritePacketHeader(AEvent);
  RawInfo(AEvent.Size, -1);
  OpenObject('details');
  TextField('reason', Details[AEvent.Reason]);
  CloseObject;
  TextField('trigger', Triggers[AEvent.Reason]);
  EndRecord;
end;

procedure TQlogWriter.WriteLost(const AEvent: TQuicTraceEvent);
begin
  BeginRecord('packet_lost', AEvent.Time);
  WritePacketHeader(AEvent);
  case AEvent.Reason of
    TQuicTraceReason.ReorderingThreshold:
      TextField('trigger', 'reordering_threshold');
    TQuicTraceReason.TimeThreshold:
      TextField('trigger', 'time_threshold');
  end;
  EndRecord;
end;

procedure TQlogWriter.WriteMetrics(const AEvent: TQuicTraceEvent);
var
  LNew: TQuicTraceMetrics;
  LAll, LRtt: Boolean;
begin
  // only what changed since the event before
  LNew := AEvent.Metrics;
  LAll := not FHasMetrics;
  LRtt := LNew.HasRttSample and not FMetrics.HasRttSample;
  BeginRecord('recovery_metrics_updated', AEvent.Time);
  if LNew.HasRttSample then
  begin
    if LRtt or (LNew.MinRtt <> FMetrics.MinRtt) then
      MillisField('min_rtt', LNew.MinRtt);
    if LRtt or (LNew.LatestRtt <> FMetrics.LatestRtt) then
      MillisField('latest_rtt', LNew.LatestRtt);
  end;
  if LAll or (LNew.SmoothedRtt <> FMetrics.SmoothedRtt) then
    MillisField('smoothed_rtt', LNew.SmoothedRtt);
  if LAll or (LNew.RttVariance <> FMetrics.RttVariance) then
    MillisField('rtt_variance', LNew.RttVariance);
  if LAll or (LNew.PtoCount <> FMetrics.PtoCount) then
    NumberField('pto_count', UInt64(LNew.PtoCount));
  if LAll or (LNew.CongestionWindow <> FMetrics.CongestionWindow) then
    NumberField('congestion_window', UInt64(LNew.CongestionWindow));
  if LAll or (LNew.BytesInFlight <> FMetrics.BytesInFlight) then
    NumberField('bytes_in_flight', UInt64(LNew.BytesInFlight));
  if (LNew.SlowStartThreshold <> High(Int64)) and
    (LAll or (LNew.SlowStartThreshold <> FMetrics.SlowStartThreshold)) then
    NumberField('ssthresh', UInt64(LNew.SlowStartThreshold));
  FMetrics := LNew;
  FHasMetrics := True;
  EndRecord;
end;

procedure TQlogWriter.WriteKeys(const AEvent: TQuicTraceEvent);
var
  LSide: TQuicSide;
  LSecret: string;
begin
  case AEvent.PacketType of
    TQuicPacketType.Initial:
      LSecret := '_initial_secret';
    TQuicPacketType.Handshake:
      LSecret := '_handshake_secret';
    TQuicPacketType.ZeroRtt:
      LSecret := '_0rtt_secret';
  else
    LSecret := '_1rtt_secret';
  end;
  // the keys of both directions go together; 0-RTT has the client's alone
  for LSide := Low(TQuicSide) to High(TQuicSide) do
  begin
    if (AEvent.PacketType = TQuicPacketType.ZeroRtt) and (LSide = TQuicSide.Server) then
      Continue;
    if AEvent.Kind = TQuicTraceEventKind.KeyUpdated then
      BeginRecord('key_updated', AEvent.Time)
    else
      BeginRecord('key_discarded', AEvent.Time);
    if LSide = TQuicSide.Client then
      TextField('key_type', 'client' + LSecret)
    else
      TextField('key_type', 'server' + LSecret);
    if AEvent.PacketType = TQuicPacketType.OneRtt then
      NumberField('key_phase', AEvent.KeyGeneration);
    case AEvent.Reason of
      TQuicTraceReason.LocalKeyUpdate:
        TextField('trigger', 'local_update');
      TQuicTraceReason.RemoteKeyUpdate:
        TextField('trigger', 'remote_update');
      TQuicTraceReason.None:
        TextField('trigger', 'tls');
    end;
    EndRecord;
  end;
end;

procedure TQlogWriter.WriteState(const AEvent: TQuicTraceEvent);
const
  Names: array[TQuicConnectionState] of string = ('handshake_started', 'handshake_complete',
    'closing', 'draining', 'closed');
begin
  BeginRecord('connection_state_updated', AEvent.Time);
  TextField('new', Names[AEvent.State]);
  EndRecord;
  // nothing follows, and the output is not held while the connection object lives
  if AEvent.State = TQuicConnectionState.Drained then
    Release;
end;

procedure TQlogWriter.WriteEcn(const AEvent: TQuicTraceEvent);
const
  Names: array[TQuicEcnPhase] of string = ('testing', 'testing', 'unknown', 'unknown',
    'capable', 'failed');
begin
  if Names[AEvent.EcnPhase] = FEcnState then
    Exit;
  FEcnState := Names[AEvent.EcnPhase];
  BeginRecord('ecn_state_updated', AEvent.Time);
  TextField('new', FEcnState);
  EndRecord;
end;

procedure TQlogWriter.WriteMtu(const AEvent: TQuicTraceEvent);
begin
  BeginRecord('mtu_updated', AEvent.Time);
  NumberField('old', UInt64(AEvent.OldMtu));
  NumberField('new', UInt64(AEvent.NewMtu));
  BoolField('done', AEvent.MtuSearchDone);
  EndRecord;
end;

procedure TQlogWriter.WriteClosed(const AEvent: TQuicTraceEvent);
begin
  BeginRecord('connection_closed', AEvent.Time);
  case AEvent.ErrorKind of
    TQuicConnectionErrorKind.TransportLocal, TQuicConnectionErrorKind.TransportPeer:
      begin
        if AEvent.ErrorKind = TQuicConnectionErrorKind.TransportLocal then
          TextField('initiator', 'local')
        else
          TextField('initiator', 'remote');
        TransportErrorField('connection_error', AEvent.ErrorCode);
        TextField('trigger', 'error');
      end;
    TQuicConnectionErrorKind.ApplicationLocal, TQuicConnectionErrorKind.ApplicationPeer:
      begin
        if AEvent.ErrorKind = TQuicConnectionErrorKind.ApplicationLocal then
          TextField('initiator', 'local')
        else
          TextField('initiator', 'remote');
        TextField('application_error', 'unknown');
        NumberField('error_code', AEvent.ErrorCode);
        TextField('trigger', 'application');
      end;
    TQuicConnectionErrorKind.IdleTimeout:
      begin
        TextField('initiator', 'local');
        TextField('trigger', 'idle_timeout');
      end;
    TQuicConnectionErrorKind.StatelessReset:
      begin
        TextField('initiator', 'remote');
        TextField('trigger', 'stateless_reset');
      end;
    TQuicConnectionErrorKind.VersionNegotiationFailed:
      TextField('trigger', 'version_mismatch');
    TQuicConnectionErrorKind.NoViablePath:
      begin
        TextField('initiator', 'local');
        TextField('connection_error', 'no_viable_path');
        TextField('trigger', 'error');
      end;
  else
    TextField('trigger', 'unspecified');
  end;
  // a reason that is not text stays in the frame that carried it
  if AEvent.PayloadLength > 0 then
    TryReason(AEvent.Packet, AEvent.PacketOffset, AEvent.PayloadLength);
  EndRecord;
  FOutput.Flush;
end;

{ TQlogTraceFactory }

constructor TQlogTraceFactory.Create(const AOutputs: IQlogOutputFactory);
begin
  inherited Create;
  if AOutputs = nil then
    raise EQuicArgumentException.CreateRes(@SNilOutputs);
  FOutputs := AOutputs;
end;

function TQlogTraceFactory.CreateSink(AHandle: TQuicConnectionHandle): IQuicTraceSink;
begin
  Result := TQlogWriter.Create(FOutputs);
end;

end.
