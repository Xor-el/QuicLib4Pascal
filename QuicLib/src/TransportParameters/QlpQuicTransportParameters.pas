{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicTransportParameters;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicReader,
  QlpQuicWriter,
  QlpQuicVarInt,
  QlpQuicVersions,
  QlpQuicTransportErrorCodes,
  QlpQuicPacketHeader,
  QlpQuicFrameTypes,
  QlpQuicFrame,
  QlpQuicTransportParameterIds,
  QlpQuicVersionInformation,
  QlpArrayUtilities;

type
  /// <summary>The preferred_address value (RFC 9000 18.2). An all-zero address and port means
  /// no address of that family. Pass by const or var.</summary>
  TQuicPreferredAddress = record
    Ipv4, Ipv6: TQuicAddress;
    ConnectionId: TBytes;
    StatelessResetToken: TBytes;
  end;

  /// <summary>
  /// The transport parameters of one endpoint (RFC 9000 18). A parameter is present when its
  /// Has field is set; an absent one holds its default. Pass by const or var.
  /// </summary>
  TQuicTransportParameters = record
  strict private
    class function IsValid(const AParameters: TQuicTransportParameters;
      ASender: TQuicSide): Boolean; static;
    class function TryDecodeInteger(const AData: TBytes; AOffset, ALength: Int32;
      var APresent: Boolean; var AValue: UInt64): Boolean; static;
    class function TryDecodeBytes(const AData: TBytes; AOffset, ALength: Int32;
      var APresent: Boolean; var AValue: TBytes): Boolean; static;
    class function TryDecodePreferredAddress(const AData: TBytes; AOffset, ALength: Int32;
      var APresent: Boolean; var AValue: TQuicPreferredAddress): Boolean; static;
    class function TryDecodeFlag(ALength: Int32; var APresent: Boolean): Boolean; static;
    class procedure WriteHeader(var AWriter: TQuicWriter; AId: UInt64; ALength: Int32); static;
    class procedure WriteInteger(var AWriter: TQuicWriter; AId, AValue: UInt64); static;
    class procedure WriteBytes(var AWriter: TQuicWriter; AId: UInt64;
      const AValue: TBytes); static;
    class procedure WritePreferredAddress(var AWriter: TQuicWriter;
      const AValue: TQuicPreferredAddress); static;
    function TryDecodeOne(const AData: TBytes; AId: UInt64; AOffset, ALength: Int32): Boolean;
    class function CheckChosen(AChosenVersion: UInt32; const ASentAvailable: TArray<UInt32>;
      ANegotiatedVersion: UInt32): UInt64; static;
  public
  const
    DefaultMaxUdpPayloadSize = UInt64(65527);
    DefaultAckDelayExponent = UInt64(3);
    DefaultMaxAckDelay = UInt64(25);
    DefaultActiveConnectionIdLimit = UInt64(2);
    /// <summary>The largest active_connection_id_limit a configuration takes, which bounds the
    /// peer's connection IDs a connection keeps.</summary>
    MaxActiveConnectionIdLimit = UInt64(1024);
  var
    HasOriginalDestinationConnectionId: Boolean;
    OriginalDestinationConnectionId: TBytes;
    HasMaxIdleTimeout: Boolean;
    MaxIdleTimeout: UInt64;
    HasStatelessResetToken: Boolean;
    StatelessResetToken: TBytes;
    HasMaxUdpPayloadSize: Boolean;
    MaxUdpPayloadSize: UInt64;
    HasInitialMaxData: Boolean;
    InitialMaxData: UInt64;
    HasInitialMaxStreamDataBidiLocal: Boolean;
    InitialMaxStreamDataBidiLocal: UInt64;
    HasInitialMaxStreamDataBidiRemote: Boolean;
    InitialMaxStreamDataBidiRemote: UInt64;
    HasInitialMaxStreamDataUni: Boolean;
    InitialMaxStreamDataUni: UInt64;
    HasInitialMaxStreamsBidi: Boolean;
    InitialMaxStreamsBidi: UInt64;
    HasInitialMaxStreamsUni: Boolean;
    InitialMaxStreamsUni: UInt64;
    HasAckDelayExponent: Boolean;
    AckDelayExponent: UInt64;
    HasMaxAckDelay: Boolean;
    MaxAckDelay: UInt64;
    HasDisableActiveMigration: Boolean;
    HasPreferredAddress: Boolean;
    PreferredAddress: TQuicPreferredAddress;
    HasActiveConnectionIdLimit: Boolean;
    ActiveConnectionIdLimit: UInt64;
    HasInitialSourceConnectionId: Boolean;
    InitialSourceConnectionId: TBytes;
    HasRetrySourceConnectionId: Boolean;
    RetrySourceConnectionId: TBytes;
    HasVersionInformation: Boolean;
    VersionInformation: TQuicVersionInformation;
    HasMaxDatagramFrameSize: Boolean;
    MaxDatagramFrameSize: UInt64;
    HasGreaseQuicBit: Boolean;
    /// <summary>A reserved parameter to send (RFC 9000 18.1). Decoding ignores one and leaves
    /// this unset.</summary>
    HasReservedParameter: Boolean;
    ReservedParameterId: UInt64;
    ReservedParameterValue: TBytes;

    /// <summary>Every parameter absent, with its default value.</summary>
    class function CreateDefault: TQuicTransportParameters; static;
    /// <summary>
    /// Decodes the extension body at AData[AOffset .. AOffset + ALength) sent by ASender.
    /// False with TRANSPORT_PARAMETER_ERROR for a malformed body, a duplicate of a known id, an
    /// invalid value, or a parameter the sender must not send (RFC 9000 7.4, 18.2, RFC 9368 4,
    /// RFC 9287 3). Unknown ids are skipped.
    /// </summary>
    class function TryDecode(const AData: TBytes; AOffset, ALength: Int32; ASender: TQuicSide;
      out AParameters: TQuicTransportParameters; out AError: UInt64): Boolean; static;
    /// <summary>The extension body of the parameters present. Raises EQuicArgumentException for
    /// a value ASender may not send.</summary>
    function Encode(ASender: TQuicSide): TBytes;

    /// <summary>What a server checks of a client's connection IDs: NoError or
    /// TRANSPORT_PARAMETER_ERROR (RFC 9000 7.3).</summary>
    function CheckClientConnectionIds(const AInitialScid: TBytes): UInt64;
    /// <summary>What a client checks of a server's connection IDs (RFC 9000 7.3, and 18.2 for a
    /// preferred address). ARetryScid is read only when AReceivedRetry.</summary>
    function CheckServerConnectionIds(const AOriginalDcid, AInitialScid, ARetryScid: TBytes;
      AReceivedRetry: Boolean): UInt64;
    /// <summary>What a server checks of a client's version information: the Chosen Version is
    /// AOriginalVersion, the version of the client's first flight, even when the server then
    /// negotiates another, else VERSION_NEGOTIATION_ERROR. Absent information passes (RFC 9368
    /// 4).</summary>
    function CheckClientVersionInformation(AOriginalVersion: UInt32): UInt64;
    /// <summary>
    /// What a client checks of a server's version information when it did not act on a Version
    /// Negotiation packet: the Chosen Version was offered and is the negotiated one, else
    /// VERSION_NEGOTIATION_ERROR. Absent information passes only when the negotiated version is
    /// AOriginalVersion, the version of the client's first flight (RFC 9368 4, RFC 9369 4).
    /// </summary>
    function CheckServerVersionInformation(const ASentAvailable: TArray<UInt32>;
      AOriginalVersion, ANegotiatedVersion: UInt32): UInt64;
    /// <summary>
    /// The same for a client that acted on a Version Negotiation packet and then attempted
    /// AAttemptedVersion: the information must be present, except for a version 1 attempt (RFC
    /// 9368 8), and APreferred, the client's versions by preference, must pick the attempted
    /// version from the server's Available Versions and the negotiated one.
    /// </summary>
    function CheckAfterVersionNegotiation(const ASentAvailable, APreferred: TArray<UInt32>;
      AAttemptedVersion, ANegotiatedVersion: UInt32): UInt64;
  end;

implementation

resourcestring
  SInvalidParameters = 'invalid transport parameters';

const
  MinUdpPayloadSize = 1200;
  MaxAckDelayLimit = 1 shl 14;
  Ipv4Length = 4;
  Ipv6Length = 16;
  // the fixed fields of preferred_address, without the connection ID itself
  PreferredAddressFixedLength = Ipv4Length + 2 + Ipv6Length + 2 + 1 +
    TQuicPacketHeader.StatelessResetTokenLength;

{ TQuicTransportParameters }

class function TQuicTransportParameters.CreateDefault: TQuicTransportParameters;
begin
  Result := Default(TQuicTransportParameters);
  Result.MaxUdpPayloadSize := DefaultMaxUdpPayloadSize;
  Result.AckDelayExponent := DefaultAckDelayExponent;
  Result.MaxAckDelay := DefaultMaxAckDelay;
  Result.ActiveConnectionIdLimit := DefaultActiveConnectionIdLimit;
end;

class function TQuicTransportParameters.IsValid(const AParameters: TQuicTransportParameters;
  ASender: TQuicSide): Boolean;
begin
  if (AParameters.HasMaxUdpPayloadSize and
    (AParameters.MaxUdpPayloadSize < MinUdpPayloadSize)) or
    (AParameters.HasAckDelayExponent and
    (AParameters.AckDelayExponent > TQuicAckFrameView.MaxAckDelayExponent)) or
    (AParameters.HasMaxAckDelay and (AParameters.MaxAckDelay >= MaxAckDelayLimit)) or
    (AParameters.HasActiveConnectionIdLimit and
    (AParameters.ActiveConnectionIdLimit < DefaultActiveConnectionIdLimit)) or
    (AParameters.HasInitialMaxStreamsBidi and
    (AParameters.InitialMaxStreamsBidi > TQuicFrameTypes.MaxStreamCount)) or
    (AParameters.HasInitialMaxStreamsUni and
    (AParameters.InitialMaxStreamsUni > TQuicFrameTypes.MaxStreamCount)) then
    Exit(False);
  if (AParameters.HasOriginalDestinationConnectionId and
    (System.Length(AParameters.OriginalDestinationConnectionId) >
    TQuicPacketHeader.MaxCidLength)) or (AParameters.HasInitialSourceConnectionId and
    (System.Length(AParameters.InitialSourceConnectionId) > TQuicPacketHeader.MaxCidLength)) or
    (AParameters.HasRetrySourceConnectionId and
    (System.Length(AParameters.RetrySourceConnectionId) >
    TQuicPacketHeader.MaxCidLength)) then
    Exit(False);
  if AParameters.HasStatelessResetToken and (System.Length(AParameters.StatelessResetToken) <>
    TQuicPacketHeader.StatelessResetTokenLength) then
    Exit(False);
  // a server never provides an empty connection ID here
  if AParameters.HasPreferredAddress and
    ((System.Length(AParameters.PreferredAddress.ConnectionId) < 1) or
    (System.Length(AParameters.PreferredAddress.ConnectionId) >
    TQuicPacketHeader.MaxCidLength) or
    (System.Length(AParameters.PreferredAddress.StatelessResetToken) <>
    TQuicPacketHeader.StatelessResetTokenLength)) then
    Exit(False);
  if (ASender = TQuicSide.Client) and (AParameters.HasOriginalDestinationConnectionId or
    AParameters.HasPreferredAddress or AParameters.HasRetrySourceConnectionId or
    AParameters.HasStatelessResetToken) then
    Exit(False);
  if AParameters.HasVersionInformation then
  begin
    if AParameters.VersionInformation.ChosenVersion = 0 then
      Exit(False);
    // a client's Chosen Version is among those it offers (RFC 9368 4)
    if (ASender = TQuicSide.Client) and not AParameters.VersionInformation.Offers(
      AParameters.VersionInformation.ChosenVersion) then
      Exit(False);
    if AParameters.VersionInformation.Offers(0) then
      Exit(False);
  end;
  Result := True;
end;

class function TQuicTransportParameters.TryDecodeInteger(const AData: TBytes;
  AOffset, ALength: Int32; var APresent: Boolean; var AValue: UInt64): Boolean;
var
  LReader: TQuicReader;
begin
  LReader := TQuicReader.Create(AData, AOffset, ALength);
  Result := (not APresent) and LReader.TryReadVarInt(AValue) and (LReader.Remaining = 0);
  APresent := True;
end;

class function TQuicTransportParameters.TryDecodeBytes(const AData: TBytes;
  AOffset, ALength: Int32; var APresent: Boolean; var AValue: TBytes): Boolean;
begin
  Result := not APresent;
  APresent := True;
  if Result then
    AValue := Copy(AData, AOffset, ALength);
end;

class function TQuicTransportParameters.TryDecodeFlag(ALength: Int32;
  var APresent: Boolean): Boolean;
begin
  Result := (not APresent) and (ALength = 0);
  APresent := True;
end;

class function TQuicTransportParameters.TryDecodePreferredAddress(const AData: TBytes;
  AOffset, ALength: Int32; var APresent: Boolean; var AValue: TQuicPreferredAddress): Boolean;
var
  LReader: TQuicReader;
  LCidLength: Byte;
  LSpan, LCount, LI: Int32;
begin
  if APresent or (ALength < PreferredAddressFixedLength) then
    Exit(False);
  APresent := True;
  LReader := TQuicReader.Create(AData, AOffset, ALength);
  if not (LReader.TryReadSpan(Ipv4Length, LSpan, LCount) and
    LReader.TryReadUInt16(AValue.Ipv4.Port)) then
    Exit(False);
  AValue.Ipv4.Family := TQuicAddressFamily.IPv4;
  for LI := 0 to Ipv4Length - 1 do
    AValue.Ipv4.Octets[LI] := AData[LSpan + LI];
  if not (LReader.TryReadSpan(Ipv6Length, LSpan, LCount) and
    LReader.TryReadUInt16(AValue.Ipv6.Port)) then
    Exit(False);
  AValue.Ipv6.Family := TQuicAddressFamily.IPv6;
  for LI := 0 to Ipv6Length - 1 do
    AValue.Ipv6.Octets[LI] := AData[LSpan + LI];
  if not (LReader.TryReadUInt8(LCidLength) and
    LReader.TryReadSpan(LCidLength, LSpan, LCount)) then
    Exit(False);
  AValue.ConnectionId := Copy(AData, LSpan, LCount);
  Result := LReader.TryReadSpan(TQuicPacketHeader.StatelessResetTokenLength, LSpan, LCount) and
    (LReader.Remaining = 0);
  if Result then
    AValue.StatelessResetToken := Copy(AData, LSpan, LCount);
end;

function TQuicTransportParameters.TryDecodeOne(const AData: TBytes; AId: UInt64;
  AOffset, ALength: Int32): Boolean;
var
  LInformationPresent: Boolean;
begin
  if AId = TQuicTransportParameterIds.OriginalDestinationConnectionId then
    Result := TryDecodeBytes(AData, AOffset, ALength, HasOriginalDestinationConnectionId,
      OriginalDestinationConnectionId)
  else if AId = TQuicTransportParameterIds.MaxIdleTimeout then
    Result := TryDecodeInteger(AData, AOffset, ALength, HasMaxIdleTimeout, MaxIdleTimeout)
  else if AId = TQuicTransportParameterIds.StatelessResetToken then
    Result := TryDecodeBytes(AData, AOffset, ALength, HasStatelessResetToken,
      StatelessResetToken)
  else if AId = TQuicTransportParameterIds.MaxUdpPayloadSize then
    Result := TryDecodeInteger(AData, AOffset, ALength, HasMaxUdpPayloadSize,
      MaxUdpPayloadSize)
  else if AId = TQuicTransportParameterIds.InitialMaxData then
    Result := TryDecodeInteger(AData, AOffset, ALength, HasInitialMaxData, InitialMaxData)
  else if AId = TQuicTransportParameterIds.InitialMaxStreamDataBidiLocal then
    Result := TryDecodeInteger(AData, AOffset, ALength, HasInitialMaxStreamDataBidiLocal,
      InitialMaxStreamDataBidiLocal)
  else if AId = TQuicTransportParameterIds.InitialMaxStreamDataBidiRemote then
    Result := TryDecodeInteger(AData, AOffset, ALength, HasInitialMaxStreamDataBidiRemote,
      InitialMaxStreamDataBidiRemote)
  else if AId = TQuicTransportParameterIds.InitialMaxStreamDataUni then
    Result := TryDecodeInteger(AData, AOffset, ALength, HasInitialMaxStreamDataUni,
      InitialMaxStreamDataUni)
  else if AId = TQuicTransportParameterIds.InitialMaxStreamsBidi then
    Result := TryDecodeInteger(AData, AOffset, ALength, HasInitialMaxStreamsBidi,
      InitialMaxStreamsBidi)
  else if AId = TQuicTransportParameterIds.InitialMaxStreamsUni then
    Result := TryDecodeInteger(AData, AOffset, ALength, HasInitialMaxStreamsUni,
      InitialMaxStreamsUni)
  else if AId = TQuicTransportParameterIds.AckDelayExponent then
    Result := TryDecodeInteger(AData, AOffset, ALength, HasAckDelayExponent, AckDelayExponent)
  else if AId = TQuicTransportParameterIds.MaxAckDelay then
    Result := TryDecodeInteger(AData, AOffset, ALength, HasMaxAckDelay, MaxAckDelay)
  else if AId = TQuicTransportParameterIds.DisableActiveMigration then
    Result := TryDecodeFlag(ALength, HasDisableActiveMigration)
  else if AId = TQuicTransportParameterIds.PreferredAddress then
    Result := TryDecodePreferredAddress(AData, AOffset, ALength, HasPreferredAddress,
      PreferredAddress)
  else if AId = TQuicTransportParameterIds.ActiveConnectionIdLimit then
    Result := TryDecodeInteger(AData, AOffset, ALength, HasActiveConnectionIdLimit,
      ActiveConnectionIdLimit)
  else if AId = TQuicTransportParameterIds.InitialSourceConnectionId then
    Result := TryDecodeBytes(AData, AOffset, ALength, HasInitialSourceConnectionId,
      InitialSourceConnectionId)
  else if AId = TQuicTransportParameterIds.RetrySourceConnectionId then
    Result := TryDecodeBytes(AData, AOffset, ALength, HasRetrySourceConnectionId,
      RetrySourceConnectionId)
  else if AId = TQuicTransportParameterIds.VersionInformation then
  begin
    LInformationPresent := HasVersionInformation;
    HasVersionInformation := True;
    Result := (not LInformationPresent) and TQuicVersionInformation.TryDecode(AData, AOffset,
      ALength, VersionInformation);
  end
  else if AId = TQuicTransportParameterIds.MaxDatagramFrameSize then
    Result := TryDecodeInteger(AData, AOffset, ALength, HasMaxDatagramFrameSize,
      MaxDatagramFrameSize)
  else if AId = TQuicTransportParameterIds.GreaseQuicBit then
    Result := TryDecodeFlag(ALength, HasGreaseQuicBit)
  else
    Result := True;
end;

class function TQuicTransportParameters.TryDecode(const AData: TBytes; AOffset,
  ALength: Int32; ASender: TQuicSide; out AParameters: TQuicTransportParameters;
  out AError: UInt64): Boolean;
var
  LReader: TQuicReader;
  LId, LWireLength: UInt64;
  LSpan, LCount: Int32;
begin
  AParameters := CreateDefault;
  AError := TQuicTransportErrorCodes.TransportParameterError;
  LReader := TQuicReader.Create(AData, AOffset, ALength);
  while LReader.Remaining > 0 do
  begin
    if not (LReader.TryReadVarInt(LId) and LReader.TryReadVarInt(LWireLength) and
      LReader.TryReadSpan(LWireLength, LSpan, LCount)) then
      Exit(False);
    if not AParameters.TryDecodeOne(AData, LId, LSpan, LCount) then
      Exit(False);
  end;
  if not IsValid(AParameters, ASender) then
    Exit(False);
  AError := TQuicTransportErrorCodes.NoError;
  Result := True;
end;

class procedure TQuicTransportParameters.WriteHeader(var AWriter: TQuicWriter; AId: UInt64;
  ALength: Int32);
begin
  AWriter.TryWriteVarInt(AId);
  AWriter.TryWriteVarInt(UInt64(ALength));
end;

class procedure TQuicTransportParameters.WriteInteger(var AWriter: TQuicWriter;
  AId, AValue: UInt64);
begin
  WriteHeader(AWriter, AId, TQuicVarInt.EncodedLength(AValue));
  AWriter.TryWriteVarInt(AValue);
end;

class procedure TQuicTransportParameters.WriteBytes(var AWriter: TQuicWriter; AId: UInt64;
  const AValue: TBytes);
begin
  WriteHeader(AWriter, AId, System.Length(AValue));
  AWriter.TryWriteBytes(AValue, 0, System.Length(AValue));
end;

class procedure TQuicTransportParameters.WritePreferredAddress(var AWriter: TQuicWriter;
  const AValue: TQuicPreferredAddress);
var
  LI: Int32;
begin
  WriteHeader(AWriter, TQuicTransportParameterIds.PreferredAddress,
    PreferredAddressFixedLength + System.Length(AValue.ConnectionId));
  for LI := 0 to Ipv4Length - 1 do
    AWriter.TryWriteUInt8(AValue.Ipv4.Octets[LI]);
  AWriter.TryWriteUInt16(AValue.Ipv4.Port);
  for LI := 0 to Ipv6Length - 1 do
    AWriter.TryWriteUInt8(AValue.Ipv6.Octets[LI]);
  AWriter.TryWriteUInt16(AValue.Ipv6.Port);
  AWriter.TryWriteUInt8(Byte(System.Length(AValue.ConnectionId)));
  AWriter.TryWriteBytes(AValue.ConnectionId, 0, System.Length(AValue.ConnectionId));
  AWriter.TryWriteBytes(AValue.StatelessResetToken, 0,
    System.Length(AValue.StatelessResetToken));
end;

function TQuicTransportParameters.Encode(ASender: TQuicSide): TBytes;
const
  FixedBound = 1024;
var
  LWriter: TQuicWriter;
  LBound: Int32;
  LBuffer: TBytes;
begin
  if not IsValid(Self, ASender) or (HasReservedParameter and
    not TQuicTransportParameterIds.IsReserved(ReservedParameterId)) then
    raise EQuicArgumentException.CreateRes(@SInvalidParameters);
  LBound := FixedBound + System.Length(StatelessResetToken) +
    System.Length(OriginalDestinationConnectionId) + System.Length(InitialSourceConnectionId) +
    System.Length(RetrySourceConnectionId) + System.Length(ReservedParameterValue) +
    VersionInformation.EncodedLength;
  LBuffer := nil;
  SetLength(LBuffer, LBound);
  LWriter := TQuicWriter.Create(LBuffer, 0, LBound);

  if HasOriginalDestinationConnectionId then
    WriteBytes(LWriter, TQuicTransportParameterIds.OriginalDestinationConnectionId,
      OriginalDestinationConnectionId);
  if HasMaxIdleTimeout then
    WriteInteger(LWriter, TQuicTransportParameterIds.MaxIdleTimeout, MaxIdleTimeout);
  if HasStatelessResetToken then
    WriteBytes(LWriter, TQuicTransportParameterIds.StatelessResetToken, StatelessResetToken);
  if HasMaxUdpPayloadSize then
    WriteInteger(LWriter, TQuicTransportParameterIds.MaxUdpPayloadSize, MaxUdpPayloadSize);
  if HasInitialMaxData then
    WriteInteger(LWriter, TQuicTransportParameterIds.InitialMaxData, InitialMaxData);
  if HasInitialMaxStreamDataBidiLocal then
    WriteInteger(LWriter, TQuicTransportParameterIds.InitialMaxStreamDataBidiLocal,
      InitialMaxStreamDataBidiLocal);
  if HasInitialMaxStreamDataBidiRemote then
    WriteInteger(LWriter, TQuicTransportParameterIds.InitialMaxStreamDataBidiRemote,
      InitialMaxStreamDataBidiRemote);
  if HasInitialMaxStreamDataUni then
    WriteInteger(LWriter, TQuicTransportParameterIds.InitialMaxStreamDataUni,
      InitialMaxStreamDataUni);
  if HasInitialMaxStreamsBidi then
    WriteInteger(LWriter, TQuicTransportParameterIds.InitialMaxStreamsBidi,
      InitialMaxStreamsBidi);
  if HasInitialMaxStreamsUni then
    WriteInteger(LWriter, TQuicTransportParameterIds.InitialMaxStreamsUni,
      InitialMaxStreamsUni);
  if HasAckDelayExponent then
    WriteInteger(LWriter, TQuicTransportParameterIds.AckDelayExponent, AckDelayExponent);
  if HasMaxAckDelay then
    WriteInteger(LWriter, TQuicTransportParameterIds.MaxAckDelay, MaxAckDelay);
  if HasDisableActiveMigration then
    WriteHeader(LWriter, TQuicTransportParameterIds.DisableActiveMigration, 0);
  if HasPreferredAddress then
    WritePreferredAddress(LWriter, PreferredAddress);
  if HasActiveConnectionIdLimit then
    WriteInteger(LWriter, TQuicTransportParameterIds.ActiveConnectionIdLimit,
      ActiveConnectionIdLimit);
  if HasInitialSourceConnectionId then
    WriteBytes(LWriter, TQuicTransportParameterIds.InitialSourceConnectionId,
      InitialSourceConnectionId);
  if HasRetrySourceConnectionId then
    WriteBytes(LWriter, TQuicTransportParameterIds.RetrySourceConnectionId,
      RetrySourceConnectionId);
  if HasVersionInformation then
  begin
    WriteHeader(LWriter, TQuicTransportParameterIds.VersionInformation,
      VersionInformation.EncodedLength);
    VersionInformation.TryWrite(LWriter);
  end;
  if HasMaxDatagramFrameSize then
    WriteInteger(LWriter, TQuicTransportParameterIds.MaxDatagramFrameSize,
      MaxDatagramFrameSize);
  if HasGreaseQuicBit then
    WriteHeader(LWriter, TQuicTransportParameterIds.GreaseQuicBit, 0);
  if HasReservedParameter then
    WriteBytes(LWriter, ReservedParameterId, ReservedParameterValue);
  Result := Copy(LBuffer, 0, LWriter.Position);
end;

function TQuicTransportParameters.CheckClientConnectionIds(
  const AInitialScid: TBytes): UInt64;
begin
  if HasInitialSourceConnectionId and
    TArrayUtilities.AreEqual(InitialSourceConnectionId, AInitialScid) then
    Result := TQuicTransportErrorCodes.NoError
  else
    Result := TQuicTransportErrorCodes.TransportParameterError;
end;

function TQuicTransportParameters.CheckServerConnectionIds(const AOriginalDcid, AInitialScid,
  ARetryScid: TBytes; AReceivedRetry: Boolean): UInt64;
begin
  Result := CheckClientConnectionIds(AInitialScid);
  if Result <> TQuicTransportErrorCodes.NoError then
    Exit;
  Result := TQuicTransportErrorCodes.TransportParameterError;
  if not (HasOriginalDestinationConnectionId and
    TArrayUtilities.AreEqual(OriginalDestinationConnectionId, AOriginalDcid)) then
    Exit;
  // a server with an empty connection ID gives no preferred address (RFC 9000 18.2)
  if HasPreferredAddress and (System.Length(AInitialScid) = 0) then
    Exit;
  // present exactly when a Retry was received (RFC 9000 7.3)
  if HasRetrySourceConnectionId <> AReceivedRetry then
    Exit;
  if AReceivedRetry and not TArrayUtilities.AreEqual(RetrySourceConnectionId, ARetryScid) then
    Exit;
  Result := TQuicTransportErrorCodes.NoError;
end;

function TQuicTransportParameters.CheckClientVersionInformation(
  AOriginalVersion: UInt32): UInt64;
begin
  if HasVersionInformation and (VersionInformation.ChosenVersion <> AOriginalVersion) then
    Result := TQuicTransportErrorCodes.VersionNegotiationError
  else
    Result := TQuicTransportErrorCodes.NoError;
end;

class function TQuicTransportParameters.CheckChosen(AChosenVersion: UInt32;
  const ASentAvailable: TArray<UInt32>; ANegotiatedVersion: UInt32): UInt64;
begin
  Result := TQuicTransportErrorCodes.VersionNegotiationError;
  if AChosenVersion <> ANegotiatedVersion then
    Exit;
  if TArrayUtilities.Contains<UInt32>(ASentAvailable, AChosenVersion) then
    Result := TQuicTransportErrorCodes.NoError;
end;

function TQuicTransportParameters.CheckServerVersionInformation(
  const ASentAvailable: TArray<UInt32>; AOriginalVersion, ANegotiatedVersion: UInt32): UInt64;
begin
  if HasVersionInformation then
    Result := CheckChosen(VersionInformation.ChosenVersion, ASentAvailable, ANegotiatedVersion)
  else if ANegotiatedVersion = AOriginalVersion then
    Result := TQuicTransportErrorCodes.NoError
  else
    // nothing else authenticates a switched version
    Result := TQuicTransportErrorCodes.VersionNegotiationError;
end;

function TQuicTransportParameters.CheckAfterVersionNegotiation(
  const ASentAvailable, APreferred: TArray<UInt32>;
  AAttemptedVersion, ANegotiatedVersion: UInt32): UInt64;
var
  LInformation: TQuicVersionInformation;
  LVersion: UInt32;
  LI: Int32;
begin
  if HasVersionInformation then
    LInformation := VersionInformation
  else if AAttemptedVersion = TQuicVersions.V1 then
  begin
    LInformation.ChosenVersion := TQuicVersions.V1;
    LInformation.AvailableVersions := TArray<UInt32>.Create(TQuicVersions.V1);
  end
  else
    Exit(TQuicTransportErrorCodes.VersionNegotiationError);

  Result := CheckChosen(LInformation.ChosenVersion, ASentAvailable, ANegotiatedVersion);
  if Result <> TQuicTransportErrorCodes.NoError then
    Exit;
  Result := TQuicTransportErrorCodes.VersionNegotiationError;
  if System.Length(LInformation.AvailableVersions) = 0 then
    Exit;
  // what the client would have picked from a Version Negotiation packet listing these
  for LI := 0 to System.Length(APreferred) - 1 do
  begin
    LVersion := APreferred[LI];
    if (not TQuicVersions.IsReserved(LVersion)) and
      (LInformation.Offers(LVersion) or (LVersion = ANegotiatedVersion)) then
    begin
      if LVersion = AAttemptedVersion then
        Result := TQuicTransportErrorCodes.NoError;
      Exit;
    end;
  end;
end;

end.
