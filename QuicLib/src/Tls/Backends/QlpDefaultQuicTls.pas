{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpDefaultQuicTls;

{$I ..\..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  TlpITlsConfig,
  TlpITlsEngine,
  TlpITls13HandshakeEngine,
  TlpTls13HandshakeOutput,
  TlpTlsEngineFactory,
  TlpIKeySchedule,
  TlpITlsHostExtension,
  TlpHostExtensions,
  TlpExtensionContext,
  TlpISessionApplicationData,
  TlpITlsResumptionPartition,
  TlpTlsConnectionInfo,
  TlpTlsError,
  TlpTlsAlert,
  TlpTrustPolicy,
  TlpTlsLibExceptions,
  QlpQuicExceptions,
  QlpBinaryPrimitives,
  QlpQuicVersions,
  QlpQuicTlsTypes,
  QlpIQuicTls,
  QlpDefaultQuicCryptoProvider,
  QlpArrayUtilities;

type
  /// <summary>One connection's handshake over TlsLib's TLS 1.3 handshake-only engine.</summary>
  TDefaultQuicTlsSessionBase = class abstract(TInterfacedObject, IQuicTlsSession,
    IQuicTlsPeerVerdict)
  strict private
  var
    FEngine: ITls13HandshakeEngine;
    FHostResults: ITlsHostExtensionResults;
    // the kinds not yet taken, oldest first, each once
    FEvents: TArray<TQuicTlsEventKind>;
    FDeadlineMs: UInt64;
    FComplete: Boolean;
    FEarlyKeysWritten: Boolean;
    FValidatedPath: TArray<TBytes>;
    FPosture: TQuicRevocationPosture;
    FHostName: string;
    procedure Post(AKind: TQuicTlsEventKind);
    procedure CaptureVerdictContext(const AEvent: ICertificateReceivedEvent);
    class function LevelOf(AEpoch: TTlsEpoch): TQuicEncryptionLevel; static;
    class function EpochOf(ALevel: TQuicEncryptionLevel): TTlsEpoch; static;
  strict protected
    procedure CollectEvents;
    property Engine: ITls13HandshakeEngine read FEngine;
    property EarlyKeysWritten: Boolean read FEarlyKeysWritten;
  protected
    class function VersionScope(AVersion: UInt32): TBytes; static;
  public
    constructor Create(const AEngine: ITls13HandshakeEngine; AVerdictDeadlineMs: Cardinal);

    procedure Start;
    function ProvideData(ALevel: TQuicEncryptionLevel; const AData: TBytes;
      AOffset, ALength: Int32): TQuicTlsStatus;
    function TryNextOutput(out AOutput: TQuicTlsOutput): Boolean;
    function TryNextEvent(out AKind: TQuicTlsEventKind): Boolean;
    function ReadLevel: TQuicEncryptionLevel;
    function IsHandshakeComplete: Boolean;
    function TryGetPeerTransportParameters(out ABody: TBytes): Boolean;
    function NegotiatedApplicationProtocol: TBytes;
    function IsResumed: Boolean;
    function Failure: TQuicTlsFailure;
    function PeerCertificates: TArray<TBytes>;
    function PeerOcspStaple: TBytes;
    procedure Abort(const AReason: string);

    function Awaiting: Boolean;
    function ValidatedPath: TArray<TBytes>;
    function RevocationPosture: TQuicRevocationPosture;
    function DeadlineMs: UInt64;
    function HostName: string;
    procedure Accept;
    procedure Reject(AAlert: Byte);
  end;

  TDefaultQuicTlsClientSession = class sealed(TDefaultQuicTlsSessionBase,
    IQuicTlsClientSession)
  public
    function OfferedResumptionData: TBytes;
    procedure SetResumptionData(const AData: TBytes);
    function IsEarlyDataOffered: Boolean;
    procedure SetNegotiatedVersion(AVersion: UInt32);
  end;

  TDefaultQuicTlsServerSession = class sealed(TDefaultQuicTlsSessionBase,
    IQuicTlsServerSession)
  strict private
  var
    // what the engine answered at the pause, which it forgets once the ClientHello goes on
    FServerName: string;
  public
    function AwaitingClientHello: Boolean;
    function ServerName: string;
    procedure ContinueAfterClientHello(ANegotiatedVersion: UInt32;
      const ALocalTransportParameters: TBytes);
  end;

  /// <summary>
  /// The default IQuicTlsClientFactory, over one TlsLib client configuration that offers TLS
  /// 1.3 alone. Resumption is scoped by QUIC version. A configuration without a session cache
  /// never resumes.
  /// </summary>
  TDefaultQuicTlsClientFactory = class sealed(TInterfacedObject, IQuicTlsClientFactory)
  strict private
  var
    FConfig: ITlsClientConfig;
    function NewEngine(AVersion: UInt32; const AServerName: string;
      const ALocalTransportParameters: TBytes): ITls13HandshakeEngine;
  public
    /// <summary>Raises EQuicArgumentException for a configuration sessions cannot
    /// use.</summary>
    constructor Create(const AConfig: ITlsClientConfig);
    function CreateSession(AOriginalVersion: UInt32; const AServerName: string;
      const ALocalTransportParameters: TBytes): IQuicTlsClientSession;
  end;

  /// <summary>The default IQuicTlsServerFactory, over one TlsLib server configuration that
  /// offers TLS 1.3 alone. Every session pauses after the ClientHello.</summary>
  TDefaultQuicTlsServerFactory = class sealed(TInterfacedObject, IQuicTlsServerFactory)
  strict private
  var
    FConfig: ITlsServerConfig;
    function NewEngine(const AEarlyDataContext: TBytes): ITls13HandshakeEngine;
  public
    /// <summary>Raises EQuicArgumentException for a configuration sessions cannot
    /// use.</summary>
    constructor Create(const AConfig: ITlsServerConfig);
    function CreateSession(const AEarlyDataContext: TBytes): IQuicTlsServerSession;
  end;

implementation

const
  // the quic_transport_parameters extension (RFC 9001 8.2)
  TransportParametersExtension = UInt16($39);
  // the only max_early_data_size a QUIC ticket carries (RFC 9001 4.6.1)
  TicketEarlyDataSentinel = UInt32($FFFFFFFF);
  // a syntactically valid name for the engine a factory builds to check its configuration
  ProbeServerName = 'quic.invalid';
  // the length of the context a connection binds 0-RTT with
  ProbeContextLength = 32;

resourcestring
  SNilConfig = 'a TLS configuration is required';
  SSpanOutOfRange = 'handshake data span is out of range';

{ TDefaultQuicTlsSessionBase }

constructor TDefaultQuicTlsSessionBase.Create(const AEngine: ITls13HandshakeEngine;
  AVerdictDeadlineMs: Cardinal);
begin
  inherited Create;
  FEngine := AEngine;
  Supports(AEngine, ITlsHostExtensionResults, FHostResults);
  FDeadlineMs := AVerdictDeadlineMs;
end;

class function TDefaultQuicTlsSessionBase.VersionScope(AVersion: UInt32): TBytes;
begin
  Result := nil;
  SetLength(Result, 4);
  TBinaryPrimitives.WriteUInt32BigEndian(Result, 0, AVersion);
end;

class function TDefaultQuicTlsSessionBase.LevelOf(AEpoch: TTlsEpoch): TQuicEncryptionLevel;
begin
  case AEpoch of
    TTlsEpoch.Plaintext:
      Result := TQuicEncryptionLevel.Initial;
    TTlsEpoch.EarlyData:
      Result := TQuicEncryptionLevel.EarlyData;
    TTlsEpoch.Handshake:
      Result := TQuicEncryptionLevel.Handshake;
  else
    Result := TQuicEncryptionLevel.Application;
  end;
end;

class function TDefaultQuicTlsSessionBase.EpochOf(ALevel: TQuicEncryptionLevel): TTlsEpoch;
begin
  case ALevel of
    TQuicEncryptionLevel.Initial:
      Result := TTlsEpoch.Plaintext;
    TQuicEncryptionLevel.EarlyData:
      Result := TTlsEpoch.EarlyData;
    TQuicEncryptionLevel.Handshake:
      Result := TTlsEpoch.Handshake;
  else
    Result := TTlsEpoch.Application;
  end;
end;

procedure TDefaultQuicTlsSessionBase.Post(AKind: TQuicTlsEventKind);
begin
  // a peer cannot grow the queue of a host that does not drain it
  if TArrayUtilities.Contains<TQuicTlsEventKind>(FEvents, AKind) then
    Exit;
  TArrayUtilities.Append<TQuicTlsEventKind>(FEvents, AKind);
end;

procedure TDefaultQuicTlsSessionBase.CaptureVerdictContext(
  const AEvent: ICertificateReceivedEvent);
begin
  FValidatedPath := AEvent.ValidatedPath;
  FHostName := AEvent.HostName;
  case AEvent.RevocationPosture of
    TRevocationPosture.Hard:
      FPosture := TQuicRevocationPosture.Hard;
    TRevocationPosture.Off:
      FPosture := TQuicRevocationPosture.Off;
  else
    FPosture := TQuicRevocationPosture.Soft;
  end;
end;

procedure TDefaultQuicTlsSessionBase.CollectEvents;
var
  LEvent: ITlsEvent;
  LCertificate: ICertificateReceivedEvent;
begin
  while FEngine.NextEvent(LEvent) do
    case LEvent.Kind of
      TTlsEventKind.CertificateReceived:
        if Supports(LEvent, ICertificateReceivedEvent, LCertificate) then
        begin
          CaptureVerdictContext(LCertificate);
          Post(TQuicTlsEventKind.PeerCertificateReceived);
        end;
      TTlsEventKind.SessionTicketReceived:
        Post(TQuicTlsEventKind.SessionTicketReceived);
      TTlsEventKind.EarlyDataAccepted:
        Post(TQuicTlsEventKind.EarlyDataAccepted);
      TTlsEventKind.EarlyDataRejected:
        Post(TQuicTlsEventKind.EarlyDataRejected);
    end;
  // ClientHelloReceived is answered by AwaitingClientHello; the other kinds need records
end;

procedure TDefaultQuicTlsSessionBase.Start;
begin
  FEngine.StartHandshake;
  CollectEvents;
end;

function TDefaultQuicTlsSessionBase.ProvideData(ALevel: TQuicEncryptionLevel;
  const AData: TBytes; AOffset, ALength: Int32): TQuicTlsStatus;
begin
  if (AOffset < 0) or (ALength < 0) or (Int64(AOffset) + ALength > System.Length(AData)) then
    raise EQuicArgumentException.CreateRes(@SSpanOutOfRange);
  case FEngine.ProvideHandshakeData(EpochOf(ALevel), AData, AOffset, ALength) of
    TTlsOutcome.Advanced:
      Result := TQuicTlsStatus.Progress;
    TTlsOutcome.NeedMoreInput:
      Result := TQuicTlsStatus.NeedMoreData;
  else
    Result := TQuicTlsStatus.Failed;
  end;
  CollectEvents;
end;

function TDefaultQuicTlsSessionBase.TryNextOutput(out AOutput: TQuicTlsOutput): Boolean;
var
  LOutput: TTls13HandshakeOutput;
begin
  AOutput := Default(TQuicTlsOutput);
  Result := FEngine.NextOutput(LOutput);
  if not Result then
    Exit;
  AOutput.Level := LevelOf(LOutput.Level);
  case LOutput.Kind of
    TTls13HandshakeOutputKind.HandshakeData:
      begin
        AOutput.Kind := TQuicTlsOutputKind.HandshakeData;
        AOutput.Data := LOutput.Data;
      end;
    TTls13HandshakeOutputKind.ReadSecret,
    TTls13HandshakeOutputKind.WriteSecret:
      begin
        if LOutput.Kind = TTls13HandshakeOutputKind.ReadSecret then
          AOutput.Kind := TQuicTlsOutputKind.ReadSecret
        else
        begin
          AOutput.Kind := TQuicTlsOutputKind.WriteSecret;
          FEarlyKeysWritten := FEarlyKeysWritten or
            (LOutput.Level = TTlsEpoch.EarlyData);
        end;
        // by reference: the crypto provider reads the same buffer
        AOutput.Secret := TDefaultQuicCryptoProvider.WrapSecret(LOutput.Secret.Secret);
        AOutput.CipherSuite := LOutput.Secret.CipherSuite;
      end;
  else
    begin
      AOutput.Kind := TQuicTlsOutputKind.HandshakeComplete;
      FComplete := True;
    end;
  end;
end;

function TDefaultQuicTlsSessionBase.TryNextEvent(out AKind: TQuicTlsEventKind): Boolean;
var
  LI: Int32;
begin
  AKind := Low(TQuicTlsEventKind);
  Result := System.Length(FEvents) > 0;
  if not Result then
    Exit;
  AKind := FEvents[0];
  for LI := 1 to System.Length(FEvents) - 1 do
    FEvents[LI - 1] := FEvents[LI];
  SetLength(FEvents, System.Length(FEvents) - 1);
end;

function TDefaultQuicTlsSessionBase.ReadLevel: TQuicEncryptionLevel;
begin
  Result := LevelOf(FEngine.ReadLevel);
end;

function TDefaultQuicTlsSessionBase.IsHandshakeComplete: Boolean;
begin
  Result := FComplete;
end;

function TDefaultQuicTlsSessionBase.TryGetPeerTransportParameters(out ABody: TBytes): Boolean;
begin
  ABody := nil;
  Result := (FHostResults <> nil) and
    FHostResults.TryGetPeerExtension(TransportParametersExtension, ABody);
end;

function TDefaultQuicTlsSessionBase.NegotiatedApplicationProtocol: TBytes;
var
  LInfo: TTlsConnectionInfo;
begin
  LInfo := FEngine.ConnectionInfo;
  Result := LInfo.AlpnProtocol;
end;

function TDefaultQuicTlsSessionBase.IsResumed: Boolean;
var
  LInfo: TTlsConnectionInfo;
begin
  LInfo := FEngine.ConnectionInfo;
  Result := LInfo.Resumed;
end;

function TDefaultQuicTlsSessionBase.Failure: TQuicTlsFailure;
var
  LError: TTlsError;
begin
  LError := FEngine.LastError;
  Result.Alert := 0;
  Result.Reason := LError.Message;
  // a cause marks a violation whatever alert goes with it (RFC 9001 4.1.3, 4.4)
  if LError.Cause <> TTlsErrorCause.Unspecified then
    Result.Kind := TQuicTlsFailureKind.ProtocolViolation
  else
    case LError.Origin of
      TTlsErrorOrigin.Local:
        begin
          Result.Kind := TQuicTlsFailureKind.Alert;
          Result.Alert := LError.AlertByte;
        end;
      // a legacy_session_id (RFC 9001 8.4) or a ticket's early_data value (RFC 9001 4.6.1)
      TTlsErrorOrigin.LocalWithoutAlert:
        Result.Kind := TQuicTlsFailureKind.ProtocolViolation;
      TTlsErrorOrigin.Transport,
      TTlsErrorOrigin.Peer:
        Result.Kind := TQuicTlsFailureKind.Internal;
    else
      Result.Kind := TQuicTlsFailureKind.None;
    end;
end;

function TDefaultQuicTlsSessionBase.PeerCertificates: TArray<TBytes>;
var
  LInfo: TTlsConnectionInfo;
begin
  LInfo := FEngine.ConnectionInfo;
  Result := LInfo.PeerCertificates;
end;

function TDefaultQuicTlsSessionBase.PeerOcspStaple: TBytes;
var
  LInfo: TTlsConnectionInfo;
begin
  LInfo := FEngine.ConnectionInfo;
  Result := LInfo.PeerOcspStaple;
end;

procedure TDefaultQuicTlsSessionBase.Abort(const AReason: string);
begin
  FEngine.LatchTransportFailure(AReason);
end;

function TDefaultQuicTlsSessionBase.Awaiting: Boolean;
begin
  // a session ended while parked awaits nothing
  Result := FEngine.AwaitingCertificateVerdict and (not FEngine.IsTerminal);
end;

function TDefaultQuicTlsSessionBase.ValidatedPath: TArray<TBytes>;
begin
  Result := FValidatedPath;
end;

function TDefaultQuicTlsSessionBase.RevocationPosture: TQuicRevocationPosture;
begin
  Result := FPosture;
end;

function TDefaultQuicTlsSessionBase.DeadlineMs: UInt64;
begin
  Result := FDeadlineMs;
end;

function TDefaultQuicTlsSessionBase.HostName: string;
begin
  Result := FHostName;
end;

procedure TDefaultQuicTlsSessionBase.Accept;
begin
  FEngine.SetCertificateVerdict(True, TTlsAlertDescription.BadCertificate);
  CollectEvents;
end;

procedure TDefaultQuicTlsSessionBase.Reject(AAlert: Byte);
var
  LDescription: TTlsAlertDescription;
begin
  if not TTlsAlertDescription.TryFromByte(AAlert, LDescription) then
    LDescription := TTlsAlertDescription.BadCertificate;
  FEngine.SetCertificateVerdict(False, LDescription);
  CollectEvents;
end;

{ TDefaultQuicTlsClientSession }

function TDefaultQuicTlsClientSession.OfferedResumptionData: TBytes;
var
  LData: ITlsSessionApplicationData;
begin
  Result := nil;
  if Supports(Engine, ITlsSessionApplicationData, LData) then
    Result := LData.OfferedSessionApplicationData;
end;

procedure TDefaultQuicTlsClientSession.SetResumptionData(const AData: TBytes);
var
  LData: ITlsSessionApplicationData;
begin
  if Supports(Engine, ITlsSessionApplicationData, LData) then
    LData.SetSessionApplicationData(AData);
end;

function TDefaultQuicTlsClientSession.IsEarlyDataOffered: Boolean;
begin
  Result := EarlyKeysWritten;
end;

procedure TDefaultQuicTlsClientSession.SetNegotiatedVersion(AVersion: UInt32);
var
  LPartition: ITlsResumptionPartition;
begin
  if Supports(Engine, ITlsResumptionPartition, LPartition) then
    LPartition.SetResumptionPartition(VersionScope(AVersion));
end;

{ TDefaultQuicTlsServerSession }

function TDefaultQuicTlsServerSession.AwaitingClientHello: Boolean;
begin
  Result := Engine.AwaitingClientHello;
end;

function TDefaultQuicTlsServerSession.ServerName: string;
begin
  if Engine.AwaitingClientHello then
    Result := Engine.OfferedServerName
  else
    Result := FServerName;
end;

procedure TDefaultQuicTlsServerSession.ContinueAfterClientHello(ANegotiatedVersion: UInt32;
  const ALocalTransportParameters: TBytes);
var
  LReply: TTlsHostExtensionReply;
begin
  if Engine.AwaitingClientHello then
    FServerName := Engine.OfferedServerName;
  LReply.ExtensionType := TransportParametersExtension;
  LReply.Body := ALocalTransportParameters;
  try
    Engine.ContinueAfterClientHello(TArray<TTlsHostExtensionReply>.Create(LReply),
      VersionScope(ANegotiatedVersion));
  except
    on E: EArgumentTlsLibException do
      raise EQuicArgumentException.Create(E.Message);
  end;
  CollectEvents;
end;

{ TDefaultQuicTlsClientFactory }

constructor TDefaultQuicTlsClientFactory.Create(const AConfig: ITlsClientConfig);
var
  LProbe: ITls13HandshakeEngine;
begin
  inherited Create;
  if AConfig = nil then
    raise EQuicArgumentException.CreateRes(@SNilConfig);
  FConfig := AConfig;
  // refuse here rather than at the first connection; an engine runs no I/O until started
  LProbe := NewEngine(TQuicVersions.V1, ProbeServerName, nil);
end;

function TDefaultQuicTlsClientFactory.NewEngine(AVersion: UInt32; const AServerName: string;
  const ALocalTransportParameters: TBytes): ITls13HandshakeEngine;
var
  LExtension: ITlsHostExtension;
begin
  try
    LExtension := TTlsHostExtensions.Make(TransportParametersExtension,
      [TTlsExtensionContextKind.ClientHello], ALocalTransportParameters,
      [TTlsExtensionContextKind.EncryptedExtensions]);
    Result := TTlsEngineFactory.CreateTls13HandshakeClientEngine(FConfig, AServerName,
      TArray<ITlsHostExtension>.Create(LExtension), TicketEarlyDataSentinel,
      TDefaultQuicTlsSessionBase.VersionScope(AVersion));
  except
    on E: EArgumentTlsLibException do
      raise EQuicArgumentException.Create(E.Message);
  end;
end;

function TDefaultQuicTlsClientFactory.CreateSession(AOriginalVersion: UInt32;
  const AServerName: string; const ALocalTransportParameters: TBytes): IQuicTlsClientSession;
var
  LEngine: ITls13HandshakeEngine;
  LVerdict: TAsyncCertificateVerdict;
begin
  LEngine := NewEngine(AOriginalVersion, AServerName, ALocalTransportParameters);
  LVerdict := FConfig.AsyncCertificateVerdict;
  Result := TDefaultQuicTlsClientSession.Create(LEngine, LVerdict.DeadlineMs)
    as IQuicTlsClientSession;
end;

{ TDefaultQuicTlsServerFactory }

constructor TDefaultQuicTlsServerFactory.Create(const AConfig: ITlsServerConfig);
var
  LContext: TBytes;
  LProbe: ITls13HandshakeEngine;
begin
  inherited Create;
  if AConfig = nil then
    raise EQuicArgumentException.CreateRes(@SNilConfig);
  FConfig := AConfig;
  LContext := nil;
  SetLength(LContext, ProbeContextLength);
  LProbe := NewEngine(LContext);
end;

function TDefaultQuicTlsServerFactory.NewEngine(
  const AEarlyDataContext: TBytes): ITls13HandshakeEngine;
var
  LExtension: ITlsHostExtension;
  LLimit: UInt32;
begin
  LLimit := 0;
  if System.Length(AEarlyDataContext) > 0 then
    LLimit := TicketEarlyDataSentinel;
  try
    // the body is a placeholder: a pausing engine sends only the reply given at the pause
    LExtension := TTlsHostExtensions.Make(TransportParametersExtension,
      [TTlsExtensionContextKind.EncryptedExtensions], nil,
      [TTlsExtensionContextKind.ClientHello]);
    Result := TTlsEngineFactory.CreateTls13HandshakeServerEngine(FConfig,
      TArray<ITlsHostExtension>.Create(LExtension), LLimit, AEarlyDataContext, nil, True);
  except
    on E: EArgumentTlsLibException do
      raise EQuicArgumentException.Create(E.Message);
  end;
end;

function TDefaultQuicTlsServerFactory.CreateSession(
  const AEarlyDataContext: TBytes): IQuicTlsServerSession;
var
  LEngine: ITls13HandshakeEngine;
  LVerdict: TAsyncCertificateVerdict;
begin
  LEngine := NewEngine(AEarlyDataContext);
  LVerdict := FConfig.AsyncCertificateVerdict;
  Result := TDefaultQuicTlsServerSession.Create(LEngine, LVerdict.DeadlineMs)
    as IQuicTlsServerSession;
end;

end.
