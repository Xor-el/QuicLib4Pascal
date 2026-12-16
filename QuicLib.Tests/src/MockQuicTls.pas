{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit MockQuicTls;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}
{$SCOPEDENUMS ON}

uses
  SysUtils,
  Generics.Collections,
  QlpQuicExceptions,
  QlpBinaryPrimitives,
  QlpIQuicSecretBuffer,
  QlpQuicSecretBuffer,
  QlpQuicTlsTypes,
  QlpIQuicTls,
  QlpQuicCommonTypes,
  QlpQuicTransportParameters;

type
  /// <summary>What a client session was told of the server's transport parameters, for a test
  /// to read.</summary>
  TMockParameterLog = class(TObject)
  public
  var
    ServerParameters: TBytes;
  end;

  /// <summary>How a null TLS session misbehaves or parks; the defaults do neither.</summary>
  TMockQuicTlsOptions = record
    /// <summary>Told the server's parameters by a client; nil to keep none.</summary>
    Log: TMockParameterLog;
    /// <summary>Park for a peer verdict: a client on the server's Finished, a server on the
    /// client's.</summary>
    Park: Boolean;
    /// <summary>The configured verdict deadline in milliseconds.</summary>
    VerdictDeadlineMs: UInt64;
    /// <summary>Negotiate no application protocol.</summary>
    NoAlpn: Boolean;
    /// <summary>Send no transport parameters.</summary>
    OmitParameters: Boolean;
    /// <summary>When set, sent in place of the transport parameters given.</summary>
    Parameters: TBytes;
    /// <summary>When above zero, a server fails the continue with this alert.</summary>
    FailAtContinue: Byte;
    /// <summary>The bytes a server adds to its flight, as a certificate chain would.</summary>
    CertificatePadding: Int32;
    /// <summary>When above zero, a server's version_information claims this Chosen
    /// Version.</summary>
    ChosenVersion: UInt32;
    /// <summary>Replace a server's Available Versions with AvailableVersions, which may be
    /// empty.</summary>
    ReplaceAvailable: Boolean;
    AvailableVersions: TArray<UInt32>;
    /// <summary>A server sends a ticket after the handshake.</summary>
    IssueTickets: Boolean;
    /// <summary>A client holding a ticket that allows it offers 0-RTT.</summary>
    OfferEarlyData: Boolean;
    /// <summary>A server accepts 0-RTT whatever the early-data context.</summary>
    AnyEarlyDataContext: Boolean;
    /// <summary>A server rejects 0-RTT.</summary>
    RejectEarlyData: Boolean;
    /// <summary>The bytes a side sends before its ClientHello or ServerHello, as a large key
    /// share would.</summary>
    HelloPadding: Int32;
    /// <summary>A client names the server in a ServerNameOffer before its
    /// ClientHello.</summary>
    OfferServerName: Boolean;
  end;

  /// <summary>
  /// Null TLS for state-machine tests: the handshake's shape without cryptography. Messages are
  /// a type byte, a two-byte length and a body: ClientHello (the client's transport
  /// parameters), ServerHello, EncryptedExtensions (the server's) and Finished, with a
  /// Certificate when the server pads its flight. Secrets depend only on the level and the
  /// direction, so the two sides agree. A ticket is the server's early-data context; a client
  /// that offers 0-RTT names it in an EarlyOffer before its ClientHello, and a server that
  /// accepts says so in EarlyAccept.
  /// </summary>
  TMockQuicTlsSessionBase = class abstract(TInterfacedObject, IQuicTlsSession,
    IQuicTlsPeerVerdict)
  strict private
  var
    FOutputs: TList<TQuicTlsOutput>;
    FPending: TBytes;
    FReadLevel: TQuicEncryptionLevel;
    FFailure: TQuicTlsFailure;
    FComplete: Boolean;
  strict protected
  var
    FOptions: TMockQuicTlsOptions;
    FEvents: TList<TQuicTlsEventKind>;
    FLocalParameters: TBytes;
    FPeerParameters: TBytes;
    FHasPeerParameters: Boolean;
    FAwaitingVerdict: Boolean;
    FPeerCertificates: TArray<TBytes>;
    procedure Emit(AKind: TQuicTlsOutputKind; ALevel: TQuicEncryptionLevel;
      const AData: TBytes);
    procedure EmitMessage(ALevel: TQuicEncryptionLevel; AType: Byte; const ABody: TBytes);
    procedure EmitSecret(AKind: TQuicTlsOutputKind; ALevel: TQuicEncryptionLevel;
      AClientWrites: Boolean);
    procedure Fail(AKind: TQuicTlsFailureKind; AAlert: Byte; const AReason: string);
    procedure Handle(AType: Byte; const ABody: TBytes); virtual; abstract;
    procedure Resume; virtual;
    property Level: TQuicEncryptionLevel read FReadLevel write FReadLevel;
  public
  const
    ClientHello = 1;
    ServerHello = 2;
    NewSessionTicket = 4;
    EarlyOffer = 41;
    EarlyAccept = 42;
    ServerNameOffer = 43;
    Padding = 21;
    EncryptedExtensions = 8;
    Certificate = 11;
    Finished = 20;
    CipherSuite = UInt16($1301);

    constructor Create;
    destructor Destroy; override;

    procedure Start; virtual;
    function ProvideData(ALevel: TQuicEncryptionLevel; const AData: TBytes;
      AOffset, ALength: Int32): TQuicTlsStatus;
    function TryNextOutput(out AOutput: TQuicTlsOutput): Boolean;
    function TryNextEvent(out AKind: TQuicTlsEventKind): Boolean;
    function ReadLevel: TQuicEncryptionLevel;
    function IsHandshakeComplete: Boolean;
    function TryGetPeerTransportParameters(out ABody: TBytes): Boolean;
    function NegotiatedApplicationProtocol: TBytes;
    function IsResumed: Boolean; virtual;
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

  /// <summary>The ticket a client factory holds between sessions.</summary>
  TMockQuicTlsTicket = class(TObject)
  public
  var
    Held: Boolean;
    Context, ResumptionData: TBytes;
  end;

  TMockQuicTlsClientSession = class(TMockQuicTlsSessionBase, IQuicTlsClientSession)
  strict private
  var
    FTicket: TMockQuicTlsTicket;
    FTicketOwner: IInterface;
    FOffered, FAccepted: Boolean;
    FResumptionData, FOfferedData: TBytes;
    FServerName: string;
  strict protected
    procedure Handle(AType: Byte; const ABody: TBytes); override;
    procedure Resume; override;
  public
    constructor Create(const ALocalTransportParameters: TBytes; APark: Boolean); overload;
    constructor Create(const ALocalTransportParameters: TBytes;
      const AOptions: TMockQuicTlsOptions); overload;
    /// <summary>Takes tickets to and from ATicket, which AOwner keeps alive.</summary>
    procedure UseTicket(ATicket: TMockQuicTlsTicket; const AOwner: IInterface);
    /// <summary>Sends AName in a ServerNameOffer before the ClientHello.</summary>
    procedure OfferServerName(const AName: string);
    procedure Start; override;
    function IsResumed: Boolean; override;
    function OfferedResumptionData: TBytes;
    procedure SetResumptionData(const AData: TBytes);
    function IsEarlyDataOffered: Boolean;
    procedure SetNegotiatedVersion(AVersion: UInt32);
  end;

  TMockQuicTlsServerSession = class(TMockQuicTlsSessionBase, IQuicTlsServerSession)
  strict private
  var
    FParked, FOffered, FAccepted: Boolean;
    FContext, FOfferedContext: TBytes;
    FOfferedName: string;
  strict protected
    procedure Handle(AType: Byte; const ABody: TBytes); override;
    procedure Resume; override;
  public
    constructor Create; overload;
    constructor Create(const AOptions: TMockQuicTlsOptions); overload;
    constructor Create(const AOptions: TMockQuicTlsOptions;
      const AEarlyDataContext: TBytes); overload;
    function IsResumed: Boolean; override;
    function AwaitingClientHello: Boolean;
    function ServerName: string;
    procedure ContinueAfterClientHello(ANegotiatedVersion: UInt32;
      const ALocalTransportParameters: TBytes);
  end;

  /// <summary>Makes null TLS client sessions.</summary>
  TMockQuicTlsClientFactory = class(TInterfacedObject, IQuicTlsClientFactory)
  strict private
  var
    FTicket: TMockQuicTlsTicket;
  public
    constructor Create;
    destructor Destroy; override;
  public
  var
    /// <summary>Given to every session made from now on.</summary>
    Options: TMockQuicTlsOptions;
    /// <summary>The sessions made, and the original version and transport parameters of the
    /// last.</summary>
    Sessions: Int32;
    LastVersion: UInt32;
    LastParameters: TBytes;
    function CreateSession(AOriginalVersion: UInt32; const AServerName: string;
      const ALocalTransportParameters: TBytes): IQuicTlsClientSession;
  end;

  TMockQuicTlsServerFactory = class(TInterfacedObject, IQuicTlsServerFactory)
  public
  var
    Options: TMockQuicTlsOptions;
    function CreateSession(const AEarlyDataContext: TBytes): IQuicTlsServerSession;
  end;

implementation

{ TMockQuicTlsSessionBase }

constructor TMockQuicTlsSessionBase.Create;
begin
  inherited Create;
  FOutputs := TList<TQuicTlsOutput>.Create;
  FEvents := TList<TQuicTlsEventKind>.Create;
  FReadLevel := TQuicEncryptionLevel.Initial;
end;

destructor TMockQuicTlsSessionBase.Destroy;
begin
  FEvents.Free;
  FOutputs.Free;
  inherited Destroy;
end;

procedure TMockQuicTlsSessionBase.Emit(AKind: TQuicTlsOutputKind;
  ALevel: TQuicEncryptionLevel; const AData: TBytes);
var
  LOutput: TQuicTlsOutput;
begin
  LOutput := Default(TQuicTlsOutput);
  LOutput.Kind := AKind;
  LOutput.Level := ALevel;
  LOutput.Data := AData;
  FOutputs.Add(LOutput);
end;

procedure TMockQuicTlsSessionBase.EmitMessage(ALevel: TQuicEncryptionLevel; AType: Byte;
  const ABody: TBytes);
var
  LMessage: TBytes;
begin
  LMessage := nil;
  SetLength(LMessage, 3 + System.Length(ABody));
  LMessage[0] := AType;
  TBinaryPrimitives.WriteUInt16BigEndian(LMessage, 1, System.Length(ABody));
  if System.Length(ABody) > 0 then
    Move(ABody[0], LMessage[3], System.Length(ABody));
  Emit(TQuicTlsOutputKind.HandshakeData, ALevel, LMessage);
end;

procedure TMockQuicTlsSessionBase.EmitSecret(AKind: TQuicTlsOutputKind;
  ALevel: TQuicEncryptionLevel; AClientWrites: Boolean);
var
  LOutput: TQuicTlsOutput;
  LBytes: TBytes;
begin
  LBytes := nil;
  SetLength(LBytes, 32);
  FillChar(LBytes[0], 32, 16 * Ord(ALevel) + Ord(AClientWrites));
  LOutput := Default(TQuicTlsOutput);
  LOutput.Kind := AKind;
  LOutput.Level := ALevel;
  LOutput.Secret := TQuicSecretBuffer.From(LBytes);
  LOutput.CipherSuite := CipherSuite;
  FOutputs.Add(LOutput);
end;

procedure TMockQuicTlsSessionBase.Fail(AKind: TQuicTlsFailureKind; AAlert: Byte;
  const AReason: string);
begin
  FFailure.Kind := AKind;
  FFailure.Alert := AAlert;
  FFailure.Reason := AReason;
  FAwaitingVerdict := False;
end;

procedure TMockQuicTlsSessionBase.Resume;
begin
end;

procedure TMockQuicTlsSessionBase.Start;
begin
end;

function TMockQuicTlsSessionBase.ProvideData(ALevel: TQuicEncryptionLevel;
  const AData: TBytes; AOffset, ALength: Int32): TQuicTlsStatus;
var
  LLength, LHeld: Int32;
  LBody: TBytes;
  LType: Byte;
  LBefore: TQuicEncryptionLevel;
begin
  if FFailure.Kind <> TQuicTlsFailureKind.None then
    Exit(TQuicTlsStatus.Failed);
  if ALevel <> FReadLevel then
  begin
    Fail(TQuicTlsFailureKind.Alert, 10, 'data at another level');
    Exit(TQuicTlsStatus.Failed);
  end;
  LHeld := System.Length(FPending);
  SetLength(FPending, LHeld + ALength);
  if ALength > 0 then
    Move(AData[AOffset], FPending[LHeld], ALength);
  Result := TQuicTlsStatus.NeedMoreData;
  while System.Length(FPending) >= 3 do
  begin
    LLength := TBinaryPrimitives.ReadUInt16BigEndian(FPending, 1);
    if System.Length(FPending) < 3 + LLength then
      Break;
    LType := FPending[0];
    LBody := Copy(FPending, 3, LLength);
    FPending := Copy(FPending, 3 + LLength, MaxInt);
    LBefore := FReadLevel;
    Handle(LType, LBody);
    if FFailure.Kind <> TQuicTlsFailureKind.None then
      Exit(TQuicTlsStatus.Failed);
    Result := TQuicTlsStatus.Progress;
    // what follows a change of read level was sent at the old one
    if (FReadLevel <> LBefore) and (System.Length(FPending) > 0) then
    begin
      Fail(TQuicTlsFailureKind.ProtocolViolation, 0, 'data behind a key change');
      Exit(TQuicTlsStatus.Failed);
    end;
  end;
end;

function TMockQuicTlsSessionBase.TryNextOutput(out AOutput: TQuicTlsOutput): Boolean;
begin
  AOutput := Default(TQuicTlsOutput);
  Result := FOutputs.Count > 0;
  if not Result then
    Exit;
  AOutput := FOutputs[0];
  FOutputs.Delete(0);
  if AOutput.Kind = TQuicTlsOutputKind.HandshakeComplete then
    FComplete := True;
end;

function TMockQuicTlsSessionBase.TryNextEvent(out AKind: TQuicTlsEventKind): Boolean;
begin
  AKind := Low(TQuicTlsEventKind);
  Result := FEvents.Count > 0;
  if not Result then
    Exit;
  AKind := FEvents[0];
  FEvents.Delete(0);
end;

function TMockQuicTlsSessionBase.ReadLevel: TQuicEncryptionLevel;
begin
  Result := FReadLevel;
end;

function TMockQuicTlsSessionBase.IsHandshakeComplete: Boolean;
begin
  Result := FComplete;
end;

function TMockQuicTlsSessionBase.TryGetPeerTransportParameters(out ABody: TBytes): Boolean;
begin
  ABody := Copy(FPeerParameters);
  Result := FHasPeerParameters;
end;

function TMockQuicTlsSessionBase.NegotiatedApplicationProtocol: TBytes;
begin
  Result := nil;
  // "mock"
  if not FOptions.NoAlpn then
    Result := TBytes.Create($6D, $6F, $63, $6B);
end;

function TMockQuicTlsSessionBase.IsResumed: Boolean;
begin
  Result := False;
end;

function TMockQuicTlsSessionBase.Failure: TQuicTlsFailure;
begin
  Result := FFailure;
end;

function TMockQuicTlsSessionBase.PeerCertificates: TArray<TBytes>;
begin
  Result := FPeerCertificates;
end;

function TMockQuicTlsSessionBase.PeerOcspStaple: TBytes;
begin
  Result := nil;
end;

procedure TMockQuicTlsSessionBase.Abort(const AReason: string);
begin
  FOutputs.Clear;
  Fail(TQuicTlsFailureKind.Internal, 0, AReason);
end;

function TMockQuicTlsSessionBase.Awaiting: Boolean;
begin
  Result := FAwaitingVerdict;
end;

function TMockQuicTlsSessionBase.ValidatedPath: TArray<TBytes>;
begin
  Result := FPeerCertificates;
end;

function TMockQuicTlsSessionBase.RevocationPosture: TQuicRevocationPosture;
begin
  Result := TQuicRevocationPosture.Soft;
end;

function TMockQuicTlsSessionBase.DeadlineMs: UInt64;
begin
  Result := FOptions.VerdictDeadlineMs;
end;

function TMockQuicTlsSessionBase.HostName: string;
begin
  Result := '';
end;

procedure TMockQuicTlsSessionBase.Accept;
begin
  if not FAwaitingVerdict then
    Exit;
  FAwaitingVerdict := False;
  Resume;
end;

procedure TMockQuicTlsSessionBase.Reject(AAlert: Byte);
begin
  if not FAwaitingVerdict then
    Exit;
  FAwaitingVerdict := False;
  Fail(TQuicTlsFailureKind.Alert, AAlert, 'the verdict');
end;

{ TMockQuicTlsClientSession }

constructor TMockQuicTlsClientSession.Create(const ALocalTransportParameters: TBytes;
  APark: Boolean);
begin
  inherited Create;
  FLocalParameters := Copy(ALocalTransportParameters);
  FOptions.Park := APark;
end;

constructor TMockQuicTlsClientSession.Create(const ALocalTransportParameters: TBytes;
  const AOptions: TMockQuicTlsOptions);
begin
  inherited Create;
  FLocalParameters := Copy(ALocalTransportParameters);
  FOptions := AOptions;
  if AOptions.Parameters <> nil then
    FLocalParameters := Copy(AOptions.Parameters);
  if AOptions.OmitParameters then
    FLocalParameters := nil;
end;

procedure TMockQuicTlsClientSession.UseTicket(ATicket: TMockQuicTlsTicket;
  const AOwner: IInterface);
begin
  FTicket := ATicket;
  FTicketOwner := AOwner;
end;

procedure TMockQuicTlsClientSession.OfferServerName(const AName: string);
begin
  FServerName := AName;
end;

procedure TMockQuicTlsClientSession.Start;
var
  LPadding: TBytes;
begin
  FOffered := FOptions.OfferEarlyData and (FTicket <> nil) and FTicket.Held and
    (System.Length(FTicket.Context) > 0);
  if FOffered then
  begin
    FOfferedData := Copy(FTicket.ResumptionData);
    EmitMessage(TQuicEncryptionLevel.Initial, EarlyOffer, FTicket.Context);
  end;
  if FOptions.HelloPadding > 0 then
  begin
    LPadding := nil;
    SetLength(LPadding, FOptions.HelloPadding);
    EmitMessage(TQuicEncryptionLevel.Initial, Padding, LPadding);
  end;
  if FServerName <> '' then
    EmitMessage(TQuicEncryptionLevel.Initial, ServerNameOffer,
      TEncoding.UTF8.GetBytes(FServerName));
  EmitMessage(TQuicEncryptionLevel.Initial, ClientHello, FLocalParameters);
  if FOffered then
    EmitSecret(TQuicTlsOutputKind.WriteSecret, TQuicEncryptionLevel.EarlyData, True);
end;

function TMockQuicTlsClientSession.IsResumed: Boolean;
begin
  Result := FAccepted;
end;

procedure TMockQuicTlsClientSession.Handle(AType: Byte; const ABody: TBytes);
begin
  if (AType = Padding) and (Level = TQuicEncryptionLevel.Initial) then
    Exit;
  if (AType = ServerHello) and (Level = TQuicEncryptionLevel.Initial) then
  begin
    Level := TQuicEncryptionLevel.Handshake;
    EmitSecret(TQuicTlsOutputKind.ReadSecret, TQuicEncryptionLevel.Handshake, False);
    EmitSecret(TQuicTlsOutputKind.WriteSecret, TQuicEncryptionLevel.Handshake, True);
  end
  else if (AType = EarlyAccept) and (Level = TQuicEncryptionLevel.Handshake) then
    FAccepted := True
  else if (AType = EncryptedExtensions) and (Level = TQuicEncryptionLevel.Handshake) then
  begin
    FPeerParameters := ABody;
    FHasPeerParameters := True;
    if FOptions.Log <> nil then
      FOptions.Log.ServerParameters := System.Copy(ABody);
    if FOffered then
      if FAccepted then
        FEvents.Add(TQuicTlsEventKind.EarlyDataAccepted)
      else
        FEvents.Add(TQuicTlsEventKind.EarlyDataRejected);
  end
  else if (AType = NewSessionTicket) and (Level = TQuicEncryptionLevel.Application) then
  begin
    if FTicket <> nil then
    begin
      FTicket.Held := True;
      FTicket.Context := Copy(ABody);
      FTicket.ResumptionData := Copy(FResumptionData);
    end;
    FEvents.Add(TQuicTlsEventKind.SessionTicketReceived);
  end
  else if (AType = Certificate) and (Level = TQuicEncryptionLevel.Handshake) then
  begin
    // padding only
  end
  else if (AType = Finished) and (Level = TQuicEncryptionLevel.Handshake) then
  begin
    FPeerCertificates := TArray<TBytes>.Create(TBytes.Create($30));
    if FOptions.Park then
    begin
      FAwaitingVerdict := True;
      FEvents.Add(TQuicTlsEventKind.PeerCertificateReceived);
    end
    else
      Resume;
  end
  else
    Fail(TQuicTlsFailureKind.Alert, 10, 'unexpected message');
end;

procedure TMockQuicTlsClientSession.Resume;
begin
  Level := TQuicEncryptionLevel.Application;
  EmitSecret(TQuicTlsOutputKind.ReadSecret, TQuicEncryptionLevel.Application, False);
  EmitMessage(TQuicEncryptionLevel.Handshake, Finished, nil);
  EmitSecret(TQuicTlsOutputKind.WriteSecret, TQuicEncryptionLevel.Application, True);
  Emit(TQuicTlsOutputKind.HandshakeComplete, TQuicEncryptionLevel.Application, nil);
end;

function TMockQuicTlsClientSession.OfferedResumptionData: TBytes;
begin
  Result := Copy(FOfferedData);
end;

procedure TMockQuicTlsClientSession.SetResumptionData(const AData: TBytes);
begin
  FResumptionData := Copy(AData);
end;

function TMockQuicTlsClientSession.IsEarlyDataOffered: Boolean;
begin
  Result := FOffered;
end;

procedure TMockQuicTlsClientSession.SetNegotiatedVersion(AVersion: UInt32);
begin
end;

{ TMockQuicTlsServerSession }

constructor TMockQuicTlsServerSession.Create;
begin
  inherited Create;
end;

constructor TMockQuicTlsServerSession.Create(const AOptions: TMockQuicTlsOptions);
begin
  inherited Create;
  FOptions := AOptions;
end;

constructor TMockQuicTlsServerSession.Create(const AOptions: TMockQuicTlsOptions;
  const AEarlyDataContext: TBytes);
begin
  Create(AOptions);
  FContext := Copy(AEarlyDataContext);
end;

function TMockQuicTlsServerSession.IsResumed: Boolean;
begin
  Result := FAccepted;
end;

procedure TMockQuicTlsServerSession.Handle(AType: Byte; const ABody: TBytes);
begin
  if (AType = EarlyOffer) and (Level = TQuicEncryptionLevel.Initial) then
  begin
    FOffered := True;
    FOfferedContext := ABody;
  end
  else if (AType = ServerNameOffer) and (Level = TQuicEncryptionLevel.Initial) then
    FOfferedName := TEncoding.UTF8.GetString(ABody)
  else if (AType = Padding) and (Level = TQuicEncryptionLevel.Initial) then
  begin
    // nothing to read
  end
  else if (AType = ClientHello) and (Level = TQuicEncryptionLevel.Initial) and
    (not FHasPeerParameters) and (not FParked) then
  begin
    FPeerParameters := ABody;
    FHasPeerParameters := System.Length(ABody) > 0;
    FParked := True;
  end
  else if (AType = Finished) and (Level = TQuicEncryptionLevel.Handshake) then
  begin
    FPeerCertificates := TArray<TBytes>.Create(TBytes.Create($30));
    if FOptions.Park then
    begin
      FAwaitingVerdict := True;
      FEvents.Add(TQuicTlsEventKind.PeerCertificateReceived);
    end
    else
      Resume;
  end
  else
    Fail(TQuicTlsFailureKind.Alert, 10, 'unexpected message');
end;

procedure TMockQuicTlsServerSession.Resume;
begin
  Level := TQuicEncryptionLevel.Application;
  EmitSecret(TQuicTlsOutputKind.ReadSecret, TQuicEncryptionLevel.Application, True);
  Emit(TQuicTlsOutputKind.HandshakeComplete, TQuicEncryptionLevel.Application, nil);
  if FOptions.IssueTickets then
    EmitMessage(TQuicEncryptionLevel.Application, NewSessionTicket, FContext);
end;

function TMockQuicTlsServerSession.AwaitingClientHello: Boolean;
begin
  Result := FParked;
end;

function TMockQuicTlsServerSession.ServerName: string;
begin
  Result := FOfferedName;
end;

procedure TMockQuicTlsServerSession.ContinueAfterClientHello(ANegotiatedVersion: UInt32;
  const ALocalTransportParameters: TBytes);
var
  LParameters, LPadding: TBytes;
  LDecoded: TQuicTransportParameters;
  LError: UInt64;
begin
  if not FParked then
    Exit;
  FParked := False;
  if FOptions.FailAtContinue > 0 then
  begin
    Fail(TQuicTlsFailureKind.Alert, FOptions.FailAtContinue, 'the selection');
    Exit;
  end;
  LParameters := ALocalTransportParameters;
  if FOptions.Parameters <> nil then
    LParameters := FOptions.Parameters;
  if (FOptions.ChosenVersion <> 0) or FOptions.ReplaceAvailable then
  begin
    if not TQuicTransportParameters.TryDecode(LParameters, 0, System.Length(LParameters),
      TQuicSide.Server, LDecoded, LError) then
      raise EInvalidOpException.Create('the parameters do not decode');
    if FOptions.ChosenVersion <> 0 then
      LDecoded.VersionInformation.ChosenVersion := FOptions.ChosenVersion;
    if FOptions.ReplaceAvailable then
      LDecoded.VersionInformation.AvailableVersions := FOptions.AvailableVersions;
    LParameters := LDecoded.Encode(TQuicSide.Server);
  end;
  FAccepted := FOffered and (not FOptions.RejectEarlyData) and
    (System.Length(FContext) > 0) and (FOptions.AnyEarlyDataContext or
    ((System.Length(FContext) = System.Length(FOfferedContext)) and
    CompareMem(@FContext[0], @FOfferedContext[0], System.Length(FContext))));
  Level := TQuicEncryptionLevel.Handshake;
  if FOptions.HelloPadding > 0 then
  begin
    LPadding := nil;
    SetLength(LPadding, FOptions.HelloPadding);
    EmitMessage(TQuicEncryptionLevel.Initial, Padding, LPadding);
  end;
  EmitMessage(TQuicEncryptionLevel.Initial, ServerHello, nil);
  EmitSecret(TQuicTlsOutputKind.WriteSecret, TQuicEncryptionLevel.Handshake, False);
  EmitSecret(TQuicTlsOutputKind.ReadSecret, TQuicEncryptionLevel.Handshake, True);
  if FAccepted then
  begin
    EmitSecret(TQuicTlsOutputKind.ReadSecret, TQuicEncryptionLevel.EarlyData, True);
    EmitMessage(TQuicEncryptionLevel.Handshake, EarlyAccept, nil);
  end;
  if not FOptions.OmitParameters then
    EmitMessage(TQuicEncryptionLevel.Handshake, EncryptedExtensions, LParameters);
  if FOptions.CertificatePadding > 0 then
  begin
    LPadding := nil;
    SetLength(LPadding, FOptions.CertificatePadding);
    EmitMessage(TQuicEncryptionLevel.Handshake, Certificate, LPadding);
  end;
  EmitMessage(TQuicEncryptionLevel.Handshake, Finished, nil);
  EmitSecret(TQuicTlsOutputKind.WriteSecret, TQuicEncryptionLevel.Application, False);
end;

{ TMockQuicTlsClientFactory }

constructor TMockQuicTlsClientFactory.Create;
begin
  inherited Create;
  FTicket := TMockQuicTlsTicket.Create;
end;

destructor TMockQuicTlsClientFactory.Destroy;
begin
  FTicket.Free;
  inherited Destroy;
end;

function TMockQuicTlsClientFactory.CreateSession(AOriginalVersion: UInt32;
  const AServerName: string;
  const ALocalTransportParameters: TBytes): IQuicTlsClientSession;
var
  LSession: TMockQuicTlsClientSession;
begin
  Inc(Sessions);
  LastVersion := AOriginalVersion;
  LastParameters := Copy(ALocalTransportParameters);
  LSession := TMockQuicTlsClientSession.Create(ALocalTransportParameters, Options);
  if Options.OfferServerName then
    LSession.OfferServerName(AServerName);
  Result := LSession as IQuicTlsClientSession;
  LSession.UseTicket(FTicket, Self as IQuicTlsClientFactory);
end;

{ TMockQuicTlsServerFactory }

function TMockQuicTlsServerFactory.CreateSession(
  const AEarlyDataContext: TBytes): IQuicTlsServerSession;
begin
  Result := TMockQuicTlsServerSession.Create(Options, AEarlyDataContext)
    as IQuicTlsServerSession;
end;

end.
