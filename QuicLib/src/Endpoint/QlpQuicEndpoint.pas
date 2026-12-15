{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicEndpoint;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicTimeMath,
  QlpIQuicSecretBuffer,
  QlpQuicSecretBuffer,
  QlpQuicSecureMemory,
  QlpQuicConnectionHandle,
  QlpQuicTransportErrorCodes,
  QlpQuicWriter,
  QlpIQuicCryptoProvider,
  QlpPacketKeyDerivation,
  QlpRetryIntegrity,
  QlpQuicPacketHeader,
  QlpQuicRetryPacket,
  QlpQuicVersionNegotiationPacket,
  QlpQuicFrame,
  QlpPacketizer,
  QlpIQuicTraceSink,
  QlpIQuicWallClock,
  QlpIConnectionIdGenerator,
  QlpQuicTokenTypes,
  QlpITokenCodec,
  QlpTokenCodec,
  QlpITokenLog,
  QlpITokenStore,
  QlpStatelessReset,
  QlpConnectionIds,
  QlpConnectionPaths,
  QlpIQuicConfig,
  QlpQuicEndpointTypes,
  QlpIQuicIncoming,
  QlpIQuicConnection,
  QlpQuicConnection,
  QlpIQuicEndpoint,
  QlpQuicRouteMap,
  QlpArrayUtilities;

type
  /// <summary>
  /// Opens a QUIC endpoint without I/O, for one UDP socket: client only, or, given a server
  /// config, both roles, the server one reached with Supports as IQuicServerEndpoint. Hold it
  /// as IQuicEndpoint. Single-threaded.
  /// </summary>
  TQuicEndpoint = class sealed(TObject)
  public
    /// <summary>A client-only endpoint. Raises EQuicArgumentException for a nil config, or a
    /// connection ID generator whose IDs are not 1 to 20 bytes.</summary>
    class function Open(const AConfig: IQuicEndpointConfig): IQuicEndpoint; overload; static;
    /// <summary>An endpoint that takes connections, and may open them. Raises
    /// EQuicArgumentException as the other does, and for a nil server config.</summary>
    class function Open(const AConfig: IQuicEndpointConfig;
      const AServerConfig: IQuicServerConfig): IQuicEndpoint; overload; static;
  end;

implementation

type
  // one connection of the endpoint, as the endpoint knows it
  TConnectionMeta = class sealed(TObject)
  public
  type
    TIssued = record
      Sequence: UInt64;
      Cid: TBytes;
    end;
  var
    Handle: TQuicConnectionHandle;
    Issued: TArray<TIssued>;
    IssuedCount: Int32;
    NextSequence: UInt64;
    // the client's first Destination Connection ID, on a server
    InitialDcid: TBytes;
    // the addresses the peer's reset tokens of this connection apply to, one for each path
    ResetKeys: TArray<TBytes>;
    procedure Add(ASequence: UInt64; const ACid: TBytes);
  end;

  // a reset token of a connection, for the address of its bucket
  TResetEntry = record
    Meta: TConnectionMeta;
    Token: TBytes;
  end;

  // the connections whose reset tokens come from one address
  TResetBucket = class sealed(TObject)
  public
  var
    Entries: TArray<TResetEntry>;
    Count: Int32;
  end;

  THeldDatagram = record
    Data: TBytes;
    Info: TQuicDatagramInfo;
    ReceivedAt: TQuicInstant;
    FirstPacketVersion: UInt32;
    DcidOffset, DcidLength: Int32;
  end;

  TQuicEndpointState = class;

  // one undecided first Initial. Its host holds it; its endpoint lists it, without holding it,
  // while it is undecided, and it takes itself out of that list when its host releases it. That
  // release is a call on its endpoint (04, Incoming decisions)
  TQuicIncoming = class sealed(TInterfacedObject, IQuicIncoming)
  strict private
  var
    FRemote: TQuicAddress;
    FVersion: UInt32;
  public
  var
    // the endpoint that lists it, and where; nil once decided, released, or left by its endpoint
    Owner: TQuicEndpointState;
    Index: Int32;
    Decided: Boolean;
    Dcid, Scid, OriginalDcid: TBytes;
    // the local address its first datagram came to
    LocalTo: TQuicAddress;
    Validated, Retried: Boolean;
    Held: TArray<THeldDatagram>;
    HeldCount: Int32;
    Charged: Int64;
    constructor Create(const ARemote: TQuicAddress; AVersion: UInt32);
    destructor Destroy; override;
    function Remote: TQuicAddress;
    function Local: TQuicAddress;
    function Version: UInt32;
    function HasValidatedAddress: Boolean;
    function MayRetry: Boolean;
  end;

  // everything an endpoint holds. The endpoint owns it and its server role, which live exactly as
  // long as the endpoint: the role works on this state, and a reference to the role is a
  // reference to the endpoint.
  // An incoming's Owner is nil, or the state that lists it at Index; Release and the destructor
  // of the state clear it. An incoming is released in the serialization domain of its endpoint,
  // and no code of the endpoint runs host code while it uses an incoming that its caller does
  // not hold
  TQuicEndpointState = class sealed(TObject)
  public
  var
    Config: IQuicEndpointConfig;
    ServerConfig: IQuicServerConfig;
    // the config's path MTU discovery, lowered by LimitSendPayload
    PathMtu: TQuicPathMtuSettings;
    Crypto: IQuicCryptoProvider;
    Random: IQuicRandom;
    Generator: IConnectionIdGenerator;
    CidLength: Int32;
    Versions: TArray<UInt32>;
    Reset: TStatelessReset;
    NextResetAt: TQuicInstant;
    Codec: ITokenCodec;
    WallClock: IQuicWallClock;
    Log: ITokenLog;
    Store: ITokenStore;
    // local connection IDs to their connections; first Initial IDs to a connection or to an
    // incoming; peer addresses to reset buckets
    Local, InitialConnections: TQuicRouteMap<TConnectionMeta>;
    InitialIncomings: TQuicRouteMap<TQuicIncoming>;
    Resets: TQuicRouteMap<TResetBucket>;
    Connections: TArray<TConnectionMeta>;
    FreeHint: Int32;
    // each is listed while undecided
    Incomings: TArray<TQuicIncoming>;
    IncomingCount: Int32;
    IncomingBytes: Int64;
    constructor Create(const AConfig: IQuicEndpointConfig;
      const AServerConfig: IQuicServerConfig);
    destructor Destroy; override;

    function DefaultCodec(const AKey: IQuicSecretBuffer): ITokenCodec;
    function Speaks(AVersion: UInt32): Boolean;
    function NewCid(const AAvoid: TBytes): TBytes;
    function NewHandle: TQuicConnectionHandle;
    procedure Register(AMeta: TConnectionMeta; const ACid: TBytes);
    procedure Forget(AMeta: TConnectionMeta);
    class function AddressKey(const AAddress: TQuicAddress): TBytes; static;
    procedure SetResetToken(AMeta: TConnectionMeta; const ARemote: TQuicAddress;
      const AToken: TBytes);
    procedure RetireResetToken(AMeta: TConnectionMeta; const ARemote: TQuicAddress;
      const AToken: TBytes);
    procedure DropResetToken(AMeta: TConnectionMeta);
    function FindByResetToken(const AInfo: TQuicDatagramInfo; const AData: TBytes;
      AOffset, ALength: Int32): TConnectionMeta;

    procedure Admit(AIncoming: TQuicIncoming);
    procedure Release(AIndex: Int32);
    function Charge(ALength: Int32): Int64;
    procedure Hold(AIncoming: TQuicIncoming; const AInfo: TQuicDatagramInfo;
      const AData: TBytes; AOffset, ALength: Int32; ANow: TQuicInstant;
      const AHeader: TQuicPacketHeader);

    procedure HandleInitial(ANow: TQuicInstant; const AInfo: TQuicDatagramInfo;
      const AData: TBytes; AOffset, ALength: Int32; const AHeader: TQuicPacketHeader;
      const AResponseBuffer: TBytes; var ARoute: TQuicDatagramRoute);
    procedure Route(AMeta: TConnectionMeta; const AInfo: TQuicDatagramInfo;
      const AData: TBytes; AOffset, ALength: Int32; ANow: TQuicInstant; AVersion: UInt32;
      ADcidOffset, ADcidLength: Int32; var ARoute: TQuicDatagramRoute);
    procedure Respond(const AInfo: TQuicDatagramInfo; ASize: Int32;
      var ARoute: TQuicDatagramRoute);
    function WriteVersionNegotiation(const AData: TBytes; const AHeader: TQuicPacketHeader;
      const ABuffer: TBytes; out ASize: Int32): Boolean;
    function WriteRetry(const ARemote: TQuicAddress; AVersion: UInt32;
      const AOriginalDcid, AClientScid: TBytes; const ABuffer: TBytes;
      out ASize: Int32): Boolean;
    function WriteClose(AVersion: UInt32; const ADcid, AClientScid: TBytes; ACode: UInt64;
      const ABuffer: TBytes; out ASize: Int32): Boolean;
  end;

  // the server role, which a host reaches with Supports. A contained object forwards its
  // lifetime to its endpoint, so a host that holds only the role holds the endpoint, and it
  // answers its own interface and not the endpoint's
  TQuicEndpointServerRole = class sealed(TContainedObject, IQuicServerEndpoint)
  strict private
  var
    // the endpoint's
    FState: TQuicEndpointState;
    function Own(const AIncoming: IQuicIncoming): TQuicIncoming;
    procedure Decide(AIncoming: TQuicIncoming);
  public
    constructor Create(const AEndpoint: IQuicEndpoint; AState: TQuicEndpointState);
    function Accept(ANow: TQuicInstant; const AIncoming: IQuicIncoming;
      out AHandle: TQuicConnectionHandle): IQuicConnectionIo;
    function Refuse(ANow: TQuicInstant; const AIncoming: IQuicIncoming;
      const ABuffer: TBytes; out ATransmit: TQuicTransmit): Boolean;
    function Retry(ANow: TQuicInstant; const AIncoming: IQuicIncoming;
      const ABuffer: TBytes; out ATransmit: TQuicTransmit): Boolean;
    procedure Ignore(const AIncoming: IQuicIncoming);
  end;

  TQuicEndpointImpl = class sealed(TInterfacedObject, IQuicEndpoint, IQuicServerEndpoint)
  strict private
  var
    FState: TQuicEndpointState;
    // nil on a client-only endpoint, which then does not answer the facet
    FServerRole: TQuicEndpointServerRole;
    function GetServerRole: IQuicServerEndpoint;
    // typed as the interface and read through a getter, so that a nil role never answers the
    // facet: a property typed as the role's class would, and the facet would then answer the
    // endpoint's own interfaces
    property ServerRole: IQuicServerEndpoint read GetServerRole implements IQuicServerEndpoint;
  public
    /// <summary>A client-only endpoint. Raises EQuicArgumentException for a nil config, or a
    /// connection ID generator whose IDs are not 1 to 20 bytes.</summary>
    constructor Create(const AConfig: IQuicEndpointConfig); overload;
    /// <summary>An endpoint that takes connections, and may open them. Raises
    /// EQuicArgumentException as the other does, and for a nil server config.</summary>
    constructor Create(const AConfig: IQuicEndpointConfig;
      const AServerConfig: IQuicServerConfig); overload;
    destructor Destroy; override;

    function HandleDatagram(ANow: TQuicInstant; const AInfo: TQuicDatagramInfo;
      const AData: TBytes; AOffset, ALength: Int32; const AResponseBuffer: TBytes;
      out ARoute: TQuicDatagramRoute): Boolean;
    function Connect(ANow: TQuicInstant; const AConfig: IQuicClientConfig;
      const ALocal, ARemote: TQuicAddress; const AServerName: string;
      out AHandle: TQuicConnectionHandle): IQuicConnectionIo;
    procedure HandleConnectionEvent(AHandle: TQuicConnectionHandle;
      const AEvent: TQuicEndpointEvent; out AReply: TQuicEndpointReply);
    procedure LimitSendPayload(AFamily: TQuicAddressFamily; AValue: Int32);
  end;

resourcestring
  SNilArgument = 'a nil argument';
  SBadSpan = 'the datagram span is out of range';
  SNoAddress = 'a connection needs an IPv4 or IPv6 peer';
  SBadCidLength = 'a connection ID generator gives IDs of 1 to 20 bytes';
  SNoUniqueCid = 'the connection ID generator gives no unused ID';
  SUnsupportedVersion = 'the endpoint does not speak version $%.8x';
  SForeignIncoming = 'the incoming does not belong to this endpoint';
  SDecidedIncoming = 'the incoming was already decided';
  SSendPayloadRange = 'the UDP payload to send must be 1200 to 65527 bytes';
  SSendPayloadFamily = 'the address family to limit is neither IPv4 nor IPv6';

const
  // the smallest datagram with an Initial, and the shortest first Destination Connection ID
  // (RFC 9000 14.1, 7.2)
  MinInitialDatagram = 1200;
  MinOriginalDcidLength = 8;
  // the draws made for a connection ID not in use
  CidAttempts = 16;
  // one stateless reset in this time at most: the size rule alone ends no loop with a service
  // that answers a reset, and a flood is not reflected
  ResetInterval = TQuicDuration(20000);
  // a stateless reset key the endpoint draws
  ResetKeyLength = 32;

{ TConnectionMeta }

procedure TConnectionMeta.Add(ASequence: UInt64; const ACid: TBytes);
begin
  if IssuedCount = System.Length(Issued) then
    SetLength(Issued, IssuedCount + 4);
  Issued[IssuedCount].Sequence := ASequence;
  Issued[IssuedCount].Cid := ACid;
  Inc(IssuedCount);
end;

{ TQuicEndpoint }

class function TQuicEndpoint.Open(const AConfig: IQuicEndpointConfig): IQuicEndpoint;
begin
  Result := TQuicEndpointImpl.Create(AConfig) as IQuicEndpoint;
end;

class function TQuicEndpoint.Open(const AConfig: IQuicEndpointConfig;
  const AServerConfig: IQuicServerConfig): IQuicEndpoint;
begin
  Result := TQuicEndpointImpl.Create(AConfig, AServerConfig) as IQuicEndpoint;
end;

{ TQuicIncoming }

constructor TQuicIncoming.Create(const ARemote: TQuicAddress; AVersion: UInt32);
begin
  inherited Create;
  FRemote := ARemote;
  FVersion := AVersion;
end;

destructor TQuicIncoming.Destroy;
begin
  // an undecided one that its host drops gives back its slot, its bytes and its route at once
  if Owner <> nil then
    Owner.Release(Index);
  inherited Destroy;
end;

function TQuicIncoming.Remote: TQuicAddress;
begin
  Result := FRemote;
end;

function TQuicIncoming.Local: TQuicAddress;
begin
  Result := LocalTo;
end;

function TQuicIncoming.Version: UInt32;
begin
  Result := FVersion;
end;

function TQuicIncoming.HasValidatedAddress: Boolean;
begin
  Result := Validated;
end;

function TQuicIncoming.MayRetry: Boolean;
begin
  Result := not Retried;
end;

{ TQuicEndpointState }

constructor TQuicEndpointState.Create(const AConfig: IQuicEndpointConfig;
  const AServerConfig: IQuicServerConfig);
var
  LGenerators: IConnectionIdGeneratorFactory;
  LStores: ITokenStoreFactory;
  LLogs: ITokenLogFactory;
  LSalt: IQuicRandom;
  LResetKey: IQuicSecretBuffer;
  LBytes: TBytes;
begin
  inherited Create;
  if AConfig = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  Config := AConfig;
  ServerConfig := AServerConfig;
  PathMtu := AConfig.PathMtu;
  Crypto := AConfig.Crypto;
  // the endpoint's own source comes first, before anything else draws one
  Random := Crypto.CreateRandom;
  LGenerators := AConfig.ConnectionIdGenerator;
  Generator := LGenerators.CreateGenerator;
  CidLength := Generator.CidLength;
  if (CidLength < 1) or (CidLength > TQuicPacketHeader.MaxCidLength) then
    raise EQuicArgumentException.CreateRes(@SBadCidLength);
  if AServerConfig <> nil then
  begin
    LLogs := AServerConfig.TokenLog;
    Log := LLogs.CreateLog;
    Codec := AServerConfig.TokenCodec;
  end;
  LStores := AConfig.TokenStore;
  Store := LStores.CreateStore;
  WallClock := AConfig.WallClock;
  Versions := AConfig.SupportedVersions;
  LSalt := Crypto.CreateRandom;
  Local := TQuicRouteMap<TConnectionMeta>.Create(LSalt);
  InitialConnections := TQuicRouteMap<TConnectionMeta>.Create(LSalt);
  InitialIncomings := TQuicRouteMap<TQuicIncoming>.Create(LSalt);
  Resets := TQuicRouteMap<TResetBucket>.Create(LSalt);
  LResetKey := AConfig.StatelessResetKey;
  if LResetKey = nil then
  begin
    // a key of its own: an endpoint sharing one can be made to reset another's connections (RFC
    // 9000 21.11)
    LBytes := nil;
    SetLength(LBytes, ResetKeyLength);
    LSalt.Fill(LBytes, 0, ResetKeyLength);
    LResetKey := TQuicSecretBuffer.From(LBytes);
    TQuicSecureMemory.WipeBytes(LBytes);
  end;
  Reset := TStatelessReset.Create(Crypto, LResetKey);
  if (AServerConfig <> nil) and (Codec = nil) then
    Codec := DefaultCodec(AServerConfig.TokenKey);
end;

destructor TQuicEndpointState.Destroy;
var
  LI: Int32;
begin
  // an incoming that its host still holds is no longer listed anywhere
  for LI := 0 to IncomingCount - 1 do
    Incomings[LI].Owner := nil;
  for LI := 0 to System.Length(Connections) - 1 do
    if Connections[LI] <> nil then
    begin
      DropResetToken(Connections[LI]);
      Connections[LI].Free;
    end;
  Local.Free;
  InitialConnections.Free;
  InitialIncomings.Free;
  Resets.Free;
  Reset.Free;
  inherited Destroy;
end;

function TQuicEndpointState.DefaultCodec(const AKey: IQuicSecretBuffer): ITokenCodec;
var
  LKey: IQuicSecretBuffer;
  LBytes: TBytes;
begin
  LKey := AKey;
  if LKey = nil then
  begin
    // a key of this endpoint alone: its token log is the only one that knows what was redeemed
    LBytes := nil;
    SetLength(LBytes, TTokenCodec.MinKeyLength);
    Crypto.CreateRandom.Fill(LBytes, 0, TTokenCodec.MinKeyLength);
    LKey := TQuicSecretBuffer.From(LBytes);
    TQuicSecureMemory.WipeBytes(LBytes);
  end;
  Result := TTokenCodec.Create(Crypto, LKey) as ITokenCodec;
end;

function TQuicEndpointState.Speaks(AVersion: UInt32): Boolean;
begin
  Result := TArrayUtilities.Contains<UInt32>(Versions, AVersion);
end;

function TQuicEndpointState.NewCid(const AAvoid: TBytes): TBytes;
var
  LAttempt: Int32;
begin
  Result := nil;
  SetLength(Result, CidLength);
  for LAttempt := 1 to CidAttempts do
  begin
    Generator.Generate(Result, 0);
    if (Local.Find(Result, 0, CidLength) = nil) and
      (InitialConnections.Find(Result, 0, CidLength) = nil) and
      (InitialIncomings.Find(Result, 0, CidLength) = nil) and
      not TArrayUtilities.AreEqual(AAvoid, Result) then
      Exit;
  end;
  raise EQuicInvalidOperationException.CreateRes(@SNoUniqueCid);
end;

function TQuicEndpointState.NewHandle: TQuicConnectionHandle;
begin
  // the lowest free slot
  while (FreeHint < System.Length(Connections)) and (Connections[FreeHint] <> nil) do
    Inc(FreeHint);
  if FreeHint = System.Length(Connections) then
    SetLength(Connections, 2 * FreeHint + 4);
  Result := TQuicConnectionHandle(FreeHint);
end;

procedure TQuicEndpointState.Register(AMeta: TConnectionMeta; const ACid: TBytes);
begin
  AMeta.Add(0, ACid);
  AMeta.NextSequence := 1;
  Connections[Int32(AMeta.Handle)] := AMeta;
  Local.Put(ACid, AMeta);
  if System.Length(AMeta.InitialDcid) > 0 then
    InitialConnections.Put(AMeta.InitialDcid, AMeta);
end;

procedure TQuicEndpointState.Forget(AMeta: TConnectionMeta);
var
  LI: Int32;
begin
  for LI := 0 to AMeta.IssuedCount - 1 do
    Local.Remove(AMeta.Issued[LI].Cid);
  // the first Initial's ID may route to another since
  if (System.Length(AMeta.InitialDcid) > 0) and
    (InitialConnections.Find(AMeta.InitialDcid, 0, System.Length(AMeta.InitialDcid)) = AMeta) then
    InitialConnections.Remove(AMeta.InitialDcid);
  DropResetToken(AMeta);
  Connections[Int32(AMeta.Handle)] := nil;
  if Int32(AMeta.Handle) < FreeHint then
    FreeHint := Int32(AMeta.Handle);
  AMeta.Free;
end;

class function TQuicEndpointState.AddressKey(const AAddress: TQuicAddress): TBytes;
var
  LCount: Int32;
begin
  LCount := 4;
  if AAddress.Family = TQuicAddressFamily.IPv6 then
    LCount := 16;
  Result := nil;
  SetLength(Result, 7 + LCount);
  Result[0] := Byte(Ord(AAddress.Family));
  Result[1] := Byte(AAddress.Port shr 8);
  Result[2] := Byte(AAddress.Port);
  if AAddress.Family = TQuicAddressFamily.IPv6 then
  begin
    Result[3] := Byte(AAddress.ScopeId shr 24);
    Result[4] := Byte(AAddress.ScopeId shr 16);
    Result[5] := Byte(AAddress.ScopeId shr 8);
    Result[6] := Byte(AAddress.ScopeId);
  end;
  Move(AAddress.Octets[0], Result[7], LCount);
end;

procedure TQuicEndpointState.SetResetToken(AMeta: TConnectionMeta;
  const ARemote: TQuicAddress; const AToken: TBytes);
var
  LBucket: TResetBucket;
  LKey: TBytes;
  LI: Int32;
begin
  if System.Length(AToken) <> TStatelessReset.TokenLength then
    Exit;
  LKey := AddressKey(ARemote);
  LBucket := Resets.Find(LKey, 0, System.Length(LKey));
  if LBucket = nil then
  begin
    LBucket := TResetBucket.Create;
    Resets.Put(LKey, LBucket);
  end;
  // a connection has a token for each ID its paths send to, so an address may have several
  for LI := 0 to LBucket.Count - 1 do
    if (LBucket.Entries[LI].Meta = AMeta) and
      TStatelessReset.Matches(AToken, 0, LBucket.Entries[LI].Token) then
      Exit;
  if LBucket.Count = System.Length(LBucket.Entries) then
    SetLength(LBucket.Entries, 2 * LBucket.Count + 1);
  LBucket.Entries[LBucket.Count].Meta := AMeta;
  LBucket.Entries[LBucket.Count].Token := System.Copy(AToken);
  Inc(LBucket.Count);
  SetLength(AMeta.ResetKeys, System.Length(AMeta.ResetKeys) + 1);
  AMeta.ResetKeys[High(AMeta.ResetKeys)] := LKey;
end;

procedure TQuicEndpointState.RetireResetToken(AMeta: TConnectionMeta;
  const ARemote: TQuicAddress; const AToken: TBytes);
var
  LBucket: TResetBucket;
  LKey: TBytes;
  LI, LJ: Int32;
begin
  LKey := AddressKey(ARemote);
  LBucket := Resets.Find(LKey, 0, System.Length(LKey));
  if LBucket = nil then
    Exit;
  for LI := LBucket.Count - 1 downto 0 do
    if (LBucket.Entries[LI].Meta = AMeta) and
      TStatelessReset.Matches(AToken, 0, LBucket.Entries[LI].Token) then
    begin
      LBucket.Entries[LI] := LBucket.Entries[LBucket.Count - 1];
      LBucket.Entries[LBucket.Count - 1] := Default(TResetEntry);
      Dec(LBucket.Count);
      // the connection holds one key for each of its entries
      for LJ := 0 to High(AMeta.ResetKeys) do
        if TArrayUtilities.AreEqual(AMeta.ResetKeys[LJ], LKey) then
        begin
          AMeta.ResetKeys[LJ] := AMeta.ResetKeys[High(AMeta.ResetKeys)];
          SetLength(AMeta.ResetKeys, System.Length(AMeta.ResetKeys) - 1);
          Break;
        end;
    end;
  if LBucket.Count = 0 then
  begin
    Resets.Remove(LKey);
    LBucket.Free;
  end;
end;

procedure TQuicEndpointState.DropResetToken(AMeta: TConnectionMeta);
var
  LBucket: TResetBucket;
  LKey: TBytes;
  LI: Int32;
begin
  for LKey in AMeta.ResetKeys do
  begin
    LBucket := Resets.Find(LKey, 0, System.Length(LKey));
    if LBucket = nil then
      Continue;
    for LI := LBucket.Count - 1 downto 0 do
      if LBucket.Entries[LI].Meta = AMeta then
      begin
        LBucket.Entries[LI] := LBucket.Entries[LBucket.Count - 1];
        LBucket.Entries[LBucket.Count - 1] := Default(TResetEntry);
        Dec(LBucket.Count);
      end;
    if LBucket.Count = 0 then
    begin
      Resets.Remove(LKey);
      LBucket.Free;
    end;
  end;
  AMeta.ResetKeys := nil;
end;

function TQuicEndpointState.FindByResetToken(const AInfo: TQuicDatagramInfo;
  const AData: TBytes; AOffset, ALength: Int32): TConnectionMeta;
var
  LBucket: TResetBucket;
  LKey: TBytes;
  LTokenOffset, LI: Int32;
begin
  Result := nil;
  if (Resets.Count = 0) or not TQuicPacketHeader.TryGetStatelessResetToken(AData, AOffset,
    ALength, LTokenOffset) then
    Exit;
  // a reset comes to an unknown connection ID, from the address its token was given for (RFC
  // 9000 10.3.1)
  LKey := AddressKey(AInfo.Remote);
  LBucket := Resets.Find(LKey, 0, System.Length(LKey));
  if LBucket = nil then
    Exit;
  for LI := 0 to LBucket.Count - 1 do
    if TStatelessReset.Matches(AData, LTokenOffset, LBucket.Entries[LI].Token) then
      Result := LBucket.Entries[LI].Meta;
end;

procedure TQuicEndpointState.Admit(AIncoming: TQuicIncoming);
begin
  if IncomingCount = System.Length(Incomings) then
    SetLength(Incomings, 2 * IncomingCount + 4);
  Incomings[IncomingCount] := AIncoming;
  AIncoming.Owner := Self;
  AIncoming.Index := IncomingCount;
  Inc(IncomingCount);
end;

procedure TQuicEndpointState.Release(AIndex: Int32);
var
  LIncoming: TQuicIncoming;
begin
  LIncoming := Incomings[AIndex];
  LIncoming.Owner := nil;
  if InitialIncomings.Find(LIncoming.Dcid, 0, System.Length(LIncoming.Dcid)) = LIncoming then
    InitialIncomings.Remove(LIncoming.Dcid);
  // exactly what admission added
  Dec(IncomingBytes, LIncoming.Charged);
  LIncoming.Charged := 0;
  LIncoming.Held := nil;
  LIncoming.HeldCount := 0;
  // the last takes its place: their order means nothing
  Dec(IncomingCount);
  if AIndex < IncomingCount then
  begin
    Incomings[AIndex] := Incomings[IncomingCount];
    Incomings[AIndex].Index := AIndex;
  end;
  Incomings[IncomingCount] := nil;
end;

function TQuicEndpointState.Charge(ALength: Int32): Int64;
begin
  Result := Int64(ALength) + TQuicIncomingBufferLimits.HeldDatagramCharge;
end;

procedure TQuicEndpointState.Hold(AIncoming: TQuicIncoming;
  const AInfo: TQuicDatagramInfo; const AData: TBytes; AOffset, ALength: Int32;
  ANow: TQuicInstant; const AHeader: TQuicPacketHeader);
var
  LCount: Int32;
begin
  LCount := AIncoming.HeldCount;
  if LCount = System.Length(AIncoming.Held) then
    SetLength(AIncoming.Held, 2 * LCount + 1);
  AIncoming.Held[LCount].Data := System.Copy(AData, AOffset, ALength);
  AIncoming.Held[LCount].Info := AInfo;
  AIncoming.Held[LCount].ReceivedAt := ANow;
  AIncoming.Held[LCount].FirstPacketVersion := AHeader.Version;
  AIncoming.Held[LCount].DcidOffset := AHeader.DcidOffset - AOffset;
  AIncoming.Held[LCount].DcidLength := AHeader.DcidLength;
  Inc(AIncoming.HeldCount);
  Inc(AIncoming.Charged, Charge(ALength));
  Inc(IncomingBytes, Charge(ALength));
end;

procedure TQuicEndpointState.Route(AMeta: TConnectionMeta; const AInfo: TQuicDatagramInfo;
  const AData: TBytes; AOffset, ALength: Int32; ANow: TQuicInstant; AVersion: UInt32;
  ADcidOffset, ADcidLength: Int32; var ARoute: TQuicDatagramRoute);
begin
  ARoute.Kind := TQuicDatagramRouteKind.ToConnection;
  ARoute.Handle := AMeta.Handle;
  ARoute.Datagram.Data := AData;
  ARoute.Datagram.Offset := AOffset;
  ARoute.Datagram.Length := ALength;
  ARoute.Datagram.Info := AInfo;
  ARoute.Datagram.ReceivedAt := ANow;
  ARoute.Datagram.FirstPacketVersion := AVersion;
  ARoute.Datagram.DestinationCidOffset := ADcidOffset;
  ARoute.Datagram.DestinationCidLength := ADcidLength;
end;

procedure TQuicEndpointState.Respond(const AInfo: TQuicDatagramInfo; ASize: Int32;
  var ARoute: TQuicDatagramRoute);
begin
  ARoute.Kind := TQuicDatagramRouteKind.Respond;
  ARoute.Response := Default(TQuicTransmit);
  ARoute.Response.Remote := AInfo.Remote;
  ARoute.Response.Local := AInfo.Local;
  ARoute.Response.Ecn := TQuicEcn.NotEct;
  ARoute.Response.Size := ASize;
end;

function TQuicEndpointState.WriteVersionNegotiation(const AData: TBytes;
  const AHeader: TQuicPacketHeader; const ABuffer: TBytes; out ASize: Int32): Boolean;
var
  LWriter: TQuicWriter;
  LListed: TArray<UInt32>;
  LBytes: TBytes;
  LGrease: UInt32;
  LI: Int32;
begin
  ASize := 0;
  LBytes := nil;
  SetLength(LBytes, 5);
  Random.Fill(LBytes, 0, 5);
  // a reserved version, which a client must ignore (RFC 9000 6.3)
  LGrease := ((UInt32(LBytes[1]) shl 24) or (UInt32(LBytes[2]) shl 16) or
    (UInt32(LBytes[3]) shl 8) or UInt32(LBytes[4])) and $F0F0F0F0 or $0A0A0A0A;
  if LGrease = AHeader.Version then
    LGrease := LGrease xor $10101010;
  LListed := nil;
  SetLength(LListed, System.Length(Versions) + 1);
  for LI := 0 to System.Length(Versions) - 1 do
    LListed[LI] := Versions[LI];
  LListed[System.Length(Versions)] := LGrease;
  LWriter := TQuicWriter.Create(ABuffer, 0, System.Length(ABuffer));
  // the connection IDs change places (RFC 8999 6)
  Result := TQuicVersionNegotiationPacket.TryWrite(LWriter, LBytes[0],
    System.Copy(AData, AHeader.ScidOffset, AHeader.ScidLength),
    System.Copy(AData, AHeader.DcidOffset, AHeader.DcidLength), LListed);
  if Result then
    ASize := LWriter.Position;
end;

function TQuicEndpointState.WriteRetry(const ARemote: TQuicAddress; AVersion: UInt32;
  const AOriginalDcid, AClientScid: TBytes; const ABuffer: TBytes;
  out ASize: Int32): Boolean;
var
  LWriter: TQuicWriter;
  LScid, LToken, LTag, LByte: TBytes;
  LLength: Int32;
begin
  ASize := 0;
  // the Retry's connection ID differs from the one the client sent to (RFC 9000 17.2.5.1)
  LScid := NewCid(AOriginalDcid);
  LToken := Codec.SealRetryToken(Random, ARemote, AOriginalDcid, LScid, AVersion,
    WallClock.NowUnixMillis);
  LByte := nil;
  SetLength(LByte, 1);
  Random.Fill(LByte, 0, 1);
  LLength := System.Length(ABuffer) - TRetryIntegrity.TagLength;
  if LLength < 0 then
    Exit(False);
  LWriter := TQuicWriter.Create(ABuffer, 0, LLength);
  if not TQuicRetryPacket.TryWriteWithoutTag(LWriter, AVersion, LByte[0], AClientScid, LScid,
    LToken) then
    Exit(False);
  LTag := TRetryIntegrity.ComputeTag(Crypto, AVersion, AOriginalDcid,
    System.Copy(ABuffer, 0, LWriter.Position));
  Move(LTag[0], ABuffer[LWriter.Position], TRetryIntegrity.TagLength);
  ASize := LWriter.Position + TRetryIntegrity.TagLength;
  Result := True;
end;

function TQuicEndpointState.WriteClose(AVersion: UInt32; const ADcid, AClientScid: TBytes;
  ACode: UInt64; const ABuffer: TBytes; out ASize: Int32): Boolean;
var
  LParameters: TPacketParameters;
  LPacketizer: TPacketizer;
  LFrame: TQuicFrame;
  LCapacity: Int32;
  LPadded: Boolean;
begin
  ASize := 0;
  LParameters := Default(TPacketParameters);
  // the Initial keys of the server for this client's first connection ID (RFC 9001 5.2)
  if not TPacketKeyDerivation.InitialKeys(Crypto, AVersion, ADcid, TQuicSide.Server,
    TQuicKeyDirection.Write, LParameters.PacketKey, LParameters.HeaderKey) then
    Exit(False);
  LParameters.PacketType := TQuicPacketType.Initial;
  LParameters.Version := AVersion;
  LParameters.Dcid := AClientScid;
  LParameters.Scid := NewCid(nil);
  LParameters.PacketNumber := 0;
  LParameters.PacketNumberLength := 1;
  LParameters.QuicBit := True;
  // never larger than the datagram it answers (RFC 9000 8.1)
  LCapacity := System.Length(ABuffer);
  if LCapacity > MinInitialDatagram then
    LCapacity := MinInitialDatagram;
  LFrame := Default(TQuicFrame);
  LFrame.Kind := TQuicFrameKind.ConnectionClose;
  LFrame.ErrorCode := ACode;
  LPacketizer := TPacketizer.Create;
  try
    LPacketizer.BeginDatagram(ABuffer, 0, LCapacity);
    if not LPacketizer.CanBegin(LParameters) then
      Exit(False);
    LPacketizer.BeginPacket(LParameters);
    if not LPacketizer.TryWriteFrame(nil, LFrame) then
      Exit(False);
    LPacketizer.FinishPacket(0, LPadded);
    ASize := LPacketizer.DatagramLength;
  finally
    LPacketizer.Free;
  end;
  Result := True;
end;

procedure TQuicEndpointState.HandleInitial(ANow: TQuicInstant;
  const AInfo: TQuicDatagramInfo; const AData: TBytes; AOffset, ALength: Int32;
  const AHeader: TQuicPacketHeader; const AResponseBuffer: TBytes;
  var ARoute: TQuicDatagramRoute);
var
  LContents: TQuicTokenContents;
  LCheck: TQuicTokenCheck;
  LDcid, LScid, LOriginal: TBytes;
  LIncoming: TQuicIncoming;
  LValidated, LRetried: Boolean;
  LLimits: TQuicIncomingBufferLimits;
  LSize: Int32;
begin
  // a first Initial fills its datagram (RFC 9000 14.1) and fits what the endpoint takes
  if (ALength < MinInitialDatagram) or (ALength > Config.MaxReceiveUdpPayloadSize) or
    ((not AHeader.FixedBit) and not Config.GreaseQuicBit) or
    ((AHeader.DcidLength < MinOriginalDcidLength) and (AHeader.TokenLength = 0)) then
    Exit;
  // at saturation nothing is computed and nothing sent
  LLimits := ServerConfig.IncomingBufferLimits;
  if (IncomingCount >= ServerConfig.MaxIncoming) or (Charge(ALength) > LLimits.PerIncoming) or
    (IncomingBytes + Charge(ALength) > LLimits.Total) then
    Exit;

  LDcid := System.Copy(AData, AHeader.DcidOffset, AHeader.DcidLength);
  LScid := System.Copy(AData, AHeader.ScidOffset, AHeader.ScidLength);
  LOriginal := LDcid;
  LValidated := False;
  LRetried := False;
  if AHeader.TokenLength > 0 then
  begin
    LCheck := Codec.Open(System.Copy(AData, AHeader.TokenOffset, AHeader.TokenLength),
      WallClock.NowUnixMillis, AInfo.Remote, AHeader.Version, ServerConfig.RetryTokenLifetimeMs,
      ServerConfig.NewTokenLifetimeMs, LContents);
    if (LCheck = TQuicTokenCheck.Valid) and (LContents.Kind = TQuicTokenKind.Retry) then
    begin
      // the client answers to the Retry's connection ID (RFC 9000 17.2.5.2)
      if not TArrayUtilities.AreEqual(LContents.RetryScid, LDcid) or
        (System.Length(LContents.OriginalDcid) < MinOriginalDcidLength) then
        LCheck := TQuicTokenCheck.InvalidRetry
      else
      begin
        LValidated := True;
        LRetried := True;
        LOriginal := LContents.OriginalDcid;
      end;
    end
    else if LCheck = TQuicTokenCheck.Valid then
      // a NEW_TOKEN token is taken once (RFC 9000 8.1.4)
      LValidated := Log.CheckAndInsert(LContents.Nonce, LContents.IssuedUnixMillis,
        ServerConfig.NewTokenLifetimeMs);
    if LCheck = TQuicTokenCheck.InvalidRetry then
    begin
      // RFC 9000 8.1.2
      if WriteClose(AHeader.Version, LDcid, LScid, TQuicTransportErrorCodes.InvalidToken,
        AResponseBuffer, LSize) then
        Respond(AInfo, LSize, ARoute);
      Exit;
    end;
  end;
  if (not LRetried) and (System.Length(LDcid) < MinOriginalDcidLength) then
    Exit;
  if ServerConfig.RetryRequired and not LValidated then
  begin
    if WriteRetry(AInfo.Remote, AHeader.Version, LDcid, LScid, AResponseBuffer, LSize) then
      Respond(AInfo, LSize, ARoute);
    Exit;
  end;

  LIncoming := TQuicIncoming.Create(AInfo.Remote, AHeader.Version);
  LIncoming.LocalTo := AInfo.Local;
  // held by the route before any step that can raise
  ARoute.Incoming := LIncoming;
  LIncoming.Dcid := LDcid;
  LIncoming.Scid := LScid;
  LIncoming.OriginalDcid := LOriginal;
  LIncoming.Validated := LValidated;
  LIncoming.Retried := LRetried;
  Admit(LIncoming);
  Hold(LIncoming, AInfo, AData, AOffset, ALength, ANow, AHeader);
  InitialIncomings.Put(LDcid, LIncoming);
  ARoute.Kind := TQuicDatagramRouteKind.NewConnection;
end;

{ TQuicEndpointServerRole }

constructor TQuicEndpointServerRole.Create(const AEndpoint: IQuicEndpoint;
  AState: TQuicEndpointState);
begin
  inherited Create(AEndpoint);
  FState := AState;
end;

function TQuicEndpointServerRole.Own(const AIncoming: IQuicIncoming): TQuicIncoming;
begin
  if not (AIncoming is TQuicIncoming) then
    raise EQuicInvalidOperationException.CreateRes(@SForeignIncoming);
  Result := AIncoming as TQuicIncoming;
  if Result.Decided then
    raise EQuicInvalidOperationException.CreateRes(@SDecidedIncoming);
  // an undecided incoming of this endpoint names it
  if Result.Owner <> FState then
    raise EQuicInvalidOperationException.CreateRes(@SForeignIncoming);
end;

procedure TQuicEndpointServerRole.Decide(AIncoming: TQuicIncoming);
begin
  AIncoming.Decided := True;
  FState.Release(AIncoming.Index);
end;

function TQuicEndpointServerRole.Accept(ANow: TQuicInstant; const AIncoming: IQuicIncoming;
  out AHandle: TQuicConnectionHandle): IQuicConnectionIo;
var
  LIncoming: TQuicIncoming;
  LMeta: TConnectionMeta;
  LCid: TBytes;
  LAdmission: TQuicServerAdmission;
  LIpv4, LIpv6: TQuicAddress;
  LTraces: IQuicTraceSinkFactory;
  LSink: IQuicTraceSink;
  LHeld: TArray<THeldDatagram>;
  LCount, LI: Int32;
  LDatagram: TQuicConnectionDatagram;
begin
  LIncoming := Own(AIncoming);
  AHandle := FState.NewHandle;
  LCid := FState.NewCid(nil);
  LAdmission := Default(TQuicServerAdmission);
  if LIncoming.Retried then
    LAdmission.RetrySourceCid := LIncoming.Dcid;
  LAdmission.StatelessResetToken := FState.Reset.Token(LCid, 0, System.Length(LCid));
  LAdmission.AddressValidated := LIncoming.Validated;
  LAdmission.TokenCodec := FState.Codec;
  LAdmission.WallClock := FState.WallClock;
  LAdmission.Local := LIncoming.LocalTo;
  // the second connection ID of a preferred address (RFC 9000 5.1.1), for a client whose
  // datagrams to that address the host can tell from these
  LIpv4 := FState.ServerConfig.PreferredAddressIpv4;
  LIpv6 := FState.ServerConfig.PreferredAddressIpv6;
  if ((LIpv4.Family <> TQuicAddressFamily.None) or (LIpv6.Family <> TQuicAddressFamily.None)) and
    (LIncoming.LocalTo.Family <> TQuicAddressFamily.None) and
    not TConnectionPaths.HidesPreferred(LIncoming.LocalTo, LIpv4) and
    not TConnectionPaths.HidesPreferred(LIncoming.LocalTo, LIpv6) then
  begin
    LAdmission.PreferredCid := FState.NewCid(LCid);
    LAdmission.PreferredResetToken := FState.Reset.Token(LAdmission.PreferredCid, 0,
      System.Length(LAdmission.PreferredCid));
  end;
  LSink := nil;
  LTraces := FState.Config.Trace;
  if LTraces <> nil then
    LSink := LTraces.CreateSink(AHandle);
  Result := TQuicConnection.CreateServer(FState.Config, FState.PathMtu, FState.ServerConfig,
    LSink, LCid, LIncoming.Scid, LIncoming.OriginalDcid, LIncoming.Version, LIncoming.Remote, ANow,
    LAdmission) as IQuicConnectionIo;

  LHeld := LIncoming.Held;
  LCount := LIncoming.HeldCount;
  Decide(LIncoming);
  LMeta := TConnectionMeta.Create;
  LMeta.Handle := AHandle;
  LMeta.InitialDcid := LIncoming.Dcid;
  FState.Register(LMeta, LCid);
  if System.Length(LAdmission.PreferredCid) > 0 then
  begin
    LMeta.Add(1, LAdmission.PreferredCid);
    LMeta.NextSequence := 2;
    FState.Local.Put(LAdmission.PreferredCid, LMeta);
  end;
  // the first Initial and what followed it, in order of arrival
  for LI := 0 to LCount - 1 do
  begin
    LDatagram := Default(TQuicConnectionDatagram);
    LDatagram.Data := LHeld[LI].Data;
    LDatagram.Length := System.Length(LHeld[LI].Data);
    LDatagram.Info := LHeld[LI].Info;
    LDatagram.ReceivedAt := LHeld[LI].ReceivedAt;
    LDatagram.FirstPacketVersion := LHeld[LI].FirstPacketVersion;
    LDatagram.DestinationCidOffset := LHeld[LI].DcidOffset;
    LDatagram.DestinationCidLength := LHeld[LI].DcidLength;
    Result.HandleDatagram(ANow, LDatagram);
  end;
end;

function TQuicEndpointServerRole.Refuse(ANow: TQuicInstant; const AIncoming: IQuicIncoming;
  const ABuffer: TBytes; out ATransmit: TQuicTransmit): Boolean;
var
  LIncoming: TQuicIncoming;
  LSize: Int32;
begin
  LIncoming := Own(AIncoming);
  ATransmit := Default(TQuicTransmit);
  Result := FState.WriteClose(LIncoming.Version, LIncoming.Dcid, LIncoming.Scid,
    TQuicTransportErrorCodes.ConnectionRefused, ABuffer, LSize);
  if not Result then
    Exit;
  ATransmit.Remote := LIncoming.Remote;
  ATransmit.Local := LIncoming.Held[0].Info.Local;
  ATransmit.Size := LSize;
  Decide(LIncoming);
end;

function TQuicEndpointServerRole.Retry(ANow: TQuicInstant; const AIncoming: IQuicIncoming;
  const ABuffer: TBytes; out ATransmit: TQuicTransmit): Boolean;
var
  LIncoming: TQuicIncoming;
  LSize: Int32;
begin
  LIncoming := Own(AIncoming);
  ATransmit := Default(TQuicTransmit);
  // a client takes one Retry (RFC 9000 17.2.5.2)
  Result := (not LIncoming.Retried) and FState.WriteRetry(LIncoming.Remote, LIncoming.Version,
    LIncoming.Dcid, LIncoming.Scid, ABuffer, LSize);
  if not Result then
    Exit;
  ATransmit.Remote := LIncoming.Remote;
  ATransmit.Local := LIncoming.Held[0].Info.Local;
  ATransmit.Size := LSize;
  Decide(LIncoming);
end;

procedure TQuicEndpointServerRole.Ignore(const AIncoming: IQuicIncoming);
var
  LIncoming: TQuicIncoming;
begin
  LIncoming := Own(AIncoming);
  Decide(LIncoming);
end;

{ TQuicEndpointImpl }

constructor TQuicEndpointImpl.Create(const AConfig: IQuicEndpointConfig);
begin
  inherited Create;
  FState := TQuicEndpointState.Create(AConfig, nil);
end;

constructor TQuicEndpointImpl.Create(const AConfig: IQuicEndpointConfig;
  const AServerConfig: IQuicServerConfig);
begin
  inherited Create;
  if AServerConfig = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  FState := TQuicEndpointState.Create(AConfig, AServerConfig);
  FServerRole := TQuicEndpointServerRole.Create(Self, FState);
end;

destructor TQuicEndpointImpl.Destroy;
begin
  FServerRole.Free;
  FState.Free;
  inherited Destroy;
end;

function TQuicEndpointImpl.GetServerRole: IQuicServerEndpoint;
begin
  Result := FServerRole;
end;

function TQuicEndpointImpl.HandleDatagram(ANow: TQuicInstant; const AInfo: TQuicDatagramInfo;
  const AData: TBytes; AOffset, ALength: Int32; const AResponseBuffer: TBytes;
  out ARoute: TQuicDatagramRoute): Boolean;
var
  LHeader: TQuicPacketHeader;
  LMeta: TConnectionMeta;
  LIncoming: TQuicIncoming;
  LLimits: TQuicIncomingBufferLimits;
  LMaxPayload: Int32;
  LLong, LForeignVersion: Boolean;
  LSize: Int32;
begin
  if (AOffset < 0) or (ALength < 0) or
    (Int64(AOffset) + ALength > System.Length(AData)) then
    raise EQuicArgumentException.CreateRes(@SBadSpan);
  // only the fields of the route's kind are set; the references of another are let go
  ARoute.Kind := TQuicDatagramRouteKind.Dropped;
  ARoute.Incoming := nil;
  ARoute.Datagram.Data := nil;
  if not TQuicPacketHeader.TryParse(AData, AOffset, ALength, FState.CidLength, LHeader) then
  begin
    // a packet that ends in a valid token is a stateless reset whatever its first header says
    // (RFC 9000 10.3)
    LMeta := FState.FindByResetToken(AInfo, AData, AOffset, ALength);
    if LMeta = nil then
      Exit(False);
    FState.Route(LMeta, AInfo, AData, AOffset, ALength, ANow, 0, AOffset, 0, ARoute);
    Exit(True);
  end;
  LLong := LHeader.Form = TQuicHeaderForm.Long;
  // a version this endpoint does not speak; version 0 is Version Negotiation
  LForeignVersion := LLong and (LHeader.Version <> 0) and not FState.Speaks(LHeader.Version);

  LMeta := FState.Local.Find(AData, LHeader.DcidOffset, LHeader.DcidLength);
  if (LMeta = nil) and LLong and not LForeignVersion and
    (LHeader.PacketType in [TQuicPacketType.Initial, TQuicPacketType.ZeroRtt]) then
  begin
    // read before the lookup: no host code runs while the endpoint uses an incoming it found
    LMaxPayload := FState.Config.MaxReceiveUdpPayloadSize;
    LLimits := Default(TQuicIncomingBufferLimits);
    if FState.ServerConfig <> nil then
      LLimits := FState.ServerConfig.IncomingBufferLimits;
    LMeta := FState.InitialConnections.Find(AData, LHeader.DcidOffset, LHeader.DcidLength);
    if LMeta = nil then
    begin
      LIncoming := FState.InitialIncomings.Find(AData, LHeader.DcidOffset, LHeader.DcidLength);
      if LIncoming <> nil then
      begin
        // held until the incoming is decided; the endpoint decrypts nothing
        if (ALength <= LMaxPayload) and
          ((LHeader.PacketType <> TQuicPacketType.Initial) or
          (ALength >= MinInitialDatagram)) and
          (LIncoming.Charged + FState.Charge(ALength) <= LLimits.PerIncoming) and
          (FState.IncomingBytes + FState.Charge(ALength) <= LLimits.Total) then
          FState.Hold(LIncoming, AInfo, AData, AOffset, ALength, ANow, LHeader);
        Exit(False);
      end;
    end;
  end;
  if LMeta = nil then
    LMeta := FState.FindByResetToken(AInfo, AData, AOffset, ALength);
  if LMeta <> nil then
  begin
    if LLong then
      FState.Route(LMeta, AInfo, AData, AOffset, ALength, ANow, LHeader.Version,
        LHeader.DcidOffset, LHeader.DcidLength, ARoute)
    else
      FState.Route(LMeta, AInfo, AData, AOffset, ALength, ANow, 0, LHeader.DcidOffset,
        LHeader.DcidLength, ARoute);
    Exit(True);
  end;

  if LForeignVersion then
  begin
    // only a datagram that could open a connection is answered (RFC 9000 5.2.2, 6.1)
    if (FState.ServerConfig <> nil) and (ALength >= MinInitialDatagram) and
      FState.WriteVersionNegotiation(AData, LHeader, AResponseBuffer, LSize) then
      FState.Respond(AInfo, LSize, ARoute);
  end
  else if not LLong then
  begin
    // a reset smaller than what it answers, so two endpoints cannot loop (RFC 9000 10.3.3)
    if (ANow >= FState.NextResetAt) and FState.Generator.Validate(AData, LHeader.DcidOffset) and
      FState.Reset.TryWrite(FState.Random, AData, LHeader.DcidOffset, LHeader.DcidLength,
      ALength, AResponseBuffer, LSize) then
    begin
      FState.NextResetAt := TQuicTimeMath.Add(ANow, ResetInterval);
      FState.Respond(AInfo, LSize, ARoute);
    end;
  end
  else if (FState.ServerConfig <> nil) and (LHeader.PacketType = TQuicPacketType.Initial) then
    FState.HandleInitial(ANow, AInfo, AData, AOffset, ALength, LHeader, AResponseBuffer,
      ARoute);
  Result := ARoute.Kind <> TQuicDatagramRouteKind.Dropped;
end;

function TQuicEndpointImpl.Connect(ANow: TQuicInstant; const AConfig: IQuicClientConfig;
  const ALocal, ARemote: TQuicAddress; const AServerName: string;
  out AHandle: TQuicConnectionHandle): IQuicConnectionIo;
var
  LMeta: TConnectionMeta;
  LVersion: UInt32;
  LCid, LToken: TBytes;
  LTraces: IQuicTraceSinkFactory;
  LSink: IQuicTraceSink;
begin
  if AConfig = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  if ARemote.Family = TQuicAddressFamily.None then
    raise EQuicArgumentException.CreateRes(@SNoAddress);
  // the version of the server's latest ticket, so that it can be offered (RFC 9369 5)
  if not (FState.Store.TryGetTicketVersion(AServerName, LVersion) and
    FState.Speaks(LVersion)) then
    LVersion := AConfig.Version;
  if not FState.Speaks(LVersion) then
    raise EQuicArgumentException.CreateResFmt(@SUnsupportedVersion, [LVersion]);
  AHandle := FState.NewHandle;
  LCid := FState.NewCid(nil);
  if not FState.Store.TryTake(AServerName, LVersion, LToken) then
    LToken := nil;
  LSink := nil;
  LTraces := FState.Config.Trace;
  if LTraces <> nil then
    LSink := LTraces.CreateSink(AHandle);
  Result := TQuicConnection.CreateClient(FState.Config, FState.PathMtu, AConfig, LSink, LCid,
    ALocal, ARemote, AServerName, LVersion, LToken, ANow) as IQuicConnectionIo;
  LMeta := TConnectionMeta.Create;
  LMeta.Handle := AHandle;
  FState.Register(LMeta, LCid);
end;

procedure TQuicEndpointImpl.LimitSendPayload(AFamily: TQuicAddressFamily; AValue: Int32);
begin
  if AFamily = TQuicAddressFamily.None then
    raise EQuicArgumentException.CreateRes(@SSendPayloadFamily);
  if (AValue < TQuicPathMtuSettings.MinPayload) or (AValue > TQuicPathMtuSettings.MaxPayload) then
    raise EQuicArgumentException.CreateRes(@SSendPayloadRange);
  if (AFamily = TQuicAddressFamily.IPv4) and (AValue < FState.PathMtu.MaxPayloadIpv4) then
    FState.PathMtu.MaxPayloadIpv4 := AValue;
  if (AFamily = TQuicAddressFamily.IPv6) and (AValue < FState.PathMtu.MaxPayloadIpv6) then
    FState.PathMtu.MaxPayloadIpv6 := AValue;
end;

procedure TQuicEndpointImpl.HandleConnectionEvent(AHandle: TQuicConnectionHandle;
  const AEvent: TQuicEndpointEvent; out AReply: TQuicEndpointReply);
var
  LMeta: TConnectionMeta;
  LCid: TBytes;
  LCount, LI, LJ: Int32;
begin
  AReply := Default(TQuicEndpointReply);
  LMeta := nil;
  if AHandle < UInt32(System.Length(FState.Connections)) then
    LMeta := FState.Connections[Int32(AHandle)];
  if LMeta = nil then
    Exit;
  case AEvent.Kind of
    TQuicEndpointEventKind.NeedConnectionIds:
      begin
        LCount := AEvent.Count;
        if LCount > TConnectionIds.MaxIssued - LMeta.IssuedCount then
          LCount := TConnectionIds.MaxIssued - LMeta.IssuedCount;
        if LCount <= 0 then
          Exit;
        SetLength(AReply.ConnectionIds, LCount);
        for LI := 0 to LCount - 1 do
        begin
          LCid := FState.NewCid(nil);
          AReply.ConnectionIds[LI].Sequence := LMeta.NextSequence;
          AReply.ConnectionIds[LI].Cid := LCid;
          AReply.ConnectionIds[LI].ResetToken := FState.Reset.Token(LCid, 0,
            System.Length(LCid));
          LMeta.Add(LMeta.NextSequence, LCid);
          Inc(LMeta.NextSequence);
          FState.Local.Put(LCid, LMeta);
        end;
      end;
    TQuicEndpointEventKind.RetireConnectionId:
      for LI := 0 to LMeta.IssuedCount - 1 do
        if LMeta.Issued[LI].Sequence = AEvent.Sequence then
        begin
          FState.Local.Remove(LMeta.Issued[LI].Cid);
          for LJ := LI + 1 to LMeta.IssuedCount - 1 do
            LMeta.Issued[LJ - 1] := LMeta.Issued[LJ];
          Dec(LMeta.IssuedCount);
          Break;
        end;
    TQuicEndpointEventKind.ResetTokenIssued:
      FState.SetResetToken(LMeta, AEvent.Remote, AEvent.ResetToken);
    TQuicEndpointEventKind.ResetTokenRetired:
      FState.RetireResetToken(LMeta, AEvent.Remote, AEvent.ResetToken);
    TQuicEndpointEventKind.Drained:
      FState.Forget(LMeta);
    TQuicEndpointEventKind.NewTokenReceived:
      FState.Store.Store(AEvent.ServerName, AEvent.Version, AEvent.Token);
    TQuicEndpointEventKind.TicketVersionLearned:
      FState.Store.RememberTicketVersion(AEvent.ServerName, AEvent.Version);
  end;
end;

end.
