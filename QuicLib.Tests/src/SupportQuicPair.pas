{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit SupportQuicPair;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}
{$SCOPEDENUMS ON}

uses
  QlpQuicSecretBuffer,
  QlpIQuicSecretBuffer,
  QlpITokenCodec,
  QlpTokenCodec,
  SysUtils,
  Generics.Collections,
  QlpQuicCommonTypes,
  QlpQuicPacketHeader,
  QlpCoalescedDatagram,
  QlpIQuicCryptoProvider,
  QlpIQuicTls,
  QlpQuicTraceTypes,
  QlpIQuicTraceSink,
  QlpIQuicConfig,
  QlpQuicConfigBuilders,
  QlpQuicEndpointTypes,
  QlpQuicConnectionTypes,
  QlpEcnValidator,
  QlpIQuicConnection,
  QlpIQuicStreams,
  QlpQuicConnection,
  QlpConnectionPaths,
  QlpQuicVersions,
  QlpQuicTokenTypes,
  MockQuicCrypto,
  MockQuicTls,
  MockQuicClock,
  SupportQuicLinkSimulator;

type
  /// <summary>A trace sink that keeps what it is given and raises when told to.</summary>
  TSupportQuicTraceRecorder = class(TInterfacedObject, IQuicTraceSink)
  strict private
  var
    FEvents: TList<TQuicTraceEvent>;
  public
  var
    /// <summary>The kinds whose writing raises, after the event is kept.</summary>
    RaiseOn: set of TQuicTraceEventKind;
    /// <summary>Another sink that is handed every event as it comes; nil unless set.</summary>
    Forward: IQuicTraceSink;
    /// <summary>Whether nothing is kept.</summary>
    Discard: Boolean;
    constructor Create;
    destructor Destroy; override;
    procedure Write(const AEvent: TQuicTraceEvent);
    /// <summary>A word for what AEvent says beside its kind, for CountDetail: the packet type,
    /// why a packet was dropped, the keys, the state or the ECN phase.</summary>
    class function DetailOf(const AEvent: TQuicTraceEvent): string; static;
    function Count(AKind: TQuicTraceEventKind): Int32;
    function CountOf(AKind: TQuicTraceEventKind; ASpace: TQuicPacketSpace): Int32;
    function CountDetail(AKind: TQuicTraceEventKind; const ADetail: string): Int32;
    function Event(AKind: TQuicTraceEventKind; AIndex: Int32): TQuicTraceEvent;
    /// <summary>The position of the AIndex-th event of AKind in ASpace among all events; -1
    /// when there is none.</summary>
    function Position(AKind: TQuicTraceEventKind; ASpace: TQuicPacketSpace; AIndex: Int32): Int32;
  end;

  /// <summary>The kind of address the peers of a pair have: IPv4, IPv6, or an IPv4 address
  /// mapped into IPv6.</summary>
  TSupportQuicAddressKind = (Ipv4, Ipv6, MappedIpv4);

  /// <summary>One datagram a connection sent.</summary>
  TSupportQuicSent = record
    Towards: TQuicSide;
    SentAt: TQuicInstant;
    Data: TBytes;
    /// <summary>The local address the connection sent it from.</summary>
    Local: TQuicAddress;
    /// <summary>The address the connection sent it to.</summary>
    Remote: TQuicAddress;
    /// <summary>The codepoint the connection asked for.</summary>
    Ecn: TQuicEcn;
  end;

  /// <summary>
  /// A client and a server connection over a simulated link in virtual time, with a router that
  /// takes the server's first datagram as a new connection and routes the rest by Destination
  /// Connection ID.
  /// </summary>
  TSupportQuicPair = class(TObject)
  public
    /// <summary>The key every server of the tests seals its tokens under.</summary>
    class function TokenKey: IQuicSecretBuffer; static;
    /// <summary>The codec of that key, to seal and read the tokens of such a server.</summary>
    class function TokenCodec(const ACrypto: IQuicCryptoProvider): ITokenCodec; static;
  strict private
  var
    FClientEndpoint, FServerEndpoint: IQuicEndpointConfig;
    FClientConfig: IQuicClientConfig;
    FServerConfig: IQuicServerConfig;
    FTokenCodec: ITokenCodec;
    FClient, FServer: IQuicConnectionIo;
    FClientTrace, FServerTrace: IQuicTraceSink;
    FLink: TSupportQuicLinkSimulator;
    FClock: TMockQuicClock;
    FBuffer: TBytes;
    FSent: TList<TSupportQuicSent>;
    FEvents: array[TQuicSide] of TList<TQuicConnectionEvent>;
    FDrained: array[TQuicSide] of Int32;
    FOriginalDcid: TBytes;
    FBytesToServer, FBytesFromServer: Int64;
    FBursts: array[TQuicSide] of Int32;
    FLostBursts: array[TQuicSide] of TList<Int32>;
    FClientAddress: TQuicAddress;
    // the other addresses of the client's host, and those nothing gets to or from
    FOtherAddresses, FCutAddresses: TList<TQuicAddress>;
    // the other addresses of the server's host, and those nothing gets to or from
    FServerAddresses, FCutServerAddresses: TList<TQuicAddress>;
    FMisdirected, FIssued: Int32;
    FNextCidSequence: array[TQuicSide] of UInt64;
    FIssuedCids, FIssuedTokens: array[TQuicSide] of TList<TBytes>;
    FEndpointEvents: array[TQuicSide] of TList<TQuicEndpointEvent>;
    FAddressKind: TSupportQuicAddressKind;
    procedure Route(const ADatagram: TSupportQuicDatagram);
    procedure Accept(const AData: TBytes; const AFrom: TQuicAddress);
    function Address(APort: UInt16): TQuicAddress;
    // the next connection ID ASide's endpoint issues, kept for IssuedCid
    procedure NewIssuedCid(ASide: TQuicSide; out ACid, AToken: TBytes);
    procedure FlushSide(ASide: TQuicSide);
    class function Holds(AList: TList<TQuicAddress>; const AAddress: TQuicAddress): Boolean;
      static;
    function NextInstant(out AWhen: TQuicInstant): Boolean;
    function GetEvents(ASide: TQuicSide): TList<TQuicConnectionEvent>;
  public
  const
    ServerName = 'localhost';
    ClientCid: array[0..7] of Byte = ($C1, $C2, $C3, $C4, $C5, $C6, $C7, $C8);
    ServerCid: array[0..7] of Byte = ($51, $52, $53, $54, $55, $56, $57, $58);
    StartTime = TQuicInstant(1000000);
    ServerPort = 4433;
    ClientPort = 50000;
  var
    /// <summary>Whether each side's endpoint, which this class plays, answers a request for
    /// connection IDs; off unless set.</summary>
    IssueConnectionIds: Boolean;
    /// <summary>Whether the client's own connection ID is empty (RFC 9000 5.1.1); off unless
    /// set, before Connect.</summary>
    ClientZeroLengthCid: Boolean;
    /// <summary>Whether the client connects naming no local address although its host then
    /// names one for the datagrams; off unless set, before Connect.</summary>
    ClientConnectsUnnamed: Boolean;
    /// <summary>Whether the server's own connection ID is empty; off unless set.</summary>
    ServerZeroLengthCid: Boolean;
    /// <summary>The local address the server's first path is created with, where the datagrams
    /// reach it on ServerLocal; of family None, the admission has ServerLocal.</summary>
    ServerAdmissionLocal: TQuicAddress;
    /// <summary>The sides whose endpoint answers no request for connection IDs although
    /// IssueConnectionIds is set; none unless set.</summary>
    NoIdsFrom: set of TQuicSide;
    /// <summary>Whether the server seals the new tokens it sends after confirmation; off
    /// unless set.</summary>
    SendNewTokens: Boolean;
    /// <summary>Whether the connections get no sink at all; off unless set.</summary>
    NoTrace: Boolean;
    /// <summary>The local address the host of each side reports for every datagram it hands
    /// the connection, as a host that names it does; of family None unless set, as a host that
    /// does not.</summary>
    ClientLocal, ServerLocal: TQuicAddress;
    /// <summary>The room the host offers each datagram a connection writes; 1500 bytes unless
    /// set.</summary>
    Capacity: Int32;

    constructor Create(const AClientEndpoint, AServerEndpoint: IQuicEndpointConfig;
      const AClientConfig: IQuicClientConfig; const AServerConfig: IQuicServerConfig;
      ASeed: UInt64);
    destructor Destroy; override;
    /// <summary>Gives both peers addresses of AKind; before Connect.</summary>
    procedure UseAddresses(AKind: TSupportQuicAddressKind);
    /// <summary>Creates the client connection.</summary>
    procedure Connect;
    function Connection(ASide: TQuicSide): IQuicConnectionIo;
    /// <summary>The server connection class, for what the interface does not show.</summary>
    function Server: IQuicConnectionIo;
    function Client: IQuicConnectionIo;
    /// <summary>Sends everything the connections have to send now.</summary>
    procedure Flush;
    /// <summary>Moves to the next delivery or deadline and handles it. False when there is
    /// none.</summary>
    function Step: Boolean;
    /// <summary>Handles everything due up to ADuration from now, then moves the clock
    /// there.</summary>
    procedure RunFor(ADuration: TQuicDuration);
    /// <summary>Runs until both sides are Established and the client's handshake is
    /// confirmed, or either closes. False when that does not happen within
    /// AMaxDuration.</summary>
    function Handshake(AMaxDuration: TQuicDuration): Boolean;
    /// <summary>AData as it arrives at ATowards from its peer's address.</summary>
    function Datagram(ATowards: TQuicSide; const AData: TBytes): TQuicConnectionDatagram;
      overload;
    function Datagram(ATowards: TQuicSide; const AFrom: TQuicAddress;
      const AData: TBytes): TQuicConnectionDatagram; overload;
    function Datagram(ATowards: TQuicSide; const AFrom: TQuicAddress; const AData: TBytes;
      AEcn: TQuicEcn): TQuicConnectionDatagram; overload;
    /// <summary>The client's address changes, as a NAT rebinds it: its datagrams appear to come
    /// from ANewAddress from now on, and what the server sends to the old one is
    /// lost.</summary>
    procedure RebindClient(const ANewAddress: TQuicAddress);
    /// <summary>Gives the client's host another address: what the client sends from it comes
    /// from there, and what the server sends to it arrives with it as the local
    /// address.</summary>
    procedure AddClientAddress(const AAddress: TQuicAddress);
    /// <summary>Loses everything sent from or to AAddress of the client from now on.</summary>
    procedure CutClientAddress(const AAddress: TQuicAddress);
    /// <summary>Gives the server's host another address: what the client sends to it arrives
    /// with it as the local address, and what the server sends from it comes from
    /// there.</summary>
    procedure AddServerAddress(const AAddress: TQuicAddress);
    /// <summary>Loses everything sent from or to AAddress of the server from now on.</summary>
    procedure CutServerAddress(const AAddress: TQuicAddress);
    /// <summary>The connection ID of sequence ASequence (from 1) that ASide's endpoint issued
    /// to its peer, and its reset token.</summary>
    function IssuedCid(ASide: TQuicSide; ASequence: Int32): TBytes;
    function IssuedToken(ASide: TQuicSide; ASequence: Int32): TBytes;
    /// <summary>Hands ATowards a datagram that came in on its local address ALocal from AFrom,
    /// at once.</summary>
    procedure InjectOn(ATowards: TQuicSide; const ALocal, AFrom: TQuicAddress;
      const AData: TBytes);
    /// <summary>Hands ATowards a datagram that appears to come from AFrom, as an attacker
    /// forges it.</summary>
    procedure InjectFrom(ATowards: TQuicSide; const AFrom: TQuicAddress; const AData: TBytes);
      overload;
    /// <summary>The same, reported with the codepoint AEcn.</summary>
    procedure InjectFrom(ATowards: TQuicSide; const AFrom: TQuicAddress; const AData: TBytes;
      AEcn: TQuicEcn); overload;
    function ClientAddress: TQuicAddress;
    /// <summary>The datagrams the server sent to an address that was not the
    /// client's.</summary>
    function Misdirected: Int32;
    /// <summary>Whether the server takes AToken, a NEW_TOKEN token, from ARemote.</summary>
    function ServerAcceptsToken(const AToken: TBytes; const ARemote: TQuicAddress): Boolean;
    /// <summary>What ASide's connection asked of its endpoint, of kind AKind.</summary>
    function EndpointEventCount(ASide: TQuicSide; AKind: TQuicEndpointEventKind): Int32;
    function EndpointEvent(ASide: TQuicSide; AKind: TQuicEndpointEventKind;
      AIndex: Int32): TQuicEndpointEvent;
    /// <summary>Hands ADatagram to the side at once, as if it had arrived.</summary>
    procedure Deliver(ASide: TQuicSide; const AData: TBytes);
    procedure DrainEvents;
    /// <summary>Loses the AIndex-th flight sent to ATowards, counted from 0, where a flight is
    /// what one side sends in one go.</summary>
    procedure LoseBurst(ATowards: TQuicSide; AIndex: Int32);
    /// <summary>The flights sent to ATowards so far.</summary>
    function Bursts(ATowards: TQuicSide): Int32;
    function Saw(ASide: TQuicSide; AKind: TQuicConnectionEventKind): Boolean;
    function EventCount(ASide: TQuicSide; AKind: TQuicConnectionEventKind): Int32;
    /// <summary>The AIndex-th event the side has had, from 0; False when it has had no more
    /// than AIndex.</summary>
    function TryEvent(ASide: TQuicSide; AIndex: Int32;
      out AEvent: TQuicConnectionEvent): Boolean;
    function LostError(ASide: TQuicSide): TQuicConnectionError;
    /// <summary>The times the side's endpoint was told the connection drained.</summary>
    function DrainedCount(ASide: TQuicSide): Int32;
    function SentCount: Int32;
    function Sent(AIndex: Int32): TSupportQuicSent;
    function Recorder(ASide: TQuicSide): TSupportQuicTraceRecorder;
    /// <summary>ALength bytes that depend on ASeed.</summary>
    class function Pattern(ALength: Int32; ASeed: Byte): TBytes; static;
    /// <summary>
    /// Sends AData from AFrom on a new unidirectional stream and reads it at the peer, running
    /// the pair meanwhile. False when it does not all arrive, unchanged, within
    /// AMaxDuration.
    /// </summary>
    function Transfer(AFrom: TQuicSide; const AData: TBytes;
      AMaxDuration: TQuicDuration): Boolean;
    /// <summary>
    /// Reads the stream AId the peer opened towards ASide, running the pair, until its end;
    /// False when that does not happen within AMaxDuration.
    /// </summary>
    function Receive(ASide: TQuicSide; AId: UInt64; ALength: Int32;
      AMaxDuration: TQuicDuration; out AData: TBytes): Boolean;

    property Link: TSupportQuicLinkSimulator read FLink;
    property Clock: TMockQuicClock read FClock;
    property BytesToServer: Int64 read FBytesToServer;
    property BytesFromServer: Int64 read FBytesFromServer;
  end;

  /// <summary>The configurations of a pair, to be adjusted before NewPair.</summary>
  TSupportQuicSetup = class(TObject)
  public
  var
    ClientTransport, ServerTransport: IQuicTransportConfigBuilder;
    ClientEndpoint, ServerEndpoint: IQuicEndpointConfigBuilder;
    ClientTls: IQuicTlsClientFactory;
    ServerTls: IQuicTlsServerFactory;
    Crypto: IQuicCryptoProvider;
    ClientVersion: UInt32;
    /// <summary>Whether the server follows a client to another address; on unless
    /// set.</summary>
    ServerMigration: Boolean;
    /// <summary>The server's preferred addresses; of family None unless set, for none. The
    /// pair plays an endpoint that gives a connection ID of sequence 1 for them.</summary>
    PreferredAddressIpv4, PreferredAddressIpv6: TQuicAddress;
    /// <summary>Whether the client moves to a preferred address; on unless set.</summary>
    PreferredMigration: Boolean;
    /// <summary>The length of the client's first Destination Connection ID; 0 for the
    /// default.</summary>
    ClientInitialDcidLength: Int32;
    Seed: UInt64;
    /// <summary>Whether the server takes 0-RTT, and the application settings it depends
    /// on.</summary>
    EarlyData: Boolean;
    EarlyDataContext: TBytes;
    /// <summary>Turns path MTU discovery off on both endpoints: for a test of something else
    /// that counts bytes or datagrams of 1200 bytes.</summary>
    procedure WithoutPathMtu;
    /// <summary>Null TLS and null crypto.</summary>
    constructor CreateMock;
    constructor Create(const ACrypto: IQuicCryptoProvider;
      const AClientTls: IQuicTlsClientFactory; const AServerTls: IQuicTlsServerFactory);
    /// <summary>The null TLS factories of CreateMock, for their options.</summary>
    function MockClient: TMockQuicTlsClientFactory;
    function MockServer: TMockQuicTlsServerFactory;
    function NewPair: TSupportQuicPair;
  end;

implementation

resourcestring
  SRunaway = 'a connection keeps sending';

const
  MaxDatagramsPerFlush = 400;
  MaxStepsPerRun = 100000;

{ TSupportQuicTraceRecorder }

constructor TSupportQuicTraceRecorder.Create;
begin
  inherited Create;
  FEvents := TList<TQuicTraceEvent>.Create;
end;

destructor TSupportQuicTraceRecorder.Destroy;
begin
  FEvents.Free;
  inherited Destroy;
end;

procedure TSupportQuicTraceRecorder.Write(const AEvent: TQuicTraceEvent);
var
  LKept: TQuicTraceEvent;
begin
  if Forward <> nil then
    Forward.Write(AEvent);
  if Discard then
    Exit;
  // the view is not valid after this call
  LKept := AEvent;
  LKept.Packet := nil;
  FEvents.Add(LKept);
  if AEvent.Kind in RaiseOn then
    raise Exception.Create('the sink');
end;

class function TSupportQuicTraceRecorder.DetailOf(const AEvent: TQuicTraceEvent): string;
const
  Reasons: array[TQuicTraceReason] of string = ('', 'unknown path', 'unreadable', 'closed',
    'unsupported', 'connection ID', 'source connection ID', 'short initial datagram', 'token',
    'fixed bit', 'keys discarded', 'version', 'no keys', 'too short', 'undecryptable',
    'reserved bits', 'duplicate', 'key update', 'retry', 'version negotiation',
    'early buffer full', 'local', 'peer', 'previous phase', 'reordering', 'time');
  Types: array[TQuicPacketType] of string = ('initial', '0rtt', 'handshake', 'retry', '1rtt',
    'version negotiation', '');
  States: array[TQuicConnectionState] of string = ('handshaking', 'established', 'closing',
    'draining', 'drained');
  Phases: array[TQuicEcnPhase] of string = ('testing', 'testing retest', 'unknown',
    'unknown suspended', 'capable', 'failed');
begin
  Result := '';
  case AEvent.Kind of
    TQuicTraceEventKind.PacketSent, TQuicTraceEventKind.PacketReceived:
      Result := Types[AEvent.PacketType];
    TQuicTraceEventKind.PacketDropped, TQuicTraceEventKind.KeyUpdated:
      Result := Reasons[AEvent.Reason];
    TQuicTraceEventKind.KeyDiscarded:
      if AEvent.Reason = TQuicTraceReason.PreviousKeyPhase then
        Result := Reasons[AEvent.Reason]
      else
        Result := Types[AEvent.PacketType];
    TQuicTraceEventKind.StateChanged:
      Result := States[AEvent.State];
    TQuicTraceEventKind.EcnStateChanged:
      Result := Phases[AEvent.EcnPhase];
    TQuicTraceEventKind.MtuUpdated:
      Result := IntToStr(AEvent.OldMtu) + ' ' + IntToStr(AEvent.NewMtu);
    TQuicTraceEventKind.ParametersSet:
      if AEvent.Local then
        Result := 'local'
      else
        Result := 'remote';
  end;
end;

function TSupportQuicTraceRecorder.Count(AKind: TQuicTraceEventKind): Int32;
var
  LI: Int32;
begin
  Result := 0;
  for LI := 0 to FEvents.Count - 1 do
    if FEvents[LI].Kind = AKind then
      Inc(Result);
end;

function TSupportQuicTraceRecorder.CountOf(AKind: TQuicTraceEventKind;
  ASpace: TQuicPacketSpace): Int32;
var
  LI: Int32;
begin
  Result := 0;
  for LI := 0 to FEvents.Count - 1 do
    if (FEvents[LI].Kind = AKind) and (FEvents[LI].Space = ASpace) then
      Inc(Result);
end;

function TSupportQuicTraceRecorder.CountDetail(AKind: TQuicTraceEventKind;
  const ADetail: string): Int32;
var
  LI: Int32;
begin
  Result := 0;
  for LI := 0 to FEvents.Count - 1 do
    if (FEvents[LI].Kind = AKind) and (DetailOf(FEvents[LI]) = ADetail) then
      Inc(Result);
end;

function TSupportQuicTraceRecorder.Event(AKind: TQuicTraceEventKind;
  AIndex: Int32): TQuicTraceEvent;
var
  LI, LSeen: Int32;
begin
  LSeen := 0;
  for LI := 0 to FEvents.Count - 1 do
    if FEvents[LI].Kind = AKind then
    begin
      if LSeen = AIndex then
        Exit(FEvents[LI]);
      Inc(LSeen);
    end;
  raise EArgumentException.Create('no such trace event');
end;

function TSupportQuicTraceRecorder.Position(AKind: TQuicTraceEventKind; ASpace: TQuicPacketSpace;
  AIndex: Int32): Int32;
var
  LI, LSeen: Int32;
begin
  LSeen := 0;
  for LI := 0 to FEvents.Count - 1 do
    if (FEvents[LI].Kind = AKind) and (FEvents[LI].Space = ASpace) then
    begin
      if LSeen = AIndex then
        Exit(LI);
      Inc(LSeen);
    end;
  Result := -1;
end;

{ TSupportQuicPair }

class function TSupportQuicPair.TokenKey: IQuicSecretBuffer;
var
  LBytes: TBytes;
  LI: Int32;
begin
  LBytes := nil;
  SetLength(LBytes, 32);
  for LI := 0 to High(LBytes) do
    LBytes[LI] := Byte(LI * 7 + 3);
  Result := TQuicSecretBuffer.From(LBytes);
end;

class function TSupportQuicPair.TokenCodec(const ACrypto: IQuicCryptoProvider): ITokenCodec;
begin
  Result := TTokenCodec.Create(ACrypto, TokenKey) as ITokenCodec;
end;

constructor TSupportQuicPair.Create(const AClientEndpoint,
  AServerEndpoint: IQuicEndpointConfig; const AClientConfig: IQuicClientConfig;
  const AServerConfig: IQuicServerConfig; ASeed: UInt64);
var
  LSide: TQuicSide;
begin
  inherited Create;
  FClientEndpoint := AClientEndpoint;
  FServerEndpoint := AServerEndpoint;
  FClientConfig := AClientConfig;
  FServerConfig := AServerConfig;
  FTokenCodec := TSupportQuicPair.TokenCodec(FServerEndpoint.Crypto);
  FLink := TSupportQuicLinkSimulator.Create(ASeed);
  FClock := TMockQuicClock.Create(StartTime);
  Capacity := 1500;
  FClientAddress := Address(ClientPort);
  FSent := TList<TSupportQuicSent>.Create;
  FOtherAddresses := TList<TQuicAddress>.Create;
  FCutAddresses := TList<TQuicAddress>.Create;
  FServerAddresses := TList<TQuicAddress>.Create;
  FCutServerAddresses := TList<TQuicAddress>.Create;
  for LSide := Low(TQuicSide) to High(TQuicSide) do
  begin
    FEvents[LSide] := TList<TQuicConnectionEvent>.Create;
    FEndpointEvents[LSide] := TList<TQuicEndpointEvent>.Create;
    FNextCidSequence[LSide] := 1;
    FIssuedCids[LSide] := TList<TBytes>.Create;
    FIssuedTokens[LSide] := TList<TBytes>.Create;
    FLostBursts[LSide] := TList<Int32>.Create;
  end;
  SetLength(FBuffer, 65535);
  FClientTrace := TSupportQuicTraceRecorder.Create;
  FServerTrace := TSupportQuicTraceRecorder.Create;
end;

destructor TSupportQuicPair.Destroy;
var
  LSide: TQuicSide;
begin
  FClient := nil;
  FServer := nil;
  for LSide := Low(TQuicSide) to High(TQuicSide) do
  begin
    FEvents[LSide].Free;
    FEndpointEvents[LSide].Free;
    FIssuedCids[LSide].Free;
    FIssuedTokens[LSide].Free;
    FLostBursts[LSide].Free;
  end;
  FSent.Free;
  FOtherAddresses.Free;
  FCutAddresses.Free;
  FServerAddresses.Free;
  FCutServerAddresses.Free;
  FClock.Free;
  FLink.Free;
  inherited Destroy;
end;

function TSupportQuicPair.Address(APort: UInt16): TQuicAddress;
begin
  Result := Default(TQuicAddress);
  Result.Family := TQuicAddressFamily.IPv4;
  Result.Port := APort;
  if FAddressKind = TSupportQuicAddressKind.Ipv4 then
    Exit;
  Result.Family := TQuicAddressFamily.IPv6;
  if FAddressKind = TSupportQuicAddressKind.Ipv6 then
    Result.Octets[15] := 1
  else
  begin
    // ::ffff:127.0.0.1
    Result.Octets[10] := $FF;
    Result.Octets[11] := $FF;
    Result.Octets[12] := 127;
    Result.Octets[15] := 1;
  end;
end;

procedure TSupportQuicPair.UseAddresses(AKind: TSupportQuicAddressKind);
begin
  FAddressKind := AKind;
  FClientAddress := Address(ClientPort);
end;

procedure TSupportQuicPair.Connect;
var
  LCid: TBytes;
  LTrace: IQuicTraceSink;
  LLocal: TQuicAddress;
begin
  LLocal := ClientLocal;
  if ClientConnectsUnnamed then
    LLocal := Default(TQuicAddress);
  SetLength(LCid, System.Length(ClientCid));
  Move(ClientCid[0], LCid[0], System.Length(LCid));
  if ClientZeroLengthCid then
    LCid := nil;
  LTrace := FClientTrace;
  if NoTrace then
    LTrace := nil;
  FClient := TQuicConnection.CreateClient(FClientEndpoint, FClientEndpoint.PathMtu,
    FClientConfig, LTrace, LCid, LLocal, Address(ServerPort), ServerName,
    FClientConfig.Version, nil, FClock.Now) as IQuicConnectionIo;
end;

function TSupportQuicPair.Connection(ASide: TQuicSide): IQuicConnectionIo;
begin
  if ASide = TQuicSide.Client then
    Result := FClient
  else
    Result := FServer;
end;

function TSupportQuicPair.Client: IQuicConnectionIo;
begin
  Result := FClient;
end;

function TSupportQuicPair.Server: IQuicConnectionIo;
begin
  Result := FServer;
end;

function TSupportQuicPair.Recorder(ASide: TQuicSide): TSupportQuicTraceRecorder;
begin
  if ASide = TQuicSide.Client then
    Result := FClientTrace as TSupportQuicTraceRecorder
  else
    Result := FServerTrace as TSupportQuicTraceRecorder;
end;

function TSupportQuicPair.Datagram(ATowards: TQuicSide;
  const AData: TBytes): TQuicConnectionDatagram;
var
  LFrom: TQuicAddress;
begin
  if ATowards = TQuicSide.Client then
    LFrom := Address(ServerPort)
  else
    LFrom := FClientAddress;
  Result := Datagram(ATowards, LFrom, AData);
end;

procedure TSupportQuicPair.RebindClient(const ANewAddress: TQuicAddress);
begin
  FClientAddress := ANewAddress;
end;

class function TSupportQuicPair.Holds(AList: TList<TQuicAddress>;
  const AAddress: TQuicAddress): Boolean;
var
  LI: Int32;
begin
  Result := False;
  for LI := 0 to AList.Count - 1 do
    Result := Result or TConnectionPaths.SameAddress(AList[LI], AAddress);
end;

procedure TSupportQuicPair.AddClientAddress(const AAddress: TQuicAddress);
begin
  FOtherAddresses.Add(AAddress);
end;

procedure TSupportQuicPair.CutClientAddress(const AAddress: TQuicAddress);
begin
  FCutAddresses.Add(AAddress);
end;

procedure TSupportQuicPair.AddServerAddress(const AAddress: TQuicAddress);
begin
  FServerAddresses.Add(AAddress);
end;

procedure TSupportQuicPair.CutServerAddress(const AAddress: TQuicAddress);
begin
  FCutServerAddresses.Add(AAddress);
end;

procedure TSupportQuicPair.NewIssuedCid(ASide: TQuicSide; out ACid, AToken: TBytes);
begin
  Inc(FIssued);
  ACid := nil;
  AToken := nil;
  SetLength(ACid, 8);
  SetLength(AToken, 16);
  FillChar(ACid[0], 8, Byte($A0 + Ord(ASide)));
  ACid[7] := Byte(FIssued);
  FillChar(AToken[0], 16, Byte(FIssued));
  FIssuedCids[ASide].Add(System.Copy(ACid));
  FIssuedTokens[ASide].Add(System.Copy(AToken));
end;

function TSupportQuicPair.IssuedCid(ASide: TQuicSide; ASequence: Int32): TBytes;
begin
  Result := FIssuedCids[ASide][ASequence - 1];
end;

function TSupportQuicPair.IssuedToken(ASide: TQuicSide; ASequence: Int32): TBytes;
begin
  Result := FIssuedTokens[ASide][ASequence - 1];
end;

procedure TSupportQuicPair.InjectOn(ATowards: TQuicSide; const ALocal, AFrom: TQuicAddress;
  const AData: TBytes);
var
  LDatagram: TQuicConnectionDatagram;
begin
  LDatagram := Datagram(ATowards, AFrom, AData);
  LDatagram.Info.Local := ALocal;
  Connection(ATowards).HandleDatagram(FClock.Now, LDatagram);
  DrainEvents;
end;

procedure TSupportQuicPair.InjectFrom(ATowards: TQuicSide; const AFrom: TQuicAddress;
  const AData: TBytes);
begin
  InjectFrom(ATowards, AFrom, AData, TQuicEcn.NotEct);
end;

procedure TSupportQuicPair.InjectFrom(ATowards: TQuicSide; const AFrom: TQuicAddress;
  const AData: TBytes; AEcn: TQuicEcn);
var
  LDatagram: TSupportQuicDatagram;
begin
  LDatagram := Default(TSupportQuicDatagram);
  LDatagram.Ecn := AEcn;
  LDatagram.Towards := ATowards;
  LDatagram.From := AFrom;
  LDatagram.DeliverAt := FClock.Now;
  LDatagram.Order := 0;
  LDatagram.Data := AData;
  Route(LDatagram);
  DrainEvents;
end;

function TSupportQuicPair.EndpointEventCount(ASide: TQuicSide;
  AKind: TQuicEndpointEventKind): Int32;
var
  LI: Int32;
begin
  DrainEvents;
  Result := 0;
  for LI := 0 to FEndpointEvents[ASide].Count - 1 do
    if FEndpointEvents[ASide][LI].Kind = AKind then
      Inc(Result);
end;

function TSupportQuicPair.EndpointEvent(ASide: TQuicSide; AKind: TQuicEndpointEventKind;
  AIndex: Int32): TQuicEndpointEvent;
var
  LI: Int32;
begin
  DrainEvents;
  for LI := 0 to FEndpointEvents[ASide].Count - 1 do
    if FEndpointEvents[ASide][LI].Kind = AKind then
    begin
      if AIndex = 0 then
        Exit(FEndpointEvents[ASide][LI]);
      Dec(AIndex);
    end;
  Result := Default(TQuicEndpointEvent);
end;

function TSupportQuicPair.ClientAddress: TQuicAddress;
begin
  Result := FClientAddress;
end;

function TSupportQuicPair.ServerAcceptsToken(const AToken: TBytes;
  const ARemote: TQuicAddress): Boolean;
var
  LContents: TQuicTokenContents;
begin
  Result := FTokenCodec.Open(AToken, FServerEndpoint.WallClock.NowUnixMillis,
    ARemote, TQuicVersions.V1, FServerConfig.RetryTokenLifetimeMs,
    FServerConfig.NewTokenLifetimeMs, LContents) = TQuicTokenCheck.Valid;
end;

function TSupportQuicPair.Misdirected: Int32;
begin
  Result := FMisdirected;
end;

function TSupportQuicPair.Datagram(ATowards: TQuicSide; const AFrom: TQuicAddress;
  const AData: TBytes): TQuicConnectionDatagram;
begin
  Result := Datagram(ATowards, AFrom, AData, TQuicEcn.NotEct);
end;

function TSupportQuicPair.Datagram(ATowards: TQuicSide; const AFrom: TQuicAddress;
  const AData: TBytes; AEcn: TQuicEcn): TQuicConnectionDatagram;
begin
  Result := Default(TQuicConnectionDatagram);
  if ATowards = TQuicSide.Client then
    Result.Info.Local := ClientLocal
  else
    Result.Info.Local := ServerLocal;
  Result.Info.Remote := AFrom;
  Result.Info.Ecn := AEcn;
  Result.Data := System.Copy(AData);
  Result.Offset := 0;
  Result.Length := System.Length(AData);
  Result.ReceivedAt := FClock.Now;
end;

procedure TSupportQuicPair.Accept(const AData: TBytes; const AFrom: TQuicAddress);
var
  LHeader: TQuicPacketHeader;
  LCid, LClientCid, LDcid: TBytes;
  LVersions: TArray<UInt32>;
  LI: Int32;
  LSupported: Boolean;
  LAdmission: TQuicServerAdmission;
  LTrace: IQuicTraceSink;
begin
  if (System.Length(AData) < 1200) or not TQuicPacketHeader.TryParse(AData, 0,
    System.Length(AData), System.Length(ServerCid), LHeader) or
    (LHeader.Form <> TQuicHeaderForm.Long) or (LHeader.PacketType <> TQuicPacketType.Initial) or
    (LHeader.DcidLength < 8) then
    Exit;
  LSupported := False;
  LVersions := FServerEndpoint.SupportedVersions;
  for LI := 0 to System.Length(LVersions) - 1 do
    LSupported := LSupported or (LVersions[LI] = LHeader.Version);
  if not LSupported then
    Exit;
  SetLength(LCid, System.Length(ServerCid));
  Move(ServerCid[0], LCid[0], System.Length(LCid));
  if ServerZeroLengthCid then
    LCid := nil;
  LClientCid := System.Copy(AData, LHeader.ScidOffset, LHeader.ScidLength);
  LDcid := System.Copy(AData, LHeader.DcidOffset, LHeader.DcidLength);
  FOriginalDcid := LDcid;
  LAdmission := Default(TQuicServerAdmission);
  LAdmission.Local := ServerLocal;
  if ServerAdmissionLocal.Family <> TQuicAddressFamily.None then
    LAdmission.Local := ServerAdmissionLocal;
  if (FServerConfig.PreferredAddressIpv4.Family <> TQuicAddressFamily.None) or
    (FServerConfig.PreferredAddressIpv6.Family <> TQuicAddressFamily.None) then
  begin
    NewIssuedCid(TQuicSide.Server, LAdmission.PreferredCid, LAdmission.PreferredResetToken);
    FNextCidSequence[TQuicSide.Server] := 2;
  end;
  if SendNewTokens then
  begin
    LAdmission.TokenCodec := FTokenCodec;
    LAdmission.WallClock := FServerEndpoint.WallClock;
  end;
  LTrace := FServerTrace;
  if NoTrace then
    LTrace := nil;
  FServer := TQuicConnection.CreateServer(FServerEndpoint, FServerEndpoint.PathMtu,
    FServerConfig, LTrace, LCid, LClientCid, LDcid, LHeader.Version, AFrom, FClock.Now,
    LAdmission) as IQuicConnectionIo;
end;

procedure TSupportQuicPair.Route(const ADatagram: TSupportQuicDatagram);
var
  LArrived: TQuicConnectionDatagram;
begin
  if ADatagram.Towards = TQuicSide.Client then
  begin
    if FClient <> nil then
    begin
      LArrived := Datagram(TQuicSide.Client, ADatagram.From, ADatagram.Data, ADatagram.Ecn);
      if ADatagram.ToAddress.Family <> TQuicAddressFamily.None then
        LArrived.Info.Local := ADatagram.ToAddress;
      FClient.HandleDatagram(FClock.Now, LArrived);
    end;
    Exit;
  end;
  Inc(FBytesToServer, System.Length(ADatagram.Data));
  if FServer = nil then
    Accept(ADatagram.Data, ADatagram.From);
  if FServer <> nil then
  begin
    LArrived := Datagram(TQuicSide.Server, ADatagram.From, ADatagram.Data, ADatagram.Ecn);
    if ADatagram.ToAddress.Family <> TQuicAddressFamily.None then
      LArrived.Info.Local := ADatagram.ToAddress;
    FServer.HandleDatagram(FClock.Now, LArrived);
  end;
end;

procedure TSupportQuicPair.Deliver(ASide: TQuicSide; const AData: TBytes);
var
  LFrom: TQuicAddress;
begin
  if ASide = TQuicSide.Client then
    LFrom := Address(ServerPort)
  else
    LFrom := FClientAddress;
  InjectFrom(ASide, LFrom, AData);
end;

procedure TSupportQuicPair.FlushSide(ASide: TQuicSide);
var
  LConnection: IQuicConnectionIo;
  LTransmit: TQuicTransmit;
  LSent: TSupportQuicSent;
  LCount: Int32;
  LTowards: TQuicSide;
  LFrom, LTo: TQuicAddress;
  LOther: Boolean;
begin
  LConnection := Connection(ASide);
  if LConnection = nil then
    Exit;
  LTowards := ASide.Peer;
  LCount := 0;
  while LConnection.PollTransmit(FClock.Now, 1, FBuffer, 0, Capacity, LTransmit) do
  begin
    Inc(LCount);
    if LCount > MaxDatagramsPerFlush then
      raise EInvalidOpException.CreateRes(@SRunaway);
    LSent.Towards := LTowards;
    LSent.SentAt := FClock.Now;
    LSent.Data := System.Copy(FBuffer, 0, LTransmit.Size);
    LSent.Local := LTransmit.Local;
    LSent.Remote := LTransmit.Remote;
    LSent.Ecn := LTransmit.Ecn;
    FSent.Add(LSent);
    if ASide = TQuicSide.Server then
      Inc(FBytesFromServer, LTransmit.Size);
    LTo := Default(TQuicAddress);
    if ASide = TQuicSide.Client then
    begin
      LFrom := FClientAddress;
      if Holds(FOtherAddresses, LTransmit.Local) then
        LFrom := LTransmit.Local;
      if Holds(FCutAddresses, LFrom) or Holds(FCutServerAddresses, LTransmit.Remote) then
        Continue;
      if Holds(FServerAddresses, LTransmit.Remote) then
        LTo := LTransmit.Remote;
    end
    else
    begin
      LFrom := Address(ServerPort);
      if Holds(FServerAddresses, LTransmit.Local) then
        LFrom := LTransmit.Local;
      if Holds(FCutAddresses, LTransmit.Remote) or Holds(FCutServerAddresses, LFrom) then
        Continue;
      LOther := Holds(FOtherAddresses, LTransmit.Remote);
      if LOther then
        LTo := LTransmit.Remote;
      // what the server sends to an address the client has left is lost
      if not LOther and
        not TConnectionPaths.SameAddress(LTransmit.Remote, FClientAddress) then
      begin
        Inc(FMisdirected);
        Continue;
      end;
    end;
    if FLostBursts[LTowards].IndexOf(FBursts[LTowards]) < 0 then
      FLink.Send(LTowards, FClock.Now, LFrom, LTo, LSent.Data, LSent.Ecn);
  end;
  if LCount > 0 then
    Inc(FBursts[LTowards]);
end;

procedure TSupportQuicPair.LoseBurst(ATowards: TQuicSide; AIndex: Int32);
begin
  FLostBursts[ATowards].Add(AIndex);
end;

function TSupportQuicPair.Bursts(ATowards: TQuicSide): Int32;
begin
  Result := FBursts[ATowards];
end;

procedure TSupportQuicPair.Flush;
begin
  FlushSide(TQuicSide.Client);
  FlushSide(TQuicSide.Server);
  DrainEvents;
end;

procedure TSupportQuicPair.DrainEvents;
var
  LSide: TQuicSide;
  LConnection: IQuicConnectionIo;
  LEvent: TQuicConnectionEvent;
  LEndpointEvent: TQuicEndpointEvent;
  LReply: TQuicEndpointReply;
  LI: Int32;
begin
  for LSide := Low(TQuicSide) to High(TQuicSide) do
  begin
    LConnection := Connection(LSide);
    if LConnection = nil then
      Continue;
    while LConnection.TryNextEvent(LEvent) do
      FEvents[LSide].Add(LEvent);
    while LConnection.TryNextEndpointEvent(LEndpointEvent) do
    begin
      FEndpointEvents[LSide].Add(LEndpointEvent);
      if LEndpointEvent.Kind = TQuicEndpointEventKind.Drained then
        Inc(FDrained[LSide])
      else if IssueConnectionIds and not (LSide in NoIdsFrom) and
        (LEndpointEvent.Kind = TQuicEndpointEventKind.NeedConnectionIds) then
      begin
        LReply := Default(TQuicEndpointReply);
        SetLength(LReply.ConnectionIds, LEndpointEvent.Count);
        for LI := 0 to LEndpointEvent.Count - 1 do
        begin
          // sequence numbers go up by one from 1 (RFC 9000 5.1.1)
          LReply.ConnectionIds[LI].Sequence := FNextCidSequence[LSide];
          Inc(FNextCidSequence[LSide]);
          NewIssuedCid(LSide, LReply.ConnectionIds[LI].Cid,
            LReply.ConnectionIds[LI].ResetToken);
        end;
        LConnection.HandleEndpointReply(LReply);
      end;
    end;
  end;
end;

function TSupportQuicPair.NextInstant(out AWhen: TQuicInstant): Boolean;
var
  LSide: TQuicSide;
  LConnection: IQuicConnectionIo;
  LDeadline: TQuicInstant;
begin
  Result := FLink.TryNextDelivery(AWhen);
  for LSide := Low(TQuicSide) to High(TQuicSide) do
  begin
    LConnection := Connection(LSide);
    if (LConnection <> nil) and LConnection.NextTimeout(LDeadline) and
      ((not Result) or (LDeadline < AWhen)) then
    begin
      AWhen := LDeadline;
      Result := True;
    end;
  end;
end;

function TSupportQuicPair.Step: Boolean;
var
  LWhen, LDeadline: TQuicInstant;
  LDatagram: TSupportQuicDatagram;
  LSide: TQuicSide;
  LConnection: IQuicConnectionIo;
begin
  Flush;
  Result := NextInstant(LWhen);
  if not Result then
    Exit;
  FClock.AdvanceTo(LWhen);
  while FLink.TryDeliver(FClock.Now, LDatagram) do
    Route(LDatagram);
  for LSide := Low(TQuicSide) to High(TQuicSide) do
  begin
    LConnection := Connection(LSide);
    if (LConnection <> nil) and LConnection.NextTimeout(LDeadline) and
      (LDeadline <= FClock.Now) then
      LConnection.HandleTimeout(FClock.Now);
  end;
  Flush;
end;

procedure TSupportQuicPair.RunFor(ADuration: TQuicDuration);
var
  LEnd, LWhen: TQuicInstant;
  LSteps: Int32;
begin
  LEnd := FClock.Now + ADuration;
  Flush;
  LSteps := 0;
  while NextInstant(LWhen) and (LWhen <= LEnd) do
  begin
    Step;
    Inc(LSteps);
    if LSteps > MaxStepsPerRun then
      raise EInvalidOpException.CreateRes(@SRunaway);
  end;
  FClock.AdvanceTo(LEnd);
  Flush;
end;

function TSupportQuicPair.Handshake(AMaxDuration: TQuicDuration): Boolean;
var
  LEnd: TQuicInstant;
  LSteps: Int32;
begin
  LEnd := FClock.Now + AMaxDuration;
  LSteps := 0;
  repeat
    if (FServer <> nil) and (FClient.State = TQuicConnectionState.Established) and
      (FServer.State = TQuicConnectionState.Established) and
      Saw(TQuicSide.Client, TQuicConnectionEventKind.HandshakeConfirmed) then
      Exit(True);
    if (FClient.State > TQuicConnectionState.Established) or
      ((FServer <> nil) and (FServer.State > TQuicConnectionState.Established)) then
      Exit(False);
    Inc(LSteps);
    if (LSteps > MaxStepsPerRun) or (not Step) then
      Exit(False);
  until FClock.Now > LEnd;
  Result := False;
end;

function TSupportQuicPair.GetEvents(ASide: TQuicSide): TList<TQuicConnectionEvent>;
begin
  DrainEvents;
  Result := FEvents[ASide];
end;

function TSupportQuicPair.TryEvent(ASide: TQuicSide; AIndex: Int32;
  out AEvent: TQuicConnectionEvent): Boolean;
var
  LEvents: TList<TQuicConnectionEvent>;
begin
  LEvents := GetEvents(ASide);
  Result := AIndex < LEvents.Count;
  if Result then
    AEvent := LEvents[AIndex]
  else
    AEvent := Default(TQuicConnectionEvent);
end;

function TSupportQuicPair.Saw(ASide: TQuicSide; AKind: TQuicConnectionEventKind): Boolean;
begin
  Result := EventCount(ASide, AKind) > 0;
end;

function TSupportQuicPair.EventCount(ASide: TQuicSide;
  AKind: TQuicConnectionEventKind): Int32;
var
  LI: Int32;
  LEvents: TList<TQuicConnectionEvent>;
begin
  LEvents := GetEvents(ASide);
  Result := 0;
  for LI := 0 to LEvents.Count - 1 do
    if LEvents[LI].Kind = AKind then
      Inc(Result);
end;

function TSupportQuicPair.LostError(ASide: TQuicSide): TQuicConnectionError;
var
  LI: Int32;
  LEvents: TList<TQuicConnectionEvent>;
begin
  LEvents := GetEvents(ASide);
  for LI := 0 to LEvents.Count - 1 do
    if LEvents[LI].Kind = TQuicConnectionEventKind.ConnectionLost then
      Exit(LEvents[LI].Error);
  Result := Default(TQuicConnectionError);
end;

function TSupportQuicPair.DrainedCount(ASide: TQuicSide): Int32;
begin
  DrainEvents;
  Result := FDrained[ASide];
end;

function TSupportQuicPair.SentCount: Int32;
begin
  Result := FSent.Count;
end;

function TSupportQuicPair.Sent(AIndex: Int32): TSupportQuicSent;
begin
  Result := FSent[AIndex];
end;

class function TSupportQuicPair.Pattern(ALength: Int32; ASeed: Byte): TBytes;
var
  LI: Int32;
begin
  Result := nil;
  SetLength(Result, ALength);
  for LI := 0 to ALength - 1 do
    Result[LI] := Byte(LI * 31 + (LI shr 8) + ASeed);
end;

function TSupportQuicPair.Receive(ASide: TQuicSide; AId: UInt64; ALength: Int32;
  AMaxDuration: TQuicDuration; out AData: TBytes): Boolean;
var
  LStreams: IQuicStreams;
  LEnd: TQuicInstant;
  LAccepted: UInt64;
  LKnown, LFinished: Boolean;
  LRead, LCount, LSteps: Int32;
begin
  AData := nil;
  // room to see a stream that is longer than expected
  SetLength(AData, ALength + 1);
  LCount := 0;
  LKnown := False;
  LFinished := False;
  LSteps := 0;
  LEnd := FClock.Now + AMaxDuration;
  repeat
    if Connection(ASide) <> nil then
    begin
      LStreams := Connection(ASide).Streams;
      while (not LKnown) and LStreams.TryAccept(
        TQuicStreamDirection((AId shr 1) and 1), LAccepted) do
        LKnown := LAccepted = AId;
      if LKnown then
        repeat
          LRead := LStreams.Read(AId, AData, LCount, System.Length(AData) - LCount, LFinished);
          Inc(LCount, LRead);
        until LFinished or (LRead = 0);
      LStreams := nil;
    end;
    Inc(LSteps);
  until LFinished or (LSteps > MaxStepsPerRun) or (not Step) or (FClock.Now > LEnd);
  SetLength(AData, LCount);
  Result := LFinished;
end;

function TSupportQuicPair.Transfer(AFrom: TQuicSide; const AData: TBytes;
  AMaxDuration: TQuicDuration): Boolean;
var
  LSender, LReceiver: IQuicStreams;
  LEnd: TQuicInstant;
  LId, LAccepted: UInt64;
  LOpen, LKnown, LFinished: Boolean;
  LRead, LCount, LWritten, LSteps: Int32;
  LReceived: TBytes;
begin
  LReceived := nil;
  SetLength(LReceived, System.Length(AData) + 1);
  LId := 0;
  LCount := 0;
  LWritten := 0;
  LOpen := False;
  LKnown := False;
  LFinished := False;
  LSteps := 0;
  LEnd := FClock.Now + AMaxDuration;
  repeat
    LSender := Connection(AFrom).Streams;
    if not LOpen then
      LOpen := LSender.TryOpen(TQuicStreamDirection.Unidirectional, LId);
    if LOpen and (LWritten >= 0) then
    begin
      Inc(LWritten, LSender.Write(LId, AData, LWritten, System.Length(AData) - LWritten));
      if LWritten = System.Length(AData) then
      begin
        LSender.Finish(LId);
        LWritten := -1;
      end;
    end;
    LSender := nil;
    if Connection(AFrom.Peer) <> nil then
    begin
      LReceiver := Connection(AFrom.Peer).Streams;
      while LOpen and (not LKnown) and
        LReceiver.TryAccept(TQuicStreamDirection.Unidirectional, LAccepted) do
        LKnown := LAccepted = LId;
      if LKnown then
        repeat
          LRead := LReceiver.Read(LId, LReceived, LCount, System.Length(LReceived) - LCount,
            LFinished);
          Inc(LCount, LRead);
        until LFinished or (LRead = 0);
      LReceiver := nil;
    end;
    Inc(LSteps);
  until LFinished or (LSteps > MaxStepsPerRun) or (not Step) or (FClock.Now > LEnd);
  SetLength(LReceived, LCount);
  Result := LFinished and (LCount = System.Length(AData)) and
    ((LCount = 0) or CompareMem(@LReceived[0], @AData[0], LCount));
end;

{ TSupportQuicSetup }

constructor TSupportQuicSetup.CreateMock;
begin
  Create(TMockQuicCryptoProvider.Create as IQuicCryptoProvider,
    TMockQuicTlsClientFactory.Create as IQuicTlsClientFactory,
    TMockQuicTlsServerFactory.Create as IQuicTlsServerFactory);
end;

constructor TSupportQuicSetup.Create(const ACrypto: IQuicCryptoProvider;
  const AClientTls: IQuicTlsClientFactory; const AServerTls: IQuicTlsServerFactory);
begin
  inherited Create;
  Crypto := ACrypto;
  ClientTls := AClientTls;
  ServerTls := AServerTls;
  ClientTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  ServerTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  ClientEndpoint := TQuicEndpointConfigBuilder.Create(ACrypto) as IQuicEndpointConfigBuilder;
  ServerEndpoint := TQuicEndpointConfigBuilder.Create(ACrypto) as IQuicEndpointConfigBuilder;
  Seed := 1;
  ServerMigration := True;
  PreferredMigration := True;
end;

procedure TSupportQuicSetup.WithoutPathMtu;
var
  LSettings: TQuicPathMtuSettings;
begin
  LSettings := TQuicPathMtuSettings.Default;
  LSettings.Enabled := False;
  ClientEndpoint.WithPathMtu(LSettings);
  ServerEndpoint.WithPathMtu(LSettings);
end;

function TSupportQuicSetup.MockClient: TMockQuicTlsClientFactory;
begin
  Result := ClientTls as TMockQuicTlsClientFactory;
end;

function TSupportQuicSetup.MockServer: TMockQuicTlsServerFactory;
begin
  Result := ServerTls as TMockQuicTlsServerFactory;
end;

function TSupportQuicSetup.NewPair: TSupportQuicPair;
var
  LClientBuilder: IQuicClientConfigBuilder;
  LServerBuilder: IQuicServerConfigBuilder;
begin
  LClientBuilder := TQuicClientConfigBuilder.Create(ClientTls) as IQuicClientConfigBuilder;
  LClientBuilder.WithTransport(ClientTransport.Build);
  if ClientVersion <> 0 then
    LClientBuilder.WithVersion(ClientVersion);
  if ClientInitialDcidLength <> 0 then
    LClientBuilder.WithInitialDcidLength(ClientInitialDcidLength);
  LServerBuilder := TQuicServerConfigBuilder.Create(ServerTls)
    as IQuicServerConfigBuilder;
  LServerBuilder.WithTransport(ServerTransport.Build);
  LServerBuilder.WithTokenKey(TSupportQuicPair.TokenKey);
  LServerBuilder.WithEarlyData(EarlyData);
  LServerBuilder.WithApplicationEarlyDataContext(EarlyDataContext);
  LServerBuilder.WithMigration(ServerMigration);
  if (PreferredAddressIpv4.Family <> TQuicAddressFamily.None) or
    (PreferredAddressIpv6.Family <> TQuicAddressFamily.None) then
    LServerBuilder.WithPreferredAddress(PreferredAddressIpv4, PreferredAddressIpv6);
  LClientBuilder.WithPreferredAddressMigration(PreferredMigration);
  Result := TSupportQuicPair.Create(ClientEndpoint.Build, ServerEndpoint.Build,
    LClientBuilder.Build, LServerBuilder.Build, Seed);
end;

end.
