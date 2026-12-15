{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

/// <summary>What the interop client and server share: the test case, the trace they read their
/// results from, and the socket, address and file chores.</summary>
unit QuicInteropSupport;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  QlpQuicConnectSteps,
  SysUtils,
  Classes,
  SyncObjs,
  Generics.Collections,
  TlpIKeyLog,
  TlpKeyLog,
  QlpQuicCommonTypes,
  QlpQuicVersions,
  QlpQuicConnectionHandle,
  QlpQuicConnectionTypes,
  QlpQuicPacketHeader,
  QlpQuicTraceTypes,
  QlpIQuicTraceSink,
  QlpQuicNetTypes,
  QlpIQuicHostResolver,
  QlpQuicHostResolver,
  QlpIQuicNetSocket,
  QlpQuicUdpSocket;

type
  /// <summary>What the program was asked to do.</summary>
  TQuicInteropOptions = class(TObject)
  public
  var
    TestCase, Listen, CertFile, KeyFile, WwwDir: string;
    CaFile, DownloadDir, KeyLogFile, QlogDir, ServerName: string;
    Port: UInt16;
    TraceToErrors: Boolean;
    // the client moves to another port once the first bytes are in
    Rebind: Boolean;
    Urls: TArray<string>;
  end;

  /// <summary>Counts, for one connection, what only its trace tells. It is written on the I/O
  /// thread and read on others.</summary>
  TQuicInteropTrace = class sealed(TInterfacedObject, IQuicTraceSink)
  strict private
  var
    FLock: TCriticalSection;
    FEcho: Boolean;
    FLocalKeyUpdates, FPeerKeyUpdates: Int32;
    FRetried: Boolean;
    FInner: IQuicTraceSink;
  public
    /// <summary>AInner, which may be nil, is handed every event too.</summary>
    constructor Create(AEcho: Boolean; const AInner: IQuicTraceSink);
    destructor Destroy; override;
    procedure Write(const AEvent: TQuicTraceEvent);
    function LocalKeyUpdates: Int32;
    function PeerKeyUpdates: Int32;
    /// <summary>A client took a Retry.</summary>
    function Retried: Boolean;
  end;

  /// <summary>
  /// Makes the traces of an endpoint and keeps each by its connection handle until it is
  /// taken. Safe from any thread. A limit of the endpoint: a connection that ends while it
  /// waits to be accepted frees its handle, and one accepted on that handle meanwhile replaces
  /// its trace, so that when the first is taken at last it reports the trace of the second.
  /// This takes the accept loop to lag by more than a closing period, which only a server
  /// whose threads are all busy does, and it falsifies the statistics of a result line
  /// alone.
  /// </summary>
  TQuicInteropTraces = class sealed(TInterfacedObject, IQuicTraceSinkFactory)
  strict private
  var
    FLock: TCriticalSection;
    FEcho: Boolean;
    FByHandle: TDictionary<TQuicConnectionHandle, IQuicTraceSink>;
    FInner: IQuicTraceSinkFactory;
    function NewTrace(const AInner: IQuicTraceSink): IQuicTraceSink;
  public
    /// <summary>The sinks of AInner, which may be nil, are handed every event too.</summary>
    constructor Create(AEcho: Boolean; const AInner: IQuicTraceSinkFactory);
    destructor Destroy; override;
    function CreateSink(AHandle: TQuicConnectionHandle): IQuicTraceSink;
    /// <summary>The trace of the connection that has AHandle, a TQuicInteropTrace; one that
    /// counted nothing when there is none. Taken while that connection is alive, before the
    /// handle is another's.</summary>
    function Take(AHandle: TQuicConnectionHandle): IQuicTraceSink;
  end;

  /// <summary>Appends the secrets of each connection to a file in the SSLKEYLOGFILE
  /// format.</summary>
  TQuicInteropKeyLog = class sealed(TInterfacedObject, IKeyLog)
  strict private
  var
    FStream: TFileStream;
  public
    constructor Create(const APath: string);
    destructor Destroy; override;
    procedure Log(const ALabel: string; const AClientRandom, ASecret: TBytes);
  end;

  TQuicInteropSupport = class sealed(TObject)
  strict private
    // an IPv6 socket names an IPv4 peer by its mapped address
    class function FamilyName(const AAddress: TQuicAddress): string; static;
  public
  const
    // the codes a program ends with; the interop runner reads 127 as "unsupported"
    ExitOk = 0;
    ExitFailed = 1;
    ExitUsage = 2;
    ExitUnsupported = 127;
    /// <summary>The test cases both roles run; the runner gives its other cells one of
    /// these.</summary>
    class function IsSupported(const ATestCase: string): Boolean; static;
    /// <summary>The versions of both roles, by preference: version 2 first where the test
    /// asks for it, version 1 alone elsewhere, so no peer moves a connection off version 1
    /// (RFC 9368 2.3).</summary>
    class function Versions(const ATestCase: string): TArray<UInt32>; static;
    class function ReadFileBytes(const APath: string): TBytes; static;
    /// <summary>An IPv4 or IPv6 literal (TQuicAddress.TryParse), as an address of APort.
    /// </summary>
    class function TryLiteral(const AText: string; APort: UInt16;
      out AAddress: TQuicAddress): Boolean; static;
    /// <summary>The first address of AHost, as the library resolver gives it (TryResolve of
    /// TQuicSystemHostResolver): an IP literal is itself, localhost and any name ending in
    /// .localhost give ::1 whatever the hosts file says (RFC 6761 6.3), and any other name is
    /// asked of the system resolver, which reads the hosts file and the DNS and puts its
    /// addresses in its own order. False, with the reason in AError, for a name with no
    /// address and for a text that is not a host.</summary>
    class function TryResolve(const AHost: string; APort: UInt16;
      out AAddress: TQuicAddress; out AError: TQuicResolveError): Boolean; overload; static;
    /// <summary>TryResolve with AResolver in place of the system resolver, which is asked only
    /// for a name that is neither a literal nor a localhost name. Raises EQuicArgumentException
    /// for a nil AResolver.</summary>
    class function TryResolve(const AHost: string; APort: UInt16;
      const AResolver: IQuicHostResolver; out AAddress: TQuicAddress;
      out AError: TQuicResolveError): Boolean; overload; static;
    /// <summary>Asks for room for the bursts of a transfer, of which the system may grant
    /// less, and writes one line with the sizes it then reports.</summary>
    // a UDP socket on AAddress with the buffers the tests need, which it reports
    class function OpenSocket(const AAddress: TQuicAddress): IQuicDatagramSocket; static;
    /// <summary>One line that a script reads what a connection did from.</summary>
    class function ResultLine(const ARole: string; const AInfo: TQuicNetConnectionInfo;
      ATrace: TQuicInteropTrace; ARetry: Boolean; AFiles: Int32): string; static;
    /// <summary>Writes a line to standard output at once. Safe from any thread.</summary>
    class procedure Say(const ALine: string); static;
  end;

implementation

const
  SocketBufferSize = 4 * 1024 * 1024;

var
  // the lines of the threads, and of the trace echo, are written whole
  OutputLock: TCriticalSection;

{ TQuicInteropTrace }

constructor TQuicInteropTrace.Create(AEcho: Boolean; const AInner: IQuicTraceSink);
begin
  inherited Create;
  FInner := AInner;
  FLock := TCriticalSection.Create;
  FEcho := AEcho;
end;

destructor TQuicInteropTrace.Destroy;
begin
  FLock.Free;
  inherited Destroy;
end;

procedure TQuicInteropTrace.Write(const AEvent: TQuicTraceEvent);
const
  Names: array[TQuicTraceEventKind] of string = ('started', 'version', 'parameters', 'sent',
    'received', 'dropped', 'lost', 'metrics', 'key-updated', 'key-discarded', 'state', 'ecn',
    'mtu', 'closed');
begin
  if FInner <> nil then
    FInner.Write(AEvent);
  // only what is counted takes the lock: an event comes with every packet
  if (AEvent.Kind = TQuicTraceEventKind.KeyUpdated) or
    ((AEvent.Kind = TQuicTraceEventKind.PacketReceived) and
    (AEvent.PacketType = TQuicPacketType.Retry)) then
  begin
    FLock.Acquire;
    try
      if AEvent.Kind = TQuicTraceEventKind.PacketReceived then
        FRetried := True
      else if AEvent.Reason = TQuicTraceReason.LocalKeyUpdate then
        Inc(FLocalKeyUpdates)
      else
        Inc(FPeerKeyUpdates);
    finally
      FLock.Release;
    end;
  end;
  if (not FEcho) or (AEvent.Kind = TQuicTraceEventKind.MetricsUpdated) then
    Exit;
  OutputLock.Acquire;
  try
    System.Writeln(ErrOutput, AEvent.Time, ' ', Names[AEvent.Kind], ' ', Ord(AEvent.Space), ' ',
      AEvent.PacketNumber, ' ', AEvent.Size, ' ', Ord(AEvent.PacketType), ' ',
      Ord(AEvent.Reason));
    System.Flush(ErrOutput);
  finally
    OutputLock.Release;
  end;
end;

function TQuicInteropTrace.LocalKeyUpdates: Int32;
begin
  FLock.Acquire;
  try
    Result := FLocalKeyUpdates;
  finally
    FLock.Release;
  end;
end;

function TQuicInteropTrace.PeerKeyUpdates: Int32;
begin
  FLock.Acquire;
  try
    Result := FPeerKeyUpdates;
  finally
    FLock.Release;
  end;
end;

function TQuicInteropTrace.Retried: Boolean;
begin
  FLock.Acquire;
  try
    Result := FRetried;
  finally
    FLock.Release;
  end;
end;

{ TQuicInteropTraces }

constructor TQuicInteropTraces.Create(AEcho: Boolean; const AInner: IQuicTraceSinkFactory);
begin
  inherited Create;
  FInner := AInner;
  FLock := TCriticalSection.Create;
  FByHandle := TDictionary<TQuicConnectionHandle, IQuicTraceSink>.Create;
  FEcho := AEcho;
end;

destructor TQuicInteropTraces.Destroy;
begin
  FByHandle.Free;
  FLock.Free;
  inherited Destroy;
end;

function TQuicInteropTraces.NewTrace(const AInner: IQuicTraceSink): IQuicTraceSink;
begin
  Result := TQuicInteropTrace.Create(FEcho, AInner);
end;

function TQuicInteropTraces.CreateSink(AHandle: TQuicConnectionHandle): IQuicTraceSink;
var
  LTrace: IQuicTraceSink;
  LInner: IQuicTraceSink;
begin
  LInner := nil;
  if FInner <> nil then
    LInner := FInner.CreateSink(AHandle);
  LTrace := NewTrace(LInner);
  FLock.Acquire;
  try
    FByHandle.AddOrSetValue(AHandle, LTrace);
  finally
    FLock.Release;
  end;
  Result := LTrace;
end;

function TQuicInteropTraces.Take(AHandle: TQuicConnectionHandle): IQuicTraceSink;
var
  LFound: Boolean;
begin
  FLock.Acquire;
  try
    LFound := FByHandle.TryGetValue(AHandle, Result);
    if LFound then
      FByHandle.Remove(AHandle);
  finally
    FLock.Release;
  end;
  if not LFound then
    Result := NewTrace(nil);
end;

{ TQuicInteropKeyLog }

constructor TQuicInteropKeyLog.Create(const APath: string);
begin
  inherited Create;
  if FileExists(APath) then
    FStream := TFileStream.Create(APath, fmOpenReadWrite or fmShareDenyNone)
  else
    FStream := TFileStream.Create(APath, fmCreate or fmShareDenyNone);
  FStream.Seek(0, soEnd);
end;

destructor TQuicInteropKeyLog.Destroy;
begin
  FStream.Free;
  inherited Destroy;
end;

procedure TQuicInteropKeyLog.Log(const ALabel: string; const AClientRandom, ASecret: TBytes);
var
  LLine: TBytes;
begin
  LLine := TEncoding.ASCII.GetBytes(TNssKeyLogFormat.Line(ALabel, AClientRandom, ASecret) +
    #10);
  FStream.WriteBuffer(LLine[0], System.Length(LLine));
end;

{ TQuicInteropSupport }

class function TQuicInteropSupport.IsSupported(const ATestCase: string): Boolean;
const
  Supported: array[0..12] of string = ('handshake', 'transfer', 'multiplexing', 'retry',
    'resumption', 'zerortt', 'chacha20', 'keyupdate', 'v2', 'ipv6', 'multiconnect', 'ecn',
    'connectionmigration');
var
  LI: Int32;
begin
  for LI := Low(Supported) to High(Supported) do
    if Supported[LI] = ATestCase then
      Exit(True);
  Result := False;
end;

class function TQuicInteropSupport.Versions(const ATestCase: string): TArray<UInt32>;
begin
  if ATestCase = 'v2' then
    Result := TArray<UInt32>.Create(TQuicVersions.V2, TQuicVersions.V1)
  else
    Result := TArray<UInt32>.Create(TQuicVersions.V1);
end;

class function TQuicInteropSupport.ReadFileBytes(const APath: string): TBytes;
var
  LStream: TFileStream;
begin
  LStream := TFileStream.Create(APath, fmOpenRead or fmShareDenyWrite);
  try
    Result := nil;
    SetLength(Result, LStream.Size);
    if System.Length(Result) > 0 then
      LStream.ReadBuffer(Result[0], System.Length(Result));
  finally
    LStream.Free;
  end;
end;

class function TQuicInteropSupport.TryLiteral(const AText: string; APort: UInt16;
  out AAddress: TQuicAddress): Boolean;
begin
  Result := TQuicAddress.TryParse(AText, APort, AAddress);
end;

class function TQuicInteropSupport.TryResolve(const AHost: string; APort: UInt16;
  out AAddress: TQuicAddress; out AError: TQuicResolveError): Boolean;
begin
  Result := TryResolve(AHost, APort, TQuicSystemHostResolver.Create as IQuicHostResolver,
    AAddress, AError);
end;

class function TQuicInteropSupport.TryResolve(const AHost: string; APort: UInt16;
  const AResolver: IQuicHostResolver; out AAddress: TQuicAddress;
  out AError: TQuicResolveError): Boolean;
var
  LAddresses: TArray<TQuicAddress>;
begin
  Result := TQuicConnectSteps.TryResolve(AHost, APort, 0, AResolver, LAddresses, AError);
  if Result then
    AAddress := LAddresses[0]
  else
    AAddress := Default(TQuicAddress);
end;

class function TQuicInteropSupport.OpenSocket(const AAddress: TQuicAddress): IQuicDatagramSocket;
var
  LOptions: TQuicUdpSocketOptions;
  LUdp: TQuicUdpSocket;
begin
  LOptions := TQuicUdpSocketOptions.Default;
  LOptions.ReceiveBufferSize := SocketBufferSize;
  LOptions.SendBufferSize := SocketBufferSize;
  Result := TQuicUdpSocket.Open(AAddress, LOptions);
  LUdp := Result as TQuicUdpSocket;
  Say(Format('socket buffers: receive %d, send %d', [LUdp.ReceiveBufferSize,
    LUdp.SendBufferSize]));
end;

class function TQuicInteropSupport.FamilyName(const AAddress: TQuicAddress): string;
var
  LI: Int32;
  LMapped: Boolean;
begin
  LMapped := (AAddress.Octets[10] = $FF) and (AAddress.Octets[11] = $FF);
  for LI := 0 to 9 do
    LMapped := LMapped and (AAddress.Octets[LI] = 0);
  case AAddress.Family of
    TQuicAddressFamily.IPv4:
      Result := 'ipv4';
    TQuicAddressFamily.IPv6:
      if LMapped then
        Result := 'ipv4'
      else
        Result := 'ipv6';
  else
    Result := 'none';
  end;
end;

class function TQuicInteropSupport.ResultLine(const ARole: string;
  const AInfo: TQuicNetConnectionInfo; ATrace: TQuicInteropTrace; ARetry: Boolean;
  AFiles: Int32): string;
const
  EarlyNames: array[TQuicEarlyDataState] of string = ('not-attempted', 'pending', 'accepted',
    'rejected');
  ErrorNames: array[TQuicConnectionErrorKind] of string = ('none', 'transport-local',
    'transport-peer', 'application-local', 'application-peer', 'idle-timeout',
    'stateless-reset', 'version-negotiation', 'no-viable-path');
  YesNo: array[Boolean] of string = ('no', 'yes');
var
  LInfo: TQuicConnectionInfo;
  LError: TQuicConnectionError;
begin
  LInfo := AInfo.Connection;
  LError := AInfo.Error;
  Result := Format('result role=%s version=0x%s cipher=0x%s alpn=%s family=%s resumed=%s ' +
    'early-data=%s retry=%s key-updates-local=%d key-updates-peer=%d mtu=%d files=%d ' +
    'error=%s:%s',
    [ARole, LowerCase(IntToHex(Int64(LInfo.Version), 8)),
    LowerCase(IntToHex(LInfo.CipherSuite, 4)), TEncoding.ASCII.GetString(LInfo.Alpn),
    FamilyName(LInfo.Remote), YesNo[LInfo.Resumed], EarlyNames[LInfo.EarlyData],
    YesNo[ARetry], ATrace.LocalKeyUpdates, ATrace.PeerKeyUpdates, LInfo.MaxUdpPayloadSize,
    AFiles, ErrorNames[LError.Kind], UIntToStr(LError.Code)]);
end;

class procedure TQuicInteropSupport.Say(const ALine: string);
begin
  OutputLock.Acquire;
  try
    System.Writeln(ALine);
    System.Flush(Output);
  finally
    OutputLock.Release;
  end;
end;

initialization
  OutputLock := TCriticalSection.Create;

finalization
  OutputLock.Free;

end.
