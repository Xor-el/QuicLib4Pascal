{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

/// <summary>
/// One bulk download over loopback, in two processes. Run it as
/// TransferBench server &lt;chain&gt; &lt;private key&gt; &lt;port&gt; [os] [nogso] [nogro]
/// [nomtu]
/// TransferBench client &lt;roots&gt; &lt;port&gt; &lt;megabytes&gt; [aes128|chacha] [os]
/// [nogso] [nogro] [nomtu]
/// "os" takes the operating system's cryptography where there is any; "nogso" turns the
/// socket's send segmentation off; "nogro" keeps the system from joining received datagrams;
/// "nomtu" turns path MTU discovery off, so that every datagram has 1200 bytes. The server
/// serves one download and ends; without arguments the program prints this usage. Each side
/// prints its goodput, the process CPU seconds (all, in user mode and in the system) and the
/// same per 10^9 bytes (0 where they cannot be read), and what its socket did: datagrams,
/// calls and the time spent in them.
/// </summary>
unit TransferBenchmark;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
{$IFDEF QUICLIB_MSWINDOWS}
  Windows,
{$ENDIF}
  SysUtils,
  TlpICryptoProvider,
  TlpDefaultCryptoProvider,
  TlpOSCryptoProvider,
  TlpDefaultPkixProvider,
  TlpTlsPresets,
  TlpITlsConfig,
  TlpITlsConfigBuilder,
  TlpCertificateVerifierSource,
  TlpTlsCredential,
  QlpQuicCommonTypes,
  QlpQuicConfigTypes,
  QlpQuicConfigBuilders,
  QlpQuicEndpointTypes,
  QlpIQuicConfig,
  QlpIQuicCryptoProvider,
  QlpDefaultQuicCryptoProvider,
  QlpIQuicTls,
  QlpDefaultQuicTls,
  QlpIQuicMonotonicClock,
  QlpQuicSystemMonotonicClock,
  QlpQuicConnectionTypes,
  QlpQuicNetTypes,
  QlpIQuicNetSocket,
  QlpQuicUdpSocket,
  QlpIQuicNet,
  QlpQuicClient,
  QlpQuicServer;

type
  /// <summary>What a socket did, as a running total.</summary>
  TTransferCounters = record
    SentDatagrams, SendCalls, SendUs, ReceivedDatagrams, ReceiveCalls, ReceiveUs: Int64;
  end;

  /// <summary>A UDP socket that counts and times its sends and receives. The counters are
  /// written by the I/O thread and read without a lock, which is close enough here.</summary>
  TCountingSocket = class sealed(TInterfacedObject, IQuicDatagramSocket,
    IQuicSegmentedDatagramSocket, IQuicBatchReceiveDatagramSocket)
  strict private
  const
    SocketBufferBytes = 4 * 1024 * 1024;
  var
    FInner: IQuicSegmentedDatagramSocket;
    // the same socket, asked for once so that no timed call has to
    FBatched: IQuicBatchReceiveDatagramSocket;
    FCoalescing: Boolean;
    FClock: IQuicMonotonicClock;
    FCounters: TTransferCounters;
  public
    constructor Create(const ALocal: TQuicAddress; ASegmenting, ACoalescing: Boolean);
    function LocalAddress: TQuicAddress;
    function TrySend(const AData: TBytes; AOffset, ALength: Int32; const ARemote: TQuicAddress;
      AEcn: TQuicEcn): TQuicDatagramSendStatus;
    function TryReceive(const ABuffer: TBytes; out ALength: Int32; out ARemote: TQuicAddress;
      out AInfo: TQuicDatagramInfo): Boolean;
    function Wait(ATimeout: TQuicDuration; AWantWrite: Boolean): Boolean;
    function Capabilities: TQuicDatagramSocketCapabilities;
    procedure Wake;
    procedure Close;
    function SegmentLimit: Int32;
    function TrySendSegments(const AData: TBytes; AOffset, ALength, ASegmentSize: Int32;
      const ARemote: TQuicAddress; AEcn: TQuicEcn): TQuicDatagramSendStatus;
    function BatchBufferSize: Int32;
    function TryReceiveBatch(const ABuffer: TBytes; var ARuns: array of TQuicReceivedRun;
      out ACount: Int32): Boolean;
    property Counters: TTransferCounters read FCounters;
    /// <summary>Whether the system was left to join received datagrams.</summary>
    property Coalescing: Boolean read FCoalescing;
  end;

  TTransferBenchmark = class sealed(TObject)
  strict private
  const
    Protocol = 'transfer-bench';
    ChunkSize = 65536;
    UnsentBytes = 1024 * 1024;
    TimeoutMs = 60000;
  type
    /// <summary>The CPU time of the process, in microseconds.</summary>
    TCpuTimes = record
      UserUs, SystemUs: Int64;
    end;

    TMark = record
      WallUs: Int64;
      Cpu: TCpuTimes;
      Counters: TTransferCounters;
    end;
  strict private
    class function ProcessCpu: TCpuTimes; static;
    class function ReadFileBytes(const APath: string): TBytes; static;
    class function Loopback(APort: UInt16): TQuicAddress; static;
    class function Crypto: ICryptoProvider; static;
    class function HasOption(const AName: string): Boolean; static;
    class function EndpointConfig(const ACrypto: IQuicCryptoProvider): IQuicEndpointConfig;
      static;
    class function Mark(ASocket: TCountingSocket;
      const AClock: IQuicMonotonicClock): TMark; static;
    class procedure Report(const ARole: string; ABytes: Int64; const AFrom, ATo: TMark;
      ASuite: UInt16; ASegmenting, ACoalescing: Boolean); static;
    class procedure Serve; static;
    class procedure Download; static;
  public
    /// <summary>Returns 0 when the transfer ran, else 1.</summary>
    class function Run: Int32; static;
  end;

implementation

resourcestring
  SNoStream = 'no stream';
  SShort = 'the transfer ended short';

{ TCountingSocket }

constructor TCountingSocket.Create(const ALocal: TQuicAddress;
  ASegmenting, ACoalescing: Boolean);
var
  LOptions: TQuicUdpSocketOptions;
begin
  inherited Create;
  LOptions := TQuicUdpSocketOptions.Default;
  LOptions.ReceiveBufferSize := SocketBufferBytes;
  LOptions.SendBufferSize := SocketBufferBytes;
  LOptions.Segmentation := ASegmenting;
  LOptions.ReceiveCoalescing := ACoalescing;
  FInner := TQuicUdpSocket.Open(ALocal, LOptions) as IQuicSegmentedDatagramSocket;
  FCoalescing := ACoalescing;
  FBatched := FInner as IQuicBatchReceiveDatagramSocket;
  FClock := TQuicSystemMonotonicClock.Create as IQuicMonotonicClock;
end;

function TCountingSocket.LocalAddress: TQuicAddress;
begin
  Result := FInner.LocalAddress;
end;

function TCountingSocket.TrySend(const AData: TBytes; AOffset, ALength: Int32;
  const ARemote: TQuicAddress; AEcn: TQuicEcn): TQuicDatagramSendStatus;
var
  LStart: TQuicInstant;
begin
  LStart := FClock.Now;
  Result := FInner.TrySend(AData, AOffset, ALength, ARemote, AEcn);
  Inc(FCounters.SendUs, Int64(FClock.Now - LStart));
  Inc(FCounters.SendCalls);
  if Result = TQuicDatagramSendStatus.Sent then
    Inc(FCounters.SentDatagrams);
end;

function TCountingSocket.SegmentLimit: Int32;
begin
  Result := FInner.SegmentLimit;
end;

function TCountingSocket.TrySendSegments(const AData: TBytes; AOffset, ALength,
  ASegmentSize: Int32; const ARemote: TQuicAddress; AEcn: TQuicEcn): TQuicDatagramSendStatus;
var
  LStart: TQuicInstant;
begin
  LStart := FClock.Now;
  Result := FInner.TrySendSegments(AData, AOffset, ALength, ASegmentSize, ARemote, AEcn);
  Inc(FCounters.SendUs, Int64(FClock.Now - LStart));
  Inc(FCounters.SendCalls);
  if Result <> TQuicDatagramSendStatus.Sent then
    Exit;
  // a send the system refused went one by one, and only the first is known to have gone
  if FInner.SegmentLimit > 1 then
    Inc(FCounters.SentDatagrams, (ALength - 1) div ASegmentSize + 1)
  else
    Inc(FCounters.SentDatagrams);
end;

function TCountingSocket.TryReceive(const ABuffer: TBytes; out ALength: Int32;
  out ARemote: TQuicAddress; out AInfo: TQuicDatagramInfo): Boolean;
var
  LStart: TQuicInstant;
begin
  LStart := FClock.Now;
  Result := FInner.TryReceive(ABuffer, ALength, ARemote, AInfo);
  Inc(FCounters.ReceiveUs, Int64(FClock.Now - LStart));
  Inc(FCounters.ReceiveCalls);
  if Result then
    Inc(FCounters.ReceivedDatagrams);
end;

function TCountingSocket.BatchBufferSize: Int32;
begin
  Result := FBatched.BatchBufferSize;
end;

function TCountingSocket.TryReceiveBatch(const ABuffer: TBytes;
  var ARuns: array of TQuicReceivedRun; out ACount: Int32): Boolean;
var
  LStart: TQuicInstant;
  LI: Int32;
begin
  LStart := FClock.Now;
  Result := FBatched.TryReceiveBatch(ABuffer, ARuns, ACount);
  Inc(FCounters.ReceiveUs, Int64(FClock.Now - LStart));
  Inc(FCounters.ReceiveCalls);
  for LI := 0 to ACount - 1 do
    if ARuns[LI].SegmentSize > 0 then
      Inc(FCounters.ReceivedDatagrams,
        (ARuns[LI].Length + ARuns[LI].SegmentSize - 1) div ARuns[LI].SegmentSize)
    else
      Inc(FCounters.ReceivedDatagrams);
end;

function TCountingSocket.Wait(ATimeout: TQuicDuration; AWantWrite: Boolean): Boolean;
begin
  Result := FInner.Wait(ATimeout, AWantWrite);
end;

function TCountingSocket.Capabilities: TQuicDatagramSocketCapabilities;
begin
  Result := FInner.Capabilities;
end;

procedure TCountingSocket.Wake;
begin
  FInner.Wake;
end;

procedure TCountingSocket.Close;
begin
  FInner.Close;
end;

{ TTransferBenchmark }

class function TTransferBenchmark.ProcessCpu: TCpuTimes;
{$IFDEF QUICLIB_MSWINDOWS}
var
  LCreated, LExited, LKernel, LUser: TFileTime;
begin
  // 0 where the times cannot be read
  if not GetProcessTimes(GetCurrentProcess, LCreated, LExited, LKernel, LUser) then
    Exit(Default(TCpuTimes));
  // in units of 100 ns
  Result.UserUs := (Int64(LUser.dwHighDateTime) shl 32 + LUser.dwLowDateTime) div 10;
  Result.SystemUs := (Int64(LKernel.dwHighDateTime) shl 32 + LKernel.dwLowDateTime) div 10;
end;
{$ELSE}
const
  // the unit of the times in the process file system, 1/100 s
  TickUs = 10000;
var
  LHandle: THandle;
  LBytes: TBytes;
  LText: string;
  LCount: Int32;
  LFields: TArray<string>;
begin
  // 0 where the system has no such file
  Result := Default(TCpuTimes);
  LHandle := FileOpen('/proc/self/stat', fmOpenRead or fmShareDenyNone);
  if LHandle = THandle(-1) then
    Exit;
  LBytes := nil;
  SetLength(LBytes, 4096);
  LCount := FileRead(LHandle, LBytes[0], System.Length(LBytes));
  FileClose(LHandle);
  if LCount <= 0 then
    Exit;
  LText := TEncoding.ASCII.GetString(LBytes, 0, LCount);
  // the fields after the name in parentheses start with the third; user and system time are
  // the 14th and the 15th
  LFields := Copy(LText, LastDelimiter(')', LText) + 2, MaxInt).Split([' ']);
  if System.Length(LFields) > 12 then
  begin
    Result.UserUs := StrToInt64(LFields[11]) * TickUs;
    Result.SystemUs := StrToInt64(LFields[12]) * TickUs;
  end;
end;
{$ENDIF}

class function TTransferBenchmark.ReadFileBytes(const APath: string): TBytes;
var
  LHandle: THandle;
  LSize: Int64;
begin
  LHandle := FileOpen(APath, fmOpenRead or fmShareDenyWrite);
  if LHandle = THandle(-1) then
    RaiseLastOSError;
  try
    LSize := FileSeek(LHandle, Int64(0), 2);
    FileSeek(LHandle, Int64(0), 0);
    Result := nil;
    SetLength(Result, LSize);
    if LSize > 0 then
      FileRead(LHandle, Result[0], LSize);
  finally
    FileClose(LHandle);
  end;
end;

class function TTransferBenchmark.Loopback(APort: UInt16): TQuicAddress;
begin
  Result := Default(TQuicAddress);
  Result.Family := TQuicAddressFamily.IPv4;
  Result.Port := APort;
  Result.Octets[0] := 127;
  Result.Octets[3] := 1;
end;

class function TTransferBenchmark.HasOption(const AName: string): Boolean;
var
  LI: Int32;
begin
  Result := False;
  for LI := 5 to ParamCount do
    if SameText(ParamStr(LI), AName) then
      Exit(True);
end;

class function TTransferBenchmark.EndpointConfig(
  const ACrypto: IQuicCryptoProvider): IQuicEndpointConfig;
var
  LBuilder: IQuicEndpointConfigBuilder;
  LPath: TQuicPathMtuSettings;
begin
  LBuilder := TQuicEndpointConfigBuilder.Create(ACrypto) as IQuicEndpointConfigBuilder;
  LPath := TQuicPathMtuSettings.Default;
  LPath.Enabled := not HasOption('nomtu');
  LBuilder.WithPathMtu(LPath);
  Result := LBuilder.Build;
end;

class function TTransferBenchmark.Crypto: ICryptoProvider;
begin
  Result := TDefaultCryptoProvider.Shared;
  if HasOption('os') and TOSCryptoProvider.HasNativeFacets then
    Result := TOSCryptoProvider.Compose(Result);
end;

class function TTransferBenchmark.Mark(ASocket: TCountingSocket;
  const AClock: IQuicMonotonicClock): TMark;
begin
  Result.Cpu := ProcessCpu;
  Result.WallUs := Int64(AClock.Now);
  Result.Counters := ASocket.Counters;
end;

class procedure TTransferBenchmark.Report(const ARole: string; ABytes: Int64;
  const AFrom, ATo: TMark; ASuite: UInt16; ASegmenting, ACoalescing: Boolean);
const
  Modes: array[Boolean] of string = ('off', 'on');
var
  LUser, LSystem, LWall, LPerGB: Double;
begin
  LUser := (ATo.Cpu.UserUs - AFrom.Cpu.UserUs) / 1E6;
  LSystem := (ATo.Cpu.SystemUs - AFrom.Cpu.SystemUs) / 1E6;
  LWall := (ATo.WallUs - AFrom.WallUs) / 1E6;
  LPerGB := 1 / (ABytes / 1E9);
  Writeln(Format('%s suite=%.4x bytes=%d wall_s=%.3f MBps=%.1f cpu_s=%.3f cpu_user_s=%.3f ' +
    'cpu_sys_s=%.3f cpu_s_per_GB=%.3f cpu_user_s_per_GB=%.3f cpu_sys_s_per_GB=%.3f ' +
    'segmentation=%s receive_coalescing=%s tx_datagrams=%d tx_calls=%d tx_us=%d ' +
    'rx_datagrams=%d rx_calls=%d rx_us=%d',
    [ARole, ASuite, ABytes, LWall, ABytes / 1E6 / LWall, LUser + LSystem, LUser, LSystem,
    (LUser + LSystem) * LPerGB, LUser * LPerGB, LSystem * LPerGB, Modes[ASegmenting],
    Modes[ACoalescing],
    ATo.Counters.SentDatagrams - AFrom.Counters.SentDatagrams,
    ATo.Counters.SendCalls - AFrom.Counters.SendCalls,
    ATo.Counters.SendUs - AFrom.Counters.SendUs,
    ATo.Counters.ReceivedDatagrams - AFrom.Counters.ReceivedDatagrams,
    ATo.Counters.ReceiveCalls - AFrom.Counters.ReceiveCalls,
    ATo.Counters.ReceiveUs - AFrom.Counters.ReceiveUs]));
end;

class procedure TTransferBenchmark.Serve;
var
  LCrypto: ICryptoProvider;
  LBuilder: ITlsServerConfigBuilder;
  LTlsConfig: ITlsServerConfig;
  LQuicCrypto: IQuicCryptoProvider;
  LSetup: TQuicServerSetup;
  LSocket: IQuicDatagramSocket;
  LCounting: TCountingSocket;
  LServer: IQuicServer;
  LLimits: TQuicNetLimits;
  LConnection: IQuicNetConnection;
  LStream: IQuicNetStream;
  LClock: IQuicMonotonicClock;
  LChunk, LRequest: TBytes;
  LTotal, LLeft: Int64;
  LCount: Int32;
  LFrom: TMark;
  LSuite: UInt16;
begin
  LCrypto := Crypto;
  LBuilder := TTlsPresets.Hardened(LCrypto, TDefaultPkixProvider.Shared).Server;
  LBuilder.WithCredential(TTlsCredential.Load(LCrypto, TDefaultPkixProvider.Shared,
    ReadFileBytes(ParamStr(2)), ReadFileBytes(ParamStr(3))));
  LBuilder.WithAlpnProtocols(TArray<TBytes>.Create(TEncoding.ASCII.GetBytes(Protocol)));
  LTlsConfig := LBuilder.Build;
  LQuicCrypto := TDefaultQuicCryptoProvider.Create(LTlsConfig.Crypto) as IQuicCryptoProvider;
  LSetup := TQuicServerSetup.Create(EndpointConfig(LQuicCrypto),
    (TQuicServerConfigBuilder.Create(TDefaultQuicTlsServerFactory.Create(LTlsConfig)
      as IQuicTlsServerFactory) as IQuicServerConfigBuilder).Build);
  LSocket := TCountingSocket.Create(Loopback(UInt16(StrToInt(ParamStr(4)))),
    not HasOption('nogso'), not HasOption('nogro'));
  LCounting := LSocket as TCountingSocket;
  LServer := TQuicServer.Open(LSetup, LSocket);
  LLimits := TQuicNetLimits.Default;
  LLimits.MaxUnsentPerStream := UnsentBytes;
  LServer.SetLimits(LLimits);
  Writeln('listening');
  Flush(Output);
  if not LServer.TryAccept(TimeoutMs, LConnection) then
    raise Exception.CreateRes(@SNoStream);
  if not LConnection.TryAcceptStream(TimeoutMs, LStream) then
    raise Exception.CreateRes(@SNoStream);
  // the request is the number of bytes wanted, in decimal
  LRequest := LStream.ReadToEnd(32, TimeoutMs);
  LTotal := StrToInt64(TEncoding.ASCII.GetString(LRequest));
  LSuite := LConnection.Info.Connection.CipherSuite;
  LChunk := nil;
  SetLength(LChunk, ChunkSize);
  LClock := TQuicSystemMonotonicClock.Create as IQuicMonotonicClock;
  LFrom := Mark(LCounting, LClock);
  LLeft := LTotal;
  while LLeft > 0 do
  begin
    LCount := ChunkSize;
    if LLeft < LCount then
      LCount := Int32(LLeft);
    LStream.Write(LChunk, 0, LCount, TimeoutMs);
    Dec(LLeft, LCount);
  end;
  LStream.Finish;
  // the client closes when it has every byte
  LConnection.WaitClosed(TimeoutMs);
  Report('server', LTotal, LFrom, Mark(LCounting, LClock), LSuite, LCounting.SegmentLimit > 1,
    LCounting.Coalescing);
  LStream := nil;
  LConnection := nil;
  LServer.Close;
end;

class procedure TTransferBenchmark.Download;
var
  LCrypto: ICryptoProvider;
  LBuilder: ITlsClientConfigBuilder;
  LTlsConfig: ITlsClientConfig;
  LQuicCrypto: IQuicCryptoProvider;
  LSetup: TQuicClientSetup;
  LSocket: IQuicDatagramSocket;
  LCounting: TCountingSocket;
  LClient: IQuicClient;
  LConnection: IQuicNetConnection;
  LStream: IQuicNetStream;
  LClock: IQuicMonotonicClock;
  LChunk, LRequest: TBytes;
  LTotal, LGot: Int64;
  LCount: Int32;
  LFrom, LTo: TMark;
  LSuite: UInt16;
begin
  LCrypto := Crypto;
  LBuilder := TTlsPresets.Hardened(LCrypto, TDefaultPkixProvider.Shared).Client;
  LBuilder.WithServerVerification(
    TServerVerification.WebPki(ReadFileBytes(ParamStr(2))).Build);
  LBuilder.WithAlpnProtocols(TArray<TBytes>.Create(TEncoding.ASCII.GetBytes(Protocol)));
  // TLS_CHACHA20_POLY1305_SHA256 or TLS_AES_128_GCM_SHA256
  if HasOption('chacha') then
    LBuilder.WithCipherSuiteList(TArray<UInt16>.Create($1303))
  else
    LBuilder.WithCipherSuiteList(TArray<UInt16>.Create($1301));
  LTlsConfig := LBuilder.Build;
  LQuicCrypto := TDefaultQuicCryptoProvider.Create(LTlsConfig.Crypto) as IQuicCryptoProvider;
  LSetup := TQuicClientSetup.Create(EndpointConfig(LQuicCrypto),
    (TQuicClientConfigBuilder.Create(TDefaultQuicTlsClientFactory.Create(LTlsConfig)
    as IQuicTlsClientFactory) as IQuicClientConfigBuilder).Build);
  LSocket := TCountingSocket.Create(Loopback(0), not HasOption('nogso'), not HasOption('nogro'));
  LCounting := LSocket as TCountingSocket;
  LClient := TQuicClient.Open(LSetup, LSocket);
  LConnection := LClient.Connect(Loopback(UInt16(StrToInt(ParamStr(3)))), 'localhost',
    TimeoutMs);
  if not LConnection.TryOpenStream(TQuicStreamDirection.Bidirectional, TimeoutMs, LStream) then
    raise Exception.CreateRes(@SNoStream);
  LTotal := StrToInt64(ParamStr(4)) * 1000000;
  LRequest := TEncoding.ASCII.GetBytes(IntToStr(LTotal));
  LChunk := nil;
  SetLength(LChunk, ChunkSize);
  LSuite := LConnection.Info.Connection.CipherSuite;
  LClock := TQuicSystemMonotonicClock.Create as IQuicMonotonicClock;
  LFrom := Mark(LCounting, LClock);
  LStream.Write(LRequest, 0, System.Length(LRequest), TimeoutMs);
  LStream.Finish;
  LGot := 0;
  repeat
    LCount := LStream.Read(LChunk, 0, ChunkSize, TimeoutMs);
    Inc(LGot, LCount);
  until LCount = 0;
  LTo := Mark(LCounting, LClock);
  LConnection.Close;
  LStream := nil;
  LConnection := nil;
  LClient.Close;
  if LGot <> LTotal then
    raise Exception.CreateRes(@SShort);
  Report('client', LTotal, LFrom, LTo, LSuite, LCounting.SegmentLimit > 1,
    LCounting.Coalescing);
end;

class function TTransferBenchmark.Run: Int32;
begin
  Result := 0;
  try
    if SameText(ParamStr(1), 'server') and (ParamCount >= 4) then
      Serve
    else if SameText(ParamStr(1), 'client') and (ParamCount >= 4) then
      Download
    else
    begin
      Writeln('usage: TransferBench server <chain> <key> <port> [os] [nogso] [nogro] ' +
        '[nomtu]');
      Writeln('       TransferBench client <roots> <port> <megabytes> [aes128|chacha] [os] ' +
        '[nogso] [nogro] [nomtu]');
      // run bare it only says how to run it
      if ParamCount > 0 then
        Result := 1;
    end;
  except
    on E: Exception do
    begin
      Writeln(E.ClassName, ': ', E.Message);
      Result := 1;
    end;
  end;
end;

end.
