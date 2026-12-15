{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

/// <summary>The interop server: it serves the files of one folder until it is stopped, each
/// connection on a thread of its own, and says what each connection did when it ends. It bounds
/// the threads and the files they have open, and an error on one connection ends that one
/// alone.</summary>
unit QuicInteropServer;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  Classes,
  Generics.Collections,
  TlpDefaultCryptoProvider,
  TlpDefaultPkixProvider,
  TlpTlsPresets,
  TlpITlsConfig,
  TlpITlsConfigBuilder,
  TlpIKeyLog,
  TlpTlsCredential,
  QlpQuicCommonTypes,
  QlpIQuicConfig,
  QlpQuicConfigTypes,
  QlpQuicConfigBuilders,
  QlpIQuicCryptoProvider,
  QlpDefaultQuicCryptoProvider,
  QlpIQuicTls,
  QlpDefaultQuicTls,
  QlpIQuicTraceSink,
  QlpQlogFileOutput,
  QlpIQuicNetSocket,
  QlpQuicNetTypes,
  QlpQuicNetExceptions,
  QlpQuicUdpSocket,
  QlpIQuicNet,
  QlpQuicServer,
  QuicHqInterop,
  QuicInteropFiles,
  QuicInteropSupport,
  QuicInteropTransport;

type
  TQuicInteropServer = class sealed(TObject)
  strict private
  const
    // any value below 1 MiB turns 0-RTT on
    EarlyDataEnabled = $FFFF;
    ChaCha20Suite = $1303;
    // the multiconnect case runs its handshakes under heavy loss and corruption
    MulticonnectHandshakeTimeoutMs = 60000;
    // more than the tests of the runner open at once; further connections wait to be accepted,
    // and beyond the accept backlog they are refused
    MaxConnections = 64;
    MaxOpenFiles = 256;
    AcceptPollMs = 100;
    // the names the runner gives the addresses of the server, one per family, and the port
    // beside the one listened on that a connectionmigration client is asked to move to
    PreferredHost4 = 'server4';
    PreferredHost6 = 'server6';
    PreferredPort = 4433;
  var
    FOptions: TQuicInteropOptions;
    FBudget: TQuicInteropFileBudget;
    FTraces: IQuicTraceSinkFactory;
    FServer: IQuicServer;
    procedure Open;
    class procedure OfferPreferred(const ABuilder: IQuicServerConfigBuilder); static;
    procedure Serve;
  public
    constructor Create(AOptions: TQuicInteropOptions);
    destructor Destroy; override;
    /// <summary>Serves until the program is stopped.</summary>
    class function Run(AOptions: TQuicInteropOptions): Int32; static;
  end;

implementation

type
  // serves one connection to its end and says what it did
  TServeThread = class(TThread)
  strict private
  var
    FConnection: IQuicNetConnection;
    FTrace: IQuicTraceSink;
    FWwwDir: string;
    FBudget: TQuicInteropFileBudget;
  protected
    procedure Execute; override;
  public
    constructor Create(const AConnection: IQuicNetConnection; ATraces: TQuicInteropTraces;
      const AWwwDir: string; ABudget: TQuicInteropFileBudget);
  end;

{ TServeThread }

constructor TServeThread.Create(const AConnection: IQuicNetConnection;
  ATraces: TQuicInteropTraces; const AWwwDir: string; ABudget: TQuicInteropFileBudget);
begin
  FConnection := AConnection;
  // while the connection is alive, its handle is no other's
  FTrace := ATraces.Take(AConnection.Info.Handle);
  FWwwDir := AWwwDir;
  FBudget := ABudget;
  inherited Create(False);
end;

procedure TServeThread.Execute;
var
  LSession: TQuicInteropFileSession;
  LInfo: TQuicNetConnectionInfo;
  LWhy: string;
begin
  try
    LSession := TQuicInteropFileSession.Create(FConnection, FWwwDir, FBudget);
    try
      if LSession.Serve(LWhy) then
      begin
        // said as soon as the connection is lost, so that the lines come in the order the
        // connections ended, and not after a closing period, by when a later one may have ended
        LInfo := FConnection.Info;
        TQuicInteropSupport.Say(TQuicInteropSupport.ResultLine('server', LInfo,
          FTrace as TQuicInteropTrace, LInfo.Retried, LSession.FilesServed));
      end
      else
        TQuicInteropSupport.Say('closed a connection after an error: ' + LWhy);
    finally
      LSession.Free;
    end;
  except
    on E: Exception do
      TQuicInteropSupport.Say('a connection ended: ' + E.ClassName + ': ' + E.Message);
  end;
  FConnection := nil;
end;

{ TQuicInteropServer }

constructor TQuicInteropServer.Create(AOptions: TQuicInteropOptions);
begin
  inherited Create;
  FOptions := AOptions;
  FBudget := TQuicInteropFileBudget.Create(MaxOpenFiles);
end;

destructor TQuicInteropServer.Destroy;
begin
  FBudget.Free;
  inherited Destroy;
end;

class function TQuicInteropServer.Run(AOptions: TQuicInteropOptions): Int32;
var
  LServer: TQuicInteropServer;
begin
  LServer := TQuicInteropServer.Create(AOptions);
  try
    LServer.Open;
    LServer.Serve;
  finally
    LServer.Free;
  end;
  Result := TQuicInteropSupport.ExitOk;
end;

class procedure TQuicInteropServer.OfferPreferred(const ABuilder: IQuicServerConfigBuilder);

  // the address of AHost if it has one a socket binds, else one of no family
  function Usable(const AHost: string): TQuicAddress;
  var
    LError: TQuicResolveError;
    LSocket: IQuicDatagramSocket;
  begin
    if TQuicInteropSupport.TryResolve(AHost, PreferredPort, Result, LError) then
      try
        LSocket := TQuicUdpSocket.Open(Result);
        Exit;
      except
        on EQuicNetException do
          ;
      end;
    TQuicInteropSupport.Say('no preferred address on ' + AHost);
    Result := Default(TQuicAddress);
  end;

var
  LIpv4, LIpv6: TQuicAddress;
begin
  LIpv4 := Usable(PreferredHost4);
  LIpv6 := Usable(PreferredHost6);
  if (LIpv4.Family <> TQuicAddressFamily.None) or (LIpv6.Family <> TQuicAddressFamily.None) then
    ABuilder.WithPreferredAddress(LIpv4, LIpv6);
end;

procedure TQuicInteropServer.Open;
var
  LSetup: TQuicServerSetup;
  LCredential: TTlsCredential;
  LPreset: ITlsConfigBuilder;
  LTlsBuilder: ITlsServerConfigBuilder;
  LTlsConfig: ITlsServerConfig;
  LTls: IQuicTlsServerFactory;
  LCrypto: IQuicCryptoProvider;
  LEndpointBuilder: IQuicEndpointConfigBuilder;
  LQlog: IQuicTraceSinkFactory;
  LServerBuilder: IQuicServerConfigBuilder;
  LAddress: TQuicAddress;
  LResolveError: TQuicResolveError;
  LSocket: IQuicDatagramSocket;
  LLimits: TQuicNetLimits;
begin
  LCredential := TTlsCredential.Load(TDefaultCryptoProvider.Shared,
    TDefaultPkixProvider.Shared, TQuicInteropSupport.ReadFileBytes(FOptions.CertFile),
    TQuicInteropSupport.ReadFileBytes(FOptions.KeyFile));
  LPreset := TTlsPresets.Hardened(TDefaultCryptoProvider.Shared, TDefaultPkixProvider.Shared);
  LTlsBuilder := LPreset.Server;
  LTlsBuilder.WithCredential(LCredential);
  LTlsBuilder.WithAlpnProtocols(TArray<TBytes>.Create(
    TEncoding.ASCII.GetBytes(THqInterop.Alpn)));
  if FOptions.TestCase = 'chacha20' then
    LTlsBuilder.WithCipherSuiteList(TArray<UInt16>.Create(ChaCha20Suite));
  if FOptions.KeyLogFile <> '' then
    LTlsBuilder.WithDangerousKeyLog(TQuicInteropKeyLog.Create(FOptions.KeyLogFile)
      as IKeyLog);
  if FOptions.TestCase = 'zerortt' then
    LTlsBuilder.Tls13.WithEarlyData(EarlyDataEnabled);
  LTlsConfig := LTlsBuilder.Build;
  LTls := TDefaultQuicTlsServerFactory.Create(LTlsConfig) as IQuicTlsServerFactory;
  LCrypto := TDefaultQuicCryptoProvider.Create(LTlsConfig.Crypto) as IQuicCryptoProvider;

  LQlog := nil;
  if FOptions.QlogDir <> '' then
    LQlog := TQlog.Directory(FOptions.QlogDir);
  FTraces := TQuicInteropTraces.Create(FOptions.TraceToErrors, LQlog);
  LEndpointBuilder := TQuicEndpointConfigBuilder.Create(LCrypto) as IQuicEndpointConfigBuilder;
  LEndpointBuilder.WithSupportedVersions(
    TQuicInteropSupport.Versions(FOptions.TestCase));
  LEndpointBuilder.WithTrace(FTraces);
  LServerBuilder := TQuicServerConfigBuilder.Create(LTls) as IQuicServerConfigBuilder;
  LServerBuilder.WithTransport(TQuicInteropTransport.Config);
  LServerBuilder.WithEarlyData(FOptions.TestCase = 'zerortt');
  LServerBuilder.WithRetryRequired(FOptions.TestCase = 'retry');
  if FOptions.TestCase = 'connectionmigration' then
    OfferPreferred(LServerBuilder);

  if not TQuicInteropSupport.TryResolve(FOptions.Listen, FOptions.Port, LAddress,
    LResolveError) then
    raise EQuicNetResolveFailed.Create(LResolveError, FOptions.Listen);
  LSocket := TQuicInteropSupport.OpenSocket(LAddress);
  LSetup := TQuicServerSetup.Create(LEndpointBuilder.Build, LServerBuilder.Build);
  FServer := TQuicServer.Open(LSetup, LSocket);
  if FOptions.TestCase = 'multiconnect' then
  begin
    LLimits := TQuicNetLimits.Default;
    LLimits.HandshakeTimeoutMs := MulticonnectHandshakeTimeoutMs;
    FServer.SetLimits(LLimits);
  end;
  TQuicInteropSupport.Say('listening on port ' + IntToStr(FServer.LocalAddress.Port));
end;

procedure TQuicInteropServer.Serve;
var
  LThreads: TObjectList<TServeThread>;
  LConnection: IQuicNetConnection;
  LI: Int32;
begin
  LThreads := TObjectList<TServeThread>.Create(True);
  try
    try
      repeat
        for LI := LThreads.Count - 1 downto 0 do
          if LThreads[LI].Finished then
          begin
            // a finished thread may still be leaving, and freeing it does not wait for that
            LThreads[LI].WaitFor;
            LThreads.Delete(LI);
          end;
        if LThreads.Count >= MaxConnections then
          Sleep(AcceptPollMs)
        else if FServer.TryAccept(AcceptPollMs, LConnection) then
        begin
          LThreads.Add(TServeThread.Create(LConnection, FTraces as TQuicInteropTraces,
            FOptions.WwwDir, FBudget));
          LConnection := nil;
        end;
      until False;
    finally
      // every connection is let go, so that the threads end
      FServer.Abort;
    end;
  finally
    for LI := 0 to LThreads.Count - 1 do
      LThreads[LI].WaitFor;
    LThreads.Free;
  end;
end;

end.
