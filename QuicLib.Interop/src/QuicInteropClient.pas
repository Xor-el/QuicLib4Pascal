{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

/// <summary>The interop client: it downloads the files of its URLs, over as many connections as
/// its test case asks for, with a thread for each stream, and says what each connection
/// did.</summary>
unit QuicInteropClient;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  Classes,
  SyncObjs,
  Generics.Collections,
  TlpDefaultCryptoProvider,
  TlpDefaultPkixProvider,
  TlpTlsPresets,
  TlpITlsConfig,
  TlpITlsConfigBuilder,
  TlpIKeyLog,
  TlpITrustAnchorStore,
  TlpTrustAnchorStore,
  TlpICertificateVerifierSource,
  TlpCertificateVerifierSource,
  TlpISession,
  TlpInMemorySessionCache,
  QlpQuicCommonTypes,
  QlpQuicVersions,
  QlpQuicConnectionTypes,
  QlpQuicSystemTime,
  QlpIQuicConfig,
  QlpQuicConfigTypes,
  QlpQuicConfigBuilders,
  QlpIQuicCryptoProvider,
  QlpDefaultQuicCryptoProvider,
  QlpIQuicTls,
  QlpDefaultQuicTls,
  QlpIQuicTraceSink,
  QlpQlogFileOutput,
  QlpQuicNetExceptions,
  QlpIQuicNetSocket,
  QlpQuicUdpSocket,
  QlpQuicNetTypes,
  QlpIQuicNet,
  QlpQuicClient,
  QuicHqInterop,
  QuicInteropSupport,
  QuicInteropTransport;

type
  TQuicInteropClient = class sealed(TObject)
  strict private
  const
    ChaCha20Suite = $1303;
    // the streams downloaded at once
    MaxStreams = 16;
    // how long a connection whose files are in waits for the ticket the next one needs
    TicketWaitUs = 5000000;
    PollMs = 10;
  var
    FOptions: TQuicInteropOptions;
    FHost: string;
    FRemote: TQuicAddress;
    FCache: ISessionCache;
    FTraces: IQuicTraceSinkFactory;
    FClient: IQuicClient;
    function ParseUrls(out APaths: TArray<string>): Boolean;
    procedure Configure;
    procedure UpdateKeys(const AConnection: IQuicNetConnection;
      AThreads: TObjectList<TThread>);
    function RunConnection(const APaths: TArray<string>; ANeedsTicket,
      AEarly: Boolean): Boolean;
    function Download: Int32;
  public
    constructor Create(AOptions: TQuicInteropOptions);
    /// <summary>0 when every file arrived.</summary>
    class function Run(AOptions: TQuicInteropOptions): Int32; static;
  end;

implementation

resourcestring
  SBadUrl = 'the URLs must be https URLs of one server';
  SNoRebind = 'the downloads ended before the client could move';
  SLostUnmoved = 'the connection was lost before it could move';
  SRefused = 'stream %s was refused, error %s';

type
  // what the download threads of one connection share
  TDownloadBatch = class(TObject)
  strict private
  var
    FLock: TCriticalSection;
    FPending: TList<string>;
    FDirectory: string;
    FFiles: Int32;
    FFailed, FRejected, FReceiving, FHeld: Boolean;
  public
    constructor Create(const APaths: TArray<string>; const ADirectory: string);
    destructor Destroy; override;
    function TryTake(out APath: string): Boolean;
    procedure Arrived;
    // bytes of a file are in
    procedure Received;
    function Receiving: Boolean;
    // while held, a download stops after its first bytes: flow control then keeps the rest of
    // the file at the server until it is let go. A client that moves meanwhile has next to
    // nothing in flight; what is lost with an old socket is for the engine tests
    procedure SetHeld(AValue: Boolean);
    function Held: Boolean;
    // says why, once; no more paths are given out
    procedure Fail(const AWhy: string);
    // says it once
    procedure EarlyRejected;
    function Files: Int32;
    function Failed: Boolean;
    property Directory: string read FDirectory;
  end;

  // downloads one file after another, each on a stream of its own; first the one it was given
  TDownloadThread = class(TThread)
  strict private
  const
    ChunkSize = 65536;
  var
    FConnection: IQuicNetConnection;
    FBatch: TDownloadBatch;
    FGivenStream: IQuicNetStream;
    FGivenPath: string;
    // AStream is the stream whose request was sent, or nil to open one and send it. False when
    // 0-RTT was rejected, after which the file is asked for again
    function Fetch(const APath: string; const AStream: IQuicNetStream): Boolean;
    // says why, and closes the connection to let the other threads go
    class procedure FailBatch(const AConnection: IQuicNetConnection; ABatch: TDownloadBatch;
      const AWhy: string); static;
  protected
    procedure Execute; override;
  public
    // connects with the requests of the next files of ABatch, one for each thread of AThreads,
    // which go out in 0-RTT when the client has the keys for it; gives each thread its file,
    // and its stream when one was opened
    class function ConnectEarly(const AClient: IQuicClient; const ARemote: TQuicAddress;
      const AHost: string; ABatch: TDownloadBatch;
      AThreads: TObjectList<TThread>): IQuicNetConnection; static;
    // moves AClient to another port while the threads of AConnection download
    class procedure Rebind(const AClient: IQuicClient; AFamily: TQuicAddressFamily;
      const AConnection: IQuicNetConnection; ABatch: TDownloadBatch;
      AThreads: TObjectList<TThread>); static;
    // suspended; Start it once Connection is set
    constructor Create(ABatch: TDownloadBatch);
    property Connection: IQuicNetConnection write FConnection;
    // the file to fetch first, and the stream its request was sent on, nil when it was not
    // sent; before Start
    procedure Give(const AStream: IQuicNetStream; const APath: string);
  end;

{ TDownloadBatch }

constructor TDownloadBatch.Create(const APaths: TArray<string>; const ADirectory: string);
var
  LI: Int32;
begin
  inherited Create;
  FLock := TCriticalSection.Create;
  FPending := TList<string>.Create;
  for LI := 0 to System.Length(APaths) - 1 do
    FPending.Add(APaths[LI]);
  FDirectory := ADirectory;
end;

destructor TDownloadBatch.Destroy;
begin
  FPending.Free;
  FLock.Free;
  inherited Destroy;
end;

function TDownloadBatch.TryTake(out APath: string): Boolean;
begin
  APath := '';
  FLock.Acquire;
  try
    Result := (not FFailed) and (FPending.Count > 0);
    if Result then
    begin
      APath := FPending[0];
      FPending.Delete(0);
    end;
  finally
    FLock.Release;
  end;
end;

procedure TDownloadBatch.Arrived;
begin
  FLock.Acquire;
  try
    Inc(FFiles);
  finally
    FLock.Release;
  end;
end;

procedure TDownloadBatch.Received;
begin
  FLock.Acquire;
  try
    FReceiving := True;
  finally
    FLock.Release;
  end;
end;

function TDownloadBatch.Receiving: Boolean;
begin
  FLock.Acquire;
  try
    Result := FReceiving;
  finally
    FLock.Release;
  end;
end;

procedure TDownloadBatch.SetHeld(AValue: Boolean);
begin
  FLock.Acquire;
  try
    FHeld := AValue;
  finally
    FLock.Release;
  end;
end;

function TDownloadBatch.Held: Boolean;
begin
  FLock.Acquire;
  try
    Result := FHeld;
  finally
    FLock.Release;
  end;
end;

procedure TDownloadBatch.Fail(const AWhy: string);
begin
  FLock.Acquire;
  try
    if not FFailed then
      TQuicInteropSupport.Say(AWhy);
    FFailed := True;
  finally
    FLock.Release;
  end;
end;

procedure TDownloadBatch.EarlyRejected;
begin
  FLock.Acquire;
  try
    if not FRejected then
      TQuicInteropSupport.Say('early data rejected');
    FRejected := True;
  finally
    FLock.Release;
  end;
end;

function TDownloadBatch.Files: Int32;
begin
  FLock.Acquire;
  try
    Result := FFiles;
  finally
    FLock.Release;
  end;
end;

function TDownloadBatch.Failed: Boolean;
begin
  FLock.Acquire;
  try
    Result := FFailed;
  finally
    FLock.Release;
  end;
end;

{ TDownloadThread }

class procedure TDownloadThread.FailBatch(const AConnection: IQuicNetConnection;
  ABatch: TDownloadBatch; const AWhy: string);
begin
  ABatch.Fail(AWhy);
  // the other threads are let go
  try
    AConnection.Close(0, nil);
  except
    on EQuicNetException do
      ;
  end;
end;

constructor TDownloadThread.Create(ABatch: TDownloadBatch);
begin
  FBatch := ABatch;
  inherited Create(True);
end;

procedure TDownloadThread.Give(const AStream: IQuicNetStream; const APath: string);
begin
  FGivenStream := AStream;
  FGivenPath := APath;
end;

function TDownloadThread.Fetch(const APath: string; const AStream: IQuicNetStream): Boolean;
var
  LStream: IQuicNetStream;
  LRequest, LChunk: TBytes;
  LTarget: TFileStream;
  LCount: Int32;
begin
  try
    LStream := AStream;
    if LStream = nil then
    begin
      // without bound, it opens a stream or raises
      FConnection.TryOpenStream(TQuicStreamDirection.Bidirectional, 0, LStream);
      LRequest := THqInterop.Request(APath);
      LStream.Write(LRequest, 0, System.Length(LRequest), 0);
      LStream.Finish;
    end;
    LChunk := nil;
    SetLength(LChunk, ChunkSize);
    LTarget := TFileStream.Create(IncludeTrailingPathDelimiter(FBatch.Directory) +
      THqInterop.FileNameOf(APath), fmCreate);
    try
      repeat
        LCount := LStream.Read(LChunk, 0, ChunkSize, 0);
        if LCount > 0 then
        begin
          LTarget.WriteBuffer(LChunk[0], LCount);
          FBatch.Received;
          while FBatch.Held do
            Sleep(1);
        end;
      until LCount = 0;
    finally
      LTarget.Free;
    end;
    FBatch.Arrived;
    Result := True;
  except
    // every stream of the 0-RTT flight is gone: ask again once the handshake completes
    on EQuicNetEarlyDataRejected do
    begin
      FBatch.EarlyRejected;
      FConnection.WaitHandshake(0);
      Result := False;
    end;
    on E: EQuicNetStreamReset do
    begin
      FBatch.Fail(Format(SRefused, [UIntToStr(LStream.Id), UIntToStr(E.ErrorCode)]));
      // the other threads are let go
      FConnection.Close(0, nil);
      Result := True;
    end;
    on E: EQuicNetStreamStopped do
    begin
      FBatch.Fail(Format(SRefused, [UIntToStr(LStream.Id), UIntToStr(E.ErrorCode)]));
      FConnection.Close(0, nil);
      Result := True;
    end;
  end;
end;

procedure TDownloadThread.Execute;
var
  LPath: string;
  LStream: IQuicNetStream;
begin
  // a thread freed before it was started has no connection
  if Terminated then
    Exit;
  try
    if FGivenPath <> '' then
    begin
      LStream := FGivenStream;
      FGivenStream := nil;
      if not Fetch(FGivenPath, LStream) then
        while not Fetch(FGivenPath, nil) do
          ;
      LStream := nil;
    end;
    while FBatch.TryTake(LPath) do
      while not Fetch(LPath, nil) do
        ;
  except
    on E: Exception do
      FailBatch(FConnection, FBatch, E.ClassName + ': ' + E.Message);
  end;
end;

class function TDownloadThread.ConnectEarly(const AClient: IQuicClient;
  const ARemote: TQuicAddress; const AHost: string; ABatch: TDownloadBatch;
  AThreads: TObjectList<TThread>): IQuicNetConnection;
var
  LPaths: TArray<string>;
  LEarly: TArray<TQuicNetEarlyStream>;
  LStreams: TArray<IQuicNetStream>;
  LPath: string;
  LI, LCount: Int32;
begin
  LCount := 0;
  SetLength(LPaths, AThreads.Count);
  while (LCount < AThreads.Count) and ABatch.TryTake(LPath) do
  begin
    LPaths[LCount] := LPath;
    Inc(LCount);
  end;
  SetLength(LPaths, LCount);
  SetLength(LEarly, LCount);
  for LI := 0 to LCount - 1 do
    LEarly[LI] := TQuicNetEarlyStream.Request(THqInterop.Request(LPaths[LI]));
  // no bound but the connection's own
  Result := AClient.ConnectEarly(ARemote, AHost, LEarly, 0, LStreams);
  // a thread without a stream asks for its file itself
  for LI := 0 to LCount - 1 do
    if LI < System.Length(LStreams) then
      TDownloadThread(AThreads[LI]).Give(LStreams[LI], LPaths[LI])
    else
      TDownloadThread(AThreads[LI]).Give(nil, LPaths[LI]);
end;

class procedure TDownloadThread.Rebind(const AClient: IQuicClient;
  AFamily: TQuicAddressFamily; const AConnection: IQuicNetConnection; ABatch: TDownloadBatch;
  AThreads: TObjectList<TThread>);
const
  PollMs = 10;
var
  LEvent: TQuicConnectionEvent;
  LLocal, LBound: TQuicAddress;
  LConfirmed, LLost, LRunning: Boolean;
  LI: Int32;
begin
  try
    // a connection moves only once its handshake is confirmed (RFC 9000 9)
    LConfirmed := False;
    LLost := False;
    repeat
      while AConnection.TryNextEvent(PollMs, LEvent) do
      begin
        LConfirmed := LConfirmed or
          (LEvent.Kind = TQuicConnectionEventKind.HandshakeConfirmed);
        LLost := LLost or (LEvent.Kind = TQuicConnectionEventKind.ConnectionLost);
      end;
      LRunning := False;
      for LI := 0 to AThreads.Count - 1 do
        LRunning := LRunning or not AThreads[LI].Finished;
    until (LConfirmed and ABatch.Receiving) or LLost or not LRunning;
    if LLost then
    begin
      ABatch.Fail(SLostUnmoved);
      Exit;
    end;
    if not LRunning then
    begin
      ABatch.Fail(SNoRebind);
      Exit;
    end;
    LLocal := Default(TQuicAddress);
    LLocal.Family := AFamily;
    // at once, as when the network of the old port is gone
    LBound := AClient.Rebind(LLocal, True);
    TQuicInteropSupport.Say('rebound to port ' + UIntToStr(LBound.Port));
  except
    on E: EQuicNetException do
      ABatch.Fail(E.Message);
  end;
end;

{ TQuicInteropClient }

constructor TQuicInteropClient.Create(AOptions: TQuicInteropOptions);
begin
  inherited Create;
  FOptions := AOptions;
end;

class function TQuicInteropClient.Run(AOptions: TQuicInteropOptions): Int32;
var
  LClient: TQuicInteropClient;
begin
  LClient := TQuicInteropClient.Create(AOptions);
  try
    Result := LClient.Download;
  finally
    LClient.Free;
  end;
end;

function TQuicInteropClient.ParseUrls(out APaths: TArray<string>): Boolean;
var
  LI: Int32;
  LHost: string;
  LPort, LFirstPort: UInt16;
  LResolveError: TQuicResolveError;
begin
  APaths := nil;
  SetLength(APaths, System.Length(FOptions.Urls));
  LFirstPort := 0;
  for LI := 0 to System.Length(FOptions.Urls) - 1 do
  begin
    if not THqInterop.TryParseUrl(FOptions.Urls[LI], LHost, LPort, APaths[LI]) then
      Exit(False);
    if LI = 0 then
    begin
      FHost := LHost;
      LFirstPort := LPort;
    end
    else if (LHost <> FHost) or (LPort <> LFirstPort) then
      Exit(False);
  end;
  if System.Length(APaths) = 0 then
    Exit(False);
  if not TQuicInteropSupport.TryResolve(FHost, LFirstPort, FRemote, LResolveError) then
    raise EQuicNetResolveFailed.Create(LResolveError, FHost);
  if FOptions.ServerName <> '' then
    FHost := FOptions.ServerName;
  Result := True;
end;

procedure TQuicInteropClient.Configure;
var
  LSetup: TQuicClientSetup;
  LTrust: ITrustAnchorStore;
  LPreset: ITlsConfigBuilder;
  LTlsBuilder: ITlsClientConfigBuilder;
  LVerification: IServerVerificationBuilder;
  LTlsConfig: ITlsClientConfig;
  LTls: IQuicTlsClientFactory;
  LCrypto: IQuicCryptoProvider;
  LEndpointBuilder: IQuicEndpointConfigBuilder;
  LQlog: IQuicTraceSinkFactory;
  LClientBuilder: IQuicClientConfigBuilder;
  LLocal: TQuicAddress;
  LSocket: IQuicDatagramSocket;
begin
  LTrust := TTrustAnchorStore.Create(TDefaultPkixProvider.Shared.Certificates.LoadChain(
    TQuicInteropSupport.ReadFileBytes(FOptions.CaFile))) as ITrustAnchorStore;
  LPreset := TTlsPresets.Hardened(TDefaultCryptoProvider.Shared, TDefaultPkixProvider.Shared);
  LTlsBuilder := LPreset.Client;
  LVerification := TServerVerification.WebPki(LTrust);
  LTlsBuilder.WithServerVerification(LVerification.Build);
  LTlsBuilder.WithAlpnProtocols(TArray<TBytes>.Create(
    TEncoding.ASCII.GetBytes(THqInterop.Alpn)));
  FCache := TInMemorySessionCache.Create as ISessionCache;
  LTlsBuilder.WithSessionCache(FCache);
  LTlsBuilder.Tls13.WithEarlyData(FOptions.TestCase = 'zerortt');
  if FOptions.TestCase = 'chacha20' then
  begin
    LTlsBuilder.WithCipherSuiteList(TArray<UInt16>.Create(ChaCha20Suite));
    // the runner wants no other suite code in the hello, a GREASE one included
    LTlsBuilder.WithGrease(False);
  end;
  if FOptions.KeyLogFile <> '' then
    LTlsBuilder.WithDangerousKeyLog(TQuicInteropKeyLog.Create(FOptions.KeyLogFile)
      as IKeyLog);
  LTlsConfig := LTlsBuilder.Build;
  LTls := TDefaultQuicTlsClientFactory.Create(LTlsConfig) as IQuicTlsClientFactory;
  LCrypto := TDefaultQuicCryptoProvider.Create(LTlsConfig.Crypto) as IQuicCryptoProvider;

  LQlog := nil;
  if FOptions.QlogDir <> '' then
    LQlog := TQlog.Directory(FOptions.QlogDir);
  FTraces := TQuicInteropTraces.Create(FOptions.TraceToErrors, LQlog);
  LEndpointBuilder := TQuicEndpointConfigBuilder.Create(LCrypto) as IQuicEndpointConfigBuilder;
  LEndpointBuilder.WithSupportedVersions(TQuicInteropSupport.Versions(FOptions.TestCase));
  LEndpointBuilder.WithTrace(FTraces);
  LClientBuilder := TQuicClientConfigBuilder.Create(LTls) as IQuicClientConfigBuilder;
  LClientBuilder.WithTransport(TQuicInteropTransport.Config);
  // every test starts in version 1; the server may move to the version preferred
  LClientBuilder.WithVersion(TQuicVersions.V1);

  LLocal := Default(TQuicAddress);
  LLocal.Family := FRemote.Family;
  LSetup := TQuicClientSetup.Create(LEndpointBuilder.Build, LClientBuilder.Build);
  LSocket := TQuicInteropSupport.OpenSocket(LLocal);
  FClient := TQuicClient.Open(LSetup, LSocket);
end;

procedure TQuicInteropClient.UpdateKeys(const AConnection: IQuicNetConnection;
  AThreads: TObjectList<TThread>);
var
  LI: Int32;
  LRunning: Boolean;
begin
  try
    AConnection.WaitHandshake(0);
    // accepted once the handshake is confirmed and a packet was acknowledged
    repeat
      if AConnection.InitiateKeyUpdate then
        Exit;
      Sleep(PollMs);
      LRunning := False;
      for LI := 0 to AThreads.Count - 1 do
        LRunning := LRunning or not AThreads[LI].Finished;
    until not LRunning;
  except
    // the downloads say what became of the connection
    on EQuicNetException do
      ;
  end;
end;

function TQuicInteropClient.RunConnection(const APaths: TArray<string>; ANeedsTicket,
  AEarly: Boolean): Boolean;
var
  LConnection: IQuicNetConnection;
  LTrace: IQuicTraceSink;
  LInterop: TQuicInteropTrace;
  LBatch: TDownloadBatch;
  LThreads: TObjectList<TThread>;
  LI, LFiles, LCount: Int32;
  LEndsAt: Int64;
begin
  LBatch := TDownloadBatch.Create(APaths, FOptions.DownloadDir);
  try
    // freed, which waits for each thread, before the batch they use
    LThreads := TObjectList<TThread>.Create(True);
    try
      // 0-RTT carries only what is posted before the handshake completes, so the early
      // connection has a thread for each file, to read each response on a stream of its own
      LCount := System.Length(APaths);
      if (not AEarly) and (LCount > MaxStreams) then
        LCount := MaxStreams;
      // made before the connection, so that making them takes none of the 0-RTT window
      for LI := 1 to LCount do
        LThreads.Add(TDownloadThread.Create(LBatch));
      if AEarly then
        LConnection := TDownloadThread.ConnectEarly(FClient, FRemote, FHost, LBatch, LThreads)
      else
        LConnection := FClient.Connect(FRemote, FHost, 0);
      LTrace := (FTraces as TQuicInteropTraces).Take(LConnection.Info.Handle);
      LBatch.SetHeld(FOptions.Rebind);
      for LI := 0 to LThreads.Count - 1 do
      begin
        TDownloadThread(LThreads[LI]).Connection := LConnection;
        LThreads[LI].Start;
      end;
      if FOptions.TestCase = 'keyupdate' then
        UpdateKeys(LConnection, LThreads);
      if FOptions.Rebind then
        try
          TDownloadThread.Rebind(FClient, FRemote.Family, LConnection, LBatch, LThreads);
        finally
          // the rest of each file arrives by the new path
          LBatch.SetHeld(False);
        end;
      for LI := 0 to LThreads.Count - 1 do
        LThreads[LI].WaitFor;
    finally
      LThreads.Free;
    end;
    LFiles := LBatch.Files;
    Result := (not LBatch.Failed) and (LFiles = System.Length(APaths));
  finally
    LBatch.Free;
  end;
  if ANeedsTicket then
  begin
    LEndsAt := TQuicSystemTime.MonotonicMicros + TicketWaitUs;
    while (FCache.Count = 0) and (TQuicSystemTime.MonotonicMicros < LEndsAt) do
      Sleep(PollMs);
  end;
  try
    LConnection.Close(0, nil);
  except
    // closed already
    on EQuicNetConnectionLost do
      ;
  end;
  LInterop := LTrace as TQuicInteropTrace;
  TQuicInteropSupport.Say(TQuicInteropSupport.ResultLine('client', LConnection.Info, LInterop,
    LInterop.Retried, LFiles));
  if ANeedsTicket and (FCache.Count = 0) then
  begin
    TQuicInteropSupport.Say('no session ticket arrived');
    Result := False;
  end;
end;

function TQuicInteropClient.Download: Int32;
var
  LPaths, LRest: TArray<string>;
  LI: Int32;
  LOk: Boolean;
begin
  if not ParseUrls(LPaths) then
    raise EArgumentException.CreateRes(@SBadUrl);
  Configure;
  if (FOptions.TestCase = 'resumption') or (FOptions.TestCase = 'zerortt') then
  begin
    // the first file on a first connection, the rest on one that resumes it
    LOk := RunConnection(System.Copy(LPaths, 0, 1), True, False);
    LRest := System.Copy(LPaths, 1, System.Length(LPaths) - 1);
    if LOk and (System.Length(LRest) > 0) then
      LOk := RunConnection(LRest, False, FOptions.TestCase = 'zerortt');
  end
  else if FOptions.TestCase = 'multiconnect' then
  begin
    LOk := True;
    for LI := 0 to System.Length(LPaths) - 1 do
      if LOk then
        LOk := RunConnection(System.Copy(LPaths, LI, 1), False, False);
  end
  else
    LOk := RunConnection(LPaths, False, False);
  // every connection is closed already: one close each goes out, and the closing periods,
  // seconds long at a long RTT, are not waited out
  FClient.Abort;
  if LOk then
    Result := TQuicInteropSupport.ExitOk
  else
    Result := TQuicInteropSupport.ExitFailed;
end;

end.
