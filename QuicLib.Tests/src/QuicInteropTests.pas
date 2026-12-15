{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicInteropTests;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  Classes,
{$IFNDEF FPC}
  System.IOUtils,
{$ENDIF}
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicCommonTypes,
  QlpQuicConnectionTypes,
  QlpQuicSystemTime,
  QlpIQuicConfig,
  QlpQuicConfigBuilders,
  QlpQuicNetExceptions,
  QlpQuicNetTypes,
  QlpIQuicNet,
  QlpIQuicHostResolver,
  QuicHqInterop,
  QuicInteropSupport,
  QuicInteropFiles,
  QuicInteropTransport,
  SupportQuicNet,
  SupportQuicPair,
  SupportQuicResourceLoader,
  QuicLibTestBase;

type
  /// <summary>The paths of the interop file transfer.</summary>
  TTestQuicHqInterop = class(TQuicLibTestCaseBase)
  strict private
    procedure CheckMapped(const APath: string; AExpected: Boolean);
  published
    procedure TestAPathUnderTheRootIsMapped;
    procedure TestAPathThatCouldLeaveTheRootIsRefused;
    procedure TestADeviceNameOrTrailingMarkIsRefused;
  end;

  /// <summary>The address text the interop programs take.</summary>
  TTestQuicInteropSupport = class(TQuicLibTestCaseBase)
  strict private
    function Literal(const AText: string): TQuicAddress;
    // AHex is the address in hex: 8 digits for IPv4, 32 for IPv6
    procedure CheckLiteral(const AText, AHex: string);
    procedure CheckResolved(const AResolver: IQuicHostResolver; const AHost, AHex: string);
    procedure CheckNotResolved(const AResolver: IQuicHostResolver; const AHost: string;
      AExpected: TQuicResolveError);
    procedure CheckAddress(const AAddress: TQuicAddress; const AHex: string);
  published
    procedure TestALiteralIsTaken;
    procedure TestAMalformedLiteralIsRefused;
    procedure TestALiteralNeedsNoResolver;
    procedure TestAHostIsAskedOfTheResolverAsWritten;
    procedure TestTheFirstAddressOfAHostWins;
    procedure TestAnUnknownHostOrATextThatIsNoHostIsNotFound;
    procedure TestLocalhostIsAnsweredWithoutTheResolver;
  end;

  /// <summary>A connection that fails once it has handed out a stream, else the one it
  /// wraps.</summary>
  TFaultyConnection = class(TInterfacedObject, IQuicNetConnection)
  strict private
  var
    FInner: IQuicNetConnection;
  public
    constructor Create(const AInner: IQuicNetConnection);
    function TryOpenStream(ADirection: TQuicStreamDirection; ATimeoutMs: Int32;
      out AStream: IQuicNetStream): Boolean;
    function TryOpenStreams(ADirection: TQuicStreamDirection; ACount, ATimeoutMs: Int32;
      out AStreams: TArray<IQuicNetStream>): Boolean;
    function TryAcceptStream(out AStream: IQuicNetStream): Boolean; overload;
    function TryAcceptStream(ATimeoutMs: Int32; out AStream: IQuicNetStream): Boolean;
      overload;
    function TryNextEvent(out AEvent: TQuicConnectionEvent): Boolean; overload;
    function TryNextEvent(ATimeoutMs: Int32; out AEvent: TQuicConnectionEvent): Boolean;
      overload;
    function WaitHandshake(ATimeoutMs: Int32): Boolean;
    function OpenPath(const ALocal: TQuicAddress): IQuicNetPath;
    function InitiateKeyUpdate: Boolean;
    function Info: TQuicNetConnectionInfo;
    procedure Close(AErrorCode: UInt64; const AReason: TBytes);
    function WaitClosed(ATimeoutMs: Int32): Boolean;
    function MaxDatagramSize: Int32;
    function TrySendDatagram(const AData: TBytes; AOffset, ACount: Int32):
      TQuicDatagramSendResult;
    function SendDatagram(const AData: TBytes; AOffset, ACount, ATimeoutMs: Int32):
      TQuicDatagramSendResult;
    function TryReceiveDatagram(out AData: TBytes): Boolean; overload;
    function TryReceiveDatagram(ATimeoutMs: Int32; out AData: TBytes): Boolean; overload;
  end;

  /// <summary>One connection of a client, served on a thread of its own.</summary>
  TServedConnection = class(TObject)
  strict private
  var
    FSession: TQuicInteropFileSession;
    FThread: TSupportQuicCallThread;
    procedure Run;
  public
  var
    Client: IQuicNetConnection;
    Served: Boolean;
    // what the session said of an error that closed the connection
    Why: string;
    constructor Create(const AClient, AServer: IQuicNetConnection; const ARoot: string;
      ABudget: TQuicInteropFileBudget; AWriteMs: Int32);
    destructor Destroy; override;
    /// <summary>Whether the session has ended.</summary>
    function Ended: Boolean;
    function FilesServed: Int32;
  end;

  /// <summary>The streams of the interop server's connections, over memory sockets.</summary>
  TTestQuicInteropFiles = class(TQuicLibTestCaseBase)
  strict private
  const
    FileName = 'AppendixA.txt';
    LargeName = 'Large.bin';
    // less than the test data file
    StreamWindow = 1024;
    // the large file is longer than the window, the production limit on the bytes the server
    // holds outside the core for a stream, and this much more: serving it takes the client
    // reading
    LargeExtra = 65536;
    // the server's MaxUnsentPerStream, so that the large file stays small
    ServerUnsent = 65536;
    // how long the server waits for room in a stream's buffer in the test of a peer that reads
    // nothing
    WriteMs = 300;
  var
    FPair: TSupportQuicNetPair;
    // the folder that is served: the test data file and the large file
    FRoot: string;
    FContent, FLarge: TBytes;
    FBudget: TQuicInteropFileBudget;
    function NewServed(AFaulty: Boolean = False;
      AWriteMs: Int32 = TSupportQuicNetPair.TimeoutMs): TServedConnection;
    function Ask(AServed: TServedConnection; const APath: string): IQuicNetStream;
    function ResetCode(const AStream: IQuicNetStream): UInt64;
    procedure WaitForOpen(ACount: Int32);
    procedure MakeRoot;
    procedure WriteRootFile(const AName: string; const AContent: TBytes);
    procedure RemoveRoot;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestAFileIsServed;
    procedure TestAMissingFileResetsItsStreamAlone;
    procedure TestAnErrorClosesThatConnectionAlone;
    procedure TestAPeerThatTakesNothingEndsItsConnection;
    procedure TestNoMoreFilesThanTheBudgetAreOpen;
    procedure TestAFileThatFitsTheBufferIsClosedAtOnce;
  end;

  /// <summary>The transport settings of the interop client and server: a client that only
  /// receives, behind a NAT that gives it another address, is heard again.</summary>
  TTestQuicInteropTransport = class(TQuicLibTestCaseBase)
  strict private
  const
    // the runner's NAT rebinds the client's address this long after the start
    RebindDelay = TQuicDuration(1000000);
  var
    FPair: TSupportQuicPair;
    // a connection that has settled and is quiet, whose client then changes its port; the
    // settings are the interop ones, or the library's defaults
    procedure ReboundQuietClient(AInteropSettings: Boolean);
    function ServerSawMigration: Boolean;
  protected
    procedure TearDown; override;
  published
    procedure TestTheConfigKeepsAliveWellWithinTheRebindDelay;
    procedure TestAQuietClientThatIsReboundIsHeardAtItsNewAddress;
    procedure TestWithoutAKeepAliveAReboundQuietClientIsNeverHeard;
  end;

implementation

{ TTestQuicHqInterop }

procedure TTestQuicHqInterop.CheckMapped(const APath: string; AExpected: Boolean);
var
  LFile: string;
begin
  CheckTrue(THqInterop.TryMapPath('root', APath, LFile) = AExpected, '"' + APath + '"');
end;

procedure TTestQuicHqInterop.TestAPathUnderTheRootIsMapped;
var
  LFile: string;
begin
  CheckTrue(THqInterop.TryMapPath('root', '/a/b.bin', LFile), 'mapped');
  CheckEquals('root' + PathDelim + 'a' + PathDelim + 'b.bin', LFile);
  // names that only look like device names
  CheckMapped('/console', True);
  CheckMapped('/COM10', True);
  CheckMapped('/nul0.txt', True);
  CheckMapped('/a.con', True);
end;

procedure TTestQuicHqInterop.TestAPathThatCouldLeaveTheRootIsRefused;
begin
  CheckMapped('', False);
  CheckMapped('/', False);
  CheckMapped('a', False);
  CheckMapped('//a', False);
  CheckMapped('/a//b', False);
  CheckMapped('/a/', False);
  CheckMapped('/..', False);
  CheckMapped('/../a', False);
  CheckMapped('/a/../b', False);
  CheckMapped('/a/./b', False);
  CheckMapped('/a\..\b', False);
  CheckMapped('/c:', False);
  CheckMapped('/a' + #0 + 'b', False);
end;

procedure TTestQuicHqInterop.TestADeviceNameOrTrailingMarkIsRefused;
const
  Paths: array[0..11] of string = ('/CON', '/con.txt', '/a/NUL', '/prn', '/AUX .log',
    '/COM1', '/lpt9.bin', '/CONIN$', '/CONOUT$', '/CON/a', '/a.', '/a ');
  // the code points of the superscript one, two and three
  Superscripts: array[0..2] of Word = ($00B9, $00B2, $00B3);
var
  LI: Int32;
  LDigit: string;
begin
  for LI := Low(Paths) to High(Paths) do
    CheckMapped(Paths[LI], False);
  // the superscript digits are devices as well
  for LI := Low(Superscripts) to High(Superscripts) do
  begin
    LDigit := string(UnicodeString(WideChar(Superscripts[LI])));
    CheckMapped('/COM' + LDigit, False);
    CheckMapped('/lpt' + LDigit + '.txt', False);
  end;
end;

{ TTestQuicInteropSupport }

function TTestQuicInteropSupport.Literal(const AText: string): TQuicAddress;
begin
  CheckTrue(TQuicInteropSupport.TryLiteral(AText, 0, Result), AText);
end;

procedure TTestQuicInteropSupport.CheckAddress(const AAddress: TQuicAddress;
  const AHex: string);
var
  LBytes: TBytes;
begin
  LBytes := DecodeHex(AHex);
  if System.Length(LBytes) = 4 then
    CheckEquals(Ord(TQuicAddressFamily.IPv4), Ord(AAddress.Family), 'family')
  else
    CheckEquals(Ord(TQuicAddressFamily.IPv6), Ord(AAddress.Family), 'family');
  CheckEquals(4433, AAddress.Port, 'port');
  CheckTrue(CompareMem(@AAddress.Octets[0], @LBytes[0], System.Length(LBytes)), AHex);
end;

procedure TTestQuicInteropSupport.CheckLiteral(const AText, AHex: string);
var
  LAddress: TQuicAddress;
begin
  CheckTrue(TQuicInteropSupport.TryLiteral(AText, 4433, LAddress), AText);
  CheckAddress(LAddress, AHex);
end;

procedure TTestQuicInteropSupport.CheckResolved(const AResolver: IQuicHostResolver;
  const AHost, AHex: string);
var
  LAddress: TQuicAddress;
  LError: TQuicResolveError;
begin
  CheckTrue(TQuicInteropSupport.TryResolve(AHost, 4433, AResolver, LAddress, LError), AHost);
  CheckAddress(LAddress, AHex);
end;

procedure TTestQuicInteropSupport.CheckNotResolved(const AResolver: IQuicHostResolver;
  const AHost: string; AExpected: TQuicResolveError);
var
  LAddress: TQuicAddress;
  LError: TQuicResolveError;
begin
  CheckFalse(TQuicInteropSupport.TryResolve(AHost, 4433, AResolver, LAddress, LError), AHost);
  CheckEquals(Ord(AExpected), Ord(LError), AHost + ': the reason');
end;

procedure TTestQuicInteropSupport.TestALiteralIsTaken;
begin
  CheckLiteral('193.167.0.100', 'c1a70064');
  CheckLiteral('0.0.0.0', '00000000');
  CheckLiteral('::1', '00000000000000000000000000000001');
  CheckLiteral('::', '00000000000000000000000000000000');
  CheckLiteral('fd00:cafe:cafe:100::100', 'fd00cafecafe01000000000000000100');
  CheckLiteral('::ffff:193.167.0.100', '00000000000000000000ffffc1a70064');
end;

procedure TTestQuicInteropSupport.TestAMalformedLiteralIsRefused;
const
  Texts: array[0..8] of string = ('1.2.3', '256.0.0.1', '010.0.0.1', '1.2.3.4.5', '::1::',
    'fe80::1%eth0', 'server4', '', ':::');
var
  LAddress: TQuicAddress;
  LI: Int32;
begin
  for LI := Low(Texts) to High(Texts) do
    CheckFalse(TQuicInteropSupport.TryLiteral(Texts[LI], 4433, LAddress), '"' + Texts[LI] + '"');
end;

procedure TTestQuicInteropSupport.TestALiteralNeedsNoResolver;
var
  LResolver: IQuicHostResolver;
begin
  LResolver := TSupportQuicFakeHostResolver.Create;
  CheckResolved(LResolver, '193.167.0.100', 'c1a70064');
  CheckResolved(LResolver, '::1', '00000000000000000000000000000001');
  CheckResolved(LResolver, '0.0.0.0', '00000000');
  CheckEquals(0, (LResolver as TSupportQuicFakeHostResolver).Calls, 'the resolver was not asked');
end;

procedure TTestQuicInteropSupport.TestAHostIsAskedOfTheResolverAsWritten;
var
  LResolver: IQuicHostResolver;
  LFake: TSupportQuicFakeHostResolver;
begin
  LResolver := TSupportQuicFakeHostResolver.Create;
  LFake := LResolver as TSupportQuicFakeHostResolver;
  LFake.Answer('server4', [Literal('193.167.0.100')]);
  LFake.Answer('Server6', [Literal('fd00:cafe:cafe:100::100')]);
  CheckResolved(LResolver, 'server4', 'c1a70064');
  CheckEquals('server4', LFake.LastHost);
  CheckEquals(4433, LFake.LastPort, 'the port the resolver is given');
  CheckResolved(LResolver, 'Server6', 'fd00cafecafe01000000000000000100');
  CheckEquals('Server6', LFake.LastHost);
  CheckEquals(2, LFake.Calls);
end;

procedure TTestQuicInteropSupport.TestTheFirstAddressOfAHostWins;
var
  LResolver: IQuicHostResolver;
  LFake: TSupportQuicFakeHostResolver;
begin
  LResolver := TSupportQuicFakeHostResolver.Create;
  LFake := LResolver as TSupportQuicFakeHostResolver;
  LFake.Answer('server46', [Literal('193.167.100.100'), Literal('fd00:cafe:cafe:100::200')]);
  CheckResolved(LResolver, 'server46', 'c1a76464');
  LFake.Answer('server46', [Literal('fd00:cafe:cafe:100::200'), Literal('193.167.100.100')]);
  CheckResolved(LResolver, 'server46', 'fd00cafecafe01000000000000000200');
end;

procedure TTestQuicInteropSupport.TestAnUnknownHostOrATextThatIsNoHostIsNotFound;
var
  LResolver: IQuicHostResolver;
  LFake: TSupportQuicFakeHostResolver;
begin
  LResolver := TSupportQuicFakeHostResolver.Create;
  LFake := LResolver as TSupportQuicFakeHostResolver;
  LFake.Fail('nobody', TQuicResolveError.NotFound);
  CheckNotResolved(LResolver, 'nobody', TQuicResolveError.NotFound);
  CheckEquals(1, LFake.Calls, 'the name was asked');
  CheckNotResolved(LResolver, '', TQuicResolveError.InvalidHost);
  CheckNotResolved(LResolver, 'two words', TQuicResolveError.InvalidHost);
  CheckNotResolved(LResolver, '1.2.3', TQuicResolveError.InvalidHost);
  CheckNotResolved(LResolver, 'fe80::1%eth0', TQuicResolveError.InvalidHost);
  CheckEquals(1, LFake.Calls, 'a text that is no host is not asked');
end;

procedure TTestQuicInteropSupport.TestLocalhostIsAnsweredWithoutTheResolver;
var
  LResolver: IQuicHostResolver;
  LFake: TSupportQuicFakeHostResolver;
  LAddress: TQuicAddress;
  LError: TQuicResolveError;
begin
  LResolver := TSupportQuicFakeHostResolver.Create;
  LFake := LResolver as TSupportQuicFakeHostResolver;
  // a hosts file that puts localhost elsewhere is not read
  LFake.Answer('localhost', [Literal('10.1.2.3')]);
  CheckResolved(LResolver, 'localhost', '00000000000000000000000000000001');
  CheckResolved(LResolver, 'LocalHost.', '00000000000000000000000000000001');
  CheckResolved(LResolver, 'server.localhost', '00000000000000000000000000000001');
  CheckEquals(0, LFake.Calls, 'the resolver was not asked');
  CheckTrue(TQuicInteropSupport.TryResolve('localhost', 4433, LAddress, LError),
    'the system resolver');
  CheckAddress(LAddress, '00000000000000000000000000000001');
end;

{ TFaultyConnection }

constructor TFaultyConnection.Create(const AInner: IQuicNetConnection);
begin
  inherited Create;
  FInner := AInner;
end;

function TFaultyConnection.TryOpenStream(ADirection: TQuicStreamDirection;
  ATimeoutMs: Int32; out AStream: IQuicNetStream): Boolean;
begin
  Result := FInner.TryOpenStream(ADirection, ATimeoutMs, AStream);
end;

function TFaultyConnection.TryOpenStreams(ADirection: TQuicStreamDirection;
  ACount, ATimeoutMs: Int32; out AStreams: TArray<IQuicNetStream>): Boolean;
begin
  Result := FInner.TryOpenStreams(ADirection, ACount, ATimeoutMs, AStreams);
end;

function TFaultyConnection.TryAcceptStream(out AStream: IQuicNetStream): Boolean;
begin
  Result := FInner.TryAcceptStream(AStream);
end;

function TFaultyConnection.TryAcceptStream(ATimeoutMs: Int32;
  out AStream: IQuicNetStream): Boolean;
var
  LStream: IQuicNetStream;
begin
  AStream := nil;
  Result := FInner.TryAcceptStream(ATimeoutMs, LStream);
  if Result then
    raise Exception.Create('an injected fault');
end;

function TFaultyConnection.TryNextEvent(out AEvent: TQuicConnectionEvent): Boolean;
begin
  Result := FInner.TryNextEvent(AEvent);
end;

function TFaultyConnection.TryNextEvent(ATimeoutMs: Int32;
  out AEvent: TQuicConnectionEvent): Boolean;
begin
  Result := FInner.TryNextEvent(ATimeoutMs, AEvent);
end;

function TFaultyConnection.WaitHandshake(ATimeoutMs: Int32): Boolean;
begin
  Result := FInner.WaitHandshake(ATimeoutMs);
end;

function TFaultyConnection.OpenPath(const ALocal: TQuicAddress): IQuicNetPath;
begin
  Result := FInner.OpenPath(ALocal);
end;

function TFaultyConnection.InitiateKeyUpdate: Boolean;
begin
  Result := FInner.InitiateKeyUpdate;
end;

function TFaultyConnection.Info: TQuicNetConnectionInfo;
begin
  Result := FInner.Info;
end;

procedure TFaultyConnection.Close(AErrorCode: UInt64; const AReason: TBytes);
begin
  FInner.Close(AErrorCode, AReason);
end;

function TFaultyConnection.WaitClosed(ATimeoutMs: Int32): Boolean;
begin
  Result := FInner.WaitClosed(ATimeoutMs);
end;

function TFaultyConnection.MaxDatagramSize: Int32;
begin
  Result := FInner.MaxDatagramSize;
end;

function TFaultyConnection.TrySendDatagram(const AData: TBytes; AOffset, ACount: Int32):
  TQuicDatagramSendResult;
begin
  Result := FInner.TrySendDatagram(AData, AOffset, ACount);
end;

function TFaultyConnection.SendDatagram(const AData: TBytes;
  AOffset, ACount, ATimeoutMs: Int32): TQuicDatagramSendResult;
begin
  Result := FInner.SendDatagram(AData, AOffset, ACount, ATimeoutMs);
end;

function TFaultyConnection.TryReceiveDatagram(out AData: TBytes): Boolean;
begin
  Result := FInner.TryReceiveDatagram(AData);
end;

function TFaultyConnection.TryReceiveDatagram(ATimeoutMs: Int32; out AData: TBytes): Boolean;
begin
  Result := FInner.TryReceiveDatagram(ATimeoutMs, AData);
end;

{ TServedConnection }

constructor TServedConnection.Create(const AClient, AServer: IQuicNetConnection;
  const ARoot: string; ABudget: TQuicInteropFileBudget; AWriteMs: Int32);
begin
  inherited Create;
  Client := AClient;
  FSession := TQuicInteropFileSession.Create(AServer, ARoot, ABudget, AWriteMs);
  FThread := TSupportQuicCallThread.Create(Run);
end;

destructor TServedConnection.Destroy;
begin
  // the close of the client ends the session
  if Client <> nil then
    try
      Client.Close(0, nil);
    except
      on EQuicNetException do
        ;
    end;
  FThread.Free;
  FSession.Free;
  inherited Destroy;
end;

procedure TServedConnection.Run;
begin
  Served := FSession.Serve(Why);
end;

function TServedConnection.Ended: Boolean;
begin
  Result := FThread.Returned(TSupportQuicNetPair.TimeoutMs);
end;

function TServedConnection.FilesServed: Int32;
begin
  Result := FSession.FilesServed;
end;

{ TTestQuicInteropFiles }

procedure TTestQuicInteropFiles.SetUp;
var
  LPath: string;
  LStream: TFileStream;
  LTransport: IQuicTransportConfigBuilder;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LLimits: TQuicNetLimits;
  LI: Int32;
begin
  inherited SetUp;
  // a file of the test data is served, which is only read
  LPath := TSupportQuicResourceLoader.ResourcePath('Rfc9001' + PathDelim + FileName);
  LStream := TFileStream.Create(LPath, fmOpenRead or fmShareDenyWrite);
  try
    FContent := nil;
    SetLength(FContent, LStream.Size);
    LStream.ReadBuffer(FContent[0], System.Length(FContent));
  finally
    LStream.Free;
  end;
  CheckTrue(System.Length(FContent) > StreamWindow, 'the file is longer than the window');
  FLarge := nil;
  SetLength(FLarge, StreamWindow + ServerUnsent + LargeExtra);
  for LI := 0 to System.Length(FLarge) - 1 do
    FLarge[LI] := Byte(LI * 31 + LI shr 8);
  FBudget := TQuicInteropFileBudget.Create(1);
  LTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LTransport.WithStreamWindow(StreamWindow);
  TSupportQuicNetConfigs.ClientWithTransport(LTransport.Build, LClientEndpoint,
    LClientConfig);
  TSupportQuicNetConfigs.Server(False, nil, LServerEndpoint, LServerConfig);
  FPair := TSupportQuicNetPair.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  LLimits := TQuicNetLimits.Default;
  LLimits.MaxUnsentPerStream := ServerUnsent;
  FPair.Server.SetLimits(LLimits);
  // the files come last: TearDown does not run after a failed SetUp on FPC
  MakeRoot;
  try
    WriteRootFile(FileName, FContent);
    WriteRootFile(LargeName, FLarge);
  except
    RemoveRoot;
    raise;
  end;
end;

procedure TTestQuicInteropFiles.TearDown;
begin
  FreeAndNil(FPair);
  FreeAndNil(FBudget);
  RemoveRoot;
  inherited TearDown;
end;

procedure TTestQuicInteropFiles.RemoveRoot;
begin
  if FRoot <> '' then
  begin
    DeleteFile(FRoot + PathDelim + FileName);
    DeleteFile(FRoot + PathDelim + LargeName);
    RemoveDir(FRoot);
    FRoot := '';
  end;
end;

procedure TTestQuicInteropFiles.MakeRoot;
var
  LGuid: TGUID;
  LTemp: string;
begin
  CreateGUID(LGuid);
{$IFDEF FPC}
  LTemp := GetTempDir;
{$ELSE}
  LTemp := TPath.GetTempPath;
{$ENDIF}
  FRoot := IncludeTrailingPathDelimiter(LTemp) + GUIDToString(LGuid);
  CheckTrue(ForceDirectories(FRoot), 'the folder of the files');
end;

procedure TTestQuicInteropFiles.WriteRootFile(const AName: string; const AContent: TBytes);
var
  LStream: TFileStream;
begin
  LStream := TFileStream.Create(FRoot + PathDelim + AName, fmCreate);
  try
    LStream.WriteBuffer(AContent[0], System.Length(AContent));
  finally
    LStream.Free;
  end;
end;

function TTestQuicInteropFiles.NewServed(AFaulty: Boolean;
  AWriteMs: Int32): TServedConnection;
var
  LClient, LServer: IQuicNetConnection;
begin
  LClient := FPair.Connect;
  LServer := FPair.Accept;
  if AFaulty then
    LServer := TFaultyConnection.Create(LServer);
  Result := TServedConnection.Create(LClient, LServer, FRoot, FBudget, AWriteMs);
end;

function TTestQuicInteropFiles.Ask(AServed: TServedConnection;
  const APath: string): IQuicNetStream;
begin
  Result := TSupportQuicNetStreams.Open(AServed.Client, TQuicStreamDirection.Bidirectional);
  TSupportQuicNetStreams.Send(Result, THqInterop.Request(APath), True);
end;

function TTestQuicInteropFiles.ResetCode(const AStream: IQuicNetStream): UInt64;
begin
  Result := 0;
  try
    TSupportQuicNetStreams.ReceiveAll(AStream);
    Fail('the stream was not reset');
  except
    on E: EQuicNetStreamReset do
      Result := E.ErrorCode;
  end;
end;

procedure TTestQuicInteropFiles.WaitForOpen(ACount: Int32);
var
  LEndsAt: Int64;
begin
  LEndsAt := TQuicSystemTime.MonotonicMicros + Int64(TSupportQuicNetPair.TimeoutMs) * 1000;
  while (FBudget.Open <> ACount) and (TQuicSystemTime.MonotonicMicros < LEndsAt) do
    Sleep(5);
  CheckEquals(ACount, FBudget.Open, 'the open files');
end;

procedure TTestQuicInteropFiles.TestAFileIsServed;
var
  LServed: TServedConnection;
begin
  LServed := NewServed;
  try
    CheckEqualBytes('the file', FContent,
      TSupportQuicNetStreams.ReceiveAll(Ask(LServed, '/' + FileName)));
    CheckEqualBytes('and again', FContent,
      TSupportQuicNetStreams.ReceiveAll(Ask(LServed, '/' + FileName)));
    LServed.Client.Close(0, nil);
    CheckTrue(LServed.Ended, 'the session ends with the connection');
    CheckTrue(LServed.Served, LServed.Why);
    CheckEquals(2, LServed.FilesServed, 'counted');
    CheckEquals(0, FBudget.Open, 'closed again');
  finally
    LServed.Free;
  end;
end;

procedure TTestQuicInteropFiles.TestAMissingFileResetsItsStreamAlone;
var
  LServed: TServedConnection;
begin
  LServed := NewServed;
  try
    CheckEqualsUInt64(TQuicInteropFileSession.NoSuchFile,
      ResetCode(Ask(LServed, '/no-such-file')), 'refused');
    CheckEqualBytes('the next is served', FContent,
      TSupportQuicNetStreams.ReceiveAll(Ask(LServed, '/' + FileName)));
  finally
    LServed.Free;
  end;
end;

procedure TTestQuicInteropFiles.TestAnErrorClosesThatConnectionAlone;
var
  LFaulty, LOther: TServedConnection;
begin
  LFaulty := nil;
  LOther := NewServed;
  try
    LFaulty := NewServed(True);
    // the session faults once it accepts the stream, which comes with the bytes of the request:
    // the close may come before the end of the request is written
    try
      Ask(LFaulty, '/' + FileName);
    except
      on EQuicNetConnectionLost do
        ;
    end;
    CheckTrue(LFaulty.Ended, 'the session ends');
    CheckFalse(LFaulty.Served, 'with an error');
    CheckTrue(LFaulty.Why <> '', 'which it says');
    CheckTrue(TSupportQuicNetStreams.WaitEvent(LFaulty.Client,
      TQuicConnectionEventKind.ConnectionLost), 'the peer is told');
    CheckEqualsUInt64(TQuicInteropFileSession.ServerFault, LFaulty.Client.Info.Error.Code,
      'with the code');
    CheckEqualBytes('the other connection is served', FContent,
      TSupportQuicNetStreams.ReceiveAll(Ask(LOther, '/' + FileName)));
  finally
    LFaulty.Free;
    LOther.Free;
  end;
end;

procedure TTestQuicInteropFiles.TestAPeerThatTakesNothingEndsItsConnection;
var
  LServed, LOther: TServedConnection;
  LStream: IQuicNetStream;
begin
  LServed := nil;
  LOther := NewServed;
  try
    LServed := NewServed(False, WriteMs);
    // asked for, and never read: the file is longer than the stream's window and what the server
    // buffers outside its core
    LStream := Ask(LServed, '/' + LargeName);
    CheckTrue(LServed.Ended, 'the session ends');
    CheckFalse(LServed.Served, 'with an error');
    CheckTrue(Pos(EQuicNetWriteTimeout.ClassName, LServed.Why) > 0, LServed.Why);
    CheckTrue(TSupportQuicNetStreams.WaitEvent(LServed.Client,
      TQuicConnectionEventKind.ConnectionLost), 'the peer is told');
    CheckEqualsUInt64(TQuicInteropFileSession.ServerFault, LServed.Client.Info.Error.Code,
      'with the code');
    WaitForOpen(0);
    CheckEqualBytes('the other connection is served', FContent,
      TSupportQuicNetStreams.ReceiveAll(Ask(LOther, '/' + FileName)));
  finally
    LStream := nil;
    LServed.Free;
    LOther.Free;
  end;
end;

procedure TTestQuicInteropFiles.TestNoMoreFilesThanTheBudgetAreOpen;
var
  LFirst, LSecond: TServedConnection;
  LStream: IQuicNetStream;
begin
  LSecond := nil;
  LFirst := NewServed;
  try
    LSecond := NewServed;
    // not read yet, and longer than what the server buffers: the file stays open
    LStream := Ask(LFirst, '/' + LargeName);
    WaitForOpen(1);
    CheckEqualsUInt64(TQuicInteropFileSession.TooManyFiles,
      ResetCode(Ask(LSecond, '/' + FileName)), 'the other request is refused');
    CheckEqualBytes('the first is served', FLarge, TSupportQuicNetStreams.ReceiveAll(LStream));
    WaitForOpen(0);
    CheckEqualBytes('then the next', FContent,
      TSupportQuicNetStreams.ReceiveAll(Ask(LSecond, '/' + FileName)));
  finally
    LStream := nil;
    LSecond.Free;
    LFirst.Free;
  end;
end;

procedure TTestQuicInteropFiles.TestAFileThatFitsTheBufferIsClosedAtOnce;
var
  LServed: TServedConnection;
  LStream: IQuicNetStream;
  LEndsAt: Int64;
begin
  LServed := NewServed;
  try
    // not read yet, and short enough for the server to buffer whole: it is closed, and its slot
    // free, before the peer reads a byte
    LStream := Ask(LServed, '/' + FileName);
    LEndsAt := TQuicSystemTime.MonotonicMicros + Int64(TSupportQuicNetPair.TimeoutMs) * 1000;
    while (LServed.FilesServed < 1) and (TQuicSystemTime.MonotonicMicros < LEndsAt) do
      Sleep(5);
    CheckEquals(1, LServed.FilesServed, 'counted');
    CheckEquals(0, FBudget.Open, 'closed');
    CheckEqualBytes('and still delivered', FContent, TSupportQuicNetStreams.ReceiveAll(LStream));
  finally
    LStream := nil;
    LServed.Free;
  end;
end;

{ TTestQuicInteropTransport }

procedure TTestQuicInteropTransport.TearDown;
begin
  FreeAndNil(FPair);
  inherited TearDown;
end;

procedure TTestQuicInteropTransport.ReboundQuietClient(AInteropSettings: Boolean);
var
  LSetup: TSupportQuicSetup;
  LAddress: TQuicAddress;
begin
  FreeAndNil(FPair);
  LSetup := TSupportQuicSetup.CreateMock;
  try
    if AInteropSettings then
    begin
      LSetup.ClientTransport := TQuicInteropTransport.Builder;
      LSetup.ServerTransport := TQuicInteropTransport.Builder;
    end;
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Connect;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  // all that was in flight is acknowledged, and nothing is left for a probe timeout to resend
  FPair.RunFor(RebindDelay);
  LAddress := FPair.ClientAddress;
  LAddress.Port := LAddress.Port + 1;
  FPair.RebindClient(LAddress);
end;

function TTestQuicInteropTransport.ServerSawMigration: Boolean;
begin
  Result := FPair.Saw(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated);
end;

procedure TTestQuicInteropTransport.TestTheConfigKeepsAliveWellWithinTheRebindDelay;
var
  LConfig: IQuicTransportConfig;
begin
  LConfig := TQuicInteropTransport.Config;
  CheckEqualsUInt64(TQuicInteropTransport.KeepAliveIntervalMs, LConfig.KeepAliveIntervalMs,
    'the keep-alive');
  CheckTrue(LConfig.KeepAliveIntervalMs > 0, 'is on');
  // the PING follows a rebind well within the transfer
  CheckTrue(LConfig.KeepAliveIntervalMs * 1000 * 2 <= RebindDelay, 'at most half the rebind delay');
  // and keeps the connection far from its idle timeout, by the library's own default
  CheckTrue(LConfig.KeepAliveIntervalMs * 100 <= LConfig.MaxIdleTimeoutMs,
    'a hundredth of the idle timeout at most');
end;

procedure TTestQuicInteropTransport.TestAQuietClientThatIsReboundIsHeardAtItsNewAddress;
begin
  ReboundQuietClient(True);
  // within the interval the client sends a PING from its new address, and the server follows
  FPair.RunFor(2 * TQuicInteropTransport.KeepAliveIntervalMs * 1000);
  CheckTrue(ServerSawMigration, 'the server learned the new address');
  CheckEquals(Ord(TQuicConnectionState.Established), Ord(FPair.Client.State), 'open');
end;

procedure TTestQuicInteropTransport.TestWithoutAKeepAliveAReboundQuietClientIsNeverHeard;
begin
  ReboundQuietClient(False);
  // the library's defaults: the client has nothing in flight and nothing to say, the server
  // sends to the address it knows, and the connection waits for its idle timeout
  FPair.RunFor(20000000);
  CheckFalse(ServerSawMigration, 'the server never heard of the new address');
end;

initialization
{$IFDEF FPC}
  RegisterTest(TTestQuicHqInterop);
  RegisterTest(TTestQuicInteropSupport);
  RegisterTest(TTestQuicInteropFiles);
  RegisterTest(TTestQuicInteropTransport);
{$ELSE}
  RegisterTest(TTestQuicHqInterop.Suite);
  RegisterTest(TTestQuicInteropSupport.Suite);
  RegisterTest(TTestQuicInteropFiles.Suite);
  RegisterTest(TTestQuicInteropTransport.Suite);
{$ENDIF FPC}

end.
