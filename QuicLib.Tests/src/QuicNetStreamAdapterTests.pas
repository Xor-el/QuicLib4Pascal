{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicNetStreamAdapterTests;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  Classes,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicExceptions,
  QlpArrayUtilities,
  QlpQuicConnectionTypes,
  QlpIQuicConfig,
  QlpQuicConfigBuilders,
  QlpQuicNetExceptions,
  QlpQuicNetTypes,
  QlpIQuicNet,
  QlpQuicNetStreamAdapter,
  SupportQuicNet,
  QuicNetInMemoryTests;

type
  /// <summary>A stream of a connection as a TStream.</summary>
  TTestQuicNetStreamAdapter = class(TQuicNetLayerTestCaseBase)
  strict private
  var
    FAdapter: TStream;
    FStream: IQuicNetStream;
    FData: TBytes;
    // small windows and a small buffer for the client's writes, so that a write must wait for the
    // reader
    procedure Open;
    procedure DoSeekToTheStart;
    procedure DoSeekToTheEnd;
    procedure DoSize;
    procedure DoSetSize;
    procedure DoWrite;
  protected
    procedure TearDown; override;
  published
    procedure TestReadTakesEverythingToTheEnd;
    procedure TestAWriteTimeoutLeavesTheStreamUsable;
    procedure TestARetryFromTheBytesWrittenDeliversEveryByteOnce;
    procedure TestItIsSequential;
  end;

implementation

const
  Window = 4096;

{ TTestQuicNetStreamAdapter }

procedure TTestQuicNetStreamAdapter.TearDown;
begin
  FreeAndNil(FAdapter);
  FStream := nil;
  inherited TearDown;
end;

procedure TTestQuicNetStreamAdapter.Open;
var
  LTransport: IQuicTransportConfigBuilder;
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
  LLimits: TQuicNetLimits;
begin
  LTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LTransport.WithStreamWindow(Window);
  TSupportQuicNetConfigs.Client(False, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.ServerWithTransport(LTransport.Build, LServerEndpoint,
    LServerConfig);
  FPair := TSupportQuicNetPair.CreateWith(LClientEndpoint, LClientConfig, LServerEndpoint,
    LServerConfig);
  // a write is buffered up to this, which would be a whole write otherwise
  LLimits := TQuicNetLimits.Default;
  LLimits.MaxUnsentPerStream := Window;
  FPair.Client.SetLimits(LLimits);
end;

procedure TTestQuicNetStreamAdapter.TestReadTakesEverythingToTheEnd;
var
  LConnection, LPeer: IQuicNetConnection;
  LPeerStream: IQuicNetStream;
  LCopy: TMemoryStream;
  LChunk: array[0..1023] of Byte;
  LCount: Longint;
  LReceived: TBytes;
  LRaised: Boolean;
begin
  Open;
  LConnection := FPair.Connect;
  LPeer := FPair.Accept;
  FStream := TSupportQuicNetStreams.Open(LConnection, TQuicStreamDirection.Bidirectional);
  FData := TSupportQuicNetStreams.Pattern(3000, 1);
  TSupportQuicNetStreams.Send(FStream, FData, True);
  LPeerStream := TSupportQuicNetStreams.Accept(LPeer);
  FAdapter := TQuicNetStreamAdapter.Create(LPeerStream, TSupportQuicNetPair.TimeoutMs,
    TSupportQuicNetPair.TimeoutMs);
  LCopy := TMemoryStream.Create;
  try
    repeat
      LCount := FAdapter.Read(LChunk, SizeOf(LChunk));
      LCopy.Write(LChunk, LCount);
    until LCount = 0;
    LReceived := nil;
    SetLength(LReceived, LCopy.Size);
    Move(LCopy.Memory^, LReceived[0], System.Length(LReceived));
    CheckEqualBytes('everything', FData, LReceived);
    CheckEquals(0, FAdapter.Read(LChunk, 0), 'nothing asked for');
  finally
    LCopy.Free;
  end;
  LRaised := False;
  try
    TQuicNetStreamAdapter.Create(nil, 0, 0).Free;
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'a stream is required');
end;

procedure TTestQuicNetStreamAdapter.DoWrite;
begin
  FAdapter.WriteBuffer(FData[0], System.Length(FData));
end;

procedure TTestQuicNetStreamAdapter.TestAWriteTimeoutLeavesTheStreamUsable;
var
  LConnection, LPeer: IQuicNetConnection;
  LPeerStream: IQuicNetStream;
  LFirst, LSource, LReceived, LExpected: TBytes;
  LWritten: Int32;
begin
  Open;
  LConnection := FPair.Connect;
  LPeer := FPair.Accept;
  FStream := TSupportQuicNetStreams.Open(LConnection, TQuicStreamDirection.Unidirectional);
  // the core takes the whole window first, so that the timed write below waits for nothing but
  // the reader
  LFirst := TSupportQuicNetStreams.Pattern(Window, 1);
  TSupportQuicNetStreams.Send(FStream, LFirst, False);
  Quiesce(FPair.ClientSocket);
  FAdapter := TQuicNetStreamAdapter.Create(FStream, 0, 200);
  FData := TSupportQuicNetStreams.Pattern(4 * Window, 2);
  LSource := FData;
  LWritten := -1;
  try
    // the reader takes nothing, so the window fills
    DoWrite;
  except
    on E: EQuicNetWriteTimeout do
      LWritten := E.BytesWritten;
  end;
  // what the stream holds beyond the window of the core
  CheckEquals(Window, LWritten, 'it tells what the stream took');
  LPeerStream := TSupportQuicNetStreams.Accept(LPeer);
  LReceived := TSupportQuicNetStreams.Receive(LPeerStream, Window);
  // the stream still takes data and ends cleanly
  FData := TSupportQuicNetStreams.Pattern(100, 3);
  DoWrite;
  FStream.Finish;
  LReceived := TArrayUtilities.Concat(LReceived, TSupportQuicNetStreams.ReceiveAll(LPeerStream));
  LExpected := TArrayUtilities.Concat(LFirst,
    TArrayUtilities.Concat(System.Copy(LSource, 0, LWritten), FData));
  CheckEqualBytes('the bytes taken, then the later ones, each once', LExpected, LReceived);
end;

procedure TTestQuicNetStreamAdapter.TestARetryFromTheBytesWrittenDeliversEveryByteOnce;
const
  Total = 10 * Window;
var
  LConnection, LPeer: IQuicNetConnection;
  LPeerStream: IQuicNetStream;
  LChunk, LReceived, LSource: TBytes;
  LOffset, LCount, LTimeouts, LRounds: Int32;
begin
  Open;
  LConnection := FPair.Connect;
  LPeer := FPair.Accept;
  FStream := TSupportQuicNetStreams.Open(LConnection, TQuicStreamDirection.Unidirectional);
  FAdapter := TQuicNetStreamAdapter.Create(FStream, 0, 100);
  LSource := TSupportQuicNetStreams.Pattern(Total, 5);
  LPeerStream := nil;
  LReceived := nil;
  LChunk := nil;
  SetLength(LChunk, Window);
  LOffset := 0;
  LTimeouts := 0;
  LRounds := 0;
  while LOffset < Total do
  begin
    Inc(LRounds);
    CheckTrue(LRounds <= 8 * Total div Window, 'every retry makes progress');
    try
      FAdapter.WriteBuffer(LSource[LOffset], Total - LOffset);
      LOffset := Total;
    except
      on E: EQuicNetWriteTimeout do
      begin
        // a retry resumes where the stream stopped taking bytes
        Inc(LOffset, E.BytesWritten);
        Inc(LTimeouts);
      end;
    end;
    if LPeerStream = nil then
      LPeerStream := TSupportQuicNetStreams.Accept(LPeer);
    // the reader takes what has arrived, which opens the window
    repeat
      LCount := 0;
      try
        LCount := LPeerStream.Read(LChunk, 0, System.Length(LChunk), 50);
      except
        on EQuicNetReadTimeout do
          ;
      end;
      LReceived := TArrayUtilities.Concat(LReceived, System.Copy(LChunk, 0, LCount));
    until LCount = 0;
  end;
  CheckTrue(LTimeouts > 0, 'the writes timed out');
  FStream.Finish;
  LReceived := TArrayUtilities.Concat(LReceived, TSupportQuicNetStreams.ReceiveAll(LPeerStream));
  CheckEqualBytes('every byte once, in order', LSource, LReceived);
end;

procedure TTestQuicNetStreamAdapter.DoSeekToTheStart;
begin
  FAdapter.Seek(Int64(0), TSeekOrigin.soBeginning);
end;

procedure TTestQuicNetStreamAdapter.DoSeekToTheEnd;
begin
  FAdapter.Seek(Int64(0), TSeekOrigin.soEnd);
end;

procedure TTestQuicNetStreamAdapter.DoSize;
begin
  FAdapter.Size;
end;

procedure TTestQuicNetStreamAdapter.DoSetSize;
begin
  FAdapter.Size := 10;
end;

procedure TTestQuicNetStreamAdapter.TestItIsSequential;
var
  LConnection: IQuicNetConnection;
begin
  Open;
  LConnection := FPair.Connect;
  FStream := TSupportQuicNetStreams.Open(LConnection, TQuicStreamDirection.Bidirectional);
  FAdapter := TQuicNetStreamAdapter.Create(FStream, 0, 0);
  CheckTrue(FAdapter.Seek(Int64(0), TSeekOrigin.soCurrent) = 0, 'the position query');
  CheckRaises(DoSeekToTheStart, EQuicNotSupportedException, 'seeking back');
  CheckRaises(DoSeekToTheEnd, EQuicNotSupportedException, 'seeking to the end');
  CheckRaises(DoSize, EQuicNotSupportedException, 'the size');
  CheckRaises(DoSetSize, EQuicNotSupportedException, 'setting the size');
end;

initialization
{$IFDEF FPC}
  RegisterTest(TTestQuicNetStreamAdapter);
{$ELSE}
  RegisterTest(TTestQuicNetStreamAdapter.Suite);
{$ENDIF FPC}

end.
