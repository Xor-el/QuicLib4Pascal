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
/// A QUIC server on 127.0.0.1 that echoes what each bidirectional stream carries, with
/// TQuicServer and a thread for each connection. Run it as
/// QuicEchoServer &lt;certificate chain&gt; &lt;private key&gt; [port]
/// with PEM or DER files; the certificate is for the name the client asks for, localhost unless
/// told otherwise. It serves until it is stopped.
/// </summary>
unit QuicEchoServerExample;

{$I ..\..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  Classes,
  Generics.Collections,
  QuicEchoExampleBase,
  QlpQuicLib,
  QlpQuicConfigTypes,
  QlpQuicConnectionTypes,
  QlpQuicNetExceptions,
  QlpIQuicNet,
  QlpQuicServer;

type
  TQuicEchoServerExample = class sealed(TQuicEchoExampleBase)
  strict private
  const
    AcceptPollMs = 500;
    class procedure Serve(const AServer: IQuicServer); static;
  public
    /// <summary>Returns 1 when the arguments or the setup are wrong.</summary>
    class function Run: Int32; static;
  end;

implementation

type
  // echoes the streams of one connection, one after another, until it is lost
  TEchoThread = class(TThread)
  strict private
  const
    ChunkSize = 16384;
  var
    FConnection: IQuicNetConnection;
    FHandle: UInt32;
    procedure Echo(const AStream: IQuicNetStream);
  protected
    procedure Execute; override;
  public
    constructor Create(const AConnection: IQuicNetConnection);
    property Handle: UInt32 read FHandle;
  end;

{ TEchoThread }

constructor TEchoThread.Create(const AConnection: IQuicNetConnection);
begin
  FConnection := AConnection;
  FHandle := AConnection.Info.Handle;
  inherited Create(False);
end;

procedure TEchoThread.Echo(const AStream: IQuicNetStream);
var
  LChunk: TBytes;
  LCount: Int32;
  LBack: Boolean;
begin
  // a unidirectional stream of the peer takes nothing back
  LBack := AStream.Direction = TQuicStreamDirection.Bidirectional;
  LChunk := nil;
  SetLength(LChunk, ChunkSize);
  repeat
    // without bound; 0 at the end of the stream
    LCount := AStream.Read(LChunk, 0, ChunkSize, 0);
    // without bound, it takes every byte
    if LBack and (LCount > 0) then
      AStream.Write(LChunk, 0, LCount, 0);
  until LCount = 0;
  if LBack then
    AStream.Finish;
end;

procedure TEchoThread.Execute;
var
  LStream: IQuicNetStream;
begin
  try
    while FConnection.TryAcceptStream(0, LStream) do
    begin
      try
        Echo(LStream);
      except
        // the peer gave the stream up
        on EQuicNetStreamReset do
          ;
        on EQuicNetStreamStopped do
          ;
      end;
      LStream := nil;
    end;
  except
    // the connection is lost, or the server closed
    on EQuicNetException do
      ;
  end;
  LStream := nil;
  FConnection := nil;
end;

{ TQuicEchoServerExample }

class procedure TQuicEchoServerExample.Serve(const AServer: IQuicServer);
var
  LThreads: TObjectList<TEchoThread>;
  LConnection: IQuicNetConnection;
  LThread: TEchoThread;
  LI: Int32;
begin
  LThreads := TObjectList<TEchoThread>.Create(True);
  try
    try
      repeat
        if AServer.TryAccept(AcceptPollMs, LConnection) then
        begin
          LThread := TEchoThread.Create(LConnection);
          LThreads.Add(LThread);
          LConnection := nil;
          Writeln('connection ', LThread.Handle, ' established');
        end;
        for LI := LThreads.Count - 1 downto 0 do
          if LThreads[LI].Finished then
          begin
            Writeln('connection ', LThreads[LI].Handle, ' ended');
            // a finished thread may still be leaving, and freeing it does not wait for that
            LThreads[LI].WaitFor;
            LThreads.Delete(LI);
          end;
        Flush(Output);
      until False;
    finally
      // every connection is let go, so that the threads end
      AServer.Abort;
    end;
  finally
    for LI := 0 to LThreads.Count - 1 do
      LThreads[LI].WaitFor;
    LThreads.Free;
  end;
end;

class function TQuicEchoServerExample.Run: Int32;
var
  LSetup: TQuicServerSetup;
  LServer: IQuicServer;
begin
  if ParamCount < 2 then
  begin
    Writeln('usage: QuicEchoServer <certificate chain> <private key> [port]');
    Exit(1);
  end;
  try
    LSetup := TQuicLib.NewServer(ReadFileBytes(ParamStr(1)), ReadFileBytes(ParamStr(2)),
      [EchoProtocol]);
    LServer := TQuicServer.Open(LSetup, Loopback(PortParameter(3)));
    Writeln('listening on 127.0.0.1:', LServer.LocalAddress.Port);
    Flush(Output);
    Serve(LServer);
  except
    on E: Exception do
    begin
      Writeln(E.ClassName, ': ', E.Message);
      Exit(1);
    end;
  end;
  Result := 0;
end;

end.
