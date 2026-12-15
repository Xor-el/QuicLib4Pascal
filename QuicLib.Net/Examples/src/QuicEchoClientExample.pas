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
/// A QUIC client for the echo server: it sends one message on a stream to 127.0.0.1 and checks
/// that it comes back, with TQuicClient. Run it as
/// QuicEchoClient &lt;root certificates&gt; [port] [server name] [message]
/// with a PEM file of the roots to trust, or one DER certificate.
/// </summary>
unit QuicEchoClientExample;

{$I ..\..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QuicEchoExampleBase,
  QlpQuicLib,
  QlpQuicConfigTypes,
  QlpQuicConnectionTypes,
  QlpIQuicNet,
  QlpQuicClient;

type
  TQuicEchoClientExample = class sealed(TQuicEchoExampleBase)
  strict private
  const
    TimeoutMs = 10000;
    ChunkSize = 4096;
    // sends AMessage on a stream and returns what comes back to its end
    class function Exchange(const AConnection: IQuicNetConnection;
      const AMessage: TBytes): TBytes; static;
  public
    /// <summary>Returns 0 when the echo matches, else 1.</summary>
    class function Run: Int32; static;
  end;

implementation

resourcestring
  SNoStream = 'the server allowed no stream';

{ TQuicEchoClientExample }

class function TQuicEchoClientExample.Exchange(const AConnection: IQuicNetConnection;
  const AMessage: TBytes): TBytes;
var
  LStream: IQuicNetStream;
  LChunk: TBytes;
  LCount, LTotal: Int32;
begin
  if not AConnection.TryOpenStream(TQuicStreamDirection.Bidirectional, TimeoutMs, LStream) then
    raise Exception.CreateRes(@SNoStream);
  LStream.Write(AMessage, 0, System.Length(AMessage), TimeoutMs);
  LStream.Finish;
  Result := nil;
  LChunk := nil;
  SetLength(LChunk, ChunkSize);
  LTotal := 0;
  repeat
    // 0 at the end of the stream
    LCount := LStream.Read(LChunk, 0, ChunkSize, TimeoutMs);
    if LCount > 0 then
    begin
      SetLength(Result, LTotal + LCount);
      Move(LChunk[0], Result[LTotal], LCount);
      Inc(LTotal, LCount);
    end;
  until LCount = 0;
end;

class function TQuicEchoClientExample.Run: Int32;
var
  LSetup: TQuicClientSetup;
  LClient: IQuicClient;
  LConnection: IQuicNetConnection;
  LName, LText: string;
  LReply: TBytes;
begin
  if ParamCount < 1 then
  begin
    Writeln('usage: QuicEchoClient <root certificates> [port] [server name] [message]');
    Exit(1);
  end;
  try
    LName := 'localhost';
    if ParamCount >= 3 then
      LName := ParamStr(3);
    LText := 'hello over QUIC';
    if ParamCount >= 4 then
      LText := ParamStr(4);
    LSetup := TQuicLib.NewClient(ReadFileBytes(ParamStr(1)), [EchoProtocol]);
    LClient := TQuicClient.Open(LSetup, Loopback(0));
    LConnection := LClient.Connect(Loopback(PortParameter(2)), LName, TimeoutMs);
    LReply := Exchange(LConnection, TEncoding.UTF8.GetBytes(LText));
    LConnection.Close;
    // sends the close before the program ends
    LClient.Close;
    if TEncoding.UTF8.GetString(LReply) = LText then
    begin
      Writeln('echoed: ', LText);
      Exit(0);
    end;
    Writeln('no matching echo');
  except
    on E: Exception do
      Writeln(E.ClassName, ': ', E.Message);
  end;
  Result := 1;
end;

end.
