{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

/// <summary>What the interop server does with the streams of a connection, each carrying a
/// request, then the file it asks for.</summary>
unit QuicInteropFiles;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  Classes,
  SyncObjs,
  QlpQuicCommonTypes,
  QlpQuicConnectionTypes,
  QlpQuicStreamId,
  QlpQuicNetExceptions,
  QlpIQuicNet,
  QuicHqInterop;

type
  /// <summary>How many files may be open at once, over every connection: a peer decides how
  /// many it asks for and how fast it takes them. Safe from any thread.</summary>
  TQuicInteropFileBudget = class sealed(TObject)
  strict private
  var
    FLock: TCriticalSection;
    FLimit, FOpen: Int32;
  public
    constructor Create(ALimit: Int32);
    destructor Destroy; override;
    function TryTake: Boolean;
    procedure Release;
    function Open: Int32;
  end;

  /// <summary>One connection of the server, whose streams are served one after another on the
  /// calling thread, so that it has one file open at most.</summary>
  TQuicInteropFileSession = class sealed(TObject)
  public
  const
    // the codes a request is reset with, and the one a connection is closed with
    NoSuchFile = 1;
    TooManyFiles = 2;
    ServerFault = 3;
    // how long a write may wait because the stream's send buffer stays full before the connection
    // ends
    DefaultWriteMs = 10000;
  strict private
  const
    ChunkSize = 65536;
    // how long what follows a request may take to end its stream
    DrainMs = 10000;
  var
    FConnection: IQuicNetConnection;
    FWwwDir: string;
    FBudget: TQuicInteropFileBudget;
    FWriteMs: Int32;
    FFilesServed: Int32;
    // the length of the request line, and whether the stream ended with it
    function ReadRequest(const AStream: IQuicNetStream; const ARequest: TBytes;
      out AFinished: Boolean): Int32;
    procedure SendFile(const AStream: IQuicNetStream; const APath: string);
    procedure Drain(const AStream: IQuicNetStream);
    procedure ServeStream(const AStream: IQuicNetStream);
  public
    /// <summary>ABudget is not owned and outlives the session. AWriteMs bounds each write of a
    /// file, so that a peer that takes nothing cannot hold the thread.</summary>
    constructor Create(const AConnection: IQuicNetConnection; const AWwwDir: string;
      ABudget: TQuicInteropFileBudget; AWriteMs: Int32 = DefaultWriteMs);
    /// <summary>Serves until the connection is lost. An error ends this connection alone, with an
    /// application close: False then, with AWhy saying what went wrong. A write that the stream's
    /// send buffer stays full for AWriteMs is such an error.</summary>
    function Serve(out AWhy: string): Boolean;
    property FilesServed: Int32 read FFilesServed;
  end;

implementation

{ TQuicInteropFileBudget }

constructor TQuicInteropFileBudget.Create(ALimit: Int32);
begin
  inherited Create;
  FLock := TCriticalSection.Create;
  FLimit := ALimit;
end;

destructor TQuicInteropFileBudget.Destroy;
begin
  FLock.Free;
  inherited Destroy;
end;

function TQuicInteropFileBudget.TryTake: Boolean;
begin
  FLock.Acquire;
  try
    Result := FOpen < FLimit;
    if Result then
      Inc(FOpen);
  finally
    FLock.Release;
  end;
end;

procedure TQuicInteropFileBudget.Release;
begin
  FLock.Acquire;
  try
    Dec(FOpen);
  finally
    FLock.Release;
  end;
end;

function TQuicInteropFileBudget.Open: Int32;
begin
  FLock.Acquire;
  try
    Result := FOpen;
  finally
    FLock.Release;
  end;
end;

{ TQuicInteropFileSession }

constructor TQuicInteropFileSession.Create(const AConnection: IQuicNetConnection;
  const AWwwDir: string; ABudget: TQuicInteropFileBudget; AWriteMs: Int32);
begin
  inherited Create;
  FConnection := AConnection;
  FWwwDir := AWwwDir;
  FBudget := ABudget;
  FWriteMs := AWriteMs;
end;

function TQuicInteropFileSession.ReadRequest(const AStream: IQuicNetStream;
  const ARequest: TBytes; out AFinished: Boolean): Int32;
var
  LCount, LI: Int32;
  LEarly, LComplete: Boolean;
begin
  Result := 0;
  AFinished := False;
  // what came in 0-RTT is read as such first
  LEarly := True;
  LComplete := False;
  while (not LComplete) and (Result < System.Length(ARequest)) do
  begin
    if LEarly then
    begin
      LCount := AStream.ReadEarlyData(ARequest, Result, System.Length(ARequest) - Result, 0);
      LEarly := LCount > 0;
    end
    else
    begin
      LCount := AStream.Read(ARequest, Result, System.Length(ARequest) - Result, 0);
      AFinished := LCount = 0;
      LComplete := AFinished;
    end;
    for LI := Result to Result + LCount - 1 do
      LComplete := LComplete or (ARequest[LI] = 10);
    Inc(Result, LCount);
  end;
end;

procedure TQuicInteropFileSession.SendFile(const AStream: IQuicNetStream;
  const APath: string);
var
  LSource: TFileStream;
  LChunk: TBytes;
  LCount: Int32;
begin
  if not FBudget.TryTake then
  begin
    AStream.Reset(TooManyFiles);
    Exit;
  end;
  try
    LSource := TFileStream.Create(APath, fmOpenRead or fmShareDenyWrite);
    try
      LChunk := nil;
      SetLength(LChunk, ChunkSize);
      repeat
        LCount := LSource.Read(LChunk[0], ChunkSize);
        // a peer that takes nothing makes the write raise, which ends the connection and frees
        // the thread
        if LCount > 0 then
          AStream.Write(LChunk, 0, LCount, FWriteMs);
      until LCount <= 0;
    finally
      LSource.Free;
    end;
  finally
    FBudget.Release;
  end;
  AStream.Finish;
  Inc(FFilesServed);
end;

procedure TQuicInteropFileSession.Drain(const AStream: IQuicNetStream);
var
  LDiscard: TBytes;
begin
  LDiscard := nil;
  SetLength(LDiscard, ChunkSize);
  try
    while AStream.ReadEarlyData(LDiscard, 0, ChunkSize, DrainMs) > 0 do
      ;
    while AStream.Read(LDiscard, 0, ChunkSize, DrainMs) > 0 do
      ;
  except
    // a peer that does not end its stream is asked to stop when the stream is let go
    on EQuicNetReadTimeout do
      ;
  end;
end;

procedure TQuicInteropFileSession.ServeStream(const AStream: IQuicNetStream);
var
  LRequest: TBytes;
  LLength: Int32;
  LFinished: Boolean;
  LPath, LFile: string;
begin
  // a unidirectional stream of the peer takes nothing back
  if TQuicStreamIds.Direction(AStream.Id) = TQuicStreamDirection.Unidirectional then
  begin
    Drain(AStream);
    Exit;
  end;
  LRequest := nil;
  SetLength(LRequest, THqInterop.MaxRequest);
  LLength := ReadRequest(AStream, LRequest, LFinished);
  if THqInterop.TryParseRequest(LRequest, LLength, LPath) and
    THqInterop.TryMapPath(FWwwDir, LPath, LFile) and FileExists(LFile) then
    SendFile(AStream, LFile)
  else
    AStream.Reset(NoSuchFile);
  // what follows a request is read so that the stream can end
  if not LFinished then
    Drain(AStream);
end;

function TQuicInteropFileSession.Serve(out AWhy: string): Boolean;
var
  LStream: IQuicNetStream;
begin
  AWhy := '';
  try
    // without bound, it returns a stream or raises once the connection is lost
    while FConnection.TryAcceptStream(0, LStream) do
    begin
      try
        ServeStream(LStream);
      except
        // the peer reset the stream or asked it to stop: that stream alone ends
        on EQuicNetStreamReset do
          ;
        on EQuicNetStreamStopped do
          ;
      end;
      LStream := nil;
    end;
  except
    on EQuicNetConnectionLost do
      ;
    // whatever one connection's streams raise must not end the others
    on E: Exception do
      AWhy := E.ClassName + ': ' + E.Message;
  end;
  Result := AWhy = '';
  if not Result then
  begin
    LStream := nil;
    try
      FConnection.Close(ServerFault, nil);
    except
      // lost meanwhile
      on EQuicNetException do
        ;
    end;
  end;
end;

end.
