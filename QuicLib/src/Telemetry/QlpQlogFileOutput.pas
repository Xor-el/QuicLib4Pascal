{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQlogFileOutput;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  Classes,
{$IF DEFINED(QUICLIB_MSWINDOWS)}
  Windows,
{$ELSEIF DEFINED(FPC)}
  BaseUnix,
{$ELSE}
  Posix.Fcntl,
{$IFEND}
  QlpQuicExceptions,
  QlpIQlogOutput,
  QlpIQuicTraceSink,
  QlpQlogWriter;

type
  /// <summary>
  /// One .sqlog file in a directory for each connection, named as IQlogOutputFactory gives it,
  /// written through a buffer on the thread that drives the connection. No file is written
  /// over: the peer can choose the name, so one that is taken gets "_2", "_3" and so on up to
  /// "_100", after which there is no output.
  /// </summary>
  TQlogDirectory = class sealed(TInterfacedObject, IQlogOutputFactory)
  strict private
  type
    TFileOutput = class sealed(TInterfacedObject, IQlogOutput)
    strict private
    const
      BufferSize = 16384;
    var
      FHandle: THandle;
      FStream: THandleStream;
      FBuffer: TBytes;
      FCount: Int32;
    public
      /// <summary>Takes over AHandle, a file open for writing.</summary>
      constructor Create(AHandle: THandle);
      destructor Destroy; override;
      procedure Write(const AData: TBytes; ACount: Int32);
      procedure Flush;
    end;
  const
    FileExtension = '.sqlog';
    MaxNamesakes = 100;
  var
    FPath: string;
    // a new file at APath; False when it cannot be made, as when one is there
    class function TryCreateNew(const APath: string; out AHandle: THandle): Boolean; static;
  public
    /// <summary>Raises EQuicArgumentException when APath is not a directory that
    /// exists.</summary>
    constructor Create(const APath: string);
    function CreateOutput(const AName: string): IQlogOutput;
  end;

  /// <summary>qlog tracing for an endpoint configuration's WithTrace, or TQuicLibOptions.Trace.
  /// </summary>
  TQlog = class sealed(TObject)
  public
    /// <summary>A file in APath for each connection (TQlogDirectory). A qlog file identifies a
    /// connection and its peer: keep it as a packet capture is kept; outside Windows the
    /// umask sets who can read it. This is for debugging, not for an exposed server under
    /// load: each connection, in its handshake too, holds an open file and a buffer until it
    /// is drained. Raises EQuicArgumentException when APath is not a directory that
    /// exists.</summary>
    class function Directory(const APath: string): IQuicTraceSinkFactory; static;
  end;

implementation

resourcestring
  SNoDirectory = 'the qlog directory "%s" does not exist';

{ TQlogDirectory.TFileOutput }

constructor TQlogDirectory.TFileOutput.Create(AHandle: THandle);
begin
  inherited Create;
  FHandle := AHandle;
  FStream := THandleStream.Create(AHandle);
end;

destructor TQlogDirectory.TFileOutput.Destroy;
begin
  if FStream <> nil then
  begin
    try
      Flush;
    except
      // releasing an output raises nothing
    end;
    FStream.Free;
    FileClose(FHandle);
  end;
  inherited Destroy;
end;

procedure TQlogDirectory.TFileOutput.Write(const AData: TBytes; ACount: Int32);
begin
  if FCount + ACount > BufferSize then
    Flush;
  if ACount > BufferSize then
    FStream.WriteBuffer(AData[0], ACount)
  else if ACount > 0 then
  begin
    if FBuffer = nil then
      SetLength(FBuffer, BufferSize);
    Move(AData[0], FBuffer[FCount], ACount);
    Inc(FCount, ACount);
  end;
end;

procedure TQlogDirectory.TFileOutput.Flush;
var
  LCount: Int32;
begin
  LCount := FCount;
  // dropped when the write fails, so that it is not tried again
  FCount := 0;
  if LCount > 0 then
    FStream.WriteBuffer(FBuffer[0], LCount);
end;

{ TQlogDirectory }

constructor TQlogDirectory.Create(const APath: string);
begin
  inherited Create;
  if not DirectoryExists(APath) then
    raise EQuicArgumentException.CreateResFmt(@SNoDirectory, [APath]);
  FPath := IncludeTrailingPathDelimiter(APath);
end;

class function TQlogDirectory.TryCreateNew(const APath: string; out AHandle: THandle): Boolean;
begin
{$IF DEFINED(QUICLIB_MSWINDOWS)}
  AHandle := CreateFileW(PWideChar(UnicodeString(APath)), GENERIC_WRITE, FILE_SHARE_READ, nil,
    CREATE_NEW, FILE_ATTRIBUTE_NORMAL, 0);
  Result := AHandle <> THandle(INVALID_HANDLE_VALUE);
{$ELSEIF DEFINED(FPC)}
  // 438 is rw-rw-rw-, which the umask narrows
  AHandle := THandle(FpOpen(APath, O_WRONLY or O_CREAT or O_EXCL, 438));
  Result := Int32(AHandle) >= 0;
{$ELSE}
  // 438 is rw-rw-rw-, which the umask narrows
  AHandle := THandle(open(PAnsiChar(UTF8String(APath)),
    O_WRONLY or O_CREAT or O_EXCL, Int32(438)));
  Result := Int32(AHandle) >= 0;
{$IFEND}
end;

function TQlogDirectory.CreateOutput(const AName: string): IQlogOutput;
var
  LPath: string;
  LHandle: THandle;
  LI: Int32;
begin
  LPath := FPath + AName + FileExtension;
  for LI := 2 to MaxNamesakes + 1 do
  begin
    if TryCreateNew(LPath, LHandle) then
      Exit(TFileOutput.Create(LHandle));
    // another name helps only against a file that is there
    if not FileExists(LPath) then
      Break;
    LPath := FPath + AName + '_' + IntToStr(LI) + FileExtension;
  end;
  Result := nil;
end;

{ TQlog }

class function TQlog.Directory(const APath: string): IQuicTraceSinkFactory;
begin
  Result := TQlogTraceFactory.Create(TQlogDirectory.Create(APath) as IQlogOutputFactory);
end;

end.
