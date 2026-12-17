{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicNetStreamAdapter;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  Classes,
  QlpQuicExceptions,
  QlpIQuicNet;

type
  /// <summary>
  /// A stream of a connection as a TStream. Read takes at least one byte, or 0 at the end of
  /// the stream, and Write takes every byte into the stream's send buffer, within the timeouts
  /// given; zero or less waits without bound. A read timeout raises EQuicNetReadTimeout and a
  /// write timeout EQuicNetWriteTimeout, both leaving the stream usable.
  /// EQuicNetWriteTimeout.BytesWritten tells how many bytes of the call the stream took, where
  /// a retry resumes. It is sequential: only the position query Seek(0, soCurrent), which gives
  /// 0, is answered. It does not finish the stream when freed.
  /// </summary>
  TQuicNetStreamAdapter = class sealed(TStream)
  strict private
  const
    // the most one Read copies at once
    MaxReadCopyBytes = 65536;
  var
    FStream: IQuicNetStream;
    FReadTimeoutMs, FWriteTimeoutMs: Int32;
  protected
    function GetSize: Int64; override;
    procedure SetSize(ANewSize: Longint); override;
    procedure SetSize(const ANewSize: Int64); override;
  public
    /// <summary>Raises EQuicArgumentException for a nil stream.</summary>
    constructor Create(const AStream: IQuicNetStream;
      AReadTimeoutMs, AWriteTimeoutMs: Int32);
    function Read(var ABuffer; ACount: Longint): Longint; override;
    function Write(const ABuffer; ACount: Longint): Longint; override;
    function Seek(const AOffset: Int64; AOrigin: TSeekOrigin): Int64; override;
  end;

implementation

resourcestring
  SNilStream = 'a stream is required';
  SNotSeekable = 'a QUIC stream is a sequential conduit and cannot be sought';
  SNoSize = 'a QUIC stream has no size';

{ TQuicNetStreamAdapter }

constructor TQuicNetStreamAdapter.Create(const AStream: IQuicNetStream;
  AReadTimeoutMs, AWriteTimeoutMs: Int32);
begin
  inherited Create;
  if AStream = nil then
    raise EQuicArgumentException.CreateRes(@SNilStream);
  FStream := AStream;
  FReadTimeoutMs := AReadTimeoutMs;
  FWriteTimeoutMs := AWriteTimeoutMs;
end;

function TQuicNetStreamAdapter.Read(var ABuffer; ACount: Longint): Longint;
var
  LData: TBytes;
  LCount: Int32;
begin
  if ACount <= 0 then
    Exit(0);
  LCount := ACount;
  if LCount > MaxReadCopyBytes then
    LCount := MaxReadCopyBytes;
  LData := nil;
  SetLength(LData, LCount);
  Result := FStream.Read(LData, 0, LCount, FReadTimeoutMs);
  if Result > 0 then
    Move(LData[0], ABuffer, Result);
end;

function TQuicNetStreamAdapter.Write(const ABuffer; ACount: Longint): Longint;
var
  LData: TBytes;
begin
  if ACount <= 0 then
    Exit(0);
  LData := nil;
  SetLength(LData, ACount);
  Move(ABuffer, LData[0], ACount);
  FStream.Write(LData, 0, ACount, FWriteTimeoutMs);
  Result := ACount;
end;

function TQuicNetStreamAdapter.Seek(const AOffset: Int64; AOrigin: TSeekOrigin): Int64;
begin
  // tolerate the benign position query some TStream consumers make; refuse real movement
  if (AOffset = 0) and (AOrigin = TSeekOrigin.soCurrent) then
    Exit(0);
  raise EQuicNotSupportedException.CreateRes(@SNotSeekable);
end;

function TQuicNetStreamAdapter.GetSize: Int64;
begin
  raise EQuicNotSupportedException.CreateRes(@SNoSize);
end;

procedure TQuicNetStreamAdapter.SetSize(ANewSize: Longint);
begin
  raise EQuicNotSupportedException.CreateRes(@SNoSize);
end;

procedure TQuicNetStreamAdapter.SetSize(const ANewSize: Int64);
begin
  raise EQuicNotSupportedException.CreateRes(@SNoSize);
end;

end.
