{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicNetStream;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicConnectionTypes,
  QlpQuicStreamId,
  QlpIQuicNet,
  QlpQuicNetExceptions,
  QlpQuicNetStates,
  QlpQuicNetRequests,
  QlpIQuicNetCore;

type
  /// <summary>The handle of one stream, made by its connection handle. Hold it as
  /// IQuicNetStream.</summary>
  TQuicNetStream = class sealed(TInterfacedObject, IQuicNetStream)
  strict private
  var
    FCore: IQuicNetCore;
    // the core keeps both while any handle of the connection is left
    FConnection: TQuicNetConnectionState;
    FStream: TQuicNetStreamState;
    // made with the handle: its release allocates nothing
    FRelease: TQuicNetRequest;
    // the request of the reads, one for all of them; the core makes it and gives it up
    FRead: TQuicNetRequest;
  public
    constructor Create(const ACore: IQuicNetCore; AConnection: TQuicNetConnectionState;
      AStream: TQuicNetStreamState);
    destructor Destroy; override;
    function Id: TQuicStreamId;
    function Direction: TQuicStreamDirection;
    function Read(const ADest: TBytes; AOffset, ACount, ATimeoutMs: Int32): Int32;
    function ReadEarlyData(const ADest: TBytes;
      AOffset, ACount, ATimeoutMs: Int32): Int32;
    function ReadToEnd(AMaxBytes, ATimeoutMs: Int32): TBytes;
    procedure Write(const AData: TBytes; AOffset, ACount, ATimeoutMs: Int32);
    procedure Finish;
    function WaitAcknowledged(ATimeoutMs: Int32): Boolean;
    procedure Reset(AErrorCode: UInt64);
    procedure SetPriority(AUrgency: Int32; AIncremental: Boolean);
    procedure StopSending(AErrorCode: UInt64);
  end;

implementation

{ TQuicNetStream }

constructor TQuicNetStream.Create(const ACore: IQuicNetCore;
  AConnection: TQuicNetConnectionState; AStream: TQuicNetStreamState);
begin
  inherited Create;
  FRelease := TQuicNetRequest.StreamRelease(AConnection, AStream);
  FCore := ACore;
  FConnection := AConnection;
  FStream := AStream;
  ACore.AddHandle(AConnection);
end;

destructor TQuicNetStream.Destroy;
begin
  // nil only when the constructor failed before the handle was counted
  if FRelease <> nil then
    FCore.ReleaseChildHandle(FConnection, FRelease);
  // no read is under way: its caller would hold the handle
  FRead.Free;
  inherited Destroy;
end;

function TQuicNetStream.Id: TQuicStreamId;
begin
  Result := FStream.Id;
end;

function TQuicNetStream.Direction: TQuicStreamDirection;
begin
  Result := TQuicStreamIds.Direction(FStream.Id);
end;

function TQuicNetStream.Read(const ADest: TBytes;
  AOffset, ACount, ATimeoutMs: Int32): Int32;
begin
  Result := FCore.Read(FConnection, FStream, FRead, ADest, AOffset, ACount, ATimeoutMs,
    False);
end;

function TQuicNetStream.ReadEarlyData(const ADest: TBytes;
  AOffset, ACount, ATimeoutMs: Int32): Int32;
begin
  Result := FCore.Read(FConnection, FStream, FRead, ADest, AOffset, ACount, ATimeoutMs,
    True);
end;

function TQuicNetStream.ReadToEnd(AMaxBytes, ATimeoutMs: Int32): TBytes;
begin
  Result := FCore.ReadToEnd(FConnection, FStream, FRead, AMaxBytes, ATimeoutMs);
end;

procedure TQuicNetStream.Write(const AData: TBytes; AOffset, ACount, ATimeoutMs: Int32);
var
  LTaken: Int32;
begin
  LTaken := FCore.Write(FConnection, FStream, AData, AOffset, ACount, ATimeoutMs);
  if LTaken < ACount then
    raise EQuicNetWriteTimeout.Create(LTaken);
end;

procedure TQuicNetStream.Finish;
begin
  FCore.Finish(FConnection, FStream);
end;

function TQuicNetStream.WaitAcknowledged(ATimeoutMs: Int32): Boolean;
begin
  Result := FCore.WaitAcknowledged(FConnection, FStream, ATimeoutMs);
end;

procedure TQuicNetStream.Reset(AErrorCode: UInt64);
begin
  FCore.Reset(FConnection, FStream, AErrorCode);
end;

procedure TQuicNetStream.SetPriority(AUrgency: Int32; AIncremental: Boolean);
begin
  FCore.SetPriority(FConnection, FStream, AUrgency, AIncremental);
end;

procedure TQuicNetStream.StopSending(AErrorCode: UInt64);
begin
  FCore.StopSending(FConnection, FStream, AErrorCode);
end;

end.
