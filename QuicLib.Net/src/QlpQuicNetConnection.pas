{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicNetConnection;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicCommonTypes,
  QlpQuicConnectionTypes,
  QlpQuicNetTypes,
  QlpIQuicNet,
  QlpQuicNetStates,
  QlpQuicNetRequests,
  QlpIQuicNetCore;

type
  /// <summary>The handle of one path, made by its connection handle. Hold it as
  /// IQuicNetPath.</summary>
  TQuicNetPath = class sealed(TInterfacedObject, IQuicNetPath)
  strict private
  var
    FCore: IQuicNetCore;
    // the core keeps both while any handle of the connection is left
    FConnection: TQuicNetConnectionState;
    FPath: TQuicNetPathState;
    // made with the handle: its release allocates nothing
    FRelease: TQuicNetRequest;
  public
    constructor Create(const ACore: IQuicNetCore; AConnection: TQuicNetConnectionState;
      APath: TQuicNetPathState);
    destructor Destroy; override;
    function WaitValidated(ATimeoutMs: Int32): Boolean;
    procedure Switch;
    procedure Abandon;
    function Info: TQuicNetPathInfo;
  end;

  /// <summary>The handle of one connection, made by its client or server. Hold it as
  /// IQuicNetConnection.</summary>
  TQuicNetConnection = class sealed(TInterfacedObject, IQuicNetConnection)
  strict private
  var
    FCore: IQuicNetCore;
    // the core keeps it while any handle of the connection is left
    FState: TQuicNetConnectionState;
    // made with the handle: its release allocates nothing
    FRelease: TQuicNetRequest;
  public
    constructor Create(const ACore: IQuicNetCore; AState: TQuicNetConnectionState);
    destructor Destroy; override;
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
    procedure Close(AErrorCode: UInt64 = 0; const AReason: TBytes = nil);
    function WaitClosed(ATimeoutMs: Int32): Boolean;
    function MaxDatagramSize: Int32;
    function TrySendDatagram(const AData: TBytes; AOffset, ACount: Int32):
      TQuicDatagramSendResult;
    function SendDatagram(const AData: TBytes; AOffset, ACount, ATimeoutMs: Int32):
      TQuicDatagramSendResult;
    function TryReceiveDatagram(out AData: TBytes): Boolean; overload;
    function TryReceiveDatagram(ATimeoutMs: Int32; out AData: TBytes): Boolean; overload;
  end;

implementation

{ TQuicNetPath }

constructor TQuicNetPath.Create(const ACore: IQuicNetCore;
  AConnection: TQuicNetConnectionState; APath: TQuicNetPathState);
begin
  inherited Create;
  FRelease := TQuicNetRequest.PathRelease(AConnection, APath);
  FCore := ACore;
  FConnection := AConnection;
  FPath := APath;
  ACore.AddHandle(AConnection);
end;

destructor TQuicNetPath.Destroy;
begin
  // nil only when the constructor failed before the handle was counted
  if FRelease <> nil then
    FCore.ReleaseChildHandle(FConnection, FRelease);
  inherited Destroy;
end;

function TQuicNetPath.WaitValidated(ATimeoutMs: Int32): Boolean;
begin
  Result := FCore.WaitPathValidated(FConnection, FPath, ATimeoutMs);
end;

procedure TQuicNetPath.Switch;
begin
  FCore.SwitchPath(FConnection, FPath);
end;

procedure TQuicNetPath.Abandon;
begin
  FCore.AbandonPath(FConnection, FPath);
end;

function TQuicNetPath.Info: TQuicNetPathInfo;
begin
  Result := FCore.PathInfo(FPath);
end;

{ TQuicNetConnection }

constructor TQuicNetConnection.Create(const ACore: IQuicNetCore;
  AState: TQuicNetConnectionState);
begin
  inherited Create;
  FRelease := TQuicNetRequest.ConnectionRelease(AState);
  FCore := ACore;
  FState := AState;
  ACore.AddHandle(AState);
end;

destructor TQuicNetConnection.Destroy;
begin
  // nil only when the constructor failed before the handle was counted
  if FRelease <> nil then
    FCore.ReleaseConnectionHandle(FState, FRelease);
  inherited Destroy;
end;

function TQuicNetConnection.TryOpenStream(ADirection: TQuicStreamDirection;
  ATimeoutMs: Int32; out AStream: IQuicNetStream): Boolean;
var
  LStreams: TArray<IQuicNetStream>;
begin
  AStream := nil;
  Result := TryOpenStreams(ADirection, 1, ATimeoutMs, LStreams);
  if Result then
    AStream := LStreams[0];
end;

function TQuicNetConnection.TryOpenStreams(ADirection: TQuicStreamDirection;
  ACount, ATimeoutMs: Int32; out AStreams: TArray<IQuicNetStream>): Boolean;
begin
  AStreams := nil;
  Result := FCore.TryOpenStreams(FState, ADirection, ACount, ATimeoutMs, AStreams);
end;

function TQuicNetConnection.TryAcceptStream(out AStream: IQuicNetStream): Boolean;
begin
  AStream := nil;
  Result := FCore.TryAcceptStream(FState, False, 0, AStream);
end;

function TQuicNetConnection.TryAcceptStream(ATimeoutMs: Int32;
  out AStream: IQuicNetStream): Boolean;
begin
  AStream := nil;
  Result := FCore.TryAcceptStream(FState, True, ATimeoutMs, AStream);
end;

function TQuicNetConnection.TryNextEvent(out AEvent: TQuicConnectionEvent): Boolean;
begin
  Result := FCore.TryNextEvent(FState, False, 0, AEvent);
end;

function TQuicNetConnection.TryNextEvent(ATimeoutMs: Int32;
  out AEvent: TQuicConnectionEvent): Boolean;
begin
  Result := FCore.TryNextEvent(FState, True, ATimeoutMs, AEvent);
end;

function TQuicNetConnection.WaitHandshake(ATimeoutMs: Int32): Boolean;
begin
  Result := FCore.WaitHandshake(FState, ATimeoutMs);
end;

function TQuicNetConnection.OpenPath(const ALocal: TQuicAddress): IQuicNetPath;
begin
  Result := FCore.OpenPath(FState, ALocal);
end;

function TQuicNetConnection.InitiateKeyUpdate: Boolean;
begin
  Result := FCore.InitiateKeyUpdate(FState);
end;

function TQuicNetConnection.Info: TQuicNetConnectionInfo;
begin
  Result := FCore.Info(FState);
end;

procedure TQuicNetConnection.Close(AErrorCode: UInt64; const AReason: TBytes);
begin
  FCore.CloseConnection(FState, AErrorCode, AReason);
end;

function TQuicNetConnection.WaitClosed(ATimeoutMs: Int32): Boolean;
begin
  Result := FCore.WaitClosed(FState, ATimeoutMs);
end;

function TQuicNetConnection.MaxDatagramSize: Int32;
begin
  Result := FCore.MaxDatagramSize(FState);
end;

function TQuicNetConnection.TrySendDatagram(const AData: TBytes; AOffset, ACount: Int32):
  TQuicDatagramSendResult;
begin
  Result := FCore.SendDatagram(FState, AData, AOffset, ACount, False, 0);
end;

function TQuicNetConnection.SendDatagram(const AData: TBytes;
  AOffset, ACount, ATimeoutMs: Int32): TQuicDatagramSendResult;
begin
  Result := FCore.SendDatagram(FState, AData, AOffset, ACount, True, ATimeoutMs);
end;

function TQuicNetConnection.TryReceiveDatagram(out AData: TBytes): Boolean;
begin
  Result := FCore.TryReceiveDatagram(FState, False, 0, AData);
end;

function TQuicNetConnection.TryReceiveDatagram(ATimeoutMs: Int32; out AData: TBytes): Boolean;
begin
  Result := FCore.TryReceiveDatagram(FState, True, ATimeoutMs, AData);
end;

end.
