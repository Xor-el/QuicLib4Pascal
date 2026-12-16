{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpFlowControl;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicVarInt;

type
  /// <summary>
  /// The flow control credit of one stream or of the connection, in both directions (RFC 9000
  /// 4). Pass by var.
  /// </summary>
  TFlowControl = record
  strict private
    function UpdateStep: UInt64;
  public
    // receiving: the peer may send up to Advertised, has sent Received, and Consumed of it is
    // given up by the application
    Window, Advertised, Received, Consumed: UInt64;
    // sending: the peer allows up to Limit, and Used of it is taken
    Limit, Used, BlockedAt: UInt64;
    HasBlockedAt: Boolean;

    procedure Init(AWindow, APeerLimit: UInt64);
    /// <summary>The limit that leaves a full window beyond what is consumed.</summary>
    function NextLimit: UInt64;
    /// <summary>Whether enough was consumed since the last limit to be worth a new
    /// one.</summary>
    function WantsUpdate: Boolean; overload;
    /// <summary>The same, or True when a new limit would help a peer that has used AUsed of the
    /// one advertised and has less than a step of it left.</summary>
    function WantsUpdate(AUsed: UInt64): Boolean; overload;
    /// <summary>The bytes that may still be sent.</summary>
    function Available: UInt64;
    /// <summary>Takes a limit from the peer; one that does not raise it has no
    /// effect.</summary>
    function RaiseLimit(ALimit: UInt64): Boolean;
    /// <summary>True once for each limit that blocks.</summary>
    function MarkBlocked: Boolean;
  end;

implementation

{ TFlowControl }

procedure TFlowControl.Init(AWindow, APeerLimit: UInt64);
begin
  Window := AWindow;
  Advertised := AWindow;
  Received := 0;
  Consumed := 0;
  Limit := APeerLimit;
  Used := 0;
  BlockedAt := 0;
  HasBlockedAt := False;
end;

function TFlowControl.NextLimit: UInt64;
begin
  // both are at most 2^62-1, so the sum cannot wrap
  Result := Consumed + Window;
  if Result > TQuicVarInt.MaxValue then
    Result := TQuicVarInt.MaxValue;
end;

function TFlowControl.UpdateStep: UInt64;
begin
  Result := Window div 8;
  if Result = 0 then
    Result := 1;
end;

function TFlowControl.WantsUpdate: Boolean;
var
  LNext: UInt64;
begin
  LNext := NextLimit;
  Result := (LNext > Advertised) and (LNext - Advertised >= UpdateStep);
end;

function TFlowControl.WantsUpdate(AUsed: UInt64): Boolean;
begin
  Result := WantsUpdate or ((NextLimit > Advertised) and (Advertised - AUsed < UpdateStep));
end;

function TFlowControl.Available: UInt64;
begin
  if Limit > Used then
    Result := Limit - Used
  else
    Result := 0;
end;

function TFlowControl.RaiseLimit(ALimit: UInt64): Boolean;
begin
  Result := ALimit > Limit;
  if Result then
    Limit := ALimit;
end;

function TFlowControl.MarkBlocked: Boolean;
begin
  Result := not (HasBlockedAt and (BlockedAt = Limit));
  HasBlockedAt := True;
  BlockedAt := Limit;
end;

end.
