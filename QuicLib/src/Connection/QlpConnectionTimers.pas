{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpConnectionTimers;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicCommonTypes;

type
  /// <summary>The deadlines of a connection.</summary>
  TQuicTimer = (LossDetection, Ack, Idle, Close, KeyDiscard, PathValidation, MutePath, KeepAlive,
    Pacing, VerdictDeadline);

  /// <summary>One deadline for each TQuicTimer. Pass by var.</summary>
  TConnectionTimers = record
  strict private
  var
    FDeadlines: array[TQuicTimer] of TQuicInstant;
    FArmed: array[TQuicTimer] of Boolean;
  public
    procedure DisarmAll;
    procedure Disarm(ATimer: TQuicTimer);
    procedure Arm(ATimer: TQuicTimer; ADeadline: TQuicInstant);
    function IsExpired(ATimer: TQuicTimer; ANow: TQuicInstant): Boolean;
    /// <summary>The earliest deadline armed. False when none is.</summary>
    function TryGetNext(out ADeadline: TQuicInstant): Boolean;
  end;

implementation

{ TConnectionTimers }

procedure TConnectionTimers.DisarmAll;
var
  LTimer: TQuicTimer;
begin
  for LTimer := Low(TQuicTimer) to High(TQuicTimer) do
    FArmed[LTimer] := False;
end;

procedure TConnectionTimers.Disarm(ATimer: TQuicTimer);
begin
  FArmed[ATimer] := False;
end;

procedure TConnectionTimers.Arm(ATimer: TQuicTimer; ADeadline: TQuicInstant);
begin
  FDeadlines[ATimer] := ADeadline;
  FArmed[ATimer] := True;
end;

function TConnectionTimers.IsExpired(ATimer: TQuicTimer; ANow: TQuicInstant): Boolean;
begin
  Result := FArmed[ATimer] and (ANow >= FDeadlines[ATimer]);
end;

function TConnectionTimers.TryGetNext(out ADeadline: TQuicInstant): Boolean;
var
  LTimer: TQuicTimer;
begin
  Result := False;
  ADeadline := 0;
  for LTimer := Low(TQuicTimer) to High(TQuicTimer) do
    if FArmed[LTimer] and ((not Result) or (FDeadlines[LTimer] < ADeadline)) then
    begin
      Result := True;
      ADeadline := FDeadlines[LTimer];
    end;
end;

end.
