{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit MockQuicClock;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

uses
  QlpQuicCommonTypes,
  QlpIQuicWallClock;

type
  /// <summary>A wall clock for token times that moves only when told to.</summary>
  TMockQuicWallClock = class(TInterfacedObject, IQuicWallClock)
  public
  var
    UnixMillis: UInt64;
    constructor Create(AUnixMillis: UInt64);
    function NowUnixMillis: UInt64;
  end;

  /// <summary>Virtual time for the harness: it moves only when told to.</summary>
  TMockQuicClock = class(TObject)
  strict private
  var
    FNow: TQuicInstant;
  public
    constructor Create(AStart: TQuicInstant);
    /// <summary>Moves to ANow when it is later.</summary>
    procedure AdvanceTo(ANow: TQuicInstant);
    property Now: TQuicInstant read FNow;
  end;

implementation

{ TMockQuicWallClock }

constructor TMockQuicWallClock.Create(AUnixMillis: UInt64);
begin
  inherited Create;
  UnixMillis := AUnixMillis;
end;

function TMockQuicWallClock.NowUnixMillis: UInt64;
begin
  Result := UnixMillis;
end;

{ TMockQuicClock }

constructor TMockQuicClock.Create(AStart: TQuicInstant);
begin
  inherited Create;
  FNow := AStart;
end;

procedure TMockQuicClock.AdvanceTo(ANow: TQuicInstant);
begin
  if ANow > FNow then
    FNow := ANow;
end;

end.
