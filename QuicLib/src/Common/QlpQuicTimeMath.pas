{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicTimeMath;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicCommonTypes;

type
  /// <summary>Instant and duration arithmetic that saturates instead of wrapping.</summary>
  TQuicTimeMath = class sealed(TObject)
  public
    class function Add(AValue: UInt64; ADuration: TQuicDuration): UInt64; static; inline;
    /// <summary>The time from AEarlier to ALater, 0 when ALater is not after it.</summary>
    class function Since(ALater, AEarlier: TQuicInstant): TQuicDuration; static; inline;
    /// <summary>ADuration doubled ACount times; ACount is not negative.</summary>
    class function Doubled(ADuration: TQuicDuration; ACount: Int32): TQuicDuration; static;
  end;

implementation

{ TQuicTimeMath }

class function TQuicTimeMath.Add(AValue: UInt64; ADuration: TQuicDuration): UInt64;
begin
  if ADuration > High(UInt64) - AValue then
    Result := High(UInt64)
  else
    Result := AValue + ADuration;
end;

class function TQuicTimeMath.Since(ALater, AEarlier: TQuicInstant): TQuicDuration;
begin
  if ALater > AEarlier then
    Result := ALater - AEarlier
  else
    Result := 0;
end;

class function TQuicTimeMath.Doubled(ADuration: TQuicDuration; ACount: Int32): TQuicDuration;
begin
  if ADuration = 0 then
    Result := 0
  else if (ACount >= 64) or (ADuration > (High(UInt64) shr ACount)) then
    Result := High(UInt64)
  else
    Result := ADuration shl ACount;
end;

end.
