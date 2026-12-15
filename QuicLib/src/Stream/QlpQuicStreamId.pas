{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicStreamId;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicCommonTypes,
  QlpQuicConnectionTypes;

type
  /// <summary>The parts of a stream ID: the lowest bit names the initiator, the next the
  /// direction, and the rest count the streams of that type (RFC 9000 2.1).</summary>
  TQuicStreamIds = class sealed(TObject)
  public
    class function Make(AInitiator: TQuicSide; ADirection: TQuicStreamDirection;
      AIndex: UInt64): TQuicStreamId; static;
    class function Initiator(AId: TQuicStreamId): TQuicSide; static;
    class function Direction(AId: TQuicStreamId): TQuicStreamDirection; static;
    class function Index(AId: TQuicStreamId): UInt64; static;
  end;

implementation

{ TQuicStreamIds }

class function TQuicStreamIds.Make(AInitiator: TQuicSide; ADirection: TQuicStreamDirection;
  AIndex: UInt64): TQuicStreamId;
begin
  Result := (AIndex shl 2) or (UInt64(Ord(ADirection)) shl 1) or UInt64(Ord(AInitiator));
end;

class function TQuicStreamIds.Initiator(AId: TQuicStreamId): TQuicSide;
begin
  if (AId and 1) = 0 then
    Result := TQuicSide.Client
  else
    Result := TQuicSide.Server;
end;

class function TQuicStreamIds.Direction(AId: TQuicStreamId): TQuicStreamDirection;
begin
  if (AId and 2) = 0 then
    Result := TQuicStreamDirection.Bidirectional
  else
    Result := TQuicStreamDirection.Unidirectional;
end;

class function TQuicStreamIds.Index(AId: TQuicStreamId): UInt64;
begin
  Result := AId shr 2;
end;

end.
