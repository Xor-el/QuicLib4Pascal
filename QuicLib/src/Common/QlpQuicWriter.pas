{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicWriter;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpBinaryPrimitives,
  QlpQuicVarInt;

type
  /// <summary>
  /// The bounds-checked big-endian writer over a span of a caller-owned array. A write that
  /// does not fit returns False and writes nothing. Pass it by var; a value copy forks the
  /// cursor.
  /// </summary>
  TQuicWriter = record
  strict private
  var
    FBuffer: TBytes;
    FStart: Int32;
    FPosition: Int32;
    FLimit: Int32;
    function TryReserve(ACount: Int32; out AOffset: Int32): Boolean;
  public
    /// <summary>A writer over ABuffer[AOffset .. AOffset + ACapacity).</summary>
    class function Create(const ABuffer: TBytes; AOffset, ACapacity: Int32): TQuicWriter; static;

    /// <summary>The cursor's offset in the underlying array.</summary>
    function Position: Int32;
    function Remaining: Int32;

    function TryWriteUInt8(AValue: Byte): Boolean;
    function TryWriteUInt16(AValue: UInt16): Boolean;
    function TryWriteUInt24(AValue: UInt32): Boolean;
    function TryWriteUInt32(AValue: UInt32): Boolean;
    function TryWriteVarInt(AValue: UInt64): Boolean;
    function TryWriteBytes(const ASource: TBytes; AOffset, ALength: Int32): Boolean;
    function TryWriteZeros(ACount: Int32): Boolean;
    /// <summary>Rewrites a variable-length integer already written at AOffset, keeping its
    /// width of ALength bytes.</summary>
    procedure RewriteVarInt(AOffset: Int32; AValue: UInt64; ALength: Int32);
  end;

implementation

resourcestring
  SInvalidSlice = 'writer slice is out of range';

{ TQuicWriter }

class function TQuicWriter.Create(const ABuffer: TBytes; AOffset,
  ACapacity: Int32): TQuicWriter;
begin
  if (AOffset < 0) or (ACapacity < 0) or (Int64(AOffset) + ACapacity > System.Length(ABuffer)) then
    raise EQuicArgumentException.CreateRes(@SInvalidSlice);
  Result.FBuffer := ABuffer;
  Result.FStart := AOffset;
  Result.FPosition := AOffset;
  Result.FLimit := AOffset + ACapacity;
end;

procedure TQuicWriter.RewriteVarInt(AOffset: Int32; AValue: UInt64; ALength: Int32);
begin
  if (AOffset < FStart) or (ALength < 0) or (Int64(AOffset) + ALength > FPosition) then
    raise EQuicArgumentException.CreateRes(@SInvalidSlice);
  TQuicVarInt.Encode(FBuffer, AOffset, AValue, ALength);
end;

function TQuicWriter.Position: Int32;
begin
  Result := FPosition;
end;

function TQuicWriter.Remaining: Int32;
begin
  Result := FLimit - FPosition;
end;

function TQuicWriter.TryReserve(ACount: Int32; out AOffset: Int32): Boolean;
begin
  AOffset := FPosition;
  Result := ACount <= FLimit - FPosition;
  if Result then
    Inc(FPosition, ACount);
end;

function TQuicWriter.TryWriteUInt8(AValue: Byte): Boolean;
var
  LOffset: Int32;
begin
  Result := TryReserve(1, LOffset);
  if Result then
    FBuffer[LOffset] := AValue;
end;

function TQuicWriter.TryWriteUInt16(AValue: UInt16): Boolean;
var
  LOffset: Int32;
begin
  Result := TryReserve(2, LOffset);
  if Result then
    TBinaryPrimitives.WriteUInt16BigEndian(FBuffer, LOffset, AValue);
end;

function TQuicWriter.TryWriteUInt24(AValue: UInt32): Boolean;
var
  LOffset: Int32;
begin
  Result := TryReserve(3, LOffset);
  if Result then
    TBinaryPrimitives.WriteUInt24BigEndian(FBuffer, LOffset, AValue);
end;

function TQuicWriter.TryWriteZeros(ACount: Int32): Boolean;
var
  LOffset: Int32;
begin
  if ACount < 0 then
    raise EQuicArgumentException.CreateRes(@SInvalidSlice);
  Result := TryReserve(ACount, LOffset);
  if Result and (ACount > 0) then
    FillChar(FBuffer[LOffset], ACount, 0);
end;

function TQuicWriter.TryWriteUInt32(AValue: UInt32): Boolean;
var
  LOffset: Int32;
begin
  Result := TryReserve(4, LOffset);
  if Result then
    TBinaryPrimitives.WriteUInt32BigEndian(FBuffer, LOffset, AValue);
end;

function TQuicWriter.TryWriteVarInt(AValue: UInt64): Boolean;
var
  LOffset: Int32;
begin
  Result := TryReserve(TQuicVarInt.EncodedLength(AValue), LOffset);
  if Result then
    TQuicVarInt.Encode(FBuffer, LOffset, AValue);
end;

function TQuicWriter.TryWriteBytes(const ASource: TBytes; AOffset, ALength: Int32): Boolean;
var
  LOffset: Int32;
begin
  if (AOffset < 0) or (ALength < 0) or (Int64(AOffset) + ALength > System.Length(ASource)) then
    raise EQuicArgumentException.CreateRes(@SInvalidSlice);
  Result := TryReserve(ALength, LOffset);
  if Result and (ALength > 0) then
    Move(ASource[AOffset], FBuffer[LOffset], ALength);
end;

end.
