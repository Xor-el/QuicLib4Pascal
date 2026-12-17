{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpBinaryPrimitives;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpBitOperations;

type
  /// <summary>Integers read from and written to TBytes at any offset, alignment safe:
  /// big-endian, and a little-endian 64-bit read.</summary>
  TBinaryPrimitives = class sealed(TObject)
  strict private
    class procedure CheckBounds(const AData: TBytes; AOffset, ANeeded: Int32); static; inline;

    // between big-endian and native order, in either direction
    class function BeToNativeUInt16(AValue: UInt16): UInt16; static; inline;
    class function BeToNativeUInt32(AValue: UInt32): UInt32; static; inline;
    class function BeToNativeUInt64(AValue: UInt64): UInt64; static; inline;
    // between little-endian and native order, in either direction
    class function LeToNativeUInt64(AValue: UInt64): UInt64; static; inline;
  public
    /// <summary>Alignment-safe native-order word load (not a wire-endian read).</summary>
    class function LoadUInt16(AInput: PWord): UInt16; static; inline;
    /// <summary>Alignment-safe native-order dword load (not a wire-endian read).</summary>
    class function LoadUInt32(AInput: PCardinal): UInt32; static; inline;
    /// <summary>Alignment-safe native-order qword load (not a wire-endian read).</summary>
    class function LoadUInt64(AInput: PUInt64): UInt64; static; inline;
    /// <summary>Alignment-safe native-order word store (not a wire-endian write).</summary>
    class procedure StoreUInt16(AOutput: PWord; AValue: UInt16); static; inline;
    /// <summary>Alignment-safe native-order dword store (not a wire-endian write).</summary>
    class procedure StoreUInt32(AOutput: PCardinal; AValue: UInt32); static; inline;
    /// <summary>Alignment-safe native-order qword store (not a wire-endian write).</summary>
    class procedure StoreUInt64(AOutput: PUInt64; AValue: UInt64); static; inline;
    class function ReadUInt16BigEndian(const AData: TBytes; AOffset: Int32): UInt16; static;
      inline;
    class function ReadUInt24BigEndian(const AData: TBytes; AOffset: Int32): UInt32; static;
      inline;
    class function ReadUInt32BigEndian(const AData: TBytes; AOffset: Int32): UInt32; static;
      inline;
    class function ReadUInt64BigEndian(const AData: TBytes; AOffset: Int32): UInt64; static;
      inline;
    class function ReadUInt64LittleEndian(const AData: TBytes; AOffset: Int32): UInt64; static;
      inline;

    class procedure WriteUInt16BigEndian(const AData: TBytes; AOffset: Int32; AValue: UInt16);
      static; inline;
    /// <summary>Writes the low three bytes of AValue.</summary>
    class procedure WriteUInt24BigEndian(const AData: TBytes; AOffset: Int32; AValue: UInt32);
      static; inline;
    class procedure WriteUInt32BigEndian(const AData: TBytes; AOffset: Int32; AValue: UInt32);
      static; inline;
    class procedure WriteUInt64BigEndian(const AData: TBytes; AOffset: Int32; AValue: UInt64);
      static; inline;
  end;

resourcestring
  SQuicOffsetOutOfRange = 'the offset or length is outside the buffer';

implementation

{ TBinaryPrimitives }

class procedure TBinaryPrimitives.CheckBounds(const AData: TBytes;
  AOffset, ANeeded: Int32);
begin
  // Int64 extent: a near-MaxInt offset must not wrap past the bound
  if (AOffset < 0) or (Int64(AOffset) + ANeeded > System.Length(AData)) then
    raise EQuicArgumentException.CreateRes(@SQuicOffsetOutOfRange);
end;

class function TBinaryPrimitives.BeToNativeUInt16(AValue: UInt16): UInt16;
begin
{$IFDEF FPC}
  Result := BEtoN(AValue);
{$ELSE}
  {$IFDEF QUICLIB_LITTLE_ENDIAN}
  Result := TBitOperations.ReverseBytesUInt16(AValue);
  {$ELSE}
  Result := AValue;
  {$ENDIF QUICLIB_LITTLE_ENDIAN}
{$ENDIF FPC}
end;

class function TBinaryPrimitives.BeToNativeUInt32(AValue: UInt32): UInt32;
begin
{$IFDEF FPC}
  Result := BEtoN(AValue);
{$ELSE}
  {$IFDEF QUICLIB_LITTLE_ENDIAN}
  Result := TBitOperations.ReverseBytesUInt32(AValue);
  {$ELSE}
  Result := AValue;
  {$ENDIF QUICLIB_LITTLE_ENDIAN}
{$ENDIF FPC}
end;

class function TBinaryPrimitives.BeToNativeUInt64(AValue: UInt64): UInt64;
begin
{$IFDEF FPC}
  Result := BEtoN(AValue);
{$ELSE}
  {$IFDEF QUICLIB_LITTLE_ENDIAN}
  Result := TBitOperations.ReverseBytesUInt64(AValue);
  {$ELSE}
  Result := AValue;
  {$ENDIF QUICLIB_LITTLE_ENDIAN}
{$ENDIF FPC}
end;

class function TBinaryPrimitives.LeToNativeUInt64(AValue: UInt64): UInt64;
begin
{$IFDEF FPC}
  Result := LEtoN(AValue);
{$ELSE}
  {$IFDEF QUICLIB_LITTLE_ENDIAN}
  Result := AValue;
  {$ELSE}
  Result := TBitOperations.ReverseBytesUInt64(AValue);
  {$ENDIF QUICLIB_LITTLE_ENDIAN}
{$ENDIF FPC}
end;

class function TBinaryPrimitives.LoadUInt16(AInput: PWord): UInt16;
begin
{$IFDEF QUICLIB_REQUIRES_PROPER_ALIGNMENT}
  Move(AInput^, Result, SizeOf(UInt16));
{$ELSE}
  Result := AInput^;
{$ENDIF}
end;

class function TBinaryPrimitives.LoadUInt32(AInput: PCardinal): UInt32;
begin
{$IFDEF QUICLIB_REQUIRES_PROPER_ALIGNMENT}
  Move(AInput^, Result, SizeOf(UInt32));
{$ELSE}
  Result := AInput^;
{$ENDIF}
end;

class function TBinaryPrimitives.LoadUInt64(AInput: PUInt64): UInt64;
begin
{$IFDEF QUICLIB_REQUIRES_PROPER_ALIGNMENT}
  Move(AInput^, Result, SizeOf(UInt64));
{$ELSE}
  Result := AInput^;
{$ENDIF}
end;

class procedure TBinaryPrimitives.StoreUInt16(AOutput: PWord; AValue: UInt16);
begin
{$IFDEF QUICLIB_REQUIRES_PROPER_ALIGNMENT}
  Move(AValue, AOutput^, SizeOf(UInt16));
{$ELSE}
  AOutput^ := AValue;
{$ENDIF}
end;

class procedure TBinaryPrimitives.StoreUInt32(AOutput: PCardinal; AValue: UInt32);
begin
{$IFDEF QUICLIB_REQUIRES_PROPER_ALIGNMENT}
  Move(AValue, AOutput^, SizeOf(UInt32));
{$ELSE}
  AOutput^ := AValue;
{$ENDIF}
end;

class procedure TBinaryPrimitives.StoreUInt64(AOutput: PUInt64; AValue: UInt64);
begin
{$IFDEF QUICLIB_REQUIRES_PROPER_ALIGNMENT}
  Move(AValue, AOutput^, SizeOf(UInt64));
{$ELSE}
  AOutput^ := AValue;
{$ENDIF}
end;

class function TBinaryPrimitives.ReadUInt16BigEndian(const AData: TBytes;
  AOffset: Int32): UInt16;
begin
  CheckBounds(AData, AOffset, SizeOf(UInt16));
  Result := BeToNativeUInt16(LoadUInt16(PWord(PByte(AData) + AOffset)));
end;

class function TBinaryPrimitives.ReadUInt24BigEndian(const AData: TBytes;
  AOffset: Int32): UInt32;
begin
  CheckBounds(AData, AOffset, 3);
  Result := (UInt32(AData[AOffset]) shl 16) or ReadUInt16BigEndian(AData, AOffset + 1);
end;

class function TBinaryPrimitives.ReadUInt32BigEndian(const AData: TBytes;
  AOffset: Int32): UInt32;
begin
  CheckBounds(AData, AOffset, SizeOf(UInt32));
  Result := BeToNativeUInt32(LoadUInt32(PCardinal(PByte(AData) + AOffset)));
end;

class function TBinaryPrimitives.ReadUInt64BigEndian(const AData: TBytes;
  AOffset: Int32): UInt64;
begin
  CheckBounds(AData, AOffset, SizeOf(UInt64));
  Result := BeToNativeUInt64(LoadUInt64(PUInt64(PByte(AData) + AOffset)));
end;

class function TBinaryPrimitives.ReadUInt64LittleEndian(const AData: TBytes;
  AOffset: Int32): UInt64;
begin
  CheckBounds(AData, AOffset, SizeOf(UInt64));
  Result := LeToNativeUInt64(LoadUInt64(PUInt64(PByte(AData) + AOffset)));
end;

class procedure TBinaryPrimitives.WriteUInt16BigEndian(const AData: TBytes;
  AOffset: Int32; AValue: UInt16);
begin
  CheckBounds(AData, AOffset, SizeOf(UInt16));
  StoreUInt16(PWord(PByte(AData) + AOffset), BeToNativeUInt16(AValue));
end;

class procedure TBinaryPrimitives.WriteUInt24BigEndian(const AData: TBytes;
  AOffset: Int32; AValue: UInt32);
begin
  CheckBounds(AData, AOffset, 3);
  AData[AOffset] := Byte((AValue shr 16) and $FF);
  WriteUInt16BigEndian(AData, AOffset + 1, UInt16(AValue and $FFFF));
end;

class procedure TBinaryPrimitives.WriteUInt32BigEndian(const AData: TBytes;
  AOffset: Int32; AValue: UInt32);
begin
  CheckBounds(AData, AOffset, SizeOf(UInt32));
  StoreUInt32(PCardinal(PByte(AData) + AOffset), BeToNativeUInt32(AValue));
end;

class procedure TBinaryPrimitives.WriteUInt64BigEndian(const AData: TBytes;
  AOffset: Int32; AValue: UInt64);
begin
  CheckBounds(AData, AOffset, SizeOf(UInt64));
  StoreUInt64(PUInt64(PByte(AData) + AOffset), BeToNativeUInt64(AValue));
end;

end.
