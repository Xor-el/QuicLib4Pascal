{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicVarInt;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpBinaryPrimitives;

type
  /// <summary>The variable-length integer of RFC 9000 16.</summary>
  TQuicVarInt = class sealed(TObject)
  public const
    MaxValue = UInt64($3FFFFFFFFFFFFFFF);
  public
    /// <summary>The bytes the shortest encoding of AValue takes: 1, 2, 4 or 8. A value above
    /// MaxValue raises EQuicArgumentException.</summary>
    class function EncodedLength(AValue: UInt64): Int32; static;
    /// <summary>Decodes the integer starting at ABuffer[AOffset] without reading at or past
    /// ALimit. False when the encoding does not fit before ALimit.</summary>
    class function TryDecode(const ABuffer: TBytes; AOffset, ALimit: Int32; out AValue: UInt64;
      out ALength: Int32): Boolean; static;
    /// <summary>Writes the shortest encoding of AValue at ABuffer[AOffset].</summary>
    class procedure Encode(const ABuffer: TBytes; AOffset: Int32; AValue: UInt64); overload;
      static;
    /// <summary>Writes AValue in exactly ALength bytes: 1, 2, 4 or 8, no shorter than the value
    /// needs.</summary>
    class procedure Encode(const ABuffer: TBytes; AOffset: Int32; AValue: UInt64;
      ALength: Int32); overload; static;
  end;

implementation

resourcestring
  SValueTooLarge = 'value does not fit a variable-length integer';
  SSpanOutOfRange = 'variable-length integer span is out of range';

{ TQuicVarInt }

class function TQuicVarInt.EncodedLength(AValue: UInt64): Int32;
begin
  if AValue < $40 then
    Result := 1
  else if AValue < $4000 then
    Result := 2
  else if AValue < $40000000 then
    Result := 4
  else if AValue <= MaxValue then
    Result := 8
  else
    raise EQuicArgumentException.CreateRes(@SValueTooLarge);
end;

class function TQuicVarInt.TryDecode(const ABuffer: TBytes; AOffset, ALimit: Int32;
  out AValue: UInt64; out ALength: Int32): Boolean;
var
  LLength: Int32;
begin
  AValue := 0;
  ALength := 0;
  if (AOffset < 0) or (ALimit > System.Length(ABuffer)) or (AOffset > ALimit) then
    raise EQuicArgumentException.CreateRes(@SSpanOutOfRange);
  if AOffset = ALimit then
    Exit(False);
  LLength := 1 shl (ABuffer[AOffset] shr 6);
  if LLength > ALimit - AOffset then
    Exit(False);
  // the top two bits carry the length, not the value
  case LLength of
    1:
      AValue := ABuffer[AOffset] and $3F;
    2:
      AValue := TBinaryPrimitives.ReadUInt16BigEndian(ABuffer, AOffset) and $3FFF;
    4:
      AValue := TBinaryPrimitives.ReadUInt32BigEndian(ABuffer, AOffset) and $3FFFFFFF;
  else
    AValue := TBinaryPrimitives.ReadUInt64BigEndian(ABuffer, AOffset) and MaxValue;
  end;
  ALength := LLength;
  Result := True;
end;

class procedure TQuicVarInt.Encode(const ABuffer: TBytes; AOffset: Int32; AValue: UInt64);
begin
  Encode(ABuffer, AOffset, AValue, EncodedLength(AValue));
end;

class procedure TQuicVarInt.Encode(const ABuffer: TBytes; AOffset: Int32; AValue: UInt64;
  ALength: Int32);
begin
  if ((ALength <> 1) and (ALength <> 2) and (ALength <> 4) and (ALength <> 8)) or
    (ALength < EncodedLength(AValue)) then
    raise EQuicArgumentException.CreateRes(@SValueTooLarge);
  if (AOffset < 0) or (Int64(AOffset) + ALength > System.Length(ABuffer)) then
    raise EQuicArgumentException.CreateRes(@SSpanOutOfRange);
  // each form sets its length bits in the top two bits
  case ALength of
    1:
      ABuffer[AOffset] := Byte(AValue);
    2:
      TBinaryPrimitives.WriteUInt16BigEndian(ABuffer, AOffset, UInt16(AValue) or $4000);
    4:
      TBinaryPrimitives.WriteUInt32BigEndian(ABuffer, AOffset,
        UInt32(AValue) or UInt32($80000000));
  else
    TBinaryPrimitives.WriteUInt64BigEndian(ABuffer, AOffset,
      AValue or UInt64($C000000000000000));
  end;
end;

end.
