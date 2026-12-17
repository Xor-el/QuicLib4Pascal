{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpBitOperations;

{$I ..\Include\QuicLib.inc}

interface

type
  /// <summary>Portable bit operations.</summary>
  TBitOperations = class sealed(TObject)
  public
    /// <summary>Reverses the byte order of a 16-bit value.</summary>
    class function ReverseBytesUInt16(AValue: UInt16): UInt16; static; inline;
    /// <summary>Reverses the byte order of a 32-bit value.</summary>
    class function ReverseBytesUInt32(AValue: UInt32): UInt32; static; inline;
    /// <summary>Reverses the byte order of a 64-bit value.</summary>
    class function ReverseBytesUInt64(AValue: UInt64): UInt64; static; inline;
  end;

implementation

{ TBitOperations }

class function TBitOperations.ReverseBytesUInt16(AValue: UInt16): UInt16;
begin
{$IFDEF FPC}
  Result := SwapEndian(AValue);
{$ELSE}
  Result := UInt16((AValue and UInt32($FF)) shl 8 or
    (AValue and UInt32($FF00)) shr 8);
{$ENDIF FPC}
end;

class function TBitOperations.ReverseBytesUInt32(AValue: UInt32): UInt32;
begin
{$IFDEF FPC}
  Result := SwapEndian(AValue);
{$ELSE}
  Result := (AValue and UInt32($000000FF)) shl 24 or
    (AValue and UInt32($0000FF00)) shl 8 or
    (AValue and UInt32($00FF0000)) shr 8 or
    (AValue and UInt32($FF000000)) shr 24;
{$ENDIF FPC}
end;

class function TBitOperations.ReverseBytesUInt64(AValue: UInt64): UInt64;
begin
{$IFDEF FPC}
  Result := SwapEndian(AValue);
{$ELSE}
  Result := (AValue and UInt64($00000000000000FF)) shl 56 or
    (AValue and UInt64($000000000000FF00)) shl 40 or
    (AValue and UInt64($0000000000FF0000)) shl 24 or
    (AValue and UInt64($00000000FF000000)) shl 8 or
    (AValue and UInt64($000000FF00000000)) shr 8 or
    (AValue and UInt64($0000FF0000000000)) shr 24 or
    (AValue and UInt64($00FF000000000000)) shr 40 or
    (AValue and UInt64($FF00000000000000)) shr 56;
{$ENDIF FPC}
end;

end.
