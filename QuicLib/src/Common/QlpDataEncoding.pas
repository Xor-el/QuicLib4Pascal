{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpDataEncoding;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions;

type
  /// <summary>The letter case a hex encoding emits.</summary>
  THexCase = (Lower, Upper);

  /// <summary>
  /// Byte-to-text data encodings (RFC 4648): a lossless, encoding-independent
  /// text form for arbitrary bytes, where a character-set encoding would be lossy
  /// or reject non-UTF-8 input.
  /// </summary>
  TDataEncoding = class sealed(TObject)
  strict private
    class function NibbleValue(AChar: Char): Int32; static;
  public
    /// <summary>The Base16 (hex) encoding of AData, lowercase by default.</summary>
    class function HexEncode(const AData: TBytes;
      ACase: THexCase = THexCase.Lower): string; overload; static;
    /// <summary>The hex encoding of the ACount bytes of AData from AOffset. Raises
    /// EQuicArgumentException when they do not lie within AData.</summary>
    class function HexEncode(const AData: TBytes; AOffset, ACount: Int32;
      ACase: THexCase = THexCase.Lower): string; overload; static;
    /// <summary>The bytes of a hex string (either case). Raises EQuicArgumentException on an
    /// odd length or a non-hex character.</summary>
    class function HexDecode(const AHex: string): TBytes; static;
    /// <summary>The bytes of a hex string (either case); False, with ABytes nil, on an odd
    /// length or a non-hex character.</summary>
    class function TryHexDecode(const AHex: string; out ABytes: TBytes): Boolean; static;
  end;

implementation

resourcestring
  SHexSliceOutOfRange = 'the range to encode is outside the data';
  SOddHexLength = 'a hex string must have an even number of digits';
  SNonHexCharacter = 'the hex string contains a non-hex character';

{ TDataEncoding }

class function TDataEncoding.HexEncode(const AData: TBytes; ACase: THexCase): string;
begin
  Result := HexEncode(AData, 0, System.Length(AData), ACase);
end;

class function TDataEncoding.HexEncode(const AData: TBytes; AOffset, ACount: Int32;
  ACase: THexCase): string;
const
  Digits: array [THexCase] of string = ('0123456789abcdef', '0123456789ABCDEF');
var
  LI: Int32;
  LByte: Byte;
begin
  if (AOffset < 0) or (ACount < 0) or (AOffset > System.Length(AData) - ACount) then
    raise EQuicArgumentException.CreateRes(@SHexSliceOutOfRange);
  Result := '';
  SetLength(Result, ACount * 2);
  for LI := 0 to ACount - 1 do
  begin
    LByte := AData[AOffset + LI];
    Result[(LI * 2) + 1] := Digits[ACase][(LByte shr 4) + 1];
    Result[(LI * 2) + 2] := Digits[ACase][(LByte and $0F) + 1];
  end;
end;

class function TDataEncoding.NibbleValue(AChar: Char): Int32;
begin
  case AChar of
    '0' .. '9':
      Result := Ord(AChar) - Ord('0');
    'a' .. 'f':
      Result := 10 + Ord(AChar) - Ord('a');
    'A' .. 'F':
      Result := 10 + Ord(AChar) - Ord('A');
  else
    Result := -1;
  end;
end;

class function TDataEncoding.TryHexDecode(const AHex: string; out ABytes: TBytes): Boolean;
var
  LI, LHi, LLo: Int32;
begin
  ABytes := nil;
  Result := False;
  if System.Length(AHex) mod 2 <> 0 then
    Exit;
  SetLength(ABytes, System.Length(AHex) div 2);
  for LI := 0 to System.Length(ABytes) - 1 do
  begin
    LHi := NibbleValue(AHex[(LI * 2) + 1]);
    LLo := NibbleValue(AHex[(LI * 2) + 2]);
    if (LHi < 0) or (LLo < 0) then
    begin
      ABytes := nil;
      Exit;
    end;
    ABytes[LI] := Byte((LHi shl 4) or LLo);
  end;
  Result := True;
end;

class function TDataEncoding.HexDecode(const AHex: string): TBytes;
begin
  if System.Length(AHex) mod 2 <> 0 then
    raise EQuicArgumentException.CreateRes(@SOddHexLength);
  if not TryHexDecode(AHex, Result) then
    raise EQuicArgumentException.CreateRes(@SNonHexCharacter);
end;

end.
