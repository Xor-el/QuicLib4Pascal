{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicSecureMemory;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils;

type
  /// <summary>Zeroization and constant-time comparison for secrets, tags and tokens.</summary>
  TQuicSecureMemory = class sealed(TObject)
  public
    /// <summary>Zeroizes ALen bytes at APtr; a no-op for nil or a non-positive
    /// length.</summary>
    class procedure Wipe(APtr: Pointer; ALen: NativeInt); static;
    /// <summary>Zeroizes then clears an array.</summary>
    class procedure WipeBytes(var AData: TBytes); static;
    /// <summary>Compares ALen bytes with no early exit.</summary>
    class function ConstantTimeAreEqual(APtrA, APtrB: Pointer; ALen: NativeInt): Boolean; static;
  end;

implementation

{ TQuicSecureMemory }

class procedure TQuicSecureMemory.Wipe(APtr: Pointer; ALen: NativeInt);
begin
  if (APtr = nil) or (ALen <= 0) then
    Exit;
  FillChar(APtr^, ALen, 0);
end;

class procedure TQuicSecureMemory.WipeBytes(var AData: TBytes);
begin
  if System.Length(AData) > 0 then
    Wipe(@AData[0], System.Length(AData));
  AData := nil;
end;

class function TQuicSecureMemory.ConstantTimeAreEqual(APtrA, APtrB: Pointer;
  ALen: NativeInt): Boolean;
var
  LA, LB: PByte;
  LI: NativeInt;
  LDiff: Byte;
begin
  LA := PByte(APtrA);
  LB := PByte(APtrB);
  LDiff := 0;
  for LI := 0 to ALen - 1 do
    LDiff := LDiff or (LA[LI] xor LB[LI]);
  Result := LDiff = 0;
end;

end.
