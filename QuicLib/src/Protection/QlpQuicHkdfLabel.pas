{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicHkdfLabel;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpBinaryPrimitives,
  QlpIQuicSecretBuffer,
  QlpIQuicCryptoProvider;

type
  /// <summary>HKDF-Expand-Label of RFC 8446 7.1 with an empty context, as RFC 9001 5.1
  /// uses it.</summary>
  TQuicHkdfLabel = class sealed(TObject)
  public
    class function ExpandLabel(const AHkdf: IQuicHkdf; const ASecret: IQuicSecretBuffer;
      const ALabel: string; ALength: Int32): IQuicSecretBuffer; static;
  end;

implementation

resourcestring
  SInvalidLabel = 'invalid HKDF label, length or argument';

{ TQuicHkdfLabel }

class function TQuicHkdfLabel.ExpandLabel(const AHkdf: IQuicHkdf;
  const ASecret: IQuicSecretBuffer; const ALabel: string;
  ALength: Int32): IQuicSecretBuffer;
const
  Prefix = 'tls13 ';
var
  LFull: string;
  LInfo: TBytes;
  LI, LCount: Int32;
begin
  LFull := Prefix + ALabel;
  LCount := System.Length(LFull);
  if (AHkdf = nil) or (ASecret = nil) or (ALabel = '') or (LCount > 255) or (ALength < 0) or
    (ALength > $FFFF) then
    raise EQuicArgumentException.CreateRes(@SInvalidLabel);
  // uint16 length, the length-prefixed label, then the empty context
  LInfo := nil;
  SetLength(LInfo, LCount + 4);
  TBinaryPrimitives.WriteUInt16BigEndian(LInfo, 0, UInt16(ALength));
  LInfo[2] := Byte(LCount);
  for LI := 1 to LCount do
    LInfo[LI + 2] := Byte(Ord(LFull[LI]));
  LInfo[LCount + 3] := 0;
  Result := AHkdf.Expand(ASecret, LInfo, ALength);
end;

end.
