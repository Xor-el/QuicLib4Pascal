{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpPacketNumber;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicVarInt,
  QlpQuicReader,
  QlpQuicWriter;

type
  /// <summary>
  /// The truncated packet number of a packet header (RFC 9000 17.1, A.2, A.3). Packet numbers run
  /// from 0 to 2^62-1 and take 1 to 4 bytes on the wire.
  /// </summary>
  TPacketNumber = class sealed(TObject)
  public const
    MaxPacketNumber = TQuicVarInt.MaxValue;
    MaxEncodedLength = 4;
  public
    /// <summary>The bytes needed to send APacketNumber when ALargestAcked, if AHasLargestAcked,
    /// is the largest number the peer has acknowledged. Raises when no 1 to 4 byte encoding can
    /// cover the unacknowledged range.</summary>
    class function EncodedLength(APacketNumber, ALargestAcked: UInt64;
      AHasLargestAcked: Boolean): Int32; static;
    /// <summary>Writes the low ALength bytes of APacketNumber. False when they do not
    /// fit.</summary>
    class function TryWrite(var AWriter: TQuicWriter; APacketNumber: UInt64;
      ALength: Int32): Boolean; static;
    /// <summary>Reads the ALength truncated bytes. False when they are not all there.</summary>
    class function TryRead(var AReader: TQuicReader; ALength: Int32;
      out ATruncated: UInt32): Boolean; static;
    /// <summary>The full packet number closest to the one after ALargest, the largest number
    /// successfully processed in the space, if AHasLargest.</summary>
    class function Decode(ALargest: UInt64; AHasLargest: Boolean; ATruncated: UInt32;
      ALength: Int32): UInt64; static;
  end;

implementation

resourcestring
  SInvalidLength = 'a packet number takes 1 to 4 bytes';
  SInvalidNumber = 'invalid packet number';
  SRangeTooWide = 'the unacknowledged range does not fit a 4 byte packet number';

{ TPacketNumber }

class function TPacketNumber.EncodedLength(APacketNumber, ALargestAcked: UInt64;
  AHasLargestAcked: Boolean): Int32;
var
  LUnacked: UInt64;
  LLength: Int32;
begin
  if (APacketNumber > MaxPacketNumber) or
    (AHasLargestAcked and (ALargestAcked >= APacketNumber)) then
    raise EQuicArgumentException.CreateRes(@SInvalidNumber);
  if AHasLargestAcked then
    LUnacked := APacketNumber - ALargestAcked
  else
    LUnacked := APacketNumber + 1;
  // n bytes cover twice the range when it is at most 2^(8n-1)
  Result := 0;
  for LLength := MaxEncodedLength downto 1 do
    if LUnacked <= UInt64(1) shl (8 * LLength - 1) then
      Result := LLength;
  if Result = 0 then
    raise EQuicArgumentException.CreateRes(@SRangeTooWide);
end;

class function TPacketNumber.TryWrite(var AWriter: TQuicWriter; APacketNumber: UInt64;
  ALength: Int32): Boolean;
begin
  case ALength of
    1:
      Result := AWriter.TryWriteUInt8(Byte(APacketNumber and $FF));
    2:
      Result := AWriter.TryWriteUInt16(UInt16(APacketNumber and $FFFF));
    3:
      Result := AWriter.TryWriteUInt24(UInt32(APacketNumber and $FFFFFF));
    4:
      Result := AWriter.TryWriteUInt32(UInt32(APacketNumber and $FFFFFFFF));
  else
    raise EQuicArgumentException.CreateRes(@SInvalidLength);
  end;
end;

class function TPacketNumber.TryRead(var AReader: TQuicReader; ALength: Int32;
  out ATruncated: UInt32): Boolean;
var
  LByte: Byte;
  LWord: UInt16;
begin
  ATruncated := 0;
  case ALength of
    1:
      begin
        Result := AReader.TryReadUInt8(LByte);
        ATruncated := LByte;
      end;
    2:
      begin
        Result := AReader.TryReadUInt16(LWord);
        ATruncated := LWord;
      end;
    3:
      Result := AReader.TryReadUInt24(ATruncated);
    4:
      Result := AReader.TryReadUInt32(ATruncated);
  else
    raise EQuicArgumentException.CreateRes(@SInvalidLength);
  end;
end;

class function TPacketNumber.Decode(ALargest: UInt64; AHasLargest: Boolean; ATruncated: UInt32;
  ALength: Int32): UInt64;
var
  LExpected, LWindow, LHalf, LMask, LCandidate: UInt64;
begin
  if (ALength < 1) or (ALength > MaxEncodedLength) then
    raise EQuicArgumentException.CreateRes(@SInvalidLength);
  LWindow := UInt64(1) shl (8 * ALength);
  LHalf := LWindow shr 1;
  LMask := LWindow - 1;
  if (UInt64(ATruncated) > LMask) or (AHasLargest and (ALargest > MaxPacketNumber)) then
    raise EQuicArgumentException.CreateRes(@SInvalidNumber);
  if AHasLargest then
    LExpected := ALargest + 1
  else
    LExpected := 0;
  LCandidate := (LExpected and not LMask) or ATruncated;
  // RFC 9000 A.3, with the comparisons rearranged against unsigned underflow
  if (LCandidate + LHalf <= LExpected) and (LCandidate < (UInt64(1) shl 62) - LWindow) then
    Result := LCandidate + LWindow
  else if (LCandidate > LExpected + LHalf) and (LCandidate >= LWindow) then
    Result := LCandidate - LWindow
  else
    Result := LCandidate;
end;

end.
