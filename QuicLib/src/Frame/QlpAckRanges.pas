{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpAckRanges;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicVarInt,
  QlpQuicReader,
  QlpQuicWriter;

type
  /// <summary>The packet numbers Smallest to Largest, both included.</summary>
  TAckRange = record
    Smallest, Largest: UInt64;
  end;

  /// <summary>
  /// The ranges of an ACK frame (RFC 9000 19.3.1), from the highest down: as a cursor over the
  /// encoded First ACK Range and its Gap and ACK Range Length pairs, and as their writer. Pass
  /// the cursor by var.
  /// </summary>
  TAckRanges = record
  strict private
  var
    FReader: TQuicReader;
    FLargest: UInt64;
    FSmallest: UInt64;
    FPairsLeft: UInt64;
    FStarted: Boolean;
    FFailed: Boolean;
    function Fail: Boolean;
    class procedure CheckRanges(const ARanges: TArray<TAckRange>; ACount: Int32); static;
  public
    /// <summary>A cursor over the encoding at AData[AOffset], not reading at or past ALimit, of
    /// the Largest Acknowledged and ACK Range Count of its frame.</summary>
    class function Create(const AData: TBytes; AOffset, ALimit: Int32;
      ALargestAcknowledged, ARangeCount: UInt64): TAckRanges; static;
    /// <summary>The next range. False when there are no more, or on a malformed
    /// encoding.</summary>
    function TryNext(out ASmallest, ALargest: UInt64): Boolean;
    /// <summary>Whether the walk met a truncated encoding or a negative packet
    /// number.</summary>
    function Failed: Boolean;
    /// <summary>The offset after the last byte read.</summary>
    function Position: Int32;

    /// <summary>The bytes of the First ACK Range and the pairs for the first ACount ranges,
    /// highest first, which must be neither overlapping nor adjacent.</summary>
    class function EncodedSize(const ARanges: TArray<TAckRange>; ACount: Int32): Int32; static;
    /// <summary>Writes them. False when they do not fit.</summary>
    class function TryWrite(var AWriter: TQuicWriter; const ARanges: TArray<TAckRange>;
      ACount: Int32): Boolean; static;
  end;

implementation

resourcestring
  SInvalidRanges = 'ACK ranges must be descending, not adjacent and within the packet numbers';

{ TAckRanges }

class function TAckRanges.Create(const AData: TBytes; AOffset, ALimit: Int32;
  ALargestAcknowledged, ARangeCount: UInt64): TAckRanges;
begin
  Result.FReader := TQuicReader.Create(AData, AOffset, ALimit - AOffset);
  Result.FLargest := ALargestAcknowledged;
  Result.FSmallest := 0;
  Result.FPairsLeft := ARangeCount;
  Result.FStarted := False;
  Result.FFailed := False;
end;

function TAckRanges.Fail: Boolean;
begin
  FFailed := True;
  Result := False;
end;

function TAckRanges.TryNext(out ASmallest, ALargest: UInt64): Boolean;
var
  LGap, LLength: UInt64;
begin
  ASmallest := 0;
  ALargest := 0;
  if FFailed then
    Exit(False);
  if not FStarted then
  begin
    FStarted := True;
    if not (FReader.TryReadVarInt(LLength) and (LLength <= FLargest)) then
      Exit(Fail);
    FSmallest := FLargest - LLength;
  end
  else
  begin
    if FPairsLeft = 0 then
      Exit(False);
    Dec(FPairsLeft);
    // largest = previous smallest - gap - 2; no computed number may be negative
    if not (FReader.TryReadVarInt(LGap) and (LGap + 2 <= FSmallest)) then
      Exit(Fail);
    FLargest := FSmallest - LGap - 2;
    if not (FReader.TryReadVarInt(LLength) and (LLength <= FLargest)) then
      Exit(Fail);
    FSmallest := FLargest - LLength;
  end;
  ASmallest := FSmallest;
  ALargest := FLargest;
  Result := True;
end;

function TAckRanges.Failed: Boolean;
begin
  Result := FFailed;
end;

function TAckRanges.Position: Int32;
begin
  Result := FReader.Position;
end;

class procedure TAckRanges.CheckRanges(const ARanges: TArray<TAckRange>; ACount: Int32);
var
  LI: Int32;
begin
  if (ACount < 1) or (ACount > System.Length(ARanges)) then
    raise EQuicArgumentException.CreateRes(@SInvalidRanges);
  for LI := 0 to ACount - 1 do
    if (ARanges[LI].Smallest > ARanges[LI].Largest) or
      (ARanges[LI].Largest > TQuicVarInt.MaxValue) or
      ((LI > 0) and (ARanges[LI].Largest + 2 > ARanges[LI - 1].Smallest)) then
      raise EQuicArgumentException.CreateRes(@SInvalidRanges);
end;

class function TAckRanges.EncodedSize(const ARanges: TArray<TAckRange>;
  ACount: Int32): Int32;
var
  LI: Int32;
begin
  CheckRanges(ARanges, ACount);
  Result := TQuicVarInt.EncodedLength(ARanges[0].Largest - ARanges[0].Smallest);
  for LI := 1 to ACount - 1 do
    Inc(Result, TQuicVarInt.EncodedLength(ARanges[LI - 1].Smallest - ARanges[LI].Largest - 2) +
      TQuicVarInt.EncodedLength(ARanges[LI].Largest - ARanges[LI].Smallest));
end;

class function TAckRanges.TryWrite(var AWriter: TQuicWriter; const ARanges: TArray<TAckRange>;
  ACount: Int32): Boolean;
var
  LI: Int32;
begin
  Result := EncodedSize(ARanges, ACount) <= AWriter.Remaining;
  if not Result then
    Exit;
  AWriter.TryWriteVarInt(ARanges[0].Largest - ARanges[0].Smallest);
  for LI := 1 to ACount - 1 do
  begin
    AWriter.TryWriteVarInt(ARanges[LI - 1].Smallest - ARanges[LI].Largest - 2);
    AWriter.TryWriteVarInt(ARanges[LI].Largest - ARanges[LI].Smallest);
  end;
end;

end.
