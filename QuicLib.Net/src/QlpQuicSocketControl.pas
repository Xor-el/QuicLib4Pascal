{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicSocketControl;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpBinaryPrimitives,
  QlpQuicExceptions;

type
  /// <summary>How a C library frames a control message: the size of cmsg_len (a socklen_t or a
  /// size_t) and the alignment of its data. Each OS unit gives its own.</summary>
  TQuicControlLayout = record
    LengthSize, Alignment: Int32;
  end;

  /// <summary>What one receive read: Length bytes, from an address of AddressLength bytes.
  /// SegmentSize is the size of each datagram of a read that the system joined, 0 when it did
  /// not say; Tos, when HasTos, the TOS byte, traffic class or ECN codepoint. Unsplittable: a
  /// joined read cannot be cut into its datagrams, as its data or its control data did not
  /// fit, or the segment size is not one.</summary>
  TQuicSocketRead = record
    Length, AddressLength, SegmentSize, Tos: Int32;
    HasTos, Unsplittable: Boolean;
  end;

  /// <summary>
  /// The control messages of a datagram (its TOS byte or traffic class, the segment size of a
  /// segmented send or a joined receive), built and read in a byte buffer as a C library lays
  /// them out: a cmsghdr (a length, then the level and the type as ints), then its data, one
  /// message after another.
  /// The layout, the level and the type are arguments, so the code knows no system and every
  /// layout is tested on any host. Nothing here calls the system.
  /// </summary>
  TQuicSocketControl = class sealed(TObject)
  strict private
    class procedure WriteLength(const ABuffer: TBytes; AOffset: Int32;
      const ALayout: TQuicControlLayout; AValue: Int64); static;
    class function ReadLength(const ABuffer: TBytes; AOffset: Int32;
      const ALayout: TQuicControlLayout): Int64; static;
    // the next message of ALevel and AKind from AOffset on, which is moved past it
    class function NextMessage(const ALayout: TQuicControlLayout; const ABuffer: TBytes;
      ALength, ALevel, AKind: Int32; var AOffset: Int32;
      out ADataOffset, ADataLength: Int32): Boolean; static;
  public
    /// <summary>x rounded up to a multiple of AAlignment, which is a power of two.</summary>
    class function AlignedTo(AValue, AAlignment: Int32): Int32; static;
    /// <summary>sizeof(struct cmsghdr).</summary>
    class function HeaderSize(const ALayout: TQuicControlLayout): Int32; static;
    /// <summary>Where the data of a message starts: CMSG_LEN(0).</summary>
    class function DataOffset(const ALayout: TQuicControlLayout): Int32; static;
    /// <summary>The control buffer length of one message with AValueSize bytes of data:
    /// CMSG_SPACE.</summary>
    class function Space(const ALayout: TQuicControlLayout; AValueSize: Int32): Int32; static;
    /// <summary>
    /// Writes one message of ALevel and AKind carrying AValue in AValueSize bytes (1, 2 or 4)
    /// at the start of ABuffer, and returns the control length that a call takes (CMSG_SPACE).
    /// The rest of those bytes is cleared. Raises EQuicArgumentException for another size and
    /// for a buffer that cannot hold the message.
    /// </summary>
    class function Build(const ALayout: TQuicControlLayout; ALevel, AKind, AValue,
      AValueSize: Int32; const ABuffer: TBytes): Int32; overload; static;
    /// <summary>As Build, at ABuffer[AOffset]: a further message goes at the sum of the lengths
    /// returned for those before it. Raises EQuicArgumentException also for a negative
    /// offset.</summary>
    class function Build(const ALayout: TQuicControlLayout; ALevel, AKind, AValue,
      AValueSize: Int32; const ABuffer: TBytes; AOffset: Int32): Int32; overload; static;
    /// <summary>
    /// The value of the first message of ALevel and AKind in the first ALength bytes of
    /// ABuffer, which a receive filled, when its data is exactly AValueSize bytes (1, 2 or 4):
    /// one byte as it is, two or four bytes as an integer of the host (two unsigned). A message
    /// of that level and type with another data length is not the one asked for, so a type a
    /// system uses for something else reads as nothing. False when there is none, and when a
    /// message is malformed, its length not holding a header or running past what was filled;
    /// the search ends there.
    /// </summary>
    class function TryFind(const ALayout: TQuicControlLayout; const ABuffer: TBytes;
      ALength, ALevel, AKind, AValueSize: Int32; out AValue: Int32): Boolean; static;
    /// <summary>
    /// The segment size of a joined receive, the int of the message of ALevel and AKind. True
    /// with an ASegmentSize of 0 when there is no such message; False when there is one whose
    /// data is not an int above 0, which tells nothing about where the datagrams end.
    /// </summary>
    class function TryReadSegmentSize(const ALayout: TQuicControlLayout; const ABuffer: TBytes;
      ALength, ALevel, AKind: Int32; out ASegmentSize: Int32): Boolean; static;
  end;

implementation

resourcestring
  SBadValueSize = 'the value of a control message is one, two or four bytes';
  SBufferTooSmall = 'the control buffer is too small for the message';

{ TQuicSocketControl }

class function TQuicSocketControl.AlignedTo(AValue, AAlignment: Int32): Int32;
begin
  Result := (AValue + AAlignment - 1) and not (AAlignment - 1);
end;

class function TQuicSocketControl.HeaderSize(const ALayout: TQuicControlLayout): Int32;
begin
  Result := ALayout.LengthSize + 2 * SizeOf(Int32);
end;

class function TQuicSocketControl.DataOffset(const ALayout: TQuicControlLayout): Int32;
begin
  Result := AlignedTo(HeaderSize(ALayout), ALayout.Alignment);
end;

class function TQuicSocketControl.Space(const ALayout: TQuicControlLayout;
  AValueSize: Int32): Int32;
begin
  Result := DataOffset(ALayout) + AlignedTo(AValueSize, ALayout.Alignment);
end;

class procedure TQuicSocketControl.WriteLength(const ABuffer: TBytes; AOffset: Int32;
  const ALayout: TQuicControlLayout; AValue: Int64);
var
  LShort: UInt32;
begin
  // the width of cmsg_len, in the byte order of the host
  if ALayout.LengthSize = SizeOf(LShort) then
  begin
    LShort := UInt32(AValue);
    TBinaryPrimitives.StoreUInt32(PCardinal(@ABuffer[AOffset]), LShort);
  end
  else
    TBinaryPrimitives.StoreUInt64(PUInt64(@ABuffer[AOffset]), UInt64(AValue));
end;

class function TQuicSocketControl.ReadLength(const ABuffer: TBytes; AOffset: Int32;
  const ALayout: TQuicControlLayout): Int64;
var
  LShort: UInt32;
begin
  if ALayout.LengthSize = SizeOf(LShort) then
  begin
    LShort := TBinaryPrimitives.LoadUInt32(PCardinal(@ABuffer[AOffset]));
    Result := LShort;
  end
  else
    Result := Int64(TBinaryPrimitives.LoadUInt64(PUInt64(@ABuffer[AOffset])));
end;

class function TQuicSocketControl.Build(const ALayout: TQuicControlLayout; ALevel, AKind,
  AValue, AValueSize: Int32; const ABuffer: TBytes): Int32;
begin
  Result := Build(ALayout, ALevel, AKind, AValue, AValueSize, ABuffer, 0);
end;

class function TQuicSocketControl.Build(const ALayout: TQuicControlLayout; ALevel, AKind,
  AValue, AValueSize: Int32; const ABuffer: TBytes; AOffset: Int32): Int32;
var
  LData: Int32;
begin
  if (AValueSize <> 1) and (AValueSize <> SizeOf(UInt16)) and (AValueSize <> SizeOf(Int32)) then
    raise EQuicArgumentException.CreateRes(@SBadValueSize);
  Result := Space(ALayout, AValueSize);
  if (AOffset < 0) or (System.Length(ABuffer) - Result < AOffset) then
    raise EQuicArgumentException.CreateRes(@SBufferTooSmall);
  FillChar(ABuffer[AOffset], Result, 0);
  // cmsg_len is CMSG_LEN: the data offset and the value, with no padding after
  WriteLength(ABuffer, AOffset, ALayout, DataOffset(ALayout) + AValueSize);
  TBinaryPrimitives.StoreUInt32(PCardinal(@ABuffer[AOffset + ALayout.LengthSize]),
    UInt32(ALevel));
  TBinaryPrimitives.StoreUInt32(
    PCardinal(@ABuffer[AOffset + ALayout.LengthSize + SizeOf(Int32)]), UInt32(AKind));
  // the value in the byte order of the host
  LData := AOffset + DataOffset(ALayout);
  if AValueSize = 1 then
    ABuffer[LData] := Byte(AValue)
  else if AValueSize = SizeOf(UInt16) then
    TBinaryPrimitives.StoreUInt16(PWord(@ABuffer[LData]), UInt16(AValue))
  else
    TBinaryPrimitives.StoreUInt32(PCardinal(@ABuffer[LData]), UInt32(AValue));
end;

class function TQuicSocketControl.NextMessage(const ALayout: TQuicControlLayout;
  const ABuffer: TBytes; ALength, ALevel, AKind: Int32; var AOffset: Int32;
  out ADataOffset, ADataLength: Int32): Boolean;
var
  LHeaderSize, LStart, LMessageLevel, LMessageKind: Int32;
  LLength: Int64;
begin
  ADataOffset := 0;
  ADataLength := 0;
  Result := False;
  if ALength > System.Length(ABuffer) then
    ALength := System.Length(ABuffer);
  LHeaderSize := HeaderSize(ALayout);
  while Int64(AOffset) + LHeaderSize <= ALength do
  begin
    LStart := AOffset;
    LLength := ReadLength(ABuffer, LStart, ALayout);
    if (LLength < LHeaderSize) or (LLength > ALength - LStart) then
      Exit;
    LMessageLevel := Int32(TBinaryPrimitives.LoadUInt32(
      PCardinal(@ABuffer[LStart + ALayout.LengthSize])));
    LMessageKind := Int32(TBinaryPrimitives.LoadUInt32(
      PCardinal(@ABuffer[LStart + ALayout.LengthSize + SizeOf(Int32)])));
    // the next message starts at the aligned end of this one
    AOffset := LStart + AlignedTo(Int32(LLength), ALayout.Alignment);
    if (LMessageLevel = ALevel) and (LMessageKind = AKind) then
    begin
      ADataOffset := LStart + DataOffset(ALayout);
      ADataLength := Int32(LLength) - DataOffset(ALayout);
      Exit(True);
    end;
  end;
end;

class function TQuicSocketControl.TryFind(const ALayout: TQuicControlLayout;
  const ABuffer: TBytes; ALength, ALevel, AKind, AValueSize: Int32; out AValue: Int32): Boolean;
var
  LOffset, LData, LDataLength: Int32;
begin
  AValue := 0;
  Result := False;
  LOffset := 0;
  while NextMessage(ALayout, ABuffer, ALength, ALevel, AKind, LOffset, LData, LDataLength) do
  begin
    if LDataLength <> AValueSize then
      Continue;
    if AValueSize = SizeOf(Int32) then
    begin
      AValue := Int32(TBinaryPrimitives.LoadUInt32(PCardinal(@ABuffer[LData])));
      Exit(True);
    end;
    if AValueSize = SizeOf(UInt16) then
    begin
      AValue := TBinaryPrimitives.LoadUInt16(PWord(@ABuffer[LData]));
      Exit(True);
    end;
    if AValueSize = 1 then
    begin
      AValue := ABuffer[LData];
      Exit(True);
    end;
  end;
end;

class function TQuicSocketControl.TryReadSegmentSize(const ALayout: TQuicControlLayout;
  const ABuffer: TBytes; ALength, ALevel, AKind: Int32; out ASegmentSize: Int32): Boolean;
var
  LOffset, LData, LDataLength: Int32;
begin
  if TryFind(ALayout, ABuffer, ALength, ALevel, AKind, SizeOf(Int32), ASegmentSize) then
  begin
    Result := ASegmentSize > 0;
    if not Result then
      ASegmentSize := 0;
    Exit;
  end;
  LOffset := 0;
  Result := not NextMessage(ALayout, ABuffer, ALength, ALevel, AKind, LOffset, LData,
    LDataLength);
end;

end.
