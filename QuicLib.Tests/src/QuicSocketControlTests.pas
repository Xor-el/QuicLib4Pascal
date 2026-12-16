{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicSocketControlTests;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicExceptions,
  QlpQuicSocketControl,
  QuicLibTestBase;

type
  /// <summary>
  /// The control message that carries the TOS or traffic class, built and read for every layout
  /// a C library has, whatever this host is: a cmsg_len of 4 or 8 bytes with data aligned to 4
  /// or 8 (Linux and Windows 64-bit: 8 and 8; Linux and Windows 32-bit, macOS and Solaris: 4
  /// and 4; the BSDs on 64-bit: 4 and 8). Each message is also laid out here by hand, byte by
  /// byte as the headers say, and what a C library makes of a short, cut or odd message is
  /// tried as bytes.
  /// </summary>
  TTestQuicSocketControl = class(TQuicLibTestCaseBase)
  strict private
    // a message the way a kernel writes it: ALen as cmsg_len in the width of the layout, then
    // the level and the type, then AData at the aligned offset
    function Raw(const ALayout: TQuicControlLayout; ALen: Int64; ALevel, AKind: Int32;
      const AData: TBytes): TBytes;
    function Layout(ALengthSize, AAlignment: Int32): TQuicControlLayout;
    function ByteList(const AValues: array of Byte): TBytes;
    function IntBytes(AValue: Int32): TBytes;
    function Describe(const ALayout: TQuicControlLayout): string;
  published
    procedure TestTheSizesAreThoseOfTheCLibrary;
    procedure TestTheAlignmentsOfTheBsdsFrameAsTheirHeadersSay;
    procedure TestAMessageBuiltIsReadBack;
    procedure TestABuiltMessageIsLaidOutAsTheCLibraryReadsIt;
    procedure TestAMessageOfAnotherLevelOrTypeIsNotFound;
    procedure TestAnOtherMessageBeforeOursIsSkipped;
    procedure TestAMessageWithOddDataIsNotRead;
    procedure TestAMalformedLengthEndsTheSearch;
    procedure TestACutMessageIsNotRead;
    procedure TestNothingFilledFindsNothing;
    procedure TestABadValueSizeRefusesToBuild;
    procedure TestABufferTooSmallRefusesToBuild;
    procedure TestBuildClearsTheRestOfTheMessage;
    procedure TestATwoByteValueIsAnIntegerOfTheHost;
    procedure TestTwoMessagesInOneBufferAreBothFound;
    procedure TestASegmentSizeAndACodepointAreBothFound;
    procedure TestASegmentSizeThatIsNoneIsToldFromOneAbsent;
  end;

implementation

const
  // the layouts in use: the width of cmsg_len and the alignment of data
  LayoutCount = 4;
  LengthSizes: array [0 .. LayoutCount - 1] of Int32 = (4, 4, 8, 4);
  Alignments: array [0 .. LayoutCount - 1] of Int32 = (4, 8, 8, 16);
  // some level and type, whatever a system calls them
  SomeLevel = 41;
  SomeKind = 67;

{ TTestQuicSocketControl }

function TTestQuicSocketControl.Layout(ALengthSize, AAlignment: Int32): TQuicControlLayout;
begin
  Result.LengthSize := ALengthSize;
  Result.Alignment := AAlignment;
end;

function TTestQuicSocketControl.Describe(const ALayout: TQuicControlLayout): string;
begin
  Result := Format('length %d, alignment %d', [ALayout.LengthSize, ALayout.Alignment]);
end;

function TTestQuicSocketControl.ByteList(const AValues: array of Byte): TBytes;
var
  LI: Int32;
begin
  Result := nil;
  SetLength(Result, System.Length(AValues));
  for LI := 0 to High(AValues) do
    Result[LI] := AValues[LI];
end;

function TTestQuicSocketControl.IntBytes(AValue: Int32): TBytes;
begin
  Result := nil;
  SetLength(Result, SizeOf(AValue));
  Move(AValue, Result[0], SizeOf(AValue));
end;

function TTestQuicSocketControl.Raw(const ALayout: TQuicControlLayout; ALen: Int64; ALevel,
  AKind: Int32; const AData: TBytes): TBytes;
var
  LHeader, LOffset: Int32;
  LShort: UInt32;
begin
  LHeader := ALayout.LengthSize + 8;
  LOffset := (LHeader + ALayout.Alignment - 1) and not (ALayout.Alignment - 1);
  Result := nil;
  SetLength(Result, LOffset + System.Length(AData) + ALayout.Alignment);
  FillChar(Result[0], System.Length(Result), 0);
  if ALayout.LengthSize = 4 then
  begin
    LShort := UInt32(ALen);
    Move(LShort, Result[0], 4);
  end
  else
    Move(ALen, Result[0], 8);
  Move(ALevel, Result[ALayout.LengthSize], 4);
  Move(AKind, Result[ALayout.LengthSize + 4], 4);
  if System.Length(AData) > 0 then
    Move(AData[0], Result[LOffset], System.Length(AData));
end;

procedure TTestQuicSocketControl.TestTheSizesAreThoseOfTheCLibrary;
const
  // sizeof(struct cmsghdr), CMSG_LEN(0) (where the data starts) and CMSG_SPACE(4) of the layouts
  // above, as the headers compute them
  Header: array [0 .. LayoutCount - 1] of Int32 = (12, 12, 16, 12);
  Offset: array [0 .. LayoutCount - 1] of Int32 = (12, 16, 16, 16);
  Space4: array [0 .. LayoutCount - 1] of Int32 = (16, 24, 24, 32);
  Space1: array [0 .. LayoutCount - 1] of Int32 = (16, 24, 24, 32);
var
  LI: Int32;
  LLayout: TQuicControlLayout;
begin
  for LI := 0 to LayoutCount - 1 do
  begin
    LLayout := Layout(LengthSizes[LI], Alignments[LI]);
    CheckEquals(Header[LI], TQuicSocketControl.HeaderSize(LLayout), 'sizeof(cmsghdr), ' +
      Describe(LLayout));
    CheckEquals(Offset[LI], TQuicSocketControl.DataOffset(LLayout), 'CMSG_LEN(0), ' +
      Describe(LLayout));
    CheckEquals(Space4[LI], TQuicSocketControl.Space(LLayout, 4), 'CMSG_SPACE(4), ' +
      Describe(LLayout));
    CheckEquals(Space1[LI], TQuicSocketControl.Space(LLayout, 1), 'CMSG_SPACE(1), ' +
      Describe(LLayout));
  end;
end;

procedure TTestQuicSocketControl.TestTheAlignmentsOfTheBsdsFrameAsTheirHeadersSay;
const
  // NetBSD and OpenBSD align control data to ALIGNBYTES + 1 of the CPU: 4 on i386, 8 on most, 16 on
  // NetBSD aarch64, sparc64 and riscv and OpenBSD sparc64. Per alignment: the data offset
  // (CMSG_LEN(0)), the buffer length of one int (CMSG_SPACE(4)), and where a message of
  // cmsg_len = CMSG_LEN(4) ends (the next header)
  Alignment: array [0 .. 2] of Int32 = (4, 8, 16);
  Offset: array [0 .. 2] of Int32 = (12, 16, 16);
  Space: array [0 .. 2] of Int32 = (16, 24, 32);
  NextHeader: array [0 .. 2] of Int32 = (16, 24, 32);
var
  LI, LSpace, LFound: Int32;
  LLength: UInt32;
  LLayout: TQuicControlLayout;
  LBuffer: TBytes;
begin
  LBuffer := nil;
  SetLength(LBuffer, 64);
  for LI := 0 to 2 do
  begin
    LLayout := Layout(4, Alignment[LI]);
    CheckEquals(Offset[LI], TQuicSocketControl.DataOffset(LLayout), 'data offset, ' +
      Describe(LLayout));
    LSpace := TQuicSocketControl.Build(LLayout, SomeLevel, SomeKind, 2, 4, LBuffer);
    CheckEquals(Space[LI], LSpace, 'CMSG_SPACE(4), ' + Describe(LLayout));
    // cmsg_len is CMSG_LEN(4), the same for every alignment of the same offset; the kernel
    // reads the field in host order, and so does the test
    Move(LBuffer[0], LLength, SizeOf(LLength));
    CheckEquals(Offset[LI] + 4, Int32(LLength), 'cmsg_len, ' + Describe(LLayout));
    CheckEquals(NextHeader[LI], TQuicSocketControl.AlignedTo(Offset[LI] + 4,
      Alignment[LI]), 'next header, ' + Describe(LLayout));
    CheckTrue(TQuicSocketControl.TryFind(LLayout, LBuffer, LSpace, SomeLevel, SomeKind, 4,
      LFound), 'read back, ' + Describe(LLayout));
    CheckEquals(2, LFound, 'the value, ' + Describe(LLayout));
  end;
end;

procedure TTestQuicSocketControl.TestAMessageBuiltIsReadBack;
const
  Values: array [0 .. 4] of Int32 = (0, 1, 2, 3, $FE);
var
  LI, LV, LSize, LSpace, LFound: Int32;
  LLayout: TQuicControlLayout;
  LBuffer: TBytes;
begin
  LBuffer := nil;
  SetLength(LBuffer, 64);
  for LI := 0 to LayoutCount - 1 do
    for LSize := 0 to 1 do
      for LV := 0 to High(Values) do
      begin
        LLayout := Layout(LengthSizes[LI], Alignments[LI]);
        LSpace := TQuicSocketControl.Build(LLayout, SomeLevel, SomeKind, Values[LV],
          1 + 3 * LSize, LBuffer);
        CheckTrue(TQuicSocketControl.TryFind(LLayout, LBuffer, LSpace, SomeLevel, SomeKind,
          1 + 3 * LSize, LFound), 'read, ' + Describe(LLayout));
        CheckEquals(Values[LV], LFound, Format('the value %d in %d bytes, %s', [Values[LV],
          1 + 3 * LSize, Describe(LLayout)]));
      end;
end;

procedure TTestQuicSocketControl.TestABuiltMessageIsLaidOutAsTheCLibraryReadsIt;
var
  LI, LSpace: Int32;
  LLayout: TQuicControlLayout;
  LBuffer, LExpected: TBytes;
begin
  LBuffer := nil;
  SetLength(LBuffer, 64);
  for LI := 0 to LayoutCount - 1 do
  begin
    LLayout := Layout(LengthSizes[LI], Alignments[LI]);
    // cmsg_len is CMSG_LEN of the value, and the length of the buffer CMSG_SPACE
    LSpace := TQuicSocketControl.Build(LLayout, SomeLevel, SomeKind, 2, 4, LBuffer);
    LExpected := Raw(LLayout, TQuicSocketControl.DataOffset(LLayout) + 4, SomeLevel, SomeKind,
      IntBytes(2));
    CheckTrue(CompareMem(@LBuffer[0], @LExpected[0], LSpace), 'four bytes, ' +
      Describe(LLayout));
    LSpace := TQuicSocketControl.Build(LLayout, SomeLevel, SomeKind, 2, 1, LBuffer);
    LExpected := Raw(LLayout, TQuicSocketControl.DataOffset(LLayout) + 1, SomeLevel, SomeKind,
      ByteList([2]));
    CheckTrue(CompareMem(@LBuffer[0], @LExpected[0], LSpace), 'one byte, ' +
      Describe(LLayout));
  end;
end;

procedure TTestQuicSocketControl.TestAMessageOfAnotherLevelOrTypeIsNotFound;
var
  LI, LSpace, LFound: Int32;
  LLayout: TQuicControlLayout;
  LBuffer: TBytes;
begin
  LBuffer := nil;
  SetLength(LBuffer, 64);
  for LI := 0 to LayoutCount - 1 do
  begin
    LLayout := Layout(LengthSizes[LI], Alignments[LI]);
    LSpace := TQuicSocketControl.Build(LLayout, SomeLevel, SomeKind, 2, 4, LBuffer);
    CheckFalse(TQuicSocketControl.TryFind(LLayout, LBuffer, LSpace, SomeLevel + 1, SomeKind, 4,
      LFound), 'another level, ' + Describe(LLayout));
    CheckFalse(TQuicSocketControl.TryFind(LLayout, LBuffer, LSpace, SomeLevel, SomeKind + 1, 4,
      LFound), 'another type, ' + Describe(LLayout));
    CheckEquals(0, LFound, 'no value');
  end;
end;

procedure TTestQuicSocketControl.TestAnOtherMessageBeforeOursIsSkipped;
var
  LI, LFirst, LAligned, LFound: Int32;
  LLayout: TQuicControlLayout;
  LOther, LOurs, LBuffer: TBytes;
begin
  for LI := 0 to LayoutCount - 1 do
  begin
    LLayout := Layout(LengthSizes[LI], Alignments[LI]);
    // a message of three bytes of data, which pads to the alignment, then ours
    LFirst := TQuicSocketControl.DataOffset(LLayout) + 3;
    LAligned := TQuicSocketControl.AlignedTo(LFirst, LLayout.Alignment);
    LOther := Raw(LLayout, LFirst, 0, 1000, ByteList([1, 2, 3]));
    LOurs := Raw(LLayout, TQuicSocketControl.DataOffset(LLayout) + 4, SomeLevel, SomeKind,
      IntBytes(1));
    LBuffer := nil;
    SetLength(LBuffer, LAligned + System.Length(LOurs));
    Move(LOther[0], LBuffer[0], LAligned);
    Move(LOurs[0], LBuffer[LAligned], System.Length(LOurs));
    CheckTrue(TQuicSocketControl.TryFind(LLayout, LBuffer, System.Length(LBuffer), SomeLevel,
      SomeKind, 4, LFound), 'found, ' + Describe(LLayout));
    CheckEquals(1, LFound, 'the second message, ' + Describe(LLayout));
  end;
end;

procedure TTestQuicSocketControl.TestAMessageWithOddDataIsNotRead;
var
  LI, LSize, LFound: Int32;
  LLayout: TQuicControlLayout;
  LBuffer, LData: TBytes;
begin
  for LI := 0 to LayoutCount - 1 do
  begin
    LLayout := Layout(LengthSizes[LI], Alignments[LI]);
    // two and three bytes are neither a byte nor an int
    for LSize := 2 to 3 do
    begin
      LData := nil;
      SetLength(LData, LSize);
      LBuffer := Raw(LLayout, TQuicSocketControl.DataOffset(LLayout) + LSize, SomeLevel,
        SomeKind, LData);
      CheckFalse(TQuicSocketControl.TryFind(LLayout, LBuffer, System.Length(LBuffer),
        SomeLevel, SomeKind, 4, LFound), Format('%d bytes, %s', [LSize, Describe(LLayout)]));
    end;
    // no data at all
    LBuffer := Raw(LLayout, TQuicSocketControl.DataOffset(LLayout), SomeLevel, SomeKind, nil);
    CheckFalse(TQuicSocketControl.TryFind(LLayout, LBuffer, System.Length(LBuffer), SomeLevel,
      SomeKind, 4, LFound), 'no data, ' + Describe(LLayout));
    // the data length must be the one asked for: wider than an int, an int where a byte is
    // asked, a byte where an int is asked (a type that a system uses for something else)
    LBuffer := Raw(LLayout, TQuicSocketControl.DataOffset(LLayout) + 8, SomeLevel, SomeKind,
      IntBytes(2));
    CheckFalse(TQuicSocketControl.TryFind(LLayout, LBuffer, System.Length(LBuffer), SomeLevel,
      SomeKind, 4, LFound), 'eight bytes asked as four, ' + Describe(LLayout));
    CheckFalse(TQuicSocketControl.TryFind(LLayout, LBuffer, System.Length(LBuffer), SomeLevel,
      SomeKind, 1, LFound), 'eight bytes asked as one, ' + Describe(LLayout));
    LBuffer := Raw(LLayout, TQuicSocketControl.DataOffset(LLayout) + 4, SomeLevel, SomeKind,
      IntBytes(2));
    CheckFalse(TQuicSocketControl.TryFind(LLayout, LBuffer, System.Length(LBuffer), SomeLevel,
      SomeKind, 1, LFound), 'four bytes asked as one, ' + Describe(LLayout));
    LBuffer := Raw(LLayout, TQuicSocketControl.DataOffset(LLayout) + 1, SomeLevel, SomeKind,
      ByteList([2]));
    CheckFalse(TQuicSocketControl.TryFind(LLayout, LBuffer, System.Length(LBuffer), SomeLevel,
      SomeKind, 4, LFound), 'one byte asked as four, ' + Describe(LLayout));
  end;
end;

procedure TTestQuicSocketControl.TestAMalformedLengthEndsTheSearch;
var
  LI, LJ, LFound: Int32;
  LLayout: TQuicControlLayout;
  LBuffer: TBytes;
  LLengths: array [0 .. 3] of Int64;
begin
  for LI := 0 to LayoutCount - 1 do
  begin
    LLayout := Layout(LengthSizes[LI], Alignments[LI]);
    // zero, below a header, far beyond the buffer, and the largest the width holds
    LLengths[0] := 0;
    LLengths[1] := TQuicSocketControl.HeaderSize(LLayout) - 1;
    LLengths[2] := 4096;
    LLengths[3] := $FFFFFFFF;
    for LJ := 0 to High(LLengths) do
    begin
      LBuffer := Raw(LLayout, LLengths[LJ], SomeLevel, SomeKind, IntBytes(2));
      CheckFalse(TQuicSocketControl.TryFind(LLayout, LBuffer, System.Length(LBuffer),
        SomeLevel, SomeKind, 4, LFound), Format('length %d, %s', [LLengths[LJ],
        Describe(LLayout)]));
    end;
  end;
end;

procedure TTestQuicSocketControl.TestACutMessageIsNotRead;
var
  LI, LCut, LFound: Int32;
  LLayout: TQuicControlLayout;
  LBuffer: TBytes;
begin
  for LI := 0 to LayoutCount - 1 do
  begin
    LLayout := Layout(LengthSizes[LI], Alignments[LI]);
    LBuffer := Raw(LLayout, TQuicSocketControl.DataOffset(LLayout) + 4, SomeLevel, SomeKind,
      IntBytes(2));
    // the kernel gave fewer bytes than the message says it has
    for LCut := 0 to TQuicSocketControl.DataOffset(LLayout) + 3 do
      CheckFalse(TQuicSocketControl.TryFind(LLayout, LBuffer, LCut, SomeLevel, SomeKind, 4,
        LFound), Format('cut at %d, %s', [LCut, Describe(LLayout)]));
    // and a length beyond the buffer is the buffer's
    CheckTrue(TQuicSocketControl.TryFind(LLayout, LBuffer, System.Length(LBuffer) + 100,
      SomeLevel, SomeKind, 4, LFound), 'a length beyond the buffer, ' + Describe(LLayout));
  end;
end;

procedure TTestQuicSocketControl.TestNothingFilledFindsNothing;
var
  LI, LFound: Int32;
  LLayout: TQuicControlLayout;
begin
  for LI := 0 to LayoutCount - 1 do
  begin
    LLayout := Layout(LengthSizes[LI], Alignments[LI]);
    CheckFalse(TQuicSocketControl.TryFind(LLayout, nil, 0, SomeLevel, SomeKind, 4, LFound),
      'an empty buffer, ' + Describe(LLayout));
    CheckEquals(0, LFound, 'no value');
  end;
end;

procedure TTestQuicSocketControl.TestABadValueSizeRefusesToBuild;
const
  Sizes: array [0 .. 4] of Int32 = (0, 3, 5, 6, 8);
var
  LBuffer: TBytes;
  LI: Int32;
  LRaised: Boolean;
begin
  LBuffer := nil;
  SetLength(LBuffer, 64);
  for LI := 0 to High(Sizes) do
  begin
    LRaised := False;
    try
      TQuicSocketControl.Build(Layout(8, 8), SomeLevel, SomeKind, 2, Sizes[LI], LBuffer);
    except
      on EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, Format('%d bytes of data', [Sizes[LI]]));
  end;
end;

procedure TTestQuicSocketControl.TestABufferTooSmallRefusesToBuild;
var
  LBuffer: TBytes;
  LRaised: Boolean;
begin
  LBuffer := nil;
  // CMSG_SPACE(4) is 24 here
  SetLength(LBuffer, 23);
  LRaised := False;
  try
    TQuicSocketControl.Build(Layout(8, 8), SomeLevel, SomeKind, 2, 4, LBuffer);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'one byte short');
  SetLength(LBuffer, 24);
  CheckEquals(24, TQuicSocketControl.Build(Layout(8, 8), SomeLevel, SomeKind, 2, 4, LBuffer),
    'exactly CMSG_SPACE');
end;

procedure TTestQuicSocketControl.TestBuildClearsTheRestOfTheMessage;
var
  LBuffer: TBytes;
  LI, LSpace: Int32;
begin
  LBuffer := nil;
  SetLength(LBuffer, 64);
  for LI := 0 to High(LBuffer) do
    LBuffer[LI] := $AA;
  LSpace := TQuicSocketControl.Build(Layout(8, 8), SomeLevel, SomeKind, 2, 4, LBuffer);
  // the padding after the four bytes of data is zero, and what follows the message is left
  for LI := 20 to LSpace - 1 do
    CheckEquals(0, LBuffer[LI], 'padding byte ' + IntToStr(LI));
  CheckEquals($AA, LBuffer[LSpace], 'the byte after the message');
end;

procedure TTestQuicSocketControl.TestATwoByteValueIsAnIntegerOfTheHost;
var
  LI, LSpace, LFound: Int32;
  LLayout: TQuicControlLayout;
  LBuffer, LExpected, LData: TBytes;
  LValue: UInt16;
begin
  // both bytes differ, so an order other than the host's shows
  LValue := $A1B2;
  LData := nil;
  SetLength(LData, SizeOf(LValue));
  Move(LValue, LData[0], SizeOf(LValue));
  LBuffer := nil;
  SetLength(LBuffer, 64);
  for LI := 0 to LayoutCount - 1 do
  begin
    LLayout := Layout(LengthSizes[LI], Alignments[LI]);
    LSpace := TQuicSocketControl.Build(LLayout, SomeLevel, SomeKind, LValue, 2, LBuffer);
    CheckEquals(TQuicSocketControl.Space(LLayout, 2), LSpace, 'CMSG_SPACE(2), ' +
      Describe(LLayout));
    LExpected := Raw(LLayout, TQuicSocketControl.DataOffset(LLayout) + 2, SomeLevel, SomeKind,
      LData);
    CheckTrue(CompareMem(@LBuffer[0], @LExpected[0], LSpace), 'two bytes, ' +
      Describe(LLayout));
    CheckTrue(TQuicSocketControl.TryFind(LLayout, LBuffer, LSpace, SomeLevel, SomeKind, 2,
      LFound), 'read, ' + Describe(LLayout));
    CheckEquals($A1B2, LFound, 'the value, ' + Describe(LLayout));
    CheckFalse(TQuicSocketControl.TryFind(LLayout, LBuffer, LSpace, SomeLevel, SomeKind, 4,
      LFound), 'two bytes asked as four, ' + Describe(LLayout));
  end;
end;

procedure TTestQuicSocketControl.TestTwoMessagesInOneBufferAreBothFound;
var
  LI, LFirst, LTotal, LFound: Int32;
  LLayout: TQuicControlLayout;
  LBuffer: TBytes;
  LRaised: Boolean;
begin
  for LI := 0 to LayoutCount - 1 do
  begin
    LLayout := Layout(LengthSizes[LI], Alignments[LI]);
    LBuffer := nil;
    SetLength(LBuffer, 128);
    FillChar(LBuffer[0], System.Length(LBuffer), $FF);
    LFirst := TQuicSocketControl.Build(LLayout, SomeLevel, SomeKind, 2, 4, LBuffer);
    LTotal := LFirst + TQuicSocketControl.Build(LLayout, SomeLevel, SomeKind + 1, 1200, 2,
      LBuffer, LFirst);
    CheckTrue(TQuicSocketControl.TryFind(LLayout, LBuffer, LTotal, SomeLevel, SomeKind, 4,
      LFound), 'the first, ' + Describe(LLayout));
    CheckEquals(2, LFound, 'the first value, ' + Describe(LLayout));
    CheckTrue(TQuicSocketControl.TryFind(LLayout, LBuffer, LTotal, SomeLevel, SomeKind + 1, 2,
      LFound), 'the second, ' + Describe(LLayout));
    CheckEquals(1200, LFound, 'the second value, ' + Describe(LLayout));
    CheckEquals($FF, LBuffer[LTotal], 'nothing past it is written, ' + Describe(LLayout));
    LRaised := False;
    try
      TQuicSocketControl.Build(LLayout, SomeLevel, SomeKind, 2, 4, LBuffer,
        System.Length(LBuffer) - LFirst + 1);
    except
      on E: EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, 'no room at the offset, ' + Describe(LLayout));
  end;
end;

procedure TTestQuicSocketControl.TestASegmentSizeAndACodepointAreBothFound;
const
  // level and type of the segment size, of the codepoint, and the codepoint's data size:
  // Linux over IPv4 and IPv6, Windows over IPv4 and IPv6
  Cases = 4;
  SegmentKinds: array [0 .. Cases - 1] of Int32 = (104, 104, 3, 3);
  TosLevels: array [0 .. Cases - 1] of Int32 = (0, 41, 0, 41);
  TosKinds: array [0 .. Cases - 1] of Int32 = (1, 67, 50, 50);
  TosSizes: array [0 .. Cases - 1] of Int32 = (1, 4, 4, 4);
  UdpLevel = 17;
var
  LI, LCase, LLength, LSegment, LTos: Int32;
  LLayout: TQuicControlLayout;
  LBuffer: TBytes;
begin
  LBuffer := nil;
  SetLength(LBuffer, 128);
  for LI := 0 to LayoutCount - 1 do
    for LCase := 0 to Cases - 1 do
    begin
      LLayout := Layout(LengthSizes[LI], Alignments[LI]);
      LLength := TQuicSocketControl.Build(LLayout, UdpLevel, SegmentKinds[LCase], 1200, 4,
        LBuffer);
      Inc(LLength, TQuicSocketControl.Build(LLayout, TosLevels[LCase], TosKinds[LCase], 2,
        TosSizes[LCase], LBuffer, LLength));
      CheckTrue(TQuicSocketControl.TryReadSegmentSize(LLayout, LBuffer, LLength, UdpLevel,
        SegmentKinds[LCase], LSegment), 'a size, ' + Describe(LLayout));
      CheckEquals(1200, LSegment, 'the size, ' + Describe(LLayout));
      CheckTrue(TQuicSocketControl.TryFind(LLayout, LBuffer, LLength, TosLevels[LCase],
        TosKinds[LCase], TosSizes[LCase], LTos), 'a codepoint, ' + Describe(LLayout));
      CheckEquals(2, LTos, 'the codepoint, ' + Describe(LLayout));
    end;
end;

procedure TTestQuicSocketControl.TestASegmentSizeThatIsNoneIsToldFromOneAbsent;
const
  UdpLevel = 17;
  GroKind = 104;
var
  LI, LLength, LSegment: Int32;
  LLayout: TQuicControlLayout;
  LBuffer: TBytes;

  procedure CheckNone(AValue, AValueSize: Int32; const AName: string);
  begin
    LLength := TQuicSocketControl.Build(LLayout, UdpLevel, GroKind, AValue, AValueSize,
      LBuffer);
    CheckFalse(TQuicSocketControl.TryReadSegmentSize(LLayout, LBuffer, LLength, UdpLevel,
      GroKind, LSegment), AName + ', ' + Describe(LLayout));
    CheckEquals(0, LSegment, 'no size, ' + Describe(LLayout));
  end;

begin
  LBuffer := nil;
  SetLength(LBuffer, 128);
  for LI := 0 to LayoutCount - 1 do
  begin
    LLayout := Layout(LengthSizes[LI], Alignments[LI]);
    CheckTrue(TQuicSocketControl.TryReadSegmentSize(LLayout, LBuffer, 0, UdpLevel, GroKind,
      LSegment), 'absent, ' + Describe(LLayout));
    CheckEquals(0, LSegment, 'absent has no size, ' + Describe(LLayout));
    LLength := TQuicSocketControl.Build(LLayout, 0, 1, 2, 1, LBuffer);
    CheckTrue(TQuicSocketControl.TryReadSegmentSize(LLayout, LBuffer, LLength, UdpLevel,
      GroKind, LSegment), 'other messages only, ' + Describe(LLayout));
    CheckNone(0, 4, 'zero');
    CheckNone(-1200, 4, 'negative');
    CheckNone(1200, 2, 'not an int');
  end;
end;

initialization
{$IFDEF FPC}
  RegisterTest(TTestQuicSocketControl);
{$ELSE}
  RegisterTest(TTestQuicSocketControl.Suite);
{$ENDIF FPC}

end.
