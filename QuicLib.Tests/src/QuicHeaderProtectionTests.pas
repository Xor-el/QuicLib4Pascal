{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicHeaderProtectionTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

uses
  SysUtils,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicExceptions,
  QlpIQuicCryptoProvider,
  QlpHeaderProtection,
  MockQuicCrypto,
  QuicLibTestBase;

type
  /// <summary>Which header bits protection touches (RFC 9001 5.4.1), over a mask of all
  /// ones.</summary>
  TTestQuicHeaderProtection = class(TQuicLibTestCaseBase)
  strict private
  var
    FKey: IQuicHeaderKey;
    function Key: TMockHeaderKey;
    function PacketWith(AFirstByte: Byte; ALength: Int32): TBytes;
    procedure CheckProtects(AFirstByte, AProtectedFirstByte: Byte; APnLength: Int32);
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestLongHeaderMasksFourBits;
    procedure TestShortHeaderMasksFiveBits;
    procedure TestPacketNumberLengthOne;
    procedure TestPacketNumberLengthTwo;
    procedure TestPacketNumberLengthThree;
    procedure TestPacketNumberLengthFour;
    procedure TestSampleStartsFourBytesAfterThePacketNumberStart;
    procedure TestOffsetPacketLeavesItsNeighboursAlone;
    procedure TestRemovalRestoresTheHeader;
    procedure TestPacketTooShortToSampleIsLeftAlone;
    procedure TestSmallestSampleablePacketIsAccepted;
    procedure TestInvalidSpanIsRefused;
  end;

implementation

{ TTestQuicHeaderProtection }

function TTestQuicHeaderProtection.Key: TMockHeaderKey;
begin
  Result := FKey as TMockHeaderKey;
end;

procedure TTestQuicHeaderProtection.SetUp;
begin
  inherited SetUp;
  FKey := TMockHeaderKey.Create(RepeatByte($FF, 5));
end;

procedure TTestQuicHeaderProtection.TearDown;
begin
  FKey := nil;
  inherited TearDown;
end;

function TTestQuicHeaderProtection.PacketWith(AFirstByte: Byte; ALength: Int32): TBytes;
begin
  Result := RepeatByte(0, ALength);
  Result[0] := AFirstByte;
end;

procedure TTestQuicHeaderProtection.CheckProtects(AFirstByte, AProtectedFirstByte: Byte;
  APnLength: Int32);
var
  LPacket: TBytes;
begin
  LPacket := PacketWith(AFirstByte, 40);
  CheckTrue(THeaderProtection.Protect(FKey, LPacket, 0, 40, 6), 'protected');
  CheckEquals(AProtectedFirstByte, LPacket[0], 'first byte');
  CheckEqualBytes('packet number', RepeatByte($FF, APnLength), CopySpan(LPacket, 6, APnLength));
  CheckEqualBytes('after', RepeatByte(0, 40 - 6 - APnLength),
    CopySpan(LPacket, 6 + APnLength, 40 - 6 - APnLength));
  CheckEqualBytes('before', RepeatByte(0, 5), CopySpan(LPacket, 1, 5));
end;

procedure TTestQuicHeaderProtection.TestLongHeaderMasksFourBits;
begin
  // the form, fixed and type bits survive
  CheckProtects($E0, $EF, 1);
end;

procedure TTestQuicHeaderProtection.TestShortHeaderMasksFiveBits;
begin
  CheckProtects($40, $5F, 1);
end;

procedure TTestQuicHeaderProtection.TestPacketNumberLengthOne;
begin
  CheckProtects($C0, $CF, 1);
end;

procedure TTestQuicHeaderProtection.TestPacketNumberLengthTwo;
begin
  CheckProtects($C1, $CE, 2);
end;

procedure TTestQuicHeaderProtection.TestPacketNumberLengthThree;
begin
  CheckProtects($C2, $CD, 3);
end;

procedure TTestQuicHeaderProtection.TestPacketNumberLengthFour;
begin
  CheckProtects($C3, $CC, 4);
end;

procedure TTestQuicHeaderProtection.TestSampleStartsFourBytesAfterThePacketNumberStart;
var
  LPacket: TBytes;
begin
  LPacket := PacketWith($40, 40);
  THeaderProtection.Protect(FKey, LPacket, 0, 40, 9);
  CheckEquals(13, Key.SampleOffset, 'sample offset');
end;

procedure TTestQuicHeaderProtection.TestOffsetPacketLeavesItsNeighboursAlone;
var
  LPacket: TBytes;
begin
  LPacket := RepeatByte(0, 60);
  LPacket[10] := $40;
  CheckTrue(THeaderProtection.Protect(FKey, LPacket, 10, 30, 12), 'protected');
  CheckEquals($5F, LPacket[10], 'first byte');
  CheckEquals($FF, LPacket[12], 'packet number');
  CheckEquals(16, Key.SampleOffset, 'sample offset');
  CheckEqualBytes('before', RepeatByte(0, 10), CopySpan(LPacket, 0, 10));
  CheckEqualBytes('after', RepeatByte(0, 20), CopySpan(LPacket, 40, 20));
end;

procedure TTestQuicHeaderProtection.TestRemovalRestoresTheHeader;
var
  LPacket, LOriginal: TBytes;
  LI, LPnLength: Int32;
begin
  for LI := 0 to 3 do
  begin
    LOriginal := PacketWith(Byte($C0 or LI), 40);
    LOriginal[6] := $12;
    LOriginal[7] := $34;
    LOriginal[8] := $56;
    LOriginal[9] := $78;
    LPacket := Copy(LOriginal);
    THeaderProtection.Protect(FKey, LPacket, 0, 40, 6);
    CheckTrue(THeaderProtection.Unprotect(FKey, LPacket, 0, 40, 6, LPnLength), 'removed');
    CheckEquals(LI + 1, LPnLength, 'packet number length');
    CheckEqualBytes('restored', LOriginal, LPacket);
  end;
end;

procedure TTestQuicHeaderProtection.TestPacketTooShortToSampleIsLeftAlone;
var
  LPacket: TBytes;
  LPnLength: Int32;
begin
  // one byte short of the 16-byte sample that starts at offset 6 + 4
  LPacket := PacketWith($C3, 25);
  CheckFalse(THeaderProtection.Protect(FKey, LPacket, 0, 25, 6), 'protect');
  CheckFalse(THeaderProtection.Unprotect(FKey, LPacket, 0, 25, 6, LPnLength), 'unprotect');
  CheckEquals(0, LPnLength, 'no length');
  CheckEqualBytes('untouched', PacketWith($C3, 25), LPacket);
  CheckEquals(-1, Key.SampleOffset, 'never sampled');
end;

procedure TTestQuicHeaderProtection.TestSmallestSampleablePacketIsAccepted;
var
  LPacket: TBytes;
begin
  LPacket := PacketWith($C3, 26);
  CheckTrue(THeaderProtection.Protect(FKey, LPacket, 0, 26, 6), 'protected');
end;

procedure TTestQuicHeaderProtection.TestInvalidSpanIsRefused;
var
  LPacket: TBytes;
  LI, LRaised: Int32;
begin
  LPacket := PacketWith($C3, 40);
  LRaised := 0;
  for LI := 0 to 2 do
    try
      case LI of
        0:
          // the packet runs past the array
          THeaderProtection.Protect(FKey, LPacket, 1, 40, 6);
        1:
          // no first byte before the packet number
          THeaderProtection.Protect(FKey, LPacket, 6, 20, 6);
      else
        THeaderProtection.Protect(nil, LPacket, 0, 40, 6);
      end;
    except
      on EQuicArgumentException do
        Inc(LRaised);
    end;
  CheckEquals(3, LRaised, 'refused');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicHeaderProtection);
{$ELSE}
  RegisterTest(TTestQuicHeaderProtection.Suite);
{$ENDIF FPC}

end.
