{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicWireLengthTests;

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
  QlpQuicCommonTypes,
  QlpQuicTransportErrorCodes,
  QlpQuicPacketHeader,
  QlpQuicVersionNegotiationPacket,
  QlpQuicFrame,
  QlpQuicFrameReader,
  QlpQuicTransportParameters,
  QuicLibTestBase;

type
  /// <summary>
  /// Every length that comes off the wire, at the values that wrap a 32-bit integer and at the
  /// largest variable-length integer, and the offset plus length sums that pass it.
  /// </summary>
  TTestQuicWireLength = class(TQuicLibTestCaseBase)
  strict private
    procedure CheckHeaderDropped(const AHex: string);
    procedure CheckFrame(const AHex: string; AExpected: UInt64);
    procedure CheckParameters(const AHex: string);
    procedure CheckEachLength(const APrefix, ASuffix: string; AKind: Int32);
  published
    procedure TestInitialTokenLength;
    procedure TestLongHeaderLengthField;
    procedure TestLongHeaderConnectionIdLengths;
    procedure TestVersionNegotiationConnectionIdLengths;
    procedure TestCryptoLength;
    procedure TestStreamLength;
    procedure TestNewTokenLength;
    procedure TestReasonPhraseLength;
    procedure TestDatagramLength;
    procedure TestNewConnectionIdLength;
    procedure TestAckRangeCount;
    procedure TestTransportParameterLength;
    procedure TestVersionInformationLength;
    procedure TestPreferredAddressConnectionIdLength;
    procedure TestCryptoOffsetPlusLength;
    procedure TestStreamOffsetPlusLength;
    procedure TestImplicitStreamLengthPastTheLargestOffset;
  end;

implementation

const
  // 2^31-1, 2^31, 2^32 and 2^62-1 as variable-length integers
  HugeLengths: array[0..3] of string = ('c00000007fffffff', 'c000000080000000',
    'c000000100000000', 'ffffffffffffffff');
  // with a low 32-bit part that passes a narrowed comparison
  WrapLength = 'c000000100000001';
  KindHeader = 0;
  KindFrame = 1;
  KindParameters = 2;

{ TTestQuicWireLength }

procedure TTestQuicWireLength.CheckHeaderDropped(const AHex: string);
var
  LData: TBytes;
  LHeader: TQuicPacketHeader;
begin
  LData := DecodeHex(AHex);
  CheckFalse(TQuicPacketHeader.TryParse(LData, 0, System.Length(LData), 0, LHeader), AHex);
end;

procedure TTestQuicWireLength.CheckFrame(const AHex: string; AExpected: UInt64);
var
  LData: TBytes;
  LReader: TQuicFrameReader;
  LFrame: TQuicFrame;
  LError: UInt64;
begin
  LData := DecodeHex(AHex);
  LReader := TQuicFrameReader.Create(LData, 0, System.Length(LData), TQuicPacketType.OneRtt);
  while LReader.TryNext(LFrame, LError) do
    ;
  CheckEqualsUInt64(AExpected, LError, AHex);
end;

procedure TTestQuicWireLength.CheckParameters(const AHex: string);
var
  LData: TBytes;
  LParameters: TQuicTransportParameters;
  LError: UInt64;
begin
  LData := DecodeHex(AHex);
  CheckFalse(TQuicTransportParameters.TryDecode(LData, 0, System.Length(LData),
    TQuicSide.Server, LParameters, LError), AHex);
  CheckEqualsUInt64(TQuicTransportErrorCodes.TransportParameterError, LError, AHex);
end;

procedure TTestQuicWireLength.CheckEachLength(const APrefix, ASuffix: string; AKind: Int32);
var
  LI: Int32;
  LHex: string;
begin
  for LI := 0 to 4 do
  begin
    if LI = 4 then
      LHex := APrefix + WrapLength + ASuffix
    else
      LHex := APrefix + HugeLengths[LI] + ASuffix;
    case AKind of
      KindHeader:
        CheckHeaderDropped(LHex);
      KindFrame:
        CheckFrame(LHex, TQuicTransportErrorCodes.FrameEncodingError);
    else
      CheckParameters(LHex);
    end;
  end;
end;

procedure TTestQuicWireLength.TestInitialTokenLength;
begin
  CheckEachLength('c0000000010000', 'aa', KindHeader);
end;

procedure TTestQuicWireLength.TestLongHeaderLengthField;
begin
  CheckEachLength('e0000000010000', 'aa', KindHeader);
  CheckEachLength('c000000001000000', 'aa', KindHeader);
end;

procedure TTestQuicWireLength.TestLongHeaderConnectionIdLengths;
begin
  CheckHeaderDropped('c000000001ffaabb');
  CheckHeaderDropped('c00000000100ffaabb');
end;

procedure TTestQuicWireLength.TestVersionNegotiationConnectionIdLengths;
var
  LData: TBytes;
  LPacket: TQuicVersionNegotiationPacket;
begin
  LData := DecodeHex('8000000000ff0000000001');
  CheckFalse(TQuicVersionNegotiationPacket.TryParse(LData, 0, System.Length(LData), LPacket),
    'DCID');
  LData := DecodeHex('800000000000ff00000001');
  CheckFalse(TQuicVersionNegotiationPacket.TryParse(LData, 0, System.Length(LData), LPacket),
    'SCID');
end;

procedure TTestQuicWireLength.TestCryptoLength;
begin
  CheckEachLength('0600', 'aa', KindFrame);
end;

procedure TTestQuicWireLength.TestStreamLength;
begin
  CheckEachLength('0a04', 'aa', KindFrame);
end;

procedure TTestQuicWireLength.TestNewTokenLength;
begin
  CheckEachLength('07', 'aa', KindFrame);
end;

procedure TTestQuicWireLength.TestReasonPhraseLength;
begin
  CheckEachLength('1c0000', 'aa', KindFrame);
  CheckEachLength('1d00', 'aa', KindFrame);
end;

procedure TTestQuicWireLength.TestDatagramLength;
begin
  CheckEachLength('31', 'aa', KindFrame);
end;

procedure TTestQuicWireLength.TestNewConnectionIdLength;
begin
  CheckFrame('180100ff0102', TQuicTransportErrorCodes.FrameEncodingError);
  // a length within range with the packet ending inside the connection ID or the token
  CheckFrame('180100140102', TQuicTransportErrorCodes.FrameEncodingError);
  CheckFrame('180100020102aabb', TQuicTransportErrorCodes.FrameEncodingError);
end;

procedure TTestQuicWireLength.TestAckRangeCount;
begin
  CheckEachLength('020a00', '00', KindFrame);
end;

procedure TTestQuicWireLength.TestTransportParameterLength;
begin
  CheckEachLength('04', '00', KindParameters);
  // and for an unknown id, which is skipped only when it fits
  CheckEachLength('1b', '00', KindParameters);
end;

procedure TTestQuicWireLength.TestVersionInformationLength;
begin
  CheckEachLength('11', '0000000100000001', KindParameters);
end;

procedure TTestQuicWireLength.TestPreferredAddressConnectionIdLength;
begin
  // a connection ID length of 255 in a value that has 41 bytes
  CheckParameters('0d29' + EncodeHex(RepeatByte(0, 24)) + 'ff' +
    EncodeHex(RepeatByte(0, 16)));
end;

procedure TTestQuicWireLength.TestCryptoOffsetPlusLength;
begin
  CheckFrame('06ffffffffffffffff00', TQuicTransportErrorCodes.NoError);
  CheckFrame('06ffffffffffffffff01aa', TQuicTransportErrorCodes.FrameEncodingError);
  CheckFrame('06fffffffffffffffe01aa', TQuicTransportErrorCodes.NoError);
  CheckFrame('06fffffffffffffffe02aabb', TQuicTransportErrorCodes.FrameEncodingError);
end;

procedure TTestQuicWireLength.TestStreamOffsetPlusLength;
begin
  CheckFrame('0e04fffffffffffffffe01aa', TQuicTransportErrorCodes.NoError);
  CheckFrame('0e04ffffffffffffffff01aa', TQuicTransportErrorCodes.FrameEncodingError);
  CheckFrame('0e04fffffffffffffffe02aabb', TQuicTransportErrorCodes.FrameEncodingError);
end;

procedure TTestQuicWireLength.TestImplicitStreamLengthPastTheLargestOffset;
begin
  CheckFrame('0c04ffffffffffffffffaa', TQuicTransportErrorCodes.FrameEncodingError);
  CheckFrame('0c04fffffffffffffffeaa', TQuicTransportErrorCodes.NoError);
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicWireLength);
{$ELSE}
  RegisterTest(TTestQuicWireLength.Suite);
{$ENDIF FPC}

end.
