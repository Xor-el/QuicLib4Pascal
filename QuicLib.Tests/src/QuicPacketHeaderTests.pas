{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicPacketHeaderTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

uses
  SysUtils,
  Classes,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpIQuicCryptoProvider,
  QlpPacketKeyDerivation,
  QlpHeaderProtection,
  QlpRetryIntegrity,
  QlpQuicVersions,
  QlpQuicTransportErrorCodes,
  QlpQuicReader,
  QlpQuicWriter,
  QlpPacketNumber,
  QlpQuicPacketHeader,
  QlpCoalescedDatagram,
  QlpQuicVersionNegotiationPacket,
  QlpQuicRetryPacket,
  QlpPacketBuilder,
  QlpQuicFrame,
  QlpQuicFrameReader,
  SupportQuicCrypto,
  QuicLibTestBase;

type
  /// <summary>Headers, coalescing, Version Negotiation, Retry and the packet builder, over the
  /// sample packets of RFC 9001 and RFC 9369 Appendix A.</summary>
  TTestQuicPacketHeader = class(TQuicLibTestCaseBase)
  strict private
    function Vector(const AFile, AName: string): TBytes;
    function Parse(const AData: TBytes; out AHeader: TQuicPacketHeader): Boolean;
    procedure CheckDropped(const AData: TBytes);
    procedure CheckInitialParses(const AFile, APrefix: string; AVersion: UInt32;
      ASide: TQuicSide; APacketNumber: UInt64; AFirstKind: TQuicFrameKind);
    procedure CheckBuiltHeader(const AFile, APrefix: string; AVersion: UInt32;
      const ADcid, AScid: TBytes; APacketNumber: UInt64; APnLength, APayloadLength: Int32);
    function LongPacket(const ADcid, AScid: TBytes; APayloadLength: Int32): TBytes;
    procedure CheckQuicBitOfALongHeader(AQuicBit: Boolean; AFirstByte: Byte);
    procedure CheckQuicBitOfAShortHeader(AQuicBit: Boolean; AFirstByte: Byte);
  published
    procedure TestLongHeaderWithTheQuicBitSet;
    procedure TestLongHeaderWithTheQuicBitCleared;
    procedure TestShortHeaderWithTheQuicBitSet;
    procedure TestShortHeaderWithTheQuicBitCleared;
    procedure TestV1ClientInitialParses;
    procedure TestV1ServerInitialParses;
    procedure TestV2ClientInitialParses;
    procedure TestV2ServerInitialParses;
    procedure TestShortHeaderOfTheChaChaSample;
    procedure TestVersionTwoTypeBits;
    procedure TestVersionOneTypeBits;
    procedure TestTruncatedInitialIsDropped;
    procedure TestLengthBeyondTheDatagramIsDropped;
    procedure TestLongConnectionIdIsDropped;
    procedure TestLongConnectionIdOfAnUnknownVersionIsRead;
    procedure TestUnknownVersionKeepsTheInvariants;
    procedure TestClearedFixedBitIsReported;
    procedure TestShortHeaderShorterThanItsConnectionIdIsDropped;
    procedure TestEmptyDatagramIsDropped;
    procedure TestReservedBits;
    procedure TestStatelessResetShape;
    procedure TestBuiltClientHeadersMatchTheSamples;
    procedure TestBuiltServerHeadersMatchTheSamples;
    procedure TestBuilderDoesNotMoveWhenItDoesNotFit;
    procedure TestBuilderWidensTheLengthForALargeBuffer;
    procedure TestBuilderShortHeader;
    procedure TestCoalescedPacketsAreWalked;
    procedure TestPacketForAnotherConnectionIdIsSkipped;
    procedure TestMalformedPacketEndsTheWalk;
    procedure TestVersionNegotiationRoundTrip;
    procedure TestVersionIndexOutsideTheListIsRefused;
    procedure TestVersionNegotiationWithoutVersionsIsIgnored;
    procedure TestVersionNegotiationWithATruncatedVersionIsIgnored;
    procedure TestLongHeaderThatIsNotVersionNegotiationIsRefused;
    procedure TestRetrySamplesParse;
    procedure TestRetryRoundTripVerifies;
    procedure TestRetryWithoutATokenIsDropped;
  end;

implementation

const
  V1File = 'Rfc9001/AppendixA.txt';
  V2File = 'Rfc9369/AppendixA.txt';
  TagLength = 16;
  ClientFramesLength = 1162;
  SetQuicBit = True;
  ClearedQuicBit = False;
  SpinSet = True;
  KeyPhaseOne = True;

{ TTestQuicPacketHeader }

function TTestQuicPacketHeader.Vector(const AFile, AName: string): TBytes;
var
  LFields: TStringList;
begin
  LFields := LoadVectorFields(AFile);
  try
    Result := Field(LFields, AName);
  finally
    LFields.Free;
  end;
end;

function TTestQuicPacketHeader.Parse(const AData: TBytes;
  out AHeader: TQuicPacketHeader): Boolean;
begin
  Result := TQuicPacketHeader.TryParse(AData, 0, System.Length(AData), 8, AHeader);
end;

procedure TTestQuicPacketHeader.CheckDropped(const AData: TBytes);
var
  LHeader: TQuicPacketHeader;
begin
  CheckFalse(Parse(AData, LHeader), 'dropped');
end;

procedure TTestQuicPacketHeader.CheckInitialParses(const AFile, APrefix: string;
  AVersion: UInt32; ASide: TQuicSide; APacketNumber: UInt64; AFirstKind: TQuicFrameKind);
var
  LPacket, LDcid: TBytes;
  LHeader: TQuicPacketHeader;
  LKey: IQuicPacketKey;
  LHeaderKey: IQuicHeaderKey;
  LPnLength, LPlain: Int32;
  LTruncated: UInt32;
  LReader: TQuicReader;
  LFrames: TQuicFrameReader;
  LFrame: TQuicFrame;
  LError: UInt64;
begin
  LDcid := Vector(AFile, 'dcid');
  LPacket := Vector(AFile, APrefix + '_packet');
  CheckTrue(Parse(LPacket, LHeader), 'parsed');
  CheckTrue(LHeader.Form = TQuicHeaderForm.Long, 'long');
  CheckTrue(LHeader.PacketType = TQuicPacketType.Initial, 'Initial');
  CheckTrue(LHeader.FixedBit, 'fixed bit');
  CheckEquals(Int64(AVersion), Int64(LHeader.Version), 'version');
  CheckEquals(0, LHeader.TokenLength, 'no token');
  CheckEquals(System.Length(LPacket), LHeader.PacketLength, 'the whole datagram');
  CheckEquals(System.Length(LPacket), LHeader.PnOffset + LHeader.LengthField, 'Length');
  if ASide = TQuicSide.Client then
    CheckEqualBytes('DCID', LDcid, CopySpan(LPacket, LHeader.DcidOffset, LHeader.DcidLength))
  else
    CheckEquals(0, LHeader.DcidLength, 'empty DCID');

  CheckTrue(TPacketKeyDerivation.InitialKeys(TSupportQuicCrypto.Provider, AVersion, LDcid,
    ASide, TQuicKeyDirection.Write, LKey, LHeaderKey), 'keys');
  CheckTrue(THeaderProtection.Unprotect(LHeaderKey, LPacket, 0, System.Length(LPacket),
    LHeader.PnOffset, LPnLength), 'header protection');
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError,
    TQuicPacketHeader.CheckReservedBits(LPacket[0]), 'reserved bits');
  LReader := TQuicReader.Create(LPacket, LHeader.PnOffset, LPnLength);
  CheckTrue(TPacketNumber.TryRead(LReader, LPnLength, LTruncated), 'number');
  CheckEqualsUInt64(APacketNumber, TPacketNumber.Decode(0, False, LTruncated, LPnLength), 'value');
  CheckTrue(LKey.TryOpen(APacketNumber, LPacket, 0, LHeader.PnOffset + LPnLength,
    LHeader.LengthField - LPnLength, LPlain), 'opened');

  LFrames := TQuicFrameReader.Create(LPacket, LHeader.PnOffset + LPnLength, LPlain,
    TQuicPacketType.Initial);
  CheckTrue(LFrames.TryNext(LFrame, LError), 'first frame');
  CheckTrue(LFrame.Kind = AFirstKind, 'its kind');
  while LFrames.TryNext(LFrame, LError) do
    ;
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, LError, 'all frames');
end;

procedure TTestQuicPacketHeader.TestV1ClientInitialParses;
begin
  CheckInitialParses(V1File, 'client', TQuicVersions.V1, TQuicSide.Client, 2,
    TQuicFrameKind.Crypto);
end;

procedure TTestQuicPacketHeader.TestV1ServerInitialParses;
begin
  CheckInitialParses(V1File, 'server', TQuicVersions.V1, TQuicSide.Server, 1,
    TQuicFrameKind.Ack);
end;

procedure TTestQuicPacketHeader.TestV2ClientInitialParses;
begin
  CheckInitialParses(V2File, 'client', TQuicVersions.V2, TQuicSide.Client, 2,
    TQuicFrameKind.Crypto);
end;

procedure TTestQuicPacketHeader.TestV2ServerInitialParses;
begin
  CheckInitialParses(V2File, 'server', TQuicVersions.V2, TQuicSide.Server, 1,
    TQuicFrameKind.Ack);
end;

procedure TTestQuicPacketHeader.TestShortHeaderOfTheChaChaSample;
var
  LPacket: TBytes;
  LHeader: TQuicPacketHeader;
begin
  LPacket := Vector(V1File, 'chacha_packet');
  CheckTrue(TQuicPacketHeader.TryParse(LPacket, 0, System.Length(LPacket), 0, LHeader),
    'parsed');
  CheckTrue(LHeader.PacketType = TQuicPacketType.OneRtt, '1-RTT');
  CheckTrue(LHeader.Form = TQuicHeaderForm.Short, 'short');
  CheckEquals(1, LHeader.PnOffset, 'after the first byte');
  CheckEquals(System.Length(LPacket), LHeader.PacketLength, 'the rest of the datagram');
end;

procedure TTestQuicPacketHeader.TestVersionTwoTypeBits;
var
  LBits: Byte;
begin
  CheckTrue(TQuicPacketHeader.TryGetTypeBits(TQuicVersions.V2, TQuicPacketType.Initial, LBits));
  CheckEquals(1, LBits, 'Initial');
  CheckTrue(TQuicPacketHeader.TryGetTypeBits(TQuicVersions.V2, TQuicPacketType.ZeroRtt, LBits));
  CheckEquals(2, LBits, '0-RTT');
  CheckTrue(TQuicPacketHeader.TryGetTypeBits(TQuicVersions.V2, TQuicPacketType.Handshake,
    LBits));
  CheckEquals(3, LBits, 'Handshake');
  CheckTrue(TQuicPacketHeader.TryGetTypeBits(TQuicVersions.V2, TQuicPacketType.Retry, LBits));
  CheckEquals(0, LBits, 'Retry');
end;

procedure TTestQuicPacketHeader.TestVersionOneTypeBits;
var
  LBits: Byte;
  LData: TBytes;
  LHeader: TQuicPacketHeader;
begin
  CheckTrue(TQuicPacketHeader.TryGetTypeBits(TQuicVersions.V1, TQuicPacketType.Initial, LBits));
  CheckEquals(0, LBits, 'Initial');
  CheckTrue(TQuicPacketHeader.TryGetTypeBits(TQuicVersions.V1, TQuicPacketType.Retry, LBits));
  CheckEquals(3, LBits, 'Retry');
  CheckFalse(TQuicPacketHeader.TryGetTypeBits(TQuicVersions.V1, TQuicPacketType.OneRtt, LBits),
    'short');
  CheckFalse(TQuicPacketHeader.TryGetTypeBits(UInt32($FF00001D), TQuicPacketType.Initial,
    LBits), 'unsupported version');
  // the same first byte names another type in version 2
  LData := DecodeHex('d00000000100000100');
  CheckTrue(Parse(LData, LHeader), 'v1');
  CheckTrue(LHeader.PacketType = TQuicPacketType.ZeroRtt, 'v1 0-RTT');
  LData := DecodeHex('d06b3343cf000000' + '0100');
  CheckTrue(Parse(LData, LHeader), 'v2');
  CheckTrue(LHeader.PacketType = TQuicPacketType.Initial, 'v2 Initial');
end;

procedure TTestQuicPacketHeader.TestTruncatedInitialIsDropped;
var
  LPacket: TBytes;
  LI: Int32;
begin
  LPacket := Vector(V1File, 'client_packet');
  for LI := 0 to 63 do
    CheckDropped(CopySpan(LPacket, 0, LI));
  CheckDropped(CopySpan(LPacket, 0, System.Length(LPacket) - 1));
end;

procedure TTestQuicPacketHeader.TestLengthBeyondTheDatagramIsDropped;
var
  LData: TBytes;
  LHeader: TQuicPacketHeader;
begin
  // Initial with empty connection IDs and token, Length 4, four bytes follow
  LData := DecodeHex('c00000000100000004aabbccdd');
  CheckTrue(Parse(LData, LHeader), 'exact');
  CheckEquals(4, LHeader.LengthField, 'Length');
  CheckDropped(DecodeHex('c00000000100000005aabbccdd'));
  // a token longer than the datagram
  CheckDropped(DecodeHex('c000000001000005aabbccdd'));
end;

procedure TTestQuicPacketHeader.TestLongConnectionIdIsDropped;
var
  LData: TBytes;
  LHeader: TQuicPacketHeader;
begin
  LData := ConcatBytes(DecodeHex('c00000000114'), RepeatByte(1, 20));
  LData := ConcatBytes(LData, DecodeHex('000000'));
  CheckTrue(Parse(LData, LHeader), '20 bytes');
  LData := ConcatBytes(DecodeHex('c00000000115'), RepeatByte(1, 21));
  CheckDropped(ConcatBytes(LData, DecodeHex('000000')));
  LData := ConcatBytes(DecodeHex('c0000000010015'), RepeatByte(1, 21));
  CheckDropped(ConcatBytes(LData, DecodeHex('0000')));
  // shorter than the connection ID it declares
  CheckDropped(DecodeHex('c00000000114aabb'));
end;

procedure TTestQuicPacketHeader.TestLongConnectionIdOfAnUnknownVersionIsRead;
var
  LData: TBytes;
  LHeader: TQuicPacketHeader;
begin
  LData := ConcatBytes(DecodeHex('c0ff00001dff'), RepeatByte(1, 255));
  LData := ConcatBytes(LData, ConcatBytes(DecodeHex('ff'), RepeatByte(2, 255)));
  CheckTrue(Parse(LData, LHeader), 'read');
  CheckTrue(LHeader.PacketType = TQuicPacketType.UnsupportedVersion, 'unsupported');
  CheckEquals(255, LHeader.DcidLength, 'DCID');
  CheckEquals(255, LHeader.ScidLength, 'SCID');
end;

procedure TTestQuicPacketHeader.TestUnknownVersionKeepsTheInvariants;
var
  LData: TBytes;
  LHeader: TQuicPacketHeader;
begin
  LData := DecodeHex('80ff00001d0201020103aabbccdd');
  CheckTrue(Parse(LData, LHeader), 'read');
  CheckTrue(LHeader.PacketType = TQuicPacketType.UnsupportedVersion, 'unsupported');
  CheckEquals(System.Length(LData), LHeader.PacketLength, 'to the end');
  CheckEqualBytes('DCID', DecodeHex('0102'),
    CopySpan(LData, LHeader.DcidOffset, LHeader.DcidLength));
  CheckEqualBytes('SCID', DecodeHex('03'),
    CopySpan(LData, LHeader.ScidOffset, LHeader.ScidLength));
end;

procedure TTestQuicPacketHeader.TestClearedFixedBitIsReported;
var
  LHeader: TQuicPacketHeader;
begin
  CheckTrue(Parse(DecodeHex('800000000100000000'), LHeader), 'parsed');
  CheckFalse(LHeader.FixedBit, 'long');
  CheckTrue(Parse(ConcatBytes(DecodeHex('00'), RepeatByte(1, 20)), LHeader), 'parsed short');
  CheckFalse(LHeader.FixedBit, 'short');
end;

procedure TTestQuicPacketHeader.TestShortHeaderShorterThanItsConnectionIdIsDropped;
var
  LHeader: TQuicPacketHeader;
begin
  // the parser was told 8 byte connection IDs
  CheckTrue(Parse(ConcatBytes(DecodeHex('40'), RepeatByte(1, 8)), LHeader), 'exact');
  CheckEquals(9, LHeader.PnOffset, 'number');
  CheckDropped(ConcatBytes(DecodeHex('40'), RepeatByte(1, 7)));
end;

procedure TTestQuicPacketHeader.TestEmptyDatagramIsDropped;
var
  LData: TBytes;
begin
  LData := nil;
  CheckDropped(LData);
end;

procedure TTestQuicPacketHeader.TestReservedBits;
begin
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError,
    TQuicPacketHeader.CheckReservedBits($C3), 'long');
  CheckEqualsUInt64(TQuicTransportErrorCodes.ProtocolViolation,
    TQuicPacketHeader.CheckReservedBits($C4), 'long 0x04');
  CheckEqualsUInt64(TQuicTransportErrorCodes.ProtocolViolation,
    TQuicPacketHeader.CheckReservedBits($C8), 'long 0x08');
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError,
    TQuicPacketHeader.CheckReservedBits($67), 'short');
  CheckEqualsUInt64(TQuicTransportErrorCodes.ProtocolViolation,
    TQuicPacketHeader.CheckReservedBits($48), 'short 0x08');
  CheckEqualsUInt64(TQuicTransportErrorCodes.ProtocolViolation,
    TQuicPacketHeader.CheckReservedBits($50), 'short 0x10');
end;

procedure TTestQuicPacketHeader.TestStatelessResetShape;
var
  LData: TBytes;
  LOffset: Int32;
begin
  LData := RepeatByte(0, 40);
  CheckFalse(TQuicPacketHeader.TryGetStatelessResetToken(LData, 0, 20, LOffset), '20 bytes');
  CheckTrue(TQuicPacketHeader.TryGetStatelessResetToken(LData, 0, 21, LOffset), '21 bytes');
  CheckEquals(5, LOffset, 'last 16');
  CheckTrue(TQuicPacketHeader.TryGetStatelessResetToken(LData, 2, 30, LOffset), 'offset');
  CheckEquals(16, LOffset, 'from the datagram end');
end;

procedure TTestQuicPacketHeader.CheckBuiltHeader(const AFile, APrefix: string;
  AVersion: UInt32; const ADcid, AScid: TBytes; APacketNumber: UInt64;
  APnLength, APayloadLength: Int32);
var
  LBuffer, LHeader, LEmpty: TBytes;
  LWriter: TQuicWriter;
  LBuilder: TPacketBuilder;
begin
  LHeader := Vector(AFile, APrefix + '_header');
  LBuffer := RepeatByte($EE, 1500);
  LWriter := TQuicWriter.Create(LBuffer, 0, System.Length(LBuffer));
  LEmpty := nil;
  CheckTrue(TPacketBuilder.TryBeginLong(LWriter, AVersion, TQuicPacketType.Initial, SetQuicBit,
    ADcid, AScid, LEmpty, APacketNumber, APnLength, LBuilder), 'header');
  CheckTrue(LWriter.TryWriteZeros(APayloadLength), 'payload');
  CheckTrue(LBuilder.TryFinish(LWriter, TagLength), 'tag');
  CheckEquals(System.Length(LHeader), LBuilder.HeaderLength, 'header length');
  CheckEquals(System.Length(LHeader) - APnLength, LBuilder.PnOffset, 'number offset');
  CheckEqualBytes('header', LHeader, CopySpan(LBuffer, 0, System.Length(LHeader)));
  CheckEquals(System.Length(LHeader) + APayloadLength + TagLength, LWriter.Position, 'end');
end;

procedure TTestQuicPacketHeader.TestBuiltClientHeadersMatchTheSamples;
var
  LEmpty: TBytes;
begin
  LEmpty := nil;
  CheckBuiltHeader(V1File, 'client', TQuicVersions.V1, Vector(V1File, 'dcid'), LEmpty, 2, 4,
    ClientFramesLength);
  CheckBuiltHeader(V2File, 'client', TQuicVersions.V2, Vector(V2File, 'dcid'), LEmpty, 2, 4,
    ClientFramesLength);
end;

procedure TTestQuicPacketHeader.TestBuiltServerHeadersMatchTheSamples;
var
  LEmpty: TBytes;
begin
  LEmpty := nil;
  CheckBuiltHeader(V1File, 'server', TQuicVersions.V1, LEmpty, DecodeHex('f067a5502a4262b5'), 1,
    2, System.Length(Vector(V1File, 'server_frames')));
  CheckBuiltHeader(V2File, 'server', TQuicVersions.V2, LEmpty, DecodeHex('f067a5502a4262b5'), 1,
    2, System.Length(Vector(V2File, 'server_frames')));
end;

procedure TTestQuicPacketHeader.TestBuilderDoesNotMoveWhenItDoesNotFit;
var
  LBuffer, LEmpty: TBytes;
  LWriter: TQuicWriter;
  LBuilder: TPacketBuilder;
  LSize: Int32;
begin
  LEmpty := nil;
  LBuffer := RepeatByte(0, 64);
  // 1 + 4 + 1 + 8 + 1 + 0 + 1 (token) + 2 (Length) + 4 (number) = 22
  for LSize := 0 to 21 do
  begin
    LWriter := TQuicWriter.Create(LBuffer, 0, LSize);
    CheckFalse(TPacketBuilder.TryBeginLong(LWriter, TQuicVersions.V1, TQuicPacketType.Initial,
      SetQuicBit, RepeatByte(1, 8), LEmpty, LEmpty, 0, 4, LBuilder), IntToStr(LSize));
    CheckEquals(0, LWriter.Position, 'unmoved');
  end;
  LWriter := TQuicWriter.Create(LBuffer, 0, 22);
  CheckTrue(TPacketBuilder.TryBeginLong(LWriter, TQuicVersions.V1, TQuicPacketType.Initial,
    SetQuicBit, RepeatByte(1, 8), LEmpty, LEmpty, 0, 4, LBuilder), 'exact');
  CheckFalse(LBuilder.TryFinish(LWriter, TagLength), 'no room for the tag');
  CheckEquals(22, LWriter.Position, 'unmoved by the tag');
end;

procedure TTestQuicPacketHeader.TestBuilderWidensTheLengthForALargeBuffer;
var
  LBuffer, LEmpty: TBytes;
  LWriter: TQuicWriter;
  LBuilder: TPacketBuilder;
  LHeader: TQuicPacketHeader;
begin
  LEmpty := nil;
  LBuffer := RepeatByte(0, 20000);
  LWriter := TQuicWriter.Create(LBuffer, 0, System.Length(LBuffer));
  CheckTrue(TPacketBuilder.TryBeginLong(LWriter, TQuicVersions.V1, TQuicPacketType.Handshake,
    SetQuicBit, LEmpty, LEmpty, LEmpty, 7, 1, LBuilder), 'header');
  CheckTrue(LWriter.TryWriteZeros(17000), 'payload');
  CheckTrue(LBuilder.TryFinish(LWriter, TagLength), 'tag');
  CheckEquals(11, LBuilder.PnOffset, 'a four byte Length');
  CheckTrue(TQuicPacketHeader.TryParse(LBuffer, 0, LWriter.Position, 0, LHeader), 'parsed');
  CheckEquals(1 + 17000 + TagLength, LHeader.LengthField, 'Length');
  CheckEquals(LWriter.Position, LHeader.PacketLength, 'whole packet');
end;

procedure TTestQuicPacketHeader.TestBuilderShortHeader;
var
  LBuffer: TBytes;
  LWriter: TQuicWriter;
  LBuilder: TPacketBuilder;
begin
  LBuffer := RepeatByte(0, 64);
  LWriter := TQuicWriter.Create(LBuffer, 0, System.Length(LBuffer));
  CheckTrue(TPacketBuilder.TryBeginShort(LWriter, DecodeHex('01020304'), SetQuicBit, SpinSet,
    KeyPhaseOne, $1234, 2, LBuilder), 'header');
  CheckTrue(LBuilder.TryFinish(LWriter, TagLength), 'tag');
  CheckEqualBytes('header', DecodeHex('65010203041234'), CopySpan(LBuffer, 0, 7));
  CheckEquals(5, LBuilder.PnOffset, 'number');
  CheckEquals(7 + TagLength, LWriter.Position, 'end');
end;

function TTestQuicPacketHeader.LongPacket(const ADcid, AScid: TBytes;
  APayloadLength: Int32): TBytes;
var
  LBuffer, LEmpty: TBytes;
  LWriter: TQuicWriter;
  LBuilder: TPacketBuilder;
begin
  LEmpty := nil;
  LBuffer := RepeatByte(0, 200);
  LWriter := TQuicWriter.Create(LBuffer, 0, System.Length(LBuffer));
  CheckTrue(TPacketBuilder.TryBeginLong(LWriter, TQuicVersions.V1, TQuicPacketType.Handshake,
    SetQuicBit, ADcid, AScid, LEmpty, 0, 1, LBuilder) and
    LWriter.TryWriteZeros(APayloadLength) and LBuilder.TryFinish(LWriter, TagLength), 'built');
  Result := CopySpan(LBuffer, 0, LWriter.Position);
end;

procedure TTestQuicPacketHeader.CheckQuicBitOfALongHeader(AQuicBit: Boolean;
  AFirstByte: Byte);
var
  LBuffer, LEmpty: TBytes;
  LWriter: TQuicWriter;
  LBuilder: TPacketBuilder;
  LHeader: TQuicPacketHeader;
begin
  LEmpty := nil;
  LBuffer := RepeatByte(0, 64);
  LWriter := TQuicWriter.Create(LBuffer, 0, System.Length(LBuffer));
  CheckTrue(TPacketBuilder.TryBeginLong(LWriter, TQuicVersions.V1, TQuicPacketType.Handshake,
    AQuicBit, LEmpty, LEmpty, LEmpty, 0, 1, LBuilder) and LBuilder.TryFinish(LWriter,
    TagLength), 'built');
  CheckEquals(AFirstByte, LBuffer[0], 'first byte');
  CheckTrue(TQuicPacketHeader.TryParse(LBuffer, 0, LWriter.Position, 0, LHeader), 'parsed');
  CheckTrue(LHeader.FixedBit = AQuicBit, 'reported');
  CheckTrue(LHeader.PacketType = TQuicPacketType.Handshake, 'type');
end;

procedure TTestQuicPacketHeader.CheckQuicBitOfAShortHeader(AQuicBit: Boolean;
  AFirstByte: Byte);
var
  LBuffer, LEmpty: TBytes;
  LWriter: TQuicWriter;
  LBuilder: TPacketBuilder;
begin
  LEmpty := nil;
  LBuffer := RepeatByte(0, 64);
  LWriter := TQuicWriter.Create(LBuffer, 0, System.Length(LBuffer));
  CheckTrue(TPacketBuilder.TryBeginShort(LWriter, LEmpty, AQuicBit, SpinSet, KeyPhaseOne, 0, 1,
    LBuilder), 'built');
  CheckEquals(AFirstByte, LBuffer[0], 'first byte');
end;

procedure TTestQuicPacketHeader.TestLongHeaderWithTheQuicBitSet;
begin
  CheckQuicBitOfALongHeader(SetQuicBit, $E0);
end;

procedure TTestQuicPacketHeader.TestLongHeaderWithTheQuicBitCleared;
begin
  CheckQuicBitOfALongHeader(ClearedQuicBit, $A0);
end;

procedure TTestQuicPacketHeader.TestShortHeaderWithTheQuicBitSet;
begin
  CheckQuicBitOfAShortHeader(SetQuicBit, $64);
end;

procedure TTestQuicPacketHeader.TestShortHeaderWithTheQuicBitCleared;
begin
  CheckQuicBitOfAShortHeader(ClearedQuicBit, $24);
end;

procedure TTestQuicPacketHeader.TestCoalescedPacketsAreWalked;
var
  LDcid, LFirst, LSecond, LShort, LDatagram: TBytes;
  LWalk: TCoalescedDatagram;
  LHeader: TQuicPacketHeader;
begin
  LDcid := RepeatByte(5, 8);
  LFirst := LongPacket(LDcid, LDcid, 10);
  LSecond := LongPacket(LDcid, LDcid, 3);
  LShort := ConcatBytes(ConcatBytes(DecodeHex('40'), LDcid), RepeatByte(9, 20));
  LDatagram := ConcatBytes(ConcatBytes(LFirst, LSecond), LShort);
  LWalk := TCoalescedDatagram.Create(LDatagram, 0, System.Length(LDatagram), 8);
  CheckTrue(LWalk.TryNext(LHeader), 'first');
  CheckEquals(0, LHeader.PacketOffset, 'at the start');
  CheckEquals(System.Length(LFirst), LHeader.PacketLength, 'ends at its Length');
  CheckTrue(LWalk.TryNext(LHeader), 'second');
  CheckEquals(System.Length(LFirst), LHeader.PacketOffset, 'follows');
  CheckTrue(LWalk.TryNext(LHeader), 'short');
  CheckTrue(LHeader.PacketType = TQuicPacketType.OneRtt, '1-RTT');
  CheckEquals(System.Length(LShort), LHeader.PacketLength, 'to the end');
  CheckFalse(LWalk.TryNext(LHeader), 'done');
end;

procedure TTestQuicPacketHeader.TestPacketForAnotherConnectionIdIsSkipped;
var
  LDcid, LOther, LDatagram: TBytes;
  LWalk: TCoalescedDatagram;
  LHeader: TQuicPacketHeader;
begin
  LDcid := RepeatByte(5, 8);
  LOther := RepeatByte(6, 8);
  LDatagram := ConcatBytes(ConcatBytes(LongPacket(LDcid, LDcid, 4), LongPacket(LOther, LDcid, 4)),
    LongPacket(LDcid, LDcid, 5));
  LWalk := TCoalescedDatagram.Create(LDatagram, 0, System.Length(LDatagram), 8);
  CheckTrue(LWalk.TryNext(LHeader), 'first');
  CheckTrue(LWalk.TryNext(LHeader), 'third');
  CheckEquals(2 * System.Length(LongPacket(LDcid, LDcid, 4)), LHeader.PacketOffset,
    'the middle one is skipped');
  CheckFalse(LWalk.TryNext(LHeader), 'done');
end;

procedure TTestQuicPacketHeader.TestMalformedPacketEndsTheWalk;
var
  LDcid, LDatagram: TBytes;
  LWalk: TCoalescedDatagram;
  LHeader: TQuicPacketHeader;
begin
  LDcid := RepeatByte(5, 8);
  // a long header cut short, then a well formed packet that cannot be reached
  LDatagram := ConcatBytes(LongPacket(LDcid, LDcid, 4),
    ConcatBytes(DecodeHex('e000000001ff'), LongPacket(LDcid, LDcid, 4)));
  LWalk := TCoalescedDatagram.Create(LDatagram, 0, System.Length(LDatagram), 8);
  CheckTrue(LWalk.TryNext(LHeader), 'first');
  CheckFalse(LWalk.TryNext(LHeader), 'walk ends');
  CheckFalse(LWalk.TryNext(LHeader), 'stays ended');
end;

procedure TTestQuicPacketHeader.TestVersionNegotiationRoundTrip;
var
  LBuffer, LData, LDcid, LScid: TBytes;
  LWriter: TQuicWriter;
  LPacket: TQuicVersionNegotiationPacket;
  LHeader: TQuicPacketHeader;
  LVersions: TArray<UInt32>;
begin
  LDcid := RepeatByte(1, 255);
  LScid := DecodeHex('0102');
  LVersions := TArray<UInt32>.Create(TQuicVersions.V1, TQuicVersions.V2);
  LBuffer := RepeatByte($EE, 600);
  LWriter := TQuicWriter.Create(LBuffer, 0, System.Length(LBuffer));
  CheckTrue(TQuicVersionNegotiationPacket.TryWrite(LWriter, $15, LDcid, LScid, LVersions),
    'write');
  LData := CopySpan(LBuffer, 0, LWriter.Position);
  CheckEquals($D5, LData[0], 'first byte');
  CheckTrue(Parse(LData, LHeader), 'header');
  CheckTrue(LHeader.PacketType = TQuicPacketType.VersionNegotiation, 'recognised');
  CheckTrue(TQuicVersionNegotiationPacket.TryParse(LData, 0, System.Length(LData), LPacket),
    'parse');
  CheckEqualBytes('DCID', LDcid, CopySpan(LData, LPacket.DcidOffset, LPacket.DcidLength));
  CheckEqualBytes('SCID', LScid, CopySpan(LData, LPacket.ScidOffset, LPacket.ScidLength));
  CheckEquals(2, LPacket.VersionCount, 'versions');
  CheckEquals(Int64(TQuicVersions.V1), Int64(LPacket.Versions[0]), 'first');
  CheckEquals(Int64(TQuicVersions.V2), Int64(LPacket.Versions[1]), 'second');

  LWriter := TQuicWriter.Create(LBuffer, 0, System.Length(LData) - 1);
  CheckFalse(TQuicVersionNegotiationPacket.TryWrite(LWriter, 0, LDcid, LScid, LVersions),
    'one byte short');
  CheckEquals(0, LWriter.Position, 'unmoved');
end;

procedure TTestQuicPacketHeader.TestVersionIndexOutsideTheListIsRefused;
var
  LData: TBytes;
  LPacket: TQuicVersionNegotiationPacket;
  LI, LIndex: Int32;
  LRaised: Boolean;
begin
  LData := DecodeHex('80 00000000 00 00 00000001');
  CheckTrue(TQuicVersionNegotiationPacket.TryParse(LData, 0, System.Length(LData), LPacket),
    'one version');
  CheckEquals(1, LPacket.VersionCount, 'count');
  for LI := 0 to 1 do
  begin
    if LI = 0 then
      LIndex := -1
    else
      LIndex := LPacket.VersionCount;
    LRaised := False;
    try
      LPacket.Versions[LIndex];
    except
      on EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, Format('index %d', [LIndex]));
  end;
end;

procedure TTestQuicPacketHeader.TestVersionNegotiationWithoutVersionsIsIgnored;
var
  LData: TBytes;
  LPacket: TQuicVersionNegotiationPacket;
begin
  LData := DecodeHex('80000000000101 0102');
  CheckFalse(TQuicVersionNegotiationPacket.TryParse(LData, 0, System.Length(LData), LPacket),
    'empty list');
end;

procedure TTestQuicPacketHeader.TestVersionNegotiationWithATruncatedVersionIsIgnored;
var
  LData: TBytes;
  LPacket: TQuicVersionNegotiationPacket;
begin
  LData := DecodeHex('800000000000000000000100');
  CheckFalse(TQuicVersionNegotiationPacket.TryParse(LData, 0, System.Length(LData), LPacket),
    'five bytes of versions');
  CheckTrue(TQuicVersionNegotiationPacket.TryParse(LData, 0, System.Length(LData) - 1, LPacket),
    'four');
end;

procedure TTestQuicPacketHeader.TestLongHeaderThatIsNotVersionNegotiationIsRefused;
var
  LData: TBytes;
  LPacket: TQuicVersionNegotiationPacket;
begin
  LData := DecodeHex('c000000001000000000001');
  CheckFalse(TQuicVersionNegotiationPacket.TryParse(LData, 0, System.Length(LData), LPacket),
    'version 1');
  LData := DecodeHex('4000000000000000000001');
  CheckFalse(TQuicVersionNegotiationPacket.TryParse(LData, 0, System.Length(LData), LPacket),
    'short header');
end;

procedure TTestQuicPacketHeader.TestRetrySamplesParse;
var
  LFile: string;
  LData: TBytes;
  LPacket: TQuicRetryPacket;
  LI: Int32;
begin
  for LI := 0 to 1 do
  begin
    if LI = 0 then
      LFile := V1File
    else
      LFile := V2File;
    LData := Vector(LFile, 'retry_packet');
    CheckTrue(TQuicRetryPacket.TryParse(LData, 0, System.Length(LData), LPacket), 'parsed');
    CheckEquals(0, LPacket.DcidLength, 'DCID');
    CheckEqualBytes('SCID', DecodeHex('f067a5502a4262b5'),
      CopySpan(LData, LPacket.ScidOffset, LPacket.ScidLength));
    CheckEqualBytes('token', DecodeHex('746f6b656e'),
      CopySpan(LData, LPacket.TokenOffset, LPacket.TokenLength));
    CheckEquals(System.Length(LData) - TagLength, LPacket.TagOffset, 'tag');
  end;
end;

procedure TTestQuicPacketHeader.TestRetryRoundTripVerifies;
var
  LBuffer, LData, LOriginal, LTag: TBytes;
  LWriter: TQuicWriter;
  LPacket: TQuicRetryPacket;
  LProvider: IQuicCryptoProvider;
begin
  LProvider := TSupportQuicCrypto.Provider;
  LOriginal := RepeatByte(3, 8);
  LBuffer := RepeatByte(0, 200);
  LWriter := TQuicWriter.Create(LBuffer, 0, System.Length(LBuffer));
  CheckTrue(TQuicRetryPacket.TryWriteWithoutTag(LWriter, TQuicVersions.V2, $0A,
    RepeatByte(1, 4), RepeatByte(2, 8), RepeatByte(9, 20)), 'write');
  LData := CopySpan(LBuffer, 0, LWriter.Position);
  CheckEquals($CA, LData[0], 'Retry bits of version 2');
  LTag := TRetryIntegrity.ComputeTag(LProvider, TQuicVersions.V2, LOriginal, LData);
  LData := ConcatBytes(LData, LTag);
  CheckTrue(TQuicRetryPacket.TryParse(LData, 0, System.Length(LData), LPacket), 'parse');
  CheckEquals(20, LPacket.TokenLength, 'token');
  CheckEquals(Int64(TQuicVersions.V2), Int64(LPacket.Version), 'version');
  CheckTrue(TRetryIntegrity.Verify(LProvider, LPacket.Version, LOriginal, LData), 'verifies');
end;

procedure TTestQuicPacketHeader.TestRetryWithoutATokenIsDropped;
var
  LData: TBytes;
  LPacket: TQuicRetryPacket;
begin
  LData := ConcatBytes(DecodeHex('f00000000100 00'), RepeatByte(7, TagLength));
  CheckFalse(TQuicRetryPacket.TryParse(LData, 0, System.Length(LData), LPacket), 'empty token');
  LData := ConcatBytes(DecodeHex('f00000000100 00'), RepeatByte(7, TagLength + 1));
  CheckTrue(TQuicRetryPacket.TryParse(LData, 0, System.Length(LData), LPacket), 'one byte');
  CheckFalse(TQuicRetryPacket.TryParse(LData, 0, 10, LPacket), 'shorter than a tag');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicPacketHeader);
{$ELSE}
  RegisterTest(TTestQuicPacketHeader.Suite);
{$ENDIF FPC}

end.
