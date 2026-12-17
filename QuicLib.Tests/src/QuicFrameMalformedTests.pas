{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicFrameMalformedTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

uses
  QlpQuicCommonTypes,
  SysUtils,
  Classes,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicExceptions,
  QlpQuicTransportErrorCodes,
  QlpQuicPacketHeader,
  QlpQuicFrame,
  QlpQuicFrameReader,
  QuicLibTestBase;

type
  /// <summary>Truncated, malformed and misplaced frames, with the code each gets.</summary>
  TTestQuicFrameMalformed = class(TQuicLibTestCaseBase)
  strict private
    function Outcome(const AData: TBytes; AType: TQuicPacketType): UInt64;
    procedure CheckError(const AHex: string; AExpected: UInt64);
    procedure CheckFrameEncodingError(const AHex: string);
    procedure CheckAccepted(const AHex: string);
    procedure CheckPermitted(AType: TQuicPacketType; ALetter: Char);
  published
    procedure TestEmptyPayloadIsAProtocolViolation;
    procedure TestUnknownTypeIsRefused;
    procedure TestTruncatedTypeIsRefused;
    procedure TestNonMinimalTypeIsAccepted;
    procedure TestEveryTruncationIsRefused;
    procedure TestInitialPermissions;
    procedure TestHandshakePermissions;
    procedure TestZeroRttPermissions;
    procedure TestOneRttPermissions;
    procedure TestErrorStopsTheWalk;
    procedure TestEmptyNewTokenIsRefused;
    procedure TestFirstAckRangeBelowZeroIsRefused;
    procedure TestAckGapBelowZeroIsRefused;
    procedure TestAckRangeBelowZeroIsRefused;
    procedure TestAckRangeCountBeyondThePacketIsRefused;
    procedure TestTruncatedEcnCountsAreRefused;
    procedure TestTooManyStreamsAreRefused;
    procedure TestConnectionIdLengthZeroIsRefused;
    procedure TestConnectionIdLongerThanTwentyIsRefused;
    procedure TestRetirePriorToAboveSequenceIsRefused;
    procedure TestRetryPacketTypeCarriesNoFrames;
  end;

implementation

const
  CaseFile = 'Frames/RoundTrip.txt';
  ResetToken = '000102030405060708090a0b0c0d0e0f';

{ TTestQuicFrameMalformed }

function TTestQuicFrameMalformed.Outcome(const AData: TBytes; AType: TQuicPacketType): UInt64;
var
  LReader: TQuicFrameReader;
  LFrame: TQuicFrame;
begin
  LReader := TQuicFrameReader.Create(AData, 0, System.Length(AData), AType);
  while LReader.TryNext(LFrame, Result) do
    ;
end;

procedure TTestQuicFrameMalformed.CheckError(const AHex: string; AExpected: UInt64);
begin
  CheckEqualsUInt64(AExpected, Outcome(DecodeHex(AHex), TQuicPacketType.OneRtt), AHex);
end;

procedure TTestQuicFrameMalformed.CheckFrameEncodingError(const AHex: string);
begin
  CheckError(AHex, TQuicTransportErrorCodes.FrameEncodingError);
end;

procedure TTestQuicFrameMalformed.CheckAccepted(const AHex: string);
begin
  CheckError(AHex, TQuicTransportErrorCodes.NoError);
end;

procedure TTestQuicFrameMalformed.TestEmptyPayloadIsAProtocolViolation;
var
  LData: TBytes;
begin
  LData := nil;
  CheckEqualsUInt64(TQuicTransportErrorCodes.ProtocolViolation,
    Outcome(LData, TQuicPacketType.OneRtt), 'no frames');
end;

procedure TTestQuicFrameMalformed.TestUnknownTypeIsRefused;
begin
  CheckFrameEncodingError('1f');
  CheckFrameEncodingError('2f');
  CheckFrameEncodingError('32');
  CheckFrameEncodingError('4040');
  CheckFrameEncodingError('ffffffffffffffff');
end;

procedure TTestQuicFrameMalformed.TestTruncatedTypeIsRefused;
begin
  CheckFrameEncodingError('40');
  CheckFrameEncodingError('c0000000');
end;

procedure TTestQuicFrameMalformed.TestNonMinimalTypeIsAccepted;
begin
  CheckAccepted('4001');
  CheckAccepted('4000');
  CheckAccepted('80000002050000 00');
  CheckAccepted('400804aa');
end;

procedure TTestQuicFrameMalformed.TestEveryTruncationIsRefused;
var
  LLines: TStringList;
  LI, LLength, LChecked: Int32;
  LLine, LName: string;
  LData: TBytes;
  LExpected: UInt64;
begin
  LLines := LoadCaseLines(CaseFile);
  try
    LChecked := 0;
    for LI := 0 to LLines.Count - 1 do
    begin
      LLine := LLines[LI];
      LName := TakeColumn(LLine);
      TakeColumn(LLine);
      LData := DecodeHex(TakeColumn(LLine));
      // a frame without a Length field ends where the packet ends, so a cut one still parses
      if (LData[0] in [$08, $09, $0C, $0D, $30]) or (LData[0] = $00) then
        Continue;
      for LLength := 1 to System.Length(LData) - 1 do
      begin
        LExpected := TQuicTransportErrorCodes.FrameEncodingError;
        CheckEqualsUInt64(LExpected, Outcome(CopySpan(LData, 0, LLength), TQuicPacketType.OneRtt),
          Format('%s cut to %d', [LName, LLength]));
        Inc(LChecked);
      end;
    end;
    CheckTrue(LChecked > 100, 'truncations checked');
  finally
    LLines.Free;
  end;
end;

procedure TTestQuicFrameMalformed.CheckPermitted(AType: TQuicPacketType; ALetter: Char);
var
  LLines: TStringList;
  LI: Int32;
  LLine, LName, LPackets: string;
  LData: TBytes;
  LExpected: UInt64;
begin
  LLines := LoadCaseLines(CaseFile);
  try
    for LI := 0 to LLines.Count - 1 do
    begin
      LLine := LLines[LI];
      LName := TakeColumn(LLine);
      LPackets := TakeColumn(LLine);
      LData := DecodeHex(TakeColumn(LLine));
      if Pos(ALetter, LPackets) > 0 then
        LExpected := TQuicTransportErrorCodes.NoError
      else
        LExpected := TQuicTransportErrorCodes.ProtocolViolation;
      CheckEqualsUInt64(LExpected, Outcome(LData, AType), LName);
    end;
  finally
    LLines.Free;
  end;
end;

procedure TTestQuicFrameMalformed.TestInitialPermissions;
begin
  CheckPermitted(TQuicPacketType.Initial, 'I');
end;

procedure TTestQuicFrameMalformed.TestHandshakePermissions;
begin
  CheckPermitted(TQuicPacketType.Handshake, 'H');
end;

procedure TTestQuicFrameMalformed.TestZeroRttPermissions;
begin
  CheckPermitted(TQuicPacketType.ZeroRtt, '0');
end;

procedure TTestQuicFrameMalformed.TestOneRttPermissions;
begin
  CheckPermitted(TQuicPacketType.OneRtt, '1');
end;

procedure TTestQuicFrameMalformed.TestErrorStopsTheWalk;
var
  LData: TBytes;
  LReader: TQuicFrameReader;
  LFrame: TQuicFrame;
  LError: UInt64;
begin
  LData := DecodeHex('011f01');
  LReader := TQuicFrameReader.Create(LData, 0, System.Length(LData), TQuicPacketType.OneRtt);
  CheckTrue(LReader.TryNext(LFrame, LError), 'ping');
  CheckFalse(LReader.TryNext(LFrame, LError), 'unknown');
  CheckEqualsUInt64(UInt64($1F), LFrame.FrameType, 'the type is reported');
  CheckFalse(LReader.TryNext(LFrame, LError), 'stays stopped');
  CheckEqualsUInt64(TQuicTransportErrorCodes.FrameEncodingError, LError, 'same error');
end;

procedure TTestQuicFrameMalformed.TestEmptyNewTokenIsRefused;
begin
  CheckFrameEncodingError('0700');
end;

procedure TTestQuicFrameMalformed.TestFirstAckRangeBelowZeroIsRefused;
begin
  CheckAccepted('0205000005');
  CheckFrameEncodingError('0205000006');
end;

procedure TTestQuicFrameMalformed.TestAckGapBelowZeroIsRefused;
begin
  // after the range 5-5 the largest gap that keeps a number is 3
  CheckAccepted('02050001000300');
  CheckFrameEncodingError('02050001000400');
end;

procedure TTestQuicFrameMalformed.TestAckRangeBelowZeroIsRefused;
begin
  CheckFrameEncodingError('02050001000301');
end;

procedure TTestQuicFrameMalformed.TestAckRangeCountBeyondThePacketIsRefused;
begin
  CheckFrameEncodingError('02050001 00');
  CheckFrameEncodingError('0205 00bfffffff 00');
  CheckFrameEncodingError('020500ffffffffffffffff00');
end;

procedure TTestQuicFrameMalformed.TestTruncatedEcnCountsAreRefused;
begin
  CheckFrameEncodingError('030a0000000102');
end;

procedure TTestQuicFrameMalformed.TestTooManyStreamsAreRefused;
begin
  CheckAccepted('12d000000000000000');
  CheckAccepted('13d000000000000000');
  CheckFrameEncodingError('12d000000000000001');
  CheckFrameEncodingError('13d000000000000001');
  CheckAccepted('16d000000000000000');
  CheckFrameEncodingError('16d000000000000001');
  CheckFrameEncodingError('17ffffffffffffffff');
end;

procedure TTestQuicFrameMalformed.TestConnectionIdLengthZeroIsRefused;
begin
  CheckFrameEncodingError('18010000' + ResetToken);
end;

procedure TTestQuicFrameMalformed.TestConnectionIdLongerThanTwentyIsRefused;
begin
  CheckAccepted('18010014' + EncodeHex(RepeatByte(7, 20)) + ResetToken);
  CheckFrameEncodingError('18010015' + EncodeHex(RepeatByte(7, 21)) + ResetToken);
end;

procedure TTestQuicFrameMalformed.TestRetirePriorToAboveSequenceIsRefused;
begin
  CheckAccepted('180202080102030405060708' + ResetToken);
  CheckFrameEncodingError('180203080102030405060708' + ResetToken);
end;

procedure TTestQuicFrameMalformed.TestRetryPacketTypeCarriesNoFrames;
var
  LData: TBytes;
begin
  LData := DecodeHex('01');
  try
    TQuicFrameReader.Create(LData, 0, 1, TQuicPacketType.Retry);
    Fail('expected EQuicArgumentException');
  except
    on EQuicArgumentException do
      CheckTrue(True);
  end;
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicFrameMalformed);
{$ELSE}
  RegisterTest(TTestQuicFrameMalformed.Suite);
{$ENDIF FPC}

end.
