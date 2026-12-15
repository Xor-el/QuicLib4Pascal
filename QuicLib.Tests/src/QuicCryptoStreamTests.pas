{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicCryptoStreamTests;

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
  QlpQuicTransportErrorCodes,
  QlpQuicTlsTypes,
  QlpCryptoStreams,
  QuicLibTestBase;

type
  /// <summary>CRYPTO reassembly per level, its buffer limit and the PROTOCOL_VIOLATION checks of
  /// RFC 9001 4.1.3.</summary>
  TTestQuicCryptoStreams = class(TQuicLibTestCaseBase)
  strict private
  var
    FStreams: TCryptoStreams;
    // the stream's content: the byte at each offset
    function Content(AOffset, ALength: Int32): TBytes;
    function Receive(ALevel, AReadLevel: TQuicEncryptionLevel; AOffset, ALength: Int32): UInt64;
    procedure CheckAccepted(AOffset, ALength: Int32);
    procedure CheckRun(ALevel: TQuicEncryptionLevel; AOffset, ALength: Int32;
      const AName: string);
    procedure CheckNothingToTake(ALevel: TQuicEncryptionLevel; const AName: string);
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestInOrderDataIsHandedOutAsItArrives;
    procedure TestDataBeyondAGapIsHeldUntilTheGapFills;
    procedure TestRetransmissionsAddNothing;
    procedure TestOverlappingDataIsTrimmed;
    procedure TestFrameCoveringHeldDataLeavesNothingHeld;
    procedure TestFramePartlyCoveringHeldData;
    procedure TestManyPiecesInReverseOrder;
    procedure TestHeldDataSurvivesManyBufferLengths;
    procedure TestBufferLimitAtTheBoundary;
    procedure TestOneByteBeyondTheLimitIsRefused;
    procedure TestLimitBelowTheMinimumIsRefused;
    procedure TestLimitAboveTheMaximumIsRefused;
    procedure TestInOrderDataIsNotLimited;
    procedure TestDataAboveTheReadLevelIsBounded;
    procedure TestNewDataAtAnEarlierLevelIsAViolation;
    procedure TestRetransmissionAtAnEarlierLevelIsAccepted;
    procedure TestHeldDataAtALevelChangeIsAViolation;
    procedure TestUntakenDataAtALevelChangeIsAViolation;
    procedure TestInitialDataHeldAtTheApplicationSecretIsAViolation;
    procedure TestCompleteLevelsChangeCleanly;
    procedure TestEarlyDataSecretEndsNoLevel;
    procedure TestCryptoInZeroRttIsAViolation;
  end;

implementation

{ TTestQuicCryptoStreams }

procedure TTestQuicCryptoStreams.SetUp;
begin
  inherited SetUp;
  FStreams := TCryptoStreams.Create(TCryptoStreams.MinBufferLimit);
end;

procedure TTestQuicCryptoStreams.TearDown;
begin
  FreeAndNil(FStreams);
  inherited TearDown;
end;

function TTestQuicCryptoStreams.Content(AOffset, ALength: Int32): TBytes;
var
  LI: Int32;
begin
  Result := nil;
  SetLength(Result, ALength);
  for LI := 0 to ALength - 1 do
    Result[LI] := Byte((AOffset + LI) * 7 + (AOffset + LI) div 251);
end;

function TTestQuicCryptoStreams.Receive(ALevel, AReadLevel: TQuicEncryptionLevel;
  AOffset, ALength: Int32): UInt64;
var
  LData: TBytes;
begin
  // a frame's data lies inside a packet
  LData := ConcatBytes(RepeatByte($EE, 3), Content(AOffset, ALength));
  Result := FStreams.Receive(ALevel, AReadLevel, UInt64(AOffset), LData, 3, ALength);
end;

procedure TTestQuicCryptoStreams.CheckAccepted(AOffset, ALength: Int32);
begin
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Receive(TQuicEncryptionLevel.Initial,
    TQuicEncryptionLevel.Initial, AOffset, ALength), Format('offset %d', [AOffset]));
end;

procedure TTestQuicCryptoStreams.CheckRun(ALevel: TQuicEncryptionLevel;
  AOffset, ALength: Int32; const AName: string);
var
  LRun: TBytes;
begin
  CheckTrue(FStreams.TryTake(ALevel, LRun), AName);
  CheckEqualBytes(AName, Content(AOffset, ALength), LRun);
end;

procedure TTestQuicCryptoStreams.CheckNothingToTake(ALevel: TQuicEncryptionLevel;
  const AName: string);
var
  LRun: TBytes;
begin
  CheckFalse(FStreams.TryTake(ALevel, LRun), AName);
end;

procedure TTestQuicCryptoStreams.TestInOrderDataIsHandedOutAsItArrives;
begin
  CheckNothingToTake(TQuicEncryptionLevel.Initial, 'empty');
  CheckAccepted(0, 10);
  CheckRun(TQuicEncryptionLevel.Initial, 0, 10, 'first');
  CheckAccepted(10, 5);
  CheckRun(TQuicEncryptionLevel.Initial, 10, 5, 'second');
  CheckNothingToTake(TQuicEncryptionLevel.Initial, 'taken');
end;

procedure TTestQuicCryptoStreams.TestDataBeyondAGapIsHeldUntilTheGapFills;
begin
  CheckAccepted(10, 10);
  CheckNothingToTake(TQuicEncryptionLevel.Initial, 'held');
  CheckAccepted(0, 10);
  CheckRun(TQuicEncryptionLevel.Initial, 0, 20, 'joined');
end;

procedure TTestQuicCryptoStreams.TestRetransmissionsAddNothing;
begin
  CheckAccepted(0, 10);
  CheckRun(TQuicEncryptionLevel.Initial, 0, 10, 'first');
  CheckAccepted(0, 10);
  CheckAccepted(3, 4);
  CheckNothingToTake(TQuicEncryptionLevel.Initial, 'nothing new');
end;

procedure TTestQuicCryptoStreams.TestOverlappingDataIsTrimmed;
begin
  CheckAccepted(0, 10);
  CheckAccepted(5, 10);
  CheckRun(TQuicEncryptionLevel.Initial, 0, 15, 'once each');
end;

procedure TTestQuicCryptoStreams.TestFrameCoveringHeldDataLeavesNothingHeld;
begin
  CheckAccepted(10, 10);
  CheckAccepted(0, 30);
  CheckRun(TQuicEncryptionLevel.Initial, 0, 30, 'covered');
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError,
    FStreams.CheckReadSecret(TQuicEncryptionLevel.Handshake), 'nothing held');
end;

procedure TTestQuicCryptoStreams.TestFramePartlyCoveringHeldData;
begin
  CheckAccepted(10, 10);
  CheckAccepted(0, 15);
  CheckRun(TQuicEncryptionLevel.Initial, 0, 20, 'the rest of the held data');
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError,
    FStreams.CheckReadSecret(TQuicEncryptionLevel.Handshake), 'nothing held');
end;

procedure TTestQuicCryptoStreams.TestManyPiecesInReverseOrder;
var
  LI: Int32;
begin
  for LI := 63 downto 1 do
    CheckAccepted(LI * 64, 64);
  CheckNothingToTake(TQuicEncryptionLevel.Initial, 'held');
  CheckAccepted(0, 64);
  CheckRun(TQuicEncryptionLevel.Initial, 0, 4096, 'all');
end;

procedure TTestQuicCryptoStreams.TestHeldDataSurvivesManyBufferLengths;
var
  LI, LAt: Int32;
begin
  LAt := 0;
  for LI := 1 to 20 do
  begin
    CheckAccepted(LAt + 100, 900);
    CheckAccepted(LAt, 100);
    CheckRun(TQuicEncryptionLevel.Initial, LAt, 1000, Format('round %d', [LI]));
    Inc(LAt, 1000);
  end;
end;

procedure TTestQuicCryptoStreams.TestBufferLimitAtTheBoundary;
begin
  // the data ends exactly the limit past the contiguous data
  CheckAccepted(1, TCryptoStreams.MinBufferLimit - 1);
  CheckAccepted(0, 1);
  CheckRun(TQuicEncryptionLevel.Initial, 0, TCryptoStreams.MinBufferLimit, 'all held');
end;

procedure TTestQuicCryptoStreams.TestOneByteBeyondTheLimitIsRefused;
begin
  CheckEqualsUInt64(TQuicTransportErrorCodes.CryptoBufferExceeded,
    Receive(TQuicEncryptionLevel.Initial, TQuicEncryptionLevel.Initial,
    TCryptoStreams.MinBufferLimit, 1), 'beyond');
end;

procedure TTestQuicCryptoStreams.TestLimitBelowTheMinimumIsRefused;
var
  LRaised: Boolean;
begin
  CheckEquals(4096, TCryptoStreams.MinBufferLimit, 'the least of RFC 9000 7.5');
  LRaised := False;
  try
    TCryptoStreams.Create(TCryptoStreams.MinBufferLimit - 1);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'refused');
end;

procedure TTestQuicCryptoStreams.TestLimitAboveTheMaximumIsRefused;
var
  LRaised: Boolean;
begin
  CheckEquals(1048576, TCryptoStreams.MaxBufferLimit, 'the most buffered per level');
  LRaised := False;
  try
    TCryptoStreams.Create(TCryptoStreams.MaxBufferLimit + 1);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'refused');
end;

procedure TTestQuicCryptoStreams.TestInOrderDataIsNotLimited;
begin
  CheckAccepted(0, 3 * TCryptoStreams.MinBufferLimit);
  CheckRun(TQuicEncryptionLevel.Initial, 0, 3 * TCryptoStreams.MinBufferLimit, 'all');
end;

procedure TTestQuicCryptoStreams.TestDataAboveTheReadLevelIsBounded;
begin
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Receive(TQuicEncryptionLevel.Handshake,
    TQuicEncryptionLevel.Initial, 0, TCryptoStreams.MinBufferLimit), 'up to the limit');
  CheckEqualsUInt64(TQuicTransportErrorCodes.CryptoBufferExceeded,
    Receive(TQuicEncryptionLevel.Handshake, TQuicEncryptionLevel.Initial,
    TCryptoStreams.MinBufferLimit, 1), 'beyond');
end;

procedure TTestQuicCryptoStreams.TestNewDataAtAnEarlierLevelIsAViolation;
begin
  CheckAccepted(0, 10);
  CheckRun(TQuicEncryptionLevel.Initial, 0, 10, 'first');
  CheckEqualsUInt64(TQuicTransportErrorCodes.ProtocolViolation,
    Receive(TQuicEncryptionLevel.Initial, TQuicEncryptionLevel.Handshake, 9, 2),
    'one byte past the end');
end;

procedure TTestQuicCryptoStreams.TestRetransmissionAtAnEarlierLevelIsAccepted;
begin
  CheckAccepted(0, 10);
  CheckRun(TQuicEncryptionLevel.Initial, 0, 10, 'first');
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError,
    Receive(TQuicEncryptionLevel.Initial, TQuicEncryptionLevel.Handshake, 2, 8),
    'up to the end');
  CheckNothingToTake(TQuicEncryptionLevel.Initial, 'nothing new');
end;

procedure TTestQuicCryptoStreams.TestHeldDataAtALevelChangeIsAViolation;
begin
  CheckAccepted(0, 10);
  CheckRun(TQuicEncryptionLevel.Initial, 0, 10, 'first');
  CheckAccepted(20, 1);
  CheckEqualsUInt64(TQuicTransportErrorCodes.ProtocolViolation,
    FStreams.CheckReadSecret(TQuicEncryptionLevel.Handshake), 'held');
end;

procedure TTestQuicCryptoStreams.TestUntakenDataAtALevelChangeIsAViolation;
begin
  CheckAccepted(0, 10);
  CheckEqualsUInt64(TQuicTransportErrorCodes.ProtocolViolation,
    FStreams.CheckReadSecret(TQuicEncryptionLevel.Handshake), 'never fed to TLS');
end;

procedure TTestQuicCryptoStreams.TestInitialDataHeldAtTheApplicationSecretIsAViolation;
begin
  CheckAccepted(5, 1);
  CheckEqualsUInt64(TQuicTransportErrorCodes.ProtocolViolation,
    FStreams.CheckReadSecret(TQuicEncryptionLevel.Application), 'two levels below');
end;

procedure TTestQuicCryptoStreams.TestCompleteLevelsChangeCleanly;
begin
  CheckAccepted(0, 10);
  CheckRun(TQuicEncryptionLevel.Initial, 0, 10, 'first');
  // data held at the level whose secret appears is that level's own
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError, Receive(TQuicEncryptionLevel.Handshake,
    TQuicEncryptionLevel.Initial, 5, 1), 'a later level');
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError,
    FStreams.CheckReadSecret(TQuicEncryptionLevel.Handshake), 'clean');
end;

procedure TTestQuicCryptoStreams.TestEarlyDataSecretEndsNoLevel;
begin
  CheckAccepted(5, 1);
  CheckEqualsUInt64(TQuicTransportErrorCodes.NoError,
    FStreams.CheckReadSecret(TQuicEncryptionLevel.EarlyData), 'no CRYPTO level');
end;

procedure TTestQuicCryptoStreams.TestCryptoInZeroRttIsAViolation;
begin
  CheckEqualsUInt64(TQuicTransportErrorCodes.ProtocolViolation,
    Receive(TQuicEncryptionLevel.EarlyData, TQuicEncryptionLevel.Initial, 0, 1), '0-RTT');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicCryptoStreams);
{$ELSE}
  RegisterTest(TTestQuicCryptoStreams.Suite);
{$ENDIF FPC}

end.
