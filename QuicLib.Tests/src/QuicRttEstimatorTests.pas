{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicRttEstimatorTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

uses
  QlpQuicCongestionTypes,
  SysUtils,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicExceptions,
  QlpRecoveryTypes,
  QlpRttEstimator,
  QuicLibTestBase;

type
  /// <summary>The round-trip time estimator against the formulas of RFC 9002 5, in
  /// microseconds.</summary>
  TTestQuicRttEstimator = class(TQuicLibTestCaseBase)
  strict private
  var
    FRtt: TRttEstimator;
    procedure TakeFirstSample;
    procedure CheckEstimate(ASmoothed, AVariance: UInt64; const AName: string);
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestBeforeASample;
    procedure TestFirstSampleReplacesTheInitialValues;
    procedure TestSecondSampleIsWeighted;
    procedure TestAckDelayIsSubtracted;
    procedure TestAckDelayIsLimitedOnceConfirmed;
    procedure TestAckDelayIsNotLimitedBeforeConfirmation;
    procedure TestAckDelayDoesNotGoBelowMinimum;
    procedure TestMinimumIgnoresAckDelay;
    procedure TestProbeTimeoutKeepsTheGranularity;
    procedure TestPersistentCongestionRestartsTheMinimum;
    procedure TestHugeTimesStayInRange;
    procedure TestZeroInitialRttIsRefused;
    procedure TestSnapshot;
    procedure TestRestoreBringsBackAllButTheMaxAckDelay;
  end;

implementation

{ TTestQuicRttEstimator }

procedure TTestQuicRttEstimator.SetUp;
begin
  inherited SetUp;
  FRtt := TRttEstimator.Create(333000);
end;

procedure TTestQuicRttEstimator.TearDown;
begin
  FreeAndNil(FRtt);
  inherited TearDown;
end;

procedure TTestQuicRttEstimator.TakeFirstSample;
begin
  FRtt.Update(1000, 100000, 0, False);
end;

procedure TTestQuicRttEstimator.CheckEstimate(ASmoothed, AVariance: UInt64;
  const AName: string);
begin
  CheckEqualsUInt64(ASmoothed, FRtt.Smoothed, AName + ': smoothed');
  CheckEqualsUInt64(AVariance, FRtt.Variance, AName + ': variance');
end;

procedure TTestQuicRttEstimator.TestBeforeASample;
begin
  CheckFalse(FRtt.HasSample, 'no sample');
  CheckFalse(FRtt.Snapshot.HasSample, 'the snapshot says so');
  CheckEstimate(333000, 166500, 'initial');
  // smoothed + 4 * rttvar: the 1 s probe timeout of RFC 9002 6.2.2
  CheckEqualsUInt64(999000, FRtt.PtoBase, 'probe timeout');
  CheckEqualsUInt64(25000, FRtt.MaxAckDelay, 'max_ack_delay until known');
end;

procedure TTestQuicRttEstimator.TestFirstSampleReplacesTheInitialValues;
begin
  TakeFirstSample;
  CheckTrue(FRtt.HasSample, 'sampled');
  CheckTrue(FRtt.Snapshot.HasSample, 'the snapshot says so');
  CheckEqualsUInt64(1000, FRtt.FirstSampleAt, 'when');
  CheckEqualsUInt64(100000, FRtt.Latest, 'latest');
  CheckEqualsUInt64(100000, FRtt.Min, 'min');
  CheckEstimate(100000, 50000, 'first');
end;

procedure TTestQuicRttEstimator.TestSecondSampleIsWeighted;
begin
  TakeFirstSample;
  FRtt.Update(2000, 200000, 0, False);
  // rttvar = 3/4 * 50000 + 1/4 * |100000 - 200000|; srtt = 7/8 * 100000 + 1/8 * 200000
  CheckEstimate(112500, 62500, 'second');
  CheckEqualsUInt64(100000, FRtt.Min, 'min');
  CheckEqualsUInt64(1000, FRtt.FirstSampleAt, 'the first stays');
end;

procedure TTestQuicRttEstimator.TestAckDelayIsSubtracted;
begin
  TakeFirstSample;
  FRtt.Update(2000, 200000, 20000, False);
  CheckEstimate(110000, 57500, 'adjusted to 180000');
end;

procedure TTestQuicRttEstimator.TestAckDelayIsLimitedOnceConfirmed;
begin
  TakeFirstSample;
  FRtt.Update(2000, 200000, 80000, True);
  // only max_ack_delay (25000) is taken: adjusted 175000
  CheckEstimate(109375, 56250, 'limited');
end;

procedure TTestQuicRttEstimator.TestAckDelayIsNotLimitedBeforeConfirmation;
begin
  TakeFirstSample;
  FRtt.Update(2000, 200000, 80000, False);
  CheckEstimate(102500, 42500, 'adjusted to 120000');
end;

procedure TTestQuicRttEstimator.TestAckDelayDoesNotGoBelowMinimum;
begin
  TakeFirstSample;
  FRtt.Update(2000, 110000, 20000, False);
  CheckEstimate(101250, 40000, 'not subtracted');
  FRtt.Update(3000, 120000, 20000, False);
  // 120000 - 20000 reaches the minimum exactly and is taken
  CheckEstimate(101093, 30312, 'subtracted to the minimum');
end;

procedure TTestQuicRttEstimator.TestMinimumIgnoresAckDelay;
begin
  TakeFirstSample;
  FRtt.Update(2000, 90000, 50000, True);
  CheckEqualsUInt64(90000, FRtt.Min, 'the sample itself');
end;

procedure TTestQuicRttEstimator.TestProbeTimeoutKeepsTheGranularity;
begin
  FRtt.Update(1000, 100, 0, False);
  CheckEqualsUInt64(1100, FRtt.PtoBase, '4 * rttvar is below 1 ms');
end;

procedure TTestQuicRttEstimator.TestPersistentCongestionRestartsTheMinimum;
begin
  TakeFirstSample;
  FRtt.Update(2000, 300000, 0, False);
  FRtt.OnPersistentCongestion;
  CheckEqualsUInt64(300000, FRtt.Min, 'the latest sample');
end;

procedure TTestQuicRttEstimator.TestHugeTimesStayInRange;
var
  LI: Int32;
  LOther: TRttEstimator;
begin
  for LI := 0 to 20 do
    FRtt.Update(1000, High(UInt64), High(UInt64), Odd(LI));
  CheckEqualsUInt64(TRttEstimator.MaxRtt, FRtt.Smoothed, 'smoothed');
  FRtt.MaxAckDelay := High(UInt64);
  CheckEqualsUInt64(TRttEstimator.MaxRtt, FRtt.MaxAckDelay, 'max_ack_delay');
  LOther := TRttEstimator.Create(High(UInt64));
  try
    CheckEqualsUInt64(TRttEstimator.MaxRtt, LOther.Smoothed, 'initial');
  finally
    LOther.Free;
  end;
end;

procedure TTestQuicRttEstimator.TestZeroInitialRttIsRefused;
var
  LRtt: TRttEstimator;
  LRaised: Boolean;
begin
  LRaised := False;
  try
    LRtt := TRttEstimator.Create(0);
    LRtt.Free;
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'refused');
end;

procedure TTestQuicRttEstimator.TestSnapshot;
var
  LSnapshot: TQuicRttSnapshot;
begin
  TakeFirstSample;
  FRtt.Update(2000, 200000, 0, False);
  FRtt.MaxAckDelay := 7000;
  LSnapshot := FRtt.Snapshot;
  CheckEqualsUInt64(200000, LSnapshot.Latest, 'latest');
  CheckEqualsUInt64(112500, LSnapshot.Smoothed, 'smoothed');
  CheckEqualsUInt64(62500, LSnapshot.Variance, 'variance');
  CheckEqualsUInt64(100000, LSnapshot.Min, 'min');
  CheckEqualsUInt64(7000, LSnapshot.MaxAckDelay, 'max_ack_delay');
end;

procedure TTestQuicRttEstimator.TestRestoreBringsBackAllButTheMaxAckDelay;
var
  LState: TRttState;
  LSmoothed, LVariance, LMin: UInt64;
begin
  TakeFirstSample;
  FRtt.Update(2000, 200000, 0, False);
  LSmoothed := FRtt.Smoothed;
  LVariance := FRtt.Variance;
  LMin := FRtt.Min;
  FRtt.Save(LState);
  FRtt.Update(3000, 50000, 0, False);
  FRtt.MaxAckDelay := 40000;
  CheckTrue(FRtt.Smoothed <> LSmoothed, 'the estimate moved');
  FRtt.Restore(LState);
  CheckEqualsUInt64(LSmoothed, FRtt.Smoothed, 'smoothed');
  CheckEqualsUInt64(LVariance, FRtt.Variance, 'variance');
  CheckEqualsUInt64(LMin, FRtt.Min, 'min');
  CheckEqualsUInt64(200000, FRtt.Latest, 'latest');
  CheckEqualsUInt64(1000, FRtt.FirstSampleAt, 'when it began');
  CheckTrue(FRtt.HasSample, 'sampled');
  CheckEqualsUInt64(40000, FRtt.MaxAckDelay, 'the peer''s max_ack_delay stays as it is');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicRttEstimator);
{$ELSE}
  RegisterTest(TTestQuicRttEstimator.Suite);
{$ENDIF FPC}

end.
