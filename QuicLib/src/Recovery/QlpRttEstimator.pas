{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpRttEstimator;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicCongestionTypes,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpRecoveryTypes;

type
  /// <summary>What an estimator knows of a path, to be put back later (RFC 9000 9.3); the peer's
  /// max_ack_delay is not part of it, as it belongs to the peer. Pass by const or var.</summary>
  TRttState = record
    Latest, Smoothed, Variance, Min: TQuicDuration;
    FirstSampleAt: TQuicInstant;
    HasSample: Boolean;
  end;

  /// <summary>The round-trip time estimator of one path (RFC 9002 5). Single-threaded.</summary>
  TRttEstimator = class sealed(TObject)
  public const
    /// <summary>The timer granularity (RFC 9002 6.1.2).</summary>
    Granularity = TQuicDuration(1000);
    /// <summary>max_ack_delay until the peer's is known (RFC 9000 18.2).</summary>
    DefaultMaxAckDelay = TQuicDuration(25000);
    /// <summary>Longer times count as this, which keeps the weighted sums in range.</summary>
    MaxRtt = TQuicDuration(1) shl 40;
  strict private
  var
    FLatest, FSmoothed, FVariance, FMin, FMaxAckDelay: TQuicDuration;
    FFirstSampleAt: TQuicInstant;
    FHasSample: Boolean;
    class function Clamp(AValue: TQuicDuration): TQuicDuration; static; inline;
    procedure SetMaxAckDelay(AValue: TQuicDuration);
  public
    /// <summary>Raises EQuicArgumentException for an initial round-trip time of 0.</summary>
    constructor Create(AInitialRtt: TQuicDuration);

    /// <summary>
    /// Takes a sample (RFC 9002 5.3). AAckDelay is what the peer reported, 0 to ignore it; it is
    /// limited to MaxAckDelay once the handshake is confirmed.
    /// </summary>
    procedure Update(ANow: TQuicInstant; ALatestRtt, AAckDelay: TQuicDuration;
      AHandshakeConfirmed: Boolean);
    /// <summary>Restarts min_rtt at the latest sample (RFC 9002 5.2).</summary>
    procedure OnPersistentCongestion;
    /// <summary>smoothed_rtt + max(4 * rttvar, kGranularity), the probe timeout before
    /// max_ack_delay and backoff (RFC 9002 6.2.1).</summary>
    function PtoBase: TQuicDuration;
    function Snapshot: TQuicRttSnapshot;
    procedure Save(out AState: TRttState);
    /// <summary>Puts back what Save took; the peer's max_ack_delay stays as it is now.</summary>
    procedure Restore(const AState: TRttState);

    property Latest: TQuicDuration read FLatest;
    property Smoothed: TQuicDuration read FSmoothed;
    property Variance: TQuicDuration read FVariance;
    property Min: TQuicDuration read FMin;
    property HasSample: Boolean read FHasSample;
    property FirstSampleAt: TQuicInstant read FFirstSampleAt;
    /// <summary>The peer's max_ack_delay.</summary>
    property MaxAckDelay: TQuicDuration read FMaxAckDelay write SetMaxAckDelay;
  end;

implementation

resourcestring
  SInvalidInitialRtt = 'the initial round-trip time must not be 0';

{ TRttEstimator }

constructor TRttEstimator.Create(AInitialRtt: TQuicDuration);
begin
  inherited Create;
  if AInitialRtt = 0 then
    raise EQuicArgumentException.CreateRes(@SInvalidInitialRtt);
  FSmoothed := Clamp(AInitialRtt);
  FVariance := FSmoothed div 2;
  FMaxAckDelay := DefaultMaxAckDelay;
end;

class function TRttEstimator.Clamp(AValue: TQuicDuration): TQuicDuration;
begin
  Result := AValue;
  if Result > MaxRtt then
    Result := MaxRtt;
end;

procedure TRttEstimator.SetMaxAckDelay(AValue: TQuicDuration);
begin
  if AValue > MaxRtt then
    FMaxAckDelay := MaxRtt
  else
    FMaxAckDelay := AValue;
end;

procedure TRttEstimator.Update(ANow: TQuicInstant; ALatestRtt, AAckDelay: TQuicDuration;
  AHandshakeConfirmed: Boolean);
var
  LDelay, LAdjusted, LDeviation: TQuicDuration;
begin
  FLatest := Clamp(ALatestRtt);
  if not FHasSample then
  begin
    FHasSample := True;
    FFirstSampleAt := ANow;
    FMin := FLatest;
    FSmoothed := FLatest;
    FVariance := FLatest div 2;
    Exit;
  end;
  if FLatest < FMin then
    FMin := FLatest;
  LDelay := AAckDelay;
  if AHandshakeConfirmed and (LDelay > FMaxAckDelay) then
    LDelay := FMaxAckDelay;
  LAdjusted := FLatest;
  // never below min_rtt
  if LDelay <= FLatest - FMin then
    LAdjusted := FLatest - LDelay;
  if FSmoothed > LAdjusted then
    LDeviation := FSmoothed - LAdjusted
  else
    LDeviation := LAdjusted - FSmoothed;
  // rttvar uses smoothed_rtt before this sample (RFC 9002 A.7, RFC 6298 2)
  FVariance := (3 * FVariance + LDeviation) div 4;
  FSmoothed := (7 * FSmoothed + LAdjusted) div 8;
end;

procedure TRttEstimator.OnPersistentCongestion;
begin
  if FHasSample then
    FMin := FLatest;
end;

function TRttEstimator.PtoBase: TQuicDuration;
begin
  Result := 4 * FVariance;
  if Result < Granularity then
    Result := Granularity;
  Inc(Result, FSmoothed);
end;

procedure TRttEstimator.Save(out AState: TRttState);
begin
  AState.Latest := FLatest;
  AState.Smoothed := FSmoothed;
  AState.Variance := FVariance;
  AState.Min := FMin;
  AState.FirstSampleAt := FFirstSampleAt;
  AState.HasSample := FHasSample;
end;

procedure TRttEstimator.Restore(const AState: TRttState);
begin
  FLatest := AState.Latest;
  FSmoothed := AState.Smoothed;
  FVariance := AState.Variance;
  FMin := AState.Min;
  FFirstSampleAt := AState.FirstSampleAt;
  FHasSample := AState.HasSample;
end;

function TRttEstimator.Snapshot: TQuicRttSnapshot;
begin
  Result.Latest := FLatest;
  Result.Smoothed := FSmoothed;
  Result.Variance := FVariance;
  Result.Min := FMin;
  Result.MaxAckDelay := FMaxAckDelay;
  Result.HasSample := FHasSample;
end;

end.
