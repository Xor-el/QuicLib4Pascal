{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpBbrController;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicCongestionTypes,
  QlpQuicCommonTypes,
  QlpQuicTimeMath,
  QlpRecoveryTypes,
  QlpICongestionController;

type
  /// <summary>Where a BBR flow is in its state machine (draft-ietf-ccwg-bbr 5.1.1).</summary>
  TBbrPhase = (Startup, Drain, ProbeBwDown, ProbeBwCruise, ProbeBwRefill, ProbeBwUp,
    ProbeRtt);

  /// <summary>
  /// The BBRv3 controller of draft-ietf-ccwg-bbr-07: it models the bandwidth and the
  /// round-trip time of the path from delivery rate samples, and paces at the rate the model
  /// allows with a window that bounds what is in flight. It needs pacing. A loss recovery it
  /// starts is never undone as spurious (draft 5.5.11), since none is declared so. An ECN
  /// congestion signal, for which the draft defines no specific response (3.7), bounds the inflight
  /// of the short-term model to Beta of the window, once per round trip and no lower than what
  /// the last round trip delivered. Persistent congestion drops the window to what is in
  /// flight and a datagram, MinPipeCwnd (4 datagrams) at the least, and no earlier window is
  /// restored (RFC 9002 7.6.2). Single-threaded.
  /// </summary>
  TBbrController = class sealed(TInterfacedObject, ICongestionController)
  strict private const
    // gains, as percentages (draft 2.5, 2.6, 5.3.3)
    StartupPacingGain = 277;
    DrainPacingGain = 50;
    DownPacingGain = 90;
    CruisePacingGain = 100;
    UpPacingGain = 125;
    ProbeRttPacingGain = 100;
    DefaultCwndGain = 200;
    UpCwndGain = 225;
    // draft 2.16.2: ProbeRTTCwndGain
    ProbeRttCwndGain = 50;
    // draft 2.5: PacingMarginPercent
    PacingMarginPercent = 1;
    // draft 2.8: LossThresh 2%, Beta 0.7, Headroom 0.15, MinPipeCwnd 4 datagrams
    LossThresholdPercent = 2;
    BetaNumerator = 7;
    BetaDenominator = 10;
    HeadroomPercent = 15;
    MinPipeDatagrams = 4;
    // draft 2.12: ExtraAckedFilterLen, in round trips
    ExtraAckedRounds = 10;
    // draft 2.13: StartupFullLossCnt
    StartupFullLossCount = 6;
    // draft 5.3.1.2: growth of a quarter or more resets the count; three rounds without it
    FullBandwidthGrowthPercent = 125;
    FullBandwidthRounds = 3;
    // draft 5.3.2: rounds after which Drain ends however much is in flight
    DrainMaxRounds = 3;
    // draft 2.16.1 and 2.16.2: MinRTTFilterLen 10 s, ProbeRTTDuration 200 ms
    MinRttFilterLength = TQuicDuration(10000000);
    ProbeRttDuration = TQuicDuration(200000);
    // draft 5.3.3.8: 2 to 3 s of wall clock between probes, at most 63 round trips, of which 0
    // or 1 count as already passed
    ProbeWaitBase = TQuicDuration(2000000);
    ProbeWaitSpread = TQuicDuration(1000000);
    RenoMaxRounds = 63;
    // draft 5.3.3.9: the doubling of the growth of inflight_longterm stops here
    MaxProbeUpRounds = 30;
    // draft 5.6.3: a quantum of 1 ms at the pacing rate, 64 KiB at most, 2 datagrams at least
    QuantumInterval = TQuicDuration(1000);
    MaxQuantum = 65536;
    MinQuantumDatagrams = 2;
    // draft 5.6.2: the round-trip time assumed for the first pacing rate
    InitialRttGuess = TQuicDuration(1000);
    MicrosPerSecond = UInt64(1000000);
    // bytes per second; a sample beyond this is taken as this
    MaxRate = UInt64(1) shl 40;
    InfiniteRate = High(UInt64);
    InfiniteDuration = High(UInt64);
    InfiniteBytes = High(Int64);
  strict private type
    TExtraAckedSlot = record
      Round: UInt64;
      Bytes: Int64;
    end;

    // everything a copy takes with it; the names follow the draft's
    TState = record
      DatagramSize: Int32;
      Phase: TBbrPhase;
      PacingGain, CwndGain: Int32;
      Cwnd, PriorCwnd: Int64;
      PacingRate: UInt64;
      HasRttSample: Boolean;
      // the path model (draft 2.9)
      MaxBwPrevious, MaxBwCurrent, Bw, BwShortterm, BwLatest: UInt64;
      InflightLongterm, InflightShortterm, InflightLatest: Int64;
      MinRtt: TQuicDuration;
      MinRttStamp: TQuicInstant;
      MinRttExpired: Boolean;
      // the aggregation estimate (draft 5.5.9)
      ExtraAcked, ExtraAckedDelivered: Int64;
      ExtraAckedIntervalStart: TQuicInstant;
      ExtraAckedSlots: array[0..ExtraAckedRounds - 1] of TExtraAckedSlot;
      // round counting and the loss rounds (draft 5.5.1, 5.5.10.3)
      Delivered, NextRoundDelivered, RoundCount, LossRoundDelivered: UInt64;
      RoundStart, LossRoundStart, LossInRound: Boolean;
      LossEventsInRound: Int32;
      CwndLimitedThisRound, CwndLimitedLastRound: Boolean;
      // full bandwidth estimation (draft 5.3.1.2)
      FullBwReached, FullBwNow: Boolean;
      FullBw: UInt64;
      FullBwCount: Int32;
      DrainStartRound: UInt64;
      // ProbeBW (draft 2.14)
      CycleStamp: TQuicInstant;
      ProbeWait: TQuicDuration;
      RoundsSinceProbeUp: UInt64;
      ProbeUpRounds: Int32;
      ProbeUpAcked, ProbeUpAckedPerIncrease: Int64;
      BwProbeStopping, CheckProbeLoss, PrevProbeTooHigh, PrevProbePrecautionary: Boolean;
      // ProbeRTT (draft 2.16.2)
      ProbeRttDoneStamp: TQuicInstant;
      ProbeRttRoundDone: Boolean;
      ProbeRttCwndSaved: Int64;
      IdleRestart: Boolean;
      // loss recovery (draft 5.6.4.4) and the congestion signals still to be applied
      InRecovery, HadCongestionEvent, PersistentPending, EcnPending: Boolean;
      HasEcnEvent: Boolean;
      RecoveryStart, EcnRecoveryStart: TQuicInstant;
      RandomState: UInt64;
    end;
  strict private
  var
    FState: TState;

    function InitialWindow: Int64;
    function MinPipeCwnd: Int64;
    function RandomBelow(ANow: TQuicInstant; ABound: UInt64): UInt64;
    function MaxBw: UInt64;
    function IsProbeBw: Boolean;
    function IsProbingBw: Boolean;
    function IsCwndLimited: Boolean;

    function Bdp(ABw: UInt64): Int64;
    function BdpMultiple(ABw: UInt64; AGain: Int32): Int64;
    function QuantizationBudget(AInflight: Int64): Int64;
    function Inflight(ABw: UInt64; AGain: Int32): Int64;
    function TargetInflight: Int64;
    function InflightWithHeadroom: Int64;
    function ProbeRttCwnd: Int64;
    function Quantum: Int64;

    class function IsInflightTooHigh(ALost: UInt64; ATxInFlight: Int64): Boolean; static;
    class function InflightAtLoss(ASize: Int32; ATxInFlight: Int64;
      ALost: UInt64): Int64; static;

    procedure InitPacingRate(ASmoothedRtt: TQuicDuration);
    procedure SetPacingRate(AGain: Int32);
    procedure SaveCwnd;
    procedure RestoreCwnd;

    procedure StartRound;
    procedure UpdateRound(const ARate: TQuicRateSample);
    procedure ResetFullBw;
    procedure ResetCongestionSignals;
    procedure ResetShortTermModel;

    procedure EnterStartup;
    procedure EnterDrain;
    procedure StartProbeBwDown(ANow: TQuicInstant);
    procedure StartProbeBwCruise;
    procedure StartProbeBwRefill;
    procedure StartProbeBwUp(ADeliveryRate: UInt64);
    procedure PickProbeWait(ANow: TQuicInstant);
    function IsTimeToProbeBw(ANow: TQuicInstant): Boolean;
    function IsTimeToCruise(AInFlight: Int64): Boolean;
    function IsTimeToGoDown(AInFlight: Int64; ADeliveryRate: UInt64): Boolean;
    procedure RaiseInflightLongtermSlope;
    procedure ProbeInflightLongtermUpward(ANewlyAcked: Int64);
    function AdaptLongTermModel(const ARate: TQuicRateSample): Boolean;

    procedure NoteLoss(ATotalDelivered: UInt64);
    procedure HandleInflightTooHigh(ANow: TQuicInstant; ATxInFlight: Int64;
      AAppLimited: Boolean);

    procedure UpdateLatestDeliverySignals(const ARate: TQuicRateSample);
    procedure UpdateCongestionSignals(const ARate: TQuicRateSample);
    procedure UpdateAckAggregation(ANow: TQuicInstant; ANewlyAcked: Int64);
    procedure CheckFullBwReached(const ARate: TQuicRateSample);
    procedure CheckStartupDone(const ARate: TQuicRateSample);
    procedure CheckDrainDone(ANow: TQuicInstant; AInFlight: Int64);
    procedure UpdateProbeBwCyclePhase(ANow: TQuicInstant; AInFlight: Int64;
      const ARate: TQuicRateSample);
    procedure UpdateMinRtt(ANow: TQuicInstant; const ARate: TQuicRateSample);
    procedure CheckProbeRtt(ANow: TQuicInstant; AInFlight: Int64; const ARate: TQuicRateSample);
    procedure HandleProbeRtt(ANow: TQuicInstant; AInFlight: Int64);
    procedure CheckProbeRttDone(ANow: TQuicInstant);
    procedure ExitProbeRtt(ANow: TQuicInstant);
    procedure AdvanceLatestDeliverySignals(const ARate: TQuicRateSample);
    procedure HandleRestartFromIdle(ANow: TQuicInstant);
    procedure SetCwnd(ANewlyAcked: Int64);
    procedure BoundCwndForModel;
  public
    /// <summary>Raises EQuicArgumentException for a datagram size RFC 9000 14 does not
    /// allow.</summary>
    constructor Create(ADatagramSize: Int32);

    procedure OnPacketSent(ANow: TQuicInstant; const APacket: TQuicSentPacketInfo);
    procedure OnPacketsAcked(ANow: TQuicInstant; const AAck: TQuicAckSummary;
      const ARtt: TQuicRttSnapshot; const ARate: TQuicRateSample);
    procedure OnPacketLost(ANow: TQuicInstant; const APacket: TQuicLostPacketInfo);
    procedure OnCongestionEvent(ANow: TQuicInstant; ASentTime: TQuicInstant;
      APersistent, AFromEcn: Boolean; ALostBytes: Int64);
    procedure OnMaxUdpPayloadSizeChanged(ASize: Int32);
    function CongestionWindow: Int64;
    /// <summary>High(Int64): BBR has no slow start threshold.</summary>
    function SlowStartThreshold: Int64;
    function PacingRate(const ARtt: TQuicRttSnapshot): UInt64;
    function Clone: ICongestionController;
    function HoldsAppLimited: Boolean;

    function Phase: TBbrPhase;
    /// <summary>The gains in percent of the state the flow is in (draft 5.6.1).</summary>
    function PacingGainPercent: Int32;
    function CwndGainPercent: Int32;
    /// <summary>The largest delivery rate of the current and previous ProbeBW cycles, in
    /// bytes per second (draft 5.5.3).</summary>
    function MaxBandwidth: UInt64;
    /// <summary>The bandwidth the flow sends at before the pacing gain: MaxBandwidth, bounded
    /// by ShorttermBandwidth.</summary>
    function Bandwidth: UInt64;
    /// <summary>High(UInt64) while loss has not bounded it.</summary>
    function ShorttermBandwidth: UInt64;
    /// <summary>High(UInt64) before the first round-trip time sample.</summary>
    function MinRtt: TQuicDuration;
    /// <summary>High(Int64) while loss has not bounded it.</summary>
    function InflightLongterm: Int64;
    /// <summary>High(Int64) while loss has not bounded it.</summary>
    function InflightShortterm: Int64;
    function FullBandwidthReached: Boolean;
    /// <summary>The packet-timed round trips so far (draft 5.5.1).</summary>
    function RoundCount: UInt64;
    /// <summary>The bytes of the aggregate the draft would schedule at once (5.6.3); the pacer
    /// keeps its own burst allowance.</summary>
    function SendQuantum: Int64;
    function ExtraAcked: Int64;
    function InLossRecovery: Boolean;
  end;

  TBbrControllerFactory = class sealed(TInterfacedObject, ICongestionControllerFactory)
  public
    function CreateController(AMaxUdpPayloadSize: Int32): ICongestionController;
    function RequiresPacing: Boolean;
  end;

implementation

{ TBbrController }

constructor TBbrController.Create(ADatagramSize: Int32);
begin
  inherited Create;
  TCongestionLimits.CheckDatagramSize(ADatagramSize);
  FState.DatagramSize := ADatagramSize;
  FState.Cwnd := InitialWindow;
  FState.MinRtt := InfiniteDuration;
  FState.ProbeRttCwndSaved := InfiniteBytes;
  FState.InflightLongterm := InfiniteBytes;
  FState.ProbeUpAckedPerIncrease := InfiniteBytes;
  ResetCongestionSignals;
  ResetShortTermModel;
  ResetFullBw;
  InitPacingRate(0);
  EnterStartup;
end;

function TBbrController.InitialWindow: Int64;
begin
  Result := TCongestionLimits.InitialWindow(FState.DatagramSize);
end;

function TBbrController.MinPipeCwnd: Int64;
begin
  Result := MinPipeDatagrams * Int64(FState.DatagramSize);
end;

function TBbrController.RandomBelow(ANow: TQuicInstant; ABound: UInt64): UInt64;
var
  LValue: UInt64;
begin
  // splitmix64, stirred with the time of each draw: the draws of flows that start apart differ
  FState.RandomState := (FState.RandomState xor ANow) + UInt64($9E3779B97F4A7C15);
  LValue := FState.RandomState;
  LValue := (LValue xor (LValue shr 30)) * UInt64($BF58476D1CE4E5B9);
  LValue := (LValue xor (LValue shr 27)) * UInt64($94D049BB133111EB);
  Result := (LValue xor (LValue shr 31)) mod ABound;
end;

function TBbrController.MaxBw: UInt64;
begin
  Result := FState.MaxBwCurrent;
  if FState.MaxBwPrevious > Result then
    Result := FState.MaxBwPrevious;
end;

function TBbrController.IsProbeBw: Boolean;
begin
  Result := FState.Phase in [TBbrPhase.ProbeBwDown, TBbrPhase.ProbeBwCruise,
    TBbrPhase.ProbeBwRefill, TBbrPhase.ProbeBwUp];
end;

function TBbrController.IsProbingBw: Boolean;
begin
  Result := FState.Phase in [TBbrPhase.Startup, TBbrPhase.ProbeBwRefill,
    TBbrPhase.ProbeBwUp];
end;

function TBbrController.IsCwndLimited: Boolean;
begin
  Result := FState.CwndLimitedThisRound or FState.CwndLimitedLastRound;
end;

function TBbrController.Bdp(ABw: UInt64): Int64;
var
  LLimit: UInt64;
begin
  // no round-trip time yet (draft 5.6.4.2)
  if FState.MinRtt = InfiniteDuration then
    Exit(InitialWindow);
  LLimit := UInt64(TCongestionLimits.MaxWindow) * MicrosPerSecond;
  if (FState.MinRtt > 0) and (ABw > LLimit div FState.MinRtt) then
    Exit(TCongestionLimits.MaxWindow);
  Result := Int64(ABw * FState.MinRtt div MicrosPerSecond);
end;

function TBbrController.BdpMultiple(ABw: UInt64; AGain: Int32): Int64;
begin
  if FState.MinRtt = InfiniteDuration then
    Exit(InitialWindow);
  Result := Bdp(ABw) * AGain div 100;
end;

function TBbrController.Quantum: Int64;
var
  LBytes: UInt64;
begin
  LBytes := FState.PacingRate div (MicrosPerSecond div QuantumInterval);
  if LBytes > MaxQuantum then
    LBytes := MaxQuantum;
  Result := Int64(LBytes);
  if Result < MinQuantumDatagrams * Int64(FState.DatagramSize) then
    Result := MinQuantumDatagrams * Int64(FState.DatagramSize);
end;

function TBbrController.QuantizationBudget(AInflight: Int64): Int64;
begin
  // the offload budget of a QUIC sender is its send quantum (draft 5.5.8.2)
  Result := AInflight;
  if Result < Quantum then
    Result := Quantum;
  if Result < MinPipeCwnd then
    Result := MinPipeCwnd;
  if FState.Phase = TBbrPhase.ProbeBwUp then
    Inc(Result, 2 * Int64(FState.DatagramSize));
end;

function TBbrController.Inflight(ABw: UInt64; AGain: Int32): Int64;
begin
  Result := QuantizationBudget(BdpMultiple(ABw, AGain));
end;

function TBbrController.TargetInflight: Int64;
begin
  Result := Bdp(FState.Bw);
  if Result > FState.Cwnd then
    Result := FState.Cwnd;
end;

function TBbrController.InflightWithHeadroom: Int64;
var
  LHeadroom: Int64;
begin
  if FState.InflightLongterm = InfiniteBytes then
    Exit(InfiniteBytes);
  LHeadroom := FState.InflightLongterm * HeadroomPercent div 100;
  if LHeadroom < FState.DatagramSize then
    LHeadroom := FState.DatagramSize;
  Result := FState.InflightLongterm - LHeadroom;
  if Result < MinPipeCwnd then
    Result := MinPipeCwnd;
end;

function TBbrController.ProbeRttCwnd: Int64;
begin
  Result := BdpMultiple(FState.Bw, ProbeRttCwndGain);
  if Result > FState.ProbeRttCwndSaved then
    Result := FState.ProbeRttCwndSaved;
  if Result < MinPipeCwnd then
    Result := MinPipeCwnd;
end;

class function TBbrController.IsInflightTooHigh(ALost: UInt64; ATxInFlight: Int64): Boolean;
begin
  // QUIC reports every range lost, so only the rate counts (draft 5.5.10.2)
  Result := ALost * 100 > UInt64(ATxInFlight) * LossThresholdPercent;
end;

class function TBbrController.InflightAtLoss(ASize: Int32; ATxInFlight: Int64;
  ALost: UInt64): Int64;
var
  LInflightBefore, LLostBefore: Int64;
begin
  // the prefix of the packet at which the loss rate passed the threshold (draft 5.5.10.2)
  LInflightBefore := ATxInFlight - ASize;
  LLostBefore := Int64(ALost) - ASize;
  Result := LInflightBefore + (LInflightBefore * LossThresholdPercent - LLostBefore * 100) div
    (100 - LossThresholdPercent);
  if Result < 0 then
    Result := 0;
end;

procedure TBbrController.InitPacingRate(ASmoothedRtt: TQuicDuration);
begin
  if ASmoothedRtt = 0 then
    ASmoothedRtt := InitialRttGuess;
  FState.PacingRate := UInt64(InitialWindow) * MicrosPerSecond * StartupPacingGain div
    (100 * ASmoothedRtt);
  if FState.PacingRate = 0 then
    FState.PacingRate := 1;
end;

procedure TBbrController.SetPacingRate(AGain: Int32);
var
  LRate: UInt64;
begin
  // with no bandwidth sample there is nothing to set the rate by
  if FState.Bw = 0 then
    Exit;
  LRate := FState.Bw * UInt64(AGain) * (100 - PacingMarginPercent) div 10000;
  if LRate = 0 then
    LRate := 1;
  if FState.FullBwReached or (LRate > FState.PacingRate) then
    FState.PacingRate := LRate;
end;

procedure TBbrController.SaveCwnd;
begin
  if (not FState.InRecovery) and (FState.Phase <> TBbrPhase.ProbeRtt) then
    FState.PriorCwnd := FState.Cwnd
  else if FState.Cwnd > FState.PriorCwnd then
    FState.PriorCwnd := FState.Cwnd;
end;

procedure TBbrController.RestoreCwnd;
begin
  if FState.PriorCwnd > FState.Cwnd then
    FState.Cwnd := FState.PriorCwnd;
end;

procedure TBbrController.StartRound;
begin
  FState.NextRoundDelivered := FState.Delivered;
end;

procedure TBbrController.UpdateRound(const ARate: TQuicRateSample);
begin
  if ARate.PriorDelivered >= FState.NextRoundDelivered then
  begin
    StartRound;
    Inc(FState.RoundCount);
    Inc(FState.RoundsSinceProbeUp);
    FState.RoundStart := True;
  end;
end;

procedure TBbrController.ResetFullBw;
begin
  FState.FullBw := 0;
  FState.FullBwCount := 0;
  FState.FullBwNow := False;
end;

procedure TBbrController.ResetCongestionSignals;
begin
  FState.LossInRound := False;
  FState.LossEventsInRound := 0;
  FState.BwLatest := 0;
  FState.InflightLatest := 0;
end;

procedure TBbrController.ResetShortTermModel;
begin
  FState.BwShortterm := InfiniteRate;
  FState.InflightShortterm := InfiniteBytes;
end;

procedure TBbrController.EnterStartup;
begin
  FState.Phase := TBbrPhase.Startup;
  FState.PacingGain := StartupPacingGain;
  FState.CwndGain := DefaultCwndGain;
end;

procedure TBbrController.EnterDrain;
begin
  FState.Phase := TBbrPhase.Drain;
  FState.PacingGain := DrainPacingGain;
  FState.CwndGain := DefaultCwndGain;
  FState.DrainStartRound := FState.RoundCount;
end;

procedure TBbrController.StartProbeBwDown(ANow: TQuicInstant);
begin
  ResetCongestionSignals;
  FState.ProbeUpAckedPerIncrease := InfiniteBytes;
  PickProbeWait(ANow);
  FState.CycleStamp := ANow;
  FState.BwProbeStopping := True;
  StartRound;
  FState.Phase := TBbrPhase.ProbeBwDown;
  FState.PacingGain := DownPacingGain;
  FState.CwndGain := DefaultCwndGain;
end;

procedure TBbrController.StartProbeBwCruise;
begin
  FState.Phase := TBbrPhase.ProbeBwCruise;
  FState.PacingGain := CruisePacingGain;
  FState.CwndGain := DefaultCwndGain;
end;

procedure TBbrController.StartProbeBwRefill;
begin
  ResetShortTermModel;
  FState.ProbeUpRounds := 0;
  FState.ProbeUpAcked := 0;
  FState.PrevProbePrecautionary := False;
  FState.BwProbeStopping := False;
  StartRound;
  FState.Phase := TBbrPhase.ProbeBwRefill;
  FState.PacingGain := CruisePacingGain;
  FState.CwndGain := DefaultCwndGain;
end;

procedure TBbrController.StartProbeBwUp(ADeliveryRate: UInt64);
begin
  StartRound;
  ResetFullBw;
  FState.FullBw := ADeliveryRate;
  FState.Phase := TBbrPhase.ProbeBwUp;
  FState.PacingGain := UpPacingGain;
  FState.CwndGain := UpCwndGain;
  RaiseInflightLongtermSlope;
end;

procedure TBbrController.PickProbeWait(ANow: TQuicInstant);
begin
  FState.RoundsSinceProbeUp := RandomBelow(ANow, 2);
  FState.ProbeWait := ProbeWaitBase + RandomBelow(ANow, ProbeWaitSpread);
end;

function TBbrController.IsTimeToProbeBw(ANow: TQuicInstant): Boolean;
var
  LRenoRounds: Int64;
begin
  // as many round trips as Reno needs to grow back the datagrams in flight, so that it can
  // share the link (draft 5.3.3.8); a flow keeps MinPipeCwnd in flight at the least
  LRenoRounds := TargetInflight;
  if LRenoRounds < MinPipeCwnd then
    LRenoRounds := MinPipeCwnd;
  LRenoRounds := LRenoRounds div FState.DatagramSize;
  if LRenoRounds > RenoMaxRounds then
    LRenoRounds := RenoMaxRounds;
  Result := (ANow > TQuicTimeMath.Add(FState.CycleStamp, FState.ProbeWait)) or
    (FState.RoundsSinceProbeUp >= UInt64(LRenoRounds));
  if Result then
    StartProbeBwRefill;
end;

function TBbrController.IsTimeToCruise(AInFlight: Int64): Boolean;
begin
  Result := (AInFlight <= InflightWithHeadroom) and (AInFlight <= Inflight(MaxBw, 100));
end;

function TBbrController.IsTimeToGoDown(AInFlight: Int64; ADeliveryRate: UInt64): Boolean;
begin
  Result := False;
  // the last probe went too high: stop as soon as its level is reached (draft 5.3.3.6)
  if FState.PrevProbeTooHigh and (AInFlight >= FState.InflightLongterm) then
  begin
    FState.PrevProbePrecautionary := True;
    Exit(True);
  end;
  if IsCwndLimited and (FState.Cwnd >= FState.InflightLongterm) then
  begin
    // the bandwidth is limited by inflight_longterm, not by the path
    ResetFullBw;
    FState.FullBw := ADeliveryRate;
  end
  else if FState.FullBwNow then
    Result := True;
end;

procedure TBbrController.RaiseInflightLongtermSlope;
var
  LGrowth, LPerIncrease: Int64;
begin
  LGrowth := Int64(1) shl FState.ProbeUpRounds;
  if FState.ProbeUpRounds < MaxProbeUpRounds then
    Inc(FState.ProbeUpRounds);
  LPerIncrease := FState.Cwnd div LGrowth;
  if LPerIncrease < FState.DatagramSize then
    LPerIncrease := FState.DatagramSize;
  FState.ProbeUpAckedPerIncrease := LPerIncrease;
end;

procedure TBbrController.ProbeInflightLongtermUpward(ANewlyAcked: Int64);
var
  LSteps: Int64;
begin
  if (not IsCwndLimited) or (FState.Cwnd < FState.InflightLongterm) then
    Exit;
  Inc(FState.ProbeUpAcked, ANewlyAcked);
  if FState.ProbeUpAcked >= FState.ProbeUpAckedPerIncrease then
  begin
    LSteps := FState.ProbeUpAcked div FState.ProbeUpAckedPerIncrease;
    Dec(FState.ProbeUpAcked, LSteps * FState.ProbeUpAckedPerIncrease);
    Inc(FState.InflightLongterm, LSteps * FState.DatagramSize);
    if FState.InflightLongterm > TCongestionLimits.MaxWindow then
      FState.InflightLongterm := TCongestionLimits.MaxWindow;
  end;
  if FState.RoundStart then
    RaiseInflightLongtermSlope;
end;

function TBbrController.AdaptLongTermModel(const ARate: TQuicRateSample): Boolean;
begin
  Result := False;
  if FState.BwProbeStopping and FState.RoundStart then
  begin
    // the samples of the probe have all arrived
    FState.CheckProbeLoss := False;
    FState.BwProbeStopping := False;
    if IsProbeBw and not ARate.IsAppLimited and (FState.MaxBwCurrent > 0) then
    begin
      // AdvanceMaxBwFilter (draft 5.5.6): a cycle with no sample keeps the older one
      FState.MaxBwPrevious := FState.MaxBwCurrent;
      FState.MaxBwCurrent := 0;
    end;
    if IsProbeBw and FState.PrevProbePrecautionary and not FState.PrevProbeTooHigh then
    begin
      StartProbeBwRefill;
      Exit(True);
    end;
  end;
  if IsInflightTooHigh(ARate.Lost, ARate.TxInFlight) then
    Exit;
  // the loss rate is safe: the upper bounds may rise
  if FState.InflightLongterm = InfiniteBytes then
    Exit;
  if ARate.TxInFlight > FState.InflightLongterm then
    FState.InflightLongterm := ARate.TxInFlight;
  if FState.Phase = TBbrPhase.ProbeBwUp then
    ProbeInflightLongtermUpward(ARate.NewlyAcked);
end;

procedure TBbrController.NoteLoss(ATotalDelivered: UInt64);
begin
  if not FState.LossInRound then
  begin
    // the first loss of a round trip starts a loss round
    FState.LossRoundDelivered := ATotalDelivered;
  end;
  FState.LossInRound := True;
  // each lost packet is a loss event (draft 5.5.10.2)
  Inc(FState.LossEventsInRound);
end;

procedure TBbrController.HandleInflightTooHigh(ANow: TQuicInstant; ATxInFlight: Int64;
  AAppLimited: Boolean);
var
  LBound: Int64;
begin
  FState.PrevProbeTooHigh := True;
  // one reaction for each probe
  FState.CheckProbeLoss := False;
  if not AAppLimited then
  begin
    LBound := TargetInflight * BetaNumerator div BetaDenominator;
    if ATxInFlight > LBound then
      LBound := ATxInFlight;
    FState.InflightLongterm := LBound;
  end;
  if FState.Phase = TBbrPhase.ProbeBwUp then
    StartProbeBwDown(ANow);
end;

procedure TBbrController.OnPacketLost(ANow: TQuicInstant; const APacket: TQuicLostPacketInfo);
var
  LLost: UInt64;
begin
  FState.Delivered := APacket.TotalDelivered;
  NoteLoss(APacket.TotalDelivered);
  if not FState.CheckProbeLoss then
    Exit;
  LLost := APacket.TotalLost - APacket.LostAtSend;
  if IsInflightTooHigh(LLost, APacket.TxInFlight) then
    HandleInflightTooHigh(ANow,
      InflightAtLoss(APacket.Size, APacket.TxInFlight, LLost), APacket.IsAppLimited);
end;

procedure TBbrController.OnCongestionEvent(ANow: TQuicInstant; ASentTime: TQuicInstant;
  APersistent, AFromEcn: Boolean; ALostBytes: Int64);
begin
  FState.HadCongestionEvent := True;
  if AFromEcn then
  begin
    // once per round trip: not again for packets sent before the last one
    if FState.HasEcnEvent and (ASentTime <= FState.EcnRecoveryStart) then
      Exit;
    FState.HasEcnEvent := True;
    FState.EcnRecoveryStart := ANow;
    FState.EcnPending := True;
    Exit;
  end;
  if APersistent then
  begin
    // no recovery and no saved window: the collapse stands (RFC 9002 7.6.2). It is applied
    // once the bytes in flight are known
    FState.InRecovery := False;
    FState.PersistentPending := True;
    Exit;
  end;
  if (not FState.InRecovery) or (ASentTime > FState.RecoveryStart) then
  begin
    SaveCwnd;
    FState.InRecovery := True;
    FState.RecoveryStart := ANow;
  end;
end;

procedure TBbrController.UpdateLatestDeliverySignals(const ARate: TQuicRateSample);
begin
  FState.LossRoundStart := False;
  if ARate.DeliveryRate > FState.BwLatest then
    FState.BwLatest := ARate.DeliveryRate;
  if Int64(ARate.Delivered) > FState.InflightLatest then
    FState.InflightLatest := Int64(ARate.Delivered);
  if (ARate.NewlyAcked > 0) and (ARate.PriorDelivered >= FState.LossRoundDelivered) then
  begin
    FState.LossRoundDelivered := FState.Delivered;
    FState.LossRoundStart := True;
  end;
end;

procedure TBbrController.UpdateCongestionSignals(const ARate: TQuicRateSample);
var
  LBw: UInt64;
  LInflight: Int64;
begin
  FState.RoundStart := False;
  if ARate.NewlyAcked > 0 then
    UpdateRound(ARate);
  // an application limited sample counts when it raises the estimate (draft 5.5.4, 5.5.5)
  if (ARate.DeliveryRate > 0) and
    ((ARate.DeliveryRate >= MaxBw) or not ARate.IsAppLimited) and
    (ARate.DeliveryRate > FState.MaxBwCurrent) then
    FState.MaxBwCurrent := ARate.DeliveryRate;
  if not FState.LossRoundStart then
    Exit;
  // once a round trip, and only when not probing, adapt to the loss of the round (draft
  // 5.5.10.3)
  if FState.LossInRound and not IsProbingBw then
  begin
    if FState.BwShortterm = InfiniteRate then
      FState.BwShortterm := MaxBw;
    if FState.InflightShortterm = InfiniteBytes then
      FState.InflightShortterm := FState.Cwnd;
    LBw := FState.BwShortterm * BetaNumerator div BetaDenominator;
    if FState.BwLatest > LBw then
      LBw := FState.BwLatest;
    FState.BwShortterm := LBw;
    LInflight := FState.InflightShortterm * BetaNumerator div BetaDenominator;
    if FState.InflightLatest > LInflight then
      LInflight := FState.InflightLatest;
    FState.InflightShortterm := LInflight;
  end;
  FState.LossInRound := False;
end;

procedure TBbrController.UpdateAckAggregation(ANow: TQuicInstant; ANewlyAcked: Int64);
var
  LElapsed: TQuicDuration;
  LExpected: UInt64;
  LExtra, LBest: Int64;
  LWindow: UInt64;
  LSlot, LI: Int32;
begin
  LElapsed := TQuicTimeMath.Since(ANow, FState.ExtraAckedIntervalStart);
  if (FState.Bw > 0) and (LElapsed > High(UInt64) div FState.Bw) then
    LExpected := High(UInt64)
  else
    LExpected := FState.Bw * LElapsed div MicrosPerSecond;
  // the rate of acknowledgments fell to the expected one: a new interval begins
  if UInt64(FState.ExtraAckedDelivered) <= LExpected then
  begin
    FState.ExtraAckedDelivered := 0;
    FState.ExtraAckedIntervalStart := ANow;
    LExpected := 0;
  end;
  Inc(FState.ExtraAckedDelivered, ANewlyAcked);
  LExtra := FState.ExtraAckedDelivered - Int64(LExpected);
  if LExtra > FState.Cwnd then
    LExtra := FState.Cwnd;
  // the largest of the last round trips: one in Startup, ten after it (draft 5.5.9)
  LSlot := Int32(FState.RoundCount mod ExtraAckedRounds);
  if FState.ExtraAckedSlots[LSlot].Round <> FState.RoundCount then
  begin
    FState.ExtraAckedSlots[LSlot].Round := FState.RoundCount;
    FState.ExtraAckedSlots[LSlot].Bytes := 0;
  end;
  if LExtra > FState.ExtraAckedSlots[LSlot].Bytes then
    FState.ExtraAckedSlots[LSlot].Bytes := LExtra;
  if FState.FullBwReached then
    LWindow := ExtraAckedRounds
  else
    LWindow := 1;
  LBest := 0;
  for LI := 0 to ExtraAckedRounds - 1 do
    if (FState.RoundCount - FState.ExtraAckedSlots[LI].Round < LWindow) and
      (FState.ExtraAckedSlots[LI].Bytes > LBest) then
      LBest := FState.ExtraAckedSlots[LI].Bytes;
  FState.ExtraAcked := LBest;
end;

procedure TBbrController.CheckFullBwReached(const ARate: TQuicRateSample);
begin
  if FState.FullBwNow or (not FState.RoundStart) or ARate.IsAppLimited or
    (ARate.DeliveryRate = 0) then
    Exit;
  if ARate.DeliveryRate * 100 >= FState.FullBw * FullBandwidthGrowthPercent then
  begin
    ResetFullBw;
    FState.FullBw := ARate.DeliveryRate;
    Exit;
  end;
  Inc(FState.FullBwCount);
  FState.FullBwNow := FState.FullBwCount >= FullBandwidthRounds;
  if FState.FullBwNow then
    FState.FullBwReached := True;
end;

procedure TBbrController.CheckStartupDone(const ARate: TQuicRateSample);
var
  LBound: Int64;
begin
  // the loss that ends Startup: a loss rate over the threshold in a full round trip of loss
  // recovery, with enough loss events (draft 5.3.1.3)
  if (not FState.FullBwReached) and FState.LossRoundStart and FState.InRecovery and
    (FState.LossEventsInRound >= StartupFullLossCount) and
    IsInflightTooHigh(ARate.Lost, ARate.TxInFlight) then
  begin
    FState.FullBwReached := True;
    LBound := Bdp(FState.Bw);
    if FState.InflightLatest > LBound then
      LBound := FState.InflightLatest;
    FState.InflightLongterm := LBound;
  end;
  if (FState.Phase = TBbrPhase.Startup) and FState.FullBwReached then
    EnterDrain;
end;

procedure TBbrController.CheckDrainDone(ANow: TQuicInstant; AInFlight: Int64);
begin
  if (FState.Phase = TBbrPhase.Drain) and ((AInFlight <= Inflight(FState.Bw, 100)) or
    (FState.RoundCount > FState.DrainStartRound + DrainMaxRounds)) then
    StartProbeBwDown(ANow);
end;

procedure TBbrController.UpdateProbeBwCyclePhase(ANow: TQuicInstant; AInFlight: Int64;
  const ARate: TQuicRateSample);
begin
  if not FState.FullBwReached then
    Exit;
  if AdaptLongTermModel(ARate) or not IsProbeBw then
    Exit;
  case FState.Phase of
    TBbrPhase.ProbeBwDown:
      if (not IsTimeToProbeBw(ANow)) and IsTimeToCruise(AInFlight) then
        StartProbeBwCruise;
    TBbrPhase.ProbeBwCruise:
      IsTimeToProbeBw(ANow);
    TBbrPhase.ProbeBwRefill:
      // one round trip of refilling, then probe
      if FState.RoundStart then
      begin
        FState.CheckProbeLoss := True;
        StartProbeBwUp(ARate.DeliveryRate);
      end;
    TBbrPhase.ProbeBwUp:
      if IsTimeToGoDown(AInFlight, ARate.DeliveryRate) then
      begin
        FState.PrevProbeTooHigh := False;
        StartProbeBwDown(ANow);
      end;
  end;
end;

procedure TBbrController.UpdateMinRtt(ANow: TQuicInstant; const ARate: TQuicRateSample);
begin
  FState.MinRttExpired := (FState.MinRtt <> InfiniteDuration) and
    (ANow > TQuicTimeMath.Add(FState.MinRttStamp, MinRttFilterLength));
  if FState.MinRttExpired then
    FState.ProbeRttCwndSaved := BdpMultiple(FState.Bw, ProbeRttCwndGain);
  if (ARate.NewlyAcked > 0) and ((ARate.Rtt < FState.MinRtt) or FState.MinRttExpired) then
  begin
    FState.MinRtt := ARate.Rtt;
    FState.MinRttStamp := ANow;
  end;
end;

procedure TBbrController.CheckProbeRtt(ANow: TQuicInstant; AInFlight: Int64;
  const ARate: TQuicRateSample);
begin
  if (FState.Phase <> TBbrPhase.ProbeRtt) and FState.MinRttExpired and
    not FState.IdleRestart then
  begin
    SaveCwnd;
    FState.Phase := TBbrPhase.ProbeRtt;
    FState.PacingGain := ProbeRttPacingGain;
    FState.CwndGain := ProbeRttCwndGain;
    FState.ProbeRttDoneStamp := 0;
    FState.BwProbeStopping := True;
    StartRound;
  end;
  if FState.Phase = TBbrPhase.ProbeRtt then
    HandleProbeRtt(ANow, AInFlight);
  if ARate.Delivered > 0 then
    FState.IdleRestart := False;
end;

procedure TBbrController.HandleProbeRtt(ANow: TQuicInstant; AInFlight: Int64);
begin
  if FState.ProbeRttDoneStamp = 0 then
  begin
    if AInFlight <= ProbeRttCwnd then
    begin
      // the duration and one round trip from here
      FState.ProbeRttDoneStamp := TQuicTimeMath.Add(ANow, ProbeRttDuration);
      FState.ProbeRttRoundDone := False;
      StartRound;
    end;
  end
  else
  begin
    if FState.RoundStart then
      FState.ProbeRttRoundDone := True;
    if FState.ProbeRttRoundDone then
      CheckProbeRttDone(ANow);
  end;
end;

procedure TBbrController.CheckProbeRttDone(ANow: TQuicInstant);
begin
  if (FState.ProbeRttDoneStamp <> 0) and (ANow > FState.ProbeRttDoneStamp) then
  begin
    FState.MinRttStamp := ANow;
    RestoreCwnd;
    ExitProbeRtt(ANow);
  end;
end;

procedure TBbrController.ExitProbeRtt(ANow: TQuicInstant);
begin
  ResetShortTermModel;
  if FState.FullBwReached then
  begin
    // the inflight is low already, so the cycle goes on to cruising
    StartProbeBwDown(ANow);
    StartProbeBwCruise;
  end
  else
    EnterStartup;
end;

procedure TBbrController.AdvanceLatestDeliverySignals(const ARate: TQuicRateSample);
begin
  if FState.LossRoundStart then
  begin
    FState.BwLatest := ARate.DeliveryRate;
    FState.InflightLatest := Int64(ARate.Delivered);
    FState.LossEventsInRound := 0;
  end;
end;

procedure TBbrController.BoundCwndForModel;
var
  LCap: Int64;
begin
  LCap := InfiniteBytes;
  if IsProbeBw and (FState.Phase <> TBbrPhase.ProbeBwCruise) then
    LCap := FState.InflightLongterm
  else if FState.Phase in [TBbrPhase.ProbeRtt, TBbrPhase.ProbeBwCruise] then
    LCap := InflightWithHeadroom;
  if LCap > FState.InflightShortterm then
    LCap := FState.InflightShortterm;
  if LCap < MinPipeCwnd then
    LCap := MinPipeCwnd;
  if FState.Cwnd > LCap then
    FState.Cwnd := LCap;
end;

procedure TBbrController.SetCwnd(ANewlyAcked: Int64);
var
  LMaxInflight: Int64;
begin
  LMaxInflight := QuantizationBudget(BdpMultiple(FState.Bw, FState.CwndGain) +
    FState.ExtraAcked);
  if FState.FullBwReached then
  begin
    Inc(FState.Cwnd, ANewlyAcked);
    if FState.Cwnd > LMaxInflight then
      FState.Cwnd := LMaxInflight;
  end
  else if (FState.Cwnd < LMaxInflight) or (FState.Delivered < UInt64(InitialWindow)) then
    Inc(FState.Cwnd, ANewlyAcked);
  if FState.Cwnd < MinPipeCwnd then
    FState.Cwnd := MinPipeCwnd;
  if FState.Cwnd > TCongestionLimits.MaxWindow then
    FState.Cwnd := TCongestionLimits.MaxWindow;
  if (FState.Phase = TBbrPhase.ProbeRtt) and (FState.Cwnd > ProbeRttCwnd) then
    FState.Cwnd := ProbeRttCwnd;
  BoundCwndForModel;
end;

procedure TBbrController.OnPacketsAcked(ANow: TQuicInstant; const AAck: TQuicAckSummary;
  const ARtt: TQuicRttSnapshot; const ARate: TQuicRateSample);
var
  LRate: TQuicRateSample;
  LPriorCwnd, LCap: Int64;
begin
  LRate := ARate;
  if LRate.DeliveryRate > MaxRate then
    LRate.DeliveryRate := MaxRate;
  FState.Delivered := LRate.TotalDelivered;
  // the first round-trip time sample replaces the guess behind the first rate (draft 5.6.2)
  if ARtt.HasSample and not FState.HasRttSample then
  begin
    FState.HasRttSample := True;
    if not FState.FullBwReached then
      InitPacingRate(ARtt.Smoothed);
  end;
  LPriorCwnd := FState.Cwnd;

  // the model and the state machine (draft 5.2.3)
  UpdateLatestDeliverySignals(LRate);
  UpdateCongestionSignals(LRate);
  UpdateAckAggregation(ANow, LRate.NewlyAcked);
  CheckFullBwReached(LRate);
  CheckStartupDone(LRate);
  CheckDrainDone(ANow, AAck.BytesInFlight);
  if LRate.NewlyAcked > 0 then
    UpdateProbeBwCyclePhase(ANow, AAck.BytesInFlight, LRate);
  UpdateMinRtt(ANow, LRate);
  CheckProbeRtt(ANow, AAck.BytesInFlight, LRate);
  AdvanceLatestDeliverySignals(LRate);
  FState.Bw := MaxBw;
  if FState.BwShortterm < FState.Bw then
    FState.Bw := FState.BwShortterm;

  // a packet sent after the recovery began is acknowledged: the recovery is over
  if FState.InRecovery and (AAck.NewlyAckedBytes > 0) and
    (AAck.LargestAckedSentAt > FState.RecoveryStart) then
  begin
    FState.InRecovery := False;
    RestoreCwnd;
  end;
  if FState.EcnPending then
  begin
    FState.EcnPending := False;
    LCap := LPriorCwnd * BetaNumerator div BetaDenominator;
    // no harder a cut than a loss makes
    if LCap < FState.InflightLatest then
      LCap := FState.InflightLatest;
    if LCap < MinPipeCwnd then
      LCap := MinPipeCwnd;
    if LCap < FState.InflightShortterm then
      FState.InflightShortterm := LCap;
  end;

  // the control parameters (draft 5.6)
  SetPacingRate(FState.PacingGain);
  SetCwnd(LRate.NewlyAcked);
  if FState.PersistentPending then
  begin
    // room for one datagram beyond what is in flight
    FState.PersistentPending := False;
    FState.Cwnd := AAck.BytesInFlight + FState.DatagramSize;
    if FState.Cwnd < MinPipeCwnd then
      FState.Cwnd := MinPipeCwnd;
    // nor does the end of ProbeRTT bring an earlier window back
    FState.PriorCwnd := FState.Cwnd;
  end;
  if FState.RoundStart then
  begin
    FState.CwndLimitedLastRound := FState.CwndLimitedThisRound;
    FState.CwndLimitedThisRound := False;
  end;
end;

procedure TBbrController.HandleRestartFromIdle(ANow: TQuicInstant);
begin
  FState.IdleRestart := True;
  FState.ExtraAckedIntervalStart := ANow;
  if IsProbeBw then
    SetPacingRate(100)
  else if FState.Phase = TBbrPhase.ProbeRtt then
    CheckProbeRttDone(ANow);
end;

procedure TBbrController.OnPacketSent(ANow: TQuicInstant; const APacket: TQuicSentPacketInfo);
begin
  // the packet is all that is in flight and the sender had run out of data: it restarts from
  // idle (draft 5.4.1)
  if (APacket.BytesInFlight = APacket.Size) and APacket.IsAppLimited then
    HandleRestartFromIdle(ANow);
  // the window has no room for another datagram
  if APacket.BytesInFlight + FState.DatagramSize > FState.Cwnd then
    FState.CwndLimitedThisRound := True;
end;

procedure TBbrController.OnMaxUdpPayloadSizeChanged(ASize: Int32);
var
  LDecreased: Boolean;
begin
  TCongestionLimits.CheckDatagramSize(ASize);
  LDecreased := ASize < FState.DatagramSize;
  FState.DatagramSize := ASize;
  // a size lowered to finish the handshake restarts the window (RFC 9002 7.2)
  if LDecreased and not FState.HadCongestionEvent then
    FState.Cwnd := InitialWindow
  else if FState.Cwnd < MinPipeCwnd then
    FState.Cwnd := MinPipeCwnd;
end;

function TBbrController.CongestionWindow: Int64;
begin
  Result := FState.Cwnd;
end;

function TBbrController.SlowStartThreshold: Int64;
begin
  Result := High(Int64);
end;

function TBbrController.PacingRate(const ARtt: TQuicRttSnapshot): UInt64;
begin
  Result := FState.PacingRate;
end;

function TBbrController.Clone: ICongestionController;
var
  LCopy: TBbrController;
begin
  LCopy := TBbrController.Create(FState.DatagramSize);
  Result := LCopy;
  LCopy.FState := FState;
end;

function TBbrController.HoldsAppLimited: Boolean;
begin
  // the low rate samples of ProbeRTT are no measure of the path (draft 5.3.4.3)
  Result := FState.Phase = TBbrPhase.ProbeRtt;
end;

function TBbrController.Phase: TBbrPhase;
begin
  Result := FState.Phase;
end;

function TBbrController.PacingGainPercent: Int32;
begin
  Result := FState.PacingGain;
end;

function TBbrController.CwndGainPercent: Int32;
begin
  Result := FState.CwndGain;
end;

function TBbrController.MaxBandwidth: UInt64;
begin
  Result := MaxBw;
end;

function TBbrController.Bandwidth: UInt64;
begin
  Result := FState.Bw;
end;

function TBbrController.ShorttermBandwidth: UInt64;
begin
  Result := FState.BwShortterm;
end;

function TBbrController.MinRtt: TQuicDuration;
begin
  Result := FState.MinRtt;
end;

function TBbrController.InflightLongterm: Int64;
begin
  Result := FState.InflightLongterm;
end;

function TBbrController.InflightShortterm: Int64;
begin
  Result := FState.InflightShortterm;
end;

function TBbrController.FullBandwidthReached: Boolean;
begin
  Result := FState.FullBwReached;
end;

function TBbrController.RoundCount: UInt64;
begin
  Result := FState.RoundCount;
end;

function TBbrController.SendQuantum: Int64;
begin
  Result := Quantum;
end;

function TBbrController.ExtraAcked: Int64;
begin
  Result := FState.ExtraAcked;
end;

function TBbrController.InLossRecovery: Boolean;
begin
  Result := FState.InRecovery;
end;

{ TBbrControllerFactory }

function TBbrControllerFactory.CreateController(
  AMaxUdpPayloadSize: Int32): ICongestionController;
begin
  Result := TBbrController.Create(AMaxUdpPayloadSize);
end;

function TBbrControllerFactory.RequiresPacing: Boolean;
begin
  Result := True;
end;

end.
