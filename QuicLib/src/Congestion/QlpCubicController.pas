{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpCubicController;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicCongestionTypes,
  QlpQuicCommonTypes,
  QlpRecoveryTypes,
  QlpICongestionController;

type
  /// <summary>The CUBIC controller of RFC 9438, in integer arithmetic so that every platform
  /// computes the same windows, with Reno slow start (RFC 9438 4.10 MAY). Single-threaded.
  /// </summary>
  TCubicController = class sealed(TInterfacedObject, ICongestionController)
  public const
    // RFC 9438 4.6: beta 7/10
    BetaNumerator = 7;
    BetaDenominator = 10;
    // RFC 9438 4.3: alpha 3 (1 - beta) / (1 + beta) = 9/17
    AlphaNumerator = 9;
    AlphaDenominator = 17;
    // RFC 9438 4.7: fast convergence, (1 + beta) / 2 = 17/20
    ConvergenceNumerator = 17;
    ConvergenceDenominator = 20;
    // RFC 9438 5.1: C = 4/10
    CNumerator = 4;
    CDenominator = 10;
    /// <summary>The time unit of the cubic term: 1/1024 s.</summary>
    TimeShift = 10;
    /// <summary>The cubic term is evaluated at most this far from K: an hour.</summary>
    MaxTimeUnits = Int64(3600) shl TimeShift;
    /// <summary>TCongestionLimits.MaxWindow; keeps the integer arithmetic below
    /// 2^64.</summary>
    MaxWindow = TCongestionLimits.MaxWindow;
  strict private
  var
    FDatagramSize: Int32;
    FWindow, FThreshold, FWMax, FCwndPrior, FWEst: Int64;
    // K in 1/1024 s
    FK: UInt64;
    FEpochStart: TQuicInstant;
    // whether a curve has begun: a congestion event, or the first acknowledgment of congestion
    // avoidance without one (RFC 9438 4.10)
    FHasEpoch: Boolean;
    // RFC 9438 4.2: time spent application limited is left out of t
    FAppLimitedSince, FAppLimitedTotal: TQuicDuration;
    FAppLimited: Boolean;
    // when the last acknowledgment came: a flight sent after nothing was in flight leaves the
    // time since then out of t, as a restart from idle does (RFC 9438 5.8)
    FLastAckAt: TQuicInstant;
    // remainders carried between acknowledgments: bytes times datagram size, and for the
    // Reno estimate also times AlphaDenominator
    FCubicCredit, FEstCredit: UInt64;
    FRecoveryStart: TQuicInstant;
    FInRecovery, FHadEvent: Boolean;
    function WCubic(AElapsed: TQuicDuration): Int64;
    procedure ResetCubicState;
  public
    /// <summary>Raises EQuicArgumentException for a datagram size RFC 9000 14 does not
    /// allow.</summary>
    constructor Create(ADatagramSize: Int32);

    /// <summary>The integer cube root, rounded down.</summary>
    class function CubeRoot(AValue: UInt64): UInt64; static;
    /// <summary>C (t)^3 in bytes for t of AUnits in 1/1024 s, at most MaxTimeUnits, and
    /// datagrams of ADatagramSize bytes. The product it forms stays below 2^64.</summary>
    class function CubicTerm(AUnits: UInt64; ADatagramSize: Int32): UInt64; static;

    procedure OnPacketSent(ANow: TQuicInstant; const APacket: TQuicSentPacketInfo);
    procedure OnPacketsAcked(ANow: TQuicInstant; const AAck: TQuicAckSummary;
      const ARtt: TQuicRttSnapshot; const ARate: TQuicRateSample);
    procedure OnPacketLost(ANow: TQuicInstant; const APacket: TQuicLostPacketInfo);
    procedure OnCongestionEvent(ANow: TQuicInstant; ASentTime: TQuicInstant;
      APersistent, AFromEcn: Boolean; ALostBytes: Int64);
    procedure OnMaxUdpPayloadSizeChanged(ASize: Int32);
    function CongestionWindow: Int64;
    function PacingRate(const ARtt: TQuicRttSnapshot): UInt64;
    function Clone: ICongestionController;
    function HoldsAppLimited: Boolean;

    /// <summary>W_max, the window before the last reduction, in bytes.</summary>
    function WindowMax: Int64;
    /// <summary>K, the time the cubic function takes to reach W_max, in 1/1024 s.</summary>
    function KUnits: UInt64;
    function SlowStartThreshold: Int64;
  end;

  TCubicControllerFactory = class sealed(TInterfacedObject, ICongestionControllerFactory)
  public
    function CreateController(AMaxUdpPayloadSize: Int32): ICongestionController;
    function RequiresPacing: Boolean;
  end;

implementation

{ TCubicController }

constructor TCubicController.Create(ADatagramSize: Int32);
begin
  inherited Create;
  TCongestionLimits.CheckDatagramSize(ADatagramSize);
  FDatagramSize := ADatagramSize;
  FWindow := TCongestionLimits.InitialWindow(ADatagramSize);
  FThreshold := High(Int64);
end;

class function TCubicController.CubeRoot(AValue: UInt64): UInt64;
var
  LShift: Int32;
  LY, LB: UInt64;
begin
  // the digit by digit method, three bits of the value per result bit
  LY := 0;
  LShift := 63;
  while LShift > 0 do
  begin
    LY := LY shl 1;
    LB := 3 * LY * (LY + 1) + 1;
    if (AValue shr LShift) >= LB then
    begin
      AValue := AValue - (LB shl LShift);
      Inc(LY);
    end;
    Dec(LShift, 3);
  end;
  LY := LY shl 1;
  LB := 3 * LY * (LY + 1) + 1;
  if AValue >= LB then
    Inc(LY);
  Result := LY;
end;

class function TCubicController.CubicTerm(AUnits: UInt64; ADatagramSize: Int32): UInt64;
begin
  if AUnits > UInt64(MaxTimeUnits) then
    AUnits := UInt64(MaxTimeUnits);
  Result := ((((AUnits * AUnits) shr TimeShift) * AUnits) shr TimeShift) *
    UInt64(ADatagramSize) * CNumerator div CDenominator;
  Result := Result shr TimeShift;
end;

function TCubicController.WCubic(AElapsed: TQuicDuration): Int64;
var
  LUnits, LDelta: UInt64;
  LBelow: Boolean;
begin
  // W_cubic(t) = C (t - K)^3 + W_max (RFC 9438 4.2), t and K in 1/1024 s
  LUnits := (AElapsed shl TimeShift) div 1000000;
  LBelow := LUnits < FK;
  if LBelow then
    LUnits := FK - LUnits
  else
    LUnits := LUnits - FK;
  LDelta := CubicTerm(LUnits, FDatagramSize);
  if LBelow then
  begin
    if UInt64(FWMax) < LDelta then
      Result := 0
    else
      Result := FWMax - Int64(LDelta);
  end
  else
  begin
    Result := FWMax + Int64(LDelta);
    if Result > MaxWindow then
      Result := MaxWindow;
  end;
end;

procedure TCubicController.ResetCubicState;
begin
  FWMax := 0;
  FCwndPrior := 0;
  FWEst := 0;
  FK := 0;
  FEpochStart := 0;
  FHasEpoch := False;
  FAppLimitedSince := 0;
  FAppLimitedTotal := 0;
  FAppLimited := False;
  FLastAckAt := 0;
  FCubicCredit := 0;
  FEstCredit := 0;
end;

procedure TCubicController.OnPacketSent(ANow: TQuicInstant; const APacket: TQuicSentPacketInfo);
var
  LIdleSince: TQuicInstant;
begin
  // the window follows acknowledgments and congestion events only, but a packet sent with
  // nothing else in flight restarts the flow from idle: the idle time does not count in t,
  // which moves the start of the epoch forward by it (RFC 9438 4.2, 5.8)
  if (not FHasEpoch) or FAppLimited or (APacket.BytesInFlight <> APacket.Size) then
    Exit;
  LIdleSince := FLastAckAt;
  if LIdleSince < FEpochStart then
    LIdleSince := FEpochStart;
  if ANow > LIdleSince then
    Inc(FAppLimitedTotal, ANow - LIdleSince);
end;

procedure TCubicController.OnPacketLost(ANow: TQuicInstant; const APacket: TQuicLostPacketInfo);
begin
  // the loss as a whole comes with OnCongestionEvent
end;

procedure TCubicController.OnPacketsAcked(ANow: TQuicInstant; const AAck: TQuicAckSummary;
  const ARtt: TQuicRttSnapshot; const ARate: TQuicRateSample);
var
  LBytes, LCredit, LStep, LWindow, LUnit: UInt64;
  LElapsed: TQuicDuration;
  LWCubic, LWCubicNext, LTarget: Int64;
begin
  FLastAckAt := ANow;
  // RFC 9002 B.5: nothing for packets sent before recovery began
  if (AAck.NewlyAckedBytes <= 0) or
    (FInRecovery and (AAck.LargestAckedSentAt <= FRecoveryStart)) then
    Exit;
  LBytes := UInt64(AAck.NewlyAckedBytes);
  if LBytes > UInt64(MaxWindow) then
    LBytes := UInt64(MaxWindow);
  if FWindow < FThreshold then
  begin
    // slow start, not while the window goes unused (RFC 9002 7.8)
    if not AAck.AppLimited then
    begin
      Inc(FWindow, Int64(LBytes));
      if FWindow > MaxWindow then
        FWindow := MaxWindow;
    end;
    Exit;
  end;
  if not FHasEpoch then
  begin
    // avoidance began with no congestion event, as after persistent congestion: the curve
    // starts here at the window, which is W_max (RFC 9438 4.10)
    FHasEpoch := True;
    FEpochStart := ANow;
    FWMax := FWindow;
    FK := 0;
    FCwndPrior := FWindow;
    FWEst := FWindow;
    FCubicCredit := 0;
    FEstCredit := 0;
    FAppLimited := False;
    FAppLimitedTotal := 0;
  end;
  if AAck.AppLimited then
  begin
    // RFC 9438 4.2 and 4.6: no growth, and the time does not count
    if not FAppLimited then
    begin
      FAppLimited := True;
      FAppLimitedSince := ANow;
    end;
    Exit;
  end;
  if FAppLimited then
  begin
    FAppLimited := False;
    if ANow > FAppLimitedSince then
      Inc(FAppLimitedTotal, ANow - FAppLimitedSince);
  end;
  LElapsed := 0;
  if ANow > FEpochStart + FAppLimitedTotal then
    LElapsed := ANow - FEpochStart - FAppLimitedTotal;
  LWCubic := WCubic(LElapsed);
  LWCubicNext := WCubic(LElapsed + ARtt.Smoothed);
  // the target is within [cwnd, 1.5 cwnd] (RFC 9438 4.2)
  if LWCubicNext < FWindow then
    LTarget := FWindow
  else if LWCubicNext > FWindow + FWindow div 2 then
    LTarget := FWindow + FWindow div 2
  else
    LTarget := LWCubicNext;
  LWindow := UInt64(FWindow);
  // W_est grows by alpha per window acknowledged, by 1 once it reaches the window before the
  // reduction (RFC 9438 4.3)
  if FWEst < FCwndPrior then
    LUnit := AlphaNumerator
  else
    LUnit := AlphaDenominator;
  LCredit := FEstCredit + LBytes * UInt64(FDatagramSize) * LUnit;
  LStep := LCredit div (LWindow * AlphaDenominator);
  FEstCredit := LCredit - LStep * LWindow * AlphaDenominator;
  Inc(FWEst, Int64(LStep));
  if FWEst > MaxWindow then
    FWEst := MaxWindow;
  if FWEst > LWCubic then
  begin
    // the Reno-friendly region (RFC 9438 4.3)
    if FWEst > FWindow then
      FWindow := FWEst;
  end
  else
  begin
    // (target - cwnd) / cwnd datagrams per datagram acknowledged (RFC 9438 4.4, 4.5)
    LCredit := FCubicCredit + UInt64(LTarget - FWindow) * LBytes;
    LStep := LCredit div LWindow;
    FCubicCredit := LCredit - LStep * LWindow;
    Inc(FWindow, Int64(LStep));
  end;
  if FWindow > MaxWindow then
    FWindow := MaxWindow;
end;

procedure TCubicController.OnCongestionEvent(ANow: TQuicInstant; ASentTime: TQuicInstant;
  APersistent, AFromEcn: Boolean; ALostBytes: Int64);
var
  LMinimum: Int64;
begin
  LMinimum := TCongestionLimits.MinimumWindow(FDatagramSize);
  // one reduction per recovery period (RFC 9002 B.6)
  if not (FInRecovery and (ASentTime <= FRecoveryStart)) then
  begin
    FInRecovery := True;
    FHadEvent := True;
    FRecoveryStart := ANow;
    FHasEpoch := True;
    FEpochStart := ANow;
    FAppLimited := False;
    FAppLimitedSince := 0;
    FAppLimitedTotal := 0;
    FCubicCredit := 0;
    FEstCredit := 0;
    // fast convergence (RFC 9438 4.7)
    if FWindow < FWMax then
      FWMax := FWindow * ConvergenceNumerator div ConvergenceDenominator
    else
      FWMax := FWindow;
    if FWMax < LMinimum then
      FWMax := LMinimum;
    FThreshold := FWindow * BetaNumerator div BetaDenominator;
    if FThreshold < LMinimum then
      FThreshold := LMinimum;
    FCwndPrior := FWindow;
    FWindow := FThreshold;
    FWEst := FWindow;
    if FWMax > FWindow then
      // K = cbrt((W_max - cwnd) / (C * datagram size)) seconds, in 1/1024 s
      FK := CubeRoot(((UInt64(FWMax - FWindow) shl 30) * CDenominator) div CNumerator div
        UInt64(FDatagramSize))
    else
      FK := 0;
  end;
  if APersistent then
  begin
    // RFC 9002 7.6.2, B.8
    // the threshold just set stays (RFC 9002 B.8)
    FWindow := LMinimum;
    FInRecovery := False;
    ResetCubicState;
  end;
end;

procedure TCubicController.OnMaxUdpPayloadSizeChanged(ASize: Int32);
var
  LDecreased: Boolean;
begin
  TCongestionLimits.CheckDatagramSize(ASize);
  LDecreased := ASize < FDatagramSize;
  FDatagramSize := ASize;
  // a size lowered to finish the handshake restarts the window (RFC 9002 7.2)
  if LDecreased and not FHadEvent then
    FWindow := TCongestionLimits.InitialWindow(ASize)
  else if FWindow < TCongestionLimits.MinimumWindow(ASize) then
    FWindow := TCongestionLimits.MinimumWindow(ASize);
  FCubicCredit := 0;
  FEstCredit := 0;
end;

function TCubicController.CongestionWindow: Int64;
begin
  Result := FWindow;
end;

function TCubicController.PacingRate(const ARtt: TQuicRttSnapshot): UInt64;
begin
  Result := 0;
end;

function TCubicController.WindowMax: Int64;
begin
  Result := FWMax;
end;

function TCubicController.KUnits: UInt64;
begin
  Result := FK;
end;

function TCubicController.SlowStartThreshold: Int64;
begin
  Result := FThreshold;
end;

function TCubicController.Clone: ICongestionController;
var
  LCopy: TCubicController;
begin
  LCopy := TCubicController.Create(FDatagramSize);
  Result := LCopy;
  LCopy.FWindow := FWindow;
  LCopy.FThreshold := FThreshold;
  LCopy.FWMax := FWMax;
  LCopy.FCwndPrior := FCwndPrior;
  LCopy.FWEst := FWEst;
  LCopy.FK := FK;
  LCopy.FEpochStart := FEpochStart;
  LCopy.FHasEpoch := FHasEpoch;
  LCopy.FAppLimitedSince := FAppLimitedSince;
  LCopy.FAppLimitedTotal := FAppLimitedTotal;
  LCopy.FAppLimited := FAppLimited;
  LCopy.FLastAckAt := FLastAckAt;
  LCopy.FCubicCredit := FCubicCredit;
  LCopy.FEstCredit := FEstCredit;
  LCopy.FRecoveryStart := FRecoveryStart;
  LCopy.FInRecovery := FInRecovery;
  LCopy.FHadEvent := FHadEvent;
end;

function TCubicController.HoldsAppLimited: Boolean;
begin
  Result := False;
end;

{ TCubicControllerFactory }

function TCubicControllerFactory.CreateController(
  AMaxUdpPayloadSize: Int32): ICongestionController;
begin
  Result := TCubicController.Create(AMaxUdpPayloadSize);
end;

function TCubicControllerFactory.RequiresPacing: Boolean;
begin
  Result := False;
end;

end.
