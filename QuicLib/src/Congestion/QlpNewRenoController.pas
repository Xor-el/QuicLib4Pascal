{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpNewRenoController;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicCongestionTypes,
  QlpQuicCommonTypes,
  QlpRecoveryTypes,
  QlpICongestionController;

type
  /// <summary>The NewReno controller of RFC 9002 7.3 and Appendix B. Single-threaded.</summary>
  TNewRenoController = class sealed(TInterfacedObject, ICongestionController)
  strict private const
    // far beyond any path, and keeps the avoidance arithmetic in range
    MaxWindow = Int64(1) shl 40;
  strict private
  var
    FDatagramSize: Int32;
    FWindow, FThreshold: Int64;
    // the fraction of a datagram earned in congestion avoidance, in bytes times datagram size
    FAvoidanceCredit: UInt64;
    FRecoveryStart: TQuicInstant;
    FInRecovery, FHadEvent: Boolean;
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
    function SlowStartThreshold: Int64;
    function PacingRate(const ARtt: TQuicRttSnapshot): UInt64;
    function Clone: ICongestionController;
    function HoldsAppLimited: Boolean;
  end;

  TNewRenoControllerFactory = class sealed(TInterfacedObject, ICongestionControllerFactory)
  public
    function CreateController(AMaxUdpPayloadSize: Int32): ICongestionController;
    function RequiresPacing: Boolean;
  end;

implementation

{ TNewRenoController }

constructor TNewRenoController.Create(ADatagramSize: Int32);
begin
  inherited Create;
  TCongestionLimits.CheckDatagramSize(ADatagramSize);
  FDatagramSize := ADatagramSize;
  FWindow := TCongestionLimits.InitialWindow(ADatagramSize);
  FThreshold := High(Int64);
end;

procedure TNewRenoController.OnPacketSent(ANow: TQuicInstant; const APacket: TQuicSentPacketInfo);
begin
  // the window follows acknowledgments and congestion events only
end;

procedure TNewRenoController.OnPacketLost(ANow: TQuicInstant; const APacket: TQuicLostPacketInfo);
begin
  // the loss as a whole comes with OnCongestionEvent
end;

procedure TNewRenoController.OnPacketsAcked(ANow: TQuicInstant; const AAck: TQuicAckSummary;
  const ARtt: TQuicRttSnapshot; const ARate: TQuicRateSample);
var
  LBytes, LStep: UInt64;
begin
  // no growth when the window was not used (RFC 9002 7.8) or in recovery (B.5)
  if (AAck.NewlyAckedBytes <= 0) or AAck.AppLimited or
    (FInRecovery and (AAck.LargestAckedSentAt <= FRecoveryStart)) then
    Exit;
  LBytes := UInt64(AAck.NewlyAckedBytes);
  if LBytes > UInt64(MaxWindow) then
    LBytes := UInt64(MaxWindow);
  if FWindow < FThreshold then
    Inc(FWindow, Int64(LBytes))
  else
  begin
    // one datagram per window acknowledged; the remainder is carried (RFC 9002 B.5)
    Inc(FAvoidanceCredit, LBytes * UInt64(FDatagramSize));
    LStep := FAvoidanceCredit div UInt64(FWindow);
    Dec(FAvoidanceCredit, LStep * UInt64(FWindow));
    Inc(FWindow, Int64(LStep));
  end;
  if FWindow > MaxWindow then
    FWindow := MaxWindow;
end;

procedure TNewRenoController.OnCongestionEvent(ANow: TQuicInstant; ASentTime: TQuicInstant;
  APersistent, AFromEcn: Boolean; ALostBytes: Int64);
begin
  // one reduction per recovery period (RFC 9002 B.6)
  if not (FInRecovery and (ASentTime <= FRecoveryStart)) then
  begin
    FInRecovery := True;
    FHadEvent := True;
    FRecoveryStart := ANow;
    FThreshold := FWindow div 2;
    FWindow := FThreshold;
    if FWindow < TCongestionLimits.MinimumWindow(FDatagramSize) then
      FWindow := TCongestionLimits.MinimumWindow(FDatagramSize);
    FAvoidanceCredit := 0;
  end;
  if APersistent then
  begin
    // RFC 9002 7.6.2, B.8
    FWindow := TCongestionLimits.MinimumWindow(FDatagramSize);
    FInRecovery := False;
    FAvoidanceCredit := 0;
  end;
end;

procedure TNewRenoController.OnMaxUdpPayloadSizeChanged(ASize: Int32);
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
  FAvoidanceCredit := 0;
end;

function TNewRenoController.SlowStartThreshold: Int64;
begin
  Result := FThreshold;
end;

function TNewRenoController.CongestionWindow: Int64;
begin
  Result := FWindow;
end;

function TNewRenoController.PacingRate(const ARtt: TQuicRttSnapshot): UInt64;
begin
  Result := 0;
end;

function TNewRenoController.Clone: ICongestionController;
var
  LCopy: TNewRenoController;
begin
  LCopy := TNewRenoController.Create(FDatagramSize);
  Result := LCopy;
  LCopy.FWindow := FWindow;
  LCopy.FThreshold := FThreshold;
  LCopy.FAvoidanceCredit := FAvoidanceCredit;
  LCopy.FRecoveryStart := FRecoveryStart;
  LCopy.FInRecovery := FInRecovery;
  LCopy.FHadEvent := FHadEvent;
end;

function TNewRenoController.HoldsAppLimited: Boolean;
begin
  Result := False;
end;

{ TNewRenoControllerFactory }

function TNewRenoControllerFactory.CreateController(
  AMaxUdpPayloadSize: Int32): ICongestionController;
begin
  Result := TNewRenoController.Create(AMaxUdpPayloadSize);
end;

function TNewRenoControllerFactory.RequiresPacing: Boolean;
begin
  Result := False;
end;

end.
