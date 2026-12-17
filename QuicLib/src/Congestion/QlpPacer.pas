{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpPacer;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicCommonTypes,
  QlpQuicTimeMath,
  QlpRecoveryTypes;

type
  /// <summary>
  /// A leaky bucket for the packets in flight (RFC 9002 7.7). It holds the initial congestion
  /// window or what the window passes in 2 ms, whichever is more, and 256 datagrams at most.
  /// Paced, it refills with time; unpaced, only when bytes leave flight, which limits the burst
  /// without spacing it. Only packets in flight are held by it and reported to it.
  /// Single-threaded; reads no clock.
  /// </summary>
  TPacer = class sealed(TObject)
  public const
    MaxBurstDatagrams = 256;
  strict private const
    // tokens are bytes times the microseconds of a second: no refill is rounded away
    Scale = UInt64(1000000);
    // faster than this is not paced
    MaxRate = UInt64(1) shl 40;
    // long enough that a coarse timer does not hold the rate down
    BurstInterval = UInt64(2000);
  strict private
  var
    FDatagramSize: Int32;
    FCapacity, FTokens: UInt64;
    FRefilledAt: TQuicInstant;
    FPaced, FStarted: Boolean;
    class function RateOf(ACongestionWindow: Int64; ASmoothedRtt: TQuicDuration;
      APacingRate: UInt64): UInt64; static;
    procedure Resize(ACongestionWindow: Int64; ASmoothedRtt: TQuicDuration);
    procedure Refill(ANow: TQuicInstant; ARate: UInt64);
  public
    /// <summary>The bucket starts full. Raises EQuicArgumentException for a datagram size
    /// RFC 9000 14 does not allow.</summary>
    constructor Create(ADatagramSize: Int32; APaced: Boolean);

    procedure OnMaxUdpPayloadSizeChanged(ASize: Int32);
    /// <summary>
    /// When a packet of ABytes may leave: ANow when it may leave at once. APacingRate is the
    /// controller's, in bytes per second; 0 derives 5/4 of the window per round-trip time.
    /// Unpaced, a packet that may not leave at once gets High(TQuicInstant): not before the
    /// next OnFlightReduced. Compare the result; do not add to it.
    /// </summary>
    function ReleaseTime(ANow: TQuicInstant; ABytes: Int32; ACongestionWindow: Int64;
      ASmoothedRtt: TQuicDuration; APacingRate: UInt64): TQuicInstant;
    /// <summary>A packet in flight of ABytes was sent.</summary>
    procedure OnPacketSent(ABytes: Int32);
    /// <summary>Bytes in flight were acknowledged, declared lost or discarded: an unpaced
    /// bucket fills.</summary>
    procedure OnFlightReduced;
  end;

implementation

{ TPacer }

constructor TPacer.Create(ADatagramSize: Int32; APaced: Boolean);
begin
  inherited Create;
  TCongestionLimits.CheckDatagramSize(ADatagramSize);
  FDatagramSize := ADatagramSize;
  FPaced := APaced;
  FCapacity := UInt64(TCongestionLimits.InitialWindow(ADatagramSize)) * Scale;
  FTokens := FCapacity;
end;

procedure TPacer.OnMaxUdpPayloadSizeChanged(ASize: Int32);
var
  LLimit: UInt64;
begin
  TCongestionLimits.CheckDatagramSize(ASize);
  FDatagramSize := ASize;
  // the next release time sizes the bucket again
  LLimit := UInt64(MaxBurstDatagrams) * UInt64(ASize) * Scale;
  if FCapacity > LLimit then
    FCapacity := LLimit;
  if FTokens > FCapacity then
    FTokens := FCapacity;
end;

procedure TPacer.Resize(ACongestionWindow: Int64; ASmoothedRtt: TQuicDuration);
var
  LBytes, LInitial, LLimit: UInt64;
begin
  LLimit := UInt64(MaxBurstDatagrams) * UInt64(FDatagramSize);
  // a window too large to multiply, or no round-trip time, gives the largest bucket
  if (ASmoothedRtt = 0) or (UInt64(ACongestionWindow) > High(UInt64) div BurstInterval) then
    LBytes := LLimit
  else
    LBytes := UInt64(ACongestionWindow) * BurstInterval div ASmoothedRtt;
  LInitial := UInt64(TCongestionLimits.InitialWindow(FDatagramSize));
  if LBytes < LInitial then
    LBytes := LInitial;
  if LBytes > LLimit then
    LBytes := LLimit;
  FCapacity := LBytes * Scale;
  if FTokens > FCapacity then
    FTokens := FCapacity;
end;

procedure TPacer.OnFlightReduced;
begin
  if not FPaced then
    FTokens := FCapacity;
end;

class function TPacer.RateOf(ACongestionWindow: Int64; ASmoothedRtt: TQuicDuration;
  APacingRate: UInt64): UInt64;
begin
  if APacingRate <> 0 then
    Exit(APacingRate);
  if (ASmoothedRtt = 0) or (ASmoothedRtt > High(UInt64) div 4) or
    (ACongestionWindow > Int64(MaxRate)) then
    Exit(MaxRate);
  // rate = 1.25 * congestion_window / smoothed_rtt
  Result := UInt64(ACongestionWindow) * (5 * Scale) div (4 * ASmoothedRtt);
  if Result = 0 then
    Result := 1;
end;

procedure TPacer.Refill(ANow: TQuicInstant; ARate: UInt64);
var
  LElapsed: TQuicDuration;
begin
  if not FStarted then
  begin
    FStarted := True;
    FRefilledAt := ANow;
    Exit;
  end;
  LElapsed := TQuicTimeMath.Since(ANow, FRefilledAt);
  if LElapsed = 0 then
    Exit;
  FRefilledAt := ANow;
  // compared by division, which cannot overflow
  if LElapsed > (FCapacity - FTokens) div ARate then
    FTokens := FCapacity
  else
    Inc(FTokens, ARate * LElapsed);
end;

function TPacer.ReleaseTime(ANow: TQuicInstant; ABytes: Int32; ACongestionWindow: Int64;
  ASmoothedRtt: TQuicDuration; APacingRate: UInt64): TQuicInstant;
var
  LRate, LNeeded: UInt64;
begin
  Resize(ACongestionWindow, ASmoothedRtt);
  LRate := RateOf(ACongestionWindow, ASmoothedRtt, APacingRate);
  if FPaced then
  begin
    Refill(ANow, LRate);
    if LRate >= MaxRate then
      Exit(ANow);
  end;
  // a packet larger than the bucket waits for a full one
  LNeeded := UInt64(ABytes) * Scale;
  if LNeeded > FCapacity then
    LNeeded := FCapacity;
  if FTokens >= LNeeded then
    Exit(ANow);
  if not FPaced then
    Exit(High(TQuicInstant));
  Result := TQuicTimeMath.Add(ANow, (LNeeded - FTokens - 1) div LRate + 1);
end;

procedure TPacer.OnPacketSent(ABytes: Int32);
var
  LSpent: UInt64;
begin
  LSpent := UInt64(ABytes) * Scale;
  if LSpent > FTokens then
    FTokens := 0
  else
    Dec(FTokens, LSpent);
end;

end.
