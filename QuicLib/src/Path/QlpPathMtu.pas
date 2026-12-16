{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpPathMtu;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicCommonTypes,
  QlpQuicTimeMath,
  QlpRecoveryTypes;

type
  /// <summary>Where the search for the datagram size of a path stands (RFC 8899 5.2). QUIC has
  /// no error state: a path that does not answer a PATH_CHALLENGE in a datagram of 1200 bytes
  /// fails its validation (RFC 9000 8.2.1).</summary>
  TPathMtuPhase = (
    /// <summary>Discovery is off for the path: it sends 1200 bytes.</summary>
    Disabled,
    /// <summary>The path carries the size it has, and a search starts when it is due.</summary>
    Base,
    /// <summary>A larger size is being looked for.</summary>
    Searching,
    /// <summary>The size is settled until the raise timer runs out.</summary>
    SearchComplete);

  /// <summary>The datagram size of one path (RFC 9000 14.3, RFC 8899): the size found so far,
  /// the search for a larger one, and the signs of a black hole. Data in, verdict out: it holds
  /// no clock and sends nothing; the connection builds the probe packets and reports what
  /// becomes of them. Start sets a path up; a new instance has no size yet. Each path owns
  /// one.</summary>
  TPathMtu = class sealed(TObject)
  public const
    /// <summary>The size every path carries (RFC 9000 14), the BASE_PLPMTU and MIN_PLPMTU of
    /// RFC 8899 5.1.2.</summary>
    Floor = TCongestionLimits.MinUdpPayloadSize;
    /// <summary>The probes of one size that are lost before it is taken not to pass (RFC 8899
    /// 5.1.2 MAX_PROBES), and the probes at the size in use that are lost before the path is a
    /// black hole.</summary>
    MaxProbes = 3;
    /// <summary>The search ends when a size that failed is less than this above the size
    /// carried.</summary>
    MinStep = 20;
    /// <summary>How long a settled size stands before a larger one is looked for again, in
    /// microseconds (RFC 8899 5.1.1 PMTU_RAISE_TIMER).</summary>
    RaiseInterval = TQuicDuration(600000000);
    /// <summary>The packets above the floor declared lost, with none of that size acknowledged,
    /// that make a path suspect of being a black hole (RFC 8899 4.3).</summary>
    BlackHoleThreshold = 3;
    /// <summary>How long the floor holds after a black hole before a search starts again, in
    /// microseconds.</summary>
    BlackHoleCoolOff = TQuicDuration(60000000);
  strict private
  var
    FPhase: TPathMtuPhase;
    // the PLPMTU: what the path is known to carry
    FCurrent: Int32;
    // the smallest size known not to pass; 0 while none is
    FFailedAbove: Int32;
    // the size of the probe in flight, or of the one being repeated
    FProbed: Int32;
    // the probes of FProbed lost so far
    FProbeCount: Int32;
    FProbeInFlight: Boolean;
    FNextSearchAt: TQuicInstant;
    // the packets above the floor declared lost since one was last acknowledged, and when the
    // first of them was sent
    FLargeLost: Int32;
    FFirstLargeLossSentAt: TQuicInstant;
    // a packet of the floor, sent after the first packet of those was sent, was acknowledged
    FSmallAcked: Boolean;
    // whether the path is suspect and probes at the size in use are to show it, and how many were
    // lost
    FConfirming: Boolean;
    FConfirmLost: Int32;
    // the largest size that is not known to fail, within the ceiling
    function Top(ACeiling: Int32): Int32;
    // ends the search when nothing is left to try
    procedure Settle(ANow: TQuicInstant; ACeiling: Int32);
  public
    /// <summary>A path at the floor: searching once due when AEnabled, else disabled.</summary>
    procedure Start(AEnabled: Boolean);
    /// <summary>Takes over the whole state of ASource, the search and its probe
    /// included.</summary>
    procedure Assign(ASource: TPathMtu);
    /// <summary>Whether a probe may be due at ANow: a cheap test for the send path, which
    /// TryNextProbe answers in full.</summary>
    function CanSearch(ANow: TQuicInstant): Boolean; inline;
    /// <summary>The size of the next probe, within ACeiling, the largest payload the path may
    /// carry, when one is to be sent at ANow; the caller reports it sent with OnProbeSent. The
    /// first probe of a search is at the ceiling, as a path of an ordinary link settles there
    /// at once; after a failure it is the middle of what is left (RFC 8899 5.3.2). While a
    /// confirmation is under way (BeginConfirmation) it is the size in use, whatever the
    /// phase.</summary>
    function TryNextProbe(ANow: TQuicInstant; ACeiling: Int32; out ASize: Int32): Boolean;
    /// <summary>The probe is sent: one is in flight until it is acknowledged or lost.</summary>
    procedure OnProbeSent(ASize: Int32);
    /// <summary>The probe in flight was acknowledged: the size is carried, and a path that was
    /// being confirmed passed. True when the size of the path grew. An answer to no probe in
    /// flight does nothing.</summary>
    function OnProbeAcked(ANow: TQuicInstant; ACeiling: Int32): Boolean;
    /// <summary>The probe in flight was declared lost. A size is given up only after MaxProbes
    /// losses, as one is not a verdict on the path (RFC 8899 5.1.3, 5.3.1). A probe at the size
    /// in use counts only while a confirmation is under way.</summary>
    procedure OnProbeLost(ANow: TQuicInstant; ACeiling: Int32);
    /// <summary>A packet above the floor, no probe, sent at ASentAt, was declared
    /// lost.</summary>
    procedure OnLargeLost(ASentAt: TQuicInstant);
    /// <summary>A packet of ASize bytes, sent at ASentAt, was acknowledged: one above the floor
    /// shows that the path carries them, one at the floor sent after the first of the packets
    /// above it that were lost was sent shows that it still carries the floor.</summary>
    procedure OnAcked(ASize: Int32; ASentAt: TQuicInstant);
    /// <summary>Whether the path may drop the packets above the floor: BlackHoleThreshold of
    /// them were lost, none acknowledged since, and the floor still passes. A congested path
    /// that drops the tail of a burst looks the same, so this only calls for
    /// BeginConfirmation.</summary>
    function IsSuspect: Boolean;
    /// <summary>Whether MaxProbes probes at the size in use were lost during a confirmation,
    /// none of the packets above the floor acknowledged since: the path is a black hole (RFC
    /// 8899 4.3). Asked once the acknowledgments of a frame are in.</summary>
    function IsBlackHole: Boolean;
    /// <summary>Probes at the size in use are to show whether the path carries it (RFC 8899
    /// 4.3): TryNextProbe gives that size until one is acknowledged, or MaxProbes of them are
    /// lost.</summary>
    procedure BeginConfirmation;
    /// <summary>The size falls to the floor, and no search starts before BlackHoleCoolOff is
    /// out.</summary>
    procedure OnBlackHole(ANow: TQuicInstant);
    /// <summary>The path is left with a probe in flight, whose fate is no longer
    /// reported.</summary>
    procedure AbandonProbe;

    /// <summary>The size of the UDP payloads sent on the path.</summary>
    property Current: Int32 read FCurrent;
    property Phase: TPathMtuPhase read FPhase;
    /// <summary>Whether no search is under way.</summary>
    function SearchDone: Boolean;
  end;

implementation

{ TPathMtu }

procedure TPathMtu.Start(AEnabled: Boolean);
begin
  FCurrent := Floor;
  FFailedAbove := 0;
  FProbed := 0;
  FProbeCount := 0;
  FProbeInFlight := False;
  FNextSearchAt := 0;
  FLargeLost := 0;
  FFirstLargeLossSentAt := 0;
  FSmallAcked := False;
  FConfirming := False;
  FConfirmLost := 0;
  if AEnabled then
    FPhase := TPathMtuPhase.Base
  else
    FPhase := TPathMtuPhase.Disabled;
end;

procedure TPathMtu.Assign(ASource: TPathMtu);
begin
  FPhase := ASource.FPhase;
  FCurrent := ASource.FCurrent;
  FFailedAbove := ASource.FFailedAbove;
  FProbed := ASource.FProbed;
  FProbeCount := ASource.FProbeCount;
  FProbeInFlight := ASource.FProbeInFlight;
  FNextSearchAt := ASource.FNextSearchAt;
  FLargeLost := ASource.FLargeLost;
  FFirstLargeLossSentAt := ASource.FFirstLargeLossSentAt;
  FSmallAcked := ASource.FSmallAcked;
  FConfirming := ASource.FConfirming;
  FConfirmLost := ASource.FConfirmLost;
end;

function TPathMtu.SearchDone: Boolean;
begin
  Result := FPhase <> TPathMtuPhase.Searching;
end;

function TPathMtu.Top(ACeiling: Int32): Int32;
begin
  Result := ACeiling;
  if (FFailedAbove > 0) and (FFailedAbove - 1 < Result) then
    Result := FFailedAbove - 1;
end;

procedure TPathMtu.Settle(ANow: TQuicInstant; ACeiling: Int32);
begin
  if FPhase <> TPathMtuPhase.Searching then
    Exit;
  if (Top(ACeiling) <= FCurrent) or
    ((FFailedAbove > 0) and (FFailedAbove - FCurrent < MinStep)) then
  begin
    FPhase := TPathMtuPhase.SearchComplete;
    FProbeCount := 0;
    FNextSearchAt := TQuicTimeMath.Add(ANow, RaiseInterval);
  end;
end;

function TPathMtu.CanSearch(ANow: TQuicInstant): Boolean;
begin
  Result := (FPhase <> TPathMtuPhase.Disabled) and (not FProbeInFlight) and
    (FConfirming or (FPhase = TPathMtuPhase.Searching) or (ANow >= FNextSearchAt));
end;

function TPathMtu.TryNextProbe(ANow: TQuicInstant; ACeiling: Int32;
  out ASize: Int32): Boolean;
begin
  ASize := 0;
  if not CanSearch(ANow) then
    Exit(False);
  if FConfirming then
  begin
    // the search goes on from the size in use when it is over, with its count of probes anew
    FProbeCount := 0;
    ASize := FCurrent;
    Exit(True);
  end;
  if FPhase <> TPathMtuPhase.Searching then
  begin
    // a search begins, or begins again with the raise timer: nothing is known to fail
    FPhase := TPathMtuPhase.Searching;
    FFailedAbove := 0;
    FProbeCount := 0;
  end;
  Settle(ANow, ACeiling);
  if FPhase <> TPathMtuPhase.Searching then
    Exit(False);
  if FProbeCount > 0 then
    ASize := FProbed
  else if FFailedAbove = 0 then
    ASize := ACeiling
  else
    ASize := (FCurrent + FFailedAbove) div 2;
  Result := True;
end;

procedure TPathMtu.OnProbeSent(ASize: Int32);
begin
  FProbed := ASize;
  FProbeInFlight := True;
end;

function TPathMtu.OnProbeAcked(ANow: TQuicInstant; ACeiling: Int32): Boolean;
begin
  Result := False;
  if not FProbeInFlight then
    Exit;
  FProbeInFlight := False;
  // a search probe is always above the size in use
  if FProbed = FCurrent then
  begin
    FConfirming := False;
    FConfirmLost := 0;
    Exit;
  end;
  FProbeCount := 0;
  if FProbed > FCurrent then
  begin
    FCurrent := FProbed;
    Result := True;
  end;
  Settle(ANow, ACeiling);
end;

procedure TPathMtu.OnProbeLost(ANow: TQuicInstant; ACeiling: Int32);
begin
  if not FProbeInFlight then
    Exit;
  FProbeInFlight := False;
  if FProbed = FCurrent then
  begin
    if FConfirming then
      Inc(FConfirmLost);
    Exit;
  end;
  Inc(FProbeCount);
  if FProbeCount >= MaxProbes then
  begin
    FFailedAbove := FProbed;
    FProbeCount := 0;
  end;
  Settle(ANow, ACeiling);
end;

procedure TPathMtu.OnLargeLost(ASentAt: TQuicInstant);
begin
  if FCurrent <= Floor then
    Exit;
  if FLargeLost = 0 then
    FFirstLargeLossSentAt := ASentAt;
  Inc(FLargeLost);
end;

procedure TPathMtu.OnAcked(ASize: Int32; ASentAt: TQuicInstant);
begin
  if ASize > Floor then
  begin
    FLargeLost := 0;
    FSmallAcked := False;
    FConfirming := False;
    FConfirmLost := 0;
  end
  else if (FLargeLost >= BlackHoleThreshold) and (ASentAt > FFirstLargeLossSentAt) then
    FSmallAcked := True;
end;

function TPathMtu.IsBlackHole: Boolean;
begin
  Result := FConfirming and (FConfirmLost >= MaxProbes);
end;

function TPathMtu.IsSuspect: Boolean;
begin
  Result := (FCurrent > Floor) and FSmallAcked and not FConfirming;
end;

procedure TPathMtu.BeginConfirmation;
begin
  FConfirming := True;
  FConfirmLost := 0;
  FLargeLost := 0;
  FSmallAcked := False;
end;

procedure TPathMtu.OnBlackHole(ANow: TQuicInstant);
begin
  FCurrent := Floor;
  FPhase := TPathMtuPhase.Base;
  FNextSearchAt := TQuicTimeMath.Add(ANow, BlackHoleCoolOff);
  FFailedAbove := 0;
  FProbeCount := 0;
  FProbeInFlight := False;
  FLargeLost := 0;
  FSmallAcked := False;
  FConfirming := False;
  FConfirmLost := 0;
end;

procedure TPathMtu.AbandonProbe;
begin
  FProbeInFlight := False;
end;

end.
