{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpEcnValidator;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicCommonTypes,
  QlpQuicTimeMath,
  QlpRecoveryTypes;

type
  /// <summary>RFC 9000 A.4.</summary>
  TQuicEcnState = (Testing, Unknown, Capable, Failed);

  /// <summary>What of the validation belongs to a path, to be put back with it (RFC 9000 9.4).
  /// Pass by const or var.</summary>
  TEcnPathState = record
    State: TQuicEcnState;
    /// <summary>The packets marked while testing, and when the first of them was
    /// sent.</summary>
    TestingSent: Int32;
    TestingStart: TQuicInstant;
    /// <summary>The packets sent marked on the path, and the lost ones of them.</summary>
    Sent, Lost: UInt64;
    /// <summary>The newest mark acknowledged, and the marks sent after it that have been lost
    /// since it was.</summary>
    LargestAckedMark: UInt64;
    LostInARow: Int32;
    /// <summary>The first mark this validation counts: the marks below it belong to an earlier
    /// one, of another path or before a retest.</summary>
    FirstMark: UInt64;
    /// <summary>The marks from ForeignFrom up to, but not including, ForeignTo went out while
    /// the connection was away from the path: they are of other paths and count for nothing
    /// here. After more than one absence the range spans them all.</summary>
    ForeignFrom, ForeignTo: UInt64;
    /// <summary>The first mark not yet sent when the state was saved.</summary>
    SavedAt: UInt64;
    /// <summary>Marking was suspended by probe timeouts, in Unknown: the next acknowledgment
    /// decides.</summary>
    Suspended: Boolean;
    /// <summary>This testing is the retest that follows a suspension, in Testing.</summary>
    Retest: Boolean;
  end;

  /// <summary>
  /// Whether to mark, and the validation of what the peer reports (RFC 9000 13.4.2, A.4). Data
  /// in, verdict out; the counts the peer reports and the packets marked are those of the
  /// connection, whatever the path. A mark is the number of a packet sent marked, over all
  /// paths, from 1; the validation of a path counts the marks from its FirstMark on, less those
  /// sent while the connection was on another path. Single-threaded.
  /// </summary>
  TEcnValidator = class sealed(TObject)
  public const
    /// <summary>RFC 9000 13.4.2: the first ten packets, or three probe timeouts.</summary>
    TestingPackets = 10;
    TestingPtos = 3;
    /// <summary>The probe timeouts in a row, while marking, after which marking is suspended:
    /// the path may be dropping what is marked.</summary>
    SuspendPtos = 2;
    /// <summary>The marked packets lost, each sent after the newest one acknowledged, after
    /// which a capable path is suspended.</summary>
    SuspendLosses = 3;
  strict private
  var
    FPath: TEcnPathState;
    FNextMark: UInt64;
    // the probe timeouts since the last acknowledgment that showed progress
    FPtosInARow: Int32;
    // ECT(0) packets sent, and the counts last accepted, of each space
    FSentMarked: array[TQuicPacketSpace] of UInt64;
    FAcked: array[TQuicPacketSpace] of TQuicEcnCounts;
    function AllMarkedLost: Boolean;
    function IsOwnMark(AMark: UInt64): Boolean;
    function GetPhase: TQuicEcnPhase;
    procedure Enter(AState: TQuicEcnState);
    procedure EndTesting;
    procedure Suspend;
    procedure StartTesting(ARetest: Boolean);
  public
    constructor Create;
    /// <summary>The codepoint for the next datagram: ECT(0) while testing and once capable, and
    /// nothing otherwise. APto is the path's probe timeout.</summary>
    function Codepoint(ANow: TQuicInstant; APto: TQuicDuration): TQuicEcn;
    /// <summary>A packet went out marked ECT(0); returns its mark.</summary>
    function OnMarkedSent(ASpace: TQuicPacketSpace; ANow: TQuicInstant): UInt64;
    /// <summary>The packet with the mark AMark was declared lost. When all the marks of the
    /// validation of the path have been once testing is over, it fails (RFC 9000 A.4), unless
    /// marking is suspended; a mark of another validation or of another path counts for
    /// nothing. A path that is Capable is suspended once SuspendLosses marks sent after the
    /// newest one acknowledged have been lost: a peer that goes on acknowledging what is not
    /// marked keeps a probe timeout from showing that the path drops what is. A loss among
    /// marks that got through does not count.</summary>
    procedure OnMarkedLost(AMark: UInt64);
    /// <summary>
    /// A probe timeout fired. The validator counts the timeouts in a row itself, from the
    /// acknowledgments it is shown: any that raises the largest acknowledged or newly
    /// acknowledges a mark ends the row, whatever the loss detector does with its backoff (a
    /// client keeps it until the server has validated its address, and discarding the Initial
    /// keys ends it). From the second on, a path that is marking (testing or Capable) stops,
    /// and the next acknowledgment decides: the outage was not of the marks when it newly
    /// acknowledges one of them, and else the path is tested again, with the marks sent from
    /// then on. A retest ends its testing instead, which fails when every mark is lost, so that
    /// a path that drops what is marked ends in Failed. RFC 9000 13.4.2.2 lets an endpoint
    /// stop setting ECT, and validate again at any time.
    /// </summary>
    procedure OnProbeTimeout;
    /// <summary>
    /// One ACK frame of ASpace that newly acknowledged ANewlyMarked of the packets sent marked,
    /// the largest of them with the mark ALargestNewMark (0 when none): only a mark of this
    /// validation validates the path. ALargestIncreased: it raised the largest acknowledged of
    /// the space; the counts of any other do not count, and cannot fail validation (RFC 9000
    /// 13.4.2.1). Returns True when the CE count rose: a congestion event (RFC 9000 13.4.2.1,
    /// RFC 9002 7.3.1).
    /// </summary>
    function OnAck(ASpace: TQuicPacketSpace; AHasCounts: Boolean; const ACounts: TQuicEcnCounts;
      ANewlyMarked, ALargestNewMark: UInt64; ALargestIncreased: Boolean): Boolean;
    /// <summary>A path with another IP address: testing again (RFC 9000 9.4).</summary>
    procedure Restart;
    /// <summary>
    /// The path's state, for a revert or a return (RFC 9000 9.3, 9.4). The copy is a snapshot:
    /// the losses and acknowledgments of the marks of the path left that arrive while the
    /// connection is on the new path never reach it, and once it is restored, what was sent
    /// marked in between is not of it. A restored path may so stay Unknown where it would have
    /// failed, or miss a Capable.
    /// </summary>
    procedure SavePath(out APath: TEcnPathState);
    procedure RestorePath(const APath: TEcnPathState);

    property State: TQuicEcnState read FPath.State;
    property Phase: TQuicEcnPhase read GetPhase;
  end;

implementation

{ TEcnValidator }

constructor TEcnValidator.Create;
begin
  inherited Create;
  FNextMark := 1;
  FPath.State := TQuicEcnState.Testing;
  FPath.FirstMark := FNextMark;
end;

function TEcnValidator.AllMarkedLost: Boolean;
begin
  Result := (FPath.Sent > 0) and (FPath.Lost >= FPath.Sent);
end;

function TEcnValidator.GetPhase: TQuicEcnPhase;
begin
  case FPath.State of
    TQuicEcnState.Testing:
      if FPath.Retest then
        Result := TQuicEcnPhase.Retesting
      else
        Result := TQuicEcnPhase.Testing;
    TQuicEcnState.Unknown:
      if FPath.Suspended then
        Result := TQuicEcnPhase.Suspended
      else
        Result := TQuicEcnPhase.Unknown;
    TQuicEcnState.Capable:
      Result := TQuicEcnPhase.Capable;
  else
    Result := TQuicEcnPhase.Failed;
  end;
end;

function TEcnValidator.IsOwnMark(AMark: UInt64): Boolean;
begin
  Result := (AMark >= FPath.FirstMark) and
    ((AMark < FPath.ForeignFrom) or (AMark >= FPath.ForeignTo));
end;

procedure TEcnValidator.Enter(AState: TQuicEcnState);
begin
  FPath.State := AState;
  FPath.Suspended := False;
  FPath.Retest := False;
end;

procedure TEcnValidator.EndTesting;
begin
  Enter(TQuicEcnState.Unknown);
  if AllMarkedLost then
    Enter(TQuicEcnState.Failed);
end;

procedure TEcnValidator.Suspend;
begin
  Enter(TQuicEcnState.Unknown);
  FPath.Suspended := True;
end;

procedure TEcnValidator.StartTesting(ARetest: Boolean);
begin
  Enter(TQuicEcnState.Testing);
  FPath.Retest := ARetest;
  FPath.TestingSent := 0;
  FPath.TestingStart := 0;
  FPath.Sent := 0;
  FPath.Lost := 0;
  FPath.LostInARow := 0;
  // the marks sent so far, of the path left or before the retest, are not of this testing
  FPath.FirstMark := FNextMark;
end;

function TEcnValidator.Codepoint(ANow: TQuicInstant; APto: TQuicDuration): TQuicEcn;
begin
  if (FPath.State = TQuicEcnState.Testing) and ((FPath.TestingSent >= TestingPackets) or
    ((FPath.TestingSent > 0) and
    (TQuicTimeMath.Since(ANow, FPath.TestingStart) >= TestingPtos * APto))) then
    EndTesting;
  if FPath.State in [TQuicEcnState.Testing, TQuicEcnState.Capable] then
    Result := TQuicEcn.Ect0
  else
    Result := TQuicEcn.NotEct;
end;

function TEcnValidator.OnMarkedSent(ASpace: TQuicPacketSpace; ANow: TQuicInstant): UInt64;
begin
  Result := FNextMark;
  Inc(FNextMark);
  Inc(FSentMarked[ASpace]);
  Inc(FPath.Sent);
  if FPath.State = TQuicEcnState.Testing then
  begin
    if FPath.TestingSent = 0 then
      FPath.TestingStart := ANow;
    Inc(FPath.TestingSent);
  end;
end;

procedure TEcnValidator.OnMarkedLost(AMark: UInt64);
begin
  if not IsOwnMark(AMark) then
    Exit;
  Inc(FPath.Lost);
  if (FPath.State = TQuicEcnState.Capable) and (AMark > FPath.LargestAckedMark) then
  begin
    Inc(FPath.LostInARow);
    if FPath.LostInARow >= SuspendLosses then
    begin
      FPath.LostInARow := 0;
      Suspend;
    end;
  end;
  // a suspension waits for the next acknowledgment, which decides, losses or not
  if (FPath.State = TQuicEcnState.Unknown) and not FPath.Suspended and AllMarkedLost then
    Enter(TQuicEcnState.Failed);
end;

procedure TEcnValidator.OnProbeTimeout;
begin
  Inc(FPtosInARow);
  if FPtosInARow < SuspendPtos then
    Exit;
  case FPath.State of
    TQuicEcnState.Capable:
      Suspend;
    // nothing marked yet is nothing to suspend or end
    TQuicEcnState.Testing:
      if FPath.TestingSent > 0 then
      begin
        if FPath.Retest then
          EndTesting
        else
          Suspend;
      end;
  end;
end;

function TEcnValidator.OnAck(ASpace: TQuicPacketSpace; AHasCounts: Boolean;
  const ACounts: TQuicEcnCounts; ANewlyMarked, ALargestNewMark: UInt64;
  ALargestIncreased: Boolean): Boolean;
var
  LPrevious: TQuicEcnCounts;
  LFailed: Boolean;
begin
  Result := False;
  if ALargestIncreased or (ANewlyMarked > 0) then
    FPtosInARow := 0;
  if (ALargestNewMark > FPath.LargestAckedMark) and IsOwnMark(ALargestNewMark) then
  begin
    FPath.LargestAckedMark := ALargestNewMark;
    FPath.LostInARow := 0;
  end;
  if not ALargestIncreased then
    Exit;
  LPrevious := FAcked[ASpace];
  LFailed := False;
  if FPath.State <> TQuicEcnState.Failed then
  begin
    // RFC 9000 13.4.2.1: no counts for marked packets newly acknowledged, a count that went
    // down, a rise short of the packets newly acknowledged, more ECT(0) than was sent, and
    // ECT(1) where there was none before, since it is never sent
    if (ANewlyMarked > 0) and not AHasCounts then
      LFailed := True
    else if AHasCounts then
    begin
      if (ACounts.Ect0 < LPrevious.Ect0) or (ACounts.Ect1 < LPrevious.Ect1) or
        (ACounts.Ce < LPrevious.Ce) then
        LFailed := True
      else
        // the subtractions are safe here, whatever the evaluation of Boolean operators
        LFailed := ((ACounts.Ect0 - LPrevious.Ect0) + (ACounts.Ce - LPrevious.Ce) <
          ANewlyMarked) or (ACounts.Ect0 > FSentMarked[ASpace]) or
          (ACounts.Ect1 > LPrevious.Ect1);
    end;
  end;
  // the counts the peer has go on from where it has them, however the frame was judged
  if AHasCounts then
  begin
    if ACounts.Ect0 > LPrevious.Ect0 then
      FAcked[ASpace].Ect0 := ACounts.Ect0;
    if ACounts.Ect1 > LPrevious.Ect1 then
      FAcked[ASpace].Ect1 := ACounts.Ect1;
    if ACounts.Ce > LPrevious.Ce then
      FAcked[ASpace].Ce := ACounts.Ce;
  end;
  if FPath.State = TQuicEcnState.Failed then
    Exit;
  if LFailed then
  begin
    Enter(TQuicEcnState.Failed);
    Exit;
  end;
  // only a mark of this validation tells the path from one that drops what is marked: the
  // acknowledgment of what went before a move or a retest proves nothing of it (RFC 9000 A.4)
  if IsOwnMark(ALargestNewMark) then
  begin
    if FPath.State in [TQuicEcnState.Testing, TQuicEcnState.Unknown] then
      Enter(TQuicEcnState.Capable);
  end
  else if (FPath.State = TQuicEcnState.Unknown) and FPath.Suspended then
    // the path works, unmarked, and nothing says what it does with the marks: test again
    StartTesting(True);
  Result := AHasCounts and (ACounts.Ce > LPrevious.Ce) and
    (FPath.State in [TQuicEcnState.Testing, TQuicEcnState.Capable]);
end;

procedure TEcnValidator.Restart;
begin
  StartTesting(False);
end;

procedure TEcnValidator.SavePath(out APath: TEcnPathState);
begin
  APath := FPath;
  APath.SavedAt := FNextMark;
end;

procedure TEcnValidator.RestorePath(const APath: TEcnPathState);
begin
  FPath := APath;
  // a range already there starts earlier, and is widened
  if FPath.ForeignTo <= FPath.ForeignFrom then
    FPath.ForeignFrom := FPath.SavedAt;
  FPath.ForeignTo := FNextMark;
end;

end.
