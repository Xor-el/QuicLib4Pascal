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

  /// <summary>
  /// Whether to mark, and the validation of what the peer reports (RFC 9000 13.4.2, A.4). Data
  /// in, verdict out; the counts the peer reports and the packets marked are those of the
  /// connection, whatever the path. A mark is the number of a packet sent marked, over all
  /// paths, from 1. A validation counts the marks sent since it began: those before are of
  /// another path or of an earlier test. Single-threaded.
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
    FState: TQuicEcnState;
    // the packets marked while testing, and when the first of them was sent
    FTestingSent: Int32;
    FTestingStart: TQuicInstant;
    // the packets of this validation sent marked, and the lost ones of them
    FSent, FLost: UInt64;
    // the newest of its marks acknowledged, and those sent after it that have been lost since
    FLargestAckedMark: UInt64;
    FLostInARow: Int32;
    // the first mark of this validation
    FFirstMark: UInt64;
    // marking was suspended by probe timeouts, in Unknown: the next acknowledgment decides
    FSuspended: Boolean;
    // this testing is a retest, after a suspension or an undecided test, in Testing
    FRetest: Boolean;
    // an acknowledgment of its own marks came while testing and gave no verdict
    FUndecided: Boolean;
    // the marks the ACK frame being read newly acknowledged: of this validation, of others,
    // and the largest of this one
    FAckedOwn, FAckedOther, FLargestAckedOwn: UInt64;
    FNextMark: UInt64;
    // the probe timeouts since the last acknowledgment that showed progress
    FPtosInARow: Int32;
    // ECT(0) packets sent, and the counts last accepted, of each space
    FSentMarked: array[TQuicPacketSpace] of UInt64;
    FAcked: array[TQuicPacketSpace] of TQuicEcnCounts;
    function AllMarkedLost: Boolean;
    function GetPhase: TQuicEcnPhase;
    procedure Enter(AState: TQuicEcnState);
    procedure EndTesting;
    procedure Suspend;
    procedure StartTesting(ARetest: Boolean);
    procedure ContinueTesting;
  public
    constructor Create;
    /// <summary>The codepoint for the next datagram: ECT(0) while testing and once capable, and
    /// nothing otherwise. APto is the path's probe timeout.</summary>
    function Codepoint(ANow: TQuicInstant; APto: TQuicDuration): TQuicEcn;
    /// <summary>A packet went out marked ECT(0); returns its mark.</summary>
    function OnMarkedSent(ASpace: TQuicPacketSpace; ANow: TQuicInstant): UInt64;
    /// <summary>The packet with the mark AMark was declared lost. When all the marks of the
    /// validation of the path have been once testing is over, it fails (RFC 9000 A.4), unless
    /// marking is suspended; a mark of another validation counts for nothing. A path that is
    /// Capable is suspended once SuspendLosses marks sent after the newest one acknowledged
    /// have been lost: a peer that goes on acknowledging what is not marked keeps a probe
    /// timeout from showing that the path drops what is. A loss among marks that got through
    /// does not count.</summary>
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
    /// <summary>The ACK frame being read newly acknowledges the packet sent with the mark
    /// AMark. OnAck takes what was told since the frame before.</summary>
    procedure OnMarkedAcked(AMark: UInt64);
    /// <summary>
    /// One ACK frame of ASpace, after OnMarkedAcked for each marked packet it newly
    /// acknowledged; only a mark of this validation validates the path. ALargestIncreased: it
    /// raised the largest acknowledged of the space; the counts of any other do not count, and
    /// cannot fail validation (RFC 9000 13.4.2.1). The counts cannot be split between paths, so
    /// a rise short of the packets acknowledged, some of them of another validation, neither
    /// fails nor validates, and more packets are marked for the same validation if none would
    /// follow. Returns True when the CE count rose: a congestion event (RFC 9000 13.4.2.1,
    /// RFC 9002 7.3.1).
    /// </summary>
    function OnAck(ASpace: TQuicPacketSpace; AHasCounts: Boolean; const ACounts: TQuicEcnCounts;
      ALargestIncreased: Boolean): Boolean;
    /// <summary>A path with another IP address: testing again (RFC 9000 9.4).</summary>
    procedure Restart;
    /// <summary>A return or a revert to a path used before (RFC 9000 9.3, 9.4): it is tested
    /// again (RFC 9000 13.4.2.2), unless AFailed says its validation had failed.</summary>
    procedure Revisit(AFailed: Boolean);

    property State: TQuicEcnState read FState;
    property Phase: TQuicEcnPhase read GetPhase;
  end;

implementation

{ TEcnValidator }

constructor TEcnValidator.Create;
begin
  inherited Create;
  FNextMark := 1;
  FState := TQuicEcnState.Testing;
  FFirstMark := FNextMark;
end;

function TEcnValidator.AllMarkedLost: Boolean;
begin
  Result := (FSent > 0) and (FLost >= FSent);
end;

function TEcnValidator.GetPhase: TQuicEcnPhase;
begin
  case FState of
    TQuicEcnState.Testing:
      if FRetest then
        Result := TQuicEcnPhase.Retesting
      else
        Result := TQuicEcnPhase.Testing;
    TQuicEcnState.Unknown:
      if FSuspended then
        Result := TQuicEcnPhase.Suspended
      else
        Result := TQuicEcnPhase.Unknown;
    TQuicEcnState.Capable:
      Result := TQuicEcnPhase.Capable;
  else
    Result := TQuicEcnPhase.Failed;
  end;
end;

procedure TEcnValidator.Enter(AState: TQuicEcnState);
begin
  FState := AState;
  FSuspended := False;
  FRetest := False;
  FUndecided := False;
end;

procedure TEcnValidator.EndTesting;
begin
  // no more marks would follow to decide on
  if FUndecided then
  begin
    ContinueTesting;
    Exit;
  end;
  Enter(TQuicEcnState.Unknown);
  if AllMarkedLost then
    Enter(TQuicEcnState.Failed);
end;

procedure TEcnValidator.Suspend;
begin
  Enter(TQuicEcnState.Unknown);
  FSuspended := True;
end;

procedure TEcnValidator.StartTesting(ARetest: Boolean);
begin
  Enter(TQuicEcnState.Testing);
  FRetest := ARetest;
  FTestingSent := 0;
  FTestingStart := 0;
  FSent := 0;
  FLost := 0;
  FLostInARow := 0;
  // the timeouts of before say nothing of what is now being tested
  FPtosInARow := 0;
  // the marks sent so far, of the path left or before the retest, are not of this testing
  FFirstMark := FNextMark;
end;

procedure TEcnValidator.ContinueTesting;
begin
  // the validation stays the same: its marks still in flight go on counting as its own
  Enter(TQuicEcnState.Testing);
  FRetest := True;
  FTestingSent := 0;
  FTestingStart := 0;
end;

function TEcnValidator.Codepoint(ANow: TQuicInstant; APto: TQuicDuration): TQuicEcn;
begin
  if (FState = TQuicEcnState.Testing) and ((FTestingSent >= TestingPackets) or
    ((FTestingSent > 0) and
    (TQuicTimeMath.Since(ANow, FTestingStart) >= TestingPtos * APto))) then
    EndTesting;
  if FState in [TQuicEcnState.Testing, TQuicEcnState.Capable] then
    Result := TQuicEcn.Ect0
  else
    Result := TQuicEcn.NotEct;
end;

function TEcnValidator.OnMarkedSent(ASpace: TQuicPacketSpace; ANow: TQuicInstant): UInt64;
begin
  Result := FNextMark;
  Inc(FNextMark);
  Inc(FSentMarked[ASpace]);
  Inc(FSent);
  if FState = TQuicEcnState.Testing then
  begin
    if FTestingSent = 0 then
      FTestingStart := ANow;
    Inc(FTestingSent);
  end;
end;

procedure TEcnValidator.OnMarkedLost(AMark: UInt64);
begin
  if AMark < FFirstMark then
    Exit;
  Inc(FLost);
  if (FState = TQuicEcnState.Capable) and (AMark > FLargestAckedMark) then
  begin
    Inc(FLostInARow);
    if FLostInARow >= SuspendLosses then
    begin
      FLostInARow := 0;
      Suspend;
    end;
  end;
  // a suspension waits for the next acknowledgment, which decides, losses or not
  if (FState = TQuicEcnState.Unknown) and not FSuspended and AllMarkedLost then
    Enter(TQuicEcnState.Failed);
end;

procedure TEcnValidator.OnProbeTimeout;
begin
  Inc(FPtosInARow);
  if FPtosInARow < SuspendPtos then
    Exit;
  case FState of
    TQuicEcnState.Capable:
      Suspend;
    // nothing marked yet is nothing to suspend or end
    TQuicEcnState.Testing:
      if FTestingSent > 0 then
      begin
        if FRetest then
          EndTesting
        else
          Suspend;
      end;
  end;
end;

procedure TEcnValidator.OnMarkedAcked(AMark: UInt64);
begin
  if AMark < FFirstMark then
  begin
    Inc(FAckedOther);
    Exit;
  end;
  Inc(FAckedOwn);
  if AMark > FLargestAckedOwn then
    FLargestAckedOwn := AMark;
end;

function TEcnValidator.OnAck(ASpace: TQuicPacketSpace; AHasCounts: Boolean;
  const ACounts: TQuicEcnCounts; ALargestIncreased: Boolean): Boolean;
var
  LPrevious: TQuicEcnCounts;
  LOwn, LOther, LLargestOwn: UInt64;
  LFailed, LShort, LUnsure: Boolean;
begin
  Result := False;
  LOwn := FAckedOwn;
  LOther := FAckedOther;
  LLargestOwn := FLargestAckedOwn;
  FAckedOwn := 0;
  FAckedOther := 0;
  FLargestAckedOwn := 0;
  if ALargestIncreased or (LOwn > 0) or (LOther > 0) then
    FPtosInARow := 0;
  if LLargestOwn > FLargestAckedMark then
  begin
    FLargestAckedMark := LLargestOwn;
    FLostInARow := 0;
  end;
  if not ALargestIncreased then
    Exit;
  LPrevious := FAcked[ASpace];
  LFailed := False;
  LUnsure := False;
  if FState <> TQuicEcnState.Failed then
  begin
    // RFC 9000 13.4.2.1: no counts for marked packets newly acknowledged, a count that went
    // down, a rise short of the packets newly acknowledged, more ECT(0) than was sent, and
    // ECT(1) where there was none before, since it is never sent
    if (LOwn > 0) and not AHasCounts then
      LFailed := True
    else if AHasCounts then
    begin
      if (ACounts.Ect0 < LPrevious.Ect0) or (ACounts.Ect1 < LPrevious.Ect1) or
        (ACounts.Ce < LPrevious.Ce) then
        LFailed := True
      else
      begin
        // the subtractions are safe here, whatever the evaluation of Boolean operators
        LShort := (ACounts.Ect0 - LPrevious.Ect0) + (ACounts.Ce - LPrevious.Ce) <
          LOwn + LOther;
        // a rise short of them may be the fault of another path's marks alone
        LUnsure := LShort and (LOther > 0);
        LFailed := (LShort and (LOther = 0)) or (ACounts.Ect0 > FSentMarked[ASpace]) or
          (ACounts.Ect1 > LPrevious.Ect1);
      end;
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
  if FState = TQuicEcnState.Failed then
    Exit;
  if LFailed then
  begin
    Enter(TQuicEcnState.Failed);
    Exit;
  end;
  // only a mark of this validation tells the path from one that drops what is marked: the
  // acknowledgment of what went before a move or a retest proves nothing of it (RFC 9000 A.4)
  if LOwn > 0 then
  begin
    if LUnsure then
    begin
      // mark more until a frame free of other marks decides: those are older than this
      // validation and run out
      if FState = TQuicEcnState.Testing then
        FUndecided := True
      else if FState = TQuicEcnState.Unknown then
        ContinueTesting;
    end
    else if FState in [TQuicEcnState.Testing, TQuicEcnState.Unknown] then
      Enter(TQuicEcnState.Capable);
  end
  else if (FState = TQuicEcnState.Unknown) and FSuspended then
    // the path works, unmarked, and nothing says what it does with the marks: test again
    StartTesting(True);
  Result := AHasCounts and (ACounts.Ce > LPrevious.Ce) and
    (FState in [TQuicEcnState.Testing, TQuicEcnState.Capable]);
end;

procedure TEcnValidator.Restart;
begin
  StartTesting(False);
end;

procedure TEcnValidator.Revisit(AFailed: Boolean);
begin
  StartTesting(False);
  if AFailed then
    Enter(TQuicEcnState.Failed);
end;

end.
