{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpAckManager;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicCommonTypes,
  QlpRecoveryTypes,
  QlpAckRanges,
  QlpQuicTimeMath;

type
  /// <summary>
  /// What one packet number space has received and when it must be acknowledged (RFC 9000
  /// 13.2). It keeps at most MaxRanges ranges; a number below the ones it forgot counts as
  /// received. Single-threaded; reads no clock.
  /// </summary>
  TAckManager = class sealed(TObject)
  public const
    MaxRanges = 64;
    /// <summary>The ack-eliciting packets that call for an acknowledgment at once
    /// (RFC 9000 13.2.2).</summary>
    AckElicitingThreshold = 2;
  strict private
  var
    FSpace: TQuicPacketSpace;
    FMaxAckDelay: TQuicDuration;
    // highest first, with room for one more before the lowest is dropped
    FRanges: TArray<TAckRange>;
    FRangeCount, FPendingCount: Int32;
    FFloor, FLargest, FLargestAckEliciting, FSmallestPending: UInt64;
    FHasLargest, FHasAckEliciting, FImmediate, FTimerArmed, FUnreported, FHasSentAck: Boolean;
    FEcn: TQuicEcnCounts;
    FLargestReceivedAt, FDeadline, FAckSentAt: TQuicInstant;
    procedure Insert(ANumber: UInt64);
    procedure DeleteRange(AIndex: Int32);
    function IndexOfRange(ANumber: UInt64): Int32;
  public
    /// <summary>AMaxAckDelay is the max_ack_delay advertised to the peer; it only delays
    /// application data.</summary>
    constructor Create(ASpace: TQuicPacketSpace; AMaxAckDelay: TQuicDuration);

    /// <summary>Whether the packet must be discarded as a duplicate or one too old to tell
    /// (RFC 9000 12.3). Asked once the packet is opened.</summary>
    function IsDuplicate(ANumber: UInt64): Boolean;
    /// <summary>Takes a packet whose frames have been processed (RFC 9000 13.1). AReceivedAt is
    /// when its datagram arrived, even when it waited for keys.</summary>
    procedure OnPacketReceived(AReceivedAt: TQuicInstant; ANumber: UInt64;
      AAckEliciting: Boolean);

    /// <summary>Counts the codepoint of the datagram a packet arrived in, which the packet has
    /// opened and which is no duplicate: coalesced packets count each (RFC 9000 13.4.1). A
    /// CE-marked packet that calls for an acknowledgment is to get it at once (RFC 9000
    /// 13.2.1).</summary>
    procedure CountEcn(AEcn: TQuicEcn; AAckEliciting: Boolean);

    /// <summary>Whether an ACK must be sent now, in a packet of its own if need be.</summary>
    function IsAckDue(ANow: TQuicInstant): Boolean;
    /// <summary>When a delayed ACK becomes due; False when none is waiting on time.</summary>
    function TryGetAckDeadline(out ADeadline: TQuicInstant): Boolean;
    /// <summary>The ACK Delay to report, before the exponent is applied (RFC 9000
    /// 13.2.5).</summary>
    function AckDelay(ANow: TQuicInstant): TQuicDuration;
    /// <summary>Whether a packet that goes out anyway should take an ACK frame as well: some
    /// packet, ack-eliciting or not, has arrived since the last ACK, and that ACK went at least
    /// AInterval ago (RFC 9000 13.2). It never calls for a packet of its own.</summary>
    function IsAckWorthAdding(ANow: TQuicInstant; AInterval: TQuicDuration): Boolean;
    /// <summary>An ACK frame with the current ranges went into a packet at ANow.</summary>
    procedure OnAckSent(ANow: TQuicInstant);
    /// <summary>
    /// A packet with an ACK frame whose Largest Acknowledged was ALargestInAck has been
    /// acknowledged: the numbers up to it are forgotten (RFC 9000 13.2.4), except those still
    /// owed a first acknowledgment.
    /// </summary>
    procedure OnAckAcknowledged(ALargestInAck: UInt64);

    /// <summary>The first RangeCount entries are the ranges to send, highest first. Read
    /// only.</summary>
    property Ranges: TArray<TAckRange> read FRanges;
    property RangeCount: Int32 read FRangeCount;
    /// <summary>The ECN counts of the packets received, for the ACK frame (RFC 9000
    /// 19.3.2).</summary>
    property EcnCounts: TQuicEcnCounts read FEcn;
    /// <summary>The ack-eliciting packets since the last ACK, counted up to
    /// AckElicitingThreshold; above 0 an ACK should go out with whatever is sent
    /// next.</summary>
    property PendingCount: Int32 read FPendingCount;
    property HasLargest: Boolean read FHasLargest;
    /// <summary>The largest number taken, kept for packet number decoding.</summary>
    property Largest: UInt64 read FLargest;
  end;

implementation

{ TAckManager }

constructor TAckManager.Create(ASpace: TQuicPacketSpace; AMaxAckDelay: TQuicDuration);
begin
  inherited Create;
  FSpace := ASpace;
  FMaxAckDelay := AMaxAckDelay;
  SetLength(FRanges, MaxRanges + 1);
end;

function TAckManager.IndexOfRange(ANumber: UInt64): Int32;
var
  LI: Int32;
begin
  for LI := 0 to FRangeCount - 1 do
    if (ANumber >= FRanges[LI].Smallest) and (ANumber <= FRanges[LI].Largest) then
      Exit(LI);
  Result := -1;
end;

function TAckManager.IsDuplicate(ANumber: UInt64): Boolean;
begin
  Result := (ANumber < FFloor) or (IndexOfRange(ANumber) >= 0);
end;

procedure TAckManager.DeleteRange(AIndex: Int32);
var
  LI: Int32;
begin
  for LI := AIndex to FRangeCount - 2 do
    FRanges[LI] := FRanges[LI + 1];
  Dec(FRangeCount);
end;

procedure TAckManager.Insert(ANumber: UInt64);
var
  LI, LJ: Int32;
begin
  LI := 0;
  while LI < FRangeCount do
  begin
    if ANumber > FRanges[LI].Largest + 1 then
      Break;
    if ANumber = FRanges[LI].Largest + 1 then
    begin
      FRanges[LI].Largest := ANumber;
      Exit;
    end;
    if ANumber + 1 = FRanges[LI].Smallest then
    begin
      FRanges[LI].Smallest := ANumber;
      if (LI + 1 < FRangeCount) and (FRanges[LI + 1].Largest + 1 = ANumber) then
      begin
        FRanges[LI].Smallest := FRanges[LI + 1].Smallest;
        DeleteRange(LI + 1);
      end;
      Exit;
    end;
    Inc(LI);
  end;
  for LJ := FRangeCount downto LI + 1 do
    FRanges[LJ] := FRanges[LJ - 1];
  FRanges[LI].Smallest := ANumber;
  FRanges[LI].Largest := ANumber;
  Inc(FRangeCount);
  if FRangeCount > MaxRanges then
  begin
    // a dropped range stays refused (RFC 9000 13.2.3)
    Dec(FRangeCount);
    FFloor := FRanges[FRangeCount].Largest + 1;
  end;
end;

procedure TAckManager.OnPacketReceived(AReceivedAt: TQuicInstant; ANumber: UInt64;
  AAckEliciting: Boolean);
var
  LImmediate: Boolean;
  LAt: Int32;
begin
  if IsDuplicate(ANumber) then
    Exit;
  if (not FHasLargest) or (ANumber > FLargest) then
  begin
    FHasLargest := True;
    FLargest := ANumber;
    FLargestReceivedAt := AReceivedAt;
  end;
  Insert(ANumber);
  FUnreported := True;
  if not AAckEliciting then
    Exit;

  // Initial and Handshake at once, as is anything out of order or after a gap (RFC 9000 13.2.1)
  LImmediate := FSpace <> TQuicPacketSpace.ApplicationData;
  if FHasAckEliciting then
    if ANumber < FLargestAckEliciting then
      LImmediate := True
    else
    begin
      LAt := IndexOfRange(ANumber);
      // numbers under the floor were forgotten, not missed
      LImmediate := LImmediate or ((LAt >= 0) and
        (FRanges[LAt].Smallest > FLargestAckEliciting + 1) and (FRanges[LAt].Smallest > FFloor));
    end;
  if (not FHasAckEliciting) or (ANumber > FLargestAckEliciting) then
  begin
    FHasAckEliciting := True;
    FLargestAckEliciting := ANumber;
  end;
  if (FPendingCount = 0) or (ANumber < FSmallestPending) then
    FSmallestPending := ANumber;
  // the count only matters up to the threshold
  if FPendingCount < AckElicitingThreshold then
    Inc(FPendingCount);
  if LImmediate or (FPendingCount >= AckElicitingThreshold) then
    FImmediate := True;
  // the delay runs from the first packet still owed an acknowledgment
  if not FTimerArmed then
  begin
    FTimerArmed := True;
    FDeadline := TQuicTimeMath.Add(AReceivedAt, FMaxAckDelay);
  end;
end;

function TAckManager.IsAckDue(ANow: TQuicInstant): Boolean;
begin
  Result := (FRangeCount > 0) and (FImmediate or (FTimerArmed and (ANow >= FDeadline)));
end;

function TAckManager.TryGetAckDeadline(out ADeadline: TQuicInstant): Boolean;
begin
  Result := FTimerArmed and not FImmediate;
  ADeadline := 0;
  if Result then
    ADeadline := FDeadline;
end;

function TAckManager.AckDelay(ANow: TQuicInstant): TQuicDuration;
begin
  Result := TQuicTimeMath.Since(ANow, FLargestReceivedAt);
end;

procedure TAckManager.CountEcn(AEcn: TQuicEcn; AAckEliciting: Boolean);
begin
  case AEcn of
    TQuicEcn.Ect0:
      Inc(FEcn.Ect0);
    TQuicEcn.Ect1:
      Inc(FEcn.Ect1);
    TQuicEcn.Ce:
      begin
        Inc(FEcn.Ce);
        if AAckEliciting then
          FImmediate := True;
      end;
  end;
end;

function TAckManager.IsAckWorthAdding(ANow: TQuicInstant; AInterval: TQuicDuration): Boolean;
begin
  Result := (FRangeCount > 0) and FUnreported and
    ((not FHasSentAck) or (TQuicTimeMath.Since(ANow, FAckSentAt) >= AInterval));
end;

procedure TAckManager.OnAckSent(ANow: TQuicInstant);
begin
  FUnreported := False;
  FAckSentAt := ANow;
  FHasSentAck := True;
  FImmediate := False;
  FTimerArmed := False;
  FPendingCount := 0;
end;

procedure TAckManager.OnAckAcknowledged(ALargestInAck: UInt64);
var
  LLimit: UInt64;
begin
  LLimit := ALargestInAck;
  if (FPendingCount > 0) and (FSmallestPending <= LLimit) then
  begin
    if FSmallestPending = 0 then
      Exit;
    LLimit := FSmallestPending - 1;
  end;
  while (FRangeCount > 0) and (FRanges[FRangeCount - 1].Largest <= LLimit) do
    Dec(FRangeCount);
  if (FRangeCount > 0) and (FRanges[FRangeCount - 1].Smallest <= LLimit) then
    FRanges[FRangeCount - 1].Smallest := LLimit + 1;
  if FFloor <= LLimit then
    FFloor := LLimit + 1;
end;

end.
