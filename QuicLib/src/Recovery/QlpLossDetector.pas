{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpLossDetector;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicCongestionTypes,
  SysUtils,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicTransportErrorCodes,
  QlpAckRanges,
  QlpQuicFrame,
  QlpIQuicCryptoProvider,
  QlpQuicTimeMath,
  QlpRecoveryTypes,
  QlpRttEstimator,
  QlpSentPackets;

type
  /// <summary>
  /// Loss detection and probe timeouts for the packet number spaces of one connection (RFC 9002
  /// 5, 6, 7.6). It owns the sent packets, the loss state of each space and the round-trip
  /// estimate. After sending, receiving an acknowledgment, a timeout, a discard or a change of a
  /// condition, the caller calls SetTimer and re-reads the deadline. The packets a call resolved
  /// are read with Acked and Removed until the next call. Single-threaded; reads no clock.
  /// </summary>
  TLossDetector = class sealed(TObject)
  public const
    /// <summary>kPacketThreshold (RFC 9002 6.1.1).</summary>
    PacketThreshold = 3;
    /// <summary>kPersistentCongestionThreshold (RFC 9002 7.6.1).</summary>
    PersistentCongestionThreshold = 3;
  strict private
  type
    TSpaceState = record
      LargestAcked: UInt64;
      HasLargestAcked: Boolean;
      // when the next packet is lost by time threshold; 0 is none (RFC 9002 A.3)
      LossTime: TQuicInstant;
      TimeOfLastAckElicitingPacket: TQuicInstant;
    end;
  var
    FSide: TQuicSide;
    FRtt: TRttEstimator;
    FSent: array[TQuicPacketSpace] of TSentPackets;
    FStates: array[TQuicPacketSpace] of TSpaceState;
    FPtoCount: Int32;
    FGeneration: UInt32;
    FHandshakeConfirmed, FHandshakeAcked, FHasHandshakeKeys, FAmplificationBlocked: Boolean;
    FTimerArmed: Boolean;
    FTimerDeadline: TQuicInstant;
    FAcked, FRemoved: TArray<TSentPacket>;
    FAckedCount, FRemovedCount: Int32;
    FLostBytes: Int64;
    FLostSentAt: TQuicInstant;
    FIndexes: TArray<Int32>;
    FIndexCount: Int32;
    class procedure Append(var ABuffer: TArray<TSentPacket>; var ACount: Int32;
      const APacket: TSentPacket); static;
    class procedure CheckIndex(AIndex, ACount: Int32); static;
    class function CheckAck(ASent: TSentPackets; const AAck: TQuicAckFrameView): UInt64; static;
    procedure PushIndex(AIndex: Int32);
    procedure ResetResolved;
    procedure TakeAcked(ASent: TSentPackets; const AAck: TQuicAckFrameView;
      var ASummary: TQuicAckSummary);
    function DetectLost(ANow: TQuicInstant; ASpace: TQuicPacketSpace;
      AJudgePersistent: Boolean): Boolean;
    function PeerCompletedAddressValidation: Boolean;
    function TryGetLossTime(out ADeadline: TQuicInstant; out ASpace: TQuicPacketSpace): Boolean;
    function TryGetProbeTimeout(ANow: TQuicInstant; out ADeadline: TQuicInstant;
      out ASpace: TQuicPacketSpace; out ACount: Int32): Boolean;
    function GetNextPacketNumber(ASpace: TQuicPacketSpace): UInt64;
    function GetLargestAcked(ASpace: TQuicPacketSpace): UInt64;
    function GetHasLargestAcked(ASpace: TQuicPacketSpace): Boolean;
    function GetBytesInFlight: Int64;
    function GetHeldPackets: Int32;
  public
    /// <summary>ARandom picks the application data packet numbers to skip; a nil source or an
    /// AInitialRtt of 0 raises EQuicArgumentException.</summary>
    constructor Create(ASide: TQuicSide; AInitialRtt: TQuicDuration;
      const ARandom: IQuicRandom);
    destructor Destroy; override;

    /// <summary>RFC 9001 4.1.2.</summary>
    procedure ConfirmHandshake;

    /// <summary>
    /// The connection sends on another path from now on (RFC 9000 9.4). The packets sent before
    /// leave flight at once, and stay for their frames; what becomes of them no longer reaches
    /// congestion control or the round-trip estimate: they add nothing to the bytes
    /// acknowledged or lost, to persistent congestion or to a sample. With AResetRtt the
    /// estimate starts again from AInitialRtt, which must not be 0, keeping the peer's
    /// max_ack_delay, and the backoff of the probe timeout starts again from 0. AGeneration
    /// must be above the last. True when an ack-eliciting packet left flight: it has no probe
    /// timeout any more, so only a later acknowledgment can find it lost.</summary>
    function BeginPathGeneration(AGeneration: UInt32; AInitialRtt: TQuicDuration;
      AResetRtt: Boolean): Boolean;
    /// <summary>Gives up the oldest packets of a space that left flight beyond
    /// TSentPackets.MaxReleased; they are read with Removed, and are no loss to congestion
    /// control. The caller repeats what they carried.</summary>
    procedure ShedReleased(ASpace: TQuicPacketSpace);

    /// <summary>Takes the packet just sent, numbered NextPacketNumber of ASpace.</summary>
    procedure OnPacketSent(ASpace: TQuicPacketSpace; const APacket: TSentPacket);
    /// <summary>
    /// Takes an ACK frame. An acknowledgment of a number never sent or skipped on purpose gives
    /// PROTOCOL_VIOLATION (RFC 9000 13.1, 21.4). The congestion controller is told of losses
    /// before acknowledgments (RFC 9002 A.7).
    /// </summary>
    function OnAckReceived(ANow: TQuicInstant; const AAck: TQuicAckFrameView): TAckOutcome;

    /// <summary>
    /// Arms or disarms the loss detection timer (RFC 9002 A.8). Without ack-eliciting packets a
    /// client the server may not have validated counts its timeout from ANow, so this is called
    /// at the events above and not at every poll.
    /// </summary>
    procedure SetTimer(ANow: TQuicInstant);
    /// <summary>The deadline SetTimer left; False when no timer is armed. It may already be
    /// past, when it is due at once.</summary>
    function TryGetTimer(out ADeadline: TQuicInstant): Boolean;
    /// <summary>Takes the expiry of the timer (RFC 9002 A.9). A call before the deadline does
    /// nothing; one that acts disarms the timer.</summary>
    function OnTimeout(ANow: TQuicInstant): TLossOutcome;

    /// <summary>
    /// Forgets the packets of a space whose keys are discarded, or of rejected 0-RTT (RFC 9002
    /// 6.4), keeping its numbering. They are read with Removed. Returns the bytes that left
    /// flight.
    /// </summary>
    function DiscardSpace(ASpace: TQuicPacketSpace): Int64;

    /// <summary>(smoothed_rtt + max(4 * rttvar, kGranularity) + max_ack_delay) * 3 (RFC 9002
    /// 7.6.1).</summary>
    function PersistentCongestionDuration: TQuicDuration;
    /// <summary>The packets the last call acknowledged, ascending.</summary>
    function Acked(AIndex: Int32): TSentPacket;
    /// <summary>The packets the last call declared lost or discarded, ascending.</summary>
    function Removed(AIndex: Int32): TSentPacket;

    property AckedCount: Int32 read FAckedCount;
    property RemovedCount: Int32 read FRemovedCount;
    /// <summary>The bytes in flight among the packets last declared lost; 0 is no congestion
    /// event (RFC 9002 B.8).</summary>
    property LostBytes: Int64 read FLostBytes;
    /// <summary>When the latest sent of those bytes left.</summary>
    property LostSentAt: TQuicInstant read FLostSentAt;
    /// <summary>The caller sets max_ack_delay of the peer here.</summary>
    property Rtt: TRttEstimator read FRtt;
    property NextPacketNumber[ASpace: TQuicPacketSpace]: UInt64 read GetNextPacketNumber;
    /// <summary>The largest number the peer has acknowledged, if HasLargestAcked, for packet
    /// number encoding (RFC 9000 17.1).</summary>
    property LargestAcked[ASpace: TQuicPacketSpace]: UInt64 read GetLargestAcked;
    property HasLargestAcked[ASpace: TQuicPacketSpace]: Boolean read GetHasLargestAcked;
    property BytesInFlight: Int64 read GetBytesInFlight;
    /// <summary>The unresolved packets remembered, over all spaces.</summary>
    property HeldPackets: Int32 read GetHeldPackets;
    /// <summary>The generation of the path packets are sent on now; 0 at first. A caller stamps
    /// it on the packets it hands to OnPacketSent.</summary>
    property PathGeneration: UInt32 read FGeneration;
    /// <summary>The probe timeouts in a row, which back the next one off. A caller that returns
    /// to a path restores the count with its estimate.</summary>
    property PtoCount: Int32 read FPtoCount write FPtoCount;
    /// <summary>Whether the client has Handshake keys, which picks the probe space (RFC 9002
    /// 6.2.2.1).</summary>
    property HasHandshakeKeys: Boolean read FHasHandshakeKeys write FHasHandshakeKeys;
    /// <summary>Whether a server may send nothing more to an unvalidated address (RFC 9000
    /// 8.1).</summary>
    property AmplificationBlocked: Boolean read FAmplificationBlocked
      write FAmplificationBlocked;
  end;

implementation

resourcestring
  SIndexOutOfRange = 'the packet index is out of range';
  SGenerationNotAhead = 'the path generation must be above the last';

{ TLossDetector }

constructor TLossDetector.Create(ASide: TQuicSide; AInitialRtt: TQuicDuration;
  const ARandom: IQuicRandom);
begin
  inherited Create;
  FSide := ASide;
  FRtt := TRttEstimator.Create(AInitialRtt);
  FSent[TQuicPacketSpace.Initial] := TSentPackets.Create;
  FSent[TQuicPacketSpace.Handshake] := TSentPackets.Create;
  FSent[TQuicPacketSpace.ApplicationData] := TSentPackets.Create(ARandom);
end;

destructor TLossDetector.Destroy;
var
  LSpace: TQuicPacketSpace;
begin
  for LSpace := Low(TQuicPacketSpace) to High(TQuicPacketSpace) do
    FSent[LSpace].Free;
  FRtt.Free;
  inherited Destroy;
end;

class procedure TLossDetector.Append(var ABuffer: TArray<TSentPacket>; var ACount: Int32;
  const APacket: TSentPacket);
begin
  if ACount = System.Length(ABuffer) then
    SetLength(ABuffer, 2 * ACount + 8);
  ABuffer[ACount] := APacket;
  Inc(ACount);
end;

class procedure TLossDetector.CheckIndex(AIndex, ACount: Int32);
begin
  if (AIndex < 0) or (AIndex >= ACount) then
    raise EQuicArgumentException.CreateRes(@SIndexOutOfRange);
end;

function TLossDetector.Acked(AIndex: Int32): TSentPacket;
begin
  CheckIndex(AIndex, FAckedCount);
  Result := FAcked[AIndex];
end;

function TLossDetector.Removed(AIndex: Int32): TSentPacket;
begin
  CheckIndex(AIndex, FRemovedCount);
  Result := FRemoved[AIndex];
end;

function TLossDetector.GetNextPacketNumber(ASpace: TQuicPacketSpace): UInt64;
begin
  Result := FSent[ASpace].NextNumber;
end;

function TLossDetector.GetLargestAcked(ASpace: TQuicPacketSpace): UInt64;
begin
  Result := FStates[ASpace].LargestAcked;
end;

function TLossDetector.GetHasLargestAcked(ASpace: TQuicPacketSpace): Boolean;
begin
  Result := FStates[ASpace].HasLargestAcked;
end;

function TLossDetector.GetBytesInFlight: Int64;
var
  LSpace: TQuicPacketSpace;
begin
  Result := 0;
  for LSpace := Low(TQuicPacketSpace) to High(TQuicPacketSpace) do
    Inc(Result, FSent[LSpace].BytesInFlight);
end;

function TLossDetector.GetHeldPackets: Int32;
var
  LSpace: TQuicPacketSpace;
begin
  Result := 0;
  for LSpace := Low(TQuicPacketSpace) to High(TQuicPacketSpace) do
    Inc(Result, FSent[LSpace].LiveCount);
end;

procedure TLossDetector.ConfirmHandshake;
begin
  FHandshakeConfirmed := True;
end;

function TLossDetector.BeginPathGeneration(AGeneration: UInt32; AInitialRtt: TQuicDuration;
  AResetRtt: Boolean): Boolean;
var
  LSpace: TQuicPacketSpace;
  LSent: TSentPackets;
  LI: Int32;
  LRtt: TRttEstimator;
  LPacket: TSentPacket;
begin
  if AGeneration <= FGeneration then
    raise EQuicArgumentException.CreateRes(@SGenerationNotAhead);
  // built first, so that a refusal leaves everything as it was
  LRtt := nil;
  if AResetRtt then
  begin
    LRtt := TRttEstimator.Create(AInitialRtt);
    LRtt.MaxAckDelay := FRtt.MaxAckDelay;
  end;
  FGeneration := AGeneration;
  Result := False;
  for LSpace := Low(TQuicPacketSpace) to High(TQuicPacketSpace) do
  begin
    LSent := FSent[LSpace];
    for LI := 0 to LSent.SlotCount - 1 do
      if LSent.IsLive(LI) and (LSent.PacketAt(LI).PathGeneration < AGeneration) then
      begin
        LPacket := LSent.PacketAt(LI);
        Result := Result or (LPacket.InFlight and LPacket.AckEliciting);
        LSent.ReleaseFlight(LI);
      end;
  end;
  if LRtt <> nil then
  begin
    FRtt.Free;
    FRtt := LRtt;
    // the probe timeouts in a row were of the path left
    FPtoCount := 0;
  end;
end;

procedure TLossDetector.ShedReleased(ASpace: TQuicPacketSpace);
var
  LPacket: TSentPacket;
begin
  ResetResolved;
  while FSent[ASpace].TryShedReleased(LPacket) do
    Append(FRemoved, FRemovedCount, LPacket);
  FSent[ASpace].Compact;
end;

procedure TLossDetector.PushIndex(AIndex: Int32);
begin
  if FIndexCount = System.Length(FIndexes) then
    SetLength(FIndexes, 2 * FIndexCount + 8);
  FIndexes[FIndexCount] := AIndex;
  Inc(FIndexCount);
end;

procedure TLossDetector.ResetResolved;
begin
  FAckedCount := 0;
  FRemovedCount := 0;
  FLostBytes := 0;
  FLostSentAt := 0;
end;

procedure TLossDetector.OnPacketSent(ASpace: TQuicPacketSpace; const APacket: TSentPacket);
begin
  FSent[ASpace].Add(APacket);
  if APacket.AckEliciting then
    FStates[ASpace].TimeOfLastAckElicitingPacket := APacket.TimeSent;
end;

class function TLossDetector.CheckAck(ASent: TSentPackets;
  const AAck: TQuicAckFrameView): UInt64;
var
  LRanges: TAckRanges;
  LSmallest, LLargest: UInt64;
begin
  if AAck.LargestAcknowledged >= ASent.NextNumber then
    Exit(TQuicTransportErrorCodes.ProtocolViolation);
  LRanges := TAckRanges.Create(AAck.RangeData, AAck.RangeOffset,
    System.Length(AAck.RangeData), AAck.LargestAcknowledged, UInt64(AAck.RangeCount));
  while LRanges.TryNext(LSmallest, LLargest) do
    if ASent.ContainsSkipped(LSmallest, LLargest) then
      Exit(TQuicTransportErrorCodes.ProtocolViolation);
  if LRanges.Failed then
    Exit(TQuicTransportErrorCodes.FrameEncodingError);
  Result := TQuicTransportErrorCodes.NoError;
end;

procedure TLossDetector.TakeAcked(ASent: TSentPackets; const AAck: TQuicAckFrameView;
  var ASummary: TQuicAckSummary);
var
  LRanges: TAckRanges;
  LSmallest, LLargest: UInt64;
  LI: Int32;
  LPacket: TSentPacket;
begin
  // disjoint descending ranges visit each kept slot once, however large or many they are; the
  // dead slots among them are bounded by the compaction rule (at most as many as the live ones
  // plus InitialCapacity)
  FIndexCount := 0;
  LRanges := TAckRanges.Create(AAck.RangeData, AAck.RangeOffset,
    System.Length(AAck.RangeData), AAck.LargestAcknowledged, UInt64(AAck.RangeCount));
  while LRanges.TryNext(LSmallest, LLargest) do
  begin
    LI := ASent.IndexFrom(LLargest + 1) - 1;
    while (LI >= 0) and (ASent.PacketAt(LI).Number >= LSmallest) do
    begin
      if ASent.IsLive(LI) then
        PushIndex(LI);
      Dec(LI);
    end;
  end;
  // ascending removal hands the acknowledged mark straight to the next slot
  for LI := FIndexCount - 1 downto 0 do
  begin
    LPacket := ASent.PacketAt(FIndexes[LI]);
    Append(FAcked, FAckedCount, LPacket);
    ASent.Remove(FIndexes[LI], True);
    ASummary.LargestAcked := LPacket.Number;
    if LPacket.InFlight then
    begin
      Inc(ASummary.NewlyAckedBytes, LPacket.Size);
      ASummary.LargestAckedSentAt := LPacket.TimeSent;
    end;
  end;
end;

function TLossDetector.OnAckReceived(ANow: TQuicInstant;
  const AAck: TQuicAckFrameView): TAckOutcome;
var
  LSent: TSentPackets;
  LDelay: TQuicDuration;
  LAckEliciting: Boolean;
  LI: Int32;
begin
  ResetResolved;
  Result.Ack.LargestAcked := 0;
  Result.Ack.NewlyAckedBytes := 0;
  Result.Ack.LargestAckedSentAt := 0;
  Result.Ack.AppLimited := False;
  Result.Ack.BytesInFlight := 0;
  Result.RttSampled := False;
  Result.PersistentCongestion := False;
  Result.LargestIncreased := False;
  Result.NewlyAckedMarked := 0;
  Result.LargestNewMark := 0;
  Result.LargestSentAt := 0;
  Result.LargestOnPath := False;
  LSent := FSent[AAck.Space];
  Result.Error := CheckAck(LSent, AAck);
  if Result.Error <> TQuicTransportErrorCodes.NoError then
    Exit;
  if AAck.Space = TQuicPacketSpace.Handshake then
    FHandshakeAcked := True;
  if (not FStates[AAck.Space].HasLargestAcked) or
    (AAck.LargestAcknowledged > FStates[AAck.Space].LargestAcked) then
  begin
    FStates[AAck.Space].HasLargestAcked := True;
    FStates[AAck.Space].LargestAcked := AAck.LargestAcknowledged;
    Result.LargestIncreased := True;
  end;
  TakeAcked(LSent, AAck, Result.Ack);
  if FAckedCount = 0 then
    Exit;
  for LI := 0 to FAckedCount - 1 do
    if FAcked[LI].EcnMark > 0 then
    begin
      Inc(Result.NewlyAckedMarked);
      if FAcked[LI].EcnMark > Result.LargestNewMark then
        Result.LargestNewMark := FAcked[LI].EcnMark;
    end;
  Result.LargestSentAt := FAcked[FAckedCount - 1].TimeSent;
  Result.LargestOnPath := (FAcked[FAckedCount - 1].PathGeneration = FGeneration) and
    not FAcked[FAckedCount - 1].OffPath;

  // a sample needs the largest newly acknowledged and one ack-eliciting packet (RFC 9002 5.1)
  LAckEliciting := False;
  for LI := 0 to FAckedCount - 1 do
    LAckEliciting := LAckEliciting or FAcked[LI].AckEliciting;
  // never one from a packet sent on a path left behind (RFC 9000 9.4)
  if LAckEliciting and (Result.Ack.LargestAcked = AAck.LargestAcknowledged) and
    (FAcked[FAckedCount - 1].PathGeneration = FGeneration) and
    not FAcked[FAckedCount - 1].OffPath then
  begin
    // an Initial acknowledgment is not delayed by the peer (RFC 9002 5.3)
    LDelay := 0;
    if AAck.Space <> TQuicPacketSpace.Initial then
      LDelay := AAck.AckDelay;
    FRtt.Update(ANow, TQuicTimeMath.Since(ANow, FAcked[FAckedCount - 1].TimeSent), LDelay,
      FHandshakeConfirmed);
    Result.RttSampled := True;
  end;

  Result.PersistentCongestion := DetectLost(ANow, AAck.Space, True);
  // a client unsure of its validation keeps the backoff (RFC 9002 6.2.1)
  if PeerCompletedAddressValidation then
    FPtoCount := 0;
  LSent.Compact;
end;

function TLossDetector.PersistentCongestionDuration: TQuicDuration;
begin
  Result := (FRtt.PtoBase + FRtt.MaxAckDelay) * PersistentCongestionThreshold;
end;

function TLossDetector.DetectLost(ANow: TQuicInstant; ASpace: TQuicPacketSpace;
  AJudgePersistent: Boolean): Boolean;
var
  LSent: TSentPackets;
  LPacket: TSentPacket;
  LDelay, LDuration: TQuicDuration;
  LDeadline, LRunStart: TQuicInstant;
  LInRun: Boolean;
  LI: Int32;
begin
  Result := False;
  FStates[ASpace].LossTime := 0;
  if not FStates[ASpace].HasLargestAcked then
    Exit;
  LSent := FSent[ASpace];
  // 9/8 of the larger round-trip time (RFC 9002 6.1.2)
  LDelay := FRtt.Smoothed;
  if FRtt.Latest > LDelay then
    LDelay := FRtt.Latest;
  Inc(LDelay, LDelay div 8);
  if LDelay < TRttEstimator.Granularity then
    LDelay := TRttEstimator.Granularity;
  LDuration := PersistentCongestionDuration;
  LInRun := False;
  LRunStart := 0;
  FIndexCount := 0;
  for LI := 0 to LSent.SlotCount - 1 do
  begin
    if not LSent.IsLive(LI) then
      Continue;
    LPacket := LSent.PacketAt(LI);
    if LPacket.Number > FStates[ASpace].LargestAcked then
      Break;
    LDeadline := TQuicTimeMath.Add(LPacket.TimeSent, LDelay);
    if (LDeadline > ANow) and
      (FStates[ASpace].LargestAcked - LPacket.Number < PacketThreshold) then
    begin
      if (FStates[ASpace].LossTime = 0) or (LDeadline < FStates[ASpace].LossTime) then
        FStates[ASpace].LossTime := LDeadline;
      LInRun := False;
      Continue;
    end;
    PushIndex(LI);
    // nothing acknowledged may lie between the two packets that establish it (RFC 9002 7.6.2)
    if LSent.FollowsAck(LI) then
      LInRun := False;
    // the loss of a probe for a larger datagram is no sign of congestion (RFC 9000 14.4), so it
    // neither starts nor extends a run
    if LPacket.MtuProbe then
      Continue;
    if AJudgePersistent and LPacket.AckEliciting and FRtt.HasSample and
      (LPacket.PathGeneration = FGeneration) and (LPacket.TimeSent > FRtt.FirstSampleAt) then
    begin
      if not LInRun then
      begin
        LInRun := True;
        LRunStart := LPacket.TimeSent;
      end
      else if TQuicTimeMath.Since(LPacket.TimeSent, LRunStart) > LDuration then
        Result := True;
    end;
  end;
  // removed only now, since a removal moves the marks the scan reads
  for LI := 0 to FIndexCount - 1 do
  begin
    LPacket := LSent.PacketAt(FIndexes[LI]);
    Append(FRemoved, FRemovedCount, LPacket);
    LSent.Remove(FIndexes[LI], False);
    if LPacket.InFlight and not LPacket.MtuProbe then
    begin
      Inc(FLostBytes, LPacket.Size);
      if LPacket.TimeSent > FLostSentAt then
        FLostSentAt := LPacket.TimeSent;
    end;
  end;
  if Result then
    FRtt.OnPersistentCongestion;
end;

function TLossDetector.PeerCompletedAddressValidation: Boolean;
begin
  // a client validates the server's address implicitly (RFC 9002 A.8)
  Result := (FSide = TQuicSide.Server) or FHandshakeAcked or FHandshakeConfirmed;
end;

function TLossDetector.TryGetLossTime(out ADeadline: TQuicInstant;
  out ASpace: TQuicPacketSpace): Boolean;
var
  LSpace: TQuicPacketSpace;
begin
  Result := False;
  ADeadline := 0;
  ASpace := TQuicPacketSpace.Initial;
  for LSpace := Low(TQuicPacketSpace) to High(TQuicPacketSpace) do
    if (FStates[LSpace].LossTime <> 0) and
      ((not Result) or (FStates[LSpace].LossTime < ADeadline)) then
    begin
      Result := True;
      ADeadline := FStates[LSpace].LossTime;
      ASpace := LSpace;
    end;
end;

function TLossDetector.TryGetProbeTimeout(ANow: TQuicInstant; out ADeadline: TQuicInstant;
  out ASpace: TQuicPacketSpace; out ACount: Int32): Boolean;
var
  LSpace: TQuicPacketSpace;
  LDuration: TQuicDuration;
  LDeadline: TQuicInstant;
begin
  LDuration := TQuicTimeMath.Doubled(FRtt.PtoBase, FPtoCount);
  // an unvalidated client probes even with no handshake packet in flight (RFC 9002 6.2.2.1)
  if (not PeerCompletedAddressValidation) and
    (FSent[TQuicPacketSpace.Initial].AckElicitingInFlight = 0) and
    (FSent[TQuicPacketSpace.Handshake].AckElicitingInFlight = 0) then
  begin
    ADeadline := TQuicTimeMath.Add(ANow, LDuration);
    if FHasHandshakeKeys then
      ASpace := TQuicPacketSpace.Handshake
    else
      ASpace := TQuicPacketSpace.Initial;
    ACount := 1;
    Exit(True);
  end;
  Result := False;
  ADeadline := 0;
  ASpace := TQuicPacketSpace.Initial;
  ACount := 2;
  for LSpace := Low(TQuicPacketSpace) to High(TQuicPacketSpace) do
  begin
    if FSent[LSpace].AckElicitingInFlight = 0 then
      Continue;
    if LSpace = TQuicPacketSpace.ApplicationData then
    begin
      // not before the handshake is confirmed, and with max_ack_delay (RFC 9002 6.2.1)
      if not FHandshakeConfirmed then
        Break;
      LDuration := TQuicTimeMath.Add(LDuration,
        TQuicTimeMath.Doubled(FRtt.MaxAckDelay, FPtoCount));
    end;
    LDeadline := TQuicTimeMath.Add(FStates[LSpace].TimeOfLastAckElicitingPacket, LDuration);
    if (not Result) or (LDeadline < ADeadline) then
    begin
      Result := True;
      ADeadline := LDeadline;
      ASpace := LSpace;
    end;
  end;
end;

procedure TLossDetector.SetTimer(ANow: TQuicInstant);
var
  LSpace: TQuicPacketSpace;
  LCount: Int32;
begin
  FTimerArmed := TryGetLossTime(FTimerDeadline, LSpace);
  if FTimerArmed then
    Exit;
  // nothing could be sent (RFC 9002 6.2.2.1)
  if (FSide = TQuicSide.Server) and FAmplificationBlocked then
    Exit;
  FTimerArmed := TryGetProbeTimeout(ANow, FTimerDeadline, LSpace, LCount);
end;

function TLossDetector.TryGetTimer(out ADeadline: TQuicInstant): Boolean;
begin
  Result := FTimerArmed;
  ADeadline := 0;
  if Result then
    ADeadline := FTimerDeadline;
end;

function TLossDetector.OnTimeout(ANow: TQuicInstant): TLossOutcome;
var
  LSpace: TQuicPacketSpace;
  LDeadline: TQuicInstant;
  LCount: Int32;
begin
  ResetResolved;
  Result.ProbeSpace := TQuicPacketSpace.Initial;
  Result.ProbeCount := 0;
  if (not FTimerArmed) or (ANow < FTimerDeadline) then
    Exit;
  FTimerArmed := False;
  if TryGetLossTime(LDeadline, LSpace) then
  begin
    // persistent congestion is established on an acknowledgment only (RFC 9002 7.6.2)
    DetectLost(ANow, LSpace, False);
    FSent[LSpace].Compact;
    Result.ProbeSpace := LSpace;
    Exit;
  end;
  if not TryGetProbeTimeout(ANow, LDeadline, LSpace, LCount) then
    Exit;
  Result.ProbeSpace := LSpace;
  Result.ProbeCount := LCount;
  Inc(FPtoCount);
end;

function TLossDetector.DiscardSpace(ASpace: TQuicPacketSpace): Int64;
var
  LSent: TSentPackets;
  LI: Int32;
begin
  ResetResolved;
  LSent := FSent[ASpace];
  for LI := 0 to LSent.SlotCount - 1 do
    if LSent.IsLive(LI) then
      Append(FRemoved, FRemovedCount, LSent.PacketAt(LI));
  Result := LSent.BytesInFlight;
  LSent.Clear;
  // discarding keys is forward progress (RFC 9002 6.2.2, A.11)
  FStates[ASpace].LossTime := 0;
  FStates[ASpace].TimeOfLastAckElicitingPacket := 0;
  FPtoCount := 0;
  FTimerArmed := False;
end;

end.
