{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpSentPackets;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicVarInt,
  QlpBinaryPrimitives,
  QlpIQuicCryptoProvider;

type
  /// <summary>What recovery remembers of one sent packet. Pass by const or var.</summary>
  TSentPacket = record
    Number: UInt64;
    TimeSent: TQuicInstant;
    /// <summary>The caller's key to the frames to repeat on loss; not interpreted. Packets not
    /// in flight may be forgotten without notice, so give them none.</summary>
    FramesHandle: UInt64;
    /// <summary>The Largest Acknowledged of the ACK frame in the packet, if HasAckedUpTo
    /// (RFC 9000 13.2.4).</summary>
    AckedUpTo: UInt64;
    /// <summary>The bytes of the packet, without UDP and IP overhead.</summary>
    Size: Int32;
    /// <summary>The path the packet was sent on, as the loss detector numbers them (RFC 9000
    /// 9.4).</summary>
    PathGeneration: UInt32;
    AckEliciting: Boolean;
    InFlight: Boolean;
    HasAckedUpTo: Boolean;
    /// <summary>Sent to another address than the path's, as a probe or an answer to one: never
    /// the sample of a round trip (RFC 9000 9.4).</summary>
    OffPath: Boolean;
    /// <summary>Sent as 0-RTT.</summary>
    ZeroRtt: Boolean;
    /// <summary>A path MTU probe (RFC 9000 14.4): its loss says the size did not pass, not that
    /// the network is congested.</summary>
    MtuProbe: Boolean;
    /// <summary>0, or the mark of a packet sent with the ECT(0) codepoint (RFC 9000 13.4):
    /// marks are numbered in the order the packets went, over all paths.</summary>
    EcnMark: UInt64;
    /// <summary>What the delivery rate estimator stamps on a packet in flight when it is sent
    /// (draft-ietf-ccwg-bbr 4.1.2.1.2): the bytes delivered over the connection's life
    /// then.</summary>
    Delivered: UInt64;
    /// <summary>The bytes declared lost over the connection's life when the packet was
    /// sent.</summary>
    LostAtSend: UInt64;
    /// <summary>When the latest acknowledgment that delivered data had arrived, when the packet
    /// was sent, or the packet's own send time if nothing was in flight; the start of the
    /// interval its delivery is measured over (draft-ietf-ccwg-bbr 4.1.2.1.2).</summary>
    DeliveredTime: TQuicInstant;
    /// <summary>The send time of the newest packet delivered when the packet was sent, or its
    /// own send time if nothing was in flight (draft-ietf-ccwg-bbr 4.1.2.1.2).</summary>
    FirstSentTime: TQuicInstant;
    /// <summary>The bytes in flight when the packet was sent, itself included.</summary>
    TxInFlight: Int64;
    /// <summary>The packet was sent while the sender had run out of data to send.</summary>
    IsAppLimited: Boolean;
  end;

  /// <summary>
  /// The unresolved packets of one packet number space, in a ring in ascending number order,
  /// and the numbering of the space. A resolved packet leaves a dead slot until Compact; slot
  /// indexes hold until then. Single-threaded.
  /// </summary>
  TSentPackets = class sealed(TObject)
  public const
    MaxPacketNumber = TQuicVarInt.MaxValue;
    /// <summary>The packets not in flight kept at most; the oldest is forgotten
    /// first.</summary>
    MaxNotInFlight = 256;
    /// <summary>The packets taken out of flight that TryShedReleased leaves.</summary>
    MaxReleased = 1024;
  strict private const
    // the first number skipped is below 2^6, each later one in [2^n, 2^(n+1))
    FirstSkipExponent = 6;
    EndSkipExponent = 62;
    MaxSkipped = EndSkipExponent - FirstSkipExponent + 1;
    InitialCapacity = 16;
  strict private
  type
    TSlot = record
      Packet: TSentPacket;
      Live: Boolean;
      // an acknowledged packet was sent between the live packet before this one and this one
      FollowsAck: Boolean;
      // taken out of flight after it was sent, and kept for its frames
      Released: Boolean;
    end;
  var
    FSlots: TArray<TSlot>;
    FHead, FCount, FLive, FAckElicitingInFlight, FNotInFlight, FReleased: Int32;
    FBytesInFlight: Int64;
    FNextNumber, FSkipAt, FNotInFlightFloor, FReleasedFloor: UInt64;
    FPendingAck: Boolean;
    FRandom: IQuicRandom;
    FRandomBytes: TBytes;
    FSkipExponent, FSkippedCount: Int32;
    FSkipped: array[0..MaxSkipped - 1] of UInt64;
    function Position(AIndex: Int32): Int32; inline;
    function DrawBelow(AExponent: Int32): UInt64;
    procedure SkipIfDue;
    procedure Grow;
    procedure ForgetOldestNotInFlight;
  public
    /// <summary>A space that skips no numbers.</summary>
    constructor Create; overload;
    /// <summary>A space that skips numbers to catch acknowledgments of packets never sent
    /// (RFC 9000 21.4). Raises EQuicArgumentException for a nil source.</summary>
    constructor Create(const ARandom: IQuicRandom); overload;

    /// <summary>Takes the packet just sent, whose number must be NextNumber and which is in
    /// flight if it is ack-eliciting.</summary>
    procedure Add(const APacket: TSentPacket);
    /// <summary>Whether a number skipped on purpose lies from ASmallest to ALargest.</summary>
    function ContainsSkipped(ASmallest, ALargest: UInt64): Boolean;

    /// <summary>The index of the first slot, live or dead, numbered ANumber or higher;
    /// SlotCount when there is none.</summary>
    function IndexFrom(ANumber: UInt64): Int32;
    function IsLive(AIndex: Int32): Boolean;
    function PacketAt(AIndex: Int32): TSentPacket;
    /// <summary>Whether a packet acknowledged earlier lies between this one and the unresolved
    /// one before it.</summary>
    function FollowsAck(AIndex: Int32): Boolean;
    /// <summary>Takes a live packet in flight out of flight, as sent on a path left behind (RFC
    /// 9000 9.4): its bytes no longer count, and it stays for its frames, outside the cap on
    /// packets not in flight; beyond MaxReleased, TryShedReleased gives up the oldest. No
    /// effect on a packet not in flight.</summary>
    procedure ReleaseFlight(AIndex: Int32);
    /// <summary>While more than MaxReleased packets taken out of flight are kept, resolves the
    /// oldest of them and gives it, so that the caller can repeat what it carried.</summary>
    function TryShedReleased(out APacket: TSentPacket): Boolean;
    /// <summary>Resolves a live slot, as acknowledged or not.</summary>
    procedure Remove(AIndex: Int32; AAcknowledged: Boolean);
    /// <summary>Drops dead slots; indexes change.</summary>
    procedure Compact;
    /// <summary>Forgets every packet and keeps the numbering.</summary>
    procedure Clear;

    property NextNumber: UInt64 read FNextNumber;
    property SlotCount: Int32 read FCount;
    property LiveCount: Int32 read FLive;
    property BytesInFlight: Int64 read FBytesInFlight;
    property AckElicitingInFlight: Int32 read FAckElicitingInFlight;
  end;

implementation

resourcestring
  SNilArgument = 'a nil argument';
  SWrongNumber = 'the packet number is not the next one';
  SInvalidPacket = 'an ack-eliciting packet must be in flight and the size not negative';
  SNumbersExhausted = 'the packet numbers of the space are exhausted';
  SNotLive = 'the slot is not live';

{ TSentPackets }

constructor TSentPackets.Create;
begin
  inherited Create;
  FSkipAt := High(UInt64);
end;

constructor TSentPackets.Create(const ARandom: IQuicRandom);
begin
  inherited Create;
  if ARandom = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  FRandom := ARandom;
  SetLength(FRandomBytes, 8);
  FSkipExponent := FirstSkipExponent;
  FSkipAt := DrawBelow(FirstSkipExponent);
  SkipIfDue;
end;

function TSentPackets.Position(AIndex: Int32): Int32;
begin
  // the capacity is a power of two
  Result := (FHead + AIndex) and (System.Length(FSlots) - 1);
end;

function TSentPackets.DrawBelow(AExponent: Int32): UInt64;
begin
  FRandom.Fill(FRandomBytes, 0, 8);
  Result := TBinaryPrimitives.ReadUInt64BigEndian(FRandomBytes, 0) and
    ((UInt64(1) shl AExponent) - 1);
end;

procedure TSentPackets.SkipIfDue;
begin
  // the next number to skip may be the very next one
  while FNextNumber = FSkipAt do
  begin
    FSkipped[FSkippedCount] := FNextNumber;
    Inc(FSkippedCount);
    Inc(FNextNumber);
    if FSkipExponent < EndSkipExponent then
    begin
      FSkipAt := (UInt64(1) shl FSkipExponent) + DrawBelow(FSkipExponent);
      Inc(FSkipExponent);
    end
    else
      FSkipAt := High(UInt64);
  end;
end;

procedure TSentPackets.Grow;
var
  LSlots: TArray<TSlot>;
  LCapacity, LI: Int32;
begin
  LCapacity := 2 * System.Length(FSlots);
  if LCapacity = 0 then
    LCapacity := InitialCapacity;
  LSlots := nil;
  SetLength(LSlots, LCapacity);
  for LI := 0 to FCount - 1 do
    LSlots[LI] := FSlots[Position(LI)];
  FSlots := LSlots;
  FHead := 0;
end;

procedure TSentPackets.Add(const APacket: TSentPacket);
var
  LAt: Int32;
begin
  if APacket.Number <> FNextNumber then
    raise EQuicArgumentException.CreateRes(@SWrongNumber);
  if (APacket.Size < 0) or (APacket.AckEliciting and not APacket.InFlight) then
    raise EQuicArgumentException.CreateRes(@SInvalidPacket);
  if FNextNumber > MaxPacketNumber then
    raise EQuicInvalidOperationException.CreateRes(@SNumbersExhausted);
  if FCount = System.Length(FSlots) then
    Grow;
  LAt := Position(FCount);
  FSlots[LAt].Packet := APacket;
  FSlots[LAt].Live := True;
  FSlots[LAt].Released := False;
  FSlots[LAt].FollowsAck := FPendingAck;
  FPendingAck := False;
  Inc(FCount);
  Inc(FLive);
  if APacket.InFlight then
  begin
    Inc(FBytesInFlight, APacket.Size);
    if APacket.AckEliciting then
      Inc(FAckElicitingInFlight);
  end
  else
    Inc(FNotInFlight);
  Inc(FNextNumber);
  SkipIfDue;
  if FNotInFlight > MaxNotInFlight then
    ForgetOldestNotInFlight;
end;

procedure TSentPackets.ForgetOldestNotInFlight;
var
  LI: Int32;
begin
  // the floor only rises, so repeated calls scan each slot once
  LI := IndexFrom(FNotInFlightFloor);
  while not (FSlots[Position(LI)].Live and not FSlots[Position(LI)].Packet.InFlight and
    not FSlots[Position(LI)].Released) do
    Inc(LI);
  FNotInFlightFloor := FSlots[Position(LI)].Packet.Number + 1;
  Remove(LI, False);
  Compact;
end;

function TSentPackets.ContainsSkipped(ASmallest, ALargest: UInt64): Boolean;
var
  LI: Int32;
begin
  for LI := 0 to FSkippedCount - 1 do
    if (FSkipped[LI] >= ASmallest) and (FSkipped[LI] <= ALargest) then
      Exit(True);
  Result := False;
end;

function TSentPackets.IndexFrom(ANumber: UInt64): Int32;
var
  LLow, LHigh, LMiddle: Int32;
begin
  LLow := 0;
  LHigh := FCount;
  while LLow < LHigh do
  begin
    LMiddle := LLow + (LHigh - LLow) div 2;
    if FSlots[Position(LMiddle)].Packet.Number < ANumber then
      LLow := LMiddle + 1
    else
      LHigh := LMiddle;
  end;
  Result := LLow;
end;

function TSentPackets.IsLive(AIndex: Int32): Boolean;
begin
  Result := FSlots[Position(AIndex)].Live;
end;

function TSentPackets.PacketAt(AIndex: Int32): TSentPacket;
begin
  Result := FSlots[Position(AIndex)].Packet;
end;

function TSentPackets.FollowsAck(AIndex: Int32): Boolean;
begin
  Result := FSlots[Position(AIndex)].FollowsAck;
end;

procedure TSentPackets.ReleaseFlight(AIndex: Int32);
var
  LAt: Int32;
begin
  if (AIndex < 0) or (AIndex >= FCount) or not FSlots[Position(AIndex)].Live then
    raise EQuicArgumentException.CreateRes(@SNotLive);
  LAt := Position(AIndex);
  if not FSlots[LAt].Packet.InFlight then
    Exit;
  Dec(FBytesInFlight, FSlots[LAt].Packet.Size);
  if FSlots[LAt].Packet.AckEliciting then
    Dec(FAckElicitingInFlight);
  FSlots[LAt].Packet.InFlight := False;
  FSlots[LAt].Released := True;
  Inc(FReleased);
  if FSlots[LAt].Packet.Number < FReleasedFloor then
    FReleasedFloor := FSlots[LAt].Packet.Number;
end;

function TSentPackets.TryShedReleased(out APacket: TSentPacket): Boolean;
var
  LI: Int32;
begin
  Result := FReleased > MaxReleased;
  if not Result then
    Exit;
  // the floor only rises between releases, so repeated calls scan each slot once
  LI := IndexFrom(FReleasedFloor);
  while not (FSlots[Position(LI)].Live and FSlots[Position(LI)].Released) do
    Inc(LI);
  APacket := FSlots[Position(LI)].Packet;
  FReleasedFloor := APacket.Number + 1;
  Remove(LI, False);
end;

procedure TSentPackets.Remove(AIndex: Int32; AAcknowledged: Boolean);
var
  LAt, LI: Int32;
begin
  if (AIndex < 0) or (AIndex >= FCount) or not FSlots[Position(AIndex)].Live then
    raise EQuicArgumentException.CreateRes(@SNotLive);
  LAt := Position(AIndex);
  FSlots[LAt].Live := False;
  Dec(FLive);
  if FSlots[LAt].Packet.InFlight then
  begin
    Dec(FBytesInFlight, FSlots[LAt].Packet.Size);
    if FSlots[LAt].Packet.AckEliciting then
      Dec(FAckElicitingInFlight);
  end
  else if FSlots[LAt].Released then
    Dec(FReleased)
  else
    Dec(FNotInFlight);
  if not (AAcknowledged or FSlots[LAt].FollowsAck) then
    Exit;
  // the mark moves to the next unresolved packet, or waits for one
  for LI := AIndex + 1 to FCount - 1 do
    if FSlots[Position(LI)].Live then
    begin
      FSlots[Position(LI)].FollowsAck := True;
      Exit;
    end;
  FPendingAck := True;
end;

procedure TSentPackets.Compact;
var
  LI, LKept: Int32;
begin
  while (FCount > 0) and not FSlots[FHead].Live do
  begin
    FHead := Position(1);
    Dec(FCount);
  end;
  while (FCount > 0) and not FSlots[Position(FCount - 1)].Live do
    Dec(FCount);
  // dead slots in the middle are squeezed out once they outnumber the live ones
  if FCount - FLive <= FLive + InitialCapacity then
    Exit;
  LKept := 0;
  for LI := 0 to FCount - 1 do
    if FSlots[Position(LI)].Live then
    begin
      FSlots[Position(LKept)] := FSlots[Position(LI)];
      Inc(LKept);
    end;
  FCount := LKept;
end;

procedure TSentPackets.Clear;
begin
  FHead := 0;
  FCount := 0;
  FLive := 0;
  FAckElicitingInFlight := 0;
  FNotInFlight := 0;
  FReleased := 0;
  FBytesInFlight := 0;
  FPendingAck := False;
end;

end.
