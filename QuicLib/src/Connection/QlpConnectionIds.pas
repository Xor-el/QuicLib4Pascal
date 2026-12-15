{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpConnectionIds;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicTransportErrorCodes,
  QlpQuicPacketHeader,
  QlpQuicTransportParameters,
  QlpQuicEndpointTypes,
  QlpQuicSecureMemory,
  QlpArrayUtilities;

type
  /// <summary>
  /// The connection IDs of one connection (RFC 9000 5.1): those it issued and still accepts, and
  /// those the peer issued, of which one is in use. It holds what is to be sent as
  /// NEW_CONNECTION_ID and RETIRE_CONNECTION_ID frames. Single-threaded.
  /// </summary>
  TConnectionIds = class sealed(TObject)
  public const
    /// <summary>The connection IDs kept issued at most, whatever the peer allows.</summary>
    MaxIssued = 8;
  strict private const
    // the retirements held at once, as a multiple of the limit (RFC 9000 5.1.2)
    RetirementFactor = 4;
    // the ranges of sequences of the peer that are kept apart, beyond the limit advertised
    SeenRangesSlack = 2;
  strict private
  type
    TLocalId = record
      Sequence: UInt64;
      Cid, ResetToken: TBytes;
      NeedsSend: Boolean;
    end;
    TRemoteId = record
      Sequence: UInt64;
      Cid, ResetToken: TBytes;
      // taken by a path, which no other path may take (RFC 9000 9.5)
      Reserved: Boolean;
    end;
    TRetirement = record
      Sequence: UInt64;
      InFlight: Boolean;
    end;
    // sequences of the peer that have come, from Low to High
    TSeenRange = record
      Low, High: UInt64;
    end;
  var
    FLocal: TArray<TLocalId>;
    FRemote: TArray<TRemoteId>;
    FRetirements: TArray<TRetirement>;
    FSeen: TArray<TSeenRange>;
    FLocalCount, FRemoteCount, FRetirementCount, FSeenCount: Int32;
    FNextSequence, FLargestSent: UInt64;
    FRetirePriorTo, FLimit: UInt64;
    FRequested: Int32;
    function IndexOfRemote(ASequence: UInt64): Int32;
    function IndexOfRetirement(ASequence: UInt64): Int32;
    procedure RemoveRemote(AIndex: Int32);
    procedure Retire(ASequence: UInt64);
    procedure MarkSeen(ASequence: UInt64);
    procedure MarkSeenBelow(ABound: UInt64);
    function WasSeen(ASequence: UInt64): Boolean;
    function NextIssueIndex: Int32;
  public
    /// <summary>AInitialCid is sequence 0 of this side; ALimit is the active_connection_id_limit
    /// advertised.</summary>
    constructor Create(const AInitialCid: TBytes; ALimit: UInt64);

    /// <summary>Whether AData[AOffset .. AOffset + ALength) is a connection ID this side still
    /// accepts.</summary>
    function TryMatchLocal(const AData: TBytes; AOffset, ALength: Int32;
      out ASequence: UInt64): Boolean;
    /// <summary>How many more connection IDs to ask the endpoint for, of a peer that takes
    /// APeerLimit; asked ones count until they come.</summary>
    function Request(APeerLimit: UInt64): Int32;
    /// <summary>The connection ID of sequence 1, which a server gives in preferred_address and
    /// never in NEW_CONNECTION_ID (RFC 9000 5.1.1); before any other is asked for.</summary>
    procedure AddLocalPreferred(const ACid: TBytes);
    /// <summary>Takes issued connection IDs; those beyond what was asked are ignored. Raises
    /// EQuicArgumentException for an ID or token of the wrong length.</summary>
    procedure Issue(const AIssued: TArray<TQuicIssuedConnectionId>);
    /// <summary>A RETIRE_CONNECTION_ID frame received in a packet sent to the ID numbered
    /// APacketSequence (RFC 9000 19.16). Returns NoError or PROTOCOL_VIOLATION; ARetired tells
    /// whether an ID was given up.</summary>
    function PeerRetired(ASequence, APacketSequence: UInt64; out ARetired: Boolean): UInt64;
    /// <summary>Whether an issued ID waits to be sent, and the first of them; ACid is set only
    /// then.</summary>
    function TryNextIssue(out ACid: TQuicIssuedConnectionId): Boolean;
    procedure OnIssueSent(ASequence: UInt64);
    procedure OnIssueLost(ASequence: UInt64);

    /// <summary>The peer's connection ID of sequence 0, which the first path uses (it is
    /// reserved).</summary>
    procedure SetRemoteInitial(const ACid: TBytes);
    /// <summary>The stateless_reset_token transport parameter, for sequence 0.</summary>
    procedure SetRemoteInitialToken(const AToken: TBytes);
    /// <summary>The connection ID of a preferred_address, sequence 1 (RFC 9000
    /// 5.1.1).</summary>
    procedure AddPreferred(const ACid, AToken: TBytes);
    /// <summary>A NEW_CONNECTION_ID frame (RFC 9000 19.15). Returns NoError, PROTOCOL_VIOLATION
    /// or CONNECTION_ID_LIMIT_ERROR.</summary>
    function AddRemote(ASequence, ARetirePriorTo: UInt64;
      const ACid, AToken: TBytes): UInt64;
    /// <summary>Whether the peer's connection ID of ASequence is held: it has not been retired
    /// by either side.</summary>
    function HasRemote(ASequence: UInt64): Boolean;
    /// <summary>The peer's connection ID of ASequence; nil when it is not held.</summary>
    function RemoteCidOf(ASequence: UInt64): TBytes;
    /// <summary>The reset token of the peer's ID of ASequence; nil when it is not held or has
    /// none.</summary>
    function RemoteResetTokenOf(ASequence: UInt64): TBytes;
    /// <summary>Takes the peer's unreserved connection ID of the lowest sequence for a new
    /// path, which alone then uses it (RFC 9000 9.5). False when the peer has given no
    /// other.</summary>
    function TryReserveRemote(out ASequence: UInt64): Boolean;
    /// <summary>Retires the peer's connection ID of ASequence, which no path uses any longer
    /// (RFC 9000 5.1.2). Nothing when it is not held.</summary>
    procedure ReleaseRemote(ASequence: UInt64);
    function TryNextRetirement(out ASequence: UInt64): Boolean;
    procedure OnRetirementSent(ASequence: UInt64);
    procedure OnRetirementAcked(ASequence: UInt64);
    procedure OnRetirementLost(ASequence: UInt64);
    /// <summary>Whether a frame waits to be sent.</summary>
    function HasPending: Boolean;
  end;

implementation

resourcestring
  SBadIssued = 'an issued connection ID is 1 to 20 bytes with a 16-byte reset token';

{ TConnectionIds }

constructor TConnectionIds.Create(const AInitialCid: TBytes; ALimit: UInt64);
begin
  inherited Create;
  FLimit := ALimit;
  SetLength(FLocal, MaxIssued);
  FLocal[0].Cid := System.Copy(AInitialCid);
  FLocalCount := 1;
  FNextSequence := 1;
end;

procedure TConnectionIds.AddLocalPreferred(const ACid: TBytes);
begin
  FLocal[FLocalCount].Sequence := 1;
  FLocal[FLocalCount].Cid := System.Copy(ACid);
  Inc(FLocalCount);
  FNextSequence := 2;
  // the peer has it, and may retire it (RFC 9000 19.16)
  FLargestSent := 1;
end;

function TConnectionIds.TryMatchLocal(const AData: TBytes; AOffset, ALength: Int32;
  out ASequence: UInt64): Boolean;
var
  LI: Int32;
begin
  ASequence := 0;
  // connection IDs are public values
  for LI := 0 to FLocalCount - 1 do
    if TArrayUtilities.AreEqual(AData, AOffset, ALength, FLocal[LI].Cid) then
    begin
      ASequence := FLocal[LI].Sequence;
      Exit(True);
    end;
  Result := False;
end;

function TConnectionIds.Request(APeerLimit: UInt64): Int32;
var
  LTarget: Int32;
begin
  // a connection without a connection ID has none to offer
  if System.Length(FLocal[0].Cid) = 0 then
    Exit(0);
  LTarget := MaxIssued;
  if APeerLimit < UInt64(MaxIssued) then
    LTarget := Int32(APeerLimit);
  Result := LTarget - FLocalCount - FRequested;
  if Result < 0 then
    Result := 0;
  Inc(FRequested, Result);
end;

procedure TConnectionIds.Issue(const AIssued: TArray<TQuicIssuedConnectionId>);
var
  LI: Int32;
begin
  for LI := 0 to System.Length(AIssued) - 1 do
    if (System.Length(AIssued[LI].Cid) < 1) or
      (System.Length(AIssued[LI].Cid) > TQuicPacketHeader.MaxCidLength) or
      (System.Length(AIssued[LI].ResetToken) <> TQuicPacketHeader.StatelessResetTokenLength) then
      raise EQuicArgumentException.CreateRes(@SBadIssued);
  for LI := 0 to System.Length(AIssued) - 1 do
  begin
    if (FRequested = 0) or (FLocalCount = MaxIssued) then
      Exit;
    // sequence numbers go up by one (RFC 9000 5.1.1)
    if AIssued[LI].Sequence <> FNextSequence then
      Continue;
    FLocal[FLocalCount].Sequence := AIssued[LI].Sequence;
    FLocal[FLocalCount].Cid := System.Copy(AIssued[LI].Cid);
    FLocal[FLocalCount].ResetToken := System.Copy(AIssued[LI].ResetToken);
    FLocal[FLocalCount].NeedsSend := True;
    Inc(FLocalCount);
    Inc(FNextSequence);
    Dec(FRequested);
  end;
end;

function TConnectionIds.PeerRetired(ASequence, APacketSequence: UInt64;
  out ARetired: Boolean): UInt64;
var
  LI, LJ: Int32;
begin
  ARetired := False;
  // one never sent, or the one the packet came to
  if (System.Length(FLocal[0].Cid) = 0) or (ASequence > FLargestSent) or
    (ASequence = APacketSequence) then
    Exit(TQuicTransportErrorCodes.ProtocolViolation);
  for LI := 0 to FLocalCount - 1 do
    if FLocal[LI].Sequence = ASequence then
    begin
      for LJ := LI + 1 to FLocalCount - 1 do
        FLocal[LJ - 1] := FLocal[LJ];
      Dec(FLocalCount);
      FLocal[FLocalCount] := Default(TLocalId);
      ARetired := True;
      Break;
    end;
  Result := TQuicTransportErrorCodes.NoError;
end;

function TConnectionIds.NextIssueIndex: Int32;
var
  LI: Int32;
begin
  for LI := 0 to FLocalCount - 1 do
    if FLocal[LI].NeedsSend then
      Exit(LI);
  Result := -1;
end;

function TConnectionIds.TryNextIssue(out ACid: TQuicIssuedConnectionId): Boolean;
var
  LIndex: Int32;
begin
  LIndex := NextIssueIndex;
  Result := LIndex >= 0;
  if not Result then
    Exit;
  ACid.Sequence := FLocal[LIndex].Sequence;
  ACid.Cid := FLocal[LIndex].Cid;
  ACid.ResetToken := FLocal[LIndex].ResetToken;
end;

procedure TConnectionIds.OnIssueSent(ASequence: UInt64);
var
  LI: Int32;
begin
  for LI := 0 to FLocalCount - 1 do
    if FLocal[LI].Sequence = ASequence then
      FLocal[LI].NeedsSend := False;
  if ASequence > FLargestSent then
    FLargestSent := ASequence;
end;

procedure TConnectionIds.OnIssueLost(ASequence: UInt64);
var
  LI: Int32;
begin
  // a retired one is not sent again
  for LI := 0 to FLocalCount - 1 do
    if FLocal[LI].Sequence = ASequence then
      FLocal[LI].NeedsSend := True;
end;

function TConnectionIds.IndexOfRemote(ASequence: UInt64): Int32;
var
  LI: Int32;
begin
  for LI := 0 to FRemoteCount - 1 do
    if FRemote[LI].Sequence = ASequence then
      Exit(LI);
  Result := -1;
end;

procedure TConnectionIds.MarkSeen(ASequence: UInt64);
var
  LI, LAt: Int32;
begin
  if WasSeen(ASequence) then
    Exit;
  LAt := 0;
  while (LAt < FSeenCount) and (FSeen[LAt].Low < ASequence) do
    Inc(LAt);
  if FSeenCount = System.Length(FSeen) then
    SetLength(FSeen, 2 * FSeenCount + 4);
  for LI := FSeenCount downto LAt + 1 do
    FSeen[LI] := FSeen[LI - 1];
  FSeen[LAt].Low := ASequence;
  FSeen[LAt].High := ASequence;
  Inc(FSeenCount);
  // join what touches
  if (LAt + 1 < FSeenCount) and (FSeen[LAt + 1].Low = ASequence + 1) then
  begin
    FSeen[LAt].High := FSeen[LAt + 1].High;
    for LI := LAt + 1 to FSeenCount - 2 do
      FSeen[LI] := FSeen[LI + 1];
    Dec(FSeenCount);
  end;
  if (LAt > 0) and (FSeen[LAt - 1].High + 1 = ASequence) then
  begin
    FSeen[LAt - 1].High := FSeen[LAt].High;
    for LI := LAt to FSeenCount - 2 do
      FSeen[LI] := FSeen[LI + 1];
    Dec(FSeenCount);
  end;
end;

procedure TConnectionIds.MarkSeenBelow(ABound: UInt64);
var
  LK, LI, LDelta: Int32;
  LHigh: UInt64;
begin
  // what is below Retire Prior To is retired whether or not it came, so it is one range
  if ABound = 0 then
    Exit;
  LHigh := ABound - 1;
  LK := 0;
  while (LK < FSeenCount) and (FSeen[LK].Low <= LHigh) do
  begin
    if FSeen[LK].High > LHigh then
      LHigh := FSeen[LK].High;
    Inc(LK);
  end;
  if (LK < FSeenCount) and (FSeen[LK].Low = LHigh + 1) then
  begin
    LHigh := FSeen[LK].High;
    Inc(LK);
  end;
  LDelta := LK - 1;
  if LDelta < 0 then
  begin
    if FSeenCount = System.Length(FSeen) then
      SetLength(FSeen, 2 * FSeenCount + 4);
    for LI := FSeenCount downto 1 do
      FSeen[LI] := FSeen[LI - 1];
  end
  else
    for LI := LK to FSeenCount - 1 do
      FSeen[LI - LDelta] := FSeen[LI];
  FSeenCount := FSeenCount - LDelta;
  FSeen[0].Low := 0;
  FSeen[0].High := LHigh;
end;

function TConnectionIds.WasSeen(ASequence: UInt64): Boolean;
var
  LI: Int32;
begin
  for LI := 0 to FSeenCount - 1 do
    if (ASequence >= FSeen[LI].Low) and (ASequence <= FSeen[LI].High) then
      Exit(True);
  Result := False;
end;

procedure TConnectionIds.SetRemoteInitial(const ACid: TBytes);
begin
  FSeenCount := 0;
  MarkSeen(0);
  FRemoteCount := 0;
  if System.Length(FRemote) = 0 then
    SetLength(FRemote, 4);
  FRemote[0] := Default(TRemoteId);
  FRemote[0].Cid := System.Copy(ACid);
  FRemote[0].Reserved := True;
  FRemoteCount := 1;
end;

procedure TConnectionIds.SetRemoteInitialToken(const AToken: TBytes);
var
  LIndex: Int32;
begin
  LIndex := IndexOfRemote(0);
  if LIndex >= 0 then
    FRemote[LIndex].ResetToken := System.Copy(AToken);
end;

procedure TConnectionIds.AddPreferred(const ACid, AToken: TBytes);
begin
  // a NEW_CONNECTION_ID frame may have retired it already
  if (FRetirePriorTo <= 1) and (IndexOfRemote(1) < 0) then
    AddRemote(1, 0, ACid, AToken);
end;

procedure TConnectionIds.RemoveRemote(AIndex: Int32);
var
  LI: Int32;
begin
  for LI := AIndex + 1 to FRemoteCount - 1 do
    FRemote[LI - 1] := FRemote[LI];
  Dec(FRemoteCount);
  FRemote[FRemoteCount] := Default(TRemoteId);
end;

function TConnectionIds.IndexOfRetirement(ASequence: UInt64): Int32;
var
  LI: Int32;
begin
  for LI := 0 to FRetirementCount - 1 do
    if FRetirements[LI].Sequence = ASequence then
      Exit(LI);
  Result := -1;
end;

procedure TConnectionIds.Retire(ASequence: UInt64);
begin
  if IndexOfRetirement(ASequence) >= 0 then
    Exit;
  if FRetirementCount = System.Length(FRetirements) then
    SetLength(FRetirements, 2 * FRetirementCount + 4);
  FRetirements[FRetirementCount].Sequence := ASequence;
  FRetirements[FRetirementCount].InFlight := False;
  Inc(FRetirementCount);
end;

function TConnectionIds.AddRemote(ASequence, ARetirePriorTo: UInt64;
  const ACid, AToken: TBytes): UInt64;
var
  LIndex, LI, LKept, LExtra: Int32;
  LLimit, LNewPriorTo: UInt64;
  LAdd: Boolean;
begin
  LLimit := FLimit;
  // the limit advertised, which is no higher than this
  if LLimit > TQuicTransportParameters.MaxActiveConnectionIdLimit then
    LLimit := TQuicTransportParameters.MaxActiveConnectionIdLimit;
  LIndex := IndexOfRemote(ASequence);
  // a sequence that came and is gone has been retired, and stays so: the frame, Retire Prior To
  // included, is ignored (RFC 9000 5.1.2)
  if (LIndex < 0) and (ASequence >= FRetirePriorTo) and WasSeen(ASequence) then
    Exit(TQuicTransportErrorCodes.NoError);
  // a repeat is harmless, a reuse is not (RFC 9000 19.15)
  for LI := 0 to FRemoteCount - 1 do
    if (LI <> LIndex) and TArrayUtilities.AreEqual(FRemote[LI].Cid, ACid) then
      Exit(TQuicTransportErrorCodes.ProtocolViolation);
  // the reset token is a secret, so it is compared in constant time
  if (LIndex >= 0) and not (TArrayUtilities.AreEqual(FRemote[LIndex].Cid, ACid) and
    ((FRemote[LIndex].ResetToken = nil) or
    ((System.Length(FRemote[LIndex].ResetToken) = System.Length(AToken)) and
    TQuicSecureMemory.ConstantTimeAreEqual(Pointer(FRemote[LIndex].ResetToken),
    Pointer(AToken), System.Length(AToken))))) then
    Exit(TQuicTransportErrorCodes.ProtocolViolation);

  // what the frame would do is checked before any of it is done, so that a refusal leaves the
  // IDs held as they were and the connection closes to an ID that is valid
  LNewPriorTo := FRetirePriorTo;
  if ARetirePriorTo > LNewPriorTo then
    LNewPriorTo := ARetirePriorTo;
  LKept := 0;
  LExtra := 0;
  for LI := 0 to FRemoteCount - 1 do
    if FRemote[LI].Sequence >= LNewPriorTo then
      Inc(LKept)
    else
      Inc(LExtra);
  LAdd := (ASequence >= LNewPriorTo) and (LIndex < 0);
  if LAdd and (UInt64(LKept) >= LLimit) then
    Exit(TQuicTransportErrorCodes.ConnectionIdLimitError);
  if (ASequence < LNewPriorTo) and (LIndex < 0) and (IndexOfRetirement(ASequence) < 0) then
    Inc(LExtra);
  if UInt64(FRetirementCount + LExtra) > RetirementFactor * LLimit then
    Exit(TQuicTransportErrorCodes.ConnectionIdLimitError);
  // a peer that keeps no more IDs than the limit leaves no more gaps above Retire Prior To than
  // that, since every sequence that has not come is one of its active IDs
  MarkSeenBelow(LNewPriorTo);
  if LAdd then
    MarkSeen(ASequence);
  if UInt64(FSeenCount) > LLimit + SeenRangesSlack then
    Exit(TQuicTransportErrorCodes.ConnectionIdLimitError);

  if ARetirePriorTo > FRetirePriorTo then
  begin
    FRetirePriorTo := ARetirePriorTo;
    // retire before adding (RFC 9000 5.1.2)
    for LI := FRemoteCount - 1 downto 0 do
      if FRemote[LI].Sequence < FRetirePriorTo then
      begin
        Retire(FRemote[LI].Sequence);
        RemoveRemote(LI);
      end;
  end;
  if ASequence < FRetirePriorTo then
    Retire(ASequence)
  else if LAdd then
  begin
    if FRemoteCount = System.Length(FRemote) then
      SetLength(FRemote, 2 * FRemoteCount + 4);
    FRemote[FRemoteCount].Sequence := ASequence;
    FRemote[FRemoteCount].Cid := System.Copy(ACid);
    FRemote[FRemoteCount].ResetToken := System.Copy(AToken);
    Inc(FRemoteCount);
  end;
  Result := TQuicTransportErrorCodes.NoError;
end;

function TConnectionIds.HasRemote(ASequence: UInt64): Boolean;
begin
  Result := IndexOfRemote(ASequence) >= 0;
end;

function TConnectionIds.RemoteCidOf(ASequence: UInt64): TBytes;
var
  LIndex: Int32;
begin
  LIndex := IndexOfRemote(ASequence);
  if LIndex < 0 then
    Exit(nil);
  Result := FRemote[LIndex].Cid;
end;

function TConnectionIds.RemoteResetTokenOf(ASequence: UInt64): TBytes;
var
  LIndex: Int32;
begin
  LIndex := IndexOfRemote(ASequence);
  if LIndex < 0 then
    Exit(nil);
  Result := FRemote[LIndex].ResetToken;
end;

function TConnectionIds.TryReserveRemote(out ASequence: UInt64): Boolean;
var
  LI, LBest: Int32;
begin
  ASequence := 0;
  LBest := -1;
  for LI := 0 to FRemoteCount - 1 do
    if (not FRemote[LI].Reserved) and
      ((LBest < 0) or (FRemote[LI].Sequence < FRemote[LBest].Sequence)) then
      LBest := LI;
  Result := LBest >= 0;
  if not Result then
    Exit;
  FRemote[LBest].Reserved := True;
  ASequence := FRemote[LBest].Sequence;
end;

procedure TConnectionIds.ReleaseRemote(ASequence: UInt64);
var
  LIndex: Int32;
begin
  LIndex := IndexOfRemote(ASequence);
  if LIndex < 0 then
    Exit;
  Retire(ASequence);
  RemoveRemote(LIndex);
end;

function TConnectionIds.TryNextRetirement(out ASequence: UInt64): Boolean;
var
  LI: Int32;
begin
  ASequence := 0;
  for LI := 0 to FRetirementCount - 1 do
    if not FRetirements[LI].InFlight then
    begin
      ASequence := FRetirements[LI].Sequence;
      Exit(True);
    end;
  Result := False;
end;

procedure TConnectionIds.OnRetirementSent(ASequence: UInt64);
var
  LIndex: Int32;
begin
  LIndex := IndexOfRetirement(ASequence);
  if LIndex >= 0 then
    FRetirements[LIndex].InFlight := True;
end;

procedure TConnectionIds.OnRetirementAcked(ASequence: UInt64);
var
  LIndex, LI: Int32;
begin
  LIndex := IndexOfRetirement(ASequence);
  if LIndex < 0 then
    Exit;
  for LI := LIndex + 1 to FRetirementCount - 1 do
    FRetirements[LI - 1] := FRetirements[LI];
  Dec(FRetirementCount);
end;

procedure TConnectionIds.OnRetirementLost(ASequence: UInt64);
var
  LIndex: Int32;
begin
  LIndex := IndexOfRetirement(ASequence);
  if LIndex >= 0 then
    FRetirements[LIndex].InFlight := False;
end;

function TConnectionIds.HasPending: Boolean;
var
  LSequence: UInt64;
begin
  Result := (NextIssueIndex >= 0) or TryNextRetirement(LSequence);
end;

end.
