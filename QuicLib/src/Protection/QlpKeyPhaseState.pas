{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpKeyPhaseState;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicTimeMath,
  QlpIQuicSecretBuffer,
  QlpIQuicCryptoProvider,
  QlpCipherSuiteFacts,
  QlpPacketKeyDerivation;

type
  /// <summary>What a 1-RTT packet turned out to be: opened with the keys held, opened with the
  /// next keys after the peer updated them, not authentic, or a key update the protocol forbids
  /// (KEY_UPDATE_ERROR, RFC 9001 6.2, 6.4).</summary>
  TKeyPhaseVerdict = (Opened, Updated, Failed, Violation);

  /// <summary>
  /// The 1-RTT packet keys of a connection and their updates (RFC 9001 6): the keys of the
  /// current phase, those of the phase before while they are kept, and the next read keys,
  /// derived in advance. The header keys never change (RFC 9001 6.1). Single-threaded; reads no
  /// clock.
  /// </summary>
  TKeyPhaseState = class sealed(TObject)
  strict private
  var
    FCrypto: IQuicCryptoProvider;
    FVersion: UInt32;
    FSuite: UInt16;
    FFacts: TCipherSuiteFacts;
    FReadSecret, FWriteSecret: IQuicSecretBuffer;
    FReadKey, FNextReadKey, FPreviousReadKey, FWriteKey: IQuicPacketKey;
    FReadHeaderKey, FWriteHeaderKey: IQuicHeaderKey;
    FPhase: Boolean;
    // whether a phase before this one exists
    FUpdated: Boolean;
    // the packet numbers read with the current keys, and the largest read with older ones
    FHasCurrent, FHasPrevious: Boolean;
    FLowestCurrent, FLargestCurrent, FLargestPrevious: UInt64;
    // whether the peer was sent an acknowledgment of a packet of this phase
    FAnswered: Boolean;
    // the first packet sealed in this phase, and whether it, or a later one, was acknowledged
    FHasSent, FPhaseAcked: Boolean;
    FFirstSent, FSealed: UInt64;
    FNotBefore: TQuicInstant;
    FRetireDue: Boolean;
    function Derive(const ASecret: IQuicSecretBuffer; out APacketKey: IQuicPacketKey;
      out AHeaderKey: IQuicHeaderKey): Boolean;
    function NextSecret(const ASecret: IQuicSecretBuffer): IQuicSecretBuffer;
    procedure PrepareNextReadKey;
    procedure NoteCurrent(ANumber: UInt64);
  public
    /// <summary>Keys of ASuite for AVersion; raises EQuicArgumentException for a nil
    /// provider.</summary>
    constructor Create(const ACrypto: IQuicCryptoProvider; AVersion: UInt32; ASuite: UInt16);
    /// <summary>False for an unsupported version or suite.</summary>
    function SetReadSecret(const ASecret: IQuicSecretBuffer): Boolean;
    function SetWriteSecret(const ASecret: IQuicSecretBuffer): Boolean;

    /// <summary>
    /// Opens a packet whose header protection is removed, with the keys its phase bit and
    /// number call for, and takes the peer's update only once the next keys opened it (RFC 9001
    /// 6.2, 6.3). The packet is APacket[AHeaderOffset ..], its header of AHeaderLength bytes.
    /// </summary>
    function Open(ANumber: UInt64; AKeyPhase: Boolean; const APacket: TBytes;
      AHeaderOffset, AHeaderLength, ACiphertextLength: Int32;
      out APlainLength: Int32): TKeyPhaseVerdict;
    /// <summary>A packet was sealed with the current write keys, acknowledging up to
    /// ALargestAcked when AHasAck.</summary>
    procedure OnPacketSealed(ANumber: UInt64; AHasAck: Boolean; ALargestAcked: UInt64);
    /// <summary>The peer acknowledged up to ALargest.</summary>
    procedure OnAcked(ANow: TQuicInstant; ALargest: UInt64; APto: TQuicDuration);
    /// <summary>Whether the write keys may be updated: once a packet of this phase was
    /// acknowledged, and three probe timeouts after that for a later update (RFC 9001 6.1,
    /// 6.5).</summary>
    function CanInitiate(ANow: TQuicInstant): Boolean;
    /// <summary>Moves to the next keys, for an update of this side only when
    /// CanInitiate.</summary>
    procedure Advance;
    /// <summary>True once after the peer was first read in this phase while the keys of the
    /// phase before are held, which are then to be discarded in three probe timeouts (RFC 9001
    /// 6.5).</summary>
    function TakeRetirement: Boolean;
    procedure DiscardPrevious;
    function HasPrevious: Boolean;

    /// <summary>Half of the confidentiality limit is used up (RFC 9001 6.6).</summary>
    function UpdateDue: Boolean;
    /// <summary>The keys are at the confidentiality limit, but for a few packets that close the
    /// connection (RFC 9001 6.6).</summary>
    function Exhausted: Boolean;
    /// <summary>For tests only. Counts ACount more packets as sealed with the current write
    /// keys; this only brings the confidentiality limit nearer.</summary>
    procedure AddSealed(ACount: UInt64);

    property ReadKey: IQuicPacketKey read FReadKey;
    property ReadHeaderKey: IQuicHeaderKey read FReadHeaderKey;
    property WriteKey: IQuicPacketKey read FWriteKey;
    property WriteHeaderKey: IQuicHeaderKey read FWriteHeaderKey;
    /// <summary>The Key Phase bit of the packets sent.</summary>
    property KeyPhase: Boolean read FPhase;
    property Sealed: UInt64 read FSealed;
  end;

implementation

resourcestring
  SNilArgument = 'a nil argument';

const
  // the packets left to close the connection with before the confidentiality limit is reached
  CloseReserve = UInt64(1024);

{ TKeyPhaseState }

constructor TKeyPhaseState.Create(const ACrypto: IQuicCryptoProvider; AVersion: UInt32;
  ASuite: UInt16);
begin
  inherited Create;
  if ACrypto = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  FCrypto := ACrypto;
  FVersion := AVersion;
  FSuite := ASuite;
  TCipherSuiteSupport.TryGet(ASuite, FFacts);
end;

function TKeyPhaseState.Derive(const ASecret: IQuicSecretBuffer; out APacketKey: IQuicPacketKey;
  out AHeaderKey: IQuicHeaderKey): Boolean;
begin
  Result := TPacketKeyDerivation.FromTrafficSecret(FCrypto, FVersion, FSuite, ASecret,
    APacketKey, AHeaderKey);
end;

function TKeyPhaseState.NextSecret(const ASecret: IQuicSecretBuffer): IQuicSecretBuffer;
begin
  Result := TPacketKeyDerivation.NextGenerationSecret(FCrypto, FVersion, FSuite, ASecret);
end;

procedure TKeyPhaseState.PrepareNextReadKey;
var
  LHeaderKey: IQuicHeaderKey;
begin
  // the header key of a later generation is not used
  Derive(NextSecret(FReadSecret), FNextReadKey, LHeaderKey);
end;

function TKeyPhaseState.SetReadSecret(const ASecret: IQuicSecretBuffer): Boolean;
begin
  Result := Derive(ASecret, FReadKey, FReadHeaderKey);
  if not Result then
    Exit;
  FReadSecret := ASecret;
  PrepareNextReadKey;
end;

function TKeyPhaseState.SetWriteSecret(const ASecret: IQuicSecretBuffer): Boolean;
begin
  Result := Derive(ASecret, FWriteKey, FWriteHeaderKey);
  if Result then
    FWriteSecret := ASecret;
end;

procedure TKeyPhaseState.Advance;
var
  LHeaderKey: IQuicHeaderKey;
begin
  FPreviousReadKey := FReadKey;
  FReadKey := FNextReadKey;
  FReadSecret := NextSecret(FReadSecret);
  PrepareNextReadKey;
  FWriteSecret := NextSecret(FWriteSecret);
  Derive(FWriteSecret, FWriteKey, LHeaderKey);
  FPhase := not FPhase;
  FUpdated := True;
  if FHasCurrent and ((not FHasPrevious) or (FLargestCurrent > FLargestPrevious)) then
    FLargestPrevious := FLargestCurrent;
  FHasPrevious := FHasPrevious or FHasCurrent;
  FHasCurrent := False;
  FAnswered := False;
  FHasSent := False;
  FPhaseAcked := False;
  FSealed := 0;
  FRetireDue := False;
end;

procedure TKeyPhaseState.NoteCurrent(ANumber: UInt64);
begin
  if not FHasCurrent then
  begin
    FHasCurrent := True;
    FLowestCurrent := ANumber;
    FLargestCurrent := ANumber;
    FRetireDue := FPreviousReadKey <> nil;
    Exit;
  end;
  if ANumber < FLowestCurrent then
    FLowestCurrent := ANumber;
  if ANumber > FLargestCurrent then
    FLargestCurrent := ANumber;
end;

function TKeyPhaseState.Open(ANumber: UInt64; AKeyPhase: Boolean; const APacket: TBytes;
  AHeaderOffset, AHeaderLength, ACiphertextLength: Int32;
  out APlainLength: Int32): TKeyPhaseVerdict;
begin
  Result := TKeyPhaseVerdict.Failed;
  if AKeyPhase = FPhase then
  begin
    if not FReadKey.TryOpen(ANumber, APacket, AHeaderOffset, AHeaderLength, ACiphertextLength,
      APlainLength) then
      Exit;
    // newer keys never carry a lower number than older ones did (RFC 9001 6.4)
    if FHasPrevious and (ANumber < FLargestPrevious) then
      Exit(TKeyPhaseVerdict.Violation);
    NoteCurrent(ANumber);
    Exit(TKeyPhaseVerdict.Opened);
  end;

  // a lower number than this phase began with belongs to the phase before
  if (FPreviousReadKey <> nil) and ((not FHasCurrent) or (ANumber < FLowestCurrent)) then
  begin
    if not FPreviousReadKey.TryOpen(ANumber, APacket, AHeaderOffset, AHeaderLength,
      ACiphertextLength, APlainLength) then
      Exit;
    if (not FHasPrevious) or (ANumber > FLargestPrevious) then
      FLargestPrevious := ANumber;
    FHasPrevious := True;
    Exit(TKeyPhaseVerdict.Opened);
  end;

  // one key is tried for a packet, whatever its phase bit says: a second try would take time
  // that tells a forger about the bit (RFC 9001 6.3, 9.5)
  if not FNextReadKey.TryOpen(ANumber, APacket, AHeaderOffset, AHeaderLength, ACiphertextLength,
    APlainLength) then
    Exit;
  // a second update before the first was answered (RFC 9001 6.2), or newer keys on a lower
  // number (RFC 9001 6.4)
  if (FUpdated and not FAnswered) or (FHasCurrent and (ANumber < FLargestCurrent)) then
    Exit(TKeyPhaseVerdict.Violation);
  Advance;
  NoteCurrent(ANumber);
  Result := TKeyPhaseVerdict.Updated;
end;

procedure TKeyPhaseState.OnPacketSealed(ANumber: UInt64; AHasAck: Boolean;
  ALargestAcked: UInt64);
begin
  Inc(FSealed);
  if not FHasSent then
  begin
    FHasSent := True;
    FFirstSent := ANumber;
  end;
  if AHasAck and FHasCurrent and (ALargestAcked >= FLowestCurrent) then
    FAnswered := True;
end;

procedure TKeyPhaseState.OnAcked(ANow: TQuicInstant; ALargest: UInt64; APto: TQuicDuration);
begin
  if FPhaseAcked or (not FHasSent) or (ALargest < FFirstSent) then
    Exit;
  FPhaseAcked := True;
  if FUpdated then
    FNotBefore := TQuicTimeMath.Add(ANow, 3 * APto);
end;

function TKeyPhaseState.CanInitiate(ANow: TQuicInstant): Boolean;
begin
  Result := (FReadKey <> nil) and (FWriteKey <> nil) and FPhaseAcked and (ANow >= FNotBefore);
end;

function TKeyPhaseState.TakeRetirement: Boolean;
begin
  Result := FRetireDue;
  FRetireDue := False;
end;

procedure TKeyPhaseState.DiscardPrevious;
begin
  FPreviousReadKey := nil;
end;

function TKeyPhaseState.HasPrevious: Boolean;
begin
  Result := FPreviousReadKey <> nil;
end;

function TKeyPhaseState.UpdateDue: Boolean;
begin
  Result := FFacts.HasConfidentialityLimit and (FSealed >= FFacts.ConfidentialityLimit div 2);
end;

function TKeyPhaseState.Exhausted: Boolean;
begin
  Result := FFacts.HasConfidentialityLimit and
    (FSealed >= FFacts.ConfidentialityLimit - CloseReserve);
end;

procedure TKeyPhaseState.AddSealed(ACount: UInt64);
begin
  if ACount > High(UInt64) - FSealed then
    FSealed := High(UInt64)
  else
    Inc(FSealed, ACount);
end;

end.
