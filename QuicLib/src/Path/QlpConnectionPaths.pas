{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpConnectionPaths;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicConnectionTypes,
  QlpQuicPath;

type
  /// <summary>What a change of the current path (RFC 9000 9.3) calls for. Pass by var or
  /// out.</summary>
  TQuicMigrationOutcome = record
    /// <summary>Whether the local or the remote IP address changed, which resets congestion
    /// control and the round-trip estimate (RFC 9000 9.4); a change of a port alone keeps
    /// them.</summary>
    IpChanged: Boolean;
    /// <summary>Whether the IP address of the peer changed, which a new address validation
    /// token follows (RFC 9000 9.3).</summary>
    PeerIpChanged: Boolean;
    /// <summary>Whether the path left is validated and kept for a revert, and so is to be
    /// challenged (RFC 9000 9.3.3).</summary>
    ChallengePrevious: Boolean;
  end;

  /// <summary>The paths of one connection (RFC 9000 8, 9): the current one, up to
  /// MaxProbedPaths others, those the peer has been heard from or a client has opened, and the
  /// previous one. Data in, verdict out. Single-threaded.
  /// <para>The set owns every TQuicPath and frees one only in Remove, Lookup (which evicts),
  /// Migrate, TryMigrateToPrevious, TryRevert, DropPrevious and its destructor. A reference a
  /// caller takes, or one to the Validation or Mtu of a path, holds until it calls one of
  /// these. What is kept longer is the Id of the path, or its Identity.</para></summary>
  TConnectionPaths = class sealed(TObject)
  public const
    MaxProbedPaths = 4;
  strict private
  var
    // [0] the current path, then the probed ones, oldest first
    FPaths: TArray<TQuicPath>;
    // nil for none
    FPrevious: TQuicPath;
    FReturnable: Boolean;
    FMtuEnabled: Boolean;
    FNextId: TQuicPathId;
    FGivenUpCids: TArray<UInt64>;
    FGivenUpCount: Int32;
    function NewPath(const ALocal, ARemote: TQuicAddress;
      AAddressValidated: Boolean): TQuicPath;
    // the position of APath in FPaths, -1 when it is not there
    function PositionOf(APath: TQuicPath): Int32;
    // takes the path at AIndex out of FPaths, without freeing it
    procedure Unlink(AIndex: Int32);
    // records the connection ID of a path that nothing holds any longer, and frees it
    procedure Release(APath: TQuicPath);
    // the IPv4 address that AAddress maps into IPv6, or AAddress itself
    class function Unmapped(const AAddress: TQuicAddress): TQuicAddress; static;
    class function IsUnspecified(const AAddress: TQuicAddress): Boolean; static;
    class function IsLoopback(const AAddress: TQuicAddress): Boolean; static;
    // a multicast address, or the IPv4 broadcast one
    class function IsGroup(const AAddress: TQuicAddress): Boolean; static;
    procedure GiveUp(APath: TQuicPath);
  public
    /// <summary>The current path, validated when AValidated. A path searches for a larger
    /// datagram size when AMtuEnabled.</summary>
    constructor Create(const ALocal, ARemote: TQuicAddress; AValidated, AMtuEnabled: Boolean);
    destructor Destroy; override;

    /// <summary>Whether two addresses name the same endpoint: the octets of the family, the
    /// port, and the scope of IPv6.</summary>
    class function SameAddress(const ALeft, ARight: TQuicAddress): Boolean; static;
    /// <summary>Whether two addresses differ in the port alone.</summary>
    class function SameIp(const ALeft, ARight: TQuicAddress): Boolean; static;
    /// <summary>Whether two pairs of addresses name the same path: both addresses are the same.
    /// An address of family None is the same as another of family None alone.</summary>
    class function SamePath(const ALeft1, ARight1, ALeft2, ARight2: TQuicAddress): Boolean;
      static;
    /// <summary>Whether ALocal is one of the preferred addresses of a server, an IPv4 one
    /// named as such or mapped into IPv6; an address of family None is none of them.</summary>
    class function IsPreferredLocal(const ALocal, AIpv4, AIpv6: TQuicAddress): Boolean; static;
    /// <summary>Whether a host that reports ALocal, a wildcard, cannot tell a datagram sent to
    /// APreferred from any other: the two have one port.</summary>
    class function HidesPreferred(const ALocal, APreferred: TQuicAddress): Boolean; static;
    /// <summary>The preferred address a client whose server is at ARemote moves to: that of the
    /// family of ARemote, mapped into IPv6 when ARemote is (RFC 9000 9.6.1, 9.6.3). False when
    /// there is none, when it is no unicast address, is a loopback one while ARemote is not
    /// (RFC 9000 21.5.6), or is ARemote itself.</summary>
    class function TryChoosePreferred(const ARemote, AIpv4, AIpv6: TQuicAddress;
      out AChosen: TQuicAddress): Boolean; static;

    /// <summary>The number of paths that are current or probed.</summary>
    function Count: Int32;
    /// <summary>The path at AIndex: 0 the current one, up to Count - 1 the probed ones. An
    /// index of a probed path holds only until the next call that adds or removes
    /// one.</summary>
    function Path(AIndex: Int32): TQuicPath;
    function Current: TQuicPath;
    /// <summary>The previous path, nil for none.</summary>
    function Previous: TQuicPath;
    /// <summary>Whether APath is one of the probed paths.</summary>
    function IsProbed(APath: TQuicPath): Boolean;
    /// <summary>The path from ALocal to ARemote exactly, the previous one included whether or
    /// not it may be returned to; nil for none.</summary>
    function Find(const ALocal, ARemote: TQuicAddress): TQuicPath;
    /// <summary>The path a datagram from ARemote to ALocal is on: the current one, the
    /// previous one or a probed one. When it is none of them and AAdd, it is added as a probed
    /// path; when MaxProbedPaths are held, the oldest unvalidated one gives way, or else the
    /// oldest, whatever its state: a path that is validated and not current says nothing
    /// (RFC 9000 9). nil only when it is unknown and not added.</summary>
    function Lookup(const ALocal, ARemote: TQuicAddress; AAdd: Boolean): TQuicPath;
    /// <summary>The path named AId; nil when the connection has no such path, which includes
    /// one given up.</summary>
    function ById(AId: TQuicPathId): TQuicPath;
    /// <summary>The path named AId, which the connection must have.</summary>
    function Require(AId: TQuicPathId): TQuicPath;
    /// <summary>The number of paths held: the current one, those probed and the previous
    /// one.</summary>
    function HeldCount: Int32;
    /// <summary>The path at AIndex of those held, the previous one last.</summary>
    function Held(AIndex: Int32): TQuicPath;

    /// <summary>Adds a probed path that a client opens to the address it has validated. The
    /// caller keeps to MaxProbedPaths.</summary>
    function Open(const ALocal, ARemote: TQuicAddress): TQuicPath;
    /// <summary>Makes the previous path a probed one, which nothing returns to any longer. The
    /// caller keeps to MaxProbedPaths.</summary>
    function Demote: TQuicPath;
    /// <summary>Forgets the probed path APath, whose connection ID of the peer
    /// TryTakeGivenUpCid then reports.</summary>
    procedure Remove(APath: TQuicPath);
    /// <summary>The current path has no local address yet, because the host names none until a
    /// datagram comes: a datagram from its remote address in which a packet opened gives it
    /// ALocal. Until then a datagram from its remote address is on it, whatever local address
    /// it names. Nothing changes for any other path, for an ALocal of family None, or once the
    /// path has a local address.</summary>
    procedure AdoptLocal(const ALocal, ARemote: TQuicAddress);
    /// <summary>A PATH_RESPONSE arrived; it answers the challenge sent on one path, whichever
    /// path it came on (RFC 9000 8.2.3), and a path that was being validated is marked
    /// validated; none is challenged any more. False when it matches no challenge sent, which
    /// is ignored (RFC 9000 19.18); else APath is the path, which may be the previous
    /// one.</summary>
    function OnResponse(AData: UInt64; out APath: TQuicPath): Boolean;

    /// <summary>Makes the probed path APath the current one (RFC 9000 9.3), which keeps its
    /// counts and the responses it owes, and takes the datagram size of the path left when
    /// neither IP address changes (RFC 9000 14.2). The path left is kept as the previous one
    /// when it is validated (RFC 9000 9.3.2), and forgotten otherwise; an earlier previous one
    /// stays then. The validation of the new current path is the caller's to start.</summary>
    procedure Migrate(APath: TQuicPath; out AOutcome: TQuicMigrationOutcome);
    /// <summary>The validation of the current path failed: the previous path is current again
    /// (RFC 9000 9.3.2), and the failed one is forgotten. False when there is none to go back
    /// to.</summary>
    function TryRevert: Boolean;
    /// <summary>The current path is validated: the previous one is no longer needed.</summary>
    procedure DropPrevious;
    /// <summary>The previous path is kept for a revert but is no longer an address the peer may
    /// return to unvalidated: it was seen too long ago (RFC 9000 9.3). A datagram from there
    /// is a new path then.</summary>
    procedure CloseReturn;

    /// <summary>Makes the previous path current again, which is the target of a move back to
    /// the address left (RFC 9000 9.3: validation may be skipped for an address validated
    /// moments ago). It stays validated. The path left becomes the previous one when it is
    /// validated, and is forgotten otherwise. False when there is no previous path.</summary>
    function TryMigrateToPrevious(out AOutcome: TQuicMigrationOutcome): Boolean;

    /// <summary>The path gives up its connection ID of the peer, which is then reported by
    /// TryTakeGivenUpCid, to be retired once no path uses it.</summary>
    procedure GiveUpRemoteCid(APath: TQuicPath);
    /// <summary>Whether a path uses the connection ID of the peer numbered ASequence.</summary>
    function UsesRemoteCid(ASequence: UInt64): Boolean;
    /// <summary>The connection ID of the peer that a path held when it was given up, and that
    /// no one is told to retire yet: the oldest of them, which is then no longer
    /// reported. It may be used by another path still.</summary>
    function TryTakeGivenUpCid(out ASequence: UInt64): Boolean;
    /// <summary>The challenge of the previous path stops when its time is out (RFC 9000
    /// 9.3.3).</summary>
    procedure StopExpiredPrevious(ANow: TQuicInstant);
  end;

implementation

resourcestring
  SPathOutOfRange = 'the path index is out of range';

{ TConnectionPaths }

constructor TConnectionPaths.Create(const ALocal, ARemote: TQuicAddress; AValidated,
  AMtuEnabled: Boolean);
begin
  inherited Create;
  FMtuEnabled := AMtuEnabled;
  SetLength(FPaths, 1);
  FPaths[0] := NewPath(ALocal, ARemote, False);
  if AValidated then
    FPaths[0].MarkValidated;
end;

destructor TConnectionPaths.Destroy;
var
  LI: Int32;
begin
  FreeAndNil(FPrevious);
  for LI := 0 to System.Length(FPaths) - 1 do
    FPaths[LI].Free;
  inherited Destroy;
end;

function TConnectionPaths.NewPath(const ALocal, ARemote: TQuicAddress;
  AAddressValidated: Boolean): TQuicPath;
begin
  Result := TQuicPath.Create(FNextId, ALocal, ARemote, AAddressValidated, FMtuEnabled);
  Inc(FNextId);
end;

function TConnectionPaths.PositionOf(APath: TQuicPath): Int32;
var
  LI: Int32;
begin
  for LI := 0 to System.Length(FPaths) - 1 do
    if FPaths[LI] = APath then
      Exit(LI);
  Result := -1;
end;

procedure TConnectionPaths.Unlink(AIndex: Int32);
var
  LI: Int32;
begin
  for LI := AIndex to System.Length(FPaths) - 2 do
    FPaths[LI] := FPaths[LI + 1];
  SetLength(FPaths, System.Length(FPaths) - 1);
end;

procedure TConnectionPaths.GiveUp(APath: TQuicPath);
begin
  if not APath.HasRemoteCid then
    Exit;
  if FGivenUpCount = System.Length(FGivenUpCids) then
    SetLength(FGivenUpCids, FGivenUpCount + 4);
  FGivenUpCids[FGivenUpCount] := APath.RemoteCidSequence;
  Inc(FGivenUpCount);
end;

procedure TConnectionPaths.Release(APath: TQuicPath);
begin
  GiveUp(APath);
  APath.Free;
end;

class function TConnectionPaths.SameAddress(const ALeft, ARight: TQuicAddress): Boolean;
begin
  Result := ALeft = ARight;
end;

class function TConnectionPaths.SameIp(const ALeft, ARight: TQuicAddress): Boolean;
var
  LLeft, LRight: TQuicAddress;
begin
  LLeft := ALeft;
  LRight := ARight;
  LLeft.Port := 0;
  LRight.Port := 0;
  Result := SameAddress(LLeft, LRight);
end;

class function TConnectionPaths.SamePath(const ALeft1, ARight1, ALeft2,
  ARight2: TQuicAddress): Boolean;
begin
  Result := SameAddress(ALeft1, ALeft2) and SameAddress(ARight1, ARight2);
end;

class function TConnectionPaths.Unmapped(const AAddress: TQuicAddress): TQuicAddress;
var
  LI: Int32;
begin
  Result := AAddress;
  if (AAddress.Family <> TQuicAddressFamily.IPv6) or not AAddress.IsIpv4 then
    Exit;
  Result := Default(TQuicAddress);
  Result.Family := TQuicAddressFamily.IPv4;
  Result.Port := AAddress.Port;
  for LI := 0 to 3 do
    Result.Octets[LI] := AAddress.Octets[12 + LI];
end;

class function TConnectionPaths.IsUnspecified(const AAddress: TQuicAddress): Boolean;
var
  LPlain: TQuicAddress;
  LI: Int32;
begin
  LPlain := Unmapped(AAddress);
  Result := True;
  for LI := 0 to High(LPlain.Octets) do
    Result := Result and (LPlain.Octets[LI] = 0);
end;

class function TConnectionPaths.IsLoopback(const AAddress: TQuicAddress): Boolean;
var
  LPlain: TQuicAddress;
  LI: Int32;
begin
  LPlain := Unmapped(AAddress);
  if LPlain.Family = TQuicAddressFamily.IPv4 then
    Exit(LPlain.Octets[0] = 127);
  Result := LPlain.Octets[15] = 1;
  for LI := 0 to 14 do
    Result := Result and (LPlain.Octets[LI] = 0);
end;

class function TConnectionPaths.IsGroup(const AAddress: TQuicAddress): Boolean;
var
  LPlain: TQuicAddress;
begin
  LPlain := Unmapped(AAddress);
  if LPlain.Family = TQuicAddressFamily.IPv4 then
    Exit((LPlain.Octets[0] and $F0 = $E0) or ((LPlain.Octets[0] = 255) and
      (LPlain.Octets[1] = 255) and (LPlain.Octets[2] = 255) and (LPlain.Octets[3] = 255)));
  Result := LPlain.Octets[0] = $FF;
end;

class function TConnectionPaths.IsPreferredLocal(const ALocal, AIpv4,
  AIpv6: TQuicAddress): Boolean;
begin
  Result := (ALocal.Family <> TQuicAddressFamily.None) and
    (SameAddress(Unmapped(ALocal), AIpv4) or SameAddress(ALocal, AIpv6));
end;

class function TConnectionPaths.HidesPreferred(const ALocal,
  APreferred: TQuicAddress): Boolean;
begin
  Result := (APreferred.Family <> TQuicAddressFamily.None) and
    (ALocal.Port = APreferred.Port) and IsUnspecified(ALocal);
end;

class function TConnectionPaths.TryChoosePreferred(const ARemote, AIpv4,
  AIpv6: TQuicAddress; out AChosen: TQuicAddress): Boolean;
var
  LI: Int32;
begin
  if ARemote.IsIpv4 then
    AChosen := AIpv4
  else
    AChosen := AIpv6;
  // an all-zero address and port is no address of the family (RFC 9000 18.2)
  if (AChosen.Port = 0) or IsUnspecified(AChosen) or IsGroup(AChosen) or
    (AChosen.IsIpv4 <> ARemote.IsIpv4) or (IsLoopback(AChosen) and not IsLoopback(ARemote)) then
    Exit(False);
  if ARemote.IsIpv4 and (ARemote.Family = TQuicAddressFamily.IPv6) then
  begin
    AChosen := Default(TQuicAddress);
    AChosen.Family := TQuicAddressFamily.IPv6;
    AChosen.Port := AIpv4.Port;
    AChosen.Octets[10] := $FF;
    AChosen.Octets[11] := $FF;
    for LI := 0 to 3 do
      AChosen.Octets[12 + LI] := AIpv4.Octets[LI];
  end;
  Result := not SameAddress(AChosen, ARemote);
end;

function TConnectionPaths.TryMigrateToPrevious(out AOutcome: TQuicMigrationOutcome): Boolean;
var
  LOld: TQuicPath;
begin
  Result := FPrevious <> nil;
  AOutcome.IpChanged := False;
  AOutcome.PeerIpChanged := False;
  AOutcome.ChallengePrevious := False;
  if not Result then
    Exit;
  LOld := FPaths[0];
  LOld.Validation.Stop;
  AOutcome.IpChanged := not (SameIp(LOld.Local, FPrevious.Local) and
    SameIp(LOld.Remote, FPrevious.Remote));
  AOutcome.PeerIpChanged := not SameIp(LOld.Remote, FPrevious.Remote);
  AOutcome.ChallengePrevious := LOld.Validated;
  FPaths[0] := FPrevious;
  FPaths[0].Validation.Stop;
  FPrevious := nil;
  FReturnable := LOld.Validated;
  if LOld.Validated then
    FPrevious := LOld
  else
    Release(LOld);
end;

procedure TConnectionPaths.Migrate(APath: TQuicPath; out AOutcome: TQuicMigrationOutcome);
var
  LLeft, LEarlier: TQuicPath;
  LIndex: Int32;
begin
  LIndex := PositionOf(APath);
  if LIndex <= 0 then
    raise EQuicArgumentException.CreateRes(@SPathOutOfRange);
  LLeft := FPaths[0];
  AOutcome.IpChanged := not (SameIp(LLeft.Local, APath.Local) and
    SameIp(LLeft.Remote, APath.Remote));
  AOutcome.PeerIpChanged := not SameIp(LLeft.Remote, APath.Remote);
  AOutcome.ChallengePrevious := LLeft.Validated;
  LLeft.Validation.Stop;
  // the size follows the IP addresses: a change of a port alone keeps it
  if not AOutcome.IpChanged then
    APath.Mtu.Assign(LLeft.Mtu);
  Unlink(LIndex);
  FPaths[0] := APath;
  if LLeft.Validated then
  begin
    LEarlier := FPrevious;
    FPrevious := LLeft;
    FReturnable := True;
    if LEarlier <> nil then
      Release(LEarlier);
  end
  else
    Release(LLeft);
end;

function TConnectionPaths.TryRevert: Boolean;
var
  LFailed: TQuicPath;
begin
  Result := FPrevious <> nil;
  if not Result then
    Exit;
  LFailed := FPaths[0];
  LFailed.Validation.Stop;
  FPaths[0] := FPrevious;
  FPaths[0].Validation.Stop;
  FPrevious := nil;
  Release(LFailed);
end;

procedure TConnectionPaths.DropPrevious;
var
  LPath: TQuicPath;
begin
  LPath := FPrevious;
  FPrevious := nil;
  FReturnable := False;
  if LPath <> nil then
    Release(LPath);
end;

procedure TConnectionPaths.CloseReturn;
begin
  FReturnable := False;
end;

function TConnectionPaths.Previous: TQuicPath;
begin
  Result := FPrevious;
end;

function TConnectionPaths.Count: Int32;
begin
  Result := System.Length(FPaths);
end;

function TConnectionPaths.Path(AIndex: Int32): TQuicPath;
begin
  if (AIndex < 0) or (AIndex >= System.Length(FPaths)) then
    raise EQuicArgumentException.CreateRes(@SPathOutOfRange);
  Result := FPaths[AIndex];
end;

function TConnectionPaths.Current: TQuicPath;
begin
  Result := FPaths[0];
end;

function TConnectionPaths.IsProbed(APath: TQuicPath): Boolean;
begin
  Result := PositionOf(APath) > 0;
end;

function TConnectionPaths.Lookup(const ALocal, ARemote: TQuicAddress; AAdd: Boolean): TQuicPath;
var
  LI, LOldest: Int32;
  LEvicted: TQuicPath;
begin
  for LI := 0 to System.Length(FPaths) - 1 do
    if SamePath(FPaths[LI].Local, FPaths[LI].Remote, ALocal, ARemote) then
      Exit(FPaths[LI]);
  // the current path that names no local address yet is on whichever one its remote reaches
  if (FPaths[0].Local.Family = TQuicAddressFamily.None) and
    SameAddress(FPaths[0].Remote, ARemote) then
    Exit(FPaths[0]);
  if (FPrevious <> nil) and FReturnable and
    SamePath(FPrevious.Local, FPrevious.Remote, ALocal, ARemote) then
    Exit(FPrevious);
  if not AAdd then
    Exit(nil);
  if System.Length(FPaths) > MaxProbedPaths then
  begin
    LOldest := 1;
    for LI := 1 to System.Length(FPaths) - 1 do
      if not FPaths[LI].Validated then
      begin
        LOldest := LI;
        Break;
      end;
    LEvicted := FPaths[LOldest];
    Unlink(LOldest);
    Release(LEvicted);
  end;
  Result := NewPath(ALocal, ARemote, False);
  SetLength(FPaths, System.Length(FPaths) + 1);
  FPaths[System.Length(FPaths) - 1] := Result;
end;

function TConnectionPaths.Find(const ALocal, ARemote: TQuicAddress): TQuicPath;
var
  LI: Int32;
begin
  for LI := 0 to System.Length(FPaths) - 1 do
    if SamePath(FPaths[LI].Local, FPaths[LI].Remote, ALocal, ARemote) then
      Exit(FPaths[LI]);
  if (FPrevious <> nil) and SamePath(FPrevious.Local, FPrevious.Remote, ALocal, ARemote) then
    Exit(FPrevious);
  Result := nil;
end;

function TConnectionPaths.Open(const ALocal, ARemote: TQuicAddress): TQuicPath;
begin
  Result := NewPath(ALocal, ARemote, True);
  SetLength(FPaths, System.Length(FPaths) + 1);
  FPaths[System.Length(FPaths) - 1] := Result;
end;

function TConnectionPaths.Demote: TQuicPath;
begin
  if FPrevious = nil then
    raise EQuicArgumentException.CreateRes(@SPathOutOfRange);
  Result := FPrevious;
  SetLength(FPaths, System.Length(FPaths) + 1);
  FPaths[System.Length(FPaths) - 1] := Result;
  FPrevious := nil;
  FReturnable := False;
end;

procedure TConnectionPaths.Remove(APath: TQuicPath);
var
  LIndex: Int32;
begin
  LIndex := PositionOf(APath);
  if LIndex <= 0 then
    raise EQuicArgumentException.CreateRes(@SPathOutOfRange);
  Unlink(LIndex);
  Release(APath);
end;

function TConnectionPaths.ById(AId: TQuicPathId): TQuicPath;
var
  LI: Int32;
begin
  for LI := 0 to System.Length(FPaths) - 1 do
    if FPaths[LI].Id = AId then
      Exit(FPaths[LI]);
  if (FPrevious <> nil) and (FPrevious.Id = AId) then
    Exit(FPrevious);
  Result := nil;
end;

function TConnectionPaths.Require(AId: TQuicPathId): TQuicPath;
begin
  Result := ById(AId);
  if Result = nil then
    raise EQuicArgumentException.CreateRes(@SPathOutOfRange);
end;

function TConnectionPaths.HeldCount: Int32;
begin
  Result := System.Length(FPaths) + Ord(FPrevious <> nil);
end;

function TConnectionPaths.Held(AIndex: Int32): TQuicPath;
begin
  if (AIndex < 0) or (AIndex >= HeldCount) then
    raise EQuicArgumentException.CreateRes(@SPathOutOfRange);
  if AIndex < System.Length(FPaths) then
    Result := FPaths[AIndex]
  else
    Result := FPrevious;
end;

procedure TConnectionPaths.AdoptLocal(const ALocal, ARemote: TQuicAddress);
begin
  if SameAddress(FPaths[0].Remote, ARemote) then
    FPaths[0].AdoptLocal(ALocal);
end;

function TConnectionPaths.OnResponse(AData: UInt64; out APath: TQuicPath): Boolean;
var
  LI: Int32;
begin
  APath := nil;
  for LI := 0 to System.Length(FPaths) - 1 do
    if FPaths[LI].Validation.Matches(AData) then
    begin
      APath := FPaths[LI];
      APath.MarkValidated;
      if APath.Validation.IsExpanded(AData) then
        APath.MarkCarriesMinimum;
      APath.Validation.Stop;
      Exit(True);
    end;
  // the previous path is challenged too (RFC 9000 9.3.3)
  if (FPrevious <> nil) and FPrevious.Validation.Matches(AData) then
  begin
    FPrevious.Validation.Stop;
    APath := FPrevious;
    Exit(True);
  end;
  Result := False;
end;

procedure TConnectionPaths.GiveUpRemoteCid(APath: TQuicPath);
begin
  GiveUp(APath);
  APath.ClearRemoteCid;
end;

function TConnectionPaths.UsesRemoteCid(ASequence: UInt64): Boolean;
var
  LI: Int32;
begin
  for LI := 0 to System.Length(FPaths) - 1 do
    if FPaths[LI].HasRemoteCid and (FPaths[LI].RemoteCidSequence = ASequence) then
      Exit(True);
  Result := (FPrevious <> nil) and FPrevious.HasRemoteCid and
    (FPrevious.RemoteCidSequence = ASequence);
end;

function TConnectionPaths.TryTakeGivenUpCid(out ASequence: UInt64): Boolean;
var
  LI: Int32;
begin
  ASequence := 0;
  Result := FGivenUpCount > 0;
  if not Result then
    Exit;
  ASequence := FGivenUpCids[0];
  for LI := 1 to FGivenUpCount - 1 do
    FGivenUpCids[LI - 1] := FGivenUpCids[LI];
  Dec(FGivenUpCount);
end;

procedure TConnectionPaths.StopExpiredPrevious(ANow: TQuicInstant);
begin
  if (FPrevious <> nil) and FPrevious.Validation.IsExpired(ANow) then
    FPrevious.Validation.Stop;
end;

end.
