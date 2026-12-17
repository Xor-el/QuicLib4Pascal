{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicPath;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicCommonTypes,
  QlpQuicConnectionTypes,
  QlpPathValidator,
  QlpPathMtu;

type
  /// <summary>What names a path, taken from it to outlive it. Pass by const.</summary>
  TQuicPathIdentity = record
    Id: TQuicPathId;
    Local, Remote: TQuicAddress;
  end;

  /// <summary>What the connection knows of one path: the pair of a local and a remote address
  /// (RFC 9000 9), with its validation (RFC 9000 8.2), amplification count (RFC 9000 8.1),
  /// PATH_RESPONSE frames (RFC 9000 8.2.2), connection ID of the peer and datagram size. Data
  /// in, verdict out. Single-threaded. TConnectionPaths creates and frees every path.</summary>
  TQuicPath = class sealed(TObject)
  public const
    /// <summary>The PATH_RESPONSE frames a path may owe at once. A validator sends three
    /// challenges (RFC 9000 8.2.1), so eight leaves room for the retries of a peer that
    /// probes more than one thing, and keeps the state they take to 64 bytes however many
    /// challenges are thrown at it.</summary>
    MaxOwedResponses = 8;
    /// <summary>Bytes an unvalidated address may be sent, for each byte received (RFC 9000
    /// 8.1).</summary>
    AmplificationFactor = 3;
  strict private
  var
    FId: TQuicPathId;
    FLocal, FRemote: TQuicAddress;
    FValidated, FAddressValidated, FMtuEnabled, FHasRemoteCid, FCarriesMinimum: Boolean;
    FRemoteCidSequence, FLocalCidSequence, FBytesReceived, FBytesSent: UInt64;
    // the data of the PATH_CHALLENGE frames received, oldest first, of which the first
    // FOwedCount are answered later (RFC 9000 8.2.2)
    FOwed: array[0..MaxOwedResponses - 1] of UInt64;
    FOwedCount: Int32;
    FValidation: TPathValidator;
    FMtu: TPathMtu;
  public
    /// <summary>A path that is not validated, at the 1200 bytes every path carries, and
    /// searching for a larger datagram size when AMtuEnabled.</summary>
    constructor Create(AId: TQuicPathId; const ALocal, ARemote: TQuicAddress;
      AAddressValidated, AMtuEnabled: Boolean);
    destructor Destroy; override;

    function Identity: TQuicPathIdentity;
    /// <summary>The path takes ALocal as its local address while it has none; nothing changes
    /// for an ALocal of family None.</summary>
    procedure AdoptLocal(const ALocal: TQuicAddress);
    procedure MarkValidated;
    /// <summary>A datagram of 1200 bytes made the round trip on the path (RFC 9000
    /// 8.2.1).</summary>
    procedure MarkCarriesMinimum;
    /// <summary>The path is to be validated afresh, its datagram size found anew; its address
    /// stays one that may be sent to without limit.</summary>
    procedure Revalidate;

    /// <summary>A datagram of ALength bytes came from the path; counted while it is
    /// unvalidated.</summary>
    procedure OnDatagramReceived(ALength: Int32);
    procedure OnDatagramSent(ALength: Int32);
    /// <summary>The bytes the path may still be sent before it is validated (RFC 9000 8.1); at
    /// most 0 when it is blocked; High(Int64) once validated.</summary>
    function Allowance: Int64;

    /// <summary>A PATH_CHALLENGE arrived on the path: its response is owed there (RFC 9000
    /// 8.2.2), after those owed already. A challenge whose data is owed already is the same
    /// response. When MaxOwedResponses are owed, the oldest gives way: the peer still waiting
    /// is waiting for the latest, and a flood costs no more state than this.</summary>
    procedure OnChallenge(AData: UInt64);
    function HasResponse: Boolean;
    /// <summary>How many responses are owed on the path.</summary>
    function ResponseCount: Int32;
    /// <summary>The data of the oldest response owed on the path, which stays owed.</summary>
    function TryPeekResponse(out AData: UInt64): Boolean;
    /// <summary>The data of the oldest response owed on the path, which is then no longer
    /// owed.</summary>
    function TryTakeResponse(out AData: UInt64): Boolean;

    /// <summary>The path takes the peer's connection ID of ASequence.</summary>
    procedure SetRemoteCid(ASequence: UInt64);
    /// <summary>The path has no connection ID of the peer any longer.</summary>
    procedure ClearRemoteCid;
    /// <summary>Whether the path has a connection ID of the peer, which is ASequence.</summary>
    function TryGetRemoteCid(out ASequence: UInt64): Boolean;
    /// <summary>The peer's latest packet on the path went to this side's connection ID of
    /// ASequence.</summary>
    procedure SetLocalCid(ASequence: UInt64);

    property Id: TQuicPathId read FId;
    /// <summary>The local address. A client gives that of its first path at Connect; of family
    /// None until then or until a datagram names it. A host that does not name the local
    /// address of its datagrams leaves every path of the connection with this one.</summary>
    property Local: TQuicAddress read FLocal;
    property Remote: TQuicAddress read FRemote;
    property Validated: Boolean read FValidated;
    /// <summary>Whether the path is known to carry a datagram of 1200 bytes, the smallest
    /// maximum a path must carry (RFC 9000 14): a PATH_CHALLENGE expanded to that size was
    /// answered on it. A path validated by a challenge that was not
    /// expanded, as the amplification limit may require, is validated again with one that is
    /// (RFC 9000 8.2.1).</summary>
    property CarriesMinimum: Boolean read FCarriesMinimum;
    /// <summary>Whether no amplification limit applies to the path, validated or not: a path a
    /// client opens goes to the server address it has validated (RFC 9000 8.1), or to the
    /// preferred one, where it only probes until that is validated (RFC 9000 9.6.1).</summary>
    property AddressValidated: Boolean read FAddressValidated;
    /// <summary>Whether the path sends to the peer's connection ID RemoteCidSequence. A path
    /// other than the current one that has none sends nothing until it is given one; the
    /// current path always has one, once the peer has given its first. The ID is the path's
    /// own: no other path sends to it (RFC 9000 9.5), unless the peer leaves no ID that is not
    /// retired: then the current path takes one that a probed, the previous, the failed or an
    /// evicted path has sent on, which RFC 9000 5.1.2 outranks. After a NAT rebinding in which
    /// the peer kept the destination connection ID of its packets, the path left still holds
    /// the ID of the current path, which alone sends on it until the path left is given one of
    /// its own. A peer whose ID is empty has sequence 0 on every path
    /// (RFC 9000 5.1.1).</summary>
    property HasRemoteCid: Boolean read FHasRemoteCid;
    property RemoteCidSequence: UInt64 read FRemoteCidSequence;
    /// <summary>The sequence of this side's own connection ID that the peer's highest-numbered
    /// packet on the path was sent to.</summary>
    property LocalCidSequence: UInt64 read FLocalCidSequence;
    /// <summary>The bytes received from the address while it is unvalidated (RFC 9000
    /// 8.1).</summary>
    property BytesReceived: UInt64 read FBytesReceived;
    /// <summary>The bytes sent to the address.</summary>
    property BytesSent: UInt64 read FBytesSent;
    /// <summary>The validation of the path; inactive while the path is not being validated. It
    /// lasts as long as the path.</summary>
    property Validation: TPathValidator read FValidation;
    /// <summary>The size of the UDP payloads sent on the path (RFC 9000 14.3): the 1200 bytes
    /// every path carries until a larger one is found for it, and the search for one. It lasts
    /// as long as the path.</summary>
    property Mtu: TPathMtu read FMtu;
  end;

implementation

{ TQuicPath }

constructor TQuicPath.Create(AId: TQuicPathId; const ALocal, ARemote: TQuicAddress;
  AAddressValidated, AMtuEnabled: Boolean);
begin
  inherited Create;
  FId := AId;
  FLocal := ALocal;
  FRemote := ARemote;
  FAddressValidated := AAddressValidated;
  FMtuEnabled := AMtuEnabled;
  FValidation := TPathValidator.Create;
  FMtu := TPathMtu.Create;
  FMtu.Start(AMtuEnabled);
end;

destructor TQuicPath.Destroy;
begin
  FMtu.Free;
  FValidation.Free;
  inherited Destroy;
end;

function TQuicPath.Identity: TQuicPathIdentity;
begin
  Result.Id := FId;
  Result.Local := FLocal;
  Result.Remote := FRemote;
end;

procedure TQuicPath.AdoptLocal(const ALocal: TQuicAddress);
begin
  if (FLocal.Family = TQuicAddressFamily.None) and
    (ALocal.Family <> TQuicAddressFamily.None) then
    FLocal := ALocal;
end;

procedure TQuicPath.MarkValidated;
begin
  FValidated := True;
end;

procedure TQuicPath.MarkCarriesMinimum;
begin
  FCarriesMinimum := True;
end;

procedure TQuicPath.Revalidate;
begin
  FValidated := False;
  FCarriesMinimum := False;
  FAddressValidated := True;
  FMtu.Start(FMtuEnabled);
end;

procedure TQuicPath.OnDatagramReceived(ALength: Int32);
begin
  if not FValidated then
    Inc(FBytesReceived, UInt64(ALength));
end;

procedure TQuicPath.OnDatagramSent(ALength: Int32);
begin
  Inc(FBytesSent, UInt64(ALength));
end;

function TQuicPath.Allowance: Int64;
begin
  if FValidated or FAddressValidated then
    Exit(High(Int64));
  Result := Int64(AmplificationFactor * FBytesReceived) - Int64(FBytesSent);
end;

procedure TQuicPath.OnChallenge(AData: UInt64);
var
  LI: Int32;
begin
  for LI := 0 to FOwedCount - 1 do
    if FOwed[LI] = AData then
      Exit;
  if FOwedCount = MaxOwedResponses then
  begin
    for LI := 1 to FOwedCount - 1 do
      FOwed[LI - 1] := FOwed[LI];
    Dec(FOwedCount);
  end;
  FOwed[FOwedCount] := AData;
  Inc(FOwedCount);
end;

function TQuicPath.HasResponse: Boolean;
begin
  Result := FOwedCount > 0;
end;

function TQuicPath.ResponseCount: Int32;
begin
  Result := FOwedCount;
end;

function TQuicPath.TryPeekResponse(out AData: UInt64): Boolean;
begin
  Result := FOwedCount > 0;
  AData := 0;
  if Result then
    AData := FOwed[0];
end;

function TQuicPath.TryTakeResponse(out AData: UInt64): Boolean;
var
  LI: Int32;
begin
  Result := FOwedCount > 0;
  AData := 0;
  if not Result then
    Exit;
  AData := FOwed[0];
  for LI := 1 to FOwedCount - 1 do
    FOwed[LI - 1] := FOwed[LI];
  Dec(FOwedCount);
end;

procedure TQuicPath.SetRemoteCid(ASequence: UInt64);
begin
  FHasRemoteCid := True;
  FRemoteCidSequence := ASequence;
end;

procedure TQuicPath.ClearRemoteCid;
begin
  FHasRemoteCid := False;
  FRemoteCidSequence := 0;
end;

function TQuicPath.TryGetRemoteCid(out ASequence: UInt64): Boolean;
begin
  Result := FHasRemoteCid;
  ASequence := FRemoteCidSequence;
end;

procedure TQuicPath.SetLocalCid(ASequence: UInt64);
begin
  FLocalCidSequence := ASequence;
end;

end.
