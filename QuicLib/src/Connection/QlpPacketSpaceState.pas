{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpPacketSpaceState;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpSpanSet,
  QlpStreamTypes,
  QlpIQuicCryptoProvider,
  QlpAckManager;

type
  /// <summary>
  /// What one sent packet carried that is sent again when it is lost. The store of its space
  /// owns it and uses it again for a later packet, so its lists keep their room.
  /// </summary>
  TSentFrames = class sealed(TObject)
  strict private
  var
    FPacketNumber, FCryptoOffset: UInt64;
    FCryptoLength: Int32;
    FHandshakeDone, FPing: Boolean;
    FNewTokens: Byte;
    FStreams: TArray<TStreamSent>;
    FNewConnectionIds, FRetiredConnectionIds: TArray<UInt64>;
    FStreamCount, FNewConnectionIdCount, FRetiredConnectionIdCount: Int32;
    class procedure AddSequence(var AList: TArray<UInt64>; var ACount: Int32;
      ASequence: UInt64); static;
  public
    /// <summary>Forgets what was carried.</summary>
    procedure Clear;
    procedure AddStream(const ASent: TStreamSent);
    procedure AddNewConnectionId(ASequence: UInt64);
    procedure AddRetiredConnectionId(ASequence: UInt64);
    /// <summary>The stream frame at AIndex, below StreamCount.</summary>
    function Stream(AIndex: Int32): TStreamSent;
    /// <summary>The sequence number of the NEW_CONNECTION_ID frame at AIndex.</summary>
    function NewConnectionId(AIndex: Int32): UInt64;
    /// <summary>The sequence number of the RETIRE_CONNECTION_ID frame at AIndex.</summary>
    function RetiredConnectionId(AIndex: Int32): UInt64;
    /// <summary>The number of the packet.</summary>
    property PacketNumber: UInt64 read FPacketNumber write FPacketNumber;
    property CryptoOffset: UInt64 read FCryptoOffset write FCryptoOffset;
    /// <summary>0 when the packet carried no CRYPTO data.</summary>
    property CryptoLength: Int32 read FCryptoLength write FCryptoLength;
    property HandshakeDone: Boolean read FHandshakeDone write FHandshakeDone;
    property Ping: Boolean read FPing write FPing;
    /// <summary>One bit for each NEW_TOKEN token carried.</summary>
    property NewTokens: Byte read FNewTokens write FNewTokens;
    property StreamCount: Int32 read FStreamCount;
    property NewConnectionIdCount: Int32 read FNewConnectionIdCount;
    property RetiredConnectionIdCount: Int32 read FRetiredConnectionIdCount;
  end;

  /// <summary>
  /// The handshake bytes one encryption level sends (RFC 9000 19.6): those not yet sent and
  /// those to send again after a loss. Single-threaded.
  /// </summary>
  TCryptoSendStream = class sealed(TObject)
  strict private
  var
    FData: TBytes;
    FLength, FNext: Int64;
    FLost: TSpanSet;
  public
    constructor Create;
    destructor Destroy; override;
    procedure Append(const AData: TBytes);
    function HasPending: Boolean;
    /// <summary>The offset of the next data to send, when HasPending.</summary>
    function NextOffset: UInt64;
    /// <summary>The next run of at most AMaxLength bytes, lost data first, which then counts as
    /// sent. False when there is none.</summary>
    function TryTake(AMaxLength: Int32; out AOffset: UInt64; out ALength: Int32): Boolean;
    /// <summary>Queues ALength bytes sent earlier at AOffset to be sent again.</summary>
    procedure Requeue(AOffset: UInt64; ALength: Int32);
    /// <summary>Sends everything again from the start.</summary>
    procedure Rewind;
    /// <summary>The data, indexed by offset. Read only.</summary>
    property Data: TBytes read FData;
  end;

  /// <summary>
  /// The frames of the packets in flight of one space, each under a handle above 0. A packet
  /// being built writes what it carries into Draft, which Hold keeps. Single-threaded.
  /// </summary>
  TSentFrameStore = class sealed(TObject)
  strict private
  type
    TFrameSlot = record
      Frames: TSentFrames;
      Used: Boolean;
    end;
  var
    FEntries: TArray<TFrameSlot>;
    FCount: Int32;
    FFree: TArray<Int32>;
    FFreeCount: Int32;
    // 1 more than the slot of the draft, 0 when there is none
    FDraft: Int32;
  public
    destructor Destroy; override;
    /// <summary>The empty frames of the packet being built, borrowed. No handle is held until
    /// Hold, and a Draft that is not held is used again by the next one.</summary>
    function Draft: TSentFrames;
    /// <summary>Keeps the frames of the last Draft and gives their handle. Raises
    /// EQuicInvalidOperationException when there is no draft: none was made since the last
    /// Hold, or a Release or Clear came after it.</summary>
    function Hold: UInt64;
    /// <summary>The frames under AHandle, borrowed until it is released. False for a handle
    /// that is not held, as 0.</summary>
    function TryGet(AHandle: UInt64; out AFrames: TSentFrames): Boolean;
    /// <summary>Releases AHandle, if it is held.</summary>
    procedure Release(AHandle: UInt64);
    /// <summary>Releases every handle.</summary>
    procedure Clear;
    /// <summary>The highest handle to walk with TryGet, held or not.</summary>
    property Capacity: Int32 read FCount;
  end;

  /// <summary>
  /// What one packet number space holds until its keys are discarded: the keys, the
  /// acknowledgment state, the CRYPTO data it sends, what its packets carried and the probes it
  /// owes. Single-threaded.
  /// </summary>
  TPacketSpaceState = class sealed(TObject)
  strict private
  var
    FReadKey, FWriteKey: IQuicPacketKey;
    FReadHeaderKey, FWriteHeaderKey: IQuicHeaderKey;
    FAck: TAckManager;
    FCrypto: TCryptoSendStream;
    FSent: TSentFrameStore;
    FProbes: Int32;
  public
    constructor Create(ASpace: TQuicPacketSpace; AMaxAckDelay: TQuicDuration);
    destructor Destroy; override;
    procedure SetReadKeys(const APacketKey: IQuicPacketKey; const AHeaderKey: IQuicHeaderKey);
    procedure SetWriteKeys(const APacketKey: IQuicPacketKey; const AHeaderKey: IQuicHeaderKey);

    property ReadKey: IQuicPacketKey read FReadKey;
    property ReadHeaderKey: IQuicHeaderKey read FReadHeaderKey;
    property WriteKey: IQuicPacketKey read FWriteKey;
    property WriteHeaderKey: IQuicHeaderKey read FWriteHeaderKey;
    property Ack: TAckManager read FAck;
    property Crypto: TCryptoSendStream read FCrypto;
    property Sent: TSentFrameStore read FSent;
    /// <summary>The probe datagrams still to send.</summary>
    property Probes: Int32 read FProbes write FProbes;
  end;

implementation

resourcestring
  SNoDraft = 'No sent frames are drafted';

{ TCryptoSendStream }

constructor TCryptoSendStream.Create;
begin
  inherited Create;
  FLost := TSpanSet.Create;
end;

destructor TCryptoSendStream.Destroy;
begin
  FLost.Free;
  inherited Destroy;
end;

procedure TCryptoSendStream.Append(const AData: TBytes);
var
  LNeeded: Int64;
begin
  if System.Length(AData) = 0 then
    Exit;
  LNeeded := FLength + System.Length(AData);
  if LNeeded > System.Length(FData) then
    SetLength(FData, 2 * LNeeded);
  Move(AData[0], FData[FLength], System.Length(AData));
  FLength := LNeeded;
end;

function TCryptoSendStream.HasPending: Boolean;
begin
  Result := (FLost.Count > 0) or (FNext < FLength);
end;

function TCryptoSendStream.NextOffset: UInt64;
var
  LStart, LFinish: Int64;
begin
  if FLost.TryNext(0, LStart, LFinish) then
    Result := UInt64(LStart)
  else
    Result := UInt64(FNext);
end;

function TCryptoSendStream.TryTake(AMaxLength: Int32; out AOffset: UInt64;
  out ALength: Int32): Boolean;
var
  LStart, LFinish, LAvailable: Int64;
  LLost: Boolean;
begin
  AOffset := 0;
  ALength := 0;
  Result := (AMaxLength > 0) and HasPending;
  if not Result then
    Exit;
  LLost := FLost.TryNext(0, LStart, LFinish);
  if not LLost then
  begin
    LStart := FNext;
    LFinish := FLength;
  end;
  LAvailable := LFinish - LStart;
  if LAvailable > AMaxLength then
    LAvailable := AMaxLength;
  AOffset := UInt64(LStart);
  ALength := Int32(LAvailable);
  if LLost then
    FLost.Remove(LStart, LStart + ALength)
  else
    Inc(FNext, ALength);
end;

procedure TCryptoSendStream.Requeue(AOffset: UInt64; ALength: Int32);
var
  LFinish: Int64;
begin
  LFinish := Int64(AOffset) + ALength;
  // only data already handed out can be lost
  if LFinish > FNext then
    LFinish := FNext;
  FLost.Add(Int64(AOffset), LFinish);
end;

procedure TCryptoSendStream.Rewind;
begin
  FNext := 0;
  FLost.Clear;
end;

{ TSentFrames }

procedure TSentFrames.Clear;
begin
  FPacketNumber := 0;
  FCryptoOffset := 0;
  FCryptoLength := 0;
  FHandshakeDone := False;
  FPing := False;
  FNewTokens := 0;
  FStreamCount := 0;
  FNewConnectionIdCount := 0;
  FRetiredConnectionIdCount := 0;
end;

procedure TSentFrames.AddStream(const ASent: TStreamSent);
begin
  if FStreamCount = System.Length(FStreams) then
    SetLength(FStreams, 2 * FStreamCount + 2);
  FStreams[FStreamCount] := ASent;
  Inc(FStreamCount);
end;

class procedure TSentFrames.AddSequence(var AList: TArray<UInt64>; var ACount: Int32;
  ASequence: UInt64);
begin
  if ACount = System.Length(AList) then
    SetLength(AList, 2 * ACount + 2);
  AList[ACount] := ASequence;
  Inc(ACount);
end;

procedure TSentFrames.AddNewConnectionId(ASequence: UInt64);
begin
  AddSequence(FNewConnectionIds, FNewConnectionIdCount, ASequence);
end;

procedure TSentFrames.AddRetiredConnectionId(ASequence: UInt64);
begin
  AddSequence(FRetiredConnectionIds, FRetiredConnectionIdCount, ASequence);
end;

function TSentFrames.Stream(AIndex: Int32): TStreamSent;
begin
  Result := FStreams[AIndex];
end;

function TSentFrames.NewConnectionId(AIndex: Int32): UInt64;
begin
  Result := FNewConnectionIds[AIndex];
end;

function TSentFrames.RetiredConnectionId(AIndex: Int32): UInt64;
begin
  Result := FRetiredConnectionIds[AIndex];
end;

{ TSentFrameStore }

destructor TSentFrameStore.Destroy;
var
  LI: Int32;
begin
  for LI := 0 to System.Length(FEntries) - 1 do
    FEntries[LI].Frames.Free;
  inherited Destroy;
end;

function TSentFrameStore.Draft: TSentFrames;
var
  LIndex: Int32;
begin
  if FFreeCount > 0 then
    LIndex := FFree[FFreeCount - 1]
  else
    LIndex := FCount;
  if LIndex = System.Length(FEntries) then
    SetLength(FEntries, 2 * LIndex + 8);
  if FEntries[LIndex].Frames = nil then
    FEntries[LIndex].Frames := TSentFrames.Create;
  Result := FEntries[LIndex].Frames;
  Result.Clear;
  FDraft := LIndex + 1;
end;

function TSentFrameStore.Hold: UInt64;
var
  LIndex: Int32;
begin
  if FDraft = 0 then
    raise EQuicInvalidOperationException.CreateRes(@SNoDraft);
  LIndex := FDraft - 1;
  FDraft := 0;
  if FFreeCount > 0 then
    Dec(FFreeCount)
  else
    Inc(FCount);
  FEntries[LIndex].Used := True;
  Result := UInt64(LIndex) + 1;
end;

function TSentFrameStore.TryGet(AHandle: UInt64; out AFrames: TSentFrames): Boolean;
begin
  Result := (AHandle >= 1) and (AHandle <= UInt64(FCount)) and
    FEntries[Int32(AHandle - 1)].Used;
  if Result then
    AFrames := FEntries[Int32(AHandle - 1)].Frames
  else
    AFrames := nil;
end;

procedure TSentFrameStore.Release(AHandle: UInt64);
var
  LFrames: TSentFrames;
  LIndex: Int32;
begin
  if not TryGet(AHandle, LFrames) then
    Exit;
  LIndex := Int32(AHandle - 1);
  FEntries[LIndex].Used := False;
  if FFreeCount = System.Length(FFree) then
    SetLength(FFree, 2 * FFreeCount + 8);
  FFree[FFreeCount] := LIndex;
  Inc(FFreeCount);
  // the free slots changed, so the draft is no longer the next one
  FDraft := 0;
end;

procedure TSentFrameStore.Clear;
var
  LI: Int32;
begin
  // the slots and their frames stay for the packets to come
  for LI := 0 to FCount - 1 do
    FEntries[LI].Used := False;
  FCount := 0;
  FFreeCount := 0;
  FDraft := 0;
end;

{ TPacketSpaceState }

constructor TPacketSpaceState.Create(ASpace: TQuicPacketSpace; AMaxAckDelay: TQuicDuration);
begin
  inherited Create;
  FAck := TAckManager.Create(ASpace, AMaxAckDelay);
  FCrypto := TCryptoSendStream.Create;
  FSent := TSentFrameStore.Create;
end;

destructor TPacketSpaceState.Destroy;
begin
  FSent.Free;
  FCrypto.Free;
  FAck.Free;
  inherited Destroy;
end;

procedure TPacketSpaceState.SetReadKeys(const APacketKey: IQuicPacketKey;
  const AHeaderKey: IQuicHeaderKey);
begin
  FReadKey := APacketKey;
  FReadHeaderKey := AHeaderKey;
end;

procedure TPacketSpaceState.SetWriteKeys(const APacketKey: IQuicPacketKey;
  const AHeaderKey: IQuicHeaderKey);
begin
  FWriteKey := APacketKey;
  FWriteHeaderKey := AHeaderKey;
end;

end.
