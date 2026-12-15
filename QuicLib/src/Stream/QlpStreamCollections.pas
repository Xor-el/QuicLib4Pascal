{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpStreamCollections;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpSendStream,
  QlpRecvStream;

type
  /// <summary>What a stream has to tell the application, in the order it is told.</summary>
  TStreamNotice = (StoppedByPeer, ResetByPeer, Writable, Readable, Acknowledged);
  /// <summary>The control frames a stream has waiting.</summary>
  TStreamControl = (ResetStream, StopSending, MaxStreamData, StreamDataBlocked);
  TStreamListKind = (Notices, Controls, Blocked);

  TStreamEntry = class;

  TStreamLink = record
    Prev, Next: TStreamEntry;
    Linked: Boolean;
  end;

  /// <summary>One stream of a connection: its parts and what waits for it. Owns the
  /// parts.</summary>
  TStreamEntry = class sealed(TObject)
  public
  var
    Id: UInt64;
    /// <summary>nil for a stream that does not have that direction.</summary>
    Send: TSendStream;
    Recv: TRecvStream;
    Notices: set of TStreamNotice;
    Controls: set of TStreamControl;
    /// <summary>The error codes of the peer's STOP_SENDING and of the application's
    /// own.</summary>
    PeerStopCode, LocalStopCode: UInt64;
    /// <summary>The application reset the sending part.</summary>
    ResetByApplication: Boolean;
    /// <summary>A write was short, and StreamWritable is owed.</summary>
    WriteBlocked: Boolean;
    /// <summary>The last write was cut short by the peer's credit and the application has not
    /// written since, finished the stream or reset it.</summary>
    ShortWrite: Boolean;
    /// <summary>The end of the data that arrived in 0-RTT packets.</summary>
    EarlyDataEnd: UInt64;
    Urgency: Int32;
    Incremental: Boolean;
    /// <summary>Round-robin position among incremental streams.</summary>
    Turn: UInt64;
    // the scheduler's own: where it stands and the key it stands by
    HeapIndex: Int32;
    HeapUrgency: Int32;
    HeapRetransmits, HeapIncremental: Boolean;
    HeapOrder: UInt64;
    Links: array[TStreamListKind] of TStreamLink;

    constructor Create(AId: UInt64);
    destructor Destroy; override;
  end;

  /// <summary>An intrusive list of streams, in which a stream stands once. Single-threaded.
  /// </summary>
  TStreamList = class sealed(TObject)
  strict private
  var
    FKind: TStreamListKind;
    FFirst, FLast: TStreamEntry;
  public
    constructor Create(AKind: TStreamListKind);
    /// <summary>Appends AEntry unless it stands already.</summary>
    procedure Add(AEntry: TStreamEntry);
    /// <summary>Takes AEntry out if it stands.</summary>
    procedure Remove(AEntry: TStreamEntry);
    /// <summary>The first stream, nil when empty.</summary>
    property First: TStreamEntry read FFirst;
  end;

  /// <summary>
  /// The streams with data to send, the most urgent first (the lowest urgency value). Among equal
  /// urgency, lost data goes first; then the streams sent whole one after another, in ID order;
  /// then the incremental ones in turns. Single-threaded.
  /// </summary>
  TStreamPriorityHeap = class sealed(TObject)
  strict private
  var
    FEntries: TArray<TStreamEntry>;
    FCount: Int32;
    class function Before(ALeft, ARight: TStreamEntry): Boolean; static;
    procedure Place(AEntry: TStreamEntry; AIndex: Int32);
    procedure SiftUp(AIndex: Int32);
    procedure SiftDown(AIndex: Int32);
  public
    /// <summary>Adds AEntry, or moves it to where its urgency and data now put it.</summary>
    procedure Update(AEntry: TStreamEntry);
    procedure Remove(AEntry: TStreamEntry);
    /// <summary>The stream to send from next, nil when there is none.</summary>
    function Top: TStreamEntry;
  end;

implementation

{ TStreamEntry }

constructor TStreamEntry.Create(AId: UInt64);
begin
  inherited Create;
  Id := AId;
  Urgency := 3;
  Incremental := True;
  HeapIndex := -1;
end;

destructor TStreamEntry.Destroy;
begin
  Send.Free;
  Recv.Free;
  inherited Destroy;
end;

{ TStreamList }

constructor TStreamList.Create(AKind: TStreamListKind);
begin
  inherited Create;
  FKind := AKind;
end;

procedure TStreamList.Add(AEntry: TStreamEntry);
begin
  if AEntry.Links[FKind].Linked then
    Exit;
  AEntry.Links[FKind].Linked := True;
  AEntry.Links[FKind].Prev := FLast;
  AEntry.Links[FKind].Next := nil;
  if FLast = nil then
    FFirst := AEntry
  else
    FLast.Links[FKind].Next := AEntry;
  FLast := AEntry;
end;

procedure TStreamList.Remove(AEntry: TStreamEntry);
var
  LPrev, LNext: TStreamEntry;
begin
  if not AEntry.Links[FKind].Linked then
    Exit;
  LPrev := AEntry.Links[FKind].Prev;
  LNext := AEntry.Links[FKind].Next;
  if LPrev = nil then
    FFirst := LNext
  else
    LPrev.Links[FKind].Next := LNext;
  if LNext = nil then
    FLast := LPrev
  else
    LNext.Links[FKind].Prev := LPrev;
  AEntry.Links[FKind].Linked := False;
  AEntry.Links[FKind].Prev := nil;
  AEntry.Links[FKind].Next := nil;
end;

{ TStreamPriorityHeap }

class function TStreamPriorityHeap.Before(ALeft, ARight: TStreamEntry): Boolean;
begin
  if ALeft.HeapUrgency <> ARight.HeapUrgency then
    Result := ALeft.HeapUrgency < ARight.HeapUrgency
  else if ALeft.HeapRetransmits <> ARight.HeapRetransmits then
    Result := ALeft.HeapRetransmits
  else if ALeft.HeapIncremental <> ARight.HeapIncremental then
    Result := ARight.HeapIncremental
  else
    Result := ALeft.HeapOrder < ARight.HeapOrder;
end;

procedure TStreamPriorityHeap.Place(AEntry: TStreamEntry; AIndex: Int32);
begin
  FEntries[AIndex] := AEntry;
  AEntry.HeapIndex := AIndex;
end;

procedure TStreamPriorityHeap.SiftUp(AIndex: Int32);
var
  LEntry: TStreamEntry;
  LParent: Int32;
begin
  LEntry := FEntries[AIndex];
  while AIndex > 0 do
  begin
    LParent := (AIndex - 1) div 2;
    if not Before(LEntry, FEntries[LParent]) then
      Break;
    Place(FEntries[LParent], AIndex);
    AIndex := LParent;
  end;
  Place(LEntry, AIndex);
end;

procedure TStreamPriorityHeap.SiftDown(AIndex: Int32);
var
  LEntry: TStreamEntry;
  LChild: Int32;
begin
  LEntry := FEntries[AIndex];
  while 2 * AIndex + 1 < FCount do
  begin
    LChild := 2 * AIndex + 1;
    if (LChild + 1 < FCount) and Before(FEntries[LChild + 1], FEntries[LChild]) then
      Inc(LChild);
    if not Before(FEntries[LChild], LEntry) then
      Break;
    Place(FEntries[LChild], AIndex);
    AIndex := LChild;
  end;
  Place(LEntry, AIndex);
end;

procedure TStreamPriorityHeap.Update(AEntry: TStreamEntry);
begin
  AEntry.HeapUrgency := AEntry.Urgency;
  AEntry.HeapRetransmits := AEntry.Send.HasLost;
  AEntry.HeapIncremental := AEntry.Incremental;
  if AEntry.Incremental then
    AEntry.HeapOrder := AEntry.Turn
  else
    AEntry.HeapOrder := AEntry.Id;
  if AEntry.HeapIndex < 0 then
  begin
    if FCount = System.Length(FEntries) then
      SetLength(FEntries, 2 * FCount + 8);
    Place(AEntry, FCount);
    Inc(FCount);
  end;
  SiftUp(AEntry.HeapIndex);
  SiftDown(AEntry.HeapIndex);
end;

procedure TStreamPriorityHeap.Remove(AEntry: TStreamEntry);
var
  LIndex: Int32;
  LLast: TStreamEntry;
begin
  LIndex := AEntry.HeapIndex;
  if LIndex < 0 then
    Exit;
  AEntry.HeapIndex := -1;
  Dec(FCount);
  LLast := FEntries[FCount];
  FEntries[FCount] := nil;
  if LIndex = FCount then
    Exit;
  Place(LLast, LIndex);
  SiftUp(LIndex);
  SiftDown(LLast.HeapIndex);
end;

function TStreamPriorityHeap.Top: TStreamEntry;
begin
  Result := nil;
  if FCount > 0 then
    Result := FEntries[0];
end;

end.
