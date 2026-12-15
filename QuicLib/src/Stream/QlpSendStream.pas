{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpSendStream;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpSpanSet,
  QlpFlowControl;

type
  /// <summary>The sending part of a stream (RFC 9000 3.1).</summary>
  TSendStreamState = (Ready, Send, DataSent, DataRecvd, ResetSent, ResetRecvd);

  /// <summary>
  /// The sending part of one stream: its state, the data written and not yet acknowledged, and
  /// the ranges to send again. Data is held once, in segments that are copies of what was
  /// written or the written arrays themselves; what a packet carried is only its offset and
  /// length. The caller keeps writes within the flow control limits and
  /// counts them in Flow.Used. Single-threaded.
  /// </summary>
  TSendStream = class sealed(TObject)
  strict private const
    MinSegment = 4096;
    MaxSegment = 65536;
  strict private
  type
    // Data[First .. First + Used) holds the bytes from Start on, and Room is the most the
    // segment may hold: a segment of an adopted array takes no more than it came with
    TSegment = record
      Start: Int64;
      Data: TBytes;
      First, Used, Room: Int32;
    end;
  var
    // ascending and contiguous, from FHead
    FSegments: TArray<TSegment>;
    FHead, FCount: Int32;
    FState: TSendStreamState;
    // the offset of the next data never sent, and the end of the data acknowledged from 0 on
    FNext, FAckedPrefix: Int64;
    // acknowledged beyond the prefix, and lost; apart from each other
    FAcked, FLost: TSpanSet;
    FFinished, FFinPending, FFinAcked: Boolean;
    FResetCode: UInt64;
    function Find(AOffset: Int64): Int32;
    // an empty segment after the last one, at AStart
    function AddSegment(AStart: Int64): Int32;
    procedure ReleaseAcked;
    procedure ReleaseData;
    function Written: Int64;
    procedure CheckAllAcked;
  public
  var
    Flow: TFlowControl;

    constructor Create(APeerLimit: UInt64);
    destructor Destroy; override;
    /// <summary>Copies in the data of one write.</summary>
    procedure Append(const AData: TBytes; AOffset, ALength: Int32);
    /// <summary>As Append, but a run of MinSegment bytes or more is sent straight from AData,
    /// which the caller no longer changes; it is kept until the run is
    /// acknowledged.</summary>
    procedure Adopt(const AData: TBytes; AOffset, ALength: Int32);
    /// <summary>No data follows (RFC 9000 3.1).</summary>
    procedure Finish;
    /// <summary>Whether data or the end of the stream waits to be sent.</summary>
    function HasPending: Boolean;
    /// <summary>Whether lost data waits to be sent again.</summary>
    function HasLost: Boolean;
    /// <summary>A STREAM_DATA_BLOCKED frame starts the stream too (RFC 9000 3.1).</summary>
    procedure OnBlockedSent;
    /// <summary>The offset of the next frame to send, when HasPending.</summary>
    function NextOffset: UInt64;
    /// <summary>
    /// Takes the next run of at most AMaxLength bytes, lost data first, which then counts as
    /// sent; a run of 0 bytes carries only the end of the stream. The bytes are at
    /// AData[ADataOffset].
    /// </summary>
    function TryTake(AMaxLength: Int32; out AOffset: UInt64; out ALength: Int32;
      out AFin: Boolean; out AData: TBytes; out ADataOffset: Int32): Boolean;
    procedure OnAcked(AOffset: UInt64; ALength: Int32; AFin: Boolean);
    procedure OnLost(AOffset: UInt64; ALength: Int32; AFin: Boolean);
    /// <summary>
    /// Abandons the data (RFC 9000 3.1); the final size is the end of what was sent. False when
    /// the stream is already done or reset.
    /// </summary>
    function Reset(AErrorCode: UInt64): Boolean;
    procedure OnResetAcked;
    /// <summary>The bytes held: written and not yet acknowledged from the start on.</summary>
    function Buffered: UInt64;

    property State: TSendStreamState read FState;
    /// <summary>Whether the application ended the stream.</summary>
    property Finished: Boolean read FFinished;
    property ResetCode: UInt64 read FResetCode;
    /// <summary>The final size of a reset stream: the end of what was sent.</summary>
    property SentEnd: Int64 read FNext;
  end;

implementation

resourcestring
  SSpanOutOfRange = 'the stream data span is out of range';

{ TSendStream }

constructor TSendStream.Create(APeerLimit: UInt64);
begin
  inherited Create;
  Flow.Init(0, APeerLimit);
  FState := TSendStreamState.Ready;
  FAcked := TSpanSet.Create;
  FLost := TSpanSet.Create;
end;

destructor TSendStream.Destroy;
begin
  FLost.Free;
  FAcked.Free;
  inherited Destroy;
end;

function TSendStream.AddSegment(AStart: Int64): Int32;
var
  LI: Int32;
begin
  if FHead + FCount = System.Length(FSegments) then
  begin
    if FHead > FCount then
    begin
      for LI := 0 to FCount - 1 do
        FSegments[LI] := FSegments[FHead + LI];
      for LI := FCount to FHead + FCount - 1 do
        FSegments[LI] := Default(TSegment);
      FHead := 0;
    end
    else
      SetLength(FSegments, 2 * System.Length(FSegments) + 4);
  end;
  Result := FHead + FCount;
  FSegments[Result] := Default(TSegment);
  FSegments[Result].Start := AStart;
  Inc(FCount);
end;

function TSendStream.Written: Int64;
begin
  if FCount = 0 then
    Result := FAckedPrefix
  else
    Result := FSegments[FHead + FCount - 1].Start + FSegments[FHead + FCount - 1].Used;
end;

procedure TSendStream.Append(const AData: TBytes; AOffset, ALength: Int32);
var
  LAt: Int64;
  LCopy, LRoom, LLast: Int32;
begin
  if (AOffset < 0) or (ALength < 0) or (Int64(AOffset) + ALength > System.Length(AData)) then
    raise EQuicArgumentException.CreateRes(@SSpanOutOfRange);
  LAt := Written;
  while ALength > 0 do
  begin
    LLast := FHead + FCount - 1;
    if (FCount = 0) or (FSegments[LLast].Used = FSegments[LLast].Room) then
    begin
      LRoom := ALength;
      if LRoom < MinSegment then
        LRoom := MinSegment;
      if LRoom > MaxSegment then
        LRoom := MaxSegment;
      LLast := AddSegment(LAt);
      SetLength(FSegments[LLast].Data, LRoom);
      FSegments[LLast].Room := LRoom;
    end;
    LCopy := FSegments[LLast].Room - FSegments[LLast].Used;
    if LCopy > ALength then
      LCopy := ALength;
    Move(AData[AOffset],
      FSegments[LLast].Data[FSegments[LLast].First + FSegments[LLast].Used], LCopy);
    Inc(FSegments[LLast].Used, LCopy);
    Inc(AOffset, LCopy);
    Inc(LAt, LCopy);
    Dec(ALength, LCopy);
  end;
end;

procedure TSendStream.Adopt(const AData: TBytes; AOffset, ALength: Int32);
var
  LIndex: Int32;
begin
  // a short run is copied: a STREAM frame ends where its segment does
  if ALength < MinSegment then
  begin
    Append(AData, AOffset, ALength);
    Exit;
  end;
  if (AOffset < 0) or (Int64(AOffset) + ALength > System.Length(AData)) then
    raise EQuicArgumentException.CreateRes(@SSpanOutOfRange);
  LIndex := AddSegment(Written);
  FSegments[LIndex].Data := AData;
  FSegments[LIndex].First := AOffset;
  FSegments[LIndex].Used := ALength;
  FSegments[LIndex].Room := ALength;
end;

procedure TSendStream.Finish;
begin
  if FFinished or not (FState in [TSendStreamState.Ready, TSendStreamState.Send]) then
    Exit;
  FFinished := True;
  FFinPending := True;
end;

function TSendStream.HasPending: Boolean;
begin
  Result := (FState in [TSendStreamState.Ready, TSendStreamState.Send,
    TSendStreamState.DataSent]) and ((FLost.Count > 0) or (FNext < Written) or FFinPending);
end;

function TSendStream.HasLost: Boolean;
begin
  Result := FLost.Count > 0;
end;

procedure TSendStream.OnBlockedSent;
begin
  if FState = TSendStreamState.Ready then
    FState := TSendStreamState.Send;
end;

function TSendStream.NextOffset: UInt64;
var
  LStart, LFinish: Int64;
begin
  if FLost.TryNext(0, LStart, LFinish) then
    Result := UInt64(LStart)
  else
    Result := UInt64(FNext);
end;

function TSendStream.Find(AOffset: Int64): Int32;
var
  LLow, LHigh, LMiddle: Int32;
begin
  // the last segment starting at or before AOffset
  LLow := 0;
  LHigh := FCount - 1;
  while LLow < LHigh do
  begin
    LMiddle := LLow + (LHigh - LLow + 1) div 2;
    if FSegments[FHead + LMiddle].Start <= AOffset then
      LLow := LMiddle
    else
      LHigh := LMiddle - 1;
  end;
  Result := FHead + LLow;
end;

function TSendStream.TryTake(AMaxLength: Int32; out AOffset: UInt64; out ALength: Int32;
  out AFin: Boolean; out AData: TBytes; out ADataOffset: Int32): Boolean;
var
  LStart, LFinish, LAvailable: Int64;
  LSegment: Int32;
  LLost: Boolean;
begin
  AOffset := 0;
  ALength := 0;
  AFin := False;
  AData := nil;
  ADataOffset := 0;
  if (AMaxLength < 0) or not HasPending then
    Exit(False);
  LLost := FLost.TryNext(0, LStart, LFinish);
  if not LLost then
  begin
    LStart := FNext;
    LFinish := Written;
  end;
  LAvailable := LFinish - LStart;
  if LAvailable > 0 then
  begin
    LSegment := Find(LStart);
    ADataOffset := Int32(LStart - FSegments[LSegment].Start);
    // one frame takes the bytes of one segment
    if LAvailable > FSegments[LSegment].Used - ADataOffset then
      LAvailable := FSegments[LSegment].Used - ADataOffset;
    if LAvailable > AMaxLength then
      LAvailable := AMaxLength;
    AData := FSegments[LSegment].Data;
    Inc(ADataOffset, FSegments[LSegment].First);
  end;
  ALength := Int32(LAvailable);
  AOffset := UInt64(LStart);
  AFin := FFinPending and (LStart + ALength = Written);
  if (ALength = 0) and not AFin then
    Exit(False);
  if LLost then
    FLost.Remove(LStart, LStart + ALength)
  else
    Inc(FNext, ALength);
  if AFin then
  begin
    FFinPending := False;
    FState := TSendStreamState.DataSent;
  end
  else if FState = TSendStreamState.Ready then
    FState := TSendStreamState.Send;
  Result := True;
end;

procedure TSendStream.ReleaseAcked;
begin
  while (FCount > 0) and (FSegments[FHead].Start + FSegments[FHead].Used <= FAckedPrefix) do
  begin
    FSegments[FHead] := Default(TSegment);
    Inc(FHead);
    Dec(FCount);
  end;
  if FCount = 0 then
    FHead := 0;
end;

procedure TSendStream.ReleaseData;
begin
  FSegments := nil;
  FHead := 0;
  FCount := 0;
  FAcked.Clear;
  FLost.Clear;
  FFinPending := False;
end;

procedure TSendStream.CheckAllAcked;
begin
  if (FState = TSendStreamState.DataSent) and FFinAcked and (FAckedPrefix = Written) then
  begin
    FState := TSendStreamState.DataRecvd;
    ReleaseData;
  end;
end;

procedure TSendStream.OnAcked(AOffset: UInt64; ALength: Int32; AFin: Boolean);
var
  LStart, LFinish, LFirst, LLast: Int64;
begin
  if not (FState in [TSendStreamState.Send, TSendStreamState.DataSent]) then
    Exit;
  LStart := Int64(AOffset);
  LFinish := LStart + ALength;
  if LStart < FAckedPrefix then
    LStart := FAckedPrefix;
  if LFinish > FNext then
    LFinish := FNext;
  FLost.Remove(LStart, LFinish);
  FAcked.Add(LStart, LFinish);
  if FAcked.TryNext(FAckedPrefix, LFirst, LLast) and (LFirst <= FAckedPrefix) then
  begin
    FAcked.Remove(LFirst, LLast);
    FAckedPrefix := LLast;
  end;
  if AFin then
  begin
    FFinAcked := True;
    FFinPending := False;
  end;
  CheckAllAcked;
  if FState <> TSendStreamState.DataRecvd then
    ReleaseAcked;
end;

procedure TSendStream.OnLost(AOffset: UInt64; ALength: Int32; AFin: Boolean);
var
  LStart, LFinish, LAckedStart, LAckedFinish: Int64;
begin
  // once reset no data is sent again (RFC 9000 13.3)
  if not (FState in [TSendStreamState.Send, TSendStreamState.DataSent]) then
    Exit;
  LStart := Int64(AOffset);
  LFinish := LStart + ALength;
  if LStart < FAckedPrefix then
    LStart := FAckedPrefix;
  // only data handed out can be lost
  if LFinish > FNext then
    LFinish := FNext;
  // the parts acknowledged in the meantime stay out
  while (LStart < LFinish) and FAcked.TryNext(LStart, LAckedStart, LAckedFinish) and
    (LAckedStart < LFinish) do
  begin
    FLost.Add(LStart, LAckedStart);
    LStart := LAckedFinish;
  end;
  FLost.Add(LStart, LFinish);
  if AFin and not FFinAcked then
    FFinPending := True;
end;

function TSendStream.Reset(AErrorCode: UInt64): Boolean;
begin
  Result := FState in [TSendStreamState.Ready, TSendStreamState.Send,
    TSendStreamState.DataSent];
  if not Result then
    Exit;
  FState := TSendStreamState.ResetSent;
  FResetCode := AErrorCode;
  FAckedPrefix := FNext;
  ReleaseData;
end;

procedure TSendStream.OnResetAcked;
begin
  if FState = TSendStreamState.ResetSent then
    FState := TSendStreamState.ResetRecvd;
end;

function TSendStream.Buffered: UInt64;
begin
  Result := UInt64(Written - FAckedPrefix);
end;

end.
