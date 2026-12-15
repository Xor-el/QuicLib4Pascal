{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpRecvStream;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicTransportErrorCodes,
  QlpUInt64Map,
  QlpFlowControl;

type
  /// <summary>
  /// Puts the data of one stream back in order. Memory is held in pages only where data has
  /// arrived, so its cost follows the bytes received and not their offsets or number of pieces,
  /// and the cost of a piece does not depend on the order of arrival. The caller keeps what is
  /// inserted within its flow control limit. Single-threaded.
  /// </summary>
  TStreamAssembler = class sealed(TObject)
  public const
    PageSize = 4096;
  strict private
  type
    TPage = class sealed(TObject)
    public
    var
      Data: TBytes;
      // a bit for each byte held beyond a gap; nil until there is one
      Present: TBytes;
      procedure Mark(AFrom, ACount: Int32);
    end;
  var
    // the pages by their index, so that no order of arrival costs more than another
    FPages: TUInt64Map<TPage>;
    FReadOffset, FContiguous, FHighest: UInt64;
    function PageFor(APageIndex: UInt64): TPage;
    procedure Extend;
    function GetPageCount: Int32;
  public
    /// <summary>ASalt is the connection's secret, which keeps the peer from choosing offsets
    /// that cost more.</summary>
    constructor Create(ASalt: UInt64);
    destructor Destroy; override;
    /// <summary>Takes ALength bytes of the stream at AOffset; what is held already as
    /// contiguous is kept as it is.</summary>
    procedure Insert(AOffset: UInt64; const AData: TBytes; ADataOffset, ALength: Int32);
    /// <summary>Copies out up to AMaxLength contiguous bytes and forgets them.</summary>
    function Read(const ADest: TBytes; ADestOffset, AMaxLength: Int32): Int32;
    /// <summary>The offset of the next byte to read.</summary>
    property ReadOffset: UInt64 read FReadOffset;
    /// <summary>The end of the data without a gap.</summary>
    property Contiguous: UInt64 read FContiguous;
    /// <summary>The pages held.</summary>
    property PageCount: Int32 read GetPageCount;
  end;

  /// <summary>The receiving part of a stream (RFC 9000 3.2).</summary>
  TRecvStreamState = (Recv, SizeKnown, DataRecvd, DataRead, ResetRecvd, ResetRead);

  /// <summary>
  /// The receiving part of one stream: its state, its data in order, its flow control and final
  /// size. Verdicts are transport error codes. Single-threaded.
  /// </summary>
  TRecvStream = class sealed(TObject)
  strict private
  var
    FState: TRecvStreamState;
    FAssembler: TStreamAssembler;
    FFinalSize, FResetCode, FSalt: UInt64;
    FHasFinalSize, FStopped, FStopAnswered, FReadToEnd: Boolean;
    procedure Release;
    procedure CheckComplete;
  public
  var
    Flow: TFlowControl;

    constructor Create(AWindow, ASalt: UInt64);
    destructor Destroy; override;
    /// <summary>
    /// Takes the data of a STREAM frame. ANewBytes is the growth of the highest offset, which
    /// the connection counts against its own limit. FINAL_SIZE_ERROR (RFC 9000 4.5),
    /// FLOW_CONTROL_ERROR (RFC 9000 4.1) or NoError.
    /// </summary>
    function OnData(AOffset: UInt64; const AData: TBytes; ADataOffset, ALength: Int32;
      AFin: Boolean; out ANewBytes: UInt64): UInt64;
    /// <summary>Takes a RESET_STREAM frame, as OnData does. AReset tells that the stream is
    /// newly reset.</summary>
    function OnReset(AFinalSize, AErrorCode: UInt64; out ANewBytes: UInt64;
      out AReset: Boolean): UInt64;
    /// <summary>Copies out data in order; AFinished once everything up to the final size was
    /// handed out, and on every call after.</summary>
    function Read(const ADest: TBytes; ADestOffset, AMaxLength: Int32;
      out AFinished: Boolean): Int32;
    /// <summary>Gives up the data (RFC 9000 3.5). True while not all of it has arrived, when
    /// the peer is to be told with STOP_SENDING.</summary>
    function Stop: Boolean;
    /// <summary>The peer has the STOP_SENDING.</summary>
    procedure ConfirmStop;
    /// <summary>The application has the reset (RFC 9000 3.2).</summary>
    procedure ConfirmReset;
    /// <summary>The end of the data without a gap.</summary>
    function Contiguous: UInt64;

    property State: TRecvStreamState read FState;
    property HasFinalSize: Boolean read FHasFinalSize;
    property FinalSize: UInt64 read FFinalSize;
    /// <summary>Whether the application stopped the stream.</summary>
    property Stopped: Boolean read FStopped;
    property StopAnswered: Boolean read FStopAnswered;
    /// <summary>Whether the application read everything up to the end.</summary>
    property ReadToEnd: Boolean read FReadToEnd;
    property ResetCode: UInt64 read FResetCode;
  end;

implementation

resourcestring
  SSpanOutOfRange = 'the stream data span is out of range';

{ TStreamAssembler.TPage }

procedure TStreamAssembler.TPage.Mark(AFrom, ACount: Int32);
var
  LAt, LStop, LWhole: Int32;
begin
  if Present = nil then
    SetLength(Present, PageSize div 8);
  LAt := AFrom;
  LStop := AFrom + ACount;
  while (LAt < LStop) and ((LAt and 7) <> 0) do
  begin
    Present[LAt shr 3] := Present[LAt shr 3] or Byte(1 shl (LAt and 7));
    Inc(LAt);
  end;
  LWhole := (LStop - LAt) shr 3;
  if LWhole > 0 then
  begin
    FillChar(Present[LAt shr 3], LWhole, $FF);
    Inc(LAt, 8 * LWhole);
  end;
  while LAt < LStop do
  begin
    Present[LAt shr 3] := Present[LAt shr 3] or Byte(1 shl (LAt and 7));
    Inc(LAt);
  end;
end;

{ TStreamAssembler }

constructor TStreamAssembler.Create(ASalt: UInt64);
begin
  inherited Create;
  FPages := TUInt64Map<TPage>.Create(ASalt);
end;

destructor TStreamAssembler.Destroy;
begin
  // the map frees the pages
  FPages.Free;
  inherited Destroy;
end;

function TStreamAssembler.PageFor(APageIndex: UInt64): TPage;
begin
  Result := FPages.Find(APageIndex);
  if Result <> nil then
    Exit;
  Result := TPage.Create;
  SetLength(Result.Data, PageSize);
  FPages.Add(APageIndex, Result);
end;

function TStreamAssembler.GetPageCount: Int32;
begin
  Result := FPages.Count;
end;

procedure TStreamAssembler.Insert(AOffset: UInt64; const AData: TBytes;
  ADataOffset, ALength: Int32);
var
  LEnd, LAt: UInt64;
  LPage: TPage;
  LInPage, LCount, LSource: Int32;
  LBeyondGap: Boolean;
begin
  if (ADataOffset < 0) or (ALength < 0) or
    (Int64(ADataOffset) + ALength > System.Length(AData)) then
    raise EQuicArgumentException.CreateRes(@SSpanOutOfRange);
  LEnd := AOffset + UInt64(ALength);
  if (ALength = 0) or (LEnd <= FContiguous) then
    Exit;
  LAt := AOffset;
  if LAt < FContiguous then
    LAt := FContiguous;
  LSource := ADataOffset + Int32(LAt - AOffset);
  LBeyondGap := LAt > FContiguous;
  if LEnd > FHighest then
    FHighest := LEnd;
  while LAt < LEnd do
  begin
    LPage := PageFor(LAt div PageSize);
    LInPage := Int32(LAt mod PageSize);
    LCount := PageSize - LInPage;
    if UInt64(LCount) > LEnd - LAt then
      LCount := Int32(LEnd - LAt);
    Move(AData[LSource], LPage.Data[LInPage], LCount);
    if LBeyondGap then
      LPage.Mark(LInPage, LCount);
    Inc(LAt, UInt64(LCount));
    Inc(LSource, LCount);
  end;
  if LBeyondGap then
    Exit;
  FContiguous := LEnd;
  Extend;
end;

procedure TStreamAssembler.Extend;
var
  LPage: TPage;
  LInPage, LStep: Int32;
begin
  // each byte is passed over once, as the contiguous end only moves forward
  while FContiguous < FHighest do
  begin
    LPage := FPages.Find(FContiguous div PageSize);
    if (LPage = nil) or (LPage.Present = nil) then
      Exit;
    LInPage := Int32(FContiguous mod PageSize);
    while LInPage < PageSize do
    begin
      LStep := 1;
      if ((LInPage and 7) = 0) and (LPage.Present[LInPage shr 3] = $FF) then
        LStep := 8
      else if (LPage.Present[LInPage shr 3] and (1 shl (LInPage and 7))) = 0 then
        Exit;
      Inc(LInPage, LStep);
      Inc(FContiguous, UInt64(LStep));
    end;
  end;
end;

function TStreamAssembler.Read(const ADest: TBytes; ADestOffset, AMaxLength: Int32): Int32;
var
  LPage: TPage;
  LInPage, LCount: Int32;
begin
  if (ADestOffset < 0) or (AMaxLength < 0) or
    (Int64(ADestOffset) + AMaxLength > System.Length(ADest)) then
    raise EQuicArgumentException.CreateRes(@SSpanOutOfRange);
  Result := 0;
  while (Result < AMaxLength) and (FReadOffset < FContiguous) do
  begin
    // the data up to the contiguous end is all in pages
    LPage := FPages.Find(FReadOffset div PageSize);
    LInPage := Int32(FReadOffset mod PageSize);
    LCount := PageSize - LInPage;
    if LCount > AMaxLength - Result then
      LCount := AMaxLength - Result;
    if UInt64(LCount) > FContiguous - FReadOffset then
      LCount := Int32(FContiguous - FReadOffset);
    Move(LPage.Data[LInPage], ADest[ADestOffset + Result], LCount);
    Inc(Result, LCount);
    Inc(FReadOffset, UInt64(LCount));
    // a page read to its end holds nothing more: no data arrives below the read offset
    if (FReadOffset mod PageSize) = 0 then
    begin
      FPages.Remove(FReadOffset div PageSize - 1);
      LPage.Free;
    end;
  end;
end;

{ TRecvStream }

constructor TRecvStream.Create(AWindow, ASalt: UInt64);
begin
  inherited Create;
  FSalt := ASalt;
  Flow.Init(AWindow, 0);
  FState := TRecvStreamState.Recv;
end;

destructor TRecvStream.Destroy;
begin
  FAssembler.Free;
  inherited Destroy;
end;

procedure TRecvStream.Release;
begin
  FreeAndNil(FAssembler);
end;

procedure TRecvStream.CheckComplete;
begin
  if (FState = TRecvStreamState.SizeKnown) and (Contiguous = FFinalSize) then
    FState := TRecvStreamState.DataRecvd;
end;

function TRecvStream.Contiguous: UInt64;
begin
  Result := 0;
  if FAssembler <> nil then
    Result := FAssembler.Contiguous;
end;

function TRecvStream.OnData(AOffset: UInt64; const AData: TBytes;
  ADataOffset, ALength: Int32; AFin: Boolean; out ANewBytes: UInt64): UInt64;
var
  LEnd: UInt64;
begin
  ANewBytes := 0;
  // a wire offset is below 2^62: the sum cannot wrap
  LEnd := AOffset + UInt64(ALength);
  if FHasFinalSize and ((LEnd > FFinalSize) or (AFin and (LEnd <> FFinalSize))) then
    Exit(TQuicTransportErrorCodes.FinalSizeError);
  if AFin and (LEnd < Flow.Received) then
    Exit(TQuicTransportErrorCodes.FinalSizeError);
  if LEnd > Flow.Advertised then
    Exit(TQuicTransportErrorCodes.FlowControlError);
  Result := TQuicTransportErrorCodes.NoError;
  if LEnd > Flow.Received then
  begin
    ANewBytes := LEnd - Flow.Received;
    Flow.Received := LEnd;
  end;
  // delayed data of a stream that is done is dropped
  if not (FState in [TRecvStreamState.Recv, TRecvStreamState.SizeKnown]) then
    Exit;
  if AFin and not FHasFinalSize then
  begin
    FHasFinalSize := True;
    FFinalSize := LEnd;
    FState := TRecvStreamState.SizeKnown;
  end;
  if FStopped then
  begin
    // nothing is kept; done once the size is known and the peer has the STOP_SENDING
    if FHasFinalSize and FStopAnswered then
      FState := TRecvStreamState.DataRead;
    Exit;
  end;
  if ALength > 0 then
  begin
    if FAssembler = nil then
      FAssembler := TStreamAssembler.Create(FSalt);
    FAssembler.Insert(AOffset, AData, ADataOffset, ALength);
  end;
  CheckComplete;
end;

function TRecvStream.OnReset(AFinalSize, AErrorCode: UInt64; out ANewBytes: UInt64;
  out AReset: Boolean): UInt64;
begin
  ANewBytes := 0;
  AReset := False;
  if FHasFinalSize and (AFinalSize <> FFinalSize) then
    Exit(TQuicTransportErrorCodes.FinalSizeError);
  if AFinalSize < Flow.Received then
    Exit(TQuicTransportErrorCodes.FinalSizeError);
  if AFinalSize > Flow.Advertised then
    Exit(TQuicTransportErrorCodes.FlowControlError);
  Result := TQuicTransportErrorCodes.NoError;
  ANewBytes := AFinalSize - Flow.Received;
  Flow.Received := AFinalSize;
  FHasFinalSize := True;
  FFinalSize := AFinalSize;
  // with all data in, the reset says nothing more (RFC 9000 3.2)
  if not (FState in [TRecvStreamState.Recv, TRecvStreamState.SizeKnown]) then
    Exit;
  AReset := True;
  FResetCode := AErrorCode;
  Release;
  if FStopped then
    FState := TRecvStreamState.ResetRead
  else
    FState := TRecvStreamState.ResetRecvd;
end;

function TRecvStream.Read(const ADest: TBytes; ADestOffset, AMaxLength: Int32;
  out AFinished: Boolean): Int32;
var
  LRead: UInt64;
begin
  Result := 0;
  // the end, once read, stays told
  AFinished := FReadToEnd;
  if FReadToEnd or FStopped or not (FState in [TRecvStreamState.Recv,
    TRecvStreamState.SizeKnown, TRecvStreamState.DataRecvd]) then
    Exit;
  LRead := 0;
  if FAssembler <> nil then
  begin
    Result := FAssembler.Read(ADest, ADestOffset, AMaxLength);
    LRead := FAssembler.ReadOffset;
  end;
  AFinished := FHasFinalSize and (LRead = FFinalSize);
  if not AFinished then
    Exit;
  FReadToEnd := True;
  FState := TRecvStreamState.DataRead;
  Release;
end;

function TRecvStream.Stop: Boolean;
begin
  Result := False;
  if FStopped or not (FState in [TRecvStreamState.Recv, TRecvStreamState.SizeKnown,
    TRecvStreamState.DataRecvd]) then
    Exit;
  FStopped := True;
  // asked in Recv and Size Known, not once all data is in (RFC 9000 3.5)
  Result := FState <> TRecvStreamState.DataRecvd;
  Release;
  if not Result then
    FState := TRecvStreamState.DataRead;
end;

procedure TRecvStream.ConfirmStop;
begin
  FStopAnswered := True;
  // with the final size unknown the stream waits for it, to count it (RFC 9000 4.5)
  if FState = TRecvStreamState.SizeKnown then
    FState := TRecvStreamState.DataRead;
end;

procedure TRecvStream.ConfirmReset;
begin
  if FState = TRecvStreamState.ResetRecvd then
    FState := TRecvStreamState.ResetRead;
end;

end.
