{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpPacketizer;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicCommonTypes,
  SysUtils,
  QlpQuicExceptions,
  QlpQuicVarInt,
  QlpQuicWriter,
  QlpIQuicCryptoProvider,
  QlpQuicPacketHeader,
  QlpPacketBuilder,
  QlpHeaderProtection,
  QlpAckRanges,
  QlpQuicFrame,
  QlpQuicFrameWriter;

type
  /// <summary>What one packet is addressed and protected with. Pass by const or var.</summary>
  TPacketParameters = record
    /// <summary>Initial, ZeroRtt, Handshake or OneRtt.</summary>
    PacketType: TQuicPacketType;
    Version: UInt32;
    Dcid, Scid, Token: TBytes;
    PacketKey: IQuicPacketKey;
    HeaderKey: IQuicHeaderKey;
    PacketNumber: UInt64;
    PacketNumberLength: Int32;
    /// <summary>The 0x40 bit of the first byte (RFC 9287 3.1).</summary>
    QuicBit: Boolean;
    /// <summary>The Key Phase bit of a OneRtt packet (RFC 9001 6).</summary>
    KeyPhase: Boolean;
  end;

  /// <summary>
  /// Writes the packets coalesced into one datagram (RFC 9000 12.2): the connection begins a
  /// packet, writes its frames and finishes it, padding the datagram or the packet as asked and
  /// so that header protection has its sample (RFC 9001 5.4.2). Single-threaded.
  /// </summary>
  TPacketizer = class sealed(TObject)
  public const
    /// <summary>The payload a packet must be able to take to be worth beginning.</summary>
    MinPayload = 32;
  strict private
  var
    FBuffer: TBytes;
    FStart: Int32;
    FWriter: TQuicWriter;
    FBuilder: TPacketBuilder;
    // what the open or last packet is sealed with, and what its header says
    FPacketKey: IQuicPacketKey;
    FHeaderKey: IQuicHeaderKey;
    FTagSize: Int32;
    FPacketNumber: UInt64;
    FPacketNumberLength: Int32;
    FPacketType: TQuicPacketType;
    FVersion: UInt32;
    FDcidLength, FScidLength, FTokenLength: Int32;
    FOpen: Boolean;
    FPayloadLength: Int32;
    function GetPacketOffset: Int32;
    function GetHeaderLength: Int32;
    class function HeaderSize(const AParameters: TPacketParameters): Int32; static;
  public
    /// <summary>The datagram goes to ABuffer[AOffset], within ACapacity bytes.</summary>
    procedure BeginDatagram(const ABuffer: TBytes; AOffset, ACapacity: Int32);
    /// <summary>The bytes of the smallest packet worth beginning with AParameters.</summary>
    class function SmallestSize(const AParameters: TPacketParameters): Int32; static;
    /// <summary>Whether a packet with AParameters fits after the open one, if any, with at
    /// least MinPayload bytes of payload.</summary>
    function CanBegin(const AParameters: TPacketParameters): Boolean;
    /// <summary>Starts a packet; the one before must be finished.</summary>
    procedure BeginPacket(const AParameters: TPacketParameters);
    /// <summary>The payload bytes the open packet can still take.</summary>
    function Room: Int32;
    function TryWriteFrame(const AData: TBytes; const AFrame: TQuicFrame): Boolean;
    /// <summary>An ACK frame; with AHasEcnCounts an ACK_ECN one that carries the counts (RFC
    /// 9000 19.3.2).</summary>
    function TryWriteAck(const ARanges: TArray<TAckRange>; ACount: Int32; AAckDelay: UInt64;
      AHasEcnCounts: Boolean; AEct0, AEct1, ACe: UInt64): Boolean;
    /// <summary>
    /// Pads the open packet so that the datagram holds at least APadDatagramTo bytes. Returns
    /// the size it will have; APadded tells whether PADDING was added. The packet stays open
    /// and in the clear until SealPacket: HeaderLength bytes of header at PacketOffset, then
    /// PayloadLength bytes of frames. Nothing may be written into it between the two.
    /// </summary>
    function PadPacket(APadDatagramTo: Int32; out APadded: Boolean): Int32;
    /// <summary>Closes, seals and protects the packet PadPacket left. Raises
    /// EQuicInvalidOperationException for a packet that was not padded.</summary>
    procedure SealPacket;
    /// <summary>PadPacket and SealPacket.</summary>
    function FinishPacket(APadDatagramTo: Int32; out APadded: Boolean): Int32;
    /// <summary>The bytes of the finished packets.</summary>
    function DatagramLength: Int32;
    property Open: Boolean read FOpen;
    /// <summary>The type and the version of the open or last packet, and the lengths of the
    /// connection IDs and the token in its header.</summary>
    property PacketType: TQuicPacketType read FPacketType;
    property Version: UInt32 read FVersion;
    property DcidLength: Int32 read FDcidLength;
    property ScidLength: Int32 read FScidLength;
    property TokenLength: Int32 read FTokenLength;
    property PacketOffset: Int32 read GetPacketOffset;
    property HeaderLength: Int32 read GetHeaderLength;
    /// <summary>The bytes of frames and padding of the packet PadPacket left.</summary>
    property PayloadLength: Int32 read FPayloadLength;
  end;

implementation

resourcestring
  SPacketOpen = 'the packet in progress is not finished';
  SNoPacket = 'no packet is in progress';
  SNotPadded = 'the packet in progress is not padded';
  SPacketDoesNotFit = 'the packet does not fit';

const
  // the sample begins this far after the packet number starts (RFC 9001 5.4.2)
  SampleDistance = 4;

{ TPacketizer }

procedure TPacketizer.BeginDatagram(const ABuffer: TBytes; AOffset, ACapacity: Int32);
begin
  FBuffer := ABuffer;
  FStart := AOffset;
  FWriter := TQuicWriter.Create(ABuffer, AOffset, ACapacity);
  FOpen := False;
end;

class function TPacketizer.HeaderSize(const AParameters: TPacketParameters): Int32;
begin
  if AParameters.PacketType = TQuicPacketType.OneRtt then
    Exit(1 + System.Length(AParameters.Dcid) + AParameters.PacketNumberLength);
  // first byte, version, two connection IDs and a two byte Length
  Result := 1 + 4 + 1 + System.Length(AParameters.Dcid) + 1 +
    System.Length(AParameters.Scid) + 2 + AParameters.PacketNumberLength;
  if AParameters.PacketType = TQuicPacketType.Initial then
    Inc(Result, TQuicVarInt.EncodedLength(UInt64(System.Length(AParameters.Token))) +
      System.Length(AParameters.Token));
end;

class function TPacketizer.SmallestSize(const AParameters: TPacketParameters): Int32;
begin
  Result := HeaderSize(AParameters) + MinPayload + AParameters.PacketKey.TagSize;
end;

function TPacketizer.CanBegin(const AParameters: TPacketParameters): Boolean;
var
  LNeeded: Int32;
begin
  LNeeded := SmallestSize(AParameters);
  // the open packet still needs its tag and at most three bytes of sample padding
  if FOpen then
    Inc(LNeeded, FTagSize + SampleDistance);
  Result := FWriter.Remaining >= LNeeded;
end;

procedure TPacketizer.BeginPacket(const AParameters: TPacketParameters);
var
  LStarted: Boolean;
begin
  if FOpen then
    raise EQuicInvalidOperationException.CreateRes(@SPacketOpen);
  FPacketKey := AParameters.PacketKey;
  FHeaderKey := AParameters.HeaderKey;
  FTagSize := AParameters.PacketKey.TagSize;
  FPacketNumber := AParameters.PacketNumber;
  FPacketNumberLength := AParameters.PacketNumberLength;
  FPacketType := AParameters.PacketType;
  FVersion := AParameters.Version;
  FDcidLength := System.Length(AParameters.Dcid);
  FScidLength := System.Length(AParameters.Scid);
  FTokenLength := System.Length(AParameters.Token);
  FPayloadLength := -1;
  if AParameters.PacketType = TQuicPacketType.OneRtt then
    LStarted := TPacketBuilder.TryBeginShort(FWriter, AParameters.Dcid, AParameters.QuicBit,
      False, AParameters.KeyPhase, AParameters.PacketNumber, AParameters.PacketNumberLength,
      FBuilder)
  else
    LStarted := TPacketBuilder.TryBeginLong(FWriter, AParameters.Version,
      AParameters.PacketType, AParameters.QuicBit, AParameters.Dcid, AParameters.Scid,
      AParameters.Token, AParameters.PacketNumber, AParameters.PacketNumberLength, FBuilder);
  if not LStarted then
    raise EQuicInvalidOperationException.CreateRes(@SPacketDoesNotFit);
  FOpen := True;
end;

function TPacketizer.Room: Int32;
begin
  Result := 0;
  if FOpen then
    Result := FWriter.Remaining - FTagSize;
  if Result < 0 then
    Result := 0;
end;

function TPacketizer.TryWriteFrame(const AData: TBytes; const AFrame: TQuicFrame): Boolean;
begin
  Result := FOpen and (TQuicFrameWriter.EncodedSize(AData, AFrame) <= Room) and
    TQuicFrameWriter.TryWrite(FWriter, AData, AFrame);
end;

function TPacketizer.TryWriteAck(const ARanges: TArray<TAckRange>; ACount: Int32;
  AAckDelay: UInt64; AHasEcnCounts: Boolean; AEct0, AEct1, ACe: UInt64): Boolean;
begin
  Result := FOpen and
    (TQuicFrameWriter.AckSize(ARanges, ACount, AAckDelay, AHasEcnCounts, AEct0, AEct1,
    ACe) <= Room) and TQuicFrameWriter.TryWriteAck(FWriter, ARanges, ACount, AAckDelay,
    AHasEcnCounts, AEct0, AEct1, ACe);
end;

function TPacketizer.GetPacketOffset: Int32;
begin
  Result := FBuilder.PacketOffset;
end;

function TPacketizer.GetHeaderLength: Int32;
begin
  Result := FBuilder.HeaderLength;
end;

function TPacketizer.PadPacket(APadDatagramTo: Int32; out APadded: Boolean): Int32;
var
  LTag, LHeaderEnd, LPayload, LPadding, LShort, LPacketOffset: Int32;
begin
  if not FOpen then
    raise EQuicInvalidOperationException.CreateRes(@SNoPacket);
  LTag := FTagSize;
  LPacketOffset := FBuilder.PacketOffset;
  LHeaderEnd := LPacketOffset + FBuilder.HeaderLength;
  LPayload := FWriter.Position - LHeaderEnd;
  LPadding := SampleDistance - FPacketNumberLength - LPayload;
  if LPadding < 0 then
    LPadding := 0;
  LShort := APadDatagramTo - (FWriter.Position - FStart) - LTag;
  if LShort > LPadding then
    LPadding := LShort;
  APadded := LPadding > 0;
  if APadded and not FWriter.TryWriteZeros(LPadding) then
    raise EQuicInvalidOperationException.CreateRes(@SPacketDoesNotFit);
  FPayloadLength := FWriter.Position - LHeaderEnd;
  Result := FWriter.Position - LPacketOffset + LTag;
end;

procedure TPacketizer.SealPacket;
var
  LTag, LPacketOffset: Int32;
begin
  if not FOpen then
    raise EQuicInvalidOperationException.CreateRes(@SNoPacket);
  if FPayloadLength < 0 then
    raise EQuicInvalidOperationException.CreateRes(@SNotPadded);
  LTag := FTagSize;
  LPacketOffset := FBuilder.PacketOffset;
  if not FBuilder.TryFinish(FWriter, LTag) then
    raise EQuicInvalidOperationException.CreateRes(@SPacketDoesNotFit);
  FOpen := False;
  FPacketKey.Seal(FPacketNumber, FBuffer, LPacketOffset, FBuilder.HeaderLength,
    FPayloadLength);
  if not THeaderProtection.Protect(FHeaderKey, FBuffer, LPacketOffset,
    FWriter.Position - LPacketOffset, FBuilder.PnOffset) then
    raise EQuicInvalidOperationException.CreateRes(@SPacketDoesNotFit);
end;

function TPacketizer.FinishPacket(APadDatagramTo: Int32; out APadded: Boolean): Int32;
begin
  Result := PadPacket(APadDatagramTo, APadded);
  SealPacket;
end;

function TPacketizer.DatagramLength: Int32;
begin
  Result := FWriter.Position - FStart;
end;

end.
