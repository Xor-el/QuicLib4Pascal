{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpCryptoStreams;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicTransportErrorCodes,
  QlpQuicTlsTypes;

type
  /// <summary>
  /// The incoming CRYPTO streams, one per encryption level (RFC 9000 19.6): reassembles the
  /// data of CRYPTO frames and hands out the contiguous runs to feed TLS. Handshake messages
  /// are not parsed. Verdicts are transport error codes. Single-threaded.
  /// </summary>
  TCryptoStreams = class sealed(TObject)
  strict private
  type
    TLevelStream = record
      // the end of the contiguous data received
      Received: UInt64;
      // contiguous and not yet taken
      Ready: TBytes;
      // data beyond a gap, each byte at its offset modulo the limit
      Buffer: TBytes;
      Present: TArray<Boolean>;
      PresentCount: Int32;
    end;
  var
    FStreams: array[TQuicEncryptionLevel] of TLevelStream;
    FBufferLimit: Int32;
    procedure Deliver(var AStream: TLevelStream; AEnd: UInt64; const AData: TBytes;
      ADataOffset, ALength: Int32);
    procedure Hold(var AStream: TLevelStream; AOffset: UInt64; const AData: TBytes;
      ADataOffset, ALength: Int32);
  public
  const
    /// <summary>The least an endpoint buffers out of order (RFC 9000 7.5).</summary>
    MinBufferLimit = 4096;
    // a level's buffer is allocated whole at the first byte held, and a flight is far smaller
    MaxBufferLimit = 1 shl 20;

    /// <summary>ABufferLimit is the bytes of one level held beyond the contiguous data, from
    /// MinBufferLimit to MaxBufferLimit.</summary>
    constructor Create(ABufferLimit: Int32);

    /// <summary>
    /// Takes the data of a CRYPTO frame received at ALevel while TLS reads AReadLevel. Returns
    /// NoError, PROTOCOL_VIOLATION for new data at an earlier level (RFC 9001 4.1.3) or any
    /// data in 0-RTT (RFC 9001 8.3), or CRYPTO_BUFFER_EXCEEDED (RFC 9000 7.5).
    /// </summary>
    function Receive(ALevel, AReadLevel: TQuicEncryptionLevel; AOffset: UInt64;
      const AData: TBytes; ADataOffset, ALength: Int32): UInt64;
    /// <summary>The contiguous data of ALevel not yet taken, to be fed to TLS when it reads
    /// that level. False when there is none.</summary>
    function TryTake(ALevel: TQuicEncryptionLevel; out ARun: TBytes): Boolean;
    /// <summary>The bytes TryTake would hand out for ALevel.</summary>
    function ReadyLength(ALevel: TQuicEncryptionLevel): Int32;
    /// <summary>To be asked when TLS hands out the read secret of ALevel: PROTOCOL_VIOLATION
    /// when data of an earlier level is still held (RFC 9001 4.1.3), else NoError.</summary>
    function CheckReadSecret(ALevel: TQuicEncryptionLevel): UInt64;
  end;

implementation

resourcestring
  SBufferLimitOutOfRange = 'the CRYPTO buffer limit must be %d to %d bytes';
  SSpanOutOfRange = 'CRYPTO data span is out of range';

{ TCryptoStreams }

constructor TCryptoStreams.Create(ABufferLimit: Int32);
begin
  inherited Create;
  if (ABufferLimit < MinBufferLimit) or (ABufferLimit > MaxBufferLimit) then
    raise EQuicArgumentException.CreateResFmt(@SBufferLimitOutOfRange,
      [MinBufferLimit, MaxBufferLimit]);
  FBufferLimit := ABufferLimit;
end;

procedure TCryptoStreams.Deliver(var AStream: TLevelStream; AEnd: UInt64; const AData: TBytes;
  ADataOffset, ALength: Int32);
var
  LAt: UInt64;
  LSlot, LLength, LRun, LI: Int32;
begin
  LLength := System.Length(AStream.Ready);
  LRun := Int32(AEnd - AStream.Received);
  SetLength(AStream.Ready, LLength + LRun);
  Move(AData[ADataOffset + ALength - LRun], AStream.Ready[LLength], LRun);
  // held bytes the frame covered no longer count as held
  LAt := AStream.Received;
  while (AStream.PresentCount > 0) and (LAt < AEnd) and
    (LAt - AStream.Received < UInt64(FBufferLimit)) do
  begin
    LSlot := Int32(LAt mod UInt64(FBufferLimit));
    if AStream.Present[LSlot] then
    begin
      AStream.Present[LSlot] := False;
      Dec(AStream.PresentCount);
    end;
    Inc(LAt);
  end;
  AStream.Received := AEnd;
  LRun := 0;
  while (LRun < AStream.PresentCount) and
    AStream.Present[Int32((AEnd + UInt64(LRun)) mod UInt64(FBufferLimit))] do
    Inc(LRun);
  if LRun = 0 then
    Exit;
  LLength := System.Length(AStream.Ready);
  SetLength(AStream.Ready, LLength + LRun);
  for LI := 0 to LRun - 1 do
  begin
    LSlot := Int32((AEnd + UInt64(LI)) mod UInt64(FBufferLimit));
    AStream.Ready[LLength + LI] := AStream.Buffer[LSlot];
    AStream.Present[LSlot] := False;
  end;
  Dec(AStream.PresentCount, LRun);
  Inc(AStream.Received, UInt64(LRun));
end;

procedure TCryptoStreams.Hold(var AStream: TLevelStream; AOffset: UInt64; const AData: TBytes;
  ADataOffset, ALength: Int32);
var
  LSlot, LI: Int32;
begin
  if AStream.Buffer = nil then
  begin
    SetLength(AStream.Buffer, FBufferLimit);
    SetLength(AStream.Present, FBufferLimit);
  end;
  for LI := 0 to ALength - 1 do
  begin
    LSlot := Int32((AOffset + UInt64(LI)) mod UInt64(FBufferLimit));
    if not AStream.Present[LSlot] then
    begin
      AStream.Present[LSlot] := True;
      Inc(AStream.PresentCount);
    end;
    AStream.Buffer[LSlot] := AData[ADataOffset + LI];
  end;
end;

function TCryptoStreams.Receive(ALevel, AReadLevel: TQuicEncryptionLevel; AOffset: UInt64;
  const AData: TBytes; ADataOffset, ALength: Int32): UInt64;
var
  LEnd: UInt64;
begin
  if (ADataOffset < 0) or (ALength < 0) or
    (Int64(ADataOffset) + ALength > System.Length(AData)) then
    raise EQuicArgumentException.CreateRes(@SSpanOutOfRange);
  if ALevel = TQuicEncryptionLevel.EarlyData then
    Exit(TQuicTransportErrorCodes.ProtocolViolation);
  // a wire offset is below 2^62 (RFC 9000 19.6): the sum cannot wrap
  LEnd := AOffset + UInt64(ALength);
  if LEnd <= FStreams[ALevel].Received then
    Exit(TQuicTransportErrorCodes.NoError);
  // an earlier level was complete when its successor began
  if ALevel < AReadLevel then
    Exit(TQuicTransportErrorCodes.ProtocolViolation);
  if AOffset <= FStreams[ALevel].Received then
    Deliver(FStreams[ALevel], LEnd, AData, ADataOffset, ALength)
  else if LEnd - FStreams[ALevel].Received > UInt64(FBufferLimit) then
    Exit(TQuicTransportErrorCodes.CryptoBufferExceeded)
  else
    Hold(FStreams[ALevel], AOffset, AData, ADataOffset, ALength);
  // data of a level TLS does not read yet waits and is bounded too
  if (ALevel > AReadLevel) and (System.Length(FStreams[ALevel].Ready) > FBufferLimit) then
    Exit(TQuicTransportErrorCodes.CryptoBufferExceeded);
  Result := TQuicTransportErrorCodes.NoError;
end;

function TCryptoStreams.TryTake(ALevel: TQuicEncryptionLevel; out ARun: TBytes): Boolean;
begin
  ARun := FStreams[ALevel].Ready;
  FStreams[ALevel].Ready := nil;
  Result := ARun <> nil;
end;

function TCryptoStreams.ReadyLength(ALevel: TQuicEncryptionLevel): Int32;
begin
  Result := System.Length(FStreams[ALevel].Ready);
end;

function TCryptoStreams.CheckReadSecret(ALevel: TQuicEncryptionLevel): UInt64;
var
  LLevel: TQuicEncryptionLevel;
begin
  Result := TQuicTransportErrorCodes.NoError;
  // CRYPTO has no 0-RTT level (RFC 9001 8.3)
  if ALevel = TQuicEncryptionLevel.EarlyData then
    Exit;
  for LLevel := Low(TQuicEncryptionLevel) to High(TQuicEncryptionLevel) do
    if (LLevel < ALevel) and
      ((FStreams[LLevel].PresentCount > 0) or (FStreams[LLevel].Ready <> nil)) then
      Exit(TQuicTransportErrorCodes.ProtocolViolation);
end;

end.
