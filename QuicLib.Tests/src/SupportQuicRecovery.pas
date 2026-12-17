{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit SupportQuicRecovery;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicPacketHeader,
  QlpQuicWriter,
  QlpAckRanges,
  QlpQuicFrame,
  QlpQuicFrameReader,
  QlpQuicFrameWriter,
  QlpIQuicCryptoProvider,
  QlpRecoveryTypes,
  QlpSentPackets,
  QlpLossDetector,
  MockQuicCrypto;

type
  /// <summary>ACK frame views and a loss detector driven in virtual time.</summary>
  TSupportQuicRecovery = class sealed(TObject)
  public const
    /// <summary>The size of the packets Send sends.</summary>
    PacketSize = 1200;
    Millisecond = TQuicInstant(1000);
  strict private
  var
    FDetector: TLossDetector;
  public
    /// <summary>An ACK frame of the ranges of AValues, pairs of smallest and largest from the
    /// highest down, decoded as a peer's.</summary>
    class function AckView(ASpace: TQuicPacketSpace; const AValues: array of UInt64;
      AAckDelay: UInt64): TQuicAckFrameView; static;
    /// <summary>The application data space skips no number below 63.</summary>
    constructor Create(ASide: TQuicSide; AInitialRtt: TQuicDuration);
    destructor Destroy; override;

    /// <summary>Sends one packet and returns its number.</summary>
    function Send(ASpace: TQuicPacketSpace; ATime: TQuicInstant;
      AAckEliciting, AInFlight: Boolean): UInt64; overload;
    /// <summary>Sends one ack-eliciting packet of PacketSize bytes.</summary>
    function Send(ASpace: TQuicPacketSpace; ATime: TQuicInstant): UInt64; overload;
    /// <summary>Sends one ack-eliciting packet of PacketSize bytes that probes for a larger
    /// datagram size.</summary>
    function SendProbe(ASpace: TQuicPacketSpace; ATime: TQuicInstant): UInt64;
    /// <summary>Sends one packet of PacketSize bytes to an address that is not the path's, as
    /// the connection commits a probe or the answer to one.</summary>
    function SendOffPath(ASpace: TQuicPacketSpace; ATime: TQuicInstant): UInt64;
    /// <summary>Acknowledges the numbers ASmallest to ALargest.</summary>
    function Ack(ASpace: TQuicPacketSpace; ATime: TQuicInstant;
      ASmallest, ALargest: UInt64): TAckOutcome; overload;
    function Ack(ASpace: TQuicPacketSpace; ATime: TQuicInstant; const AValues: array of UInt64;
      AAckDelay: UInt64): TAckOutcome; overload;
    /// <summary>SetTimer then the deadline; False when none is armed.</summary>
    function TryArm(ANow: TQuicInstant; out ADeadline: TQuicInstant): Boolean;

    property Detector: TLossDetector read FDetector;
  end;

implementation

resourcestring
  SBadRanges = 'the ranges are not pairs';
  SBadFrame = 'the frame did not build';

{ TSupportQuicRecovery }

class function TSupportQuicRecovery.AckView(ASpace: TQuicPacketSpace;
  const AValues: array of UInt64; AAckDelay: UInt64): TQuicAckFrameView;
var
  LRanges: TArray<TAckRange>;
  LData: TBytes;
  LWriter: TQuicWriter;
  LReader: TQuicFrameReader;
  LFrame: TQuicFrame;
  LError: UInt64;
  LI, LCount: Int32;
begin
  LCount := System.Length(AValues) div 2;
  if (LCount < 1) or (LCount * 2 <> System.Length(AValues)) then
    raise EQuicArgumentException.CreateRes(@SBadRanges);
  LRanges := nil;
  SetLength(LRanges, LCount);
  for LI := 0 to LCount - 1 do
  begin
    LRanges[LI].Smallest := AValues[2 * LI];
    LRanges[LI].Largest := AValues[2 * LI + 1];
  end;
  LData := nil;
  SetLength(LData, 64 + 16 * LCount);
  LWriter := TQuicWriter.Create(LData, 0, System.Length(LData));
  if not TQuicFrameWriter.TryWriteAck(LWriter, LRanges, LCount, AAckDelay, False, 0, 0,
    0) then
    raise EQuicArgumentException.CreateRes(@SBadFrame);
  LReader := TQuicFrameReader.Create(LData, 0, LWriter.Position, TQuicPacketType.OneRtt);
  if not LReader.TryNext(LFrame, LError) then
    raise EQuicArgumentException.CreateRes(@SBadFrame);
  Result := TQuicAckFrameView.FromFrame(LData, LFrame, ASpace, 0);
end;

constructor TSupportQuicRecovery.Create(ASide: TQuicSide; AInitialRtt: TQuicDuration);
var
  LRandom: IQuicRandom;
begin
  inherited Create;
  // all one bits put the first skipped number at 63
  LRandom := TMockQuicScriptedRandom.Create([$FF]) as IQuicRandom;
  FDetector := TLossDetector.Create(ASide, AInitialRtt, LRandom);
end;

destructor TSupportQuicRecovery.Destroy;
begin
  FDetector.Free;
  inherited Destroy;
end;

function TSupportQuicRecovery.Send(ASpace: TQuicPacketSpace; ATime: TQuicInstant;
  AAckEliciting, AInFlight: Boolean): UInt64;
var
  LPacket: TSentPacket;
begin
  FillChar(LPacket, SizeOf(LPacket), 0);
  LPacket.Number := FDetector.NextPacketNumber[ASpace];
  LPacket.TimeSent := ATime;
  LPacket.Size := PacketSize;
  LPacket.PathGeneration := FDetector.PathGeneration;
  LPacket.AckEliciting := AAckEliciting;
  LPacket.InFlight := AInFlight;
  LPacket.FramesHandle := LPacket.Number + 100;
  FDetector.OnPacketSent(ASpace, LPacket);
  Result := LPacket.Number;
end;

function TSupportQuicRecovery.SendProbe(ASpace: TQuicPacketSpace; ATime: TQuicInstant): UInt64;
var
  LPacket: TSentPacket;
begin
  FillChar(LPacket, SizeOf(LPacket), 0);
  LPacket.Number := FDetector.NextPacketNumber[ASpace];
  LPacket.TimeSent := ATime;
  LPacket.Size := PacketSize;
  LPacket.PathGeneration := FDetector.PathGeneration;
  LPacket.AckEliciting := True;
  LPacket.InFlight := True;
  LPacket.MtuProbe := True;
  LPacket.FramesHandle := LPacket.Number + 100;
  FDetector.OnPacketSent(ASpace, LPacket);
  Result := LPacket.Number;
end;

function TSupportQuicRecovery.SendOffPath(ASpace: TQuicPacketSpace; ATime: TQuicInstant): UInt64;
var
  LPacket: TSentPacket;
begin
  FillChar(LPacket, SizeOf(LPacket), 0);
  LPacket.Number := FDetector.NextPacketNumber[ASpace];
  LPacket.TimeSent := ATime;
  LPacket.Size := PacketSize;
  LPacket.PathGeneration := FDetector.PathGeneration;
  LPacket.OffPath := True;
  FDetector.OnPacketSent(ASpace, LPacket);
  Result := LPacket.Number;
end;

function TSupportQuicRecovery.Send(ASpace: TQuicPacketSpace; ATime: TQuicInstant): UInt64;
begin
  Result := Send(ASpace, ATime, True, True);
end;

function TSupportQuicRecovery.Ack(ASpace: TQuicPacketSpace; ATime: TQuicInstant;
  const AValues: array of UInt64; AAckDelay: UInt64): TAckOutcome;
var
  LView: TQuicAckFrameView;
begin
  LView := AckView(ASpace, AValues, AAckDelay);
  Result := FDetector.OnAckReceived(ATime, LView);
end;

function TSupportQuicRecovery.Ack(ASpace: TQuicPacketSpace; ATime: TQuicInstant;
  ASmallest, ALargest: UInt64): TAckOutcome;
begin
  Result := Ack(ASpace, ATime, [ASmallest, ALargest], 0);
end;

function TSupportQuicRecovery.TryArm(ANow: TQuicInstant;
  out ADeadline: TQuicInstant): Boolean;
begin
  FDetector.SetTimer(ANow);
  Result := FDetector.TryGetTimer(ADeadline);
end;

end.
