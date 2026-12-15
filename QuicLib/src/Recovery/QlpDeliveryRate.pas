{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpDeliveryRate;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicCongestionTypes,
  QlpQuicCommonTypes,
  QlpQuicTimeMath,
  QlpRecoveryTypes,
  QlpSentPackets;

type
  /// <summary>
  /// Delivery rate sampling for the packets in flight of one connection (draft-ietf-ccwg-bbr
  /// 4.1). A packet is stamped when it is sent. An acknowledgment is handled with BeginAck, one
  /// OnPacketAcked for each packet it newly acknowledges in ascending order, one OnPacketLost
  /// for each packet it declares lost, and EndAck, which gives the sample. A loss declared by a
  /// timer needs OnPacketLost alone. A packet not in flight is ignored throughout: it is
  /// neither delivered nor lost. Single-threaded; reads no clock.
  /// </summary>
  TDeliveryRateEstimator = class sealed(TObject)
  strict private
  var
    // the bytes delivered and lost over the connection's life (draft 2.2); when the latest
    // acknowledgment that delivered data arrived; the send time of the packet last marked
    // delivered, or of the one that started a flight from idle; and the delivered count that
    // ends the application limited phase, 0 outside one (draft 4.1.2.1.1)
    FDelivered, FLost: UInt64;
    FDeliveredTime, FFirstSentTime: TQuicInstant;
    FAppLimitedUntil: UInt64;
    // the sample being built, from the newest packet the acknowledgment delivers (draft
    // 4.1.2.3)
    FHasData, FSampleAppLimited: Boolean;
    FPriorDelivered, FPriorLost, FNewestNumber: UInt64;
    FSendElapsed, FAckElapsed, FSampleRtt: TQuicDuration;
    FSampleTxInFlight, FNewlyAcked, FNewlyLost: Int64;
    function IsNewest(const APacket: TSentPacket): Boolean;
  public
    /// <summary>Stamps APacket, which has just been sent and is not yet counted in
    /// ABytesInFlight (draft 4.1.2.2).</summary>
    procedure OnPacketSent(ABytesInFlight: Int64; var APacket: TSentPacket);
    /// <summary>The sender had room to send and nothing to send, with ABytesInFlight in flight:
    /// the packets sent from now until all that is delivered are application limited (draft
    /// 4.1.2.4).</summary>
    procedure OnAppLimited(ABytesInFlight: Int64);
    /// <summary>Starts the sample of an acknowledgment.</summary>
    procedure BeginAck;
    /// <summary>APacket, acknowledged at ANow, is delivered (draft 4.1.2.3).</summary>
    procedure OnPacketAcked(ANow: TQuicInstant; const APacket: TSentPacket);
    /// <summary>APacket is declared lost; AInfo says what the connection knew when it was sent
    /// and knows now. False, and nothing counted, for a packet not in flight.</summary>
    function OnPacketLost(const APacket: TSentPacket; out AInfo: TQuicLostPacketInfo): Boolean;
    /// <summary>
    /// The sample of the acknowledgment, which may deliver nothing. It has a rate when ARtt
    /// has a sample, and the interval is not 0 and not shorter than its Min, the smallest
    /// round-trip time of the connection.
    /// </summary>
    function EndAck(const ARtt: TQuicRttSnapshot): TQuicRateSample;
    /// <summary>Packets in flight left it with no acknowledgment or loss, as at a change of
    /// path or the discard of keys, and ABytesInFlight remain. An application limited phase
    /// that counted on them ends when the rest is delivered.</summary>
    procedure OnFlightReleased(ABytesInFlight: Int64);
    /// <summary>Whether packets sent now are marked application limited.</summary>
    function IsAppLimited: Boolean;

    /// <summary>The bytes delivered over the connection's life.</summary>
    property Delivered: UInt64 read FDelivered;
    /// <summary>The bytes declared lost over the connection's life.</summary>
    property Lost: UInt64 read FLost;
  end;

implementation

{ TDeliveryRateEstimator }

function TDeliveryRateEstimator.IsNewest(const APacket: TSentPacket): Boolean;
begin
  // the latest sent among those delivered; of two sent together, the higher number
  Result := (APacket.TimeSent > FFirstSentTime) or
    ((APacket.TimeSent = FFirstSentTime) and (APacket.Number > FNewestNumber));
end;

function TDeliveryRateEstimator.IsAppLimited: Boolean;
begin
  Result := FAppLimitedUntil <> 0;
end;

procedure TDeliveryRateEstimator.OnPacketSent(ABytesInFlight: Int64; var APacket: TSentPacket);
begin
  APacket.Delivered := 0;
  APacket.LostAtSend := 0;
  APacket.DeliveredTime := 0;
  APacket.FirstSentTime := 0;
  APacket.TxInFlight := 0;
  APacket.IsAppLimited := False;
  if not APacket.InFlight then
    Exit;
  // with nothing in flight the interval starts now: any acknowledgment after this shows what
  // the network delivered since
  if ABytesInFlight = 0 then
  begin
    FFirstSentTime := APacket.TimeSent;
    FDeliveredTime := APacket.TimeSent;
  end;
  APacket.FirstSentTime := FFirstSentTime;
  APacket.DeliveredTime := FDeliveredTime;
  APacket.Delivered := FDelivered;
  APacket.LostAtSend := FLost;
  APacket.TxInFlight := ABytesInFlight + APacket.Size;
  APacket.IsAppLimited := FAppLimitedUntil <> 0;
end;

procedure TDeliveryRateEstimator.OnAppLimited(ABytesInFlight: Int64);
begin
  FAppLimitedUntil := FDelivered + UInt64(ABytesInFlight);
  if FAppLimitedUntil = 0 then
    FAppLimitedUntil := 1;
end;

procedure TDeliveryRateEstimator.BeginAck;
begin
  FHasData := False;
  FNewlyAcked := 0;
  FNewlyLost := 0;
end;

procedure TDeliveryRateEstimator.OnPacketAcked(ANow: TQuicInstant;
  const APacket: TSentPacket);
begin
  if not APacket.InFlight then
    Exit;
  Inc(FDelivered, UInt64(APacket.Size));
  Inc(FNewlyAcked, APacket.Size);
  FDeliveredTime := ANow;
  if FHasData and not IsNewest(APacket) then
    Exit;
  FHasData := True;
  FPriorDelivered := APacket.Delivered;
  FPriorLost := APacket.LostAtSend;
  FSampleAppLimited := APacket.IsAppLimited;
  FSampleTxInFlight := APacket.TxInFlight;
  FSendElapsed := TQuicTimeMath.Since(APacket.TimeSent, APacket.FirstSentTime);
  FAckElapsed := TQuicTimeMath.Since(ANow, APacket.DeliveredTime);
  FSampleRtt := TQuicTimeMath.Since(ANow, APacket.TimeSent);
  FNewestNumber := APacket.Number;
  FFirstSentTime := APacket.TimeSent;
end;

function TDeliveryRateEstimator.OnPacketLost(const APacket: TSentPacket;
  out AInfo: TQuicLostPacketInfo): Boolean;
begin
  Result := APacket.InFlight;
  AInfo := Default(TQuicLostPacketInfo);
  if not Result then
    Exit;
  Inc(FLost, UInt64(APacket.Size));
  Inc(FNewlyLost, APacket.Size);
  AInfo.Size := APacket.Size;
  AInfo.TimeSent := APacket.TimeSent;
  AInfo.TxInFlight := APacket.TxInFlight;
  AInfo.DeliveredAtSend := APacket.Delivered;
  AInfo.LostAtSend := APacket.LostAtSend;
  AInfo.IsAppLimited := APacket.IsAppLimited;
  AInfo.TotalDelivered := FDelivered;
  AInfo.TotalLost := FLost;
end;

procedure TDeliveryRateEstimator.OnFlightReleased(ABytesInFlight: Int64);
var
  LEnd: UInt64;
begin
  // a phase only ends sooner, and no phase stays none
  LEnd := FDelivered + UInt64(ABytesInFlight);
  if LEnd = 0 then
    LEnd := 1;
  if LEnd < FAppLimitedUntil then
    FAppLimitedUntil := LEnd;
end;

function TDeliveryRateEstimator.EndAck(const ARtt: TQuicRttSnapshot): TQuicRateSample;
begin
  Result := Default(TQuicRateSample);
  Result.NewlyAcked := FNewlyAcked;
  Result.NewlyLost := FNewlyLost;
  Result.TotalDelivered := FDelivered;
  Result.TotalLost := FLost;
  // the phase ends once the bytes in flight when it began are delivered
  if (FAppLimitedUntil <> 0) and (FDelivered > FAppLimitedUntil) then
    FAppLimitedUntil := 0;
  if not FHasData then
    Exit;
  Result.IsAppLimited := FSampleAppLimited;
  Result.PriorDelivered := FPriorDelivered;
  Result.TxInFlight := FSampleTxInFlight;
  Result.Rtt := FSampleRtt;
  Result.Lost := FLost - FPriorLost;
  // the slower of the sending of the flight and its acknowledgment: data cannot be delivered
  // faster than it is sent, however compressed the acknowledgments are (draft 4.1.1.2.4)
  Result.Interval := FSendElapsed;
  if FAckElapsed > Result.Interval then
    Result.Interval := FAckElapsed;
  Result.Delivered := FDelivered - FPriorDelivered;
  // an interval shorter than the round trip cannot be a delivery of the flight, and with no
  // round trip sampled yet there is nothing to judge it by (draft 4.1.2.3)
  if (not ARtt.HasSample) or (Result.Interval < ARtt.Min) or (Result.Interval = 0) then
    Exit;
  Result.DeliveryRate := (Result.Delivered * 1000000) div Result.Interval;
end;

end.
