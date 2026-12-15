{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicDeliveryRateTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}
{$SCOPEDENUMS ON}

uses
  QlpQuicCongestionTypes,
  SysUtils,
  Generics.Collections,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicCommonTypes,
  QlpQuicConnectionTypes,
  QlpQuicVersions,
  QlpQuicWriter,
  QlpQuicVersionNegotiationPacket,
  QlpRecoveryTypes,
  QlpSentPackets,
  QlpDeliveryRate,
  QlpICongestionController,
  QlpCubicController,
  QlpIQuicStreams,
  SupportQuicLinkSimulator,
  SupportQuicPair,
  QuicLibTestBase;

type
  /// <summary>
  /// The delivery rate sampling of draft-ietf-ccwg-bbr 4.1, on packets built by hand. The
  /// numbers are worked out in the comments of each test.
  /// </summary>
  TTestQuicDeliveryRate = class(TQuicLibTestCaseBase)
  strict private
  var
    FEstimator: TDeliveryRateEstimator;
    function Sent(ANumber: UInt64; ATime: TQuicInstant; ABefore: Int64;
      ASize: Int32 = 1200): TSentPacket;
    function Ack(ANow: TQuicInstant; const APackets: array of TSentPacket;
      AMinRtt: TQuicDuration = 0): TQuicRateSample;
    /// <summary>The round-trip times of a connection that has sampled one, the smallest being
    /// AMin.</summary>
    class function Rtt(AMin: TQuicDuration): TQuicRttSnapshot; static;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestAPacketIsStampedWithTheStateWhenItWasSent;
    procedure TestNoRateBeforeTheFirstRttSample;
    procedure TestTheSampleCarriesTheTotals;
    procedure TestReleasedFlightEndsTheApplicationLimitedPhaseWithTheRest;
    procedure TestReleasedFlightNeverExtendsAPhaseOrStartsOne;
    procedure TestTheIntervalRestartsWhenNothingIsInFlight;
    procedure TestAPacketNotInFlightIsNeitherStampedNorCounted;
    procedure TestASteadyAcknowledgmentStreamGivesTheSendRate;
    procedure TestCompressedAcknowledgmentsAreCappedAtTheSendRate;
    procedure TestAnIntervalShorterThanTheMinimumRttGivesNoRate;
    procedure TestAnIntervalOfZeroGivesNoRateAndNoDivision;
    procedure TestTheNewestPacketOfAnAcknowledgmentGivesTheSample;
    procedure TestOfTwoPacketsSentTogetherTheHigherNumberGivesTheSample;
    procedure TestTheFirstPacketOfAnAcknowledgmentAlwaysGivesTheSample;
    procedure TestApplicationLimitedPacketsAreMarkedUntilTheFlightIsDelivered;
    procedure TestApplicationLimitedAgainWhileLimitedMovesTheEnd;
    procedure TestLostPacketsCarryTheStateWhenSentAndNow;
    procedure TestTheSampleCountsTheLossesSinceTheNewestPacketWasSent;
    procedure TestNewlyLostCountsOnlyTheLossesOfOneAcknowledgment;
    procedure TestAnAcknowledgmentOfNothingGivesNoSample;
  end;

  /// <summary>What a spy controller was told, in order.</summary>
  TRateEventKind = (Sent, Acked, Lost, Congestion);

  TRateEvent = record
    Kind: TRateEventKind;
    Now: TQuicInstant;
    /// <summary>Sent: the bytes of the packet; Lost: its size; Congestion: the lost
    /// bytes.</summary>
    Bytes: Int64;
    /// <summary>Sent: the bytes in flight the controller was told of.</summary>
    InFlight: Int64;
    /// <summary>Sent: the packet was sent application limited.</summary>
    IsAppLimited: Boolean;
    Ack: TQuicAckSummary;
    Rate: TQuicRateSample;
    Info: TQuicLostPacketInfo;
    FromEcn: Boolean;
  end;

  TRateLog = class(TObject)
  public
  var
    Events: TList<TRateEvent>;
    Created: Int32;
    /// <summary>What the spies answer to HoldsAppLimited.</summary>
    Hold: Boolean;
    constructor Create;
    destructor Destroy; override;
  end;

  /// <summary>A Cubic controller that records every notification it is given.</summary>
  TRateSpy = class(TInterfacedObject, ICongestionController)
  strict private
  var
    FInner: ICongestionController;
    FLog: TRateLog;
    procedure Note(const AEvent: TRateEvent);
  public
    constructor Create(const AInner: ICongestionController; ALog: TRateLog);
    procedure OnPacketSent(ANow: TQuicInstant; const APacket: TQuicSentPacketInfo);
    procedure OnPacketsAcked(ANow: TQuicInstant; const AAck: TQuicAckSummary;
      const ARtt: TQuicRttSnapshot; const ARate: TQuicRateSample);
    procedure OnPacketLost(ANow: TQuicInstant; const APacket: TQuicLostPacketInfo);
    procedure OnCongestionEvent(ANow: TQuicInstant; ASentTime: TQuicInstant;
      APersistent, AFromEcn: Boolean; ALostBytes: Int64);
    procedure OnMaxUdpPayloadSizeChanged(ASize: Int32);
    function SlowStartThreshold: Int64;
    function CongestionWindow: Int64;
    function PacingRate(const ARtt: TQuicRttSnapshot): UInt64;
    function Clone: ICongestionController;
    function HoldsAppLimited: Boolean;
  end;

  TRateSpyFactory = class(TInterfacedObject, ICongestionControllerFactory)
  strict private
  var
    FLog: TRateLog;
  public
    constructor Create(ALog: TRateLog);
    function CreateController(AMaxUdpPayloadSize: Int32): ICongestionController;
    function RequiresPacing: Boolean;
  end;

  /// <summary>
  /// What a connection tells its congestion controller of what it sends, loses and has
  /// acknowledged, with a spy on the sending side.
  /// </summary>
  TTestQuicRateSampling = class(TQuicLibTestCaseBase)
  strict private
  const
    LinkDelay = TQuicDuration(20000);
  var
    FPair: TSupportQuicPair;
    FLog: TRateLog;
    // the one-way delay, the connection window of both sides when not 0, and whether the
    // server's controller is the one spied on, for Establish
    FDelay: TQuicDuration;
    FWindow: UInt64;
    FSpyServer, FIdle: Boolean;
    procedure Establish(ARateBytesPerSecond: UInt64; AQueueBytes: Int64;
      AHandshake: Boolean = True);
    function Spied: TQuicSide;
    /// <summary>Checks the log from the event AFrom, when ABaseline bytes were in flight: the
    /// bytes in flight at each send, each loss before the congestion event it belongs to, each
    /// sample against its acknowledgment, and that what is left in flight at the end is what
    /// the connection counts.</summary>
    procedure CheckLog(AFrom: Int32; ABaseline: Int64);
    function Count(AKind: TRateEventKind): Int32;
    /// <summary>Checks that the samples of the packets sent after the first delivery from AFrom
    /// on are not marked application limited.</summary>
    procedure CheckSamplesAfterTheFirstDeliveryAreNotMarked(AFrom: Int32);
    /// <summary>Whether a packet was sent at ATime, with AInFlight in flight counting it, among
    /// the events before AEnd; of ABytes bytes unless that is negative.</summary>
    function WasSent(ATime: TQuicInstant; ABytes, AInFlight: Int64; AEnd: Int32): Boolean;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestTheBytesInFlightAtEachSendFollowTheConnection;
    procedure TestEachLossInFlightIsReportedBeforeItsCongestionEvent;
    procedure TestALossFoundByTheTimerIsReportedWithoutAnAcknowledgment;
    procedure TestAFrameThatOnlyDeclaresLossesIsAStepToo;
    procedure TestAPacketThatLeavesWithItsKeysIsNeverALoss;
    procedure TestASparseFlowIsApplicationLimited;
    procedure TestAFlowThatFillsTheBottleneckIsNot;
    procedure TestTheSampleFollowsTheBottleneckRate;
    procedure TestAControllerThatHoldsAppLimitedMarksTheFlow;
    procedure TestAFlowHeldByTheCreditOfThePeerIsNotApplicationLimited;
    procedure TestTheFirstPacketAfterAVersionRestartIsNotApplicationLimited;
    procedure TestTheFlightLeftOnAPathLeftDoesNotKeepThePhaseOpen;
    procedure TestTheFlightOfRejectedZeroRttDoesNotKeepThePhaseOpen;
  end;

  /// <summary>The bottleneck of the link simulator.</summary>
  TTestQuicLinkBottleneck = class(TQuicLibTestCaseBase)
  strict private
  var
    FLink: TSupportQuicLinkSimulator;
    function DeliveryOf(ATowards: TQuicSide; ANow: TQuicInstant; ASize: Int32): TQuicInstant;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestWithoutABottleneckEveryDatagramTakesTheDelay;
    procedure TestDatagramsAreCarriedOneAfterTheOtherAtTheRate;
    procedure TestAnIdleBottleneckStartsAtTheSendTime;
    procedure TestATinyDatagramTakesAtLeastAMicrosecond;
    procedure TestADatagramThatOverfillsTheQueueIsDropped;
    procedure TestTheQueueDrainsWithTime;
    procedure TestTheDirectionsAreIndependent;
  end;

implementation

const
  Mtu = 1200;

{ TTestQuicDeliveryRate }

procedure TTestQuicDeliveryRate.SetUp;
begin
  inherited SetUp;
  FEstimator := TDeliveryRateEstimator.Create;
end;

procedure TTestQuicDeliveryRate.TearDown;
begin
  FreeAndNil(FEstimator);
  inherited TearDown;
end;

function TTestQuicDeliveryRate.Sent(ANumber: UInt64; ATime: TQuicInstant; ABefore: Int64;
  ASize: Int32): TSentPacket;
begin
  Result := Default(TSentPacket);
  Result.Number := ANumber;
  Result.TimeSent := ATime;
  Result.Size := ASize;
  Result.AckEliciting := True;
  Result.InFlight := True;
  FEstimator.OnPacketSent(ABefore, Result);
end;

function TTestQuicDeliveryRate.Ack(ANow: TQuicInstant; const APackets: array of TSentPacket;
  AMinRtt: TQuicDuration): TQuicRateSample;
var
  LI: Int32;
begin
  FEstimator.BeginAck;
  for LI := 0 to High(APackets) do
    FEstimator.OnPacketAcked(ANow, APackets[LI]);
  Result := FEstimator.EndAck(Rtt(AMinRtt));
end;

class function TTestQuicDeliveryRate.Rtt(AMin: TQuicDuration): TQuicRttSnapshot;
begin
  Result := Default(TQuicRttSnapshot);
  Result.Min := AMin;
  Result.HasSample := True;
end;

procedure TTestQuicDeliveryRate.TestAPacketIsStampedWithTheStateWhenItWasSent;
var
  LFirst, LSecond: TSentPacket;
begin
  LFirst := Sent(1, 1000, 0);
  CheckEqualsUInt64(0, LFirst.Delivered, 'nothing delivered yet');
  CheckEqualsUInt64(0, LFirst.LostAtSend, 'nothing lost yet');
  CheckEqualsInt64(1200, LFirst.TxInFlight, 'itself in flight');
  CheckEqualsUInt64(1000, LFirst.FirstSentTime, 'the flight starts with it');
  CheckEqualsUInt64(1000, LFirst.DeliveredTime, 'and the interval');
  CheckFalse(LFirst.IsAppLimited, 'not limited');
  // the flight goes on from the first packet while there is data in flight
  LSecond := Sent(2, 2500, 1200);
  CheckEqualsInt64(2400, LSecond.TxInFlight, 'both in flight');
  CheckEqualsUInt64(1000, LSecond.FirstSentTime, 'the flight started with the first');
  CheckEqualsUInt64(1000, LSecond.DeliveredTime, 'the interval too');
end;

procedure TTestQuicDeliveryRate.TestNoRateBeforeTheFirstRttSample;
var
  LFirst: TSentPacket;
  LSample: TQuicRateSample;
  LNoRtt: TQuicRttSnapshot;
begin
  LFirst := Sent(1, 1000, 0);
  FEstimator.BeginAck;
  FEstimator.OnPacketAcked(31000, LFirst);
  // no round trip has been sampled, so there is nothing to tell a delivery from a burst by
  LNoRtt := Default(TQuicRttSnapshot);
  LSample := FEstimator.EndAck(LNoRtt);
  CheckEqualsUInt64(0, LSample.DeliveryRate, 'no rate');
  CheckEqualsUInt64(30000, LSample.Interval, 'the interval is still reported');
  CheckEqualsUInt64(1200, LSample.Delivered, 'and what was delivered');
  LFirst := Sent(2, 100000, 0);
  LSample := Ack(130000, [LFirst]);
  CheckEqualsUInt64(40000, LSample.DeliveryRate, 'a rate once it has');
end;

procedure TTestQuicDeliveryRate.TestTheSampleCarriesTheTotals;
var
  LFirst, LSecond, LThird: TSentPacket;
  LInfo: TQuicLostPacketInfo;
  LSample: TQuicRateSample;
begin
  LFirst := Sent(1, 1000, 0);
  LSecond := Sent(2, 1500, 1200);
  LSample := Ack(31000, [LFirst]);
  CheckEqualsUInt64(1200, LSample.TotalDelivered, 'delivered');
  CheckEqualsUInt64(0, LSample.TotalLost, 'lost');
  // a frame that only declares a loss has no packet, and still tells the totals
  FEstimator.BeginAck;
  CheckTrue(FEstimator.OnPacketLost(LSecond, LInfo), 'lost');
  LSample := FEstimator.EndAck(Rtt(0));
  CheckEqualsUInt64(1200, LSample.TotalDelivered, 'delivered, as before');
  CheckEqualsUInt64(1200, LSample.TotalLost, 'lost, with it');
  CheckEqualsInt64(1200, LSample.NewlyLost, 'newly lost');
  LThird := Sent(3, 32000, 0);
  LSample := Ack(62000, [LThird]);
  CheckEqualsUInt64(2400, LSample.TotalDelivered, 'delivered, with the third');
  CheckEqualsUInt64(1200, LSample.TotalLost, 'lost, as before');
end;

procedure TTestQuicDeliveryRate.TestReleasedFlightEndsTheApplicationLimitedPhaseWithTheRest;
var
  LThird, LFourth: TSentPacket;
  LSample: TQuicRateSample;
begin
  // 2400 bytes are in flight when the sender runs out of data; they leave without being
  // delivered, so the phase ends with the first delivery from now on
  FEstimator.OnAppLimited(0);
  Sent(1, 1000, 0);
  FEstimator.OnAppLimited(1200);
  Sent(2, 2000, 1200);
  FEstimator.OnFlightReleased(0);
  CheckTrue(FEstimator.IsAppLimited, 'still in the phase');
  LThird := Sent(3, 50000, 0);
  CheckTrue(LThird.IsAppLimited, 'a packet sent in it');
  LSample := Ack(80000, [LThird]);
  CheckTrue(LSample.IsAppLimited, 'its sample');
  CheckFalse(FEstimator.IsAppLimited, 'ended with that delivery, not after the bytes released');
  LFourth := Sent(4, 90000, 0);
  CheckFalse(LFourth.IsAppLimited, 'a packet sent after');
  // with 1200 of the 2400 in flight left, the phase ends once more than that is delivered
  Sent(5, 91000, 1200);
  FEstimator.OnAppLimited(2400);
  FEstimator.OnFlightReleased(1200);
  Ack(120000, [LFourth]);
  CheckTrue(FEstimator.IsAppLimited, '2400 delivered: the end of it');
  LSample := Ack(150000, [Sent(6, 130000, 1200)]);
  CheckFalse(FEstimator.IsAppLimited, '3600 delivered: ended');
end;

procedure TTestQuicDeliveryRate.TestReleasedFlightNeverExtendsAPhaseOrStartsOne;
var
  LFirst, LSecond: TSentPacket;
begin
  FEstimator.OnFlightReleased(5000);
  CheckFalse(FEstimator.IsAppLimited, 'no phase to start');
  FEstimator.OnAppLimited(0);
  FEstimator.OnFlightReleased(5000);
  LFirst := Sent(1, 1000, 0);
  Ack(31000, [LFirst]);
  CheckFalse(FEstimator.IsAppLimited, 'the bytes left do not lengthen it');
  LSecond := Sent(2, 40000, 0);
  CheckFalse(LSecond.IsAppLimited, 'nothing is limited');
end;

procedure TTestQuicDeliveryRate.TestTheIntervalRestartsWhenNothingIsInFlight;
var
  LFirst, LLater: TSentPacket;
begin
  LFirst := Sent(1, 1000, 0);
  Ack(51000, [LFirst]);
  // idle: the next packet starts a flight, and the interval, at its own time
  LLater := Sent(2, 200000, 0);
  CheckEqualsUInt64(1200, LLater.Delivered, 'what was delivered');
  CheckEqualsUInt64(200000, LLater.FirstSentTime, 'a new flight');
  CheckEqualsUInt64(200000, LLater.DeliveredTime, 'a new interval, not the one at 51000');
end;

procedure TTestQuicDeliveryRate.TestAPacketNotInFlightIsNeitherStampedNorCounted;
var
  LPacket: TSentPacket;
  LInfo: TQuicLostPacketInfo;
  LSample: TQuicRateSample;
begin
  FillChar(LPacket, SizeOf(LPacket), $FF);
  LPacket.Number := 4;
  LPacket.TimeSent := 1000;
  LPacket.Size := 80;
  LPacket.InFlight := False;
  FEstimator.OnPacketSent(5000, LPacket);
  CheckEqualsUInt64(0, LPacket.Delivered, 'delivered');
  CheckEqualsUInt64(0, LPacket.LostAtSend, 'lost');
  CheckEqualsUInt64(0, LPacket.DeliveredTime, 'delivered time');
  CheckEqualsUInt64(0, LPacket.FirstSentTime, 'first time');
  CheckEqualsInt64(0, LPacket.TxInFlight, 'in flight');
  CheckFalse(LPacket.IsAppLimited, 'limited');
  CheckFalse(FEstimator.OnPacketLost(LPacket, LInfo), 'not lost');
  CheckEqualsUInt64(0, FEstimator.Lost, 'no loss counted');
  LSample := Ack(9000, [LPacket]);
  CheckEqualsUInt64(0, FEstimator.Delivered, 'no delivery counted');
  CheckEqualsInt64(0, LSample.NewlyAcked, 'nothing newly acknowledged');
end;

procedure TTestQuicDeliveryRate.TestASteadyAcknowledgmentStreamGivesTheSendRate;
const
  RoundTrip = 30000;
  Gap = 1000;
var
  LPackets: array of TSentPacket;
  LNumber: Int32;
  LSample: TQuicRateSample;
  LInFlight: Int64;
begin
  // a packet of 1200 bytes every millisecond, each acknowledged 30 ms after it was sent, and at
  // the same instant the one sent 30 ms before is acknowledged first: 29 packets are in flight
  // at each send. Packet k is sent at k ms, 29 packets before it are not yet acknowledged, and
  // the newest delivered is k - 30, sent at (k - 30) ms: the flight took 30 ms to send and
  // 30 ms to acknowledge, and 30 packets were delivered over it
  SetLength(LPackets, 200);
  LInFlight := 0;
  for LNumber := 0 to 199 do
  begin
    if LNumber >= 30 then
    begin
      LSample := Ack(LNumber * Gap, [LPackets[LNumber - 30]], RoundTrip);
      Dec(LInFlight, 1200);
    end;
    LPackets[LNumber] := Sent(LNumber, LNumber * Gap, LInFlight);
    Inc(LInFlight, 1200);
  end;
  for LNumber := 170 to 199 do
  begin
    LSample := Ack((LNumber + 30) * Gap, [LPackets[LNumber]], RoundTrip);
    CheckEqualsUInt64(RoundTrip, LSample.Interval, 'interval of packet ' + IntToStr(LNumber));
    CheckEqualsUInt64(36000, LSample.Delivered, 'delivered over it');
    CheckEqualsUInt64(UInt64((LNumber - 29) * 1200), LSample.PriorDelivered,
      'delivered when it was sent');
    CheckEqualsUInt64(1200000, LSample.DeliveryRate, 'the rate the packets were sent at');
    CheckEqualsUInt64(RoundTrip, LSample.Rtt, 'round trip');
    CheckEqualsInt64(1200, LSample.NewlyAcked, 'newly acknowledged');
    CheckEqualsInt64(30 * 1200, LSample.TxInFlight, 'in flight when sent');
  end;
end;

procedure TTestQuicDeliveryRate.TestCompressedAcknowledgmentsAreCappedAtTheSendRate;
var
  LFirst, LSecond, LThird: TSentPacket;
  LSample: TQuicRateSample;
begin
  // packet 1 at 50 ms and packet 2 at 60 ms, in flight together
  LFirst := Sent(1, 50000, 0);
  LSecond := Sent(2, 60000, 1200);
  // packet 1 is acknowledged at 100 ms: that is the end of the interval packet 3 starts, which
  // it is sent into at once, with packet 2 still in flight
  Ack(100000, [LFirst]);
  LThird := Sent(3, 100000, 1200);
  CheckEqualsUInt64(50000, LThird.FirstSentTime, 'the flight began with packet 1');
  CheckEqualsUInt64(100000, LThird.DeliveredTime, 'the interval began at the acknowledgment');
  // packets 2 and 3 are acknowledged 100 us later, in one frame: at the acknowledgment rate they
  // are 2400 bytes in 100 us, which is 24 MB/s, but packet 3 was sent 50 ms after the first
  // packet of its flight, and 2400 bytes in 50 ms is 48000 B/s
  LSample := Ack(100100, [LSecond, LThird], 40000);
  CheckEqualsUInt64(50000, LSample.Interval, 'the longer of 100 us and 50 ms');
  CheckEqualsUInt64(2400, LSample.Delivered, 'delivered');
  CheckEqualsUInt64(1200, LSample.PriorDelivered, 'delivered when packet 3 was sent');
  CheckEqualsUInt64(48000, LSample.DeliveryRate, 'capped at the send rate');
end;

procedure TTestQuicDeliveryRate.TestAnIntervalShorterThanTheMinimumRttGivesNoRate;
var
  LFirst: TSentPacket;
  LSample: TQuicRateSample;
begin
  LFirst := Sent(1, 1000, 0);
  // the acknowledgment came 30 ms after the packet; a shorter interval than the round trip is
  // no delivery of a flight
  LSample := Ack(31000, [LFirst], 30001);
  CheckEqualsUInt64(0, LSample.DeliveryRate, 'no rate');
  CheckEqualsUInt64(30000, LSample.Interval, 'the interval is still reported');
  CheckEqualsUInt64(1200, LSample.Delivered, 'and what was delivered');
  // an interval equal to it is a rate
  LFirst := Sent(2, 100000, 0);
  LSample := Ack(130000, [LFirst], 30000);
  CheckEqualsUInt64(40000, LSample.DeliveryRate, '1200 bytes in 30 ms');
end;

procedure TTestQuicDeliveryRate.TestAnIntervalOfZeroGivesNoRateAndNoDivision;
var
  LFirst: TSentPacket;
  LSample: TQuicRateSample;
begin
  LFirst := Sent(1, 1000, 0);
  LSample := Ack(1000, [LFirst]);
  CheckEqualsUInt64(0, LSample.Interval, 'no time');
  CheckEqualsUInt64(0, LSample.DeliveryRate, 'no rate');
  CheckEqualsUInt64(1200, LSample.Delivered, 'delivered');
end;

procedure TTestQuicDeliveryRate.TestTheNewestPacketOfAnAcknowledgmentGivesTheSample;
var
  LPackets: array[0..2] of TSentPacket;
  LAscending, LDescending: TQuicRateSample;
begin
  LPackets[0] := Sent(1, 1000, 0);
  LPackets[1] := Sent(2, 2000, 1200);
  LPackets[2] := Sent(3, 3000, 2400);
  LAscending := Ack(10000, [LPackets[0], LPackets[1], LPackets[2]]);
  CheckEqualsUInt64(7000, LAscending.Rtt, 'the round trip of the newest');
  CheckEqualsInt64(3600, LAscending.TxInFlight, 'in flight when it was sent');
  CheckEqualsInt64(3600, LAscending.NewlyAcked, 'all three');
  // the order does not matter
  FreeAndNil(FEstimator);
  FEstimator := TDeliveryRateEstimator.Create;
  LPackets[0] := Sent(1, 1000, 0);
  LPackets[1] := Sent(2, 2000, 1200);
  LPackets[2] := Sent(3, 3000, 2400);
  LDescending := Ack(10000, [LPackets[2], LPackets[1], LPackets[0]]);
  CheckEqualsUInt64(7000, LDescending.Rtt, 'the same round trip');
  CheckEqualsInt64(3600, LDescending.TxInFlight, 'the same flight');
end;

procedure TTestQuicDeliveryRate.TestOfTwoPacketsSentTogetherTheHigherNumberGivesTheSample;
var
  LLow, LHigh: TSentPacket;
  LSample: TQuicRateSample;
begin
  // two packets of one datagram: sent at the same time, the second with the first in flight
  LLow := Sent(5, 1000, 0);
  LHigh := Sent(6, 1000, 1200);
  LSample := Ack(9000, [LHigh, LLow]);
  CheckEqualsInt64(2400, LSample.TxInFlight, 'the higher number, however they come');
  FreeAndNil(FEstimator);
  FEstimator := TDeliveryRateEstimator.Create;
  LLow := Sent(5, 1000, 0);
  LHigh := Sent(6, 1000, 1200);
  LSample := Ack(9000, [LLow, LHigh]);
  CheckEqualsInt64(2400, LSample.TxInFlight, 'and in the other order');
end;

procedure TTestQuicDeliveryRate.TestTheFirstPacketOfAnAcknowledgmentAlwaysGivesTheSample;
var
  LOlder, LNewer: TSentPacket;
  LSample: TQuicRateSample;
begin
  LOlder := Sent(1, 1000, 0);
  LNewer := Sent(2, 2000, 1200);
  Ack(10000, [LNewer]);
  // the older packet is acknowledged afterwards, sent before the one the last sample came
  // from: it is still the sample of its own acknowledgment
  LSample := Ack(12000, [LOlder]);
  CheckEqualsUInt64(11000, LSample.Rtt, 'the round trip of the older packet');
  CheckEqualsInt64(1200, LSample.TxInFlight, 'its own flight');
end;

procedure TTestQuicDeliveryRate.TestApplicationLimitedPacketsAreMarkedUntilTheFlightIsDelivered;
var
  LFirst, LSecond, LThird, LFourth: TSentPacket;
  LSample: TQuicRateSample;
begin
  CheckFalse(FEstimator.IsAppLimited, 'not at first');
  // the sender ran out of data with nothing in flight: the phase ends once more than 0 bytes,
  // which is 1, have been delivered
  FEstimator.OnAppLimited(0);
  CheckTrue(FEstimator.IsAppLimited, 'limited with nothing in flight');
  LFirst := Sent(1, 1000, 0);
  CheckTrue(LFirst.IsAppLimited, 'a packet sent in the phase');
  LSample := Ack(31000, [LFirst]);
  CheckTrue(LSample.IsAppLimited, 'its sample, though the phase has ended with it');
  CheckFalse(FEstimator.IsAppLimited, 'ended');
  LSecond := Sent(2, 40000, 0);
  CheckFalse(LSecond.IsAppLimited, 'a packet sent after');
  // the sender runs out of data with 2400 bytes in flight and 1200 delivered: the phase ends
  // when more than 3600 have been delivered
  LThird := Sent(3, 41000, 1200);
  FEstimator.OnAppLimited(2400);
  LFourth := Sent(4, 42000, 2400);
  CheckTrue(LFourth.IsAppLimited, 'sent in the phase');
  Ack(70000, [LSecond]);
  CheckTrue(FEstimator.IsAppLimited, '2400 delivered: still in the phase');
  LSample := Ack(71000, [LThird]);
  CheckTrue(FEstimator.IsAppLimited, '3600 delivered: still in the phase, as it is not more');
  CheckFalse(LSample.IsAppLimited, 'a packet sent before the phase');
  LSample := Ack(72000, [LFourth]);
  CheckFalse(FEstimator.IsAppLimited, '4800 delivered: ended');
  CheckTrue(LSample.IsAppLimited, 'the sample of a packet sent in it');
end;

procedure TTestQuicDeliveryRate.TestApplicationLimitedAgainWhileLimitedMovesTheEnd;
var
  LFirst, LSecond, LThird: TSentPacket;
begin
  FEstimator.OnAppLimited(0);
  LFirst := Sent(1, 1000, 0);
  // still limited after 1200 more were sent: the end is where the flight now ends
  FEstimator.OnAppLimited(1200);
  LSecond := Sent(2, 2000, 1200);
  Ack(31000, [LFirst]);
  CheckTrue(FEstimator.IsAppLimited, '1200 delivered of 1200 to deliver');
  LThird := Sent(3, 32000, 1200);
  CheckTrue(LThird.IsAppLimited, 'still limited');
  Ack(32500, [LSecond]);
  CheckFalse(FEstimator.IsAppLimited, '2400 delivered of 1200 to deliver');
end;

procedure TTestQuicDeliveryRate.TestLostPacketsCarryTheStateWhenSentAndNow;
var
  LFirst, LSecond, LLater: TSentPacket;
  LInfo: TQuicLostPacketInfo;
begin
  LFirst := Sent(1, 1000, 0);
  LSecond := Sent(2, 1500, 1200, 800);
  Ack(31000, [LFirst]);
  CheckTrue(FEstimator.OnPacketLost(LSecond, LInfo), 'a packet in flight');
  CheckEquals(800, LInfo.Size, 'size');
  CheckEqualsUInt64(1500, LInfo.TimeSent, 'time sent');
  CheckEqualsInt64(2000, LInfo.TxInFlight, 'in flight when it was sent, itself included');
  CheckEqualsUInt64(0, LInfo.DeliveredAtSend, 'delivered when sent');
  CheckEqualsUInt64(0, LInfo.LostAtSend, 'lost when sent');
  CheckEqualsUInt64(1200, LInfo.TotalDelivered, 'delivered now');
  CheckEqualsUInt64(800, LInfo.TotalLost, 'lost now, itself included');
  CheckFalse(LInfo.IsAppLimited, 'not limited');
  CheckEqualsUInt64(800, FEstimator.Lost, 'the total');
  // sent after that loss, in a phase of the sender running out of data
  FEstimator.OnAppLimited(0);
  LLater := Sent(3, 32000, 0);
  CheckTrue(FEstimator.OnPacketLost(LLater, LInfo), 'another');
  CheckEqualsUInt64(1200, LInfo.DeliveredAtSend, 'delivered when it was sent');
  CheckEqualsUInt64(800, LInfo.LostAtSend, 'what was lost before it was sent');
  CheckEqualsUInt64(2000, LInfo.TotalLost, 'and in all');
  CheckTrue(LInfo.IsAppLimited, 'limited');
end;

procedure TTestQuicDeliveryRate.TestTheSampleCountsTheLossesSinceTheNewestPacketWasSent;
var
  LFirst, LSecond, LThird: TSentPacket;
  LInfo: TQuicLostPacketInfo;
  LSample: TQuicRateSample;
begin
  LFirst := Sent(1, 1000, 0);
  LSecond := Sent(2, 2000, 1200);
  FEstimator.BeginAck;
  FEstimator.OnPacketLost(LFirst, LInfo);
  FEstimator.EndAck(Rtt(0));
  // one loss is behind the packet sent now, one comes after it
  LThird := Sent(3, 3000, 1200);
  FEstimator.OnPacketLost(LSecond, LInfo);
  LSample := Ack(40000, [LThird]);
  CheckEqualsUInt64(1200, LSample.Lost, 'lost since it was sent, not in all');
  CheckEqualsUInt64(2400, FEstimator.Lost, 'in all');
end;

procedure TTestQuicDeliveryRate.TestNewlyLostCountsOnlyTheLossesOfOneAcknowledgment;
var
  LFirst, LSecond: TSentPacket;
  LInfo: TQuicLostPacketInfo;
  LSample: TQuicRateSample;
begin
  LFirst := Sent(1, 1000, 0);
  LSecond := Sent(2, 2000, 1200);
  // a loss found by a timer, outside any acknowledgment
  FEstimator.OnPacketLost(LFirst, LInfo);
  FEstimator.BeginAck;
  FEstimator.OnPacketAcked(40000, LSecond);
  FEstimator.OnPacketLost(Sent(3, 3000, 1200), LInfo);
  LSample := FEstimator.EndAck(Rtt(0));
  CheckEqualsInt64(1200, LSample.NewlyLost, 'the loss of this acknowledgment only');
  LSample := Ack(50000, [Sent(4, 45000, 0)]);
  CheckEqualsInt64(0, LSample.NewlyLost, 'none in the next');
end;

procedure TTestQuicDeliveryRate.TestAnAcknowledgmentOfNothingGivesNoSample;
var
  LFirst, LLost: TSentPacket;
  LInfo: TQuicLostPacketInfo;
  LSample: TQuicRateSample;
begin
  // after an acknowledgment that delivered something, in a phase of being application limited
  // and after a loss, one that delivers nothing leaves nothing of it in its sample
  FEstimator.OnAppLimited(0);
  LLost := Sent(1, 500, 0);
  FEstimator.OnPacketLost(LLost, LInfo);
  LFirst := Sent(2, 1000, 0);
  LSample := Ack(31000, [LFirst]);
  CheckEqualsInt64(1200, LSample.NewlyAcked, 'the first delivers');
  CheckTrue(LSample.IsAppLimited, 'in the phase');
  CheckEqualsUInt64(0, LSample.Lost, 'no loss since it was sent');
  FEstimator.BeginAck;
  LSample := FEstimator.EndAck(Rtt(30000));
  CheckEqualsUInt64(0, LSample.DeliveryRate, 'rate');
  CheckEqualsUInt64(0, LSample.Interval, 'interval');
  CheckEqualsUInt64(0, LSample.Delivered, 'delivered');
  CheckEqualsInt64(0, LSample.NewlyAcked, 'newly acknowledged');
  CheckEqualsInt64(0, LSample.TxInFlight, 'in flight');
  CheckEqualsUInt64(0, LSample.Rtt, 'round trip');
  CheckEqualsUInt64(0, LSample.PriorDelivered, 'delivered when sent');
  CheckFalse(LSample.IsAppLimited, 'application limited');
  CheckEqualsUInt64(0, LSample.Lost, 'lost since it was sent');
  CheckEqualsUInt64(1200, LSample.TotalDelivered, 'the totals are still told');
  CheckEqualsUInt64(1200, LSample.TotalLost, 'lost over the connection');
end;

{ TRateLog }

constructor TRateLog.Create;
begin
  inherited Create;
  Events := TList<TRateEvent>.Create;
end;

destructor TRateLog.Destroy;
begin
  Events.Free;
  inherited Destroy;
end;

{ TRateSpy }

constructor TRateSpy.Create(const AInner: ICongestionController; ALog: TRateLog);
begin
  inherited Create;
  FInner := AInner;
  FLog := ALog;
end;

procedure TRateSpy.Note(const AEvent: TRateEvent);
begin
  FLog.Events.Add(AEvent);
end;

procedure TRateSpy.OnPacketSent(ANow: TQuicInstant; const APacket: TQuicSentPacketInfo);
var
  LEvent: TRateEvent;
begin
  LEvent := Default(TRateEvent);
  LEvent.Kind := TRateEventKind.Sent;
  LEvent.Now := ANow;
  LEvent.Bytes := APacket.Size;
  LEvent.InFlight := APacket.BytesInFlight;
  LEvent.IsAppLimited := APacket.IsAppLimited;
  Note(LEvent);
  FInner.OnPacketSent(ANow, APacket);
end;

function TRateSpy.HoldsAppLimited: Boolean;
begin
  Result := FLog.Hold;
end;

procedure TRateSpy.OnPacketsAcked(ANow: TQuicInstant; const AAck: TQuicAckSummary;
  const ARtt: TQuicRttSnapshot; const ARate: TQuicRateSample);
var
  LEvent: TRateEvent;
begin
  LEvent := Default(TRateEvent);
  LEvent.Kind := TRateEventKind.Acked;
  LEvent.Now := ANow;
  LEvent.Ack := AAck;
  LEvent.Rate := ARate;
  Note(LEvent);
  FInner.OnPacketsAcked(ANow, AAck, ARtt, ARate);
end;

procedure TRateSpy.OnPacketLost(ANow: TQuicInstant; const APacket: TQuicLostPacketInfo);
var
  LEvent: TRateEvent;
begin
  LEvent := Default(TRateEvent);
  LEvent.Kind := TRateEventKind.Lost;
  LEvent.Now := ANow;
  LEvent.Bytes := APacket.Size;
  LEvent.Info := APacket;
  Note(LEvent);
  FInner.OnPacketLost(ANow, APacket);
end;

procedure TRateSpy.OnCongestionEvent(ANow: TQuicInstant; ASentTime: TQuicInstant;
  APersistent, AFromEcn: Boolean; ALostBytes: Int64);
var
  LEvent: TRateEvent;
begin
  LEvent := Default(TRateEvent);
  LEvent.Kind := TRateEventKind.Congestion;
  LEvent.Now := ANow;
  LEvent.Bytes := ALostBytes;
  LEvent.FromEcn := AFromEcn;
  Note(LEvent);
  FInner.OnCongestionEvent(ANow, ASentTime, APersistent, AFromEcn, ALostBytes);
end;

procedure TRateSpy.OnMaxUdpPayloadSizeChanged(ASize: Int32);
begin
  FInner.OnMaxUdpPayloadSizeChanged(ASize);
end;

function TRateSpy.SlowStartThreshold: Int64;
begin
  Result := FInner.SlowStartThreshold;
end;

function TRateSpy.CongestionWindow: Int64;
begin
  Result := FInner.CongestionWindow;
end;

function TRateSpy.PacingRate(const ARtt: TQuicRttSnapshot): UInt64;
begin
  Result := FInner.PacingRate(ARtt);
end;

function TRateSpy.Clone: ICongestionController;
begin
  Result := TRateSpy.Create(FInner.Clone, FLog);
end;

{ TRateSpyFactory }

constructor TRateSpyFactory.Create(ALog: TRateLog);
begin
  inherited Create;
  FLog := ALog;
end;

function TRateSpyFactory.CreateController(AMaxUdpPayloadSize: Int32): ICongestionController;
begin
  Inc(FLog.Created);
  Result := TRateSpy.Create(
    TCubicController.Create(AMaxUdpPayloadSize) as ICongestionController, FLog);
end;

function TRateSpyFactory.RequiresPacing: Boolean;
begin
  Result := False;
end;

{ TTestQuicRateSampling }

procedure TTestQuicRateSampling.SetUp;
begin
  inherited SetUp;
  FDelay := LinkDelay;
  FWindow := 0;
  FSpyServer := False;
  FIdle := True;
end;

procedure TTestQuicRateSampling.TearDown;
begin
  FreeAndNil(FPair);
  FreeAndNil(FLog);
  inherited TearDown;
end;

procedure TTestQuicRateSampling.Establish(ARateBytesPerSecond: UInt64; AQueueBytes: Int64;
  AHandshake: Boolean);
var
  LSetup: TSupportQuicSetup;
begin
  FreeAndNil(FPair);
  FreeAndNil(FLog);
  FLog := TRateLog.Create;
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LSetup.ClientTransport.WithMaxIdleTimeoutMs(600000);
    LSetup.ServerTransport.WithMaxIdleTimeoutMs(600000);
    // the side that sends is the one the controller is spied on
    if FSpyServer then
      LSetup.ServerTransport.WithCongestion(TRateSpyFactory.Create(FLog) as
        ICongestionControllerFactory)
    else
      LSetup.ClientTransport.WithCongestion(TRateSpyFactory.Create(FLog) as
        ICongestionControllerFactory);
    // what the receiver lets the sender send before it raises its limit
    if FWindow > 0 then
    begin
      LSetup.ServerTransport.WithConnectionWindow(FWindow).WithStreamWindow(FWindow);
      LSetup.ClientTransport.WithConnectionWindow(FWindow).WithStreamWindow(FWindow);
    end;
    LSetup.ServerMigration := True;
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Link.Delay := FDelay;
  if ARateBytesPerSecond > 0 then
    FPair.Link.SetBottleneck(TQuicSide.Server, ARateBytesPerSecond, AQueueBytes);
  // without the handshake, the first datagram of the client goes nowhere
  if not AHandshake then
    FPair.Link.Block(TQuicSide.Server, True);
  FPair.Connect;
  if not AHandshake then
  begin
    FPair.Flush;
    Exit;
  end;
  CheckTrue(FPair.Handshake(5000000), 'completes');
  if FIdle then
    FPair.RunFor(1000000);
end;

function TTestQuicRateSampling.Spied: TQuicSide;
begin
  if FSpyServer then
    Result := TQuicSide.Server
  else
    Result := TQuicSide.Client;
end;

function TTestQuicRateSampling.Count(AKind: TRateEventKind): Int32;
var
  LI: Int32;
begin
  Result := 0;
  for LI := 0 to FLog.Events.Count - 1 do
    if FLog.Events[LI].Kind = AKind then
      Inc(Result);
end;

function TTestQuicRateSampling.WasSent(ATime: TQuicInstant; ABytes, AInFlight: Int64;
  AEnd: Int32): Boolean;
var
  LI: Int32;
begin
  for LI := 0 to AEnd - 1 do
    if (FLog.Events[LI].Kind = TRateEventKind.Sent) and (FLog.Events[LI].Now = ATime) and
      ((ABytes < 0) or (FLog.Events[LI].Bytes = ABytes)) and
      (FLog.Events[LI].InFlight = AInFlight) then
      Exit(True);
  Result := False;
end;

procedure TTestQuicRateSampling.CheckSamplesAfterTheFirstDeliveryAreNotMarked(AFrom: Int32);
var
  LI, LFirstAck, LChecked: Int32;
begin
  // the phase of being application limited is over with the first delivery of the new flight,
  // and the packets sent after it are not marked
  LFirstAck := -1;
  for LI := AFrom to FLog.Events.Count - 1 do
    if (FLog.Events[LI].Kind = TRateEventKind.Acked) and
      (FLog.Events[LI].Ack.NewlyAckedBytes > 0) then
    begin
      LFirstAck := LI;
      Break;
    end;
  CheckTrue(LFirstAck >= 0, 'something is acknowledged');
  LChecked := 0;
  for LI := LFirstAck + 1 to FLog.Events.Count - 1 do
    if (FLog.Events[LI].Kind = TRateEventKind.Acked) and
      (FLog.Events[LI].Ack.NewlyAckedBytes > 0) and
      (FLog.Events[LI].Now - FLog.Events[LI].Rate.Rtt >= FLog.Events[LFirstAck].Now) then
    begin
      Inc(LChecked);
      CheckFalse(FLog.Events[LI].Rate.IsAppLimited, 'sample ' + IntToStr(LI));
    end;
  CheckTrue(LChecked > 5, 'samples of packets sent after the first delivery');
end;

procedure TTestQuicRateSampling.CheckLog(AFrom: Int32; ABaseline: Int64);
var
  LI: Int32;
  LEvent: TRateEvent;
  LFlight, LLostRun, LTotalLost, LTotalDelivered, LLossDelivered, LDelivered: Int64;
  LLossNow: TQuicInstant;
begin
  LFlight := ABaseline;
  LLostRun := 0;
  LLossDelivered := -1;
  LLossNow := 0;
  // the totals the estimator keeps are known from the first loss or acknowledgment on
  LTotalLost := -1;
  LTotalDelivered := -1;
  for LI := AFrom to FLog.Events.Count - 1 do
  begin
    LEvent := FLog.Events[LI];
    case LEvent.Kind of
      TRateEventKind.Sent:
      begin
        Inc(LFlight, LEvent.Bytes);
        CheckEqualsInt64(LFlight, LEvent.InFlight, 'the bytes in flight at send ' + IntToStr(LI));
        CheckEqualsInt64(0, LLostRun, 'no loss left unreported when a packet is sent');
      end;
      TRateEventKind.Lost:
      begin
        Dec(LFlight, LEvent.Bytes);
        Inc(LLostRun, LEvent.Bytes);
        if LTotalLost >= 0 then
          CheckEqualsInt64(LTotalLost + LEvent.Bytes, Int64(LEvent.Info.TotalLost),
            'the total lost ' + IntToStr(LI));
        LTotalLost := Int64(LEvent.Info.TotalLost);
        // the acknowledgment that finds the losses is counted before them
        if (LLossDelivered >= 0) and (LLossNow = LEvent.Now) then
          CheckEqualsInt64(LLossDelivered, Int64(LEvent.Info.TotalDelivered),
            'one detection, one total delivered ' + IntToStr(LI));
        if LTotalDelivered >= 0 then
          CheckTrue(Int64(LEvent.Info.TotalDelivered) >= LTotalDelivered,
            'the total delivered never falls ' + IntToStr(LI));
        LLossDelivered := Int64(LEvent.Info.TotalDelivered);
        LLossNow := LEvent.Now;
        // the bytes in flight it was stamped with are what the controller was told when it
        // was sent, itself included
        CheckTrue(WasSent(LEvent.Info.TimeSent, LEvent.Bytes, LEvent.Info.TxInFlight, LI),
          'the state when it was sent ' + IntToStr(LI));
        CheckTrue(LEvent.Info.LostAtSend + UInt64(LEvent.Bytes) <= LEvent.Info.TotalLost,
          'lost before it');
        CheckTrue(LEvent.Info.TimeSent <= LEvent.Now, 'sent before it was lost');
        CheckTrue(LEvent.Info.TotalDelivered >= LEvent.Info.DeliveredAtSend, 'delivered since');
      end;
      TRateEventKind.Congestion:
      begin
        // the losses of one detection come first, and add up to what the event says
        if not LEvent.FromEcn then
          CheckEqualsInt64(LEvent.Bytes, LLostRun, 'the lost bytes of the event');
        LLostRun := 0;
      end;
      TRateEventKind.Acked:
      begin
        Dec(LFlight, LEvent.Ack.NewlyAckedBytes);
        CheckEqualsInt64(0, LLostRun, 'no loss left unreported before an acknowledgment');
        CheckEqualsInt64(LEvent.Ack.NewlyAckedBytes, LEvent.Rate.NewlyAcked, 'newly acknowledged');
        // the bytes in flight once the frame is handled
        CheckEqualsInt64(LFlight, LEvent.Ack.BytesInFlight, 'in flight after the frame ' +
          IntToStr(LI));
        // the totals the sample tells include the frame's, which the losses of the same
        // acknowledgment saw as well
        LDelivered := Int64(LEvent.Rate.TotalDelivered);
        if LTotalDelivered >= 0 then
          CheckEqualsInt64(LTotalDelivered + LEvent.Ack.NewlyAckedBytes, LDelivered,
            'the total delivered ' + IntToStr(LI));
        if (LLossDelivered >= 0) and (LLossNow = LEvent.Now) then
          CheckEqualsInt64(LLossDelivered, LDelivered, 'the total the losses saw');
        LTotalDelivered := LDelivered;
        LLossDelivered := -1;
        if LTotalLost >= 0 then
          CheckEqualsInt64(LTotalLost, Int64(LEvent.Rate.TotalLost),
            'the total lost ' + IntToStr(LI))
        else if LEvent.Rate.NewlyLost = 0 then
          CheckEqualsInt64(0, Int64(LEvent.Rate.TotalLost), 'nothing lost yet');
        // a frame that acknowledged nothing in flight has no packet to sample
        if LEvent.Ack.NewlyAckedBytes > 0 then
        begin
          CheckEqualsInt64(LDelivered,
            Int64(LEvent.Rate.PriorDelivered + LEvent.Rate.Delivered),
            'delivered over the sample ends at the total ' + IntToStr(LI));
          CheckTrue(LEvent.Rate.Delivered >= UInt64(LEvent.Rate.NewlyAcked), 'delivered');
          // the newest packet it acknowledges was sent a round trip ago, with that in flight
          CheckTrue(WasSent(LEvent.Now - LEvent.Rate.Rtt, -1, LEvent.Rate.TxInFlight, LI),
            'the packet of the sample ' + IntToStr(LI));
          CheckTrue(LEvent.Rate.Rtt >= 2 * FDelay, 'a round trip takes the delay both ways');
        end;
        // the losses of this acknowledgment are those its congestion event reported
        if (LI > 0) and (FLog.Events[LI - 1].Kind = TRateEventKind.Congestion) and
          (not FLog.Events[LI - 1].FromEcn) and (FLog.Events[LI - 1].Now = LEvent.Now) then
          CheckEqualsInt64(FLog.Events[LI - 1].Bytes, LEvent.Rate.NewlyLost,
            'the losses of the acknowledgment')
        else
          CheckEqualsInt64(0, LEvent.Rate.NewlyLost, 'no losses of the acknowledgment');
      end;
    end;
  end;
  CheckEqualsInt64(0, LLostRun, 'no loss left unreported at the end');
  CheckEqualsInt64(FPair.Connection(Spied).Info.BytesInFlight, LFlight,
    'what the controller was told is what is in flight');
end;

procedure TTestQuicRateSampling.TestTheBytesInFlightAtEachSendFollowTheConnection;
var
  LFrom: Int32;
  LBaseline: Int64;
begin
  Establish(0, 0);
  LFrom := FLog.Events.Count;
  LBaseline := FPair.Client.Info.BytesInFlight;
  CheckTrue(FPair.Transfer(TQuicSide.Client, TSupportQuicPair.Pattern(300000, 3), 120000000),
    'the data arrives');
  FPair.RunFor(2000000);
  CheckTrue(Count(TRateEventKind.Sent) > 200, 'a packet per datagram');
  CheckEqualsInt64(0, FPair.Client.Info.BytesInFlight, 'nothing is left in flight');
  CheckEquals(0, Count(TRateEventKind.Lost), 'nothing was lost');
  CheckLog(LFrom, LBaseline);
end;

procedure TTestQuicRateSampling.TestEachLossInFlightIsReportedBeforeItsCongestionEvent;
var
  LFrom: Int32;
  LBaseline: Int64;
begin
  Establish(0, 0);
  LFrom := FLog.Events.Count;
  LBaseline := FPair.Client.Info.BytesInFlight;
  FPair.Link.LossPercent := 4;
  CheckTrue(FPair.Transfer(TQuicSide.Client, TSupportQuicPair.Pattern(300000, 5), 600000000),
    'the data arrives');
  FPair.RunFor(5000000);
  CheckTrue(Count(TRateEventKind.Lost) > 3, 'packets were lost');
  CheckTrue(Count(TRateEventKind.Congestion) > 0, 'with congestion events');
  CheckLog(LFrom, LBaseline);
end;

procedure TTestQuicRateSampling.TestALossFoundByTheTimerIsReportedWithoutAnAcknowledgment;
var
  LStreams: IQuicStreams;
  LId: UInt64;
  LData: TBytes;
  LAt, LLostAt: TQuicInstant;
  LI, LFrom: Int32;
  LBaseline: Int64;
begin
  Establish(0, 0);
  LFrom := FLog.Events.Count;
  LBaseline := FPair.Client.Info.BytesInFlight;
  // two packets, the first lost: the one after it is acknowledged, which is fewer than three, so
  // the time threshold finds the loss (RFC 9002 6.1.2)
  FPair.Link.Drop(TQuicSide.Server, FPair.Link.SentCount(TQuicSide.Server));
  LStreams := FPair.Client.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'a stream');
  LData := TSupportQuicPair.Pattern(2000, 7);
  CheckEquals(2000, LStreams.Write(LId, LData, 0, 2000), 'taken');
  LStreams := nil;
  FPair.RunFor(2000000);
  CheckEquals(1, Count(TRateEventKind.Lost), 'one packet was lost');
  LAt := 0;
  LLostAt := 0;
  for LI := LFrom to FLog.Events.Count - 1 do
    case FLog.Events[LI].Kind of
      TRateEventKind.Lost:
        LLostAt := FLog.Events[LI].Now;
      TRateEventKind.Acked:
        if LLostAt = 0 then
          LAt := FLog.Events[LI].Now;
    end;
  CheckTrue(LAt > 0, 'the second packet was acknowledged');
  CheckTrue(LLostAt > LAt, 'the loss was found after that acknowledgment, by the timer');
  CheckLog(LFrom, LBaseline);
end;

procedure TTestQuicRateSampling.TestASparseFlowIsApplicationLimited;
var
  LStreams: IQuicStreams;
  LId: UInt64;
  LData: TBytes;
  LI, LSamples: Int32;
begin
  Establish(0, 0);
  LStreams := FPair.Client.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'a stream');
  LData := TSupportQuicPair.Pattern(200, 1);
  FLog.Events.Clear;
  for LI := 1 to 12 do
  begin
    CheckEquals(200, LStreams.Write(LId, LData, 0, 200), 'taken');
    FPair.RunFor(300000);
  end;
  LStreams := nil;
  LSamples := 0;
  for LI := 0 to FLog.Events.Count - 1 do
    if FLog.Events[LI].Kind = TRateEventKind.Acked then
    begin
      Inc(LSamples);
      CheckTrue(FLog.Events[LI].Rate.IsAppLimited, 'sample ' + IntToStr(LI) + ' is limited');
    end;
  CheckTrue(LSamples >= 12, 'a sample for each write');
end;

procedure TTestQuicRateSampling.TestAFlowThatFillsTheBottleneckIsNot;
var
  LI, LLimited, LSamples: Int32;
begin
  // 10 Mbit/s, a queue of 60 KB, 40 ms round trip
  Establish(1250000, 60000);
  FLog.Events.Clear;
  CheckTrue(FPair.Transfer(TQuicSide.Client, TSupportQuicPair.Pattern(1500000, 9), 600000000),
    'the data arrives');
  LSamples := 0;
  LLimited := 0;
  // the last quarter is the tail of the transfer, where the data runs out
  for LI := 0 to (FLog.Events.Count * 3) div 4 do
    if FLog.Events[LI].Kind = TRateEventKind.Acked then
    begin
      Inc(LSamples);
      if FLog.Events[LI].Rate.IsAppLimited then
        Inc(LLimited);
    end;
  CheckTrue(LSamples > 100, 'samples');
  CheckTrue(LLimited * 20 < LSamples, Format('%d of %d samples are limited', [LLimited, LSamples]));
end;

procedure TTestQuicRateSampling.TestTheSampleFollowsTheBottleneckRate;
const
  Rate = 1250000;
var
  LI, LSamples, LNear: Int32;
  LMax, LRate: UInt64;
begin
  Establish(Rate, 60000);
  FLog.Events.Clear;
  CheckTrue(FPair.Transfer(TQuicSide.Client, TSupportQuicPair.Pattern(1500000, 9), 600000000),
    'the data arrives');
  LMax := 0;
  LSamples := 0;
  LNear := 0;
  // once the queue is not empty the network delivers at the rate of the bottleneck, whatever the
  // sender's window
  for LI := (FLog.Events.Count div 3) to (FLog.Events.Count * 3) div 4 do
    if (FLog.Events[LI].Kind = TRateEventKind.Acked) and
      (not FLog.Events[LI].Rate.IsAppLimited) and (FLog.Events[LI].Rate.DeliveryRate > 0) then
    begin
      LRate := FLog.Events[LI].Rate.DeliveryRate;
      Inc(LSamples);
      if LRate > LMax then
        LMax := LRate;
      if (LRate >= Rate * 8 div 10) and (LRate <= Rate * 12 div 10) then
        Inc(LNear);
    end;
  CheckTrue(LSamples > 50, 'samples');
  CheckTrue(LMax <= Rate * 105 div 100, Format('no sample above the link: %d', [Int64(LMax)]));
  CheckTrue(LMax >= Rate * 95 div 100, Format('the link rate is seen: %d', [Int64(LMax)]));
  CheckTrue(LNear * 10 >= LSamples * 7,
    Format('%d of %d samples near the rate', [LNear, LSamples]));
end;

procedure TTestQuicRateSampling.TestAFrameThatOnlyDeclaresLossesIsAStepToo;
var
  LStreams: IQuicStreams;
  LId: UInt64;
  LFrom, LI, LFound: Int32;
  LBaseline: Int64;
begin
  FDelay := 5000;
  Establish(0, 0);
  LFrom := FLog.Events.Count;
  LBaseline := FPair.Client.Info.BytesInFlight;
  // the data of the client does not arrive; its next packet holds acknowledgments only, so it is
  // not in flight, and the frame that acknowledges it finds the data lost
  FPair.Link.Block(TQuicSide.Server, True);
  LStreams := FPair.Client.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'a stream');
  CheckEquals(5000, LStreams.Write(LId, TSupportQuicPair.Pattern(5000, 1), 0, 5000), 'taken');
  FPair.RunFor(1000);
  FPair.Link.Block(TQuicSide.Server, False);
  LStreams := FPair.Server.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'a stream of the server');
  CheckEquals(2400, LStreams.Write(LId, TSupportQuicPair.Pattern(2400, 2), 0, 2400), 'sent');
  FPair.RunFor(10000);
  CheckEquals(100, LStreams.Write(LId, TSupportQuicPair.Pattern(100, 3), 0, 100), 'more');
  LStreams := nil;
  FPair.RunFor(10000);
  LFound := -1;
  for LI := LFrom to FLog.Events.Count - 1 do
    if (FLog.Events[LI].Kind = TRateEventKind.Acked) and
      (FLog.Events[LI].Ack.NewlyAckedBytes = 0) then
    begin
      LFound := LI;
      Break;
    end;
  CheckTrue(LFound >= 0, 'the controller was told of a frame that acknowledged nothing in flight');
  CheckTrue(FLog.Events[LFound].Rate.NewlyLost > 0, 'it declared packets lost');
  CheckEqualsInt64(0, FLog.Events[LFound].Rate.NewlyAcked, 'nothing delivered');
  CheckEqualsUInt64(0, FLog.Events[LFound].Rate.DeliveryRate, 'and no rate');
  FPair.RunFor(3000000);
  CheckLog(LFrom, LBaseline);
end;

procedure TTestQuicRateSampling.TestAPacketThatLeavesWithItsKeysIsNeverALoss;
var
  LI: Int32;
  LLeft: Int64;
begin
  // the packets in flight of the Initial and Handshake spaces that the keys outlive leave the
  // flight with no acknowledgment and no loss
  Establish(0, 0);
  LLeft := 0;
  for LI := 0 to FLog.Events.Count - 1 do
    case FLog.Events[LI].Kind of
      TRateEventKind.Sent:
        Inc(LLeft, FLog.Events[LI].Bytes);
      TRateEventKind.Acked:
        Dec(LLeft, FLog.Events[LI].Ack.NewlyAckedBytes);
      TRateEventKind.Lost:
        Dec(LLeft, FLog.Events[LI].Bytes);
    end;
  Dec(LLeft, FPair.Connection(Spied).Info.BytesInFlight);
  CheckTrue(LLeft > 0, 'packets in flight were discarded with their keys');
  CheckEquals(0, Count(TRateEventKind.Lost), 'and none is a loss');
  CheckEquals(0, Count(TRateEventKind.Congestion), 'nor a congestion event');
end;

procedure TTestQuicRateSampling.TestAControllerThatHoldsAppLimitedMarksTheFlow;
var
  LFrom, LI, LSent, LUnmarked: Int32;
begin
  Establish(0, 0);
  LFrom := FLog.Events.Count;
  FLog.Hold := True;
  CheckTrue(FPair.Transfer(TQuicSide.Client, TSupportQuicPair.Pattern(200000, 4), 120000000),
    'the data arrives');
  for LI := LFrom to FLog.Events.Count - 1 do
    case FLog.Events[LI].Kind of
      TRateEventKind.Sent:
        CheckTrue(FLog.Events[LI].IsAppLimited, 'packet ' + IntToStr(LI) + ' is marked');
      TRateEventKind.Acked:
        if FLog.Events[LI].Ack.NewlyAckedBytes > 0 then
          CheckTrue(FLog.Events[LI].Rate.IsAppLimited, 'sample ' + IntToStr(LI) + ' is marked');
    end;
  // and the marking stops when the controller lets go
  FLog.Hold := False;
  LFrom := FLog.Events.Count;
  CheckTrue(FPair.Transfer(TQuicSide.Client, TSupportQuicPair.Pattern(200000, 5), 120000000),
    'more data arrives');
  LSent := 0;
  LUnmarked := 0;
  for LI := LFrom to FLog.Events.Count - 1 do
    if FLog.Events[LI].Kind = TRateEventKind.Sent then
    begin
      Inc(LSent);
      if not FLog.Events[LI].IsAppLimited then
        Inc(LUnmarked);
    end;
  CheckTrue(LSent > 100, 'packets');
  CheckTrue(LUnmarked > 10, Format('%d of %d packets unmarked', [LUnmarked, LSent]));
end;

procedure TTestQuicRateSampling.TestAFlowHeldByTheCreditOfThePeerIsNotApplicationLimited;
var
  LI, LSamples, LLimited, LHeld: Int32;
begin
  // the peer lets 24000 bytes through at a time, which is about two round trips of the link at
  // its rate: the sender waits for credit for a good part of the time
  FWindow := 24000;
  Establish(1250000, 60000);
  FLog.Events.Clear;
  CheckTrue(FPair.Transfer(TQuicSide.Client, TSupportQuicPair.Pattern(400000, 6), 600000000),
    'the data arrives');
  LSamples := 0;
  LLimited := 0;
  LHeld := 0;
  for LI := 0 to FLog.Events.Count - 1 do
    if (FLog.Events[LI].Kind = TRateEventKind.Acked) and
      (FLog.Events[LI].Ack.NewlyAckedBytes > 0) then
    begin
      Inc(LSamples);
      if FLog.Events[LI].Rate.IsAppLimited then
        Inc(LLimited);
      // the window was not filled, as RFC 9002 7.8 has it, for lack of credit
      if FLog.Events[LI].Ack.AppLimited then
        Inc(LHeld);
    end;
  CheckTrue(LSamples > 100, 'samples');
  CheckTrue(LHeld * 5 > LSamples, Format('%d of %d acknowledgments find the window unused',
    [LHeld, LSamples]));
  // the rate samples are those of a network, not of an application with nothing to say, apart
  // from the tail of the transfer
  CheckTrue(LLimited * 10 < LSamples, Format('%d of %d samples are limited', [LLimited, LSamples]));
end;

procedure TTestQuicRateSampling.TestTheFirstPacketAfterAVersionRestartIsNotApplicationLimited;
var
  LFirst, LVn: TBytes;
  LWriter: TQuicWriter;
  LScid, LDcid: TBytes;
  LFrom, LI: Int32;
  LFound: Boolean;
begin
  // the client sends its first Initial, which goes nowhere, and has nothing more to send: its
  // phase of being application limited is not carried over to the new attempt
  Establish(0, 0, False);
  CheckTrue(FPair.SentCount > 0, 'the first datagram');
  LFirst := FPair.Sent(0).Data;
  LDcid := CopySpan(LFirst, 6, LFirst[5]);
  LScid := CopySpan(LFirst, 7 + LFirst[5], LFirst[6 + LFirst[5]]);
  LVn := nil;
  SetLength(LVn, 200);
  LWriter := TQuicWriter.Create(LVn, 0, 200);
  CheckTrue(TQuicVersionNegotiationPacket.TryWrite(LWriter, 0, LScid, LDcid,
    TArray<UInt32>.Create(TQuicVersions.V2)), 'the packet');
  SetLength(LVn, LWriter.Position);
  FPair.Link.Block(TQuicSide.Server, False);
  LFrom := FLog.Events.Count;
  FPair.Deliver(TQuicSide.Client, LVn);
  CheckEquals(2, FLog.Created, 'a new attempt, a new controller');
  FPair.Flush;
  // the Initial of the new attempt is the first packet the new controller is told of
  LFound := False;
  for LI := LFrom to FLog.Events.Count - 1 do
    if FLog.Events[LI].Kind = TRateEventKind.Sent then
    begin
      LFound := True;
      CheckFalse(FLog.Events[LI].IsAppLimited, 'the first packet of the new attempt');
      Break;
    end;
  CheckTrue(LFound, 'a packet of the new attempt');
end;

procedure TTestQuicRateSampling.TestTheFlightLeftOnAPathLeftDoesNotKeepThePhaseOpen;
var
  LStreams: IQuicStreams;
  LId: UInt64;
  LAddress: TQuicAddress;
  LSteps, LFrom: Int32;
begin
  FSpyServer := True;
  Establish(0, 0);
  // 6000 bytes go out, which is all the server has: it is application limited until they are
  // delivered. More data follows at once
  LStreams := FPair.Server.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'a stream');
  CheckEquals(6000, LStreams.Write(LId, TSupportQuicPair.Pattern(6000, 1), 0, 6000), 'taken');
  FPair.RunFor(500);
  CheckEquals(300000, LStreams.Write(LId, TSupportQuicPair.Pattern(300000, 2), 0, 300000), 'more');
  LStreams := nil;
  // the client moves before anything is acknowledged, and speaks from the new address
  LAddress := FPair.ClientAddress;
  LAddress.Octets[3] := LAddress.Octets[3] + 7;
  FPair.RebindClient(LAddress);
  LStreams := FPair.Client.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'a stream of the client');
  CheckEquals(100, LStreams.Write(LId, TSupportQuicPair.Pattern(100, 3), 0, 100), 'taken');
  LStreams := nil;
  LSteps := 0;
  while (not FPair.Saw(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated)) and
    (LSteps < 2000) and FPair.Step do
    Inc(LSteps);
  CheckTrue(FPair.Saw(TQuicSide.Server, TQuicConnectionEventKind.PeerMigrated), 'the server moved');
  CheckEquals(2, FLog.Created, 'a controller for the new path');
  LFrom := FLog.Events.Count;
  FPair.RunFor(3000000);
  // what was in flight on the old path left it undelivered; the phase is over with the first
  // delivery on the new one, and the packets sent after it are not marked
  CheckSamplesAfterTheFirstDeliveryAreNotMarked(LFrom);
end;

procedure TTestQuicRateSampling.TestTheFlightOfRejectedZeroRttDoesNotKeepThePhaseOpen;
var
  LSetup: TSupportQuicSetup;
  LStreams: IQuicStreams;
  LDatagram: TSupportQuicDatagram;
  LId: UInt64;
  LWhen: TQuicInstant;
  LSteps, LFrom: Int32;
begin
  LSetup := TSupportQuicSetup.CreateMock;
  try
    LSetup.EarlyData := True;
    LSetup.MockServer.Options.IssueTickets := True;
    LSetup.MockClient.Options.OfferEarlyData := True;
    // a first connection, whose ticket the client keeps
    FPair := LSetup.NewPair;
    try
      FPair.Connect;
      CheckTrue(FPair.Handshake(5000000), 'the first connection');
      FPair.RunFor(500000);
    finally
      FreeAndNil(FPair);
    end;
    // the second takes no early data
    LSetup.MockServer.Options.RejectEarlyData := True;
    FLog := TRateLog.Create;
    LSetup.ClientTransport.WithCongestion(TRateSpyFactory.Create(FLog) as
      ICongestionControllerFactory);
    FPair := LSetup.NewPair;
  finally
    LSetup.Free;
  end;
  FPair.Link.Delay := FDelay;
  // the rate of the link spreads the acknowledgments of a flight
  FPair.Link.SetBottleneck(TQuicSide.Server, 600000, 0);
  FPair.Connect;
  // 10000 bytes of 0-RTT go out with the first flight, and the client has nothing more to send:
  // it is application limited until they are delivered
  LStreams := FPair.Client.Streams;
  CheckTrue(LStreams.TryOpen(TQuicStreamDirection.Unidirectional, LId), 'a stream');
  CheckEquals(10000, LStreams.Write(LId, TSupportQuicPair.Pattern(10000, 1), 0, 10000), 'taken');
  LStreams := nil;
  FPair.Flush;
  // the datagrams are handed over one by one, and the application writes as soon as the one
  // that rejects the early data is in, before anything is built
  LSteps := 0;
  while not FPair.Saw(TQuicSide.Client, TQuicConnectionEventKind.EarlyDataRejected) do
  begin
    Inc(LSteps);
    CheckTrue(LSteps < 200, 'the early data is rejected');
    CheckTrue(FPair.Link.TryNextDelivery(LWhen), 'something is on its way');
    FPair.Clock.AdvanceTo(LWhen);
    while (not FPair.Saw(TQuicSide.Client, TQuicConnectionEventKind.EarlyDataRejected)) and
      FPair.Link.TryDeliver(FPair.Clock.Now, LDatagram) do
      FPair.Deliver(LDatagram.Towards, LDatagram.Data);
    if not FPair.Saw(TQuicSide.Client, TQuicConnectionEventKind.EarlyDataRejected) then
      FPair.Flush;
  end;
  LFrom := FLog.Events.Count;
  CheckTrue(FPair.Transfer(TQuicSide.Client, TSupportQuicPair.Pattern(300000, 4), 600000000),
    'the data arrives');
  CheckSamplesAfterTheFirstDeliveryAreNotMarked(LFrom);
end;

{ TTestQuicLinkBottleneck }

procedure TTestQuicLinkBottleneck.SetUp;
begin
  inherited SetUp;
  FLink := TSupportQuicLinkSimulator.Create(1);
  FLink.Delay := 10000;
end;

procedure TTestQuicLinkBottleneck.TearDown;
begin
  FreeAndNil(FLink);
  inherited TearDown;
end;

function TTestQuicLinkBottleneck.DeliveryOf(ATowards: TQuicSide; ANow: TQuicInstant;
  ASize: Int32): TQuicInstant;
var
  LDatagram: TSupportQuicDatagram;
begin
  // each call takes the datagram out again, so that only the one just sent is queued
  FLink.Send(ATowards, ANow, TSupportQuicPair.Pattern(ASize, 1));
  if FLink.TryDeliver(High(TQuicInstant), LDatagram) then
    Result := LDatagram.DeliverAt
  else
    Result := High(TQuicInstant);
end;

procedure TTestQuicLinkBottleneck.TestWithoutABottleneckEveryDatagramTakesTheDelay;
begin
  CheckEqualsUInt64(1010000, DeliveryOf(TQuicSide.Server, 1000000, 1200), 'first');
  CheckEqualsUInt64(1010000, DeliveryOf(TQuicSide.Server, 1000000, 1200), 'second, together');
end;

procedure TTestQuicLinkBottleneck.TestDatagramsAreCarriedOneAfterTheOtherAtTheRate;
begin
  // 1200 bytes at 1.2 MB/s take 1 ms
  FLink.SetBottleneck(TQuicSide.Server, 1200000, 0);
  CheckEqualsUInt64(1011000, DeliveryOf(TQuicSide.Server, 1000000, 1200), 'first');
  CheckEqualsUInt64(1012000, DeliveryOf(TQuicSide.Server, 1000000, 1200), 'second behind it');
  CheckEqualsUInt64(1013000, DeliveryOf(TQuicSide.Server, 1000000, 1200), 'third behind them');
  // 600 bytes take half a millisecond
  CheckEqualsUInt64(1013500, DeliveryOf(TQuicSide.Server, 1000000, 600), 'a short one');
end;

procedure TTestQuicLinkBottleneck.TestAnIdleBottleneckStartsAtTheSendTime;
begin
  FLink.SetBottleneck(TQuicSide.Server, 1200000, 0);
  CheckEqualsUInt64(1011000, DeliveryOf(TQuicSide.Server, 1000000, 1200), 'first');
  CheckEqualsUInt64(1511000, DeliveryOf(TQuicSide.Server, 1500000, 1200), 'after an idle time');
end;

procedure TTestQuicLinkBottleneck.TestATinyDatagramTakesAtLeastAMicrosecond;
begin
  // one byte at 1.2 MB/s is less than a microsecond, and the time is in whole microseconds
  FLink.SetBottleneck(TQuicSide.Server, 1200000, 0);
  CheckEqualsUInt64(1010001, DeliveryOf(TQuicSide.Server, 1000000, 1), 'first');
  CheckEqualsUInt64(1010002, DeliveryOf(TQuicSide.Server, 1000000, 1), 'second behind it');
end;

procedure TTestQuicLinkBottleneck.TestADatagramThatOverfillsTheQueueIsDropped;
var
  LI: Int32;
begin
  // a queue of 3000 bytes: with 1200 bytes ahead, another 1200 fits, a third does not
  FLink.SetBottleneck(TQuicSide.Server, 1200000, 3000);
  for LI := 1 to 2 do
    CheckTrue(DeliveryOf(TQuicSide.Server, 1000000, 1200) < High(TQuicInstant), 'fits');
  CheckEqualsUInt64(High(TQuicInstant), DeliveryOf(TQuicSide.Server, 1000000, 1200), 'dropped');
  CheckEquals(1, FLink.QueueDropCount(TQuicSide.Server), 'counted');
  CheckEquals(0, FLink.LostCount, 'not a loss of the link');
  // a shorter one fits in what is left
  CheckTrue(DeliveryOf(TQuicSide.Server, 1000000, 600) < High(TQuicInstant), 'a short one fits');
end;

procedure TTestQuicLinkBottleneck.TestTheQueueDrainsWithTime;
begin
  FLink.SetBottleneck(TQuicSide.Server, 1200000, 2400);
  CheckTrue(DeliveryOf(TQuicSide.Server, 1000000, 1200) < High(TQuicInstant), 'first');
  CheckTrue(DeliveryOf(TQuicSide.Server, 1000000, 1200) < High(TQuicInstant), 'second');
  CheckEqualsUInt64(High(TQuicInstant), DeliveryOf(TQuicSide.Server, 1000000, 1200), 'full');
  // 1 ms later the first is gone
  CheckTrue(DeliveryOf(TQuicSide.Server, 1001000, 1200) < High(TQuicInstant), 'room again');
end;

procedure TTestQuicLinkBottleneck.TestTheDirectionsAreIndependent;
begin
  FLink.SetBottleneck(TQuicSide.Server, 1200000, 0);
  CheckEqualsUInt64(1011000, DeliveryOf(TQuicSide.Server, 1000000, 1200), 'towards the server');
  CheckEqualsUInt64(1010000, DeliveryOf(TQuicSide.Client, 1000000, 1200), 'towards the client');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicDeliveryRate);
  RegisterTest(TTestQuicRateSampling);
  RegisterTest(TTestQuicLinkBottleneck);
{$ELSE}
  RegisterTest(TTestQuicDeliveryRate.Suite);
  RegisterTest(TTestQuicRateSampling.Suite);
  RegisterTest(TTestQuicLinkBottleneck.Suite);
{$ENDIF FPC}

end.
