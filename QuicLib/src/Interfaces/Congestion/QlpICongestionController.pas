{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpICongestionController;

{$I ..\..\Include\QuicLib.inc}

interface

uses
  QlpQuicCongestionTypes,
  QlpQuicCommonTypes,
  QlpRecoveryTypes;

type
  /// <summary>
  /// The congestion control policy of one path. Loss detection stays outside: the policy is told
  /// what happened and answers with a window and a rate. Single-threaded.
  /// </summary>
  ICongestionController = interface(IInterface)
    ['{D814FA36-34D3-4BAC-A9E8-ED3DC2F45D85}']
    /// <summary>A packet in flight was sent. Packets that leave the flight with no
    /// acknowledgment or loss, as at a change of path or the discard of keys, are not
    /// reported.</summary>
    procedure OnPacketSent(ANow: TQuicInstant; const APacket: TQuicSentPacketInfo);
    /// <summary>
    /// An ACK frame that newly acknowledged packets in flight or declared some lost, after the
    /// OnPacketLost and OnCongestionEvent calls for those losses. The packets acknowledged
    /// count as sent during recovery unless the latest sent was sent after it began.
    /// AAck.NewlyAckedBytes is 0 for a frame that only declares losses, and then
    /// AAck.LargestAckedSentAt is 0 too. ARate is the delivery
    /// rate sample of the frame (draft-ietf-ccwg-bbr 4.1); with no packet newly acknowledged
    /// it has no rate and tells only the totals.
    /// </summary>
    procedure OnPacketsAcked(ANow: TQuicInstant; const AAck: TQuicAckSummary;
      const ARtt: TQuicRttSnapshot; const ARate: TQuicRateSample);
    /// <summary>One packet in flight declared lost, in ascending packet number order within a
    /// space. It comes before OnCongestionEvent for the losses as a whole and, when an
    /// acknowledgment declared it, before OnPacketsAcked. A packet that leaves the flight with
    /// no loss declared, as at the discard of keys, is not reported.</summary>
    procedure OnPacketLost(ANow: TQuicInstant; const APacket: TQuicLostPacketInfo);
    /// <summary>Loss, or a rise of the congestion experienced count when AFromEcn. ASentTime is
    /// when the latest sent of the affected packets left; APersistent reports persistent
    /// congestion (RFC 9002 7.6).</summary>
    procedure OnCongestionEvent(ANow: TQuicInstant; ASentTime: TQuicInstant;
      APersistent, AFromEcn: Boolean; ALostBytes: Int64);
    procedure OnMaxUdpPayloadSizeChanged(ASize: Int32);
    /// <summary>The bytes that may be in flight.</summary>
    function CongestionWindow: Int64;
    /// <summary>The slow start threshold; High(Int64) while there is none.</summary>
    function SlowStartThreshold: Int64;
    /// <summary>Bytes per second to pace at; 0 to derive the rate from the window and the
    /// round-trip time (RFC 9002 7.7).</summary>
    function PacingRate(const ARtt: TQuicRttSnapshot): UInt64;
    /// <summary>A copy with the same state, for a path change that keeps it (RFC 9000
    /// 9.4).</summary>
    function Clone: ICongestionController;
    /// <summary>Whether the controller keeps the connection marked application limited, so that
    /// the rate samples of the packets sent meanwhile are flagged: BBR does in ProbeRTT, whose
    /// low rate samples are to be ignored (draft-ietf-ccwg-bbr 5.3.4.3). Asked at each send
    /// pass.</summary>
    function HoldsAppLimited: Boolean;
  end;

  /// <summary>Gives each new connection its controller. Thread-safe: a configuration is shared,
  /// and the I/O thread of each client calls it.</summary>
  ICongestionControllerFactory = interface(IInterface)
    ['{5E23EF14-EBA4-4DA6-85B8-842CE914499A}']
    function CreateController(AMaxUdpPayloadSize: Int32): ICongestionController;
    /// <summary>Whether the controllers work only at the rate they ask for: a configuration
    /// that turns pacing off is refused with them.</summary>
    function RequiresPacing: Boolean;
  end;

implementation

end.
