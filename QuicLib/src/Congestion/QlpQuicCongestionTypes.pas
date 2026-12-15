{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicCongestionTypes;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicCommonTypes;

type
  /// <summary>The round-trip time estimate (RFC 9002 5) and the peer's max_ack_delay. Pass by
  /// const or var.</summary>
  TQuicRttSnapshot = record
    Latest, Smoothed, Variance, Min: TQuicDuration;
    MaxAckDelay: TQuicDuration;
    /// <summary>Whether a round-trip time has been sampled. Until then Latest and Min are 0,
    /// and Smoothed and Variance hold the initial estimate (RFC 9002 6.2.2).</summary>
    HasSample: Boolean;
  end;

  /// <summary>What a congestion controller learns from one ACK frame. Pass by const or
  /// var.</summary>
  TQuicAckSummary = record
    /// <summary>The largest packet number newly acknowledged.</summary>
    LargestAcked: UInt64;
    /// <summary>The bytes in flight the frame newly acknowledged.</summary>
    NewlyAckedBytes: Int64;
    /// <summary>When the latest sent of those bytes left; 0 when there are none.</summary>
    LargestAckedSentAt: TQuicInstant;
    /// <summary>Set by the caller: the window was not filled for lack of data or credit (RFC
    /// 9002 7.8).</summary>
    AppLimited: Boolean;
    /// <summary>Set by the caller: the bytes in flight once the frame is handled, what it
    /// acknowledged and what it declared lost having left them.</summary>
    BytesInFlight: Int64;
  end;

  /// <summary>What a congestion controller learns of a packet in flight just sent. Pass by
  /// const or var.</summary>
  TQuicSentPacketInfo = record
    /// <summary>The bytes of the packet.</summary>
    Size: Int32;
    /// <summary>The bytes in flight, the packet included.</summary>
    BytesInFlight: Int64;
    /// <summary>It was sent in an application limited phase: the sender had run out of data, or
    /// the controller held the mark (draft-ietf-ccwg-bbr 4.1.2.4, 5.3.4.3). With nothing else
    /// in flight, the connection is restarting from idle (5.4.1).</summary>
    IsAppLimited: Boolean;
  end;

  /// <summary>
  /// What delivery rate sampling learned from one ACK frame (draft-ietf-ccwg-bbr 4.1): the rate
  /// the network delivered the newest of the newly acknowledged packets at, and the state of
  /// the connection when that packet was sent. Bytes are those of packets in flight. Pass by
  /// const or var.
  /// </summary>
  TQuicRateSample = record
    /// <summary>Bytes per second; 0 when the frame gave no reliable sample.</summary>
    DeliveryRate: UInt64;
    /// <summary>The longer of the time the flight was sent over and the time it was
    /// acknowledged over.</summary>
    Interval: TQuicDuration;
    /// <summary>The bytes delivered over Interval.</summary>
    Delivered: UInt64;
    /// <summary>The bytes delivered over the connection's life when the newest newly
    /// acknowledged packet was sent.</summary>
    PriorDelivered: UInt64;
    /// <summary>The newest newly acknowledged packet was sent while the sender had run out of
    /// data to send.</summary>
    IsAppLimited: Boolean;
    /// <summary>The time from the sending of the newest newly acknowledged packet to the
    /// arrival of the frame, without the peer's acknowledgment delay taken off.</summary>
    Rtt: TQuicDuration;
    /// <summary>The bytes the frame newly acknowledged.</summary>
    NewlyAcked: Int64;
    /// <summary>The bytes declared lost while the frame was handled.</summary>
    NewlyLost: Int64;
    /// <summary>The bytes in flight when the newest newly acknowledged packet was sent,
    /// itself included.</summary>
    TxInFlight: Int64;
    /// <summary>The bytes declared lost between the sending of the newest newly acknowledged
    /// packet and now.</summary>
    Lost: UInt64;
    /// <summary>The bytes delivered over the connection's life, those of the frame included
    /// (draft-ietf-ccwg-bbr 2.2).</summary>
    TotalDelivered: UInt64;
    /// <summary>The bytes declared lost over the connection's life, those of the frame
    /// included.</summary>
    TotalLost: UInt64;
  end;

  /// <summary>One packet in flight declared lost, with the state of the connection when it
  /// was sent (draft-ietf-ccwg-bbr 5.5.10.2). Pass by const or var.</summary>
  TQuicLostPacketInfo = record
    /// <summary>The bytes of the packet.</summary>
    Size: Int32;
    /// <summary>When it was sent.</summary>
    TimeSent: TQuicInstant;
    /// <summary>The bytes in flight when it was sent, itself included.</summary>
    TxInFlight: Int64;
    /// <summary>The bytes delivered over the connection's life when it was sent.</summary>
    DeliveredAtSend: UInt64;
    /// <summary>The bytes declared lost over the connection's life when it was sent.</summary>
    LostAtSend: UInt64;
    /// <summary>It was sent while the sender had run out of data to send.</summary>
    IsAppLimited: Boolean;
    /// <summary>The bytes delivered over the connection's life so far.</summary>
    TotalDelivered: UInt64;
    /// <summary>The bytes declared lost over the connection's life so far, this packet
    /// included.</summary>
    TotalLost: UInt64;
  end;

implementation

end.
