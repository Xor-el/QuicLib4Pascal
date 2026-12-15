{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpRecoveryTypes;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicCongestionTypes;

type
  /// <summary>The ECN counts of one packet number space, as an ACK frame reports them or a
  /// receiver keeps them (RFC 9000 19.3.2). Pass by const or var.</summary>
  TQuicEcnCounts = record
    Ect0, Ect1, Ce: UInt64;
  end;

  /// <summary>The verdict on one ACK frame.</summary>
  TAckOutcome = record
    Ack: TQuicAckSummary;
    RttSampled: Boolean;
    PersistentCongestion: Boolean;
    /// <summary>The frame raised the largest number acknowledged of its space.</summary>
    LargestIncreased: Boolean;
    /// <summary>The packets it newly acknowledged that were sent marked.</summary>
    NewlyAckedMarked: UInt64;
    /// <summary>The largest mark among them, 0 when none.</summary>
    LargestNewMark: UInt64;
    /// <summary>When the largest packet it newly acknowledged was sent, and whether that was on
    /// the path in use; not set when none was.</summary>
    LargestSentAt: TQuicInstant;
    LargestOnPath: Boolean;
    /// <summary>0, or the transport error that closes the connection; the other fields are then
    /// empty and nothing has changed.</summary>
    Error: UInt64;
  end;

  /// <summary>The verdict of the loss detection timer.</summary>
  TLossOutcome = record
    /// <summary>The space of the packets declared lost, or the one to probe.</summary>
    ProbeSpace: TQuicPacketSpace;
    /// <summary>Ack-eliciting datagrams to send; 0 when no probe timeout fired (RFC 9002
    /// 6.2.4).</summary>
    ProbeCount: Int32;
  end;

  /// <summary>The window sizes of RFC 9002 7.2, shared by congestion control and
  /// pacing.</summary>
  TCongestionLimits = class sealed(TObject)
  public const
    /// <summary>The smallest datagram size a path may have (RFC 9000 14).</summary>
    MinUdpPayloadSize = 1200;
    MaxUdpPayloadSize = 65527;
    /// <summary>A congestion window in bytes far beyond any path; keeps the integer arithmetic
    /// of the controllers from overflowing.</summary>
    MaxWindow = Int64(1) shl 30;
  public
    class function InitialWindow(ADatagramSize: Int32): Int64; static;
    class function MinimumWindow(ADatagramSize: Int32): Int64; static;
    /// <summary>Raises EQuicArgumentException outside MinUdpPayloadSize to
    /// MaxUdpPayloadSize.</summary>
    class procedure CheckDatagramSize(ADatagramSize: Int32); static;
  end;

implementation

resourcestring
  SDatagramSizeOutOfRange = 'the datagram size must be %d to %d bytes';

{ TCongestionLimits }

class function TCongestionLimits.InitialWindow(ADatagramSize: Int32): Int64;
var
  LCap: Int64;
begin
  LCap := 2 * Int64(ADatagramSize);
  if LCap < 14720 then
    LCap := 14720;
  Result := 10 * Int64(ADatagramSize);
  if Result > LCap then
    Result := LCap;
end;

class function TCongestionLimits.MinimumWindow(ADatagramSize: Int32): Int64;
begin
  Result := 2 * Int64(ADatagramSize);
end;

class procedure TCongestionLimits.CheckDatagramSize(ADatagramSize: Int32);
begin
  if (ADatagramSize < MinUdpPayloadSize) or (ADatagramSize > MaxUdpPayloadSize) then
    raise EQuicArgumentException.CreateResFmt(@SDatagramSizeOutOfRange,
      [MinUdpPayloadSize, MaxUdpPayloadSize]);
end;

end.
