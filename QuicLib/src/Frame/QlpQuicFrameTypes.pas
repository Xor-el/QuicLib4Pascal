{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicFrameTypes;

{$I ..\Include\QuicLib.inc}

interface

type
  /// <summary>Frame type values and the fixed limits of frame fields: RFC 9000 19 and RFC 9221
  /// 4. An open registry: constants, not an enum.</summary>
  TQuicFrameTypes = class sealed(TObject)
  public const
    /// <summary>The data of PATH_CHALLENGE and PATH_RESPONSE.</summary>
    PathDataLength = 8;
    /// <summary>The largest cumulative number of streams (RFC 9000 4.6).</summary>
    MaxStreamCount = UInt64(1) shl 60;
    Padding = UInt64($00);
    Ping = UInt64($01);
    Ack = UInt64($02);
    AckEcn = UInt64($03);
    ResetStream = UInt64($04);
    StopSending = UInt64($05);
    Crypto = UInt64($06);
    NewToken = UInt64($07);
    // $08 to $0F: the base plus the StreamXxxBit flags (RFC 9000 19.8)
    Stream = UInt64($08);
    StreamLast = UInt64($0F);
    StreamFinBit = UInt64($01);
    StreamLengthBit = UInt64($02);
    StreamOffsetBit = UInt64($04);
    MaxData = UInt64($10);
    MaxStreamData = UInt64($11);
    MaxStreamsBidi = UInt64($12);
    MaxStreamsUni = UInt64($13);
    DataBlocked = UInt64($14);
    StreamDataBlocked = UInt64($15);
    StreamsBlockedBidi = UInt64($16);
    StreamsBlockedUni = UInt64($17);
    NewConnectionId = UInt64($18);
    RetireConnectionId = UInt64($19);
    PathChallenge = UInt64($1A);
    PathResponse = UInt64($1B);
    ConnectionClose = UInt64($1C);
    ApplicationClose = UInt64($1D);
    HandshakeDone = UInt64($1E);
    Datagram = UInt64($30);
    DatagramWithLength = UInt64($31);
  end;

implementation

end.
