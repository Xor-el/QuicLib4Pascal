{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpIQuicStreams;

{$I ..\..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicConnectionTypes;

type
  /// <summary>
  /// The streams of a connection (RFC 9000 2 to 4), by stream ID. A call on a stream ID this
  /// side has not opened or been given, or on a direction the stream does not have, raises
  /// EQuicInvalidOperationException, and a bad argument EQuicArgumentException, before anything
  /// changes. A call on a stream that is done does nothing. Once the connection closes (the
  /// peer's close, Close, the idle timeout or a stateless reset) nothing new is accepted or
  /// sent: TryOpen is False, Write is 0 and the calls that send do nothing, while data and ends
  /// already received stay readable, TryAccept still gives the streams the peer opened before,
  /// and their events come before ConnectionLost. No StreamWritable or StreamsAvailable follows
  /// the close. A client that attempts 0-RTT opens streams and writes before the handshake
  /// completes, and what it writes then can be replayed (RFC 9001 9.2); Info.EarlyData is
  /// Pending meanwhile. A server reads such bytes through Read, marked only by EarlyDataEnd.
  /// When the server rejects 0-RTT (the EarlyDataRejected event) every stream is gone: a call
  /// on one does nothing, and the same IDs are given out again to the streams opened next (RFC
  /// 9001 4.6.2).
  /// </summary>
  IQuicStreams = interface(IInterface)
    ['{AEB0C234-D2C4-4A17-B5A9-A1A6405F2702}']
    /// <summary>Opens a stream of this side. False before the peer's limits are known, or when
    /// its limit allows no more; a StreamsAvailable event follows once the peer raises
    /// it.</summary>
    function TryOpen(ADirection: TQuicStreamDirection; out AId: TQuicStreamId): Boolean;
    /// <summary>The next stream the peer opened, in ID order. False when there is none. Take
    /// every one, a stream already closed too: the peer gets the place of a stream back only
    /// once it is closed and taken, so untaken streams stop it at the limit.</summary>
    function TryAccept(ADirection: TQuicStreamDirection; out AId: TQuicStreamId): Boolean;
    /// <summary>
    /// Copies in up to ALength bytes and returns the number taken, which flow control and the
    /// send buffer bound; a StreamWritable event follows a short write once there is room. 0
    /// once the peer asked to stop. Raises after Finish or Reset. A write cut short by the
    /// peer's credit tells the connection that the application has more to send, until it
    /// writes the stream again, finishes it or resets it: offer what you have, not only
    /// WritableBytes, and do not leave a stream short-written for good.
    /// </summary>
    function Write(AId: TQuicStreamId; const AData: TBytes; AOffset, ALength: Int32): Int32;
    /// <summary>
    /// As Write, but the stream may send straight from AData instead of copying it: the caller
    /// must not change the array after the call, whatever number is returned. The whole array
    /// stays in memory until the bytes taken from it are acknowledged or the stream is reset.
    /// </summary>
    function WriteAdopted(AId: TQuicStreamId; const AData: TBytes; AOffset, ALength: Int32): Int32;
    /// <summary>No more data follows (RFC 9000 3.1).</summary>
    procedure Finish(AId: TQuicStreamId);
    /// <summary>Abandons the sending part with RESET_STREAM; AErrorCode is at most
    /// 2^62-1.</summary>
    procedure Reset(AId: TQuicStreamId; AErrorCode: UInt64);
    /// <summary>
    /// Copies out up to AMaxLength bytes in order; AFinished once everything up to the end of
    /// the stream was handed out, and again on later calls. 0 with AFinished False when no data
    /// waits yet. A reset or stopped stream yields nothing and is never AFinished, and the
    /// StreamResetByPeer event tells why. Of the streams no longer held, the ends read are
    /// remembered as 256 runs of consecutive streams per type; one older reads as not finished.
    /// </summary>
    function Read(AId: TQuicStreamId; const ADest: TBytes; ADestOffset, AMaxLength: Int32;
      out AFinished: Boolean): Int32;
    /// <summary>
    /// Gives up the receiving part, and asks the peer to stop with STOP_SENDING unless all the
    /// data or a reset has arrived (RFC 9000 3.5).
    /// </summary>
    procedure StopSending(AId: TQuicStreamId; AErrorCode: UInt64);
    /// <summary>
    /// Sets the urgency of the data to send, 0 (most urgent) to 7; 3 unless set. Among streams
    /// of one urgency, the incremental ones, as every stream is unless set, take turns, and the
    /// others are sent one after another in ID order, ahead of the incremental ones.
    /// </summary>
    procedure SetPriority(AId: TQuicStreamId; AUrgency: Int32; AIncremental: Boolean);
    /// <summary>The bytes Write would take now. A write sized by it is never cut short, so the
    /// connection cannot tell that credit is what holds the application back.</summary>
    function WritableBytes(AId: TQuicStreamId): Int64;
    /// <summary>The streams of ADirection the peer may have open at once, at most 2^60; a limit
    /// already told to it stands (RFC 9000 4.6).</summary>
    procedure SetMaxConcurrent(ADirection: TQuicStreamDirection; ACount: UInt64);
    /// <summary>The streams of ADirection the peer may have open at once: the transport
    /// setting, or what SetMaxConcurrent set last. A peer stream stays counted until it is
    /// closed and the host has taken it with TryAccept.</summary>
    function MaxConcurrent(ADirection: TQuicStreamDirection): UInt64;
    /// <summary>On a server, the end of the data of the stream that arrived in 0-RTT packets:
    /// the bytes below it may have been replayed (RFC 9001 9.2), though some of them may have
    /// come later. 0 when none did, or once the stream is done. Read returns those bytes like
    /// any others: this is the only mark they carry.</summary>
    function EarlyDataEnd(AId: TQuicStreamId): UInt64;
  end;

implementation

end.
