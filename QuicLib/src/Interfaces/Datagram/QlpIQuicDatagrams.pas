{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpIQuicDatagrams;

{$I ..\..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicConnectionTypes;

type
  /// <summary>The unreliable datagrams of a connection (RFC 9221). They are never sent again and
  /// may be dropped on either side. On a server they can arrive in 0-RTT, and so be replayed
  /// (RFC 9001 9.2).</summary>
  IQuicDatagrams = interface(IInterface)
    ['{47F1C9D2-8A60-4B35-A3E7-0D5B91C6E248}']
    /// <summary>The largest payload TrySend takes: -1 while the peer has not enabled datagrams,
    /// its value is not known yet or is too small for a frame with a length, else what the
    /// peer's limit and a packet of the current path's size hold, never less than
    /// TQuicDatagramLimits.GuaranteedMaxSize (when the peer's limit allows it): 1156 until path
    /// MTU discovery finds a larger size, and again after a path that carries no more. It is
    /// 1128 for a client until its handshake completes, while it sends 0-RTT. A client that
    /// remembers the value of its ticket has it in 0-RTT; the answer is -1 again when 0-RTT is
    /// rejected and the server enables none. When it changes from one size to another the
    /// DatagramSizeChanged event follows, and the queued datagrams that no longer fit are
    /// dropped (RFC 9221 5), counted in TQuicConnectionStats.DroppedOversizeDatagrams. An
    /// application that wants a size that never changes sizes its datagrams to
    /// GuaranteedMaxSize.</summary>
    function MaxSize: Int32;
    /// <summary>Queues a copy. Queued; NotSupportedByPeer when MaxSize is -1; TooLarge; QueueFull
    /// when the send buffer is full, and a DatagramsUnblocked event follows once there is room;
    /// Closed. Raises EQuicArgumentException for a span outside AData.</summary>
    function TrySend(const AData: TBytes; AOffset, ALength: Int32): TQuicDatagramSendResult;
    /// <summary>The oldest datagram received, handed over; False when none is left. The oldest
    /// are dropped when the receive buffer is full. A datagram received before a close stays
    /// readable. The DatagramReceived event is raised only for one that arrives while none
    /// waits, so call this until it is False.</summary>
    function TryReceive(out AData: TBytes): Boolean;
  end;

implementation

end.
