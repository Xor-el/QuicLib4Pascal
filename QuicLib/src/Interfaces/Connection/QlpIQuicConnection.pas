{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpIQuicConnection;

{$I ..\..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicCommonTypes,
  QlpQuicEndpointTypes,
  QlpQuicConnectionTypes,
  QlpIQuicStreams,
  QlpIQuicDatagrams,
  QlpIQuicPaths,
  QlpIQuicPeerVerdict;

type
  /// <summary>
  /// One QUIC connection without any I/O, as its application sees it: it closes it, opens
  /// streams, sends datagrams and reads its state. Whoever pumps the connection (a driver, or
  /// a host through IQuicConnectionIo) feeds it the datagrams and the time. Peer misbehaviour
  /// closes the connection and raises nothing. Single-threaded.
  /// </summary>
  IQuicConnection = interface(IInterface)
    ['{6C2A0D6F-AA07-4D46-A6BD-77B1C87189FA}']
    /// <summary>Closes with an application error code (RFC 9000 10.2). A call on a connection
    /// already closed does nothing. Raises EQuicArgumentException for a code above
    /// 2^62-1.</summary>
    procedure Close(ANow: TQuicInstant; AErrorCode: UInt64; const AReason: TBytes);
    /// <summary>Asks for a PING to be sent, which the peer acknowledges.</summary>
    procedure Ping;
    /// <summary>Updates the 1-RTT keys, which the packets sent from now on use (RFC 9001 6).
    /// False, with no effect, until the handshake is confirmed and a packet of the current keys
    /// was acknowledged, and for three probe timeouts after that for a later
    /// update.</summary>
    function InitiateKeyUpdate(ANow: TQuicInstant): Boolean;
    /// <summary>
    /// A client's own settings to keep with the tickets it receives from now on, beside the
    /// server's transport parameters, which 0-RTT on a later connection relies on; best called on
    /// the ResumptionDataWanted event. Raises EQuicInvalidOperationException on a
    /// server.
    /// </summary>
    procedure SetResumptionData(const AData: TBytes);
    /// <summary>The settings kept with the ticket a client offered, for what it sends in 0-RTT;
    /// empty when it offered none.</summary>
    function OfferedResumptionData: TBytes;
    function State: TQuicConnectionState;
    function Error: TQuicConnectionError;
    function Info: TQuicConnectionInfo;
    function Streams: IQuicStreams;
    function Datagrams: IQuicDatagrams;
    function Paths: IQuicPaths;
    /// <summary>Never nil.</summary>
    function PeerVerdict: IQuicPeerVerdict;
  end;

  /// <summary>
  /// The pump of a connection whose host dispatches datagrams itself: the host feeds it
  /// datagrams, timer expiries and endpoint replies with the current instant, and takes
  /// datagrams, the next deadline, events and the requests to its endpoint. A connection that a
  /// driver holds is pumped by the driver alone: a call here takes its events and datagrams
  /// away from the driver.
  /// </summary>
  IQuicConnectionIo = interface(IQuicConnection)
    ['{008A6425-9E6A-49EE-99B8-8707B97C715F}']
    /// <summary>Takes a datagram routed to this connection, decrypting it in place.</summary>
    procedure HandleDatagram(ANow: TQuicInstant; const ADatagram: TQuicConnectionDatagram);
    procedure HandleEndpointReply(var AReply: TQuicEndpointReply);
    /// <summary>Takes the expiry of the deadline NextTimeout gave; a call before it does
    /// nothing.</summary>
    procedure HandleTimeout(ANow: TQuicInstant);
    /// <summary>False when no timer is armed.</summary>
    function NextTimeout(out ADeadline: TQuicInstant): Boolean;
    /// <summary>
    /// Writes the next datagram at ABuffer[ABufferOffset], within ACapacity bytes; ACapacity
    /// must be at least 1200 and AMaxDatagrams at least 1, else EQuicArgumentException. A
    /// datagram never exceeds ACapacity, so a host passes at least the largest UDP payload its
    /// endpoint probes for (TQuicPathMtuSettings): a probe larger than the room of a call waits
    /// for a call with more, and a host that never has that room sends no probe. False when
    /// there is nothing to send now.
    /// </summary>
    function PollTransmit(ANow: TQuicInstant; AMaxDatagrams: Int32; const ABuffer: TBytes;
      ABufferOffset, ACapacity: Int32; out ATransmit: TQuicTransmit): Boolean;
    /// <summary>The next event, False when there is none. AEvent is set only when the result is
    /// True.</summary>
    function TryNextEvent(out AEvent: TQuicConnectionEvent): Boolean;
    /// <summary>The next request of the connection to its endpoint; AEvent is set only when the
    /// result is True.</summary>
    function TryNextEndpointEvent(out AEvent: TQuicEndpointEvent): Boolean;
    /// <summary>Whether TryNextEndpointEvent has an event to give.</summary>
    function HasEndpointEvents: Boolean;
  end;

implementation

end.
