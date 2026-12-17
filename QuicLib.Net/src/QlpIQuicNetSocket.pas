{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpIQuicNetSocket;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicCommonTypes,
  QlpQuicNetTypes;

type
  /// <summary>
  /// A bound, non-blocking datagram socket with its own wait, which an event loop drives. One
  /// thread uses it, except for Wake. Per-datagram and per-path errors are absorbed: they are
  /// for loss recovery and timeouts to handle.
  /// </summary>
  IQuicDatagramSocket = interface(IInterface)
    ['{9B2E6C41-0D8A-4F75-B3C9-71A5E4D286F0}']
    /// <summary>The bound address, with the port the system chose when 0 was asked
    /// for.</summary>
    function LocalAddress: TQuicAddress;
    /// <summary>Sends AData[AOffset .. AOffset + ALength) as one datagram to ARemote with the
    /// ECN codepoint AEcn in its IP header. A socket without the Ecn capability sends it as
    /// NotEct, and so does one whose system refuses the mark. A system may refuse a send marked
    /// CE, and then sends it unmarked, which the receiver reads as NotEct, not as lost; the
    /// core sends only ECT(0).</summary>
    function TrySend(const AData: TBytes; AOffset, ALength: Int32; const ARemote: TQuicAddress;
      AEcn: TQuicEcn): TQuicDatagramSendStatus;
    /// <summary>
    /// Takes the next datagram into ABuffer, from its start; ALength bytes of it came, from
    /// ARemote, which AInfo repeats with the local address and the ECN codepoint it arrived
    /// with (NotEct when the socket has no Ecn capability or the system did not report one).
    /// False when there is none, also when a transient error was skipped. A client's
    /// connections are on LocalAddress, so a socket a client uses reports that address: a
    /// datagram on another local one is dropped (RFC 9000 9). Raises EQuicNetException on a
    /// socket fault, and EQuicNotSupportedException on a socket that is read in batches
    /// (IQuicBatchReceiveDatagramSocket).
    /// </summary>
    function TryReceive(const ABuffer: TBytes; out ALength: Int32; out ARemote: TQuicAddress;
      out AInfo: TQuicDatagramInfo): Boolean;
    /// <summary>
    /// Waits at most ATimeout, 0 for none. True when a datagram is
    /// readable, Wake was called, or, with AWantWrite, the socket is writable; False when the
    /// time elapsed. Raises EQuicNetException on a socket fault.
    /// </summary>
    function Wait(ATimeout: TQuicDuration; AWantWrite: Boolean): Boolean;
    /// <summary>Fixed when the socket was opened.</summary>
    function Capabilities: TQuicDatagramSocketCapabilities;
    /// <summary>Ends the current or the next Wait. Safe from any thread; never raises, never
    /// blocks and never calls into QuicLib; any lock it takes is held inside it only. A wake
    /// the system cannot take counts as made already or is lost, so a wait should be
    /// bounded.</summary>
    procedure Wake;
    /// <summary>Closes the socket; never raises. No other call may follow, Wake
    /// included.</summary>
    procedure Close;
  end;

  /// <summary>A datagram socket that sends a run of datagrams to one remote in one system call.
  /// The event loop uses it where the socket supports it; any other socket gets one TrySend per
  /// datagram.</summary>
  IQuicSegmentedDatagramSocket = interface(IQuicDatagramSocket)
    ['{E23F5660-69AD-4EA5-8B36-7E7164115F7F}']
    /// <summary>The most datagrams one TrySendSegments takes now; 1 when the socket cannot
    /// segment, which it may become after the system refuses a segmented send.</summary>
    function SegmentLimit: Int32;
    /// <summary>Sends AData[AOffset .. AOffset + ALength) as datagrams of ASegmentSize bytes,
    /// the last possibly shorter, all to ARemote with AEcn. WouldBlock: none was sent. Dropped:
    /// all are lost. Sent: all were sent, or, when the system refused the segmented send, at
    /// least the first went and the others followed one by one until one was not sent (it and
    /// the rest are lost, as Dropped). Raises EQuicArgumentException for a span out of range,
    /// when ASegmentSize or ALength is below 1, the count of datagrams is above SegmentLimit or
    /// ALength above TQuicEventLoop.MaxSegmentedBytes, the most the event loop sends.</summary>
    function TrySendSegments(const AData: TBytes; AOffset, ALength, ASegmentSize: Int32;
      const ARemote: TQuicAddress; AEcn: TQuicEcn): TQuicDatagramSendStatus;
  end;

  /// <summary>A datagram socket that reads several datagrams in one system call, where the
  /// system joins datagrams of one peer (UDP GRO, URO) or reads several at once (recvmmsg).
  /// The event loop uses it where the socket supports it.</summary>
  IQuicBatchReceiveDatagramSocket = interface(IQuicDatagramSocket)
    ['{B7D5E0A4-3C61-4E8F-A9D2-58F14C7B06E3}']
    /// <summary>The buffer bytes one TryReceiveBatch may fill; 0 when the socket reads one
    /// datagram at a time, and then TryReceiveBatch is not to be called.</summary>
    function BatchBufferSize: Int32;
    /// <summary>
    /// Fills ARuns[0 .. ACount) from ABuffer, at most High(ARuns) + 1 runs, each within
    /// ABuffer, with a SegmentSize of 0 or more and the addresses of its datagrams in Info, the
    /// local one as TryReceive reports it. False when nothing was read, also when a
    /// transient error was skipped. A joined read that cannot be cut into its datagrams (its
    /// data or control data cut short, or no usable segment size) is dropped, never parsed as
    /// one datagram. A socket read this way is not read by TryReceive as well. Raises
    /// EQuicArgumentException for a buffer too small for one read or for no room for a run,
    /// and EQuicNetException on a socket fault.
    /// </summary>
    function TryReceiveBatch(const ABuffer: TBytes; var ARuns: array of TQuicReceivedRun;
      out ACount: Int32): Boolean;
  end;

  /// <summary>The sockets one event loop drives, with one wait over all of them and one wake.
  /// Only the driving thread changes it; Wake is safe from any thread.</summary>
  IQuicDatagramSocketSet = interface(IInterface)
    ['{2A94C6F1-8D53-4B07-BE6C-1F3A9D72E845}']
    function Count: Int32;
    /// <summary>The socket at AIndex, the sockets being in the order they were added. Raises
    /// EQuicArgumentException for an index out of range.</summary>
    function Socket(AIndex: Int32): IQuicDatagramSocket;
    /// <summary>The socket at AIndex as one that segments, or nil when it does not. Raises
    /// EQuicArgumentException for an index out of range.</summary>
    function Segmented(AIndex: Int32): IQuicSegmentedDatagramSocket;
    /// <summary>The socket at AIndex as one that reads in batches, or nil when it does not.
    /// Raises EQuicArgumentException for an index out of range.</summary>
    function Batched(AIndex: Int32): IQuicBatchReceiveDatagramSocket;
    /// <summary>The index of the socket a datagram sent from ALocal goes through; -1 for none.
    /// Family None means the first, for a host that names no local address.</summary>
    function IndexOf(const ALocal: TQuicAddress): Int32;
    /// <summary>Raises EQuicNotSupportedException when the set cannot wait on another socket
    /// of this kind, EQuicArgumentException for nil or a second socket on the same local
    /// address.</summary>
    procedure Add(const ASocket: IQuicDatagramSocket);
    /// <summary>Closes and removes the socket bound to ALocal. Raises EQuicArgumentException
    /// for an ALocal of family None, when there is no such socket, or when it is the only
    /// one.</summary>
    procedure Remove(const ALocal: TQuicAddress);
    /// <summary>
    /// Waits at most ATimeout, 0 for none. True when a socket is
    /// readable, Wake was called, or the socket at AWriteIndex (-1 for none) is writable;
    /// False when the time elapsed. AReadable gets Count entries, True for each socket that is
    /// ready: readable, failed or, at AWriteIndex, writable; the caller reads each. Raises
    /// EQuicArgumentException for an AWriteIndex that is neither -1 nor an index of the set,
    /// EQuicNetException on a socket fault.
    /// </summary>
    function Wait(ATimeout: TQuicDuration; AWriteIndex: Int32;
      var AReadable: TArray<Boolean>): Boolean;
    /// <summary>Ends the current or the next Wait, as IQuicDatagramSocket.Wake does.</summary>
    procedure Wake;
    /// <summary>Closes every socket; never raises. No other call may follow, Wake
    /// included.</summary>
    procedure Close;
  end;

implementation

end.
