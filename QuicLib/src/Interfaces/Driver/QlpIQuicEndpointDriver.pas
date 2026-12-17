{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpIQuicEndpointDriver;

{$I ..\..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicCommonTypes,
  QlpQuicConnectionHandle,
  QlpQuicConnectionTypes,
  QlpIQuicConfig,
  QlpIQuicIncoming,
  QlpIQuicConnection;

type
  /// <summary>
  /// An endpoint and its connections without any I/O: the host feeds it datagrams and expiries,
  /// and takes datagrams, the next deadline and events. It passes the events between the
  /// endpoint and the connections. A host may keep a connection and use its application calls
  /// at any time: what it queues goes out at the next PollTransmit. The driver alone pumps it.
  /// Single-threaded, connections included.
  /// </summary>
  IQuicEndpointDriver = interface(IInterface)
    ['{1D27FD94-A74F-478D-80B4-7E56E2281D9C}']
    procedure HandleDatagram(ANow: TQuicInstant; const AInfo: TQuicDatagramInfo;
      const AData: TBytes; AOffset, ALength: Int32);
    procedure HandleTimeout(ANow: TQuicInstant);
    /// <summary>Writes the next datagram at ABuffer[ABufferOffset], within ACapacity bytes,
    /// at least 1200, else EQuicArgumentException. A probe for a larger size than the room of a
    /// call waits for a call with more, so a host passes at least the largest payload its
    /// endpoint probes for (TQuicPathMtuSettings). False when there is nothing to send
    /// now.</summary>
    function PollTransmit(ANow: TQuicInstant; const ABuffer: TBytes;
      ABufferOffset, ACapacity: Int32; out ATransmit: TQuicTransmit): Boolean;
    /// <summary>The earliest deadline of the connections; False when none is armed.</summary>
    function NextTimeout(out ADeadline: TQuicInstant): Boolean;
    /// <summary>The next event of any connection. A removed connection's handle and state are
    /// kept until the host takes its events, so a host must drain them.</summary>
    function TryNextConnectionEvent(out AHandle: TQuicConnectionHandle;
      out AEvent: TQuicConnectionEvent): Boolean;
    /// <summary>A new client connection from ALocal to ARemote, as IQuicEndpoint.Connect,
    /// under AHandle.</summary>
    function Connect(ANow: TQuicInstant; const AConfig: IQuicClientConfig;
      const ALocal, ARemote: TQuicAddress; const AServerName: string;
      out AHandle: TQuicConnectionHandle): IQuicConnection;
    /// <summary>False once the connection under AHandle has drained and gone. The handle is
    /// given to a later connection only after the host has taken every event under
    /// it.</summary>
    function TryGetConnection(AHandle: TQuicConnectionHandle;
      out AConnection: IQuicConnection): Boolean;
  end;

  /// <summary>The server role of a driver, reached with Supports on one over a server
  /// endpoint.</summary>
  IQuicServerEndpointDriver = interface(IInterface)
    ['{2C7F9B04-E5A1-4D86-93B7-1A4C6E8D0F52}']
    /// <summary>The oldest incoming not yet taken. Decide each one; one released undecided is
    /// dropped.</summary>
    function TryNextIncoming(out AIncoming: IQuicIncoming): Boolean;
    function Accept(ANow: TQuicInstant; const AIncoming: IQuicIncoming;
      out AHandle: TQuicConnectionHandle): IQuicConnection;
    /// <summary>The response goes out at the next PollTransmit.</summary>
    function Refuse(ANow: TQuicInstant; const AIncoming: IQuicIncoming): Boolean;
    /// <summary>As Refuse; False when the incoming may not be retried.</summary>
    function Retry(ANow: TQuicInstant; const AIncoming: IQuicIncoming): Boolean;
    procedure Ignore(const AIncoming: IQuicIncoming);
  end;

implementation

end.
