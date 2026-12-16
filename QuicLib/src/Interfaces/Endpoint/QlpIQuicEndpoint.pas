{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpIQuicEndpoint;

{$I ..\..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicCommonTypes,
  QlpQuicConnectionHandle,
  QlpQuicEndpointTypes,
  QlpIQuicConfig,
  QlpIQuicIncoming,
  QlpIQuicConnection;

type
  /// <summary>
  /// Routes the datagrams of one UDP socket to its connections, without any I/O (RFC 9000 5.2).
  /// Connections are independent objects with no reference to the endpoint; the host passes the
  /// events between them. Single-threaded, with the incomings it issues.
  /// </summary>
  IQuicEndpoint = interface(IInterface)
    ['{FE71EF3B-CAA3-41BA-AE02-1D3B952F940C}']
    /// <summary>
    /// Takes a datagram of AData[AOffset .. AOffset + ALength) and says what to do with it. It
    /// neither decrypts nor keeps AData, except that a ToConnection route references it: it
    /// must stay untouched until that connection's HandleDatagram returns. A response is
    /// written to AResponseBuffer; one that does not fit it is dropped. False when there is
    /// nothing to do.
    /// </summary>
    function HandleDatagram(ANow: TQuicInstant; const AInfo: TQuicDatagramInfo;
      const AData: TBytes; AOffset, ALength: Int32; const AResponseBuffer: TBytes;
      out ARoute: TQuicDatagramRoute): Boolean;
    /// <summary>A new client connection from ALocal to ARemote, under AHandle. ALocal is what
    /// the host reports in TQuicDatagramInfo.Local for the connection's datagrams: a datagram
    /// on another local address is on another path, which a client drops (RFC 9000 9). It is of
    /// family None when the host cannot say before connecting: one that reports none, or one
    /// that binds a wildcard address and reports the destination of each datagram. The client
    /// then takes the first local address named by a packet that is not Initial, and until it
    /// has one, cannot probe another. Raises EQuicArgumentException for a nil config, an
    /// ARemote of family None, a version the endpoint does not speak or a server name TLS
    /// refuses, and EQuicNotSupportedException when the crypto provider lacks an algorithm the
    /// connection needs.</summary>
    function Connect(ANow: TQuicInstant; const AConfig: IQuicClientConfig;
      const ALocal, ARemote: TQuicAddress; const AServerName: string;
      out AHandle: TQuicConnectionHandle): IQuicConnectionIo;
    /// <summary>Takes an event of the connection under AHandle; AReply goes back to its
    /// HandleEndpointReply. An event for a handle no longer held does nothing.</summary>
    procedure HandleConnectionEvent(AHandle: TQuicConnectionHandle;
      const AEvent: TQuicEndpointEvent; out AReply: TQuicEndpointReply);
    /// <summary>Lowers the largest UDP payload that connections created from now on probe for
    /// on paths to AFamily (IPv4 includes IPv4-mapped IPv6 peers) to AValue where it is higher;
    /// the config's ceilings are never raised. A host whose socket may fragment datagrams to a
    /// family passes 1200 for it, as discovery could not tell a fragmented probe from one that
    /// passed (RFC 9000 14). Raises EQuicArgumentException for the family None and for an
    /// AValue outside 1200 to 65527.</summary>
    procedure LimitSendPayload(AFamily: TQuicAddressFamily; AValue: Int32);
  end;

  /// <summary>
  /// The server role of an endpoint, reached with Supports on one built with a server config.
  /// Each takes an incoming of this endpoint that is still undecided, else
  /// EQuicInvalidOperationException before anything changes.
  /// </summary>
  IQuicServerEndpoint = interface(IInterface)
    ['{B7D26F90-4E13-4C8A-95F2-0A6E3B1C8D47}']
    /// <summary>Creates the connection and hands it what the client has sent.</summary>
    function Accept(ANow: TQuicInstant; const AIncoming: IQuicIncoming;
      out AHandle: TQuicConnectionHandle): IQuicConnectionIo;
    /// <summary>Writes a CONNECTION_REFUSED close to ABuffer. False, with the incoming still
    /// undecided, when it does not fit.</summary>
    function Refuse(ANow: TQuicInstant; const AIncoming: IQuicIncoming;
      const ABuffer: TBytes; out ATransmit: TQuicTransmit): Boolean;
    /// <summary>Writes a Retry (RFC 9000 8.1.2) to ABuffer. False, with the incoming still
    /// undecided, when it does not fit or the incoming may not be retried.</summary>
    function Retry(ANow: TQuicInstant; const AIncoming: IQuicIncoming;
      const ABuffer: TBytes; out ATransmit: TQuicTransmit): Boolean;
    /// <summary>Drops the incoming and sends nothing.</summary>
    procedure Ignore(const AIncoming: IQuicIncoming);
  end;

implementation

end.
