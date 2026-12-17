{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicEndpointTypes;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicCommonTypes,
  QlpQuicConnectionHandle,
  QlpIQuicIncoming;

type
  /// <summary>The bytes undecided incomings may hold, each datagram counted as its length plus
  /// HeldDatagramCharge, the first Initial included. Pass by const or var.</summary>
  TQuicIncomingBufferLimits = record
  public
  const
    /// <summary>What each datagram held for an undecided incoming counts beyond its length, for
    /// what a copy costs.</summary>
    HeldDatagramCharge = 256;
    /// <summary>What the server builder uses for PerIncoming and Total unless set.</summary>
    DefaultPerIncoming = Int64(65536);
    DefaultTotal = Int64(16777216);
    /// <summary>The least PerIncoming: one datagram that may carry an Initial (RFC 9000 14.1)
    /// and its charge.</summary>
    MinPerIncoming = Int64(1200) + HeldDatagramCharge;
  var
    PerIncoming: Int64;
    Total: Int64;
    class function Default: TQuicIncomingBufferLimits; static;
  end;

  /// <summary>Path MTU discovery (RFC 9000 14.3, RFC 8899): whether it runs, and the largest
  /// UDP payload it probes for on a path of each IP family. The default is an Ethernet link.
  /// Pass by const or var.</summary>
  TQuicPathMtuSettings = record
  public const
    /// <summary>The least UDP payload a path carries (RFC 9000 14): the lowest
    /// ceiling.</summary>
    MinPayload = 1200;
    /// <summary>The most a UDP payload holds (RFC 9000 18.2): the highest ceiling.</summary>
    MaxPayload = 65527;
    /// <summary>1500 less an IPv4 header of 20 bytes and a UDP header of 8.</summary>
    EthernetIpv4Payload = 1472;
    /// <summary>1500 less an IPv6 header of 40 bytes and a UDP header of 8.</summary>
    EthernetIpv6Payload = 1452;
  public
  var
    /// <summary>Whether larger datagrams are probed for once the handshake is
    /// confirmed.</summary>
    Enabled: Boolean;
    /// <summary>The largest UDP payload probed on an IPv4 path, an IPv4-mapped peer included,
    /// and on an IPv6 path; MinPayload to MaxPayload. The peer's max_udp_payload_size can lower
    /// either.</summary>
    MaxPayloadIpv4, MaxPayloadIpv6: Int32;
    /// <summary>The payload probed for on a path to ARemote: the IPv4 one for an IPv4 address
    /// and an IPv4-mapped IPv6 address, the IPv6 one otherwise.</summary>
    function MaxPayloadFor(const ARemote: TQuicAddress): Int32;
    /// <summary>Enabled, with the payloads of an Ethernet link.</summary>
    class function Default: TQuicPathMtuSettings; static;
  end;

  /// <summary>A datagram routed to a connection, which decrypts it in place and keeps nothing
  /// of the array after the call. Pass by const or var.</summary>
  TQuicConnectionDatagram = record
    /// <summary>The host's array, not copied.</summary>
    Data: TBytes;
    Offset, Length: Int32;
    Info: TQuicDatagramInfo;
    ReceivedAt: TQuicInstant;
    /// <summary>0 for a short header.</summary>
    FirstPacketVersion: UInt32;
    DestinationCidOffset, DestinationCidLength: Int32;
  end;

  TQuicDatagramRouteKind = (Dropped, ToConnection, NewConnection, Respond);

  /// <summary>What an endpoint makes of one datagram. Only the fields of its kind are set; the
  /// others are undefined. Pass by const or var.</summary>
  TQuicDatagramRoute = record
    Kind: TQuicDatagramRouteKind;
    /// <summary>ToConnection.</summary>
    Handle: TQuicConnectionHandle;
    /// <summary>ToConnection: for the connection's HandleDatagram.</summary>
    Datagram: TQuicConnectionDatagram;
    /// <summary>NewConnection.</summary>
    Incoming: IQuicIncoming;
    /// <summary>Respond: the datagram written to the response buffer.</summary>
    Response: TQuicTransmit;
  end;

  TQuicEndpointEventKind = (NeedConnectionIds, RetireConnectionId, ResetTokenIssued, Drained,
    NewTokenReceived, TicketVersionLearned, ResetTokenRetired);

  /// <summary>What a connection asks of its endpoint. Pass by const or var.</summary>
  TQuicEndpointEvent = record
    Kind: TQuicEndpointEventKind;
    /// <summary>NeedConnectionIds.</summary>
    Count: Int32;
    /// <summary>RetireConnectionId.</summary>
    Sequence: UInt64;
    /// <summary>ResetTokenIssued and ResetTokenRetired: 16 bytes. A connection has a token for
    /// each pair of a remote address and an ID that a path sends to (RFC 9000
    /// 10.3.1).</summary>
    ResetToken: TBytes;
    /// <summary>ResetTokenIssued and ResetTokenRetired.</summary>
    Remote: TQuicAddress;
    /// <summary>NewTokenReceived and TicketVersionLearned.</summary>
    ServerName: string;
    /// <summary>NewTokenReceived, the negotiated version, and TicketVersionLearned.</summary>
    Version: UInt32;
    /// <summary>NewTokenReceived: a copy the event owns.</summary>
    Token: TBytes;
  end;

  TQuicIssuedConnectionId = record
    Sequence: UInt64;
    Cid: TBytes;
    ResetToken: TBytes;
  end;

  /// <summary>The answer to NeedConnectionIds. Pass by var.</summary>
  TQuicEndpointReply = record
    ConnectionIds: TArray<TQuicIssuedConnectionId>;
  end;

implementation

{ TQuicPathMtuSettings }

function TQuicPathMtuSettings.MaxPayloadFor(const ARemote: TQuicAddress): Int32;
begin
  if ARemote.IsIpv4 then
    Result := MaxPayloadIpv4
  else
    Result := MaxPayloadIpv6;
end;

class function TQuicIncomingBufferLimits.Default: TQuicIncomingBufferLimits;
begin
  Result.PerIncoming := DefaultPerIncoming;
  Result.Total := DefaultTotal;
end;

class function TQuicPathMtuSettings.Default: TQuicPathMtuSettings;
begin
  Result.Enabled := True;
  Result.MaxPayloadIpv4 := EthernetIpv4Payload;
  Result.MaxPayloadIpv6 := EthernetIpv6Payload;
end;

end.
