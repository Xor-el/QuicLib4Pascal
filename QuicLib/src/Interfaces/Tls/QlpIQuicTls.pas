{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpIQuicTls;

{$I ..\..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicTlsTypes;

type
  /// <summary>
  /// The handshake of one connection, without records: the host feeds the CRYPTO bytes of one
  /// level and pulls the bytes to send, the secrets to install and the end of the handshake with
  /// TryNextOutput, and notices with TryNextEvent. After a failure Failure says why.
  /// Single-threaded.
  /// </summary>
  IQuicTlsSession = interface(IInterface)
    ['{B0861A43-CC91-4CA1-92A4-3339AE6672CB}']
    procedure Start;
    /// <summary>Feeds contiguous CRYPTO bytes of ALevel, which must be ReadLevel (RFC 9001
    /// 4.1.3). The session reassembles and bounds handshake messages itself.</summary>
    function ProvideData(ALevel: TQuicEncryptionLevel; const AData: TBytes;
      AOffset, ALength: Int32): TQuicTlsStatus;
    /// <summary>The next output; False when none is queued.</summary>
    function TryNextOutput(out AOutput: TQuicTlsOutput): Boolean;
    /// <summary>The next notice; False when none is queued. A kind still queued is not queued
    /// again.</summary>
    function TryNextEvent(out AKind: TQuicTlsEventKind): Boolean;
    function ReadLevel: TQuicEncryptionLevel;
    /// <summary>Whether the HandshakeComplete output was taken (RFC 9001 4.1.1).</summary>
    function IsHandshakeComplete: Boolean;
    function TryGetPeerTransportParameters(out ABody: TBytes): Boolean;
    /// <summary>Empty when no protocol was negotiated (RFC 9001 8.1).</summary>
    function NegotiatedApplicationProtocol: TBytes;
    function IsResumed: Boolean;
    function Failure: TQuicTlsFailure;
    /// <summary>The peer's chain as presented, leaf first, DER, from the moment it is accepted;
    /// on a resumption the chain stored with the session. Empty when none.</summary>
    function PeerCertificates: TArray<TBytes>;
    /// <summary>The peer's stapled OCSP response; empty when none.</summary>
    function PeerOcspStaple: TBytes;
    /// <summary>Ends the session without an alert.</summary>
    procedure Abort(const AReason: string);
  end;

  /// <summary>The park for an out-of-band verdict on the peer certificate, reached with Supports.
  /// The chain and staple are on IQuicTlsSession.</summary>
  IQuicTlsPeerVerdict = interface(IInterface)
    ['{A527CDEF-50D3-441B-B603-6048CC8B1B40}']
    function Awaiting: Boolean;
    /// <summary>The path the verifier validated, the leaf's issuer at index 1.</summary>
    function ValidatedPath: TArray<TBytes>;
    /// <summary>The posture the configuration asked for.</summary>
    function RevocationPosture: TQuicRevocationPosture;
    /// <summary>The configuration's verdict deadline in milliseconds; 0 when none.</summary>
    function DeadlineMs: UInt64;
    /// <summary>The host the certificate was validated for; empty on a server.</summary>
    function HostName: string;
    /// <summary>Resolves the park as accepted. A no-op when nothing is parked.</summary>
    procedure Accept;
    /// <summary>Resolves the park as rejected with the TLS alert AAlert. A no-op when nothing
    /// is parked.</summary>
    procedure Reject(AAlert: Byte);
  end;

  IQuicTlsClientSession = interface(IQuicTlsSession)
    ['{DA82EE3C-0D85-4470-B637-16D83413D579}']
    /// <summary>The data stored with the ticket offered, such as the server's remembered
    /// transport parameters (RFC 9000 7.4.1).</summary>
    function OfferedResumptionData: TBytes;
    /// <summary>Attached to tickets received from now on.</summary>
    procedure SetResumptionData(const AData: TBytes);
    function IsEarlyDataOffered: Boolean;
    /// <summary>Tickets received from now on belong to AVersion (RFC 9369 5).</summary>
    procedure SetNegotiatedVersion(AVersion: UInt32);
  end;

  IQuicTlsServerSession = interface(IQuicTlsSession)
    ['{1F5D6C44-B26E-48D9-961B-145BF137B0F4}']
    /// <summary>True once the first ClientHello is validated and before anything is selected or
    /// sent; TryGetPeerTransportParameters already answers.</summary>
    function AwaitingClientHello: Boolean;
    /// <summary>The server_name the client offered (RFC 6066 3), empty when it sent none. It
    /// answers from AwaitingClientHello on. It is not authenticated: the certificate the server
    /// presents for it is what the client verifies.</summary>
    function ServerName: string;
    /// <summary>Supplies the server's transport parameters and scopes resumption to
    /// ANegotiatedVersion (RFC 9368 2.3, RFC 9369 5), then the handshake goes on. A selection
    /// failure is reported by Failure right after. A no-op when not parked.</summary>
    procedure ContinueAfterClientHello(ANegotiatedVersion: UInt32;
      const ALocalTransportParameters: TBytes);
  end;

  /// <summary>Thread-safe.</summary>
  IQuicTlsClientFactory = interface(IInterface)
    ['{88FCE7C4-DF2A-4A87-9039-24D8E47B2C2E}']
    /// <summary>A session that offers only tickets earned on AOriginalVersion.</summary>
    function CreateSession(AOriginalVersion: UInt32; const AServerName: string;
      const ALocalTransportParameters: TBytes): IQuicTlsClientSession;
  end;

  /// <summary>Thread-safe.</summary>
  IQuicTlsServerFactory = interface(IInterface)
    ['{03F7C429-2475-4C00-947A-A68236E1C583}']
    /// <summary>The version and the local transport parameters arrive at the ClientHello pause.
    /// An empty context turns 0-RTT off.</summary>
    function CreateSession(const AEarlyDataContext: TBytes): IQuicTlsServerSession;
  end;

implementation

end.
