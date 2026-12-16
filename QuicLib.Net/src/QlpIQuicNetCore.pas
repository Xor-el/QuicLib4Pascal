{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpIQuicNetCore;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicCommonTypes,
  QlpQuicConnectionTypes,
  QlpIQuicMonotonicClock,
  QlpIQuicConfig,
  QlpIQuicPeerVerdict,
  QlpIQuicNetSocket,
  QlpQuicNetTypes,
  QlpIQuicHostResolver,
  QlpIQuicNet,
  QlpQuicNetStates,
  QlpQuicNetRequests;

type
  /// <summary>
  /// What a client or server is, behind its public object and its handles. Its methods are the
  /// application's calls and are safe from any thread; each takes the states of
  /// QlpQuicNetStates, never a core object. Every handle and the I/O thread hold it, so it
  /// lives as long as any of them.
  /// </summary>
  IQuicNetCore = interface(IInterface)
    ['{A49C8DAF-ABB3-4763-8A22-FFA1F7C5D57E}']
    /// <summary>Builds the endpoint, the socket, unless one is given, from AOptions, and the
    /// loop, and starts the I/O thread. A nil server config makes a client; without a resolver
    /// every park for a peer certificate verdict is rejected. Called once, by the owner that
    /// made the core.</summary>
    procedure Start(const AEndpointConfig: IQuicEndpointConfig;
      const AClientConfig: IQuicClientConfig; const AServerConfig: IQuicServerConfig;
      const ALocal: TQuicAddress; const AOptions: TQuicUdpSocketOptions;
      const ASocket: IQuicDatagramSocket; const AClock: IQuicMonotonicClock;
      const AResolver: IQuicPeerVerdictResolver);
    /// <summary>What the destructor of the owner calls. Closes as Close(AGraceMs, False) does;
    /// on the I/O thread, which cannot wait for itself, it closes without a grace once the call
    /// under way has returned, and never raises or waits.</summary>
    procedure ReleaseOwner(AGraceMs: Int32);
    function LocalAddress: TQuicAddress;
    function Rebind(const ALocal: TQuicAddress; AImmediate: Boolean): TQuicAddress;
    function Connect(const ARemote: TQuicAddress; const AServerName: string;
      ATimeoutMs: Int32): IQuicNetConnection;
    function ConnectEarly(const ARemote: TQuicAddress; const AServerName: string;
      const AEarly: TArray<TQuicNetEarlyStream>; ATimeoutMs: Int32;
      out AStreams: TArray<IQuicNetStream>): IQuicNetConnection;
    /// <summary>Connect to a host by name: resolves AHost (a literal, a localhost name or a
    /// name for the host resolver), fits the addresses to the socket and tries them as the
    /// connect policy says, all within ATimeoutMs.</summary>
    function ConnectHost(const AHost: string; APort: UInt16;
      ATimeoutMs: Int32): IQuicNetConnection;
    /// <summary>Connect over addresses the caller found, in its order, duplicates dropped and
    /// fitted to the socket, as the connect policy says.</summary>
    function ConnectCandidates(const ACandidates: TArray<TQuicAddress>;
      const AServerName: string; ATimeoutMs: Int32): IQuicNetConnection;
    /// <summary>ConnectEarly to the first address of AHost, whatever the policy.</summary>
    function ConnectEarlyHost(const AHost: string; APort: UInt16;
      const AEarly: TArray<TQuicNetEarlyStream>; ATimeoutMs: Int32;
      out AStreams: TArray<IQuicNetStream>): IQuicNetConnection;
    procedure SetConnectPolicy(const APolicy: TQuicConnectPolicy);
    procedure SetHostResolver(const AResolver: IQuicHostResolver);
    function TryAccept(AWait: Boolean; ATimeoutMs: Int32;
      out AConnection: IQuicNetConnection): Boolean;
    procedure SetLimits(const ALimits: TQuicNetLimits);
    procedure Close(AGraceMs: Int32; AAbort: Boolean);
    function WaitVerdictsDone(ATimeoutMs: Int32): Boolean;
    function ActiveVerdicts: Int32;
    function PendingVerdicts: Int32;

    function TryOpenStreams(AConnection: TQuicNetConnectionState;
      ADirection: TQuicStreamDirection; ACount, ATimeoutMs: Int32;
      out AStreams: TArray<IQuicNetStream>): Boolean;
    function TryAcceptStream(AConnection: TQuicNetConnectionState; AWait: Boolean;
      ATimeoutMs: Int32; out AStream: IQuicNetStream): Boolean;
    function TryNextEvent(AConnection: TQuicNetConnectionState; AWait: Boolean;
      ATimeoutMs: Int32; out AEvent: TQuicConnectionEvent): Boolean;
    function WaitHandshake(AConnection: TQuicNetConnectionState;
      ATimeoutMs: Int32): Boolean;
    function InitiateKeyUpdate(AConnection: TQuicNetConnectionState): Boolean;
    function Info(AConnection: TQuicNetConnectionState): TQuicNetConnectionInfo;
    procedure CloseConnection(AConnection: TQuicNetConnectionState; AErrorCode: UInt64;
      const AReason: TBytes);
    function WaitClosed(AConnection: TQuicNetConnectionState; ATimeoutMs: Int32): Boolean;

    function MaxDatagramSize(AConnection: TQuicNetConnectionState): Int32;
    /// <summary>The datagram is taken and posted in one step. With AWait it waits for room
    /// within the timeout, else it answers QueueFull at once.</summary>
    function SendDatagram(AConnection: TQuicNetConnectionState; const AData: TBytes;
      AOffset, ACount: Int32; AWait: Boolean; ATimeoutMs: Int32): TQuicDatagramSendResult;
    function TryReceiveDatagram(AConnection: TQuicNetConnectionState; AWait: Boolean;
      ATimeoutMs: Int32; out AData: TBytes): Boolean;

    /// <summary>ARequest is the read request of the stream's handle, which owns it: nil before
    /// the first read and made then, used again by the next, and nil again once a read that
    /// timed out left it to the I/O thread. ADest is written only before the call is
    /// over.</summary>
    function Read(AConnection: TQuicNetConnectionState; AStream: TQuicNetStreamState;
      var ARequest: TQuicNetRequest; const ADest: TBytes;
      AOffset, ACount, ATimeoutMs: Int32; AEarly: Boolean): Int32;
    /// <summary>Every byte up to the end, at most AMaxBytes, within one timeout.</summary>
    function ReadToEnd(AConnection: TQuicNetConnectionState; AStream: TQuicNetStreamState;
      var ARequest: TQuicNetRequest; AMaxBytes, ATimeoutMs: Int32): TBytes;
    /// <summary>The bytes taken: fewer than ACount only when the timeout ran out.</summary>
    function Write(AConnection: TQuicNetConnectionState; AStream: TQuicNetStreamState;
      const AData: TBytes; AOffset, ACount, ATimeoutMs: Int32): Int32;
    procedure Finish(AConnection: TQuicNetConnectionState; AStream: TQuicNetStreamState);
    function WaitAcknowledged(AConnection: TQuicNetConnectionState;
      AStream: TQuicNetStreamState; ATimeoutMs: Int32): Boolean;
    procedure Reset(AConnection: TQuicNetConnectionState; AStream: TQuicNetStreamState;
      AErrorCode: UInt64);
    procedure StopSending(AConnection: TQuicNetConnectionState; AStream: TQuicNetStreamState;
      AErrorCode: UInt64);
    procedure SetPriority(AConnection: TQuicNetConnectionState; AStream: TQuicNetStreamState;
      AUrgency: Int32; AIncremental: Boolean);

    function OpenPath(AConnection: TQuicNetConnectionState;
      const ALocal: TQuicAddress): IQuicNetPath;
    function WaitPathValidated(AConnection: TQuicNetConnectionState; APath: TQuicNetPathState;
      ATimeoutMs: Int32): Boolean;
    procedure SwitchPath(AConnection: TQuicNetConnectionState; APath: TQuicNetPathState);
    procedure AbandonPath(AConnection: TQuicNetConnectionState; APath: TQuicNetPathState);
    function PathInfo(APath: TQuicNetPathState): TQuicNetPathInfo;

    /// <summary>Counts a connection, stream or path handle of a connection.</summary>
    procedure AddHandle(AConnection: TQuicNetConnectionState);
    /// <summary>The destructors of the handles. Each takes ARelease, the request its handle
    /// made with itself: it is posted when the release asks for something, else freed. They
    /// never allocate, raise or wait.</summary>
    procedure ReleaseConnectionHandle(AConnection: TQuicNetConnectionState;
      ARelease: TQuicNetRequest);
    /// <summary>For a stream or path handle.</summary>
    procedure ReleaseChildHandle(AConnection: TQuicNetConnectionState;
      ARelease: TQuicNetRequest);
  end;

implementation

end.
