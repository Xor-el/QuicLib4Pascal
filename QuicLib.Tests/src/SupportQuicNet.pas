{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit SupportQuicNet;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  Classes,
  SyncObjs,
  Generics.Collections,
  TlpDefaultCryptoProvider,
  TlpDefaultPkixProvider,
  TlpTlsPresets,
  TlpTlsAlert,
  TlpTrustPolicy,
  TlpLiveRevocation,
  TlpIHttpFetcher,
  TlpIClock,
  TlpClock,
  TlpTlsCredential,
  TlpITlsConfigBuilder,
  TlpTrustAnchorStore,
  TlpICertificateVerifierSource,
  TlpCertificateVerifierSource,
  QlpQuicConfigTypes,
  QlpQuicLib,
  QlpQuicExceptions,
  QlpIQuicConfig,
  QlpQuicConnectionTypes,
  QlpQuicConfigBuilders,
  QlpQuicEndpointTypes,
  QlpIQuicTls,
  QlpQuicTlsTypes,
  QlpIQuicPeerVerdict,
  QlpQuicConnectionHandle,
  QlpQuicTraceTypes,
  QlpIQuicTraceSink,
  QlpIQuicMonotonicClock,
  QlpQuicCommonTypes,
  QlpConnectionPaths,
  QlpQuicSystemTime,
  QlpQuicSocketAddress,
  QlpQuicEventLoop,
  QlpQuicNetExceptions,
  QlpQuicNetTypes,
  QlpIQuicNetSocket,
  QlpIQuicHostResolver,
  QlpITokenStore,
  QlpTokenStore,
  QlpQuicUdpSocket,
  QlpIQuicNet,
  QlpQuicClient,
  QlpQuicServer,
  SupportQuicCrypto,
  SupportQuicTls,
  SupportQuicPair;

type
  /// <summary>The sizes and times of the network suites, which run in real time, one set for
  /// every host: a bound that is only an upper limit costs nothing when the condition is met
  /// early, and a time the suite sits through outlasts its timers on the slowest host.</summary>
  TSupportQuicNetScale = class sealed(TObject)
  public
  const
    /// <summary>What every time of the suites that a slow host could miss is multiplied
    /// by.</summary>
    Time = 4;
    /// <summary>The bytes of the large transfer.</summary>
    LoadBytes = 4 * 1024 * 1024;
    /// <summary>The connections each of the four clients of the load case holds.</summary>
    ConnectionsPerClient = 25;
    /// <summary>The client instances of the other load case.</summary>
    ManyClients = 8;
  end;

  /// <summary>A datagram waiting in a memory socket.</summary>
  TSupportQuicMemoryDatagram = record
    Data: TBytes;
    Source: TQuicAddress;
    Ecn: TQuicEcn;
  end;

  /// <summary>What arrives at one memory socket; its peers hold it too, so that no socket has to
  /// outlive another.</summary>
  ISupportQuicMemoryInbox = interface(IInterface)
    ['{6B1F6C0E-3D55-4F0B-9B7A-0E2D8A4C91B3}']
    /// <summary>Adds a datagram that arrived with the codepoint AEcn and ends a WaitFor in
    /// progress, or the next one.</summary>
    procedure Push(const AData: TBytes; const ASource: TQuicAddress; AEcn: TQuicEcn);
    /// <summary>Takes the oldest datagram; False when there is none.</summary>
    function TryTake(out ADatagram: TSupportQuicMemoryDatagram): Boolean;
    function Count: Int32;
    /// <summary>Ends a WaitFor in progress, or the next one.</summary>
    procedure Wake;
    /// <summary>Waits for a Push or a Wake, at most ATimeoutMs.</summary>
    procedure WaitFor(ATimeoutMs: Cardinal);
  end;

  TSupportQuicMemoryInbox = class sealed(TInterfacedObject, ISupportQuicMemoryInbox)
  strict private
  var
    FLock: TCriticalSection;
    // auto-reset, so that a Push between a check and a WaitFor is not lost
    FSignal: TEvent;
    FItems: TList<TSupportQuicMemoryDatagram>;
  public
    constructor Create;
    destructor Destroy; override;
    procedure Push(const AData: TBytes; const ASource: TQuicAddress; AEcn: TQuicEcn);
    function TryTake(out ADatagram: TSupportQuicMemoryDatagram): Boolean;
    function Count: Int32;
    procedure Wake;
    procedure WaitFor(ATimeoutMs: Cardinal);
  end;

  /// <summary>A count that a test and an object it watches share, so that either may outlive the
  /// other and any thread may count.</summary>
  ISupportQuicCounter = interface(IInterface)
    ['{F0055BDA-72AE-4E7F-9822-635C4AD359BC}']
    procedure Increment;
    function Value: Int32;
    /// <summary>True once Value reaches AValue within ATimeoutMs.</summary>
    function WaitFor(AValue, ATimeoutMs: Int32): Boolean;
  end;

  TSupportQuicCounter = class sealed(TInterfacedObject, ISupportQuicCounter)
  strict private
  var
    FLock: TCriticalSection;
    FChanged: TEvent;
    FValue: Int32;
  public
    constructor Create;
    destructor Destroy; override;
    procedure Increment;
    function Value: Int32;
    function WaitFor(AValue, ATimeoutMs: Int32): Boolean;
  end;

  /// <summary>
  /// A datagram socket in memory, joined to its peers: with one, every datagram goes there, else
  /// to the peer of the destination address. Writability is a flag: while it is clear TrySend
  /// says WouldBlock, and a Wait that asks for writability returns once a test sets it. It counts
  /// the sends and those waits, the closes and the calls after one, and records the threads that
  /// received and closed. A test may make TryReceive, Close or Wake raise, have what is sent lost,
  /// and hold the thread that waits. SetWritable and Wake may come from another thread. With
  /// SetEcn it has the Ecn capability: what is sent reaches the peer with its codepoint, and a
  /// datagram is read with the codepoint it came with; Deliver can inject one. Without it every
  /// datagram arrives NotEct, as through a socket that cannot mark, though SentEcn still tells
  /// the codepoint TrySend was given. Its segment limit is 1 until SetSegmentLimit; a
  /// TrySendSegments it takes sends each datagram as TrySend does, one it has no room for sends
  /// none, and CallSegments tells what each send call carried, SegmentedCalls how many were
  /// TrySendSegments.
  /// </summary>
  TSupportQuicMemorySocket = class(TInterfacedObject, IQuicDatagramSocket,
    IQuicSegmentedDatagramSocket)
  strict private
  var
    FAddress: TQuicAddress;
    // its own flags and counters; the inbox has a lock of its own
    FLock: TCriticalSection;
    FInbox: ISupportQuicMemoryInbox;
    FPeers: TList<ISupportQuicMemoryInbox>;
    FPeerAddresses: TList<TQuicAddress>;
    FWritable, FWoken, FClosed, FInstant: Boolean;
    FFlipOnWriteWait: Boolean;
    FSendCallsAtFlip, FWriteWaitsAtFlip: Int32;
    FLastWait: TQuicDuration;
    FSendCalls, FWriteWaits, FCloseCalls, FCallsAfterClose, FSendsAtFault: Int32;
    FFaultReceive, FRaisedReceive, FFaultClose, FFaultWake: Boolean;
    FDropping, FStalling, FStalled: Boolean;
    FWakeCalls: Int32;
    FPasses: ISupportQuicCounter;
    // set while no wait is to be held
    FResume: TEvent;
    FReceiveThread, FCloseThread: TThreadID;
    FCloseHook: TThreadMethod;
    FSent: TList<TBytes>;
    FSentTo: TList<TQuicAddress>;
    FSentEcn: TList<TQuicEcn>;
    FEcnCapable: Boolean;
    FMayFragment: TQuicDatagramSocketCapabilities;
    FSegmentLimit: Int32;
    // the datagrams of each TrySend and TrySendSegments call
    FCalls: TList<Int32>;
    FSegmentedCalls: Int32;
    FReceivedLocal: TQuicAddress;
    function SendOne(const AData: TBytes; AOffset, ALength: Int32; const ARemote: TQuicAddress;
      AEcn: TQuicEcn): TQuicDatagramSendStatus;
    procedure AddPeer(APeer: TSupportQuicMemorySocket);
    // under the inbox lock
    procedure NoteCall;
  public
    constructor Create(const AAddress: TQuicAddress);
    destructor Destroy; override;
    /// <summary>Each gets what the other sends.</summary>
    class procedure Join(AFirst, ASecond: TSupportQuicMemorySocket); static;
    function LocalAddress: TQuicAddress;
    function TrySend(const AData: TBytes; AOffset, ALength: Int32; const ARemote: TQuicAddress;
      AEcn: TQuicEcn): TQuicDatagramSendStatus;
    function TryReceive(const ABuffer: TBytes; out ALength: Int32; out ARemote: TQuicAddress;
      out AInfo: TQuicDatagramInfo): Boolean;
    function Wait(ATimeout: TQuicDuration; AWantWrite: Boolean): Boolean;
    function Capabilities: TQuicDatagramSocketCapabilities;
    procedure Wake;
    procedure Close;
    function SegmentLimit: Int32;
    function TrySendSegments(const AData: TBytes; AOffset, ALength, ASegmentSize: Int32;
      const ARemote: TQuicAddress; AEcn: TQuicEcn): TQuicDatagramSendStatus;
    procedure SetSegmentLimit(AValue: Int32);
    /// <summary>The local address TryReceive reports from now on; the bound one until
    /// then.</summary>
    procedure SetReceivedLocal(const ALocal: TQuicAddress);
    /// <summary>The TrySend and TrySendSegments calls.</summary>
    function Calls: Int32;
    /// <summary>The datagrams the AIndex-th of those calls carried.</summary>
    function CallSegments(AIndex: Int32): Int32;
    /// <summary>How many of those calls were TrySendSegments, one-datagram ones included.</summary>
    function SegmentedCalls: Int32;
    procedure SetWritable(AValue: Boolean);
    /// <summary>Makes the socket writable inside the next Wait that asks for writability, and
    /// notes what it had counted by then.</summary>
    procedure SetWritableOnWriteWait;
    /// <summary>The SendCalls at that flip; 0 before it.</summary>
    function SendCallsAtFlip: Int32;
    /// <summary>The waits for writability at that flip, the flipping one included; 0 before
    /// it.</summary>
    function WriteWaitsAtFlip: Int32;
    /// <summary>Gives the socket the Ecn capability, or takes it away.</summary>
    procedure SetEcn(AValue: Boolean);
    /// <summary>The families the socket reports MayFragmentIpv4 and MayFragmentIpv6 for: the
    /// don't-fragment option did not take. Other capabilities in AFamilies are
    /// ignored.</summary>
    procedure SetMayFragment(AFamilies: TQuicDatagramSocketCapabilities);
    /// <summary>The codepoint the AIndex-th TrySend was given.</summary>
    function SentEcn(AIndex: Int32): TQuicEcn;
    /// <summary>While set, a datagram is taken as sent and reaches nobody.</summary>
    procedure SetDropping(AValue: Boolean);
    /// <summary>Holds the next Wait, and those after it, until Resume.</summary>
    procedure Stall;
    procedure Resume;
    /// <summary>Whether a Wait is being held.</summary>
    function Stalled: Boolean;
    /// <summary>The Waits entered, one per pass of the loop that owns the socket.</summary>
    function Passes: Int32;
    /// <summary>Ends the wait under way, or the next one, as a Wake does, but is not counted
    /// in WakeCalls.</summary>
    procedure Nudge;
    /// <summary>
    /// True once the I/O thread that owns the socket has made a whole pass that began after
    /// the call: it took the requests posted before the call, read the datagrams that were in
    /// the inbox, routed their events, published the state and flushed what all of it
    /// produced. False at once when the inbox holds more datagrams than one pass reads. It
    /// says nothing of verdict threads, of timers that fire later or of the peer. Not for a
    /// socket whose thread Stall holds, nor one whose loop has ended: it returns False after
    /// ATimeoutMs.
    /// </summary>
    function Quiesce(ATimeoutMs: Int32): Boolean;
    /// <summary>While set, Wait never blocks: it returns at once, whether or not a datagram is
    /// in, a wake came, or writability was asked for and is set.</summary>
    procedure SetInstant(AValue: Boolean);
    /// <summary>The time the last Wait was asked to wait, in microseconds, as given; 0 or
    /// less asks for no wait.</summary>
    function LastWait: TQuicDuration;
    function WakeCalls: Int32;
    /// <summary>Puts a datagram in the inbox, as if from ASource.</summary>
    procedure Deliver(const AData: TBytes; const ASource: TQuicAddress); overload;
    /// <summary>The same, arriving with the codepoint AEcn; a socket without the Ecn
    /// capability reads it as NotEct.</summary>
    procedure Deliver(const AData: TBytes; const ASource: TQuicAddress; AEcn: TQuicEcn);
      overload;
    /// <summary>The datagrams not yet taken.</summary>
    function Waiting: Int32;
    function SendCalls: Int32;
    /// <summary>The bytes of the AIndex-th TrySend.</summary>
    function SendData(AIndex: Int32): TBytes;
    /// <summary>The address the AIndex-th TrySend was given.</summary>
    function SendRemote(AIndex: Int32): TQuicAddress;
    /// <summary>Makes every TryReceive from now on raise.</summary>
    procedure FailReceive;
    /// <summary>Makes Close raise, after it is counted.</summary>
    procedure FailClose;
    /// <summary>Makes Wake raise, after it is counted, and wake nothing, while AValue.</summary>
    procedure FailWake(AValue: Boolean);
    /// <summary>A method Close calls, on the thread that closes, once the close is counted and
    /// before it returns or raises.</summary>
    procedure SetCloseHook(const AHook: TThreadMethod);
    /// <summary>Whether TryReceive has raised.</summary>
    function HasRaised: Boolean;
    /// <summary>The sends made before the first raise from TryReceive.</summary>
    function SendCallsAtFault: Int32;
    function CloseCalls: Int32;
    /// <summary>The calls of any method made after the first Close.</summary>
    function CallsAfterClose: Int32;
    function ReceiveThread: TThreadID;
    function CloseThread: TThreadID;
  end;

  /// <summary>
  /// A socket set over memory sockets: a wait gives each a wait of no time, asking room of the
  /// one named, and lists those with a datagram waiting. It keeps the index the last wait asked
  /// room of. Remove takes a socket out without closing it; Add takes a memory socket alone.
  /// </summary>
  TSupportQuicMemorySocketSet = class(TInterfacedObject, IQuicDatagramSocketSet)
  strict private
  var
    FSockets: TList<IQuicDatagramSocket>;
    FLastWriteIndex: Int32;
    procedure CheckIndex(AIndex: Int32);
  public
    constructor Create(const ASockets: array of IQuicDatagramSocket);
    destructor Destroy; override;
    function LastWriteIndex: Int32;
    function Count: Int32;
    function Socket(AIndex: Int32): IQuicDatagramSocket;
    function Segmented(AIndex: Int32): IQuicSegmentedDatagramSocket;
    function Batched(AIndex: Int32): IQuicBatchReceiveDatagramSocket;
    function IndexOf(const ALocal: TQuicAddress): Int32;
    procedure Add(const ASocket: IQuicDatagramSocket);
    procedure Remove(const ALocal: TQuicAddress);
    function Wait(ATimeout: TQuicDuration; AWriteIndex: Int32;
      var AReadable: TArray<Boolean>): Boolean;
    procedure Wake;
    procedure Close;
  end;

  /// <summary>
  /// Passes every call to a socket and is only an IQuicDatagramSocket, as a custom socket is that
  /// does not segment a send.
  /// </summary>
  TSupportQuicPlainSocket = class(TInterfacedObject, IQuicDatagramSocket)
  strict private
  var
    FInner: IQuicDatagramSocket;
  public
    constructor Create(const AInner: IQuicDatagramSocket);
    function LocalAddress: TQuicAddress;
    function TrySend(const AData: TBytes; AOffset, ALength: Int32; const ARemote: TQuicAddress;
      AEcn: TQuicEcn): TQuicDatagramSendStatus;
    function TryReceive(const ABuffer: TBytes; out ALength: Int32; out ARemote: TQuicAddress;
      out AInfo: TQuicDatagramInfo): Boolean;
    function Wait(ATimeout: TQuicDuration; AWantWrite: Boolean): Boolean;
    function Capabilities: TQuicDatagramSocketCapabilities;
    procedure Wake;
    procedure Close;
  end;

  /// <summary>Waits, then wakes a socket.</summary>
  TSupportQuicWakeThread = class(TThread)
  strict private
  var
    FSocket: IQuicDatagramSocket;
    FDelayMs: Int32;
    FNever: TEvent;
  protected
    procedure Execute; override;
  public
    constructor Create(const ASocket: IQuicDatagramSocket; ADelayMs: Int32);
    destructor Destroy; override;
  end;

  /// <summary>A clock that stands still at the instant it was made, so that no timer of what it
  /// drives expires.</summary>
  TSupportQuicFixedClock = class(TInterfacedObject, IQuicMonotonicClock)
  strict private
  var
    FInstant: TQuicInstant;
  public
    constructor Create;
    function Now: TQuicInstant;
  end;

  /// <summary>A monotonic clock that moves only when a test says so.</summary>
  ISupportQuicManualClock = interface(IQuicMonotonicClock)
    ['{701C8A9B-9033-4DA6-8791-45BDE38C72B2}']
    procedure Advance(AMicros: UInt64);
    /// <summary>Moves to AInstant when it is later.</summary>
    procedure AdvanceTo(AInstant: TQuicInstant);
  end;

  /// <summary>The ticks of TlsLib read from a manual clock.</summary>
  TSupportQuicManualTicks = class sealed(TInterfacedObject, ITlsMonotonicClock)
  strict private
  var
    FClock: ISupportQuicManualClock;
  public
    constructor Create(const AClock: ISupportQuicManualClock);
    function NowMonotonicMillis: Int64;
  end;

  /// <summary>A manual clock that any thread may read and a test advance.</summary>
  TSupportQuicManualClock = class sealed(TInterfacedObject, ISupportQuicManualClock)
  public
  const
    /// <summary>The instant the clock starts at, in microseconds.</summary>
    StartMicros = 1000000000;
  strict private
  var
    FLock: TCriticalSection;
    FNow: TQuicInstant;
  public
    constructor Create;
    destructor Destroy; override;
    function Now: TQuicInstant;
    procedure Advance(AMicros: UInt64);
    procedure AdvanceTo(AInstant: TQuicInstant);
  end;

  /// <summary>A monotonic clock of the system that counts its calls.</summary>
  TSupportQuicCountingClock = class(TInterfacedObject, IQuicMonotonicClock)
  strict private
  var
    FCalls: Int32;
    FLock: TCriticalSection;
  public
    constructor Create;
    destructor Destroy; override;
    function Now: TQuicInstant;
    function Calls: Int32;
  end;

  /// <summary>A monotonic clock of the system which, while armed, raises on every thread but
  /// the one that called it first: for an owner, its I/O thread, so that only its verdict threads
  /// meet the fault.</summary>
  TSupportQuicRaisingClock = class(TInterfacedObject, IQuicMonotonicClock)
  strict private
  var
    FLock: TCriticalSection;
    FArmed, FCalled: Boolean;
    FFirst, FRaisedOn: TThreadID;
    FRaised: Int32;
  public
    constructor Create;
    destructor Destroy; override;
    function Now: TQuicInstant;
    procedure Arm(AValue: Boolean);
    /// <summary>The calls that raised.</summary>
    function Raised: Int32;
    /// <summary>The thread of the last call that raised.</summary>
    function RaisedOn: TThreadID;
  end;

  TSupportQuicResolveHook = procedure(AIndex: Int32) of object;

  /// <summary>
  /// A verdict resolver a test scripts call by call, by the order the calls come in: without a
  /// word every call accepts at once. A call may be held until the test releases it, may reject,
  /// raise or ask another resolver, and may run a method of the test before it answers.
  /// </summary>
  TSupportQuicResolver = class(TInterfacedObject, IQuicPeerVerdictResolver)
  public
  const
    MaxCalls = 32;
    /// <summary>A held call that no test releases ends by itself after this.</summary>
    GateTimeoutMs = 30000 * TSupportQuicNetScale.Time;
  strict private
  type
    TCall = record
      Held, Rejects, Raises, Done: Boolean;
      Alert: Byte;
      Gate: TEvent;
      Context: TQuicPeerVerdictContext;
      ThreadId: TThreadID;
    end;
  var
    FLock: TCriticalSection;
    FCalls: array [0 .. MaxCalls - 1] of TCall;
    FEntered, FReturned: Int32;
    FDestroyed: ISupportQuicCounter;
    function Reaches(var ACount: Int32; AWanted, ATimeoutMs: Int32): Boolean;
  public
  var
    OnResolve: TSupportQuicResolveHook;
    /// <summary>Asked for the answer instead of the script, when set.</summary>
    Inner: IQuicPeerVerdictResolver;
    constructor Create; overload;
    /// <summary>The destructor counts one on ADestroyed.</summary>
    constructor Create(const ADestroyed: ISupportQuicCounter); overload;
    destructor Destroy; override;
    function Resolve(const AContext: TQuicPeerVerdictContext; out AAlert: Byte): Boolean;
    procedure Hold(AIndex: Int32);
    procedure HoldAll;
    procedure Reject(AIndex: Int32; AAlert: Byte);
    procedure Fault(AIndex: Int32);
    procedure Release(AIndex: Int32);
    /// <summary>Releases every call, those to come too.</summary>
    procedure ReleaseAll;
    /// <summary>Whether that many calls came, waiting for them.</summary>
    function WaitEntered(ACount: Int32): Boolean;
    function WaitReturned(ACount: Int32): Boolean;
    function Entered: Int32;
    function Returned: Int32;
    /// <summary>Per call, in order: that it entered, whether it is held or was released, and
    /// whether it returned, then the totals entered and returned.</summary>
    function Describe: string;
    function Context(AIndex: Int32): TQuicPeerVerdictContext;
    function ThreadId(AIndex: Int32): TThreadID;
  end;

  /// <summary>A host resolver that answers from a table, counts its calls and keeps the last
  /// arguments. A host without an answer is not found. Called from several threads.</summary>
  TSupportQuicFakeHostResolver = class(TInterfacedObject, IQuicHostResolver)
  strict private
  type
    TRule = record
      Addresses: TArray<TQuicAddress>;
      Error: TQuicResolveError;
      Succeeds: Boolean;
      Raises: Boolean;
    end;
  var
    FLock: TCriticalSection;
    FRules: TDictionary<string, TRule>;
    FCalls: Int32;
    FLastHost: string;
    FLastPort: UInt16;
    FLastTimeoutMs: Int32;
    function GetCalls: Int32;
    function GetLastHost: string;
    function GetLastPort: UInt16;
    function GetLastTimeoutMs: Int32;
  public
    constructor Create;
    destructor Destroy; override;
    /// <summary>AHost resolves to AAddresses.</summary>
    procedure Answer(const AHost: string; const AAddresses: TArray<TQuicAddress>);
    /// <summary>AHost does not resolve, for the reason AError.</summary>
    procedure Fail(const AHost: string; AError: TQuicResolveError);
    /// <summary>The call for AHost raises EQuicArgumentException.</summary>
    procedure RaiseFor(const AHost: string);
    function TryResolve(const AHost: string; APort: UInt16; ATimeoutMs: Int32;
      out AAddresses: TArray<TQuicAddress>; out AError: TQuicResolveError): Boolean;
    property Calls: Int32 read GetCalls;
    property LastHost: string read GetLastHost;
    property LastPort: UInt16 read GetLastPort;
    property LastTimeoutMs: Int32 read GetLastTimeoutMs;
  end;

  /// <summary>A token store that notes the server names it is asked for a token or a ticket
  /// version, shared with its factory. Called from the I/O thread.</summary>
  TSupportQuicRecordingTokenStore = class(TInterfacedObject, ITokenStore, ITokenStoreFactory)
  strict private
  var
    FLock: TCriticalSection;
    FInner: ITokenStore;
    FNames: TStringList;
    procedure Note(const AServerName: string);
  public
    constructor Create;
    destructor Destroy; override;
    function CreateStore: ITokenStore;
    procedure Store(const AServerName: string; ANegotiatedVersion: UInt32; const AToken: TBytes);
    function TryTake(const AServerName: string; AVersion: UInt32; out AToken: TBytes): Boolean;
    procedure RememberTicketVersion(const AServerName: string; AVersion: UInt32);
    function TryGetTicketVersion(const AServerName: string; out AVersion: UInt32): Boolean;
    /// <summary>Whether the store was asked about AServerName, as written.</summary>
    function WasAsked(const AServerName: string): Boolean;
  end;

  ISupportQuicFetcher = interface(IHttpFetcher)
    ['{7DD21E2D-159B-4074-8904-FADEBD19D34A}']
    function Requests: Int32;
    /// <summary>The time the last request was given, in milliseconds.</summary>
    function LastTimeoutMs: Int32;
  end;

  /// <summary>An HTTP fetcher that answers every request with one body, or with nothing. It
  /// can take longer than the time it is given: it then moves a manual clock by that time and
  /// the overrun, and answers.</summary>
  TSupportQuicFetcher = class(TInterfacedObject, ISupportQuicFetcher)
  strict private
  var
    FLock: TCriticalSection;
    FBody: TBytes;
    FOverrunMs, FRequests, FLastTimeoutMs: Int32;
    FClock: ISupportQuicManualClock;
    function Answer(ATimeoutMs: Cardinal; out AResponse: TBytes): Boolean;
  public
  var
    /// <summary>Called on the thread of a request once the clock moved, before the
    /// answer.</summary>
    AfterAdvance: TThreadMethod;
    /// <summary>Answers at once.</summary>
    constructor Create(const ABody: TBytes); overload;
    /// <summary>Moves AClock by the time a request is given and AOverrunMs more, then
    /// answers.</summary>
    constructor Create(const ABody: TBytes; const AClock: ISupportQuicManualClock;
      AOverrunMs: Int32); overload;
    destructor Destroy; override;
    function Get(const AUrl: string; ATimeoutMs: Cardinal; AMaxBytes: Int32;
      out AResponse: TBytes): Boolean;
    function Post(const AUrl, AContentType: string; const ABody: TBytes; ATimeoutMs: Cardinal;
      AMaxBytes: Int32; out AResponse: TBytes): Boolean;
    function Requests: Int32;
    function LastTimeoutMs: Int32;
  end;

  /// <summary>A live revocation check of TlsLib, which notes the role it was asked about. It
  /// owns the checker.</summary>
  TSupportQuicRevocationCheck = class(TObject)
  strict private
  var
    FChecker: TLiveRevocationChecker;
    FDestroyed: ISupportQuicCounter;
    function Resolve(const AContext: TCertificateVerdictContext;
      out ARejectAlert: TTlsAlertDescription): Boolean;
  public
  var
    Calls: Int32;
    /// <summary>What the last call was told the certificate's holder is.</summary>
    AskedOfAServer, AskedOfAClient: Boolean;
    /// <summary>The monotonic time of the last answer.</summary>
    ReturnedAt: Int64;
    /// <summary>The test holds a call until it sets this, when it is set.</summary>
    Gate: TEvent;
    constructor Create(const AFetcher: IHttpFetcher; AHard: Boolean); overload;
    /// <summary>The destructor counts one on ADestroyed.</summary>
    constructor Create(const AFetcher: IHttpFetcher; AHard: Boolean;
      const ADestroyed: ISupportQuicCounter); overload;
    /// <summary>The check measures the budget it has left on ATicks.</summary>
    constructor Create(const AFetcher: IHttpFetcher; AHard: Boolean;
      const ADestroyed: ISupportQuicCounter; const ATicks: ITlsMonotonicClock); overload;
    destructor Destroy; override;
    /// <summary>The check as a resolver through the facade; when AOwning, it frees this object
    /// with its last reference.</summary>
    function Resolver(AOwning: Boolean): IQuicPeerVerdictResolver;
  end;

  /// <summary>Counts the key updates the connections of an endpoint saw, by side of the
  /// update.</summary>
  TSupportQuicKeyUpdateCounter = class(TInterfacedObject, IQuicTraceSinkFactory,
    IQuicTraceSink)
  strict private
  var
    FLock: TCriticalSection;
    FLocalUpdates, FPeerUpdates, FDiscards: Int32;
  public
    constructor Create;
    destructor Destroy; override;
    function CreateSink(AHandle: TQuicConnectionHandle): IQuicTraceSink;
    procedure Write(const AEvent: TQuicTraceEvent);
    function LocalUpdates: Int32;
    function PeerUpdates: Int32;
    /// <summary>The discards of a previous phase noted after the first update: the discard
    /// that a new phase makes of the keys it replaces comes before the update that names it,
    /// so it is not counted for the first.</summary>
    function DiscardsAfterUpdate: Int32;
  end;

  /// <summary>Notes the ECN states of the connections of an endpoint, as their traces name them
  /// ("testing", "unknown", "capable", "failed"), in order.</summary>
  TSupportQuicEcnTrace = class(TInterfacedObject, IQuicTraceSinkFactory, IQuicTraceSink)
  strict private
  var
    FLock: TCriticalSection;
    FStates: TStringList;
  public
    constructor Create;
    destructor Destroy; override;
    function CreateSink(AHandle: TQuicConnectionHandle): IQuicTraceSink;
    procedure Write(const AEvent: TQuicTraceEvent);
    /// <summary>Whether a connection ever reached the state.</summary>
    function Reached(const AState: string): Boolean;
    /// <summary>The state noted last; empty when none was.</summary>
    function Last: string;
  end;
  /// <summary>Runs a method on a thread of its own and keeps what it raised.</summary>
  TSupportQuicCallThread = class(TThread)
  strict private
  var
    FCall: TThreadMethod;
    FDone: TEvent;
  protected
    procedure Execute; override;
  public
  var
    RaisedClass: TClass;
    RaisedMessage: string;
    constructor Create(const ACall: TThreadMethod);
    destructor Destroy; override;
    /// <summary>Whether the method has returned, waiting at most ATimeoutMs.</summary>
    function Returned(ATimeoutMs: Int32): Boolean;
  end;

  /// <summary>The configurations of the network suites: the facade's, and the manual ones a
  /// test asks transport limits of.</summary>
  TSupportQuicNetConfigs = class sealed(TObject)
  public
  const
    ServerName = 'localhost';
    /// <summary>The protocol TSupportQuicTls.Alpn holds.</summary>
    Protocol = 'hq-test';
  public
    /// <summary>AEndpoint with path MTU discovery on or off, the rest as it is.</summary>
    class function WithPathMtu(const AEndpoint: IQuicEndpointConfig;
      AEnabled: Boolean): IQuicEndpointConfig; static;
    /// <summary>The facade's client over the test root, with path MTU discovery off, so that
    /// every datagram of a test is 1200 bytes; a test of discovery builds its own.</summary>
    class function FacadeClient(const AOptions: TQuicLibOptions): TQuicClientSetup; static;
    /// <summary>The facade's server over the test leaf, offering AAlpn.</summary>
    class function FacadeServer(const AAlpn: TArray<string>;
      const AOptions: TQuicLibOptions): TQuicServerSetup; static;
    class function Options(AEarlyData: Boolean; const ATransport: IQuicTransportConfig;
      const ATrace: IQuicTraceSinkFactory): TQuicLibOptions; static;
    /// <summary>ATrace may be nil.</summary>
    class procedure Client(AEarlyData: Boolean; const ATrace: IQuicTraceSinkFactory;
      out AEndpoint: IQuicEndpointConfig; out AConfig: IQuicClientConfig); static;
    /// <summary>The facade's client whose endpoint keeps its tokens in AStore.</summary>
    class procedure ClientWithTokenStore(const AStore: ITokenStoreFactory;
      out AEndpoint: IQuicEndpointConfig; out AConfig: IQuicClientConfig); static;
    class procedure Server(AEarlyData: Boolean; const ATrace: IQuicTraceSinkFactory;
      out AEndpoint: IQuicEndpointConfig; out AConfig: IQuicServerConfig); static;
    /// <summary>A server of the manual path whose connections take ATransport.</summary>
    /// <summary>A server that offers the preferred addresses given (RFC 9000 9.6).</summary>
    class procedure ServerWithPreferred(const AIpv4, AIpv6: TQuicAddress;
      out AEndpoint: IQuicEndpointConfig; out AConfig: IQuicServerConfig); static;
    class procedure ServerWithTransport(const ATransport: IQuicTransportConfig;
      out AEndpoint: IQuicEndpointConfig; out AConfig: IQuicServerConfig); overload; static;
    class procedure ClientWithTransport(const ATransport: IQuicTransportConfig;
      out AEndpoint: IQuicEndpointConfig; out AConfig: IQuicClientConfig); overload; static;
    /// <summary>The facade's server, 0-RTT when AEarlyData, whose connections take
    /// ATransport.</summary>
    class procedure ServerWithTransport(AEarlyData: Boolean;
      const ATransport: IQuicTransportConfig; out AEndpoint: IQuicEndpointConfig;
      out AConfig: IQuicServerConfig); overload; static;
    /// <summary>The facade's client, 0-RTT when AEarlyData, whose connections take
    /// ATransport.</summary>
    class procedure ClientWithTransport(AEarlyData: Boolean;
      const ATransport: IQuicTransportConfig; out AEndpoint: IQuicEndpointConfig;
      out AConfig: IQuicClientConfig); overload; static;
    /// <summary>The facade's server, 0-RTT, offering AAlpn alone.</summary>
    class procedure ServerWithAlpn(const AAlpn: TArray<string>;
      out AEndpoint: IQuicEndpointConfig; out AConfig: IQuicServerConfig); static;
    /// <summary>A transport that advertises AFrame as max_datagram_frame_size, holds
    /// ASendBuffer charged bytes of datagrams to send, the default when 0, and does not pace, so
    /// that the early packets of a connection leave together.</summary>
    class function DatagramTransport(AFrame: UInt64; ASendBuffer: Int32): IQuicTransportConfig;
      static;
    /// <summary>A client that parks on the server certificate.</summary>
    class procedure ParkingClient(out AEndpoint: IQuicEndpointConfig;
      out AConfig: IQuicClientConfig); overload; static;
    /// <summary>The same with a verdict deadline of its TLS configuration, on live revocation
    /// with a Hard posture when ALive. ATransport may be nil.</summary>
    class procedure ParkingClient(ADeadlineMs: Cardinal; ALive: Boolean;
      const ATransport: IQuicTransportConfig; out AEndpoint: IQuicEndpointConfig;
      out AConfig: IQuicClientConfig); overload; static;
    /// <summary>A server that asks for a client certificate, without requiring one, and parks
    /// on it, and a client that has one.</summary>
    class procedure ParkingServer(out AEndpoint: IQuicEndpointConfig;
      out AConfig: IQuicServerConfig); overload; static;
    class procedure ParkingServer(ADeadlineMs: Cardinal; const ATrace: IQuicTraceSinkFactory;
      out AEndpoint: IQuicEndpointConfig; out AConfig: IQuicServerConfig); overload; static;
    class procedure CertifiedClient(out AEndpoint: IQuicEndpointConfig;
      out AConfig: IQuicClientConfig); static;
    /// <summary>The chain of the live revocation vector, leaf and issuer.</summary>
    class function LiveCredential: TTlsCredential; static;
    /// <summary>A server that presents it, and a client that trusts its root and parks on
    /// it.</summary>
    class procedure LiveServer(out AEndpoint: IQuicEndpointConfig;
      out AConfig: IQuicServerConfig); static;
    class procedure LiveParkingClient(ADeadlineMs: Cardinal;
      out AEndpoint: IQuicEndpointConfig; out AConfig: IQuicClientConfig); static;
    /// <summary>A server that requires a client certificate of that root and parks on it, and a
    /// client that presents the chain.</summary>
    class procedure LiveParkingServer(out AEndpoint: IQuicEndpointConfig;
      out AConfig: IQuicServerConfig); static;
    class procedure LiveCertifiedClient(out AEndpoint: IQuicEndpointConfig;
      out AConfig: IQuicClientConfig); static;
  end;

  /// <summary>
  /// A client and a server over a pair of memory sockets. The test may keep the objects and
  /// release the pair first.
  /// </summary>
  TSupportQuicNetPair = class(TObject)
  public
  const
    /// <summary>A generous bound for a step that must happen.</summary>
    TimeoutMs = 20000 * TSupportQuicNetScale.Time;
    ClientPort = 50000;
    ServerPort = 4433;
  var
    ServerClock: IQuicMonotonicClock;
    Client: IQuicClient;
    Server: IQuicServer;
    /// <summary>A pair of the facade's configurations, 0-RTT in both when
    /// AEarlyData.</summary>
    constructor Create(AEarlyData: Boolean = False);
    constructor CreateWith(const AClientEndpoint: IQuicEndpointConfig;
      const AClientConfig: IQuicClientConfig; const AServerEndpoint: IQuicEndpointConfig;
      const AServerConfig: IQuicServerConfig);
    /// <summary>The same over sockets that report they may fragment to AFamilies.</summary>
    constructor CreateFragmenting(AFamilies: TQuicDatagramSocketCapabilities;
      const AClientEndpoint: IQuicEndpointConfig;
      const AClientConfig: IQuicClientConfig; const AServerEndpoint: IQuicEndpointConfig;
      const AServerConfig: IQuicServerConfig);
    /// <summary>The same with verdict resolvers, either of which may be nil, and, when given, a
    /// clock for the client and one for the server.</summary>
    constructor CreateResolving(const AClientEndpoint: IQuicEndpointConfig;
      const AClientConfig: IQuicClientConfig; const AClientResolver: IQuicPeerVerdictResolver;
      const AServerEndpoint: IQuicEndpointConfig; const AServerConfig: IQuicServerConfig;
      const AServerResolver: IQuicPeerVerdictResolver;
      const AClientClock: IQuicMonotonicClock = nil;
      const AServerClock: IQuicMonotonicClock = nil);
    /// <summary>Aborts both and waits for their verdict threads, so the test releases the calls
    /// it holds first.</summary>
    destructor Destroy; override;
    function ClientAddress: TQuicAddress;
    function ServerAddress: TQuicAddress;
    function ClientSocket: TSupportQuicMemorySocket;
    function ServerSocket: TSupportQuicMemorySocket;
    /// <summary>A connection of Client whose handshake completed.</summary>
    function Connect: IQuicNetConnection;
    /// <summary>The next connection of Server; raises when none comes in time.</summary>
    function Accept: IQuicNetConnection;
  private
  var
    FMayFragment: TQuicDatagramSocketCapabilities;
    FClientSocket, FServerSocket: IQuicDatagramSocket;
    procedure Build(const AClientEndpoint: IQuicEndpointConfig;
      const AClientConfig: IQuicClientConfig; const AClientResolver: IQuicPeerVerdictResolver;
      const AServerEndpoint: IQuicEndpointConfig; const AServerConfig: IQuicServerConfig;
      const AServerResolver: IQuicPeerVerdictResolver;
      const AClientClock, AServerClock: IQuicMonotonicClock);
  end;

  /// <summary>Stream helpers of the network suites. Each raises when the bytes do not come in
  /// time.</summary>
  TSupportQuicNetStreams = class sealed(TObject)
  public
    class function Open(const AConnection: IQuicNetConnection;
      ADirection: TQuicStreamDirection): IQuicNetStream; static;
    /// <summary>ConnectEarly with no early streams, for the suites that open their streams
    /// themselves after it.</summary>
    class function ConnectEarly(const AClient: IQuicClient; const ARemote: TQuicAddress;
      const AServerName: string; ATimeoutMs: Int32): IQuicNetConnection; static;
    class function Accept(const AConnection: IQuicNetConnection): IQuicNetStream; static;
    class procedure Send(const AStream: IQuicNetStream; const AData: TBytes;
      AFinish: Boolean); static;
    /// <summary>Everything up to the end of the stream.</summary>
    class function ReceiveAll(const AStream: IQuicNetStream): TBytes; static;
    /// <summary>At least ACount bytes.</summary>
    class function Receive(const AStream: IQuicNetStream; ACount: Int32): TBytes; static;
    class function Pattern(ALength: Int32; ASeed: Byte): TBytes; static;
    /// <summary>Waits for an event of AKind among the next ones; False when none comes in
    /// time.</summary>
    class function WaitEvent(const AConnection: IQuicNetConnection;
      AKind: TQuicConnectionEventKind): Boolean; static;
  end;

  /// <summary>Addresses on the loopback interface.</summary>
  TSupportQuicLoopback = class sealed(TObject)
  public
    class function Address(AFamily: TQuicAddressFamily; APort: UInt16): TQuicAddress; static;
    /// <summary>Why this host has no IPv6 loopback address; empty when it has one, and for
    /// every other failure, which is the test's to report.</summary>
    class function WhyNoIPv6: string; static;
    /// <summary>The socket options of the sockets a test lets the client or server open: the
    /// defaults, where the emulated system can pass the control data of segmentation and
    /// coalescing (NoSegmentReason), else without either.</summary>
    class function Options: TQuicUdpSocketOptions; static;
    /// <summary>A UDP socket bound to ALocal, to hand to a client or server in place of an address.
    /// Where the emulated system cannot pass the segment size (NoSegmentReason) it does not
    /// segment.</summary>
    class function OpenSocket(const ALocal: TQuicAddress;
      ADualStack: Boolean = False): IQuicSegmentedDatagramSocket; overload; static;
    /// <summary>The same on the loopback address of AFamily.</summary>
    class function OpenSocket(AFamily: TQuicAddressFamily;
      APort: UInt16): IQuicSegmentedDatagramSocket; overload; static;
  end;

  /// <summary>A system that emulates the system calls of the test process, as the user-mode
  /// emulation of some workflow legs does: the workflow sets QUICLIB_QEMU_USER=true there, and
  /// every other host leaves it unset.</summary>
  TSupportQuicQemuUser = class sealed(TObject)
  public
  const
    /// <summary>The environment variable that says so.</summary>
    EnvVar = 'QUICLIB_QEMU_USER';
    /// <summary>Why a big-endian process cannot mark a datagram there.</summary>
    NoMarkReason = 'the emulated system passes the IP_TOS and IPV6_TCLASS control data to the ' +
      'host without byte-swapping: a big-endian int arrives as a value above 255, the host ' +
      'refuses it, and the datagram goes out unmarked; and a received traffic class reads ' +
      'byte-swapped';
    /// <summary>Why a big-endian process cannot segment a send there.</summary>
    NoSegmentReason = 'the emulated system passes UDP_SEGMENT control data to the host without ' +
      'byte-swapping: the host reads another segment size';
    /// <summary>Why an IPv6 socket cannot ask not to fragment there.</summary>
    NoIPv6DontFragmentReason = 'the emulated system does not pass IPV6_DONTFRAG to the host; ' +
      'its setsockopt answers ENOPROTOOPT';
    /// <summary>True when the process runs on such a system: the variable is the word
    /// true, and nothing else counts.</summary>
    class function IsActive: Boolean; static;
    /// <summary>True when it does and the process is big-endian.</summary>
    class function IsActiveBigEndian: Boolean; static;
  end;

implementation

const
  MicrosPerMilli = 1000;

{ TSupportQuicMemoryInbox }

constructor TSupportQuicMemoryInbox.Create;
begin
  inherited Create;
  FLock := TCriticalSection.Create;
  FSignal := TEvent.Create(nil, False, False, '');
  FItems := TList<TSupportQuicMemoryDatagram>.Create;
end;

destructor TSupportQuicMemoryInbox.Destroy;
begin
  FItems.Free;
  FSignal.Free;
  FLock.Free;
  inherited Destroy;
end;

procedure TSupportQuicMemoryInbox.Push(const AData: TBytes; const ASource: TQuicAddress;
  AEcn: TQuicEcn);
var
  LDatagram: TSupportQuicMemoryDatagram;
begin
  LDatagram.Data := System.Copy(AData);
  LDatagram.Source := ASource;
  LDatagram.Ecn := AEcn;
  FLock.Acquire;
  try
    FItems.Add(LDatagram);
  finally
    FLock.Release;
  end;
  FSignal.SetEvent;
end;

function TSupportQuicMemoryInbox.TryTake(out ADatagram: TSupportQuicMemoryDatagram): Boolean;
begin
  ADatagram := Default(TSupportQuicMemoryDatagram);
  FLock.Acquire;
  try
    Result := FItems.Count > 0;
    if Result then
    begin
      ADatagram := FItems[0];
      FItems.Delete(0);
    end;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicMemoryInbox.Count: Int32;
begin
  FLock.Acquire;
  try
    Result := FItems.Count;
  finally
    FLock.Release;
  end;
end;

procedure TSupportQuicMemoryInbox.Wake;
begin
  FSignal.SetEvent;
end;

procedure TSupportQuicMemoryInbox.WaitFor(ATimeoutMs: Cardinal);
begin
  FSignal.WaitFor(ATimeoutMs);
end;

{ TSupportQuicMemorySocket }

constructor TSupportQuicMemorySocket.Create(const AAddress: TQuicAddress);
begin
  inherited Create;
  FAddress := AAddress;
  FReceivedLocal := AAddress;
  FLock := TCriticalSection.Create;
  FInbox := TSupportQuicMemoryInbox.Create;
  FPeers := TList<ISupportQuicMemoryInbox>.Create;
  FPeerAddresses := TList<TQuicAddress>.Create;
  FWritable := True;
  FResume := TEvent.Create(nil, True, True, '');
  FPasses := TSupportQuicCounter.Create;
  FSent := TList<TBytes>.Create;
  FSentTo := TList<TQuicAddress>.Create;
  FSentEcn := TList<TQuicEcn>.Create;
  FCalls := TList<Int32>.Create;
  FSegmentLimit := 1;
end;

destructor TSupportQuicMemorySocket.Destroy;
begin
  FCalls.Free;
  FSentEcn.Free;
  FResume.Free;
  FPeerAddresses.Free;
  FPeers.Free;
  FLock.Free;
  FSent.Free;
  FSentTo.Free;
  inherited Destroy;
end;

class procedure TSupportQuicMemorySocket.Join(AFirst, ASecond: TSupportQuicMemorySocket);
begin
  AFirst.AddPeer(ASecond);
  ASecond.AddPeer(AFirst);
end;

procedure TSupportQuicMemorySocket.AddPeer(APeer: TSupportQuicMemorySocket);
begin
  FLock.Acquire;
  try
    FPeers.Add(APeer.FInbox);
    FPeerAddresses.Add(APeer.FAddress);
  finally
    FLock.Release;
  end;
end;

procedure TSupportQuicMemorySocket.NoteCall;
begin
  if FClosed then
    Inc(FCallsAfterClose);
end;

function TSupportQuicMemorySocket.LocalAddress: TQuicAddress;
begin
  FLock.Acquire;
  try
    NoteCall;
    Result := FAddress;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicMemorySocket.SegmentLimit: Int32;
begin
  FLock.Acquire;
  try
    NoteCall;
    Result := FSegmentLimit;
  finally
    FLock.Release;
  end;
end;

procedure TSupportQuicMemorySocket.SetSegmentLimit(AValue: Int32);
begin
  FLock.Acquire;
  try
    FSegmentLimit := AValue;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicMemorySocket.Calls: Int32;
begin
  FLock.Acquire;
  try
    Result := FCalls.Count;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicMemorySocket.CallSegments(AIndex: Int32): Int32;
begin
  FLock.Acquire;
  try
    Result := FCalls[AIndex];
  finally
    FLock.Release;
  end;
end;

function TSupportQuicMemorySocket.SegmentedCalls: Int32;
begin
  FLock.Acquire;
  try
    Result := FSegmentedCalls;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicMemorySocket.TrySend(const AData: TBytes; AOffset, ALength: Int32;
  const ARemote: TQuicAddress; AEcn: TQuicEcn): TQuicDatagramSendStatus;
begin
  FLock.Acquire;
  try
    FCalls.Add(1);
  finally
    FLock.Release;
  end;
  Result := SendOne(AData, AOffset, ALength, ARemote, AEcn);
end;

function TSupportQuicMemorySocket.TrySendSegments(const AData: TBytes; AOffset, ALength,
  ASegmentSize: Int32; const ARemote: TQuicAddress; AEcn: TQuicEcn): TQuicDatagramSendStatus;
var
  LCount, LI, LPart: Int32;
  LWritable: Boolean;
begin
  if (AOffset < 0) or (ALength < 0) or (Int64(AOffset) + ALength > System.Length(AData)) then
    raise EQuicArgumentException.Create('bad span');
  if (ASegmentSize < 1) or (ALength < 1) or (ALength > TQuicEventLoop.MaxSegmentedBytes) then
    raise EQuicArgumentException.Create('bad segments');
  LCount := (ALength - 1) div ASegmentSize + 1;
  FLock.Acquire;
  try
    NoteCall;
    if LCount > FSegmentLimit then
      raise EQuicArgumentException.Create('more segments than the limit');
    FCalls.Add(LCount);
    Inc(FSegmentedCalls);
    LWritable := FWritable;
  finally
    FLock.Release;
  end;
  if not LWritable then
    Exit(TQuicDatagramSendStatus.WouldBlock);
  for LI := 0 to LCount - 1 do
  begin
    LPart := ALength - LI * ASegmentSize;
    if LPart > ASegmentSize then
      LPart := ASegmentSize;
    SendOne(AData, AOffset + LI * ASegmentSize, LPart, ARemote, AEcn);
  end;
  Result := TQuicDatagramSendStatus.Sent;
end;

function TSupportQuicMemorySocket.SendOne(const AData: TBytes; AOffset, ALength: Int32;
  const ARemote: TQuicAddress; AEcn: TQuicEcn): TQuicDatagramSendStatus;
var
  LData: TBytes;
  LWritable, LDropping: Boolean;
  LPeer: ISupportQuicMemoryInbox;
  LI: Int32;
  LArrives: TQuicEcn;
begin
  LData := System.Copy(AData, AOffset, ALength);
  LPeer := nil;
  FLock.Acquire;
  try
    NoteCall;
    Inc(FSendCalls);
    FSent.Add(LData);
    FSentTo.Add(ARemote);
    FSentEcn.Add(AEcn);
    // a socket that cannot mark sends NotEct whatever it is given
    LArrives := TQuicEcn.NotEct;
    if FEcnCapable then
      LArrives := AEcn;
    LWritable := FWritable;
    LDropping := FDropping;
    if FPeers.Count = 1 then
      LPeer := FPeers[0]
    else
      for LI := 0 to FPeers.Count - 1 do
        if FPeerAddresses[LI].Port = ARemote.Port then
          LPeer := FPeers[LI];
  finally
    FLock.Release;
  end;
  if not LWritable then
    Exit(TQuicDatagramSendStatus.WouldBlock);
  if (LPeer <> nil) and not LDropping then
    LPeer.Push(LData, FAddress, LArrives);
  Result := TQuicDatagramSendStatus.Sent;
end;

function TSupportQuicMemorySocket.TryReceive(const ABuffer: TBytes; out ALength: Int32;
  out ARemote: TQuicAddress; out AInfo: TQuicDatagramInfo): Boolean;
var
  LDatagram: TSupportQuicMemoryDatagram;
  LEcnCapable: Boolean;
begin
  ALength := 0;
  ARemote := Default(TQuicAddress);
  AInfo := Default(TQuicDatagramInfo);
  FLock.Acquire;
  try
    NoteCall;
    LEcnCapable := FEcnCapable;
    FReceiveThread := TThread.CurrentThread.ThreadID;
    if FFaultReceive then
    begin
      if not FRaisedReceive then
        FSendsAtFault := FSendCalls;
      FRaisedReceive := True;
      raise EQuicNetException.Create('an injected receive fault');
    end;
  finally
    FLock.Release;
  end;
  if not FInbox.TryTake(LDatagram) then
    Exit(False);
  ALength := System.Length(LDatagram.Data);
  if ALength > System.Length(ABuffer) then
    ALength := System.Length(ABuffer);
  if ALength > 0 then
    Move(LDatagram.Data[0], ABuffer[0], ALength);
  ARemote := LDatagram.Source;
  AInfo.Remote := ARemote;
  AInfo.Local := FReceivedLocal;
  AInfo.Ecn := TQuicEcn.NotEct;
  if LEcnCapable then
    AInfo.Ecn := LDatagram.Ecn;
  Result := True;
end;

function TSupportQuicMemorySocket.Wait(ATimeout: TQuicDuration; AWantWrite: Boolean): Boolean;
var
  LEndsAt, LLeft: Int64;
  LStall, LInstant: Boolean;
begin
  FLock.Acquire;
  try
    LStall := FStalling;
    FStalled := LStall;
  finally
    FLock.Release;
  end;
  if LStall then
  begin
    // bounded, so that a test that fails before Resume does not hang the owner's close
    FResume.WaitFor(Cardinal(TSupportQuicNetPair.TimeoutMs));
    FLock.Acquire;
    try
      FStalled := False;
    finally
      FLock.Release;
    end;
  end;
  LEndsAt := TQuicSystemTime.MonotonicMicros + Int64(ATimeout);
  FLock.Acquire;
  try
    NoteCall;
    FPasses.Increment;
    FLastWait := ATimeout;
    LInstant := FInstant;
    if AWantWrite then
    begin
      Inc(FWriteWaits);
      if FFlipOnWriteWait then
      begin
        FFlipOnWriteWait := False;
        FSendCallsAtFlip := FSendCalls;
        FWriteWaitsAtFlip := FWriteWaits;
        FWritable := True;
      end;
    end;
  finally
    FLock.Release;
  end;
  repeat
    FLock.Acquire;
    try
      Result := (FInbox.Count > 0) or FWoken or (AWantWrite and FWritable);
      FWoken := False;
    finally
      FLock.Release;
    end;
    if Result or LInstant then
      Exit;
    LLeft := LEndsAt - TQuicSystemTime.MonotonicMicros;
    if LLeft <= 0 then
      Exit(False);
    FInbox.WaitFor(Cardinal((LLeft + MicrosPerMilli - 1) div MicrosPerMilli));
  until False;
end;

function TSupportQuicMemorySocket.Capabilities: TQuicDatagramSocketCapabilities;
begin
  FLock.Acquire;
  try
    NoteCall;
    Result := [];
    if FEcnCapable then
      Include(Result, TQuicDatagramSocketCapability.Ecn);
    Result := Result + FMayFragment;
  finally
    FLock.Release;
  end;
end;

procedure TSupportQuicMemorySocket.SetMayFragment(AFamilies: TQuicDatagramSocketCapabilities);
begin
  FLock.Acquire;
  try
    FMayFragment := AFamilies * [TQuicDatagramSocketCapability.MayFragmentIpv4,
      TQuicDatagramSocketCapability.MayFragmentIpv6];
  finally
    FLock.Release;
  end;
end;

procedure TSupportQuicMemorySocket.SetEcn(AValue: Boolean);
begin
  FLock.Acquire;
  try
    FEcnCapable := AValue;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicMemorySocket.SentEcn(AIndex: Int32): TQuicEcn;
begin
  FLock.Acquire;
  try
    Result := FSentEcn[AIndex];
  finally
    FLock.Release;
  end;
end;

procedure TSupportQuicMemorySocket.Wake;
var
  LRaise: Boolean;
begin
  FLock.Acquire;
  try
    NoteCall;
    Inc(FWakeCalls);
    LRaise := FFaultWake;
    if not LRaise then
      FWoken := True;
  finally
    FLock.Release;
  end;
  if LRaise then
    raise EQuicNetException.Create('an injected wake fault');
  FInbox.Wake;
end;

procedure TSupportQuicMemorySocket.Close;
var
  LRaise: Boolean;
  LHook: TThreadMethod;
begin
  FLock.Acquire;
  try
    NoteCall;
    FClosed := True;
    Inc(FCloseCalls);
    FCloseThread := TThread.CurrentThread.ThreadID;
    LRaise := FFaultClose;
    LHook := FCloseHook;
  finally
    FLock.Release;
  end;
  if Assigned(LHook) then
    LHook();
  if LRaise then
    raise EQuicNetException.Create('an injected close fault');
end;

procedure TSupportQuicMemorySocket.FailReceive;
begin
  FLock.Acquire;
  try
    FFaultReceive := True;
  finally
    FLock.Release;
  end;
  FInbox.Wake;
end;

procedure TSupportQuicMemorySocket.FailClose;
begin
  FLock.Acquire;
  try
    FFaultClose := True;
  finally
    FLock.Release;
  end;
end;

procedure TSupportQuicMemorySocket.FailWake(AValue: Boolean);
begin
  FLock.Acquire;
  try
    FFaultWake := AValue;
  finally
    FLock.Release;
  end;
end;

procedure TSupportQuicMemorySocket.SetCloseHook(const AHook: TThreadMethod);
begin
  FLock.Acquire;
  try
    FCloseHook := AHook;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicMemorySocket.HasRaised: Boolean;
begin
  FLock.Acquire;
  try
    Result := FRaisedReceive;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicMemorySocket.SendCallsAtFault: Int32;
begin
  FLock.Acquire;
  try
    Result := FSendsAtFault;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicMemorySocket.CloseCalls: Int32;
begin
  FLock.Acquire;
  try
    Result := FCloseCalls;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicMemorySocket.CallsAfterClose: Int32;
begin
  FLock.Acquire;
  try
    Result := FCallsAfterClose;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicMemorySocket.ReceiveThread: TThreadID;
begin
  FLock.Acquire;
  try
    Result := FReceiveThread;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicMemorySocket.CloseThread: TThreadID;
begin
  FLock.Acquire;
  try
    Result := FCloseThread;
  finally
    FLock.Release;
  end;
end;

procedure TSupportQuicMemorySocket.SetWritable(AValue: Boolean);
begin
  FLock.Acquire;
  try
    FWritable := AValue;
  finally
    FLock.Release;
  end;
  FInbox.Wake;
end;

procedure TSupportQuicMemorySocket.SetWritableOnWriteWait;
begin
  FLock.Acquire;
  try
    FFlipOnWriteWait := True;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicMemorySocket.SendCallsAtFlip: Int32;
begin
  FLock.Acquire;
  try
    Result := FSendCallsAtFlip;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicMemorySocket.WriteWaitsAtFlip: Int32;
begin
  FLock.Acquire;
  try
    Result := FWriteWaitsAtFlip;
  finally
    FLock.Release;
  end;
end;

procedure TSupportQuicMemorySocket.SetDropping(AValue: Boolean);
begin
  FLock.Acquire;
  try
    FDropping := AValue;
  finally
    FLock.Release;
  end;
end;

procedure TSupportQuicMemorySocket.Stall;
begin
  FLock.Acquire;
  try
    FResume.ResetEvent;
    FStalling := True;
    // ends the wait under way, so that the next one is held
    FWoken := True;
  finally
    FLock.Release;
  end;
  FInbox.Wake;
end;

procedure TSupportQuicMemorySocket.Resume;
begin
  FLock.Acquire;
  try
    FStalling := False;
    FResume.SetEvent;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicMemorySocket.Passes: Int32;
begin
  Result := FPasses.Value;
end;

procedure TSupportQuicMemorySocket.Nudge;
begin
  FLock.Acquire;
  try
    FWoken := True;
  finally
    FLock.Release;
  end;
  FInbox.Wake;
end;

function TSupportQuicMemorySocket.Quiesce(ATimeoutMs: Int32): Boolean;
var
  LFrom: Int32;
begin
  if Waiting > TQuicEventLoop.ReceiveBatch then
    Exit(False);
  // the Wait entered after LFrom was read returns after this call, and the pass it starts
  // ends at the entry after that
  LFrom := Passes;
  Nudge;
  if not FPasses.WaitFor(LFrom + 1, ATimeoutMs) then
    Exit(False);
  Nudge;
  Result := FPasses.WaitFor(LFrom + 2, ATimeoutMs);
end;

function TSupportQuicMemorySocket.Stalled: Boolean;
begin
  FLock.Acquire;
  try
    Result := FStalled;
  finally
    FLock.Release;
  end;
end;

procedure TSupportQuicMemorySocket.SetInstant(AValue: Boolean);
begin
  FLock.Acquire;
  try
    FInstant := AValue;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicMemorySocket.LastWait: TQuicDuration;
begin
  FLock.Acquire;
  try
    Result := FLastWait;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicMemorySocket.WakeCalls: Int32;
begin
  FLock.Acquire;
  try
    Result := FWakeCalls;
  finally
    FLock.Release;
  end;
end;

procedure TSupportQuicMemorySocket.Deliver(const AData: TBytes; const ASource: TQuicAddress);
begin
  FInbox.Push(AData, ASource, TQuicEcn.NotEct);
end;

procedure TSupportQuicMemorySocket.Deliver(const AData: TBytes; const ASource: TQuicAddress;
  AEcn: TQuicEcn);
begin
  FInbox.Push(AData, ASource, AEcn);
end;

function TSupportQuicMemorySocket.Waiting: Int32;
begin
  Result := FInbox.Count;
end;

function TSupportQuicMemorySocket.SendCalls: Int32;
begin
  FLock.Acquire;
  try
    Result := FSendCalls;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicMemorySocket.SendData(AIndex: Int32): TBytes;
begin
  FLock.Acquire;
  try
    Result := System.Copy(FSent[AIndex]);
  finally
    FLock.Release;
  end;
end;

procedure TSupportQuicMemorySocket.SetReceivedLocal(const ALocal: TQuicAddress);
begin
  FReceivedLocal := ALocal;
end;

function TSupportQuicMemorySocket.SendRemote(AIndex: Int32): TQuicAddress;
begin
  FLock.Acquire;
  try
    Result := FSentTo[AIndex];
  finally
    FLock.Release;
  end;
end;

{ TSupportQuicMemorySocketSet }

constructor TSupportQuicMemorySocketSet.Create(
  const ASockets: array of IQuicDatagramSocket);
var
  LI: Int32;
begin
  inherited Create;
  FSockets := TList<IQuicDatagramSocket>.Create;
  FLastWriteIndex := -1;
  for LI := 0 to High(ASockets) do
  begin
    (ASockets[LI] as TSupportQuicMemorySocket).SetInstant(True);
    FSockets.Add(ASockets[LI]);
  end;
end;

destructor TSupportQuicMemorySocketSet.Destroy;
begin
  FSockets.Free;
  inherited Destroy;
end;

procedure TSupportQuicMemorySocketSet.CheckIndex(AIndex: Int32);
begin
  if (AIndex < 0) or (AIndex >= FSockets.Count) then
    raise EQuicArgumentException.Create('the set has no socket of that index');
end;

function TSupportQuicMemorySocketSet.LastWriteIndex: Int32;
begin
  Result := FLastWriteIndex;
end;

function TSupportQuicMemorySocketSet.Count: Int32;
begin
  Result := FSockets.Count;
end;

function TSupportQuicMemorySocketSet.Socket(AIndex: Int32): IQuicDatagramSocket;
begin
  Result := FSockets[AIndex];
end;

function TSupportQuicMemorySocketSet.Segmented(AIndex: Int32): IQuicSegmentedDatagramSocket;
begin
  CheckIndex(AIndex);
  Result := FSockets[AIndex] as IQuicSegmentedDatagramSocket;
end;

function TSupportQuicMemorySocketSet.Batched(
  AIndex: Int32): IQuicBatchReceiveDatagramSocket;
begin
  CheckIndex(AIndex);
  Supports(FSockets[AIndex], IQuicBatchReceiveDatagramSocket, Result);
end;

function TSupportQuicMemorySocketSet.IndexOf(const ALocal: TQuicAddress): Int32;
var
  LI: Int32;
begin
  if ALocal.Family = TQuicAddressFamily.None then
    Exit(0);
  for LI := 0 to FSockets.Count - 1 do
    if TConnectionPaths.SameAddress(FSockets[LI].LocalAddress, ALocal) then
      Exit(LI);
  Result := -1;
end;

procedure TSupportQuicMemorySocketSet.Add(const ASocket: IQuicDatagramSocket);
begin
  (ASocket as TSupportQuicMemorySocket).SetInstant(True);
  FSockets.Add(ASocket);
end;

procedure TSupportQuicMemorySocketSet.Remove(const ALocal: TQuicAddress);
var
  LIndex: Int32;
begin
  LIndex := IndexOf(ALocal);
  if (ALocal.Family = TQuicAddressFamily.None) or (LIndex < 0) or (FSockets.Count = 1) then
    raise EQuicArgumentException.Create('no removable socket is bound to the address');
  FSockets.Delete(LIndex);
end;

function TSupportQuicMemorySocketSet.Wait(ATimeout: TQuicDuration; AWriteIndex: Int32;
  var AReadable: TArray<Boolean>): Boolean;
var
  LI: Int32;
begin
  FLastWriteIndex := AWriteIndex;
  SetLength(AReadable, FSockets.Count);
  Result := False;
  for LI := 0 to FSockets.Count - 1 do
  begin
    if FSockets[LI].Wait(0, LI = AWriteIndex) then
      Result := True;
    AReadable[LI] := (FSockets[LI] as TSupportQuicMemorySocket).Waiting > 0;
  end;
end;

procedure TSupportQuicMemorySocketSet.Wake;
begin
  FSockets[0].Wake;
end;

procedure TSupportQuicMemorySocketSet.Close;
var
  LI: Int32;
begin
  for LI := 0 to FSockets.Count - 1 do
    FSockets[LI].Close;
end;

{ TSupportQuicWakeThread }

constructor TSupportQuicWakeThread.Create(const ASocket: IQuicDatagramSocket; ADelayMs: Int32);
begin
  FSocket := ASocket;
  FDelayMs := ADelayMs;
  FNever := TEvent.Create(nil, True, False, '');
  inherited Create(False);
end;

destructor TSupportQuicWakeThread.Destroy;
begin
  inherited Destroy;
  FNever.Free;
end;

procedure TSupportQuicWakeThread.Execute;
begin
  FNever.WaitFor(Cardinal(FDelayMs));
  FSocket.Wake;
end;

{ TSupportQuicFixedClock }

constructor TSupportQuicFixedClock.Create;
begin
  inherited Create;
  FInstant := TQuicInstant(TQuicSystemTime.MonotonicMicros);
end;

function TSupportQuicFixedClock.Now: TQuicInstant;
begin
  Result := FInstant;
end;

{ TSupportQuicManualTicks }

constructor TSupportQuicManualTicks.Create(const AClock: ISupportQuicManualClock);
begin
  inherited Create;
  FClock := AClock;
end;

function TSupportQuicManualTicks.NowMonotonicMillis: Int64;
begin
  Result := Int64(FClock.Now div MicrosPerMilli);
end;

{ TSupportQuicManualClock }

constructor TSupportQuicManualClock.Create;
begin
  inherited Create;
  FLock := TCriticalSection.Create;
  FNow := StartMicros;
end;

destructor TSupportQuicManualClock.Destroy;
begin
  FLock.Free;
  inherited Destroy;
end;

function TSupportQuicManualClock.Now: TQuicInstant;
begin
  FLock.Acquire;
  try
    Result := FNow;
  finally
    FLock.Release;
  end;
end;

procedure TSupportQuicManualClock.Advance(AMicros: UInt64);
begin
  FLock.Acquire;
  try
    Inc(FNow, AMicros);
  finally
    FLock.Release;
  end;
end;

procedure TSupportQuicManualClock.AdvanceTo(AInstant: TQuicInstant);
begin
  FLock.Acquire;
  try
    if AInstant > FNow then
      FNow := AInstant;
  finally
    FLock.Release;
  end;
end;

{ TSupportQuicCountingClock }

constructor TSupportQuicCountingClock.Create;
begin
  inherited Create;
  FLock := TCriticalSection.Create;
end;

destructor TSupportQuicCountingClock.Destroy;
begin
  FLock.Free;
  inherited Destroy;
end;

function TSupportQuicCountingClock.Now: TQuicInstant;
begin
  FLock.Acquire;
  try
    Inc(FCalls);
  finally
    FLock.Release;
  end;
  Result := TQuicInstant(TQuicSystemTime.MonotonicMicros);
end;

function TSupportQuicCountingClock.Calls: Int32;
begin
  FLock.Acquire;
  try
    Result := FCalls;
  finally
    FLock.Release;
  end;
end;

{ TSupportQuicRaisingClock }

constructor TSupportQuicRaisingClock.Create;
begin
  inherited Create;
  FLock := TCriticalSection.Create;
end;

destructor TSupportQuicRaisingClock.Destroy;
begin
  FLock.Free;
  inherited Destroy;
end;

function TSupportQuicRaisingClock.Now: TQuicInstant;
var
  LRaise: Boolean;
begin
  FLock.Acquire;
  try
    if not FCalled then
    begin
      FCalled := True;
      FFirst := TThread.CurrentThread.ThreadID;
    end;
    LRaise := FArmed and (TThread.CurrentThread.ThreadID <> FFirst);
    if LRaise then
    begin
      Inc(FRaised);
      FRaisedOn := TThread.CurrentThread.ThreadID;
    end;
  finally
    FLock.Release;
  end;
  if LRaise then
    raise Exception.Create('an injected clock fault');
  Result := TQuicInstant(TQuicSystemTime.MonotonicMicros);
end;

procedure TSupportQuicRaisingClock.Arm(AValue: Boolean);
begin
  FLock.Acquire;
  try
    FArmed := AValue;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicRaisingClock.Raised: Int32;
begin
  FLock.Acquire;
  try
    Result := FRaised;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicRaisingClock.RaisedOn: TThreadID;
begin
  FLock.Acquire;
  try
    Result := FRaisedOn;
  finally
    FLock.Release;
  end;
end;

{ TSupportQuicCounter }

constructor TSupportQuicCounter.Create;
begin
  inherited Create;
  FLock := TCriticalSection.Create;
  FChanged := TEvent.Create(nil, True, False, '');
end;

destructor TSupportQuicCounter.Destroy;
begin
  FChanged.Free;
  FLock.Free;
  inherited Destroy;
end;

procedure TSupportQuicCounter.Increment;
begin
  FLock.Acquire;
  try
    Inc(FValue);
    FChanged.SetEvent;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicCounter.Value: Int32;
begin
  FLock.Acquire;
  try
    Result := FValue;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicCounter.WaitFor(AValue, ATimeoutMs: Int32): Boolean;
var
  LEndsAt, LLeft: Int64;
begin
  LEndsAt := TQuicSystemTime.MonotonicMicros + Int64(ATimeoutMs) * 1000;
  repeat
    FLock.Acquire;
    try
      Result := FValue >= AValue;
      if not Result then
        FChanged.ResetEvent;
    finally
      FLock.Release;
    end;
    if Result then
      Exit;
    LLeft := LEndsAt - TQuicSystemTime.MonotonicMicros;
    if LLeft <= 0 then
      Exit(False);
    FChanged.WaitFor(Cardinal((LLeft + 999) div 1000));
  until False;
end;

{ TSupportQuicResolver }

constructor TSupportQuicResolver.Create;
begin
  Create(nil);
end;

constructor TSupportQuicResolver.Create(const ADestroyed: ISupportQuicCounter);
var
  LI: Int32;
begin
  inherited Create;
  FDestroyed := ADestroyed;
  FLock := TCriticalSection.Create;
  for LI := 0 to MaxCalls - 1 do
    FCalls[LI].Gate := TEvent.Create(nil, True, False, '');
end;

destructor TSupportQuicResolver.Destroy;
var
  LI: Int32;
begin
  if FDestroyed <> nil then
    FDestroyed.Increment;
  for LI := 0 to MaxCalls - 1 do
    FCalls[LI].Gate.Free;
  FLock.Free;
  inherited Destroy;
end;

function TSupportQuicResolver.Resolve(const AContext: TQuicPeerVerdictContext;
  out AAlert: Byte): Boolean;
var
  LIndex: Int32;
  LHeld, LRejects, LRaises: Boolean;
begin
  FLock.Acquire;
  try
    LIndex := FEntered;
    if LIndex >= MaxCalls then
      raise Exception.Create('the resolver script has no room for another call');
    FCalls[LIndex].Context := AContext;
    FCalls[LIndex].ThreadId := TThread.CurrentThread.ThreadID;
    LHeld := FCalls[LIndex].Held;
    Inc(FEntered);
  finally
    FLock.Release;
  end;
  if LHeld then
    FCalls[LIndex].Gate.WaitFor(GateTimeoutMs);
  if Assigned(OnResolve) then
    OnResolve(LIndex);
  FLock.Acquire;
  try
    LRejects := FCalls[LIndex].Rejects;
    LRaises := FCalls[LIndex].Raises;
    AAlert := FCalls[LIndex].Alert;
  finally
    FLock.Release;
  end;
  if Inner <> nil then
    Result := Inner.Resolve(AContext, AAlert)
  else
    Result := not LRejects;
  FLock.Acquire;
  try
    Inc(FReturned);
    FCalls[LIndex].Done := True;
  finally
    FLock.Release;
  end;
  if LRaises then
    raise Exception.Create('an injected resolver fault');
end;

procedure TSupportQuicResolver.Hold(AIndex: Int32);
begin
  FLock.Acquire;
  try
    FCalls[AIndex].Held := True;
  finally
    FLock.Release;
  end;
end;

procedure TSupportQuicResolver.HoldAll;
var
  LI: Int32;
begin
  for LI := 0 to MaxCalls - 1 do
    Hold(LI);
end;

procedure TSupportQuicResolver.Reject(AIndex: Int32; AAlert: Byte);
begin
  FLock.Acquire;
  try
    FCalls[AIndex].Rejects := True;
    FCalls[AIndex].Alert := AAlert;
  finally
    FLock.Release;
  end;
end;

procedure TSupportQuicResolver.Fault(AIndex: Int32);
begin
  FLock.Acquire;
  try
    FCalls[AIndex].Raises := True;
  finally
    FLock.Release;
  end;
end;

procedure TSupportQuicResolver.Release(AIndex: Int32);
begin
  FCalls[AIndex].Gate.SetEvent;
end;

procedure TSupportQuicResolver.ReleaseAll;
var
  LI: Int32;
begin
  for LI := 0 to MaxCalls - 1 do
    Release(LI);
end;

function TSupportQuicResolver.Reaches(var ACount: Int32; AWanted, ATimeoutMs: Int32): Boolean;
var
  LEndsAt: Int64;
begin
  LEndsAt := TQuicSystemTime.MonotonicMicros + Int64(ATimeoutMs) * MicrosPerMilli;
  repeat
    FLock.Acquire;
    try
      Result := ACount >= AWanted;
    finally
      FLock.Release;
    end;
    if Result or (TQuicSystemTime.MonotonicMicros >= LEndsAt) then
      Exit;
    Sleep(5);
  until False;
end;

function TSupportQuicResolver.WaitEntered(ACount: Int32): Boolean;
begin
  Result := Reaches(FEntered, ACount, TSupportQuicNetPair.TimeoutMs);
end;

function TSupportQuicResolver.WaitReturned(ACount: Int32): Boolean;
begin
  Result := Reaches(FReturned, ACount, TSupportQuicNetPair.TimeoutMs);
end;

function TSupportQuicResolver.Entered: Int32;
begin
  FLock.Acquire;
  try
    Result := FEntered;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicResolver.Returned: Int32;
begin
  FLock.Acquire;
  try
    Result := FReturned;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicResolver.Describe: string;
var
  LI: Int32;
begin
  FLock.Acquire;
  try
    Result := '';
    for LI := 0 to FEntered - 1 do
    begin
      Result := Result + ' call ' + IntToStr(LI) + ' entered';
      if FCalls[LI].Held then
      begin
        if FCalls[LI].Gate.WaitFor(0) = wrSignaled then
          Result := Result + ' released'
        else
          Result := Result + ' held';
      end;
      if FCalls[LI].Done then
        Result := Result + ' returned';
      Result := Result + ';';
    end;
    Result := Result + ' ' + IntToStr(FEntered) + ' entered, ' + IntToStr(FReturned) +
      ' returned';
  finally
    FLock.Release;
  end;
end;

function TSupportQuicResolver.Context(AIndex: Int32): TQuicPeerVerdictContext;
begin
  FLock.Acquire;
  try
    Result := FCalls[AIndex].Context;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicResolver.ThreadId(AIndex: Int32): TThreadID;
begin
  FLock.Acquire;
  try
    Result := FCalls[AIndex].ThreadId;
  finally
    FLock.Release;
  end;
end;

{ TSupportQuicFakeHostResolver }

constructor TSupportQuicFakeHostResolver.Create;
begin
  inherited Create;
  FLock := TCriticalSection.Create;
  FRules := TDictionary<string, TRule>.Create;
end;

destructor TSupportQuicFakeHostResolver.Destroy;
begin
  FRules.Free;
  FLock.Free;
  inherited Destroy;
end;

procedure TSupportQuicFakeHostResolver.Answer(const AHost: string;
  const AAddresses: TArray<TQuicAddress>);
var
  LRule: TRule;
begin
  LRule := Default(TRule);
  LRule.Addresses := AAddresses;
  LRule.Succeeds := True;
  FLock.Enter;
  try
    FRules.AddOrSetValue(AHost, LRule);
  finally
    FLock.Leave;
  end;
end;

procedure TSupportQuicFakeHostResolver.Fail(const AHost: string; AError: TQuicResolveError);
var
  LRule: TRule;
begin
  LRule := Default(TRule);
  LRule.Error := AError;
  FLock.Enter;
  try
    FRules.AddOrSetValue(AHost, LRule);
  finally
    FLock.Leave;
  end;
end;

procedure TSupportQuicFakeHostResolver.RaiseFor(const AHost: string);
var
  LRule: TRule;
begin
  LRule := Default(TRule);
  LRule.Raises := True;
  FLock.Enter;
  try
    FRules.AddOrSetValue(AHost, LRule);
  finally
    FLock.Leave;
  end;
end;

function TSupportQuicFakeHostResolver.TryResolve(const AHost: string; APort: UInt16;
  ATimeoutMs: Int32; out AAddresses: TArray<TQuicAddress>;
  out AError: TQuicResolveError): Boolean;
var
  LRule: TRule;
  LFound: Boolean;
begin
  FLock.Enter;
  try
    Inc(FCalls);
    FLastHost := AHost;
    FLastPort := APort;
    FLastTimeoutMs := ATimeoutMs;
    LFound := FRules.TryGetValue(AHost, LRule);
  finally
    FLock.Leave;
  end;
  AAddresses := nil;
  AError := TQuicResolveError.NotFound;
  if not LFound then
    Exit(False);
  if LRule.Raises then
    raise EQuicArgumentException.Create('the fake resolver raises');
  AAddresses := LRule.Addresses;
  AError := LRule.Error;
  Result := LRule.Succeeds;
end;

function TSupportQuicFakeHostResolver.GetCalls: Int32;
begin
  FLock.Enter;
  try
    Result := FCalls;
  finally
    FLock.Leave;
  end;
end;

function TSupportQuicFakeHostResolver.GetLastHost: string;
begin
  FLock.Enter;
  try
    Result := FLastHost;
  finally
    FLock.Leave;
  end;
end;

function TSupportQuicFakeHostResolver.GetLastPort: UInt16;
begin
  FLock.Enter;
  try
    Result := FLastPort;
  finally
    FLock.Leave;
  end;
end;

function TSupportQuicFakeHostResolver.GetLastTimeoutMs: Int32;
begin
  FLock.Enter;
  try
    Result := FLastTimeoutMs;
  finally
    FLock.Leave;
  end;
end;

{ TSupportQuicRecordingTokenStore }

constructor TSupportQuicRecordingTokenStore.Create;
begin
  inherited Create;
  FLock := TCriticalSection.Create;
  FNames := TStringList.Create;
  FNames.CaseSensitive := True;
  FInner := TTokenStore.Create(8, 2) as ITokenStore;
end;

destructor TSupportQuicRecordingTokenStore.Destroy;
begin
  FNames.Free;
  FLock.Free;
  inherited Destroy;
end;

procedure TSupportQuicRecordingTokenStore.Note(const AServerName: string);
begin
  FLock.Enter;
  try
    FNames.Add(AServerName);
  finally
    FLock.Leave;
  end;
end;

function TSupportQuicRecordingTokenStore.CreateStore: ITokenStore;
begin
  Result := Self;
end;

procedure TSupportQuicRecordingTokenStore.Store(const AServerName: string;
  ANegotiatedVersion: UInt32; const AToken: TBytes);
begin
  FInner.Store(AServerName, ANegotiatedVersion, AToken);
end;

function TSupportQuicRecordingTokenStore.TryTake(const AServerName: string; AVersion: UInt32;
  out AToken: TBytes): Boolean;
begin
  Note(AServerName);
  Result := FInner.TryTake(AServerName, AVersion, AToken);
end;

procedure TSupportQuicRecordingTokenStore.RememberTicketVersion(const AServerName: string;
  AVersion: UInt32);
begin
  FInner.RememberTicketVersion(AServerName, AVersion);
end;

function TSupportQuicRecordingTokenStore.TryGetTicketVersion(const AServerName: string;
  out AVersion: UInt32): Boolean;
begin
  Note(AServerName);
  Result := FInner.TryGetTicketVersion(AServerName, AVersion);
end;

function TSupportQuicRecordingTokenStore.WasAsked(const AServerName: string): Boolean;
begin
  FLock.Enter;
  try
    Result := FNames.IndexOf(AServerName) >= 0;
  finally
    FLock.Leave;
  end;
end;

{ TSupportQuicFetcher }

constructor TSupportQuicFetcher.Create(const ABody: TBytes);
begin
  Create(ABody, nil, 0);
end;

constructor TSupportQuicFetcher.Create(const ABody: TBytes; const AClock: ISupportQuicManualClock;
  AOverrunMs: Int32);
begin
  inherited Create;
  FLock := TCriticalSection.Create;
  FBody := System.Copy(ABody);
  FClock := AClock;
  FOverrunMs := AOverrunMs;
end;

destructor TSupportQuicFetcher.Destroy;
begin
  FLock.Free;
  inherited Destroy;
end;

function TSupportQuicFetcher.Answer(ATimeoutMs: Cardinal; out AResponse: TBytes): Boolean;
begin
  FLock.Acquire;
  try
    Inc(FRequests);
    FLastTimeoutMs := Int32(ATimeoutMs);
  finally
    FLock.Release;
  end;
  if FClock <> nil then
  begin
    FClock.Advance(UInt64(Int32(ATimeoutMs) + FOverrunMs) * MicrosPerMilli);
    if Assigned(AfterAdvance) then
      AfterAdvance;
  end;
  AResponse := System.Copy(FBody);
  Result := AResponse <> nil;
end;

function TSupportQuicFetcher.Get(const AUrl: string; ATimeoutMs: Cardinal; AMaxBytes: Int32;
  out AResponse: TBytes): Boolean;
begin
  Result := Answer(ATimeoutMs, AResponse);
end;

function TSupportQuicFetcher.Post(const AUrl, AContentType: string; const ABody: TBytes;
  ATimeoutMs: Cardinal; AMaxBytes: Int32; out AResponse: TBytes): Boolean;
begin
  Result := Answer(ATimeoutMs, AResponse);
end;

function TSupportQuicFetcher.Requests: Int32;
begin
  FLock.Acquire;
  try
    Result := FRequests;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicFetcher.LastTimeoutMs: Int32;
begin
  FLock.Acquire;
  try
    Result := FLastTimeoutMs;
  finally
    FLock.Release;
  end;
end;

{ TSupportQuicRevocationCheck }

constructor TSupportQuicRevocationCheck.Create(const AFetcher: IHttpFetcher; AHard: Boolean);
begin
  Create(AFetcher, AHard, nil);
end;

constructor TSupportQuicRevocationCheck.Create(const AFetcher: IHttpFetcher; AHard: Boolean;
  const ADestroyed: ISupportQuicCounter);
begin
  Create(AFetcher, AHard, ADestroyed, TSystemMonotonicClock.Create as ITlsMonotonicClock);
end;

constructor TSupportQuicRevocationCheck.Create(const AFetcher: IHttpFetcher; AHard: Boolean;
  const ADestroyed: ISupportQuicCounter; const ATicks: ITlsMonotonicClock);
var
  LPosture: TRevocationPosture;
begin
  inherited Create;
  FDestroyed := ADestroyed;
  if AHard then
    LPosture := TRevocationPosture.Hard
  else
    LPosture := TRevocationPosture.Soft;
  FChecker := TLiveRevocationChecker.Create(TDefaultPkixProvider.Shared,
    TSystemClock.Create as ITlsClock, ATicks, AFetcher, LPosture, TLiveRevocationMethod.Ocsp, 0);
end;

function TSupportQuicRevocationCheck.Resolver(AOwning: Boolean): IQuicPeerVerdictResolver;
begin
  if AOwning then
    Result := TQuicLib.VerdictResolver(Resolve, Self)
  else
    Result := TQuicLib.VerdictResolver(Resolve);
end;

destructor TSupportQuicRevocationCheck.Destroy;
begin
  if FDestroyed <> nil then
    FDestroyed.Increment;
  FChecker.Free;
  inherited Destroy;
end;

function TSupportQuicRevocationCheck.Resolve(const AContext: TCertificateVerdictContext;
  out ARejectAlert: TTlsAlertDescription): Boolean;
begin
  AskedOfAServer := AContext.PeerRole = TPeerRole.Server;
  AskedOfAClient := AContext.PeerRole = TPeerRole.Client;
  Inc(Calls);
  if Gate <> nil then
    Gate.WaitFor(TSupportQuicResolver.GateTimeoutMs);
  Result := FChecker.ResolveVerdict(AContext, ARejectAlert);
  ReturnedAt := TQuicSystemTime.MonotonicMicros;
end;

{ TSupportQuicKeyUpdateCounter }

constructor TSupportQuicKeyUpdateCounter.Create;
begin
  inherited Create;
  FLock := TCriticalSection.Create;
end;

destructor TSupportQuicKeyUpdateCounter.Destroy;
begin
  FLock.Free;
  inherited Destroy;
end;

function TSupportQuicKeyUpdateCounter.CreateSink(
  AHandle: TQuicConnectionHandle): IQuicTraceSink;
begin
  Result := Self;
end;

procedure TSupportQuicKeyUpdateCounter.Write(const AEvent: TQuicTraceEvent);
begin
  if (AEvent.Kind <> TQuicTraceEventKind.KeyUpdated) and
    (AEvent.Kind <> TQuicTraceEventKind.KeyDiscarded) then
    Exit;
  FLock.Acquire;
  try
    if AEvent.Kind = TQuicTraceEventKind.KeyDiscarded then
    begin
      if (FLocalUpdates + FPeerUpdates > 0) and
        (AEvent.Reason = TQuicTraceReason.PreviousKeyPhase) then
        Inc(FDiscards);
    end
    else if AEvent.Reason = TQuicTraceReason.LocalKeyUpdate then
      Inc(FLocalUpdates)
    else
      Inc(FPeerUpdates);
  finally
    FLock.Release;
  end;
end;

function TSupportQuicKeyUpdateCounter.DiscardsAfterUpdate: Int32;
begin
  FLock.Acquire;
  try
    Result := FDiscards;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicKeyUpdateCounter.LocalUpdates: Int32;
begin
  FLock.Acquire;
  try
    Result := FLocalUpdates;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicKeyUpdateCounter.PeerUpdates: Int32;
begin
  FLock.Acquire;
  try
    Result := FPeerUpdates;
  finally
    FLock.Release;
  end;
end;

{ TSupportQuicEcnTrace }

constructor TSupportQuicEcnTrace.Create;
begin
  inherited Create;
  FLock := TCriticalSection.Create;
  FStates := TStringList.Create;
end;

destructor TSupportQuicEcnTrace.Destroy;
begin
  FStates.Free;
  FLock.Free;
  inherited Destroy;
end;

function TSupportQuicEcnTrace.CreateSink(AHandle: TQuicConnectionHandle): IQuicTraceSink;
begin
  Result := Self;
end;

procedure TSupportQuicEcnTrace.Write(const AEvent: TQuicTraceEvent);
begin
  if AEvent.Kind <> TQuicTraceEventKind.EcnStateChanged then
    Exit;
  FLock.Acquire;
  try
    FStates.Add(TSupportQuicTraceRecorder.DetailOf(AEvent));
  finally
    FLock.Release;
  end;
end;

function TSupportQuicEcnTrace.Reached(const AState: string): Boolean;
begin
  FLock.Acquire;
  try
    Result := FStates.IndexOf(AState) >= 0;
  finally
    FLock.Release;
  end;
end;

function TSupportQuicEcnTrace.Last: string;
begin
  FLock.Acquire;
  try
    Result := '';
    if FStates.Count > 0 then
      Result := FStates[FStates.Count - 1];
  finally
    FLock.Release;
  end;
end;
{ TSupportQuicCallThread }

constructor TSupportQuicCallThread.Create(const ACall: TThreadMethod);
begin
  FCall := ACall;
  FDone := TEvent.Create(nil, True, False, '');
  inherited Create(False);
end;

destructor TSupportQuicCallThread.Destroy;
begin
  inherited Destroy;
  FDone.Free;
end;

procedure TSupportQuicCallThread.Execute;
begin
  try
    FCall;
  except
    on E: Exception do
    begin
      RaisedClass := E.ClassType;
      RaisedMessage := E.Message;
    end;
  end;
  FDone.SetEvent;
end;

function TSupportQuicCallThread.Returned(ATimeoutMs: Int32): Boolean;
begin
  Result := FDone.WaitFor(Cardinal(ATimeoutMs)) = wrSignaled;
end;

{ TSupportQuicNetConfigs }

class function TSupportQuicNetConfigs.Options(AEarlyData: Boolean;
  const ATransport: IQuicTransportConfig;
  const ATrace: IQuicTraceSinkFactory): TQuicLibOptions;
begin
  Result := TQuicLibOptions.Default;
  Result.EarlyData := AEarlyData;
  Result.Transport := ATransport;
  Result.Trace := ATrace;
end;

class function TSupportQuicNetConfigs.FacadeClient(
  const AOptions: TQuicLibOptions): TQuicClientSetup;
begin
  Result := TQuicLib.NewClient(TSupportQuicTls.RootCertificate(TSupportQuicTls.EcP256Chain),
    [Protocol], AOptions);
  Result.Endpoint := WithPathMtu(Result.Endpoint, False);
end;

class function TSupportQuicNetConfigs.FacadeServer(const AAlpn: TArray<string>;
  const AOptions: TQuicLibOptions): TQuicServerSetup;
begin
  Result := TQuicLib.NewServer(
    TSupportQuicTls.Field(TSupportQuicTls.EcP256Chain, 'leaf_cert'),
    TSupportQuicTls.Field(TSupportQuicTls.EcP256Chain, 'leaf_key'), AAlpn, AOptions);
  Result.Endpoint := WithPathMtu(Result.Endpoint, False);
end;

class function TSupportQuicNetConfigs.WithPathMtu(const AEndpoint: IQuicEndpointConfig;
  AEnabled: Boolean): IQuicEndpointConfig;
var
  LSettings: TQuicPathMtuSettings;
  LBuilder: IQuicEndpointConfigBuilder;
begin
  LSettings := AEndpoint.PathMtu;
  LSettings.Enabled := AEnabled;
  LBuilder := TQuicEndpointConfigBuilder.Create(AEndpoint.Crypto) as IQuicEndpointConfigBuilder;
  LBuilder.WithSupportedVersions(AEndpoint.SupportedVersions).WithTrace(AEndpoint.Trace)
    .WithMaxReceiveUdpPayloadSize(AEndpoint.MaxReceiveUdpPayloadSize)
    .WithPathMtu(LSettings).WithGreaseQuicBit(AEndpoint.GreaseQuicBit)
    .WithConnectionIdGenerator(AEndpoint.ConnectionIdGenerator)
    .WithWallClock(AEndpoint.WallClock).WithTokenStore(AEndpoint.TokenStore);
  if AEndpoint.StatelessResetKey <> nil then
    LBuilder.WithStatelessResetKey(AEndpoint.StatelessResetKey);
  Result := LBuilder.Build;
end;

class procedure TSupportQuicNetConfigs.Client(AEarlyData: Boolean;
  const ATrace: IQuicTraceSinkFactory; out AEndpoint: IQuicEndpointConfig;
  out AConfig: IQuicClientConfig);
var
  LSetup: TQuicClientSetup;
begin
  LSetup := FacadeClient(Options(AEarlyData, nil, ATrace));
  AEndpoint := LSetup.Endpoint;
  AConfig := LSetup.Client;
end;

class procedure TSupportQuicNetConfigs.ClientWithTokenStore(const AStore: ITokenStoreFactory;
  out AEndpoint: IQuicEndpointConfig; out AConfig: IQuicClientConfig);
var
  LSetup: TQuicClientSetup;
  LBuilder: IQuicEndpointConfigBuilder;
begin
  LSetup := FacadeClient(TQuicLibOptions.Default);
  AConfig := LSetup.Client;
  LBuilder := TQuicEndpointConfigBuilder.Create(LSetup.Endpoint.Crypto)
    as IQuicEndpointConfigBuilder;
  LBuilder.WithTokenStore(AStore);
  AEndpoint := WithPathMtu(LBuilder.Build, False);
end;

class procedure TSupportQuicNetConfigs.Server(AEarlyData: Boolean;
  const ATrace: IQuicTraceSinkFactory; out AEndpoint: IQuicEndpointConfig;
  out AConfig: IQuicServerConfig);
var
  LSetup: TQuicServerSetup;
begin
  LSetup := FacadeServer([Protocol], Options(AEarlyData, nil, ATrace));
  AEndpoint := LSetup.Endpoint;
  AConfig := LSetup.Server;
end;

class procedure TSupportQuicNetConfigs.ServerWithPreferred(const AIpv4, AIpv6: TQuicAddress;
  out AEndpoint: IQuicEndpointConfig; out AConfig: IQuicServerConfig);
var
  LEndpoint: IQuicEndpointConfigBuilder;
  LServer: IQuicServerConfigBuilder;
begin
  LEndpoint := TQuicEndpointConfigBuilder.Create(
    TSupportQuicCrypto.Provider) as IQuicEndpointConfigBuilder;
  AEndpoint := WithPathMtu(LEndpoint.Build, False);
  LServer := TQuicServerConfigBuilder.Create(TSupportQuicTls.ServerFactory(
    TSupportQuicTls.ServerBuilder(TSupportQuicTls.EcP256Chain)))
    as IQuicServerConfigBuilder;
  LServer.WithPreferredAddress(AIpv4, AIpv6);
  AConfig := LServer.Build;
end;

class procedure TSupportQuicNetConfigs.ServerWithTransport(
  const ATransport: IQuicTransportConfig; out AEndpoint: IQuicEndpointConfig;
  out AConfig: IQuicServerConfig);
var
  LEndpoint: IQuicEndpointConfigBuilder;
  LServer: IQuicServerConfigBuilder;
begin
  // by hand, so that this server runs over the crypto provider chosen for the test run
  LEndpoint := TQuicEndpointConfigBuilder.Create(
    TSupportQuicCrypto.Provider) as IQuicEndpointConfigBuilder;
  AEndpoint := WithPathMtu(LEndpoint.Build, False);
  LServer := TQuicServerConfigBuilder.Create(TSupportQuicTls.ServerFactory(
    TSupportQuicTls.ServerBuilder(TSupportQuicTls.EcP256Chain)))
    as IQuicServerConfigBuilder;
  LServer.WithTransport(ATransport);
  AConfig := LServer.Build;
end;

class procedure TSupportQuicNetConfigs.ClientWithTransport(
  const ATransport: IQuicTransportConfig; out AEndpoint: IQuicEndpointConfig;
  out AConfig: IQuicClientConfig);
begin
  ClientWithTransport(False, ATransport, AEndpoint, AConfig);
end;

class procedure TSupportQuicNetConfigs.ClientWithTransport(AEarlyData: Boolean;
  const ATransport: IQuicTransportConfig; out AEndpoint: IQuicEndpointConfig;
  out AConfig: IQuicClientConfig);
var
  LSetup: TQuicClientSetup;
begin
  LSetup := FacadeClient(Options(AEarlyData, ATransport, nil));
  AEndpoint := LSetup.Endpoint;
  AConfig := LSetup.Client;
end;

class procedure TSupportQuicNetConfigs.ServerWithTransport(AEarlyData: Boolean;
  const ATransport: IQuicTransportConfig; out AEndpoint: IQuicEndpointConfig;
  out AConfig: IQuicServerConfig);
var
  LSetup: TQuicServerSetup;
begin
  LSetup := FacadeServer([Protocol], Options(AEarlyData, ATransport, nil));
  AEndpoint := LSetup.Endpoint;
  AConfig := LSetup.Server;
end;

class procedure TSupportQuicNetConfigs.ServerWithAlpn(const AAlpn: TArray<string>;
  out AEndpoint: IQuicEndpointConfig; out AConfig: IQuicServerConfig);
var
  LSetup: TQuicServerSetup;
begin
  LSetup := FacadeServer(AAlpn, Options(True, nil, nil));
  AEndpoint := LSetup.Endpoint;
  AConfig := LSetup.Server;
end;

class function TSupportQuicNetConfigs.DatagramTransport(AFrame: UInt64;
  ASendBuffer: Int32): IQuicTransportConfig;
var
  LTransport: IQuicTransportConfigBuilder;
begin
  LTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LTransport.WithMaxDatagramFrameSize(AFrame);
  LTransport.WithPacing(False);
  if ASendBuffer > 0 then
    LTransport.WithDatagramSendBufferSize(ASendBuffer);
  Result := LTransport.Build;
end;

class procedure TSupportQuicNetConfigs.ParkingClient(out AEndpoint: IQuicEndpointConfig;
  out AConfig: IQuicClientConfig);
begin
  ParkingClient(10000, False, nil, AEndpoint, AConfig);
end;

class procedure TSupportQuicNetConfigs.ParkingClient(ADeadlineMs: Cardinal; ALive: Boolean;
  const ATransport: IQuicTransportConfig; out AEndpoint: IQuicEndpointConfig;
  out AConfig: IQuicClientConfig);
var
  LSetup: TSupportQuicSetup;
  LBuilder: IQuicClientConfigBuilder;
begin
  LSetup := TSupportQuicTls.ParkingClientSetup(ADeadlineMs, ALive);
  try
    AEndpoint := (TQuicEndpointConfigBuilder.Create(LSetup.Crypto)
      as IQuicEndpointConfigBuilder).Build;
    LBuilder := TQuicClientConfigBuilder.Create(LSetup.ClientTls) as IQuicClientConfigBuilder;
    if ATransport <> nil then
      LBuilder.WithTransport(ATransport);
    AConfig := LBuilder.Build;
  finally
    LSetup.Free;
  end;
end;

class procedure TSupportQuicNetConfigs.ParkingServer(out AEndpoint: IQuicEndpointConfig;
  out AConfig: IQuicServerConfig);
begin
  ParkingServer(10000, nil, AEndpoint, AConfig);
end;

class procedure TSupportQuicNetConfigs.ParkingServer(ADeadlineMs: Cardinal;
  const ATrace: IQuicTraceSinkFactory; out AEndpoint: IQuicEndpointConfig;
  out AConfig: IQuicServerConfig);
var
  LServer: ITlsServerConfigBuilder;
  LVerification: IClientVerificationBuilder;
  LEndpoint: IQuicEndpointConfigBuilder;
begin
  LServer := TSupportQuicTls.ServerBuilder(TSupportQuicTls.EcP256Chain);
  LVerification := TClientVerification.WebPki(
    TSupportQuicTls.RootCertificate(TSupportQuicTls.ClientAuthChain));
  LServer.WithClientVerification(LVerification.Build);
  LServer.WithPeerAuth(TClientAuthMode.Requested);
  LServer.WithAsyncCertificateVerdict(ADeadlineMs);
  LEndpoint := TQuicEndpointConfigBuilder.Create(
    TSupportQuicCrypto.Provider) as IQuicEndpointConfigBuilder;
  if ATrace <> nil then
    LEndpoint.WithTrace(ATrace);
  AEndpoint := LEndpoint.Build;
  AConfig := (TQuicServerConfigBuilder.Create(TSupportQuicTls.ServerFactory(LServer))
    as IQuicServerConfigBuilder).Build;
end;

class procedure TSupportQuicNetConfigs.CertifiedClient(out AEndpoint: IQuicEndpointConfig;
  out AConfig: IQuicClientConfig);
var
  LClient: ITlsClientConfigBuilder;
begin
  LClient := TSupportQuicTls.ClientBuilder(TSupportQuicTls.EcP256Chain);
  LClient.WithCredential(TSupportQuicTls.Credential(TSupportQuicTls.ClientAuthChain));
  AEndpoint := (TQuicEndpointConfigBuilder.Create(TSupportQuicCrypto.Provider)
    as IQuicEndpointConfigBuilder).Build;
  AConfig := (TQuicClientConfigBuilder.Create(TSupportQuicTls.ClientFactory(LClient))
    as IQuicClientConfigBuilder).Build;
end;

class function TSupportQuicNetConfigs.LiveCredential: TTlsCredential;
const
  LiveRevocation = 'Certs/LiveRevocation.txt';
begin
  Result.CertificateChain := TArray<TBytes>.Create(
    TSupportQuicTls.Field(LiveRevocation, 'leaf_cert'),
    TSupportQuicTls.Field(LiveRevocation, 'ca_cert'));
  Result.PrivateKey := TSupportQuicCrypto.Crypto.Signing.ImportSigningKey(
    TSupportQuicTls.Field(LiveRevocation, 'leaf_key'), nil);
end;

class procedure TSupportQuicNetConfigs.LiveServer(out AEndpoint: IQuicEndpointConfig;
  out AConfig: IQuicServerConfig);
var
  LServer: ITlsServerConfigBuilder;
begin
  LServer := TTlsPresets.Hardened(TSupportQuicCrypto.Crypto, TDefaultPkixProvider.Shared).Server;
  LServer.WithCredential(LiveCredential);
  LServer.WithAlpnProtocols(TSupportQuicTls.Alpn);
  AEndpoint := (TQuicEndpointConfigBuilder.Create(TSupportQuicCrypto.Provider)
    as IQuicEndpointConfigBuilder).Build;
  AConfig := (TQuicServerConfigBuilder.Create(TSupportQuicTls.ServerFactory(LServer))
    as IQuicServerConfigBuilder).Build;
end;

class procedure TSupportQuicNetConfigs.LiveParkingClient(ADeadlineMs: Cardinal;
  out AEndpoint: IQuicEndpointConfig; out AConfig: IQuicClientConfig);
var
  LClient: ITlsClientConfigBuilder;
  LVerification: IServerVerificationBuilder;
begin
  LClient := TTlsPresets.Hardened(TSupportQuicCrypto.Crypto, TDefaultPkixProvider.Shared).Client;
  LVerification := TServerVerification.WebPki(LiveCredential.CertificateChain[1]);
  LClient.WithServerVerification(LVerification.Build);
  LClient.WithAlpnProtocols(TSupportQuicTls.Alpn);
  LClient.WithAsyncCertificateVerdict(ADeadlineMs);
  AEndpoint := (TQuicEndpointConfigBuilder.Create(TSupportQuicCrypto.Provider)
    as IQuicEndpointConfigBuilder).Build;
  AConfig := (TQuicClientConfigBuilder.Create(TSupportQuicTls.ClientFactory(LClient))
    as IQuicClientConfigBuilder).Build;
end;

class procedure TSupportQuicNetConfigs.LiveParkingServer(out AEndpoint: IQuicEndpointConfig;
  out AConfig: IQuicServerConfig);
var
  LServer: ITlsServerConfigBuilder;
  LVerification: IClientVerificationBuilder;
begin
  LServer := TSupportQuicTls.ServerBuilder(TSupportQuicTls.EcP256Chain);
  LVerification := TClientVerification.WebPki(LiveCredential.CertificateChain[1]);
  LServer.WithClientVerification(LVerification.Build);
  LServer.WithPeerAuth(TClientAuthMode.Required);
  LServer.WithAsyncCertificateVerdict(10000);
  AEndpoint := (TQuicEndpointConfigBuilder.Create(TSupportQuicCrypto.Provider)
    as IQuicEndpointConfigBuilder).Build;
  AConfig := (TQuicServerConfigBuilder.Create(TSupportQuicTls.ServerFactory(LServer))
    as IQuicServerConfigBuilder).Build;
end;

class procedure TSupportQuicNetConfigs.LiveCertifiedClient(out AEndpoint: IQuicEndpointConfig;
  out AConfig: IQuicClientConfig);
var
  LClient: ITlsClientConfigBuilder;
begin
  LClient := TSupportQuicTls.ClientBuilder(TSupportQuicTls.EcP256Chain);
  LClient.WithCredential(LiveCredential);
  AEndpoint := (TQuicEndpointConfigBuilder.Create(TSupportQuicCrypto.Provider)
    as IQuicEndpointConfigBuilder).Build;
  AConfig := (TQuicClientConfigBuilder.Create(TSupportQuicTls.ClientFactory(LClient))
    as IQuicClientConfigBuilder).Build;
end;

{ TSupportQuicNetPair }

constructor TSupportQuicNetPair.Create(AEarlyData: Boolean);
var
  LClientEndpoint, LServerEndpoint: IQuicEndpointConfig;
  LClientConfig: IQuicClientConfig;
  LServerConfig: IQuicServerConfig;
begin
  inherited Create;
  TSupportQuicNetConfigs.Client(AEarlyData, nil, LClientEndpoint, LClientConfig);
  TSupportQuicNetConfigs.Server(AEarlyData, nil, LServerEndpoint, LServerConfig);
  Build(LClientEndpoint, LClientConfig, nil, LServerEndpoint, LServerConfig, nil, nil, nil);
end;

constructor TSupportQuicNetPair.CreateWith(const AClientEndpoint: IQuicEndpointConfig;
  const AClientConfig: IQuicClientConfig; const AServerEndpoint: IQuicEndpointConfig;
  const AServerConfig: IQuicServerConfig);
begin
  inherited Create;
  Build(AClientEndpoint, AClientConfig, nil, AServerEndpoint, AServerConfig, nil, nil, nil);
end;

constructor TSupportQuicNetPair.CreateFragmenting(AFamilies: TQuicDatagramSocketCapabilities;
  const AClientEndpoint: IQuicEndpointConfig;
  const AClientConfig: IQuicClientConfig; const AServerEndpoint: IQuicEndpointConfig;
  const AServerConfig: IQuicServerConfig);
begin
  inherited Create;
  FMayFragment := AFamilies;
  Build(AClientEndpoint, AClientConfig, nil, AServerEndpoint, AServerConfig, nil, nil, nil);
end;

constructor TSupportQuicNetPair.CreateResolving(const AClientEndpoint: IQuicEndpointConfig;
  const AClientConfig: IQuicClientConfig; const AClientResolver: IQuicPeerVerdictResolver;
  const AServerEndpoint: IQuicEndpointConfig; const AServerConfig: IQuicServerConfig;
  const AServerResolver: IQuicPeerVerdictResolver; const AClientClock: IQuicMonotonicClock;
  const AServerClock: IQuicMonotonicClock);
begin
  inherited Create;
  Build(AClientEndpoint, AClientConfig, AClientResolver, AServerEndpoint, AServerConfig,
    AServerResolver, AClientClock, AServerClock);
end;

procedure TSupportQuicNetPair.Build(const AClientEndpoint: IQuicEndpointConfig;
  const AClientConfig: IQuicClientConfig; const AClientResolver: IQuicPeerVerdictResolver;
  const AServerEndpoint: IQuicEndpointConfig; const AServerConfig: IQuicServerConfig;
  const AServerResolver: IQuicPeerVerdictResolver;
  const AClientClock, AServerClock: IQuicMonotonicClock);
var
  LClientClock: IQuicMonotonicClock;
begin
  FClientSocket := TSupportQuicMemorySocket.Create(ClientAddress);
  FServerSocket := TSupportQuicMemorySocket.Create(ServerAddress);
  TSupportQuicMemorySocket.Join(ClientSocket, ServerSocket);
  ClientSocket.SetMayFragment(FMayFragment);
  ServerSocket.SetMayFragment(FMayFragment);
  ServerClock := AServerClock;
  if ServerClock = nil then
    ServerClock := TSupportQuicCountingClock.Create;
  LClientClock := AClientClock;
  if LClientClock = nil then
    LClientClock := TSupportQuicCountingClock.Create;
  Server := TQuicServer.Open(
    TQuicServerSetup.Create(AServerEndpoint, AServerConfig), FServerSocket,
    ServerClock,
    AServerResolver);
  Client := TQuicClient.Open(
    TQuicClientSetup.Create(AClientEndpoint, AClientConfig), FClientSocket,
    LClientClock,
    AClientResolver);
end;

destructor TSupportQuicNetPair.Destroy;
begin
  // at once: a test is done with its peers
  if Client <> nil then
  begin
    Client.Abort;
    Client.WaitVerdictsDone(TimeoutMs);
  end;
  if Server <> nil then
  begin
    Server.Abort;
    Server.WaitVerdictsDone(TimeoutMs);
  end;
  Client := nil;
  Server := nil;
  inherited Destroy;
end;

function TSupportQuicNetPair.ClientAddress: TQuicAddress;
begin
  Result := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, ClientPort);
end;

function TSupportQuicNetPair.ServerAddress: TQuicAddress;
begin
  Result := TSupportQuicLoopback.Address(TQuicAddressFamily.IPv4, ServerPort);
end;

function TSupportQuicNetPair.ClientSocket: TSupportQuicMemorySocket;
begin
  Result := FClientSocket as TSupportQuicMemorySocket;
end;

function TSupportQuicNetPair.ServerSocket: TSupportQuicMemorySocket;
begin
  Result := FServerSocket as TSupportQuicMemorySocket;
end;

function TSupportQuicNetPair.Connect: IQuicNetConnection;
begin
  Result := Client.Connect(ServerAddress, TSupportQuicNetConfigs.ServerName, TimeoutMs);
end;

function TSupportQuicNetPair.Accept: IQuicNetConnection;
begin
  if not Server.TryAccept(TimeoutMs, Result) then
    raise Exception.Create('no connection was accepted in time');
end;

{ TSupportQuicNetStreams }

class function TSupportQuicNetStreams.Open(const AConnection: IQuicNetConnection;
  ADirection: TQuicStreamDirection): IQuicNetStream;
begin
  if not AConnection.TryOpenStream(ADirection, TSupportQuicNetPair.TimeoutMs, Result) then
    raise Exception.Create('no stream was opened in time');
end;

class function TSupportQuicNetStreams.ConnectEarly(const AClient: IQuicClient;
  const ARemote: TQuicAddress; const AServerName: string;
  ATimeoutMs: Int32): IQuicNetConnection;
var
  LStreams: TArray<IQuicNetStream>;
begin
  Result := AClient.ConnectEarly(ARemote, AServerName, [], ATimeoutMs, LStreams);
end;

class function TSupportQuicNetStreams.Accept(
  const AConnection: IQuicNetConnection): IQuicNetStream;
begin
  if not AConnection.TryAcceptStream(TSupportQuicNetPair.TimeoutMs, Result) then
    raise Exception.Create('no stream was accepted in time');
end;

class procedure TSupportQuicNetStreams.Send(const AStream: IQuicNetStream;
  const AData: TBytes; AFinish: Boolean);
begin
  AStream.Write(AData, 0, System.Length(AData), TSupportQuicNetPair.TimeoutMs);
  if AFinish then
    AStream.Finish;
end;

class function TSupportQuicNetStreams.ReceiveAll(const AStream: IQuicNetStream): TBytes;
var
  LChunk: TBytes;
  LCount, LTotal: Int32;
begin
  Result := nil;
  LChunk := nil;
  SetLength(LChunk, 65536);
  LTotal := 0;
  repeat
    LCount := AStream.Read(LChunk, 0, System.Length(LChunk), TSupportQuicNetPair.TimeoutMs);
    if LCount = 0 then
      Break;
    SetLength(Result, LTotal + LCount);
    Move(LChunk[0], Result[LTotal], LCount);
    Inc(LTotal, LCount);
  until False;
end;

class function TSupportQuicNetStreams.Receive(const AStream: IQuicNetStream;
  ACount: Int32): TBytes;
var
  LCount, LTotal: Int32;
begin
  Result := nil;
  SetLength(Result, ACount);
  LTotal := 0;
  while LTotal < ACount do
  begin
    LCount := AStream.Read(Result, LTotal, ACount - LTotal, TSupportQuicNetPair.TimeoutMs);
    if LCount = 0 then
      raise Exception.Create('the stream ended early');
    Inc(LTotal, LCount);
  end;
end;

class function TSupportQuicNetStreams.Pattern(ALength: Int32; ASeed: Byte): TBytes;
var
  LI: Int32;
begin
  Result := nil;
  SetLength(Result, ALength);
  for LI := 0 to ALength - 1 do
    Result[LI] := Byte(LI * 31 + (LI shr 9) + ASeed);
end;

class function TSupportQuicNetStreams.WaitEvent(const AConnection: IQuicNetConnection;
  AKind: TQuicConnectionEventKind): Boolean;
var
  LEvent: TQuicConnectionEvent;
begin
  while AConnection.TryNextEvent(TSupportQuicNetPair.TimeoutMs, LEvent) do
    if LEvent.Kind = AKind then
      Exit(True);
  Result := False;
end;

{ TSupportQuicLoopback }

class function TSupportQuicLoopback.Address(AFamily: TQuicAddressFamily;
  APort: UInt16): TQuicAddress;
begin
  Result := Default(TQuicAddress);
  Result.Family := AFamily;
  Result.Port := APort;
  if AFamily = TQuicAddressFamily.IPv4 then
  begin
    Result.Octets[0] := 127;
    Result.Octets[3] := 1;
  end
  else
    Result.Octets[15] := 1;
end;

class function TSupportQuicLoopback.OpenSocket(const ALocal: TQuicAddress;
  ADualStack: Boolean): IQuicSegmentedDatagramSocket;
var
  LOptions: TQuicUdpSocketOptions;
begin
  LOptions := Options;
  LOptions.DualStack := ADualStack;
  Result := TQuicUdpSocket.Open(ALocal, LOptions) as IQuicSegmentedDatagramSocket;
end;

class function TSupportQuicLoopback.Options: TQuicUdpSocketOptions;
begin
  Result := TQuicUdpSocketOptions.Default;
  if TSupportQuicQemuUser.IsActiveBigEndian then
  begin
    Result.Segmentation := False;
    Result.ReceiveCoalescing := False;
  end;
end;

class function TSupportQuicLoopback.OpenSocket(AFamily: TQuicAddressFamily;
  APort: UInt16): IQuicSegmentedDatagramSocket;
begin
  Result := OpenSocket(Address(AFamily, APort));
end;

class function TSupportQuicLoopback.WhyNoIPv6: string;
var
  LHandle: TQuicUdpHandle;
  LBuffer: TBytes;
  LError: Int32;
begin
  Result := '';
  LBuffer := nil;
  SetLength(LBuffer, TQuicSocketAddress.BufferSize);
  LError := TQuicUdpOs.Open(TQuicAddressFamily.IPv6, LHandle);
  if LError = 0 then
  begin
    LError := TQuicUdpOs.Bind(LHandle, LBuffer,
      TQuicSocketAddress.Encode(Address(TQuicAddressFamily.IPv6, 0), LBuffer));
    TQuicUdpOs.Close(LHandle);
  end;
  if TQuicUdpOs.IsAddressUnavailable(LError) then
    Result := SysErrorMessage(LError);
end;

{ TSupportQuicPlainSocket }

constructor TSupportQuicPlainSocket.Create(const AInner: IQuicDatagramSocket);
begin
  inherited Create;
  FInner := AInner;
end;

function TSupportQuicPlainSocket.LocalAddress: TQuicAddress;
begin
  Result := FInner.LocalAddress;
end;

function TSupportQuicPlainSocket.TrySend(const AData: TBytes; AOffset, ALength: Int32;
  const ARemote: TQuicAddress; AEcn: TQuicEcn): TQuicDatagramSendStatus;
begin
  Result := FInner.TrySend(AData, AOffset, ALength, ARemote, AEcn);
end;

function TSupportQuicPlainSocket.TryReceive(const ABuffer: TBytes; out ALength: Int32;
  out ARemote: TQuicAddress; out AInfo: TQuicDatagramInfo): Boolean;
begin
  Result := FInner.TryReceive(ABuffer, ALength, ARemote, AInfo);
end;

function TSupportQuicPlainSocket.Wait(ATimeout: TQuicDuration; AWantWrite: Boolean): Boolean;
begin
  Result := FInner.Wait(ATimeout, AWantWrite);
end;

function TSupportQuicPlainSocket.Capabilities: TQuicDatagramSocketCapabilities;
begin
  Result := FInner.Capabilities;
end;

procedure TSupportQuicPlainSocket.Wake;
begin
  FInner.Wake;
end;

procedure TSupportQuicPlainSocket.Close;
begin
  FInner.Close;
end;

{ TSupportQuicQemuUser }

class function TSupportQuicQemuUser.IsActive: Boolean;
begin
  Result := GetEnvironmentVariable(EnvVar) = 'true';
end;

class function TSupportQuicQemuUser.IsActiveBigEndian: Boolean;
begin
{$IFDEF QUICLIB_LITTLE_ENDIAN}
  Result := False;
{$ELSE}
  Result := IsActive;
{$ENDIF}
end;

end.
