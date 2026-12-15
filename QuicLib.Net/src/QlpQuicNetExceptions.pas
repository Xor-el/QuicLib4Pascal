{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicNetExceptions;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicConnectionTypes,
  QlpQuicNetTypes;

type
  /// <summary>The base of the network layer's exceptions; raised itself when the system refuses
  /// a socket operation.</summary>
  EQuicNetException = class(EBaseQuicException);

  /// <summary>The read timeout passed. After Read no byte arrived and the stream is intact;
  /// after ReadToEnd the bytes it had taken are gone.</summary>
  EQuicNetReadTimeout = class(EQuicNetException);

  /// <summary>A stream carried more than ReadToEnd was told to take.</summary>
  EQuicNetStreamTooLong = class(EQuicNetException);

  /// <summary>The write timeout left bytes untaken; the stream is intact and holds those it took
  /// into its send buffer, as many as BytesWritten says.</summary>
  EQuicNetWriteTimeout = class(EQuicNetException)
  strict private
  var
    FBytesWritten: Int32;
  public
    constructor Create(ABytesWritten: Int32);
    /// <summary>The bytes of the call the stream took, which a retry must not send
    /// again.</summary>
    property BytesWritten: Int32 read FBytesWritten;
  end;

  /// <summary>The handshake did not complete in time; the connection was closed.</summary>
  EQuicNetHandshakeTimeout = class(EQuicNetException);

  /// <summary>The connection is closed or was lost.</summary>
  EQuicNetConnectionLost = class(EQuicNetException)
  strict private
  var
    FError: TQuicConnectionError;
    function GetError: TQuicConnectionError;
  public
    constructor Create(const AError: TQuicConnectionError);
    /// <summary>Why the connection ended; a copy.</summary>
    property Error: TQuicConnectionError read GetError;
  end;

  /// <summary>The peer reset what it sends (RESET_STREAM); raised by Read.</summary>
  EQuicNetStreamReset = class(EQuicNetException)
  strict private
  var
    FErrorCode: UInt64;
  public
    constructor Create(AErrorCode: UInt64);
    /// <summary>The peer's application error code.</summary>
    property ErrorCode: UInt64 read FErrorCode;
  end;

  /// <summary>The peer asked this side to stop sending (STOP_SENDING); raised by Write and
  /// WaitAcknowledged.</summary>
  EQuicNetStreamStopped = class(EQuicNetException)
  strict private
  var
    FErrorCode: UInt64;
  public
    constructor Create(AErrorCode: UInt64);
    /// <summary>The peer's application error code.</summary>
    property ErrorCode: UInt64 read FErrorCode;
  end;

  /// <summary>The stream was opened in 0-RTT, which the server rejected: it no longer exists,
  /// and its ID is given out again (RFC 9001 4.6.2). Nothing is sent again for the
  /// application.</summary>
  EQuicNetEarlyDataRejected = class(EQuicNetException);

  /// <summary>The connection cannot open a path, or move to one (RFC 9000 9).</summary>
  EQuicNetMigrationRefused = class(EQuicNetException)
  strict private
  var
    FReason: TQuicPathRequestResult;
  public
    constructor Create(AReason: TQuicPathRequestResult);
    /// <summary>Why, as IQuicPaths answers it.</summary>
    property Reason: TQuicPathRequestResult read FReason;
  end;

  /// <summary>A host has no address the client can use; nothing was sent.</summary>
  EQuicNetResolveFailed = class(EQuicNetException)
  strict private
  var
    FError: TQuicResolveError;
  public
    constructor Create(AError: TQuicResolveError; const AHost: string);
    /// <summary>For addresses that exist but none of which the client's socket can reach: Error
    /// is NotFound. AHost is the name or the server name they were meant for.</summary>
    constructor CreateUnreachable(const AHost: string);
    /// <summary>Why the host has no address.</summary>
    property Error: TQuicResolveError read FError;
  end;

  /// <summary>The client or server that owns the object was closed.</summary>
  EQuicNetClosed = class(EQuicNetException);

implementation

resourcestring
  SWriteTimeout = 'the write timed out after %d bytes';
  SConnectionLost = 'the connection is closed: %s, code $%s';
  SStreamReset = 'the peer reset the stream with code $%s';
  SStreamStopped = 'the peer asked to stop sending on the stream with code $%s';
  SNoAddress = 'the host "%s" %s';
  SNoReach = 'none of the addresses for "%s" is one this client socket can reach';
  SMigrationRefused = 'the connection cannot use the path: %s';

{ EQuicNetMigrationRefused }

constructor EQuicNetMigrationRefused.Create(AReason: TQuicPathRequestResult);
const
  Reasons: array[TQuicPathRequestResult] of string = ('the request was taken',
    'it is the current path', 'a server does not move', 'the handshake is not confirmed',
    'the server disabled active migration', 'the server uses no connection ID',
    'the local address of the current path is not known', 'no connection ID is left',
    'too many paths are probed', 'the path was given up', 'the connection is closed',
    'the server sends no more to its first address');
begin
  inherited CreateResFmt(@SMigrationRefused, [Reasons[AReason]]);
  FReason := AReason;
end;

{ EQuicNetResolveFailed }

constructor EQuicNetResolveFailed.Create(AError: TQuicResolveError; const AHost: string);
const
  Reasons: array[TQuicResolveError] of string = ('has no address', 'is not a valid host name',
    'was not found', 'could not be looked up now, try again later', 'could not be resolved');
begin
  inherited CreateResFmt(@SNoAddress, [AHost, Reasons[AError]]);
  FError := AError;
end;

constructor EQuicNetResolveFailed.CreateUnreachable(const AHost: string);
begin
  inherited CreateResFmt(@SNoReach, [AHost]);
  FError := TQuicResolveError.NotFound;
end;

{ EQuicNetWriteTimeout }

constructor EQuicNetWriteTimeout.Create(ABytesWritten: Int32);
begin
  inherited CreateResFmt(@SWriteTimeout, [ABytesWritten]);
  FBytesWritten := ABytesWritten;
end;

{ EQuicNetConnectionLost }

constructor EQuicNetConnectionLost.Create(const AError: TQuicConnectionError);
const
  Kinds: array[TQuicConnectionErrorKind] of string = ('no error', 'transport error',
    'transport error from the peer', 'closed by this side', 'closed by the peer',
    'idle timeout', 'stateless reset', 'version negotiation failed', 'no viable path');
begin
  inherited CreateResFmt(@SConnectionLost, [Kinds[AError.Kind], IntToHex(Int64(AError.Code), 1)]);
  FError := AError;
  FError.Reason := System.Copy(AError.Reason);
end;

function EQuicNetConnectionLost.GetError: TQuicConnectionError;
begin
  Result := FError;
  Result.Reason := System.Copy(FError.Reason);
end;

{ EQuicNetStreamReset }

constructor EQuicNetStreamReset.Create(AErrorCode: UInt64);
begin
  inherited CreateResFmt(@SStreamReset, [IntToHex(Int64(AErrorCode), 1)]);
  FErrorCode := AErrorCode;
end;

{ EQuicNetStreamStopped }

constructor EQuicNetStreamStopped.Create(AErrorCode: UInt64);
begin
  inherited CreateResFmt(@SStreamStopped, [IntToHex(Int64(AErrorCode), 1)]);
  FErrorCode := AErrorCode;
end;

end.
