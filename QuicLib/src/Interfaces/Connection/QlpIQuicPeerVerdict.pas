{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpIQuicPeerVerdict;

{$I ..\..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicCommonTypes,
  QlpQuicTlsTypes;

type
  /// <summary>
  /// The park of a connection for an out-of-band verdict on the peer certificate, which a
  /// PeerCertificateReceived event announces. The chain and staple are on the connection's
  /// Info. ValidatedPath, RevocationPosture, HostName and Budget raise
  /// EQuicInvalidOperationException unless a verdict is awaited.
  /// </summary>
  IQuicPeerVerdict = interface(IInterface)
    ['{B4F8EF3D-CF96-4C0F-B626-D24377213D33}']
    function Awaiting: Boolean;
    /// <summary>A copy of the path the verifier validated, the leaf's issuer at index
    /// 1.</summary>
    function ValidatedPath: TArray<TBytes>;
    /// <summary>The posture the configuration asked for; a resolver decides at the stricter of
    /// this and its own.</summary>
    function RevocationPosture: TQuicRevocationPosture;
    /// <summary>The host the certificate was validated for; empty on a server.</summary>
    function HostName: string;
    /// <summary>The time the park has.</summary>
    function Budget: TQuicPeerVerdictBudget;
    /// <summary>Resolves the park as accepted. A call after the park was resolved, or on a
    /// closed connection, does nothing; a call on a connection that never parked raises
    /// EQuicInvalidOperationException.</summary>
    procedure Accept(ANow: TQuicInstant);
    /// <summary>Resolves the park as rejected: the connection closes with CRYPTO_ERROR $0100 +
    /// AAlert. An unknown alert byte is sent as bad_certificate, close_notify and user_canceled
    /// as certificate_unknown. The rules of Accept for a late call hold.</summary>
    procedure Reject(ANow: TQuicInstant; AAlert: Byte);
  end;

  /// <summary>
  /// Decides a parked peer certificate. Called off the thread that drives the connection, so it
  /// must be thread-safe, and it must return in the end.
  /// </summary>
  IQuicPeerVerdictResolver = interface(IInterface)
    ['{4A482332-C0D5-4E5C-8B11-16E197E98A9D}']
    /// <summary>True accepts the chain; else AAlert is the TLS alert to reject with.</summary>
    function Resolve(const AContext: TQuicPeerVerdictContext; out AAlert: Byte): Boolean;
  end;

implementation

end.
