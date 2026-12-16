{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicTlsTypes;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpIQuicSecretBuffer,
  QlpQuicCommonTypes;

type
  /// <summary>The encryption levels (RFC 9001 2.1, 4.1.4).</summary>
  TQuicEncryptionLevel = (Initial, EarlyData, Handshake, Application);

  TQuicTlsOutputKind = (HandshakeData, ReadSecret, WriteSecret, HandshakeComplete);

  /// <summary>One item of a TLS session's output, in the order the handshake produced it. Data
  /// belongs to HandshakeData; Secret and CipherSuite to ReadSecret and WriteSecret. Pass by
  /// const or var.</summary>
  TQuicTlsOutput = record
    Kind: TQuicTlsOutputKind;
    Level: TQuicEncryptionLevel;
    Data: TBytes;
    Secret: IQuicSecretBuffer;
    CipherSuite: UInt16;
  end;

  TQuicTlsEventKind = (EarlyDataAccepted, EarlyDataRejected, SessionTicketReceived,
    PeerCertificateReceived);

  TQuicTlsStatus = (Progress, NeedMoreData, Failed);

  TQuicTlsFailureKind = (None, Alert, ProtocolViolation, Internal);

  /// <summary>Why a TLS session failed (RFC 9001 4.8). Pass by var or out.</summary>
  TQuicTlsFailure = record
    Kind: TQuicTlsFailureKind;
    /// <summary>When Kind is Alert, the CRYPTO_ERROR code is $0100 + Alert.</summary>
    Alert: Byte;
    Reason: string;
  end;

  /// <summary>The revocation posture a configuration asked for.</summary>
  TQuicRevocationPosture = (Soft, Hard, Off);

  /// <summary>The time a parked verdict has, read on the thread that drives the connection and
  /// usable on any other. Pass by const or var.</summary>
  TQuicPeerVerdictBudget = record
    /// <summary>False when the park has no bound: the other fields are then 0.</summary>
    Bounded: Boolean;
    /// <summary>When a resolver should have answered.</summary>
    BudgetEnd: TQuicInstant;
    /// <summary>When the connection rejects by itself with certificate_unknown.</summary>
    Deadline: TQuicInstant;
    /// <summary>The milliseconds left for a resolver started at ANow, at least 1 (1 from
    /// BudgetEnd on); 0 when not Bounded; -1 from Deadline on.</summary>
    function RemainingMs(ANow: TQuicInstant): Int32;
  end;

  /// <summary>What a peer certificate resolver receives; every array is a copy. Pass by const
  /// or var.</summary>
  TQuicPeerVerdictContext = record
    /// <summary>True on a server verifying a client chain.</summary>
    VerifyingClient: Boolean;
    /// <summary>The chain as presented, leaf first, DER, and the path the verifier
    /// validated.</summary>
    Chain, ValidatedPath: TArray<TBytes>;
    /// <summary>The host the certificate was validated for; empty on a server.</summary>
    HostName: string;
    OcspStaple: TBytes;
    /// <summary>Decide at the stricter of this and the resolver's own posture.</summary>
    RevocationPosture: TQuicRevocationPosture;
    /// <summary>The milliseconds left when the resolver starts, at least 1; 0 for no
    /// bound.</summary>
    DeadlineMs: Int32;
  end;

implementation

{ TQuicPeerVerdictBudget }

function TQuicPeerVerdictBudget.RemainingMs(ANow: TQuicInstant): Int32;
var
  LMilliseconds: UInt64;
begin
  if not Bounded then
    Exit(0);
  if ANow >= Deadline then
    Exit(-1);
  if ANow >= BudgetEnd then
    Exit(1);
  LMilliseconds := (BudgetEnd - ANow) div 1000;
  if LMilliseconds > UInt64(High(Int32)) then
    Exit(High(Int32));
  Result := Int32(LMilliseconds);
  // a bounded park never gets 0, which a resolver reads as no bound
  if Result < 1 then
    Result := 1;
end;

end.
