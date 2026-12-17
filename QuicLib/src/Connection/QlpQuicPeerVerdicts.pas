{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicPeerVerdicts;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicTlsTypes,
  QlpQuicConnectionTypes,
  QlpIQuicPeerVerdict,
  QlpIQuicConnection,
  QlpArrayUtilities;

type
  /// <summary>What a host needs to answer a parked peer certificate, failing closed.</summary>
  TQuicPeerVerdicts = class sealed(TObject)
  public const
    /// <summary>certificate_unknown, sent when no verdict could be had.</summary>
    UnknownAlert = Byte(46);
    /// <summary>internal_error, sent when the resolver raised.</summary>
    FaultAlert = Byte(80);
  public
    /// <summary>
    /// The context of the park pending on AConnection, every array a copy, with the time the
    /// park has. Runs on the connection's thread; raises EQuicInvalidOperationException when no
    /// park is pending.
    /// </summary>
    class function CaptureContext(const AConnection: IQuicConnection;
      out ABudget: TQuicPeerVerdictBudget): TQuicPeerVerdictContext; static;
    /// <summary>
    /// Asks AResolver on any thread. False, with certificate_unknown, without a resolver or
    /// once the deadline of ABudget has passed; False with internal_error when the resolver
    /// raises.
    /// </summary>
    class function Decide(const AResolver: IQuicPeerVerdictResolver;
      var AContext: TQuicPeerVerdictContext; const ABudget: TQuicPeerVerdictBudget;
      ANow: TQuicInstant; out AAlert: Byte): Boolean; static;
  end;

implementation

resourcestring
  SNilConnection = 'a connection is required';
  SNotParked = 'no peer certificate verdict is awaited';

{ TQuicPeerVerdicts }

class function TQuicPeerVerdicts.CaptureContext(const AConnection: IQuicConnection;
  out ABudget: TQuicPeerVerdictBudget): TQuicPeerVerdictContext;
var
  LVerdict: IQuicPeerVerdict;
  LInfo: TQuicConnectionInfo;
begin
  if AConnection = nil then
    raise EQuicArgumentException.CreateRes(@SNilConnection);
  LVerdict := AConnection.PeerVerdict;
  if not LVerdict.Awaiting then
    raise EQuicInvalidOperationException.CreateRes(@SNotParked);
  LInfo := AConnection.Info;
  Result.VerifyingClient := LInfo.Side = TQuicSide.Server;
  Result.Chain := TArrayUtilities.DeepCopy<Byte>(LInfo.PeerCertificates);
  Result.ValidatedPath := TArrayUtilities.DeepCopy<Byte>(LVerdict.ValidatedPath);
  Result.HostName := LVerdict.HostName;
  Result.OcspStaple := System.Copy(LInfo.PeerOcspStaple);
  Result.RevocationPosture := LVerdict.RevocationPosture;
  Result.DeadlineMs := 0;
  ABudget := LVerdict.Budget;
end;

class function TQuicPeerVerdicts.Decide(const AResolver: IQuicPeerVerdictResolver;
  var AContext: TQuicPeerVerdictContext; const ABudget: TQuicPeerVerdictBudget;
  ANow: TQuicInstant; out AAlert: Byte): Boolean;
var
  LBudget: Int32;
begin
  AAlert := UnknownAlert;
  Result := False;
  if AResolver = nil then
    Exit;
  LBudget := ABudget.RemainingMs(ANow);
  if LBudget < 0 then
    Exit;
  AContext.DeadlineMs := LBudget;
  try
    Result := AResolver.Resolve(AContext, AAlert);
  except
    // a local failure, not a judgement on the certificate
    Result := False;
    AAlert := FaultAlert;
  end;
end;

end.
