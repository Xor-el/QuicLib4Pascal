{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicTransportParameterIds;

{$I ..\Include\QuicLib.inc}

interface

type
  /// <summary>Transport parameter identifiers: RFC 9000 18.2, RFC 9368 10.1, RFC 9221 3 and RFC
  /// 9287 3. An open registry: constants, not an enum.</summary>
  TQuicTransportParameterIds = class sealed(TObject)
  public const
    OriginalDestinationConnectionId = UInt64($00);
    MaxIdleTimeout = UInt64($01);
    StatelessResetToken = UInt64($02);
    MaxUdpPayloadSize = UInt64($03);
    InitialMaxData = UInt64($04);
    InitialMaxStreamDataBidiLocal = UInt64($05);
    InitialMaxStreamDataBidiRemote = UInt64($06);
    InitialMaxStreamDataUni = UInt64($07);
    InitialMaxStreamsBidi = UInt64($08);
    InitialMaxStreamsUni = UInt64($09);
    AckDelayExponent = UInt64($0A);
    MaxAckDelay = UInt64($0B);
    DisableActiveMigration = UInt64($0C);
    PreferredAddress = UInt64($0D);
    ActiveConnectionIdLimit = UInt64($0E);
    InitialSourceConnectionId = UInt64($0F);
    RetrySourceConnectionId = UInt64($10);
    VersionInformation = UInt64($11);
    MaxDatagramFrameSize = UInt64($20);
    GreaseQuicBit = UInt64($2AB2);
  public
    /// <summary>Whether AId is reserved to exercise the rule that unknown parameters are ignored
    /// (RFC 9000 18.1).</summary>
    class function IsReserved(AId: UInt64): Boolean; static;
  end;

implementation

{ TQuicTransportParameterIds }

class function TQuicTransportParameterIds.IsReserved(AId: UInt64): Boolean;
begin
  // 31 * N + 27
  Result := (AId >= 27) and (((AId - 27) mod 31) = 0);
end;

end.
