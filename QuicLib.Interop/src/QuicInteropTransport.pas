{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

/// <summary>The transport settings that the interop client and server share.</summary>
unit QuicInteropTransport;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicCommonTypes,
  QlpICongestionController,
  QlpBbrController,
  QlpIQuicConfig,
  QlpQuicConfigBuilders;

type
  TQuicInteropTransport = class sealed(TObject)
  public
  const
    /// <summary>
    /// How long a quiet connection waits before it sends a PING, in milliseconds. A client that
    /// only receives sends nothing of its own once its acknowledgments are answered, so when a
    /// NAT gives it another address mid-transfer (the runner's rebind cells, one second in) the
    /// server learns nothing of it, and the client has no probe timeout to find out: it would
    /// end by the idle timeout. The PING gives the server a packet from the new address (RFC
    /// 9000 9.3) and ends the silence. The library sends it after this long without a packet
    /// received or an ack-eliciting one sent, and only once the handshake is complete.
    /// 250 ms is a quarter of the rebind delay, so the probe follows a rebind well within the
    /// transfer, and 1/120 of the 30 s idle timeout of the endpoint. A transfer in progress
    /// never lets the timer run out, so the cells that keep a connection busy send none, and a
    /// PING is a few dozen bytes where it does run, which matters only to the 1-RTT byte limit of
    /// the zerortt cell.
    /// </summary>
    KeepAliveIntervalMs = UInt64(250);
    /// <summary>The transport settings of both roles, as a builder to take more: the library's
    /// defaults with the keep-alive. The environment variable QUICLIB_CC set to bbr selects
    /// BBR instead of CUBIC, for measurements.</summary>
    class function Builder: IQuicTransportConfigBuilder; static;
    /// <summary>The transport settings of both roles.</summary>
    class function Config: IQuicTransportConfig; static;
  end;

implementation

{ TQuicInteropTransport }

class function TQuicInteropTransport.Builder: IQuicTransportConfigBuilder;
begin
  Result := (TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder)
    .WithKeepAliveIntervalMs(KeepAliveIntervalMs);
  if SameText(GetEnvironmentVariable('QUICLIB_CC'), 'bbr') then
    Result.WithCongestion(TBbrControllerFactory.Create as ICongestionControllerFactory);
end;

class function TQuicInteropTransport.Config: IQuicTransportConfig;
begin
  Result := Builder.Build;
end;

end.
