{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicConfigTypes;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpIQuicConfig;

type
  /// <summary>What a client needs: the configuration of its endpoint and of its connections.
  /// Both are immutable and may be shared across threads. Pass by const.</summary>
  TQuicClientSetup = record
    Endpoint: IQuicEndpointConfig;
    Client: IQuicClientConfig;
    class function Create(const AEndpoint: IQuicEndpointConfig;
      const AClient: IQuicClientConfig): TQuicClientSetup; static;
  end;

  /// <summary>What a server needs. Pass by const.</summary>
  TQuicServerSetup = record
    Endpoint: IQuicEndpointConfig;
    Server: IQuicServerConfig;
    class function Create(const AEndpoint: IQuicEndpointConfig;
      const AServer: IQuicServerConfig): TQuicServerSetup; static;
  end;

implementation

{ TQuicClientSetup }

class function TQuicClientSetup.Create(const AEndpoint: IQuicEndpointConfig;
  const AClient: IQuicClientConfig): TQuicClientSetup;
begin
  Result.Endpoint := AEndpoint;
  Result.Client := AClient;
end;

{ TQuicServerSetup }

class function TQuicServerSetup.Create(const AEndpoint: IQuicEndpointConfig;
  const AServer: IQuicServerConfig): TQuicServerSetup;
begin
  Result.Endpoint := AEndpoint;
  Result.Server := AServer;
end;

end.
