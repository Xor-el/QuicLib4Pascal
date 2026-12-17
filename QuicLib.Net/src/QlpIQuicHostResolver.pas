{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpIQuicHostResolver;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicCommonTypes,
  QlpQuicNetTypes;

type
  /// <summary>
  /// Names to addresses for a client. The client calls it only for a name: never for an IP
  /// literal, a localhost name or a text it refuses (TQuicHostNames.Classify). It is called
  /// on the connecting thread, never the I/O thread, and from several threads at once when
  /// several connect, so it must be thread-safe. It may block. ATimeoutMs is the time left of
  /// the connect's budget, zero for none; a resolver that can honour it does. On True,
  /// AAddresses holds at least one address; an address of port 0 takes APort and one of no
  /// family is dropped. On False, AError says why (None reads as Failed). What it raises
  /// reaches the caller of Connect.
  /// </summary>
  IQuicHostResolver = interface(IInterface)
    ['{30805504-21CE-494C-BD34-CC2487E6EA8C}']
    function TryResolve(const AHost: string; APort: UInt16; ATimeoutMs: Int32;
      out AAddresses: TArray<TQuicAddress>; out AError: TQuicResolveError): Boolean;
  end;

implementation

end.
