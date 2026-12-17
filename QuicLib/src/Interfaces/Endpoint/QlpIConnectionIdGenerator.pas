{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpIConnectionIdGenerator;

{$I ..\..\Include\QuicLib.inc}

interface

uses
  SysUtils;

type
  /// <summary>The connection IDs an endpoint issues (RFC 9000 5.1). Single-threaded: one per
  /// endpoint.</summary>
  IConnectionIdGenerator = interface(IInterface)
    ['{7E0E3A28-9D5B-4B0E-9A24-6E3C0B1D75F8}']
    /// <summary>The length of every ID, 1 to 20, fixed for the generator.</summary>
    function CidLength: Int32;
    /// <summary>Writes CidLength bytes at ADest[ADestOffset].</summary>
    procedure Generate(const ADest: TBytes; ADestOffset: Int32);
    /// <summary>False for an ID this generator cannot have made; a packet to such an ID is not
    /// answered with a stateless reset.</summary>
    function Validate(const AData: TBytes; AOffset: Int32): Boolean;
  end;

  /// <summary>Thread-safe.</summary>
  IConnectionIdGeneratorFactory = interface(IInterface)
    ['{5C2D9B40-1B9A-4E4C-8D0E-F4B58A7C6190}']
    function CreateGenerator: IConnectionIdGenerator;
  end;

implementation

end.
