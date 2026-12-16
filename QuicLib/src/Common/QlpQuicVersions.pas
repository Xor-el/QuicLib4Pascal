{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicVersions;

{$I ..\Include\QuicLib.inc}

interface

type
  /// <summary>Wire version numbers. An open registry: constants, not an enum.</summary>
  TQuicVersions = class sealed(TObject)
  public const
    V1 = UInt32($00000001); // RFC 9000 15
    V2 = UInt32($6B3343CF); // RFC 9369 3.1
  public
    /// <summary>Whether AVersion is one of the versions reserved to exercise version
    /// negotiation (RFC 9000 15).</summary>
    class function IsReserved(AVersion: UInt32): Boolean; static;
  end;

implementation

{ TQuicVersions }

class function TQuicVersions.IsReserved(AVersion: UInt32): Boolean;
begin
  Result := (AVersion and UInt32($0F0F0F0F)) = UInt32($0A0A0A0A);
end;

end.
