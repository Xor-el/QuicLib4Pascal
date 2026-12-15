{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicHostLookup;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicSocketAddress;

type
  /// <summary>The parts of a system name lookup that do not depend on the system: the check of
  /// the name, the reading of one result and the list of results. The OS units make the call
  /// and walk the system's list.</summary>
  TQuicHostLookup = class sealed(TObject)
  public
    /// <summary>Raises EQuicArgumentException for a name that is not ASCII text for the system
    /// resolver: an empty name (Windows answers it with the addresses of the local machine), a
    /// NUL (a C string would cut the name short) and a byte of $80 or more. A name that is not
    /// ASCII is for the caller to convert, to its A-label form, before it comes here.</summary>
    class procedure CheckHost(const AHost: AnsiString); static;
    /// <summary>0 when AAddresses holds an address, else ANoAddress: the code a lookup returns
    /// when the system answered but none of its results was an IPv4 or IPv6 address.</summary>
    class function Outcome(const AAddresses: TArray<TQuicAddress>;
      ANoAddress: Int32): Int32; static;
    /// <summary>Reads the sockaddr at AAddress, which belongs to a result of family AFamily
    /// (ai_family). The length the system reports is not used: the size is that of the family.
    /// False for a family other than IPv4 and IPv6, and for a nil AAddress. The port is
    /// whatever the system wrote.</summary>
    class function TryReadEntry(AFamily: Int32; AAddress: Pointer;
      out AResult: TQuicAddress): Boolean; static;
    /// <summary>Adds AAddress at the end of AAddresses unless an equal one is there. Order is
    /// kept.</summary>
    class procedure Append(var AAddresses: TArray<TQuicAddress>;
      const AAddress: TQuicAddress); static;
  end;

implementation

resourcestring
  SEmptyHost = 'the host name is empty';
  SHostWithNul = 'the host name holds a NUL';
  SHostNotAscii = 'the host name is not ASCII';

{ TQuicHostLookup }

class procedure TQuicHostLookup.CheckHost(const AHost: AnsiString);
var
  LI: Int32;
begin
  if System.Length(AHost) = 0 then
    raise EQuicArgumentException.CreateRes(@SEmptyHost);
  for LI := 1 to System.Length(AHost) do
  begin
    if AHost[LI] = #0 then
      raise EQuicArgumentException.CreateRes(@SHostWithNul);
    if Ord(AHost[LI]) >= $80 then
      raise EQuicArgumentException.CreateRes(@SHostNotAscii);
  end;
end;

class function TQuicHostLookup.Outcome(const AAddresses: TArray<TQuicAddress>;
  ANoAddress: Int32): Int32;
begin
  if System.Length(AAddresses) > 0 then
    Result := 0
  else
    Result := ANoAddress;
end;

class function TQuicHostLookup.TryReadEntry(AFamily: Int32; AAddress: Pointer;
  out AResult: TQuicAddress): Boolean;
var
  LBuffer: TBytes;
  LSize: Int32;
begin
  AResult := Default(TQuicAddress);
  if AAddress = nil then
    Exit(False);
  if AFamily = TQuicSocketAddress.FamilyIPv4 then
    LSize := TQuicSocketAddress.SizeIPv4
  else if AFamily = TQuicSocketAddress.FamilyIPv6 then
    LSize := TQuicSocketAddress.SizeIPv6
  else
    Exit(False);
  SetLength(LBuffer, TQuicSocketAddress.BufferSize);
  Move(AAddress^, LBuffer[0], LSize);
  Result := TQuicSocketAddress.TryDecode(LBuffer, LSize, AResult);
end;

class procedure TQuicHostLookup.Append(var AAddresses: TArray<TQuicAddress>;
  const AAddress: TQuicAddress);
var
  LI, LCount: Int32;
begin
  LCount := System.Length(AAddresses);
  for LI := 0 to LCount - 1 do
    if (AAddresses[LI].Family = AAddress.Family) and (AAddresses[LI].Port = AAddress.Port) and
      (AAddresses[LI].ScopeId = AAddress.ScopeId) and
      CompareMem(@AAddresses[LI].Octets[0], @AAddress.Octets[0], SizeOf(AAddress.Octets)) then
      Exit;
  SetLength(AAddresses, LCount + 1);
  AAddresses[LCount] := AAddress;
end;

end.
