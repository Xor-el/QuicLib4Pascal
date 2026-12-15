{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicSocketAddress;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpBinaryPrimitives,
  QlpQuicCommonTypes;

type
  /// <summary>The system's sockaddr_in and sockaddr_in6 in a byte buffer, to and from
  /// TQuicAddress: the codec of the library's own sockets.</summary>
  TQuicSocketAddress = class sealed(TObject)
  public
  const
    /// <summary>The size of a buffer that takes any address (sockaddr_storage).</summary>
    BufferSize = 128;
    SizeIPv4 = 16;
{$IFDEF QUICLIB_SOLARIS}
    // sockaddr_in6 ends with a 4-byte source identifier here
    SizeIPv6 = 32;
{$ELSE}
    SizeIPv6 = 28;
{$ENDIF}
    FamilyIPv4 = 2;
{$IF DEFINED(QUICLIB_MSWINDOWS)}
    FamilyIPv6 = 23;
{$ELSEIF DEFINED(QUICLIB_LINUX) OR DEFINED(QUICLIB_ANDROID)}
    FamilyIPv6 = 10;
{$ELSEIF DEFINED(QUICLIB_MACOS) OR DEFINED(QUICLIB_IOS)}
    FamilyIPv6 = 30;
{$ELSEIF DEFINED(QUICLIB_FREEBSD) OR DEFINED(QUICLIB_DRAGONFLY)}
    FamilyIPv6 = 28;
{$ELSEIF DEFINED(QUICLIB_NETBSD) OR DEFINED(QUICLIB_OPENBSD)}
    FamilyIPv6 = 24;
{$ELSEIF DEFINED(QUICLIB_SOLARIS)}
    FamilyIPv6 = 26;
{$ELSE}
    {$MESSAGE ERROR 'No AF_INET6 value is known for this target.'}
{$IFEND}
    /// <summary>The address family number of AFamily, which is not None.</summary>
    class function FamilyNumber(AFamily: TQuicAddressFamily): Int32; static;
    /// <summary>Writes AAddress at the start of ABuffer, of BufferSize bytes, and returns the
    /// length of the structure; 0 for an address of no family.</summary>
    class function Encode(const AAddress: TQuicAddress; const ABuffer: TBytes): Int32; static;
    /// <summary>Whether AAddress is [::] with no scope, on which an IPv6 socket is made
    /// dual-stack.</summary>
    class function IsWildcardIPv6(const AAddress: TQuicAddress): Boolean; static;
    /// <summary>Reads the ALength bytes of a structure at the start of ABuffer. False for a
    /// family other than IPv4 and IPv6.</summary>
    class function TryDecode(const ABuffer: TBytes; ALength: Int32;
      out AAddress: TQuicAddress): Boolean; static;
  end;

implementation

{ TQuicSocketAddress }

class function TQuicSocketAddress.FamilyNumber(AFamily: TQuicAddressFamily): Int32;
begin
  if AFamily = TQuicAddressFamily.IPv6 then
    Result := FamilyIPv6
  else
    Result := FamilyIPv4;
end;

class function TQuicSocketAddress.IsWildcardIPv6(const AAddress: TQuicAddress): Boolean;
var
  LI: Int32;
begin
  Result := (AAddress.Family = TQuicAddressFamily.IPv6) and (AAddress.ScopeId = 0);
  for LI := 0 to High(AAddress.Octets) do
    Result := Result and (AAddress.Octets[LI] = 0);
end;

class function TQuicSocketAddress.Encode(const AAddress: TQuicAddress;
  const ABuffer: TBytes): Int32;
var
  LFamily: UInt16;
  LScope: UInt32;
begin
  case AAddress.Family of
    TQuicAddressFamily.IPv4:
      Result := SizeIPv4;
    TQuicAddressFamily.IPv6:
      Result := SizeIPv6;
  else
    Exit(0);
  end;
  FillChar(ABuffer[0], Result, 0);
{$IF DEFINED(QUICLIB_BSD) OR DEFINED(QUICLIB_MACOS) OR DEFINED(QUICLIB_IOS)}
  // these systems put the length before a one-byte family
  ABuffer[0] := Byte(Result);
  ABuffer[1] := Byte(FamilyNumber(AAddress.Family));
{$ELSE}
  LFamily := UInt16(FamilyNumber(AAddress.Family));
  Move(LFamily, ABuffer[0], SizeOf(LFamily));
{$IFEND}
  TBinaryPrimitives.WriteUInt16BigEndian(ABuffer, 2, AAddress.Port);
  if AAddress.Family = TQuicAddressFamily.IPv4 then
    Move(AAddress.Octets[0], ABuffer[4], 4)
  else
  begin
    Move(AAddress.Octets[0], ABuffer[8], 16);
    // the scope is kept in the order of the host
    LScope := AAddress.ScopeId;
    Move(LScope, ABuffer[24], SizeOf(LScope));
  end;
end;

class function TQuicSocketAddress.TryDecode(const ABuffer: TBytes; ALength: Int32;
  out AAddress: TQuicAddress): Boolean;
var
  LFamily: UInt16;
  LScope: UInt32;
begin
  AAddress := Default(TQuicAddress);
  if ALength < SizeIPv4 then
    Exit(False);
{$IF DEFINED(QUICLIB_BSD) OR DEFINED(QUICLIB_MACOS) OR DEFINED(QUICLIB_IOS)}
  LFamily := ABuffer[1];
{$ELSE}
  LFamily := 0;
  Move(ABuffer[0], LFamily, SizeOf(LFamily));
{$IFEND}
  if LFamily = FamilyIPv4 then
  begin
    AAddress.Family := TQuicAddressFamily.IPv4;
    Move(ABuffer[4], AAddress.Octets[0], 4);
  end
  else if (LFamily = FamilyIPv6) and (ALength >= SizeIPv6) then
  begin
    AAddress.Family := TQuicAddressFamily.IPv6;
    Move(ABuffer[8], AAddress.Octets[0], 16);
    LScope := 0;
    Move(ABuffer[24], LScope, SizeOf(LScope));
    AAddress.ScopeId := LScope;
  end
  else
    Exit(False);
  AAddress.Port := TBinaryPrimitives.ReadUInt16BigEndian(ABuffer, 2);
  Result := True;
end;

end.
