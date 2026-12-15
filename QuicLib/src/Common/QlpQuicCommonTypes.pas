{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicCommonTypes;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpIpLiteral;

type
  /// <summary>Microseconds on the host's monotonic clock; never wall time.</summary>
  TQuicInstant = UInt64;
  /// <summary>Microseconds.</summary>
  TQuicDuration = UInt64;

  TQuicSide = (Client, Server);

  TQuicSideHelper = record helper for TQuicSide
    /// <summary>The other endpoint's side.</summary>
    function Peer: TQuicSide;
  end;

  /// <summary>The packet number spaces (RFC 9000 12.3).</summary>
  TQuicPacketSpace = (Initial, Handshake, ApplicationData);

  /// <summary>VersionNegotiation and UnsupportedVersion have no type bits: the first has
  /// version 0, the second a version this library does not speak.</summary>
  TQuicPacketType = (Initial, ZeroRtt, Handshake, Retry, OneRtt, VersionNegotiation,
    UnsupportedVersion);

  /// <summary>The state and, in Testing and Unknown, how it came about: marking is suspended by
  /// probe timeouts while it is on, and the acknowledgment that follows either returns the path
  /// to Capable or starts a retest.</summary>
  TQuicEcnPhase = (Testing, Retesting, Unknown, Suspended, Capable, Failed);

  TQuicAddressFamily = (None, IPv4, IPv6);

  /// <summary>A network endpoint. Pass by const or var.</summary>
  TQuicAddress = record
    Family: TQuicAddressFamily;
    Port: UInt16;
    ScopeId: UInt32;
    Octets: array[0..15] of Byte;
  strict private
    class function TryParseDecimal(const AText: string; AMaxDigits: Int32; AMax: Int64;
      out AValue: Int64): Boolean; static;
    class function TryParsePort(const AText: string; out APort: UInt16): Boolean; static;
    class function TryParseScopeId(const AText: string; out AScopeId: UInt32): Boolean; static;
  public
    /// <summary>Whether it is an IPv4 address, or one mapped into IPv6
    /// (::ffff:a.b.c.d).</summary>
    function IsIpv4: Boolean;
    /// <summary>Whether it is an IPv6 address of the form ::ffff:a.b.c.d, which names an IPv4
    /// host on a dual-stack socket.</summary>
    function IsIpv4Mapped: Boolean;
    /// <summary>The IPv6 address ::ffff:a.b.c.d that names this IPv4 host on a dual-stack
    /// socket, with the same port and no scope. Self must be an IPv4 address.</summary>
    function MapIpv4: TQuicAddress;
    /// <summary>The IPv4 host that this IPv4-mapped IPv6 address names, with the same port.
    /// False, and AIpv4 of no family, for any other address.</summary>
    function TryUnmapIpv4(out AIpv4: TQuicAddress): Boolean;
    /// <summary>A text that is equal for the addresses taken to be one sender: whatever the
    /// port, an IPv4 address, also in its IPv4-mapped form and behind the translator prefix
    /// 64:ff9b::/96 (RFC 6052); of another IPv6 address the first 64 bits, which one host
    /// usually has to itself, and for a link-local one the scope too. Empty for an address of
    /// no family.</summary>
    function SourceKey: string;
    /// <summary>"192.0.2.1", "2001:db8::1" (RFC 5952), "::ffff:192.0.2.1" for an IPv4-mapped
    /// address (RFC 5952 5) and "fe80::1%3" for an IPv6 address with a scope id. The empty
    /// string for an address of no family. TryParse reads the result back to the same address
    /// (an IPv4 address carries no scope and its unused octets are zero).</summary>
    function ToString: string;
    /// <summary>ToString with the port: "192.0.2.1:443", "[2001:db8::1]:443". The port is
    /// always written, 0 included.</summary>
    function ToEndpointString: string;
    /// <summary>A dotted quad, or an IPv6 address without brackets with an optional zone of
    /// decimal digits ("fe80::1%3" has ScopeId 3), as an address of port APort. False for any
    /// other text, a named zone ("%eth0") and a zone on an IPv4 address included. Parsing is
    /// strict (TIpLiteral): what another parser could read differently is refused. No name is
    /// looked up, and a URI is not read: the "%25" that RFC 6874 writes for the zone separator
    /// is not understood.</summary>
    class function TryParse(const AText: string; APort: UInt16;
      out AAddress: TQuicAddress): Boolean; static;
    /// <summary>The address TryParse reads from AText, with port APort. Raises
    /// EQuicArgumentException when AText is not one.</summary>
    class function Parse(const AText: string; APort: UInt16): TQuicAddress; static;
    /// <summary>"192.0.2.1:443", "[2001:db8::1]:443" or "[fe80::1%3]:443". The port is
    /// required: decimal digits, no sign and no leading zero, at most 65535. An IPv6 address
    /// must be in brackets and an IPv4 address must not.</summary>
    class function TryParseEndpoint(const AText: string;
      out AAddress: TQuicAddress): Boolean; static;
    /// <summary>Splits "host:port", "a.b.c.d:port" or "[v6literal]:port" into the host, without
    /// its brackets, and the port. A host outside brackets is neither parsed nor looked up.
    /// Brackets must hold an IPv6 address, which is parsed; a zone after it is kept as text,
    /// whatever it says, for the caller to read (an empty zone is refused). False for an
    /// unbracketed text with more than one colon, an empty host, brackets that hold anything
    /// else, or a port that TryParseEndpoint refuses.</summary>
    class function TrySplitHostPort(const AText: string; out AHost: string;
      out APort: UInt16): Boolean; static;
    /// <summary>Whether both name one endpoint: the same family, port, the octets of the
    /// family and, for IPv6, the scope. An IPv4-mapped address and the IPv4 address it names
    /// are different.</summary>
    class operator Equal(const ALeft, ARight: TQuicAddress): Boolean;
    class operator NotEqual(const ALeft, ARight: TQuicAddress): Boolean;
  end;

  /// <summary>The ECN codepoints (RFC 9000 13.4, RFC 3168).</summary>
  TQuicEcn = (NotEct, Ect1, Ect0, Ce);

  /// <summary>What a system does with ECN on a socket of one address family: Supported where
  /// a socket of the family marks a send and reads the codepoint; Unsupported where it cannot
  /// do both; Unsettled where systems that share the option disagree (Oracle Solaris and
  /// illumos on IPv4).</summary>
  TQuicEcnSupport = (Unsupported, Supported, Unsettled);

  /// <summary>Where a datagram came from and how. A connection tells its paths apart by the
  /// pair of addresses (RFC 9000 9). Pass by const or var.</summary>
  TQuicDatagramInfo = record
    /// <summary>The address of the peer the datagram came from.</summary>
    Remote: TQuicAddress;
    /// <summary>The local address the datagram came to, of family None when the host does not
    /// name it: every datagram then is on one local address. A datagram on a local address the
    /// connection has not used is on another path.</summary>
    Local: TQuicAddress;
    Ecn: TQuicEcn;
  end;

  /// <summary>A datagram to send and where it goes. Pass by const or var.</summary>
  TQuicTransmit = record
    /// <summary>The address of the peer to send it to.</summary>
    Remote: TQuicAddress;
    /// <summary>The local address to send it from: that of the path it belongs to, of family
    /// None while the host has named none.</summary>
    Local: TQuicAddress;
    Ecn: TQuicEcn;
    /// <summary>Bytes written.</summary>
    Size: Int32;
  end;

implementation

resourcestring
  SNotAnAddress = '"%s" is not an IP address';

{ TQuicAddress }

class function TQuicAddress.TryParseDecimal(const AText: string; AMaxDigits: Int32; AMax: Int64;
  out AValue: Int64): Boolean;
var
  LI: Int32;
begin
  AValue := 0;
  Result := False;
  if (System.Length(AText) < 1) or (System.Length(AText) > AMaxDigits) then
    Exit;
  // a leading zero is refused: a reader may take the number as octal
  if (System.Length(AText) > 1) and (AText[1] = '0') then
    Exit;
  for LI := 1 to System.Length(AText) do
  begin
    if (AText[LI] < '0') or (AText[LI] > '9') then
      Exit;
    AValue := (AValue * 10) + (Ord(AText[LI]) - Ord('0'));
  end;
  Result := AValue <= AMax;
end;

class function TQuicAddress.TryParsePort(const AText: string; out APort: UInt16): Boolean;
var
  LValue: Int64;
begin
  Result := TryParseDecimal(AText, 5, High(UInt16), LValue);
  if Result then
    APort := UInt16(LValue)
  else
    APort := 0;
end;

class function TQuicAddress.TryParseScopeId(const AText: string; out AScopeId: UInt32): Boolean;
var
  LValue: Int64;
begin
  Result := TryParseDecimal(AText, 10, High(UInt32), LValue);
  if Result then
    AScopeId := UInt32(LValue)
  else
    AScopeId := 0;
end;

function TQuicAddress.IsIpv4: Boolean;
begin
  if Family <> TQuicAddressFamily.IPv6 then
    Exit(Family = TQuicAddressFamily.IPv4);
  Result := IsIpv4Mapped;
end;

function TQuicAddress.IsIpv4Mapped: Boolean;
var
  LI: Int32;
begin
  Result := (Family = TQuicAddressFamily.IPv6) and (Octets[10] = $FF) and (Octets[11] = $FF);
  for LI := 0 to 9 do
    Result := Result and (Octets[LI] = 0);
end;

function TQuicAddress.MapIpv4: TQuicAddress;
begin
  Result := Default(TQuicAddress);
  Result.Family := TQuicAddressFamily.IPv6;
  Result.Port := Port;
  Result.Octets[10] := $FF;
  Result.Octets[11] := $FF;
  Move(Octets[0], Result.Octets[12], 4);
end;

function TQuicAddress.SourceKey: string;
var
  LAddress: TQuicAddress;
  LI, LCount: Int32;
  LTranslated: Boolean;
begin
  if not TryUnmapIpv4(LAddress) then
    LAddress := Self;
  // 64:ff9b::/96: a translator's name for the IPv4 host of the last four bytes
  LTranslated := (LAddress.Family = TQuicAddressFamily.IPv6) and (LAddress.Octets[0] = 0) and
    (LAddress.Octets[1] = $64) and (LAddress.Octets[2] = $FF) and (LAddress.Octets[3] = $9B);
  for LI := 4 to 11 do
    LTranslated := LTranslated and (LAddress.Octets[LI] = 0);
  if LTranslated then
  begin
    LAddress.Family := TQuicAddressFamily.IPv4;
    Move(LAddress.Octets[12], LAddress.Octets[0], 4);
  end;
  case LAddress.Family of
    TQuicAddressFamily.IPv4:
      begin
        Result := '4';
        LCount := 4;
      end;
    TQuicAddressFamily.IPv6:
      begin
        Result := '6';
        LCount := 8;
      end;
  else
    Exit('');
  end;
  for LI := 0 to LCount - 1 do
    Result := Result + IntToHex(LAddress.Octets[LI], 2);
  // fe80::/10: the same on every link
  if (LAddress.Family = TQuicAddressFamily.IPv6) and (LAddress.Octets[0] = $FE) and
    (LAddress.Octets[1] and $C0 = $80) then
    Result := Result + '%' + IntToStr(Int64(LAddress.ScopeId));
end;

function TQuicAddress.TryUnmapIpv4(out AIpv4: TQuicAddress): Boolean;
begin
  AIpv4 := Default(TQuicAddress);
  Result := IsIpv4Mapped;
  if not Result then
    Exit;
  AIpv4.Family := TQuicAddressFamily.IPv4;
  AIpv4.Port := Port;
  Move(Octets[12], AIpv4.Octets[0], 4);
end;

function TQuicAddress.ToString: string;
var
  LBytes: TBytes;
begin
  case Family of
    TQuicAddressFamily.IPv4:
      begin
        SetLength(LBytes, 4);
        Move(Octets[0], LBytes[0], 4);
        Result := TIpLiteral.FormatIPv4(LBytes);
      end;
    TQuicAddressFamily.IPv6:
      begin
        if IsIpv4Mapped then
        begin
          SetLength(LBytes, 4);
          Move(Octets[12], LBytes[0], 4);
          Result := '::ffff:' + TIpLiteral.FormatIPv4(LBytes);
        end
        else
        begin
          SetLength(LBytes, 16);
          Move(Octets[0], LBytes[0], 16);
          Result := TIpLiteral.FormatIPv6(LBytes);
        end;
        if ScopeId <> 0 then
          Result := Result + '%' + IntToStr(ScopeId);
      end;
  else
    Result := '';
  end;
end;

function TQuicAddress.ToEndpointString: string;
begin
  case Family of
    TQuicAddressFamily.IPv4:
      Result := ToString + ':' + IntToStr(Port);
    TQuicAddressFamily.IPv6:
      Result := '[' + ToString + ']:' + IntToStr(Port);
  else
    Result := '';
  end;
end;

class function TQuicAddress.TryParse(const AText: string; APort: UInt16;
  out AAddress: TQuicAddress): Boolean;
var
  LBytes: TBytes;
  LPercent: Int32;
  LScopeId: UInt32;
begin
  AAddress := Default(TQuicAddress);
  Result := False;
  LScopeId := 0;
  if Pos(':', AText) = 0 then
  begin
    if not TIpLiteral.TryParseIPv4(AText, LBytes) then
      Exit;
    AAddress.Family := TQuicAddressFamily.IPv4;
  end
  else
  begin
    LPercent := Pos('%', AText);
    if LPercent = 0 then
      LPercent := System.Length(AText) + 1
    else if not TryParseScopeId(System.Copy(AText, LPercent + 1, MaxInt), LScopeId) then
      Exit;
    if not TIpLiteral.TryParseIPv6(System.Copy(AText, 1, LPercent - 1), LBytes) then
      Exit;
    AAddress.Family := TQuicAddressFamily.IPv6;
    AAddress.ScopeId := LScopeId;
  end;
  AAddress.Port := APort;
  Move(LBytes[0], AAddress.Octets[0], System.Length(LBytes));
  Result := True;
end;

class function TQuicAddress.Parse(const AText: string; APort: UInt16): TQuicAddress;
begin
  if not TryParse(AText, APort, Result) then
    raise EQuicArgumentException.CreateResFmt(@SNotAnAddress, [AText]);
end;

class function TQuicAddress.TrySplitHostPort(const AText: string; out AHost: string;
  out APort: UInt16): Boolean;
var
  LClose, LColon, LPercent: Int32;
  LBytes: TBytes;
begin
  AHost := '';
  APort := 0;
  Result := False;
  if (AText <> '') and (AText[1] = '[') then
  begin
    LClose := Pos(']', AText);
    // "::" is the shortest address, so a shorter text in the brackets cannot be one: an early exit
    if (LClose < 4) or (LClose = System.Length(AText)) or (AText[LClose + 1] <> ':') then
      Exit;
    AHost := System.Copy(AText, 2, LClose - 2);
    // the brackets hold an IPv6 address and, after a '%', its zone, which stays text here
    LPercent := Pos('%', AHost);
    if LPercent = 0 then
      LPercent := System.Length(AHost) + 1;
    if (LPercent = System.Length(AHost)) or
      not TIpLiteral.TryParseIPv6(System.Copy(AHost, 1, LPercent - 1), LBytes) then
    begin
      AHost := '';
      Exit;
    end;
    Result := TryParsePort(System.Copy(AText, LClose + 2, MaxInt), APort);
  end
  else
  begin
    LColon := Pos(':', AText);
    // the first colon ends the host, so a second one lands in the port, which refuses it
    if (LColon < 2) or (Pos('[', AText) > 0) or (Pos(']', AText) > 0) then
      Exit;
    AHost := System.Copy(AText, 1, LColon - 1);
    Result := TryParsePort(System.Copy(AText, LColon + 1, MaxInt), APort);
  end;
  if not Result then
    AHost := '';
end;

class function TQuicAddress.TryParseEndpoint(const AText: string;
  out AAddress: TQuicAddress): Boolean;
var
  LHost: string;
  LPort: UInt16;
begin
  AAddress := Default(TQuicAddress);
  Result := TrySplitHostPort(AText, LHost, LPort) and TryParse(LHost, LPort, AAddress);
end;

class operator TQuicAddress.Equal(const ALeft, ARight: TQuicAddress): Boolean;
var
  LLength: Int32;
begin
  // only the octets of the family, and the scope of IPv6, name the endpoint
  LLength := 0;
  if ALeft.Family = TQuicAddressFamily.IPv4 then
    LLength := 4
  else if ALeft.Family = TQuicAddressFamily.IPv6 then
    LLength := 16;
  Result := (ALeft.Family = ARight.Family) and (ALeft.Port = ARight.Port) and
    ((ALeft.Family <> TQuicAddressFamily.IPv6) or (ALeft.ScopeId = ARight.ScopeId)) and
    ((LLength = 0) or CompareMem(@ALeft.Octets[0], @ARight.Octets[0], LLength));
end;

class operator TQuicAddress.NotEqual(const ALeft, ARight: TQuicAddress): Boolean;
begin
  Result := not (ALeft = ARight);
end;

{ TQuicSideHelper }

function TQuicSideHelper.Peer: TQuicSide;
begin
  if Self = TQuicSide.Client then
    Result := TQuicSide.Server
  else
    Result := TQuicSide.Client;
end;

end.
