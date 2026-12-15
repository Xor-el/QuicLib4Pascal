{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicHostResolver;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpIpLiteral,
  QlpQuicHostLookup,
  QlpQuicNetTypes,
  QlpIQuicHostResolver,
  QlpQuicUdpSocket;

type
  /// <summary>What a host text is: its kind and addresses without a lookup, and the TLS server
  /// name it gives. No lookup, no I/O.</summary>
  TQuicHostNames = class sealed(TObject)
  strict private
  const
    MaxNameLength = 253;
    MaxLabelLength = 63;
    LocalhostLabel = 'localhost';
    LocalhostSuffix = '.localhost';
  strict private
    class function IsHostCharacter(AChar: Char): Boolean; static;
    class function IsNameSyntax(const AName: string): Boolean; static;
    class function LooksNumeric(const AName: string): Boolean; static;
    class function IsLocalhost(const AName: string): Boolean; static;
  public
    /// <summary>Literal: a strict IP literal (TQuicAddress.TryParse), AAddresses holds it.
    /// Localhost: "localhost" or a name ending in ".localhost", in either case, with one
    /// trailing dot allowed (RFC 6761 6.3); AAddresses is [::1, 127.0.0.1], whatever the hosts
    /// file says. Name: an ASCII host name the library passes to a resolver; AAddresses is
    /// empty. Invalid: anything else, and nothing is looked up: an empty text; any ':',
    /// '%', '[' or ']' outside a strict literal (a named or malformed zone, brackets); a
    /// character outside letters, digits, '-', '_' and '.' (no IDNA: a caller passes the
    /// A-label); an empty label, a label of more than 63 or a name of more than 253
    /// characters (one trailing dot not counted); and a name that looks numeric (its last
    /// label is all digits, or 0x or 0X and hex digits), which a system resolver may read as
    /// an address ("010.0.0.1", "1.2.3", "0x7f.1", "127.1", "1.2.3.4."). Every address has
    /// port APort.</summary>
    class function Classify(const AHost: string; APort: UInt16;
      out AAddresses: TArray<TQuicAddress>): TQuicHostKind; static;
    /// <summary>The TLS server name for a host: AHost without one trailing dot (RFC 6066 3) and
    /// without a zone ("fe80::1%3" gives "fe80::1"). An IP literal stays a literal; a percent
    /// sign in any other text stays.</summary>
    class function ServerName(const AHost: string): string; static;
  end;

  /// <summary>
  /// The default IQuicHostResolver: Classify, then the system resolver (getaddrinfo through
  /// TQuicUdpOs.LookupHost) for a name, in the system's order. The system lookup blocks for as
  /// long as the system resolver does: it cannot honour ATimeoutMs, and nothing can cut it
  /// short. Stateless and thread-safe. Usable on its own: a literal or a localhost name is
  /// answered without the system, an invalid text is refused. Hold it as IQuicHostResolver.
  /// </summary>
  TQuicSystemHostResolver = class sealed(TInterfacedObject, IQuicHostResolver)
  public
    function TryResolve(const AHost: string; APort: UInt16; ATimeoutMs: Int32;
      out AAddresses: TArray<TQuicAddress>; out AError: TQuicResolveError): Boolean;
    /// <summary>The resolve error of the result of a lookup: None for 0, NotFound for a name
    /// without an address, TryAgain for one that may pass on retry, else Failed.</summary>
    class function ErrorOf(ACode: Int32): TQuicResolveError; static;
  end;

implementation

{ TQuicHostNames }

class function TQuicHostNames.IsHostCharacter(AChar: Char): Boolean;
begin
  Result := ((AChar >= 'a') and (AChar <= 'z')) or ((AChar >= 'A') and (AChar <= 'Z')) or
    ((AChar >= '0') and (AChar <= '9')) or (AChar = '-') or (AChar = '_') or (AChar = '.');
end;

class function TQuicHostNames.IsNameSyntax(const AName: string): Boolean;
var
  LI, LLabelLength: Int32;
begin
  Result := False;
  if (System.Length(AName) = 0) or (System.Length(AName) > MaxNameLength) then
    Exit;
  LLabelLength := 0;
  for LI := 1 to System.Length(AName) do
  begin
    if not IsHostCharacter(AName[LI]) then
      Exit;
    if AName[LI] = '.' then
    begin
      if LLabelLength = 0 then
        Exit;
      LLabelLength := 0;
    end
    else
    begin
      Inc(LLabelLength);
      if LLabelLength > MaxLabelLength then
        Exit;
    end;
  end;
  Result := LLabelLength > 0;
end;

class function TQuicHostNames.LooksNumeric(const AName: string): Boolean;
var
  LLast: string;
  LDot, LI: Int32;
begin
  LDot := System.Length(AName);
  while (LDot > 0) and (AName[LDot] <> '.') do
    Dec(LDot);
  LLast := System.Copy(AName, LDot + 1, MaxInt);
  Result := True;
  for LI := 1 to System.Length(LLast) do
    if (LLast[LI] < '0') or (LLast[LI] > '9') then
    begin
      Result := False;
      Break;
    end;
  if Result then
    Exit;
  Result := (System.Length(LLast) >= 2) and (LLast[1] = '0') and
    ((LLast[2] = 'x') or (LLast[2] = 'X'));
  for LI := 3 to System.Length(LLast) do
    if not (((LLast[LI] >= '0') and (LLast[LI] <= '9')) or
      ((LLast[LI] >= 'a') and (LLast[LI] <= 'f')) or
      ((LLast[LI] >= 'A') and (LLast[LI] <= 'F'))) then
    begin
      Result := False;
      Break;
    end;
end;

class function TQuicHostNames.IsLocalhost(const AName: string): Boolean;
var
  LLower: string;
begin
  LLower := LowerCase(AName);
  Result := (LLower = LocalhostLabel) or
    ((System.Length(LLower) > System.Length(LocalhostSuffix)) and
    (System.Copy(LLower, System.Length(LLower) - System.Length(LocalhostSuffix) + 1,
    MaxInt) = LocalhostSuffix));
end;

class function TQuicHostNames.Classify(const AHost: string; APort: UInt16;
  out AAddresses: TArray<TQuicAddress>): TQuicHostKind;
var
  LAddress: TQuicAddress;
  LName: string;
  LI: Int32;
begin
  AAddresses := nil;
  if TQuicAddress.TryParse(AHost, APort, LAddress) then
  begin
    SetLength(AAddresses, 1);
    AAddresses[0] := LAddress;
    Exit(TQuicHostKind.Literal);
  end;
  for LI := 1 to System.Length(AHost) do
    if (AHost[LI] = ':') or (AHost[LI] = '%') or (AHost[LI] = '[') or (AHost[LI] = ']') then
      Exit(TQuicHostKind.Invalid);
  LName := AHost;
  if (System.Length(LName) > 0) and (LName[System.Length(LName)] = '.') then
    SetLength(LName, System.Length(LName) - 1);
  if (not IsNameSyntax(LName)) or LooksNumeric(LName) then
    Exit(TQuicHostKind.Invalid);
  if not IsLocalhost(LName) then
    Exit(TQuicHostKind.Name);
  SetLength(AAddresses, 2);
  AAddresses[0] := Default(TQuicAddress);
  AAddresses[0].Family := TQuicAddressFamily.IPv6;
  AAddresses[0].Port := APort;
  AAddresses[0].Octets[15] := 1;
  AAddresses[1] := Default(TQuicAddress);
  AAddresses[1].Family := TQuicAddressFamily.IPv4;
  AAddresses[1].Port := APort;
  AAddresses[1].Octets[0] := 127;
  AAddresses[1].Octets[3] := 1;
  Result := TQuicHostKind.Localhost;
end;

class function TQuicHostNames.ServerName(const AHost: string): string;
var
  LPercent: Int32;
  LLiteral: string;
  LBytes: TBytes;
begin
  Result := AHost;
  if (System.Length(Result) > 0) and (Result[System.Length(Result)] = '.') then
    SetLength(Result, System.Length(Result) - 1);
  // a zone belongs to an IP literal; in any other text a percent sign stays
  LPercent := Pos('%', Result);
  if LPercent > 0 then
  begin
    LLiteral := System.Copy(Result, 1, LPercent - 1);
    if TIpLiteral.TryParseIPv4(LLiteral, LBytes) or
      TIpLiteral.TryParseIPv6(LLiteral, LBytes) then
      Result := LLiteral;
  end;
end;

{ TQuicSystemHostResolver }

class function TQuicSystemHostResolver.ErrorOf(ACode: Int32): TQuicResolveError;
begin
  if ACode = 0 then
    Result := TQuicResolveError.None
  else if TQuicUdpOs.IsHostNotFound(ACode) then
    Result := TQuicResolveError.NotFound
  else if TQuicUdpOs.IsLookupRetryable(ACode) then
    Result := TQuicResolveError.TryAgain
  else
    Result := TQuicResolveError.Failed;
end;

function TQuicSystemHostResolver.TryResolve(const AHost: string; APort: UInt16;
  ATimeoutMs: Int32; out AAddresses: TArray<TQuicAddress>;
  out AError: TQuicResolveError): Boolean;
var
  LI: Int32;
begin
  AError := TQuicResolveError.None;
  case TQuicHostNames.Classify(AHost, APort, AAddresses) of
    TQuicHostKind.Invalid:
      begin
        AError := TQuicResolveError.InvalidHost;
        Exit(False);
      end;
    TQuicHostKind.Name:
      begin
        AError := ErrorOf(TQuicUdpOs.LookupHost(AnsiString(AHost), AAddresses));
        if AError <> TQuicResolveError.None then
          Exit(False);
        for LI := 0 to System.Length(AAddresses) - 1 do
          AAddresses[LI].Port := APort;
      end;
  end;
  // a lookup that gave no address of a family this library reads has none to give
  Result := System.Length(AAddresses) > 0;
  if not Result then
    AError := TQuicResolveError.NotFound;
end;

end.
