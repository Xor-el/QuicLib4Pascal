{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpTokenStore;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpIpLiteral,
  QlpITokenStore;

type
  /// <summary>
  /// An in-memory token store for a bounded number of servers, each with a bounded number of
  /// tokens; the server used longest ago is forgotten first, and within a server its oldest
  /// token.
  /// A server is keyed by its canonical name: ASCII letters in lower case and exactly one
  /// trailing dot dropped, so "Example.COM." and "example.com" are one server (a DNS name is
  /// case-insensitive and the final dot only marks the root). An IP literal is keyed by the
  /// address, as TIpLiteral formats it, without a zone (cut at the first "%" of an IP literal;
  /// any other name keeps its percent sign) and, for IPv6, without its brackets: "::1", "0::1"
  /// and "[::1]" are one server, and so are "fe80::1%3" and "FE80:0::1%3". Brackets mean
  /// something only around an IPv6 literal: "[a.test]" is not "a.test". An IPv4-mapped IPv6
  /// literal is a server of its own, apart from the IPv4 address.
  /// Single-threaded.
  /// </summary>
  TTokenStore = class sealed(TInterfacedObject, ITokenStore)
  public const
    DefaultMaxServerNames = 256;
    DefaultMaxTokensPerServer = 2;
  strict private
  type
    TToken = record
      Version: UInt32;
      Value: TBytes;
    end;
    TServer = record
      Name: string;
      // the newest last
      Tokens: TArray<TToken>;
      TicketVersion: UInt32;
      HasTicketVersion: Boolean;
    end;
  var
    // the server used last is first
    FServers: TArray<TServer>;
    FCount, FMaxServerNames, FMaxTokensPerServer: Int32;
    procedure MoveToFront(AIndex: Int32);
    class function CanonicalName(const AServerName: string): string; static;
    function IndexOf(const AServerName: string): Int32;
    function Touch(const AServerName: string): Boolean;
  public
    /// <summary>Raises EQuicArgumentException for a negative limit.</summary>
    constructor Create(AMaxServerNames, AMaxTokensPerServer: Int32);
    procedure Store(const AServerName: string; ANegotiatedVersion: UInt32; const AToken: TBytes);
    function TryTake(const AServerName: string; AVersion: UInt32; out AToken: TBytes): Boolean;
    procedure RememberTicketVersion(const AServerName: string; AVersion: UInt32);
    function TryGetTicketVersion(const AServerName: string; out AVersion: UInt32): Boolean;
  end;

  /// <summary>Makes in-memory token stores. Thread-safe.</summary>
  TTokenStoreFactory = class sealed(TInterfacedObject, ITokenStoreFactory)
  strict private
  var
    FMaxServerNames, FMaxTokensPerServer: Int32;
  public
    /// <summary>256 server names with 2 tokens each.</summary>
    constructor Create; overload;
    /// <summary>Raises EQuicArgumentException for a negative limit.</summary>
    constructor Create(AMaxServerNames, AMaxTokensPerServer: Int32); overload;
    function CreateStore: ITokenStore;
  end;

implementation

resourcestring
  SBadLimit = 'a token store limit is not negative';

{ TTokenStore }

constructor TTokenStore.Create(AMaxServerNames, AMaxTokensPerServer: Int32);
begin
  inherited Create;
  if (AMaxServerNames < 0) or (AMaxTokensPerServer < 0) then
    raise EQuicArgumentException.CreateRes(@SBadLimit);
  FMaxServerNames := AMaxServerNames;
  FMaxTokensPerServer := AMaxTokensPerServer;
end;

class function TTokenStore.CanonicalName(const AServerName: string): string;
var
  LI, LZone: Int32;
  LBytes: TBytes;
  LInner: string;
begin
  Result := AServerName;
  if (System.Length(Result) > 1) and (Result[1] = '[') and
    (Result[System.Length(Result)] = ']') then
  begin
    LInner := System.Copy(Result, 2, System.Length(Result) - 2);
    LZone := Pos('%', LInner);
    if LZone > 0 then
      SetLength(LInner, LZone - 1);
    if TIpLiteral.TryParseIPv6(LInner, LBytes) then
      Exit(TIpLiteral.FormatIPv6(LBytes));
  end;
  // a zone is cut from an IP literal only; in any other name a percent sign stays
  LInner := Result;
  LZone := Pos('%', LInner);
  if LZone > 0 then
    SetLength(LInner, LZone - 1);
  if TIpLiteral.TryParseIPv4(LInner, LBytes) then
    Exit(TIpLiteral.FormatIPv4(LBytes));
  if TIpLiteral.TryParseIPv6(LInner, LBytes) then
    Exit(TIpLiteral.FormatIPv6(LBytes));
  if (System.Length(Result) > 1) and (Result[System.Length(Result)] = '.') then
    SetLength(Result, System.Length(Result) - 1);
  for LI := 1 to System.Length(Result) do
    if (Result[LI] >= 'A') and (Result[LI] <= 'Z') then
      Result[LI] := Char(Ord(Result[LI]) + 32);
end;

function TTokenStore.IndexOf(const AServerName: string): Int32;
var
  LI: Int32;
  LName: string;
begin
  LName := CanonicalName(AServerName);
  for LI := 0 to FCount - 1 do
    if FServers[LI].Name = LName then
      Exit(LI);
  Result := -1;
end;

procedure TTokenStore.MoveToFront(AIndex: Int32);
var
  LServer: TServer;
  LI: Int32;
begin
  LServer := FServers[AIndex];
  for LI := AIndex downto 1 do
    FServers[LI] := FServers[LI - 1];
  FServers[0] := LServer;
end;

function TTokenStore.Touch(const AServerName: string): Boolean;
var
  LIndex: Int32;
begin
  if FMaxServerNames = 0 then
    Exit(False);
  LIndex := IndexOf(AServerName);
  if LIndex < 0 then
  begin
    if FCount < FMaxServerNames then
    begin
      if FCount = System.Length(FServers) then
        SetLength(FServers, FCount + 4);
      Inc(FCount);
    end;
    // the slot at the end takes the new server, dropping the one used longest ago when full
    LIndex := FCount - 1;
    FServers[LIndex] := Default(TServer);
    FServers[LIndex].Name := CanonicalName(AServerName);
  end;
  MoveToFront(LIndex);
  Result := True;
end;

procedure TTokenStore.Store(const AServerName: string; ANegotiatedVersion: UInt32;
  const AToken: TBytes);
var
  LCount, LI: Int32;
begin
  if (FMaxTokensPerServer = 0) or (System.Length(AToken) = 0) or
    not Touch(AServerName) then
    Exit;
  LCount := System.Length(FServers[0].Tokens);
  if LCount < FMaxTokensPerServer then
  begin
    SetLength(FServers[0].Tokens, LCount + 1);
    Inc(LCount);
  end
  else
    for LI := 1 to LCount - 1 do
      FServers[0].Tokens[LI - 1] := FServers[0].Tokens[LI];
  FServers[0].Tokens[LCount - 1].Version := ANegotiatedVersion;
  FServers[0].Tokens[LCount - 1].Value := System.Copy(AToken);
end;

function TTokenStore.TryTake(const AServerName: string; AVersion: UInt32;
  out AToken: TBytes): Boolean;
var
  LI, LJ, LCount: Int32;
begin
  AToken := nil;
  if (IndexOf(AServerName) < 0) or not Touch(AServerName) then
    Exit(False);
  LCount := System.Length(FServers[0].Tokens);
  // the newest first
  for LI := LCount - 1 downto 0 do
    if FServers[0].Tokens[LI].Version = AVersion then
    begin
      AToken := FServers[0].Tokens[LI].Value;
      for LJ := LI + 1 to LCount - 1 do
        FServers[0].Tokens[LJ - 1] := FServers[0].Tokens[LJ];
      SetLength(FServers[0].Tokens, LCount - 1);
      Exit(True);
    end;
  Result := False;
end;

procedure TTokenStore.RememberTicketVersion(const AServerName: string; AVersion: UInt32);
begin
  if not Touch(AServerName) then
    Exit;
  FServers[0].TicketVersion := AVersion;
  FServers[0].HasTicketVersion := True;
end;

function TTokenStore.TryGetTicketVersion(const AServerName: string;
  out AVersion: UInt32): Boolean;
begin
  AVersion := 0;
  if (IndexOf(AServerName) < 0) or not Touch(AServerName) then
    Exit(False);
  Result := FServers[0].HasTicketVersion;
  if Result then
    AVersion := FServers[0].TicketVersion;
end;

{ TTokenStoreFactory }

constructor TTokenStoreFactory.Create;
begin
  Create(TTokenStore.DefaultMaxServerNames, TTokenStore.DefaultMaxTokensPerServer);
end;

constructor TTokenStoreFactory.Create(AMaxServerNames, AMaxTokensPerServer: Int32);
begin
  inherited Create;
  if (AMaxServerNames < 0) or (AMaxTokensPerServer < 0) then
    raise EQuicArgumentException.CreateRes(@SBadLimit);
  FMaxServerNames := AMaxServerNames;
  FMaxTokensPerServer := AMaxTokensPerServer;
end;

function TTokenStoreFactory.CreateStore: ITokenStore;
begin
  Result := TTokenStore.Create(FMaxServerNames, FMaxTokensPerServer);
end;

end.
