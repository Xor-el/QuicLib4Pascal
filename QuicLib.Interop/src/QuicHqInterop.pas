{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicHqInterop;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils;

type
  /// <summary>
  /// The file transfer protocol of the interop tests, HTTP/0.9 over one bidirectional stream per
  /// file: the client sends "GET /path" and ends the stream, and the server sends the file and
  /// ends it.
  /// </summary>
  THqInterop = class sealed(TObject)
  strict private
    // Windows drops a trailing dot or space, and takes a device name, with or without an
    // extension, for the device; every system refuses them, so a root can move to Windows
    class function IsNotAFileName(const ASegment: string): Boolean; static;
  public
  const
    Alpn = 'hq-interop';
    /// <summary>The longest request line a server takes.</summary>
    MaxRequest = 4096;
    class function Request(const APath: string): TBytes; static;
    /// <summary>The path of the request in the first ALength bytes of AData, which end with the
    /// stream or at a line break. False for anything else.</summary>
    class function TryParseRequest(const AData: TBytes; ALength: Int32;
      out APath: string): Boolean; static;
    /// <summary>Splits "https://host:port/path"; an IPv6 host is in brackets.</summary>
    class function TryParseUrl(const AUrl: string; out AHost: string; out APort: UInt16;
      out APath: string): Boolean; static;
    /// <summary>The file APath names under ARoot. False for a path that could name anything
    /// outside it, or something that is not a file of that name on some system.</summary>
    class function TryMapPath(const ARoot, APath: string; out AFile: string): Boolean; static;
    /// <summary>The part of APath after the last slash.</summary>
    class function FileNameOf(const APath: string): string; static;
  end;

implementation

{ THqInterop }

class function THqInterop.IsNotAFileName(const ASegment: string): Boolean;
const
  Devices: array[0..5] of string = ('CON', 'PRN', 'AUX', 'NUL', 'CONIN$', 'CONOUT$');
var
  LStem: string;
  LWide: UnicodeString;
  LDot, LI: Int32;
begin
  if CharInSet(ASegment[System.Length(ASegment)], ['.', ' ']) then
    Exit(True);
  LStem := ASegment;
  LDot := Pos('.', LStem);
  if LDot > 0 then
    LStem := Copy(LStem, 1, LDot - 1);
  LStem := UpperCase(TrimRight(LStem));
  // the digit may be a superscript one (U+00B9, U+00B2, U+00B3), which is a device too
  LWide := UnicodeString(LStem);
  Result := (System.Length(LWide) = 4) and
    ((Copy(LWide, 1, 3) = 'COM') or (Copy(LWide, 1, 3) = 'LPT')) and
    (Ord(LWide[4]) in [Ord('0') .. Ord('9'), $B2, $B3, $B9]);
  for LI := Low(Devices) to High(Devices) do
    Result := Result or (LStem = Devices[LI]);
end;

class function THqInterop.Request(const APath: string): TBytes;
begin
  Result := TEncoding.UTF8.GetBytes('GET ' + APath + #13#10);
end;

class function THqInterop.TryParseRequest(const AData: TBytes; ALength: Int32;
  out APath: string): Boolean;
var
  LI: Int32;
  LLine: string;
begin
  APath := '';
  LI := 0;
  while (LI < ALength) and (AData[LI] <> 13) and (AData[LI] <> 10) do
    Inc(LI);
  LLine := TEncoding.UTF8.GetString(AData, 0, LI);
  if Copy(LLine, 1, 5) <> 'GET /' then
    Exit(False);
  APath := Trim(Copy(LLine, 5, System.Length(LLine)));
  Result := Pos(' ', APath) = 0;
end;

class function THqInterop.TryParseUrl(const AUrl: string; out AHost: string; out APort: UInt16;
  out APath: string): Boolean;
const
  Scheme = 'https://';
var
  LRest, LPort: string;
  LSlash, LColon, LNumber: Int32;
begin
  AHost := '';
  APort := 443;
  APath := '';
  if Copy(AUrl, 1, System.Length(Scheme)) <> Scheme then
    Exit(False);
  LRest := Copy(AUrl, System.Length(Scheme) + 1, System.Length(AUrl));
  LSlash := Pos('/', LRest);
  if LSlash < 2 then
    Exit(False);
  APath := Copy(LRest, LSlash, System.Length(LRest));
  LRest := Copy(LRest, 1, LSlash - 1);
  LPort := '';
  if LRest[1] = '[' then
  begin
    LColon := Pos(']', LRest);
    if LColon < 3 then
      Exit(False);
    AHost := Copy(LRest, 2, LColon - 2);
    if Copy(LRest, LColon + 1, 1) = ':' then
      LPort := Copy(LRest, LColon + 2, System.Length(LRest));
  end
  else
  begin
    LColon := Pos(':', LRest);
    if LColon = 0 then
      AHost := LRest
    else
    begin
      AHost := Copy(LRest, 1, LColon - 1);
      LPort := Copy(LRest, LColon + 1, System.Length(LRest));
    end;
  end;
  if LPort <> '' then
  begin
    LNumber := StrToIntDef(LPort, -1);
    if (LNumber < 1) or (LNumber > High(UInt16)) then
      Exit(False);
    APort := UInt16(LNumber);
  end;
  Result := AHost <> '';
end;

class function THqInterop.TryMapPath(const ARoot, APath: string; out AFile: string): Boolean;
var
  LI, LStart: Int32;
  LSegment: string;
begin
  AFile := '';
  if (System.Length(APath) < 2) or (APath[1] <> '/') or (Pos('\', APath) > 0) or
    (Pos(':', APath) > 0) or (Pos(#0, APath) > 0) then
    Exit(False);
  LStart := 2;
  for LI := 2 to System.Length(APath) + 1 do
    if (LI > System.Length(APath)) or (APath[LI] = '/') then
    begin
      LSegment := Copy(APath, LStart, LI - LStart);
      if (LSegment = '') or (LSegment = '.') or (LSegment = '..') then
        Exit(False);
      if IsNotAFileName(LSegment) then
        Exit(False);
      LStart := LI + 1;
    end;
  AFile := IncludeTrailingPathDelimiter(ARoot) +
    StringReplace(Copy(APath, 2, System.Length(APath)), '/', PathDelim, [rfReplaceAll]);
  Result := True;
end;

class function THqInterop.FileNameOf(const APath: string): string;
var
  LI: Int32;
begin
  LI := System.Length(APath);
  while (LI > 0) and (APath[LI] <> '/') do
    Dec(LI);
  Result := Copy(APath, LI + 1, System.Length(APath));
end;

end.
