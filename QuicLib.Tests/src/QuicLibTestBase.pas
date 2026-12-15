{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicLibTestBase;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

uses
  SysUtils,
  Classes,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpDataEncoding,
  SupportQuicResourceLoader;

type
  /// <summary>Hex, comparison and vector-file helpers shared by the suites.</summary>
  TQuicLibTestCaseBase = class abstract(TTestCase)
  protected
    /// <summary>Strict hex decoding; blanks are ignored.</summary>
    function DecodeHex(const AData: string): TBytes;
    function EncodeHex(const AData: TBytes): string;
    function SameBytes(const AA, AB: TBytes): Boolean;
    function CopySpan(const AData: TBytes; AOffset, ALength: Int32): TBytes;
    function ConcatBytes(const AA, AB: TBytes): TBytes;
    function RepeatByte(AValue: Byte; ACount: Int32): TBytes;
    procedure CheckEqualBytes(const AName: string; const AExpected, AActual: TBytes);
    /// <summary>For wire values and error codes, which the framework's overloads do not
    /// cover on both compilers.</summary>
    procedure CheckEqualsUInt64(AExpected, AActual: UInt64; const AName: string); overload;
    procedure CheckEqualsUInt64(AExpected, AActual: UInt64); overload;
    /// <summary>For counts and sizes of 64 bits, as CheckEqualsUInt64 is for wire values.</summary>
    procedure CheckEqualsInt64(AExpected, AActual: Int64; const AName: string);
    /// <summary>Loads a "name=hex" vector file.</summary>
    function LoadVectorFields(const ARelativePath: string): TStringList;
    /// <summary>The lines of a case file, without blank and "#" lines; an empty file
    /// fails.</summary>
    function LoadCaseLines(const ARelativePath: string): TStringList;
    /// <summary>The trimmed part of ALine before the next "|", which is removed with
    /// it.</summary>
    function TakeColumn(var ALine: string): string;
    /// <summary>The decoded value of a vector field; a missing or empty field fails.</summary>
    function Field(const AFields: TStringList; const AName: string): TBytes;
    /// <summary>Reports the test as not run, or run in part, for AWhy.</summary>
    procedure NotRun(const AWhy: string);
  end;

implementation

{ TQuicLibTestCaseBase }

function TQuicLibTestCaseBase.DecodeHex(const AData: string): TBytes;
begin
  Result := TDataEncoding.HexDecode(StringReplace(AData, ' ', '', [rfReplaceAll]));
end;

function TQuicLibTestCaseBase.EncodeHex(const AData: TBytes): string;
begin
  Result := TDataEncoding.HexEncode(AData);
end;

function TQuicLibTestCaseBase.SameBytes(const AA, AB: TBytes): Boolean;
var
  LI: Int32;
begin
  Result := System.Length(AA) = System.Length(AB);
  if not Result then
    Exit;
  for LI := 0 to System.Length(AA) - 1 do
    if AA[LI] <> AB[LI] then
      Exit(False);
end;

function TQuicLibTestCaseBase.CopySpan(const AData: TBytes; AOffset, ALength: Int32): TBytes;
begin
  CheckTrue((AOffset >= 0) and (ALength >= 0) and (AOffset + ALength <= System.Length(AData)),
    'span inside the data');
  Result := nil;
  SetLength(Result, ALength);
  if ALength > 0 then
    Move(AData[AOffset], Result[0], ALength);
end;

function TQuicLibTestCaseBase.ConcatBytes(const AA, AB: TBytes): TBytes;
begin
  Result := nil;
  SetLength(Result, System.Length(AA) + System.Length(AB));
  if System.Length(AA) > 0 then
    Move(AA[0], Result[0], System.Length(AA));
  if System.Length(AB) > 0 then
    Move(AB[0], Result[System.Length(AA)], System.Length(AB));
end;

function TQuicLibTestCaseBase.RepeatByte(AValue: Byte; ACount: Int32): TBytes;
begin
  Result := nil;
  SetLength(Result, ACount);
  if ACount > 0 then
    FillChar(Result[0], ACount, AValue);
end;

procedure TQuicLibTestCaseBase.CheckEqualBytes(const AName: string;
  const AExpected, AActual: TBytes);
begin
  CheckTrue(SameBytes(AExpected, AActual),
    Format('%s - expected %s got %s', [AName, EncodeHex(AExpected), EncodeHex(AActual)]));
end;

procedure TQuicLibTestCaseBase.CheckEqualsUInt64(AExpected, AActual: UInt64;
  const AName: string);
begin
  CheckTrue(AExpected = AActual, Format('%s - expected %s got %s',
    [AName, UIntToStr(AExpected), UIntToStr(AActual)]));
end;

procedure TQuicLibTestCaseBase.CheckEqualsUInt64(AExpected, AActual: UInt64);
begin
  CheckTrue(AExpected = AActual, Format('expected %s got %s',
    [UIntToStr(AExpected), UIntToStr(AActual)]));
end;

procedure TQuicLibTestCaseBase.CheckEqualsInt64(AExpected, AActual: Int64;
  const AName: string);
begin
  CheckTrue(AExpected = AActual, Format('%s - expected %d got %d',
    [AName, AExpected, AActual]));
end;

function TQuicLibTestCaseBase.LoadVectorFields(const ARelativePath: string): TStringList;
begin
  Result := TStringList.Create;
  try
    Result.LoadFromFile(TSupportQuicResourceLoader.ResourcePath(ARelativePath));
  except
    Result.Free;
    raise;
  end;
end;

function TQuicLibTestCaseBase.LoadCaseLines(const ARelativePath: string): TStringList;
var
  LI: Int32;
  LLine: string;
begin
  Result := LoadVectorFields(ARelativePath);
  for LI := Result.Count - 1 downto 0 do
  begin
    LLine := Trim(Result[LI]);
    if (LLine = '') or (LLine[1] = '#') then
      Result.Delete(LI);
  end;
  CheckTrue(Result.Count > 0, 'cases in ' + ARelativePath);
end;

function TQuicLibTestCaseBase.TakeColumn(var ALine: string): string;
var
  LAt: Int32;
begin
  LAt := Pos('|', ALine);
  if LAt = 0 then
  begin
    Result := Trim(ALine);
    ALine := '';
  end
  else
  begin
    Result := Trim(Copy(ALine, 1, LAt - 1));
    Delete(ALine, 1, LAt);
  end;
end;

function TQuicLibTestCaseBase.Field(const AFields: TStringList; const AName: string): TBytes;
begin
  Result := DecodeHex(AFields.Values[AName]);
  CheckTrue(System.Length(Result) > 0, 'vector field present: ' + AName);
end;

procedure TQuicLibTestCaseBase.NotRun(const AWhy: string);
var
  LWhy: string;
begin
  LWhy := 'NOT RUN, ' + AWhy;
{$IFDEF FPC}
  // counted with the ignored tests
  Ignore(LWhy);
{$ELSE}
  Status(LWhy);
  if IsConsole then
    System.Writeln(GetName, ': ', LWhy);
{$ENDIF}
end;

end.
