{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit SupportQuicQlog;

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}
{$SCOPEDENUMS ON}

interface

uses
  SysUtils,
  Generics.Collections,
  QlpIQlogOutput;

type
  /// <summary>An output that keeps its bytes, and raises when told to.</summary>
  TSupportQuicQlogOutput = class(TInterfacedObject, IQlogOutput)
  strict private
  var
    FData: TBytes;
    FCount: Int32;
  public
  var
    Name: string;
    /// <summary>Whether Write raises.</summary>
    Failing: Boolean;
    Writes, Flushes: Int32;
    procedure Write(const AData: TBytes; ACount: Int32);
    procedure Flush;
    function Data: TBytes;
    /// <summary>The records without their separator and line feed; raises on bytes that are
    /// not records.</summary>
    function Records: TArray<string>;
  end;

  /// <summary>Gives each connection an output that keeps its bytes.</summary>
  TSupportQuicQlogOutputs = class(TInterfacedObject, IQlogOutputFactory)
  strict private
  var
    FOutputs: TList<TSupportQuicQlogOutput>;
    FHeld: TList<IQlogOutput>;
  public
  var
    /// <summary>Whether the outputs made from now on raise.</summary>
    Failing: Boolean;
    constructor Create;
    destructor Destroy; override;
    function CreateOutput(const AName: string): IQlogOutput;
    function Count: Int32;
    function Output(AIndex: Int32): TSupportQuicQlogOutput;
  end;

  /// <summary>A strict check of one JSON text (RFC 8259) of ASCII whose objects name nothing
  /// twice (RFC 7493 2.3).</summary>
  TSupportQuicJson = class sealed(TObject)
  strict private
    class function Value(const AText: string; var AAt: Int32): Boolean; static;
    class function Text(const AText: string; var AAt: Int32): Boolean; static;
    class function Number(const AText: string; var AAt: Int32): Boolean; static;
    class function Take(const AText: string; var AAt: Int32; AChar: Char): Boolean; static;
  public
    class function IsValid(const AText: string): Boolean; static;
  end;

implementation

{ TSupportQuicQlogOutput }

procedure TSupportQuicQlogOutput.Write(const AData: TBytes; ACount: Int32);
begin
  Inc(Writes);
  if Failing then
    raise Exception.Create('the output');
  if FCount + ACount > System.Length(FData) then
    SetLength(FData, 2 * (FCount + ACount));
  Move(AData[0], FData[FCount], ACount);
  Inc(FCount, ACount);
end;

procedure TSupportQuicQlogOutput.Flush;
begin
  Inc(Flushes);
end;

function TSupportQuicQlogOutput.Data: TBytes;
begin
  Result := System.Copy(FData, 0, FCount);
end;

function TSupportQuicQlogOutput.Records: TArray<string>;
var
  LI, LStart, LJ, LCount: Int32;
  LText: string;
begin
  Result := nil;
  LCount := 0;
  LI := 0;
  while LI < FCount do
  begin
    if FData[LI] <> $1E then
      raise Exception.Create('no record separator');
    LStart := LI + 1;
    LI := LStart;
    while (LI < FCount) and (FData[LI] <> $0A) do
      Inc(LI);
    if LI = FCount then
      raise Exception.Create('no line feed');
    SetLength(LText, LI - LStart);
    for LJ := LStart to LI - 1 do
      LText[LJ - LStart + 1] := Char(FData[LJ]);
    SetLength(Result, LCount + 1);
    Result[LCount] := LText;
    Inc(LCount);
    Inc(LI);
  end;
end;

{ TSupportQuicQlogOutputs }

constructor TSupportQuicQlogOutputs.Create;
begin
  inherited Create;
  FOutputs := TList<TSupportQuicQlogOutput>.Create;
  FHeld := TList<IQlogOutput>.Create;
end;

destructor TSupportQuicQlogOutputs.Destroy;
begin
  FHeld.Free;
  FOutputs.Free;
  inherited Destroy;
end;

function TSupportQuicQlogOutputs.CreateOutput(const AName: string): IQlogOutput;
var
  LOutput: TSupportQuicQlogOutput;
begin
  LOutput := TSupportQuicQlogOutput.Create;
  LOutput.Name := AName;
  LOutput.Failing := Failing;
  Result := LOutput;
  FOutputs.Add(LOutput);
  FHeld.Add(Result);
end;

function TSupportQuicQlogOutputs.Count: Int32;
begin
  Result := FOutputs.Count;
end;

function TSupportQuicQlogOutputs.Output(AIndex: Int32): TSupportQuicQlogOutput;
begin
  Result := FOutputs[AIndex];
end;

{ TSupportQuicJson }

class function TSupportQuicJson.Take(const AText: string; var AAt: Int32;
  AChar: Char): Boolean;
begin
  Result := (AAt <= System.Length(AText)) and (AText[AAt] = AChar);
  if Result then
    Inc(AAt);
end;

class function TSupportQuicJson.Text(const AText: string; var AAt: Int32): Boolean;
var
  LI: Int32;
begin
  if not Take(AText, AAt, '"') then
    Exit(False);
  while AAt <= System.Length(AText) do
  begin
    if Take(AText, AAt, '"') then
      Exit(True);
    if (Ord(AText[AAt]) < $20) or (Ord(AText[AAt]) > $7E) then
      Exit(False);
    if Take(AText, AAt, '\') then
    begin
      if AAt > System.Length(AText) then
        Exit(False);
      if Take(AText, AAt, 'u') then
      begin
        for LI := 1 to 4 do
        begin
          if (AAt > System.Length(AText)) or
            (Pos(AText[AAt], '0123456789abcdefABCDEF') = 0) then
            Exit(False);
          Inc(AAt);
        end;
        Continue;
      end;
      if Pos(AText[AAt], '"\/bfnrt') = 0 then
        Exit(False);
    end;
    Inc(AAt);
  end;
  Result := False;
end;

class function TSupportQuicJson.Number(const AText: string; var AAt: Int32): Boolean;

  function Digits: Boolean;
  begin
    Result := False;
    while (AAt <= System.Length(AText)) and (Pos(AText[AAt], '0123456789') > 0) do
    begin
      Inc(AAt);
      Result := True;
    end;
  end;

begin
  Take(AText, AAt, '-');
  if not Take(AText, AAt, '0') then
    if not Digits then
      Exit(False);
  if Take(AText, AAt, '.') then
    if not Digits then
      Exit(False);
  if Take(AText, AAt, 'e') or Take(AText, AAt, 'E') then
  begin
    if not Take(AText, AAt, '+') then
      Take(AText, AAt, '-');
    if not Digits then
      Exit(False);
  end;
  Result := True;
end;

class function TSupportQuicJson.Value(const AText: string; var AAt: Int32): Boolean;
var
  LClose: Char;
  LWord, LNames: string;
  LStart: Int32;
begin
  if AAt > System.Length(AText) then
    Exit(False);
  case AText[AAt] of
    '"':
      Result := Text(AText, AAt);
    '{', '[':
      begin
        if AText[AAt] = '{' then
          LClose := '}'
        else
          LClose := ']';
        Inc(AAt);
        if Take(AText, AAt, LClose) then
          Exit(True);
        // the names so far, each with its quotes, between separators no name holds
        LNames := #1;
        repeat
          if LClose = '}' then
          begin
            LStart := AAt;
            if not Text(AText, AAt) then
              Exit(False);
            LWord := Copy(AText, LStart, AAt - LStart) + #1;
            if (Pos(#1 + LWord, LNames) > 0) or not Take(AText, AAt, ':') then
              Exit(False);
            LNames := LNames + LWord;
          end;
          if not Value(AText, AAt) then
            Exit(False);
        until not Take(AText, AAt, ',');
        Result := Take(AText, AAt, LClose);
      end;
    '-', '0' .. '9':
      Result := Number(AText, AAt);
  else
    for LWord in TArray<string>.Create('true', 'false', 'null') do
      if Copy(AText, AAt, System.Length(LWord)) = LWord then
      begin
        Inc(AAt, System.Length(LWord));
        Exit(True);
      end;
    Result := False;
  end;
end;

class function TSupportQuicJson.IsValid(const AText: string): Boolean;
var
  LAt: Int32;
begin
  LAt := 1;
  Result := Value(AText, LAt) and (LAt = System.Length(AText) + 1);
end;

end.
