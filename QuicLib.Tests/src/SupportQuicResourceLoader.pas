{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit SupportQuicResourceLoader;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

{$IF NOT DEFINED(FPC) AND (DEFINED(QUICLIB_ANDROID) OR DEFINED(QUICLIB_IOS))}
  {$DEFINE TESTDATA_IN_DOCUMENTS}
{$IFEND}

interface

uses
{$IFDEF TESTDATA_IN_DOCUMENTS}
  System.IOUtils,
{$ENDIF}
  SysUtils;

type
  /// <summary>
  /// Locates test vectors in QuicLib.Tests\Data at runtime. The data root is discovered by walking
  /// up from the current directory (the app's documents folder on mobile).
  /// </summary>
  TSupportQuicResourceLoader = class sealed(TObject)
  strict private
    class var FDataRoot: string;
    class function DiscoverDataRoot: string; static;
  public
    /// <summary>The absolute path to QuicLib.Tests\Data (discovered once).</summary>
    class function DataRoot: string; static;
    /// <summary>Absolute path of a vector given its Data-relative path.</summary>
    class function ResourcePath(const ARelativePath: string): string; static;
  end;

implementation

const
  TestsProjectName = 'QuicLib.Tests';
  TestsDataFolderName = 'Data';

resourcestring
  SDataRootNotFound =
    'could not locate the %s%s%s test-data folder by walking up from %s';

class function TSupportQuicResourceLoader.DiscoverDataRoot: string;
var
  LStart, LDir, LCandidate, LParent: string;
  LI: Int32;
begin
{$IFDEF TESTDATA_IN_DOCUMENTS}
  // the app deploy copies the vectors under the documents folder at start-up
  LStart := TPath.GetDocumentsPath;
{$ELSE}
  LStart := GetCurrentDir;
{$ENDIF}
  LDir := ExcludeTrailingPathDelimiter(LStart);
  for LI := 0 to 12 do
  begin
    if LDir = '' then
      Break;
    LCandidate := IncludeTrailingPathDelimiter(LDir) + TestsProjectName +
      PathDelim + TestsDataFolderName;
    if DirectoryExists(LCandidate) then
      Exit(LCandidate);
    LParent := ExcludeTrailingPathDelimiter(ExtractFilePath(LDir));
    if (LParent = '') or SameText(LParent, LDir) then
      Break;
    LDir := LParent;
  end;
  raise Exception.CreateResFmt(@SDataRootNotFound,
    [TestsProjectName, PathDelim, TestsDataFolderName, LStart]);
end;

class function TSupportQuicResourceLoader.DataRoot: string;
begin
  if FDataRoot = '' then
    FDataRoot := DiscoverDataRoot;
  Result := FDataRoot;
end;

class function TSupportQuicResourceLoader.ResourcePath(const ARelativePath: string): string;
var
  LRelative: string;
begin
  LRelative := StringReplace(ARelativePath, '/', PathDelim, [rfReplaceAll]);
  Result := IncludeTrailingPathDelimiter(DataRoot) + LRelative;
end;

end.
