{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit DynamicLibraryTests;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
{$IFDEF QUICLIB_MSWINDOWS}
  Windows,
{$ENDIF}
  SysUtils,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpDynamicLibrary,
  QuicLibTestBase;

type
  /// <summary>Runtime resolution of libraries and their symbols, as every system has it. A
  /// per-system suite supplies the library and symbol names. Never registered on its
  /// own.</summary>
  TDynamicLibraryTestBase = class abstract(TQuicLibTestCaseBase)
  strict protected
    // ---- per-system hooks ----
    function KnownLibrary: string; virtual; abstract;
    function KnownSymbol: string; virtual; abstract;
    function MissingLibrary: string; virtual; abstract;
  published
    procedure TestKnownLibraryOpensAndItsSymbolResolves;
    procedure TestMissingSymbolResolvesToNil;
    procedure TestMissingLibraryOpensToZero;
    procedure TestResolveOnAZeroHandleIsNil;
    procedure TestCloseOfAZeroHandleDoesNotRaise;
    procedure TestRepeatedOpenAndCloseIsSafe;
  end;

{$IFDEF QUICLIB_MSWINDOWS}

  /// <summary>Windows instantiation. Registered only on QUICLIB_MSWINDOWS.</summary>
  TTestWindowsDynamicLibrary = class(TDynamicLibraryTestBase)
  strict protected
    function KnownLibrary: string; override;
    function KnownSymbol: string; override;
    function MissingLibrary: string; override;
  published
    procedure TestLibraryBesideTheExecutableIsNotLoaded;
  end;

{$ELSE}

  /// <summary>POSIX instantiation. Registered only where QUICLIB_MSWINDOWS is not
  /// defined.</summary>
  TTestPosixDynamicLibrary = class(TDynamicLibraryTestBase)
  strict protected
    function KnownLibrary: string; override;
    function KnownSymbol: string; override;
    function MissingLibrary: string; override;
  end;

{$ENDIF QUICLIB_MSWINDOWS}

implementation

const
  MissingSymbol = 'QuicLibNoSuchSymbol';

{ TDynamicLibraryTestBase }

procedure TDynamicLibraryTestBase.TestKnownLibraryOpensAndItsSymbolResolves;
var
  LHandle: NativeUInt;
begin
  LHandle := TDynamicLibrary.Open(KnownLibrary);
  try
    CheckTrue(LHandle <> 0, 'the known library opens');
    CheckTrue(TDynamicLibrary.Resolve(LHandle, KnownSymbol) <> nil, 'its symbol resolves');
  finally
    TDynamicLibrary.Close(LHandle);
  end;
end;

procedure TDynamicLibraryTestBase.TestMissingSymbolResolvesToNil;
var
  LHandle: NativeUInt;
begin
  LHandle := TDynamicLibrary.Open(KnownLibrary);
  try
    CheckTrue(LHandle <> 0, 'the known library opens');
    CheckTrue(TDynamicLibrary.Resolve(LHandle, MissingSymbol) = nil,
      'a symbol the library does not export is nil');
  finally
    TDynamicLibrary.Close(LHandle);
  end;
end;

procedure TDynamicLibraryTestBase.TestMissingLibraryOpensToZero;
begin
  CheckEquals(0, Int64(TDynamicLibrary.Open(MissingLibrary)),
    'a library that does not exist opens to 0');
end;

procedure TDynamicLibraryTestBase.TestResolveOnAZeroHandleIsNil;
begin
  CheckTrue(TDynamicLibrary.Resolve(0, KnownSymbol) = nil,
    'a 0 handle resolves nothing, even a symbol the loader knows');
end;

procedure TDynamicLibraryTestBase.TestCloseOfAZeroHandleDoesNotRaise;
var
  LHandle: NativeUInt;
begin
  TDynamicLibrary.Close(0);
  LHandle := TDynamicLibrary.Open(KnownLibrary);
  try
    CheckTrue(LHandle <> 0, 'the loader still opens libraries afterwards');
  finally
    TDynamicLibrary.Close(LHandle);
  end;
end;

procedure TDynamicLibraryTestBase.TestRepeatedOpenAndCloseIsSafe;
var
  LI: Int32;
  LHandle: NativeUInt;
begin
  for LI := 1 to 3 do
  begin
    LHandle := TDynamicLibrary.Open(KnownLibrary);
    CheckTrue(LHandle <> 0, 'open succeeds on pass ' + IntToStr(LI));
    CheckTrue(TDynamicLibrary.Resolve(LHandle, KnownSymbol) <> nil,
      'the symbol resolves on pass ' + IntToStr(LI));
    TDynamicLibrary.Close(LHandle);
  end;
end;

{$IFDEF QUICLIB_MSWINDOWS}

{ TTestWindowsDynamicLibrary }

function TTestWindowsDynamicLibrary.KnownLibrary: string;
begin
  Result := 'kernel32.dll';
end;

function TTestWindowsDynamicLibrary.KnownSymbol: string;
begin
  Result := 'GetCurrentProcessId';
end;

function TTestWindowsDynamicLibrary.MissingLibrary: string;
begin
  Result := 'quiclib-no-such-library.dll';
end;

procedure TTestWindowsDynamicLibrary.TestLibraryBesideTheExecutableIsNotLoaded;
var
  LPlanted: string;
  LDir: string;
  LHandle: NativeUInt;
begin
  // a library placed beside the executable must not be found: only system libraries load
  LDir := '';
  SetLength(LDir, MAX_PATH);
  SetLength(LDir, GetSystemDirectory(PChar(LDir), MAX_PATH));
  LPlanted := ExtractFilePath(ParamStr(0)) + 'quiclib-planted.dll';
  CheckTrue(CopyFile(PChar(LDir + '\version.dll'), PChar(LPlanted), False),
    'the stand-in library is placed beside the executable');
  try
    LHandle := TDynamicLibrary.Open('quiclib-planted.dll');
    try
      CheckEquals(0, Int64(LHandle), 'the planted library does not load');
    finally
      TDynamicLibrary.Close(LHandle);
    end;
  finally
    DeleteFile(PChar(LPlanted));
  end;
end;

{$ELSE}

{ TTestPosixDynamicLibrary }

function TTestPosixDynamicLibrary.KnownLibrary: string;
begin
  // an empty name is the global namespace, where libc is already linked
  Result := '';
end;

function TTestPosixDynamicLibrary.KnownSymbol: string;
begin
  Result := 'getpid';
end;

function TTestPosixDynamicLibrary.MissingLibrary: string;
begin
  Result := 'libquiclib-no-such-library.so.0';
end;

{$ENDIF QUICLIB_MSWINDOWS}

initialization

{$IFDEF QUICLIB_MSWINDOWS}
  {$IFDEF FPC}
  RegisterTest(TTestWindowsDynamicLibrary);
  {$ELSE}
  RegisterTest(TTestWindowsDynamicLibrary.Suite);
  {$ENDIF FPC}
{$ELSE}
  {$IFDEF FPC}
  RegisterTest(TTestPosixDynamicLibrary);
  {$ELSE}
  RegisterTest(TTestPosixDynamicLibrary.Suite);
  {$ENDIF FPC}
{$ENDIF}

end.
