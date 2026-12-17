{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicVersionInformation;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicReader,
  QlpQuicWriter,
  QlpArrayUtilities;

type
  /// <summary>The value of the version_information transport parameter (RFC 9368 3). Pass by
  /// const or var.</summary>
  TQuicVersionInformation = record
  public
  var
    ChosenVersion: UInt32;
    AvailableVersions: TArray<UInt32>;

    /// <summary>Decodes the value at AData[AOffset .. AOffset + ALength). False on a parsing
    /// failure: too short, not a multiple of four bytes, or a version zero (RFC 9368
    /// 4).</summary>
    class function TryDecode(const AData: TBytes; AOffset, ALength: Int32;
      out AInformation: TQuicVersionInformation): Boolean; static;
    function EncodedLength: Int32;
    /// <summary>Writes the value. False when it does not fit.</summary>
    function TryWrite(var AWriter: TQuicWriter): Boolean;
    /// <summary>Whether AVersion is in AvailableVersions.</summary>
    function Offers(AVersion: UInt32): Boolean;
  end;

implementation

{ TQuicVersionInformation }

class function TQuicVersionInformation.TryDecode(const AData: TBytes; AOffset, ALength: Int32;
  out AInformation: TQuicVersionInformation): Boolean;
var
  LReader: TQuicReader;
  LI: Int32;
begin
  AInformation := Default(TQuicVersionInformation);
  if (ALength < 4) or ((ALength and 3) <> 0) then
    Exit(False);
  LReader := TQuicReader.Create(AData, AOffset, ALength);
  if not (LReader.TryReadUInt32(AInformation.ChosenVersion) and
    (AInformation.ChosenVersion <> 0)) then
    Exit(False);
  SetLength(AInformation.AvailableVersions, (ALength div 4) - 1);
  for LI := 0 to System.Length(AInformation.AvailableVersions) - 1 do
    if not (LReader.TryReadUInt32(AInformation.AvailableVersions[LI]) and
      (AInformation.AvailableVersions[LI] <> 0)) then
      Exit(False);
  Result := True;
end;

function TQuicVersionInformation.EncodedLength: Int32;
begin
  Result := 4 * (1 + System.Length(AvailableVersions));
end;

function TQuicVersionInformation.TryWrite(var AWriter: TQuicWriter): Boolean;
var
  LI: Int32;
begin
  Result := EncodedLength <= AWriter.Remaining;
  if not Result then
    Exit;
  AWriter.TryWriteUInt32(ChosenVersion);
  for LI := 0 to System.Length(AvailableVersions) - 1 do
    AWriter.TryWriteUInt32(AvailableVersions[LI]);
end;

function TQuicVersionInformation.Offers(AVersion: UInt32): Boolean;
begin
  Result := TArrayUtilities.Contains<UInt32>(AvailableVersions, AVersion);
end;

end.
