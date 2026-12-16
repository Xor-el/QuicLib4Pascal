{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicReader;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpBinaryPrimitives,
  QlpQuicVarInt;

type
  /// <summary>
  /// The bounds-checked big-endian reader for peer data: a cursor and a limit over a borrowed
  /// array. A read that does not fit returns False and leaves the cursor where it was. Pass it
  /// by var; a value copy forks the cursor.
  /// </summary>
  TQuicReader = record
  strict private
  var
    FBuffer: TBytes;
    FPosition: Int32;
    FLimit: Int32;
  public
    /// <summary>A reader over the whole of ABuffer.</summary>
    class function Create(const ABuffer: TBytes): TQuicReader; overload; static;
    /// <summary>A reader bounded to ABuffer[AOffset .. AOffset + ALength).</summary>
    class function Create(const ABuffer: TBytes; AOffset, ALength: Int32): TQuicReader;
      overload; static;
    /// <summary>Makes this reader the one Create gives, in place.</summary>
    procedure Init(const ABuffer: TBytes; AOffset, ALength: Int32);

    /// <summary>The cursor's offset in the underlying array.</summary>
    function Position: Int32;
    function Remaining: Int32;

    function TryReadUInt8(out AValue: Byte): Boolean;
    function TryReadUInt16(out AValue: UInt16): Boolean;
    function TryReadUInt24(out AValue: UInt32): Boolean;
    function TryReadUInt32(out AValue: UInt32): Boolean;
    function TryReadVarInt(out AValue: UInt64): Boolean;
    /// <summary>Takes the next ALength bytes, returned as a span of the underlying array. The
    /// one place a wire length is narrowed.</summary>
    function TryReadSpan(ALength: UInt64; out AOffset, ACount: Int32): Boolean;
  end;

implementation

resourcestring
  SInvalidSlice = 'reader slice is out of range';

{ TQuicReader }

class function TQuicReader.Create(const ABuffer: TBytes): TQuicReader;
begin
  Result := TQuicReader.Create(ABuffer, 0, System.Length(ABuffer));
end;

class function TQuicReader.Create(const ABuffer: TBytes; AOffset, ALength: Int32): TQuicReader;
begin
  Result.Init(ABuffer, AOffset, ALength);
end;

procedure TQuicReader.Init(const ABuffer: TBytes; AOffset, ALength: Int32);
begin
  if (AOffset < 0) or (ALength < 0) or (Int64(AOffset) + ALength > System.Length(ABuffer)) then
    raise EQuicArgumentException.CreateRes(@SInvalidSlice);
  FBuffer := ABuffer;
  FPosition := AOffset;
  FLimit := AOffset + ALength;
end;

function TQuicReader.Position: Int32;
begin
  Result := FPosition;
end;

function TQuicReader.Remaining: Int32;
begin
  Result := FLimit - FPosition;
end;

function TQuicReader.TryReadSpan(ALength: UInt64; out AOffset, ACount: Int32): Boolean;
begin
  AOffset := 0;
  ACount := 0;
  // compared as UInt64 before narrowing: a huge length would turn negative
  if ALength > UInt64(FLimit - FPosition) then
    Exit(False);
  AOffset := FPosition;
  ACount := Int32(ALength);
  Inc(FPosition, ACount);
  Result := True;
end;

function TQuicReader.TryReadUInt8(out AValue: Byte): Boolean;
var
  LOffset, LCount: Int32;
begin
  AValue := 0;
  Result := TryReadSpan(1, LOffset, LCount);
  if Result then
    AValue := FBuffer[LOffset];
end;

function TQuicReader.TryReadUInt16(out AValue: UInt16): Boolean;
var
  LOffset, LCount: Int32;
begin
  AValue := 0;
  Result := TryReadSpan(2, LOffset, LCount);
  if Result then
    AValue := TBinaryPrimitives.ReadUInt16BigEndian(FBuffer, LOffset);
end;

function TQuicReader.TryReadUInt24(out AValue: UInt32): Boolean;
var
  LOffset, LCount: Int32;
begin
  AValue := 0;
  Result := TryReadSpan(3, LOffset, LCount);
  if Result then
    AValue := TBinaryPrimitives.ReadUInt24BigEndian(FBuffer, LOffset);
end;

function TQuicReader.TryReadUInt32(out AValue: UInt32): Boolean;
var
  LOffset, LCount: Int32;
begin
  AValue := 0;
  Result := TryReadSpan(4, LOffset, LCount);
  if Result then
    AValue := TBinaryPrimitives.ReadUInt32BigEndian(FBuffer, LOffset);
end;

function TQuicReader.TryReadVarInt(out AValue: UInt64): Boolean;
var
  LLength: Int32;
begin
  Result := TQuicVarInt.TryDecode(FBuffer, FPosition, FLimit, AValue, LLength);
  if Result then
    Inc(FPosition, LLength);
end;

end.
