{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicSecretBuffer;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpIQuicSecretBuffer,
  QlpQuicSecureMemory;

type
  /// <summary>The default IQuicSecretBuffer: a raw heap-stable buffer wiped by the destructor.
  /// Construct through From or Allocate and hold the interface.</summary>
  TQuicSecretBuffer = class sealed(TInterfacedObject, IQuicSecretBuffer)
  strict private
  var
    FPtr: PByte;
    FLen: Int32;
  strict protected
    constructor Create(ALen: Int32);
  public
    destructor Destroy; override;

    function Len: Int32;
    function DataPtr: PByte;
    function ToBytes: TBytes;

    /// <summary>A secret buffer holding a copy of ABytes.</summary>
    class function From(const ABytes: TBytes): IQuicSecretBuffer; static;
    /// <summary>A zero-filled secret buffer of ALen bytes.</summary>
    class function Allocate(ALen: Int32): IQuicSecretBuffer; static;
  end;

implementation

resourcestring
  SNegativeLength = 'secret buffer length cannot be negative';

{ TQuicSecretBuffer }

constructor TQuicSecretBuffer.Create(ALen: Int32);
begin
  inherited Create;
  if ALen < 0 then
    raise EQuicArgumentException.CreateRes(@SNegativeLength);
  FLen := ALen;
  if FLen > 0 then
  begin
    GetMem(FPtr, FLen);
    FillChar(FPtr^, FLen, 0);
  end
  else
    FPtr := nil;
end;

destructor TQuicSecretBuffer.Destroy;
begin
  if FPtr <> nil then
  begin
    TQuicSecureMemory.Wipe(FPtr, FLen);
    FreeMem(FPtr);
    FPtr := nil;
  end;
  inherited Destroy;
end;

function TQuicSecretBuffer.Len: Int32;
begin
  Result := FLen;
end;

function TQuicSecretBuffer.DataPtr: PByte;
begin
  Result := FPtr;
end;

function TQuicSecretBuffer.ToBytes: TBytes;
begin
  Result := nil;
  SetLength(Result, FLen);
  if FLen > 0 then
    Move(FPtr^, Result[0], FLen);
end;

class function TQuicSecretBuffer.From(const ABytes: TBytes): IQuicSecretBuffer;
var
  LLen: Int32;
  LBuffer: TQuicSecretBuffer;
begin
  LLen := System.Length(ABytes);
  LBuffer := TQuicSecretBuffer.Create(LLen);
  Result := LBuffer;
  if LLen > 0 then
    Move(ABytes[0], LBuffer.FPtr^, LLen);
end;

class function TQuicSecretBuffer.Allocate(ALen: Int32): IQuicSecretBuffer;
begin
  Result := TQuicSecretBuffer.Create(ALen);
end;

end.
