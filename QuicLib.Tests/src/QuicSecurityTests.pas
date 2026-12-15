{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicSecurityTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

uses
  SysUtils,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicExceptions,
  QlpIQuicSecretBuffer,
  QlpQuicSecretBuffer,
  QlpQuicSecureMemory,
  SupportQuicAllocationCounter,
  QuicLibTestBase;

type
  /// <summary>The secret buffer and the secure memory helpers.</summary>
  TTestQuicSecurity = class(TQuicLibTestCaseBase)
  published
    procedure TestSecretBufferHoldsACopy;
    procedure TestAllocatedBufferIsZeroFilled;
    procedure TestNegativeLengthIsRefused;
    procedure TestWipeOnLastRelease;
    procedure TestWipeBytesClearsAndZeroes;
    procedure TestConstantTimeAreEqual;
  end;

implementation

{ TTestQuicSecurity }

procedure TTestQuicSecurity.TestSecretBufferHoldsACopy;
var
  LData: TBytes;
  LSecret: IQuicSecretBuffer;
begin
  LData := DecodeHex('00112233445566778899aabbccddeeff');
  LSecret := TQuicSecretBuffer.From(LData);
  LData[0] := $FF;
  CheckEquals(16, LSecret.Len, 'Len');
  CheckEqualBytes('copy', DecodeHex('00112233445566778899aabbccddeeff'), LSecret.ToBytes);
end;

procedure TTestQuicSecurity.TestAllocatedBufferIsZeroFilled;
var
  LSecret: IQuicSecretBuffer;
begin
  LSecret := TQuicSecretBuffer.Allocate(24);
  CheckEqualBytes('zero', RepeatByte(0, 24), LSecret.ToBytes);
end;

procedure TTestQuicSecurity.TestNegativeLengthIsRefused;
var
  LRaised: Boolean;
begin
  LRaised := False;
  try
    TQuicSecretBuffer.Allocate(-1);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'negative length');
end;

procedure TTestQuicSecurity.TestWipeOnLastRelease;
var
  LSecret, LSecond: IQuicSecretBuffer;
  LHeld: TBytes;
begin
  LSecret := TQuicSecretBuffer.From(RepeatByte($A5, 64));
  LSecond := LSecret;
  TSupportQuicReleaseProbe.Watch(LSecret.DataPtr, 64);
  LSecret := nil;
  CheckEquals($A5, LSecond.DataPtr^, 'held by the other reference');
  LSecond := nil;
  CheckTrue(TSupportQuicReleaseProbe.Released(LHeld), 'released');
  CheckEqualBytes('wiped', RepeatByte(0, 64), LHeld);
end;

procedure TTestQuicSecurity.TestWipeBytesClearsAndZeroes;
var
  LData, LAlias: TBytes;
begin
  LData := RepeatByte($A5, 8);
  LAlias := LData;
  TQuicSecureMemory.WipeBytes(LData);
  CheckEquals(0, System.Length(LData), 'cleared');
  CheckEqualBytes('zeroed', RepeatByte(0, 8), LAlias);
end;

procedure TTestQuicSecurity.TestConstantTimeAreEqual;
var
  LA, LB: TBytes;
begin
  LA := DecodeHex('0102030405');
  LB := DecodeHex('0102030405');
  CheckTrue(TQuicSecureMemory.ConstantTimeAreEqual(@LA[0], @LB[0], 5), 'equal');
  LB[0] := $FF;
  CheckFalse(TQuicSecureMemory.ConstantTimeAreEqual(@LA[0], @LB[0], 5), 'first byte differs');
  LB[0] := $01;
  LB[4] := $FF;
  CheckFalse(TQuicSecureMemory.ConstantTimeAreEqual(@LA[0], @LB[0], 5), 'last byte differs');
  CheckTrue(TQuicSecureMemory.ConstantTimeAreEqual(@LA[0], @LB[0], 4), 'equal prefix');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicSecurity);
{$ELSE}
  RegisterTest(TTestQuicSecurity.Suite);
{$ENDIF FPC}

end.
