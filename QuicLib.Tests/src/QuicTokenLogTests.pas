{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicTokenLogTests;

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
  QlpQuicVersions,
  QlpIQuicCryptoProvider,
  QlpITokenLog,
  QlpITokenStore,
  QlpTokenLog,
  QlpTokenStore,
  MockQuicRandom,
  QuicLibTestBase;

type
  /// <summary>The token log's replay refusal, its periods and its memory bound, and the token
  /// store.</summary>
  TTestQuicTokenLog = class(TQuicLibTestCaseBase)
  strict private
  const
    Lifetime = UInt64(1000);
  var
    FLog: ITokenLog;
    FRandom: IQuicRandom;
    function Log: TTokenLog;
    function Nonce: TBytes;
    // a token whose expiry is AExpiry
    function Insert(const ANonce: TBytes; AExpiry: UInt64): Boolean;
    procedure NewLog(AMaxBytes, AExpected: Int64);
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestAReplayIsRefused;
    procedure TestConversionKeepsEveryNonce;
    procedure TestAFreshNonceIsAcceptedAfterConversion;
    procedure TestAnExpiryBeforeTheFirstPeriodIsRefused;
    procedure TestBothPeriodsHoldTheirNonces;
    procedure TestTwoPeriodsForwardKeepsTheSecond;
    procedure TestThreePeriodsForwardForgetsBoth;
    procedure TestArgumentsAreRefused;
    procedure TestOtherNonceLengthsAndNoLifetimeAreRefused;
    procedure TestMemoryStaysWithinItsBound;
    procedure TestThePeakCountsATableBeingGrown;
    procedure TestTheStoreKeepsTheNewestTokensOfEachServer;
    procedure TestTheStoreGivesATokenOfItsVersionOnce;
    procedure TestTheStoreForgetsTheServerUsedLongestAgo;
    procedure TestTheStoreRemembersTicketVersions;
    procedure TestTheStoreKeysAServerByItsCanonicalName;
  end;

implementation

{ TTestQuicTokenLog }

procedure TTestQuicTokenLog.SetUp;
begin
  inherited SetUp;
  FRandom := TMockQuicRandom.Create(7);
  NewLog(TTokenLog.MinMaxBytes, 1000);
end;

procedure TTestQuicTokenLog.TearDown;
begin
  FLog := nil;
  FRandom := nil;
  inherited TearDown;
end;

function TTestQuicTokenLog.Log: TTokenLog;
begin
  Result := FLog as TTokenLog;
end;

procedure TTestQuicTokenLog.NewLog(AMaxBytes, AExpected: Int64);
begin
  FLog := TTokenLog.Create(AMaxBytes, AExpected);
end;

function TTestQuicTokenLog.Nonce: TBytes;
begin
  Result := nil;
  SetLength(Result, 16);
  FRandom.Fill(Result, 0, 16);
end;

function TTestQuicTokenLog.Insert(const ANonce: TBytes; AExpiry: UInt64): Boolean;
begin
  Result := Log.CheckAndInsert(ANonce, AExpiry - Lifetime, Lifetime);
end;

procedure TTestQuicTokenLog.TestAReplayIsRefused;
var
  LNonce: TBytes;
begin
  LNonce := Nonce;
  CheckTrue(Insert(LNonce, 5000), 'first use');
  CheckFalse(Insert(LNonce, 5000), 'second use');
  CheckTrue(Insert(Nonce, 5000), 'another token');
end;

procedure TTestQuicTokenLog.TestConversionKeepsEveryNonce;
var
  LNonces: array of TBytes;
  LI: Int32;
begin
  // a 64 KiB log holds 512 nonces a period exactly
  SetLength(LNonces, 700);
  for LI := 0 to High(LNonces) do
  begin
    LNonces[LI] := Nonce;
    Insert(LNonces[LI], 5000);
  end;
  for LI := 0 to High(LNonces) do
    CheckFalse(Insert(LNonces[LI], 5000), Format('nonce %d taken again', [LI]));
end;

procedure TTestQuicTokenLog.TestAFreshNonceIsAcceptedAfterConversion;
var
  LI, LAccepted: Int32;
begin
  for LI := 1 to 700 do
    Insert(Nonce, 5000);
  LAccepted := 0;
  for LI := 1 to 100 do
    if Insert(Nonce, 5000) then
      Inc(LAccepted);
  CheckTrue(LAccepted >= 99, Format('%d of 100 fresh nonces accepted', [LAccepted]));
end;

procedure TTestQuicTokenLog.TestAnExpiryBeforeTheFirstPeriodIsRefused;
begin
  CheckTrue(Insert(Nonce, 6000), 'starts the first period at 6000');
  CheckFalse(Insert(Nonce, 5999), 'expires before it');
  CheckTrue(Insert(Nonce, 6000), 'at its start');
end;

procedure TTestQuicTokenLog.TestBothPeriodsHoldTheirNonces;
var
  LFirst, LSecond: TBytes;
begin
  LFirst := Nonce;
  LSecond := Nonce;
  CheckTrue(Insert(LFirst, 6000), 'first period');
  CheckTrue(Insert(LSecond, 7500), 'one period forward');
  CheckFalse(Insert(LFirst, 6000), 'the first period still holds');
  CheckFalse(Insert(LSecond, 7500), 'the second period holds');
end;

procedure TTestQuicTokenLog.TestTwoPeriodsForwardKeepsTheSecond;
var
  LFirst, LSecond, LThird: TBytes;
begin
  LFirst := Nonce;
  LSecond := Nonce;
  LThird := Nonce;
  CheckTrue(Insert(LFirst, 6000), 'period of 6000');
  CheckTrue(Insert(LSecond, 7500), 'period of 7000');
  CheckTrue(Insert(LThird, 8500), 'two periods forward');
  CheckFalse(Insert(LSecond, 7500), 'the former second period is kept');
  CheckFalse(Insert(LThird, 8500), 'the new second period holds');
  CheckFalse(Insert(Nonce, 6999), 'the former first period is gone, and refused');
end;

procedure TTestQuicTokenLog.TestThreePeriodsForwardForgetsBoth;
var
  LNonce: TBytes;
begin
  LNonce := Nonce;
  CheckTrue(Insert(LNonce, 6000), 'period of 6000');
  CheckTrue(Insert(Nonce, 9000), 'three periods forward');
  CheckFalse(Insert(Nonce, 8999), 'the first period starts at the expiry');
  CheckTrue(Insert(LNonce, 9000), 'both filters were emptied');
end;

procedure TTestQuicTokenLog.TestArgumentsAreRefused;
var
  LI: Int32;
  LRaised: Boolean;
  LLog: IInterface;
begin
  for LI := 0 to 3 do
  begin
    LRaised := False;
    try
      case LI of
        0:
          LLog := TTokenLog.Create(TTokenLog.MinMaxBytes - 1, 10);
        1:
          LLog := TTokenLog.Create(-1, 10);
        2:
          LLog := TTokenLog.Create(TTokenLog.MinMaxBytes, 0);
        3:
          LLog := TTokenLog.Create(TTokenLog.MinMaxBytes, -5);
      end;
    except
      on EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, Format('case %d refused', [LI]));
  end;
end;

procedure TTestQuicTokenLog.TestOtherNonceLengthsAndNoLifetimeAreRefused;
var
  LNonce: TBytes;
begin
  LNonce := Nonce;
  SetLength(LNonce, 15);
  CheckFalse(Log.CheckAndInsert(LNonce, 1000, Lifetime), '15 bytes');
  SetLength(LNonce, 17);
  CheckFalse(Log.CheckAndInsert(LNonce, 1000, Lifetime), '17 bytes');
  CheckFalse(Log.CheckAndInsert(Nonce, 1000, 0), 'no lifetime');
  CheckEquals(0, Log.AllocatedBytes, 'nothing touched the log');
end;

procedure TTestQuicTokenLog.TestMemoryStaysWithinItsBound;
var
  LI: Int32;
begin
  // both periods, through their conversions
  for LI := 1 to 3000 do
  begin
    if (LI and 1) = 0 then
      Insert(Nonce, 5000)
    else
      Insert(Nonce, 6000);
    CheckTrue((Log.AllocatedBytes <= Log.PeakAllocatedBytes) and
      (Log.PeakAllocatedBytes <= TTokenLog.MinMaxBytes), Format('after insert %d', [LI]));
  end;
  CheckTrue(Log.AllocatedBytes > 0, 'something is held');
end;

procedure TTestQuicTokenLog.TestThePeakCountsATableBeingGrown;
var
  LI: Int32;
begin
  // 16 entries hold 8; the ninth grows to 32 while the 16 are still held
  for LI := 1 to 9 do
    Insert(Nonce, 5000);
  CheckEquals(32 * 8, Log.AllocatedBytes);
  CheckEquals((16 + 32) * 8, Log.PeakAllocatedBytes);
end;

procedure TTestQuicTokenLog.TestTheStoreKeepsTheNewestTokensOfEachServer;
var
  LStore: ITokenStore;
  LToken: TBytes;
begin
  LStore := TTokenStore.Create(4, 2) as ITokenStore;
  LStore.Store('a', TQuicVersions.V1, DecodeHex('01'));
  LStore.Store('a', TQuicVersions.V1, DecodeHex('02'));
  LStore.Store('a', TQuicVersions.V1, DecodeHex('03'));
  CheckTrue(LStore.TryTake('a', TQuicVersions.V1, LToken));
  CheckEqualBytes('the newest', DecodeHex('03'), LToken);
  CheckTrue(LStore.TryTake('a', TQuicVersions.V1, LToken));
  CheckEqualBytes('the one before', DecodeHex('02'), LToken);
  CheckFalse(LStore.TryTake('a', TQuicVersions.V1, LToken), 'the oldest gave way');
end;

procedure TTestQuicTokenLog.TestTheStoreGivesATokenOfItsVersionOnce;
var
  LStore: ITokenStore;
  LToken: TBytes;
begin
  LStore := TTokenStore.Create(4, 2) as ITokenStore;
  LStore.Store('a', TQuicVersions.V1, DecodeHex('01'));
  CheckFalse(LStore.TryTake('a', TQuicVersions.V2, LToken), 'another version');
  CheckFalse(LStore.TryTake('b', TQuicVersions.V1, LToken), 'another server');
  CheckTrue(LStore.TryTake('a', TQuicVersions.V1, LToken), 'its own');
  CheckFalse(LStore.TryTake('a', TQuicVersions.V1, LToken), 'once');
end;

procedure TTestQuicTokenLog.TestTheStoreForgetsTheServerUsedLongestAgo;
var
  LStore: ITokenStore;
  LToken: TBytes;
begin
  LStore := TTokenStore.Create(2, 2) as ITokenStore;
  LStore.Store('a', TQuicVersions.V1, DecodeHex('01'));
  LStore.Store('b', TQuicVersions.V1, DecodeHex('02'));
  LStore.Store('a', TQuicVersions.V1, DecodeHex('03'));
  LStore.Store('c', TQuicVersions.V1, DecodeHex('04'));
  CheckFalse(LStore.TryTake('b', TQuicVersions.V1, LToken), 'b was used longest ago');
  CheckTrue(LStore.TryTake('a', TQuicVersions.V1, LToken), 'a stays');
  CheckTrue(LStore.TryTake('c', TQuicVersions.V1, LToken), 'c stays');
end;

procedure TTestQuicTokenLog.TestTheStoreRemembersTicketVersions;
var
  LStore: ITokenStore;
  LVersion: UInt32;
begin
  LStore := TTokenStore.Create(2, 2) as ITokenStore;
  CheckFalse(LStore.TryGetTicketVersion('a', LVersion));
  LStore.RememberTicketVersion('a', TQuicVersions.V2);
  CheckTrue(LStore.TryGetTicketVersion('a', LVersion));
  CheckEqualsUInt64(TQuicVersions.V2, LVersion);
  LStore.RememberTicketVersion('a', TQuicVersions.V1);
  CheckTrue(LStore.TryGetTicketVersion('a', LVersion));
  CheckEqualsUInt64(TQuicVersions.V1, LVersion, 'the latest');
end;

procedure TTestQuicTokenLog.TestTheStoreKeysAServerByItsCanonicalName;
var
  LStore: ITokenStore;
  LToken: TBytes;
  LVersion: UInt32;
begin
  LStore := TTokenStore.Create(4, 2) as ITokenStore;
  LStore.Store('Example.COM.', TQuicVersions.V1, DecodeHex('01'));
  LStore.RememberTicketVersion('example.com', TQuicVersions.V2);
  CheckTrue(LStore.TryGetTicketVersion('EXAMPLE.com.', LVersion), 'a ticket version');
  CheckEqualsUInt64(TQuicVersions.V2, LVersion);
  CheckFalse(LStore.TryTake('example.org', TQuicVersions.V1, LToken), 'another name');
  CheckFalse(LStore.TryTake('example.com..', TQuicVersions.V1, LToken), 'two dots');
  CheckTrue(LStore.TryTake('example.com', TQuicVersions.V1, LToken), 'one server');
  CheckEqualBytes('its token', DecodeHex('01'), LToken);
  // the names of one server take one place of the store
  LStore := TTokenStore.Create(2, 2) as ITokenStore;
  LStore.Store('a.test', TQuicVersions.V1, DecodeHex('01'));
  LStore.Store('A.test.', TQuicVersions.V1, DecodeHex('02'));
  LStore.Store('b.test', TQuicVersions.V1, DecodeHex('03'));
  CheckTrue(LStore.TryTake('a.test', TQuicVersions.V1, LToken), 'a stays');
  CheckEqualBytes('the newest of a', DecodeHex('02'), LToken);
  CheckTrue(LStore.TryTake('B.TEST', TQuicVersions.V1, LToken), 'b stays');
  // an IP literal is one server whatever its spelling
  LStore := TTokenStore.Create(16, 2) as ITokenStore;
  LStore.Store('::1', TQuicVersions.V1, DecodeHex('0a'));
  CheckTrue(LStore.TryTake('[::1]', TQuicVersions.V1, LToken), 'brackets');
  LStore.Store('0::1', TQuicVersions.V1, DecodeHex('0b'));
  CheckTrue(LStore.TryTake('[0:0:0:0:0:0:0:1]', TQuicVersions.V1, LToken), 'spelling');
  CheckEqualBytes('the token of 0::1', DecodeHex('0b'), LToken);
  LStore.Store('[2001:DB8::1]', TQuicVersions.V1, DecodeHex('0c'));
  CheckTrue(LStore.TryTake('2001:db8:0::1', TQuicVersions.V1, LToken), 'case and zeros');
  LStore.Store('192.0.2.1', TQuicVersions.V1, DecodeHex('0d'));
  CheckTrue(LStore.TryTake('192.0.2.1.', TQuicVersions.V1, LToken), 'a dotted quad, a dot');
  CheckFalse(LStore.TryTake('192.0.2.2', TQuicVersions.V1, LToken), 'another address');
  // brackets mean something only around an IPv6 literal
  LStore.Store('a.test', TQuicVersions.V1, DecodeHex('0e'));
  CheckFalse(LStore.TryTake('[a.test]', TQuicVersions.V1, LToken), 'a bracketed name');
  CheckFalse(LStore.TryTake('[192.0.2.1]', TQuicVersions.V1, LToken), 'a bracketed quad');
  CheckFalse(LStore.TryTake('[]', TQuicVersions.V1, LToken), 'empty brackets');
  CheckTrue(LStore.TryTake('a.test', TQuicVersions.V1, LToken), 'the bare name');
  // a zone is cut, as the connect by host does
  LStore.Store('fe80::1%3', TQuicVersions.V1, DecodeHex('0f'));
  CheckTrue(LStore.TryTake('FE80:0::1%7', TQuicVersions.V1, LToken), 'a zone');
  LStore.Store('[fe80::1%3]', TQuicVersions.V1, DecodeHex('10'));
  CheckTrue(LStore.TryTake('fe80::1', TQuicVersions.V1, LToken), 'a bracketed zone');
  // a percent sign in a name that is no IP literal stays in it
  LStore.Store('a%b', TQuicVersions.V1, DecodeHex('12'));
  CheckFalse(LStore.TryTake('a', TQuicVersions.V1, LToken), 'the name before the percent sign');
  CheckTrue(LStore.TryTake('a%b', TQuicVersions.V1, LToken), 'the whole name');
  // an IPv4-mapped literal is a server of its own
  LStore.Store('::ffff:1.2.3.4', TQuicVersions.V1, DecodeHex('11'));
  CheckFalse(LStore.TryTake('1.2.3.4', TQuicVersions.V1, LToken), 'the IPv4 address');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicTokenLog);
{$ELSE}
  RegisterTest(TTestQuicTokenLog.Suite);
{$ENDIF FPC}

end.
