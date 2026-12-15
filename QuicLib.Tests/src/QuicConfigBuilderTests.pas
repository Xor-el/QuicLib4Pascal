{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicConfigBuilderTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

uses
  QlpTokenCodec,
  QlpITokenCodec,
  SysUtils,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicVersions,
  QlpIQuicCryptoProvider,
  QlpIQuicTls,
  QlpIQuicConfig,
  QlpICongestionController,
  QlpNewRenoController,
  QlpIQuicTraceSink,
  QlpQuicConfigBuilders,
  QlpQuicSecretBuffer,
  QlpIConnectionIdGenerator,
  QlpITokenLog,
  QlpITokenStore,
  QlpQuicEndpointTypes,
  MockQuicCrypto,
  MockQuicTls,
  SupportQuicEndpoint,
  QuicLibTestBase;

type
  /// <summary>A factory of NewReno controllers that says they need pacing.</summary>
  TPacedControllerFactory = class(TInterfacedObject, ICongestionControllerFactory)
  public
    function CreateController(AMaxUdpPayloadSize: Int32): ICongestionController;
    function RequiresPacing: Boolean;
  end;

  /// <summary>The config builders: their defaults, their refusals and that what Build returns
  /// does not change.</summary>
  TTestQuicConfigBuilders = class(TQuicLibTestCaseBase)
  strict private
  var
    FCrypto: IQuicCryptoProvider;
    FTransport: IQuicTransportConfigBuilder;
    FEndpoint: IQuicEndpointConfigBuilder;
    procedure CheckRefusedVersions(const AVersions: TArray<UInt32>; const AName: string);
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestTransportDefaults;
    procedure TestTransportDefaultsToCubic;
    procedure TestCongestionAndPacingAreKept;
    procedure TestTheSuppliedControllersDoNotRequirePacing;
    procedure TestAControllerThatRequiresPacingIsRefusedWithoutIt;
    procedure TestTransportValuesAreKept;
    procedure TestTransportRangesAtTheirLimits;
    procedure TestTransportRangesBeyondTheirLimits;
    procedure TestBuiltTransportDoesNotChange;
    procedure TestEndpointDefaultsToBothVersions;
    procedure TestEndpointRefusesBadVersionLists;
    procedure TestEndpointCopiesTheVersionList;
    procedure TestNilArgumentsAreRefused;
    procedure TestClientDefaults;
    procedure TestServerDefaultsAndCopies;
    procedure TestConnectionSettingDefaults;
    procedure TestConnectionSettingsAreKept;
    procedure TestConnectionSettingsAtTheirLimits;
    procedure TestEndpointRoleDefaults;
    procedure TestTokenAndIncomingDefaults;
    procedure TestTimeSettingsOutOfRangeAreRefused;
    procedure TestTheTokenSettersExcludeEachOther;
    procedure TestIncomingLimitsAreRefusedOutOfRange;
    procedure TestEndpointRoleOverridesAreRefused;
    procedure TestPreferredAddressesAreKeptOrRefused;
  end;

implementation

{ TPacedControllerFactory }

function TPacedControllerFactory.CreateController(
  AMaxUdpPayloadSize: Int32): ICongestionController;
begin
  Result := TNewRenoController.Create(AMaxUdpPayloadSize);
end;

function TPacedControllerFactory.RequiresPacing: Boolean;
begin
  Result := True;
end;

{ TTestQuicConfigBuilders }

procedure TTestQuicConfigBuilders.SetUp;
begin
  inherited SetUp;
  FCrypto := TMockQuicCryptoProvider.Create as IQuicCryptoProvider;
  FTransport := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  FEndpoint := TQuicEndpointConfigBuilder.Create(FCrypto) as IQuicEndpointConfigBuilder;
end;

procedure TTestQuicConfigBuilders.TearDown;
begin
  FEndpoint := nil;
  FTransport := nil;
  FCrypto := nil;
  inherited TearDown;
end;

procedure TTestQuicConfigBuilders.TestTransportDefaults;
var
  LConfig: IQuicTransportConfig;
begin
  LConfig := FTransport.Build;
  CheckEqualsUInt64(10000000, LConfig.ConnectionWindow, 'connection window');
  CheckEqualsUInt64(1250000, LConfig.StreamWindow, 'stream window');
  CheckEqualsUInt64(100, LConfig.MaxStreamsBidi, 'bidi');
  CheckEqualsUInt64(100, LConfig.MaxStreamsUni, 'uni');
  CheckEqualsUInt64(10000000, LConfig.SendBufferLimit, 'send buffer');
  CheckEqualsUInt64(30000, LConfig.MaxIdleTimeoutMs, 'idle');
  CheckEqualsUInt64(333, LConfig.InitialRttMs, 'initial rtt');
  CheckEqualsUInt64(3, LConfig.AckDelayExponent, 'exponent');
  CheckEqualsUInt64(25, LConfig.MaxAckDelayMs, 'ack delay');
  CheckEqualsUInt64(5, LConfig.ActiveConnectionIdLimit, 'connection IDs');
  CheckEquals(16384, LConfig.CryptoBufferLimit, 'crypto buffer');
  CheckTrue(LConfig.Pacing, 'paced');
end;

procedure TTestQuicConfigBuilders.TestTransportDefaultsToCubic;
var
  LFactory: ICongestionControllerFactory;
  LController: ICongestionController;
begin
  LFactory := FTransport.Build.Congestion;
  LController := LFactory.CreateController(1200);
  // the initial window of RFC 9002 7.2, cut to seven tenths by a loss as Cubic does
  CheckEqualsUInt64(12000, UInt64(LController.CongestionWindow), 'initial window');
  LController.OnCongestionEvent(10, 5, False, False, 1200);
  CheckEqualsUInt64(8400, UInt64(LController.CongestionWindow), 'seven tenths');
end;

procedure TTestQuicConfigBuilders.TestCongestionAndPacingAreKept;
var
  LFactory: ICongestionControllerFactory;
  LConfig: IQuicTransportConfig;
begin
  LFactory := TNewRenoControllerFactory.Create as ICongestionControllerFactory;
  FTransport.WithCongestion(LFactory).WithPacing(False);
  LConfig := FTransport.Build;
  CheckTrue(LConfig.Congestion = LFactory, 'the factory');
  CheckFalse(LConfig.Pacing, 'not paced');
  FTransport.WithPacing(True);
  CheckFalse(LConfig.Pacing, 'unchanged');
  CheckTrue(FTransport.Build.Pacing, 'paced again');
end;

procedure TTestQuicConfigBuilders.TestTheSuppliedControllersDoNotRequirePacing;
begin
  CheckFalse(FTransport.Build.Congestion.RequiresPacing, 'Cubic');
  CheckFalse((TNewRenoControllerFactory.Create as ICongestionControllerFactory).RequiresPacing,
    'NewReno');
  // so that they build with pacing off
  FTransport.WithPacing(False);
  CheckFalse(FTransport.Build.Pacing, 'Cubic, not paced');
  FTransport.WithCongestion(TNewRenoControllerFactory.Create as ICongestionControllerFactory);
  CheckFalse(FTransport.Build.Pacing, 'NewReno, not paced');
end;

procedure TTestQuicConfigBuilders.TestAControllerThatRequiresPacingIsRefusedWithoutIt;
var
  LRaised: Boolean;
begin
  FTransport.WithCongestion(TPacedControllerFactory.Create as ICongestionControllerFactory);
  CheckTrue(FTransport.Build.Pacing, 'built with pacing');
  FTransport.WithPacing(False);
  LRaised := False;
  try
    FTransport.Build;
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'refused at Build');
  // the builder is unchanged by the refusal
  FTransport.WithPacing(True);
  CheckTrue(FTransport.Build.Pacing, 'built again');
  // and the order of the two calls does not matter
  FTransport.WithCongestion(TNewRenoControllerFactory.Create as ICongestionControllerFactory);
  FTransport.WithPacing(False);
  FTransport.WithCongestion(TPacedControllerFactory.Create as ICongestionControllerFactory);
  LRaised := False;
  try
    FTransport.Build;
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'refused, whichever was set last');
end;

procedure TTestQuicConfigBuilders.TestTransportValuesAreKept;
var
  LConfig: IQuicTransportConfig;
begin
  FTransport.WithConnectionWindow(1).WithStreamWindow(2).WithMaxStreamsBidi(3)
    .WithMaxStreamsUni(4).WithMaxIdleTimeoutMs(5).WithInitialRttMs(6).WithAckDelayExponent(7)
    .WithMaxAckDelayMs(8).WithActiveConnectionIdLimit(9).WithCryptoBufferLimit(5000)
    .WithSendBufferLimit(10);
  LConfig := FTransport.Build;
  CheckEqualsUInt64(10, LConfig.SendBufferLimit, 'send buffer');
  CheckEqualsUInt64(1, LConfig.ConnectionWindow, 'connection window');
  CheckEqualsUInt64(2, LConfig.StreamWindow, 'stream window');
  CheckEqualsUInt64(3, LConfig.MaxStreamsBidi, 'bidi');
  CheckEqualsUInt64(4, LConfig.MaxStreamsUni, 'uni');
  CheckEqualsUInt64(5, LConfig.MaxIdleTimeoutMs, 'idle');
  CheckEqualsUInt64(6, LConfig.InitialRttMs, 'initial rtt');
  CheckEqualsUInt64(7, LConfig.AckDelayExponent, 'exponent');
  CheckEqualsUInt64(8, LConfig.MaxAckDelayMs, 'ack delay');
  CheckEqualsUInt64(9, LConfig.ActiveConnectionIdLimit, 'connection IDs');
  CheckEquals(5000, LConfig.CryptoBufferLimit, 'crypto buffer');
end;

procedure TTestQuicConfigBuilders.TestTransportRangesAtTheirLimits;
begin
  FTransport.WithConnectionWindow(UInt64(4611686018427387903))
    .WithStreamWindow(UInt64(4611686018427387903))
    .WithMaxStreamsBidi(UInt64(1) shl 60).WithMaxStreamsUni(UInt64(1) shl 60)
    .WithMaxIdleTimeoutMs(UInt64(4611686018427387903)).WithInitialRttMs(1)
    .WithKeepAliveIntervalMs(UInt64(4611686018427387903) div 1000)
    .WithAckDelayExponent(20).WithMaxAckDelayMs(16383).WithActiveConnectionIdLimit(2)
    .WithCryptoBufferLimit(4096).WithSendBufferLimit(UInt64(4611686018427387903));
  CheckTrue(FTransport.Build <> nil, 'accepted');
  FTransport.WithInitialRttMs(1099511627);
  CheckEqualsUInt64(1099511627, FTransport.Build.InitialRttMs, 'the largest initial RTT');
  FTransport.WithCryptoBufferLimit(1048576);
  CheckEquals(1048576, FTransport.Build.CryptoBufferLimit, 'the largest CRYPTO buffer');
  FTransport.WithActiveConnectionIdLimit(1024);
  CheckEqualsUInt64(1024, FTransport.Build.ActiveConnectionIdLimit,
    'the largest connection ID limit');
end;

procedure TTestQuicConfigBuilders.TestTransportRangesBeyondTheirLimits;
var
  LI: Int32;
  LRaised: Boolean;
begin
  for LI := 0 to 15 do
  begin
    LRaised := False;
    try
      case LI of
        15:
          FTransport.WithKeepAliveIntervalMs((UInt64(4611686018427387903) div 1000) + 1);
        14:
          FTransport.WithInitialRttMs(1099511628);
        13:
          FTransport.WithActiveConnectionIdLimit(1025);
        12:
          FTransport.WithSendBufferLimit(UInt64(1) shl 62);
        0:
          FTransport.WithConnectionWindow(UInt64(1) shl 62);
        1:
          FTransport.WithStreamWindow(UInt64(1) shl 62);
        2:
          FTransport.WithMaxStreamsBidi((UInt64(1) shl 60) + 1);
        3:
          FTransport.WithMaxStreamsUni((UInt64(1) shl 60) + 1);
        4:
          FTransport.WithMaxIdleTimeoutMs(UInt64(1) shl 62);
        5:
          FTransport.WithInitialRttMs(0);
        6:
          FTransport.WithAckDelayExponent(21);
        7:
          FTransport.WithMaxAckDelayMs(16384);
        8:
          FTransport.WithActiveConnectionIdLimit(1);
        9:
          FTransport.WithCryptoBufferLimit(4095);
        10:
          FTransport.WithCryptoBufferLimit(1048577);
        11:
          FTransport.WithCryptoBufferLimit(-1);
      end;
    except
      on EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, Format('case %d refused', [LI]));
  end;
end;

procedure TTestQuicConfigBuilders.TestBuiltTransportDoesNotChange;
var
  LConfig: IQuicTransportConfig;
begin
  LConfig := FTransport.Build;
  FTransport.WithConnectionWindow(1);
  CheckEqualsUInt64(10000000, LConfig.ConnectionWindow, 'unchanged');
end;

procedure TTestQuicConfigBuilders.TestEndpointDefaultsToBothVersions;
var
  LConfig: IQuicEndpointConfig;
  LVersions: TArray<UInt32>;
begin
  LConfig := FEndpoint.Build;
  LVersions := LConfig.SupportedVersions;
  CheckEquals(2, System.Length(LVersions), 'two');
  CheckTrue((LVersions[0] = TQuicVersions.V1) and (LVersions[1] = TQuicVersions.V2),
    'version 1 first');
end;

procedure TTestQuicConfigBuilders.CheckRefusedVersions(const AVersions: TArray<UInt32>;
  const AName: string);
var
  LRaised: Boolean;
begin
  LRaised := False;
  try
    FEndpoint.WithSupportedVersions(AVersions);
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, AName);
end;

procedure TTestQuicConfigBuilders.TestEndpointRefusesBadVersionLists;
begin
  CheckRefusedVersions(nil, 'empty');
  CheckRefusedVersions(TArray<UInt32>.Create(UInt32($FF00001D)), 'unsupported');
  CheckRefusedVersions(TArray<UInt32>.Create(TQuicVersions.V1, TQuicVersions.V1), 'twice');
end;

procedure TTestQuicConfigBuilders.TestEndpointCopiesTheVersionList;
var
  LConfig: IQuicEndpointConfig;
  LGiven, LRead: TArray<UInt32>;
begin
  LGiven := TArray<UInt32>.Create(TQuicVersions.V2);
  FEndpoint.WithSupportedVersions(LGiven);
  LConfig := FEndpoint.Build;
  LGiven[0] := TQuicVersions.V1;
  LRead := LConfig.SupportedVersions;
  LRead[0] := 0;
  CheckTrue(LConfig.SupportedVersions[0] = TQuicVersions.V2, 'unchanged');
end;

procedure TTestQuicConfigBuilders.TestNilArgumentsAreRefused;
var
  LClientFactory: IQuicTlsClientFactory;
  LServerFactory: IQuicTlsServerFactory;
  LClient: IQuicClientConfigBuilder;
  LServer: IQuicServerConfigBuilder;
  LEndpoint: IQuicEndpointConfigBuilder;
  LI: Int32;
  LRaised: Boolean;
begin
  LClientFactory := TMockQuicTlsClientFactory.Create as IQuicTlsClientFactory;
  LServerFactory := TMockQuicTlsServerFactory.Create as IQuicTlsServerFactory;
  LClient := TQuicClientConfigBuilder.Create(LClientFactory) as IQuicClientConfigBuilder;
  LServer := TQuicServerConfigBuilder.Create(LServerFactory)
    as IQuicServerConfigBuilder;
  for LI := 0 to 6 do
  begin
    LRaised := False;
    try
      case LI of
        6:
          FTransport.WithCongestion(nil);
        0:
          LEndpoint := TQuicEndpointConfigBuilder.Create(nil) as IQuicEndpointConfigBuilder;
        1:
          LClient := TQuicClientConfigBuilder.Create(nil) as IQuicClientConfigBuilder;
        2:
          LServer := TQuicServerConfigBuilder.Create(nil) as IQuicServerConfigBuilder;
        3:
          LServer.WithTokenKey(nil);
        4:
          LClient.WithTransport(nil);
        5:
          LServer.WithTransport(nil);
      end;
    except
      on EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, Format('case %d refused', [LI]));
  end;
end;

procedure TTestQuicConfigBuilders.TestClientDefaults;
var
  LFactory: IQuicTlsClientFactory;
  LBuilder: IQuicClientConfigBuilder;
  LConfig: IQuicClientConfig;
  LRaised: Boolean;
begin
  LFactory := TMockQuicTlsClientFactory.Create as IQuicTlsClientFactory;
  LBuilder := TQuicClientConfigBuilder.Create(LFactory) as IQuicClientConfigBuilder;
  LConfig := LBuilder.Build;
  CheckTrue(LConfig.Version = TQuicVersions.V1, 'version 1');
  CheckTrue(LConfig.Tls = LFactory, 'the factory');
  CheckEqualsUInt64(30000, LConfig.Transport.MaxIdleTimeoutMs, 'a default transport');
  LBuilder.WithVersion(TQuicVersions.V2);
  CheckTrue(LBuilder.Build.Version = TQuicVersions.V2, 'version 2');
  LRaised := False;
  try
    LBuilder.WithVersion(UInt32($FF00001D));
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'an unsupported version');
end;

procedure TTestQuicConfigBuilders.TestServerDefaultsAndCopies;
var
  LFactory: IQuicTlsServerFactory;
  LBuilder: IQuicServerConfigBuilder;
  LConfig: IQuicServerConfig;
  LContext, LRead: TBytes;
begin
  LFactory := TMockQuicTlsServerFactory.Create as IQuicTlsServerFactory;
  LBuilder := TQuicServerConfigBuilder.Create(LFactory) as IQuicServerConfigBuilder;
  LConfig := LBuilder.Build;
  CheckFalse(LConfig.EarlyData, '0-RTT is the application''s choice');
  CheckTrue(LConfig.Migration, 'a client that moves is followed');
  CheckEquals(0, System.Length(LConfig.ApplicationEarlyDataContext), 'no context');
  CheckTrue(LConfig.Tls = LFactory, 'the factory');
  LContext := RepeatByte(7, 1000);
  LBuilder.WithEarlyData(True).WithApplicationEarlyDataContext(LContext);
  LConfig := LBuilder.Build;
  LContext[0] := 0;
  LRead := LConfig.ApplicationEarlyDataContext;
  LRead[1] := 0;
  CheckTrue(LConfig.EarlyData, 'accepted');
  LBuilder.WithMigration(False);
  CheckFalse(LBuilder.Build.Migration, 'switched off');
  CheckTrue(LConfig.Migration, 'a built configuration does not change');
  CheckEqualBytes('a copy of any size', RepeatByte(7, 1000), LConfig.ApplicationEarlyDataContext);
end;

procedure TTestQuicConfigBuilders.TestPreferredAddressesAreKeptOrRefused;

  function Address(AFamily: TQuicAddressFamily; ALast: Byte; APort: UInt16): TQuicAddress;
  begin
    Result := Default(TQuicAddress);
    Result.Family := AFamily;
    Result.Port := APort;
    if AFamily = TQuicAddressFamily.IPv4 then
      Result.Octets[3] := ALast
    else
      Result.Octets[15] := ALast;
  end;

var
  LBuilder: IQuicServerConfigBuilder;
  LClient: IQuicClientConfigBuilder;
  LConfig: IQuicServerConfig;
  LIpv4, LIpv6, LNone, LFirst, LSecond, LMapped: TQuicAddress;
  LI: Int32;
  LRaised: Boolean;
begin
  LBuilder := TQuicServerConfigBuilder.Create(
    TMockQuicTlsServerFactory.Create as IQuicTlsServerFactory)
    as IQuicServerConfigBuilder;
  LNone := Default(TQuicAddress);
  LIpv4 := Address(TQuicAddressFamily.IPv4, 1, 443);
  LIpv6 := Address(TQuicAddressFamily.IPv6, 1, 443);
  LConfig := LBuilder.Build;
  CheckTrue(LConfig.PreferredAddressIpv4.Family = TQuicAddressFamily.None, 'none unless set');
  CheckTrue(LConfig.PreferredAddressIpv6.Family = TQuicAddressFamily.None, 'of either family');
  LConfig := LBuilder.WithPreferredAddress(LNone, LIpv6).Build;
  CheckTrue(LConfig.PreferredAddressIpv4.Family = TQuicAddressFamily.None, 'one family');
  CheckEquals(443, Int32(LConfig.PreferredAddressIpv6.Port), 'IPv6 kept');
  LConfig := LBuilder.WithPreferredAddress(LIpv4, LNone).Build;
  CheckEquals(443, Int32(LConfig.PreferredAddressIpv4.Port), 'IPv4 kept');
  LMapped := LIpv6;
  LMapped.Octets[10] := $FF;
  LMapped.Octets[11] := $FF;
  for LI := 0 to 6 do
  begin
    LFirst := LIpv4;
    LSecond := LIpv6;
    case LI of
      0:
        begin
          LFirst := LNone;
          LSecond := LNone;
        end;
      1:
        LFirst := LIpv6;
      2:
        LSecond := LIpv4;
      3:
        LSecond := LMapped;
      4:
        LFirst.Port := 0;
      5:
        LFirst := Address(TQuicAddressFamily.IPv4, 0, 443);
      6:
        LSecond := Address(TQuicAddressFamily.IPv6, 0, 443);
    end;
    LRaised := False;
    try
      LBuilder.WithPreferredAddress(LFirst, LSecond);
    except
      on EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, Format('case %d is refused', [LI]));
  end;
  LClient := TQuicClientConfigBuilder.Create(
    TMockQuicTlsClientFactory.Create as IQuicTlsClientFactory) as IQuicClientConfigBuilder;
  CheckTrue(LClient.Build.PreferredAddressMigration, 'the client moves unless told not to');
  CheckFalse(LClient.WithPreferredAddressMigration(False).Build.PreferredAddressMigration,
    'switched off');
end;

procedure TTestQuicConfigBuilders.TestConnectionSettingDefaults;
var
  LTransport: IQuicTransportConfig;
  LEndpoint: IQuicEndpointConfig;
  LClientBuilder: IQuicClientConfigBuilder;
begin
  LTransport := FTransport.Build;
  CheckEqualsUInt64(10000, LTransport.VerdictDeadlineMs, 'verdict deadline');
  CheckEquals(16, LTransport.MaxBufferedEarlyPackets, 'early packets');
  CheckEqualsUInt64(0, LTransport.KeepAliveIntervalMs, 'no keep-alive');
  LEndpoint := FEndpoint.Build;
  CheckTrue(LEndpoint.Trace = nil, 'no tracing');
  CheckEquals(65527, LEndpoint.MaxReceiveUdpPayloadSize, 'UDP payload');
  CheckTrue(LEndpoint.GreaseQuicBit, 'greasing');
  LClientBuilder := TQuicClientConfigBuilder.Create(
    TMockQuicTlsClientFactory.Create as IQuicTlsClientFactory) as IQuicClientConfigBuilder;
  CheckEquals(8, LClientBuilder.Build.InitialDcidLength, 'connection ID length');
end;

procedure TTestQuicConfigBuilders.TestConnectionSettingsAreKept;
var
  LTransport: IQuicTransportConfig;
  LEndpoint: IQuicEndpointConfig;
  LFactory: IQuicTraceSinkFactory;
  LClientBuilder: IQuicClientConfigBuilder;
begin
  CheckEqualsUInt64(0, FTransport.Build.MaxDatagramFrameSize, 'no datagrams by default');
  FTransport.WithVerdictDeadlineMs(7000).WithMaxBufferedEarlyPackets(3)
    .WithKeepAliveIntervalMs(500).WithMaxDatagramFrameSize(1200);
  LTransport := FTransport.Build;
  CheckEqualsUInt64(1200, LTransport.MaxDatagramFrameSize, 'datagrams');
  CheckEqualsUInt64(7000, LTransport.VerdictDeadlineMs, 'verdict deadline');
  CheckEquals(3, LTransport.MaxBufferedEarlyPackets, 'early packets');
  CheckEqualsUInt64(500, LTransport.KeepAliveIntervalMs, 'keep-alive');
  LFactory := TSupportQuicTraces.Create;
  FEndpoint.WithTrace(LFactory).WithMaxReceiveUdpPayloadSize(1350).WithGreaseQuicBit(False);
  LEndpoint := FEndpoint.Build;
  CheckTrue(LEndpoint.Trace = LFactory, 'the trace factory');
  CheckEquals(1350, LEndpoint.MaxReceiveUdpPayloadSize, 'UDP payload');
  CheckFalse(LEndpoint.GreaseQuicBit, 'no greasing');
  LClientBuilder := TQuicClientConfigBuilder.Create(
    TMockQuicTlsClientFactory.Create as IQuicTlsClientFactory) as IQuicClientConfigBuilder;
  LClientBuilder.WithInitialDcidLength(20);
  CheckEquals(20, LClientBuilder.Build.InitialDcidLength, 'connection ID length');
end;

procedure TTestQuicConfigBuilders.TestConnectionSettingsAtTheirLimits;
var
  LClientBuilder: IQuicClientConfigBuilder;
  LI: Int32;
  LRaised: Boolean;
begin
  LClientBuilder := TQuicClientConfigBuilder.Create(
    TMockQuicTlsClientFactory.Create as IQuicTlsClientFactory) as IQuicClientConfigBuilder;
  FEndpoint.WithMaxReceiveUdpPayloadSize(1200);
  FEndpoint.WithMaxReceiveUdpPayloadSize(65527);
  FTransport.WithMaxBufferedEarlyPackets(0);
  for LI := 0 to 5 do
  begin
    LRaised := False;
    try
      case LI of
        2:
          FTransport.WithMaxDatagramFrameSize(UInt64(1) shl 62);
        0:
          FEndpoint.WithMaxReceiveUdpPayloadSize(1199);
        1:
          FEndpoint.WithMaxReceiveUdpPayloadSize(65528);
        3:
          FTransport.WithMaxBufferedEarlyPackets(-1);
        4:
          LClientBuilder.WithInitialDcidLength(7);
        5:
          LClientBuilder.WithInitialDcidLength(21);
      end;
    except
      on EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, Format('case %d refused', [LI]));
  end;
end;

procedure TTestQuicConfigBuilders.TestEndpointRoleDefaults;
var
  LConfig: IQuicEndpointConfig;
  LFactory: IConnectionIdGeneratorFactory;
  LGenerator: IConnectionIdGenerator;
  LStores: ITokenStoreFactory;
begin
  LConfig := FEndpoint.Build;
  LFactory := LConfig.ConnectionIdGenerator;
  LGenerator := LFactory.CreateGenerator;
  CheckEquals(8, LGenerator.CidLength, 'connection ID length');
  CheckTrue(LConfig.StatelessResetKey = nil, 'each endpoint draws its own reset key');
  CheckNotNull(LConfig.WallClock, 'a wall clock');
  LStores := LConfig.TokenStore;
  CheckNotNull(LStores, 'a token store factory');
  CheckTrue(LStores.CreateStore <> LStores.CreateStore, 'a store for each endpoint');
end;

procedure TTestQuicConfigBuilders.TestTokenAndIncomingDefaults;
var
  LFactory: IQuicTlsServerFactory;
  LBuilder: IQuicServerConfigBuilder;
  LConfig: IQuicServerConfig;
  LLogs: ITokenLogFactory;
begin
  LFactory := TMockQuicTlsServerFactory.Create as IQuicTlsServerFactory;
  LBuilder := TQuicServerConfigBuilder.Create(LFactory) as IQuicServerConfigBuilder;
  LConfig := LBuilder.Build;
  CheckTrue(LConfig.TokenCodec = nil, 'no codec set: each endpoint builds its own');
  CheckTrue(LConfig.TokenKey = nil, 'no key set');
  LLogs := LConfig.TokenLog;
  CheckTrue(LLogs.CreateLog <> LLogs.CreateLog, 'a log for each endpoint');
  CheckEqualsUInt64(15000, LConfig.RetryTokenLifetimeMs);
  CheckEqualsUInt64(1209600000, LConfig.NewTokenLifetimeMs);
  CheckFalse(LConfig.RetryRequired);
  CheckEquals(4096, LConfig.MaxIncoming);
  CheckEquals(65536, LConfig.IncomingBufferLimits.PerIncoming);
  CheckEquals(16777216, LConfig.IncomingBufferLimits.Total);
  CheckEquals(256, TQuicIncomingBufferLimits.HeldDatagramCharge);
  CheckEquals(LConfig.IncomingBufferLimits.PerIncoming,
    TQuicIncomingBufferLimits.Default.PerIncoming, 'the default is the builder default');
  CheckEquals(LConfig.IncomingBufferLimits.Total, TQuicIncomingBufferLimits.Default.Total,
    'and the total');
  CheckEquals(1456, TQuicIncomingBufferLimits.MinPerIncoming, 'the least per incoming');
end;

procedure TTestQuicConfigBuilders.TestTimeSettingsOutOfRangeAreRefused;
var
  LBuilder: IQuicServerConfigBuilder;
  LI: Int32;
  LRaised: Boolean;
begin
  LBuilder := TQuicServerConfigBuilder.Create(
    TMockQuicTlsServerFactory.Create as IQuicTlsServerFactory) as IQuicServerConfigBuilder;
  for LI := 0 to 4 do
  begin
    LRaised := False;
    try
      case LI of
        0:
          LBuilder.WithRetryTokenLifetimeMs(0);
        1:
          LBuilder.WithNewTokenLifetimeMs(0);
        2:
          LBuilder.WithRetryTokenLifetimeMs(UInt64(4611686018427387903) div 1000 + 1);
        3:
          LBuilder.WithNewTokenLifetimeMs(UInt64(4611686018427387903) div 1000 + 1);
        4:
          FTransport.WithVerdictDeadlineMs(UInt64(4611686018427387903) div 1000 + 1);
      end;
    except
      on EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, Format('case %d refused', [LI]));
  end;
  FTransport.WithVerdictDeadlineMs(0);
  CheckEqualsUInt64(0, FTransport.Build.VerdictDeadlineMs, '0 is no bound');
end;

procedure TTestQuicConfigBuilders.TestTheTokenSettersExcludeEachOther;
var
  LBuilder: IQuicServerConfigBuilder;
  LKey: TBytes;
  LRaised: Boolean;
  LConfig: IQuicServerConfig;
begin
  LBuilder := TQuicServerConfigBuilder.Create(
    TMockQuicTlsServerFactory.Create as IQuicTlsServerFactory) as IQuicServerConfigBuilder;
  LKey := nil;
  SetLength(LKey, 32);
  LRaised := False;
  try
    LBuilder.WithTokenKey(TQuicSecretBuffer.From(System.Copy(LKey, 0, 31)));
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'a short key is refused');
  LBuilder.WithTokenKey(TQuicSecretBuffer.From(LKey));
  LConfig := LBuilder.Build;
  CheckTrue(LConfig.TokenKey <> nil, 'the key is kept');
  LBuilder.WithTokenCodec(TTokenCodec.Create(FCrypto, TQuicSecretBuffer.From(LKey))
    as ITokenCodec);
  LRaised := False;
  try
    LBuilder.Build;
  except
    on EQuicArgumentException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'both setters are refused at Build');
end;

procedure TTestQuicConfigBuilders.TestIncomingLimitsAreRefusedOutOfRange;
var
  LFactory: IQuicTlsServerFactory;
  LBuilder: IQuicServerConfigBuilder;
  LLimits: TQuicIncomingBufferLimits;
  LI: Int32;
  LRaised: Boolean;
begin
  LFactory := TMockQuicTlsServerFactory.Create as IQuicTlsServerFactory;
  LBuilder := TQuicServerConfigBuilder.Create(LFactory) as IQuicServerConfigBuilder;
  LBuilder.WithMaxIncoming(1);
  LLimits.PerIncoming := 1456;
  LLimits.Total := 1456;
  LBuilder.WithIncomingBufferLimits(LLimits);
  for LI := 0 to 2 do
  begin
    LRaised := False;
    LLimits.PerIncoming := 1456;
    LLimits.Total := 1456;
    try
      case LI of
        0:
          LBuilder.WithMaxIncoming(0);
        1:
          begin
            LLimits.PerIncoming := 1455;
            LBuilder.WithIncomingBufferLimits(LLimits);
          end;
        2:
          begin
            LLimits.PerIncoming := 1457;
            LBuilder.WithIncomingBufferLimits(LLimits);
          end;
      end;
    except
      on EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, Format('case %d refused', [LI]));
  end;
end;

procedure TTestQuicConfigBuilders.TestEndpointRoleOverridesAreRefused;
var
  LFactory: IQuicTlsServerFactory;
  LBuilder: IQuicServerConfigBuilder;
  LI: Int32;
  LRaised: Boolean;
begin
  LFactory := TMockQuicTlsServerFactory.Create as IQuicTlsServerFactory;
  LBuilder := TQuicServerConfigBuilder.Create(LFactory) as IQuicServerConfigBuilder;
  for LI := 0 to 7 do
  begin
    LRaised := False;
    try
      case LI of
        0:
          FEndpoint.WithConnectionIdGenerator(nil);
        1:
          FEndpoint.WithStatelessResetKey(nil);
        2:
          FEndpoint.WithStatelessResetKey(TQuicSecretBuffer.From(RepeatByte(1, 15)));
        3:
          FEndpoint.WithWallClock(nil);
        4:
          FEndpoint.WithTokenStore(nil);
        5:
          LBuilder.WithTokenCodec(nil);
        6:
          LBuilder.WithTokenKey(nil);
        7:
          LBuilder.WithTokenLog(nil);
      end;
    except
      on EQuicArgumentException do
        LRaised := True;
    end;
    CheckTrue(LRaised, Format('case %d refused', [LI]));
  end;
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicConfigBuilders);
{$ELSE}
  RegisterTest(TTestQuicConfigBuilders.Suite);
{$ENDIF FPC}

end.
