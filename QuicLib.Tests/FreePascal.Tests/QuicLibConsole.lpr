program QuicLibConsole;

{$mode objfpc}{$H+}

uses
  {$IFDEF UNIX}cthreads, cwstring,{$ENDIF}
  SysUtils,
  fpcunit,
  consoletestrunner,
  SupportQuicResourceLoader,
  SupportQuicCrypto,
  SupportQuicAllocationCounter,
  QuicLibTestBase,
  MockQuicCrypto,
  QuicVarIntTests,
  QuicReaderWriterTests,
  BinaryPrimitivesTests,
  IpLiteralTests,
  DataEncodingTests,
  ArrayUtilitiesTests,
  QuicSecurityTests,
  DefaultQuicCryptoProviderTests,
  QuicProtectionVectorTests,
  QuicHeaderProtectionTests,
  QuicKeyUpdateDerivationTests,
  QuicRetryIntegrityTests,
  QuicAllocationTests,
  QuicPacketNumberTests,
  QuicPacketHeaderTests,
  QuicFrameRoundTripTests,
  QuicFrameMalformedTests,
  QuicWireLengthTests,
  QuicTransportParameterTests,
  QuicVersionInformationTests,
  SupportQuicTls,
  MockQuicTls,
  QuicTlsSeamTests,
  QuicCryptoStreamTests,
  DefaultQuicTlsTests,
  QuicLibFacadeTests,
  QuicConfigBuilderTests,
  SupportQuicRecovery,
  QuicRttEstimatorTests,
  QuicSentPacketsTests,
  QuicLossDetectionTests,
  QuicPtoTests,
  QuicPersistentCongestionTests,
  QuicAckManagerTests,
  QuicNewRenoTests,
  QuicCubicTests,
  QuicBbrTests,
  QuicDeliveryRateTests,
  QuicPathMtuTests,
  QuicPacerTests,
  QuicRecoveryPropertyTests,
  MockQuicClock,
  SupportQuicLinkSimulator,
  SupportQuicPair,
  QuicHandshakeTests,
  QuicHandshakeLossTests,
  SupportQuicWire,
  QuicAmplificationTests,
  QuicCoalescingTests,
  QuicKeyDiscardTests,
  QuicCloseTests,
  QuicIdleTimeoutTests,
  QuicDatagramFrameTests,
  QuicDatagramTests,
  QuicPathValidationTests,
  QuicClientMigrationTests,
  QuicPreferredAddressTests,
  QuicRebindingTests,
  QuicEcnTests,
  QuicHostileInputTests,
  QuicHostLookupTests,
  QuicHostResolverTests,
  QuicPeerVerdictTests,
  QuicSpanSetTests,
  QuicAssemblerTests,
  QuicFlowControlTests,
  SupportQuicStreams,
  QuicStreamStateTests,
  QuicStreamLimitTests,
  QuicStreamResetTests,
  QuicStreamPriorityTests,
  QuicStreamTransferTests,
  MockQuicRandom,
  QuicTokenLogTests,
  QuicTokenCodecTests,
  QuicConnectionIdTests,
  SupportQuicEndpoint,
  QuicEndpointRoutingTests,
  QuicRetryTests,
  QuicQlogTests,
  SupportQuicQlog,
  QuicNewTokenTests,
  QuicStatelessResetTests,
  QuicVersionNegotiationTests,
  QuicCompatibleUpgradeTests,
  QuicDriverTests,
  QuicSystemTimeTests,
  DynamicLibraryTests,
  SupportQuicForge,
  QuicKeyUpdateTests,
  QuicAeadLimitTests,
  QuicZeroRttTests,
  QuicZeroRttRejectTests,
  SupportQuicNet,
  SupportQuicNetEngine,
  QuicUdpLoopbackTests,
  QuicSocketControlTests,
  QuicNetInMemoryTests,
  QuicNetEngineTests,
  QuicNetLoopbackTests,
  QuicNetShutdownTests,
  QuicNetStreamAdapterTests,
  QuicAddressTests,
  QuicInteropTests;

type
  TQuicLibConsoleTestRunner = class(TTestRunner)
  strict private const
    RepeatFlag = 'repeat';
  protected
    procedure WriteCustomHelp; override;
    procedure AppendLongOpts; override;
    procedure DoTestRun(ATest: TTest); override;
  end;

procedure TQuicLibConsoleTestRunner.WriteCustomHelp;
begin
  Writeln('  --', RepeatFlag, '=N   run the suite N times in this process; fails if any pass fails (a report file keeps the last pass)');
end;

procedure TQuicLibConsoleTestRunner.AppendLongOpts;
begin
  inherited AppendLongOpts;
  LongOpts.Add(RepeatFlag + ':');
end;

procedure TQuicLibConsoleTestRunner.DoTestRun(ATest: TTest);
var
  LPasses, LPass, LExitCode: Integer;
begin
  LPasses := 1;
  if HasOption(RepeatFlag) then
    LPasses := StrToIntDef(GetOptionValue(RepeatFlag), 1);
  if LPasses < 1 then
    LPasses := 1;
  LExitCode := 0;
  for LPass := 1 to LPasses do
  begin
    if LPasses > 1 then
      Writeln(StdErr, 'run ', LPass, '/', LPasses);
    inherited DoTestRun(ATest);
    LExitCode := LExitCode or ExitCode;
  end;
  ExitCode := LExitCode;
end;

var
  Application: TQuicLibConsoleTestRunner;

begin
  DefaultRunAllTests := True;
  DefaultFormat := TFormat.fPlain;
  Application := TQuicLibConsoleTestRunner.Create(nil);
  Application.Initialize;
  // stderr keeps --format=xml output clean
  Writeln(StdErr, 'providers: ', TSupportQuicCrypto.Describe);
  Application.Run;
  Application.Free;
end.
