program QuicLib.Tests;
{

  Delphi DUnit Test Project
  -------------------------
  This project contains the DUnit test framework and the GUI/Console test
  runners. Add "CONSOLE_TESTRUNNER" to the conditional defines entry in the
  project options to use the console test runner. Otherwise the GUI test runner
  will be used by default. "TESTINSIGHT" runs only under the TestInsight IDE plugin.

}

{$WARN DUPLICATE_CTOR_DTOR OFF}

{$IFNDEF TESTINSIGHT}
  {$IFDEF CONSOLE_TESTRUNNER}
    {$APPTYPE CONSOLE}
  {$ENDIF}
{$ENDIF}

uses

  {$IFDEF TESTINSIGHT}
  TestInsight.DUnit,
  {$ELSE}
  SysUtils,
  Forms,
  TestFramework,
  GUITestRunner,
  TextTestRunner,
  {$ENDIF}
  QlpQuicExceptions in '..\..\QuicLib\src\Common\QlpQuicExceptions.pas',
  QlpQuicCommonTypes in '..\..\QuicLib\src\Common\QlpQuicCommonTypes.pas',
  QlpQuicVersions in '..\..\QuicLib\src\Common\QlpQuicVersions.pas',
  QlpQuicTransportErrorCodes in '..\..\QuicLib\src\Common\QlpQuicTransportErrorCodes.pas',
  QlpArrayUtilities in '..\..\QuicLib\src\Common\QlpArrayUtilities.pas',
  QlpBitOperations in '..\..\QuicLib\src\Common\QlpBitOperations.pas',
  QlpBinaryPrimitives in '..\..\QuicLib\src\Common\QlpBinaryPrimitives.pas',
  QlpIpLiteral in '..\..\QuicLib\src\Common\QlpIpLiteral.pas',
  QlpDataEncoding in '..\..\QuicLib\src\Common\QlpDataEncoding.pas',
  QlpQuicVarInt in '..\..\QuicLib\src\Common\QlpQuicVarInt.pas',
  QlpQuicReader in '..\..\QuicLib\src\Common\QlpQuicReader.pas',
  QlpQuicWriter in '..\..\QuicLib\src\Common\QlpQuicWriter.pas',
  QlpIQuicSecretBuffer in '..\..\QuicLib\src\Interfaces\Security\QlpIQuicSecretBuffer.pas',
  QlpQuicSecureMemory in '..\..\QuicLib\src\Security\QlpQuicSecureMemory.pas',
  QlpQuicSecretBuffer in '..\..\QuicLib\src\Security\QlpQuicSecretBuffer.pas',
  QlpQuicCryptoTypes in '..\..\QuicLib\src\Crypto\QlpQuicCryptoTypes.pas',
  QlpIQuicCryptoProvider in '..\..\QuicLib\src\Interfaces\Crypto\QlpIQuicCryptoProvider.pas',
  QlpDefaultQuicCryptoProvider in '..\..\QuicLib\src\Crypto\Backends\QlpDefaultQuicCryptoProvider.pas',
  QlpCipherSuiteFacts in '..\..\QuicLib\src\Protection\QlpCipherSuiteFacts.pas',
  QlpQuicHkdfLabel in '..\..\QuicLib\src\Protection\QlpQuicHkdfLabel.pas',
  QlpVersionCrypto in '..\..\QuicLib\src\Protection\QlpVersionCrypto.pas',
  QlpPacketKeyDerivation in '..\..\QuicLib\src\Protection\QlpPacketKeyDerivation.pas',
  QlpKeyPhaseState in '..\..\QuicLib\src\Protection\QlpKeyPhaseState.pas',
  QlpHeaderProtection in '..\..\QuicLib\src\Protection\QlpHeaderProtection.pas',
  QlpRetryIntegrity in '..\..\QuicLib\src\Protection\QlpRetryIntegrity.pas',
  QlpPacketNumber in '..\..\QuicLib\src\Packet\QlpPacketNumber.pas',
  QlpQuicPacketHeader in '..\..\QuicLib\src\Packet\QlpQuicPacketHeader.pas',
  QlpCoalescedDatagram in '..\..\QuicLib\src\Packet\QlpCoalescedDatagram.pas',
  QlpQuicVersionNegotiationPacket in '..\..\QuicLib\src\Packet\QlpQuicVersionNegotiationPacket.pas',
  QlpQuicRetryPacket in '..\..\QuicLib\src\Packet\QlpQuicRetryPacket.pas',
  QlpPacketBuilder in '..\..\QuicLib\src\Packet\QlpPacketBuilder.pas',
  QlpQuicFrameTypes in '..\..\QuicLib\src\Frame\QlpQuicFrameTypes.pas',
  QlpAckRanges in '..\..\QuicLib\src\Frame\QlpAckRanges.pas',
  QlpQuicFrame in '..\..\QuicLib\src\Frame\QlpQuicFrame.pas',
  QlpQuicFrameReader in '..\..\QuicLib\src\Frame\QlpQuicFrameReader.pas',
  QlpQuicFrameWriter in '..\..\QuicLib\src\Frame\QlpQuicFrameWriter.pas',
  QlpQuicTransportParameterIds in '..\..\QuicLib\src\TransportParameters\QlpQuicTransportParameterIds.pas',
  QlpQuicVersionInformation in '..\..\QuicLib\src\TransportParameters\QlpQuicVersionInformation.pas',
  QlpQuicTransportParameters in '..\..\QuicLib\src\TransportParameters\QlpQuicTransportParameters.pas',
  QlpQuicTlsTypes in '..\..\QuicLib\src\Tls\QlpQuicTlsTypes.pas',
  QlpIQuicTls in '..\..\QuicLib\src\Interfaces\Tls\QlpIQuicTls.pas',
  QlpCryptoStreams in '..\..\QuicLib\src\CryptoStream\QlpCryptoStreams.pas',
  QlpDefaultQuicTls in '..\..\QuicLib\src\Tls\Backends\QlpDefaultQuicTls.pas',
  QlpQuicTimeMath in '..\..\QuicLib\src\Common\QlpQuicTimeMath.pas',
  QlpQuicCongestionTypes in '..\..\QuicLib\src\Congestion\QlpQuicCongestionTypes.pas',
  QlpRecoveryTypes in '..\..\QuicLib\src\Recovery\QlpRecoveryTypes.pas',
  QlpRttEstimator in '..\..\QuicLib\src\Recovery\QlpRttEstimator.pas',
  QlpSentPackets in '..\..\QuicLib\src\Recovery\QlpSentPackets.pas',
  QlpLossDetector in '..\..\QuicLib\src\Recovery\QlpLossDetector.pas',
  QlpDeliveryRate in '..\..\QuicLib\src\Recovery\QlpDeliveryRate.pas',
  QlpAckManager in '..\..\QuicLib\src\Recovery\QlpAckManager.pas',
  QlpEcnValidator in '..\..\QuicLib\src\Recovery\QlpEcnValidator.pas',
  QlpICongestionController in '..\..\QuicLib\src\Interfaces\Congestion\QlpICongestionController.pas',
  QlpNewRenoController in '..\..\QuicLib\src\Congestion\QlpNewRenoController.pas',
  QlpCubicController in '..\..\QuicLib\src\Congestion\QlpCubicController.pas',
  QlpBbrController in '..\..\QuicLib\src\Congestion\QlpBbrController.pas',
  QlpPacer in '..\..\QuicLib\src\Congestion\QlpPacer.pas',
  QlpIQuicConfig in '..\..\QuicLib\src\Interfaces\Config\QlpIQuicConfig.pas',
  QlpQuicConfigTypes in '..\..\QuicLib\src\Config\QlpQuicConfigTypes.pas',
  QlpQuicConfigBuilders in '..\..\QuicLib\src\Config\QlpQuicConfigBuilders.pas',
  QlpQuicLib in '..\..\QuicLib\src\Facade\QlpQuicLib.pas',
  QlpQuicConnectionHandle in '..\..\QuicLib\src\Common\QlpQuicConnectionHandle.pas',
  QlpQuicConnectionTypes in '..\..\QuicLib\src\Connection\QlpQuicConnectionTypes.pas',
  QlpQuicEndpointTypes in '..\..\QuicLib\src\Endpoint\QlpQuicEndpointTypes.pas',
  QlpQuicTraceTypes in '..\..\QuicLib\src\Telemetry\QlpQuicTraceTypes.pas',
  QlpIQuicTraceSink in '..\..\QuicLib\src\Interfaces\Telemetry\QlpIQuicTraceSink.pas',
  QlpIQlogOutput in '..\..\QuicLib\src\Interfaces\Telemetry\QlpIQlogOutput.pas',
  QlpQlogWriter in '..\..\QuicLib\src\Telemetry\QlpQlogWriter.pas',
  QlpQlogFileOutput in '..\..\QuicLib\src\Telemetry\QlpQlogFileOutput.pas',
  QlpIQuicDatagrams in '..\..\QuicLib\src\Interfaces\Datagram\QlpIQuicDatagrams.pas',
  QlpIQuicPaths in '..\..\QuicLib\src\Interfaces\Connection\QlpIQuicPaths.pas',
  QlpIQuicPeerVerdict in '..\..\QuicLib\src\Interfaces\Connection\QlpIQuicPeerVerdict.pas',
  QlpIQuicConnection in '..\..\QuicLib\src\Interfaces\Connection\QlpIQuicConnection.pas',
  QlpIQuicDriverDirtyList in '..\..\QuicLib\src\Interfaces\Driver\QlpIQuicDriverDirtyList.pas',
  QlpQuicPeerVerdicts in '..\..\QuicLib\src\Connection\QlpQuicPeerVerdicts.pas',
  QlpEarlyDataContext in '..\..\QuicLib\src\Connection\QlpEarlyDataContext.pas',
  QlpPacketSpaceState in '..\..\QuicLib\src\Connection\QlpPacketSpaceState.pas',
  QlpConnectionTimers in '..\..\QuicLib\src\Connection\QlpConnectionTimers.pas',
  QlpCloseState in '..\..\QuicLib\src\Connection\QlpCloseState.pas',
  QlpPacketizer in '..\..\QuicLib\src\Connection\QlpPacketizer.pas',
  QlpQuicConnection in '..\..\QuicLib\src\Connection\QlpQuicConnection.pas',
  QlpSpanSet in '..\..\QuicLib\src\Common\QlpSpanSet.pas',
  QlpUInt64Map in '..\..\QuicLib\src\Common\QlpUInt64Map.pas',
  QlpQuicStreamId in '..\..\QuicLib\src\Stream\QlpQuicStreamId.pas',
  QlpFlowControl in '..\..\QuicLib\src\Stream\QlpFlowControl.pas',
  QlpRecvStream in '..\..\QuicLib\src\Stream\QlpRecvStream.pas',
  QlpSendStream in '..\..\QuicLib\src\Stream\QlpSendStream.pas',
  QlpStreamTypes in '..\..\QuicLib\src\Stream\QlpStreamTypes.pas',
  QlpStreamCollections in '..\..\QuicLib\src\Stream\QlpStreamCollections.pas',
  QlpStreamManager in '..\..\QuicLib\src\Stream\QlpStreamManager.pas',
  QlpIQuicStreams in '..\..\QuicLib\src\Interfaces\Stream\QlpIQuicStreams.pas',
  QlpIQuicWallClock in '..\..\QuicLib\src\Interfaces\Common\QlpIQuicWallClock.pas',
  QlpIQuicMonotonicClock in '..\..\QuicLib\src\Interfaces\Common\QlpIQuicMonotonicClock.pas',
  QlpWindowsDynamicLibrary in '..\..\QuicLib\src\Common\QlpWindowsDynamicLibrary.pas',
  QlpPosixDynamicLibrary in '..\..\QuicLib\src\Common\QlpPosixDynamicLibrary.pas',
  QlpDynamicLibrary in '..\..\QuicLib\src\Common\QlpDynamicLibrary.pas',
  QlpQuicWindowsSystemTime in '..\..\QuicLib\src\Common\QlpQuicWindowsSystemTime.pas',
  QlpQuicPosixSystemTime in '..\..\QuicLib\src\Common\QlpQuicPosixSystemTime.pas',
  QlpQuicSystemTime in '..\..\QuicLib\src\Common\QlpQuicSystemTime.pas',
  QlpQuicSystemWallClock in '..\..\QuicLib\src\Common\QlpQuicSystemWallClock.pas',
  QlpQuicSystemMonotonicClock in '..\..\QuicLib\src\Common\QlpQuicSystemMonotonicClock.pas',
  QlpQuicTokenTypes in '..\..\QuicLib\src\Endpoint\QlpQuicTokenTypes.pas',
  QlpIConnectionIdGenerator in '..\..\QuicLib\src\Interfaces\Endpoint\QlpIConnectionIdGenerator.pas',
  QlpITokenCodec in '..\..\QuicLib\src\Interfaces\Endpoint\QlpITokenCodec.pas',
  QlpITokenLog in '..\..\QuicLib\src\Interfaces\Endpoint\QlpITokenLog.pas',
  QlpITokenStore in '..\..\QuicLib\src\Interfaces\Endpoint\QlpITokenStore.pas',
  QlpRandomConnectionIdGenerator in '..\..\QuicLib\src\Endpoint\QlpRandomConnectionIdGenerator.pas',
  QlpTokenCodec in '..\..\QuicLib\src\Endpoint\QlpTokenCodec.pas',
  QlpTokenLog in '..\..\QuicLib\src\Endpoint\QlpTokenLog.pas',
  QlpTokenStore in '..\..\QuicLib\src\Endpoint\QlpTokenStore.pas',
  QlpStatelessReset in '..\..\QuicLib\src\Packet\QlpStatelessReset.pas',
  QlpConnectionIds in '..\..\QuicLib\src\Connection\QlpConnectionIds.pas',
  QlpPathValidator in '..\..\QuicLib\src\Path\QlpPathValidator.pas',
  QlpPathMtu in '..\..\QuicLib\src\Path\QlpPathMtu.pas',
  QlpQuicPath in '..\..\QuicLib\src\Path\QlpQuicPath.pas',
  QlpConnectionPaths in '..\..\QuicLib\src\Path\QlpConnectionPaths.pas',
  QlpDatagramQueue in '..\..\QuicLib\src\Datagram\QlpDatagramQueue.pas',
  QlpIQuicIncoming in '..\..\QuicLib\src\Interfaces\Endpoint\QlpIQuicIncoming.pas',
  QlpIQuicEndpoint in '..\..\QuicLib\src\Interfaces\Endpoint\QlpIQuicEndpoint.pas',
  QlpQuicRouteMap in '..\..\QuicLib\src\Endpoint\QlpQuicRouteMap.pas',
  QlpQuicEndpoint in '..\..\QuicLib\src\Endpoint\QlpQuicEndpoint.pas',
  QlpIQuicEndpointDriver in '..\..\QuicLib\src\Interfaces\Driver\QlpIQuicEndpointDriver.pas',
  QlpQuicEndpointDriver in '..\..\QuicLib\src\Driver\QlpQuicEndpointDriver.pas',
  QlpQuicNetExceptions in '..\..\QuicLib.Net\src\QlpQuicNetExceptions.pas',
  QlpQuicNetTypes in '..\..\QuicLib.Net\src\QlpQuicNetTypes.pas',
  QlpIQuicNetSocket in '..\..\QuicLib.Net\src\QlpIQuicNetSocket.pas',
  QlpIQuicNet in '..\..\QuicLib.Net\src\QlpIQuicNet.pas',
  QlpQuicSocketAddress in '..\..\QuicLib.Net\src\QlpQuicSocketAddress.pas',
  QlpQuicSocketControl in '..\..\QuicLib.Net\src\QlpQuicSocketControl.pas',
  QlpQuicHostLookup in '..\..\QuicLib.Net\src\QlpQuicHostLookup.pas',
  QlpQuicWindowsUdpOs in '..\..\QuicLib.Net\src\QlpQuicWindowsUdpOs.pas',
  QlpQuicPosixUdpOs in '..\..\QuicLib.Net\src\QlpQuicPosixUdpOs.pas',
  QlpQuicUdpSocket in '..\..\QuicLib.Net\src\QlpQuicUdpSocket.pas',
  QlpIQuicHostResolver in '..\..\QuicLib.Net\src\QlpIQuicHostResolver.pas',
  QlpQuicConnectSteps in '..\..\QuicLib.Net\src\QlpQuicConnectSteps.pas',
  QlpQuicHostResolver in '..\..\QuicLib.Net\src\QlpQuicHostResolver.pas',
  QlpQuicEventLoop in '..\..\QuicLib.Net\src\QlpQuicEventLoop.pas',
  QlpQuicNetStates in '..\..\QuicLib.Net\src\QlpQuicNetStates.pas',
  QlpQuicNetRequests in '..\..\QuicLib.Net\src\QlpQuicNetRequests.pas',
  QlpIQuicNetCore in '..\..\QuicLib.Net\src\QlpIQuicNetCore.pas',
  QlpIQuicNetVerdictPool in '..\..\QuicLib.Net\src\QlpIQuicNetVerdictPool.pas',
  QlpQuicNetVerdictPool in '..\..\QuicLib.Net\src\QlpQuicNetVerdictPool.pas',
  QlpQuicNetEngine in '..\..\QuicLib.Net\src\QlpQuicNetEngine.pas',
  QlpQuicNetCore in '..\..\QuicLib.Net\src\QlpQuicNetCore.pas',
  QlpQuicNetStream in '..\..\QuicLib.Net\src\QlpQuicNetStream.pas',
  QlpQuicNetConnection in '..\..\QuicLib.Net\src\QlpQuicNetConnection.pas',
  QlpQuicNetStreamAdapter in '..\..\QuicLib.Net\src\QlpQuicNetStreamAdapter.pas',
  QlpQuicClient in '..\..\QuicLib.Net\src\QlpQuicClient.pas',
  QlpQuicServer in '..\..\QuicLib.Net\src\QlpQuicServer.pas',
  SupportQuicResourceLoader in '..\src\SupportQuicResourceLoader.pas',
  SupportQuicCrypto in '..\src\SupportQuicCrypto.pas',
  QuicLibTestBase in '..\src\QuicLibTestBase.pas',
  MockQuicCrypto in '..\src\MockQuicCrypto.pas',
  QuicVarIntTests in '..\src\QuicVarIntTests.pas',
  QuicReaderWriterTests in '..\src\QuicReaderWriterTests.pas',
  BinaryPrimitivesTests in '..\src\BinaryPrimitivesTests.pas',
  IpLiteralTests in '..\src\IpLiteralTests.pas',
  DataEncodingTests in '..\src\DataEncodingTests.pas',
  ArrayUtilitiesTests in '..\src\ArrayUtilitiesTests.pas',
  QuicSecurityTests in '..\src\QuicSecurityTests.pas',
  DefaultQuicCryptoProviderTests in '..\src\DefaultQuicCryptoProviderTests.pas',
  QuicProtectionVectorTests in '..\src\QuicProtectionVectorTests.pas',
  QuicHeaderProtectionTests in '..\src\QuicHeaderProtectionTests.pas',
  QuicKeyUpdateDerivationTests in '..\src\QuicKeyUpdateDerivationTests.pas',
  QuicRetryIntegrityTests in '..\src\QuicRetryIntegrityTests.pas',
  SupportQuicAllocationCounter in '..\src\SupportQuicAllocationCounter.pas',
  QuicAllocationTests in '..\src\QuicAllocationTests.pas',
  QuicPacketNumberTests in '..\src\QuicPacketNumberTests.pas',
  QuicPacketHeaderTests in '..\src\QuicPacketHeaderTests.pas',
  QuicFrameRoundTripTests in '..\src\QuicFrameRoundTripTests.pas',
  QuicFrameMalformedTests in '..\src\QuicFrameMalformedTests.pas',
  QuicWireLengthTests in '..\src\QuicWireLengthTests.pas',
  QuicTransportParameterTests in '..\src\QuicTransportParameterTests.pas',
  QuicVersionInformationTests in '..\src\QuicVersionInformationTests.pas',
  SupportQuicTls in '..\src\SupportQuicTls.pas',
  MockQuicTls in '..\src\MockQuicTls.pas',
  QuicTlsSeamTests in '..\src\QuicTlsSeamTests.pas',
  QuicCryptoStreamTests in '..\src\QuicCryptoStreamTests.pas',
  DefaultQuicTlsTests in '..\src\DefaultQuicTlsTests.pas',
  QuicLibFacadeTests in '..\src\QuicLibFacadeTests.pas',
  QuicConfigBuilderTests in '..\src\QuicConfigBuilderTests.pas',
  SupportQuicRecovery in '..\src\SupportQuicRecovery.pas',
  QuicRttEstimatorTests in '..\src\QuicRttEstimatorTests.pas',
  QuicSentPacketsTests in '..\src\QuicSentPacketsTests.pas',
  QuicLossDetectionTests in '..\src\QuicLossDetectionTests.pas',
  QuicPtoTests in '..\src\QuicPtoTests.pas',
  QuicPersistentCongestionTests in '..\src\QuicPersistentCongestionTests.pas',
  QuicAckManagerTests in '..\src\QuicAckManagerTests.pas',
  QuicNewRenoTests in '..\src\QuicNewRenoTests.pas',
  QuicCubicTests in '..\src\QuicCubicTests.pas',
  QuicBbrTests in '..\src\QuicBbrTests.pas',
  QuicDeliveryRateTests in '..\src\QuicDeliveryRateTests.pas',
  QuicPathMtuTests in '..\src\QuicPathMtuTests.pas',
  QuicPacerTests in '..\src\QuicPacerTests.pas',
  QuicRecoveryPropertyTests in '..\src\QuicRecoveryPropertyTests.pas',
  MockQuicClock in '..\src\MockQuicClock.pas',
  SupportQuicLinkSimulator in '..\src\SupportQuicLinkSimulator.pas',
  SupportQuicPair in '..\src\SupportQuicPair.pas',
  QuicHandshakeTests in '..\src\QuicHandshakeTests.pas',
  QuicHandshakeLossTests in '..\src\QuicHandshakeLossTests.pas',
  SupportQuicWire in '..\src\SupportQuicWire.pas',
  QuicAmplificationTests in '..\src\QuicAmplificationTests.pas',
  QuicCoalescingTests in '..\src\QuicCoalescingTests.pas',
  QuicKeyDiscardTests in '..\src\QuicKeyDiscardTests.pas',
  QuicCloseTests in '..\src\QuicCloseTests.pas',
  QuicIdleTimeoutTests in '..\src\QuicIdleTimeoutTests.pas',
  QuicDatagramFrameTests in '..\src\QuicDatagramFrameTests.pas',
  QuicDatagramTests in '..\src\QuicDatagramTests.pas',
  QuicPathValidationTests in '..\src\QuicPathValidationTests.pas',
  QuicClientMigrationTests in '..\src\QuicClientMigrationTests.pas',
  QuicPreferredAddressTests in '..\src\QuicPreferredAddressTests.pas',
  QuicRebindingTests in '..\src\QuicRebindingTests.pas',
  QuicEcnTests in '..\src\QuicEcnTests.pas',
  QuicHostileInputTests in '..\src\QuicHostileInputTests.pas',
  QuicHostLookupTests in '..\src\QuicHostLookupTests.pas',
  QuicHostResolverTests in '..\src\QuicHostResolverTests.pas',
  QuicPeerVerdictTests in '..\src\QuicPeerVerdictTests.pas',
  QuicSpanSetTests in '..\src\QuicSpanSetTests.pas',
  QuicAssemblerTests in '..\src\QuicAssemblerTests.pas',
  QuicFlowControlTests in '..\src\QuicFlowControlTests.pas',
  SupportQuicStreams in '..\src\SupportQuicStreams.pas',
  QuicStreamStateTests in '..\src\QuicStreamStateTests.pas',
  QuicStreamLimitTests in '..\src\QuicStreamLimitTests.pas',
  QuicStreamResetTests in '..\src\QuicStreamResetTests.pas',
  QuicStreamPriorityTests in '..\src\QuicStreamPriorityTests.pas',
  QuicStreamTransferTests in '..\src\QuicStreamTransferTests.pas',
  MockQuicRandom in '..\src\MockQuicRandom.pas',
  QuicTokenLogTests in '..\src\QuicTokenLogTests.pas',
  QuicTokenCodecTests in '..\src\QuicTokenCodecTests.pas',
  QuicConnectionIdTests in '..\src\QuicConnectionIdTests.pas',
  SupportQuicEndpoint in '..\src\SupportQuicEndpoint.pas',
  QuicEndpointRoutingTests in '..\src\QuicEndpointRoutingTests.pas',
  QuicRetryTests in '..\src\QuicRetryTests.pas',
  QuicQlogTests in '..\src\QuicQlogTests.pas',
  SupportQuicQlog in '..\src\SupportQuicQlog.pas',
  QuicNewTokenTests in '..\src\QuicNewTokenTests.pas',
  QuicStatelessResetTests in '..\src\QuicStatelessResetTests.pas',
  QuicVersionNegotiationTests in '..\src\QuicVersionNegotiationTests.pas',
  QuicCompatibleUpgradeTests in '..\src\QuicCompatibleUpgradeTests.pas',
  QuicDriverTests in '..\src\QuicDriverTests.pas',
  QuicSystemTimeTests in '..\src\QuicSystemTimeTests.pas',
  DynamicLibraryTests in '..\src\DynamicLibraryTests.pas',
  SupportQuicForge in '..\src\SupportQuicForge.pas',
  QuicKeyUpdateTests in '..\src\QuicKeyUpdateTests.pas',
  QuicAeadLimitTests in '..\src\QuicAeadLimitTests.pas',
  QuicZeroRttTests in '..\src\QuicZeroRttTests.pas',
  QuicZeroRttRejectTests in '..\src\QuicZeroRttRejectTests.pas',
  SupportQuicNet in '..\src\SupportQuicNet.pas',
  SupportQuicNetEngine in '..\src\SupportQuicNetEngine.pas',
  QuicUdpLoopbackTests in '..\src\QuicUdpLoopbackTests.pas',
  QuicSocketControlTests in '..\src\QuicSocketControlTests.pas',
  QuicNetInMemoryTests in '..\src\QuicNetInMemoryTests.pas',
  QuicNetEngineTests in '..\src\QuicNetEngineTests.pas',
  QuicNetLoopbackTests in '..\src\QuicNetLoopbackTests.pas',
  QuicNetShutdownTests in '..\src\QuicNetShutdownTests.pas',
  QuicNetStreamAdapterTests in '..\src\QuicNetStreamAdapterTests.pas',
  QuicHqInterop in '..\..\QuicLib.Interop\src\QuicHqInterop.pas',
  QuicInteropSupport in '..\..\QuicLib.Interop\src\QuicInteropSupport.pas',
  QuicInteropFiles in '..\..\QuicLib.Interop\src\QuicInteropFiles.pas',
  QuicInteropTransport in '..\..\QuicLib.Interop\src\QuicInteropTransport.pas',
  QuicAddressTests in '..\src\QuicAddressTests.pas',
  QuicInteropTests in '..\src\QuicInteropTests.pas';

{$IFNDEF TESTINSIGHT}
var
  LPasses, LPass, LI: Integer;
  LResult: TTestResult;
  LAllPassed: Boolean;
{$ENDIF}

begin
{$IFDEF TESTINSIGHT}
  TestInsight.DUnit.RunRegisteredTests;
{$ELSE}
  Application.Initialize;
  if IsConsole then
  begin
    // stderr keeps the runner's own output clean
    Writeln(ErrOutput, 'providers: ' + TSupportQuicCrypto.Describe);
    LPasses := 1;
    for LI := 1 to ParamCount do
      if Copy(ParamStr(LI), 1, 9) = '--repeat=' then
        LPasses := StrToIntDef(Copy(ParamStr(LI), 10, MaxInt), 1);
    if LPasses < 1 then
      LPasses := 1;
    LAllPassed := True;
    for LPass := 1 to LPasses do
    begin
      if LPasses > 1 then
        Writeln(ErrOutput, 'run ' + IntToStr(LPass) + '/' + IntToStr(LPasses));
      LResult := TextTestRunner.RunRegisteredTests;
      try
        LAllPassed := LAllPassed and LResult.WasSuccessful;
      finally
        LResult.Free;
      end;
    end;
    if not LAllPassed then
      ExitCode := 1;
  end
  else
    GUITestRunner.RunRegisteredTests;
{$ENDIF}
end.
