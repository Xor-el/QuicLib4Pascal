{ This file was automatically created by Lazarus. Do not edit!
  This source is only used to compile and install the package.
 }

unit QuicLib4PascalPackage;

{$warn 5023 off : no warning about unused units}
interface

uses
  QlpQuicExceptions, QlpQuicCommonTypes, QlpQuicCongestionTypes, QlpQuicVersions,
  QlpQuicTransportErrorCodes, QlpQuicVarInt, QlpQuicReader, QlpQuicWriter, 
  QlpIQuicSecretBuffer, QlpQuicSecureMemory, QlpQuicSecretBuffer, 
  QlpQuicCryptoTypes, QlpIQuicCryptoProvider, QlpDefaultQuicCryptoProvider, 
  QlpCipherSuiteFacts, QlpQuicHkdfLabel, QlpVersionCrypto, 
  QlpPacketKeyDerivation, QlpHeaderProtection, QlpRetryIntegrity, 
  QlpBitOperations, QlpBinaryPrimitives, QlpPacketNumber, QlpQuicPacketHeader, 
  QlpCoalescedDatagram, QlpQuicVersionNegotiationPacket, QlpQuicRetryPacket, 
  QlpPacketBuilder, QlpQuicFrameTypes, QlpAckRanges, QlpQuicFrame, 
  QlpQuicFrameReader, QlpQuicFrameWriter, QlpQuicTransportParameterIds, 
  QlpQuicVersionInformation, QlpQuicTransportParameters, QlpQuicTlsTypes, 
  QlpIQuicTls, QlpCryptoStreams, QlpDefaultQuicTls, QlpQuicTimeMath, 
  QlpRecoveryTypes, QlpRttEstimator, QlpSentPackets, QlpLossDetector, 
  QlpAckManager, QlpICongestionController, QlpNewRenoController, QlpPacer, 
  QlpIQuicConfig, QlpQuicConfigBuilders, QlpQuicLib, QlpQuicConnectionHandle, 
  QlpQuicConnectionTypes, QlpQuicEndpointTypes, QlpQuicTraceTypes, 
  QlpIQuicTraceSink, QlpIQlogOutput, QlpQlogWriter, QlpQlogFileOutput, 
  QlpIQuicDatagrams, QlpIQuicPaths, QlpIQuicPeerVerdict, QlpIQuicConnection,
  QlpIQuicDriverDirtyList, QlpQuicPeerVerdicts, QlpPacketSpaceState, 
  QlpConnectionTimers, QlpCloseState, QlpPacketizer, QlpQuicConnection, 
  QlpSpanSet, QlpQuicStreamId, QlpFlowControl, QlpRecvStream, QlpSendStream, 
  QlpStreamTypes, QlpStreamCollections, QlpStreamManager, QlpIQuicStreams, 
  QlpUInt64Map, QlpIQuicWallClock, QlpIQuicMonotonicClock, 
  QlpQuicWindowsSystemTime, QlpQuicPosixSystemTime, QlpQuicSystemTime, 
  QlpQuicSystemWallClock, QlpQuicSystemMonotonicClock, QlpQuicTokenTypes, 
  QlpIConnectionIdGenerator, QlpITokenCodec, QlpITokenLog, QlpITokenStore, 
  QlpRandomConnectionIdGenerator, QlpTokenCodec, QlpTokenLog, QlpTokenStore, 
  QlpStatelessReset, QlpConnectionIds, QlpIQuicIncoming, QlpIQuicEndpoint, 
  QlpQuicRouteMap, QlpQuicEndpoint, QlpIQuicEndpointDriver, 
  QlpQuicEndpointDriver, QlpWindowsDynamicLibrary, QlpPosixDynamicLibrary, 
  QlpDynamicLibrary, QlpArrayUtilities, QlpKeyPhaseState, QlpEarlyDataContext, 
  QlpCubicController, QlpDatagramQueue, QlpPathValidator, QlpConnectionPaths, 
  QlpEcnValidator, QlpIpLiteral, QlpDataEncoding, QlpQuicConfigTypes,
  QlpDeliveryRate, QlpPathMtu, QlpBbrController, QlpQuicPath;

implementation

end.
